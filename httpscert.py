# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""LanPulse's own HTTPS certificate authority.

LanPulse used to serve HTTPS with one self-signed certificate. Browsers can't be told to trust that cleanly (Firefox
refuses a CA certificate used as a server certificate, Apple devices refuse server certificates valid for more than
825 days), so LanPulse now makes a small local certificate authority once and uses it to sign the server certificate.
Install the CA certificate on a device once and the browser warning goes away, even after the server certificate is
renewed or the machine's address changes.

Safety:
- The CA is name-constrained: it can only vouch for local names (localhost, .local, .lan, .home.arpa, .internal,
  this machine's host name) and private addresses. Even if someone copied its key, browsers would reject anything it
  signed for a real web site.
- Only the public CA certificate is ever served. ca_pem() re-encodes the first certificate in the file, so a key can't
  leak through it even if the file were tampered with.
- A certificate that LanPulse didn't make (your own, from Let's Encrypt or your own CA) is never replaced.
"""
import base64
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

log = logging.getLogger("lanpulse")

CA_CERT, CA_KEY = "lanpulse-ca.pem", "lanpulse-ca.key"
LEAF_CERT, LEAF_KEY = "cert.pem", "key.pem"
CA_DAYS = 3650
LEAF_DAYS = 825              # the most Apple devices accept for a server certificate
RENEW_DAYS = 60              # renew the server certificate at start-up when it has less than this left
LOCAL_SUFFIXES = ("localhost", "local", "lan", "home.arpa", "internal")
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
                "fc00::/7", "fe80::/10", "::1/128")
LEGACY_CN = "lanpulse"
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")
DNS_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def _openssl(*args, stdin: str | None = None) -> str:
    r = subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60, input=stdin)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout or "openssl failed").strip().splitlines()[-1])
    return r.stdout


def _private_file(path: Path):
    """Create (or empty) a file only the owner can read, before openssl writes a key into it."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_private_ip(value: str) -> bool:
    ip = _ip(value)
    return bool(ip) and any(ip in ipaddress.ip_network(n) for n in PRIVATE_NETS)


def is_local_name(name: str, host: str = "") -> bool:
    """Would the CA's name constraints allow this DNS name?"""
    name = name.lower().rstrip(".")
    allowed = [*LOCAL_SUFFIXES, *([host.lower()] if host and DNS_RE.match(host) else [])]
    return bool(DNS_RE.match(name)) and any(name == s or name.endswith("." + s) for s in allowed)


def der_of(pem_text: str) -> bytes | None:
    m = PEM_RE.search(pem_text or "")
    if not m:
        return None
    try:
        return base64.b64decode("".join(m.group(1).split()), validate=True)
    except ValueError:
        return None


def fingerprint(der: bytes) -> str:
    """SHA-256 fingerprint in the same form as `openssl x509 -noout -fingerprint -sha256`."""
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def _text(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _subject_issuer(path: Path) -> tuple[str, str]:
    out = _openssl("x509", "-in", str(path), "-noout", "-subject", "-issuer", "-nameopt", "RFC2253")
    vals = dict(line.split("=", 1) for line in out.strip().splitlines() if "=" in line)
    return vals.get("subject", "").strip(), vals.get("issuer", "").strip()


def _signed_by_ca(cert: Path, ca: Path) -> bool:
    try:
        _openssl("verify", "-CAfile", str(ca), "-purpose", "sslserver", str(cert))
        return True
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return False


def _is_self_signed(cert: Path) -> bool:
    """Verify the certificate's own signature, not just that its subject and issuer names match.

    Name hashes alone are not proof: a certificate can be issued by a different CA that deliberately uses the
    same distinguished name. Never replace such a user certificate.
    """
    try:
        _openssl("verify", "-no_check_time", "-check_ss_sig", "-CAfile", str(cert), str(cert))
        return True
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return False


def is_ours(cert: Path, data_dir: Path) -> bool:
    """May LanPulse renew or replace this server certificate? Yes for cert.pem in LanPulse's own data folder when it
    is self-signed (what install.sh and older versions made: nothing to keep, browsers warn about it anyway) or signed
    by LanPulse's CA. A certificate elsewhere, or one issued by any other CA, is the user's and is never touched."""
    try:
        if cert.resolve() != (data_dir / LEAF_CERT).resolve():
            return False
    except OSError:
        return False
    if not cert.exists():
        return True
    ca = data_dir / CA_CERT
    return _is_self_signed(cert) or (ca.exists() and _signed_by_ca(cert, ca))


def _ca_config(host: str, extra_names=()) -> str:
    names = list(LOCAL_SUFFIXES)
    for n in (host, *extra_names):
        n = (n or "").lower().rstrip(".")
        if n and DNS_RE.match(n) and not _ip(n) and not is_local_name(n) and n not in names:
            names.append(n)
    permitted = [f"permitted;DNS:{n}" for n in names]
    for net in PRIVATE_NETS:
        nw = ipaddress.ip_network(net)
        permitted.append(f"permitted;IP:{nw.network_address}/{nw.netmask}")
    return ("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3_ca\n[dn]\n"
            f"CN=LanPulse local CA ({_clean_cn(host)})\nO=LanPulse\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            f"nameConstraints=critical,{','.join(permitted)}\n")


def _clean_cn(host: str) -> str:
    return re.sub(r"[^A-Za-z0-9.\-]", "", host or "")[:40] or "this machine"


def make_ca(data_dir: Path, host: str, extra_names=()) -> None:
    cert, key = data_dir / CA_CERT, data_dir / CA_KEY
    with tempfile.TemporaryDirectory(dir=data_dir) as tmp:
        cfg, tkey, tcert = Path(tmp) / "ca.cnf", Path(tmp) / "ca.key", Path(tmp) / "ca.pem"
        cfg.write_text(_ca_config(host, extra_names))
        _private_file(tkey)
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", str(CA_DAYS),
                 "-config", str(cfg), "-keyout", str(tkey), "-out", str(tcert))
        os.chmod(tkey, 0o600)
        os.replace(tkey, key)
        os.replace(tcert, cert)
        os.chmod(cert, 0o644)
    log.info("Created LanPulse's HTTPS certificate authority in %s (SHA-256 %s)", data_dir, fingerprint(der_of(_text(cert))))


def ca_permitted_dns(ca: Path) -> list[str]:
    """The DNS names the CA may vouch for, read from its name constraints."""
    try:
        out = _openssl("x509", "-in", str(ca), "-noout", "-ext", "nameConstraints")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return []
    return [line.strip()[4:].lower() for line in out.splitlines() if line.strip().startswith("DNS:")]


def leaf_names(ip: str, host: str, extra_names=(), permitted_dns=None) -> list[str]:
    """Names and addresses for the server certificate: only ones the CA is allowed to vouch for (one name outside the
    CA's constraints would make browsers reject the whole certificate)."""
    out = []
    allowed = [s.lower() for s in (permitted_dns if permitted_dns is not None else LOCAL_SUFFIXES)]

    def add(entry):
        if entry.startswith("DNS:"):
            n = entry[4:]
            if not any(n == s or n.endswith("." + s) for s in allowed):
                return
        if entry not in out:
            out.append(entry)
    for a in (ip, "127.0.0.1", "::1"):
        if a and is_private_ip(a):
            add(f"IP:{ipaddress.ip_address(a)}")
    h = (host or "").lower().rstrip(".")
    if h and DNS_RE.match(h) and not _ip(h):
        short = h.split(".")[0]
        for n in (h, short, f"{short}.local", f"{short}.lan", f"{short}.home.arpa"):
            add(f"DNS:{n}")
    add("DNS:localhost")
    for n in extra_names:
        n = (n or "").lower().rstrip(".")
        if _ip(n):
            if is_private_ip(n):
                add(f"IP:{ipaddress.ip_address(n)}")
        elif DNS_RE.match(n):
            add(f"DNS:{n}")
    return out


def _leaf_sans(cert: Path) -> set[str]:
    try:
        out = _openssl("x509", "-in", str(cert), "-noout", "-ext", "subjectAltName")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return set()
    found = set()
    for item in " ".join(out.splitlines()[1:]).split(","):
        kind, _, val = item.strip().partition(":")
        if kind == "IP Address" and _ip(val.strip()):
            found.add(f"IP:{ipaddress.ip_address(val.strip())}")
        elif kind == "DNS":
            found.add(f"DNS:{val.strip().lower()}")
    return found


def _expires_soon(cert: Path, days: int) -> bool:
    try:
        _openssl("x509", "-in", str(cert), "-noout", "-checkend", str(days * 86400))
        return False
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return True


def make_leaf(data_dir: Path, names: list[str]) -> None:
    ca, ca_key = data_dir / CA_CERT, data_dir / CA_KEY
    with tempfile.TemporaryDirectory(dir=data_dir) as tmp:
        t = Path(tmp)
        ext = t / "leaf.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                       "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
                       f"subjectAltName={','.join(names)}\n")
        _private_file(t / "key.pem")
        _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", "/CN=LanPulse/O=LanPulse",
                 "-keyout", str(t / "key.pem"), "-out", str(t / "req.csr"))
        _openssl("x509", "-req", "-in", str(t / "req.csr"), "-CA", str(ca), "-CAkey", str(ca_key), "-sha256",
                 "-set_serial", "0x" + secrets.token_hex(16), "-days", str(LEAF_DAYS), "-extfile", str(ext),
                 "-out", str(t / "cert.pem"))
        old = data_dir / LEAF_CERT
        if old.exists() and not _signed_by_ca(old, ca):
            backup(data_dir)                                 # kept for reference; not used
        os.chmod(t / "key.pem", 0o600)
        os.replace(t / "key.pem", data_dir / LEAF_KEY)
        os.replace(t / "cert.pem", data_dir / LEAF_CERT)
    log.info("Issued LanPulse's HTTPS server certificate for %s", ", ".join(names))


def backup(data_dir: Path) -> str:
    """Move cert.pem and key.pem aside (never deleted), so a new server certificate can take their place."""
    data_dir = Path(data_dir)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    # Multiple explicit switches/retries can happen in one second. Never overwrite an earlier backup.
    suffix = 0
    while any((data_dir / f"{name}.replaced-{stamp}{'-' + str(suffix) if suffix else ''}").exists()
              for name in (LEAF_CERT, LEAF_KEY)):
        suffix += 1
    stamp = f"{stamp}{'-' + str(suffix) if suffix else ''}"
    for name in (LEAF_CERT, LEAF_KEY):
        src = data_dir / name
        if src.exists():
            os.replace(src, data_dir / f"{name}.replaced-{stamp}")
    return stamp


LAST_ERROR = {"text": ""}


def adopt(data_dir: Path, ip: str, host: str | None = None, extra_names=()) -> tuple[str, str] | None:
    """The user asked LanPulse to use its own CA instead of the certificate in its data folder: set the old one aside
    and issue a new one. A certificate outside the data folder isn't touched (settings just stop pointing at it)."""
    data_dir = Path(data_dir)
    cert = data_dir / LEAF_CERT
    if cert.exists() and not is_ours(cert, data_dir):
        backup(data_dir)
    return ensure(data_dir, ip, host, extra_names)


def ensure(data_dir: Path, ip: str, host: str | None = None, extra_names=()) -> tuple[str, str] | None:
    """Server certificate + key for HTTPS, signed by LanPulse's CA. Made once; renewed at start-up when it is close to
    expiring or no longer covers this machine's address or name. A certificate LanPulse didn't make is left alone."""
    data_dir = Path(data_dir)
    host = host if host is not None else socket.gethostname()
    cert, key = data_dir / LEAF_CERT, data_dir / LEAF_KEY
    try:
        if cert.exists() and key.exists() and not is_ours(cert, data_dir):
            log.info("Using the HTTPS certificate in %s (not made by LanPulse, so it isn't renewed)", cert)
            return str(cert), str(key)
        if not (data_dir / CA_CERT).exists() or not (data_dir / CA_KEY).exists():
            make_ca(data_dir, host, extra_names)
        names = leaf_names(ip, host, extra_names, ca_permitted_dns(data_dir / CA_CERT))
        renew = (not cert.exists() or not key.exists() or not _signed_by_ca(cert, data_dir / CA_CERT)
                 or _expires_soon(cert, RENEW_DAYS) or not set(names) <= _leaf_sans(cert))
        if renew:
            make_leaf(data_dir, names)
        LAST_ERROR["text"] = ""
        return str(cert), str(key)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        LAST_ERROR["text"] = str(e)[:300]
        log.warning("Couldn't set up LanPulse's HTTPS certificate (%s).", e)
        if cert.exists() and key.exists():
            return str(cert), str(key)
        log.warning("Serving plain HTTP.")
        return None


def ca_pem(data_dir: Path) -> str | None:
    """The CA certificate only, re-encoded from its DER bytes: never anything else from the file."""
    der = der_of(_text(Path(data_dir) / CA_CERT))
    return ssl.DER_cert_to_PEM_cert(der) if der else None


def ca_der(data_dir: Path) -> bytes | None:
    return der_of(_text(Path(data_dir) / CA_CERT))


_INFO_CACHE: dict = {}


def ca_info(data_dir: Path) -> dict | None:
    """Fingerprint, name and dates of the CA certificate, or None when there isn't one yet."""
    path = Path(data_dir) / CA_CERT
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    hit = _INFO_CACHE.get(str(path))
    if hit and hit[0] == mtime:
        return hit[1]
    der = ca_der(data_dir)
    if not der:
        return None
    info = {"fingerprint_sha256": fingerprint(der), "path": str(path.resolve()), "subject": "", "not_after": ""}
    try:
        out = _openssl("x509", "-in", str(path), "-noout", "-subject", "-enddate", "-nameopt", "RFC2253")
        for line in out.splitlines():
            k, _, v = line.partition("=")
            if k == "subject":
                info["subject"] = v.strip()
            elif k == "notAfter":
                info["not_after"] = time.strftime("%Y-%m-%d", time.strptime(v.strip(), "%b %d %H:%M:%S %Y %Z"))
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        pass
    _INFO_CACHE[str(path)] = (mtime, info)
    return info
