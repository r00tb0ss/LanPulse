# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Vulnerabilities: known security flaws (CVEs) in the software your devices run.

The port scan (nmap -sV) names each service and its version as a CPE, e.g. cpe:/a:openbsd:openssh:7.9p1.
For each product LanPulse fetches every CVE that NVD (the US National Vulnerability Database) lists for it, once
a week, and checks the exact version against each CVE's affected versions itself. CVEs on CISA's Known Exploited
Vulnerabilities list (attackers are using them right now) are flagged and ranked first.

Version matching can't see patches your OS vendor back-ported (Ubuntu and Debian often fix a flaw without changing
the upstream version number), so results for distribution packages are marked as "may be patched".
"""
from __future__ import annotations

import asyncio
import functools
import json
import logging
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import nemesiis
import signatures

log = logging.getLogger("lanpulse.vulns")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own copy of the same list on GitHub, used when cisa.gov can't be reached (some networks block it)
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CACHE_DAYS = 7
MSF_META = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
UNRELIABLE_VERSION = re.compile(r"^distccd", re.I)
WILDCARD_VER = re.compile(r"(\d\.x\b|\bx\.|\s-\s|\bor later\b)", re.I)     # "3.X - 4.X": not an exact version

# nmap's product IDs sometimes use a different vendor name than NVD does
CPE_ALIASES = {
    ("vsftpd", "vsftpd"): [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")],
    ("mysql", "mysql"): [("mysql", "mysql"), ("oracle", "mysql")],
    ("igor_sysoev", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("nginx", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("microsoft", "iis"): [("microsoft", "internet_information_services")],
    ("microsoft", "internet_information_server"): [("microsoft", "internet_information_services")],
    ("apache", "coyote_http_connector"): [],
    ("samba", "samba"): [("samba", "samba")],
    ("php", "php"): [("php", "php")],
    ("mariadb", "mariadb"): [("mariadb", "mariadb")],
    ("unrealircd", "unrealircd"): [("unrealircd", "unrealircd")],
}

# Recognise server software by the name nmap reports when it gives no product ID (NVD vendor:product names)
NAME_MAP = [(re.compile(rx, re.I), prods) for rx, prods in [
    (r"^vsftpd", [("vsftpd_project", "vsftpd"), ("beasts", "vsftpd")]),
    (r"^openssh", [("openbsd", "openssh")]),
    (r"^dropbear", [("dropbear_ssh_project", "dropbear_ssh")]),
    (r"^apache httpd", [("apache", "http_server")]),
    (r"^apache tomcat(?!/coyote)", [("apache", "tomcat")]),
    (r"^samba smbd", [("samba", "samba")]),
    (r"^proftpd", [("proftpd", "proftpd")]),
    (r"^pure-?ftpd", [("pureftpd", "pure-ftpd")]),
    (r"^mysql\b(?!\s+router)", [("mysql", "mysql"), ("oracle", "mysql")]),
    (r"^mariadb", [("mariadb", "mariadb")]),
    (r"^postgresql", [("postgresql", "postgresql")]),
    (r"^unrealircd", [("unrealircd", "unrealircd")]),
    (r"^distccd", [("samba", "distcc")]),       # nmap reports distcc's protocol version, not the software version
    (r"^postfix", [("postfix", "postfix")]),
    (r"^exim\b", [("exim", "exim")]),
    (r"^dovecot", [("dovecot", "dovecot")]),
    (r"^isc bind", [("isc", "bind")]),
    (r"^dnsmasq", [("thekelleys", "dnsmasq")]),
    (r"^nginx", [("f5", "nginx"), ("nginx", "nginx")]),
    (r"^lighttpd", [("lighttpd", "lighttpd")]),
    (r"^microsoft iis", [("microsoft", "internet_information_services")]),
    (r"^squid\b(?!\s+cache\s+manager)", [("squid-cache", "squid")]),
    (r"^jetty", [("eclipse", "jetty")]),
    (r"^werkzeug", [("palletsprojects", "werkzeug")]),
    (r"^miniupnpd", [("miniupnp_project", "miniupnpd")]),
    (r"^cups", [("apple", "cups"), ("openprinting", "cups")]),
    (r"^redis\b", [("redis", "redis")]),
    (r"^mongodb", [("mongodb", "mongodb")]),
    (r"^elasticsearch", [("elastic", "elasticsearch")]),
    (r"^memcached", [("memcached", "memcached")]),
    (r"^openssl", [("openssl", "openssl")]),
    (r"^webmin|^miniserv", [("webmin", "webmin")]),
    (r"^php\b", [("php", "php")]),
    (r"^wing ftp", [("wftpserver", "wing_ftp_server")]),
    (r"^filezilla ftpd", [("filezilla-project", "filezilla_server")]),
    (r"^microsoft sql server", []),
]]

# Windows itself (not a service on a port): nmap's OS guess and the version Windows announces over SMB/RPC.
# NVD files older CVEs under some legacy product names, so a few versions have two.
WINDOWS = [   # (pattern, label, NVD products) - most specific first
    (r"server[ _]2008[ _]?r2|windows_server_2008:r2", "Windows Server 2008 R2", ["windows_server_2008"]),
    (r"server[ _]2008|windows_server_2008", "Windows Server 2008", ["windows_server_2008"]),
    (r"server[ _]2003|windows[ _]2003|windows_2003_server", "Windows Server 2003", ["windows_server_2003", "windows_2003_server"]),
    (r"windows[ _]xp", "Windows XP", ["windows_xp"]),
    (r"windows[ _]2000", "Windows 2000", ["windows_2000"]),
    (r"windows[ _]nt|windows_nt", "Windows NT", ["windows_nt"]),
    (r"windows[ _]vista", "Windows Vista", ["windows_vista"]),
    (r"windows[ _]7\b", "Windows 7", ["windows_7"]),
]
WINDOWS = [(re.compile(rx, re.I), label, prods) for rx, label, prods in WINDOWS]
OS_PRODUCTS = {("microsoft", p) for _, _, prods in WINDOWS for p in prods}
# "Windows 2003 or 2008", "XP SP2 or Windows Server 2003": don't guess between versions ("SP1 or SP2" is fine)
AMBIGUOUS = re.compile(r"\bor\s+(?:microsoft\s+)?(?:windows\s+)?(?:server\s+)?(?:20\d\d|xp|vista|7|8|10|11|nt)\b"
                       r"|\d\s+-\s+\d", re.I)


def windows_version(d: dict):
    """(label, NVD products) for an old Windows the scan identified, or None. Newer Windows (8, 10, 11,
    Server 2012+) is left out: it gets monthly patches, and a scan can't tell which ones are installed.
    A device with no open ports gives nothing to go on (nmap's guess from a fully filtered host is noise), so None."""
    if not d.get("ports") and not d.get("os_override"):     # an OS you picked yourself is not a guess
        return None
    sources = [" | ".join(d.get("os_cpe") or []), d.get("os", "") if (d.get("os_accuracy") or 0) >= 85 else "",
               d.get("os_hint", "")]
    for text in sources:
        if not text or "windows" not in text.lower():
            continue
        for part in text.split("|"):                       # one service or OS class at a time
            if AMBIGUOUS.search(part):
                continue
            found = [(label, prods) for rx, label, prods in WINDOWS if rx.search(part)]
            if len({f[0].replace(" R2", "") for f in found}) == 1:
                return found[0]
    return None


SERVERISH = ("windows server 2016", "windows server 2019", "windows server 2022", "windows 10", "windows 11")


def refine_windows_os(d: dict) -> None:
    """nmap's database has no Windows 11 and files Windows 10/11 under "Server 2016/2019" or "Windows 10". When such a
    guess comes with signs of a PC (Windows' default DESKTOP-/LAPTOP- name, or port 7680, the Windows Update
    peer-to-peer port that only client Windows opens), say so instead of showing a server. Never touches an OS the
    user picked."""
    os_ = d.get("os") or ""
    if d.get("os_override") or os_.startswith("Windows 10 or 11") or not any(s in os_.lower() for s in SERVERISH):
        return
    host = (d.get("hostname") or "").split(".")[0].upper()
    named = any(host.startswith(p) and len(host) == len(p) + 7 and host[len(p):].isalnum() for p in ("DESKTOP-", "LAPTOP-"))
    client_port = any(p.get("port") == 7680 for p in d.get("ports") or [])
    if named or client_port:
        d["os"] = f"Windows 10 or 11 (nmap guessed {os_[:50]}, which it can't tell apart)"


def rank_key(f: dict):
    """Worst first: confirmed by an active check, then actively exploited, then a Metasploit module exists (exact
    version before unknown), then a public exploit, then severity."""
    return (f.get("confidence") != "confirmed", not f["kev"], not f.get("msf"),
            bool(f.get("unverified")), not f.get("edb"), -(f["score"] or 0))
DISTRO = re.compile(r"(ubuntu|debian|deb\d|\+deb|el\d|\.el|rhel|centos|fedora|suse|raspbian|alpine)", re.I)
# ---- which kind of system a flaw needs, and which kind a device runs
# NVD and the CVE record often give only a version range. CVE-2026-123158 is "OpenSSH before 10.6p2", but it needs
# musl libc without PAM, so a version match listed it for every OpenSSH host on a LAN of Ubuntu, Debian, Pi OS,
# Proxmox and FreeBSD machines. A flaw's requirement comes from (1) NVD's "running on" platforms (an AND
# configuration: the software is vulnerable only on, say, Windows), (2) words in its description ("on Windows",
# "musl libc", "when X is enabled") and (3) for Metasploit, the platforms the module attacks. A device that runs
# another system: the finding is dropped. A device LanPulse can't place: kept, marked with the condition.

# Device evidence -> operating-system family. Checked in this order; the first that matches wins.
OS_FAMILY = [(fam, re.compile(rx, re.I)) for fam, rx in [
    ("windows", r"windows|microsoft-ds|\bwin(?:32|64|nt|2k)\b|cpe:/o:microsoft"),
    ("macos", r"mac ?os|os x\b|darwin|cpe:/o:apple:mac"),
    ("ios", r"\biphone|\bipad|ios / ipados|cpe:/o:apple:iphone_os"),
    ("android", r"android"),
    ("bsd", r"freebsd|openbsd|netbsd|dragonfly|pfsense|opnsense|truenas core"),
    ("solaris", r"solaris|sunos|illumos"),
    ("network", r"cisco ios|junos|routeros|fortios|pan-os|arubaos|comware|\bnx-os"),
    ("linux", r"linux|ubuntu|debian|\+deb|\bdeb\d|raspbian|raspberry pi os|\bmint\b|kali|fedora|\bel\d|\.el\d|rhel|red hat"
              r"|centos|rocky|alma ?linux|suse|manjaro|endeavour|proxmox|\bpve\b|alpine|openwrt|\blede\b|buildroot|gentoo"
              r"|synology|qnap|chrome ?os"),
]]
# Linux C library: glibc distributions (which also use PAM for sshd) and musl ones
LIBC = [("musl", re.compile(r"alpine|openwrt|\blede\b|buildroot|\bmusl\b|postmarketos|void.?musl", re.I)),
        ("glibc", re.compile(r"ubuntu|debian|\+deb|\bdeb\d|raspbian|raspberry pi os|\bmint\b|kali|fedora|\bel\d|\.el\d"
                             r"|rhel|red hat|centos|rocky|alma ?linux|suse|arch linux|manjaro|endeavour|proxmox|\bpve\b"
                             r"|gentoo", re.I))]
FAMILY_LABEL = {"windows": "Windows", "macos": "macOS", "ios": "iOS", "android": "Android", "bsd": "BSD",
                "solaris": "Solaris", "network": "network OS", "linux": "Linux", "unix": "Unix"}
# NVD "running on" platform (vendor:product of a non-vulnerable operating system) -> family
NVD_PLATFORM = [(re.compile(rx), fam) for rx, fam in [
    (r"^microsoft:windows", "windows"), (r"^apple:mac", "macos"), (r"^apple:(iphone_os|ipados)", "ios"),
    (r"^google:android", "android"), (r"^(freebsd|openbsd|netbsd):", "bsd"), (r"^linux:linux_kernel", "linux"),
    (r"^(oracle|sun):solaris", "solaris"), (r"^cisco:ios", "network")]]
# Words in a CVE description that limit it to one family. Only "on/for/under <OS>" phrasing counts, never a bare
# mention ("a Windows client connecting to..."), and a list ("on Linux and UNIX") keeps every family it names.
DESC_ON = re.compile(r"\b(?:on|for|under|running|installed on)\s+(?:the\s+)?"
                     r"((?:[\w/.\-]+\s*){1,3}(?:(?:,\s*|\s+(?:and|or)\s+|,\s*(?:and|or)\s+)(?:[\w/.\-]+\s*){1,3}){0,4})", re.I)
DESC_OS_WORD = [(fam, re.compile(r"^(?:" + rx + r")\b", re.I)) for fam, rx in [
    ("windows", r"(?:microsoft\s+)?windows"), ("macos", r"(?:apple\s+)?mac\s?os(?:\s?x)?|os\s?x"),
    ("linux", r"(?:gnu/)?linux"), ("bsd", r"freebsd|openbsd|netbsd"), ("android", r"android"), ("solaris", r"solaris"),
    ("unix", r"unix")]]


def desc_families(desc: str) -> set:
    """OS families a description limits a flaw to ("... on Windows", "on Linux and UNIX")."""
    fams = set()
    for m in DESC_ON.finditer(desc or ""):
        for piece in re.split(r"\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+", m.group(1).strip()):
            fam = next((f for f, rx in DESC_OS_WORD if rx.match(piece)), "")
            if not fam:
                break                       # the list ended ("on Windows servers that ..." stops after Windows)
            fams.add(fam)
    return fams


DESC_MUSL = re.compile(r"\bmusl\b", re.I)
# Flaws that only bite in a configuration a scan can't see: kept, but marked as depending on it
DESC_CONFIG = re.compile(r"\b(?:non-?default|not (?:enabled|on) by default|when\s+(?:the\s+)?[\w.\-/ ]{1,40}?\s+(?:is|are)\s+"
                         r"(?:enabled|configured|set|turned on|loaded)|if\s+(?:the\s+)?[\w.\-/ ]{1,40}?\s+(?:is|are)\s+"
                         r"(?:enabled|configured|set|turned on|loaded)|in configurations? (?:where|that|with)|"
                         r"specific configurations?|certain configurations?)\b", re.I)
# Metasploit platforms that name operating systems (language runtimes like PHP or Java say nothing about the OS)
MSF_OS = {"windows": {"windows"}, "linux": {"linux"}, "unix": {"linux", "bsd", "macos", "solaris", "unix"},
          "osx": {"macos"}, "bsd": {"bsd"}, "solaris": {"solaris"}, "android": {"android"}}
MUSL_CVES = {"CVE-2026-123158"}      # NVD's record doesn't say musl in a way DESC_MUSL can be sure of


def requirement(cve: str = "", desc: str = "", on=None) -> dict | None:
    """What a CVE needs beyond a matching version, or None: {"os": families or None, "libc": "musl" or "",
    "config": True when it depends on configuration, "label": text, "chip": short tag}."""
    os_fams = set(on or [])
    libc = "musl" if (cve in MUSL_CVES or (desc and DESC_MUSL.search(desc))) else ""
    if desc and not os_fams:
        os_fams = desc_families(desc)
    if libc:
        os_fams = {"linux"}
    # a musl flaw's "when musl libc is used without PAM" is the libc condition itself (Alpine's sshd has no PAM)
    config = bool(desc and not libc and DESC_CONFIG.search(desc))
    if not (os_fams or libc or config):
        return None
    if libc:
        label, chip = "Only affects systems built on musl libc without PAM (Alpine Linux, OpenWrt, Buildroot)", "musl only"
    elif os_fams:
        names = " or ".join(FAMILY_LABEL.get(f, f) for f in sorted(os_fams))
        label, chip = f"Only affects {names} systems", f"{names} only"
    else:
        label, chip = "Only affects some configurations (see the description)", "config-dependent"
    return {"os": os_fams or None, "libc": libc, "config": config, "label": label, "chip": chip}


def msf_requirement(platform: str) -> dict | None:
    """The OS families a Metasploit module attacks, when its platform list names only operating systems."""
    parts = [x.strip().lower() for x in (platform or "").split(",") if x.strip()]
    if not parts or any(x not in MSF_OS for x in parts):
        return None
    fams = set().union(*(MSF_OS[x] for x in parts))
    names = " or ".join(FAMILY_LABEL.get(f, f) for f in sorted(fams - {"unix"} if "unix" in fams else fams))
    return {"os": fams, "libc": "", "config": False, "label": f"The module attacks {names} systems", "chip": f"{names} only"}


def platform_evidence(d: dict, port=None) -> str:
    """What a scan says about the system a service runs (port given) or the device runs (port None). A service: its
    banner's distribution tag ("8.9p1 Ubuntu 3ubuntu0.10") and the OS nmap named for it. The device: the OS you
    picked, nmap's OS guess when it was sure of it, and the OS that Windows services report. Other ports' banners
    and products' IDs are left out: a container on another port can run a different system than the host, and
    OpenSSH's product ID cpe:/a:openbsd:openssh says nothing about the system."""
    parts = []
    if port is None:
        parts = [d.get("os_hint", ""), " ".join(c for c in d.get("os_cpe") or [] if c.startswith("cpe:/o:"))]
        if d.get("os_override") or (d.get("os_accuracy") or 0) >= 85:
            parts.append(d.get("os", ""))
    else:
        for p in d.get("ports") or []:
            if p.get("port") == port:
                parts += [p.get("ver", ""), p.get("extra", ""), p.get("ostype", "")]
    return " | ".join(x for x in parts if x)


def device_system(d: dict, port=None) -> tuple[str, str]:
    """(OS family, libc) for a service or device, '' where LanPulse can't tell. The service's banner counts first."""
    fam = libc = ""
    for text in ((platform_evidence(d, port),) if port else ()) + (platform_evidence(d),):
        if not text:
            continue
        if not fam:
            fam = next((f for f, rx in OS_FAMILY if rx.search(text)), "")
        if not libc:
            libc = next((lc for lc, rx in LIBC if rx.search(text)), "")
    if libc and not fam:
        fam = "linux"
    return fam, libc


def platform_verdict(req: dict, d: dict, port=None) -> str:
    """'no' the device runs a system the flaw can't exist on, 'yes' it runs one it needs (and nothing is left to
    configuration), '' LanPulse can't tell."""
    fam, libc = device_system(d, port)
    want = req.get("os")
    if want and fam:
        ok = fam in want or ("unix" in want and fam not in ("windows", "ios", "android", "network"))
        if not ok:
            return "no"
    if req.get("libc"):
        if fam and fam != "linux":
            return "no"
        if libc and libc != req["libc"]:
            return "no"
        if libc != req["libc"]:
            return ""
    if want and not fam:
        return ""
    return "" if req.get("config") else "yes"


def apply_platform_rules(results: dict, devices: dict, info: dict | None = None) -> int:
    """Drops findings for flaws that can't exist on the device's kind of system and marks the ones LanPulse can't
    settle. info maps CVE -> {"desc", "on"} from NVD, for findings from sources that don't carry them (Vulners,
    OpenVAS). Findings an active check confirmed, and Windows findings from the OS itself, stay as they are.
    Returns how many were dropped."""
    dropped = 0
    info = info or {}
    for dev_id, items in results.items():
        d = devices.get(dev_id) or {}
        keep = []
        for f in items:
            req = None
            if f.get("confidence") != "confirmed" and not f.get("os"):
                cve = f.get("cve", "")
                extra = info.get(cve) or {}
                req = requirement(cve, f.get("nvd_desc") or extra.get("desc") or f.get("desc", ""), f.get("on") or extra.get("on"))
            if req:
                verdict = platform_verdict(req, d, f.get("port"))
                if verdict == "no":
                    dropped += 1
                    continue
                if verdict == "":
                    f["condition"], f["condition_chip"] = req["label"], req["chip"]
            keep.append(f)
        items[:] = keep
    return dropped


PRE = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "pre": -2, "rc": -2, "dev": -5}


# --------------------------------------------------------------------------- versions
@functools.lru_cache(maxsize=20000)
def vparts(v: str) -> tuple:
    """'7.9p1' -> [7, 9, 'p', 1]; pre-release words sort before the release ('1.0rc1' < '1.0')."""
    out = []
    toks = re.findall(r"\d+|[a-z]+", (v or "").lower())
    for i, tok in enumerate(toks):
        if tok.isdigit():
            out.append(int(tok))
        elif tok in ("a", "b") and not (i + 1 < len(toks) and toks[i + 1].isdigit()):
            out.append(tok)                 # a patch letter ('1.0.2a', OpenSSL style) is newer than '1.0.2'; only '2.0b1' is a beta
        elif tok in PRE:
            out.append(PRE[tok])
        else:
            out.append(tok)
    return tuple(out)


def vcmp(a: str, b: str) -> int:
    x, y = vparts(a), vparts(b)
    for i in range(max(len(x), len(y))):
        p = x[i] if i < len(x) else None
        q = y[i] if i < len(y) else None
        if p is None and isinstance(q, int):
            p = 0                           # '1.0' equals '1.0.0', and is newer than '1.0.0-rc1'
        elif q is None and isinstance(p, int):
            q = 0
        if p == q:
            continue
        if p is None:                       # '7.9' vs '7.9p1': the one without the letter suffix is older
            return -1
        if q is None:
            return 1
        if isinstance(p, int) and isinstance(q, int):
            return 1 if p > q else -1
        if isinstance(p, str) and isinstance(q, str):
            return 1 if p > q else -1
        return 1 if isinstance(p, int) else -1     # a number beats letters ('1.0.1' > '1.0.a')
    return 0


def clean_version(v: str) -> str:
    """'7.9p1 Debian 10+deb10u2' -> '7.9p1'; '3.0.20-Debian' -> '3.0.20'; keeps '1.0-rc1'."""
    m = re.match(r"\s*v?(\d[\w.\-+~]*)", v or "") or re.match(r"\s*[A-Za-z][A-Za-z-]*[_/ ]v?(\d[\w.\-+~]*)", v or "")
    if not m:
        return ""
    packaged = "~" in m.group(1) or "+" in m.group(1)
    out = m.group(1).split("+")[0].split("~")[0]
    if packaged:
        out = re.sub(r"-\d+$", "", out)               # '9.18.12-1~deb12u1': the '-1' is the distribution's package revision
    out = re.sub(r"[-_](?!(?:rc|beta|alpha|pre|p)\d*\b)[a-z][\w.-]*$", "", out, flags=re.I)
    out = re.sub(r"-\d+(?:ubuntu|debian|deb|build|el|fc|bpo)[\w.~+-]*$", "", out, flags=re.I)   # distro package revision
    return out.rstrip(".-")


def parse_cpe22(cpe: str):
    """cpe:/a:openbsd:openssh:7.9p1 -> ('openbsd', 'openssh', '7.9p1')."""
    p = cpe.split(":")
    if len(p) < 4 or p[1] != "/a":
        return None
    return p[2].lower(), p[3].lower(), (p[4] if len(p) > 4 else "")


def version_matches(ver: str, m: dict) -> bool:
    """Does this exact version fall inside one NVD cpeMatch entry?"""
    crit = m["c"].split(":")
    cv = crit[5] if len(crit) > 5 else "*"
    cu = crit[6] if len(crit) > 6 else "*"
    if cv not in ("*", "-", ""):
        target = cv + (cu if cu not in ("*", "-", "") else "")
        return vcmp(ver, target) == 0 or (cu in ("*", "-", "") and vcmp(ver, cv) == 0)
    if not any(m.get(k) for k in ("si", "se", "ei", "ee")):
        return False                        # "all versions" entries are too vague to report
    if m.get("si") and vcmp(ver, m["si"]) < 0:
        return False
    if m.get("se") and vcmp(ver, m["se"]) <= 0:
        return False
    if m.get("ei") and vcmp(ver, m["ei"]) > 0:
        return False
    if m.get("ee") and vcmp(ver, m["ee"]) >= 0:
        return False
    return True


def score_of(metrics: dict) -> tuple[float | None, str]:
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for m in metrics.get(k) or []:
            d = m.get("cvssData") or {}
            s = d.get("baseScore")
            if s is not None:
                return float(s), (d.get("baseSeverity") or m.get("baseSeverity") or "").upper()
    return None, ""


def severity(score) -> str:
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def running_on(configurations: list, want: str = "cpe:2.3:") -> list:
    """The OS families NVD says the software is only vulnerable on: configurations that pair a vulnerable product
    (criteria starting with want) with a non-vulnerable operating system ("running on/with"). Empty when any such
    configuration has no OS, or one LanPulse can't place."""
    on = set()
    for conf in configurations:
        mine, plat = False, set()
        for node in conf.get("nodes") or []:
            if node.get("negate"):
                continue
            for cm in node.get("cpeMatch") or []:
                crit = str(cm.get("criteria", "")).lower()
                if cm.get("vulnerable") and crit.startswith(want) and not crit.startswith("cpe:2.3:o:"):
                    mine = True
                elif not cm.get("vulnerable") and conf.get("operator") == "AND" and crit.startswith("cpe:2.3:o:"):
                    vp = ":".join(crit.split(":")[3:5])
                    plat |= {fam for rx, fam in NVD_PLATFORM if rx.search(vp)} or {"?"}
        if mine:
            if not plat or "?" in plat:
                return []
            on |= plat
    return sorted(on)


def compact_nvd(vendor: str, product: str, items: list, part: str = "a") -> list:
    """Keep only what's needed from NVD's (large) CVE records."""
    out = []
    want = f"cpe:2.3:{part}:{vendor}:{product}:"
    for it in items:
        c = it.get("cve") or {}
        if c.get("vulnStatus") in ("Rejected",):
            continue
        matches = []
        for conf in c.get("configurations") or []:
            for node in conf.get("nodes") or []:
                if node.get("negate"):
                    continue
                for cm in node.get("cpeMatch") or []:
                    if cm.get("vulnerable") and str(cm.get("criteria", "")).lower().startswith(want):
                        matches.append({k2: cm.get(k1) for k1, k2 in (
                            ("criteria", "c"), ("versionStartIncluding", "si"), ("versionStartExcluding", "se"),
                            ("versionEndIncluding", "ei"), ("versionEndExcluding", "ee")) if cm.get(k1)})
        if not matches:
            continue
        on = running_on(c.get("configurations") or [], want)
        score, sev = score_of(c.get("metrics") or {})
        desc = next((d.get("value", "") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        rec = {"id": c.get("id"), "score": score, "desc": " ".join(desc.split())[:400],
               "pub": (c.get("published") or "")[:10], "m": matches}
        if on:
            rec["on"] = on
        out.append(rec)
    return out


# --------------------------------------------------------------------------- scanner

def _msf_pairs(sig: dict) -> list:
    """A signature's Metasploit module in the same [module, title, rank] shape the exploit index uses."""
    return [[m, sig.get("title", "")[:160], 0] for m in (sig.get("msf") or []) if isinstance(m, str)]

class VulnScanner:
    def __init__(self, nm):
        self.nm = nm
        self.data_dir = Path(nm.data_dir)
        self.db = sqlite3.connect(str(self.data_dir / ("demo-vulns.db" if nm.args.demo else "vulns.db")),
                                  check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS cache (product TEXT PRIMARY KEY, fetched REAL, data TEXT)")
        self.db.commit()
        self.lock = threading.Lock()
        self.kev: dict[str, dict] = {}
        self.kev_loaded = 0.0
        self.parsed: dict[str, tuple] = {}          # product -> (fetched, parsed CVE list)
        self.match_memo: dict[tuple, set] = {}      # (vendor, product, version, fetched) -> matching CVE ids
        self.exploits: dict[str, dict] = {}         # CVE -> {"m": Metasploit modules, "e": Exploit-DB entries}
        self.exploits_loaded = 0.0
        self.msf_known: dict[str, list] = {}        # Metasploit module name -> [last changed YYYY-MM-DD, source path]
        self.msf_known_loaded = 0.0
        self.exploit_error = ""
        self.results: dict[str, list] = {}          # device id -> findings
        self.status = {"state": "idle", "error": "", "last_run": 0, "pending": 0, "products": 0, "no_cpe": 0}
        self.alerted: set[str] = set()
        self.wake = asyncio.Event()
        self.last_nvd = 0.0
        self.nemesiis = nemesiis.NemesiisCheck()     # passive header check of Windows/IIS web ports (CVE-2026-142748)

    @property
    def cfg(self) -> dict:
        return self.nm.settings.get("vulns", {})

    # ---- data sources
    def refresh_kev(self, force: bool = False):
        p = self.data_dir / "kev.json"
        try:
            if force or not p.exists() or time.time() - p.stat().st_mtime > 86400:
                data, err = None, None
                for url in (KEV, KEV_MIRROR):
                    try:
                        req = urllib.request.Request(url, headers={"User-Agent": "LanPulse"})
                        with urllib.request.urlopen(req, timeout=30) as r:
                            data = r.read(20_000_000)
                        if len(json.loads(data).get("vulnerabilities") or []) > 500:
                            break
                        data = None
                    except (OSError, ValueError, AttributeError, urllib.error.URLError) as e:
                        data, err = None, e
                if data is None:
                    raise err or ValueError("incomplete list")
                tmp = p.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(p)
        except (OSError, ValueError, urllib.error.URLError) as e:
            log.info("Couldn't refresh the CISA KEV list: %s", e)
        try:
            if p.exists() and p.stat().st_mtime != self.kev_loaded:
                raw = json.loads(p.read_text())
                self.kev = {v["cveID"]: {"name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                                         "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                                         "action": v.get("requiredAction", "")}
                            for v in raw.get("vulnerabilities", []) if v.get("cveID")}
                self.kev_loaded = p.stat().st_mtime
        except (OSError, ValueError):
            pass

    def refresh_exploits(self, force: bool = False):
        """Which CVEs have a public exploit: Metasploit modules (rapid7/metasploit-framework module metadata, BSD-3)
        and Exploit-DB entries (files_exploits.csv). Downloaded weekly and boiled down to a small CVE index."""
        p = self.data_dir / "exploits.json"
        known_p = self.data_dir / "msf_modules.json"
        try:
            # msf_modules.json came later than exploits.json: an install that has only the old file refreshes now
            if force or not p.exists() or not known_p.exists() or time.time() - p.stat().st_mtime > 7 * 86400:
                index: dict[str, dict] = {}
                known: dict[str, list] = {}
                errors = []
                try:
                    with urllib.request.urlopen(urllib.request.Request(MSF_META, headers={"User-Agent": "LanPulse"}), timeout=120) as r:
                        meta = json.loads(r.read(80_000_000))
                    for mod in meta.values():
                        if mod.get("type") not in ("exploit", "auxiliary", "post"):
                            continue
                        name = str(mod.get("fullname", ""))[:120]
                        if name:
                            known[name] = [str(mod.get("mod_time") or "")[:10], str(mod.get("path") or "")[:200]]
                        if mod.get("type") == "post":
                            continue
                        refs = [x for x in mod.get("references") or [] if isinstance(x, str) and x.startswith("CVE-")]
                        for ref in refs:
                            index.setdefault(ref, {}).setdefault("m", []).append(
                                [str(mod.get("fullname", ""))[:120], str(mod.get("name", ""))[:160], int(mod.get("rank") or 0)])
                    del meta
                except (OSError, ValueError, MemoryError, urllib.error.URLError) as e:
                    errors.append(f"Metasploit list: {getattr(e, 'reason', e)}")
                try:
                    import csv
                    import io
                    with urllib.request.urlopen(urllib.request.Request(EDB_CSV, headers={"User-Agent": "LanPulse"}), timeout=120) as r:
                        text = r.read(60_000_000).decode("utf-8", "replace")
                    for row in csv.DictReader(io.StringIO(text)):
                        for code in (row.get("codes") or "").split(";"):
                            code = code.strip()
                            if code.startswith("CVE-"):
                                index.setdefault(code, {}).setdefault("e", []).append(
                                    [str(row.get("id", "")), (row.get("description") or "")[:160], row.get("verified") == "1"])
                except (OSError, ValueError, urllib.error.URLError) as e:
                    errors.append(f"Exploit-DB list: {getattr(e, 'reason', e)}")
                if len(known) > 1000:
                    tmp = known_p.with_suffix(".tmp")
                    tmp.write_text(json.dumps(known, separators=(",", ":")))
                    tmp.replace(known_p)
                if len(index) > 1000:
                    for v in index.values():
                        if "m" in v:
                            v["m"].sort(key=lambda m: -m[2])
                    tmp = p.with_suffix(".tmp")
                    tmp.write_text(json.dumps(index, separators=(",", ":")))
                    tmp.replace(p)
                self.exploit_error = "; ".join(errors)[:300]
        except OSError as e:
            self.exploit_error = str(e)[:200]
        try:
            if p.exists() and p.stat().st_mtime != self.exploits_loaded:
                self.exploits = json.loads(p.read_text())
                self.exploits_loaded = p.stat().st_mtime
        except (OSError, ValueError):
            pass
        try:
            if known_p.exists() and known_p.stat().st_mtime != self.msf_known_loaded:
                self.msf_known = json.loads(known_p.read_text())
                self.msf_known_loaded = known_p.stat().st_mtime
        except (OSError, ValueError):
            pass

    def check_msf(self, mods) -> list:
        """Only Metasploit modules that exist in Metasploit's current source. LanPulse's own short list of well-known
        modules (signatures.py) is checked too, so a module Rapid7 renamed or removed is never offered. Each kept
        module gets [module, title, rank, last changed, source path], so the UI can link to the module and say how
        new it is (a module added last month isn't in an msfconsole that hasn't been updated since)."""
        known = self.msf_known
        out = []
        for m in mods or []:
            if not isinstance(m, (list, tuple)) or not m or not isinstance(m[0], str):
                continue
            if len(known) > 1000:
                info = known.get(m[0])
                if not info:
                    continue
                out.append([m[0], m[1] if len(m) > 1 else "", m[2] if len(m) > 2 else 0, info[0], info[1]])
            else:
                out.append(list(m[:3]))
        return out

    def cached(self, key: str):
        """(fetched time, CVE list) for one product. Parsed lists are kept in memory; the database is only
        read again when NVD data for that product was refreshed."""
        hit = self.parsed.get(key)
        with self.lock:
            row = self.db.execute("SELECT fetched FROM cache WHERE product = ?", (key,)).fetchone()
            if not row:
                return 0, None
            if hit and hit[0] == row[0]:
                return hit
            data = self.db.execute("SELECT data FROM cache WHERE product = ?", (key,)).fetchone()[0]
        val = (row[0], json.loads(data))
        self.parsed[key] = val
        return val

    def fetch_nvd(self, vendor: str, product: str) -> list:
        """Every CVE NVD lists for vendor:product (paged). Respects NVD's rate limit."""
        key = self.cfg.get("nvd_key", "")
        part = "o" if (vendor, product) in OS_PRODUCTS else "a"      # operating system or application
        gap = 0.8 if key else 6.5
        items, start = [], 0
        while True:
            wait = self.last_nvd + gap - time.time()
            if wait > 0:
                time.sleep(wait)
            headers = {"User-Agent": "LanPulse", "Accept": "application/json"}
            if key:
                headers["apiKey"] = key
            data = None
            base = f"cpe:2.3:{part}:{vendor}:{product}"
            # NVD answers 404 when a match string names no CPE it knows. Some products only exist with a version part
            # (for example windows_server_2008), so try the other spellings before giving up.
            for i, vms in enumerate((base, base + ":*", base + ":-")):
                q = urllib.parse.urlencode({"virtualMatchString": vms, "resultsPerPage": 2000, "startIndex": start})
                self.last_nvd = time.time()
                try:
                    with urllib.request.urlopen(urllib.request.Request(f"{NVD}?{q}", headers=headers), timeout=60) as r:
                        data = json.loads(r.read(120_000_000))
                    break
                except urllib.error.HTTPError as e:
                    if e.code != 404:
                        raise
                    log.warning("NVD 404 for %s (%s): %s", vms, product, e.headers.get("message", ""))
                    time.sleep(gap)
            if data is None:
                break                       # NVD has no CPE under this name: nothing to list, not an error
            items += data.get("vulnerabilities") or []
            start += data.get("resultsPerPage") or 0
            if start >= (data.get("totalResults") or 0) or not data.get("resultsPerPage"):
                break
        return compact_nvd(vendor, product, items, part)

    # ---- inventory
    def inventory(self) -> list[dict]:
        """Every scanned service whose software and version LanPulse can name, with the NVD product names to check.
        Uses nmap's product ID (CPE) when there is one, translated to NVD's vendor names, and otherwise recognises
        common server software by the name nmap reports."""
        out, no_cpe = [], 0
        for d in list(self.nm.devices.values()):          # a copy: this runs in a worker thread
            for p in list(d.get("ports", [])):
                sw, raw_ver = p.get("sw") or "", p.get("ver") or ""
                if not sw and p.get("product"):            # scans from older versions only kept "Name 1.2.3"
                    m = re.match(r"^(.*?)\s+v?(\d[\w.\-+~]*.*)$", p["product"])
                    sw, raw_ver = (m.group(1), m.group(2)) if m else (p["product"], "")
                products, cver = [], ""
                for c in p.get("cpe") or []:
                    parsed = parse_cpe22(c)
                    if parsed:
                        vendor, product, cver = parsed
                        products += CPE_ALIASES.get((vendor, product), [(vendor, product)])
                        break
                for rx, prods in NAME_MAP:
                    if rx.search(sw):
                        products += [x for x in prods if x not in products]
                        break
                exact = not WILDCARD_VER.search(raw_ver) and not UNRELIABLE_VERSION.search(sw)
                ver = (clean_version(raw_ver) or clean_version(cver)) if exact else ""
                if not products:
                    if p.get("product"):
                        no_cpe += 1
                    continue
                # Software recognised but no exact version: only exploit-backed flaws are listed, marked "version unknown"
                out.append({"dev": d["id"], "port": p["port"], "products": products, "ver": ver, "unknown": not ver,
                            "label": p.get("product") or sw,
                            "distro": bool(DISTRO.search(f"{raw_ver} {p.get('product', '')}"))})
            win = windows_version(d)
            if win:
                # Shown against the port Windows exposes these flaws through (file sharing first)
                open_ports = [p["port"] for p in d.get("ports", [])]
                port = next((x for x in (445, 139, 135, 3389) if x in open_ports), open_ports[0] if open_ports else 0)
                out.append({"dev": d["id"], "port": port, "products": [("microsoft", x) for x in win[1]], "ver": "",
                            "unknown": True, "os": True, "label": f"{win[0]} (operating system)", "distro": False})
        self.status["no_cpe"] = no_cpe
        return out

    # ---- matching
    def evaluate(self, alert: bool = True):
        inv = self.inventory()
        results: dict[str, list] = {}
        nvd_info: dict[str, dict] = {}       # CVE -> {"desc", "on"} for findings from other sources
        exact_products = {(it["dev"], vp) for it in inv if not it["unknown"] for vp in it["products"]}
        for it in inv:
            seen_cve = set()
            for vendor, product in it["products"]:
                if it["unknown"] and (it["dev"], (vendor, product)) in exact_products:
                    continue                # another port on this device already gave the exact version
                fetched, cves = self.cached(f"{vendor}:{product}")
                # many devices run the same software version: match each (product, version) once
                mkey = (vendor, product, it["ver"], fetched)
                hits = self.match_memo.get(mkey)
                if hits is None:
                    hits = {c["id"] for c in cves or [] if it["unknown"] or any(version_matches(it["ver"], m) for m in c["m"])}
                    self.match_memo[mkey] = hits
                for cve in cves or []:
                    nvd_info.setdefault(cve["id"], {"desc": cve.get("desc", ""), "on": cve.get("on")})
                    if cve["id"] in seen_cve or cve["id"] not in hits:
                        continue
                    if it["unknown"] and not ((self.exploits.get(cve["id"]) or {}).get("m") or cve["id"] in self.kev):
                        continue
                    seen_cve.add(cve["id"])
                    k = self.kev.get(cve["id"])
                    x = self.exploits.get(cve["id"]) or {}
                    results.setdefault(it["dev"], []).append({
                        "cve": cve["id"], "score": cve["score"], "sev": severity(cve["score"]), "desc": cve["desc"],
                        "pub": cve["pub"], "port": it["port"], "software": it["label"], "product": product,
                        "ver": it["ver"], "kev": bool(k), "kev_name": (k or {}).get("name", ""),
                        "ransomware": bool(k and k["ransomware"]), "distro": it["distro"],
                        "msf": (x.get("m") or signatures.msf_for_cve(cve["id"]))[:5], "edb": x.get("e", [])[:5], "unverified": it["unknown"],
                        "os": it.get("os", False),
                        "confidence": "os-guess" if it.get("os") else "version", "sources": ["NVD · service/version"],
                        **({"on": cve["on"]} if cve.get("on") else {})})
        # vulners.com lookups (thorough scans): CVEs for the detected service version. Version-based, so they rank
        # as "version" findings; only added when the NVD match above did not already list the CVE on that device.
        for d in list(self.nm.devices.values()):
            have = {f["cve"] for f in results.get(d["id"], [])}
            ports = {p["port"]: p for p in d.get("ports", [])}
            for vf in d.get("vulners", []):
                cve = vf.get("cve", "")
                if not cve:
                    continue
                if cve in have:
                    for existing in results.get(d["id"], []):
                        if existing["cve"] == cve and existing.get("port") == (vf.get("port") or 0):
                            existing.setdefault("sources", []).append("Vulners")
                            existing["sources"] = sorted(set(existing["sources"]))
                    continue
                have.add(cve)
                k = self.kev.get(cve)
                x = self.exploits.get(cve) or {}
                p = ports.get(vf.get("port"), {})
                results.setdefault(d["id"], []).append({
                    "cve": cve, "score": vf.get("cvss") or None, "sev": severity(vf.get("cvss") or None),
                    "desc": "Listed by vulners.com for this service's detected version (not independently verified).",
                    "pub": "", "port": vf.get("port") or 0, "software": (p.get("product") or p.get("service") or "service"),
                    "product": "vulners", "ver": "", "kev": bool(k), "kev_name": (k or {}).get("name", ""),
                    "ransomware": bool(k and k.get("ransomware")), "distro": False,
                    "msf": (x.get("m") or signatures.msf_for_cve(cve))[:5], "edb": x.get("e", [])[:5], "unverified": False,
                    "os": False, "confidence": "version", "sources": ["Vulners"]})
        # OpenVAS results: real vulnerability tests. QoD >= 80 means the test exercised the flaw or fingerprinted the
        # exact version, so those rank as Confirmed; weaker detections stay "version".
        for d in list(self.nm.devices.values()):
            for ov in self.nm.openvas.items_for(d):
                conf = "confirmed" if ov.get("qod", 0) >= 80 else "suspected"
                for cve in [str(c).strip().upper() for c in (ov.get("cve") or [])] or [""]:
                    cid = cve or ("OPENVAS-" + (ov.get("oid", "").split(".")[-1] or "result"))
                    k = self.kev.get(cve) if cve else None
                    x = (self.exploits.get(cve) or {}) if cve else {}
                    msf = (x.get("m") or signatures.msf_for_cve(cve))[:5]
                    if not msf and conf == "confirmed":
                        msf = signatures.msf_for_finding(ov.get("name", ""), ov.get("desc", ""))
                    results.setdefault(d["id"], []).append({
                        "cve": cid, "score": ov.get("severity"), "sev": severity(ov.get("severity")),
                        "desc": ov.get("desc") or ov.get("name", ""), "pub": "", "port": ov.get("port") or 0,
                        "software": ov.get("name", "")[:80], "product": "openvas", "ver": "", "kev": bool(k),
                        "kev_name": (k or {}).get("name", ""), "ransomware": bool(k and k.get("ransomware")),
                        "distro": False, "msf": msf, "edb": x.get("e", [])[:5], "unverified": False,
                        "os": False, "confidence": conf, "qod": ov.get("qod", 0), "probe": "openvas", "sources": ["OpenVAS"]})
        # Curated signatures for classic exploitable services nmap can't give a product ID for (see signatures.py)
        for d in list(self.nm.devices.values()):
            have = {(f["cve"], f["port"]) for f in results.get(d["id"], [])}
            for port, sig in signatures.match_device(d):
                if (sig["cve"], port) in have:
                    # Another source (OpenVAS, vulners) already reported it: keep that entry but borrow the
                    # signature's Metasploit module if the exploit index had none for this CVE.
                    for f in results.get(d["id"], []):
                        if f["cve"] == sig["cve"] and f["port"] == port:
                            f.setdefault("sources", []).append("LanPulse signatures")
                            f["sources"] = sorted(set(f["sources"]))
                            if not f.get("msf") and sig["msf"]:
                                f["msf"] = _msf_pairs(sig)
                    continue
                have.add((sig["cve"], port))
                real = sig["cve"] if sig["cve"].startswith("CVE-") else ""
                k = self.kev.get(real) if real else None
                x = (self.exploits.get(real) or {}) if real else {}
                results.setdefault(d["id"], []).append({
                    "cve": sig["cve"], "score": sig["score"], "sev": severity(sig["score"]), "desc": sig["desc"],
                    "pub": "", "port": port, "software": sig["title"], "product": "signature", "ver": "",
                    "kev": bool(k), "kev_name": (k or {}).get("name", ""), "ransomware": bool(k and k.get("ransomware")),
                    "distro": False, "msf": (x.get("m") or _msf_pairs(sig))[:5], "edb": x.get("e", [])[:5],
                    "unverified": False, "os": False, "confidence": "version", "sources": ["LanPulse signatures"]})
        # NemesIIS (CVE-2026-142748): IIS + classic ASP.NET seen in a web port's response headers (see nemesiis.py).
        # Patch level can't be seen from the network, so these are "patch level unknown", never "confirmed".
        for d in list(self.nm.devices.values()):
            for nf in self.nemesiis.findings(d):
                k = self.kev.get(nf["cve"])
                x = self.exploits.get(nf["cve"]) or {}
                results.setdefault(d["id"], []).append({
                    "cve": nf["cve"], "score": nf["score"], "sev": severity(nf["score"]), "desc": nf["desc"],
                    "pub": "2026-12-08", "port": nf["port"], "software": nf["software"], "product": "nemesiis", "ver": "",
                    "kev": bool(k), "kev_name": "", "ransomware": bool(k and k.get("ransomware")), "distro": False,
                    "msf": (x.get("m") or signatures.msf_for_cve(nf["cve"]))[:5], "edb": x.get("e", [])[:5],
                    "unverified": False, "os": False, "patch_unknown": True, "confidence": nf["confidence"],
                    "conf_tip": nf["conf_tip"], "evidence": nf["evidence"], "sources": ["LanPulse NemesIIS check"]})
        # Confirmed findings: NSE checks that actively TESTED a flaw and reported VULNERABLE (thorough scans).
        # These don't depend on a version string, so they catch patch-level holes banner-matching misses.
        for d in list(self.nm.devices.values()):
            open_ports = [p["port"] for p in d.get("ports", [])]
            # host-level scripts carry no port: show them against the port Windows exposes them through
            host_port = next((x for x in (445, 139, 135, 3389) if x in open_ports), open_ports[0] if open_ports else 0)
            for pr in d.get("probes", []):
                cve = (pr.get("cve") or "").upper()
                k = self.kev.get(cve) if cve else None
                x = (self.exploits.get(cve) or {}) if cve else {}
                results.setdefault(d["id"], []).append({
                    "cve": cve or pr.get("id", "probe").upper(), "score": None, "sev": "unknown",
                    "desc": pr.get("title") or f"Confirmed vulnerable by {pr.get('id', 'an active check')}", "pub": "",
                    "port": pr.get("port") or host_port, "software": pr.get("title") or pr.get("id", ""),
                    "product": pr.get("id", ""), "ver": "", "kev": bool(k), "kev_name": (k or {}).get("name", ""),
                    "ransomware": bool(k and k.get("ransomware")), "distro": False,
                    "msf": (x.get("m") or signatures.msf_for_cve(cve))[:5], "edb": x.get("e", [])[:5], "unverified": False,
                    "os": False, "confidence": "confirmed", "probe": pr.get("id", ""), "sources": ["Nmap NSE"]})
        # Flaws that need a kind of system the device doesn't run (musl libc, for one) are dropped here
        self.status["platform_dropped"] = apply_platform_rules(results, self.nm.devices, nvd_info)
        for dev_id, items in results.items():
            by_finding = {}
            for f in sorted(items, key=rank_key):
                key = (f["cve"], f["port"])
                if key not in by_finding:
                    f["sources"] = sorted(set(f.get("sources") or (
                        ["OpenVAS"] if f.get("probe") == "openvas" or f.get("product") == "openvas" else
                        ["Nmap NSE"] if f.get("probe") else
                        ["Vulners"] if f.get("product") == "vulners" else
                        ["LanPulse signatures"] if f.get("product") == "signature" else
                        ["NVD · service/version"])))
                    by_finding[key] = f
                else:
                    kept = by_finding[key]
                    kept["sources"] = sorted(set(kept.get("sources", [])) | set(f.get("sources", [])))
                    if not kept.get("msf") and f.get("msf"):
                        kept["msf"] = f["msf"]
                    if not kept.get("edb") and f.get("edb"):
                        kept["edb"] = f["edb"]
            for f in by_finding.values():
                f["msf"] = self.check_msf(f.get("msf"))
            results[dev_id] = list(by_finding.values())
        self.results = results
        if alert:
            self._alert_new_kev()

    def _alert_new_kev(self):
        for dev_id, items in self.results.items():
            d = self.nm.devices.get(dev_id)
            if not d:
                continue
            new = [f for f in items if f["kev"] and f"{dev_id}|{f['cve']}" not in self.alerted]
            for f in new:
                self.alerted.add(f"{dev_id}|{f['cve']}")
            if new and self.status["last_run"]:          # stay quiet on the very first run after starting
                top = new[0]
                try:
                    self.nm.notify("vulns", d, f"Actively exploited flaw on {self.nm.label(d)}",
                                   f"{top['software']} on port {top['port']} has {top['cve']} ({top['kev_name'] or 'known exploited'})"
                                   + (f" and {len(new) - 1} more" if len(new) > 1 else "") + ". Attackers are using it now.", 4)
                except RuntimeError:
                    pass

    # ---- loop
    async def run(self):
        await asyncio.sleep(20)
        while True:
            try:
                if self.cfg.get("enabled", True):
                    await self.run_once()
            except Exception as e:
                log.exception("Vulnerability check failed")
                self.status.update(state="error", error=str(e)[:200])
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=1800)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()

    async def run_once(self):
        if self.nm.args.demo:
            self._demo()
            return
        await asyncio.to_thread(self.refresh_kev)
        inv = self.inventory()
        await asyncio.to_thread(self.refresh_exploits)
        try:
            await asyncio.to_thread(self.nemesiis.refresh, list(self.nm.devices.values()))
        except Exception:
            log.exception("NemesIIS header check failed")
        products = sorted({vp for i in inv for vp in i["products"]})
        stale = [p for p in products if time.time() - self.cached(f"{p[0]}:{p[1]}")[0] > CACHE_DAYS * 86400]
        self.status.update(products=len(products), pending=len(stale), state="checking" if stale else "idle", error="")
        for vendor, product in stale:
            try:
                cves = await asyncio.to_thread(self.fetch_nvd, vendor, product)
                with self.lock:
                    self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)",
                                    (f"{vendor}:{product}", time.time(), json.dumps(cves, separators=(",", ":"))))
                    self.db.commit()
            except urllib.error.HTTPError as e:
                self.status["error"] = ("NVD is rate-limiting LanPulse. It will keep trying; a free NVD API key "
                                        "(Settings > Vulnerabilities) makes checks faster.") if e.code in (403, 429) \
                    else f"NVD returned HTTP {e.code} for {product}."
                await asyncio.sleep(30)
            except (OSError, ValueError) as e:
                self.status["error"] = f"Couldn't reach NVD: {e}"[:200]
                break
            self.status["pending"] -= 1
            await self.evaluate_async()
        await self.evaluate_async()
        self.status.update(state="idle", last_run=time.time())
        # Timeline: only compare after a complete check (every product's NVD list cached, exploit lists loaded),
        # so a failed download never looks like "vulnerabilities fixed".
        complete = all(time.time() - self.cached(f"{p[0]}:{p[1]}")[0] <= CACHE_DAYS * 86400 for p in products)
        if complete and not self.status.get("error") and self.exploits:
            try:
                await asyncio.to_thread(self.record_changes)
            except Exception:
                log.exception("Couldn't record vulnerability changes")

    def record_changes(self):
        current = {dev: {f["cve"]: f for f in items} for dev, items in self.results.items()}
        changes = self.nm.timeline.vuln_changes(current, set(self.nm.devices))
        for dev_id, (new, gone) in changes.items():
            d = self.nm.devices.get(dev_id)
            if not d:
                continue
            if new:
                new.sort(key=rank_key)
                sw = sorted({f["software"] for f in new})
                kev = sum(f["kev"] for f in new)
                msf = sum(1 for f in new if f.get("msf"))
                ids = ", ".join(f["cve"] for f in new[:5]) + (f" and {len(new) - 5} more" if len(new) > 5 else "")
                notes = [x for x in (f"{kev} actively exploited" if kev else "",
                                     f"{msf} with a Metasploit module" if msf else "") if x]
                self.nm.event("vuln", d, f"{len(new)} vulnerabilit{'y' if len(new) == 1 else 'ies'} found in "
                              f"{', '.join(sw[:3])}: {ids}" + (f" ({', '.join(notes)})" if notes else ""),
                              "bad" if kev or msf else "warn", feed=False)
            if gone:
                ids = ", ".join(gone[:5]) + (f" and {len(gone) - 5} more" if len(gone) > 5 else "")
                self.nm.event("vuln_gone", d, f"{len(gone)} vulnerabilit{'y' if len(gone) == 1 else 'ies'} no longer "
                              f"found: {ids} (software updated or removed, or the port closed)", "good", feed=False)

    async def evaluate_async(self):
        await asyncio.to_thread(self.evaluate, False)       # heavy matching off the main loop
        self._alert_new_kev()

    # ---- views
    def summary(self) -> dict:
        devs = self.nm.devices
        rows = []
        for dev_id, items in self.results.items():
            d = devs.get(dev_id)
            if not d:
                continue
            rows.append({"id": dev_id, "ip": d["ip"], "name": self.nm.label(d), "type": d.get("type", "unknown"),
                         "count": len(items), "kev": sum(f["kev"] for f in items),
                         "exploits": sum(1 for f in items if f.get("msf") or f.get("edb")),
                         "msf_modules": len({m[0] for f in items for m in f.get("msf", []) if m and m[0]}),
                         "confirmed": sum(1 for f in items if f.get("confidence") == "confirmed"),
                         "critical": sum(f["sev"] == "critical" for f in items),
                         "high": sum(f["sev"] == "high" for f in items),
                         "max": max((f["score"] or 0) for f in items) if items else 0,
                         "software": sorted({f["software"] for f in items})[:4]})
        rows.sort(key=lambda r: (-r["confirmed"], -r["kev"], -r["exploits"], -r["max"], -r["count"]))
        # "fix first": one line per device + software, worst first
        groups: dict[tuple, dict] = {}
        for dev_id, items in self.results.items():
            d = devs.get(dev_id)
            if not d:
                continue
            for f in items:
                g = groups.setdefault((dev_id, f["software"], f["port"]), {
                    "id": dev_id, "name": self.nm.label(d), "ip": d["ip"], "software": f["software"], "port": f["port"],
                    "count": 0, "kev": 0, "max": 0, "top": f, "distro": f["distro"], "unverified": f.get("unverified", False),
                    "msf_modules": [],
                    "os": f.get("os", False), "patch_unknown": f.get("patch_unknown", False), "conf_tip": f.get("conf_tip", ""),
                    "confirmed": 0, "confidence": f.get("confidence", "version")})
                g["count"] += 1
                g["cves"] = g.get("cves", 0) + bool(re.match(r"CVE-\d{4}-\d+$", f["cve"] or ""))   # others are scanner-test ids
                g["kev"] += f["kev"]
                g["confirmed"] += f.get("confidence") == "confirmed"
                g["msf_modules"] = sorted(set(g.get("msf_modules", [])) | {m[0] for m in f.get("msf", []) if m and m[0]})
                g["msf"] = len(g["msf_modules"])
                g["edb"] = g.get("edb", 0) + bool(f.get("edb") and not f.get("msf"))
                g["max"] = max(g["max"], f["score"] or 0)
                if f.get("confidence") == "confirmed":       # a confirmed hit heads the group
                    g["top"], g["confidence"] = f, "confirmed"
        fix = sorted(groups.values(), key=lambda g: (-g["confirmed"], -g["kev"], -g.get("msf", 0), g["unverified"], -g.get("edb", 0), -g["max"], -g["count"]))[:1000]
        # LanPulse's own checks (risky services, end-of-life Windows) belong on this page too
        config = [{"id": d["id"], "name": self.nm.label(d), "ip": d["ip"], "level": f["level"], "text": f["text"],
                   "port": f.get("port")}
                  for d in list(devs.values()) for f in d.get("findings", []) if f["level"] in ("high", "medium") and not f.get("dismissed")]
        all_f = [f for items in self.results.values() for f in items]
        return {"type": "vuln_summary", "status": self.status, "enabled": self.cfg.get("enabled", True),
                "devices": rows, "fix": fix, "config": config[:500],
                "totals": {"cves": len({f["cve"] for f in all_f}), "kev": len({f["cve"] for f in all_f if f["kev"]}),
                           "exploits": len({f["cve"] for f in all_f if f.get("msf") or f.get("edb")}),
                           "msf": len({m[0] for f in all_f for m in f.get("msf", []) if m and m[0]}),
                           "msf_cves": len({f["cve"] for f in all_f if f.get("msf")}),
                           "confirmed": sum(1 for f in all_f if f.get("confidence") == "confirmed"),
                           "critical": len({f["cve"] for f in all_f if f["sev"] == "critical"}),
                           "devices": len(rows), "scanned": sum(1 for d in devs.values() if d.get("deep_scanned_at"))},
                "kev_list": len(self.kev), "has_key": bool(self.cfg.get("nvd_key")),
                "exploit_db": {"cves": len(self.exploits), "error": self.exploit_error}}

    def for_device(self, dev_id: str) -> list:
        return self.results.get(dev_id, [])

    # ---- demo
    def _demo(self):
        devs = list(self.nm.devices.values())
        demo = {"OpenSSH 7.9p1": [("CVE-2023-38408", 9.8, True, "PKCS#11 feature in ssh-agent allows remote code execution"),
                                  ("CVE-2021-41617", 7.0, False, "sshd privilege escalation with certain configurations")],
                "Hikvision RTSP": [("CVE-2021-36260", 9.8, True, "Command injection in the web server of some Hikvision products")],
                "nginx 1.24": [("CVE-2023-44487", 7.5, True, "HTTP/2 Rapid Reset denial of service")]}
        self.results = {}
        for d in devs:
            for p in d.get("ports", []):
                for sw, cves in demo.items():
                    if sw.lower().split()[0] in (p.get("product") or "").lower():
                        for cid, score, kev, desc in cves:
                            self.results.setdefault(d["id"], []).append({
                                "cve": cid, "score": score, "sev": severity(score), "desc": desc, "pub": "2023-07-20",
                                "port": p["port"], "software": p.get("product") or sw, "product": sw.split()[0].lower(),
                                "ver": "", "kev": kev, "kev_name": desc if kev else "", "ransomware": False, "distro": False})
        self.kev = self.kev or {"x": {}}
        self.status.update(state="idle", last_run=time.time(), products=len(demo), pending=0)
