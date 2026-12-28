#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
LanPulse - real-time visual LAN mapper with a web dashboard.

Run as root (ARP sweeps and nmap OS detection need raw sockets):
    sudo /opt/lanpulse/venv/bin/python app.py --set-password   # first time
    sudo /opt/lanpulse/venv/bin/python app.py --host 0.0.0.0 --port 8080
Try it without scanning anything:
    python app.py --demo
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import csv
import getpass
import io
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware

import alerts
import httpscert
from auth import Auth
from history import History
from timeline import Timeline
import posture
from threats import ThreatMonitor
from localwatch import LocalWatch
from exploitwatch import ExploitWatch
from flows import FlowStore
from dns import DnsMonitor
from vulns import VulnScanner
from exploitfeed import ExploitFeed
import redteam
import reports
import analyst
from openvas import OpenVAS
from public_scans import PublicScans
from services import ServiceMonitor
from honeypot import Honeypot
from ghidralook import Ghidra
from honeyanalysis import HoneyAnalysis, MAX_SAMPLE, clean_base_url, cert_fingerprint, installer_script, install_command, sensor_options
from discovery import Discovery, classify_from_hints
from unifi import UniFi, UniFiError
from mirror import Mirror, MirrorError, bring_up as mirror_bring_up
from topology import Topology, demo_unifi
from hypervisors import ProxmoxProvider, VMwareProvider, HypervisorError
import snmpdisc
from backup_ui import BACKUP_DIR, backup_archive_path, delete_backup_archive, list_backup_archives, prune_backups
from runtime_telemetry import RuntimeTelemetry
import fingerprint
from smart import SmartDetect
from networks import discover_host_networks, routed_ip_sweep
from network_policy import reconcile_networks
from network_diagnostics import successful_scan, failed_scan, paused_scan

VERSION = "1.39.97"

from concurrent.futures import ThreadPoolExecutor as _Pool
ALERT_POOL = _Pool(max_workers=4, thread_name_prefix="lanpulse-alert")   # alerts can be raised from any thread, so they don't depend on the event loop
STARTED = time.time()   # when this process started (used to spot an update status that never finished)
BASE = Path(__file__).resolve().parent
log = logging.getLogger("lanpulse")

try:
    from scapy.all import ARP, Ether, srp, conf as scapy_conf  # type: ignore
    scapy_conf.verb = 0
    HAVE_SCAPY = True
except Exception:  # pragma: no cover
    HAVE_SCAPY = False

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
HAVE_NMAP = shutil.which("nmap") is not None


# --------------------------------------------------------------------------- helpers
def clean_text(v, limit: int = 80) -> str:
    """Names that devices announce about themselves (DHCP, mDNS, UPnP, NetBIOS) are untrusted. Drop control and
    invisible formatting characters (line breaks, right-to-left overrides, zero-width marks) and cap the length."""
    import unicodedata
    s = "".join(" " if unicodedata.category(ch) in ("Cc", "Zl", "Zp") else "" if unicodedata.category(ch) in ("Cf", "Cs", "Co")
                else ch for ch in str(v or ""))
    return " ".join(s.split())[:limit]


def csv_safe(v) -> str:
    """Stop spreadsheet formula injection: a cell starting with = + - @ would run as a formula in Excel."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain")


def host_name(value: str) -> str:
    h = (value or "").strip().lower()
    if h.startswith("["):                           # [ipv6]:port
        return h[1:h.find("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def host_allowed(host_header: str, extra=()) -> bool:
    """Without a login, only answer to IP addresses and local names. This blocks DNS rebinding, where a web page
    you visit points its own domain at LanPulse to read it. Real domains can be added with --allow-host."""
    h = host_name(host_header)
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    return h == "localhost" or "." not in h or h.endswith(LOCAL_SUFFIXES) or h in extra


def origin_allowed(origin: str | None, host_header: str, extra=()) -> bool:
    """Browsers send Origin on cross-site requests. Refuse changes that come from another web site (CSRF)."""
    if not origin:
        return True                                 # not from a web page (curl, scripts, honeypots)
    if origin == "null":
        return False
    o = urllib.parse.urlsplit(origin)
    return (o.netloc or "").lower() == (host_header or "").strip().lower() or (o.hostname or "") in extra


UPDATE_MAX_BYTES = 40 * 1024 * 1024
UPDATER_UNIT = "/etc/systemd/system/lanpulse-update.path"   # written by install.sh; its presence means the root updater is installed


def check_update_zip(path) -> dict:
    """Make sure an uploaded file is a LanPulse release before the root-only updater will install it."""
    import zipfile
    if not zipfile.is_zipfile(path):
        raise ValueError("That isn't a .zip file.")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        total = 0
        for info in z.infolist():
            n = info.filename
            if n.startswith(("/", "\\")) or "\\" in n or ".." in n.split("/") or ":" in n.split("/")[0]:
                raise ValueError("The zip contains unsafe file paths.")
            if not n.startswith("lanpulse/"):
                raise ValueError("This doesn't look like a LanPulse update (everything should be inside a lanpulse folder).")
            mode = (info.external_attr >> 16) & 0o170000
            if mode not in (0, 0o100000, 0o040000):         # only plain files and folders: no links or device files
                raise ValueError("The zip contains links or special files, which LanPulse updates never do.")
            total += info.file_size
        if total > 200 * 1024 * 1024:
            raise ValueError("The zip unpacks to more than 200 MB.")
        if "lanpulse/app.py" not in names or "lanpulse/install.sh" not in names:
            raise ValueError("This doesn't look like a LanPulse update (app.py or install.sh is missing).")
        m = re.search(r'^VERSION = "([^"]+)"', z.read("lanpulse/app.py").decode("utf-8", "replace"), re.M)
    if not m:
        raise ValueError("Couldn't find a version number in this update.")
    import hashlib
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            digest.update(chunk)
    return {"version": m.group(1), "files": len(names), "sha256": digest.hexdigest()}


def version_tuple(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v or "0"))


def sh(cmd: list[str], timeout: int = 10) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def default_gateway_from_proc(iface: str | None = None) -> str | None:
    """Backup gateway lookup that reads the kernel routing table directly (no `ip` command needed)."""
    try:
        with open("/proc/net/route") as f:
            next(f)
            for line in f:
                p = line.split()
                if len(p) >= 3 and p[1] == "00000000" and (not iface or p[0] == iface):
                    return str(ipaddress.IPv4Address(int(p[2], 16).to_bytes(4, "little")))
    except (OSError, ValueError, StopIteration):
        pass
    return None


def detect_network(iface: str | None, subnet: str | None) -> dict:
    gw = None
    m = re.search(r"default via (\S+) dev (\S+)", sh(["ip", "-4", "route", "show", "default"]))
    if m:
        gw = m.group(1)
        iface = iface or m.group(2)
    if not gw:
        gw = default_gateway_from_proc(iface)
    if not iface:
        raise SystemExit("Could not find a network interface. Choose one in Settings > System, or run once with --iface eth0 --import-args.")
    m2 = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", sh(["ip", "-4", "-o", "addr", "show", "dev", iface]))
    if not m2:
        raise SystemExit(f"Interface {iface} has no IPv4 address.")
    ipif = ipaddress.ip_interface(m2.group(1))
    net = ipaddress.ip_network(subnet, strict=False) if subnet else ipif.network
    if net.num_addresses > 4096 and not subnet:
        log.warning("Subnet %s is large; scanning only %s/24. Change it in Settings > System.", net, ipif.ip)
        net = ipaddress.ip_network(f"{ipif.ip}/24", strict=False)
    try:
        my_mac = Path(f"/sys/class/net/{iface}/address").read_text().strip().upper()
    except Exception:
        my_mac = ""
    return {"iface": iface, "my_ip": str(ipif.ip), "my_mac": my_mac, "gateway": gw, "subnet": str(net)}


# MAC vendor database: nmap ships one, so no extra download is needed.
VENDORS: dict[str, str] = {}


IEEE: dict[str, str] = {}


def load_ieee(data_dir: str) -> None:
    """IEEE registries (MA-L, MA-M, MA-S) are more complete and current than nmap's list."""
    import csv
    for name in ("oui.csv", "mam.csv", "oui36.csv"):
        p = Path(data_dir) / name
        if not p.exists():
            continue
        try:
            with p.open(newline="", encoding="utf-8", errors="replace") as f:
                for row in csv.reader(f):
                    if len(row) >= 3 and row[0] != "Registry":
                        IEEE[row[1].strip().upper()] = row[2].strip()
        except Exception as e:
            log.warning("Could not read %s: %s", p, e)
    if IEEE:
        log.info("Loaded %d IEEE vendor prefixes", len(IEEE))


def load_vendors() -> None:
    for path in ("/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes"):
        p = Path(path)
        if p.exists():
            for line in p.read_text(errors="ignore").splitlines():
                if line and not line.startswith("#"):
                    pre, _, name = line.partition(" ")
                    VENDORS[pre.upper()] = name.strip()
            log.info("Loaded %d MAC vendor prefixes", len(VENDORS))
            return
    log.warning("nmap-mac-prefixes not found; vendor names unavailable (install nmap)")


def is_random_mac(mac: str) -> bool:
    return bool(mac) and mac[1].upper() in "26AE"


def lookup_vendor(mac: str) -> str:
    if not mac:
        return ""
    if is_random_mac(mac):
        return "Private (randomized MAC)"
    hexmac = mac.replace(":", "").replace("-", "").upper()
    for n in (9, 7):                                      # MA-S and MA-M blocks are more specific
        if hexmac[:n] in IEEE:
            return IEEE[hexmac[:n]]
    return VENDORS.get(hexmac[:6]) or IEEE.get(hexmac[:6], "")


def resolve_name(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    if shutil.which("avahi-resolve-address"):
        parts = sh(["avahi-resolve-address", ip], timeout=3).split()
        if len(parts) >= 2:
            return parts[1]
    if shutil.which("nmblookup"):
        m = re.search(r"^\s+(\S+)\s+<00>\s+-\s+(?!<GROUP>)", sh(["nmblookup", "-A", ip], timeout=4), re.M)
        if m:
            return m.group(1)
    return ""


# --------------------------------------------------------------------------- scanning
def arp_sweep(subnet: str, iface: str, gateway: str = "", network_id: str = "") -> tuple[dict[str, dict], list[tuple[str, str]]]:
    """Return ({key: {mac, ip, rtt}} for every host that answers, [every (MAC, IP) answer]). A device that answers
    for more than one address (an impersonator answering for the router as well as itself) keeps its own."""
    found: dict[str, dict] = {}
    pairs: list[tuple[str, str]] = []
    if HAVE_SCAPY and IS_ROOT:
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet), iface=iface,
                     timeout=2, retry=1, inter=0.002)
        for snd, rcv in ans:
            mac = rcv.hwsrc.upper()
            rtt = round((rcv.time - snd.sent_time) * 1000, 1) if getattr(snd, "sent_time", None) else None
            pairs.append((mac, rcv.psrc))
            if mac in found and rcv.psrc == gateway:
                continue
            found[mac] = {"mac": mac, "ip": rcv.psrc, "rtt": rtt, "network_id": network_id}
        return found, pairs
    # Fallback: nmap ping sweep bound to the requested interface (MACs only available when root)
    command = ["nmap", "-sn", "-n"]
    if iface:
        command.extend(["-e", iface])
    command.extend(["-oX", "-", subnet])
    out = sh(command, timeout=180)
    try:
        root = ET.fromstring(out)
    except ET.ParseError:
        return found, pairs
    for host in root.findall("host"):
        ip = mac = ""
        for a in host.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac = a.get("addr", "").upper()
        if ip:
            key = mac or (f"IP-{network_id}-{ip}" if network_id else f"IP-{ip}")
            if mac:
                pairs.append((mac, ip))
            if key in found and ip == gateway:
                continue
            found[key] = {"mac": mac, "ip": ip, "rtt": None, "network_id": network_id}
    return found, pairs


# Safe NSE scripts run on a thorough scan. These actively TEST for a flaw instead of guessing from a version
# number, so they catch patch-level holes a banner can't see (SMB doesn't advertise its patch level). None of
# these exploit or crash the target: smb-vuln-ms17-010 is a safe check, and smb-os-discovery pins the exact
# Windows version (which also sharpens ordinary CVE matching). Intrusive/DoS checks (ms08-067, ms12-020) are
# deliberately left out so LanPulse is safe to run against any home device.
SAFE_NSE = ("smb-os-discovery,smb-security-mode,smb2-security-mode,smb2-capabilities,"
            "smb-vuln-ms17-010,rdp-ntlm-info,ssl-heartbleed,ssl-poodle,vulners")
# vulners looks up each detected service version (its CPE only) at vulners.com; keep just serious or exploitable ones
NSE_ARGS = "vulners.mincvss=7.0"
# Fallback CVE for a script that reports VULNERABLE without a machine-readable CVE in its output.
SCRIPT_CVE = {"smb-vuln-ms17-010": "CVE-2017-0143", "smb-vuln-ms08-067": "CVE-2008-4250",
              "smb-vuln-cve-2017-7494": "CVE-2017-7494", "rdp-vuln-ms12-020": "CVE-2012-0002",
              "ssl-heartbleed": "CVE-2014-0160", "ssl-poodle": "CVE-2014-3566",
              "smb-vuln-cve2009-3103": "CVE-2009-3103", "http-shellshock": "CVE-2014-6271"}
SCRIPT_TITLE = {"smb-vuln-ms17-010": "SMBv1 remote code execution (EternalBlue, MS17-010)",
                "ssl-heartbleed": "OpenSSL Heartbleed memory disclosure",
                "ssl-poodle": "SSLv3 POODLE information disclosure"}


def nmap_deep(ip: str, top_ports: int, thorough: bool = False) -> dict | None:
    """Port + version scan. A thorough scan checks all 65,535 ports with nmap's strongest version detection
    (slower, a few minutes per device) and runs a set of safe NSE checks that actively test for well-known
    holes (EternalBlue, weak SMB signing, Heartbleed) rather than only matching version numbers."""
    if not HAVE_NMAP:
        return None
    if thorough:
        cmd = ["nmap", "-Pn", "-T4", "-p-", "-sV", "--version-all", "--script", SAFE_NSE, "--script-args", NSE_ARGS, "-oX", "-", ip]
    else:
        cmd = ["nmap", "-Pn", "-T4", "--top-ports", str(top_ports), "-sV", "--version-light", "-oX", "-", ip]
    if IS_ROOT:
        cmd[1:1] = ["-O", "--osscan-guess"]
    out = sh(cmd, timeout=2400 if thorough else 300)
    try:
        host = ET.fromstring(out).find("host")
    except ET.ParseError:
        return None
    if host is None:
        return None
    info = {"ports": [], "os": "", "os_accuracy": 0, "os_type": "", "os_family": "", "hostname": "", "vendor": ""}
    hn = host.find("hostnames/hostname")
    if hn is not None:
        info["hostname"] = hn.get("name", "")
    for a in host.findall("address"):
        if a.get("addrtype") == "mac" and a.get("vendor"):
            info["vendor"] = a.get("vendor")
    for p in host.findall("ports/port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = p.find("service")
        product = ""
        name = ""
        cpes, sw, ver, extra, ostype = [], "", "", "", ""
        if svc is not None:
            # banners come from the scanned device: strip control characters before they reach alerts or the page
            sw, ver = clean_text(svc.get("product", ""), 80), clean_text(svc.get("version", ""), 60)
            name = clean_text(svc.get("name", ""), 40)
            # "Ubuntu Linux; protocol 2.0" / ostype "FreeBSD": tells CVE matching which system the service runs on
            extra, ostype = clean_text(svc.get("extrainfo", ""), 80), clean_text(svc.get("ostype", ""), 40)
            product = " ".join(x for x in (sw, ver) if x)
            if svc.get("tunnel") == "ssl" and name == "http":
                name = "https"
            cpes = [c.text.strip() for c in svc.findall("cpe") if c.text and c.text.startswith("cpe:/a:")][:3]
        info["ports"].append({"port": int(p.get("portid", 0)), "proto": p.get("protocol", "tcp"),
                              "service": name, "product": product, "sw": sw[:80], "ver": ver[:60], "cpe": cpes,
                              "extra": extra, "ostype": ostype})
    om = host.find("os/osmatch")
    if om is not None:
        info["os"] = om.get("name", "")
        info["os_accuracy"] = int(om.get("accuracy", 0) or 0)
        oc = om.find("osclass")
        if oc is not None:
            info["os_type"] = oc.get("type", "")
            info["os_family"] = oc.get("osfamily", "")
        if info["os_accuracy"] >= 85 and info["ports"]:       # a weak guess, or one made without an answering port, is not evidence
            info["os_cpe"] = [c.text.strip() for c in om.findall("osclass/cpe") if c.text][:6]
    if not info["ports"]:            # nmap fingerprints from answering ports; a firewalled host gets a wild guess (XP, for a Windows 10 PC)
        info["os"], info["os_accuracy"], info["os_type"], info["os_family"] = "", 0, "", ""
        info.pop("os_cpe", None)
    # Windows reports its own version through SMB/RPC services ("Microsoft Windows XP microsoft-ds")
    hints = {x.get("product", "") for x in host.findall("ports/port/service")
             if x.get("ostype") == "Windows" or "windows" in x.get("product", "").lower()}
    info["probes"], smb_os = parse_scripts(host)
    info["vulners"] = list(getattr(_parse_tls, "vulners", []))
    if smb_os:                       # smb-os-discovery names the exact Windows version; feed it to CVE matching
        hints.add(smb_os)
    info["os_hint"] = " | ".join(sorted(x for x in hints if x))[:300]
    return info


def parse_vulners(scr, port: int) -> list[dict]:
    """CVEs the vulners script lists for one service: [{cve, cvss, exploit, port}] (version-based, not confirmed)."""
    out = []
    for tbl in scr.iter("table"):
        el = {e.get("key"): (e.text or "") for e in tbl.findall("elem")}
        cid = el.get("id", "").strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cid):
            continue
        try:
            cvss = float(el.get("cvss", "") or 0)
        except ValueError:
            cvss = 0.0
        out.append({"cve": cid, "cvss": round(min(max(cvss, 0.0), 10.0), 1),
                    "exploit": el.get("is_exploit", "").lower() == "true", "port": port})
    return out


_parse_tls = __import__("threading").local()      # several scans run in worker threads at once: each keeps its own result


def parse_scripts(host) -> tuple[list[dict], str]:
    """Pull confirmed-vulnerable results and the SMB-reported OS from NSE script output.

    A finding counts as confirmed only when a vuln script reports state VULNERABLE (not "LIKELY" or "NOT").
    Returns (probes, smb_os_string)."""
    probes, seen, smb_os = [], set(), ""
    vul, vseen = [], set()
    # (script element, port it ran on) for host scripts and per-port scripts
    pairs = [(s, 0) for s in host.findall("hostscript/script")]
    for p in host.findall("ports/port"):
        port = int(p.get("portid", 0) or 0)
        pairs += [(s, port) for s in p.findall("script")]
    for scr, port in pairs:
        sid = scr.get("id", "")
        if sid == "smb-os-discovery":
            for e in scr.iter("elem"):
                if e.get("key") == "os" and (e.text or "").strip():
                    smb_os = clean_text(e.text, 120)
                    break
            if not smb_os:
                m = re.search(r"OS:\s*([^\n]+)", scr.get("output", ""))
                if m:
                    smb_os = clean_text(m.group(1), 120)
            continue
        if sid == "vulners":
            for v in parse_vulners(scr, port):
                if (v["cve"], v["port"]) not in vseen:
                    vseen.add((v["cve"], v["port"]))
                    vul.append(v)
            continue
        if "vuln" not in sid and sid not in SCRIPT_CVE and sid not in SCRIPT_TITLE:
            continue
        found_table = False
        for tbl in scr.iter("table"):
            state = title = ""
            for e in tbl.findall("elem"):
                if e.get("key") == "state":
                    state = (e.text or "")
                elif e.get("key") == "title":
                    title = (e.text or "")
            st = state.upper()
            if "VULNERABLE" not in st or "NOT VULNERABLE" in st or "LIKELY" in st or st.strip().startswith("UNKNOWN"):
                continue                               # only a definite VULNERABLE counts as confirmed
            found_table = True
            blob = ET.tostring(tbl, encoding="unicode")
            m = re.search(r"CVE-\d{4}-\d{4,7}", tbl.get("key", "") + " " + blob, re.I)
            cve = m.group(0).upper() if m else SCRIPT_CVE.get(sid, "")
            key = (sid, cve, port)
            if key in seen:
                continue
            seen.add(key)
            probes.append({"id": sid, "cve": cve, "port": port,
                           "title": SCRIPT_TITLE.get(sid) or clean_text(title, 160) or sid})
        # Fallback: older output format carries only the "output" text
        if not found_table and "State: VULNERABLE" in scr.get("output", "") and "NOT VULNERABLE" not in scr.get("output", ""):
            m = re.search(r"CVE-\d{4}-\d{4,7}", scr.get("output", ""), re.I)
            cve = (m.group(0).upper() if m else SCRIPT_CVE.get(sid, ""))
            key = (sid, cve, port)
            if key not in seen:
                seen.add(key)
                probes.append({"id": sid, "cve": cve, "port": port, "title": SCRIPT_TITLE.get(sid, sid)})
    _parse_tls.vulners = vul[:80]          # read right after the call by nmap_deep, in the same thread
    return probes[:40], smb_os


# --------------------------------------------------------------------------- classification
def classify(d: dict) -> str:
    if d.get("is_self"):
        return "scanner"
    if d.get("is_gateway"):
        return "router"
    hinted = classify_from_hints(d)          # what the device says about itself beats guessing
    if hinted:
        return hinted
    v = (d.get("vendor") or "").lower()
    h = f'{d.get("hostname") or ""} {d.get("friendly") or ""} {d.get("model") or ""}'.lower().strip()
    os_ = (d.get("os") or "").lower()
    ot = (d.get("os_type") or "").lower()
    ports = {p["port"] for p in d.get("ports", [])}
    vh = f"{v} {h}"
    tok = set(re.split(r"[^a-z0-9]+", vh))

    def any_in(text: str, words) -> bool:
        return any(w in text for w in words)

    brands = ("epson", "brother", "canon", "kyocera", "xerox", "lexmark", "ricoh")
    if "canon" in v and tok & {"eos", "powershot", "vixia"} and not ports & {631, 9100, 515}:
        return "camera"
    if "printer" in ot or ports & {631, 9100, 515} or any_in(vh, (
            "printer", "laserjet", "officejet", "deskjet")) or any_in(v, brands) or tok & set(brands):
        return "printer"
    if "storage" in ot or tok & {"nas", "unvr"} or any_in(vh, (
            "synology", "qnap", "asustor", "terramaster", "truenas", "unraid", "diskstation", "readynas")):
        return "nas"
    windows = ("windows" in os_ or "microsoft" in h or "windows" in h or bool(ports & {135, 139, 3389})
               or (445 in ports and 554 in ports))
    if "homeassistant" in tok or "home-assistant" in h or 8123 in ports:
        return "server"
    if "webcam" in ot or any_in(vh, ("hikvision", "dahua", "axis comm", "reolink", "amcrest", "foscam",
                                     "camera", "ipcam", "lorex", "uniview", "cam-")) or tok & {"cam"} \
            or (554 in ports and not windows and len(ports) <= 6):
        return "camera"
    if "raspberry" in vh:
        return "raspberrypi"
    if "ipad" in h or tok & {"kindle", "tablet"} or any_in(h, ("fire-hd", "fire hd", "firehd", "fire-7")):
        return "tablet"
    if not windows and (any_in(h, ("iphone", "android", "galaxy", "pixel", "oneplus", "sm-", "redmi", "huawei"))
                        or tok & {"moto"} or "motorola" in v
                        or "phone" in ot or "ios" in os_.split() or "android" in os_):
        return "phone"
    if "game console" in ot or any_in(vh, ("nintendo", "xbox", "playstation", "sony interactive",
                                           "ps4", "ps5", "steamdeck", "steam-deck")):
        return "game"
    if "media device" in ot or tok & {"tv"} or ports & {8008, 8009, 8060} or any_in(vh, (
            "roku", "vizio", "hisense", "chromecast", "firetv", "fire-tv", "appletv", "apple-tv",
            "bravia", "webos", "tizen", "androidtv", "shield", "smart-tv")):
        return "tv"
    if any_in(vh, ("sonos", "echo", "alexa", "google-home", "googlehome", "nest-audio", "nest-mini",
                   "homepod", "bose", "denon", "harman")):
        return "speaker"
    if tok & {"ring", "hue", "wiz", "nest", "kasa", "plug"} or any_in(vh, (
            "espressif", "tuya", "shelly", "philips lighting", "signify", "ecobee", "lifx", "wemo", "belkin",
            "ikea", "yeelight", "sonoff", "itead", "meross", "govee", "smartthings", "myq", "chamberlain",
            "rachio", "tasmota", "esp32", "esp8266", "esp_", "arduino", "particle", "silicon lab", "murata")):
        return "iot"
    if ot in ("wap",) or any_in(vh, ("unifi", "u6-", "uap", "aruba", "ruckus", "meraki", "eero", "orbi",
                                    "access point")) or tok & {"ap", "deco", "mesh"}:
        return "ap"
    if ot in ("switch", "router", "bridge") or tok & {"switch", "sw"} or any_in(v, (
            "ubiquiti", "cisco", "juniper", "zyxel", "netgear", "d-link", "linksys", "mikrotik", "routerboard")):
        return "switch"
    if "tp-link" in v:
        return "ap" if ports & {80, 443} else "iot"
    if windows:
        if "server" in os_ or ports & {88, 389, 636, 1433, 3268}:
            return "server"
        return "desktop"
    if "apple" in v or "mac os" in os_ or "macos" in os_ or any_in(h, ("macbook", "imac", "mac-mini",
                                                                       "macmini", "mbp")):
        if any_in(h, ("imac", "mac-mini", "macmini", "mac-studio", "macstudio", "mac-pro", "macpro")):
            return "desktop"
        if not ports and "apple" in v and not any_in(h, ("mac", "imac")):
            return "phone"           # most portless Apple devices on a LAN are iPhones
        return "laptop"
    if any_in(h, ("laptop", "notebook", "thinkpad", "xps", "latitude", "elitebook", "zenbook")):
        return "laptop"
    if any_in(vh, ("vmware", "qemu", "proxmox", "xensource", "super micro", "supermicro")) or \
            any_in(os_, ("linux", "freebsd")) and (22 in ports or len(ports) >= 3) or any_in(os_, ("esxi", "vmware")):
        return "server"
    if tok & {"desktop", "pc"} or any_in(v, ("dell", "lenovo", "asustek", "micro-star", "gigabyte",
                                             "asrock", "acer", "framework", "realtek")):
        return "desktop"
    if d.get("randomized_mac"):
        return "phone"
    return "unknown"


# --------------------------------------------------------------------------- demo data
PORT_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 135: "msrpc",
              139: "netbios-ssn", 443: "https", 445: "microsoft-ds", 554: "rtsp", 631: "ipp", 1400: "sonos",
              3128: "http-proxy", 3389: "ms-wbt-server", 5000: "http", 5001: "https", 7000: "airplay",
              8006: "https", 8008: "http", 8009: "castv2", 8060: "roku-ecp", 9100: "jetdirect", 62078: "iphone-sync"}
DEMO = [
    # mac, ip, vendor, hostname, ports, os
    ("B0:BE:76:11:22:01", "192.168.1.1", "TP-LINK Technologies", "router.lan", [53, 80, 443], "Linux 4.X"),
    ("24:5A:4C:11:22:02", "192.168.1.2", "Ubiquiti Networks", "U6-Lite", [22], "Linux 4.X"),
    ("F4:8E:38:11:22:10", "192.168.1.10", "Dell", "lanpulse", [22, 8080], "Linux 6.X"),
    ("00:11:32:11:22:20", "192.168.1.20", "Synology Incorporated", "DiskStation", [22, 80, 443, 445, 5000, 5001], "Linux 5.X"),
    ("3C:52:82:11:22:30", "192.168.1.30", "Hewlett Packard", "HP-LaserJet-M404", [80, 443, 631, 9100], "HP printer"),
    ("F0:18:98:11:22:65", "192.168.1.101", "Apple", "Johns-iPhone", [62078], "Apple iOS 17"),
    ("A4:83:E7:11:22:66", "192.168.1.102", "Apple", "MacBook-Pro", [22, 5000, 7000], "Apple macOS 14"),
    ("D8:BB:C1:11:22:67", "192.168.1.103", "Micro-Star INTL", "GAMING-PC", [135, 139, 445, 3389], "Microsoft Windows 11"),
    ("DA:A1:19:11:22:68", "192.168.1.104", "Private (randomized MAC)", "Galaxy-S24", [], "Android 14"),
    ("F0:18:98:11:22:69", "192.168.1.105", "Apple", "Sarahs-iPad", [62078], "Apple iPadOS 17"),
    ("8C:8D:28:11:22:6A", "192.168.1.106", "Intel Corporate", "thinkpad-x1", [], ""),
    ("D8:31:34:11:22:6E", "192.168.1.110", "Roku", "Roku-Ultra", [8060], "Linux"),
    ("F4:F5:D8:11:22:6F", "192.168.1.111", "Google", "Chromecast", [8008, 8009], "Linux"),
    ("48:A6:B8:11:22:70", "192.168.1.112", "Sonos", "Sonos-Kitchen", [1400], "Linux"),
    ("C0:56:E3:11:22:78", "192.168.1.120", "Hangzhou Hikvision Digital Technology", "cam-driveway", [80, 554], "Linux"),
    ("24:0A:C4:11:22:79", "192.168.1.121", "Espressif", "esp32-sensor", [23, 80], ""),
    ("00:17:88:11:22:7A", "192.168.1.122", "Philips Lighting BV", "Philips-hue", [80, 443], ""),
    ("00:D9:D1:11:22:82", "192.168.1.130", "Sony Interactive Entertainment", "PS5-Living", [], ""),
    ("DC:A6:32:11:22:8C", "192.168.1.140", "Raspberry Pi Trading", "pihole", [22, 53, 80], "Linux 6.X"),
    ("AC:1F:6B:11:22:96", "192.168.1.150", "Super Micro Computer", "proxmox", [22, 3128, 8006], "Linux 6.X"),
    ("BC:24:11:11:22:97", "192.168.1.151", "Proxmox Server Solutions GmbH", "docker-vm", [22, 9443], "Linux 6.X"),
    ("BC:24:11:11:22:98", "192.168.1.152", "Proxmox Server Solutions GmbH", "homeassistant", [8123], "Linux"),
]

# --------------------------------------------------------------------------- security checks
RISKY_PORTS = {
    23: ("high", "Telnet is open. It sends logins in plain text."),
    5900: ("high", "VNC remote control is open."),
    5901: ("high", "VNC remote control is open."),
    2375: ("high", "Docker API is open without TLS. Anyone on the LAN can control containers."),
    21: ("medium", "FTP is open. It sends passwords in plain text."),
    3389: ("medium", "Remote Desktop (RDP) is open."),
    1433: ("medium", "SQL Server database port is reachable."),
    3306: ("medium", "MySQL/MariaDB database port is reachable."),
    5432: ("medium", "PostgreSQL database port is reachable."),
    6379: ("medium", "Redis is reachable. It often has no password."),
    9200: ("medium", "Elasticsearch is reachable. It often has no password."),
    11211: ("medium", "Memcached is reachable."),
    27017: ("medium", "MongoDB is reachable."),
    1883: ("low", "MQTT broker without TLS."),
    69: ("low", "TFTP is open."),
    1524: ("high", "Port 1524 (ingreslock) is open. On many systems this is a backdoor root shell."),
    3632: ("high", "distccd is open. Old versions let anyone run commands."),
    512: ("high", "rexec is open. It sends logins in plain text."),
    513: ("high", "rlogin is open. It sends logins in plain text and often trusts hosts without a password."),
    514: ("high", "rsh is open. It often trusts hosts without a password."),
    6000: ("medium", "X11 display server is open to the network."),
    2049: ("medium", "NFS file sharing is open. Check what it exports."),
}
# Ports that legitimate home devices almost never open; a new one is a classic sign of a backdoor or remote shell
UNUSUAL_PORTS = {
    4444: "Port 4444 is Metasploit's default for reverse shells.",
    1337: "Port 1337 is a common backdoor port.",
    31337: "Port 31337 is a classic backdoor port.",
    6666: "Ports 6666-6669 are often used by botnets (IRC).",
    6667: "Ports 6666-6669 are often used by botnets (IRC).",
    12345: "Port 12345 is a well-known trojan port.",
    5555: "Port 5555 is Android debugging (ADB), which gives full control of the device.",
    4899: "Port 4899 is Radmin remote control.",
    1080: "Port 1080 is a SOCKS proxy, which can be used to relay attacks.",
}
ADMIN_TYPES = {"router", "ap", "switch", "camera", "nas", "printer"}


def findings(d: dict) -> list[dict]:
    out = []
    ports = {p["port"]: p for p in d.get("ports", [])}
    for port, (level, text) in RISKY_PORTS.items():
        if port in ports:
            out.append({"level": level, "port": port, "text": text})
    if 445 in ports:
        normal = d.get("type") in ("nas", "desktop", "server", "laptop")
        out.append({"level": "low" if normal else "medium", "port": 445,
                    "text": "Windows file sharing (SMB) is open."})
    for p in ports.values():
        m = re.search(r"OpenSSH[ _](\d+)\.(\d+)", p.get("product", ""))
        if m and (int(m.group(1)), int(m.group(2))) < (8, 0):
            out.append({"level": "medium", "port": p["port"], "text": f"Old SSH server ({p['product']}). Update it."})
    if d.get("type") in ADMIN_TYPES and 80 in ports and not ({443, 8443} & ports.keys()):
        out.append({"level": "low", "port": 80, "text": "Admin web page only offers unencrypted HTTP."})
    os_l = (d.get("os") or "").lower()
    eol = next((n for n in ("windows xp", "windows vista", "windows 7", "windows 8", "server 2003", "server 2008")
                if n in os_l), None)
    if eol:
        out.append({"level": "high", "port": 0,
                    "text": f"{eol.title()} no longer gets security updates. Keep it off the internet or upgrade it."})
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda f: order[f["level"]])


def wake_on_lan(mac: str, broadcast: str):
    payload = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "").replace("-", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for addr in {broadcast, "255.255.255.255"}:
            s.sendto(payload, (addr, 9))


# --------------------------------------------------------------------------- core
# Operating systems you can pick for a device when the scan can't tell (Customize > Operating system).
OS_GROUPS = {"Windows": ["Windows 11", "Windows 10", "Windows 8.1", "Windows 8", "Windows 7", "Windows Vista", "Windows XP", "Windows 2000", "Windows Server 2022", "Windows Server 2019", "Windows Server 2016", "Windows Server 2012 R2", "Windows Server 2012", "Windows Server 2008 R2", "Windows Server 2008", "Windows Server 2003"], "Linux": ["Ubuntu 24.04", "Ubuntu 22.04", "Ubuntu 20.04", "Ubuntu 18.04", "Debian 12", "Debian 11", "Debian 10", "Raspberry Pi OS", "Fedora", "Red Hat / CentOS / Rocky / Alma", "Arch Linux", "openSUSE / SUSE", "Alpine Linux", "Other Linux"], "Other": ["macOS", "iOS / iPadOS", "Android", "ChromeOS", "FreeBSD", "OpenWrt", "Other"]}
OS_CHOICES = {label: (g if g != "Other" else label) for g, labels in OS_GROUPS.items() for label in labels}


def apply_os_override(d: dict) -> None:
    """A device whose OS you chose keeps it: scans can't overwrite what you told LanPulse."""
    label = d.get("os_override")
    if label not in OS_CHOICES:
        return
    d["os"], d["os_accuracy"], d["os_family"] = label, 100, OS_CHOICES[label]
    d["os_type"] = "phone" if label in ("iOS / iPadOS", "Android") else "router" if label == "OpenWrt" else "general purpose"
    d["os_cpe"], d["os_hint"] = [], label


DEVICE_DEFAULTS = {"name": "", "notes": "", "type_override": "", "trusted": False, "watched": False,
                   "findings": [], "ports": [], "ip_history": [], "network_id": "", "network_ids": [], "os": "", "os_accuracy": 0, "os_type": "",
                   "os_family": "", "deep_scanned_at": 0, "scanning": False, "hostname": "", "vendor": "",
                   "hints": {}, "evidence": [], "model": "", "friendly": "", "services": [], "probes": [], "vulners": [], "openvas": []}


class LanPulse:
    def __init__(self, args):
        self.args = args
        self.devices: dict[str, dict] = {}
        self.events: list[dict] = []
        self.clients: set[WebSocket] = set()
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.queued: set[str] = set()
        self.data_dir = Path(args.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.data_file = self.data_dir / ("demo.json" if args.demo else "devices.json")
        self.settings_file = self.data_dir / "settings.json"
        self.history = History(str(self.data_dir / ("demo-history.db" if args.demo else "history.db")))
        self.timeline = Timeline(str(self.data_dir / ("demo-timeline.db" if args.demo else "timeline.db")))
        self.posture = posture.PostureHistory(str(self.data_dir / ("demo-posture.db" if args.demo else "posture.db")))
        self.auth = Auth(self.data_dir / "auth.json")
        runtime_dir = "demo-runtime-telemetry" if args.demo else "runtime-telemetry"
        self.runtime_telemetry = RuntimeTelemetry(self.data_dir / runtime_dir / "runtime.db")
        self.alert_sent: dict[tuple, float] = {}
        if args.demo:
            self.net = {"iface": "demo0", "my_ip": "192.168.1.10", "my_mac": "F4:8E:38:11:22:10",
                        "gateway": "192.168.1.1", "subnet": "192.168.1.0/24"}
            self.demo_offline: set[str] = {"8C:8D:28:11:22:6A"}
        else:
            self.net = detect_network(args.iface, args.subnet)
        self.broadcast_addr = str(ipaddress.ip_network(self.net["subnet"], strict=False).broadcast_address)
        self.meta = {"version": VERSION, "demo": args.demo, "interval": args.interval, "last_sweep": 0,
                     "sweep_ms": 0, "scapy": HAVE_SCAPY, "nmap": HAVE_NMAP, "root": IS_ROOT,
                     "auth": self.auth.enabled, "https": bool(args.cert), **self.net}
        self.load()
        if not self.settings["threats"].get("ingest_key"):
            self.settings["threats"]["ingest_key"] = secrets.token_urlsafe(18)
            self.save_settings()
        self.threats = ThreatMonitor(self)
        self.local = LocalWatch(self)
        self.flows = FlowStore(self)
        self.dns = DnsMonitor(self)
        self.vulns = VulnScanner(self)
        self.xfeed = ExploitFeed(self)          # daily "New exploits" list (Metasploit, Exploit-DB, CISA KEV, NVD)
        self.services = ServiceMonitor(self)
        self.honeypot = Honeypot(self)
        self.honeyan = HoneyAnalysis(self, self.honeypot)       # sessions and malware from optional Cowrie sensors; the built-in honeypot is untouched
        self.ghidra = Ghidra(self, self.honeyan.dir)            # optional Ghidra deep analysis of captured programs; off until installed
        self.openvas = OpenVAS(self)
        self.topology = Topology(self, self.data_dir / "topology.json")
        self.snmp = snmpdisc.SnmpDiscovery()
        if args.demo:
            self.honeypot.seed_demo()
            self.honeyan.seed_demo()
        self.discovery = Discovery(self)
        self.exploits = ExploitWatch(self)      # exploit attempts and floods; own capture and data, only reads the rest
        self.mirror = Mirror(self)              # Settings > See all traffic: blind check + UniFi one-click port mirror
        self.smart = SmartDetect(self)          # fingerprints, baselines and incident triage; only reads the data above
        self.blocked_cache: tuple[float, list[str]] = (0.0, [])
        self.demo_blocked: list[str] = ["203.0.113.77"] if args.demo else []
        # Baseline: on a fresh install, devices found in the first sweeps are trusted and don't alert.
        self.baseline_sweeps = 3 if not self.devices else 0

    # ---- persistence
    def load(self):
        try:
            data = json.loads(self.data_file.read_text())
            self.devices = data.get("devices", {})
            self.events = data.get("events", [])[-300:]
            saved_network_status = data.get("network_scan_status")
            if isinstance(saved_network_status, dict):
                self.meta["network_scan_status"] = saved_network_status
            for d in self.devices.values():
                for k, v in DEVICE_DEFAULTS.items():
                    d.setdefault(k, copy.deepcopy(v))
                d["online"] = False
                d["scanning"] = False
            log.info("Loaded %d known devices", len(self.devices))
        except FileNotFoundError:
            pass
        except Exception as e:
            log.warning("Could not load %s: %s", self.data_file, e)
        try:
            raw = json.loads(self.settings_file.read_text())
            if isinstance(raw, dict) and "wizard" not in raw:
                raw["wizard"] = {"done": True}          # an existing install: don't greet it with the first-run guide
            self.settings = alerts.with_defaults(raw)
        except FileNotFoundError:
            self.settings = alerts.with_defaults(None)
        except Exception as e:
            log.warning("Could not load settings: %s", e)
            self.settings = alerts.with_defaults(None)

    def _atomic(self, path: Path, obj, private=False):
        tmp = path.with_suffix(".tmp")
        data = json.dumps(obj)
        if private:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # settings hold passwords and keys: never readable by others, not even briefly
            with os.fdopen(fd, "w") as f:
                f.write(data)
            os.chmod(tmp, 0o600)        # a leftover temp file may already exist with another mode
        else:
            tmp.write_text(data)
        tmp.replace(path)

    def save(self):
        for _ in range(3):
            try:
                self._atomic(self.data_file, {"devices": self.devices, "events": self.events[-300:],
                                             "network_scan_status": self.meta.get("network_scan_status", {})})
                return
            except RuntimeError:        # saved from a worker thread while the main loop changed the device list: try again
                time.sleep(0.05)
            except Exception as e:
                log.warning("Save failed: %s", e)
                return
        log.warning("Save failed: the device list kept changing")

    def save_settings(self):
        self._atomic(self.settings_file, self.settings, private=True)

    # ---- state helpers
    EVENT_LEVEL = {"new": "warn", "online": "good", "offline": "info", "ip": "info", "port": "warn",
                   "port_closed": "info", "software": "info", "security": "bad", "scan": "info"}

    def event(self, kind: str, d: dict, text: str, level: str = "", feed: bool = True):
        """Something happened to a device: goes on its timeline, and (feed=True) in the live activity feed."""
        try:
            self.timeline.add(d["id"], kind, text, level or self.EVENT_LEVEL.get(kind, "info"))
        except Exception:
            log.exception("timeline write failed")
        if not feed:
            return
        ev = {"t": time.time(), "kind": kind, "id": d["id"], "text": text}
        self.events.append(ev)
        self.events = self.events[-300:]
        log.info("%s: %s", kind, text)

    def label(self, d: dict) -> str:
        return d.get("name") or d.get("friendly") or d.get("hostname") or d.get("vendor") or d["ip"]

    def apply_hints(self, d: dict):
        h = d.get("hints") or {}
        md, up, dh = h.get("mdns", {}), h.get("upnp", {}), h.get("dhcp", {})
        if dh.get("hostname") and not d.get("hostname"):
            d["hostname"] = dh["hostname"]
        friendly = md.get("friendly") or up.get("friendly") or d.get("friendly", "")
        m = re.match(r"^([^:]{1,40}):\s*[^:]*:?$", friendly)   # Windows Media sharing uses "PC-NAME: user:"
        if m and "microsoft" in (up.get("manufacturer", "") + up.get("model", "")).lower():
            friendly = m.group(1).strip()
        d["friendly"] = friendly
        up_model = " ".join(x for x in (up.get("manufacturer"), up.get("model")) if x)
        d["model"] = md.get("model") or up_model or d.get("model", "")
        from discovery import SERVICE_NAMES
        d["services"] = sorted({SERVICE_NAMES.get(x, x.strip("_")) for x in md.get("services", [])
                                if x not in ("_device-info", "_services")})[:10]
        self.reclassify(d)

    def reclassify(self, d: dict):
        for k in ("hostname", "friendly", "model", "vendor", "os"):
            if d.get(k):
                d[k] = clean_text(d[k], 120 if k == "os" else 80)
        for k in ("services", "evidence"):
            if isinstance(d.get(k), list):
                d[k] = [clean_text(x, 160) for x in d[k][:20] if clean_text(x, 160)]
        d["is_gateway"] = d["ip"] == self.net.get("gateway")
        d["is_self"] = bool(d.get("mac")) and d["mac"] == self.net.get("my_mac")
        if d["is_self"] or d["is_gateway"]:
            d["trusted"] = True
        from vulns import refine_windows_os
        refine_windows_os(d)
        apply_os_override(d)
        d["type_auto"] = classify(d)
        d["type"] = d.get("type_override") or d["type_auto"]
        d["findings"] = findings(d)
        smart = getattr(self, "smart", None)
        d["fp"] = fingerprint.fingerprint(d, smart.traffic.get(d.get("id", "")) if smart else None)
        dismissed = set(d.get("dismissed", []))
        for f in d["findings"]:                 # risks the owner accepted (a lab machine, say) stay listed but stop nagging
            f["dismissed"] = f["text"] in dismissed

    def snapshot(self) -> dict:
        self.meta["auth"] = self.auth.enabled
        fingerprint.link_vms(self.devices)
        return {"type": "snapshot", "meta": self.meta, "devices": list(self.devices.values()),
                "events": self.events[-100:], "layout": self.settings.get("layout", {})}

    async def broadcast(self, msg: dict | None = None):
        data = json.dumps(msg or self.snapshot())
        for ws in list(self.clients):
            try:
                await ws.send_text(data)
            except Exception:
                self.clients.discard(ws)

    def enqueue(self, key: str):
        if key not in self.queued:
            self.queued.add(key)
            self.queue.put_nowait(key)

    # ---- alerts
    def _trim_alerts(self, now: float):
        if len(self.alert_sent) > 2000:          # alerts about one-off addresses would otherwise pile up forever
            self.alert_sent = {k: t for k, t in self.alert_sent.items() if now - t < 86400}

    def repeat_gap(self, floor: int) -> float:
        """Seconds before the same alert may be sent again: the setting from Settings, never shorter than the alert's own."""
        try:
            return max(float(floor), 60.0 * int(self.settings.get("notify", {}).get("repeat_minutes", 10)))
        except (TypeError, ValueError):
            return float(floor)

    def notify(self, rule: str, d: dict, title: str, msg: str, priority: int = 3):
        if not self.settings["rules"].get(rule) or d.get("muted"):     # muted device: still recorded, never messaged
            return
        key = (rule, d["id"], title)
        now = time.time()
        if now - self.alert_sent.get(key, 0) < self.repeat_gap(600):       # same alert at most this often
            return
        self.alert_sent[key] = now
        self._trim_alerts(now)
        if not any(c.get("enabled") for c in self.settings["channels"].values()):
            return
        detail = (f"{msg}\nIP {d['ip']}  MAC {d.get('mac') or '-'}\nVendor: {d.get('vendor') or 'unknown'}"
                  f"  Type: {d.get('type')}")
        ev = {"rule": rule, "device": {k: d.get(k) for k in ("id", "ip", "mac", "vendor", "hostname", "type")}}
        task = ALERT_POOL.submit(alerts.send_all, self.settings, title, detail, priority, ev)
        task.add_done_callback(lambda t: t.exception())   # errors are already logged by send_all

    def notify_plain(self, rule: str, key: str, title: str, msg: str, priority: int = 3, gap: int = 600):
        """Alert that isn't about one device (a service going down, for example)."""
        if not self.settings["rules"].get(rule):
            return
        k = (rule, key, title)
        now = time.time()
        if now - self.alert_sent.get(k, 0) < self.repeat_gap(gap):
            return
        self.alert_sent[k] = now
        self._trim_alerts(now)
        if not any(c.get("enabled") for c in self.settings["channels"].values()):
            return
        task = (ALERT_POOL.submit(alerts.send_all, self.settings, title, msg, priority,
                                                     {"rule": rule, "key": key}))
        task.add_done_callback(lambda t: t.exception())

    # ---- daily summary
    def daily_text(self) -> str:
        now = time.time()
        s = self.threats.summary(24)
        loc = self.local.summary(24)
        devs = list(self.devices.values())
        online = sum(d["online"] for d in devs)
        new = [d for d in devs if d.get("first_seen", 0) > now - 86400]
        watched_off = [d for d in devs if d.get("watched") and not d["online"]]
        risky = [d for d in devs if any(f["level"] == "high" and not f.get("dismissed") for f in d.get("findings", []))]
        names = lambda ds: ", ".join(self.label(d) for d in ds[:5]) + (f" +{len(ds) - 5} more" if len(ds) > 5 else "")
        lines = [time.strftime("LanPulse daily summary · %a %b %d", time.localtime(now))]
        lines.append(f"Devices: {online} of {len(devs)} online" + (f" · new: {names(new)}" if new else " · no new devices"))
        if watched_off:
            lines.append(f"Watched and offline: {names(watched_off)}")
        if risky:
            lines.append(f"High-risk services: {names(risky)}")
        total = s["total"]
        if total:
            pct = round(100 * s["blocked"] / total)
            scanners = sum(1 for a in s["attackers"] if a.get("tag"))
            lines.append(f"Internet attacks: {total:,} from {s['unique']:,} IPs in {s['countries_n']} countries · "
                         f"{pct}% blocked · {total - s['blocked']:,} reached your LAN"
                         + (f" · {scanners} research scanners" if scanners else ""))
            if s["countries"]:
                lines.append("Top countries: " + ", ".join(f"{c['country']} {c['count']:,}" for c in s["countries"][:4]))
            if s["ports"]:
                lines.append("Most targeted: " + ", ".join(f"{p['service']} {p['count']:,}" for p in s["ports"][:4]))
            if s.get("signatures"):
                lines.append("Top IPS detections: " + "; ".join(f"{g['name']} ({g['count']})" for g in s["signatures"][:3]))
        else:
            lines.append("Internet attacks: none recorded")
        if loc["count"]:
            seen, items = set(), []
            for e in loc["events"]:
                k = (e["kind"], e["src"] or e["mac"])
                if k not in seen:
                    seen.add(k)
                    items.append(f"{e['title']} from {e['src_name'] or e['src'] or e['mac']}")
            lines.append(f"Inside your network: {loc['count']} events · " + "; ".join(items[:3]))
        else:
            lines.append("Inside your network: nothing suspicious")
        return "\n".join(lines)

    async def disk_loop(self):
        """Log when the data disk runs low, even if nobody opens the health board."""
        import health
        while True:
            await asyncio.to_thread(health.check_disk, self.data_dir)
            await asyncio.sleep(600)

    async def summary_loop(self):
        while True:
            await asyncio.sleep(30)
            cfg = self.settings["summary"]
            if not cfg.get("enabled"):
                continue
            lt = time.localtime()
            today = time.strftime("%Y-%m-%d", lt)
            try:
                hh, mm = (int(x) for x in str(cfg.get("time", "08:00")).split(":")[:2])
            except ValueError:
                continue                    # a time like "8" must not end the daily-summary task for good
            late = (lt.tm_hour * 60 + lt.tm_min) - (hh * 60 + mm)
            if cfg.get("last_sent") == today or not 0 <= late < 60:
                continue
            cfg["last_sent"] = today
            self.save_settings()
            try:
                text = await asyncio.to_thread(self.daily_text)
                if not self.args.demo:
                    await asyncio.to_thread(alerts.send_all, self.settings, "LanPulse daily summary", text, 3,
                                            {"rule": "summary"})
                log.info("Daily summary sent")
            except Exception:
                log.exception("Daily summary failed")

    # ---- sweeping
    def demo_sweep(self) -> dict[str, dict]:
        if random.random() < 0.15:
            mac = random.choice(DEMO[5:])[0]
            self.demo_offline ^= {mac}
        return {m: {"mac": m, "ip": ip, "rtt": round(random.uniform(0.6, 25), 1), "vendor": v, "hostname": h}
                for m, ip, v, h, *_ in DEMO if m not in self.demo_offline}

    def merge(self, found: dict[str, dict], now: float):
        baseline = self.baseline_sweeps > 0
        for key, f in found.items():
            d = self.devices.get(key)
            if d is None:
                d = {**copy.deepcopy(DEVICE_DEFAULTS), "id": key, "mac": f["mac"], "ip": f["ip"],
                     "vendor": f.get("vendor") or lookup_vendor(f["mac"]), "hostname": f.get("hostname", ""),
                     "type": "unknown", "type_auto": "unknown", "online": True, "first_seen": now,
                     "last_seen": now, "rtt_ms": f["rtt"], "is_gateway": False, "is_self": False,
                     "randomized_mac": is_random_mac(f["mac"]), "ip_history": [f["ip"]], "network_id": f.get("network_id", ""),
                     "network_ids": f.get("network_ids") or ([f["network_id"]] if f.get("network_id") else []), "trusted": baseline}
                self.devices[key] = d
                self.reclassify(d)
                self.discovery.adopt(d)
                self.event("new", d, f"New device {self.label(d)} ({f['ip']})")
                if not d["trusted"]:
                    self.notify("new_device", d, f"New device: {self.label(d)}",
                                "An untrusted device joined your network.", 4)
                asyncio.create_task(self.enrich(key))
            else:
                if not d["online"]:
                    self.event("online", d, f"{self.label(d)} came online ({f['ip']})")
                    if d.get("watched"):
                        self.notify("watched_offline", d, f"Back online: {self.label(d)}", "Watched device is back.")
                if d["ip"] != f["ip"]:
                    self.event("ip", d, f"{self.label(d)} changed IP {d['ip']} -> {f['ip']}")
                    d["ip"] = f["ip"]
                    d.setdefault("ip_history", []).append(f["ip"])
                    d["ip_history"] = d["ip_history"][-10:]
                d["online"] = True
                d["last_seen"] = now
                d["rtt_ms"] = f["rtt"]
                observed_networks = f.get("network_ids") or ([f["network_id"]] if f.get("network_id") else [])
                if observed_networks:
                    d["network_id"] = f.get("network_id") or observed_networks[-1]
                    d["network_ids"] = list(dict.fromkeys([*(d.get("network_ids") or []), *observed_networks]))[-16:]
                self.reclassify(d)
            self.history.record(key, f["rtt"], now)
            if now - d.get("deep_scanned_at", 0) > self.args.rescan * 60:
                self.enqueue(key)
        if self.baseline_sweeps:
            self.baseline_sweeps -= 1

    async def sweep_loop(self):
        while True:
            t0 = time.time()
            try:
                if self.args.demo:
                    found = self.demo_sweep()
                else:
                    # Re-read live routes every sweep; missing routes pause a network without fallback.
                    inventory = await asyncio.to_thread(discover_host_networks)
                    managed = reconcile_networks(inventory, self.settings["system"].get("networks", []),
                                                  self.net.get("iface", ""), self.net.get("subnet", ""))
                    from network_policy import scan_eligibility
                    gate = scan_eligibility(managed, inventory)
                    found = {}
                    previous_status = self.meta.get("network_scan_status", {})
                    scan_records = {str(row.get("id")): dict(row) for row in previous_status.get("networks", [])
                                    if isinstance(row, dict) and row.get("id")}
                    for network in gate["eligible"]:
                        network_id = str(network["id"])
                        cidr = str(network["cidr"])
                        iface = str(network.get("iface") or "")
                        scan_started = time.monotonic()
                        previous_record = scan_records.get(network_id, {})
                        try:
                            if network["scan_method"] == "arp":
                                gw = str(network.get("gateway") or "")
                                segment, pairs = await asyncio.to_thread(arp_sweep, cidr, iface, gw, network_id)
                                imposters = self.local.check_sweep(pairs, time.time())
                                self.local.check_conflicts(pairs, time.time())
                                for mac in imposters:
                                    if segment.get(mac, {}).get("ip") == gw:
                                        segment.pop(mac, None)
                            else:
                                segment = await asyncio.to_thread(routed_ip_sweep, cidr, network_id, iface)
                        except Exception as exc:
                            elapsed_ms = int((time.monotonic() - scan_started) * 1000)
                            error_text = str(exc)[:240] or exc.__class__.__name__
                            log.exception("Discovery failed for network %s (%s)", cidr, network_id)
                            reason = "Discovery failed on " + (iface or "selected route") + ": " + error_text
                            gate["unavailable"].append({**network, "status": "scan-error", "reason": reason})
                            scan_records[network_id] = failed_scan(previous_record, network, elapsed_ms, error_text)
                            continue
                        elapsed_ms = int((time.monotonic() - scan_started) * 1000)
                        scan_records[network_id] = successful_scan(previous_record, network, elapsed_ms, len(segment))
                        for key, device in segment.items():
                            previous = found.get(key)
                            if previous:
                                previous_networks = previous.get("network_ids") or ([previous["network_id"]] if previous.get("network_id") else [])
                                device_networks = device.get("network_ids") or ([device["network_id"]] if device.get("network_id") else [])
                                found[key] = {**previous, **device,
                                              "network_ids": list(dict.fromkeys([*previous_networks, *device_networks]))}
                            else:
                                found[key] = device
                    primary = next((n for n in gate["eligible"]
                                    if n.get("cidr") == self.net.get("subnet") and
                                    n.get("iface") == self.net.get("iface") and n["scan_method"] == "arp"), None)
                    if self.net.get("my_mac") and primary:
                        found[self.net["my_mac"]] = {"mac": self.net["my_mac"], "ip": self.net["my_ip"],
                                                     "rtt": 0.0, "network_id": primary["id"]}
                    for network in gate["unavailable"]:
                        network_id = str(network.get("id") or "")
                        if not network_id:
                            continue
                        if network.get("status") == "scan-error":
                            continue
                        previous_record = scan_records.get(network_id, {})
                        scan_records[network_id] = paused_scan(previous_record, network)
                    self.meta["network_scan_status"] = {
                        "eligible": [{"id": n["id"], "cidr": n["cidr"], "method": n["scan_method"]} for n in gate["eligible"]],
                        "paused": [{"id": n["id"], "cidr": n["cidr"], "status": n["status"], "reason": n["reason"]}
                                   for n in gate["unavailable"]],
                        "networks": list(scan_records.values())
                    }
                now = time.time()
                self.merge(found, now)
                offline_after = self.args.offline_after or self.args.interval * 3 + 5
                for d in self.devices.values():
                    if self.args.demo and d["id"] not in found and d["online"]:
                        d["last_seen"] = min(d["last_seen"], now - offline_after - 1)
                    if d["online"] and now - d["last_seen"] > offline_after:
                        d["online"] = False
                        d["rtt_ms"] = None
                        self.event("offline", d, f"{self.label(d)} went offline")
                        if d.get("watched"):
                            self.notify("watched_offline", d, f"Offline: {self.label(d)}",
                                        "A watched device stopped responding.", 4)
                self.history.flush(now)
                if self.threats.dirty:
                    self.threats.dirty = False
                    await self.broadcast(await asyncio.to_thread(self.threats.summary))   # SQL off the main loop
                self.meta["last_sweep"] = now
                self.meta["sweep_ms"] = int((time.time() - t0) * 1000)
                await self.broadcast()
                self.save()
            except Exception:
                log.exception("Sweep failed")
            await asyncio.sleep(max(1.0, self.args.interval - (time.time() - t0)))

    async def enrich(self, key: str):
        d = self.devices.get(key)
        if not d or d.get("hostname") or self.args.demo:
            return
        name = await asyncio.to_thread(resolve_name, d["ip"])
        if name and not d.get("hostname"):
            d["hostname"] = name
            self.reclassify(d)
            await self.broadcast()

    def port_changes(self, d: dict, before: dict, before_ports: set, first_scan: bool, same_kind: bool, kind_now: str):
        """Compare a finished port scan with the previous one: alert on newly opened ports, note closed ports and
        software that changed version."""
        now_ports = {p["port"]: p for p in d["ports"]}
        name = self.label(d)
        desc = lambda p: f"{p['port']} ({p.get('product') or p.get('service') or 'unknown service'})"
        if first_scan:
            self.event("scan", d, f"First port scan: {len(now_ports)} open port{'s' if len(now_ports) != 1 else ''}"
                       + (f" ({', '.join(str(x) for x in sorted(now_ports)[:12])})" if now_ports else ""), feed=False)
            return
        opened = [now_ports[x] for x in sorted(set(now_ports) - before_ports)]
        closed = [before[x] for x in sorted(before_ports - set(now_ports))]
        if not same_kind:
            # quick <-> thorough covers a different set of ports: differences are expected, not news
            self.event("scan", d, f"{'Thorough' if kind_now == 'thorough' else 'Quick'} scan: {len(now_ports)} open ports"
                       + (f", {len(opened)} more than the quick scan sees" if opened and kind_now == "thorough" else ""),
                       feed=False)
            return
        if opened:
            risky = [p for p in opened if p["port"] in RISKY_PORTS or p["port"] in UNUSUAL_PORTS]
            txt = ", ".join(desc(p) for p in opened[:8]) + (f" and {len(opened) - 8} more" if len(opened) > 8 else "")
            self.event("port", d, f"{name} opened port{'s' if len(opened) > 1 else ''} {txt}", "bad" if risky else "warn")
            extra = ""
            if risky:
                extra = "\n" + "; ".join(RISKY_PORTS.get(p["port"], ("", UNUSUAL_PORTS.get(p["port"], "")))[1]
                                         for p in risky[:3])
            self.notify("new_port", d, f"New open port on {name}",
                        f"Newly open since the last scan: {txt}.{extra}", 4 if risky else 3)
        if closed:
            txt = ", ".join(desc(p) for p in closed[:8]) + (f" and {len(closed) - 8} more" if len(closed) > 8 else "")
            self.event("port_closed", d, f"{name} closed port{'s' if len(closed) > 1 else ''} {txt}", feed=False)
        for port, p in now_ports.items():
            old = before.get(port)
            if old and old.get("product") and p.get("product") and old["product"] != p["product"]:
                self.event("software", d, f"Port {port} changed from {old['product']} to {p['product']}", feed=False)

    async def deep_worker(self):
        while True:
            key = await self.queue.get()
            self.queued.discard(key)
            d = self.devices.get(key)
            if not d or not d["online"]:
                continue
            d["scanning"] = True
            await self.broadcast()
            try:
                if self.args.demo:
                    await asyncio.sleep(random.uniform(1, 4))
                    row = next(r for r in DEMO if r[0] == key)
                    info = {"hostname": row[3], "vendor": row[2], "os": row[5],
                            "os_accuracy": 95 if row[5] else 0, "os_type": "", "os_family": "",
                            "ports": [{"port": p, "proto": "tcp", "service": PORT_NAMES.get(p, ""),
                                       "product": ""} for p in row[4]]}
                elif self.args.no_deep:
                    info = None
                else:
                    kind = "thorough (all ports)" if d.get("thorough") else f"quick (top {self.args.top_ports} ports)"
                    log.info("Port scan started: %s %s", d["ip"], kind)
                    t_scan = time.time()
                    info = await asyncio.to_thread(nmap_deep, d["ip"], self.args.top_ports, bool(d.get("thorough")))
                    if info:
                        log.info("Port scan finished: %s in %ds, %d open ports", d["ip"], time.time() - t_scan,
                                 len(info["ports"]))
                    else:
                        log.warning("Port scan of %s gave no result after %ds (nmap missing, timed out, or host "
                                    "stopped answering)", d["ip"], time.time() - t_scan)
                kind_now = "thorough" if d.get("thorough") else "quick"
                if info and not info["ports"] and d.get("ports") and d.get("empty_scans", 0) < 1 and not self.args.demo:
                    # Every port vanished at once: usually the device's firewall woke up or the scan was cut short.
                    # Keep the last result and believe it only if the next scan agrees.
                    d["empty_scans"] = d.get("empty_scans", 0) + 1
                    log.info("Port scan of %s found no open ports (had %d); waiting for the next scan to confirm",
                             d["ip"], len(d["ports"]))
                    info = None
                if info:
                    d["empty_scans"] = 0
                    before = {p["port"]: p for p in d.get("ports", [])}
                    before_ports = set(before)
                    before_high = {f["text"] for f in d.get("findings", []) if f["level"] == "high"}
                    first_scan = not d.get("deep_scanned_at")
                    same_kind = d.get("scan_kind", kind_now) == kind_now
                    d["scan_kind"] = kind_now
                    d["ports"] = info["ports"]
                    for k in ("os", "os_accuracy", "os_type", "os_family"):
                        if info[k] or k == "os_accuracy":
                            d[k] = info[k]
                    for k in ("os_cpe", "os_hint"):
                        if info.get(k):
                            d[k] = info[k]
                    if not info["ports"]:                # nothing answered: an earlier guess has no support left
                        d["os_cpe"], d["os_hint"] = [], ""
                        if not info["os"]:
                            d["os"], d["os_type"], d["os_family"] = "", "", ""
                    if "vulners" in info:
                        d["vulners"] = info["vulners"]
                    if "probes" in info:                 # confirmed-vulnerable results from NSE checks (thorough scans)
                        d["probes"] = info["probes"]
                    if info["hostname"] and not d.get("hostname"):
                        d["hostname"] = info["hostname"]
                    if not d.get("os"):
                        host_up = (d.get("hostname") or "").split(".")[0].upper()
                        for pre in ("DESKTOP-", "LAPTOP-"):    # the name Windows 10 and 11 give themselves at install
                            tail = host_up[len(pre):]
                            if host_up.startswith(pre) and len(tail) == 7 and tail.isalnum():
                                d["os"], d["os_type"], d["os_family"] = "Windows 10 or 11 (guessed from its default computer name)", "general purpose", "Windows"
                    apply_os_override(d)                 # what you picked wins over any scan guess
                    if info["vendor"] and (not d.get("vendor") or d["vendor"].startswith("Private")):
                        d["vendor"] = info["vendor"]
                    self.reclassify(d)
                    self.port_changes(d, before, before_ports, first_scan, same_kind, kind_now)
                    for f in d["findings"]:
                        if f["level"] == "high" and f["text"] not in before_high and not f.get("dismissed"):
                            self.event("security", d, f"{self.label(d)}: {f['text']}")
                            self.notify("security", d, f"Security warning: {self.label(d)}", f["text"], 4)
                d["deep_scanned_at"] = time.time()
                self.reclassify(d)
            except Exception:
                log.exception("Deep scan of %s failed", d["ip"])
            finally:
                d["scanning"] = False
            await self.broadcast()
            self.save()
            self.vulns.wake.set()           # new software versions: re-check vulnerabilities


# --------------------------------------------------------------------------- web app
LOGIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>LanPulse · Sign in</title>
<link rel="icon" href="/static/icons/icon.svg" type="image/svg+xml">
<link rel="icon" href="/static/icons/icon-32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/static/icons/apple-touch-icon.png">
<link rel="manifest" href="/static/manifest.webmanifest">
<meta name="theme-color" content="#0e1527">
<style>*{box-sizing:border-box}body{background:radial-gradient(circle at 50% 30%,#13203d,#0a0f1c 70%);color:#e2e8f0;
font:14px system-ui,-apple-system,"Segoe UI",sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
form{background:#111a2e;padding:32px;border-radius:16px;border:1px solid #1f2a44;display:grid;gap:12px;width:100%;max-width:320px;
box-shadow:0 20px 50px rgba(0,0,0,.4)}h1{margin:0 0 4px;font-size:22px}h1 b{color:#38bdf8}p{margin:0 0 8px;color:#8b9bb6}
label{font-size:12px;color:#8b9bb6}input{padding:10px 12px;border-radius:9px;border:1px solid #1f2a44;background:#0a0f1c;color:#e2e8f0;
font:inherit;width:100%}input:focus{outline:none;border-color:#0ea5e9}button{margin-top:6px;padding:11px;background:#0ea5e9;border:0;
border-radius:9px;color:#fff;font:600 14px inherit;cursor:pointer}.err{color:#fca5a5;background:#2a0a0a;border:1px solid #7f1d1d;
padding:8px 10px;border-radius:8px}</style></head><body><form method="post" action="/login">
<h1>Lan<b>Pulse</b></h1><p>Sign in to view your network.</p>__ERROR__
<label for="u">Username</label><input id="u" name="user" autocomplete="username" required autofocus>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></body></html>"""


class SelectiveGzip(GZipMiddleware):
    """Compress pages, scripts and JSON (about five times smaller) but leave backup archives, which are already gzip."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/api/backups/"):
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


def build_app(nm: LanPulse) -> FastAPI:
    nm.public_scans = PublicScans(nm.data_dir)
    public_scan_lock = asyncio.Lock()
    @asynccontextmanager
    async def lifespan(app):
        tasks = [asyncio.create_task(nm.sweep_loop())]
        tasks += [asyncio.create_task(nm.deep_worker()) for _ in range(nm.args.workers)]
        tasks += await nm.threats.start()
        tasks += await nm.local.start()
        if not nm.args.demo:
            await asyncio.to_thread(mirror_bring_up, (nm.settings.get("exploits") or {}).get("capture_iface", ""))
        tasks += await nm.exploits.start()
        if not nm.args.demo:
            tasks.append(asyncio.create_task(nm.discovery.run()))
        tasks.append(asyncio.create_task(nm.summary_loop()))
        tasks.append(asyncio.create_task(nm.disk_loop()))
        tasks.append(asyncio.create_task(nm.flows.pump()))
        tasks.append(asyncio.create_task(nm.dns.run()))
        tasks.append(asyncio.create_task(nm.vulns.run()))
        tasks.append(asyncio.create_task(nm.xfeed.run()))
        tasks.append(asyncio.create_task(nm.services.run()))
        tasks.append(asyncio.create_task(nm.honeypot.run()))
        tasks.append(asyncio.create_task(topology_loop()))
        tasks.append(asyncio.create_task(nm.openvas.run()))
        tasks.append(asyncio.create_task(nm.smart.run()))
        if not nm.args.demo:
            tasks.append(asyncio.create_task(update_auto_loop()))
        # Precompute the per-session evidence behind Campaigns and C2 so the Honeypot tab opens quickly
        threading.Thread(target=nm.honeyan.warm_intel, daemon=True, name="honeypot-evidence").start()
        # Files captured before a rule change get the current family and score without being opened one by one
        threading.Thread(target=nm.honeyan.reanalyze_stale, daemon=True, name="honeypot-reanalyse").start()
        if nm.args.demo:
            tasks.append(asyncio.create_task(nm.flows.demo_loop()))
        yield
        for t in tasks:
            t.cancel()
        nm.openvas.close()
        nm.history.flush(time.time() + 60)
        nm.flows.flush(force=True)
        nm.threats.flush()
        if nm.dns.client:
            nm.dns.client.logout()
        nm.save()
        nm.runtime_telemetry.close()
        nm.public_scans.close()

    app = FastAPI(title="LanPulse", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(SelectiveGzip, minimum_size=1024, compresslevel=5)
    @app.exception_handler(json.JSONDecodeError)
    @app.exception_handler(UnicodeDecodeError)
    async def bad_json(request: Request, exc):
        return JSONResponse({"error": "Body must be JSON"}, 400)

    secure_cookie = bool(nm.args.cert)
    public = ("/login", "/static/", "/api/threats/ingest", "/api/honeypot/ingest", "/api/runtime/ingest", "/api/honeypot/sensor/installer", "/favicon.ico")
    def extra_hosts() -> set:          # read live, so changes in Settings > System apply straight away
        return {h.strip().lower() for h in (nm.settings.get("system", {}).get("allow_hosts")
                                           or getattr(nm.args, "allow_host", None) or []) if h.strip()}
    host_ok = lambda headers: host_allowed(headers.get("host", ""), extra_hosts())
    origin_ok = lambda headers: origin_allowed(headers.get("origin"), headers.get("host", ""), extra_hosts())

    def login_page(error: str = "", status: int = 200):
        html = LOGIN_HTML.replace("__ERROR__", f'<div class="err">{error}</div>' if error else "")
        return HTMLResponse(html, status_code=status)

    @app.middleware("http")
    async def auth_guard(request: Request, call_next):
        path = request.url.path
        # No JSON request needs to be large. The two upload routes stream their bodies and enforce their own limits.
        if request.method in ("POST", "PUT", "DELETE") and not path.startswith(("/api/update/upload", "/api/honeypot/ingest/sample")):
            try:
                too_big = int(request.headers.get("content-length") or 0) > 2_000_000
            except ValueError:
                too_big = True
            if too_big:
                return JSONResponse({"error": "Request too large"}, 413)
        if not nm.auth.enabled and not host_ok(request.headers):
            return Response("LanPulse only answers to IP addresses and local names when no login is set. "
                            "Set a login, or add this name under Settings > System > Extra host names", 403, media_type="text/plain")
        if request.method not in ("GET", "HEAD", "OPTIONS") and not path.startswith(("/api/threats/ingest", "/api/honeypot/ingest", "/api/runtime/ingest")) and not origin_ok(request.headers):
            return JSONResponse({"error": "Request from another web site refused"}, 403)
        if not nm.auth.enabled or path.startswith(public) or nm.auth.verify(request.cookies.get("nm_session")):
            resp = await call_next(request)
        elif path.startswith("/api/"):
            resp = JSONResponse({"error": "Sign in required"}, 401)
        else:
            resp = RedirectResponse("/login", 303)
        if path.startswith("/static/") and request.query_params.get("v") == VERSION:
            # The page stamps every file with the release number, so a stamped file never changes: keep it for a year
            # and skip the 30 "has this changed?" checks on every page load.
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif path == "/" or path.startswith("/static/") and not path.startswith("/static/vendor/"):
            resp.headers["Cache-Control"] = "no-cache"      # always check for a newer version after upgrades
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/login")
    async def login_form():
        if not nm.auth.enabled:
            return RedirectResponse("/", 303)
        return login_page()

    @app.post("/login")
    async def login(request: Request):
        ip = request.client.host if request.client else "?"
        if nm.auth.throttled(ip):
            return login_page("Too many attempts. Wait 5 minutes and try again.", 429)
        raw = await read_capped(request, 8192)       # a sign-in form is tiny; never buffer more than that before checking it
        if raw is None:
            return login_page("That sign-in request was too large.", 413)
        form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        user = form.get("user", [""])[0]
        pw = form.get("password", [""])[0]
        if not await asyncio.to_thread(nm.auth.check, user, pw):      # the password hash is slow on purpose, so keep it off the event loop
            nm.auth.failed(ip)
            await asyncio.sleep(1)
            return login_page("Wrong username or password.", 401)
        resp = RedirectResponse("/", 303)
        resp.set_cookie("nm_session", nm.auth.make_session(user), httponly=True, samesite="strict",
                        secure=secure_cookie, max_age=14 * 86400)
        return resp

    @app.get("/logout")
    async def logout(request: Request):
        # Signing out ends every session, so a copied cookie stops working too. Only a signed-in browser can do it.
        if nm.auth.verify(request.cookies.get("nm_session")):
            await asyncio.to_thread(nm.auth.sign_out_everywhere)
        resp = RedirectResponse("/login" if nm.auth.enabled else "/", 303)
        resp.delete_cookie("nm_session")
        return resp

    app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

    @app.get("/favicon.ico")
    async def favicon():
        return FileResponse(BASE / "static" / "icons" / "favicon.ico", media_type="image/x-icon",
                            headers={"Cache-Control": "max-age=604800"})

    @app.get("/")
    async def index():
        # Version-stamp our own files so a browser never mixes cached files from an older release.
        html = (BASE / "static" / "index.html").read_text()
        html = re.sub(r'(/static/(?!vendor/)[\w./-]+\.(?:css|js))(")', rf'\1?v={VERSION}\2', html)
        return HTMLResponse(html, headers={"Cache-Control": "no-cache"})

    @app.get("/api/devices")
    async def devices():
        return nm.snapshot()

    def get_dev(key: str):
        return nm.devices.get(key)

    @app.post("/api/devices/{key}")
    async def update_device(key: str, request: Request):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        said = []                               # what you changed, for the device's timeline
        if "name" in body and clean_text(str(body["name"]), 64) != d.get("name", ""):
            d["name"] = clean_text(str(body["name"]), 64)
            said.append(f"renamed it to \"{d['name']}\"" if d["name"] else "cleared its display name")
        if "notes" in body:
            d["notes"] = str(body["notes"])[:2000]
        if "type" in body:
            t = str(body["type"])[:32] if body["type"] != "auto" else ""
            if t and not re.fullmatch(r"[a-z0-9_-]{1,32}", t):
                return JSONResponse({"error": "Unknown device type"}, 400)
            if t != d.get("type_override", ""):
                said.append(f"set its type to {t}" if t else "set its type back to auto-detect")
            d["type_override"] = t
        if "os" in body:
            o = "" if body["os"] in ("auto", "", None) else str(body["os"])[:40]
            if o and o not in OS_CHOICES:
                return JSONResponse({"error": "Unknown operating system"}, 400)
            if o != d.get("os_override", ""):
                d["os_override"] = o
                if o:
                    apply_os_override(d)
                    nm.reclassify(d)
                    said.append(f"set its operating system to {o}")
                else:
                    nm.enqueue(key)                 # scan again to get the detected OS back
                    said.append("set its operating system back to auto-detect")
        words = {"trusted": ("marked it trusted", "marked it not trusted"), "watched": ("started watching it", "stopped watching it"),
                 "scans_ok": ("allowed it to scan the network", "stopped allowing it to scan"),
                 "thorough": ("turned on thorough scans", "turned off thorough scans"),
                 "honeypot": ("marked it as a honeypot", "marked it as not a honeypot"),
                 "muted": ("muted its notifications", "turned its notifications back on")}
        for flag in ("trusted", "watched", "scans_ok", "thorough", "honeypot", "muted"):
            if flag in body:
                if bool(body[flag]) != bool(d.get(flag)):
                    said.append(words[flag][0 if body[flag] else 1])
                d[flag] = bool(body[flag])
        if body.get("thorough"):
            nm.enqueue(key)                     # run the thorough scan now
        if "dismiss" in body:
            d["dismissed"] = sorted(set(d.get("dismissed", [])) | {str(body["dismiss"])[:300]})[:50]
            said.append(f"accepted the risk: {str(body['dismiss'])[:120]}")
        if "undismiss" in body:
            d["dismissed"] = [x for x in d.get("dismissed", []) if x != str(body["undismiss"])]
            said.append(f"asked to be warned again: {str(body['undismiss'])[:120]}")
        if said:
            nm.event("you", d, "You " + "; ".join(said), feed=False)
        nm.reclassify(d)
        if "honeypot" in body:                  # drop what was learned from its lure traffic now, not at the next tick
            await asyncio.to_thread(nm.smart.mark_honeypots)
        nm.save()
        await nm.broadcast()
        return d

    @app.post("/api/devices/{key}/rescan")
    async def rescan(key: str):
        if not get_dev(key):
            return JSONResponse({"error": "Device not found"}, 404)
        nm.enqueue(key)
        return {"queued": True}

    @app.post("/api/devices/{key}/wake")
    async def wake(key: str):
        d = get_dev(key)
        if not d or not d.get("mac"):
            return JSONResponse({"error": "This device has no MAC address to wake"}, 400)
        if not nm.args.demo:
            await asyncio.to_thread(wake_on_lan, d["mac"], nm.broadcast_addr)
        return {"sent": True}

    @app.get("/api/devices/{key}/history")
    async def history(key: str, hours: int = 24):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        hours = max(1, min(hours, 168))
        return await asyncio.to_thread(nm.history.query, key, d["first_seen"], hours, 96)

    @app.get("/api/devices/{key}/timeline")
    async def device_timeline(key: str, days: int = 30, limit: int = 300):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        days = max(1, min(days, 90))
        limit = max(10, min(limit, 1000))

        def build():
            items = nm.timeline.query(key, days, limit)
            # threats seen inside the network (ARP spoofing, scans, honeypot hits...) live in their own table
            since = time.time() - days * 86400
            for ev in nm.local.for_device(d["ip"], d.get("mac", "")):
                if ev["t"] < since:
                    continue
                role = "from" if ev.get("src_id") == key or (ev.get("mac") and ev["mac"] == d.get("mac")) else "against"
                items.append({"t": ev["t"], "kind": "threat", "group": "security",
                              "level": "bad" if ev["severity"] == "high" else "warn",
                              "text": f"{ev['title']} ({role} this device): {ev['detail']}"[:400]})
            items.sort(key=lambda x: -x["t"])
            return {"items": items[:limit], "days": days, "first_seen": d.get("first_seen")}
        return await asyncio.to_thread(build)

    @app.delete("/api/devices/{key}")
    async def forget(key: str):
        nm.devices.pop(key, None)
        nm.history.forget(key)
        nm.timeline.forget(key)
        await asyncio.to_thread(nm.smart.forget, key)
        nm.save()
        await nm.broadcast()
        return {"deleted": True}

    # ---- smart detection: fingerprints, baselines, incidents
    @app.get("/api/smart")
    async def smart_status():
        return await asyncio.to_thread(nm.smart.status)

    @app.get("/api/devices/{key}/smart")
    async def device_smart(key: str):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)

        def build():
            return {"fp": d.get("fp") or {}, "baseline": nm.smart.baseline.device(d),
                    "incidents": [{k: i[k] for k in ("id", "score", "severity", "status", "opened", "updated", "count")}
                                  for i in nm.smart.triage.for_device(key)]}
        return await asyncio.to_thread(build)

    @app.post("/api/smart/anomalies/{aid}/normal")
    async def anomaly_normal(aid: int):
        r = await asyncio.to_thread(nm.smart.baseline.mark_normal, aid)
        if not r:
            return JSONResponse({"error": "Anomaly not found"}, 404)
        d = get_dev(r["dev"])
        if d:
            nm.event("scan", d, f"Marked as normal: {r['kind']} {r['key']}".strip(), "info", feed=False)
        # incidents that counted it are rescored without it
        def rescore():
            with nm.smart.lock:
                ids = [i for (i,) in nm.smart.db.execute("SELECT DISTINCT inc FROM tr_sig WHERE ref LIKE 'anom:%' "
                                                         "AND inc > 0 AND inc IN (SELECT id FROM tr_inc WHERE dev = ?)",
                                                         (r["dev"],))]
            for i in ids:
                nm.smart.triage.rescore(i)
        await asyncio.to_thread(rescore)
        return {"ok": True, **r}

    @app.get("/api/incidents")
    async def incidents(status: str = "open", limit: int = 50):
        if status not in ("open", "resolved", "dismissed", "closed", "all"):
            status = "open"
        return {"items": await asyncio.to_thread(nm.smart.triage.list, status, max(1, min(limit, 200)))}

    @app.get("/api/incidents/{iid}")
    async def incident(iid: int):
        i = await asyncio.to_thread(nm.smart.triage.get, iid)
        return i or JSONResponse({"error": "Incident not found"}, 404)

    @app.post("/api/incidents/{iid}")
    async def incident_update(iid: int, request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not await asyncio.to_thread(nm.smart.triage.set_status, iid, str(body.get("status", ""))):
            return JSONResponse({"error": "Unknown incident or status"}, 400)
        return {"ok": True}

    @app.post("/api/incidents/{iid}/explain")
    async def incident_explain(iid: int, request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = {}
        model = str((body or {}).get("model", ""))[:120] if isinstance(body, dict) else ""
        return await asyncio.to_thread(nm.smart.triage.explain, iid, model)

    @app.post("/api/trust-all")
    async def trust_all():
        for d in nm.devices.values():
            d["trusted"] = True
        nm.save()
        await nm.broadcast()
        return {"trusted": len(nm.devices)}

    @app.post("/api/layout")
    async def save_layout(request: Request):
        body = await request.json()
        try:
            pos = body.get("positions") or {}
            layout = {str(k): {"x": float(v["x"]), "y": float(v["y"])} for k, v in pos.items()}
        except (AttributeError, KeyError, TypeError, ValueError):
            return JSONResponse({"error": "Expected positions as {id: {x, y}}"}, 400)
        nm.settings["layout"] = layout
        nm.save_settings()
        await nm.broadcast()
        return {"saved": len(nm.settings["layout"])}

    @app.get("/api/settings")
    async def get_settings():
        return alerts.masked(nm.settings)

    @app.post("/api/settings")
    async def set_settings(request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        ov_update = body.get("openvas") if isinstance(body.get("openvas"), dict) else {}
        remote_update = ov_update.get("remote") if isinstance(ov_update.get("remote"), dict) else {}
        old_remote = (nm.settings.get("openvas") or {}).get("remote") or {}
        active_openvas = any(row.get("status") in ("Requested", "Queued", "Running", "New")
                             for row in nm.openvas.scans.values())
        changes_scanner = any(k in remote_update and remote_update.get(k) != old_remote.get(k)
                              for k in ("enabled", "host", "ssh_user", "ssh_port", "gmp_port", "username"))
        if active_openvas and changes_scanner:
            return JSONResponse({"error": "Finish or stop queued/running OpenVAS scans before changing scanner connection settings."}, 409)
        nm.settings = {**alerts.apply_update(nm.settings, body),
                       "layout": nm.settings.get("layout", {})}
        nm.openvas.ready_cache = (0.0, None)
        if "hypervisors" in body:
            nm.topology.hypervisor_status["t"] = 0
        nm.save_settings()
        await asyncio.to_thread(nm.threats.clean_noise)     # drop stored late replies if the filter is on
        return alerts.masked(nm.settings)

    def backup_keep() -> int:
        try:
            return max(0, min(100, int((nm.settings.get("backup") or {}).get("keep", 0))))
        except (TypeError, ValueError):
            return 0

    @app.get("/api/backups")
    async def get_backups():
        return {"backups": list_backup_archives(), "location": str(BACKUP_DIR), "keep": backup_keep()}

    @app.post("/api/backups")
    async def create_backup():
        if nm.args.demo:
            return JSONResponse({"error": "Backups are unavailable in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login in Settings > Login before creating backups. They may contain credentials and network history."}, 403)
        if not IS_ROOT:
            return JSONResponse({"error": "LanPulse must run with administrator rights to back up its data."}, 403)
        tool = BASE / "tools" / "lanpulse_backup.py"
        if not tool.is_file():
            return JSONResponse({"error": "The backup utility is missing. Update or reinstall LanPulse."}, 503)
        try:
            result = await asyncio.to_thread(
                subprocess.run, [sys.executable, str(tool), "backup"],
                capture_output=True, text=True, timeout=600, check=False)
        except subprocess.TimeoutExpired:
            return JSONResponse({"error": "The backup took too long. Check the LanPulse service log."}, 504)
        except OSError as exc:
            log.exception("Could not start LanPulse backup")
            return JSONResponse({"error": f"Could not start backup: {exc}"}, 500)
        if result.returncode:
            detail = (result.stderr or result.stdout or "Unknown backup error").strip()[-1200:]
            log.error("LanPulse backup failed: %s", detail)
            status = 409 if "already in progress" in detail.lower() else 500
            return JSONResponse({"error": detail}, status)
        removed = await asyncio.to_thread(prune_backups, backup_keep())      # the "keep the newest N" setting
        backups = list_backup_archives()
        return {"ok": True, "backups": backups, "removed": removed}

    @app.post("/api/backups/keep")
    async def set_backup_keep(request: Request):
        """How many backups to keep. 0 keeps all of them. Older ones are deleted at once and after each new backup."""
        if nm.args.demo:
            return JSONResponse({"error": "Backups are unavailable in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login in Settings > Login before changing backups."}, 403)
        try:
            body = await request.json()
            keep = int(body.get("keep", 0))
        except (ValueError, TypeError, AttributeError):
            return JSONResponse({"error": "Expected {\"keep\": number}"}, 400)
        if keep != 0 and not 1 <= keep <= 100:
            return JSONResponse({"error": "Keep between 1 and 100 backups, or 0 to keep all."}, 400)
        nm.settings["backup"] = {"keep": keep}
        nm.save_settings()
        removed = await asyncio.to_thread(prune_backups, keep)
        return {"ok": True, "keep": keep, "removed": removed, "backups": list_backup_archives()}

    @app.delete("/api/backups/{name}")
    async def remove_backup(name: str):
        if nm.args.demo:
            return JSONResponse({"error": "Backups are unavailable in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login in Settings > Login before deleting backups."}, 403)
        try:
            await asyncio.to_thread(delete_backup_archive, name)
        except (ValueError, FileNotFoundError):
            return JSONResponse({"error": "Backup not found."}, 404)
        except OSError as exc:
            log.warning("Could not delete backup %s: %s", name, exc)
            return JSONResponse({"error": f"Could not delete it: {exc.strerror or exc}"}, 500)
        log.info("Backup %s deleted from the dashboard", name)
        return {"ok": True, "backups": list_backup_archives()}

    @app.get("/api/backups/{name}")
    async def download_backup(name: str):
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login in Settings > Login before downloading backups. They may contain credentials and network history."}, 403)
        try:
            archive = backup_archive_path(name)
        except ValueError:
            return JSONResponse({"error": "Backup not found."}, 404)
        return FileResponse(archive, media_type="application/gzip", filename=archive.name)

    @app.post("/api/settings/test/{channel}")
    async def test_channel(channel: str):
        if channel not in nm.settings["channels"]:
            return JSONResponse({"error": "Unknown channel"}, 404)
        if nm.args.demo:
            return {"ok": True}
        err = await asyncio.to_thread(alerts.send_one, nm.settings, channel, "Test alert",
                                      "LanPulse alerts are working.", 3, {"rule": "test"})
        return {"ok": err is None, "error": err}

    @app.post("/api/account")
    async def account(request: Request):
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        if not nm.auth.enabled and not nm.args.demo and (request.client.host if request.client else "") not in ("127.0.0.1", "::1"):
            # Without this, any device on the network could set the first login and take over the dashboard.
            return JSONResponse({"error": "For safety, the first login can only be set on the LanPulse machine itself. Run: "
                                          f"sudo {sys.executable} {BASE / 'app.py'} --data-dir {nm.data_dir} --set-password "
                                          "and then restart LanPulse (sudo systemctl restart lanpulse)."}, 403)
        user = str(body.get("user", "")).strip()
        new = str(body.get("new_password", ""))
        if nm.auth.enabled and not await asyncio.to_thread(nm.auth.check, nm.auth.user, str(body.get("current_password", ""))):
            return JSONResponse({"error": "Current password is wrong."}, 403)
        if not user or len(new) < 8:
            return JSONResponse({"error": "Enter a username and a password of at least 8 characters."}, 400)
        await asyncio.to_thread(nm.auth.set_password, user, new)      # the password hash is slow on purpose: keep it off the event loop
        resp = JSONResponse({"ok": True})
        resp.set_cookie("nm_session", nm.auth.make_session(user), httponly=True, samesite="strict",
                        secure=secure_cookie, max_age=14 * 86400)
        await nm.broadcast()
        return resp

    @app.get("/api/export.csv")
    async def export_csv():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["name", "type", "ip", "mac", "vendor", "hostname", "online", "trusted", "watched", "os",
                    "open_ports", "warnings", "first_seen", "last_seen", "notes"])
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""
        for d in sorted(nm.devices.values(), key=lambda d: tuple(int(x) for x in d["ip"].split("."))):
            w.writerow([csv_safe(x) for x in (
                nm.label(d), d["type"], d["ip"], d.get("mac", ""), d.get("vendor", ""), d.get("hostname", ""),
                d["online"], d.get("trusted"), d.get("watched"), d.get("os", ""),
                " ".join(str(p["port"]) for p in d.get("ports", [])),
                " | ".join(f["text"] for f in d.get("findings", [])),
                fmt(d["first_seen"]), fmt(d["last_seen"]), d.get("notes", ""))])
        name = time.strftime("lanpulse-%Y%m%d-%H%M.csv")
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/threats/summary")
    async def threat_summary(hours: int = 24):
        return await asyncio.to_thread(nm.threats.summary, max(1, min(hours, 720)))

    @app.get("/api/threats/ip/{ip}")
    async def threat_ip(ip: str):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        return await asyncio.to_thread(nm.threats.investigate, ip)


    @app.post("/api/threats/ip/{ip}/ai")
    async def threat_ip_ai(ip: str, request: Request):
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        try:
            body = await request.json()
        except Exception:
            body = None
        question = str(body.get("question", ""))[:500] if isinstance(body, dict) else ""
        model = str(body.get("model", ""))[:120] if isinstance(body, dict) else ""
        if isinstance(body, dict) and body.get("stop"):
            return await asyncio.to_thread(analyst.stop_ip_investigation, ip)
        if isinstance(body, dict) and body.get("finish"):
            return await asyncio.to_thread(analyst.finish_ip_investigation, ip)
        if isinstance(body, dict) and body.get("background"):
            # Runs in the background and is polled, so a slow local model shows progress instead of a spinner
            # and the browser's request never times out.
            r = await asyncio.to_thread(analyst.start_ip_investigation, nm, ip, question, model)
            return JSONResponse(r, 400) if r.get("error") and not r.get("consent_required") else r
        return await asyncio.to_thread(analyst.investigate_ip, nm, ip, question, model)

    @app.get("/api/threats/ip/{ip}/ai")
    async def threat_ip_ai_progress(ip: str):
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        return analyst.ip_investigation(ip)

    @app.post("/api/scans/authorized-public")
    async def authorized_public_scan(request: Request):
        """Start a bounded scan of a manually entered public IPv4 address with explicit authorization."""
        if nm.args.demo:
            return JSONResponse({"error": "Active scans are disabled in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a LanPulse dashboard login before launching public scans."}, 403)
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict) or body.get("authorized") is not True:
            return JSONResponse({"error": "Confirm that you own or are explicitly authorized to test this target."}, 400)
        try:
            from public_scans import validate_public_ipv4
            target = validate_public_ipv4(body.get("target", ""))
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, 400)
        scanner = str(body.get("scanner") or "").lower()
        if scanner not in ("nmap", "openvas"):
            return JSONResponse({"error": "Choose Nmap or OpenVAS."}, 400)
        async with public_scan_lock:
            nmap_active = any(s.get("status") in ("Requested", "Running") for s in nm.public_scans.list())
            openvas_active = any(s.get("public") and s.get("status") in ("Requested", "Queued", "Running", "New")
                                 for s in nm.openvas.scans.values())
            if nmap_active or openvas_active:
                return JSONResponse({"error": "An authorized public scan is already queued or running. Wait for it to finish first."}, 409)
            if scanner == "nmap":
                actor = nm.auth.verify(request.cookies.get("nm_session")) or nm.auth.user or "dashboard-admin"
                record, error = await asyncio.to_thread(nm.public_scans.start_nmap, target, actor)
                if error:
                    return JSONResponse({"error": error}, 400)
                log.info("Authorized public Nmap scan requested for %s", target)
                return {"ok": True, "scan": record}
            if not nm.openvas.cfg().get("enabled"):
                return JSONResponse({"error": "Enable OpenVAS in Settings > Scanner first."}, 400)
            previous = nm.openvas.scans.get(target) or {}
            previous_started = int(previous.get("started") or 0)
            cooldown = 3600 - (int(time.time()) - previous_started)
            if previous_started and cooldown > 0:
                return JSONResponse({"error": f"This target was scanned recently. Try again in about {max(1, (cooldown + 59) // 60)} minute(s)."}, 429)
            error = await asyncio.to_thread(nm.openvas.start_scan, target, True)
            if error:
                return JSONResponse({"error": error}, 400)
            actor = nm.auth.verify(request.cookies.get("nm_session")) or nm.auth.user or "dashboard-admin"
            audit = nm.openvas.scans.get(target)
            if audit is not None:
                audit.update({"authorized_by": actor[:80], "authorized_at": int(time.time()),
                              "authorization_attestation": "User confirmed ownership or explicit authorization in dashboard"})
                nm.openvas._save()
            log.info("Authorized public OpenVAS scan requested for %s by %s", target, actor)
        return {"ok": True, "scanner": "openvas", "target": target, "status": "Requested"}

    @app.post("/api/scans/authorized-public/delete")
    async def authorized_public_scans_delete(request: Request):
        """Delete finished public-scan history. Queued and running scans are never deleted."""
        if nm.args.demo:
            return JSONResponse({"error": "Active scans are disabled in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a LanPulse dashboard login before managing public scans."}, 403)
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected all_finished or a list of items."}, 400)
        if body.get("all_finished") is True:
            nmap_ids = ov_ips = None
        else:
            items = body.get("items")
            if not isinstance(items, list) or not items or len(items) > 200 or not all(isinstance(i, dict) for i in items):
                return JSONResponse({"error": "Choose scans to delete."}, 400)
            nmap_ids = {str(i.get("key"))[:40] for i in items if i.get("scanner") == "nmap"}
            ov_ips = {str(i.get("key"))[:45] for i in items if i.get("scanner") == "openvas"}
        actor = nm.auth.verify(request.cookies.get("nm_session")) or nm.auth.user or "dashboard-admin"
        async with public_scan_lock:
            removed = await asyncio.to_thread(nm.public_scans.delete, nmap_ids)
            removed += await asyncio.to_thread(nm.openvas.delete_public, ov_ips)
        log.info("Authorized public scan history: %d finished scan(s) deleted by %s", removed, actor)
        return {"ok": True, "removed": removed}

    @app.get("/api/scans/authorized-public")
    async def authorized_public_scans():
        # Read persisted in-memory scan records directly; do not make a GMP/OpenVAS network call
        # just to refresh the Threat Map panel.
        openvas_scans = [{"ip": ip, "target": ip, "scanner": "openvas", **s}
                         for ip, s in nm.openvas.scans.items() if s.get("public")]
        return {"nmap": nm.public_scans.list(), "openvas": openvas_scans}

    @app.post("/api/threats/ip/{ip}/scan")
    async def threat_ip_scan(ip: str, request: Request):
        """Launch a user-approved scan only against a private LAN device reached by this threat source."""
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return JSONResponse({"error": "Not a valid threat IP address."}, 400)
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected scanner and target fields."}, 400)
        scanner = str(body.get("scanner") or "").lower()
        target = str(body.get("target") or "").strip()
        if scanner not in ("nmap", "openvas"):
            return JSONResponse({"error": "Choose Nmap or OpenVAS."}, 400)
        try:
            address = ipaddress.ip_address(target)
        except ValueError:
            return JSONResponse({"error": "Target must be a valid IP address."}, 400)
        if not address.is_private or address.is_loopback or address.is_link_local or address.is_multicast:
            return JSONResponse({"error": "AI-assisted scans are limited to private LAN devices. Public threat-source IPs are not scanned."}, 403)
        if nm.args.demo:
            return JSONResponse({"error": "Active scans are disabled in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a LanPulse dashboard login before launching AI-assisted scans."}, 403)

        investigation = await asyncio.to_thread(nm.threats.investigate, ip)
        linked = next((row for row in (investigation.get("targets") or []) if row.get("lan") == target), None)
        if not linked:
            return JSONResponse({"error": "This LAN device is not listed as a target of the selected threat."}, 403)
        device = next((d for d in nm.devices.values()
                       if d.get("ip") == target and d.get("id") == linked.get("id")), None)
        if not device or device.get("is_self") or not device.get("online"):
            return JSONResponse({"error": "The affected device is not an online, scannable LAN device."}, 400)
        conflict = nm.local.conflict_for(target)
        if conflict:
            return JSONResponse({"error": f"{target} has an IP conflict ({', '.join(conflict)}); scanning is blocked."}, 409)

        if scanner == "nmap":
            if not nm.meta.get("nmap"):
                return JSONResponse({"error": "Nmap is not available on this LanPulse server."}, 400)
            try:
                nm.enqueue(device["id"])
            except Exception as exc:
                log.warning("AI-assisted Nmap queue failed for %s: %s", target, exc)
                return JSONResponse({"error": "Could not queue the Nmap scan; check the scanner queue and try again."}, 429)
        else:
            if not nm.openvas.cfg().get("enabled"):
                return JSONResponse({"error": "Enable OpenVAS in Settings > Scanner first."}, 400)
            error = await asyncio.to_thread(nm.openvas.start_scan, target)
            if error:
                return JSONResponse({"error": error}, 400)

        nm.event("you", device, f"AI-assisted {scanner.upper()} scan requested for {target} after threat investigation of {ip}", feed=False)
        return {"ok": True, "scanner": scanner, "target": target, "device": nm.label(device)}

    @app.get("/api/threats/ip/{ip}/context")
    async def threat_ip_context(ip: str):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        return await asyncio.to_thread(nm.threats.ip_context, ip)

    @app.get("/api/threats/ip/{ip}/extra")
    async def threat_ip_extra(ip: str):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        return await asyncio.to_thread(nm.threats.ip_extra, ip)

    @app.get("/api/export/iocs.txt")
    async def export_iocs(reached: int = 0, hours: int = 168):
        """The attacker IPs as a plain block list (one per line). reached=1 limits it to IPs that got through to a
        LAN device. For your own firewall or to share as indicators of compromise."""
        def build():
            s = nm.threats.summary(max(1, min(hours, 720)))
            reached_set = nm.threats.reached_ips(hours) if reached else set()
            ips = []
            for a in s.get("attackers", []):
                ip = a.get("ip", "")
                try:
                    ipaddress.ip_address(ip)       # only real addresses in the block list
                except ValueError:
                    continue
                if not reached or ip in reached_set:
                    ips.append(ip)
            header = [f"# LanPulse attacker IPs — {time.strftime('%Y-%m-%d %H:%M')}",
                      f"# {'reached a LAN device' if reached else 'all sources'}, last {min(hours,720)}h, {len(ips)} addresses", ""]
            return "\n".join(header + ips) + "\n"
        return _download(await asyncio.to_thread(build), "text/plain", "lanpulse-iocs.txt")

    # ---- updates (Settings > Update). The sandboxed web app only stages the file; a root-only helper installs it.
    import updater
    upd_dir = Path(nm.data_dir) / "update"
    updater_unit = Path(UPDATER_UNIT)

    staged_cache: dict = {}

    def update_state() -> dict:
        out = {"current": VERSION, "updater": updater_unit.exists() and not nm.args.demo, "login": nm.auth.enabled,
               "state": "", "message": "", "staged": None, "log": ""}
        try:
            st = json.loads((upd_dir / "status.json").read_text())
            out["state"], out["message"], out["state_t"] = st.get("state", ""), st.get("message", ""), st.get("t", 0)
        except (OSError, ValueError):
            pass
        # The updater writes "installing", then "done" once LanPulse is back. If "done" never arrived (older
        # updaters could lose their last step), work it out here instead of showing "Installing" forever.
        if out["state"] in ("installing", "queued") and not (upd_dir / "request").exists():
            began = out.get("state_t") or 0
            fixed = None
            if out["state"] == "installing" and STARTED > began:
                if time.time() - STARTED > 90:                 # we restarted after it began and have been up a while
                    fixed = ("done", "Update installed.")
            elif time.time() - began > 25 * 60:
                fixed = ("failed", "The updater stopped without reporting back. Check the log below.")
            if fixed:
                out["state"], out["message"] = fixed
                try:
                    tmp = upd_dir / "status.json.tmp"
                    tmp.write_text(json.dumps({"state": fixed[0], "message": fixed[1], "t": int(time.time())}))
                    tmp.replace(upd_dir / "status.json")
                    out["state_t"] = int(time.time())
                except OSError:
                    pass
        if (upd_dir / "request").exists() and out["state"] not in ("installing",):
            out["state"], out["message"] = "queued", "Waiting for the updater to start…"
        z = upd_dir / "incoming.zip"
        if z.exists() and out["state"] not in ("installing", "queued"):
            try:
                zs = z.stat()
                sig = (zs.st_mtime_ns, zs.st_size)
                if staged_cache.get("sig") != sig:          # only re-read and re-hash the zip when the file changed
                    staged_cache.clear()
                    staged_cache.update(sig=sig, info=check_update_zip(z))
                staged = dict(staged_cache["info"])
                checksum = (upd_dir / "incoming.zip.sha256").read_text().strip().split()
                if len(checksum) != 2 or checksum[0] != staged["sha256"] or checksum[1] != "incoming.zip":
                    raise ValueError("Staged update checksum is missing or does not match.")
                prov = updater.read_json(upd_dir / "incoming.json")
                if prov.get("sha256") == staged["sha256"]:
                    staged.update(verified=prov.get("verified", ""), verified_by=prov.get("source", ""),
                                  verify_note=prov.get("note", ""))
                out["staged"] = staged
            except (ValueError, OSError):
                out["staged"] = None
        try:
            out["log"] = "\n".join((upd_dir / "log.txt").read_text(errors="replace").splitlines()[-40:])
        except OSError:
            pass
        out["outcome"] = updater.outcome(out["state"], out["message"])
        out["attempt"] = updater.settle_attempt(upd_dir, out["state"], out["message"])
        out["check"] = updater.load_check(upd_dir)
        auto = updater.load_auto(upd_dir)
        out["auto"] = {"mode": auto["mode"], "note": auto["note"], "note_t": auto["note_t"]}
        out["notes_url"] = releases_mod().notes_url(VERSION)
        if out["check"].get("version"):
            out["check"]["notes_url"] = releases_mod().notes_url(out["check"]["version"])
            out["check"]["newer"] = version_tuple(out["check"]["version"]) > version_tuple(VERSION)
        return out

    def releases_mod():
        import releases
        return releases

    def update_blocker() -> str:
        """Why an install can't be started from the dashboard, in a few words ('' when it can)."""
        if nm.args.demo:
            return "updates are turned off in demo mode"
        if not nm.auth.enabled:
            return "set a login first (Login tab)"
        if not updater_unit.exists():
            return "the updater isn't installed yet (run install.sh once from the terminal)"
        return ""

    def update_refusal():
        if nm.args.demo:
            return JSONResponse({"error": "Updates are turned off in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a login first (Login tab). Updates run with administrator rights, "
                                          "so LanPulse only allows them when the dashboard is password protected."}, 403)
        if not updater_unit.exists():
            return JSONResponse({"error": "The updater isn't installed yet. Install this version once from the "
                                          "terminal with install.sh; after that, updates work from here."}, 400)
        return None

    def stage_file(tmp: Path, info: dict, verified: str, source: str = "", note: str = "") -> None:
        """Move a checked zip into the staging slot, with the checksum file the root updater verifies again."""
        tmp.replace(upd_dir / "incoming.zip")
        (upd_dir / "incoming.zip.sha256.tmp").write_text(f"{info['sha256']}  incoming.zip\n")
        (upd_dir / "incoming.zip.sha256.tmp").replace(upd_dir / "incoming.zip.sha256")
        updater.write_json(upd_dir / "incoming.json", {"sha256": info["sha256"], "version": info["version"],
                                                         "verified": verified, "source": source, "note": note})
        (upd_dir / "status.json").unlink(missing_ok=True)

    def fetch_latest() -> dict:
        """Download the newest release into the staging slot (checked against the checksum published with it).
        Returns the release info; raises ValueError / OSError with a message on failure."""
        releases = releases_mod()
        rel = releases.latest(VERSION, True)
        updater.record_check(upd_dir, rel, "download")
        if rel.get("error"):
            raise ConnectionError(rel["error"])
        if not rel.get("asset_url"):
            raise FileNotFoundError("The latest release has no lanpulse.zip attached.")
        upd_dir.mkdir(parents=True, exist_ok=True)
        tmp = upd_dir / "upload.part"
        try:
            releases.download(rel["asset_url"], tmp, UPDATE_MAX_BYTES, rel["sha256"])
            info = check_update_zip(tmp)
            if info["sha256"] != rel["sha256"]:
                raise ValueError("The downloaded release failed SHA-256 verification.")
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        stage_file(tmp, info, "published", rel.get("source", ""))
        return {**rel, **info}

    def queue_install(how: str):
        staged = update_state().get("staged")
        if not staged:
            return None
        updater.record_attempt(upd_dir, VERSION, staged["version"], how)
        (upd_dir / "status.json").write_text(json.dumps({"state": "queued", "message": "Starting the updater…",
                                                         "t": time.time()}))
        (upd_dir / "request").write_text(json.dumps({"t": time.time()}))
        log.info("Update to %s requested (%s)", staged["version"], how)
        return staged

    @app.get("/api/update")
    async def update_status():
        return await asyncio.to_thread(update_state)

    @app.post("/api/update/upload")
    async def update_upload(request: Request):
        if (r := update_refusal()):
            return r
        expected = (request.headers.get("x-lanpulse-sha256") or "").strip().lower()
        if expected and not re.fullmatch(r"[a-f0-9]{64}", expected):
            return JSONResponse({"error": "That .sha256 file doesn't contain a SHA-256 checksum."}, 400)
        upd_dir.mkdir(parents=True, exist_ok=True)
        tmp = upd_dir / "upload.part"
        size = 0
        with open(tmp, "wb") as f:
            async for chunk in request.stream():
                size += len(chunk)
                if size > UPDATE_MAX_BYTES:
                    f.close()
                    tmp.unlink(missing_ok=True)
                    return JSONResponse({"error": "That file is too big for a LanPulse update."}, 413)
                f.write(chunk)
        try:
            info = await asyncio.to_thread(check_update_zip, tmp)
            if expected and info["sha256"] != expected:
                raise ValueError("The zip doesn't match the .sha256 file you chose, so it wasn't staged. "
                                 "The download may be damaged or the two files are from different versions.")
            # A published version must match what was published for it, whatever .sha256 came along.
            pub = await asyncio.to_thread(releases_mod().published_sha256, info["version"])
            if pub.get("sha256") and pub["sha256"] != info["sha256"]:
                raise ValueError(f"This zip says it is v{info['version']}, but it doesn't match the checksum published "
                                 f"on {pub['source']} for that version, so it wasn't staged. Download the release again "
                                 "from the release page.")
        except ValueError as e:
            tmp.unlink(missing_ok=True)
            return JSONResponse({"error": str(e)}, 400)
        if pub.get("sha256"):
            verified, source, note = "published", pub["source"], ""
        elif expected:
            verified, source, note = "sha256_file", "", ""
        elif pub.get("error"):
            verified, source, note = "", "", "GitHub and GitLab couldn't be reached to compare it with a published release."
        else:
            verified, source, note = "", "", f"v{info['version']} isn't a published release and no .sha256 file came with it."
        stage_file(tmp, info, verified, source, note)
        cmp = (version_tuple(info["version"]) > version_tuple(VERSION)) - (version_tuple(info["version"]) < version_tuple(VERSION))
        return {**info, "current": VERSION, "kind": {1: "newer", 0: "same", -1: "older"}[cmp],
                "verified": verified, "verified_by": source, "verify_note": note}

    @app.get("/api/update/check")
    async def update_check(force: bool = False):
        rel = await asyncio.to_thread(releases_mod().latest, VERSION, force)
        updater.record_check(upd_dir, rel, "manual")
        if rel.get("version"):
            rel["notes_url"] = releases_mod().notes_url(rel["version"])
        rel["checked_t"] = int(time.time())
        return rel

    @app.post("/api/update/fetch")
    async def update_fetch():
        """Download the newest release (GitLab, or GitHub as a fallback) into the same staging slot an upload uses; installing still needs a click."""
        if (r := update_refusal()):
            return r
        try:
            await asyncio.to_thread(fetch_latest)
        except ConnectionError as e:
            return JSONResponse({"error": str(e)}, 502)
        except FileNotFoundError as e:
            return JSONResponse({"error": str(e)}, 404)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        except Exception as e:
            return JSONResponse({"error": f"Couldn't download the release ({e.__class__.__name__})."}, 502)
        return update_state()

    @app.post("/api/update/apply")
    async def update_apply():
        if (r := update_refusal()):
            return r
        if not await asyncio.to_thread(queue_install, "manual"):
            return JSONResponse({"error": "The staged update is missing or failed SHA-256 verification. Upload or download it again."}, 400)
        return update_state()

    @app.post("/api/update/discard")
    async def update_discard():
        for n in ("incoming.zip", "incoming.zip.sha256", "incoming.zip.sha256.tmp", "incoming.json", "upload.part"):
            (upd_dir / n).unlink(missing_ok=True)
        return update_state()

    @app.post("/api/update/auto")
    async def update_auto(request: Request):
        """Automatic updates: off (default), notify (tell me when a release is out) or install (overnight)."""
        body = await request.json()
        mode = str((body or {}).get("mode") or "")
        if mode not in updater.AUTO_MODES:
            return JSONResponse({"error": "Choose Off, Notify or Install."}, 400)
        if mode == "install" and (r := update_refusal()):
            return r
        if mode != "off" and nm.args.demo:
            return JSONResponse({"error": "Updates are turned off in demo mode."}, 400)
        updater.save_auto(upd_dir, mode=mode, note="")
        log.info("Automatic updates set to %s", mode)
        return update_state()

    def auto_update_tick() -> None:
        auto = updater.load_auto(upd_dir)
        if auto["mode"] == "off":
            return
        check = updater.load_check(upd_dir)
        if time.time() - (check.get("t") or 0) > updater.CHECK_EVERY or (check.get("error") and time.time() - check.get("t", 0) > 3600):
            check = updater.record_check(upd_dir, releases_mod().latest(VERSION, True), "automatic")
        latest = check.get("version", "")
        newer = bool(latest) and version_tuple(latest) > version_tuple(VERSION)
        st = update_state()
        staged = st.get("staged") or {}
        # A staged file only counts as "the same release" when it was checked against that release's published checksum
        staged_version = staged.get("version", "") if staged.get("verified") == "published" else (
            f"{staged['version']} (not checked against a published release)" if staged else "")
        action, why = updater.auto_decision(
            auto["mode"], newer, latest, blocked=update_blocker(), busy=st["state"] in ("installing", "queued"),
            staged_version=staged_version, attempt=st.get("attempt") or {},
            notified=auto["notified"], hour=time.localtime().tm_hour)
        if action == "notify":
            updater.save_auto(upd_dir, notified=latest, note=why)
            send_update_alert(f"LanPulse v{latest} is available",
                              f"You're on v{VERSION}. Install it in Settings > Update.\n{releases_mod().notes_url(latest)}")
            return
        if action != "install":
            if why != auto["note"]:
                updater.save_auto(upd_dir, note=why)
            return
        try:
            if staged_version != latest:
                fetch_latest()
        except Exception as e:
            updater.save_auto(upd_dir, note=f"Couldn't download v{latest} automatically: {e}")
            log.warning("automatic update: download failed: %s", e)
            return
        if queue_install("automatic"):
            updater.save_auto(upd_dir, note=f"Installing v{latest} automatically.", notified=latest)
            send_update_alert(f"Installing LanPulse v{latest}",
                              f"Automatic update from v{VERSION}. LanPulse restarts in a minute or two; if anything "
                              "goes wrong the previous version is restored.")

    def send_update_alert(title: str, msg: str) -> None:
        if not any(c.get("enabled") for c in nm.settings["channels"].values()):
            return
        task = ALERT_POOL.submit(alerts.send_all, nm.settings, title, msg, 2, {"rule": "update", "key": "update"})
        task.add_done_callback(lambda t: t.exception())

    app.state.auto_update_tick = auto_update_tick      # tests drive it directly

    async def update_auto_loop():
        await asyncio.sleep(90)
        while True:
            try:
                await asyncio.to_thread(auto_update_tick)
            except Exception:
                log.exception("automatic update check")
            await asyncio.sleep(1800)

    # ---- DNS (Pi-hole)
    @app.get("/api/dns")
    async def dns_summary(hours: int = 24, device: str = ""):
        hours = max(1, min(168, hours))
        return await asyncio.to_thread(nm.dns.summary, hours, device[:45])

    @app.post("/api/dns/malware-refresh")
    async def dns_malware_refresh():
        await asyncio.to_thread(nm.dns.refresh_malware, True)
        return {"count": len(nm.dns.malware), "status": nm.dns.malware_status}

    @app.post("/api/dns/test")
    async def dns_test(request: Request):
        body = await request.json()
        cfg = alerts.apply_update(nm.settings, {"dns": body})["dns"]
        return await asyncio.to_thread(nm.dns.test, cfg)

    # ---- vulnerabilities
    @app.get("/api/vulns")
    async def vulns_summary():
        return nm.vulns.summary()

    @app.get("/api/vulns/device/{key}")
    async def vulns_device(key: str):
        return {"items": nm.vulns.for_device(key), "status": nm.vulns.status}

    @app.get("/api/exploits/feed")
    async def exploit_feed(days: int = 7, mine: bool = False, src: str = ""):
        if src and src not in ("metasploit", "exploitdb", "kev", "nvd"):
            return JSONResponse({"error": "Unknown source"}, status_code=400)
        return nm.xfeed.view(days, mine, src)

    @app.post("/api/exploits/feed/refresh")
    async def exploit_feed_refresh():
        if not nm.xfeed.enabled:
            return JSONResponse({"error": "The New exploits feed is turned off in Vulns > Settings."}, status_code=409)
        nm.xfeed.wake.set()
        return {"ok": True}

    @app.post("/api/vulns/refresh")
    async def vulns_refresh():
        nm.vulns.wake.set()
        return {"ok": True}

    # ---- Red Team: ATT&CK mapping, Metasploit hand-off and exports (all built from data already scanned -
    # no new connections to any device). LanPulse generates commands; it never runs an exploit.
    posture_cache: dict = {"t": 0.0, "data": None}

    @app.get("/api/posture")
    async def posture_get(days: int = 30):
        def build():
            now = time.time()
            if posture_cache["data"] and now - posture_cache["t"] < 60:    # recompute at most once a minute
                cur = dict(posture_cache["data"])
            else:
                cur = posture.compute(nm)
                nm.posture.record(cur["score"], cur["grade"])
                posture_cache.update(t=now, data=cur)
            cur["history"] = nm.posture.history(days)
            return cur
        return await asyncio.to_thread(build)

    # ---- AI analyst (read-only; explains what LanPulse already knows, never acts)
    @app.get("/api/ai")
    async def ai_status():
        return analyst.status(nm)

    @app.get("/api/ai/models")
    async def ai_models():
        cfg = analyst._cfg(nm)
        models = await asyncio.to_thread(analyst.list_models, cfg)
        return {"models": models, "current": cfg["model"], "provider": cfg["provider"]}

    @app.post("/api/ai/ask")
    async def ai_ask(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        q = str(body.get("question", ""))[:1000] if isinstance(body, dict) else ""
        model = str(body.get("model", ""))[:120] if isinstance(body, dict) else ""
        return await asyncio.to_thread(analyst.ask, nm, q, model)

    @app.post("/api/ai/test")
    async def ai_test(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        cfg = analyst._cfg(nm)
        if isinstance(body, dict):              # test unsaved values from the form, keeping a saved (masked) key
            for k in ("provider", "base_url", "model", "api_key"):
                v = str(body.get(k) or "").strip()
                if v and v != alerts.MASK:
                    cfg[k] = v
            if "context" in body:                # so the test also loads the model at the chosen context size
                cfg["context"] = body.get("context")
            if cfg["provider"] not in analyst.PROVIDERS:
                return JSONResponse({"error": "Unknown provider"}, 400)
            base, model = analyst.DEFAULTS[cfg["provider"]]
            cfg["base_url"] = (cfg["base_url"] or base).rstrip("/")
            cfg["model"] = cfg["model"] or model
        ok, msg = await asyncio.to_thread(analyst.test, cfg)
        return {"ok": ok, "message": msg}

    @app.get("/api/redteam")
    async def redteam_summary():
        def build():
            return redteam.attack_rows(list(nm.devices.values()), nm.vulns.results, nm.vulns.kev)
        return await asyncio.to_thread(build)

    @app.get("/api/redteam/device/{key}")
    async def redteam_device(key: str):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        findings = nm.vulns.for_device(key)
        score, band = redteam.exploitability(findings, d)
        return {"ip": d["ip"], "name": nm.label(d),
                "techniques": redteam._techs_for_device(d, findings),
                "default_creds": redteam.default_cred_services(d),
                "cleartext": redteam.cleartext_exposures(d),
                "score": score, "band": band,
                "targets": redteam.device_targets(d, findings)}

    def _download(text: str, media: str, filename: str) -> Response:
        safe = re.sub(r"[^A-Za-z0-9._-]", "", filename)[:60] or "lanpulse.txt"
        return Response(text, media_type=media, headers={"Content-Disposition": f'attachment; filename="{safe}"'})

    @app.get("/api/export/nmap.xml")
    async def export_nmap(device: str = ""):
        devs = [get_dev(device)] if device else list(nm.devices.values())
        if device and not devs[0]:
            return JSONResponse({"error": "Device not found"}, 404)
        xml = await asyncio.to_thread(redteam.nmap_xml, [d for d in devs if d])
        return _download(xml, "text/xml", "lanpulse-scan.xml")

    @app.get("/api/export/metasploit.rc")
    async def export_msf(device: str = ""):
        devs = [get_dev(device)] if device else [d for d in nm.devices.values() if not d.get("is_self")]
        if device and not devs[0]:
            return JSONResponse({"error": "Device not found"}, 404)
        pairs = [(d, redteam.device_targets(d, nm.vulns.for_device(d["id"]))) for d in devs if d]
        rc = await asyncio.to_thread(redteam.resource_script, pairs)
        return _download(rc, "text/plain", "lanpulse.rc")

    @app.get("/api/export/report.html")
    async def export_report():
        def build():
            return redteam.report_html(nm, nm.vulns.results, nm.vulns.kev)
        return HTMLResponse(await asyncio.to_thread(build))

    @app.get("/api/report/info")
    async def report_info():
        return {"pdf": reports.pdf_available(),
                "kinds": {k: {"title": v[0], "tab": v[1], "hours": v[2]} for k, v in reports.KINDS.items()}}

    @app.get("/api/report/{name}")
    async def report_get(name: str, hours: int = 168, sha: str = ""):
        """/api/report/<kind>.html or .pdf, built from data LanPulse already holds (no scans, nothing is run).
        honeypot-sample is one captured file's full analysis report and takes ?sha=."""
        kind, _, fmt = name.rpartition(".")
        if fmt not in ("html", "pdf"):
            return JSONResponse({"error": "Unknown report"}, 404)
        if kind == "honeypot-sample":
            sha = sha.strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha) or not await asyncio.to_thread(nm.honeyan.sample_exists, sha):
                return JSONResponse({"error": "That captured file was not found."}, 404)
        elif kind not in reports.KINDS or fmt not in ("html", "pdf"):
            return JSONResponse({"error": "Unknown report"}, 404)
        if fmt == "pdf" and not reports.pdf_available():
            return JSONResponse({"error": "PDF reports need the reportlab package. Run: sudo /opt/lanpulse/venv/bin/pip install reportlab, "
                                          "then restart LanPulse. The HTML report works now and can be saved as PDF from the print dialog."}, 501)

        def build():
            doc = reports.gather_sample(nm, sha) if kind == "honeypot-sample" else reports.gather(nm, kind, hours)
            meta = reports.meta_for(nm, VERSION)
            return reports.render_pdf(doc, meta) if fmt == "pdf" else reports.render_html(doc, meta).encode("utf-8")
        try:
            body = await asyncio.to_thread(build)
        except Exception:
            log.exception("report %s failed", kind)
            return JSONResponse({"error": "The report could not be built. See the LanPulse log."}, 500)
        stamp = time.strftime("%Y%m%d-%H%M")
        if fmt == "pdf":
            return Response(body, media_type="application/pdf",
                            headers={"Content-Disposition": f'attachment; filename="lanpulse-{kind}-{stamp}.pdf"'})
        return Response(body, media_type="text/html; charset=utf-8",
                        headers={"Content-Disposition": f'inline; filename="lanpulse-{kind}-{stamp}.html"'})

    @app.get("/api/export/attack-layer.json")
    async def export_attack_layer():
        def build():
            return json.dumps(redteam.attack_layer(list(nm.devices.values()), nm.vulns.results), indent=2)
        return _download(await asyncio.to_thread(build), "application/json", "lanpulse-attack-layer.json")

    # ---- services (uptime)
    @app.get("/api/services")
    async def services_summary():
        out = await asyncio.to_thread(nm.services.summary)
        out["suggestions"] = nm.services.suggestions()
        return out

    @app.post("/api/services")
    async def services_save(request: Request):
        body = await request.json()
        previous_ids = {c["id"] for c in nm.settings.get("services", {}).get("checks", [])}
        nm.settings = alerts.apply_update(nm.settings, {"services": {"checks": body.get("checks", [])}})
        nm.save_settings()
        keep = {c["id"] for c in nm.settings["services"]["checks"]}
        removed = (previous_ids | set(nm.services.state)) - keep
        with nm.services.lock:
            for cid in removed:
                nm.services.state.pop(cid, None)
                nm.services.db.execute("DELETE FROM hist WHERE id = ?", (cid,))
                nm.services.db.execute("DELETE FROM incidents WHERE id = ?", (cid,))
            if removed:
                nm.services.db.commit()
        nm.services.dirty = True
        out = await asyncio.to_thread(nm.services.summary)
        out["suggestions"] = nm.services.suggestions()
        return out

    @app.post("/api/services/test")
    async def services_test(request: Request):
        c = alerts.clean_check(await request.json())
        if not c:
            return JSONResponse({"error": "That check isn't valid. Check the address or port."}, 400)
        if nm.args.demo:
            return {"ok": True, "ms": 12.3, "error": ""}
        from services import run_check
        ok, ms, err = await asyncio.to_thread(run_check, c)
        return {"ok": ok, "ms": ms, "error": err}

    @app.get("/api/services/{cid}/history")
    async def services_history(cid: str, hours: int = 24):
        return await asyncio.to_thread(nm.services.history, cid[:16], max(1, min(720, hours)))

    # ---- quiet mode (alert messages are held back for a while; everything is still recorded and shown)
    def quiet_view() -> dict:
        left = alerts.quiet_left(nm.settings)
        return {"active": left > 0, "until": nm.settings.get("quiet", {}).get("until", 0) if left > 0 else 0,
                "muted": alerts.MUTED["count"]}

    @app.get("/api/quiet")
    async def quiet_get():
        return quiet_view()

    @app.post("/api/quiet")
    async def quiet_set(request: Request):
        body = await request.json()
        nm.settings["quiet"] = {"until": alerts.quiet_until(body if isinstance(body, dict) else {}, time.time(),
                                                           7 * 1440 if nm.auth.enabled else 1440)}
        alerts.MUTED["count"] = 0
        nm.save_settings()
        return quiet_view()

    # ---- health board (is each part LanPulse relies on alive)
    @app.get("/api/health")
    async def health_get():
        import health
        return await asyncio.to_thread(health.build, nm)

    # ---- Settings > System (network, scanning, web server)
    def running_system() -> dict:
        return {"iface": nm.net.get("iface", ""), "subnet": nm.net.get("subnet", ""), "my_ip": nm.net.get("my_ip", ""),
                "gateway": nm.net.get("gateway", ""), "port": nm.args.port, "https": bool(nm.args.cert),
                "host": nm.args.host, "workers": nm.args.workers}

    def system_view() -> dict:
        sysset = nm.settings["system"]
        run = running_system()
        pending = []
        for k in alerts.SYSTEM_RESTART:
            want = sysset.get(k)
            if k in ("iface", "subnet"):
                if want and want != run[k]:
                    pending.append(k)
            elif want != run[k]:
                pending.append(k)
        if getattr(nm, "ca_pending_restart", False):
            pending.append("certificate")
        try:
            ifaces = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
        except OSError:
            ifaces = []
        try:
            ufw = "ENABLED=yes" in Path("/etc/ufw/ufw.conf").read_text()
        except OSError:
            ufw = False
        inventory = ({"networks": [{"id": "demo-net", "name": "demo0 · 192.168.1.0/24", "cidr": "192.168.1.0/24",
                                     "iface": "demo0", "gateway": "192.168.1.1", "local_ip": "192.168.1.10",
                                     "kind": "direct", "scan_method": "arp", "source": "demo"}], "conflicts": []}
                     if nm.args.demo else discover_host_networks())
        managed = reconcile_networks(inventory, sysset.get("networks", []),
                                      nm.net.get("iface", ""), nm.net.get("subnet", ""))
        from network_policy import scan_eligibility
        gate = scan_eligibility(managed, inventory)
        status_by_id = {row["id"]: row for row in [*gate["eligible"], *gate["unavailable"]]}
        inventory["managed_networks"] = [
            {**row, **({k: status_by_id[row["id"]][k] for k in ("status", "reason", "scan_method")
                       if k in status_by_id[row["id"]]} if row.get("id") in status_by_id else {}),
             "scan": next((record for record in getattr(nm, "meta", {}).get("network_scan_status", {}).get("networks", [])
                           if record.get("id") == row.get("id")), None)}
            for row in managed
        ]
        return {"system": {k: v for k, v in sysset.items() if not k.startswith("_") and k not in ("cert", "key")},
                "running": run, "pending": pending, "interfaces": ifaces, "network_inventory": inventory,
                "ufw": ufw, "demo": nm.args.demo, "version": VERSION, "ca": ca_view()}

    def own_cert_wanted() -> str:
        """The path of a certificate the user supplied (LanPulse never replaces it), or ""."""
        sysset = nm.settings.get("system", {})
        cert = sysset.get("cert")
        if cert and sysset.get("key") and Path(cert).exists() and not httpscert.is_ours(Path(cert), Path(nm.data_dir)):
            return str(cert)
        return ""

    def ca_view() -> dict:
        """Can the browser download LanPulse's CA certificate? Only the public certificate, never a key.
        ready: HTTPS is running with LanPulse's CA. pending: the CA is made and is used after the next restart (it can
        be installed first). off: HTTPS is off. custom: the user's own certificate (they can switch to LanPulse's)."""
        data_dir = Path(nm.data_dir)
        err = httpscert.LAST_ERROR["text"]
        if getattr(nm, "ca_pending_restart", False):
            info = httpscert.ca_info(data_dir)
            if info:
                return {"status": "pending", **info}
        if nm.args.cert:
            try:
                mine = Path(nm.args.cert).resolve() == (data_dir / httpscert.LEAF_CERT).resolve()
            except OSError:
                mine = False
            info = httpscert.ca_info(data_dir) if mine else None
            if not info:
                return {"status": "custom", "cert": str(nm.args.cert), "in_data": mine, "error": err}
            return {"status": "ready", **info}
        if not nm.settings.get("system", {}).get("https"):
            return {"status": "off"}
        own = own_cert_wanted()
        if own:
            return {"status": "custom", "cert": own, "in_data": False, "error": err}
        info = httpscert.ca_info(data_dir)
        return {"status": "pending", **info} if info else {"status": "off", "error": err}

    @app.post("/api/system/ca/adopt")
    async def system_ca_adopt():
        """Use LanPulse's own CA instead of the current certificate (asked for in Settings > System). The old
        certificate in the data folder is moved aside, never deleted; one elsewhere isn't touched."""
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a login first (Login tab) to change the HTTPS certificate."}, 403)
        sysset = nm.settings["system"]
        pair = await asyncio.to_thread(httpscert.adopt, Path(nm.data_dir), nm.net.get("my_ip", "127.0.0.1"), None,
                                       list(sysset.get("allow_hosts") or []))
        if not pair or not httpscert.ca_info(Path(nm.data_dir)):
            return JSONResponse({"error": "Couldn't make LanPulse's certificate authority: "
                                 + (httpscert.LAST_ERROR["text"] or "unknown error") + "."}, 500)
        sysset["cert"], sysset["key"] = pair
        sysset["https"] = True
        nm.save_settings()
        nm.ca_pending_restart = True
        log.info("HTTPS: switched to LanPulse's own certificate authority (applies after a restart)")
        return system_view()

    @app.get("/api/system/ca.crt")
    async def system_ca_download(format: str = "pem"):
        if ca_view()["status"] not in ("ready", "pending"):
            return JSONResponse({"error": "LanPulse isn't using its own certificate authority (HTTPS is off, or you "
                                          "gave it your own certificate)."}, 404)
        data_dir = Path(nm.data_dir)
        if format == "der":
            body, name = httpscert.ca_der(data_dir), "lanpulse-ca.cer"
        else:
            body, name = (httpscert.ca_pem(data_dir) or "").encode("ascii"), "lanpulse-ca.crt"
        if not body:
            return JSONResponse({"error": "The CA certificate couldn't be read."}, 500)
        return Response(body, media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.get("/api/system")
    async def system_get():
        return system_view()

    @app.post("/api/system")
    async def system_set(request: Request):
        body = await request.json()
        inventory = system_view()["network_inventory"]
        new, problems = alerts.clean_system(body if isinstance(body, dict) else {}, nm.settings["system"], inventory)
        if problems:
            return JSONResponse({"error": "; ".join(problems).capitalize() + "."}, 400)
        risky = [k for k in (*alerts.SYSTEM_RESTART, "allow_hosts") if new.get(k) != nm.settings["system"].get(k)]
        if risky and not nm.auth.enabled:
            return JSONResponse({"error": "Set a login first (Login tab). Without one, anyone on your network could change "
                                          "the web server or network settings and lock everyone out."}, 403)
        if (new["port"], new["host"]) != (nm.args.port, nm.args.host) and not nm.args.demo:
            in_use = await asyncio.to_thread(port_in_use, new["host"], new["port"])
            if in_use:
                return JSONResponse({"error": f"Port {new['port']} is already used by another program on this machine. "
                                              "Pick a different port."}, 400)
        nm.settings["system"] = {**nm.settings["system"], **new}
        nm.save_settings()
        if new.get("https") and not nm.args.cert and not own_cert_wanted():
            # make the CA now, so it can be downloaded and installed before the restart that turns HTTPS on
            await asyncio.to_thread(httpscert.ensure, Path(nm.data_dir), nm.net.get("my_ip", "127.0.0.1"),
                                    None, list(new.get("allow_hosts") or []))
        # these apply immediately
        for k in ("interval", "offline_after", "rescan", "top_ports"):
            setattr(nm.args, k, new[k])
        nm.args.no_deep = not new["deep"]
        return system_view()

    @app.post("/api/system/restart")
    async def system_restart():
        if nm.args.demo:
            return JSONResponse({"error": "Restart is turned off in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a login first (Login tab) to restart LanPulse from the dashboard."}, 403)
        log.info("Restart requested from the dashboard")

        def stop():
            try:
                nm.history.flush(time.time() + 60)
                nm.flows.flush(force=True)
                nm.threats.flush()
                nm.save()
            finally:
                os._exit(75)            # systemd starts LanPulse again (Restart=on-failure)
        asyncio.get_running_loop().call_later(1.0, stop)
        return {"ok": True, "url_hint": {"port": nm.settings["system"]["port"], "https": nm.settings["system"]["https"]}}

    @app.post("/api/threats/syslog-allow")
    async def syslog_allow(request: Request):
        body = await request.json()
        ip = str(body.get("ip", "") if isinstance(body, dict) else "").strip()
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return JSONResponse({"error": "Not an IP address"}, 400)
        t = nm.settings["threats"]
        t["syslog_from"] = sorted(set(t.get("syslog_from", [])) | {ip})
        nm.threats.syslog_rejected.pop(ip, None)
        nm.save_settings()
        nm.threats.dirty = True
        return {"syslog_from": t["syslog_from"]}

    @app.post("/api/threats/ingest")
    async def threat_ingest(request: Request):
        key = request.headers.get("x-api-key") or request.query_params.get("key") or ""
        want = str(nm.settings["threats"].get("ingest_key") or "").encode()
        if not want or not secrets.compare_digest(key.encode(), want):      # no key set means nothing is accepted, not everything
            return JSONResponse({"error": "Wrong or missing X-API-Key"}, 401)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "Body must be JSON"}, 400)
        items = body if isinstance(body, list) else [body]
        from threats import parse_json
        accepted = 0
        for item in items[:500]:
            ev = parse_json(item) if isinstance(item, dict) else None
            if ev and nm.threats.ingest(ev, sensor=ev.get("sensor") or "api"):
                accepted += 1
        return {"accepted": accepted}

    # ---- outbound traffic
    @app.get("/api/flows")
    async def flow_summary(hours: int = 24, device: str = "", talkers: int = 12):
        return await asyncio.to_thread(nm.flows.summary, max(1, min(hours, 168)), device, max(1, min(talkers, 1000)))

    @app.get("/api/devices/{key}/flows")
    async def device_flows(key: str, hours: int = 24):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        return await asyncio.to_thread(nm.flows.summary, max(1, min(hours, 168)), d["ip"])

    # ---- OpenVAS / Greenbone (Settings > Scanner). The sandboxed web app only writes a request file; a root-only
    # helper (lanpulse-openvas) installs Docker and the Greenbone containers.
    ov_dir = Path(nm.data_dir) / "openvas"
    ov_unit = Path("/etc/systemd/system/lanpulse-openvas.path")

    @app.get("/api/openvas")
    async def openvas_status():
        st = await asyncio.to_thread(nm.openvas.status)
        st["helper_installed"] = ov_unit.exists() and not nm.args.demo
        st["login"] = nm.auth.enabled
        return st

    @app.post("/api/openvas/remote/key")
    async def openvas_remote_key():
        if nm.args.demo or not nm.auth.enabled:
            return JSONResponse({"error": "A protected, non-demo LanPulse instance is required."}, 403)
        try:
            public_key = await asyncio.to_thread(nm.openvas.remote_tunnel.generate_key)
            return {"ok": True, "public_key": public_key}
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, 400)

    @app.post("/api/openvas/remote/host-key")
    async def openvas_remote_host_key(request: Request):
        body = await request.json()
        remote = (body or {}).get("remote", {}) if isinstance(body, dict) else {}
        try:
            host = str(remote.get("host") or "").strip()
            port = int(remote.get("ssh_port") or 22)
            result = await asyncio.to_thread(nm.openvas.remote_tunnel.inspect_host_key, host, port)
            return {"ok": True, **result}
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, 400)

    @app.post("/api/openvas/remote/trust")
    async def openvas_remote_trust(request: Request):
        body = await request.json()
        remote = (body or {}).get("remote", {}) if isinstance(body, dict) else {}
        try:
            await asyncio.to_thread(nm.openvas.remote_tunnel.trust_host_key,
                str(remote.get("host") or "").strip(), int(remote.get("ssh_port") or 22),
                str(body.get("candidate") or ""), str(body.get("fingerprint") or ""))
            return {"ok": True}
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, 400)

    @app.post("/api/openvas/remote/provision")
    async def openvas_remote_provision(request: Request):
        if nm.args.demo or not nm.auth.enabled:
            return JSONResponse({"error": "A protected, non-demo LanPulse instance is required."}, 403)
        body = await request.json()
        action = str((body or {}).get("action") or "")
        if action not in ("install", "update", "remove", "status", "credentials"):
            return JSONResponse({"error": "Choose install, update, remove or status."}, 400)
        cfg = nm.openvas.cfg().get("remote", {})
        if not cfg.get("host") or not cfg.get("ssh_user"):
            return JSONResponse({"error": "Save the remote host and SSH username first."}, 400)
        if action in ("install", "update", "remove"):
            active = any(x.get("status") in ("Requested", "Queued", "Running", "New")
                         for x in nm.openvas.scans.values())
            if active:
                return JSONResponse({"error": "Wait for active OpenVAS scans to finish before changing the remote scanner."}, 409)
        script = Path(__file__).resolve().parent / "tools" / "lanpulse-openvas-remote.sh"
        try:
            result = await asyncio.to_thread(
                nm.openvas.remote_tunnel.provision,
                str(cfg["host"]), str(cfg["ssh_user"]), int(cfg.get("ssh_port") or 22),
                int(cfg.get("gmp_port") or 9390), script, action)
            nm.openvas.ready_cache = (0, None)
            return {"ok": True, "action": action, **result}
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:400]}, 400)

    @app.post("/api/openvas/remote/test")
    async def openvas_remote_test():
        if nm.args.demo or not nm.auth.enabled:
            return JSONResponse({"error": "A protected, non-demo LanPulse instance is required."}, 403)
        remote = nm.openvas.cfg().get("remote", {})
        if not remote.get("host") or not remote.get("ssh_user") or not remote.get("password"):
            return JSONResponse({"error": "Save the remote SSH and Greenbone login settings first."}, 400)
        ready, message = await asyncio.to_thread(nm.openvas.check)
        return {"ok": ready, "message": message}

    @app.post("/api/openvas/install")
    async def openvas_install(request: Request):
        body = await request.json()
        action = body.get("action") if isinstance(body, dict) else ""
        if action not in ("install", "remove", "update"):
            return JSONResponse({"error": "Unknown action."}, 400)
        if nm.args.demo:
            return JSONResponse({"error": "Not available in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a login first (Login tab). Managing OpenVAS runs with administrator "
                                          "rights, so LanPulse only allows it when the dashboard is password protected."}, 403)
        if not ov_unit.exists():
            return JSONResponse({"error": "The OpenVAS installer helper isn't set up yet. Re-run install.sh from the "
                                          "terminal once (sudo ./install.sh --upgrade); after that it works from here."}, 400)
        cur = nm.openvas.helper_state()
        if cur.get("state") in ("installing", "queued"):
            return JSONResponse({"error": "An OpenVAS install or update is already in progress."}, 409)
        if action == "update":
            if nm.openvas.cfg()["remote"].get("enabled"):
                return JSONResponse({"error": "LanPulse is using a remote scanner. Update its feed with the button in the "
                                              "remote scanner section."}, 400)
            if not nm.openvas.installed():
                return JSONResponse({"error": "OpenVAS isn't installed yet."}, 400)
            if any(s.get("task") and s.get("status") in ("Requested", "Queued", "Running", "New")
                   for s in nm.openvas.scans.values()):
                return JSONResponse({"error": "An OpenVAS scan is running. Update the feed when it has finished, or stop it first."}, 409)
        ov_dir.mkdir(parents=True, exist_ok=True)
        (ov_dir / "status.json").write_text(json.dumps({"state": "queued", "action": action, "message": "Starting…",
                                                         "t": time.time()}))
        (ov_dir / "request").write_text(json.dumps({"action": action, "t": time.time()}))
        nm.openvas.ready_cache = (0.0, None)
        log.info("OpenVAS %s requested from the dashboard", action)
        return {"ok": True}

    @app.post("/api/openvas/scan")
    async def openvas_scan(request: Request):
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "Bad request."}, 400)
        ips = [d["ip"] for d in nm.devices.values() if d.get("ip") and d.get("online") and not d.get("is_self")] \
            if body.get("all") else [str(body.get("ip", ""))]
        if not nm.openvas.cfg()["enabled"]:
            return JSONResponse({"error": "Turn on OpenVAS in Settings > Scanner first."}, 400)
        queued, skipped = await asyncio.to_thread(nm.openvas.queue_scans, ips[:60])
        if not queued and skipped:
            return JSONResponse({"error": "No scans were queued. The selected devices may already be queued, running, offline, or have IP conflicts."}, 409)
        return {"queued": queued, "skipped": skipped, "total": len(ips[:60])}

    @app.post("/api/openvas/stop")
    async def openvas_stop(request: Request):
        body = await request.json()
        if not isinstance(body, dict):
            return JSONResponse({"error": "Bad request."}, 400)
        ip = str(body.get("ip") or "").strip()
        if not ip:
            return JSONResponse({"error": "A target IP is required."}, 400)
        error = await asyncio.to_thread(nm.openvas.stop_scan, ip)
        if error:
            return JSONResponse({"error": error}, 409)
        return {"ok": True, "status": "Stopped"}

    # ---- honeypot (built-in low-interaction decoy services)
    @app.get("/api/honeypot")
    async def honeypot_summary(hours: int = 168):
        return await asyncio.to_thread(nm.honeypot.summary, max(1, min(hours, 2160)))

    @app.post("/api/honeypot/seen")
    async def honeypot_seen():
        """The Honeypot view was opened: clear the tab badge (internal hits that arrive later count again)."""
        return {"seen_at": await asyncio.to_thread(nm.honeypot.mark_seen)}

    @app.post("/api/honeypot/ignore")
    async def honeypot_ignore(request: Request):
        try:
            body = await request.json()
            ip = str((body or {}).get("ip") or "").strip()
            ipaddress.ip_address(ip)
        except (ValueError, AttributeError):
            return JSONResponse({"error": "bad ip"}, 400)
        return {"ignore": await asyncio.to_thread(nm.honeypot.ignore_ip, ip)}

    @app.get("/api/honeypot/service")
    async def honeypot_service(service: str, hours: int = 168):
        r = await asyncio.to_thread(nm.honeypot.service_detail, service, max(1, min(hours, 2160)))
        return r if r else JSONResponse({"error": "unknown service"}, 404)

    @app.get("/api/honeypot/ip")
    async def honeypot_ip(ip: str, hours: int = 2160):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "bad ip"}, 400)
        return await asyncio.to_thread(nm.honeypot.detail, ip, max(1, min(hours, 2160)))

    @app.post("/api/honeypot/ingest")
    async def honeypot_ingest(request: Request):
        key = request.headers.get("X-LanPulse-Key", "") or request.query_params.get("key", "")
        raw = await read_capped(request, 65536)      # this route is open to the network, so never buffer a large body
        if raw is None:
            return JSONResponse({"error": "Too large"}, 413)
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        ok, msg = await asyncio.to_thread(nm.honeypot.ingest, payload, key)
        if ok and request.client and getattr(nm, "smart", None):    # the sender is a honeypot: its device is one
            await asyncio.to_thread(nm.smart.saw_sensor, request.client.host, "honeypot",
                                    str(payload.get("sensor") or "sensor"))
        return JSONResponse({"ok": True}) if ok else JSONResponse({"error": msg}, 403)

    # ---- sophisticated honeypot sensors (Cowrie on a Raspberry Pi, Linux box or container): sessions, malware, analysis
    async def read_capped(request: Request, limit: int):
        """The request body, or None when it is larger than limit (checked while streaming, never buffered past it)."""
        try:
            if int(request.headers.get("content-length") or 0) > limit:
                return None
        except ValueError:
            return None
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > limit:
                return None
        return bytes(buf)

    def sensor_who(request: Request):
        return nm.honeyan.auth(request.headers.get("X-LanPulse-Key", ""))

    def runtime_admin_required():
        # Sensor management and event review require an actual dashboard login to be configured.
        if nm.args.demo:
            return JSONResponse({"error": "Runtime telemetry management is disabled in demo mode."}, 403)
        if not nm.auth.enabled:
            return JSONResponse(
                {"error": "Enable a LanPulse dashboard login before managing runtime telemetry sensors."}, 403)
        return None

    @app.post("/api/runtime/ingest")
    async def runtime_telemetry_ingest(request: Request):
        if nm.args.demo:
            return JSONResponse({"error": "Runtime telemetry is disabled in demo mode."}, 403)
        sensor_id = request.headers.get("X-LanPulse-Sensor", "")
        token = request.headers.get("X-LanPulse-Token", "")
        if not await asyncio.to_thread(nm.runtime_telemetry.authenticate_sensor, sensor_id, token):
            return JSONResponse({"error": "Invalid or revoked runtime sensor credentials."}, 403)
        if not await asyncio.to_thread(nm.runtime_telemetry.allow_request, sensor_id):
            return JSONResponse({"error": "Sensor rate limit exceeded; retry shortly."}, 429)
        raw = await read_capped(request, 256_000)
        if raw is None:
            return JSONResponse({"error": "Telemetry batch too large."}, 413)
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        if not isinstance(payload, dict) or set(payload) != {"events"} or not isinstance(payload.get("events"), list):
            return JSONResponse({"error": "Expected a JSON object containing only an events array."}, 400)
        try:
            cleaned = [RuntimeTelemetry.validate_event(event) for event in payload["events"]]
            if not 1 <= len(cleaned) <= 100:
                raise ValueError("Submit between 1 and 100 events.")
        except (TypeError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        sample_hashes = {event["sample_sha256"] for event in cleaned}
        for sha in sample_hashes:
            if not await asyncio.to_thread(nm.honeyan.sample_exists, sha):
                return JSONResponse({"error": "Telemetry references a sample not stored by this LanPulse honeypot."}, 400)
        try:
            result = await asyncio.to_thread(nm.runtime_telemetry.ingest, sensor_id, payload["events"])
        except (TypeError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        except PermissionError:
            return JSONResponse({"error": "Unknown or revoked runtime sensor."}, 403)
        if request.client and getattr(nm, "smart", None):   # a sandbox running captured malware: lure traffic too
            await asyncio.to_thread(nm.smart.saw_sensor, request.client.host, "sandbox", sensor_id)
        return {"ok": True, **result}

    @app.get("/api/runtime/sensors")
    async def runtime_telemetry_sensors():
        denied = runtime_admin_required()
        if denied:
            return denied
        return {"sensors": await asyncio.to_thread(nm.runtime_telemetry.sensors)}

    @app.post("/api/runtime/sensors")
    async def runtime_telemetry_sensor_add(request: Request):
        denied = runtime_admin_required()
        if denied:
            return denied
        raw = await read_capped(request, 4096)
        if raw is None:
            return JSONResponse({"error": "Request too large."}, 413)
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        if not isinstance(body, dict) or set(body) != {"id"}:
            return JSONResponse({"error": "Provide a sensor ID."}, 400)
        try:
            token = await asyncio.to_thread(nm.runtime_telemetry.register_sensor, body["id"])
        except (TypeError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, 400)
        except Exception:
            return JSONResponse({"error": "Could not register sensor; sensor IDs must be unique."}, 409)
        return {"sensor_id": body["id"], "token": token, "warning": "This token is shown once. Store it securely."}

    @app.post("/api/runtime/sensors/revoke")
    async def runtime_telemetry_sensor_revoke(request: Request):
        denied = runtime_admin_required()
        if denied:
            return denied
        raw = await read_capped(request, 4096)
        if raw is None:
            return JSONResponse({"error": "Request too large."}, 413)
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        if not isinstance(body, dict) or set(body) != {"id"}:
            return JSONResponse({"error": "Provide a sensor ID."}, 400)
        ok = await asyncio.to_thread(nm.runtime_telemetry.revoke_sensor, body["id"])
        return {"ok": True} if ok else JSONResponse({"error": "Sensor not found or already revoked."}, 404)

    @app.get("/api/runtime/events")
    async def runtime_telemetry_events(since: float = 0, limit: int = 1000):
        denied = runtime_admin_required()
        if denied:
            return denied
        now = time.time()
        if since < 0 or since > now:
            return JSONResponse({"error": "since must be a Unix timestamp between zero and now."}, 400)
        since = max(since or now - 86400, now - 7 * 86400)
        limit = max(1, min(limit, 5000))
        events = await asyncio.to_thread(nm.runtime_telemetry.events_since, since, limit)
        return {"since": since, "count": len(events), "events": events}

    @app.get("/api/honeypot/fingerprints")
    async def honeypot_fingerprints(hours: int = 2160):
        return await asyncio.to_thread(nm.honeyan.fingerprints, max(1, min(hours, 2160)))

    @app.get("/api/honeypot/profile/sessions")
    async def honeypot_profile_sessions(ip: str, hours: int = 2160, limit: int = 100):
        return await asyncio.to_thread(nm.honeyan.attacker_sessions, ip,
                                       max(1, min(hours, 2160)), max(1, min(limit, 200)))

    # Profiles, campaigns and C2 re-read session history. Cache briefly and coalesce
    # concurrent misses so a burst of dashboard requests only performs one DB scan per key.
    pot_cache = {}
    pot_cache_lock = threading.Lock()
    pot_inflight = {}

    def pot_cache_store(key, value):
        now = time.monotonic()
        with pot_cache_lock:
            # Expire stale entries first; if still full, evict the oldest entry rather
            # than flushing every useful result at once.
            for old_key, (created, _) in list(pot_cache.items()):
                if now - created >= 30:
                    pot_cache.pop(old_key, None)
            pot_cache.pop(key, None)
            while len(pot_cache) >= 32:
                pot_cache.pop(next(iter(pot_cache)), None)
            pot_cache[key] = (now, value)

    def pot_cached(fn, *args):
        key = (fn.__name__,) + args
        with pot_cache_lock:
            now = time.monotonic()
            hit = pot_cache.get(key)
            if hit and now - hit[0] < 30:
                # Refresh insertion order so capacity eviction behaves like LRU.
                pot_cache.pop(key, None)
                pot_cache[key] = hit
                return hit[1]
            if hit:
                pot_cache.pop(key, None)
            event = pot_inflight.get(key)
            owner = event is None
            if owner:
                event = threading.Event()
                pot_inflight[key] = event

        if not owner:
            # The request that owns this key will publish its result (or fail) and wake us.
            event.wait()
            return pot_cached(fn, *args)

        try:
            value = fn(*args)
            pot_cache_store(key, value)
            return value
        finally:
            with pot_cache_lock:
                pending = pot_inflight.pop(key, None)
                if pending is not None:
                    pending.set()

    @app.get("/api/honeypot/profiles")
    async def honeypot_profiles(hours: int = 2160, limit: int = 5000):
        return await asyncio.to_thread(pot_cached, nm.honeyan.attacker_profiles,
                                       max(1, min(hours, 2160)), max(1, min(limit, 5000)))

    @app.get("/api/honeypot/campaigns")
    async def honeypot_campaigns(hours: int = 2160):
        return await asyncio.to_thread(pot_cached, nm.honeyan.campaigns, max(1, min(hours, 2160)))

    @app.get("/api/honeypot/c2")
    async def honeypot_c2(hours: int = 2160, limit: int = 300, refresh: bool = False):
        args = (max(1, min(hours, 2160)), max(1, min(limit, 500)))
        if refresh:
            result = await asyncio.to_thread(nm.honeyan.c2_intelligence, *args)
            pot_cache_store((nm.honeyan.c2_intelligence.__name__,) + args, result)
        else:
            # C2 aggregation scans the selected session/sample window; reuse the bounded
            # result briefly so opening the tab repeatedly does not repeat that work.
            result = await asyncio.to_thread(pot_cached, nm.honeyan.c2_intelligence, *args)
        # Evidence contexts can be large. Return the compact indicator summary first and
        # fetch an indicator's evidence only when its disclosure is opened.
        payload = dict(result)
        payload["candidates"] = [{**row, "evidence": []} for row in result.get("candidates", [])]
        return payload

    @app.get("/api/honeypot/c2/evidence")
    async def honeypot_c2_evidence(kind: str, value: str, hours: int = 2160, limit: int = 300):
        args = (max(1, min(hours, 2160)), max(1, min(limit, 500)))
        result = await asyncio.to_thread(pot_cached, nm.honeyan.c2_intelligence, *args)
        row = next((item for item in result.get("candidates", [])
                    if item.get("kind") == kind and item.get("value") == value), None)
        if row is None:
            return {"evidence": [], "evidence_count": 0}
        return {"evidence": row.get("evidence", []), "evidence_count": row.get("evidence_count", 0)}

    @app.get("/api/honeypot/sessions")
    async def honeypot_sessions(hours: int = 168, limit: int = 100):
        return await asyncio.to_thread(nm.honeyan.sessions, max(1, min(hours, 2160)), max(1, min(limit, 2000)))

    @app.get("/api/honeypot/session")
    async def honeypot_session(id: str):
        r = await asyncio.to_thread(nm.honeyan.session, id)
        return r if r else JSONResponse({"error": "Session not found"}, 404)

    @app.get("/api/honeypot/samples")
    async def honeypot_samples(limit: int = 100):
        def build():
            out = nm.honeyan.samples(max(1, min(limit, 2000)))
            # Ghidra and AI analyst status for each row, so Captured files shows what has been analyzed.
            deep = {r["sha256"]: r for r in nm.ghidra.listing()} if getattr(nm, "ghidra", None) else {}
            for row in out.get("samples", []):
                d = deep.get(row["sha256"])
                row["ghidra"] = d["status"] if d else ("none" if row.get("kind") in ("elf", "pe") else "")
                row["ai"] = bool(d and d.get("ai"))
            return out
        return await asyncio.to_thread(build)

    @app.get("/api/honeypot/yara/status")
    async def honeypot_yara_status():
        return await asyncio.to_thread(nm.honeyan.yara.status)

    # YARA management is delegated to a root-owned systemd path helper. The web process
    # can only request a small allow-listed action; it never runs pip or systemctl itself.
    yara_manage_dir = Path(nm.data_dir) / "yara"
    yara_helper_unit = Path("/etc/systemd/system/lanpulse-yara.path")

    @app.get("/api/yara/manage/status")
    async def yara_manage_status():
        try:
            task = json.loads((yara_manage_dir / "status.json").read_text(encoding="utf-8"))
            if not isinstance(task, dict):
                task = {}
        except (OSError, ValueError):
            task = {}
        try:
            timer = await asyncio.to_thread(subprocess.run, ["systemctl", "is-enabled", "lanpulse-yara-update.timer"],
                                            capture_output=True, text=True, timeout=5)
            task["schedule_enabled"] = timer.returncode == 0 and timer.stdout.strip() == "enabled"
        except (OSError, subprocess.SubprocessError):
            task["schedule_enabled"] = False
        task["helper_installed"] = yara_helper_unit.exists() and not nm.args.demo
        task["login"] = nm.auth.enabled
        try:
            task["log"] = (yara_manage_dir / "log.txt").read_text(encoding="utf-8", errors="replace")[-12000:]
        except OSError:
            task["log"] = ""
        return task

    @app.post("/api/yara/manage")
    async def yara_manage(request: Request):
        body = await request.json()
        action = body.get("action") if isinstance(body, dict) else ""
        if action not in ("install", "repair", "update", "schedule_on", "schedule_off"):
            return JSONResponse({"error": "Unknown YARA action."}, 400)
        if nm.args.demo:
            return JSONResponse({"error": "Not available in demo mode."}, 400)
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login first. YARA setup changes system packages and services, so administrator authentication is required."}, 403)
        if not yara_helper_unit.exists():
            return JSONResponse({"error": "The YARA Settings helper isn't installed yet. Re-run install.sh --upgrade from the terminal once."}, 400)
        yara_manage_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        request_file = yara_manage_dir / "request"
        status_file = yara_manage_dir / "status.json"
        try:
            current = json.loads(status_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = {}
        if current.get("state") in ("installing", "queued") or request_file.exists():
            return JSONResponse({"error": "A YARA setup task is already in progress."}, 409)
        status_tmp = yara_manage_dir / "status.json.tmp"
        status_tmp.write_text(json.dumps({"state": "queued", "message": "Starting YARA task…", "t": time.time()}), encoding="utf-8")
        os.chmod(status_tmp, 0o600)
        os.replace(status_tmp, status_file)
        # Publish the watched request last, so the helper cannot finish before the queued state is written.
        tmp = yara_manage_dir / "request.tmp"
        tmp.write_text(json.dumps({"action": action, "t": time.time()}), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, request_file)
        log.info("YARA %s requested from the dashboard", action)
        return {"ok": True}

    # Ghidra deep analysis (optional). Install/remove go to a root helper like YARA; each analysis runs in a
    # sandboxed systemd service. The web process only writes request files and reads reports back.
    @app.get("/api/ghidra/status")
    async def ghidra_status():
        return await asyncio.to_thread(nm.ghidra.status)

    @app.post("/api/ghidra/manage")
    async def ghidra_manage(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        action = body.get("action") if isinstance(body, dict) else ""
        if action not in ("install", "remove", "auto_on", "auto_off"):
            return JSONResponse({"error": "Unknown Ghidra action."}, 400)
        if nm.args.demo:
            return JSONResponse({"error": "Not available in demo mode."}, 400)
        if action in ("auto_on", "auto_off"):
            await asyncio.to_thread(nm.ghidra.set_auto, action == "auto_on")
            return {"ok": True}
        if not nm.auth.enabled:
            return JSONResponse({"error": "Set a dashboard login first. Installing Ghidra adds system packages, so administrator authentication is required."}, 403)
        if not nm.ghidra.status()["helper_installed"]:
            return JSONResponse({"error": "The Ghidra helper isn't installed yet. Re-run install.sh --upgrade from the terminal once."}, 400)
        ok, err = await asyncio.to_thread(nm.ghidra.request_setup, action)
        if not ok:
            return JSONResponse({"error": err}, 409 if "progress" in err else 400)
        return {"ok": True}

    @app.get("/api/ghidra/list")
    async def ghidra_list():
        """The Deep analysis list: every program Ghidra has looked at or will, with the sample's own summary."""
        def build():
            rows = nm.ghidra.listing()
            meta = {r["sha256"]: r for r in nm.honeyan.samples(5000).get("samples", [])}
            out = []
            for r in rows:
                m = meta.get(r["sha256"], {})
                out.append({**r, "type": m.get("type", ""), "name": m.get("name", ""), "score": m.get("score", 0),
                            "size": m.get("size", 0), "families": m.get("families", []), "seen": m.get("seen", 0),
                            "yara_match_count": m.get("yara_match_count", 0), "last_seen": m.get("last_seen")})
            return {"items": out, "status": {k: v for k, v in nm.ghidra.status().items() if k in ("installed", "auto", "queue", "running")}}
        return await asyncio.to_thread(build)

    @app.get("/api/honeypot/sample/ghidra")
    async def honeypot_sample_ghidra(sha: str):
        return await asyncio.to_thread(nm.ghidra.result, sha)

    @app.post("/api/honeypot/sample/ghidra")
    async def honeypot_sample_ghidra_run(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        sha = str(body.get("sha256") or "").lower() if isinstance(body, dict) else ""
        if not re.fullmatch(r"[0-9a-f]{64}", sha) or not await asyncio.to_thread(nm.honeyan.sample_exists, sha):
            return JSONResponse({"error": "That captured file was not found."}, 404)
        kind = await asyncio.to_thread(nm.honeyan.sample_kind, sha)
        ok, err = await asyncio.to_thread(nm.ghidra.enqueue, sha, kind)
        if not ok:
            return JSONResponse({"error": err}, 400)
        return await asyncio.to_thread(nm.ghidra.result, sha)

    @app.post("/api/threats/abuseipdb/test")
    async def threats_abuseipdb_test():
        if nm.args.demo:
            return JSONResponse({"error": "External reputation tests are disabled in demo mode."}, 400)
        key_cfg = nm.settings.get("keys", {}) if isinstance(nm.settings, dict) else {}
        key = str((key_cfg.get("abuseipdb") if isinstance(key_cfg, dict) else "") or
                  nm.settings.get("threats", {}).get("abuseipdb_key", "")).strip()
        if not key:
            return JSONResponse({"error": "Add your AbuseIPDB API key in Settings > API Keys."}, 400)
        # Use a well-known public resolver address for a read-only validation request; no LAN/client IP is sent.
        url = "https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1&maxAgeInDays=1"
        req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json",
                                                    "User-Agent": "LanPulse"})
        try:
            def check_key():
                with urllib.request.urlopen(req, timeout=10) as response:
                    payload = json.loads(response.read(256_000).decode("utf-8"))
                    return response.status, payload
            status, payload = await asyncio.to_thread(check_key)
            if status == 200 and isinstance(payload, dict) and isinstance(payload.get("data"), dict):
                return {"ok": True, "message": "AbuseIPDB accepted the API key."}
            return JSONResponse({"error": "AbuseIPDB returned an unexpected response."}, 502)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                payload = json.loads(exc.read(64_000).decode("utf-8", "replace"))
                detail = str(payload.get("errors", [{}])[0].get("detail", "")) if isinstance(payload, dict) else ""
            except Exception:
                pass
            message = detail or ("API key was rejected (HTTP 401/403)." if exc.code in (401, 403)
                                 else f"AbuseIPDB returned HTTP {exc.code}.")
            return JSONResponse({"error": message}, 400)
        except Exception as exc:
            log.warning("AbuseIPDB key test failed: %s", exc)
            return JSONResponse({"error": "Could not reach AbuseIPDB: " + str(exc)[:180]}, 502)

    @app.post("/api/vulns/nvd/test")
    async def vulns_nvd_key_test():
        if nm.args.demo:
            return JSONResponse({"error": "External API tests are disabled in demo mode."}, 400)
        key_cfg = nm.settings.get("keys", {}) if isinstance(nm.settings, dict) else {}
        key = str((key_cfg.get("nvd") if isinstance(key_cfg, dict) else "") or
                  nm.settings.get("vulns", {}).get("nvd_key", "")).strip()
        if not key:
            return JSONResponse({"error": "Add your NVD API key in Settings > API Keys."}, 400)
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228&resultsPerPage=1"
        req = urllib.request.Request(url, headers={"apiKey": key, "Accept": "application/json",
                                                    "User-Agent": "LanPulse"})
        try:
            def check_key():
                with urllib.request.urlopen(req, timeout=12) as response:
                    payload = json.loads(response.read(256_000).decode("utf-8"))
                    return response.status, payload
            status, payload = await asyncio.to_thread(check_key)
            if status == 200 and isinstance(payload, dict) and "vulnerabilities" in payload:
                return {"ok": True, "message": "NVD accepted the API key."}
            return JSONResponse({"error": "NVD returned an unexpected response."}, 502)
        except urllib.error.HTTPError as exc:
            message = "NVD API key was rejected." if exc.code in (401, 403) else f"NVD returned HTTP {exc.code}."
            return JSONResponse({"error": message}, 400)
        except Exception as exc:
            log.warning("NVD API key test failed: %s", exc)
            return JSONResponse({"error": "Could not reach NVD: " + str(exc)[:180]}, 502)

    @app.post("/api/honeypot/malwarebazaar/test")
    async def honeypot_malwarebazaar_test():
        if nm.args.demo:
            return JSONResponse({"error": "External reputation tests are disabled in demo mode."}, 400)
        cfg = nm.settings.get("dns", {})
        key_cfg = nm.settings.get("keys", {}) if isinstance(nm.settings, dict) else {}
        key = str((key_cfg.get("abusech") if isinstance(key_cfg, dict) else "") or (cfg.get("abuse_key") if isinstance(cfg, dict) else ""))
        if not key:
            return JSONResponse({"error": "Add your abuse.ch Auth-Key in Settings > API Keys. The same key enables ThreatFox and MalwareBazaar."}, 400)
        result = await asyncio.to_thread(nm.honeyan.malwarebazaar_test, key)
        if result.get("status") == "error":
            return JSONResponse({"error": result.get("message", "MalwareBazaar test failed.")}, 400)
        return {"ok": True, "status": result.get("status"), "message": "MalwareBazaar API key accepted."}

    @app.get("/api/honeypot/sample")
    async def honeypot_sample(sha: str):
        r = await asyncio.to_thread(nm.honeyan.sample, sha)
        return r if r else JSONResponse({"error": "File not found"}, 404)

    @app.post("/api/honeypot/sample/ai")
    async def honeypot_sample_ai(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a sample hash and optional question."}, 400)
        sha = str(body.get("sha256") or "")
        question = str(body.get("question") or "")[:1000]
        model = str(body.get("model") or "")[:120]
        return await asyncio.to_thread(analyst.investigate_sample, nm, sha, question, model)

    @app.post("/api/honeypot/sample/ai/investigate")
    async def honeypot_sample_investigate(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a sample hash and optional question."}, 400)
        sha = str(body.get("sha256") or "")
        if body.get("stop"):
            return await asyncio.to_thread(analyst.stop_investigation, sha)
        r = await asyncio.to_thread(analyst.start_investigation, nm, sha, str(body.get("question") or "")[:1000],
                                    str(body.get("model") or "")[:120])
        return JSONResponse(r, 400) if r.get("error") and not r.get("consent_required") else r

    @app.get("/api/honeypot/sample/ai/investigate")
    async def honeypot_sample_investigation(sha: str):
        return await asyncio.to_thread(analyst.investigation, sha, nm)

    @app.get("/api/honeypot/sample/content")
    async def honeypot_sample_content(sha: str, offset: int = 0, mode: str = "auto"):
        r = await asyncio.to_thread(nm.honeyan.sample_content, sha, offset, mode)
        return r if r else JSONResponse({"error": "File not found"}, 404)

    @app.post("/api/honeypot/ingest/hello")
    async def honeypot_hello(request: Request):
        who = sensor_who(request)
        if not who:
            return JSONResponse({"error": "Wrong sensor key"}, 403)
        await asyncio.to_thread(nm.honeyan.touch, who["id"], request.client.host if request.client else "")
        return {"ok": True}

    @app.post("/api/honeypot/ingest/session")
    async def honeypot_ingest_session(request: Request):
        who = sensor_who(request)
        if not who:
            return JSONResponse({"error": "Wrong sensor key"}, 403)
        raw = await read_capped(request, 1_900_000)
        if raw is None:
            return JSONResponse({"error": "Too large"}, 413)
        try:
            p = json.loads(raw)
        except ValueError:
            p = None
        if not isinstance(p, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        if who["name"]:
            p["sensor"] = who["name"]                      # a sensor can't pass itself off as another one
        ok, msg = await asyncio.to_thread(nm.honeyan.add_session, p)
        if not ok:
            return JSONResponse({"error": msg}, 429 if msg == "rate limited" else 400)
        await asyncio.to_thread(nm.honeyan.touch, who["id"], request.client.host if request.client else "", 1)
        return {"ok": True}

    @app.post("/api/honeypot/ingest/sample")
    async def honeypot_ingest_sample(request: Request):
        who = sensor_who(request)
        if not who:
            return JSONResponse({"error": "Wrong sensor key"}, 403)
        data = await read_capped(request, MAX_SAMPLE)
        if data is None:
            return JSONResponse({"error": "File too large"}, 413)
        h = request.headers
        meta = {"ip": h.get("X-Src-Ip", ""), "url": urllib.parse.unquote(h.get("X-Url", ""))[:300],
                "name": urllib.parse.unquote(h.get("X-Name", ""))[:120]}
        ok, msg = await asyncio.to_thread(nm.honeyan.add_sample, data, meta)
        if not ok:
            return JSONResponse({"error": msg}, 429 if msg == "rate limited" else 400)
        await asyncio.to_thread(nm.honeyan.touch, who["id"], request.client.host if request.client else "", 0, 1)
        return {"ok": True}

    # ---- Add sensor: per-sensor keys and the installer a sensor downloads
    @app.get("/api/honeypot/sensors")
    async def honeypot_sensors():
        return {"sensors": await asyncio.to_thread(nm.honeyan.sensors)}

    @app.post("/api/honeypot/sensors")
    async def honeypot_sensor_add(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        url = clean_base_url(body.get("url"))
        if not url:
            return JSONResponse({"error": "The LanPulse address must look like https://192.168.0.208:8080"}, 400)
        kind = "container" if body.get("kind") == "container" else "pi"
        try:
            opts = sensor_options(body.get("options"), kind)         # the Customize section; checked before any sensor is created
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        script = installer_script(kind, BASE / "tools" / "pi-honeypot")
        if not script:
            return JSONResponse({"error": "The sensor installer files are missing from this LanPulse install. Update LanPulse and try again."}, 500)
        try:
            s = await asyncio.to_thread(nm.honeyan.add_sensor, body.get("name"), kind)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        fp = cert_fingerprint(nm.args.cert) if nm.args.cert and url.startswith("https://") else ""
        key = s.pop("key")                                 # shown once, here; only its hash is stored
        return {"sensor": s, "options": opts, "command": install_command(url, key, kind, script, fp, opts)}

    @app.post("/api/honeypot/sensors/revoke")
    async def honeypot_sensor_revoke(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = None
        ok = isinstance(body, dict) and await asyncio.to_thread(nm.honeyan.revoke_sensor, str(body.get("id", "")))
        return {"ok": True} if ok else JSONResponse({"error": "Sensor not found"}, 404)

    @app.get("/api/honeypot/sensor/installer")
    async def honeypot_sensor_installer(kind: str = "pi"):
        """Public on purpose: it holds no secrets (the key is passed on the command line). The command shown in
        the dashboard carries this file's SHA-256, and the sensor checks it before running anything."""
        script = installer_script("container" if kind == "container" else "pi", BASE / "tools" / "pi-honeypot")
        if not script:
            return Response("Installer files are missing from this LanPulse install", 404, media_type="text/plain")
        return Response(script.encode(), media_type="text/x-shellscript", headers={"Cache-Control": "no-store"})

    # ---- local threats
    @app.get("/api/local")
    async def local_summary(hours: int = 24):
        return await asyncio.to_thread(nm.local.summary, max(1, min(hours, 720)))

    @app.get("/api/devices/{key}/local")
    async def device_local(key: str):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        return await asyncio.to_thread(nm.local.for_device, d["ip"], d.get("mac", ""))

    # ---- exploit attempts and floods
    @app.get("/api/exploits")
    async def exploits_summary(hours: int = 24):
        return await asyncio.to_thread(nm.exploits.summary, max(1, min(hours, 720)))

    # ---- See all traffic (port mirror). Read-only checks; the UniFi change happens only on an explicit Apply.
    @app.get("/api/mirror/status")
    async def mirror_status():
        return await asyncio.to_thread(nm.mirror.status)

    @app.get("/api/mirror/unifi/ports")
    async def mirror_ports():
        try:
            return await asyncio.to_thread(nm.mirror.ports)
        except MirrorError as e:
            return JSONResponse({"error": str(e)}, 502)

    async def mirror_body(request: Request) -> tuple[str, int, int, str]:
        try:
            b = await request.json()
        except ValueError:
            b = None
        if not isinstance(b, dict):
            raise MirrorError("Expected a JSON object")
        try:
            return str(b.get("switch") or ""), int(b.get("dst")), int(b.get("src")), str(b.get("token") or "")
        except (TypeError, ValueError):
            raise MirrorError("Pick a switch and two ports.")

    @app.post("/api/mirror/unifi/preview")
    async def mirror_preview(request: Request):
        try:
            sw, dst, src, _ = await mirror_body(request)
            return await asyncio.to_thread(nm.mirror.preview, sw, dst, src)
        except MirrorError as e:
            return JSONResponse({"error": str(e)}, 400)

    @app.post("/api/mirror/unifi/apply")
    async def mirror_apply(request: Request):
        try:
            sw, dst, src, token = await mirror_body(request)
            if not token:
                raise MirrorError("Preview the change first.")
            return await asyncio.to_thread(nm.mirror.apply, sw, dst, src, token)
        except MirrorError as e:
            return JSONResponse({"error": str(e)}, 400)

    @app.post("/api/mirror/unifi/undo")
    async def mirror_undo():
        try:
            return await asyncio.to_thread(nm.mirror.undo)
        except MirrorError as e:
            return JSONResponse({"error": str(e)}, 400)

    @app.post("/api/mirror/capture")
    async def mirror_capture(request: Request):
        try:
            b = await request.json()
        except ValueError:
            b = None
        iface = str((b or {}).get("iface") or "").strip() if isinstance(b, dict) else ""
        if iface and not re.match(r"^[A-Za-z0-9_.:-]{1,15}$", iface):
            return JSONResponse({"error": "Not a network card name"}, 400)
        nm.settings = {**alerts.apply_update(nm.settings, {"exploits": {"capture_iface": iface}}),
                       "layout": nm.settings.get("layout", {})}
        nm.save_settings()
        if iface and iface != nm.net.get("iface") and not nm.args.demo:
            await asyncio.to_thread(mirror_bring_up, iface)
        cap = await asyncio.to_thread(nm.exploits.set_capture, iface)
        return {"capture": cap, "status": await asyncio.to_thread(nm.mirror.status)}

    @app.get("/api/devices/{key}/exploits")
    async def device_exploits(key: str):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        return await asyncio.to_thread(nm.exploits.for_ip, d["ip"])

    # ---- network topology (who connects to what)
    async def refresh_snmp():
        if nm.args.demo:
            return
        cfg = nm.settings.get("snmp") or {}
        if time.time() - nm.snmp.rate_status["t"] >= 5:
            try:
                await asyncio.to_thread(nm.snmp.refresh_rates, cfg)
            except Exception:
                log.exception("SNMP traffic refresh failed")
            nm.topology.set_snmp_rates(nm.snmp.rate_data)
        if time.time() - nm.snmp.status["t"] < 110:
            return                                    # LLDP/FDB tables change slowly; poll every ~2 minutes
        try:
            await asyncio.to_thread(nm.snmp.refresh, cfg)
        except Exception:
            log.exception("snmp refresh failed")
        nm.topology.set_snmp(nm.snmp.data, nm.snmp.status)

    async def refresh_topology():
        await refresh_snmp()
        await refresh_unifi()
        await refresh_hypervisors()

    async def refresh_hypervisors(force: bool = False):
        if nm.args.demo:
            nm.topology.set_hypervisors([], {"configured": False, "ok": False, "error": "", "t": time.time(), "guests": 0})
            return
        status = nm.topology.hypervisor_status
        if not force and time.time() - float(status.get("t") or 0) < 110:
            return
        hv_settings = nm.settings.get("hypervisors") or {}
        configs = [x for x in hv_settings.get("proxmox", [])
                   if isinstance(x, dict) and x.get("enabled") and x.get("host") and x.get("token")]
        vmware_configs = [x for x in hv_settings.get("vmware", [])
                          if isinstance(x, dict) and x.get("enabled") and x.get("host") and x.get("username") and x.get("password")]
        if not configs and not vmware_configs:
            nm.topology.set_hypervisors([], {"configured": False, "ok": False, "error": "", "t": time.time(), "guests": 0})
            return
        inventory, errors = [], []
        for cfg in configs[:10]:
            try:
                provider = ProxmoxProvider(cfg["host"], cfg["token"], verify_tls=bool(cfg.get("verify_tls", True)))
                inventory.extend(await asyncio.to_thread(provider.inventory))
            except (ValueError, HypervisorError) as exc:
                errors.append(str(exc)[:180])
            except Exception as exc:
                log.exception("Proxmox inventory refresh failed")
                errors.append(f"Unexpected provider error ({exc.__class__.__name__}).")
        for cfg in vmware_configs[:10]:
            try:
                provider = VMwareProvider(cfg["host"], cfg["username"], cfg["password"],
                                          verify_tls=bool(cfg.get("verify_tls", True)))
                inventory.extend(await asyncio.to_thread(provider.inventory))
            except (ValueError, HypervisorError) as exc:
                errors.append(str(exc)[:180])
            except Exception as exc:
                log.exception("VMware inventory refresh failed")
                errors.append(f"Unexpected VMware provider error ({exc.__class__.__name__}).")
        nm.topology.set_hypervisors(inventory, {
            "configured": True, "ok": not errors,
            "error": "; ".join(errors)[:500], "t": time.time(),
            "guests": sum(1 for item in inventory if item.get("kind") != "host"),
        })

    async def refresh_unifi():
        if nm.args.demo:
            nm.topology.set_unifi(demo_unifi(nm.devices.values()))
            return
        c = unifi_client()
        if not c.configured:
            nm.topology.set_unifi(None, "", configured=False)
            return
        try:
            nm.topology.set_unifi(await asyncio.to_thread(c.topology_data))
        except UniFiError as e:
            nm.topology.set_unifi(None, str(e))
        except Exception as e:
            log.exception("topology refresh failed")
            nm.topology.set_unifi(None, f"Unexpected error ({e.__class__.__name__}).")

    topo_watch = {"until": 0.0}      # pushed forward while a browser is watching the live topology

    async def topology_loop():
        await asyncio.sleep(8)
        while True:
            try:
                await refresh_topology()
            except Exception:
                log.exception("topology loop")
            waited = 0
            while waited < (5 if time.time() < topo_watch["until"] else 30):    # 30 s, or 5 s while someone is watching
                await asyncio.sleep(1)
                waited += 1

    @app.get("/api/topology")
    async def topology_get(live: int = 0):
        if live:
            topo_watch["until"] = time.time() + 20       # the dashboard is showing live traffic: poll UniFi every 5 s for a while
        return nm.topology.build()

    @app.post("/api/topology/refresh")
    async def topology_refresh():
        await refresh_topology()
        return nm.topology.build()

    @app.post("/api/topology/device/{key}")
    async def topology_device(key: str, request: Request):
        d = get_dev(key)
        if not d:
            return JSONResponse({"error": "Device not found"}, 404)
        try:
            b = await request.json()
        except ValueError:
            b = None
        if not isinstance(b, dict):
            return JSONResponse({"error": "Expected a JSON object"}, 400)
        try:
            nm.topology.set_manual(d["id"], str(b.get("parent", "")), str(b.get("role", "auto")), str(b.get("medium", "auto")),
                                   str(b.get("zone", ""))[:40])
        except ValueError as e:
            return JSONResponse({"error": str(e)}, 400)
        return nm.topology.build()

    @app.post("/api/topology/zones")
    async def topology_zones(request: Request):
        try:
            b = await request.json()
        except ValueError:
            b = None
        zs = b.get("zones", []) if isinstance(b, dict) else []
        nm.topology.set_zones(zs if isinstance(zs, list) else [])
        return nm.topology.build()

    # ---- blocking on the UniFi gateway
    def unifi_client():
        return UniFi(nm.settings["unifi"], nm.net.get("gateway"))

    async def blocked_list(force: bool = False) -> list[str]:
        if nm.args.demo:
            return list(nm.demo_blocked)
        t, ips = nm.blocked_cache
        if force or time.time() - t > 60:
            c = unifi_client()
            ips = await asyncio.to_thread(c.blocked) if c.configured else []
            nm.blocked_cache = (time.time(), ips)
        return ips

    @app.get("/api/unifi/blocked")
    async def unifi_blocked():
        c = unifi_client()
        if not (c.configured or nm.args.demo):
            return {"configured": False, "blocked": []}
        try:
            return {"configured": True, "blocked": await blocked_list()}
        except UniFiError as e:
            return {"configured": True, "blocked": [], "error": str(e)}

    @app.post("/api/snmp/test")
    async def snmp_test():
        cfg = nm.settings.get("snmp") or {}
        hosts = [h for h in (snmpdisc.valid_host(x) for x in cfg.get("hosts") or []) if h]
        if not hosts:
            return JSONResponse({"ok": False, "error": "Add at least one router or switch address (a private IP) first."}, 400)
        t0 = time.time()
        res = []
        for h in hosts[:20]:
            try:
                r = await asyncio.to_thread(snmpdisc.poll_host, h, str(cfg.get("community") or "public"))
                res.append({"ip": h, "ok": True, "name": r["name"], "lldp": len(r["lldp"]), "fdb": len(r["fdb"])})
            except (snmpdisc.SnmpError, OSError) as e:
                res.append({"ip": h, "ok": False, "error": str(e)[:160]})
        return {"ok": any(x["ok"] for x in res), "ms": int((time.time() - t0) * 1000), "hosts": res}

    @app.post("/api/proxmox/test")
    async def proxmox_test(request: Request):
        if nm.args.demo:
            return JSONResponse({"ok": False, "error": "Hypervisor connections are disabled in demo mode."}, 400)
        try:
            body = await request.json()
        except ValueError:
            body = None
        ident = str((body or {}).get("id") or "") if isinstance(body, dict) else ""
        configs = (nm.settings.get("hypervisors") or {}).get("proxmox") or []
        cfg = next((x for x in configs if isinstance(x, dict) and x.get("id") == ident), None)
        if not cfg or not cfg.get("enabled") or not cfg.get("host") or not cfg.get("token"):
            return JSONResponse({"ok": False, "error": "Save an enabled Proxmox host and API token first."}, 400)
        try:
            provider = ProxmoxProvider(cfg["host"], cfg["token"], verify_tls=bool(cfg.get("verify_tls", True)))
            nodes = await asyncio.to_thread(provider.nodes)
            inventory = await asyncio.to_thread(provider.inventory, nodes)
            return {"ok": True, "nodes": len(nodes), "guests": len(inventory), "host": cfg["host"]}
        except (ValueError, HypervisorError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)[:300]}, 502)
        except Exception as exc:
            log.exception("Proxmox connection test failed")
            return JSONResponse({"ok": False, "error": f"Unexpected provider error ({exc.__class__.__name__})."}, 502)

    @app.post("/api/vmware/test")
    async def vmware_test(request: Request):
        if nm.args.demo:
            return JSONResponse({"ok": False, "error": "Hypervisor connections are disabled in demo mode."}, 400)
        try:
            body = await request.json()
        except ValueError:
            body = None
        ident = str((body or {}).get("id") or "") if isinstance(body, dict) else ""
        configs = (nm.settings.get("hypervisors") or {}).get("vmware") or []
        cfg = next((x for x in configs if isinstance(x, dict) and x.get("id") == ident), None)
        if not cfg or not cfg.get("enabled") or not cfg.get("host") or not cfg.get("username") or not cfg.get("password"):
            return JSONResponse({"ok": False, "error": "Save an enabled VMware host and account password first."}, 400)
        try:
            provider = VMwareProvider(cfg["host"], cfg["username"], cfg["password"],
                                      verify_tls=bool(cfg.get("verify_tls", True)))
            inventory = await asyncio.to_thread(provider.inventory)
            powered_on = sum(1 for item in inventory if item.get("status") == "poweredOn")
            return {"ok": True, "guests": len(inventory), "powered_on": powered_on, "host": cfg["host"]}
        except (ValueError, HypervisorError) as exc:
            return JSONResponse({"ok": False, "error": str(exc)[:300]}, 502)
        except Exception as exc:
            log.exception("VMware connection test failed")
            return JSONResponse({"ok": False, "error": f"Unexpected VMware provider error ({exc.__class__.__name__})."}, 502)

    @app.get("/api/unifi/rates")
    async def unifi_rates(q: str = ""):
        """Read-only diagnostic: which rate and traffic fields UniFi returns for a device (name, IP or MAC), from the client list
        LanPulse reads, from the device's switch port, and from the newer client list the UniFi app uses, next to what LanPulse
        shows. Numbers only, so it shows where a per-device speed lives without returning anything else."""
        import re as _re
        q = q.strip().lower()
        if not q:
            return JSONResponse({"error": "Add ?q=<name, IP or MAC>, for example /api/unifi/rates?q=ubuntuserver"}, status_code=400)
        key = _re.compile(r"(bytes|rate|packets|^tx|^rx|-tx|-rx)", _re.I)

        def fields(rec, depth=0):
            out = {}
            for k, v in (rec or {}).items():
                if isinstance(v, dict) and depth < 2:
                    out.update({f"{k}.{kk}": vv for kk, vv in fields(v, depth + 1).items()})
                elif isinstance(v, (int, float)) and not isinstance(v, bool) and key.search(str(k)):
                    out[str(k)] = v
            return out

        with nm.topology.lock:
            data = nm.topology.unifi or {}
        clients = [c for c in data.get("clients", [])
                   if q in " ".join(str(c.get(k, "")) for k in ("name", "hostname", "ip", "mac")).lower()][:3]
        if not clients:
            return JSONResponse({"error": "No UniFi client matches that. UniFi may not be connected; try the IP address."}, status_code=404)
        devs = {str(d.get("mac", "")).lower(): d for d in data.get("devices", [])}
        built = {n.get("ip"): n for n in nm.topology.build().get("nodes", [])}
        v2, v2_error = [], ""
        try:
            c2 = unifi_client()
            v2 = await asyncio.to_thread(c2._call, "GET", f"/proxy/network/v2/api/site/{c2.site}/clients/active")
            v2 = v2 if isinstance(v2, list) else []
        except Exception as e:
            v2_error = str(e)
        out = []
        for c in clients:
            mac = str(c.get("mac", "")).lower()
            sw = devs.get(str(c.get("sw_mac", "")).lower())
            port = next((p for p in (sw or {}).get("port_table", []) or [] if p.get("port_idx") == c.get("sw_port")), None)
            node = built.get(c.get("ip")) or {}
            out.append({"name": c.get("name") or c.get("hostname") or c.get("ip"), "ip": c.get("ip"), "wired": bool(c.get("is_wired")),
                        "sw_port": c.get("sw_port"),
                        "stat_sta": fields(c),
                        "switch_port": {"port_idx": port.get("port_idx"), **fields(port)} if port else None,
                        "clients_active_v2": next((fields(r) for r in v2 if str(r.get("mac", "")).lower() == mac), None),
                        "lanpulse_shows": {k: node.get(k) for k in ("rate", "rate_tx", "rate_rx", "rate_dn", "rate_up")} | {"link": node.get("link")}})
        return {"matches": out, "v2_error": v2_error, "note": "bytes per second; direction fields are named as UniFi names them"}

    @app.post("/api/unifi/test")
    async def unifi_test():
        if nm.args.demo:
            return {"ok": True, "ms": 42, "groups": 3, "group_exists": True, "blocked": len(nm.demo_blocked)}
        c = unifi_client()
        if not c.configured:
            return JSONResponse({"ok": False, "error": "Enter the gateway address and an API key or local account."}, 400)
        try:
            return await asyncio.to_thread(c.test)
        except UniFiError as e:
            return JSONResponse({"ok": False, "error": str(e)}, 502)

    async def change_block(request: Request, block: bool):
        body = await request.json()
        ip = str(body.get("ip", "") if isinstance(body, dict) else "").strip()
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return JSONResponse({"error": "Not a valid IP address"}, 400)
        if block and (a.is_private or ip == nm.threats.public_ip):
            return JSONResponse({"error": "That's one of your own addresses; LanPulse won't block it."}, 400)
        if nm.args.demo:
            if block and ip not in nm.demo_blocked:
                nm.demo_blocked.append(ip)
            if not block and ip in nm.demo_blocked:
                nm.demo_blocked.remove(ip)
            return {"blocked": nm.demo_blocked}
        c = unifi_client()
        if not c.configured:
            return JSONResponse({"error": "Connect your UniFi gateway in Settings > UniFi first."}, 400)
        try:
            ips = await asyncio.to_thread(c.block if block else c.unblock, ip)
        except UniFiError as e:
            return JSONResponse({"error": str(e)}, 502)
        nm.blocked_cache = (time.time(), ips)
        return {"blocked": ips}

    @app.post("/api/threats/block")
    async def block_ip(request: Request):
        return await change_block(request, True)

    @app.post("/api/threats/unblock")
    async def unblock_ip(request: Request):
        return await change_block(request, False)

    # ---- daily summary
    @app.get("/api/summary/preview")
    async def summary_preview():
        return {"text": await asyncio.to_thread(nm.daily_text)}

    @app.post("/api/summary/send")
    async def summary_send():
        text = await asyncio.to_thread(nm.daily_text)
        if nm.args.demo:
            return {"ok": True, "text": text, "results": {}}
        if not any(c.get("enabled") for c in nm.settings["channels"].values()):
            return JSONResponse({"ok": False, "error": "Turn on an alert channel under 'Where to send' first."}, 400)
        res = await asyncio.to_thread(alerts.send_all, nm.settings, "LanPulse daily summary", text, 3, {"rule": "summary"})
        errors = {k: v for k, v in res.items() if v}
        return {"ok": not errors, "text": text, "errors": errors}

    @app.websocket("/ws")
    async def ws(websocket: WebSocket):
        if not origin_ok(websocket.headers) or (not nm.auth.enabled and not host_ok(websocket.headers)):
            await websocket.close(code=4403)        # another web site trying to read the live feed
            return
        if nm.auth.enabled and not nm.auth.verify(websocket.cookies.get("nm_session")):
            await websocket.close(code=4401)
            return
        await websocket.accept()
        nm.clients.add(websocket)
        try:
            await websocket.send_text(json.dumps(nm.snapshot()))
            await websocket.send_text(json.dumps(await asyncio.to_thread(nm.threats.summary)))
            await websocket.send_text(json.dumps({"type": "local_summary", **(await asyncio.to_thread(nm.local.summary))}))
            while True:
                await websocket.receive_text()   # keep-alive pings from the browser
        except WebSocketDisconnect:
            pass
        finally:
            nm.clients.discard(websocket)

    return app


def set_password_cli(data_dir: str):
    auth = Auth(Path(data_dir) / "auth.json")
    print("Set the LanPulse dashboard login.")
    user = input(f"Username [{auth.user or 'admin'}]: ").strip() or auth.user or "admin"
    while True:
        pw = getpass.getpass("Password (8+ characters): ")
        if len(pw) < 8:
            print("Too short.")
        elif pw != getpass.getpass("Repeat password: "):
            print("Passwords don't match.")
        else:
            break
    auth.set_password(user, pw)
    print(f"Saved. Restart LanPulse if it's running: sudo systemctl restart lanpulse")


def write_private(path: Path, text: str):
    """Write a file only its owner can read, from the moment it exists (settings hold passwords and keys)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def port_in_use(host: str, port: int) -> bool:
    """Would LanPulse fail to start on this port because another program already listens there?"""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return False
        except OSError:
            return True


# Command-line options that now live in Settings > System. They're read once (moved into settings) and after that
# the dashboard is where they're changed.
CLI_SYSTEM = ("host", "port", "iface", "subnet", "interval", "offline_after", "rescan", "top_ports", "workers")


def load_system_settings(args) -> dict:
    """Merge Settings > System with any command-line options, moving the options into settings the first time."""
    path = Path(args.data_dir) / "settings.json"
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        raw = {}
    settings = alerts.with_defaults(raw)
    system = settings["system"]
    given = {k: getattr(args, k) for k in CLI_SYSTEM if getattr(args, k) is not None}
    if args.no_deep:
        given["deep"] = False
    if args.cert:
        given["https"] = True
    if args.allow_host:
        given["allow_hosts"] = args.allow_host
    first = not system.get("_imported")
    if given and (first or args.import_args):
        system, problems = alerts.clean_system(given, system)
        for p in problems:
            log.warning("Ignored command-line option: %s", p)
        if args.cert and args.key:
            system["cert"], system["key"] = args.cert, args.key
        log.info("Moved command-line options into Settings > System: %s", ", ".join(sorted(given)))
    elif given and not args.demo:
        log.warning("Command-line options %s are ignored: these are set in Settings > System now. "
                    "(Run with --import-args to copy them in again.)", ", ".join(sorted(given)))
    if first or (given and args.import_args):
        system["_imported"] = True
        settings["system"] = system
        if not args.demo:
            write_private(path, json.dumps(settings, indent=1))
    return system


def main():
    ap = argparse.ArgumentParser(description="LanPulse - real-time visual network mapper. Network, scanning and web "
                                             "server options are set in the dashboard (Settings > System).")
    ap.add_argument("--data-dir", default=str(BASE / "data"))
    ap.add_argument("--set-password", action="store_true", help="set the dashboard login and exit")
    ap.add_argument("--reset-web", action="store_true",
                    help="locked out? reset the web server to port 8080, plain HTTP, all addresses, and exit")
    ap.add_argument("--import-args", action="store_true", help="copy the options below into Settings > System and exit")
    ap.add_argument("--demo", action="store_true", help="simulated network, no scanning")
    ap.add_argument("--verbose", action="store_true")
    old = ap.add_argument_group("options now set in Settings > System (read once, then ignored)")
    old.add_argument("--host")
    old.add_argument("--port", type=int)
    old.add_argument("--iface")
    old.add_argument("--subnet")
    old.add_argument("--interval", type=float)
    old.add_argument("--offline-after", type=float)
    old.add_argument("--rescan", type=float)
    old.add_argument("--top-ports", type=int)
    old.add_argument("--workers", type=int)
    old.add_argument("--no-deep", action="store_true")
    old.add_argument("--cert")
    old.add_argument("--key")
    old.add_argument("--allow-host", action="append", metavar="NAME")
    args = ap.parse_args()

    if args.set_password:
        set_password_cli(args.data_dir)
        return
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.reset_web:
        path = Path(args.data_dir) / "settings.json"
        settings = alerts.with_defaults(json.loads(path.read_text()) if path.exists() else {})
        settings["system"].update(port=8080, https=False, host="0.0.0.0", _imported=True)
        write_private(path, json.dumps(settings, indent=1))       # also creates the data folder if it doesn't exist yet
        print("Web server reset to http://<this-ip>:8080. Now run: sudo systemctl restart lanpulse")
        return
    system = load_system_settings(args)
    if args.import_args:
        print("Saved to Settings > System:", json.dumps({k: v for k, v in system.items() if not k.startswith("_")}))
        return
    # the effective options for this run
    for k in ("host", "port", "interval", "offline_after", "rescan", "top_ports", "workers"):
        setattr(args, k, system[k])
    args.iface, args.subnet = system["iface"] or None, system["subnet"] or None
    args.no_deep = not system["deep"]
    args.allow_host = list(system.get("allow_hosts") or [])
    args.cert = args.key = None

    if not args.demo and not IS_ROOT:
        log.warning("Not running as root: ARP sweeps, MAC addresses and OS detection will be limited.")
    if not args.demo and not HAVE_NMAP:
        log.warning("nmap not found: install it with 'sudo apt install nmap' for port/OS details.")
    load_vendors()
    load_ieee(args.data_dir)
    nm = LanPulse(args)
    if system.get("https"):
        data_dir = Path(args.data_dir)
        own = system.get("cert") and system.get("key") and Path(system["cert"]).exists() and Path(system["key"]).exists()
        if own and not httpscert.is_ours(Path(system["cert"]), data_dir):
            args.cert, args.key = system["cert"], system["key"]          # the user's own certificate: never touched
        else:
            pair = httpscert.ensure(data_dir, nm.net.get("my_ip", "127.0.0.1"), extra_names=args.allow_host)
            if pair:
                args.cert, args.key = pair
    if not nm.auth.enabled:
        log.warning("No login set. Anyone on your network can open the dashboard. Run: app.py --set-password")
    scheme = "https" if args.cert else "http"
    log.info("Scanning %s on %s every %ss | open %s://<this-ip>:%d", nm.net["subnet"], nm.net["iface"],
             args.interval, scheme, args.port)
    uvicorn.run(build_app(nm), host=args.host, port=args.port, log_level="warning",
                ssl_certfile=args.cert, ssl_keyfile=args.key)


if __name__ == "__main__":
    main()
