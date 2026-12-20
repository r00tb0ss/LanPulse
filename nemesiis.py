# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
NemesIIS (CVE-2026-142748): which IIS web servers on the LAN are exposed.

NemesIIS is pre-authentication remote code execution in classic ASP.NET (.NET Framework 3.5 to 4.8.1) running under
IIS, fixed by Microsoft's 8 December 2026 .NET Framework updates and on CISA's exploited list since 9 December 2026.
ASP.NET Core and .NET 5+ are not affected.

The check is passive: for each web port nmap found on a Windows / IIS device it sends one ordinary GET for "/"
(the same request a browser makes) and reads the response headers: Server (IIS?), X-AspNet-Version, X-Powered-By and
ASP.NET cookies (classic ASP.NET?). Nothing is exploited and no attack payload is sent. A scan from the network can't
see which .NET Framework updates are installed, so a hit means "this server is the kind NemesIIS attacks; confirm the
December 2026 update is on it", shown as "patch level unknown" in the Vulns tab.
"""
from __future__ import annotations

import http.client
import re
import ssl
import threading
import time
import unicodedata

CVE = "CVE-2026-142748"
SCORE = 9.8
TITLE = "NemesIIS: IIS with classic ASP.NET"
CACHE_SECONDS = 6 * 3600          # re-read headers a few times a day; they rarely change
TIMEOUT = 4.0
MAX_PORTS = 64                    # per check, across the LAN

WEB_SERVICE = re.compile(r"http|https|ssl|www|iis", re.I)
IIS_PRODUCT = re.compile(r"microsoft[ -]iis", re.I)
TLS_HINT = re.compile(r"https|ssl", re.I)
# Windows releases with no .NET Framework fix for NemesIIS (support or Extended Security Updates have ended)
NO_FIX_OS = re.compile(r"server[ _]?20(?:03|08|12)\b|windows[ _](?:xp|vista|7|8(?:\.1)?)\b|windows_server_20(?:03|08|12)", re.I)

FIX_TEXT = ("Install Microsoft's December 2026 .NET Framework security update (8 Dec 2026) and restart. Patched builds "
            "include .NET Framework 4.8.1 at 4.8.9366.0 or later, 4.8 at 4.8.4813.0 or later and 4.6.2 to 4.7.2 at "
            "4.7.4152.0 or later; check the build on the server itself (the version in HTTP headers does not show "
            "updates). After patching, rotate the site's ASP.NET machineKey and secrets if it was reachable before.")


def _clean(v, limit: int = 120) -> str:
    """Header values come from the scanned device: drop control and invisible characters and cap the length."""
    s = "".join(" " if unicodedata.category(ch) in ("Cc", "Zl", "Zp") else "" if unicodedata.category(ch) in ("Cf", "Cs", "Co")
                else ch for ch in str(v or ""))
    return " ".join(s.split())[:limit]


def fetch_headers(ip: str, port: int, tls: bool, timeout: float = TIMEOUT) -> dict | None:
    """One plain GET / and the response headers that matter here, or None if the port didn't answer HTTP.
    Redirects are not followed (a redirect's Location and cookies are evidence enough)."""
    conn = None
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False          # LAN servers mostly use self-signed certificates
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "LanPulse vulnerability check", "Accept": "*/*",
                                          "Connection": "close"})
        r = conn.getresponse()
        r.read(4096)
        cookies = " ".join(r.headers.get_all("Set-Cookie") or [])
        return {"status": r.status, "server": _clean(r.getheader("Server")),
                "powered": _clean(" ".join(r.headers.get_all("X-Powered-By") or [])),
                "aspnet": _clean(r.getheader("X-AspNet-Version"), 40),
                "aspnetmvc": _clean(r.getheader("X-AspNetMvc-Version"), 40),
                "location": _clean(r.getheader("Location"), 200),
                "cookies": _clean(" ".join(re.findall(r"(?:^|[\s,;])(ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__RequestVerificationToken)=",
                                                      cookies)), 120),
                "at": time.time()}
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def web_ports(d: dict) -> list[tuple[int, bool]]:
    """(port, tls) for a device's web ports worth checking: only on devices that look like Windows or IIS."""
    ports = d.get("ports", []) or []
    iis = any(IIS_PRODUCT.search(f"{p.get('product', '')} {p.get('sw', '')}") for p in ports)
    windows = "windows" in f"{d.get('os', '')} {d.get('os_hint', '')} {d.get('os_family', '')}".lower()
    if not (iis or windows):
        return []
    out = []
    for p in ports:
        if (p.get("proto") or "tcp") != "tcp" or not p.get("port"):
            continue
        name, prod = str(p.get("service") or ""), f"{p.get('product', '')} {p.get('sw', '')}"
        if IIS_PRODUCT.search(prod) or (WEB_SERVICE.search(name) and not re.search(r"httpapi", prod, re.I)
                                        and not re.search(r"^(msrpc|ms-wbt-server|microsoft-ds)$", name)):
            out.append((int(p["port"]), bool(TLS_HINT.search(name)) or int(p["port"]) in (443, 8443)))
    return out


def assess(d: dict, port: int, h: dict | None) -> dict | None:
    """A NemesIIS finding for one web port, or None. h is fetch_headers()' result (None when the port didn't answer)."""
    p = next((x for x in d.get("ports", []) if x.get("port") == port), {})
    nmap_iis = bool(IIS_PRODUCT.search(f"{p.get('product', '')} {p.get('sw', '')}"))
    server = (h or {}).get("server", "")
    if re.search(r"microsoft-iis", server, re.I):
        iis = server
    elif nmap_iis and not server:
        iis = p.get("product") or "Microsoft IIS"
    else:
        return None                     # not IIS (or a proxy in front reports something else)
    h = h or {}
    evidence = []
    if h.get("aspnet"):
        evidence.append(f"X-AspNet-Version: {h['aspnet']}")
    if re.search(r"asp\.net", h.get("powered", ""), re.I):
        evidence.append(f"X-Powered-By: {h['powered']}")
    if h.get("aspnetmvc"):
        evidence.append(f"X-AspNetMvc-Version: {h['aspnetmvc']}")
    if h.get("cookies"):
        evidence.append(f"cookie {h['cookies']}")
    if re.search(r"\.aspx\b", h.get("location", ""), re.I):
        evidence.append("redirects to an .aspx page")
    framework = ""
    if h.get("aspnet", "").startswith("2.0"):
        framework = ".NET Framework 3.5 (CLR 2.0)"
    elif h.get("aspnet", "").startswith("4."):
        framework = ".NET Framework 4.x"
    os_text = f"{d.get('os', '')} {d.get('os_hint', '')}"
    no_fix = bool(NO_FIX_OS.search(os_text))
    seen = f"{iis} on port {port}"
    if evidence:
        desc = (f"{seen} serves classic ASP.NET ({'; '.join(evidence)}"
                + (f", {framework}" if framework else "") + "). NemesIIS lets anyone who can reach this site run code "
                "on the server without logging in, and attackers are using it now. ")
        confidence = "version"
    else:
        desc = (f"{seen}. Its headers don't show ASP.NET, but many sites hide them, and ASP.NET is installed on most "
                "IIS servers. If any site on it uses ASP.NET Web Forms or MVC on .NET Framework, NemesIIS applies. ")
        confidence = "suspected"
    if no_fix:
        desc += ("This Windows version gets no fix for it: keep the server off untrusted networks, turn off ASP.NET "
                 "on its sites, or move them to a supported Windows Server.")
    else:
        desc += FIX_TEXT
    return {"cve": CVE, "score": SCORE, "port": port, "software": f"{TITLE}" if evidence else "IIS web server (ASP.NET not seen)",
            "desc": desc, "confidence": confidence, "evidence": evidence, "framework": framework, "no_fix": no_fix,
            "conf_tip": "" if evidence else ("IIS answered, but its headers didn't show ASP.NET. NemesIIS only applies "
                                             "if a site on it runs classic ASP.NET; check the server.")}


class NemesiisCheck:
    """Reads web headers from Windows/IIS devices (in a worker thread) and turns them into NemesIIS findings."""

    def __init__(self):
        self.cache: dict[tuple, dict | None] = {}     # (ip, port) -> headers (None = no HTTP answer)
        self.cache_at: dict[tuple, float] = {}
        self.lock = threading.Lock()

    def refresh(self, devices: list[dict], now: float | None = None, fetch=fetch_headers) -> int:
        """Fetch headers for ports not read in the last CACHE_SECONDS. Returns how many were fetched."""
        now = now or time.time()
        todo = []
        for d in devices:
            if d.get("is_self") or not d.get("ip"):
                continue
            for port, tls in web_ports(d):
                key = (d["ip"], port)
                if now - self.cache_at.get(key, 0) > CACHE_SECONDS:
                    todo.append((key, tls))
        for (ip, port), tls in todo[:MAX_PORTS]:
            h = fetch(ip, port, tls)
            if h is None and not tls:
                h = fetch(ip, port, True)           # nmap sometimes names an HTTPS port plain "http"
            with self.lock:
                self.cache[(ip, port)] = h
                self.cache_at[(ip, port)] = now
        return min(len(todo), MAX_PORTS)

    def findings(self, d: dict) -> list[dict]:
        out = []
        with self.lock:
            cached = {k: v for k, v in self.cache.items() if k[0] == d.get("ip")}
        for port, _tls in web_ports(d):
            key = (d.get("ip"), port)
            if key not in cached and not IIS_PRODUCT.search(" ".join(
                    f"{p.get('product', '')}" for p in d.get("ports", []) if p.get("port") == port)):
                continue                            # not read yet and nmap didn't call it IIS: wait for the check
            f = assess(d, port, cached.get(key))
            if f:
                out.append(f)
        # One "ASP.NET seen" finding per device is enough to act on; keep the others only if they also show ASP.NET
        if any(f["evidence"] for f in out):
            out = [f for f in out if f["evidence"]]
        return out
