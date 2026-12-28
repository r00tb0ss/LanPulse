# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
OpenVAS / Greenbone integration.

nmap can only guess at vulnerabilities from banners and a few safe probes. OpenVAS (Greenbone Community Edition) runs
tens of thousands of real vulnerability tests, so it is the accurate source. LanPulse:

  * installs it for you (Settings > Scanner runs a root-only helper that sets up Docker + the Greenbone containers),
  * talks to its management daemon (gvmd) with the Greenbone Management Protocol (GMP, plain XML over a unix socket),
  * starts one scan per device, and
  * imports the results into the Vulnerabilities view. Results with a high "quality of detection" (the test actually
    exercised the flaw or fingerprinted the exact version) are shown as Confirmed.

LanPulse never exploits anything here: it asks OpenVAS to run its normal (non-destructive) "Full and fast" scan.
There is no extra Python dependency: GMP is a small XML protocol, spoken directly.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import time
import xml.etree.ElementTree as ET
from pathlib import Path

log = logging.getLogger("lanpulse.openvas")

SOCKET_NAME = "gvmd/gvmd.sock"           # inside <data>/openvas, bind-mounted into the gvmd container by the helper
CONFIG_NAME = "Full and fast"
PORTLIST_NAME = "All IANA assigned TCP"
SCANNER_NAME = "OpenVAS Default"
CONFIRMED_QOD = 80                       # remote_vul / remote_app and better: the test exercised the flaw
RESULT_PAGE_SIZE = 1000                 # GMP limits pages to 1000 results
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
# LanPulse only asks for a scan of a host it already found, so skip Greenbone's own ping: its default alive test is
# ICMP only, and Windows (Server 2008 and later) blocks ping by default, so the host was marked dead and the scan
# ended "Done" with no results at all.
ALIVE_TEST = "Consider Alive"
# A host OpenVAS really scanned always yields log results (open ports, OS and service detection), even when it finds
# no flaws. A finished scan with none at all never reached the host.
UNREACHED = ("OpenVAS finished without reaching this host (it returned no results at all, not even open ports), "
             "so 0 findings means nothing here. Check that a firewall isn't blocking the scanner, then scan again.")


class GmpError(Exception):
    pass


class Gmp:
    """Minimal GMP client: one XML command in, one XML response out."""

    def __init__(self, path: str = "", timeout: float = 30, host: str = "", port: int = 0):
        self.path, self.timeout, self.host, self.port = path, timeout, host, int(port or 0)
        self.s: socket.socket | None = None

    def __enter__(self):
        if self.s is not None:                # already connected (and possibly logged in): keep that connection
            return self
        self.s = socket.socket(socket.AF_INET if self.host else socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(self.timeout)
        try:
            self.s.connect((self.host, self.port) if self.host else self.path)
        except OSError as e:
            self.s.close()
            raise GmpError(f"can't reach the OpenVAS service ({e.strerror or e})") from None
        return self

    def __exit__(self, *a):
        try:
            self.s.close()
        except Exception:
            pass

    def cmd(self, xml: str) -> ET.Element:
        self.s.sendall(xml.encode())
        buf = b""
        while True:
            try:
                chunk = self.s.recv(65536)
            except socket.timeout:
                raise GmpError("OpenVAS took too long to answer") from None
            if not chunk:
                raise GmpError("OpenVAS closed the connection")
            buf += chunk
            if len(buf) > 40_000_000:
                raise GmpError("OpenVAS reply was too large")
            try:
                root = ET.fromstring(buf)
            except ET.ParseError:
                continue                    # reply not complete yet
            status = root.get("status", "")
            if status and not status.startswith("2"):
                raise GmpError(root.get("status_text") or f"OpenVAS error {status}")
            return root

    def auth(self, user: str, password: str):
        esc = lambda t: (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self.cmd(f"<authenticate><credentials><username>{esc(user)}</username><password>{esc(password)}</password>"
                 f"</credentials></authenticate>")

    def find_id(self, command: str, tag: str, name: str) -> str:
        root = self.cmd(f"<{command} filter=\"rows=-1\"/>")
        for el in root.findall(tag):
            if (el.findtext("name") or "").strip().lower() == name.lower():
                return el.get("id", "")
        for el in root.findall(tag):        # prefix match, e.g. "Full and fast" vs "Full and fast ultimate"
            if (el.findtext("name") or "").lower().startswith(name.lower()):
                return el.get("id", "")
        raise GmpError(f"OpenVAS doesn't have \"{name}\" yet. It is probably still loading its vulnerability feed.")


def parse_results(root: ET.Element, only_host: str = "") -> list[dict]:
    """GMP <get_results_response> -> [{name, cve, port, severity, qod, desc, oid}] (worst first; all report pages, no confidence cutoff)."""
    out, seen, foreign = [], set(), set()
    for r in root.iter("result"):
        host = (r.findtext("host") or "").strip()[:45]
        if only_host and host and host != only_host:
            foreign.add(host)                # another machine's finding, not what we scanned
            continue
        try:
            sev = float(r.findtext("severity") or 0)
            qod = int(float(r.findtext("qod/value") or 0))
        except ValueError:
            continue
        if sev <= 0:
            continue                         # log/info results are not vulnerabilities
        nvt = r.find("nvt")
        oid = (nvt.get("oid") if nvt is not None else "") or ""
        name = (r.findtext("name") or (nvt.findtext("name") if nvt is not None else "") or "")[:160]
        cves = []
        if nvt is not None:
            for ref in nvt.iter("ref"):
                if ref.get("type", "").lower() == "cve" and CVE_RE.fullmatch(ref.get("id", "") or ""):
                    cves.append(ref.get("id").upper())
            for m in CVE_RE.findall(nvt.findtext("cve") or ""):
                cves.append(m.upper())
        raw_desc = r.findtext("description") or ""
        for match in CVE_RE.findall(f"{name} {raw_desc}"):
            cves.append(match.upper())
        cves = sorted(set(cves))
        port = 0
        m = re.match(r"(\d+)/", r.findtext("port") or "")
        if m:
            port = int(m.group(1))
        key = (oid or name, port)
        if key in seen:
            continue
        seen.add(key)
        desc = re.sub(r"\s+", " ", raw_desc).strip()[:300]
        out.append({"oid": oid[:80], "name": name, "cve": cves[:12], "port": port, "severity": round(sev, 1),
                    "qod": qod, "desc": desc, "host": host})
    if foreign:
        log.warning("OpenVAS scan of %s also returned results for %s; ignored", only_host, ", ".join(sorted(foreign)))
    out.sort(key=lambda x: (-x["severity"], -x["qod"]))
    return out


def parse_feeds(root: ET.Element) -> list[dict]:
    """GMP <get_feeds_response> -> [{type, version, date, syncing}]. Versions are build times such as 202612280605;
    date is that day in ISO form, or "" when the version isn't one. syncing means OpenVAS is loading that feed now."""
    out = []
    for f in root.iter("feed"):
        version = (f.findtext("version") or "").strip()[:20]
        date = ""
        if re.match(r"\d{8}", version):
            try:
                date = time.strftime("%Y-%m-%d", time.strptime(version[:8], "%Y%m%d"))
            except ValueError:
                pass
        out.append({"type": (f.findtext("type") or "").strip()[:20], "version": version, "date": date,
                    "syncing": f.find("currently_syncing") is not None})
    return out


def fetch_task_results(g: Gmp, task_id: str, only_host: str = "", page_size: int = RESULT_PAGE_SIZE,
                       stats: dict | None = None) -> list[dict]:
    """Fetch every result in a completed task report using GMP's 1-based pagination. If stats is given, stats["raw"]
    is set to the number of results of any severity (log/info included) before filtering."""
    if not 1 <= int(page_size) <= RESULT_PAGE_SIZE:
        raise ValueError(f"page_size must be between 1 and {RESULT_PAGE_SIZE}")
    combined = ET.Element("results")
    first = 1
    total = None
    while True:
        root = g.cmd(
            f'<get_results task_id="{task_id}" filter="min_qod=0 first={first} rows={page_size} '
            f'sort-reverse=severity" details="1" get_counts="1"/>'
        )
        page = root.findall("result")
        if not page:
            break
        for result in page:
            combined.append(result)
        count = root.findtext("result_count/filtered")
        if count:
            try:
                total = int(count)
            except ValueError:
                total = None
        first += len(page)
        if len(page) < page_size or (total is not None and first > total):
            break
    if stats is not None:
        stats["raw"] = len(combined)
    return parse_results(combined, only_host)


class OpenVAS:
    MAX_HISTORY = 100
    TARGET_COOLDOWN_SECONDS = 3600
    GLOBAL_PUBLIC_COOLDOWN_SECONDS = 60

    HELPER_STALE_SECONDS = 45 * 60
    feeds: list = []                         # what OpenVAS last reported about its feeds, see parse_feeds

    def __init__(self, nm):
        self.nm = nm
        from openvas_remote import SshTunnel
        self.remote_tunnel = SshTunnel(nm.data_dir)
        self.dir = Path(nm.data_dir) / "openvas"
        self.state_file = self.dir / "scans.json"
        self.scans: dict[str, dict] = {}     # ip -> {task, status, progress, started, finished, error}
        self.ready_cache = (0.0, None)
        self.wake = asyncio.Event()
        self._public_cooldown_memory: dict[str, int] = {}   # see PublicScans: cooldowns survive a history delete
        try:
            self.scans = json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            pass
        self._prune_history()

    def _prune_history(self):
        """Keep the OpenVAS audit file bounded while retaining active tasks and newest history."""
        active = {ip: row for ip, row in self.scans.items()
                  if row.get("status") in ("Requested", "Queued", "Running", "New")}
        terminal = sorted(
            ((ip, row) for ip, row in self.scans.items() if ip not in active),
            key=lambda item: int(item[1].get("started") or 0), reverse=True,
        )
        keep = dict(terminal[:self.MAX_HISTORY])
        keep.update(active)
        if len(keep) != len(self.scans):
            self.scans = keep
            self._save()

    # ------------------------------------------------------------------ config
    def cfg(self) -> dict:
        c = {"enabled": False, "auto": False, "username": "admin", "password": "",
             "remote": {"enabled": False, "host": "", "ssh_user": "", "ssh_port": 22,
                        "gmp_port": 9390, "username": "admin", "password": ""}}
        saved = self.nm.settings.get("openvas") or {}
        c.update({k: v for k, v in saved.items() if k in ("enabled", "auto", "username", "password")})
        if isinstance(saved.get("remote"), dict):
            c["remote"].update(saved["remote"])
        if not c["password"]:               # the installer stores the admin password it generated
            try:
                c["password"] = (self.dir / "admin.pw").read_text().strip()
            except OSError:
                pass
        return c

    def sock_path(self) -> str:
        return str(self.dir / SOCKET_NAME)

    def installed(self) -> bool:
        c = self.cfg()
        return bool(c["remote"].get("enabled")) or Path(self.sock_path()).exists()

    def _open(self) -> Gmp:
        c = self.cfg()
        remote = c["remote"]
        if remote.get("enabled"):
            port = self.remote_tunnel.start(str(remote.get("host") or ""), str(remote.get("ssh_user") or ""),
                                            int(remote.get("ssh_port") or 22), int(remote.get("gmp_port") or 9390))
            g = Gmp(timeout=30, host="127.0.0.1", port=port).__enter__()
            user, password = str(remote.get("username") or "admin"), str(remote.get("password") or "")
        else:
            self.remote_tunnel.stop()
            g = Gmp(self.sock_path()).__enter__()
            user, password = c["username"], c["password"]
        try:
            g.auth(user, password)
        except Exception:
            g.__exit__()
            raise
        return g

    def close(self):
        """Close any persistent SSH forwarding process during shutdown."""
        self.remote_tunnel.stop()

    def _save(self):
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.scans))
            tmp.replace(self.state_file)
        except OSError:
            log.exception("couldn't save OpenVAS scan state")

    # ------------------------------------------------------------------ status
    def check(self) -> tuple[bool, str]:
        """Is OpenVAS reachable, logged in and finished loading its feed? Returns (ready, message)."""
        if not self.installed():
            return False, "OpenVAS isn't installed yet."
        try:
            with self._open() as g:
                try:
                    self.feeds = parse_feeds(g.cmd("<get_feeds/>"))
                except GmpError:
                    self.feeds = []          # only used for display
                g.find_id("get_configs", "config", CONFIG_NAME)
                g.find_id("get_scanners", "scanner", SCANNER_NAME)
            return True, "Ready."
        except GmpError as e:
            if "auth" in str(e).lower():
                return False, ("LanPulse can reach OpenVAS but its admin login doesn't match, so the installer's password "
                               "step didn't finish. Press Install OpenVAS again to finish it.")
            return False, str(e)
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"[:200]

    def status(self) -> dict:
        helper = self.helper_state()
        ready, msg = (False, helper.get("message", "")) if not self.installed() else self.cached_check()
        devs = {d["ip"]: d for d in self.nm.devices.values() if d.get("ip")}
        scans = []
        for ip, s in self.scans.items():
            d = devs.get(ip)
            scans.append({"ip": ip, "name": self.nm.label(d) if d else ip, **{k: s.get(k) for k in
                          ("status", "progress", "started", "finished", "error", "count", "public", "results")}})
        c = self.cfg()
        try:
            log_tail = "\n".join((self.dir / "log.txt").read_text(errors="replace").splitlines()[-30:])
        except OSError:
            log_tail = ""
        remote = c["remote"]
        return {"installed": self.installed(), "ready": ready, "message": msg, "enabled": c["enabled"],
                "auto": c["auto"], "remote": {**self.remote_tunnel.state(), "enabled": bool(remote.get("enabled")),
                "host": remote.get("host", ""), "ssh_user": remote.get("ssh_user", ""),
                "ssh_port": remote.get("ssh_port", 22), "gmp_port": remote.get("gmp_port", 9390), "username": remote.get("username", "admin")},
                "feeds": self.feeds if self.installed() else [], "helper": helper, "scans": scans, "log": log_tail}

    def cached_check(self) -> tuple[bool, str]:
        t, res = self.ready_cache
        if res is not None and time.time() - t < 20:
            return res
        res = self.check()
        self.ready_cache = (time.time(), res)
        return res

    def helper_state(self) -> dict:
        try:
            st = json.loads((self.dir / "status.json").read_text())
        except (OSError, ValueError):
            return {}
        # The installer updates this file at every step. If it says "installing" but nothing has touched it for a
        # long while and no request is pending, the installer died (server restart, full disk): don't hang forever.
        if st.get("state") in ("installing", "queued") and not (self.dir / "request").exists():
            try:
                age = time.time() - (self.dir / "status.json").stat().st_mtime
            except OSError:
                age = 0
            if age > self.HELPER_STALE_SECONDS:
                if st.get("action") == "update":
                    return {"state": "failed", "action": "update", "message": "The feed update stopped before it "
                            "finished (the server may have restarted). Press Update feed now to run it again."}
                return {"state": "failed", "message": "The installer stopped before it finished (the server may have "
                        "restarted or run out of disk space). Press Install to continue where it left off."}
        return st

    def feed_updating(self) -> bool:
        """Is the helper replacing the feed right now? Scans wait meanwhile, so none runs on a half-copied feed."""
        try:
            path = self.dir / "status.json"
            st = json.loads(path.read_text())
            return (st.get("action") == "update" and st.get("state") in ("queued", "installing")
                    and time.time() - path.stat().st_mtime < self.HELPER_STALE_SECONDS)
        except (OSError, ValueError, AttributeError):
            return False

    def delete_public(self, ips=None) -> int:
        """Delete finished authorized public scans from history (all when ips is None); active ones are kept."""
        now = int(time.time())
        gone = [ip for ip, row in self.scans.items()
                if row.get("public") and row.get("status") not in ("Requested", "Queued", "Running", "New")
                and (ips is None or ip in ips)]
        for ip in gone:
            started = int(self.scans.pop(ip).get("started") or 0)
            if now - started < self.TARGET_COOLDOWN_SECONDS:
                memory = self.__dict__.setdefault("_public_cooldown_memory", {})
            memory[ip] = max(memory.get(ip, 0), started)
        if gone:
            self._save()
        return len(gone)

    # ------------------------------------------------------------------ scanning
    def queue_scans(self, ips: list[str]) -> tuple[int, int]:
        """Queue mapped LAN devices for serialized scans; never launch a fleet of GMP tasks at once."""
        queued = skipped = 0
        seen = set()
        now = int(time.time())
        for raw_ip in ips:
            ip = str(raw_ip or "").strip()
            if not IP_RE.match(ip) or ip in seen:
                skipped += 1
                continue
            seen.add(ip)
            dev = next((d for d in self.nm.devices.values() if d.get("ip") == ip and not d.get("is_self")), None)
            if not dev:
                skipped += 1
                continue
            current = self.scans.get(ip) or {}
            if current.get("status") in ("Requested", "Queued", "Running", "New"):
                skipped += 1
                continue
            clash = self.nm.local.conflict_for(ip)
            if clash:
                self.scans[ip] = {"task": "", "status": "Failed", "progress": 0, "started": now,
                    "finished": now, "error": f"{ip} has an IP conflict ({', '.join(clash)}); scan not queued.",
                    "count": 0, "mac": str(dev.get("mac") or "").lower(), "public": False,
                    "authorized": False, "results": []}
                skipped += 1
                continue
            self.scans[ip] = {"task": "", "status": "Queued", "progress": 0, "started": now,
                "queued_at": time.time(), "finished": 0, "error": "", "count": 0,
                "mac": str(dev.get("mac") or "").lower(), "public": False,
                "authorized": False, "results": []}
            queued += 1
        if queued:
            self._prune_history()
            self._save()
            self.wake.set()
        return queued, skipped

    def start_next_queued(self) -> bool:
        """Start exactly one queued scan, and only when no real GMP task is active."""
        if any(s.get("task") and s.get("status") in ("Requested", "Queued", "Running", "New")
               for s in self.scans.values()):
            return False
        waiting = [(ip, s) for ip, s in self.scans.items()
                   if s.get("status") == "Queued" and not s.get("task")]
        if not waiting:
            return False
        ip, row = min(waiting, key=lambda item: float(item[1].get("queued_at") or item[1].get("started") or 0))
        error = self.start_scan(ip, _from_queue=True)
        if error:
            row.update({"status": "Failed", "finished": int(time.time()), "error": error[:240]})
            self._save()
        return True

    def start_scan(self, ip: str, authorized_public: bool = False, _from_queue: bool = False) -> str:
        """Create a target + task for a mapped device or explicitly authorized public IPv4 target."""
        if not IP_RE.match(ip or ""):
            return "That isn't a valid IPv4 address."
        if authorized_public:
            import ipaddress
            try:
                if not ipaddress.ip_address(ip).is_global:
                    return "The target must be a globally routable public IPv4 address."
            except ValueError:
                return "That isn't a valid public IPv4 address."
            if any(s.get("public") and s.get("status") in ("Requested", "Queued", "Running", "New")
                   for s in self.scans.values()):
                return "An authorized public OpenVAS scan is already queued or running."
        elif not any(d.get("ip") == ip for d in self.nm.devices.values()):
            return "That device isn't on your network map."
        cur = self.scans.get(ip)
        if cur and cur.get("status") in ("Requested", "Queued", "Running", "New"):
            if not (_from_queue and cur.get("status") == "Queued" and not cur.get("task")):
                return "A scan of this device is already running."
        active = [row for row in self.scans.values()
                  if row.get("task") and row.get("status") in ("Requested", "Queued", "Running", "New")]
        if active:
            return "Another OpenVAS scan is already running. LanPulse runs scans one at a time to protect the server."
        if not _from_queue and any(row.get("status") == "Queued" and not row.get("task") for row in self.scans.values()):
            return "OpenVAS has scans queued. This scan will be handled after the queued devices."
        if authorized_public:
            now = int(time.time())
            memory = self.__dict__.setdefault("_public_cooldown_memory", {})
            memory = self._public_cooldown_memory = {t: ts for t, ts in memory.items() if now - ts < self.TARGET_COOLDOWN_SECONDS}
            previous_target = max(int((cur or {}).get("started") or 0), memory.get(ip, 0))
            target_wait = self.TARGET_COOLDOWN_SECONDS - (now - previous_target)
            if previous_target and target_wait > 0:
                return f"This public target was scanned recently. Try again in about {max(1, (target_wait + 59) // 60)} minute(s)."
            previous_public = max([int(row.get("started") or 0) for row in self.scans.values() if row.get("public")]
                                  + list(memory.values()), default=0)
            global_wait = self.GLOBAL_PUBLIC_COOLDOWN_SECONDS - (now - previous_public)
            if previous_public and global_wait > 0:
                return f"A public OpenVAS scan was started recently. Wait about {global_wait} second(s) before another public scan."
        if self.feed_updating():
            return "OpenVAS is updating its vulnerability feed. Try again when that has finished."
        clash = self.nm.local.conflict_for(ip) if not authorized_public else []
        if clash:
            return (f"{ip} is being answered by more than one device ({', '.join(clash)}), so a scan could land on either "
                    "one. Give one of them another address, then scan again.")
        try:
            with self._open() as g:
                cfg = g.find_id("get_configs", "config", CONFIG_NAME)
                scanner = g.find_id("get_scanners", "scanner", SCANNER_NAME)
                plist = g.find_id("get_port_lists", "port_list", PORTLIST_NAME)
                stamp = time.strftime("%Y%m%d-%H%M%S")
                t = g.cmd(f"<create_target><name>LanPulse {ip} {stamp}</name><hosts>{ip}</hosts>"
                          f"<alive_tests>{ALIVE_TEST}</alive_tests><port_list id=\"{plist}\"/></create_target>")
                task = g.cmd(f"<create_task><name>LanPulse {ip} {stamp}</name><config id=\"{cfg}\"/>"
                             f"<target id=\"{t.get('id')}\"/><scanner id=\"{scanner}\"/></create_task>")
                tid = task.get("id", "")
                g.cmd(f"<start_task task_id=\"{tid}\"/>")
        except GmpError as e:
            return str(e)
        except Exception as e:
            return f"{type(e).__name__}: {e}"[:200]
        dev = next((d for d in self.nm.devices.values() if d.get("ip") == ip), {})
        self.scans[ip] = {"task": tid, "status": "Requested", "progress": 0, "started": int(time.time()),
                          "finished": 0, "error": "", "count": 0, "mac": str(dev.get("mac") or "").lower(),
                          "public": bool(authorized_public), "authorized": bool(authorized_public), "results": []}
        self._prune_history()
        self._save()
        self.wake.set()
        return ""

    def stop_scan(self, ip: str) -> str:
        """Stop an active Greenbone task or remove a queued scan so its target can be retried."""
        row = self.scans.get(ip)
        if not row or row.get("status") not in ("Requested", "Queued", "Running", "New"):
            return "This target has no active scan to stop."
        task_id = str(row.get("task") or "")
        if task_id:
            try:
                with self._open() as g:
                    g.cmd(f'<stop_task task_id="{task_id}"/>')
            except Exception as e:
                return f"Couldn't stop the Greenbone task: {str(e)[:180]}"
        now = int(time.time())
        row.update({"status": "Stopped", "progress": 0, "finished": now,
                    "error": "Stopped/reset by the user.", "task": ""})
        self._save()
        self.wake.set()
        return ""

    def poll(self):
        """Update running scans; import results of finished ones."""
        active = {ip: s for ip, s in self.scans.items()
                  if s.get("task") and s.get("status") in ("Requested", "Queued", "Running", "New")}
        if not active:
            return
        try:
            g = self._open()
        except Exception as e:
            log.info("OpenVAS poll skipped: %s", e)
            return
        with g:
            for ip, s in active.items():
                try:
                    root = g.cmd(f"<get_tasks task_id=\"{s['task']}\"/>")
                    task = root.find("task")
                    if task is None:
                        s["status"], s["error"] = "Failed", "OpenVAS no longer has this scan."
                        continue
                    s["status"] = (task.findtext("status") or "").strip() or s["status"]
                    try:
                        s["progress"] = max(0, int(float(task.findtext("progress") or 0)))
                    except ValueError:
                        pass
                    if s["status"] == "Done":
                        stats = {}
                        items = fetch_task_results(g, s["task"], ip, stats=stats)
                        s["finished"], s["count"], s["progress"] = int(time.time()), len(items), 100
                        clash = self.nm.local.conflict_for(ip, since=s.get("started", 0))
                        if not stats.get("raw"):
                            s["error"] = UNREACHED       # keep any earlier findings rather than wipe them with nothing
                        elif clash:
                            # Don't attach findings that may belong to the other machine
                            s["error"] = (f"{ip} was answered by more than one device ({', '.join(clash)}) during the scan, "
                                          "so the results can't be trusted and were not saved. Fix the address conflict and scan again.")
                            s["count"] = 0
                        elif s.get("public"):
                            s["results"] = items
                        else:
                            self._import(ip, items)
                    elif s["status"] in ("Stopped", "Interrupted", "Failed"):
                        s["error"] = f"The scan {s['status'].lower()}."
                except GmpError as e:
                    s["error"] = str(e)
        self._save()

    def items_for(self, d: dict) -> list:
        """OpenVAS findings that really belong to this device. Scans are requested by IP address, and addresses get
        reused (DHCP, swapped VMs), so findings are tied to the machine's MAC and ignored if the device differs."""
        items = d.get("openvas") or []
        if not items:
            return []
        f = d.get("openvas_for") or {}
        mac = str(d.get("mac") or "").lower()
        if f.get("mac"):
            return items if f["mac"] == mac else []
        # Older results with no record of which machine was scanned: a scan that finished before this device first
        # appeared can't be about it
        fin = (self.scans.get(d.get("ip")) or {}).get("finished") or 0
        if fin and d.get("first_seen") and fin < d["first_seen"]:
            return []
        return items

    def _import(self, ip: str, items: list[dict]):
        mac = str((self.scans.get(ip) or {}).get("mac") or "").lower()
        for d in list(self.nm.devices.values()):          # a copy: this runs in a worker thread
            if (mac and str(d.get("mac") or "").lower() == mac) or (not mac and d.get("ip") == ip):
                d["openvas"] = items
                d["openvas_for"] = {"ip": ip, "mac": mac or str(d.get("mac") or "").lower()}
                crit = sum(1 for i in items if i["severity"] >= 9)
                self.nm.event("openvas", d, f"OpenVAS scan finished: {len(items)} findings"
                              + (f", {crit} critical" if crit else ""), "bad" if crit else "info", feed=False)
                self.nm.save()
                try:
                    self.nm.vulns.evaluate()
                except Exception:
                    log.exception("re-evaluating vulnerabilities failed")
                return

    async def run(self):
        while True:
            try:
                c = self.cfg()
                if c["enabled"] and self.installed():
                    await asyncio.to_thread(self.poll)
                    if not self.feed_updating() and not any(s.get("task") and s.get("status") in ("Requested", "Queued", "Running", "New")
                               for s in self.scans.values()):
                        if any(s.get("status") == "Queued" and not s.get("task") for s in self.scans.values()):
                            await asyncio.to_thread(self.start_next_queued)
                        elif c["auto"]:
                            await asyncio.to_thread(self.auto_scan)
            except Exception:
                log.exception("OpenVAS loop failed")
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=60)
            except asyncio.TimeoutError:
                pass
            self.wake.clear()

    def auto_scan(self):
        """Weekly rescan of online devices, one at a time (OpenVAS is heavy)."""
        if any(s.get("status") in ("Requested", "Queued", "Running", "New") for s in self.scans.values()):
            return
        week = 7 * 86400
        def mine(d):    # a scan record only counts for the machine that was scanned, not whoever holds the IP now
            s = self.scans.get(d["ip"], {})
            return s if not s.get("mac") or s["mac"] == str(d.get("mac") or "").lower() else {}
        due = [d for d in list(self.nm.devices.values()) if d.get("online") and d.get("ip") and not d.get("is_self")
               and time.time() - mine(d).get("finished", 0) > week
               and time.time() - mine(d).get("started", 0) > week]
        if due:
            self.start_scan(due[0]["ip"])
