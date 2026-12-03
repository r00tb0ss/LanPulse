# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Optional deep analysis of captured honeypot programs with Ghidra (off by default).

The web process never runs Ghidra or Java itself. It copies a captured file into data/ghidra/job and writes a request;
a root-owned systemd path unit (lanpulse-ghidra-run) runs Ghidra's headless analyzer inside a sandbox with no network,
a memory cap and a time limit, and writes a JSON report back. Installing or removing Ghidra goes through a second
helper (lanpulse-ghidra) in the same way as the YARA setup helper.

Nothing is executed: Ghidra only reads the file and disassembles and decompiles it. The report is written by a script
that ran over attacker-controlled input, so everything read back is bounded and treated as plain text.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import pathlib
import re
import threading
import time

log = logging.getLogger("lanpulse.ghidra")

HEX64 = re.compile(r"^[0-9a-f]{64}$")
INSTALL_DIR = pathlib.Path("/opt/lanpulse/ghidra")
SETUP_UNIT = pathlib.Path("/etc/systemd/system/lanpulse-ghidra.path")
RUN_UNIT = pathlib.Path("/etc/systemd/system/lanpulse-ghidra-run.path")
MIN_RAM_MB = 3400             # a "4 GB" machine reports about 3.7 GB; Ghidra's headless analyzer uses up to 2 GB of heap
MAX_REPORT = 8 * 1024 * 1024  # largest report read back
MAX_QUEUE = 50
JOB_TIMEOUT = 30 * 60         # the run helper stops Ghidra after 20 minutes; this is the web side's own backstop
KINDS = ("elf", "pe")         # what Ghidra can load from a captured file

# Caps applied to a report after it is read, whatever the script wrote.
CAPS = {"functions": 400, "strings": 600, "decompiled": 8, "imports": 500}


def ram_mb() -> int:
    try:
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _text(v, n: int = 300) -> str:
    """Plain printable text, capped. Report values come from an attacker's file."""
    s = str(v if v is not None else "")
    return "".join(c if c.isprintable() or c in "\n\t" else "�" for c in s[:n])


def _int(v) -> int:
    try:
        return max(0, min(int(v), 10**12))
    except (TypeError, ValueError):
        return 0


def _list(v) -> list:
    return v if isinstance(v, list) else []


def clean_report(raw) -> dict:
    """Bounded copy of a report written by tools/ghidra/LanPulseReport.java."""
    if not isinstance(raw, dict):
        raise ValueError("report is not a JSON object")
    prog = raw.get("program") if isinstance(raw.get("program"), dict) else {}
    program = {
        "format": _text(prog.get("format"), 80), "language": _text(prog.get("language"), 80),
        "compiler": _text(prog.get("compiler"), 40), "image_base": _text(prog.get("image_base"), 40),
        "entry_points": [_text(x, 40) for x in _list(prog.get("entry_points"))[:20]],
        "blocks": [{"name": _text(b.get("name"), 40), "start": _text(b.get("start"), 40), "size": _int(b.get("size")),
                    "perm": _text(b.get("perm"), 3)} for b in _list(prog.get("blocks"))[:40] if isinstance(b, dict)],
    }
    functions = [{"name": _text(f.get("name"), 120), "address": _text(f.get("address"), 40), "size": _int(f.get("size")),
                  "score": _int(f.get("score")), "why": [_text(w, 200) for w in _list(f.get("why"))[:6]],
                  "callers": _int(f.get("callers")), "syscalls": _int(f.get("syscalls"))}
                 for f in _list(raw.get("functions"))[:CAPS["functions"]] if isinstance(f, dict)]
    strings = [{"address": _text(s.get("address"), 40), "value": _text(s.get("value"), 300),
                "used_by": [_text(u, 120) for u in _list(s.get("used_by"))[:8]]}
               for s in _list(raw.get("strings"))[:CAPS["strings"]] if isinstance(s, dict)]
    decompiled = [{"name": _text(d.get("name"), 120), "address": _text(d.get("address"), 40), "score": _int(d.get("score")),
                   "why": [_text(w, 200) for w in _list(d.get("why"))[:6]], "truncated": bool(d.get("truncated")),
                   "c": _text(d.get("c"), 8000)}
                  for d in _list(raw.get("decompiled"))[:CAPS["decompiled"]] if isinstance(d, dict)]
    return {"schema": _int(raw.get("schema")), "ghidra_version": _text(raw.get("ghidra_version"), 40), "program": program,
            "function_count": _int(raw.get("function_count")),
            "imports": [_text(i, 120) for i in _list(raw.get("imports"))[:CAPS["imports"]]],
            "functions": functions, "strings": strings, "decompiled": decompiled}


def report_iocs(report: dict) -> dict:
    """Indicators in the strings Ghidra found, through the same finder the rest of the sample view uses."""
    from honeyanalysis import find_iocs           # late import: honeyanalysis imports this module
    text = "\n".join(s["value"] for s in report.get("strings", []))
    found = find_iocs(text)
    return {k: found.get(k, []) for k in ("urls", "ips", "domains")}


class Ghidra:
    """Settings, the job queue and stored reports. One analysis runs at a time."""

    def __init__(self, nm, samples_dir: pathlib.Path):
        self.nm = nm
        self.samples_dir = pathlib.Path(samples_dir)
        self.base = pathlib.Path(nm.data_dir) / "ghidra"
        self.job = self.base / "job"
        self.reports = self.base / "reports"
        self.demo = bool(getattr(getattr(nm, "args", None), "demo", False))
        self.lock = threading.Lock()
        self.queue: list[str] = []
        self.current = ""
        self.started = 0.0
        self.poll = 2.0               # seconds between checks of the run helper's status
        self._wake = threading.Event()
        self._thread = None
        for d in (self.base, self.job, self.reports):
            try:
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError:
                log.debug("could not create %s", d, exc_info=True)

    # ---- settings
    def settings(self) -> dict:
        s = getattr(self.nm, "settings", {}) or {}
        g = s.get("ghidra") if isinstance(s, dict) else None
        return g if isinstance(g, dict) else {}

    def set_auto(self, on: bool):
        s = self.nm.settings
        g = s.get("ghidra") if isinstance(s.get("ghidra"), dict) else {}
        g["auto"] = bool(on)
        s["ghidra"] = g
        self.nm.save_settings()

    def installed(self) -> dict:
        try:
            d = json.loads((INSTALL_DIR / "lanpulse-installed.json").read_text(encoding="utf-8"))
            if isinstance(d, dict) and (INSTALL_DIR / "app" / "support" / "analyzeHeadless").exists():
                return {"version": _text(d.get("version"), 40), "java": _text(d.get("java"), 120),
                        "installed_at": d.get("installed_at")}
        except (OSError, ValueError):
            pass
        return {}

    def _read_json(self, path: pathlib.Path) -> dict:
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def status(self) -> dict:
        task = self._read_json(self.base / "status.json")
        try:
            task["log"] = (self.base / "log.txt").read_text(encoding="utf-8", errors="replace")[-12000:]
        except OSError:
            task["log"] = ""
        ram = ram_mb()
        inst = self.installed()
        with self.lock:
            queue, current = list(self.queue), self.current
        return {"installed": bool(inst), **inst, "ram_mb": ram, "ram_ok": ram >= MIN_RAM_MB, "min_ram_mb": MIN_RAM_MB,
                "helper_installed": SETUP_UNIT.exists() and RUN_UNIT.exists() and not self.demo,
                "auto": bool(self.settings().get("auto")), "queue": len(queue), "running": current,
                "task": task, "login": bool(getattr(getattr(self.nm, "auth", None), "enabled", False))}

    def request_setup(self, action: str) -> tuple[bool, str]:
        """Hand install/remove to the root helper. The caller has already checked the login."""
        if action not in ("install", "remove"):
            return False, "Unknown Ghidra action."
        if action == "install" and ram_mb() < MIN_RAM_MB:
            return False, (f"This machine has {ram_mb() // 1024 or '<1'} GB of memory. Ghidra needs about 4 GB, "
                           "so deep analysis is not offered here.")
        status = self.base / "status.json"
        if self._read_json(status).get("state") in ("queued", "installing") or (self.base / "request").exists():
            return False, "A Ghidra setup task is already in progress."
        self._publish(status, {"state": "queued", "message": "Starting Ghidra task…", "t": time.time()})
        self._publish(self.base / "request", {"action": action, "t": time.time()})   # watched file last
        log.info("Ghidra %s requested from the dashboard", action)
        return True, ""

    @staticmethod
    def _publish(path: pathlib.Path, data: dict):
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    # ---- reports
    def result(self, sha: str) -> dict:
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return {"status": "invalid"}
        with self.lock:
            if self.current == sha:
                return {"status": "running", "started": self.started}
            if sha in self.queue:
                return {"status": "queued", "position": self.queue.index(sha) + 1}
        path = self.reports / (sha + ".json")
        d = self._read_json(path)
        return d if d.get("status") in ("done", "failed") else {"status": "none"}

    def evidence(self, sha: str) -> dict | None:
        """A shorter copy of a finished report for the AI analyst and the sample record."""
        r = self.result(sha)
        if r.get("status") != "done":
            return {"status": r.get("status")} if r.get("status") in ("queued", "running", "failed") else None
        rep = r.get("report", {})
        return {"status": "done", "analyzed_at": r.get("analyzed_at"), "ghidra_version": rep.get("ghidra_version"),
                "program": {k: rep.get("program", {}).get(k) for k in ("format", "language", "compiler", "entry_points")},
                "function_count": rep.get("function_count"), "imports": rep.get("imports", [])[:80],
                "suspicious_functions": [f for f in rep.get("functions", []) if f.get("score")][:25],
                "strings_used_by_code": [s for s in rep.get("strings", []) if s.get("used_by")][:150],
                "decompiled": rep.get("decompiled", [])[:4], "iocs": r.get("iocs", {})}

    # ---- queue
    def enqueue(self, sha: str, kind: str = "") -> tuple[bool, str]:
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return False, "Not a valid SHA-256."
        if not self.installed():
            return False, "Ghidra is not installed. Turn it on in Settings > Ghidra."
        if not RUN_UNIT.exists() or self.demo:
            return False, "The Ghidra run helper isn't installed. Re-run install.sh --upgrade once."
        if kind and kind not in KINDS:
            return False, "Ghidra deep analysis is for programs (Linux ELF or Windows PE), not scripts or data."
        if not (self.samples_dir / sha).is_file():
            return False, "The file itself is no longer stored, so it can't be analyzed."
        with self.lock:
            if sha == self.current or sha in self.queue:
                return True, ""
            if len(self.queue) >= MAX_QUEUE:
                return False, "The Ghidra queue is full. Try again later."
            self.queue.append(sha)
            if not self._thread or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._worker, name="ghidra", daemon=True)
                self._thread.start()
        self._wake.set()
        return True, ""

    def maybe_auto(self, sha: str, kind: str):
        """Called for each newly captured file. Queues programs when the owner turned on automatic analysis."""
        try:
            if kind in KINDS and self.settings().get("auto") and self.installed():
                self.enqueue(sha, kind)
        except Exception:
            log.debug("automatic Ghidra queueing failed", exc_info=True)

    def _worker(self):
        while True:
            with self.lock:
                if not self.queue:
                    self.current = ""
                    self._wake.clear()
                    if not self.queue:
                        self._thread = None
                        return
                sha = self.queue.pop(0)
                self.current, self.started = sha, time.time()
            try:
                self._save(sha, self._run(sha))
            except Exception as exc:
                log.warning("Ghidra analysis of %s failed: %s", sha[:16], exc)
                self._save(sha, {"status": "failed", "error": _text(exc, 300)})
            finally:
                with self.lock:
                    self.current = ""

    def _save(self, sha: str, d: dict):
        d.setdefault("analyzed_at", time.time())
        self._publish(self.reports / (sha + ".json"), d)

    def _run(self, sha: str) -> dict:
        data = (self.samples_dir / sha).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("the stored file no longer matches its hash")
        for name in ("report.json", "sample.bin", "status.json", "log.txt"):
            try:
                (self.job / name).unlink()
            except FileNotFoundError:
                pass
        tmp = self.job / "sample.bin.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, self.job / "sample.bin")
        self._publish(self.job / "request", {"sha256": sha, "t": time.time()})
        deadline = time.time() + JOB_TIMEOUT
        while time.time() < deadline:
            time.sleep(self.poll)
            st = self._read_json(self.job / "status.json")
            if st.get("sha256") != sha or st.get("state") not in ("done", "failed"):
                continue
            log_tail = ""
            try:
                log_tail = (self.job / "log.txt").read_text(encoding="utf-8", errors="replace")[-4000:]
            except OSError:
                pass
            if st["state"] == "failed":
                return {"status": "failed", "error": _text(st.get("message"), 300), "log": log_tail}
            path = self.job / "report.json"
            if path.is_symlink() or path.stat().st_size > MAX_REPORT:
                raise ValueError("the report is missing or too large")
            report = clean_report(json.loads(path.read_text(encoding="utf-8", errors="replace")))
            return {"status": "done", "report": report, "iocs": report_iocs(report),
                    "seconds": round(time.time() - self.started, 1)}
        return {"status": "failed", "error": "Ghidra did not finish in time."}
