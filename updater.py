# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Bookkeeping for Settings > Update: the last check, the last install attempt, the automatic-updates setting, and
.sha256 files chosen with a manual upload.

Nothing here installs anything. Installing is still done only by the root updater (install.sh writes it), which
re-checks the staged file's SHA-256, backs up the current version and rolls back on failure. Automatic updates only
do what a person could do with two clicks: download the newest release (checked against the checksum published with
it) into the staging slot, then ask the root updater to install it."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

AUTO_MODES = ("off", "notify", "install")
AUTO_WINDOW = (3, 5)          # automatic installs start between 03:00 and 04:59, server time
CHECK_EVERY = 12 * 3600       # automatic mode checks for a new release twice a day
DONE_SHOWN_FOR = 7 * 86400    # "Updated vA -> vB" stays in the banner for a week


def read_json(path: Path) -> dict:
    try:
        d = json.loads(Path(path).read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path: Path, data: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)


# ---- automatic updates setting (data/update/auto.json). Off unless someone turns it on.
def load_auto(upd_dir: Path) -> dict:
    d = read_json(Path(upd_dir) / "auto.json")
    mode = d.get("mode") if d.get("mode") in AUTO_MODES else "off"
    return {"mode": mode, "notified": str(d.get("notified") or ""), "note": str(d.get("note") or ""),
            "note_t": d.get("note_t") or 0}


def save_auto(upd_dir: Path, **changes) -> dict:
    cur = load_auto(upd_dir)
    if "mode" in changes and changes["mode"] not in AUTO_MODES:
        raise ValueError("Unknown automatic-updates choice.")
    if "note" in changes:
        changes.setdefault("note_t", int(time.time()))
    cur.update(changes)
    write_json(Path(upd_dir) / "auto.json", cur)
    return cur


# ---- last check for a new release (data/update/check.json)
def record_check(upd_dir: Path, result: dict, how: str = "manual") -> dict:
    keep = {"t": int(time.time()), "how": how}
    if result.get("error"):
        keep["error"] = str(result["error"])[:500]
        prev = load_check(upd_dir)          # keep the last good answer so the banner can still say what's out there
        for k in ("version", "url", "source", "newer"):
            if k in prev:
                keep[k] = prev[k]
    else:
        keep.update(version=str(result.get("version") or ""), url=str(result.get("url") or ""),
                    source=str(result.get("source") or ""), newer=bool(result.get("newer")))
    write_json(Path(upd_dir) / "check.json", keep)
    return keep


def load_check(upd_dir: Path) -> dict:
    return read_json(Path(upd_dir) / "check.json")


# ---- the last install attempt (data/update/attempt.json): which version went to which, and how it ended
def record_attempt(upd_dir: Path, frm: str, to: str, how: str) -> dict:
    d = {"from": frm, "to": to, "how": how, "t": int(time.time()), "result": ""}
    write_json(Path(upd_dir) / "attempt.json", d)
    return d


def load_attempt(upd_dir: Path) -> dict:
    return read_json(Path(upd_dir) / "attempt.json")


def settle_attempt(upd_dir: Path, state: str, message: str) -> dict:
    """Write down how the last attempt ended, once the root updater has said so."""
    a = load_attempt(upd_dir)
    if not a or a.get("result") or state not in ("done", "failed"):
        return a
    a["result"] = outcome(state, message)
    a["settled_t"] = int(time.time())
    write_json(Path(upd_dir) / "attempt.json", a)
    return a


def outcome(state: str, message: str) -> str:
    """Name what happened, from the root updater's own words (see install.sh):
    done | rolled_back (failed, previous version restored and verified) | rollback_failed (failed, and the restore
    couldn't be verified) | not_installed (refused before any file was changed) | ''."""
    if state == "done":
        return "done"
    if state != "failed":
        return ""
    m = (message or "").lower()
    if "rollback could not be verified" in m or "may be unavailable" in m:
        return "rollback_failed"
    if "previous version was restored" in m:
        return "rolled_back"
    return "not_installed"


# ---- a .sha256 file chosen together with lanpulse.zip
def parse_sha256(text: str) -> str:
    """The checksum from a sha256sum-style file ("<64 hex>  lanpulse.zip") or a bare hash."""
    m = re.match(r"\s*([a-fA-F0-9]{64})(?:\s+\*?\S.*)?\s*$", (text or "").splitlines()[0] if (text or "").strip() else "")
    if not m:
        raise ValueError("That .sha256 file doesn't contain a SHA-256 checksum.")
    return m.group(1).lower()


# ---- automatic updates: what to do now (pure, so it can be tested without a network or a clock)
def auto_decision(mode: str, newer: bool, latest: str, *, blocked: str, busy: bool,
                  staged_version: str, attempt: dict, notified: str, hour: int) -> tuple[str, str]:
    """('install' | 'notify' | '', why). Never downgrades, never replaces a file someone staged by hand, never retries
    a version that already failed, and only starts installs inside the overnight window."""
    if mode not in ("notify", "install") or not newer or not latest:
        return "", ""
    if mode == "notify" or blocked:
        why = f"Automatic install is paused: {blocked}." if mode == "install" else ""
        return ("" if notified == latest else "notify"), why
    if busy:
        return "", "An update is already running."
    if staged_version and staged_version != latest:
        return "", f"v{staged_version} is waiting in Ready to install, so the automatic update left it alone."
    if attempt.get("to") == latest and attempt.get("result") in ("rolled_back", "rollback_failed", "not_installed"):
        return "", f"Installing v{latest} failed before, so it won't be retried automatically. Install it by hand once the cause is fixed."
    if attempt.get("to") == latest and attempt.get("result") == "done":
        return "", f"v{latest} was installed but LanPulse still reports an older version; check the update log."
    if not (AUTO_WINDOW[0] <= hour < AUTO_WINDOW[1]):
        return "", f"v{latest} will be installed overnight ({AUTO_WINDOW[0]:02d}:00 to {AUTO_WINDOW[1]:02d}:00 server time)."
    return "install", ""
