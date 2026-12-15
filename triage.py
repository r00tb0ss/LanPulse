# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Automatic triage: related warnings about one device become one scored incident.

LanPulse already raises separate warnings from separate places. Triage reads them (it never changes them, and it
never changes how they are detected) and groups everything about the same device that happens within a day of the
previous warning into one incident:

  * anomaly   a departure from the device's normal behaviour (baseline.py)
  * lan       inside-the-network detections: network sweeps, port scans, lateral movement, ARP spoofing, IPS
  * honeypot  the device touched the honeypot
  * dns       the device looked up a known malware domain
  * traffic   the device connected to a known botnet C2 or to an address that attacked you
  * file      a file captured from the device (a honeypot session started by a LAN device)
  * attack    the device sent an exploit, or took part in a flood (exploitwatch.py)

Each incident gets a 0-100 score from fixed weights: the strongest warning of each kind counts in full, repeats of
the same kind add a little, and each *different* kind adds a corroboration bonus (two independent sources agreeing
is much stronger than one source repeating). The score and every warning behind it are shown, so it can be checked.

The AI analyst only writes the plain-English "what happened and what to do" summary from the incident's evidence;
it never decides what is an incident. Suggested actions are only suggestions: LanPulse never blocks, isolates or
changes anything by itself.

Noise control: one alert per incident (again only if it climbs to a higher band), only for incidents at or above the
alert score in Settings, and only when the incident adds something the original warnings did not already alert on
(more than one kind of evidence, or baseline anomalies, which never alert by themselves). Incidents close after 3
quiet days; closed ones are kept 60 days; each incident keeps at most 200 warnings and counts the rest.
"""
from __future__ import annotations

import json

import fingerprint
import time

WINDOW = 86400                 # a warning joins the device's open incident if it is within a day of the last one
CLOSE_AFTER = 3 * 86400
KEEP_CLOSED = 60 * 86400
SIG_CAP = 200
LOOKBACK = 7 * 86400           # first run: pick up the last week's warnings

# weight of each warning (0-100 scale). Anomalies carry their own score from baseline.py.
LAN_WEIGHTS = {"honeypot": 45, "lateral": 40, "arp_spoof": 50, "rogue_dhcp": 40, "ips": 35, "port_scan": 30,
               "arp_sweep": 20, "tcp_sweep": 20, "ip_conflict": 10, "router_changed": 10}
ATTACK_WEIGHTS = {"exploit": 45, "flood_out": 50}
WEIGHTS = {"c2": 60, "attacker": 35, "malware_dns": 45, "malware_dns_blocked": 25, "file": 50, "honeypot_hit": 45}
# What still counts for a honeypot. Its internet traffic is the attackers' (payload fetches, C2 lookups, the router's
# IPS flagging those fetches), so anomalies, malware DNS, bad destinations, IPS hits and captured files from it are
# lure, not evidence. A honeypot reaching your *other* devices is different: that is an attacker breaking out of it.
HONEYPOT_KEEP = {"lateral", "port_scan", "arp_sweep", "tcp_sweep", "arp_spoof", "rogue_dhcp", "honeypot", "honeypot_hit",
                 "ip_conflict", "router_changed", "exploit"}
BONUS = 10                     # per additional independent kind of evidence
BANDS = ((80, "critical"), (60, "high"), (35, "medium"), (0, "low"))
BAND_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS tr_inc (id INTEGER PRIMARY KEY, dev TEXT, opened REAL, updated REAL, score INT,"
    " severity TEXT, status TEXT DEFAULT 'open', notified TEXT DEFAULT '', extra INT DEFAULT 0, ai TEXT DEFAULT '',"
    " ai_t REAL DEFAULT 0, ai_model TEXT DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS tr_inc_dev ON tr_inc (dev, status)",
    "CREATE TABLE IF NOT EXISTS tr_sig (id INTEGER PRIMARY KEY, inc INT, t REAL, source TEXT, kind TEXT, text TEXT,"
    " weight INT, ref TEXT UNIQUE)",
    "CREATE INDEX IF NOT EXISTS tr_sig_inc ON tr_sig (inc, t)",
    "CREATE TABLE IF NOT EXISTS tr_state (k TEXT PRIMARY KEY, v TEXT)",
]

SOURCE_LABEL = {"anomaly": "Unusual behaviour", "lan": "Inside-network detection", "honeypot": "Honeypot",
                "dns": "Malware DNS lookup", "traffic": "Bad destination", "file": "Captured file",
                "attack": "Exploit or flood sent"}


def _lan(ip) -> bool:
    try:
        import ipaddress
        return ipaddress.ip_address(str(ip or "")).is_private
    except ValueError:
        return False


def band(score: int) -> str:
    return next(name for floor, name in BANDS if score >= floor)


def score_signals(sigs: list[dict]) -> int:
    """0-100. Per source: the strongest warning in full plus a quarter of the rest (at most 1.5x the strongest).
    Then +BONUS for every additional source."""
    by: dict[str, list[int]] = {}
    for s in sigs:
        by.setdefault(s["source"], []).append(int(s["weight"]))
    total = 0.0
    for ws in by.values():
        top = max(ws)
        total += min(top * 1.5, top + 0.25 * (sum(ws) - top))
    total += BONUS * max(0, len(by) - 1)
    return int(min(100, round(total)))


class Triage:
    def __init__(self, engine):
        self.e = engine
        self.db, self.lock = engine.db, engine.lock
        with self.lock:
            for s in SCHEMA:
                self.db.execute(s)
            self.db.commit()

    def _state(self, k, default=None):
        row = self.db.execute("SELECT v FROM tr_state WHERE k = ?", (k,)).fetchone()
        return json.loads(row[0]) if row else default

    # ---- collecting warnings (read only, from the other modules' data)
    def collect(self, since: float, until: float) -> list[dict]:
        out = []
        for a in self.e.baseline.open_anomalies(since):
            ad = self.e.device(a["dev"]) or {}
            if a["t"] < until and a["status"] == "open" and not fingerprint.honeypot_reason(ad):
                out.append({"dev": a["dev"], "t": a["t"], "source": "anomaly", "kind": a["kind"], "text": a["text"],
                            "weight": a["score"], "ref": f"anom:{a['id']}"})
        for ev in self.e.read_local_events(since, until):
            d = self.e.device_by_ip(ev["src"]) if ev.get("src") else self.e.device_by_mac(ev.get("mac", ""))
            if not d or d.get("is_self") or ev["kind"] not in LAN_WEIGHTS:
                continue
            if d.get("scans_ok") and ev["kind"] in ("port_scan", "arp_sweep", "tcp_sweep", "lateral"):
                continue                   # a scanner you allowed (LocalWatch ignores these too; belt and braces)
            if fingerprint.honeypot_reason(d) and ev["kind"] not in HONEYPOT_KEEP:
                continue                   # e.g. the router's IPS flagging the honeypot's payload downloads
            src = "honeypot" if ev["kind"] == "honeypot" else "lan"
            out.append({"dev": d["id"], "t": ev["t"], "source": src, "kind": ev["kind"],
                        "text": ev.get("detail") or ev["kind"], "weight": LAN_WEIGHTS[ev["kind"]],
                        "ref": f"local:{ev['t']:.3f}:{ev['kind']}:{ev.get('src') or ev.get('mac')}"})
        for h in self.e.read_honeypot_hits(since, until):
            d = self.e.device_by_ip(h["ip"])
            if not d or d.get("is_self"):
                continue
            out.append({"dev": d["id"], "t": h["t"], "source": "honeypot", "kind": "honeypot_hit",
                        "text": f"Connected to the honeypot's fake {h['service']} service (port {h['port']})"
                                + (" and tried a login" if h.get("creds") else ""),
                        "weight": WEIGHTS["honeypot_hit"], "ref": f"pot:{h['id']}"})
        for h in self.e.read_dns_hits(since, until):
            d = self.e.device_by_ip(h["client"])
            if not d or d.get("is_self") or fingerprint.honeypot_reason(d):
                continue                   # a honeypot's own internet traffic is lure, not evidence
            k = "malware_dns_blocked" if h.get("blocked") else "malware_dns"
            out.append({"dev": d["id"], "t": h["t"], "source": "dns", "kind": k,
                        "text": f"Looked up {h['domain']}, a known malware domain"
                                + (" (blocked by your DNS filter)" if h.get("blocked") else " (not blocked)"),
                        "weight": WEIGHTS[k], "ref": f"dns:{h['t']:.3f}:{h['client']}:{h['domain']}"})
        for f in self.e.read_bad_flows(since, until):
            d = self.e.device_by_ip(f["src"])
            if not d or d.get("is_self") or fingerprint.honeypot_reason(d):
                continue                   # a honeypot's own internet traffic is lure, not evidence
            k = "c2" if f["c2"] else "attacker"
            what = "a known botnet command-and-control server" if f["c2"] else "an address that attacked your network"
            out.append({"dev": d["id"], "t": f["t"], "source": "traffic", "kind": k,
                        "text": f"Connected to {f['dst']} port {f['dport']}, {what} ({f['n']} connection"
                                f"{'s' if f['n'] != 1 else ''})", "weight": WEIGHTS[k],
                        "ref": f"flow:{f['m']}:{f['src']}:{f['dst']}:{f['dport']}"})
        for s in self.e.read_lan_files(since, until):
            d = self.e.device_by_ip(s["ip"])
            if not d or d.get("is_self") or fingerprint.honeypot_reason(d):
                continue                   # a honeypot's own internet traffic is lure, not evidence
            out.append({"dev": d["id"], "t": s["t"], "source": "file", "kind": "file",
                        "text": f"Sent {s['files']} file{'s' if s['files'] != 1 else ''} to a honeypot sensor "
                                f"(session {s['id']})", "weight": WEIGHTS["file"], "ref": f"file:{s['id']}"})
        for ev in self.e.read_exploit_events(since, until):
            if ev["kind"] not in ATTACK_WEIGHTS:
                continue                   # floods *against* a device are not evidence about the device itself
            d = self.e.device_by_ip(ev["src"])
            if not d or d.get("is_self") or d.get("scans_ok"):
                continue
            if fingerprint.honeypot_reason(d) and not (ev["kind"] == "exploit" and _lan(ev.get("dst"))):
                continue                   # a honeypot attacking the internet is lure; attacking your LAN is a breakout
            out.append({"dev": d["id"], "t": ev["t"], "source": "attack", "kind": ev["kind"],
                        "text": ev.get("detail") or ev.get("title") or ev["kind"], "weight": ATTACK_WEIGHTS[ev["kind"]],
                        "ref": f"attack:{ev['t']:.3f}:{ev['kind']}:{ev.get('rule')}:{ev['src']}:{ev.get('dst')}"})
        if getattr(self.e, "demo", False):
            out += [s for s in self.e.demo_signals() if since <= s["t"] < until]
        return sorted(out, key=lambda s: s["t"])

    # ---- grouping
    def run(self, now: float | None = None) -> list[int]:
        """Pull new warnings into incidents. Returns ids of incidents that changed."""
        now = now or time.time()
        with self.lock:
            since = self._state("cursor", now - LOOKBACK)
        # a little overlap: warnings can be written a few seconds late (refs make re-reading harmless)
        sigs = self.collect(since - 600, now)
        changed: set[int] = set()
        with self.lock:
            for s in sigs:
                if self.db.execute("SELECT 1 FROM tr_sig WHERE ref = ?", (s["ref"],)).fetchone():
                    continue
                row = self.db.execute("SELECT id, updated FROM tr_inc WHERE dev = ? AND status = 'open' "
                                      "ORDER BY updated DESC LIMIT 1", (s["dev"],)).fetchone()
                if row and s["t"] - row[1] <= WINDOW:
                    inc = row[0]
                    self.db.execute("UPDATE tr_inc SET updated = MAX(updated, ?) WHERE id = ?", (s["t"], inc))
                else:
                    cur = self.db.execute("INSERT INTO tr_inc (dev, opened, updated, score, severity) VALUES "
                                          "(?,?,?,0,'low')", (s["dev"], s["t"], s["t"]))
                    inc = cur.lastrowid
                n = self.db.execute("SELECT COUNT(*) FROM tr_sig WHERE inc = ?", (inc,)).fetchone()[0]
                if n >= SIG_CAP:
                    self.db.execute("UPDATE tr_inc SET extra = extra + 1 WHERE id = ?", (inc,))
                    # still remember the ref so it is not counted twice
                    self.db.execute("INSERT OR IGNORE INTO tr_sig (inc, t, source, kind, text, weight, ref) VALUES "
                                    "(?,?,?,?,?,?,?)", (-inc, s["t"], s["source"], s["kind"], "", 0, s["ref"]))
                else:
                    self.db.execute("INSERT OR IGNORE INTO tr_sig (inc, t, source, kind, text, weight, ref) VALUES "
                                    "(?,?,?,?,?,?,?)", (inc, s["t"], s["source"], s["kind"], s["text"][:300],
                                                        int(s["weight"]), s["ref"]))
                changed.add(inc)
            self.db.execute("INSERT OR REPLACE INTO tr_state VALUES ('cursor', ?)", (json.dumps(now),))
            self.db.commit()
        for inc in changed:
            self.rescore(inc)
        self.housekeeping(now)
        return sorted(changed)

    def _live_signals(self, inc: int) -> list[dict]:
        """The incident's warnings, minus anomalies you have since marked as normal."""
        rows = self.db.execute("SELECT t, source, kind, text, weight, ref FROM tr_sig WHERE inc = ? ORDER BY t",
                               (inc,)).fetchall()
        sigs = [dict(zip(("t", "source", "kind", "text", "weight", "ref"), r)) for r in rows]
        normal = {f"anom:{i}" for (i,) in self.db.execute("SELECT id FROM bl_anom WHERE status = 'normal'")} \
            if any(s["ref"].startswith("anom:") for s in sigs) else set()
        return [s for s in sigs if s["ref"] not in normal]

    def rescore(self, inc: int) -> dict | None:
        with self.lock:
            row = self.db.execute("SELECT dev, severity, notified, status FROM tr_inc WHERE id = ?", (inc,)).fetchone()
            if not row:
                return None
            dev, _, notified, status = row
            sigs = self._live_signals(inc)
            score = score_signals(sigs)
            sev = band(score)
            self.db.execute("UPDATE tr_inc SET score = ?, severity = ? WHERE id = ?", (score, sev, inc))
            self.db.commit()
        if status == "open":
            self.maybe_notify(inc, dev, score, sev, notified, sigs)
        return {"score": score, "severity": sev}

    def maybe_notify(self, inc: int, dev: str, score: int, sev: str, notified: str, sigs: list[dict]):
        cfg = self.e.cfg()
        if score < int(cfg.get("notify_score", 60)):
            return
        if notified and BAND_RANK.get(notified, -1) >= BAND_RANK[sev]:
            return
        sources = {s["source"] for s in sigs}
        if len(sources) < 2 and "anomaly" not in sources:
            return          # one kind of warning, which already sent its own alert: an incident alert would repeat it
        d = self.e.device(dev)
        if not d:
            return
        name = self.e.label(d)
        kinds = ", ".join(SOURCE_LABEL.get(s, s).lower() for s in sorted(sources))
        self.e.notify("incidents", d, f"{sev.title()} incident: {name}",
                      f"{name} has a {sev} incident (score {score}/100) built from {len(sigs)} warning"
                      f"{'s' if len(sigs) != 1 else ''}: {kinds}. Open LanPulse to see the evidence and suggested "
                      f"next steps.", 5 if sev == "critical" else 4)
        with self.lock:
            self.db.execute("UPDATE tr_inc SET notified = ? WHERE id = ?", (sev, inc))
            self.db.commit()

    def housekeeping(self, now: float):
        with self.lock:
            self.db.execute("UPDATE tr_inc SET status = 'closed' WHERE status = 'open' AND updated < ?",
                            (now - CLOSE_AFTER,))
            old = [i for (i,) in self.db.execute("SELECT id FROM tr_inc WHERE status != 'open' AND updated < ?",
                                                 (now - KEEP_CLOSED,))]
            for i in old:
                self.db.execute("DELETE FROM tr_sig WHERE inc IN (?, ?)", (i, -i))
                self.db.execute("DELETE FROM tr_inc WHERE id = ?", (i,))
            gone = {r[0] for r in self.db.execute("SELECT DISTINCT dev FROM tr_inc")} - set(self.e.device_ids())
            for dev in gone:
                for (i,) in self.db.execute("SELECT id FROM tr_inc WHERE dev = ?", (dev,)).fetchall():
                    self.db.execute("DELETE FROM tr_sig WHERE inc IN (?, ?)", (i, -i))
                self.db.execute("DELETE FROM tr_inc WHERE dev = ?", (dev,))
            self.db.commit()

    def drop_lure(self, dev: str):
        """The device turned out to be a honeypot: take the warnings that came from its lure traffic out of its
        incidents, rescore what is left, and dismiss incidents that had nothing else."""
        with self.lock:
            ids = [i for (i,) in self.db.execute("SELECT id FROM tr_inc WHERE dev = ?", (dev,))]
            keep = ",".join("?" * len(HONEYPOT_KEEP))
            for i in ids:
                self.db.execute(f"DELETE FROM tr_sig WHERE inc IN (?, ?) AND kind NOT IN ({keep})",
                                (i, -i, *sorted(HONEYPOT_KEEP)))
            empty = [i for i in ids if not self.db.execute("SELECT 1 FROM tr_sig WHERE inc = ?", (i,)).fetchone()]
            for i in empty:
                self.db.execute("UPDATE tr_inc SET status = 'dismissed', score = 0, severity = 'low' WHERE id = ?", (i,))
            self.db.commit()
        for i in ids:
            if i not in empty:
                self.rescore(i)

    # ---- owner actions
    def set_status(self, inc: int, status: str) -> bool:
        if status not in ("open", "resolved", "dismissed"):
            return False
        with self.lock:
            cur = self.db.execute("UPDATE tr_inc SET status = ? WHERE id = ?", (status, inc))
            self.db.commit()
            return cur.rowcount > 0

    # ---- reading
    def _row(self, r) -> dict:
        keys = ("id", "dev", "opened", "updated", "score", "severity", "status", "notified", "extra", "ai", "ai_t",
                "ai_model")
        return dict(zip(keys, r))

    def list(self, status: str = "open", limit: int = 50) -> list[dict]:
        q = "SELECT id, dev, opened, updated, score, severity, status, notified, extra, ai, ai_t, ai_model FROM tr_inc"
        args: tuple = ()
        if status != "all":
            q += " WHERE status = ?"
            args = (status,)
        q += " ORDER BY (status = 'open') DESC, score DESC, updated DESC LIMIT ?"
        with self.lock:
            rows = [self._row(r) for r in self.db.execute(q, (*args, limit))]
            for inc in rows:
                sigs = self._live_signals(inc["id"])
                inc["sources"] = sorted({s["source"] for s in sigs})
                inc["count"] = len(sigs) + inc["extra"]
                inc["headline"] = max(sigs, key=lambda s: s["weight"])["text"] if sigs else ""
        for inc in rows:
            self._decorate(inc)
        return rows

    def get(self, inc: int) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT id, dev, opened, updated, score, severity, status, notified, extra, ai, ai_t, "
                                "ai_model FROM tr_inc WHERE id = ?", (inc,)).fetchone()
            if not r:
                return None
            out = self._row(r)
            sigs = self._live_signals(inc)
        out["signals"] = sigs
        out["sources"] = sorted({s["source"] for s in sigs})
        out["count"] = len(sigs) + out["extra"]
        out["breakdown"] = [{"source": src, "label": SOURCE_LABEL.get(src, src),
                             "count": sum(1 for s in sigs if s["source"] == src),
                             "top": max(s["weight"] for s in sigs if s["source"] == src)} for src in out["sources"]]
        out["suggestions"] = suggestions(out, self.e.device(out["dev"]) or {})
        self._decorate(out)
        return out

    def for_device(self, dev: str) -> list[dict]:
        with self.lock:
            ids = [i for (i,) in self.db.execute("SELECT id FROM tr_inc WHERE dev = ? ORDER BY updated DESC LIMIT 5",
                                                 (dev,))]
        return [x for x in (self.get(i) for i in ids) if x]

    def _decorate(self, inc: dict):
        d = self.e.device(inc["dev"]) or {}
        inc["name"] = self.e.label(d) if d else inc["dev"]
        inc["ip"] = d.get("ip", "")
        inc["type"] = d.get("type", "")
        inc["role"] = (d.get("fp") or {}).get("label", "")

    def storage(self) -> dict:
        with self.lock:
            return {t: self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("tr_inc", "tr_sig")}

    # ---- the AI summary
    def explain(self, inc_id: int, model: str = "") -> dict:
        inc = self.get(inc_id)
        if not inc:
            return {"error": "Incident not found"}
        res = self.e.ai_explain(inc, model)
        if res.get("summary"):
            with self.lock:
                self.db.execute("UPDATE tr_inc SET ai = ?, ai_t = ?, ai_model = ? WHERE id = ?",
                                (res["summary"], time.time(), res.get("model", ""), inc_id))
                self.db.commit()
        return res


def suggestions(inc: dict, d: dict) -> list[dict]:
    """What the owner could do next, from fixed rules. LanPulse does none of this by itself."""
    kinds = {s["kind"] for s in inc.get("signals", [])}
    name = d.get("name") or d.get("friendly") or d.get("hostname") or d.get("ip") or "the device"
    out = []

    def add(text, action=""):
        if not any(x["text"] == text for x in out):
            out.append({"text": text, "action": action})

    bad = sorted({s["text"].split(" port ")[0].replace("Connected to ", "") for s in inc.get("signals", [])
                  if s["kind"] in ("c2", "attacker")})[:3]
    if "c2" in kinds:
        add(f"Disconnect {name} from the network until you have checked it: it talked to a botnet control server.")
    if bad:
        add(f"Block {', '.join(bad)} on your router's firewall.")
    if "malware_dns" in kinds:
        domains = sorted({s["text"].split()[2].rstrip(",") for s in inc["signals"] if s["kind"] == "malware_dns"})[:3]
        add(f"Add {', '.join(domains)} to your Pi-hole or AdGuard blocklist; it was not blocked.")
    if fingerprint.honeypot_reason(d) and kinds & HONEYPOT_KEEP:
        add(f"{name} is one of your honeypots, and it reached other devices on your network. An attacker may have "
            "broken out of the decoy: cut it off from your LAN (its own VLAN or a firewall rule), then rebuild it.")
    elif kinds & {"honeypot", "honeypot_hit", "lateral", "port_scan", "arp_sweep", "fanout"}:
        add(f"Find out who or what on {name} is scanning or probing other devices. If it was you (a scan you ran), "
            "mark the device as allowed to scan in its settings; if not, take it off the network and check it.")
    if "arp_spoof" in kinds or "rogue_dhcp" in kinds:
        add(f"{name} may be trying to intercept traffic. Unplug it, then check your router's DHCP and ARP tables.")
    if "flood_out" in kinds:
        add(f"Disconnect {name} from the network: it flooded an internet address the way botnet members do in a "
            "DDoS. Reset it to factory settings, update its firmware and change its password before reconnecting it.")
    if "exploit" in kinds:
        add(f"{name} sent exploit attacks to other devices. Unless it is a security tool you run (then mark it as "
            "allowed to scan), it is probably infected: take it off the network and check it.")
    if "file" in kinds:
        add("Open the captured file in the Honeypot tab's malware analysis before doing anything else with it.")
    if "port" in kinds:
        add(f"Check which program on {name} uses the new internet port, and update or remove it if you don't know it.")
    if "volume" in kinds or "dest_burst" in kinds or "domain_burst" in kinds:
        add(f"Check whether {name} was running a backup, update or big download at that time.")
    if kinds & {"dest", "domain", "hour"}:
        add("If the new behaviour is expected (a new app, a new service), mark it as normal so it is not flagged again.")
    add(f"Run a thorough port scan of {name} to see everything it has open.", "thorough")
    return out
