# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Per-device baselines: what is normal for each device, and what is a big departure from it.

Once an hour LanPulse rolls the last complete hour of the router's outbound connection log (flows) and the DNS log
into a small profile per device:

  * dest    who it connects to (the network owner, e.g. "Amazon.com, Inc.", or the /24 when the owner is unknown)
  * port    which internet ports it uses
  * domain  which domains it looks up (registrable part only: api.foo.example.com -> example.com)
  * hour    which hours of the day it is active (count of days it was active in that hour)
  * volume  how many connections it makes per hour (kept 21 days)

Each device learns quietly for a period (10 days by default, 7-14 in Settings) and until it has been active on at
least half as many days. After that, each new hour is compared with the profile. Rules, not AI, so every anomaly
says exactly why it was raised. "Mark as normal" adds the thing to the profile so it is never flagged again.

Noise control:
  * Devices that visit new places every day (laptops, phones) are recognised during learning. For them a single new
    destination or domain is not an anomaly; only a burst far above their own daily rate is.
  * At most a handful of anomalies per device per hour (the strongest), the rest are counted.
  * Baseline anomalies never send alerts on their own. They feed the incident triage, which sends one alert per
    incident (see triage.py).
  * LanPulse's own traffic is never profiled. A device you marked "allowed to scan" is profiled, but hours where it
    behaves like a scanner (hundreds of ports or addresses) are skipped instead of learned or flagged.

Storage stays small and bounded: profiles are capped per device and kind, hourly volume and anomalies are pruned.
Raw data is only read; the flows and DNS tables are owned and pruned by their own modules.
"""
from __future__ import annotations

import ipaddress
import json
import time

import fingerprint

LEARN_DAYS_DEFAULT = 10
LEARN_DAYS_RANGE = (7, 14)
BOOTSTRAP_HOURS = 7 * 24          # on first start, learn from the week of history LanPulse already has
SETTLE = 120                      # seconds after an hour ends before it is rolled up (flows flush each minute)
KEY_CAP = {"dest": 1500, "domain": 2500, "port": 400}
HOUR_KEEP_DAYS = 21
ANOM_KEEP_DAYS = 30
ANOM_CAP = 5000
PER_HOUR_MAX = 5
TOP_SHOWN = 60                    # learned ports / networks / domains listed in the device panel (6 shown, rest on click)
VARIED_PER_DAY = {"dest": 6.0, "domain": 12.0}     # devices learning more new ones per day than this are "varied"

# Outbound ports that are rarely legitimate for a home device and common for malware or remote control.
SUSPICIOUS_PORTS = {23: "Telnet", 2323: "Telnet", 4444: "Metasploit shell", 1337: "backdoor", 31337: "backdoor",
                    6666: "IRC (botnets)", 6667: "IRC (botnets)", 6668: "IRC (botnets)", 6669: "IRC (botnets)",
                    6697: "IRC (botnets)", 5555: "Android debugging", 445: "Windows file sharing", 135: "Windows RPC",
                    139: "NetBIOS", 1080: "SOCKS proxy", 3389: "Remote Desktop", 9001: "Tor", 9030: "Tor",
                    5900: "VNC", 25: "email (SMTP)"}
QUIET_ROLES = {"iot", "camera", "printer", "media", "speaker", "home_hub", "network", "vm_host", "nas", "dns"}

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS bl_dev (dev TEXT PRIMARY KEY, first REAL, last_day TEXT, days INT)",
    "CREATE TABLE IF NOT EXISTS bl_key (dev TEXT, kind TEXT, key TEXT, first REAL, last REAL, hits INT,"
    " normal INT DEFAULT 0, PRIMARY KEY (dev, kind, key)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS bl_hour (dev TEXT, h INT, conns INT, PRIMARY KEY (dev, h)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS bl_anom (id INTEGER PRIMARY KEY, dev TEXT, t REAL, kind TEXT, key TEXT, score INT,"
    " text TEXT, detail TEXT, status TEXT DEFAULT 'open')",
    "CREATE INDEX IF NOT EXISTS bl_anom_dev ON bl_anom (dev, t)",
    "CREATE TABLE IF NOT EXISTS bl_state (k TEXT PRIMARY KEY, v TEXT)",
]


def reg_domain(name: str) -> str:
    """The registrable part of a DNS name: 'eu.api.example.co.uk' -> 'example.co.uk'. A small heuristic, no list."""
    parts = [p for p in (name or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def day_of(h: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(h * 3600))


def hour_of_day(h: int) -> int:
    return time.localtime(h * 3600).tm_hour


class Baseline:
    def __init__(self, engine):
        self.e = engine
        self.db, self.lock = engine.db, engine.lock
        with self.lock:
            for s in SCHEMA:
                self.db.execute(s)
            self.db.commit()

    # ---- settings
    @property
    def learn_days(self) -> int:
        try:
            n = int(self.e.cfg().get("learn_days", LEARN_DAYS_DEFAULT))
        except (TypeError, ValueError):
            n = LEARN_DAYS_DEFAULT
        return max(LEARN_DAYS_RANGE[0], min(LEARN_DAYS_RANGE[1], n))

    def _state(self, k: str, default=None):
        row = self.db.execute("SELECT v FROM bl_state WHERE k = ?", (k,)).fetchone()
        return json.loads(row[0]) if row else default

    def _set_state(self, k: str, v):
        self.db.execute("INSERT OR REPLACE INTO bl_state VALUES (?, ?)", (k, json.dumps(v)))

    # ---- reading the raw logs (read only)
    def _dest_key(self, ip: str) -> str:
        org = ""
        try:
            org = (self.e.asn(ip) or {}).get("org") or ""
        except Exception:
            pass
        if org:
            return org[:80]
        try:
            return str(ipaddress.ip_network(f"{ip}/24", strict=False))
        except ValueError:
            return ip[:64]

    def hour_rows(self, h: int) -> dict:
        """One hour of raw activity per LAN IP: {ip: {"conns", "dests": {key: n}, "ports": {p: n}, "domains": {d: n},
        "ips": n distinct addresses}}."""
        out: dict[str, dict] = {}
        m0, m1 = h * 60, h * 60 + 60
        for src, dst, dport, n in self.e.read_flows(m0, m1):
            r = out.setdefault(src, {"conns": 0, "dests": {}, "ports": {}, "domains": {}, "ips": set()})
            r["conns"] += n
            r["ips"].add(dst)
            k = self._dest_key(dst)
            r["dests"][k] = r["dests"].get(k, 0) + n
            r["ports"][int(dport or 0)] = r["ports"].get(int(dport or 0), 0) + n
        for client, domain, n in self.e.read_dns(m0, m1):
            r = out.setdefault(client, {"conns": 0, "dests": {}, "ports": {}, "domains": {}, "ips": set()})
            k = reg_domain(domain)
            if k:
                r["domains"][k] = r["domains"].get(k, 0) + n
        for r in out.values():
            r["ips"] = len(r["ips"])
        return out

    # ---- the hourly job
    def run(self, now: float | None = None) -> int:
        """Roll up every complete hour not processed yet. Returns the number of hours processed."""
        now = now or time.time()
        last_complete = int((now - SETTLE) // 3600) - 1
        with self.lock:
            cursor = self._state("cursor")
        if cursor is None:
            cursor = last_complete - BOOTSTRAP_HOURS
        done = 0
        for h in range(cursor + 1, last_complete + 1):
            self.process_hour(h, now)
            with self.lock:
                self._set_state("cursor", h)
                self.db.commit()
            done += 1
        if done:
            self.prune(now)
        return done

    def process_hour(self, h: int, now: float | None = None) -> list[dict]:
        now = now or time.time()
        found = []
        for ip, r in self.hour_rows(h).items():
            d = self.e.device_by_ip(ip)
            if not d or d.get("is_self") or fingerprint.honeypot_reason(d):
                continue                                   # LanPulse's own traffic and honeypot lure traffic are never profiled
            found += self.process_device(d, h, r, now)
        return found

    def process_device(self, d: dict, h: int, r: dict, now: float) -> list[dict]:
        dev = d["id"]
        t_hour = h * 3600.0
        with self.lock:
            row = self.db.execute("SELECT first, last_day, days FROM bl_dev WHERE dev = ?", (dev,)).fetchone()
            if not row:
                row = (t_hour, "", 0)
                self.db.execute("INSERT INTO bl_dev VALUES (?,?,?,?)", (dev, t_hour, "", 0))
        first, last_day, days = row
        scan_like = len(r["ports"]) >= 100 or r["ips"] >= 300
        allowed_scanner = bool(d.get("scans_ok"))
        if scan_like and allowed_scanner:
            return []                                      # a scan you allowed: neither learned nor flagged
        ready = self.is_ready(first, days, t_hour)
        anomalies = self.evaluate(d, h, r, scan_like) if ready else []
        with self.lock:
            if not scan_like:                              # a scan-like hour is flagged, never learned
                self._learn(dev, h, r, t_hour)
            today = day_of(h)
            if r["conns"] or r["domains"]:
                if today != last_day:
                    days += 1
                self.db.execute("UPDATE bl_dev SET last_day = ?, days = ? WHERE dev = ?", (today, days, dev))
            for a in anomalies:
                self.db.execute("INSERT INTO bl_anom (dev, t, kind, key, score, text, detail) VALUES (?,?,?,?,?,?,?)",
                                (dev, t_hour + 3599, a["kind"], a["key"], a["score"], a["text"],
                                 json.dumps(a.get("detail") or {})))
            self.db.commit()
        return anomalies

    def is_ready(self, first: float, days: int, t: float) -> bool:
        return t - first >= self.learn_days * 86400 and days >= max(3, self.learn_days // 2)

    def _learn(self, dev: str, h: int, r: dict, t: float):
        rows = [(dev, "dest", k, t, t, 1) for k in r["dests"]]
        rows += [(dev, "port", str(p), t, t, 1) for p in r["ports"]]
        rows += [(dev, "domain", k, t, t, 1) for k in r["domains"]]
        if r["conns"] or r["domains"]:
            rows.append((dev, "hour", str(hour_of_day(h)), t, t, 1))
        self.db.executemany("INSERT INTO bl_key (dev, kind, key, first, last, hits) VALUES (?,?,?,?,?,?) "
                            "ON CONFLICT(dev, kind, key) DO UPDATE SET last = excluded.last, hits = hits + 1", rows)
        if r["conns"]:
            self.db.execute("INSERT OR REPLACE INTO bl_hour VALUES (?,?,?)", (dev, h, r["conns"]))

    # ---- the rules
    def _known(self, dev: str, kind: str) -> dict:
        return {k: (hits, normal) for k, hits, normal in
                self.db.execute("SELECT key, hits, normal FROM bl_key WHERE dev = ? AND kind = ?", (dev, kind))}

    def novelty(self, dev: str, kind: str, t: float) -> float:
        """New keys of this kind per day over the last week, not counting the first two days of learning."""
        first = self.db.execute("SELECT first FROM bl_dev WHERE dev = ?", (dev,)).fetchone()
        if not first:
            return 0.0
        since = max(t - 7 * 86400, first[0] + 2 * 86400)
        span = max(1.0, (t - since) / 86400)
        n = self.db.execute("SELECT COUNT(*) FROM bl_key WHERE dev = ? AND kind = ? AND first >= ? AND first < ?",
                            (dev, kind, since, t)).fetchone()[0]
        return n / span

    def evaluate(self, d: dict, h: int, r: dict, scan_like: bool) -> list[dict]:
        dev, name = d["id"], self.e.label(d)
        t = h * 3600.0
        role = (d.get("fp") or {}).get("role", "")
        quiet = role in QUIET_ROLES
        out: list[dict] = []
        with self.lock:
            ports, dests = self._known(dev, "port"), self._known(dev, "dest")
            domains, hours = self._known(dev, "domain"), self._known(dev, "hour")
            accepted = {k for k, (_, nrm) in self._known(dev, "accept").items() if nrm}
            vols = [c for (c,) in self.db.execute("SELECT conns FROM bl_hour WHERE dev = ? AND h < ? ORDER BY h DESC"
                                                  " LIMIT ?", (dev, h, HOUR_KEEP_DAYS * 24))]
            days = (self.db.execute("SELECT days FROM bl_dev WHERE dev = ?", (dev,)).fetchone() or [0])[0]
            nov = {k: self.novelty(dev, k, t) for k in ("dest", "domain")}

        if scan_like:
            out.append({"kind": "fanout", "key": "", "score": 75,
                        "text": f"{name} reached {r['ips']} internet addresses on {len(r['ports'])} ports in one hour, "
                                "which looks like scanning",
                        "detail": {"addresses": r["ips"], "ports": len(r["ports"])}})

        for p, n in sorted(r["ports"].items(), key=lambda x: -x[1]):
            if str(p) in ports or n < 3:
                continue
            what = SUSPICIOUS_PORTS.get(p)
            if p == 25 and role in ("server", "nas"):
                what = None
            out.append({"kind": "port", "key": str(p), "score": 70 if what else 40,
                        "text": f"{name} used internet port {p}{f' ({what})' if what else ''} for the first time "
                                f"({n} connections)", "detail": {"port": p, "connections": n}})

        for kind, seen, items, min_n, label in (("dest", dests, r["dests"], 5, "connected to"),
                                                ("domain", domains, r["domains"], 3, "looked up")):
            new = {k: n for k, n in items.items() if k not in seen and n >= min_n}
            if not new:
                continue
            varied = nov[kind] > VARIED_PER_DAY[kind]
            if varied:
                if len(new) < max(10, 5 * nov[kind]):
                    continue                 # this device visits new places every day; only a big burst stands out
                top = sorted(new, key=lambda k: -new[k])[:5]
                out.append({"kind": kind + "_burst", "key": "", "score": 45,
                            "text": f"{name} {label} {len(new)} new {'networks' if kind == 'dest' else 'domains'} in "
                                    f"one hour, about {len(new) / max(nov[kind], 0.1):.0f}x its usual daily rate",
                            "detail": {"new": top, "usual_per_day": round(nov[kind], 1)}})
                continue
            for k in sorted(new, key=lambda k: -new[k])[:3]:
                what = "a network it has never used" if kind == "dest" else "a domain it has never looked up"
                out.append({"kind": kind, "key": k, "score": (50 if quiet else 30) + (5 if new[k] >= 50 else 0),
                            "text": f"{name} {label} {k}, {what} ({new[k]} times)",
                            "detail": {"count": new[k]}})

        hod = str(hour_of_day(h))
        active_days = hours.get(hod, (0, 0))
        if r["conns"] >= 30 and days >= 3 and not active_days[1] and active_days[0] <= max(0, days * 0.05):
            out.append({"kind": "hour", "key": hod, "score": 35,
                        "text": f"{name} was busy at {int(hod):02d}:00 ({r['conns']} connections), an hour it is "
                                f"normally quiet", "detail": {"hour": int(hod), "connections": r["conns"]}})

        if len(vols) >= 48:
            s = sorted(vols)
            p95 = s[min(len(s) - 1, int(len(s) * 0.95))]
            ceiling = max([int(k) for k, (_, nrm) in self._known_volume(dev).items() if nrm] or [0])
            limit = max(4 * p95, 200, ceiling * 1.5)
            if r["conns"] > limit:
                ratio = r["conns"] / max(p95, 1)
                out.append({"kind": "volume", "key": str(r["conns"]), "score": min(75, 40 + int(ratio * 2)),
                            "text": f"{name} made {r['conns']:,} connections in one hour, about {ratio:.0f}x its "
                                    f"normal busy hour ({p95:,})", "detail": {"connections": r["conns"], "p95": p95}})

        out = [a for a in out if f"{a['kind']}:{a['key']}" not in accepted]
        out.sort(key=lambda a: -a["score"])
        if len(out) > PER_HOUR_MAX:
            extra = len(out) - PER_HOUR_MAX
            out = out[:PER_HOUR_MAX]
            out[-1]["text"] += f" (+{extra} smaller change{'s' if extra != 1 else ''} this hour)"
        return out

    def _known_volume(self, dev: str) -> dict:
        with self.lock:
            return self._known(dev, "volume")

    # ---- feedback
    def mark_normal(self, anom_id: int) -> dict | None:
        """'Mark as normal': the anomaly is closed and the thing it was about joins the device's profile for good."""
        with self.lock:
            row = self.db.execute("SELECT dev, kind, key FROM bl_anom WHERE id = ?", (anom_id,)).fetchone()
            if not row:
                return None
            dev, kind, key = row
            now = time.time()
            if kind in ("dest", "domain", "port", "hour", "volume"):
                # the thing itself joins the profile (for volume: this many connections an hour is fine from now on)
                self.db.execute("INSERT INTO bl_key (dev, kind, key, first, last, hits, normal) VALUES "
                                "(?,?,?,?,?,?,1) ON CONFLICT(dev, kind, key) DO UPDATE SET normal = 1",
                                (dev, kind, key, now, now, 1))
            else:                                  # scanning or a burst: stop flagging this kind for the device
                self.db.execute("INSERT OR REPLACE INTO bl_key (dev, kind, key, first, last, hits, normal) VALUES "
                                "(?,?,?,?,?,?,1)", (dev, "accept", f"{kind}:{key}", now, now, 1))
            self.db.execute("UPDATE bl_anom SET status = 'normal' WHERE dev = ? AND kind = ? AND key = ? "
                            "AND status = 'open'", (dev, kind, key))
            self.db.commit()
        return {"dev": dev, "kind": kind, "key": key}

    # ---- housekeeping
    def prune(self, now: float | None = None):
        now = now or time.time()
        with self.lock:
            self.db.execute("DELETE FROM bl_hour WHERE h < ?", (int(now // 3600) - HOUR_KEEP_DAYS * 24,))
            self.db.execute("DELETE FROM bl_anom WHERE t < ?", (now - ANOM_KEEP_DAYS * 86400,))
            self.db.execute("DELETE FROM bl_anom WHERE id NOT IN (SELECT id FROM bl_anom ORDER BY t DESC LIMIT ?)",
                            (ANOM_CAP,))
            for kind, cap in KEY_CAP.items():
                over = self.db.execute("SELECT dev, COUNT(*) FROM bl_key WHERE kind = ? GROUP BY dev HAVING COUNT(*) > ?",
                                       (kind, cap)).fetchall()
                for dev, n in over:        # forget what the device has not used for longest; never what you accepted
                    self.db.execute("DELETE FROM bl_key WHERE dev = ? AND kind = ? AND normal = 0 AND key IN (SELECT key "
                                    "FROM bl_key WHERE dev = ? AND kind = ? AND normal = 0 ORDER BY last ASC, hits ASC "
                                    "LIMIT ?)", (dev, kind, dev, kind, n - cap))
            known = {r[0] for r in self.db.execute("SELECT dev FROM bl_dev")}
            gone = known - set(self.e.device_ids())
            for dev in gone:               # a forgotten device takes its profile with it
                for tbl in ("bl_dev", "bl_key", "bl_hour", "bl_anom"):
                    self.db.execute(f"DELETE FROM {tbl} WHERE dev = ?", (dev,))
            self.db.commit()

    def forget(self, dev: str):
        with self.lock:
            for tbl in ("bl_dev", "bl_key", "bl_hour", "bl_anom"):
                self.db.execute(f"DELETE FROM {tbl} WHERE dev = ?", (dev,))
            self.db.commit()

    # ---- reporting
    def device(self, d: dict, now: float | None = None) -> dict:
        now = now or time.time()
        dev = d["id"]
        hp = fingerprint.honeypot_reason(d)
        if hp:
            return {"state": "honeypot", "reason": hp, "learn_days": self.learn_days}
        with self.lock:
            row = self.db.execute("SELECT first, days FROM bl_dev WHERE dev = ?", (dev,)).fetchone()
            if not row:
                return {"state": "none", "learn_days": self.learn_days}
            first, days = row
            hours = {int(k): hits for k, hits, _ in self.db.execute(
                "SELECT key, hits, normal FROM bl_key WHERE dev = ? AND kind = 'hour'", (dev,))}
            counts = dict(self.db.execute("SELECT kind, COUNT(*) FROM bl_key WHERE dev = ? GROUP BY kind", (dev,)).fetchall())
            top = {}
            for kind in ("dest", "port", "domain"):
                top[kind] = [k for (k,) in self.db.execute(
                    "SELECT key FROM bl_key WHERE dev = ? AND kind = ? ORDER BY hits DESC LIMIT ?",
                    (dev, kind, TOP_SHOWN))]
            anoms = [dict(zip(("id", "t", "kind", "key", "score", "text", "status"), a)) for a in self.db.execute(
                "SELECT id, t, kind, key, score, text, status FROM bl_anom WHERE dev = ? ORDER BY t DESC LIMIT 20", (dev,))]
            vols = [c for (c,) in self.db.execute("SELECT conns FROM bl_hour WHERE dev = ?", (dev,))]
            nov = {k: round(self.novelty(dev, k, now), 1) for k in ("dest", "domain")}
        ready = self.is_ready(first, days, now)
        learn_s = self.learn_days * 86400
        return {"state": "ready" if ready else "learning", "since": first, "days": days, "learn_days": self.learn_days,
                "progress": min(1.0, (now - first) / learn_s), "ready_at": first + learn_s,
                "hours": [hours.get(i, 0) for i in range(24)], "counts": counts, "top": top,
                "typical_hour": sorted(vols)[len(vols) // 2] if vols else 0,
                "varied": {k: v > VARIED_PER_DAY[k] for k, v in nov.items()}, "anomalies": anoms}

    def open_anomalies(self, since: float) -> list[dict]:
        with self.lock:
            return [dict(zip(("id", "dev", "t", "kind", "key", "score", "text", "status"), a)) for a in self.db.execute(
                "SELECT id, dev, t, kind, key, score, text, status FROM bl_anom WHERE t >= ? ORDER BY t", (since,))]

    def storage(self) -> dict:
        with self.lock:
            return {t: self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                    for t in ("bl_dev", "bl_key", "bl_hour", "bl_anom")}
