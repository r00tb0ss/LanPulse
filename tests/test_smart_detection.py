# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Smart detection: fingerprints, baselines, incident triage, AI summaries, and proof that existing scan
detection (LocalWatch port scans and sweeps, nmap results, classify/findings) is unchanged by it."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import alerts  # noqa: E402
import analyst  # noqa: E402
import baseline  # noqa: E402
import fingerprint  # noqa: E402
import triage  # noqa: E402
from localwatch import LocalWatch  # noqa: E402
from smart import SmartDetect  # noqa: E402

P = lambda *ps: [{"port": p} for p in ps]  # noqa: E731
H = 3600


def dev(mac, ip, **kw):
    d = {"id": mac, "mac": mac, "ip": ip, "vendor": "", "hostname": "", "ports": [], "type": "unknown"}
    d.update(kw)
    return d


class FakeNM:
    """Just enough of LanPulse for SmartDetect: real SQLite tables shaped like the real modules' tables."""

    def __init__(self, devices, demo=False):
        self.tmp = tempfile.mkdtemp()
        self.data_dir = Path(self.tmp)
        self.args = SimpleNamespace(demo=demo)
        self.settings = alerts.with_defaults(None)
        self.net = {"subnet": "192.168.1.0/24", "my_ip": "192.168.1.10", "my_mac": "AA:AA:AA:AA:AA:10",
                    "gateway": "192.168.1.1"}
        self.devices = {d["id"]: d for d in devices}
        self.sent = []
        tdb = sqlite3.connect(":memory:", check_same_thread=False)
        tdb.execute("CREATE TABLE flows (m INTEGER, src TEXT, dst TEXT, dport INT, proto TEXT, n INT, nb INT,"
                    " PRIMARY KEY (m, src, dst, dport, proto)) WITHOUT ROWID")
        tdb.execute("CREATE TABLE attacks (t REAL, src TEXT)")
        tlock = threading.Lock()
        self.asn_map = {}
        self.c2 = set()
        self.bad = set()
        self.threats = SimpleNamespace(db=tdb, lock=tlock, known_c2=lambda ip: ip in self.c2,
                                       geo=SimpleNamespace(asn=lambda ip: {"org": self.asn_map.get(ip, "")}))
        self.flows = SimpleNamespace(db=tdb, lock=tlock, is_bad=lambda ip: ip in self.bad)
        self.local = LocalWatch(self)
        ddb = sqlite3.connect(":memory:", check_same_thread=False)
        ddb.execute("CREATE TABLE q (m INTEGER, client TEXT, domain TEXT, blocked INT, n INT,"
                    " PRIMARY KEY (m, client, domain, blocked)) WITHOUT ROWID")
        ddb.execute("CREATE TABLE hits (t REAL, client TEXT, domain TEXT)")
        self.dns = SimpleNamespace(db=ddb, lock=threading.Lock())
        hdb = sqlite3.connect(":memory:", check_same_thread=False)
        hdb.execute("CREATE TABLE hits (id INTEGER PRIMARY KEY AUTOINCREMENT, t REAL, ip TEXT, service TEXT, port "
                    "INTEGER, internal INTEGER, creds TEXT, data TEXT, sensor TEXT)")
        self.honeypot = SimpleNamespace(db=hdb, lock=threading.Lock())
        sdb = sqlite3.connect(":memory:", check_same_thread=False)
        sdb.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, ip TEXT, start REAL, files TEXT)")
        self.honeyan = SimpleNamespace(db=sdb, lock=threading.Lock())

    def label(self, d):
        return d.get("name") or d.get("hostname") or d["ip"]

    def notify(self, rule, d, title, msg, priority=3):
        self.sent.append((rule, d["id"], title))

    # helpers to write raw data the way the real modules do
    def flow(self, t, src, dst, dport, n=1, nb=0):
        self.threats.db.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?) ON CONFLICT(m, src, dst, dport, proto) "
                                "DO UPDATE SET n = n + excluded.n", (int(t // 60), src, dst, dport, "tcp", n, nb))

    def query(self, t, client, domain, n=1, blocked=0):
        self.dns.db.execute("INSERT OR REPLACE INTO q VALUES (?,?,?,?,?)", (int(t // 60), client, domain, blocked, n))


def normal_day(nm, ip, day_start, hours=range(8, 22), per_hour=20):
    for h in hours:
        t = day_start + h * H + 60
        nm.flow(t, ip, "52.1.1.1", 443, per_hour)
        nm.flow(t, ip, "142.250.1.1", 443, 5)
        nm.query(t, ip, "api.example.com", 3)


# --------------------------------------------------------------------------- fingerprints
class FingerprintTests(unittest.TestCase):
    def test_proxmox_host_and_vms_are_grouped(self):
        host = dev("AC:1F:6B:00:00:01", "192.168.1.150", vendor="Super Micro", hostname="pve",
                   ports=[{"port": 22}, {"port": 8006, "product": "Proxmox Virtual Environment"}], type="server")
        vm1 = dev("BC:24:11:00:00:02", "192.168.1.151", hostname="docker-vm", ports=P(22, 9443), type="server")
        vm2 = dev("BC:24:11:00:00:03", "192.168.1.152", hostname="homeassistant", ports=P(8123), type="server")
        devs = {d["id"]: d for d in (host, vm1, vm2)}
        for d in devs.values():
            d["fp"] = fingerprint.fingerprint(d)
        fingerprint.link_vms(devs)
        self.assertEqual(host["fp"]["role"], "vm_host")
        self.assertEqual(host["fp"]["confidence"], "confirmed")
        self.assertEqual(host["fp"]["vms"], 2)
        self.assertEqual(vm1["fp"]["role"], "vm")
        self.assertEqual(vm2["fp"]["role"], "home_hub")           # the role it serves wins, but it is still virtual
        self.assertTrue(vm2["fp"]["virtual"])
        self.assertEqual(vm1["fp"]["host"], host["id"])
        self.assertEqual(vm2["fp"]["host_name"], "pve")

    def test_nmap_results_feed_the_fingerprint(self):
        d = dev("00:11:22:33:44:55", "192.168.1.40", ports=[{"port": 53, "product": "dnsmasq"}, {"port": 80}],
                os="Linux 6.X", type="server")
        fp = fingerprint.fingerprint(d)
        self.assertEqual(fp["role"], "dns")
        self.assertTrue(any(c["source"] == "ports" for c in fp["clues"]))

    def test_traffic_and_dns_clues(self):
        d = dev("00:11:22:33:44:66", "192.168.1.41", vendor="Unknown", type="unknown")
        fp = fingerprint.fingerprint(d, {"ports": {8883: 40}, "domains": ["a1.tuyaus.com"], "hours": 24, "conns": 500})
        self.assertEqual(fp["role"], "iot")
        texts = " ".join(c["text"] for c in fp["clues"])
        self.assertIn("MQTT", texts)
        self.assertIn("always on", texts)

    def test_gateway_self_and_unknown(self):
        self.assertEqual(fingerprint.fingerprint(dev("A", "192.168.1.1", is_gateway=True, ports=P(53)))["role"], "router")
        self.assertEqual(fingerprint.fingerprint(dev("B", "192.168.1.10", is_self=True))["role"], "lanpulse")
        u = fingerprint.fingerprint(dev("C", "192.168.1.99"))
        self.assertEqual((u["role"], u["confidence"]), ("unknown", "weak"))

    def test_owner_type_choice_counts_more(self):
        d = dev("00:11:22:33:44:77", "192.168.1.42", type="camera", type_override="camera", ports=P(8060))
        self.assertEqual(fingerprint.fingerprint(d)["role"], "camera")


# --------------------------------------------------------------------------- baselines
class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.cam = dev("CA:00:00:00:00:01", "192.168.1.120", hostname="cam", type="camera")
        self.pc = dev("PC:00:00:00:00:02", "192.168.1.103", hostname="pc", type="desktop")
        self.me = dev("AA:AA:AA:AA:AA:10", "192.168.1.10", is_self=True)
        self.nm = FakeNM([self.cam, self.pc, self.me])
        self.nm.asn_map = {"52.1.1.1": "Amazon.com, Inc.", "142.250.1.1": "Google LLC", "5.9.9.9": "Hetzner Online GmbH"}
        for d in self.nm.devices.values():
            d["fp"] = fingerprint.fingerprint(d)
        self.s = SmartDetect(self.nm)
        self.day0 = (int(time.time() // 86400) - 30) * 86400        # 30 days ago, midnight UTC

    def learn(self, days=12, ips=("192.168.1.120",)):
        for i in range(days):
            for ip in ips:
                normal_day(self.nm, ip, self.day0 + i * 86400)

    def run_until(self, t):
        with self.s.lock:
            self.s.db.execute("INSERT OR REPLACE INTO bl_state VALUES ('cursor', ?)", (json.dumps(int(self.day0 // H) - 1),))
            self.s.db.commit()
        return self.s.baseline.run(t)

    def anomalies(self, dev_id=None):
        return [a for a in self.s.baseline.open_anomalies(0) if dev_id in (None, a["dev"])]

    def test_learning_period_is_silent(self):
        self.learn(5)
        t = self.day0 + 5 * 86400 + 10 * H + 60
        self.nm.flow(t, "192.168.1.120", "5.9.9.9", 6667, 50)       # would be flagged once learned
        self.run_until(self.day0 + 6 * 86400)
        self.assertEqual(self.anomalies(), [])
        self.assertEqual(self.s.baseline.device(self.cam, now=self.day0 + 6 * 86400)["state"], "learning")

    def test_new_suspicious_port_and_new_network_flagged_after_learning(self):
        self.learn(12)
        t = self.day0 + 12 * 86400 + 10 * H + 60
        self.nm.flow(t, "192.168.1.120", "5.9.9.9", 6667, 41)
        self.run_until(self.day0 + 13 * 86400)
        kinds = {a["kind"]: a for a in self.anomalies(self.cam["id"])}
        self.assertIn("port", kinds)
        self.assertEqual(kinds["port"]["score"], 70)
        self.assertIn("IRC", kinds["port"]["text"])
        self.assertIn("dest", kinds)                     # a quiet device (camera) reaching a new network
        self.assertGreaterEqual(kinds["dest"]["score"], 50)
        self.assertEqual(self.s.baseline.device(self.cam)["state"], "ready")

    def test_odd_hour_and_volume(self):
        self.learn(12)
        t = self.day0 + 12 * 86400 + 3 * H + 60                       # 03:00, normally quiet
        self.nm.flow(t, "192.168.1.120", "52.1.1.1", 443, 2000)
        self.run_until(self.day0 + 13 * 86400)
        kinds = {a["kind"] for a in self.anomalies(self.cam["id"])}
        self.assertIn("hour", kinds)
        self.assertIn("volume", kinds)

    def test_mark_as_normal_stops_repeats(self):
        self.learn(12)
        t = self.day0 + 12 * 86400 + 10 * H + 60
        self.nm.flow(t, "192.168.1.120", "52.1.1.1", 8443, 10)
        self.run_until(self.day0 + 12 * 86400 + 12 * H)
        port = next(a for a in self.anomalies() if a["kind"] == "port")
        self.s.baseline.mark_normal(port["id"])
        self.assertEqual(next(a for a in self.anomalies() if a["id"] == port["id"])["status"], "normal")
        # the profile has it now: the same thing later is not flagged again
        self.nm.flow(t + 86400, "192.168.1.120", "52.1.1.1", 8443, 10)
        self.s.baseline.run(self.day0 + 14 * 86400)
        self.assertEqual(sum(1 for a in self.anomalies() if a["kind"] == "port"), 1)

    def test_varied_device_only_flags_bursts(self):
        """A PC that visits new places every day: single new networks are its normal, not anomalies."""
        for i in range(12):
            normal_day(self.nm, "192.168.1.103", self.day0 + i * 86400)
            for j in range(10):                                        # 10 new networks a day
                ip = f"8.{i}.{j}.1"
                self.nm.asn_map[ip] = f"Org {i}-{j}"
                self.nm.flow(self.day0 + i * 86400 + 15 * H + 60, "192.168.1.103", ip, 443, 6)
        t = self.day0 + 12 * 86400 + 15 * H + 60
        self.nm.asn_map["9.9.9.9"] = "Brand New Org"
        self.nm.flow(t, "192.168.1.103", "9.9.9.9", 443, 6)
        self.run_until(self.day0 + 13 * 86400)
        self.assertFalse([a for a in self.anomalies(self.pc["id"]) if a["kind"] == "dest"])

    def test_lanpulse_traffic_is_never_profiled(self):
        self.learn(12, ips=("192.168.1.10",))
        self.nm.flow(self.day0 + 12 * 86400 + 3 * H, "192.168.1.10", "5.9.9.9", 4444, 500)
        self.run_until(self.day0 + 13 * 86400)
        self.assertEqual(self.anomalies(), [])
        self.assertEqual(self.s.baseline.device(self.me)["state"], "none")

    def test_allowed_scanner_scan_hours_are_skipped_not_learned(self):
        self.pc["scans_ok"] = True
        self.learn(12, ips=("192.168.1.103",))
        t = self.day0 + 12 * 86400 + 10 * H + 60
        for p in range(1, 400):                                         # an nmap run you started
            self.nm.flow(t, "192.168.1.103", f"203.0.113.{p % 250}", p, 1)
        self.run_until(self.day0 + 13 * 86400)
        self.assertEqual(self.anomalies(self.pc["id"]), [])
        known_ports = self.s.baseline.device(self.pc)["counts"].get("port", 0)
        self.assertLess(known_ports, 5)                                 # the scan did not pollute the profile

    def test_unexpected_scan_is_flagged_and_not_learned(self):
        self.learn(12, ips=("192.168.1.103",))
        t = self.day0 + 12 * 86400 + 10 * H + 60
        for p in range(1, 400):
            self.nm.flow(t, "192.168.1.103", f"203.0.113.{p % 250}", p, 1)
        self.run_until(self.day0 + 13 * 86400)
        found = self.anomalies(self.pc["id"])
        self.assertEqual(found[0]["kind"], "fanout")
        self.assertLessEqual(len(found), baseline.PER_HOUR_MAX)
        self.assertLess(self.s.baseline.device(self.pc)["counts"].get("port", 0), 5)

    def test_storage_is_capped_and_pruned(self):
        old = baseline.KEY_CAP["domain"]
        baseline.KEY_CAP["domain"] = 50
        try:
            for i in range(12):
                for j in range(20):
                    self.nm.query(self.day0 + i * 86400 + 12 * H, "192.168.1.103", f"site{i}-{j}.test")
            self.run_until(self.day0 + 13 * 86400)
            st = self.s.baseline.storage()
            with self.s.lock:
                n = self.s.db.execute("SELECT COUNT(*) FROM bl_key WHERE dev = ? AND kind = 'domain'",
                                      (self.pc["id"],)).fetchone()[0]
            self.assertLessEqual(n, 50)
            oldest_h = self.s.db.execute("SELECT MIN(h) FROM bl_hour").fetchone()[0]
            self.assertTrue(oldest_h is None or oldest_h >= int(time.time() // H) - baseline.HOUR_KEEP_DAYS * 24 - 1)
            self.assertIn("bl_anom", st)
        finally:
            baseline.KEY_CAP["domain"] = old

    def test_forgotten_device_takes_its_profile(self):
        self.learn(3)
        self.run_until(self.day0 + 4 * 86400)
        self.assertGreater(self.s.baseline.storage()["bl_key"], 0)
        del self.nm.devices[self.cam["id"]]
        self.s.baseline.prune()
        self.assertEqual(self.s.baseline.storage()["bl_key"], 0)

    def test_reg_domain(self):
        self.assertEqual(baseline.reg_domain("eu.api.example.co.uk"), "example.co.uk")
        self.assertEqual(baseline.reg_domain("a.b.example.com"), "example.com")
        self.assertEqual(baseline.reg_domain("localhost"), "localhost")


# --------------------------------------------------------------------------- triage
class TriageTests(unittest.TestCase):
    def setUp(self):
        self.esp = dev("24:0A:C4:00:00:01", "192.168.1.121", hostname="esp32", type="iot")
        self.pc = dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="pc", type="desktop")
        self.nm = FakeNM([self.esp, self.pc])
        self.s = SmartDetect(self.nm)
        self.now = time.time()

    def anom(self, d, ago, kind, score):
        with self.s.lock:
            cur = self.s.db.execute("INSERT INTO bl_anom (dev, t, kind, key, score, text, detail) VALUES "
                                    "(?,?,?,?,?,?,?)", (d["id"], self.now - ago, kind, "k", score, f"{kind} thing", "{}"))
            self.s.db.commit()
            return cur.lastrowid

    def local(self, ago, kind, src, detail="x"):
        self.nm.local.db.execute("INSERT INTO local_events VALUES (?,?,?,?,?,?,?,?,?)",
                                 (self.now - ago, src, "", kind, "", None, "high", detail, "LanPulse"))

    def test_related_warnings_become_one_scored_incident(self):
        self.anom(self.esp, 5000, "port", 70)
        self.local(4000, "honeypot", "192.168.1.121")
        self.nm.dns.db.execute("INSERT INTO hits VALUES (?,?,?)", (self.now - 3000, "192.168.1.121", "bad.example"))
        self.nm.c2.add("6.6.6.6")
        self.nm.flow(self.now - 2000, "192.168.1.121", "6.6.6.6", 443, 3)
        self.s.triage.run(self.now)
        items = self.s.triage.list()
        self.assertEqual(len(items), 1)
        inc = self.s.triage.get(items[0]["id"])
        self.assertEqual(set(inc["sources"]), {"anomaly", "honeypot", "dns", "traffic"})
        self.assertEqual(inc["score"], 100)
        self.assertEqual(inc["severity"], "critical")
        self.assertTrue(any("botnet" in s["text"] for s in inc["suggestions"]))
        self.assertTrue(any("bad.example" in s["text"] for s in inc["suggestions"]))
        # one alert for the incident
        self.assertEqual([x for x in self.nm.sent if x[0] == "incidents"], [("incidents", self.esp["id"], "Critical incident: esp32")])
        # running again does not duplicate warnings or alerts
        self.s.triage.run(self.now + 60)
        self.assertEqual(self.s.triage.get(items[0]["id"])["count"], 4)
        self.assertEqual(len([x for x in self.nm.sent if x[0] == "incidents"]), 1)

    def test_scoring(self):
        sig = lambda src, w: {"source": src, "weight": w}  # noqa: E731
        self.assertEqual(triage.score_signals([sig("lan", 30)]), 30)
        self.assertEqual(triage.score_signals([sig("lan", 30)] * 10), 45)         # repeats add at most half
        self.assertEqual(triage.score_signals([sig("lan", 30), sig("dns", 30)]), 70)   # corroboration bonus
        self.assertEqual(triage.band(85), "critical")
        self.assertEqual(triage.band(10), "low")

    def test_single_existing_warning_does_not_alert_twice(self):
        """A lone port scan already sent its own alert from LocalWatch: the incident must not repeat it."""
        self.nm.settings["smart"]["notify_score"] = 35
        self.local(100, "lateral", "192.168.1.103")
        self.s.triage.run(self.now)
        self.assertEqual(len(self.s.triage.list()), 1)
        self.assertEqual([x for x in self.nm.sent if x[0] == "incidents"], [])

    def test_low_scores_stay_quiet(self):
        self.anom(self.pc, 100, "domain", 30)
        self.s.triage.run(self.now)
        self.assertEqual(self.s.triage.list()[0]["severity"], "low")
        self.assertEqual(self.nm.sent, [])

    def test_separate_days_are_separate_incidents_and_old_ones_close(self):
        self.anom(self.pc, 5 * 86400, "port", 70)
        self.anom(self.pc, 100, "port", 70)
        self.s.triage.run(self.now)
        self.assertEqual(len(self.s.triage.list("all")), 2)
        self.assertEqual(len(self.s.triage.list("open")), 1)           # the 5-day-old one closed after 3 quiet days

    def test_mark_normal_lowers_the_score(self):
        a = self.anom(self.esp, 100, "dest", 50)
        self.local(90, "arp_sweep", "192.168.1.121")
        self.s.triage.run(self.now)
        inc = self.s.triage.list()[0]
        self.assertEqual(inc["score"], 80)
        self.s.baseline.mark_normal(a)
        self.s.triage.rescore(inc["id"])
        self.assertEqual(self.s.triage.get(inc["id"])["score"], 20)

    def test_allowed_scanner_and_lanpulse_never_make_incidents(self):
        self.pc["scans_ok"] = True
        self.local(100, "port_scan", "192.168.1.103")
        self.local(100, "arp_sweep", "192.168.1.10")       # LanPulse's own address
        self.s.triage.run(self.now)
        self.assertEqual(self.s.triage.list("all"), [])

    def test_signal_cap(self):
        old = triage.SIG_CAP
        triage.SIG_CAP = 5
        try:
            for i in range(12):
                self.local(1000 - i, "honeypot", "192.168.1.121", f"hit {i}")
            self.s.triage.run(self.now)
            inc = self.s.triage.get(self.s.triage.list()[0]["id"])
            self.assertEqual(len(inc["signals"]), 5)
            self.assertEqual(inc["count"], 12)
        finally:
            triage.SIG_CAP = old

    def test_status_changes(self):
        self.anom(self.esp, 100, "port", 70)
        self.s.triage.run(self.now)
        i = self.s.triage.list()[0]["id"]
        self.assertTrue(self.s.triage.set_status(i, "resolved"))
        self.assertFalse(self.s.triage.set_status(i, "deleted"))
        self.assertEqual(self.s.triage.list(), [])


# --------------------------------------------------------------------------- AI summary
class AiSummaryTests(unittest.TestCase):
    def setUp(self):
        self.esp = dev("24:0A:C4:00:00:01", "192.168.1.121", hostname="esp32", type="iot")
        self.nm = FakeNM([self.esp])
        self.s = SmartDetect(self.nm)
        now = time.time()
        for i in range(150):
            self.nm.local.db.execute("INSERT INTO local_events VALUES (?,?,?,?,?,?,?,?,?)",
                                     (now - 1000 + i, "192.168.1.121", "", "honeypot", "", None, "high",
                                      "connected to the honeypot " + "x" * 300, "LanPulse"))
        self.s.triage.run(now)
        self.inc = self.s.triage.list()[0]["id"]
        self.nm.settings["ai"].update({"enabled": True, "provider": "ollama", "base_url": "http://127.0.0.1:11434"})

    def test_evidence_fits_the_configured_context(self):
        seen = {}
        orig_call, orig_ctx = analyst.call_model, getattr(analyst, "context_tokens", None)

        def fake(cfg, system, user, timeout=120):
            seen["user"] = user
            return "What happened: it touched the honeypot."
        analyst.call_model = fake
        analyst.context_tokens = lambda cfg: 8192
        try:
            r = self.s.triage.explain(self.inc)
        finally:
            analyst.call_model = orig_call
            if orig_ctx:
                analyst.context_tokens = orig_ctx
            else:
                del analyst.context_tokens
        self.assertIn("summary", r)
        self.assertGreater(r["omitted"], 0)
        self.assertLessEqual(analyst._estimate_tokens(seen["user"]), 8192)
        self.assertIn("not listed to fit", seen["user"])
        self.assertIn("SUGGESTED ACTIONS", seen["user"])
        self.assertEqual(self.s.triage.get(self.inc)["ai"], "What happened: it touched the honeypot.")

    def test_hosted_ai_needs_consent_first(self):
        self.nm.settings["ai"].update({"provider": "anthropic", "base_url": "", "cloud_evidence_consent": False})
        called = []
        orig = analyst.call_model
        analyst.call_model = lambda *a, **k: called.append(1) or "x"
        try:
            r = self.s.triage.explain(self.inc)
        finally:
            analyst.call_model = orig
        self.assertTrue(r.get("consent_required"))
        self.assertEqual(called, [])

    def test_ai_off(self):
        self.nm.settings["ai"]["enabled"] = False
        self.assertIn("off", self.s.triage.explain(self.inc)["error"])


# --------------------------------------------------------------------------- nothing existing changes
class ExistingDetectionUnchangedTests(unittest.TestCase):
    """Smart detection only reads. LanPulse's own scan detection (port scans and network sweeps against this server,
    which is how an nmap run on the LAN is caught), nmap's results and their alerts behave exactly as before."""

    def _replay(self, with_smart: bool) -> list:
        nm = FakeNM([dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="pc", type="desktop"),
                     dev("CA:00:00:00:00:01", "192.168.1.120", hostname="cam", type="camera", scans_ok=True)])
        lw = nm.local
        flags = []
        lw.flag = lambda *a, **k: flags.append(a)
        s = SmartDetect(nm) if with_smart else None
        t0 = 1_800_000_000.0
        for i in range(40):                                         # nmap -sS from the PC: 40 ports in 20 s
            lw.on_syn("192.168.1.103", 20 + i, "D8:BB:C1:00:00:02", t0 + i / 2)
            lw.on_syn("192.168.1.120", 20 + i, "CA:00:00:00:00:01", t0 + i / 2)    # an allowed scanner
            if s and i % 10 == 0:
                s.tick(t0 + i)
        return flags

    def test_port_scan_detection_identical(self):
        before, after = self._replay(False), self._replay(True)
        self.assertEqual(before, after)
        self.assertTrue(before)                                    # the scan was caught...
        self.assertTrue(all(f[1] == "192.168.1.103" for f in before))   # ...and the allowed scanner still ignored

    def test_smart_never_writes_other_modules_data(self):
        nm = FakeNM([dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="pc", type="desktop", ports=P(22, 3389),
                         os="Microsoft Windows 11")])
        now = time.time()
        nm.flow(now - 2 * H, "192.168.1.103", "52.1.1.1", 443, 5)
        nm.query(now - 2 * H, "192.168.1.103", "example.com")
        nm.local.db.execute("INSERT INTO local_events VALUES (?,?,?,?,?,?,?,?,?)",
                            (now - 100, "192.168.1.103", "", "port_scan", "192.168.1.10", None, "high", "x", "LanPulse"))
        dumps = lambda: [list(db.iterdump()) for db in (nm.threats.db, nm.dns.db, nm.honeypot.db, nm.honeyan.db)]  # noqa: E731
        d = nm.devices["D8:BB:C1:00:00:02"]
        dev_before = json.dumps({k: v for k, v in d.items() if k != "fp"}, sort_keys=True)
        data_before = dumps()
        s = SmartDetect(nm)
        s.tick(now)
        s.tick(now + 400)
        self.assertEqual(dumps(), data_before)
        self.assertEqual(json.dumps({k: v for k, v in d.items() if k != "fp"}, sort_keys=True), dev_before)

    def test_classify_and_findings_unchanged_by_fingerprint(self):
        import test_device_accuracy as tda
        for _, d, want in tda.CASES:
            d2 = dict(d, fp=fingerprint.fingerprint(dict(d, type=want)))
            self.assertEqual(tda.classify(d2), want)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------- honeypots (LanPulse's own sensors)
class HoneypotAwareTests(unittest.TestCase):
    """A honeypot sensor's lure traffic (payload fetches over FTP/TFTP, odd ports, many destinations, malware
    lookups) is never learned as normal and never turned into incidents. It touching other LAN devices still is."""

    def setUp(self):
        self.pot = dev("BC:24:11:00:00:09", "192.168.1.160", hostname="ubuntuServer-honeypot", type="server")
        self.cam = dev("CA:00:00:00:00:01", "192.168.1.120", hostname="cam", type="camera")
        self.nm = FakeNM([self.pot, self.cam])
        self.nm.asn_map = {"52.1.1.1": "Amazon.com, Inc.", "142.250.1.1": "Google LLC"}
        self.s = SmartDetect(self.nm)
        self.now = time.time()

    def tag(self):
        self.s.saw_sensor("192.168.1.160", "honeypot", "ubuntu-cowrie")
        self.s.mark_honeypots()
        self.s.refresh_fingerprints()

    def test_a_sensor_reporting_in_is_recognised_as_a_honeypot(self):
        self.s.refresh_fingerprints()
        fp = self.pot["fp"]
        self.assertEqual(fingerprint.honeypot_reason(self.pot), "")      # a name alone never switches anything off
        self.assertTrue(any(c["role"] == "honeypot" for c in fp["clues"]))
        self.tag()
        fp = self.pot["fp"]
        self.assertEqual((fp["role"], fp["label"], fp["confidence"]), ("honeypot", "Honeypot", "confirmed"))
        self.assertTrue(fp["virtual"])                                    # still shown as a Proxmox VM
        self.assertIn("ubuntu-cowrie", fp["clues"][0]["text"])
        self.assertEqual(self.s.baseline.device(self.pot)["state"], "honeypot")

    def test_owner_can_mark_one_and_lanpulse_itself_is_never_one(self):
        self.pot["honeypot"] = True
        self.assertEqual(fingerprint.fingerprint(self.pot)["role"], "honeypot")
        me = dev("AA:AA:AA:AA:AA:10", "192.168.1.10", is_self=True, honeypot=True)
        self.assertEqual(fingerprint.fingerprint(me)["role"], "lanpulse")

    def test_internet_sensors_and_bad_addresses_are_ignored(self):
        self.s.saw_sensor("8.8.8.8", "honeypot", "vps")
        self.s.saw_sensor("not-an-ip", "honeypot", "x")
        self.assertEqual(self.s.sensor_ips(), {})

    def test_add_sensor_list_counts_too(self):
        self.nm.honeyan.sensors = lambda: [{"name": "pi-cowrie", "last_ip": "192.168.1.160", "last_seen": time.time()}]
        self.s.mark_honeypots()
        self.assertEqual(self.pot["honeypot_sensor"], "pi-cowrie")

    def test_lure_traffic_is_not_learned(self):
        self.tag()
        h = int(self.now // H) - 3
        for port in (21, 69, 80, 443, 123, 9982, 6667):
            self.nm.flow(h * H + 60, "192.168.1.160", "52.1.1.1", port, 30)
        self.nm.flow(h * H + 60, "192.168.1.120", "52.1.1.1", 443, 5)
        self.s.baseline.process_hour(h, self.now)
        self.assertEqual(self.s.baseline.storage()["bl_key"] > 0, True)          # the camera was learned
        with self.s.lock:
            pot_rows = self.s.db.execute("SELECT COUNT(*) FROM bl_key WHERE dev = ?", (self.pot["id"],)).fetchone()[0]
        self.assertEqual(pot_rows, 0)

    def test_lure_raises_no_incident_but_a_breakout_does(self):
        self.tag()
        self.nm.c2.add("6.6.6.6")
        self.nm.flow(self.now - 2000, "192.168.1.160", "6.6.6.6", 69, 3)           # TFTP payload fetch from a C2
        self.nm.dns.db.execute("INSERT INTO hits VALUES (?,?,?)", (self.now - 1900, "192.168.1.160", "bad.example"))
        self.nm.local.db.execute("INSERT INTO local_events VALUES (?,?,?,?,?,?,?,?,?)",
                                 (self.now - 1800, "192.168.1.160", "", "ips", "", None, "high", "ET MALWARE", "UDM"))
        self.s.triage.run(self.now)
        self.assertEqual(self.s.triage.list(), [])
        self.nm.local.db.execute("INSERT INTO local_events VALUES (?,?,?,?,?,?,?,?,?)",
                                 (self.now - 100, "192.168.1.160", "", "lateral", "", None, "high", "ssh to 5 hosts", "LanPulse"))
        self.s.triage.run(self.now + 60)
        items = self.s.triage.list()
        self.assertEqual(len(items), 1)
        inc = self.s.triage.get(items[0]["id"])
        self.assertEqual([s["kind"] for s in inc["signals"]], ["lateral"])
        self.assertTrue(any("broken out" in s["text"] for s in inc["suggestions"]))

    def test_becoming_a_honeypot_forgets_what_was_learned(self):
        self.nm.c2.add("6.6.6.6")
        self.nm.flow(self.now - 2000, "192.168.1.160", "6.6.6.6", 21, 3)
        with self.s.lock:
            self.s.db.execute("INSERT INTO bl_dev VALUES (?,?,?,?)", (self.pot["id"], self.now - 20 * 86400, "", 15))
            self.s.db.execute("INSERT INTO bl_key VALUES (?,?,?,?,?,?,0)", (self.pot["id"], "port", "69", 0, 0, 9))
            self.s.db.commit()
        self.s.triage.run(self.now)
        self.assertEqual(len(self.s.triage.list()), 1)
        self.tag()
        self.assertEqual(self.s.triage.list(), [])                                 # dismissed: it was all lure
        with self.s.lock:
            self.assertEqual(self.s.db.execute("SELECT COUNT(*) FROM bl_key").fetchone()[0], 0)

    def test_demo_esp32_is_a_honeypot_and_the_camera_carries_the_incident(self):
        nm = FakeNM([dev("24:0A:C4:11:22:79", "192.168.1.121", hostname="esp32-sensor", type="iot"),
                     dev("C0:56:E3:11:22:78", "192.168.1.120", hostname="cam-driveway", type="camera")], demo=True)
        s = SmartDetect(nm)
        s.tick()
        esp, cam = nm.devices["24:0A:C4:11:22:79"], nm.devices["C0:56:E3:11:22:78"]
        self.assertEqual(esp["fp"]["role"], "honeypot")
        incs = s.triage.list()
        self.assertTrue(incs)
        self.assertEqual({i["dev"] for i in incs}, {cam["id"]})
