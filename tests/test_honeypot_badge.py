# SPDX-License-Identifier: GPL-2.0-or-later
"""Honeypot tab badge: only new internal hits since the view was opened; LanPulse's own scans never count."""
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import honeyanalysis as ha  # noqa: E402
import honeypot  # noqa: E402

OWN = "192.168.0.208"


class Pot(honeypot.Honeypot):
    def _geo(self, ip):
        return {"iso": "", "country": "", "city": "", "org": "", "asn": None}

    def _local_nets(self):
        return {OWN}, []


def make_pot(ignore=""):
    saved = []
    nm = SimpleNamespace(args=SimpleNamespace(demo=False), data_dir=Path(tempfile.mkdtemp()),
                         settings={"honeypot": {"ignore": ignore}}, threats=None,
                         net={"my_ip": OWN, "subnet": "192.168.0.0/24"}, devices={},
                         save_settings=lambda: saved.append(1),
                         event=lambda *a: None, notify=lambda *a: None, notify_plain=lambda *a: None,
                         label=lambda d: "")
    pot = Pot(nm)
    pot.saved = saved
    return pot


def hit(pot, t, ip, internal=1, sensor=""):
    pot.db.execute("INSERT INTO hits (t, ip, service, port, internal, creds, data, sensor) VALUES (?,?,?,?,?,?,?,?)",
                   (t, ip, "telnet", 2223, internal, "", "", sensor))
    pot.db.commit()


class Badge(unittest.TestCase):
    def test_badge_counts_only_hits_after_the_view_was_opened(self):
        pot = make_pot()
        now = time.time()
        for i in range(5):
            hit(pot, now - 100 - i, "192.168.0.50")
        self.assertEqual(pot.summary(24)["totals"]["internal_new"], 5)
        pot.mark_seen(now - 50)
        s = pot.summary(24)
        self.assertEqual(s["totals"]["internal_new"], 0)
        self.assertEqual(s["totals"]["internal"], 5)            # the stats card still shows them
        hit(pot, now - 10, "192.168.0.50")
        self.assertEqual(pot.summary(24)["totals"]["internal_new"], 1)

    def test_seen_marker_survives_a_restart(self):
        pot = make_pot()
        t = pot.mark_seen()
        again = Pot(pot.nm)
        self.assertAlmostEqual(again.seen_at(), t, places=3)

    def test_badge_does_not_depend_on_the_selected_range(self):
        pot = make_pot()
        now = time.time()
        hit(pot, now - 3 * 86400, "192.168.0.50")
        hit(pot, now - 60, "192.168.0.50")
        self.assertEqual(pot.summary(24)["totals"]["internal_new"], pot.summary(168)["totals"]["internal_new"])

    def test_expected_addresses_are_not_a_compromise(self):
        pot = make_pot(ignore="192.168.0.60")
        now = time.time()
        hit(pot, now - 5, "192.168.0.60")
        hit(pot, now - 5, "192.168.0.61")
        t = pot.summary(24)["totals"]
        self.assertEqual((t["internal"], t["internal_expected"], t["internal_new"]), (1, 1, 1))
        a = {x["ip"]: x for x in pot.summary(24)["attackers"]}
        self.assertTrue(a["192.168.0.60"].get("expected"))
        self.assertFalse(a["192.168.0.61"].get("expected"))

    def test_ignore_ip_adds_to_the_list_once(self):
        pot = make_pot(ignore="10.0.0.0/8")
        pot.ignore_ip("192.168.0.61")
        pot.ignore_ip("192.168.0.61")
        self.assertEqual(pot.nm.settings["honeypot"]["ignore"], "10.0.0.0/8 192.168.0.61")
        with self.assertRaises(ValueError):
            pot.ignore_ip("not-an-ip")


class OwnScans(unittest.TestCase):
    def test_sensor_hit_from_lanpulse_itself_is_not_recorded(self):
        pot = make_pot()
        pot.record(OWN, "telnet", 2223, "", "session: 0 logins", "cowrie-box")
        pot.record("192.168.0.50", "telnet", 2223, "", "session: 0 logins", "cowrie-box")
        ips = [r[0] for r in pot.db.execute("SELECT ip FROM hits")]
        self.assertEqual(ips, ["192.168.0.50"])

    def test_docker_bridge_sources_from_a_sensor_are_kept(self):
        class BridgePot(Pot):
            def _local_nets(self):
                import ipaddress
                return {OWN}, [ipaddress.ip_network("172.17.0.0/16")]
        pot = BridgePot(make_pot().nm)
        pot.record("172.17.0.1", "telnet", 2223, "", "", "cowrie-box")      # may be a real attacker behind docker-proxy
        self.assertEqual(pot.db.execute("SELECT COUNT(*) FROM hits").fetchone()[0], 1)

    def test_old_own_sensor_hits_are_removed_at_start(self):
        pot = make_pot()
        hit(pot, time.time(), OWN, sensor="cowrie-box")
        hit(pot, time.time(), "192.168.0.50", sensor="cowrie-box")
        again = Pot(pot.nm)
        self.assertEqual([r[0] for r in again.db.execute("SELECT ip FROM hits")], ["192.168.0.50"])

    def test_own_session_is_kept_and_tagged_but_not_a_hit(self):
        pot = make_pot()
        h = ha.HoneyAnalysis(SimpleNamespace(args=SimpleNamespace(demo=False), data_dir=Path(tempfile.mkdtemp()),
                                             settings={}, notify_plain=lambda *a: None), pot)
        base = {"sensor": "cowrie-box", "port": 2223, "proto": "telnet", "start": time.time(), "end": time.time(),
                "logins": [{"u": "\\r\\n", "p": "GET / HTTP/1.0", "ok": True}], "commands": ["help"], "files": []}
        self.assertTrue(h.add_session({**base, "session": "own1", "ip": OWN})[0])
        self.assertTrue(h.add_session({**base, "session": "out1", "ip": "203.0.113.9"})[0])
        rows = {x["id"]: x for x in h.sessions(24, 10)["sessions"]}
        self.assertTrue(rows["own1"]["own"])
        self.assertIn("lanpulse-scan", rows["own1"]["tags"])
        self.assertFalse(rows["out1"]["own"])
        self.assertEqual([r[0] for r in pot.db.execute("SELECT ip FROM hits")], ["203.0.113.9"])


if __name__ == "__main__":
    unittest.main()
