# SPDX-License-Identifier: GPL-2.0-or-later
"""Topology: devices behind an access point or switch UniFi doesn't manage (a TP-Link Archer, a Dell switch) hang under it."""
import tempfile
import unittest

from test_topology_vms import GW, SW, build, dev, wired

ARCHER, DELL = "A8:42:A1:00:00:57", "F8:B1:56:00:01:01"


class BehindTopology(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.devs = [dev("gw", GW, "UDM Pro", is_gateway=True), dev("sw", SW, "USW-16-PoE"),
                     dev("archer", ARCHER, "ArcherAX11000", type="ap"), dev("dell", DELL, "Dell", type="switch"),
                     dev("tv", "00:11:22:00:00:01", "TV"), dev("phone", "00:11:22:00:00:02", "Phone"),
                     dev("nas", "00:11:22:00:00:03", "NAS"), dev("pc", "00:11:22:00:00:04", "PC")]
        self.cl = [wired(ARCHER, 3), wired("00:11:22:00:00:01", 3), wired("00:11:22:00:00:02", 3),
                   wired(DELL, 17), wired("00:11:22:00:00:03", 17), wired("00:11:22:00:00:04", 5)]

    def test_clients_on_the_same_unifi_port_go_under_the_ap_and_switch(self):
        _, n = build(self.devs, self.cl, tmp=self.tmp)
        self.assertEqual(n["archer"]["parent"], "sw")
        self.assertEqual(n["dell"]["parent"], "sw")
        for c in ("tv", "phone"):
            self.assertEqual(n[c]["parent"], "archer")
            self.assertEqual(n[c]["source"], "behind")
            self.assertEqual(n[c]["link"]["via_port"], 3)
            self.assertEqual(n[c]["link"]["medium"], "")     # Wi-Fi or a cable to the Archer: UniFi can't tell
        self.assertEqual(n["nas"]["parent"], "dell")
        self.assertEqual(n["nas"]["link"]["medium"], "wired")
        self.assertEqual(n["pc"]["parent"], "sw")           # alone on its port: untouched
        self.assertEqual(n["archer"]["extra"]["clients"], 2)
        self.assertEqual(n["dell"]["extra"]["clients"], 1)
        self.assertEqual(n["archer"]["link"]["behind"], 2)
        self.assertEqual(n["archer"]["link"]["shared"], 0)

    def test_unifi_clients_missing_from_lanpulse_scan_still_appear_behind_archer(self):
        # The controller sees these clients on the Archer's uplink, but LanPulse's
        # independent scanner has not discovered them (for example, sleeping Wi-Fi clients).
        devs = [d for d in self.devs if d["id"] not in ("tv", "phone")]
        clients = [dict(c, ip="192.168.0.50", hostname="living-room-tv") if c["mac"] == "00:11:22:00:00:01"
                   else dict(c, ip="192.168.0.51", hostname="mobile-phone") if c["mac"] == "00:11:22:00:00:02"
                   else c for c in self.cl]
        _, n = build(devs, clients, tmp=self.tmp)
        tv, phone = "u:c:00:11:22:00:00:01", "u:c:00:11:22:00:00:02"
        self.assertIn(tv, n)
        self.assertIn(phone, n)
        self.assertEqual(n[tv]["name"], "living-room-tv")
        self.assertEqual(n[tv]["parent"], "archer")
        self.assertEqual(n[phone]["parent"], "archer")
        self.assertEqual(n[tv]["source"], "behind")
        self.assertEqual(n["archer"]["extra"]["clients"], 2)
        self.assertEqual(n["archer"]["link"]["behind"], 2)

    def test_role_set_in_the_map_counts(self):
        devs = [dict(d, type="unknown") if d["id"] == "archer" else d for d in self.devs]
        _, n = build(devs, self.cl, tmp=self.tmp)
        self.assertEqual(n["tv"]["parent"], "sw")            # an unknown device is not assumed to be an access point
        _, n = build(devs, self.cl, state={"manual": {"archer": {"parent": "", "role": "ap", "medium": "auto", "zone": ""}}}, tmp=self.tmp)
        self.assertEqual(n["tv"]["parent"], "archer")

    def test_manual_parent_wins(self):
        st = {"manual": {"tv": {"parent": "gw", "role": "auto", "medium": "auto", "zone": ""}}}
        _, n = build(self.devs, self.cl, state=st, tmp=self.tmp)
        self.assertEqual(n["tv"]["parent"], "gw")
        self.assertEqual(n["phone"]["parent"], "archer")

    def test_two_candidates_on_one_port_is_left_alone(self):
        cl = self.cl + [wired(DELL, 3)]
        cl = [c for c in cl if not (c["mac"] == DELL and c["sw_port"] == 17)]
        _, n = build(self.devs, cl, tmp=self.tmp)
        self.assertEqual(n["tv"]["parent"], "sw")

    def test_vm_host_behind_dell_brings_its_vms(self):
        devs = self.devs + [dev("pve", "AC:1F:6B:00:00:01", "pve-Proxmox"), dev("vm1", "BC:24:11:00:00:01", "vm")]
        cl = self.cl + [wired("AC:1F:6B:00:00:01", 17), wired("BC:24:11:00:00:01", 17)]
        _, n = build(devs, cl, tmp=self.tmp)
        self.assertEqual(n["pve"]["parent"], "dell")
        self.assertEqual(n["vm1"]["parent"], "pve")

    def test_offline_device_stays_behind(self):
        t, n = build(self.devs, self.cl, tmp=self.tmp)
        self.assertEqual(n["tv"]["parent"], "archer")
        t.set_unifi({**t.unifi, "clients": [c for c in self.cl if c["mac"] != "00:11:22:00:00:01"]})
        n = {x["id"]: x for x in t.build()["nodes"]}
        self.assertEqual(n["tv"]["parent"], "archer")
        self.assertEqual(n["tv"]["source"], "remembered")


if __name__ == "__main__":
    unittest.main()
