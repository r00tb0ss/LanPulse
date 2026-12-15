# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""See all traffic (mirror.py): which UniFi ports may receive a mirror, and that Apply/Undo change only that one
port's entry, refuse stale previews and never overwrite somebody else's change. UniFi is a mock here."""
import copy
import json
import os
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import alerts  # noqa: E402
import mirror  # noqa: E402
from mirror import Mirror, MirrorError, capture_candidates, plan_ports  # noqa: E402
from unifi import UniFi, UniFiError  # noqa: E402

ME = "aa:aa:aa:00:00:01"
SW = "24:5a:4c:00:00:01"


def controller():
    """A switch with every kind of port, and LanPulse's own card on port 2."""
    ports = [{"port_idx": i, "up": True, "speed": 1000, "poe_power": "0"} for i in range(1, 11)]
    ports[0]["is_uplink"] = True               # 1 uplink
    ports[5]["poe_power"] = "4.2"              # 6 powers a PoE device
    ports[6]["up"] = False                     # 7 empty
    ports[7]["aggregated_by"] = 9              # 8 aggregated
    dev = {"_id": "sw1", "mac": SW, "type": "usw", "name": "USW-16-PoE", "model": "USW16P",
           "uplink": {"uplink_mac": "gw", "uplink_remote_port": 3}, "port_table": ports,
           "port_overrides": [{"port_idx": 4, "name": "Printer", "portconf_id": "abc"},
                              {"port_idx": 5, "op_mode": "mirror", "mirror_port_idx": 3},
                              {"port_idx": 10, "name": "Spare", "poe_mode": "off"}],
           "led_override": "default", "config_network": {"type": "dhcp"}}
    ap = {"_id": "ap1", "mac": "ap", "type": "uap", "name": "U6-Pro", "uplink": {"uplink_mac": SW, "uplink_remote_port": 3}}
    clients = [{"mac": ME, "is_wired": True, "sw_mac": SW, "sw_port": 2},
               {"mac": "cc:00", "is_wired": True, "sw_mac": SW, "sw_port": 4, "hostname": "printer"},
               {"mac": "cc:01", "is_wired": False, "ap_mac": "ap"}]
    # 9 is up with nothing on it (the mirror card): the only safe destination. 10 has an override but no clients.
    return {"devices": [dev, ap], "clients": clients}


class FakeUniFi:
    """Plays the UniFi controller: keeps state, records every write."""
    def __init__(self):
        self.data = controller()
        self.puts = []
        self.fail_put = False

    def install(self, test):
        fake = self

        def call(self_, method, path, body=None):
            if method == "GET" and path.endswith("/stat/device"):
                return copy.deepcopy(fake.data["devices"])
            if method == "GET" and path.endswith("/stat/sta"):
                return copy.deepcopy(fake.data["clients"])
            if method == "PUT" and "/rest/device/" in path:
                if fake.fail_put:
                    raise UniFiError("UniFi returned HTTP 500")
                fake.puts.append((path, copy.deepcopy(body)))
                dev_id = path.rsplit("/", 1)[1]
                d = next(x for x in fake.data["devices"] if x["_id"] == dev_id)
                d.update(copy.deepcopy(body))
                return [d]
            raise AssertionError(f"unexpected UniFi call {method} {path}")
        orig = UniFi._call
        UniFi._call = call
        test.addCleanup(lambda: setattr(UniFi, "_call", orig))

    def switch(self):
        return self.data["devices"][0]


def nm_for(tmp):
    nm = types.SimpleNamespace()
    nm.args = types.SimpleNamespace(demo=False)
    nm.data_dir = tmp
    nm.net = {"iface": "eth0", "my_ip": "192.168.0.155", "my_mac": ME.upper(), "gateway": "192.168.0.1"}
    nm.settings = copy.deepcopy(alerts.DEFAULT_SETTINGS)
    nm.settings["unifi"] = dict(nm.settings.get("unifi") or {}, host="192.168.0.1", api_key="k")
    nm.devices = {}
    nm.label = lambda d: d.get("hostname") or d.get("ip")
    nm.exploits = types.SimpleNamespace(stats={"foreign": 0, "foreign_t": 0.0}, running=True, error="",
                                        capture={"iface": "", "running": False, "error": ""})
    return nm


class PlanPorts(unittest.TestCase):
    def test_only_a_spare_plugged_in_port_can_receive(self):
        sw = plan_ports(controller(), ME)[0]
        p = {x["idx"]: x for x in sw["ports"]}
        self.assertEqual([i for i, x in p.items() if x["dst_ok"]], [9, 10])
        self.assertIn("uplink", p[1]["dst_why"])
        self.assertIn("LanPulse's own port", p[2]["dst_why"])
        self.assertIn("U6-Pro", p[3]["dst_why"])
        self.assertIn("1 device uses this port (printer)", p[4]["dst_why"])
        self.assertIn("Already a mirror port (copy of port 3)", p[5]["dst_why"])
        self.assertIn("PoE", p[6]["dst_why"])
        self.assertIn("Nothing is plugged in", p[7]["dst_why"])
        self.assertIn("aggregation", p[8]["dst_why"])
        self.assertFalse(p[8]["src_ok"])
        self.assertFalse(p[5]["src_ok"])
        self.assertTrue(p[1]["uplink"])
        self.assertEqual(max(sw["ports"], key=lambda x: x["suggest"])["idx"], 1)   # the uplink is suggested first

    def test_non_switches_are_ignored(self):
        self.assertEqual([s["name"] for s in plan_ports(controller(), ME)], ["USW-16-PoE"])

    def test_wifi_client_does_not_land_on_a_port(self):
        data = controller()
        data["clients"].append({"mac": "dd", "is_wired": False, "sw_mac": SW, "sw_port": 9})
        p = {x["idx"]: x for x in plan_ports(data, ME)[0]["ports"]}
        self.assertTrue(p[9]["dst_ok"])


class ApplyUndo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ctl = FakeUniFi()
        self.ctl.install(self)
        self.m = Mirror(nm_for(self.tmp))

    def test_preview_writes_nothing(self):
        p = self.m.preview(SW, 9, 1)
        self.assertEqual(self.ctl.puts, [])
        self.assertIsNone(p["before"])
        self.assertEqual(p["after"], {"port_idx": 9, "op_mode": "mirror", "mirror_port_idx": 1})
        self.assertIn("Nothing else changes", p["summary"])

    def test_apply_changes_only_that_port_and_undo_restores(self):
        before = copy.deepcopy(self.ctl.switch())
        p = self.m.preview(SW, 9, 1)
        rec = self.m.apply(SW, 9, 1, p["token"])
        self.assertTrue(rec["verified"])
        self.assertEqual(len(self.ctl.puts), 1)
        path, body = self.ctl.puts[0]
        self.assertTrue(path.endswith("/rest/device/sw1"))
        self.assertEqual(list(body), ["port_overrides"])            # no other device setting is sent
        others = [o for o in body["port_overrides"] if o["port_idx"] != 9]
        self.assertEqual(others, before["port_overrides"])           # every other port exactly as it was
        self.assertEqual([o for o in body["port_overrides"] if o["port_idx"] == 9],
                         [{"port_idx": 9, "op_mode": "mirror", "mirror_port_idx": 1}])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "mirror.json")))
        self.m.undo()
        self.assertEqual(self.ctl.switch()["port_overrides"], before["port_overrides"])
        self.assertIsNone(self.m.record())

    def test_existing_override_is_kept_and_restored(self):
        before = copy.deepcopy(self.ctl.switch()["port_overrides"])
        p = self.m.preview(SW, 10, 1)
        self.assertEqual(p["after"], {"port_idx": 10, "name": "Spare", "poe_mode": "off", "op_mode": "mirror", "mirror_port_idx": 1})
        self.m.apply(SW, 10, 1, p["token"])
        self.m.undo()
        self.assertEqual(self.ctl.switch()["port_overrides"], before)

    def test_unsafe_destinations_are_refused_even_without_the_ui(self):
        for dst in (1, 2, 3, 4, 5, 6, 7, 8):
            with self.assertRaises(MirrorError):
                self.m.preview(SW, dst, 9 if dst != 9 else 1)
            with self.assertRaises(MirrorError):
                self.m.apply(SW, dst, 9, "x")
        with self.assertRaises(MirrorError):
            self.m.preview(SW, 9, 9)
        with self.assertRaises(MirrorError):
            self.m.preview(SW, 9, 8)          # aggregated source
        self.assertEqual(self.ctl.puts, [])

    def test_stale_preview_is_refused(self):
        p = self.m.preview(SW, 10, 1)
        self.ctl.switch()["port_overrides"][2]["name"] = "Renamed in UniFi"
        with self.assertRaises(MirrorError) as e:
            self.m.apply(SW, 10, 1, p["token"])
        self.assertIn("changed in UniFi after the preview", str(e.exception))
        self.assertEqual(self.ctl.puts, [])

    def test_one_mirror_at_a_time(self):
        p = self.m.preview(SW, 9, 1)
        self.m.apply(SW, 9, 1, p["token"])
        with self.assertRaises(MirrorError):
            self.m.preview(SW, 10, 1)

    def test_undo_leaves_someone_elses_change_alone(self):
        p = self.m.preview(SW, 9, 1)
        self.m.apply(SW, 9, 1, p["token"])
        for o in self.ctl.switch()["port_overrides"]:
            if o["port_idx"] == 9:
                o["mirror_port_idx"] = 4             # changed by hand in UniFi
        n = len(self.ctl.puts)
        with self.assertRaises(MirrorError):
            self.m.undo()
        self.assertEqual(len(self.ctl.puts), n)
        self.assertIsNone(self.m.record())

    def test_failed_write_leaves_no_undo_record(self):
        p = self.m.preview(SW, 9, 1)
        self.ctl.fail_put = True
        with self.assertRaises(MirrorError):
            self.m.apply(SW, 9, 1, p["token"])
        self.assertIsNone(self.m.record())

    def test_unconfigured_unifi(self):
        self.m.nm.settings["unifi"] = {}
        self.assertFalse(self.m.status()["unifi"])
        with self.assertRaises(MirrorError):
            self.m.ports()


class Status(unittest.TestCase):
    def test_blind_until_other_devices_traffic_arrives(self):
        tmp = tempfile.mkdtemp()
        nm = nm_for(tmp)
        m = Mirror(nm)
        self.assertFalse(m.sight()["seeing"])
        import time
        nm.exploits.stats.update(foreign=500, foreign_t=time.time())
        self.assertTrue(m.sight()["seeing"])
        nm.exploits.stats.update(foreign_t=time.time() - 7200)
        self.assertFalse(m.sight()["seeing"])

    def test_detects_a_proxmox_vm(self):
        nm = nm_for(tempfile.mkdtemp())
        nm.settings["unifi"] = {}
        nm.net["my_mac"] = "BC:24:11:12:34:56"
        st = Mirror(nm).status()
        self.assertEqual((st["vm"], st["kind"]), ("Proxmox", "proxmox"))

    def test_capture_candidates(self):
        root = tempfile.mkdtemp()
        def card(name, oper, carrier, wireless=False):
            p = os.path.join(root, "sys/class/net", name)
            os.makedirs(p)
            for f, v in (("operstate", oper), ("carrier", carrier), ("address", "aa:bb:cc:dd:ee:ff")):
                with open(os.path.join(p, f), "w") as fh:
                    fh.write(v)
            if wireless:
                os.makedirs(os.path.join(p, "wireless"))
        card("eth0", "up", "1"); card("enx00e04c", "up", "1"); card("eth2", "down", "0")
        card("wlan0", "up", "1", True); card("docker0", "up", "1"); card("eth3", "up", "1"); card("lo", "unknown", "1")
        got = {c["name"]: c for c in capture_candidates("eth0", root, with_ip={"eth0", "eth3"})}
        self.assertEqual(sorted(got), ["enx00e04c", "eth2", "eth3", "wlan0"])
        self.assertTrue(got["enx00e04c"]["ready"])
        self.assertFalse(got["eth2"]["ready"])
        self.assertFalse(got["eth3"]["ready"])      # has an IP: carries normal traffic
        self.assertFalse(got["wlan0"]["ready"])


class BringUp(unittest.TestCase):
    def test_only_valid_existing_cards(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "sys/class/net/eth1"))
        with open(os.path.join(root, "sys/class/net/eth1/operstate"), "w") as f:
            f.write("up")
        self.assertTrue(mirror.bring_up("eth1", root))            # already up: no command run
        self.assertFalse(mirror.bring_up("eth1; reboot", root))
        self.assertFalse(mirror.bring_up("", root))
        self.assertFalse(mirror.bring_up("nosuch0", root))


class Settings(unittest.TestCase):
    def test_capture_iface_is_validated(self):
        s = alerts.apply_update(copy.deepcopy(alerts.DEFAULT_SETTINGS), {"exploits": {"capture_iface": "enp3s0"}})
        self.assertEqual(s["exploits"]["capture_iface"], "enp3s0")
        s2 = alerts.apply_update(s, {"exploits": {"capture_iface": "eth0; rm -rf /"}})
        self.assertEqual(s2["exploits"]["capture_iface"], "enp3s0")
        s3 = alerts.apply_update(s, {"exploits": {"capture_iface": ""}})
        self.assertEqual(s3["exploits"]["capture_iface"], "")

    def test_exploitwatch_capture_card_checks(self):
        import exploitwatch
        nm = types.SimpleNamespace(net={"iface": "eth0"})
        ew = exploitwatch.ExploitWatch.__new__(exploitwatch.ExploitWatch)
        ew.nm, ew.demo, ew.capture_sniffer, ew.running, ew.error = nm, False, None, True, ""
        self.assertEqual(ew.set_capture("")["iface"], "")
        self.assertEqual(ew.set_capture("eth0")["iface"], "")       # the main card is already checked
        r = ew.set_capture("nosuch9", root=tempfile.mkdtemp())
        self.assertIn("doesn't exist", r["error"])
        self.assertFalse(r["running"])


if __name__ == "__main__":
    unittest.main()
