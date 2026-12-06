# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for multi-network inventory discovery."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from networks import discover_networks, routed_ip_sweep


class NetworkInventoryTests(unittest.TestCase):
    def test_discovers_two_connected_interfaces_and_keeps_them_separate(self):
        addresses = [
            {"ifname": "eth0", "flags": ["UP"], "operstate": "UP",
             "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "eth1", "flags": ["UP"], "operstate": "UP",
             "addr_info": [{"family": "inet", "local": "10.20.0.10", "prefixlen": 24, "scope": "global"}]},
        ]
        routes = [{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0", "metric": 100},
                  {"dst": "default", "gateway": "10.20.0.1", "dev": "eth1", "metric": 200}]
        result = discover_networks(addresses, routes)
        self.assertEqual({x["cidr"] for x in result["networks"]}, {"192.168.1.0/24", "10.20.0.0/24"})
        self.assertEqual({x["iface"] for x in result["networks"]}, {"eth0", "eth1"})
        self.assertEqual({x["scan_method"] for x in result["networks"]}, {"arp"})
        self.assertEqual(next(x for x in result["networks"] if x["iface"] == "eth0")["gateway"], "192.168.1.1")

    def test_discovers_routed_private_network_without_calling_it_arp_visible(self):
        addresses = [{"ifname": "eth0", "flags": ["UP"], "operstate": "UP",
                      "addr_info": [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"}]}]
        routes = [{"dst": "default", "gateway": "192.168.1.1", "dev": "eth0"},
                  {"dst": "10.30.0.0/16", "gateway": "192.168.1.254", "dev": "eth0"}]
        result = discover_networks(addresses, routes)
        routed = next(x for x in result["networks"] if x["cidr"] == "10.30.0.0/16")
        self.assertEqual(routed["kind"], "routed")
        self.assertEqual(routed["scan_method"], "routed")

    def test_preserves_overlapping_and_duplicate_cidrs_as_conflicts(self):
        addresses = [
            {"ifname": "eth0", "flags": ["UP"], "addr_info":
             [{"family": "inet", "local": "192.168.1.10", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "eth1", "flags": ["UP"], "addr_info":
             [{"family": "inet", "local": "192.168.1.20", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "eth2", "flags": ["UP"], "addr_info":
             [{"family": "inet", "local": "192.168.1.30", "prefixlen": 25, "scope": "global"}]},
        ]
        result = discover_networks(addresses, [])
        self.assertEqual(len(result["networks"]), 3)
        self.assertTrue(any(x["kind"] == "duplicate" for x in result["conflicts"]))
        self.assertTrue(any(x["kind"] == "overlap" for x in result["conflicts"]))

    def test_ignores_public_documentation_and_down_interfaces(self):
        addresses = [
            {"ifname": "eth0", "flags": ["UP"], "addr_info":
             [{"family": "inet", "local": "203.0.113.10", "prefixlen": 24, "scope": "global"}]},
            {"ifname": "eth1", "flags": [], "operstate": "DOWN", "addr_info":
             [{"family": "inet", "local": "192.168.2.10", "prefixlen": 24, "scope": "global"}]},
        ]
        self.assertEqual(discover_networks(addresses, [])["networks"], [])

    def test_supports_ipv6_unique_local_networks(self):
        addresses = [{"ifname": "eth0", "flags": ["UP"], "addr_info":
                      [{"family": "inet6", "local": "fd12:3456::10", "prefixlen": 64, "scope": "global"}]}]
        result = discover_networks(addresses, [])
        self.assertEqual(result["networks"][0]["cidr"], "fd12:3456::/64")

    def test_manual_cidrs_are_separate_and_validated(self):
        result = discover_networks([], [], [{"cidr": "10.40.0.0/16", "name": "Lab VLAN", "iface": "manual0"},
                                               "192.168.50.0/24", "203.0.113.0/24"])
        self.assertEqual(len(result["networks"]), 2)
        self.assertTrue(all(x.get("manual") for x in result["networks"]))
        self.assertEqual(next(x for x in result["networks"] if x["iface"] == "manual0")["name"], "Lab VLAN")


    def test_routed_ip_sweep_uses_ping_discovery_and_scopes_macless_identity(self):
        xml = """<nmaprun>
          <host><status state="up"/><address addr="10.20.1.8" addrtype="ipv4"/></host>
          <host><status state="up"/><address addr="10.20.1.9" addrtype="ipv4"/>
          <address addr="aa:bb:cc:dd:ee:ff" addrtype="mac"/></host>
        </nmaprun>"""
        with patch("subprocess.run", return_value=SimpleNamespace(stdout=xml, stderr="", returncode=0)) as run:
            found = routed_ip_sweep("10.20.1.0/24", "route-1", "eth0")
        self.assertIn("IP-route-1-10.20.1.8", found)
        self.assertIn("AA:BB:CC:DD:EE:FF", found)
        self.assertEqual(found["IP-route-1-10.20.1.8"]["network_id"], "route-1")
        self.assertIn("-sn", run.call_args.args[0])
        self.assertIn("-e", run.call_args.args[0])
        self.assertEqual(run.call_args.args[0][run.call_args.args[0].index("-e") + 1], "eth0")
        self.assertEqual(run.call_args.args[0][-1], "10.20.1.0/24")

    def test_routed_ip_sweep_rejects_nonzero_nmap_exit(self):
        with patch("subprocess.run", return_value=SimpleNamespace(stdout="<nmaprun/>", stderr="permission denied", returncode=1)):
            with self.assertRaisesRegex(RuntimeError, "status 1"):
                routed_ip_sweep("10.20.1.0/24", "route-1")

    def test_routed_ip_sweep_rejects_oversized_and_public_ranges(self):
        with self.assertRaises(ValueError):
            routed_ip_sweep("10.0.0.0/8", "route-1")
        with self.assertRaises(ValueError):
            routed_ip_sweep("203.0.113.0/24", "route-1")

if __name__ == "__main__":
    unittest.main()
