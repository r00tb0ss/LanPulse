# SPDX-License-Identifier: GPL-2.0-or-later
import unittest

from network_policy import clean_managed_networks, reconcile_networks, scan_eligibility


class ManagedNetworkPolicyTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {"networks": [
            {"id": "net-lan", "cidr": "192.168.1.0/24", "iface": "eth0", "kind": "direct", "scan_method": "arp", "source": "interface"},
            {"id": "net-route", "cidr": "10.20.0.0/20", "iface": "eth0", "kind": "routed", "scan_method": "routed", "source": "route"},
        ]}

    def test_reconcile_preserves_legacy_primary_and_requires_approval_for_new_routes(self):
        rows = reconcile_networks(self.inventory, [], "eth0", "192.168.1.0/24")
        self.assertTrue(next(x for x in rows if x["id"] == "net-lan")["enabled"])
        route = next(x for x in rows if x["id"] == "net-route")
        self.assertFalse(route["enabled"])
        self.assertEqual(route["status"], "approval-required")

    def test_narrower_settings_subnet_keeps_being_scanned(self):
        # Before multi-network support a /16 interface was swept as the /24 from Settings > System (or the
        # automatic /24). That sweep must continue instead of finding no eligible network at all.
        wide = {"networks": [{"id": "net-wide", "cidr": "192.168.0.0/16", "iface": "eth0", "kind": "direct",
                              "scan_method": "arp", "source": "interface", "gateway": "192.168.0.1"}]}
        gate = scan_eligibility(reconcile_networks(wide, [], "eth0", "192.168.0.0/24"), wide)
        self.assertEqual([(x["cidr"], x["scan_method"], x["iface"]) for x in gate["eligible"]],
                         [("192.168.0.0/24", "arp", "eth0")])
        # A subnet on another interface, or one outside the interface's network, is not invented.
        self.assertEqual(scan_eligibility(reconcile_networks(wide, [], "eth1", "192.168.0.0/24"), wide)["eligible"], [])
        self.assertEqual(scan_eligibility(reconcile_networks(wide, [], "eth0", "10.0.0.0/24"), wide)["eligible"], [])
        # Once the person saves the range themselves, their entry wins and no second copy appears.
        saved = [{"id": "manual-x", "cidr": "192.168.0.0/24", "iface": "eth0", "source": "manual",
                  "approved": True, "enabled": True}]
        rows = reconcile_networks(wide, saved, "eth0", "192.168.0.0/24")
        self.assertEqual(sum(1 for x in rows if x["cidr"] == "192.168.0.0/24"), 1)

    def test_reconcile_keeps_disappeared_approved_network_visible_as_unavailable(self):
        saved = [{"id": "net-route", "cidr": "10.20.0.0/16", "iface": "eth0", "source": "route",
                  "approved": True, "enabled": True}]
        rows = reconcile_networks({"networks": []}, saved)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "unavailable")
        self.assertIn("scanning is paused", rows[0]["reason"])

    def test_discovered_entry_must_match_live_inventory(self):
        rows, errors = clean_managed_networks([{"id": "net-route", "cidr": "10.21.0.0/16", "iface": "eth0",
                                                  "source": "route", "approved": True, "enabled": True}],
                                               inventory=self.inventory)
        self.assertEqual(rows, [])
        self.assertTrue(any("no longer matches" in x for x in errors))

    def test_stale_discovered_network_is_retained_but_disabled(self):
        current = [{"id": "net-route", "cidr": "10.20.0.0/16", "iface": "eth0", "source": "route",
                    "approved": True, "enabled": True}]
        rows, errors = clean_managed_networks(current, current, {"networks": []})
        self.assertFalse(errors)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["approved"])
        self.assertFalse(rows[0]["enabled"])

    def test_new_network_is_not_enabled_until_approved(self):
        rows, errors = clean_managed_networks([{"id": "net-route", "cidr": "10.20.0.0/20", "iface": "eth0",
                                                  "source": "route", "approved": False, "enabled": True}],
                                               inventory=self.inventory)
        self.assertFalse(errors)
        self.assertFalse(rows[0]["enabled"])

    def test_manual_ranges_are_private_ipv4_only_and_stable(self):
        payload = [{"cidr": "10.40.1.12/24", "name": "Lab VLAN", "approved": True, "enabled": True}]
        first, errors = clean_managed_networks(payload)
        second, errors2 = clean_managed_networks(payload)
        self.assertFalse(errors or errors2)
        self.assertEqual(first[0]["id"], second[0]["id"])
        self.assertEqual(first[0]["cidr"], "10.40.1.0/24")
        for bad in ("203.0.113.0/24", "192.168.1.0/15", "192.168.1.0/31", "fd00::/64"):
            rows, problems = clean_managed_networks([{"cidr": bad, "approved": True, "enabled": True}])
            self.assertEqual(rows, [])
            self.assertTrue(problems)

    def test_string_values_cannot_grant_approval_or_enable_scanning(self):
        rows, errors = clean_managed_networks([{"cidr": "192.168.60.0/24",
                                                  "approved": "true", "enabled": "true",
                                                  "overlap_confirmed": "true"}])
        self.assertFalse(errors)
        self.assertFalse(rows[0]["approved"])
        self.assertFalse(rows[0]["enabled"])
        self.assertFalse(rows[0]["overlap_confirmed"])

    def test_enabled_manual_requires_approval(self):
        rows, _ = clean_managed_networks([{"cidr": "192.168.50.0/24", "enabled": True}])
        self.assertFalse(rows[0]["enabled"])

    def test_scan_gate_pauses_missing_route_without_fallback(self):
        configured = [{"id": "net-route", "cidr": "10.20.0.0/16", "iface": "eth0", "approved": True, "enabled": True}]
        result = scan_eligibility(configured, {"networks": []})
        self.assertEqual(result["eligible"], [])
        self.assertEqual(result["unavailable"][0]["status"], "unavailable")

    def test_manual_network_uses_best_matching_live_route_and_respects_interface_pin(self):
        manual = [{"id": "manual-a", "source": "manual", "cidr": "10.20.10.0/24", "iface": "eth0",
                   "approved": True, "enabled": True}]
        result = scan_eligibility(manual, self.inventory)
        self.assertEqual(result["eligible"][0]["scan_method"], "routed")
        manual[0]["iface"] = "eth9"
        result = scan_eligibility(manual, self.inventory)
        self.assertEqual(result["eligible"], [])
        self.assertEqual(result["unavailable"][0]["status"], "unavailable")

    def test_manual_network_refuses_equally_specific_routes_without_interface_pin(self):
        manual = [{"id": "manual-a", "source": "manual", "cidr": "10.30.1.0/24",
                   "iface": "", "approved": True, "enabled": True}]
        inventory = {"networks": [
            {"id": "route-a", "cidr": "10.30.0.0/16", "iface": "eth0", "kind": "routed"},
            {"id": "route-b", "cidr": "10.30.0.0/16", "iface": "eth1", "kind": "routed"},
        ]}
        result = scan_eligibility(manual, inventory)
        self.assertEqual(result["eligible"], [])
        self.assertIn("multiple equally specific routes", result["unavailable"][0]["reason"])

    def test_overlapping_enabled_networks_require_explicit_confirmation_on_both(self):
        configured = [
            {"id": "net-lan", "cidr": "192.168.1.0/24", "iface": "eth0", "source": "interface", "approved": True, "enabled": True},
            {"id": "manual-b", "cidr": "192.168.1.0/25", "iface": "eth0", "source": "manual", "approved": True, "enabled": True},
        ]
        result = scan_eligibility(configured, self.inventory)
        self.assertEqual(result["eligible"], [])
        self.assertEqual(len(result["unavailable"]), 2)
        for row in configured:
            row["overlap_confirmed"] = True
        result = scan_eligibility(configured, self.inventory)
        self.assertEqual(len(result["eligible"]), 2)

    def test_scan_gate_rejects_oversized_direct_ranges(self):
        configured = [{"id": "big", "cidr": "10.0.0.0/8", "iface": "eth0", "source": "interface",
                       "approved": True, "enabled": True}]
        inventory = {"networks": [{"id": "big", "cidr": "10.0.0.0/8", "iface": "eth0", "kind": "direct"}]}
        result = scan_eligibility(configured, inventory)
        self.assertEqual(result["eligible"], [])
        self.assertEqual(result["unavailable"][0]["status"], "range-too-large")

    def test_scan_gate_uses_arp_only_for_directly_attached_networks(self):
        configured = [
            {"id": "net-lan", "cidr": "192.168.1.0/24", "iface": "eth0", "approved": True, "enabled": True},
            {"id": "net-route", "cidr": "10.20.0.0/20", "iface": "eth0", "approved": True, "enabled": True},
        ]
        result = scan_eligibility(configured, self.inventory)
        self.assertEqual([x["scan_method"] for x in result["eligible"]], ["arp", "routed"])


if __name__ == "__main__":
    unittest.main()
