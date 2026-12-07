# SPDX-License-Identifier: GPL-2.0-or-later
"""Regression tests for per-network scan diagnostics."""
import unittest

from network_diagnostics import failed_scan, paused_scan, successful_scan


class NetworkDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.network = {"id": "vlan-20", "cidr": "10.20.0.0/24", "iface": "eth0.20",
                        "scan_method": "arp", "gateway": "10.20.0.1", "local_ip": "10.20.0.10"}

    def test_success_records_duration_count_and_route(self):
        row = successful_scan({}, self.network, 137, 8, scanned_at=1234.5)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["last_successful_scan"], 1234.5)
        self.assertEqual(row["duration_ms"], 137)
        self.assertEqual(row["devices_found"], 8)
        self.assertEqual(row["iface"], "eth0.20")
        self.assertEqual(row["gateway"], "10.20.0.1")
        self.assertEqual(row["last_error"], "")

    def test_failure_preserves_last_successful_scan(self):
        previous = successful_scan({}, self.network, 100, 4, scanned_at=1000)
        failed = failed_scan(previous, self.network, 250, "route disappeared")
        self.assertEqual(failed["status"], "error")
        self.assertEqual(failed["last_successful_scan"], 1000)
        self.assertEqual(failed["devices_found"], 4)
        self.assertEqual(failed["duration_ms"], 250)
        self.assertIn("route disappeared", failed["last_error"])
        self.assertIn("eth0.20", failed["reason"])

    def test_paused_network_keeps_last_success_and_explains_reason(self):
        previous = successful_scan({}, self.network, 100, 4, scanned_at=1000)
        paused = paused_scan(previous, {**self.network, "status": "unavailable",
                                        "reason": "The configured route is no longer present."})
        self.assertEqual(paused["status"], "paused")
        self.assertEqual(paused["last_successful_scan"], 1000)
        self.assertEqual(paused["devices_found"], 4)
        self.assertEqual(paused["reason"], "The configured route is no longer present.")

    def test_empty_success_is_still_a_successful_scan(self):
        row = successful_scan({}, self.network, 12, 0, scanned_at=123)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["devices_found"], 0)
        self.assertEqual(row["last_successful_scan"], 123)


if __name__ == "__main__":
    unittest.main()
