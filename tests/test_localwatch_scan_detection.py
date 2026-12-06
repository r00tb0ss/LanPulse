# SPDX-License-Identifier: GPL-2.0-or-later
"""Regression tests for visible LAN TCP scan detection."""
import unittest

from test_smart_detection import FakeNM, dev


class TcpScanCoverageTests(unittest.TestCase):
    def setUp(self):
        self.source = dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="scanner", type="desktop")
        self.target = dev("CA:00:00:00:00:01", "192.168.1.120", hostname="camera", type="camera")
        self.nm = FakeNM([self.source, self.target])
        self.watch = self.nm.local
        self.flags = []
        self.watch.flag = lambda *args, **kwargs: self.flags.append(args)

    def test_vertical_scan_against_other_lan_host(self):
        for port in range(1, 23):
            self.watch.on_syn("192.168.1.103", port, self.source["mac"], 1000 + port / 10,
                              dst="192.168.1.120")
        self.assertTrue(any(row[0] == "port_scan" and row[1] == "192.168.1.103"
                            and row[3] == "192.168.1.120" for row in self.flags))

    def test_horizontal_host_discovery_scan(self):
        for host in range(20, 51):
            self.watch.on_syn("192.168.1.103", 445, self.source["mac"], 2000 + host / 10,
                              dst=f"192.168.1.{host}")
        self.assertTrue(any(row[0] == "tcp_sweep" and row[1] == "192.168.1.103"
                            for row in self.flags))

    def test_allowed_scanner_is_ignored(self):
        self.source["scans_ok"] = True
        for port in range(1, 30):
            self.watch.on_syn("192.168.1.103", port, self.source["mac"], 3000 + port / 10,
                              dst="192.168.1.120")
        self.assertEqual(self.flags, [])


    def test_small_connection_fanout_does_not_alert(self):
        for host in range(20, 45):
            self.watch.on_syn("192.168.1.103", 443, self.source["mac"], 5000 + host / 10,
                              dst=f"192.168.1.{host}")
        self.assertFalse(any(row[0] == "tcp_sweep" for row in self.flags))

    def test_non_private_destination_is_not_counted_as_lan_scan(self):
        for port in range(1, 25):
            self.watch.on_syn("192.168.1.103", port, self.source["mac"], 4000 + port / 10,
                              dst="203.0.113.10")
        self.assertEqual(self.flags, [])


if __name__ == "__main__":
    unittest.main()
