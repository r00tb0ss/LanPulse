"""OpenVAS must not report "0 findings" for a host it never reached (Windows blocks Greenbone's default ICMP ping)."""
import unittest
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import Mock

import openvas
from openvas import OpenVAS

IP = "192.168.0.20"


class FakeGmp:
    def __init__(self, results_xml=""):
        self.calls, self.results_xml = [], results_xml

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def find_id(self, command, tag, name):
        return f"{tag}-id"

    def cmd(self, xml):
        self.calls.append(xml)
        if xml.startswith("<get_tasks"):
            return ET.fromstring("<r><task><status>Done</status><progress>-1</progress></task></r>")
        if xml.startswith("<get_results"):
            return ET.fromstring(f"<get_results_response>{self.results_xml}</get_results_response>")
        return ET.fromstring('<r id="new-id"/>')


def make_scanner(g):
    nm = SimpleNamespace(devices={"w": {"id": "w", "ip": IP, "mac": "aa:bb", "online": True}},
                         local=SimpleNamespace(conflict_for=Mock(return_value=[])), event=Mock(), save=Mock())
    s = OpenVAS.__new__(OpenVAS)
    s.nm, s.scans = nm, {}
    s._save, s._prune_history, s.wake = Mock(), Mock(), Mock()
    s._open = Mock(return_value=g)
    s.cfg = Mock(return_value={})
    return s


class OpenVASReach(unittest.TestCase):
    def test_target_skips_icmp_only_alive_test(self):
        g = FakeGmp()
        s = make_scanner(g)
        self.assertEqual(s.start_scan(IP), "")
        target = next(c for c in g.calls if c.startswith("<create_target"))
        self.assertIn("<alive_tests>Consider Alive</alive_tests>", target)

    def done_scan(self, results_xml):
        g = FakeGmp(results_xml)
        s = make_scanner(g)
        s.scans[IP] = {"task": "t1", "status": "Running", "mac": "aa:bb", "started": 1, "error": ""}
        s.poll()
        return s.scans[IP]

    def test_scan_with_no_results_at_all_says_host_was_not_reached(self):
        row = self.done_scan("")
        self.assertEqual(row["count"], 0)
        self.assertEqual(row["error"], openvas.UNREACHED)

    def test_unreached_scan_keeps_earlier_findings(self):
        g = FakeGmp("")
        s = make_scanner(g)
        earlier = [{"name": "old", "severity": 9.3, "qod": 99}]
        s.nm.devices["w"]["openvas"] = earlier
        s.scans[IP] = {"task": "t1", "status": "Running", "mac": "aa:bb", "started": 1, "error": ""}
        s.poll()
        self.assertEqual(s.nm.devices["w"]["openvas"], earlier)

    def test_clean_host_with_only_log_results_is_a_real_zero(self):
        log_only = (f'<result><name>OS Detection</name><host>{IP}</host><severity>0.0</severity>'
                    '<qod><value>80</value></qod><port>general/tcp</port><nvt oid="1.1"/></result>')
        row = self.done_scan(log_only)
        self.assertEqual(row["count"], 0)
        self.assertEqual(row["error"], "")


if __name__ == "__main__":
    unittest.main()
