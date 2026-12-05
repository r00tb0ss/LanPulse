import os
import sys
import tempfile
import unittest
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import ServiceMonitor


class ServiceSummaryTests(unittest.TestCase):
    def test_paused_checks_are_excluded_from_up_down_denominator(self):
        checks = [
            {"id": "up", "name": "Plex", "type": "http", "target": "http://plex.local", "enabled": True},
            {"id": "down", "name": "Pi-hole", "type": "http", "target": "http://pi.hole", "enabled": True},
            {"id": "paused", "name": "Old NAS", "type": "ping", "target": "nas.local", "enabled": False},
        ]
        with tempfile.TemporaryDirectory() as data_dir:
            nm = NS(data_dir=data_dir, args=NS(demo=True), settings={"services": {"checks": checks}})
            monitor = ServiceMonitor(nm)
            monitor.state = {
                "up": {"up": True, "since": 10, "ms": 5, "err": "", "fails": 0},
                "down": {"up": False, "since": 20, "ms": None, "err": "Timed out", "fails": 2},
                "paused": {"up": True, "since": 30, "ms": 4, "err": "", "fails": 0},
            }
            try:
                out = monitor.summary(brief=True)
                self.assertEqual((out["up"], out["down"], out["total"]), (1, 1, 2))
                self.assertEqual((out["configured"], out["paused"]), (3, 1))
                self.assertEqual([c["enabled"] for c in out["checks"]], [True, True, False])
            finally:
                monitor.db.close()


if __name__ == "__main__":
    unittest.main()
