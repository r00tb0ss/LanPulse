# SPDX-License-Identifier: GPL-2.0-or-later
"""The incident triage scheduler must not accelerate baseline processing."""
import unittest
from unittest.mock import Mock

from test_smart_detection import FakeNM, dev
from smart import SmartDetect


class SmartCadenceTests(unittest.TestCase):
    def test_triage_can_run_without_running_baseline(self):
        nm = FakeNM([dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="pc", type="desktop")])
        smart = SmartDetect(nm)
        now = 1_800_000_000.0
        smart.traffic_at = now  # avoid rebuilding the hourly traffic profile in this unit test
        smart.baseline.run = Mock(return_value=0)
        smart.triage.run = Mock(return_value=[])

        smart.tick(now, baseline_due=False)

        smart.baseline.run.assert_not_called()
        smart.triage.run.assert_called_once_with(now)

    def test_baseline_still_runs_when_its_five_minute_tick_is_due(self):
        nm = FakeNM([dev("D8:BB:C1:00:00:02", "192.168.1.103", hostname="pc", type="desktop")])
        smart = SmartDetect(nm)
        now = 1_800_000_000.0
        smart.traffic_at = now
        smart.baseline.run = Mock(return_value=1)
        smart.triage.run = Mock(return_value=[])

        result = smart.tick(now, baseline_due=True)

        smart.baseline.run.assert_called_once_with(now)
        smart.triage.run.assert_called_once_with(now)
        self.assertEqual(result["hours"], 1)


if __name__ == "__main__":
    unittest.main()
