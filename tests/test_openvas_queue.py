import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from openvas import OpenVAS


class OpenVASQueueTests(unittest.TestCase):
    def make_scanner(self):
        nm = SimpleNamespace(
            devices={
                "a": {"ip": "192.168.0.10", "mac": "aa:aa", "online": True},
                "b": {"ip": "192.168.0.11", "mac": "bb:bb", "online": True},
                "self": {"ip": "192.168.0.2", "is_self": True},
            },
            local=SimpleNamespace(conflict_for=Mock(return_value=[])),
        )
        scanner = OpenVAS.__new__(OpenVAS)
        scanner.nm = nm
        scanner.scans = {}
        scanner._save = Mock()
        scanner._prune_history = Mock()
        scanner.wake = Mock()
        return scanner

    def test_queue_records_devices_without_starting_tasks(self):
        scanner = self.make_scanner()
        queued, skipped = scanner.queue_scans([
            "192.168.0.10", "192.168.0.11", "192.168.0.10", "192.168.0.2", "not-an-ip"
        ])
        self.assertEqual((queued, skipped), (2, 3))
        self.assertEqual(scanner.scans["192.168.0.10"]["status"], "Queued")
        self.assertEqual(scanner.scans["192.168.0.11"]["status"], "Queued")
        self.assertEqual(scanner.scans["192.168.0.10"]["task"], "")
        scanner.wake.set.assert_called_once()
        scanner._save.assert_called_once()

    def test_queue_skips_existing_active_or_queued_targets(self):
        scanner = self.make_scanner()
        scanner.scans["192.168.0.10"] = {"status": "Queued", "task": ""}
        scanner.scans["192.168.0.11"] = {"status": "Running", "task": "task-1"}
        queued, skipped = scanner.queue_scans(["192.168.0.10", "192.168.0.11"])
        self.assertEqual((queued, skipped), (0, 2))
        scanner._save.assert_not_called()

    def test_start_next_waits_until_current_task_finishes(self):
        scanner = self.make_scanner()
        scanner.scans = {
            "192.168.0.10": {"status": "Queued", "task": "", "queued_at": 1},
            "192.168.0.11": {"status": "Running", "task": "task-2"},
        }
        with patch.object(scanner, "start_scan") as start:
            self.assertFalse(scanner.start_next_queued())
            start.assert_not_called()

    def test_start_next_starts_oldest_queued_target_only(self):
        scanner = self.make_scanner()
        scanner.scans = {
            "192.168.0.10": {"status": "Queued", "task": "", "queued_at": 2},
            "192.168.0.11": {"status": "Queued", "task": "", "queued_at": 1},
        }
        with patch.object(scanner, "start_scan", return_value="") as start:
            self.assertTrue(scanner.start_next_queued())
            start.assert_called_once_with("192.168.0.11", _from_queue=True)

    def test_poll_does_not_treat_taskless_queue_entries_as_running(self):
        scanner = self.make_scanner()
        scanner.scans = {"192.168.0.10": {"status": "Queued", "task": ""}}
        with patch.object(scanner, "_open") as open_gmp:
            scanner.poll()
            open_gmp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
