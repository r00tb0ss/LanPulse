import os
import sys
import unittest
from collections import namedtuple
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import health
from test_health import NOW, fake

GIB = 1024 ** 3
Usage = namedtuple("Usage", "total used free")


def usage(total, free):
    return mock.patch("health.shutil.disk_usage", return_value=Usage(total, total - free, free))


def disk_item(out):
    return [i for i in out["items"] if i["key"] == "disk"][0]


class DiskLimits(unittest.TestCase):
    def test_small_card_uses_the_floor(self):
        warn, bad = health.disk_limits(8 * GIB)
        self.assertEqual((warn, bad), (1 * GIB, GIB // 4))

    def test_big_disk_uses_the_ceiling(self):
        warn, bad = health.disk_limits(4000 * GIB)
        self.assertEqual((warn, bad), (10 * GIB, 2 * GIB))

    def test_middle_disk_uses_the_share(self):
        warn, bad = health.disk_limits(32 * GIB)
        self.assertAlmostEqual(warn / GIB, 3.2, places=1)
        self.assertAlmostEqual(bad / GIB, 0.96, places=2)


class DiskOnHealthBoard(unittest.TestCase):
    def setUp(self):
        health._disk_logged.clear()

    def test_plenty_of_room_is_ok(self):
        with usage(32 * GIB, 20 * GIB):
            item = disk_item(health.build(fake(data_dir="/data"), NOW))
        self.assertEqual(item["state"], "ok")
        self.assertEqual(item["detail"], "20.0 GB free of 32.0 GB (62%)")
        self.assertEqual(item["hint"], "")

    def test_running_low_is_a_warning(self):
        with usage(32 * GIB, 2 * GIB):
            out = health.build(fake(data_dir="/data"), NOW)
        self.assertEqual(disk_item(out)["state"], "warn")
        self.assertIn("Backup", disk_item(out)["hint"])
        self.assertEqual(out["warn"], 1)

    def test_nearly_full_is_a_problem(self):
        with usage(32 * GIB, GIB // 2):
            out = health.build(fake(data_dir="/data"), NOW)
        self.assertEqual(disk_item(out)["state"], "bad")
        self.assertEqual(out["bad"], 1)

    def test_unreadable_disk_is_reported_not_raised(self):
        with mock.patch("health.shutil.disk_usage", side_effect=FileNotFoundError("gone")), \
                self.assertLogs("lanpulse.health", "WARNING"):
            item = disk_item(health.build(fake(data_dir="/gone"), NOW))
        self.assertEqual(item["state"], "warn")

    def test_no_data_dir_adds_no_tile(self):
        self.assertNotIn("disk", [i["key"] for i in health.build(fake(), NOW)["items"]])

    def test_real_disk_reads(self):
        st = health.disk_status(os.path.dirname(os.path.abspath(__file__)))
        self.assertGreater(st["total"], 0)
        self.assertIn(st["state"], ("ok", "warn", "bad"))


class DiskLogging(unittest.TestCase):
    def setUp(self):
        health._disk_logged.clear()

    def test_logged_once_per_change_not_every_poll(self):
        with usage(32 * GIB, 2 * GIB), self.assertLogs("lanpulse.health", "INFO") as cm:
            health.check_disk("/data")
            health.check_disk("/data")
            health.check_disk("/data")
        self.assertEqual(len(cm.records), 1)
        self.assertEqual(cm.records[0].levelname, "WARNING")
        self.assertIn("running low", cm.output[0])

        with usage(32 * GIB, GIB // 2), self.assertLogs("lanpulse.health", "INFO") as cm:
            health.check_disk("/data")
        self.assertEqual(cm.records[0].levelname, "ERROR")

        with usage(32 * GIB, 20 * GIB), self.assertLogs("lanpulse.health", "INFO") as cm:
            health.check_disk("/data")
        self.assertIn("room again", cm.output[0])

    def test_healthy_disk_logs_nothing(self):
        with usage(32 * GIB, 20 * GIB), self.assertNoLogs("lanpulse.health", "INFO"):
            health.check_disk("/data")


class DiskLoopWired(unittest.TestCase):
    def test_app_starts_the_disk_check(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")) as f:
            src = f.read()
        self.assertIn("create_task(nm.disk_loop())", src)
        self.assertIn("health.check_disk, self.data_dir", src)


if __name__ == "__main__":
    unittest.main()
