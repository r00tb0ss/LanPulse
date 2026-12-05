# SPDX-License-Identifier: GPL-2.0-or-later
"""Per-device mute: a muted device sends no alert messages and stays out of Needs attention and Incidents."""
import pathlib
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as lanpulse_app  # noqa: E402


def engine():
    nm = SimpleNamespace(settings={"rules": {"local_threats": True, "incidents": True},
                                   "channels": {"irc": {"enabled": True}}, "notify": {"repeat_minutes": 10}},
                         alert_sent={})
    nm.repeat_gap = lambda floor: lanpulse_app.LanPulse.repeat_gap(nm, floor)
    nm._trim_alerts = lambda now: None
    return nm


def dev(**kw):
    return {"id": "aa:bb", "ip": "192.168.0.50", "mac": "aa:bb", "vendor": "Proxmox", "type": "server", **kw}


class Notify(unittest.TestCase):
    def sent(self, d, rule="local_threats"):
        nm = engine()
        with patch.object(lanpulse_app.ALERT_POOL, "submit") as sub:
            lanpulse_app.LanPulse.notify(nm, rule, d, "honeypot contacted an attacker", "msg", 4)
        return sub.call_count, nm.alert_sent

    def test_unmuted_device_alerts(self):
        self.assertEqual(self.sent(dev())[0], 1)

    def test_muted_device_sends_nothing_and_leaves_no_repeat_marker(self):
        n, marks = self.sent(dev(muted=True))
        self.assertEqual(n, 0)
        self.assertEqual(marks, {})            # unmuting later alerts straight away

    def test_incident_alerts_are_muted_too(self):
        self.assertEqual(self.sent(dev(muted=True), "incidents")[0], 0)


class Ui(unittest.TestCase):
    """The UI pieces that hide a muted device (no browser needed)."""
    def read(self, name):
        return (ROOT / "static" / name).read_text()

    def test_mute_button_sits_with_the_device_actions(self):
        js = self.read("app.js")
        self.assertLess(js.index('id="bThorough"'), js.index('id="bMute"'))
        self.assertIn("post({muted: !d.muted})", js)

    def test_sidebar_and_incidents_skip_muted_devices(self):
        self.assertIn("filter((d) => !d.muted)", self.read("sidebar.js"))
        self.assertIn("devices.get(e.id).muted", self.read("sidebar.js"))
        self.assertIn("!devices.get(i.dev)?.muted", self.read("smart.js"))

    def test_api_accepts_the_flag(self):
        src = (ROOT / "app.py").read_text()
        self.assertIn('"thorough", "honeypot", "muted")', src)


if __name__ == "__main__":
    unittest.main()
