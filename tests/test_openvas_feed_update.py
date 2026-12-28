# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Settings > Scanner > Update feed now: feed dates, scan holding, the API's refusals and the root helper itself."""
import asyncio
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as lanpulse_app  # noqa: E402
import openvas  # noqa: E402
import openvas_remote  # noqa: E402

FEEDS = """<get_feeds_response status="200" status_text="OK">
<feed><type>NVT</type><name>Greenbone Community Feed</name><version>202612280605</version>
<currently_syncing><timestamp>Mon Dec 28 06:05:00 2026</timestamp></currently_syncing></feed>
<feed><type>SCAP</type><version>202612270500</version></feed>
<feed><type>CERT</type><version/></feed></get_feeds_response>"""


def scanner(folder, scans=None, remote=False):
    nm = SimpleNamespace(data_dir=folder, settings={"openvas": {"enabled": True, "remote": {"enabled": remote}}},
                         devices={"a": {"ip": "192.168.0.10"}}, label=lambda d: d["ip"],
                         local=SimpleNamespace(conflict_for=Mock(return_value=[])))
    ov = openvas.OpenVAS(nm)
    ov.dir.mkdir(parents=True, exist_ok=True)
    ov.scans = scans or {}
    return ov


class FeedVersions(unittest.TestCase):
    def test_dates_and_loading_state(self):
        self.assertEqual(openvas.parse_feeds(ET.fromstring(FEEDS)), [
            {"type": "NVT", "version": "202612280605", "date": "2026-12-28", "syncing": True},
            {"type": "SCAP", "version": "202612270500", "date": "2026-12-27", "syncing": False},
            {"type": "CERT", "version": "", "date": "", "syncing": False}])

    def test_an_impossible_date_is_not_shown(self):
        root = ET.fromstring("<r><feed><type>NVT</type><version>99999999</version></feed></r>")
        self.assertEqual(openvas.parse_feeds(root)[0]["date"], "")

    def test_a_feed_error_does_not_make_the_scanner_unready(self):
        with tempfile.TemporaryDirectory() as tmp:
            ov = scanner(tmp, remote=True)
            g = Mock(find_id=Mock(return_value="id"), cmd=Mock(side_effect=openvas.GmpError("no")))
            ctx = Mock(__enter__=Mock(return_value=g), __exit__=Mock(return_value=False))
            with patch.object(ov, "_open", return_value=ctx):
                self.assertEqual(ov.check(), (True, "Ready."))
            self.assertEqual(ov.feeds, [])


class HoldingScans(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ov = scanner(self.tmp.name)

    def status(self, age=0, **kw):
        p = self.ov.dir / "status.json"
        p.write_text(json.dumps(kw))
        os.utime(p, (time.time() - age,) * 2)

    def test_only_a_live_feed_update_holds_scans(self):
        self.assertFalse(self.ov.feed_updating())
        self.status(state="installing", action="update")
        self.assertTrue(self.ov.feed_updating())
        self.assertIn("updating its vulnerability feed", self.ov.start_scan("192.168.0.10"))
        for kw in ({"state": "done", "action": "update"}, {"state": "installing", "action": "install"},
                   {"state": "installing", "action": "update", "age": 3600}):
            self.status(**kw)
            self.assertFalse(self.ov.feed_updating(), kw)

    def test_queued_scan_waits_and_is_not_failed(self):
        self.ov.scans = {"192.168.0.10": {"status": "Queued", "task": ""}}

        async def one_pass():
            with patch.object(self.ov, "start_next_queued") as start, patch.object(self.ov, "installed", return_value=True):
                t = asyncio.create_task(self.ov.run())
                await asyncio.sleep(0.2)
                t.cancel()
                return start.called
        self.status(state="installing", action="update")
        self.assertFalse(asyncio.run(one_pass()))
        self.assertEqual(self.ov.scans["192.168.0.10"]["status"], "Queued")
        self.ov.wake = asyncio.Event()
        self.status(state="done", action="update")
        self.assertTrue(asyncio.run(one_pass()))

    def test_an_update_that_died_says_so(self):
        self.status(state="installing", action="update", age=3600)
        self.assertIn("feed update stopped", self.ov.helper_state()["message"])


class Api(unittest.TestCase):
    def call(self, login=True, scans=None, remote=False, status=None, action="update"):
        with tempfile.TemporaryDirectory() as tmp:
            ov = scanner(tmp, scans, remote)
            if status:
                (ov.dir / "status.json").write_text(json.dumps(status))
            nm = SimpleNamespace(args=SimpleNamespace(demo=False, cert="", port=8765), data_dir=tmp, openvas=ov,
                                 auth=SimpleNamespace(enabled=login))
            app = lanpulse_app.build_app(nm)
            route = next(r for r in app.routes if getattr(r, "path", "") == "/api/openvas/install")

            async def body():
                return {"action": action}
            with patch.object(pathlib.Path, "exists", return_value=True):
                res = asyncio.run(route.endpoint(SimpleNamespace(json=body)))
            req = ov.dir / "request"
            sent = json.loads(req.read_text())["action"] if os.path.exists(req) else None
            return (200 if isinstance(res, dict) else res.status_code), sent

    def test_update_is_handed_to_the_helper(self):
        self.assertEqual(self.call(), (200, "update"))
        self.assertEqual(self.call(scans={"192.168.0.10": {"status": "Queued", "task": ""}}), (200, "update"))

    def test_refusals_write_no_request(self):
        self.assertEqual(self.call(login=False), (403, None))
        self.assertEqual(self.call(remote=True), (400, None))
        self.assertEqual(self.call(scans={"192.168.0.10": {"status": "Running", "task": "t"}}), (409, None))
        self.assertEqual(self.call(status={"state": "installing", "action": "install"}), (409, None))
        self.assertEqual(self.call(action="nope"), (400, None))


DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$T/calls"
case "$*" in
  *"--services") printf '%s\n' gvmd ospd-openvas notus-data vulnerability-tests scap-data dfn-cert-data cert-bund-data report-formats data-objects ;;
  "compose version") ;;
  *" pull "*) [[ -f "$T/pull_fails" ]] && exit 1; touch "$T/pulled" ;;
  ps*service=vulnerability-tests*) echo c1 ;;
  ps*) echo c1; echo c2 ;;
  *FEED_RELEASE*|*Config.Env*) echo "FEED_RELEASE=24.10" ;;
  inspect*) if [[ -f "$T/pulled" && ! -f "$T/same" ]]; then echo "vulnerability-tests sha256:new"; else echo "vulnerability-tests sha256:old"; fi; echo "gvmd sha256:gvmd" ;;
esac
exit 0
"""
CURL = r"""#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && echo "      FEED_RELEASE: \"$(cat "$T/release")\"" > "$2"; shift; done
"""
FEED = {"notus-data", "vulnerability-tests", "scap-data", "dfn-cert-data", "cert-bund-data", "report-formats", "data-objects"}


class Helper(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.t = pathlib.Path(self._tmp.name)
        (self.t / "bin").mkdir()
        for name, text in (("docker", DOCKER), ("curl", CURL), ("sleep", "#!/bin/sh\n"),
                           ("df", "#!/bin/sh\nprintf 'Avail\\n50G\\n'\n")):
            (self.t / "bin" / name).write_text(text)
            (self.t / "bin" / name).chmod(0o755)
        (self.t / "release").write_text("24.10")
        self.d = self.t / "data/openvas"
        self.d.mkdir(parents=True)
        (self.d / "compose.yaml").write_text("planted")
        (self.t / "h.sh").write_text((ROOT / "openvas-helper.sh").read_text().replace("@DEST@", str(self.t)))

    def run_helper(self):
        (self.d / "request").write_text(json.dumps({"action": "update", "t": 1}))
        subprocess.run(["bash", str(self.t / "h.sh")], timeout=30,
                       env={"PATH": f"{self.t}/bin:/usr/bin:/bin", "T": str(self.t)})
        st = json.loads((self.d / "status.json").read_text())
        self.assertEqual(st["action"], "update")
        return st, (self.t / "calls").read_text()

    def test_only_feed_containers_are_replaced(self):
        st, calls = self.run_helper()
        self.assertEqual(st["state"], "done")
        self.assertIn("New feed downloaded", st["message"])
        for verb in (" pull ", " up -d "):
            line = next(c for c in calls.splitlines() if verb in c)
            self.assertEqual(set(line.split(verb)[1].split()), FEED)
        self.assertIn("rmi sha256:old", calls)
        self.assertNotIn("rmi sha256:gvmd", calls)
        self.assertNotIn(str(self.d / "compose.yaml"), calls)       # never the dashboard-writable copy

    def test_no_newer_feed(self):
        (self.t / "same").touch()
        st, calls = self.run_helper()
        self.assertIn("no newer feed", st["message"])
        self.assertNotIn("rmi", calls)

    def test_failures_keep_the_old_feed(self):
        (self.t / "pull_fails").touch()
        st, calls = self.run_helper()
        self.assertEqual(st["state"], "failed")
        self.assertIn("keeps using the feed it already has", st["message"])
        self.assertNotIn(" up -d", calls)

    def test_a_feed_for_a_newer_scanner_is_refused(self):
        (self.t / "release").write_text("25.04")
        st, calls = self.run_helper()
        self.assertEqual(st["state"], "failed")
        self.assertIn("25.04", st["message"])
        self.assertNotIn(" pull", calls)


class RemoteUpdate(unittest.TestCase):
    def test_update_runs_the_shipped_script_in_the_background(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = openvas_remote.SshTunnel(tmp)
            with patch.object(t, "_ssh_base", return_value=["ssh", "u@h"]), \
                    patch("openvas_remote.subprocess.run", return_value=Mock(stdout="")) as run:
                t.provision("h", "u", 22, 9390, ROOT / "tools/lanpulse-openvas-remote.sh", "update")
            self.assertIn("lanpulse-openvas-remote.sh update 9390", run.call_args[0][0][-1])


if __name__ == "__main__":
    unittest.main()
