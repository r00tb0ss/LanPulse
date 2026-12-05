# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Settings > Update: status bookkeeping, .sha256 uploads, published-checksum checks and automatic updates."""
import asyncio
import hashlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as lanpulse_app  # noqa: E402
import releases  # noqa: E402
import updater  # noqa: E402


def make_zip(version="9.9.9") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("lanpulse/app.py", f'VERSION = "{version}"\n')
        z.writestr("lanpulse/install.sh", "#!/bin/sh\n")
    return buf.getvalue()


class Outcome(unittest.TestCase):
    def test_root_updater_messages_are_named(self):
        # The exact wording install.sh writes into status.json
        self.assertEqual(updater.outcome("failed", "The update failed. The previous version was restored and verified; see the log below."), "rolled_back")
        self.assertEqual(updater.outcome("failed", "The update failed and automatic rollback could not be verified. LanPulse may be unavailable; inspect the log and service status."), "rollback_failed")
        self.assertEqual(updater.outcome("failed", "The update failed SHA-256 verification and wasn't installed."), "not_installed")
        self.assertEqual(updater.outcome("done", "Update installed."), "done")
        self.assertEqual(updater.outcome("installing", "x"), "")

    def test_install_sh_still_writes_the_messages_outcome_reads(self):
        src = (ROOT / "install.sh").read_text()
        self.assertIn("The previous version was restored and verified", src)
        self.assertIn("automatic rollback could not be verified", src)

    def test_parse_sha256(self):
        h = "ab" * 32
        self.assertEqual(updater.parse_sha256(f"{h.upper()}  lanpulse.zip\n"), h)
        self.assertEqual(updater.parse_sha256(h), h)
        for bad in ("", "nothex", "a" * 63, "a" * 65 + "  x"):
            with self.assertRaises(ValueError):
                updater.parse_sha256(bad)


class AutoDecision(unittest.TestCase):
    def decide(self, mode="install", newer=True, latest="2.0", **kw):
        args = dict(blocked="", busy=False, staged_version="", attempt={}, notified="", hour=3)
        args.update(kw)
        return updater.auto_decision(mode, newer, latest, **args)

    def test_off_and_up_to_date_do_nothing(self):
        self.assertEqual(self.decide(mode="off"), ("", ""))
        self.assertEqual(self.decide(newer=False), ("", ""))

    def test_notify_once_per_version(self):
        self.assertEqual(self.decide(mode="notify")[0], "notify")
        self.assertEqual(self.decide(mode="notify", notified="2.0")[0], "")

    def test_install_only_overnight(self):
        self.assertEqual(self.decide(hour=3)[0], "install")
        act, why = self.decide(hour=14)
        self.assertEqual(act, "")
        self.assertIn("overnight", why)

    def test_install_paused_when_blocked_still_notifies_once(self):
        self.assertEqual(self.decide(blocked="set a login first")[0], "notify")
        act, why = self.decide(blocked="set a login first", notified="2.0")
        self.assertEqual(act, "")
        self.assertIn("paused", why)

    def test_never_replaces_a_hand_staged_file_or_retries_a_failure(self):
        self.assertEqual(self.decide(staged_version="1.5")[0], "")
        self.assertEqual(self.decide(staged_version="2.0")[0], "install")
        for result in ("rolled_back", "rollback_failed", "not_installed", "done"):
            self.assertEqual(self.decide(attempt={"to": "2.0", "result": result})[0], "", result)
        self.assertEqual(self.decide(attempt={"to": "1.9", "result": "rolled_back"})[0], "install")
        self.assertEqual(self.decide(busy=True)[0], "")


class Bookkeeping(unittest.TestCase):
    def test_failed_check_keeps_last_known_release(self):
        with tempfile.TemporaryDirectory() as d:
            updater.record_check(d, {"version": "2.0", "newer": True, "url": "u", "source": "GitHub"})
            c = updater.record_check(d, {"error": "offline"})
            self.assertEqual((c["error"], c["version"]), ("offline", "2.0"))

    def test_attempt_is_settled_once(self):
        with tempfile.TemporaryDirectory() as d:
            updater.record_attempt(d, "1.0", "2.0", "manual")
            self.assertEqual(updater.settle_attempt(d, "installing", "")["result"], "")
            a = updater.settle_attempt(d, "failed", "The update failed. The previous version was restored and verified")
            self.assertEqual(a["result"], "rolled_back")
            self.assertEqual(updater.settle_attempt(d, "done", "")["result"], "rolled_back")

    def test_auto_mode_defaults_off_and_rejects_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(updater.load_auto(d)["mode"], "off")
            pathlib.Path(d, "auto.json").write_text('{"mode": "yolo"}')
            self.assertEqual(updater.load_auto(d)["mode"], "off")
            with self.assertRaises(ValueError):
                updater.save_auto(d, mode="always")


class PublishedChecksum(unittest.TestCase):
    def test_found_missing_and_unreachable(self):
        h = "c" * 64

        def found(url, timeout):
            if url.endswith(".sha256"):
                return io.BytesIO(f"{h}  lanpulse.zip\n".encode())
            return io.BytesIO(json.dumps({"tag_name": "v1.2.3", "assets": [
                {"name": "lanpulse.zip", "browser_download_url": "https://github.com/x/lanpulse.zip"},
                {"name": "lanpulse.zip.sha256", "browser_download_url": "https://github.com/x/lanpulse.zip.sha256"}]}).encode())
        with patch.object(releases, "_open", side_effect=found):
            self.assertEqual(releases.published_sha256("1.2.3"), {"sha256": h, "source": "GitHub"})

        def missing(url, timeout):
            raise urllib.error.HTTPError(url, 404, "nf", {}, None)
        with patch.object(releases, "_open", side_effect=missing):
            self.assertEqual(releases.published_sha256("1.2.3"), {"missing": True})

        def offline(url, timeout):
            raise OSError("down")
        with patch.object(releases, "_open", side_effect=offline):
            self.assertIn("error", releases.published_sha256("1.2.3"))
        self.assertEqual(releases.published_sha256("../../x"), {"missing": True})

    def test_notes_url(self):
        self.assertEqual(releases.notes_url("1.39.60"), "https://github.com/r00tb0ss/LanPulse/releases/tag/v1.39.60")


class FakeAuth:
    enabled = True

    @staticmethod
    def verify(cookie):
        return "admin" if cookie == "s" else None


class UpdateAPI(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        unit = pathlib.Path(self.temp.name, "lanpulse-update.path")
        unit.write_text("")
        self.unit = patch.object(lanpulse_app, "UPDATER_UNIT", str(unit))
        self.unit.start()
        nm = SimpleNamespace(args=SimpleNamespace(demo=False, cert=None, allow_host=[]), data_dir=self.temp.name,
                             settings={"system": {"allow_hosts": []}, "channels": {}}, auth=FakeAuth())
        self.app = lanpulse_app.build_app(nm)
        self.upd = pathlib.Path(self.temp.name, "update")

    def tearDown(self):
        self.unit.stop()
        self.temp.cleanup()

    async def call(self, method, path, body=b"", headers=()):
        hdrs = [(b"host", b"127.0.0.1"), (b"cookie", b"nm_session=s"), (b"content-length", str(len(body)).encode())]
        hdrs += list(headers)
        path, _, qs = path.partition("?")
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": qs.encode(), "headers": hdrs,
                 "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80)}
        msgs, sent = [], False

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(m):
            msgs.append(m)
        await self.app(scope, receive, send)
        status = next(m for m in msgs if m["type"] == "http.response.start")["status"]
        return status, json.loads(b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body") or b"null")

    async def upload(self, data, sha=None, published=None):
        pub = published if published is not None else {"missing": True}
        headers = [(b"x-lanpulse-sha256", sha.encode())] if sha else []
        with patch.object(releases, "published_sha256", return_value=pub):
            return await self.call("POST", "/api/update/upload", data, headers)

    async def test_upload_with_matching_sha256_file_is_staged_and_labelled(self):
        data = make_zip()
        st, r = await self.upload(data, hashlib.sha256(data).hexdigest())
        self.assertEqual(st, 200, r)
        self.assertEqual(r["verified"], "sha256_file")
        st, u = await self.call("GET", "/api/update")
        self.assertEqual(u["staged"]["version"], "9.9.9")
        self.assertEqual(u["staged"]["verified"], "sha256_file")
        # The root updater's own checksum file is still written for it to verify again
        self.assertIn(hashlib.sha256(data).hexdigest(), (self.upd / "incoming.zip.sha256").read_text())

    async def test_upload_not_matching_its_sha256_file_is_refused(self):
        st, r = await self.upload(make_zip(), "0" * 64)
        self.assertEqual(st, 400)
        self.assertIn(".sha256", r["error"])
        self.assertFalse((self.upd / "incoming.zip").exists())

    async def test_upload_not_matching_the_published_release_is_refused_even_with_its_own_sha256(self):
        data = make_zip()
        st, r = await self.upload(data, hashlib.sha256(data).hexdigest(), {"sha256": "d" * 64, "source": "GitHub"})
        self.assertEqual(st, 400)
        self.assertIn("published on GitHub", r["error"])
        self.assertFalse((self.upd / "incoming.zip").exists())

    async def test_upload_matching_published_release(self):
        data = make_zip()
        st, r = await self.upload(data, None, {"sha256": hashlib.sha256(data).hexdigest(), "source": "GitLab"})
        self.assertEqual((st, r["verified"], r["verified_by"]), (200, "published", "GitLab"))

    async def test_unverified_upload_is_allowed_but_says_so(self):
        st, r = await self.upload(make_zip(), None, {"error": "offline"})
        self.assertEqual((st, r["verified"]), (200, ""))
        self.assertIn("couldn't be reached", r["verify_note"])

    async def test_bad_sha256_header_is_refused(self):
        st, _ = await self.upload(make_zip(), "zz")
        self.assertEqual(st, 400)

    async def test_apply_records_from_to_and_failure_shows_as_rolled_back(self):
        data = make_zip()
        await self.upload(data, hashlib.sha256(data).hexdigest())
        st, u = await self.call("POST", "/api/update/apply")
        self.assertEqual((st, u["state"]), (200, "queued"))
        self.assertEqual((u["attempt"]["from"], u["attempt"]["to"]), (lanpulse_app.VERSION, "9.9.9"))
        (self.upd / "request").unlink()
        (self.upd / "status.json").write_text(json.dumps({"state": "failed", "t": 1, "message":
            "The update failed. The previous version was restored and verified; see the log below."}))
        st, u = await self.call("GET", "/api/update")
        self.assertEqual((u["outcome"], u["attempt"]["result"]), ("rolled_back", "rolled_back"))

    async def test_auto_setting(self):
        st, u = await self.call("GET", "/api/update")
        self.assertEqual(u["auto"]["mode"], "off")
        st, u = await self.call("POST", "/api/update/auto", json.dumps({"mode": "install"}).encode(),
                                [(b"content-type", b"application/json")])
        self.assertEqual((st, u["auto"]["mode"]), (200, "install"))
        st, _ = await self.call("POST", "/api/update/auto", json.dumps({"mode": "always"}).encode(),
                                [(b"content-type", b"application/json")])
        self.assertEqual(st, 400)

    async def test_install_mode_needs_a_login(self):
        FakeAuth.enabled = False
        try:
            st, _ = await self.call("POST", "/api/update/auto", json.dumps({"mode": "install"}).encode(),
                                    [(b"content-type", b"application/json")])
            self.assertEqual(st, 403)
        finally:
            FakeAuth.enabled = True

    async def test_check_is_remembered_for_the_banner(self):
        rel = {"version": "9.9.9", "newer": True, "url": "", "source": "GitHub", "sha256": "a" * 64, "asset_url": "x"}
        with patch.object(releases, "latest", return_value=rel):
            st, r = await self.call("GET", "/api/update/check?force=true")
        self.assertEqual(r["notes_url"], releases.notes_url("9.9.9"))
        st, u = await self.call("GET", "/api/update")
        self.assertTrue(u["check"]["newer"])
        self.assertTrue(u["check"]["t"])

    def run_tick(self, rel, hour):
        data = make_zip(rel["version"])
        rel = {**rel, "sha256": hashlib.sha256(data).hexdigest(), "asset_url": "https://github.com/x/lanpulse.zip"}

        def download(url, dest, max_bytes, sha):
            pathlib.Path(dest).write_bytes(data)
            return len(data)
        local = lanpulse_app.time.localtime()
        with patch.object(releases, "latest", return_value=rel), patch.object(releases, "download", side_effect=download), \
                patch.object(lanpulse_app.time, "localtime", return_value=SimpleNamespace(tm_hour=hour)):
            self.app.state.auto_update_tick()
        return local

    async def test_automatic_install_stages_a_verified_release_and_asks_the_root_updater(self):
        updater.save_auto(self.upd, mode="install")
        self.run_tick({"version": "9.9.9", "newer": True, "source": "GitHub"}, hour=14)
        self.assertFalse((self.upd / "request").exists())          # outside the overnight window
        self.assertIn("overnight", updater.load_auto(self.upd)["note"])
        self.run_tick({"version": "9.9.9", "newer": True, "source": "GitHub"}, hour=3)
        self.assertTrue((self.upd / "request").exists())
        a = updater.load_attempt(self.upd)
        self.assertEqual((a["to"], a["how"]), ("9.9.9", "automatic"))
        st, u = await self.call("GET", "/api/update")
        self.assertEqual(u["staged"], None)                         # queued: the root updater has it now
        self.assertEqual(updater.read_json(self.upd / "incoming.json")["verified"], "published")

    async def test_automatic_install_leaves_a_hand_staged_file_alone(self):
        data = make_zip("5.0.0")
        await self.upload(data, hashlib.sha256(data).hexdigest())
        updater.save_auto(self.upd, mode="install")
        self.run_tick({"version": "9.9.9", "newer": True, "source": "GitHub"}, hour=3)
        self.assertFalse((self.upd / "request").exists())
        st, u = await self.call("GET", "/api/update")
        self.assertEqual(u["staged"]["version"], "5.0.0")

    async def test_off_does_nothing(self):
        with patch.object(releases, "latest", side_effect=AssertionError("must not check")):
            self.app.state.auto_update_tick()

    async def test_automatic_install_does_not_install_an_unverified_hand_staged_copy_of_the_release(self):
        await self.upload(make_zip("9.9.9"), None, {"error": "offline"})
        updater.save_auto(self.upd, mode="install")
        self.run_tick({"version": "9.9.9", "newer": True, "source": "GitHub"}, hour=3)
        self.assertFalse((self.upd / "request").exists())
        self.assertIn("left it alone", updater.load_auto(self.upd)["note"])


if __name__ == "__main__":
    unittest.main()
