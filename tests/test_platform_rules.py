# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Flaws that only exist on one kind of system. CVE-2026-123158 (Metasploit openssh_musl_crypt_bypass) is listed by NVD
and the CVE record as "OpenSSH before 10.6p2", so a version match alone listed it for every OpenSSH host on a LAN of
Ubuntu, Debian, Raspberry Pi OS, Proxmox, FreeBSD and Arch machines. It needs musl libc without PAM (Alpine, OpenWrt).
Device shapes are those app.py's nmap parser produces."""
import json
import pathlib
import tempfile
import time
import types
import unittest
from datetime import datetime, timezone

import exploitfeed as xf
import vulns as v

CVE = "CVE-2026-123158"
DESC = ("sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password "
        "authentication bypass. An example of a platform using musl libc without PAM is Alpine Linux.")


def ssh(ver, extra="", ostype="", upstream="9.6p1"):
    return {"port": 22, "service": "ssh", "product": f"OpenSSH {ver}", "sw": "OpenSSH", "ver": ver, "extra": extra,
            "ostype": ostype, "cpe": [f"cpe:/a:openbsd:openssh:{upstream}"]}


DEVICES = {
    "ubuntu": {"id": "ubuntu", "ip": "192.168.0.44", "ports": [ssh("9.6p1 Ubuntu 3ubuntu13.5", "Ubuntu Linux; protocol 2.0", "Linux")]},
    "proxmox": {"id": "proxmox", "ip": "192.168.0.115", "ports": [ssh("9.2p1 Debian 2+deb12u3", "protocol 2.0", "Linux", "9.2p1")]},
    "freebsd": {"id": "freebsd", "ip": "192.168.0.119", "ports": [ssh("9.7", "FreeBSD 20240806; protocol 2.0", "FreeBSD", "9.7")]},
    # an older scan: no extra/ostype stored, but nmap's sure OS guess names FreeBSD
    "freebsd_old": {"id": "freebsd_old", "ip": "192.168.0.120", "os": "FreeBSD 13.0-RELEASE - 14.0-CURRENT", "os_accuracy": 95,
                    "ports": [{"port": 22, "product": "OpenSSH 9.7", "sw": "OpenSSH", "ver": "9.7", "cpe": ["cpe:/a:openbsd:openssh:9.7"]}]},
    "arch": {"id": "arch", "ip": "192.168.0.241", "os": "Linux 5.0 - 6.2", "os_accuracy": 97,
             "ports": [ssh("9.9", "protocol 2.0", "", "9.9")]},
    "alpine": {"id": "alpine", "ip": "192.168.0.30", "os": "Alpine Linux", "os_accuracy": 100, "os_override": "Alpine Linux",
               "ports": [ssh("9.9", "protocol 2.0", "", "9.9")]},
    "patched": {"id": "patched", "ip": "192.168.0.31", "ports": [ssh("10.6p2", "protocol 2.0", "", "10.6p2")]},
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.nm = types.SimpleNamespace(args=types.SimpleNamespace(demo=False), data_dir=pathlib.Path(self.tmp.name),
                                        devices=json.loads(json.dumps(DEVICES)), settings={"vulns": {}, "rules": {"vulns": True}},
                                        openvas=types.SimpleNamespace(items_for=lambda d: []), label=lambda d: d["ip"])
        self.nm.vulns = vs = v.VulnScanner(self.nm)
        nvd = [{"id": CVE, "score": 8.1, "desc": DESC, "pub": "2026-11-05",
                "m": [{"c": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "ee": "10.6p2"}]},
               {"id": "CVE-2026-0001", "score": 7.5, "desc": "An OpenSSH flaw on every platform.", "pub": "2026-11-01",
                "m": [{"c": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "ee": "10.6p2"}]}]
        with vs.lock:
            vs.db.execute("INSERT INTO cache VALUES (?,?,?)", ("openbsd:openssh", time.time(), json.dumps(nvd)))
        vs.evaluate(alert=False)

    def tearDown(self):
        self.tmp.cleanup()

    def cves(self, dev):
        return {f["cve"]: f for f in self.nm.vulns.results.get(dev, [])}


class VulnCheck(Base):
    def test_glibc_and_bsd_hosts_do_not_get_the_musl_flaw(self):
        for dev in ("ubuntu", "proxmox", "freebsd", "freebsd_old"):
            with self.subTest(dev=dev):
                self.assertNotIn(CVE, self.cves(dev))
                self.assertIn("CVE-2026-0001", self.cves(dev))      # flaws for every platform are untouched

    def test_musl_system_keeps_it_without_a_condition(self):
        f = self.cves("alpine")[CVE]
        self.assertNotIn("condition", f)

    def test_unknown_system_keeps_it_marked_conditional(self):
        f = self.cves("arch")[CVE]
        self.assertIn("musl", f["condition"])
        self.assertEqual(f["condition_chip"], "musl only")

    def test_fixed_version_never_matches(self):
        self.assertNotIn(CVE, self.cves("patched"))

    def test_dropped_count_is_reported(self):
        self.assertEqual(self.nm.vulns.status["platform_dropped"], 4)

    def test_an_active_check_that_confirmed_it_wins(self):
        res = {"ubuntu": [{"cve": CVE, "desc": DESC, "port": 22, "confidence": "confirmed"}]}
        self.assertEqual(v.apply_platform_rules(res, self.nm.devices), 0)
        self.assertEqual(len(res["ubuntu"]), 1)

    def test_rule_found_by_description_for_other_musl_cves(self):
        self.assertIsNotNone(v.platform_rule("CVE-2099-0001", "A flaw in BusyBox when built with musl libc"))
        self.assertIsNone(v.platform_rule("CVE-2099-0002", "A flaw in glibc's iconv"))


class Feed(Base):
    def levels(self):
        feed = xf.ExploitFeed(self.nm)
        feed.entries = [{"id": "msf:exploit/linux/ssh/openssh_musl_crypt_bypass", "src": "metasploit",
                         "title": "OpenSSH musl-libc crypt() Authentication Bypass", "cves": [CVE], "platform": "Unix",
                         "date": datetime.now(timezone.utc).strftime("%Y-%m-%d")}]
        return {m["id"]: m for m in feed.match().get(feed.entries[0]["id"], [])}

    def test_feed_lists_only_hosts_that_could_be_musl(self):
        got = self.levels()
        self.assertEqual(set(got), {"alpine", "arch"})
        self.assertEqual(got["alpine"]["level"], "affected")
        self.assertEqual(got["arch"]["level"], "runs")
        self.assertIn("musl", got["arch"]["why"])


if __name__ == "__main__":
    unittest.main()
