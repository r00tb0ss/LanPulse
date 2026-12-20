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
        self.assertEqual(v.requirement("CVE-2099-0001", "A flaw in BusyBox when built with musl libc")["libc"], "musl")
        self.assertIsNone(v.requirement("CVE-2099-0002", "A flaw in glibc's iconv"))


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


def nvd_record(cve, desc, configurations):
    return {"cve": {"id": cve, "vulnStatus": "Analyzed", "published": "2026-11-01T00:00:00",
                    "descriptions": [{"lang": "en", "value": desc}], "configurations": configurations,
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}}}


def apache(ver="2.4.58"):
    return {"port": 80, "service": "http", "product": f"Apache httpd {ver}", "sw": "Apache httpd", "ver": ver,
            "cpe": [f"cpe:/a:apache:http_server:{ver}"]}


# NVD's shape for "Apache httpd before 2.4.60, only when running on Windows" (an AND configuration)
ON_WINDOWS = [{"operator": "AND", "nodes": [
    {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                                      "versionEndExcluding": "2.4.60"}]},
    {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]
ANYWHERE = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
    {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.4.60"}]}]}]


class General(unittest.TestCase):
    """The same checks for every CVE and exploit, not only the musl one."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        devs = {
            "web_ubuntu": {"id": "web_ubuntu", "ip": "10.0.0.1", "ports": [dict(apache("2.4.58"), ver="2.4.58", extra="(Ubuntu)")]},
            "web_win": {"id": "web_win", "ip": "10.0.0.2", "os": "Microsoft Windows Server 2019", "os_accuracy": 96,
                        "ports": [apache("2.4.58")]},
            "web_unknown": {"id": "web_unknown", "ip": "10.0.0.3", "ports": [apache("2.4.58")]},
        }
        self.nm = types.SimpleNamespace(args=types.SimpleNamespace(demo=False), data_dir=pathlib.Path(self.tmp.name),
                                        devices=devs, settings={"vulns": {}, "rules": {"vulns": True}},
                                        openvas=types.SimpleNamespace(items_for=lambda d: []), label=lambda d: d["ip"])
        self.nm.vulns = vs = v.VulnScanner(self.nm)
        items = [nvd_record("CVE-2026-2001", "Apache HTTP Server has an SSRF flaw.", ON_WINDOWS),
                 nvd_record("CVE-2026-2002", "Apache HTTP Server on Windows can leak NTLM hashes.", ANYWHERE),
                 nvd_record("CVE-2026-2003", "mod_proxy crashes when the ProxyPass option is enabled with a crafted URL.", ANYWHERE),
                 nvd_record("CVE-2026-2004", "Apache HTTP Server crashes on a crafted header.", ANYWHERE)]
        compact = v.compact_nvd("apache", "http_server", items)
        self.assertEqual(compact[0]["on"], ["windows"])
        self.assertNotIn("on", compact[3])
        with vs.lock:
            vs.db.execute("INSERT INTO cache VALUES (?,?,?)", ("apache:http_server", time.time(), json.dumps(compact)))
        vs.evaluate(alert=False)

    def tearDown(self):
        self.tmp.cleanup()

    def cves(self, dev):
        return {f["cve"]: f for f in self.nm.vulns.results.get(dev, [])}

    def test_nvd_running_on_windows_is_dropped_for_a_linux_host(self):
        self.assertNotIn("CVE-2026-2001", self.cves("web_ubuntu"))
        self.assertNotIn("condition", self.cves("web_win")["CVE-2026-2001"])
        self.assertEqual(self.cves("web_unknown")["CVE-2026-2001"]["condition_chip"], "Windows only")

    def test_description_on_windows_counts_too(self):
        self.assertNotIn("CVE-2026-2002", self.cves("web_ubuntu"))
        self.assertIn("CVE-2026-2002", self.cves("web_win"))

    def test_configuration_dependent_flaw_is_kept_but_marked(self):
        for dev in ("web_ubuntu", "web_win", "web_unknown"):
            self.assertEqual(self.cves(dev)["CVE-2026-2003"]["condition_chip"], "config-dependent")

    def test_plain_version_flaw_is_untouched(self):
        for dev in ("web_ubuntu", "web_win", "web_unknown"):
            self.assertNotIn("condition", self.cves(dev)["CVE-2026-2004"])

    def feed(self, entry):
        feed = xf.ExploitFeed(self.nm)
        feed.entries = [dict({"date": datetime.now(timezone.utc).strftime("%Y-%m-%d")}, **entry)]
        return {m["id"]: m["level"] for m in feed.match().get(entry["id"], [])}

    def test_feed_config_dependent_is_never_affects(self):
        self.assertEqual(self.feed({"id": "msf:x", "src": "metasploit", "title": "x", "cves": ["CVE-2026-2003"], "platform": "Linux"}),
                         {"web_ubuntu": "runs", "web_unknown": "runs"})
        # the vulnerability check matched the version everywhere, but the flaw depends on configuration: "runs it",
        # never "affects"; the Windows box drops out because the module attacks Linux

    def test_feed_windows_module_skips_linux_hosts(self):
        got = self.feed({"id": "msf:y", "src": "metasploit", "title": "Apache path traversal", "cves": [],
                         "cpes": ["apache:http_server"], "platform": "Windows"})
        self.assertEqual(got, {"web_win": "runs", "web_unknown": "runs"})

    def test_language_platforms_say_nothing_about_the_os(self):
        self.assertIsNone(v.msf_requirement("PHP"))
        self.assertIsNone(v.msf_requirement("Java,Linux,Windows"))
        self.assertEqual(v.msf_requirement("Linux,Unix")["os"], {"linux", "bsd", "macos", "solaris", "unix"})

    def test_device_system_reads_banner_then_os(self):
        self.assertEqual(v.device_system({"ports": [{"port": 22, "ver": "9.2p1 Debian 2+deb12u3"}]}, 22), ("linux", "glibc"))
        self.assertEqual(v.device_system({"ports": [{"port": 22, "ver": "9.7", "ostype": "FreeBSD"}]}, 22), ("bsd", ""))
        self.assertEqual(v.device_system({"os": "Linux 5.0 - 6.2", "os_accuracy": 60, "ports": []}), ("", ""))
        self.assertEqual(v.device_system({"os_override": "Alpine Linux", "os": "Alpine Linux", "ports": []}), ("linux", "musl"))


if __name__ == "__main__":
    unittest.main()
