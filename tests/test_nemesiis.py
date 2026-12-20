# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""NemesIIS (CVE-2026-142748) check: which LAN devices get flagged, from real HTTP responses to the Vulns tab."""
import asyncio
import http.server
import pathlib
import tempfile
import threading
import types
import unittest

import nemesiis as n
import vulns as v


def server(headers: dict, status: int = 200):
    """A local HTTP server that answers every GET with the given headers. Returns (httpd, port, requests seen)."""
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path, dict(self.headers)))
            self.send_response(status)
            for k, val in headers.items():
                if k == "Server":
                    continue                     # sent by version_string()
                for one in (val if isinstance(val, list) else [val]):
                    self.send_header(k, one)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def version_string(self):
            return headers.get("Server", "test")

        def log_message(self, *a):
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1], seen


IIS_ASPNET = {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319", "X-Powered-By": "ASP.NET",
              "Set-Cookie": "ASP.NET_SessionId=abc123; path=/; HttpOnly"}


def dev(ip="192.168.0.50", ports=None, os_="Microsoft Windows Server 2019"):
    return {"id": ip, "ip": ip, "os": os_, "ports": ports if ports is not None else
            [{"port": 80, "proto": "tcp", "service": "http", "product": "Microsoft IIS httpd 10.0", "sw": "Microsoft IIS httpd"}]}


class Headers(unittest.TestCase):
    def test_reads_iis_and_aspnet_headers_with_one_plain_get(self):
        httpd, port, seen = server(IIS_ASPNET)
        try:
            h = n.fetch_headers("127.0.0.1", port, False)
        finally:
            httpd.shutdown()
        self.assertEqual(h["server"], "Microsoft-IIS/10.0")
        self.assertEqual(h["aspnet"], "4.0.30319")
        self.assertIn("ASP.NET_SessionId", h["cookies"])
        self.assertEqual([(m, p) for m, p, _ in seen], [("GET", "/")])      # one ordinary request, nothing else

    def test_closed_port_gives_none(self):
        httpd, port, _ = server({})
        httpd.shutdown()
        httpd.server_close()
        self.assertIsNone(n.fetch_headers("127.0.0.1", port, False, timeout=1))

    def test_control_characters_in_headers_are_dropped(self):
        self.assertEqual(n._clean("Microsoft-IIS/10.0\u202e\x07"), "Microsoft-IIS/10.0")


class Assess(unittest.TestCase):
    def h(self, **k):
        return {"server": "", "powered": "", "aspnet": "", "aspnetmvc": "", "location": "", "cookies": "", **k}

    def test_iis_with_aspnet_is_flagged(self):
        f = n.assess(dev(), 80, self.h(server="Microsoft-IIS/10.0", aspnet="4.0.30319", powered="ASP.NET"))
        self.assertEqual(f["cve"], "CVE-2026-142748")
        self.assertEqual(f["confidence"], "version")
        self.assertEqual(f["framework"], ".NET Framework 4.x")
        self.assertIn("4.8.9366.0", f["desc"])
        self.assertFalse(f["no_fix"])

    def test_clr2_means_framework_3_5(self):
        f = n.assess(dev(), 80, self.h(server="Microsoft-IIS/8.5", aspnet="2.0.50727"))
        self.assertEqual(f["framework"], ".NET Framework 3.5 (CLR 2.0)")

    def test_iis_without_aspnet_headers_is_lower_confidence(self):
        f = n.assess(dev(), 80, self.h(server="Microsoft-IIS/10.0"))
        self.assertEqual(f["confidence"], "suspected")
        self.assertTrue(f["conf_tip"])

    def test_aspx_redirect_counts_as_aspnet(self):
        f = n.assess(dev(), 80, self.h(server="Microsoft-IIS/10.0", location="/login.aspx?ReturnUrl=%2f"))
        self.assertEqual(f["confidence"], "version")

    def test_not_iis_is_not_flagged(self):
        self.assertIsNone(n.assess(dev(), 80, self.h(server="nginx/1.24.0", powered="ASP.NET")))
        self.assertIsNone(n.assess(dev(ports=[{"port": 80, "service": "http", "product": "Apache httpd 2.4"}]), 80, None))

    def test_server_2012_is_told_there_is_no_fix(self):
        f = n.assess(dev(os_="Microsoft Windows Server 2012 R2"), 80, self.h(server="Microsoft-IIS/8.5", aspnet="4.0.30319"))
        self.assertTrue(f["no_fix"])
        self.assertIn("no fix", f["desc"])

    def test_only_windows_or_iis_devices_are_probed(self):
        linux = {"ip": "1", "os": "Linux 5.x", "ports": [{"port": 80, "service": "http", "product": "nginx"}]}
        self.assertEqual(n.web_ports(linux), [])
        win = dev(ports=[{"port": 135, "service": "msrpc"}, {"port": 443, "service": "https", "product": ""},
                         {"port": 5985, "service": "http", "product": "Microsoft HTTPAPI httpd 2.0"}])
        self.assertEqual(n.web_ports(win), [(443, True)])                   # WinRM/http.sys and RPC are skipped


class EndToEnd(unittest.TestCase):
    """A real local 'IIS' answers; the Vulns results list NemesIIS for that device with patch level unknown."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.httpd, self.port, _ = server(IIS_ASPNET)
        self.devs = {"w": dev("127.0.0.1", [{"port": self.port, "proto": "tcp", "service": "http",
                                             "product": "Microsoft IIS httpd 10.0", "sw": "Microsoft IIS httpd"}]),
                     "l": {"id": "l", "ip": "192.0.2.9", "os": "Linux", "ports": [{"port": 80, "service": "http", "product": "nginx"}]}}
        self.devs["w"]["id"] = "w"
        nm = types.SimpleNamespace(args=types.SimpleNamespace(demo=False), data_dir=pathlib.Path(self.tmp.name), devices=self.devs,
                                   settings={"vulns": {}}, openvas=types.SimpleNamespace(items_for=lambda d: []), label=lambda d: d["ip"])
        asyncio.set_event_loop(asyncio.new_event_loop())
        self.vs = v.VulnScanner(nm)
        self.vs.kev = {"CVE-2026-142748": {"name": "Microsoft .NET Framework code injection", "ransomware": False}}

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def test_flagged_in_vulns_results(self):
        self.assertEqual(self.vs.nemesiis.refresh(list(self.devs.values())), 1)     # only the Windows/IIS port is read
        self.vs.evaluate(alert=False)
        f = next(f for f in self.vs.results["w"] if f["cve"] == "CVE-2026-142748")
        self.assertTrue(f["kev"])
        self.assertTrue(f["patch_unknown"])
        self.assertNotEqual(f["confidence"], "confirmed")                         # headers can't prove it's unpatched
        self.assertEqual(f["sources"], ["LanPulse NemesIIS check"])
        self.assertNotIn("l", self.vs.results)
        g = next(g for g in self.vs.summary()["fix"] if g["id"] == "w")
        self.assertTrue(g["patch_unknown"])

    def test_cached_so_the_next_check_does_not_reconnect(self):
        self.vs.nemesiis.refresh(list(self.devs.values()))
        self.assertEqual(self.vs.nemesiis.refresh(list(self.devs.values())), 0)


if __name__ == "__main__":
    unittest.main()
