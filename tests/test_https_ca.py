# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""LanPulse's own HTTPS certificate authority: real TLS handshakes against the certificates it makes, name constraints,
upgrades from the old self-signed certificate, and the download route that must only ever hand out the public CA."""
import hashlib
import os
import pathlib
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import httpscert  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None


def handshake(cert, key, cafile, server_hostname, connect_ip="127.0.0.1"):
    """Serve cert/key on a local port and connect with only `cafile` trusted. Returns None or the verify error."""
    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(cert, key)
    lsock = socket.socket()
    lsock.bind((connect_ip, 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]

    def serve():
        try:
            conn, _ = lsock.accept()
            with srv_ctx.wrap_socket(conn, server_side=True) as s:
                s.recv(1)
        except (OSError, ssl.SSLError):
            pass
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    cli = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((connect_ip, port), timeout=5) as raw:
            with cli.wrap_socket(raw, server_hostname=server_hostname) as s:
                s.sendall(b"x")
        return None
    except ssl.SSLCertVerificationError as e:
        return e.verify_message or str(e)
    finally:
        lsock.close()
        t.join(2)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def issue_from_other_ca(work: pathlib.Path, cert: pathlib.Path, key: pathlib.Path):
    """A certificate from the user's own CA (not LanPulse's): LanPulse must never replace it."""
    ca_dir = pathlib.Path(tempfile.mkdtemp(dir=work))
    # Deliberately give the issuing CA and leaf the same subject. Matching subject/issuer names do not
    # make the leaf self-signed: its signature is made with the CA's different private key.
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=lanpulse",
            "-keyout", str(ca_dir / "ca.key"), "-out", str(ca_dir / "ca.pem"))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=lanpulse",
            "-keyout", str(key), "-out", str(ca_dir / "r.csr"))
    openssl("x509", "-req", "-in", str(ca_dir / "r.csr"), "-CA", str(ca_dir / "ca.pem"), "-CAkey", str(ca_dir / "ca.key"),
            "-set_serial", "5", "-days", "30", "-out", str(cert))
    shutil.rmtree(ca_dir)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class LocalCA(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, ip="127.0.0.1", host="lanpulse-pi", extra=()):
        return httpscert.ensure(self.d, ip, host, extra)

    def test_makes_a_ca_and_a_server_certificate_browsers_accept(self):
        cert, key = self.make()
        ca = str(self.d / httpscert.CA_CERT)
        for name in ("localhost", "lanpulse-pi", "lanpulse-pi.local", "lanpulse-pi.lan", "127.0.0.1"):
            with self.subTest(name=name):
                self.assertIsNone(handshake(cert, key, ca, name))
        # keys are private, certificates are not
        for f in (httpscert.CA_KEY, httpscert.LEAF_KEY):
            self.assertEqual(stat.S_IMODE(os.stat(self.d / f).st_mode), 0o600, f)
        self.assertEqual(stat.S_IMODE(os.stat(self.d / httpscert.CA_CERT).st_mode), 0o644)

    def test_server_certificate_fits_apple_and_firefox_rules(self):
        cert, _ = self.make()
        text = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-text"], capture_output=True, text=True).stdout
        self.assertIn("CA:FALSE", text)                  # Firefox rejects a CA certificate used by a server
        self.assertIn("TLS Web Server Authentication", text)
        self.assertLessEqual(httpscert.LEAF_DAYS, 825)   # Apple's limit
        ca_text = subprocess.run(["openssl", "x509", "-in", str(self.d / httpscert.CA_CERT), "-noout", "-text"],
                                 capture_output=True, text=True).stdout
        self.assertIn("CA:TRUE, pathlen:0", ca_text)
        self.assertIn("Name Constraints: critical", ca_text)

    def test_stolen_ca_key_cannot_impersonate_a_real_web_site(self):
        self.make()
        evil_key, evil_csr, evil_cert, ext = (str(self.d / n) for n in ("e.key", "e.csr", "e.pem", "e.ext"))
        pathlib.Path(ext).write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                     "subjectAltName=DNS:www.google.com,DNS:localhost\n")
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=www.google.com",
                "-keyout", evil_key, "-out", evil_csr)
        openssl("x509", "-req", "-in", evil_csr, "-CA", str(self.d / httpscert.CA_CERT),
                "-CAkey", str(self.d / httpscert.CA_KEY), "-set_serial", "7", "-days", "30", "-extfile", ext, "-out", evil_cert)
        err = handshake(evil_cert, evil_key, str(self.d / httpscert.CA_CERT), "www.google.com")
        self.assertIsNotNone(err)
        self.assertTrue("subtree" in err.lower() or "constraint" in err.lower(), err)
        # a public address is refused too
        pathlib.Path(ext).write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:8.8.8.8\n")
        openssl("x509", "-req", "-in", evil_csr, "-CA", str(self.d / httpscert.CA_CERT),
                "-CAkey", str(self.d / httpscert.CA_KEY), "-set_serial", "8", "-days", "30", "-extfile", ext, "-out", evil_cert)
        self.assertEqual(subprocess.run(["openssl", "verify", "-CAfile", str(self.d / httpscert.CA_CERT), evil_cert],
                                        capture_output=True).returncode != 0, True)

    def test_names_outside_the_constraints_are_left_out_of_the_server_certificate(self):
        self.make(extra=["dash.lan"])
        permitted = httpscert.ca_permitted_dns(self.d / httpscert.CA_CERT)
        names = httpscert.leaf_names("192.168.1.5", "lanpulse-pi", ["added-later.example.com", "x.lan", "8.8.8.8"], permitted)
        self.assertIn("DNS:x.lan", names)
        self.assertIn("IP:192.168.1.5", names)
        self.assertNotIn("DNS:added-later.example.com", names)
        self.assertNotIn("IP:8.8.8.8", names)

    def test_address_change_renews_server_certificate_with_the_same_ca(self):
        self.make(ip="127.0.0.1")
        fp = httpscert.ca_info(self.d)["fingerprint_sha256"]
        before = (self.d / "cert.pem").read_bytes()
        self.make(ip="127.0.0.1")
        self.assertEqual((self.d / "cert.pem").read_bytes(), before, "nothing changed, so nothing is reissued")
        self.make(ip="192.168.77.9")
        self.assertNotEqual((self.d / "cert.pem").read_bytes(), before)
        self.assertIn("IP:192.168.77.9", httpscert._leaf_sans(self.d / "cert.pem"))
        self.assertEqual(httpscert.ca_info(self.d)["fingerprint_sha256"], fp, "devices keep trusting it")

    def test_old_self_signed_certificate_is_upgraded(self):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=lanpulse",
                "-keyout", str(self.d / "key.pem"), "-out", str(self.d / "cert.pem"))
        self.assertTrue(httpscert.is_ours(self.d / "cert.pem", self.d))
        cert, key = self.make()
        self.assertTrue(list(self.d.glob("cert.pem.replaced-*")), "the old certificate is kept")
        self.assertIsNone(handshake(cert, key, str(self.d / httpscert.CA_CERT), "localhost"))

    def test_your_own_certificate_is_never_replaced(self):
        issue_from_other_ca(self.d, self.d / "cert.pem", self.d / "key.pem")
        before = (self.d / "cert.pem").read_bytes()
        self.assertFalse(httpscert.is_ours(self.d / "cert.pem", self.d))
        self.make()
        self.assertEqual((self.d / "cert.pem").read_bytes(), before)
        self.assertFalse((self.d / httpscert.CA_CERT).exists())
        # a certificate somewhere else is not ours either
        self.assertFalse(httpscert.is_ours(pathlib.Path("/etc/ssl/certs/x.pem"), self.d))

    def test_any_self_signed_certificate_in_the_data_folder_is_upgraded(self):
        # older installs: other names, an IP as the name, no SAN, an EC key, a short validity
        for args in (["-subj", "/CN=192.168.0.208"], ["-subj", "/CN=NetMapper/O=home"],
                     ["-subj", "/CN=lanpulse", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"],
                     ["-subj", "/C=US/CN=lanpulse.lan", "-days", "365"]):
            with self.subTest(args=args):
                for f in self.d.iterdir():
                    f.unlink()
                extra = list(args)
                if "-newkey" not in extra:
                    extra += ["-newkey", "rsa:2048"]
                if "-days" not in extra:
                    extra += ["-days", "3650"]
                openssl("req", "-x509", "-nodes", *extra, "-keyout", str(self.d / "key.pem"), "-out", str(self.d / "cert.pem"))
                self.assertTrue(httpscert.is_ours(self.d / "cert.pem", self.d))
                cert, key = self.make()
                self.assertTrue((self.d / httpscert.CA_CERT).exists())
                self.assertIsNone(handshake(cert, key, str(self.d / httpscert.CA_CERT), "localhost"))

    def test_backup_never_overwrites_a_previous_backup(self):
        (self.d / "cert.pem").write_bytes(b"first certificate")
        (self.d / "key.pem").write_bytes(b"first key")
        httpscert.backup(self.d)
        (self.d / "cert.pem").write_bytes(b"second certificate")
        (self.d / "key.pem").write_bytes(b"second key")
        httpscert.backup(self.d)
        cert_backups = sorted(self.d.glob("cert.pem.replaced-*"))
        key_backups = sorted(self.d.glob("key.pem.replaced-*"))
        self.assertEqual(len(cert_backups), 2)
        self.assertEqual(len(key_backups), 2)
        self.assertEqual({p.read_bytes() for p in cert_backups}, {b"first certificate", b"second certificate"})
        self.assertEqual({p.read_bytes() for p in key_backups}, {b"first key", b"second key"})

    def test_fingerprint_matches_openssl(self):
        self.make()
        out = subprocess.run(["openssl", "x509", "-in", str(self.d / httpscert.CA_CERT), "-noout", "-fingerprint", "-sha256"],
                             capture_output=True, text=True).stdout
        self.assertEqual(out.strip().split("=", 1)[1], httpscert.ca_info(self.d)["fingerprint_sha256"])

    def test_download_never_carries_a_key_even_from_a_tampered_file(self):
        self.make()
        ca = self.d / httpscert.CA_CERT
        ca.write_text((self.d / httpscert.CA_KEY).read_text() + ca.read_text() + (self.d / "key.pem").read_text())
        pem = httpscert.ca_pem(self.d)
        self.assertNotIn("PRIVATE KEY", pem)
        self.assertEqual(pem.count("BEGIN CERTIFICATE"), 1)
        self.assertEqual(ssl.PEM_cert_to_DER_cert(pem), httpscert.ca_der(self.d))


@unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
class CADownloadRoute(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        import app as lanpulse_app
        from test_runtime_telemetry_api import FakeAuth
        self.tmp = tempfile.TemporaryDirectory()
        self.d = pathlib.Path(self.tmp.name)
        self.nm = SimpleNamespace(args=SimpleNamespace(demo=False, cert=None, key=None, allow_host=[], data_dir=self.tmp.name,
                                                       port=8443, host="0.0.0.0", workers=2),
                                  net={},
                                  data_dir=self.tmp.name, settings={"system": {"allow_hosts": []}}, auth=FakeAuth())
        self.app = lanpulse_app.build_app(self.nm)

    def tearDown(self):
        self.tmp.cleanup()

    async def get(self, path, session=True):
        status, headers, body = await self.raw(path, session)
        try:
            import json
            return status, json.loads(body)
        except ValueError:
            return status, body.decode("utf-8", "replace")

    async def raw(self, path, session=True):
        path, _, query = path.partition("?")
        headers = [(b"host", b"127.0.0.1")] + ([(b"cookie", b"nm_session=test-session")] if session else [])
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": query.encode(), "headers": headers,
                 "client": ("127.0.0.1", 12345), "server": ("127.0.0.1", 80)}
        sent, out = False, []

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(m):
            out.append(m)
        await self.app(scope, receive, send)
        start = next(m for m in out if m["type"] == "http.response.start")
        return (start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]},
                b"".join(m.get("body", b"") for m in out if m["type"] == "http.response.body"))

    def use_lanpulse_ca(self):
        self.nm.args.cert, self.nm.args.key = httpscert.ensure(self.d, "127.0.0.1", "lanpulse-pi")

    async def test_needs_sign_in(self):
        self.use_lanpulse_ca()
        status, _ = await self.get("/api/system/ca.crt", session=False)
        self.assertEqual(status, 401)

    async def test_serves_only_the_public_ca(self):
        self.use_lanpulse_ca()
        status, body = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 200)
        self.assertIn("BEGIN CERTIFICATE", body)
        self.assertNotIn("PRIVATE KEY", body)
        der = ssl.PEM_cert_to_DER_cert(body)
        fp = ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
        self.assertEqual(fp, httpscert.ca_info(self.d)["fingerprint_sha256"])
        # it is the CA, not the server certificate
        self.assertNotEqual(der, httpscert.der_of((self.d / "cert.pem").read_text()))
        status, headers, der_body = await self.raw("/api/system/ca.crt?format=der")
        self.assertEqual(status, 200)
        self.assertEqual(der_body, der)
        self.assertIn('filename="lanpulse-ca.cer"', headers["content-disposition"])
        status, headers, _ = await self.raw("/api/system/ca.crt")
        self.assertIn('attachment; filename="lanpulse-ca.crt"', headers["content-disposition"])
        self.assertEqual(headers["content-type"], "application/x-x509-ca-cert")

    async def test_system_view_reports_the_fingerprint(self):
        self.use_lanpulse_ca()
        status, v = await self.get("/api/system")
        self.assertEqual(status, 200, v)
        self.assertEqual(v["ca"]["status"], "ready")
        self.assertEqual(v["ca"]["fingerprint_sha256"], httpscert.ca_info(self.d)["fingerprint_sha256"])
        self.assertNotIn("PRIVATE", str(v))

    async def test_nothing_to_download_when_https_is_off_or_the_certificate_is_yours(self):
        status, _ = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 404)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=mine",
                "-keyout", str(self.d / "mine.key"), "-out", str(self.d / "mine.pem"))
        self.nm.args.cert, self.nm.args.key = str(self.d / "mine.pem"), str(self.d / "mine.key")
        status, _ = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 404)


    async def post(self, path, payload):
        import json
        body = json.dumps(payload).encode()
        headers = [(b"host", b"127.0.0.1"), (b"cookie", b"nm_session=test-session"), (b"content-type", b"application/json"),
                   (b"content-length", str(len(body)).encode())]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "headers": headers,
                 "client": ("127.0.0.1", 12345), "server": ("127.0.0.1", 80)}
        sent, out = False, []

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(m):
            out.append(m)
        await self.app(scope, receive, send)
        start = next(m for m in out if m["type"] == "http.response.start")
        return start["status"], json.loads(b"".join(m.get("body", b"") for m in out if m["type"] == "http.response.body"))

    async def test_turning_https_on_makes_the_ca_downloadable_before_the_restart(self):
        import alerts
        from unittest import mock
        self.nm.settings = alerts.with_defaults({})
        self.nm.save_settings = lambda: None
        status, v = await self.get("/api/system")
        self.assertEqual(v["ca"]["status"], "off")
        payload = {k: v["system"][k] for k in v["system"]}
        payload["https"] = True
        with mock.patch("app.port_in_use", return_value=False):
            status, v = await self.post("/api/system", payload)
        self.assertEqual(status, 200, v)
        self.assertIn("https", v["pending"])
        self.assertEqual(v["ca"]["status"], "pending")
        self.assertTrue((self.d / httpscert.CA_CERT).exists())
        status, body = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 200)
        self.assertNotIn("PRIVATE KEY", body)
        # the server certificate made now is the one used after the restart
        self.assertTrue(httpscert.is_ours(self.d / "cert.pem", self.d))

    async def test_switching_to_lanpulse_ca_from_your_own_certificate(self):
        import alerts
        self.nm.save_settings = lambda: None
        issue_from_other_ca(self.d, self.d / "cert.pem", self.d / "key.pem")
        before = (self.d / "cert.pem").read_bytes()
        self.nm.settings = alerts.with_defaults({"system": {"https": True, "cert": str(self.d / "cert.pem"),
                                                            "key": str(self.d / "key.pem")}})
        self.nm.args.cert, self.nm.args.key = str(self.d / "cert.pem"), str(self.d / "key.pem")
        status, v = await self.get("/api/system")
        self.assertEqual(v["ca"]["status"], "custom")
        self.assertTrue(v["ca"]["in_data"])
        status, _ = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 404)
        # needs a login
        self.nm.auth.enabled = False
        status, _ = await self.post("/api/system/ca/adopt", {})
        self.assertEqual(status, 403)
        self.nm.auth.enabled = True
        status, v = await self.post("/api/system/ca/adopt", {})
        self.assertEqual(status, 200, v)
        self.assertEqual(v["ca"]["status"], "pending")
        self.assertIn("certificate", v["pending"])
        backups = list(self.d.glob("cert.pem.replaced-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before, "the old certificate is kept, not deleted")
        self.assertTrue(list(self.d.glob("key.pem.replaced-*")))
        self.assertTrue(httpscert.is_ours(self.d / "cert.pem", self.d))
        self.assertEqual(self.nm.settings["system"]["cert"], str(self.d / "cert.pem"))
        status, body = await self.get("/api/system/ca.crt")
        self.assertEqual(status, 200)
        self.assertNotIn("PRIVATE KEY", body)

    async def test_switching_leaves_a_certificate_outside_the_data_folder_alone(self):
        import alerts
        self.nm.save_settings = lambda: None
        elsewhere = pathlib.Path(tempfile.mkdtemp(dir=self.d.parent))
        try:
            issue_from_other_ca(elsewhere, elsewhere / "c.pem", elsewhere / "k.pem")
            before = (elsewhere / "c.pem").read_bytes()
            self.nm.settings = alerts.with_defaults({"system": {"https": True, "cert": str(elsewhere / "c.pem"),
                                                                "key": str(elsewhere / "k.pem")}})
            self.nm.args.cert = str(elsewhere / "c.pem")
            status, v = await self.post("/api/system/ca/adopt", {})
            self.assertEqual(status, 200, v)
            self.assertEqual((elsewhere / "c.pem").read_bytes(), before)
            self.assertEqual(self.nm.settings["system"]["cert"], str(self.d / "cert.pem"))
            self.assertEqual(v["ca"]["status"], "pending")
        finally:
            shutil.rmtree(elsewhere)

    async def test_own_certificate_in_settings_is_not_replaced_when_https_is_saved(self):
        import alerts
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=mine",
                "-keyout", str(self.d / "mine.key"), "-out", str(self.d / "mine.pem"))
        self.nm.settings = alerts.with_defaults({"system": {"https": True, "cert": str(self.d / "mine.pem"),
                                                            "key": str(self.d / "mine.key")}})
        status, v = await self.get("/api/system")
        self.assertEqual(v["ca"]["status"], "custom")
        self.assertFalse((self.d / httpscert.CA_CERT).exists())


if __name__ == "__main__":
    unittest.main()
