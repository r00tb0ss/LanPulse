import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import openvas_remote as R

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "lanpulse-openvas-remote.sh"


class SshTargetValidation(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tunnel = R.SshTunnel(self.dir.name)
        key, known = self.tunnel._paths()
        key.write_text("key")
        known.write_text("[h]:22 ssh-ed25519 AAAA\n")

    def tearDown(self):
        self.dir.cleanup()

    def test_ordinary_usernames_and_hosts_are_accepted(self):
        # Names containing the letters n, r or t (root, admin, ubuntu, scanner.lan) are ordinary.
        for user, host in [("root", "192.168.0.50"), ("admin", "10.0.0.5"), ("ubuntu", "scanner.lan"),
                           ("lanpulse", "greenbone.example.net"), ("gvm", "fd00::10")]:
            cmd = self.tunnel._ssh_base(host, user, 22)
            self.assertEqual(cmd[-1], f"{user}@{host}")

    def test_whitespace_options_and_separators_are_refused(self):
        for user, host in [("ro ot", "h"), ("root\n", "h"), ("ro\tot", "h"), ("-oProxyCommand=x", "h"),
                           ("a@b", "h"), ("root", "-oProxyCommand=x"), ("root", "h/x"), ("root", "h\r")]:
            with self.assertRaises(R.RemoteTunnelError, msg=(user, host)):
                self.tunnel._ssh_base(host, user, 22)


class HostKeyChoice(unittest.TestCase):
    KEYS = ["[h]:22 ssh-rsa AAAArsa", "[h]:22 ecdsa-sha2-nistp256 AAAAecdsa", "[h]:22 ssh-ed25519 AAAAed"]

    def test_same_key_is_offered_whatever_order_keyscan_prints(self):
        # ssh-keyscan prints a server's keys in arrival order, which changes between calls. Inspect and the
        # confirm step must pick the same key, or trusting always fails with "the host key changed".
        with tempfile.TemporaryDirectory() as d:
            tunnel = R.SshTunnel(d)
            tunnel._paths()
            picked = set()
            for order in (self.KEYS, self.KEYS[::-1], self.KEYS[1:] + self.KEYS[:1]):
                def fake_run(cmd, **kw):
                    if cmd[0] == "ssh-keyscan":
                        return subprocess.CompletedProcess(cmd, 0, "# banner\n" + "\n".join(order) + "\n", "")
                    return subprocess.CompletedProcess(cmd, 0, "256 SHA256:x", "")
                with patch.object(R.subprocess, "run", side_effect=fake_run):
                    picked.add(tunnel.inspect_host_key("h", 22)["candidate"])
            self.assertEqual(picked, {"[h]:22 ssh-ed25519 AAAAed"})


class RemoteInstallerScript(unittest.TestCase):
    def test_script_parses(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)

    def test_no_escaped_newlines_glued_into_commands(self):
        # A literal "\n" between two commands turns them into one broken command line.
        for no, line in enumerate(SCRIPT.read_text().splitlines(), 1):
            if line.lstrip().startswith("exec "):
                self.assertNotIn("\\n", line, f"line {no}: {line}")

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "the installer refuses to run without root")
    def test_status_runs_and_prints_json(self):
        with tempfile.TemporaryDirectory() as d:
            text = SCRIPT.read_text().replace("STATE_DIR=/var/lib/lanpulse-openvas", f"STATE_DIR={d}/state")
            copy = Path(d) / "remote.sh"
            copy.write_text(text)
            out = subprocess.run(["bash", str(copy), "status", "9390"], capture_output=True, text=True, timeout=20)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn('"state"', out.stdout)


if __name__ == "__main__":
    unittest.main()
