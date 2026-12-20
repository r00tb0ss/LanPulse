# SPDX-License-Identifier: GPL-2.0-or-later
"""uninstall.sh: removes what install.sh set up, in a scratch root with stub systemctl/docker/ufw."""
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "uninstall.sh"
INSTALL = (ROOT / "install.sh").read_text()
UNINSTALL = SCRIPT.read_text()

STUB = r"""#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$STUB_LOG"
case "$(basename "$0") $1" in
  "systemctl cat"|"systemctl is-active") exit 1 ;;
  "ufw status") cat "$STUB_UFW" 2>/dev/null; exit 0 ;;
  "docker ps")
    [[ -f "$STUB_DOCKER" ]] || exit 0
    if [[ "$*" == *"--format"* ]]; then echo "registry.community.greenbone.net/community/gvmd:stable"; else cat "$STUB_DOCKER"; fi ;;
  "docker volume") [[ "$2" == ls && -f "$STUB_DOCKER" ]] && echo "greenbone-community-edition_gvmd_data_vol"; exit 0 ;;
  "docker network") exit 0 ;;
  "docker compose") exit 0 ;;
esac
exit 0
"""


class UninstallerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "root"
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name in ("systemctl", "docker", "ufw", "userdel"):
            p = self.bin / name
            p.write_text(STUB)
            p.chmod(0o755)
        self.log = self.tmp / "calls.log"
        self.log.touch()
        self.env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "LANPULSE_UNINSTALL_TEST_ROOT": str(self.root),
            "STUB_LOG": str(self.log),
            "STUB_UFW": str(self.tmp / "ufw.txt"),
            "STUB_DOCKER": str(self.tmp / "docker.txt"),
            "HOME": str(self.tmp),
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def touch(self, rel, text="x"):
        p = self.root / rel.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def install_layout(self, port=None):
        self.touch("/opt/lanpulse/app.py")
        self.touch("/opt/lanpulse/uninstall.sh")
        self.touch("/opt/lanpulse/venv/bin/python")
        settings = '{"system": {"port": %d}}' % port if port else '{"system": {}}'
        self.touch("/opt/lanpulse/data/settings.json", settings)
        self.touch("/opt/lanpulse/data/lanpulse.db", "devices")
        self.touch("/opt/lanpulse/data/update/previous.tgz", "big rollback copy")
        self.touch("/etc/lanpulse/web-updates")
        self.touch("/etc/default/lanpulse", 'LANPULSE_ARGS="--data-dir /opt/lanpulse/data"')
        self.touch("/var/backups/lanpulse/lanpulse-backup-1.tar.gz")
        self.touch("/etc/cron.monthly/lanpulse-geoip")
        self.touch("/usr/local/lib/lanpulse-yara-manager.py")
        for f in ("update", "openvas", "yara", "yara-update", "ghidra", "ghidra-run", "geoip", "vendors"):
            self.touch(f"/usr/local/sbin/lanpulse-{f}")
        for u in self.units():
            self.touch(f"/etc/systemd/system/{u}")
        self.touch("/etc/systemd/system/lanpulse.service.d/hardening.conf")
        wants = self.root / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True, exist_ok=True)
        os.symlink("../lanpulse.service", wants / "lanpulse.service")
        self.touch("/usr/bin/nmap")  # a package: must stay

    @staticmethod
    def units():
        return sorted(set(re.findall(r"/etc/systemd/system/(lanpulse[\w.-]*\.(?:service|path|timer))\b", INSTALL)))

    def run_script(self, *args, check_rc=0):
        r = subprocess.run(["bash", str(SCRIPT), *args], env=self.env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        if check_rc is not None:
            self.assertEqual(r.returncode, check_rc, r.stdout + r.stderr)
        return r

    def exists(self, rel):
        return os.path.lexists(self.root / rel.lstrip("/"))

    def calls(self):
        return self.log.read_text()

    # ---- coverage of install.sh
    def test_every_unit_and_helper_install_creates_is_removed(self):
        units = self.units()
        self.assertGreaterEqual(len(units), 13)
        for u in units:
            self.assertIn(u, UNINSTALL, f"uninstall.sh doesn't remove {u}")
        for helper in set(re.findall(r"/usr/local/sbin/lanpulse-([\w-]+)", INSTALL)):
            helper = helper.removesuffix(".new")
            self.assertRegex(UNINSTALL, rf"\b{re.escape(helper)}\b", f"uninstall.sh doesn't remove lanpulse-{helper}")
        for path in ("/etc/cron.monthly/lanpulse-geoip", "/usr/local/lib/lanpulse-yara-manager.py",
                     "/etc/default/lanpulse", "lanpulse.service.d", "/var/backups/lanpulse", "/etc/lanpulse"):
            self.assertIn(path, UNINSTALL)

    def test_installer_ships_the_uninstaller(self):
        # install.sh copies every top-level *.sh into /opt/lanpulse, so the uninstaller is there after an install.
        self.assertIn('"$SRC"/*.sh', INSTALL)
        self.assertTrue(os.access(SCRIPT, os.X_OK))

    def test_shell_syntax(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)

    # ---- behaviour
    def test_yes_removes_everything_but_packages(self):
        self.install_layout()
        r = self.run_script("--yes")
        self.assertIn("LanPulse was uninstalled.", r.stdout)
        for rel in ("/opt/lanpulse", "/etc/lanpulse", "/etc/default/lanpulse", "/var/backups/lanpulse",
                    "/etc/cron.monthly/lanpulse-geoip", "/usr/local/lib/lanpulse-yara-manager.py",
                    "/usr/local/sbin/lanpulse-update", "/usr/local/sbin/lanpulse-ghidra-run",
                    "/etc/systemd/system/lanpulse.service.d",
                    "/etc/systemd/system/multi-user.target.wants/lanpulse.service"):
            self.assertFalse(self.exists(rel), rel)
        for u in self.units():
            self.assertFalse(self.exists(f"/etc/systemd/system/{u}"), u)
            self.assertIn(f"systemctl disable --now {u}", self.calls())
        self.assertTrue(self.exists("/usr/bin/nmap"))
        self.assertIn("daemon-reload", self.calls())
        self.assertIn("Left installed: system packages", r.stdout)

    def test_path_units_stop_before_services(self):
        self.install_layout()
        self.run_script("--yes")
        log = self.calls()
        self.assertLess(log.index("disable --now lanpulse-update.path"), log.index("disable --now lanpulse-update.service"))
        self.assertLess(log.index("disable --now lanpulse-ghidra-run.path"), log.index("disable --now lanpulse.service"))

    def test_keep_data_saves_a_tarball_first(self):
        self.install_layout()
        r = self.run_script("--yes", "--keep-data=/root/saved.tar.gz")
        out = self.root / "root/saved.tar.gz"
        self.assertTrue(out.exists(), r.stdout)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        with tarfile.open(out) as t:
            names = t.getnames()
        self.assertIn("opt/lanpulse/data/settings.json", names)
        self.assertIn("opt/lanpulse/data/lanpulse.db", names)
        self.assertIn("etc/default/lanpulse", names)
        self.assertIn("etc/lanpulse/web-updates", names)
        self.assertNotIn("opt/lanpulse/data/update/previous.tgz", names)
        self.assertNotIn("opt/lanpulse/app.py", names)
        self.assertFalse(self.exists("/opt/lanpulse"))
        self.assertIn("tar -xzf /root/saved.tar.gz -C /", r.stdout)

    def test_keep_data_default_name(self):
        self.install_layout()
        self.run_script("--yes", "--keep-data")
        saved = list((self.root / "root").glob("lanpulse-data-*.tar.gz"))
        self.assertEqual(len(saved), 1)

    def test_keep_data_refuses_a_folder_that_gets_removed(self):
        self.install_layout()
        r = self.run_script("--yes", "--keep-data=/opt/lanpulse/x.tgz", check_rc=1)
        self.assertIn("can't go in", r.stderr)
        self.assertTrue(self.exists("/opt/lanpulse/app.py"))

    def test_keep_backups(self):
        self.install_layout()
        self.run_script("--yes", "--keep-backups")
        self.assertTrue(self.exists("/var/backups/lanpulse/lanpulse-backup-1.tar.gz"))
        self.assertFalse(self.exists("/opt/lanpulse"))

    def test_dry_run_changes_nothing(self):
        self.install_layout()
        r = self.run_script("--dry-run", "--all")
        self.assertIn("Dry run: nothing was changed.", r.stdout)
        self.assertIn("/opt/lanpulse", r.stdout)
        self.assertTrue(self.exists("/opt/lanpulse/data/settings.json"))
        self.assertTrue(self.exists("/etc/systemd/system/lanpulse.service"))
        self.assertNotIn("disable", self.calls())

    def test_without_yes_and_without_terminal_it_cancels(self):
        self.install_layout()
        r = subprocess.run(["setsid", "bash", str(SCRIPT)], env=self.env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(self.exists("/opt/lanpulse/app.py"))

    def test_nothing_installed(self):
        r = self.run_script("--yes")
        self.assertIn("doesn't seem to be installed", r.stdout)

    def test_partial_install_is_fine(self):
        self.touch("/opt/lanpulse/app.py")
        self.touch("/etc/systemd/system/lanpulse.service")
        r = self.run_script("--yes")
        self.assertFalse(self.exists("/opt/lanpulse"))
        self.assertFalse(self.exists("/etc/systemd/system/lanpulse.service"))
        self.assertNotIn("problems", r.stdout)
        # a second run finds nothing left
        self.assertIn("doesn't seem to be installed", self.run_script("--yes").stdout)

    def test_firewall_rules_follow_the_dashboard_port(self):
        self.install_layout(port=9000)
        (self.tmp / "ufw.txt").write_text(
            "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
            "9000/tcp                   ALLOW       192.168.0.0/16\n"
            "514/udp                    ALLOW       192.168.0.0/16\n"
            "9000/tcp                   ALLOW       10.0.0.0/8\n"
            "22/tcp                     ALLOW       Anywhere\n")
        r = self.run_script("--yes")
        self.assertNotIn("ufw delete", self.calls())
        self.assertIn("--firewall", r.stdout)  # told how to remove them later
        self.log.write_text("")
        self.install_layout(port=9000)
        self.run_script("--yes", "--firewall")
        log = self.calls()
        self.assertIn("ufw delete allow from 192.168.0.0/16 to any port 9000 proto tcp", log)
        self.assertIn("ufw delete allow from 192.168.0.0/16 to any port 514 proto udp", log)
        self.assertIn("ufw delete allow from 10.0.0.0/8 to any port 9000 proto tcp", log)
        self.assertNotIn("port 22", log)
        self.assertNotIn("port 8080", log)

    def test_openvas_only_with_the_option(self):
        self.install_layout()
        (self.tmp / "docker.txt").write_text("abc123\ndef456\n")
        r = self.run_script("--yes")
        self.assertNotIn("docker rm", self.calls())
        self.assertIn("--openvas", r.stdout)
        self.log.write_text("")
        self.install_layout()
        self.run_script("--yes", "--openvas")
        log = self.calls()
        self.assertIn("docker rm -f abc123 def456", log)
        self.assertIn("docker volume rm greenbone-community-edition_gvmd_data_vol", log)
        self.assertIn("docker rmi registry.community.greenbone.net/community/gvmd:stable", log)

    def test_sensor_only_with_the_option(self):
        self.install_layout()
        self.touch("/etc/systemd/system/lanpulse-forwarder.service")
        self.touch("/etc/systemd/system/cowrie.service")
        self.touch("/usr/local/lib/lanpulse-forwarder/lanpulse-forwarder.py")
        self.touch("/etc/lanpulse-forwarder.env")
        self.touch("/opt/lanpulse-sensor/docker-compose.yml")
        self.run_script("--yes")
        self.assertTrue(self.exists("/etc/systemd/system/cowrie.service"))
        self.assertTrue(self.exists("/opt/lanpulse-sensor/docker-compose.yml"))
        self.run_script("--yes", "--sensor")
        for rel in ("/etc/systemd/system/cowrie.service", "/etc/systemd/system/lanpulse-forwarder.service",
                    "/usr/local/lib/lanpulse-forwarder", "/etc/lanpulse-forwarder.env", "/opt/lanpulse-sensor"):
            self.assertFalse(self.exists(rel), rel)
        self.assertIn("docker compose down -v", self.calls())

    def test_a_cowrie_lanpulse_did_not_install_is_left_alone(self):
        self.install_layout()
        self.touch("/etc/systemd/system/cowrie.service")
        self.run_script("--yes", "--sensor")
        self.assertTrue(self.exists("/etc/systemd/system/cowrie.service"))

    def test_unknown_option(self):
        r = self.run_script("--frobnicate", check_rc=2)
        self.assertIn("Unknown option", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "needs a non-root user")
    def test_needs_root_on_a_real_system(self):
        env = dict(self.env)
        env.pop("LANPULSE_UNINSTALL_TEST_ROOT")
        r = subprocess.run(["bash", str(SCRIPT), "--yes"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("sudo", r.stdout)


if __name__ == "__main__":
    unittest.main()
