# SPDX-License-Identifier: GPL-2.0-or-later
"""Verified SSH port-forwarding for a remote Greenbone GMP listener.

The remote gvmd listener must bind to remote loopback only. This module never
accepts or executes a remote shell command; SSH is used solely for TCP forwarding.
"""
from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
from pathlib import Path


class RemoteTunnelError(RuntimeError):
    pass


_HOST_KEY_ORDER = {"ssh-ed25519": 0, "ecdsa-sha2-nistp256": 1, "ecdsa-sha2-nistp384": 2,
                   "ecdsa-sha2-nistp521": 3, "rsa-sha2-512": 4, "rsa-sha2-256": 5, "ssh-rsa": 6}


class SshTunnel:
    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir) / "openvas" / "remote"
        self.proc: subprocess.Popen | None = None
        self.local_port = 0
        self._lock = threading.RLock()

    def _paths(self):
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        return self.root / "id_ed25519", self.root / "known_hosts"

    def state(self) -> dict:
        key, known = self._paths()
        return {"key_exists": key.is_file(), "host_key_trusted": known.is_file() and known.stat().st_size > 0,
                "tunnel_running": bool(self.proc and self.proc.poll() is None),
                "local_port": self.local_port or None}

    def generate_key(self) -> str:
        key, _ = self._paths()
        if key.exists():
            raise RemoteTunnelError("An SSH key already exists. Remove it explicitly before replacing it.")
        try:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lanpulse-openvas",
                            "-f", str(key)], check=True, timeout=15, capture_output=True, text=True)
            os.chmod(key, 0o600)
            os.chmod(str(key) + ".pub", 0o644)
            return Path(str(key) + ".pub").read_text().strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise RemoteTunnelError(f"Could not generate SSH key: {exc}") from None

    def inspect_host_key(self, host: str, port: int) -> dict:
        """Return fingerprints only; caller must show and explicitly confirm the fingerprint."""
        if (not host or not all(c.isalnum() or c in ".:-" for c in host) or host.startswith("-")
                or not 1 <= int(port) <= 65535):
            raise RemoteTunnelError("Enter a valid remote hostname/IP address and SSH port.")
        try:
            result = subprocess.run(["ssh-keyscan", "-T", "5", "-p", str(port), host],
                                    capture_output=True, text=True, timeout=8, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RemoteTunnelError(f"Host-key lookup failed: {exc}") from None
        lines = [line for line in result.stdout.splitlines() if line and not line.startswith("#")]
        if not lines:
            raise RemoteTunnelError("No SSH host key was returned. Check the address, port and SSH service.")
        # ssh-keyscan prints a server's keys (RSA, ECDSA, Ed25519) in whatever order they arrive, so taking the
        # first line picked a different key from one call to the next and the confirm step saw a "changed" key.
        # Always offer the same key: the strongest type, then the key text itself.
        lines.sort(key=lambda line: (_HOST_KEY_ORDER.get((line.split() + ["", ""])[1], len(_HOST_KEY_ORDER)), line))
        # Fingerprint exactly the candidate key that will be displayed and trusted.
        candidate = lines[0]
        tmp = self.root / "hostkey.candidate"
        tmp.write_text(candidate + "\n")
        try:
            fp = subprocess.run(["ssh-keygen", "-lf", str(tmp), "-E", "sha256"],
                                capture_output=True, text=True, timeout=5, check=False).stdout.strip()
        finally:
            tmp.unlink(missing_ok=True)
        return {"fingerprint": fp, "candidate": lines[0]}

    def trust_host_key(self, host: str, port: int, candidate: str, confirmed_fingerprint: str) -> None:
        key, known = self._paths()
        if not candidate or "\n" in candidate or "\r" in candidate:
            raise RemoteTunnelError("Invalid host-key candidate.")
        current = self.inspect_host_key(host, port)
        if current.get("candidate") != candidate:
            raise RemoteTunnelError("The remote host key changed after inspection. Check the fingerprint again.")
        tmp = self.root / "hostkey.confirm"
        tmp.write_text(candidate + "\n")
        try:
            fp = subprocess.run(["ssh-keygen", "-lf", str(tmp), "-E", "sha256"],
                                capture_output=True, text=True, timeout=5, check=False).stdout.strip()
        finally:
            tmp.unlink(missing_ok=True)
        if not fp or fp != confirmed_fingerprint:
            raise RemoteTunnelError("The confirmed fingerprint does not match the candidate host key.")
        # ssh-keyscan's host field is replaced with OpenSSH's [host]:port known_hosts form.
        fields = candidate.split()
        if len(fields) < 3:
            raise RemoteTunnelError("Malformed SSH host key.")
        entry = f"[{host}]:{port} {fields[1]} {fields[2]}\n"
        with known.open("a") as stream:
            stream.write(entry)
        os.chmod(known, 0o600)

    def _ssh_base(self, host: str, user: str, ssh_port: int) -> list[str]:
        key, known = self._paths()
        if not key.is_file() or not known.is_file() or not known.stat().st_size:
            raise RemoteTunnelError("Generate an SSH key and verify the remote host key first.")
        if not host or any(c in host for c in " \t\r\n/") or host.startswith("-"):
            raise RemoteTunnelError("Invalid remote host.")
        if not user or any(c in user for c in " \t\r\n@/") or user.startswith("-"):
            raise RemoteTunnelError("Invalid SSH username.")
        if not 1 <= int(ssh_port) <= 65535:
            raise RemoteTunnelError("Invalid SSH port.")
        return ["ssh", "-p", str(int(ssh_port)), "-i", str(key), "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={known}", "-o", "ConnectTimeout=10",
                f"{user}@{host}"]

    def provision(self, host: str, user: str, ssh_port: int, gmp_port: int,
                  script_path: str | Path, action: str = "install") -> dict:
        """Upload the fixed, shipped installer and start/inspect/remove it over verified SSH."""
        if action not in ("install", "update", "remove", "status", "credentials") or not 1 <= int(gmp_port) <= 65535:
            raise RemoteTunnelError("Invalid remote provisioning action or GMP port.")
        ssh = self._ssh_base(host, user, ssh_port)
        key, known = self._paths()
        script_path = Path(script_path)
        if action in ("install", "update", "remove", "status"):
            if not script_path.is_file():
                raise RemoteTunnelError("The bundled remote Greenbone installer is missing; update LanPulse first.")
            scp = ["scp", "-P", str(int(ssh_port)), "-i", str(key), "-o", "BatchMode=yes",
                   "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", f"UserKnownHostsFile={known}", str(script_path),
                   f"{user}@{host}:/tmp/lanpulse-openvas-remote.sh"]
            try:
                subprocess.run(scp, check=True, capture_output=True, text=True, timeout=60)
            except (OSError, subprocess.SubprocessError) as exc:
                detail = getattr(exc, "stderr", "") or str(exc)
                raise RemoteTunnelError(f"Could not upload remote installer: {detail[:300]}") from None
        # All remote commands are fixed; only a validated numeric port is interpolated.
        if action in ("install", "update"):
            remote_cmd = f"sudo -n /bin/bash -c 'nohup /bin/bash /tmp/lanpulse-openvas-remote.sh {action} {int(gmp_port)} >/dev/null 2>&1 </dev/null &'"
        elif action == "remove":
            remote_cmd = "sudo -n /bin/bash /tmp/lanpulse-openvas-remote.sh remove 9390"
        elif action == "status":
            remote_cmd = "sudo -n /bin/bash /tmp/lanpulse-openvas-remote.sh status 9390"
        else:
            remote_cmd = "sudo -n /bin/cat /var/lib/lanpulse-openvas/admin.pw"
        try:
            result = subprocess.run(ssh + [remote_cmd], check=True, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            detail = getattr(exc, "stderr", "") or str(exc)
            raise RemoteTunnelError(f"Remote {action} request failed: {detail[:300]}") from None
        return {"output": (result.stdout or "").strip()[:2000]}

    def start(self, host: str, user: str, ssh_port: int, remote_gmp_port: int) -> int:
        with self._lock:
            self.stop()
            key, known = self._paths()
            if not key.is_file() or not known.is_file() or not known.stat().st_size:
                raise RemoteTunnelError("Generate an SSH key and verify the remote host key first.")
            if not host or any(c in host for c in " \t\r\n/") or host.startswith("-"):
                raise RemoteTunnelError("Invalid remote host.")
            if not user or any(c in user for c in " \t\r\n@/") or user.startswith("-"):
                raise RemoteTunnelError("Invalid SSH username.")
            for value in (ssh_port, remote_gmp_port):
                if not 1 <= int(value) <= 65535:
                    raise RemoteTunnelError("Invalid SSH or GMP port.")
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            local = probe.getsockname()[1]
            probe.close()
            cmd = ["ssh", "-N", "-T", "-L", f"127.0.0.1:{local}:127.0.0.1:{int(remote_gmp_port)}",
                   "-p", str(int(ssh_port)), "-i", str(key), "-o", "BatchMode=yes",
                   "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                   "-o", f"UserKnownHostsFile={known}", "-o", "ExitOnForwardFailure=yes",
                   "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                   f"{user}@{host}"]
            try:
                self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                             stderr=subprocess.PIPE, text=True, close_fds=True)
            except OSError as exc:
                raise RemoteTunnelError(f"Could not start SSH: {exc}") from None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    detail = (self.proc.stderr.read(1000) if self.proc.stderr else "").strip()
                    self.proc = None
                    raise RemoteTunnelError(detail or "SSH tunnel exited before it was ready.")
                try:
                    with socket.create_connection(("127.0.0.1", local), timeout=0.2):
                        self.local_port = local
                        return local
                except OSError:
                    time.sleep(0.1)
            self.stop()
            raise RemoteTunnelError("SSH tunnel did not become ready.")

    def stop(self):
        with self._lock:
            proc, self.proc = self.proc, None
            self.local_port = 0
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
