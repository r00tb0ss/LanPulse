# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only Proxmox VE inventory used by LanPulse topology discovery.

Only GET requests are issued. Credentials are supplied by the caller and should
be stored in LanPulse's protected settings store, never in this module or logs.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request


_MAC_RE = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f])")
_NET_KEY_RE = re.compile(r"^net\d+$")


class ProxmoxError(RuntimeError):
    """A safe, user-displayable Proxmox inventory error."""


def macs_from_config(config: dict) -> list[str]:
    """Extract unique MAC addresses from QEMU/LXC netN config values."""
    found = set()
    if not isinstance(config, dict):
        return []
    for key, value in config.items():
        if not _NET_KEY_RE.fullmatch(str(key)) or not isinstance(value, str):
            continue
        for match in _MAC_RE.findall(value):
            found.add(match.lower())
    return sorted(found)


class ProxmoxClient:
    """Minimal Proxmox API client restricted to authenticated HTTPS GET calls."""

    def __init__(self, base_url: str, token_id: str, token_secret: str,
                 verify_tls: bool = True, timeout: float = 5.0):
        parsed = urllib.parse.urlsplit(str(base_url or "").strip().rstrip("/"))
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Proxmox URL must be an HTTPS origin without embedded credentials or query parameters.")
        if not token_id or not token_secret:
            raise ValueError("A Proxmox API token ID and secret are required.")
        if not 0.5 <= float(timeout) <= 30:
            raise ValueError("Proxmox timeout must be between 0.5 and 30 seconds.")
        self.base_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
        self.token_id = str(token_id).strip()
        self.token_secret = str(token_secret).strip()
        self.verify_tls = bool(verify_tls)
        self.timeout = float(timeout)

    def _get(self, path: str):
        url = self.base_url + "/api2/json/" + path.lstrip("/")
        request = urllib.request.Request(url, headers={
            "Accept": "application/json",
            "Authorization": f"PVEAPIToken={self.token_id}={self.token_secret}",
        }, method="GET")
        context = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=context) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            # Never include request headers or token material in surfaced errors.
            raise ProxmoxError(f"Proxmox API returned HTTP {exc.code}. Check the URL and read-only token permissions.") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", None)
            detail = "connection failed" if reason is None else str(reason)[:100]
            raise ProxmoxError(f"Could not reach the Proxmox API ({detail}).") from None
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProxmoxError("Proxmox returned an invalid JSON response.") from None
        if not isinstance(payload, dict) or "data" not in payload:
            raise ProxmoxError("Proxmox returned an unexpected API response.")
        return payload["data"]

    def list_guests(self) -> list[dict]:
        """Return QEMU VMs and LXC containers with state and configured NIC MACs."""
        resources = self._get("cluster/resources?type=vm")
        if not isinstance(resources, list):
            raise ProxmoxError("Proxmox cluster resource inventory was not a list.")
        guests = []
        for item in resources:
            if not isinstance(item, dict) or item.get("type") not in ("qemu", "lxc"):
                continue
            try:
                vmid = int(item.get("vmid"))
            except (TypeError, ValueError):
                continue
            node = str(item.get("node") or "").strip()
            if not node or vmid < 1:
                continue
            kind = item["type"]
            endpoint = f"nodes/{urllib.parse.quote(node, safe='')}/{kind}/{vmid}/config"
            config = self._get(endpoint)
            guests.append({
                "provider": "proxmox",
                "kind": "qemu" if kind == "qemu" else "lxc",
                "vmid": vmid,
                "node": node,
                "name": str(item.get("name") or f"{kind.upper()} {vmid}")[:120],
                "status": str(item.get("status") or "unknown")[:32],
                "macs": macs_from_config(config),
            })
        return guests
