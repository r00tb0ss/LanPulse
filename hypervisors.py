# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Read-only Proxmox VE inventory provider.

This module deliberately does not change VM power state or configuration. It
collects the hypervisor's authoritative VM identity and virtual NIC MACs so a
later topology merge can distinguish API-confirmed guests from OUI heuristics.
"""
from __future__ import annotations

import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request


class HypervisorError(Exception):
    """A hypervisor inventory request failed or returned invalid data."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward an API token to a redirect target."""

    def redirect_request(self, *args, **kwargs):
        return None


class ProxmoxProvider:
    """Read VM and container inventory from a Proxmox VE cluster API."""

    def __init__(self, host: str, token: str, verify_tls: bool = True, timeout: float = 8.0):
        raw_host = str(host or "").strip()
        if "%" in raw_host:
            raise ValueError("Use an unscoped private IP address for the Proxmox API host.")
        try:
            address = ipaddress.ip_address(raw_host)
        except ValueError as exc:
            raise ValueError("Proxmox host must be a private or link-local IP address.") from exc
        private_networks = (
            ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
        )
        if (not (address.is_link_local or any(network.version == address.version and address in network for network in private_networks))
                or address.is_loopback or address.is_multicast or address.is_unspecified or address.is_reserved):
            raise ValueError("Proxmox host must be a private or link-local IP address.")
        token = str(token or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+=[A-Fa-f0-9-]{16,}", token):
            raise ValueError("Enter the complete Proxmox API token ID and secret.")
        self.host = str(address)
        self.authority = f"[{address}]" if address.version == 6 else self.host
        self.token = token
        self.timeout = max(1.0, min(float(timeout), 30.0))
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())

    def _get(self, path: str):
        url = f"https://{self.authority}:8006/api2/json{path}"
        request = urllib.request.Request(
            url, method="GET",
            headers={"Accept": "application/json", "Authorization": f"PVEAPIToken={self.token}"},
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                payload = json.loads(response.read(2_000_001).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise HypervisorError("Proxmox rejected the API token or its read permissions.") from exc
            raise HypervisorError(f"Proxmox returned HTTP {exc.code}.") from exc
        except urllib.error.URLError as exc:
            raise HypervisorError(f"Could not reach Proxmox at {self.host}: {exc.reason}") from exc
        except (TimeoutError, OSError) as exc:
            raise HypervisorError(f"Could not reach Proxmox at {self.host}.") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HypervisorError("Proxmox returned invalid JSON.") from exc
        if not isinstance(payload, dict) or "data" not in payload:
            raise HypervisorError("Proxmox returned an unexpected API response.")
        return payload["data"]

    @staticmethod
    def _interfaces(config) -> list[dict]:
        if not isinstance(config, dict):
            return []
        found = []
        for key, value in config.items():
            if not re.fullmatch(r"net\d+", str(key)) or not isinstance(value, str):
                continue
            mac = re.search(r"(?:^|,)\s*[A-Za-z0-9_-]+=([0-9a-fA-F:]{17})(?:,|$)", value)
            if not mac:
                continue
            normalized = mac.group(1).lower().replace("-", ":")
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
                continue
            bridge = re.search(r"(?:^|,)\s*bridge=([^,]+)", value)
            found.append({"mac": normalized, "interface": key,
                          "bridge": bridge.group(1)[:64] if bridge else ""})
        return found

    def nodes(self) -> list[dict]:
        """Return Proxmox cluster node names and states."""
        rows = self._get("/nodes")
        if not isinstance(rows, list):
            raise HypervisorError("Proxmox node inventory was not a list.")
        result = []
        for row in rows[:256]:
            if not isinstance(row, dict):
                continue
            name = str(row.get("node") or "")
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
                result.append({"node": name, "status": str(row.get("status") or "unknown")[:32]})
        return result

    def inventory(self) -> list[dict]:
        """Return active and inactive QEMU/LXC guests with API-reported NIC MACs."""
        rows = self._get("/cluster/resources?type=vm")
        if not isinstance(rows, list):
            raise HypervisorError("Proxmox VM inventory was not a list.")
        selected = []
        for row in rows[:2000]:
            if not isinstance(row, dict):
                continue
            kind = str(row.get("type") or "")
            if kind not in ("qemu", "lxc"):
                continue
            try:
                vmid = int(row.get("vmid"))
            except (TypeError, ValueError):
                continue
            node = str(row.get("node") or "")
            if not node or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", node):
                continue
            selected.append((row, kind, vmid, node))

        def read_guest(item):
            row, kind, vmid, node = item
            resource = "qemu" if kind == "qemu" else "lxc"
            path = "/nodes/{}/{}/{}/config".format(urllib.parse.quote(node, safe=""), resource, vmid)
            config = self._get(path)
            return {
                "provider": "proxmox",
                "host": self.host,
                "node": node,
                "vmid": vmid,
                "name": str(row.get("name") or "{}-{}".format(kind, vmid))[:128],
                "kind": "container" if kind == "lxc" else "vm",
                "status": str(row.get("status") or "unknown")[:32],
                "macs": self._interfaces(config),
            }

        # Config is a per-guest endpoint. Bound concurrency so larger clusters do
        # not turn discovery into thousands of sequential round trips.
        if not selected:
            return []
        with ThreadPoolExecutor(max_workers=min(8, len(selected)), thread_name_prefix="pve-inventory") as pool:
            guests = list(pool.map(read_guest, selected))
        return guests


class VMwareProvider:
    """Read-only VMware inventory provider for standalone ESXi and vCenter."""

    def __init__(self, host: str, username: str, password: str, verify_tls: bool = True,
                 timeout: float = 12.0):
        raw_host = str(host or "").strip()
        if "%" in raw_host:
            raise ValueError("Use an unscoped private IP address for the VMware API host.")
        try:
            address = ipaddress.ip_address(raw_host)
        except ValueError as exc:
            raise ValueError("VMware host must be a private or link-local IP address.") from exc
        private_networks = (
            ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"),
        )
        if (not (address.is_link_local or any(network.version == address.version and address in network for network in private_networks))
                or address.is_loopback or address.is_multicast or address.is_unspecified or address.is_reserved):
            raise ValueError("VMware host must be a private or link-local IP address.")
        username = str(username or "").strip()
        password = str(password or "")
        if not username or len(username) > 256 or any(ord(c) < 32 for c in username):
            raise ValueError("Enter a valid VMware read-only username.")
        if not password or len(password) > 512 or any(ord(c) < 32 for c in password):
            raise ValueError("Enter the VMware account password.")
        self.host = str(address)
        self.username = username
        self.password = password
        self.verify_tls = bool(verify_tls)
        self.timeout = max(3.0, min(float(timeout), 30.0))

    @staticmethod
    def _macs(devices) -> list[dict]:
        found = []
        for device in devices or []:
            raw = str(getattr(device, "macAddress", "") or "").lower().replace("-", ":")
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", raw):
                continue
            backing = getattr(device, "backing", None)
            port = getattr(backing, "port", None)
            found.append({
                "mac": raw,
                "interface": str(getattr(device, "deviceInfo", None).label
                                  if getattr(device, "deviceInfo", None) else "")[:64],
                "network": str(getattr(backing, "deviceName", "") or "")[:128],
                "network_id": str(getattr(port, "portgroupKey", "") or "")[:128],
            })
        # A VM can expose multiple devices with the same MAC in malformed inventory.
        unique = {}
        for item in found:
            unique.setdefault(item["mac"], item)
        return list(unique.values())

    def inventory(self) -> list[dict]:
        """Read VM configuration and runtime state in a bounded PropertyCollector request."""
        try:
            from pyVim.connect import Disconnect, SmartConnect
            from pyVmomi import vim
        except ImportError as exc:
            raise HypervisorError("VMware support requires the optional pyvmomi package. Install it in LanPulse's virtual environment with: pip install "pyvmomi>=8.0.3.0,<9".") from exc

        context = ssl.create_default_context() if self.verify_tls else ssl._create_unverified_context()
        service = None
        view = None
        try:
            service = SmartConnect(host=self.host, user=self.username, pwd=self.password,
                                   port=443, sslContext=context,
                                   httpConnectionTimeout=self.timeout)
            content = service.RetrieveContent()
            api_type = str(getattr(getattr(content, "about", None), "apiType", "") or "")[:32]
            view = content.viewManager.CreateContainerView(content.rootFolder, [vim.VirtualMachine], True)
            traversal = vim.PropertyCollector.TraversalSpec(
                name="containerView", path="view", skip=False, type=vim.view.ContainerView)
            object_spec = vim.PropertyCollector.ObjectSpec(obj=view, skip=True, selectSet=[traversal])
            property_spec = vim.PropertyCollector.PropertySpec(
                type=vim.VirtualMachine, all=False,
                pathSet=["name", "config.name", "config.instanceUuid", "config.uuid",
                         "config.guestFullName", "config.guestId", "config.hardware.device",
                         "config.datastoreUrl", "runtime.powerState", "runtime.host.name",
                         "summary.guest.ipAddress"])
            filter_spec = vim.PropertyCollector.FilterSpec(objectSet=[object_spec], propSet=[property_spec])
            options = vim.PropertyCollector.RetrieveOptions(maxObjects=2000)
            page = content.propertyCollector.RetrievePropertiesEx(specSet=[filter_spec], options=options)
            objects = []
            while page:
                objects.extend(getattr(page, "objects", []) or [])
                if len(objects) >= 2000:
                    break
                token = getattr(page, "token", None)
                if not token:
                    break
                page = content.propertyCollector.ContinueRetrievePropertiesEx(token=token)
            guests = []
            for item in objects[:2000]:
                props = {str(prop.name): prop.val for prop in (getattr(item, "propSet", []) or [])}
                config = props.get("config")
                hardware = getattr(config, "hardware", None)
                datastore_urls = getattr(config, "datastoreUrl", []) or []
                datastore_names = sorted({
                    str(getattr(ds, "name", "") or "").strip()
                    for ds in datastore_urls if str(getattr(ds, "name", "") or "").strip()
                })[:64]
                guests.append({
                    "provider": "vmware",
                    "host": self.host,
                    "api_type": api_type,
                    "name": str(props.get("name") or getattr(config, "name", "") or "VM")[:128],
                    "uuid": str(getattr(config, "instanceUuid", "") or getattr(config, "uuid", "") or "")[:128],
                    "kind": "vm",
                    "status": str(props.get("runtime.powerState") or "unknown")[:32],
                    "guest_os": str(getattr(config, "guestFullName", "") or getattr(config, "guestId", ""))[:128],
                    "guest_ip": str(props.get("summary.guest.ipAddress") or "")[:64],
                    "hypervisor_name": str(props.get("runtime.host.name") or "")[:128],
                    "macs": self._macs(getattr(hardware, "device", [])),
                    "datastores": datastore_names,
                })
            return guests
        except HypervisorError:
            raise
        except Exception as exc:
            text = str(exc).lower()
            kind = exc.__class__.__name__.lower()
            if "invalidlogin" in kind or "notauthenticated" in kind or "authentication" in text:
                raise HypervisorError("VMware rejected the username or password.") from exc
            if "certificate" in kind or "ssl" in kind or "tls" in kind or "certificate" in text:
                raise HypervisorError("VMware TLS verification failed. Check the host certificate or explicitly disable verification for a trusted self-signed certificate.") from exc
            raise HypervisorError(f"Could not read VMware inventory from {self.host} ({exc.__class__.__name__}).") from exc
        finally:
            if view is not None:
                try:
                    view.Destroy()
                except Exception:
                    pass
            if service is not None:
                try:
                    Disconnect(service)
                except Exception:
                    pass
