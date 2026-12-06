# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Network inventory and safe multi-network discovery primitives.

This module describes what the host can see and distinguishes directly attached
networks (where ARP is valid) from routed networks (which require IP discovery).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from collections import defaultdict

log = logging.getLogger("lanpulse.networks")


def _lan_network(value: str):
    """Normalize RFC1918/IPv6 ULA networks; reject public and documentation space."""
    try:
        net = ipaddress.ip_network(str(value), strict=False)
    except (TypeError, ValueError):
        return None
    allowed = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if net.version == 4 else ("fc00::/7",)
    return net if any(net.subnet_of(ipaddress.ip_network(c)) for c in allowed) else None


def _iface_up(row: dict) -> bool:
    flags = {str(x).upper() for x in row.get("flags", [])}
    return "UP" in flags and row.get("operstate", "UP").upper() not in ("DOWN", "LOWERLAYERDOWN")


def _stable_id(iface: str, cidr: str) -> str:
    return "net-" + hashlib.sha256(f"{iface}|{cidr}".encode()).hexdigest()[:12]


def discover_networks(addresses, routes, manual=()) -> dict:
    """Build a deterministic inventory from iproute2 JSON address and route data.

    Each interface/CIDR pair stays distinct, even when CIDRs overlap or match.
    Manual entries may be strings or dicts with cidr, iface, name, and gateway.
    """
    if isinstance(addresses, str):
        addresses = json.loads(addresses or "[]")
    if isinstance(routes, str):
        routes = json.loads(routes or "[]")
    addresses = addresses if isinstance(addresses, list) else []
    routes = routes if isinstance(routes, list) else []
    items = {}
    gateways = defaultdict(list)

    for route in routes:
        if not isinstance(route, dict):
            continue
        iface = str(route.get("dev") or "")
        if not iface:
            continue
        gateway = route.get("gateway")
        if route.get("dst") in (None, "default", "0.0.0.0/0", "::/0") and gateway:
            try:
                metric = int(route.get("metric", 0))
            except (TypeError, ValueError):
                metric = 0
            gateways[iface].append((metric, str(gateway)))

    def add(iface, net, kind, local_ip="", gateway="", name="", source=""):
        key = (iface, str(net))
        item = items.get(key)
        if item is None:
            item = {"id": _stable_id(iface, str(net)), "name": name or f"{iface or 'Manual'} · {net}",
                    "cidr": str(net), "iface": iface, "gateway": gateway, "local_ip": local_ip,
                    "kind": kind, "scan_method": "arp" if kind == "direct" else "routed",
                    "source": source or kind}
            items[key] = item
        else:
            if local_ip and not item["local_ip"]:
                item["local_ip"] = local_ip
            if gateway and not item["gateway"]:
                item["gateway"] = gateway
            if kind == "direct":
                item.update(kind="direct", scan_method="arp", source="interface")
        return item

    for row in addresses:
        if not isinstance(row, dict) or not _iface_up(row):
            continue
        iface = str(row.get("ifname") or "")
        if not iface or iface == "lo":
            continue
        for info in row.get("addr_info", []):
            if not isinstance(info, dict) or info.get("scope") == "host":
                continue
            family, local, prefix = info.get("family"), str(info.get("local") or ""), info.get("prefixlen")
            if family not in ("inet", "inet6") or not local or prefix is None:
                continue
            try:
                ipif = ipaddress.ip_interface(f"{local}/{int(prefix)}")
            except (TypeError, ValueError):
                continue
            net = _lan_network(str(ipif.network))
            if net is None or ipif.ip.is_link_local:
                continue
            choices = sorted(gateways.get(iface, []), key=lambda x: x[0])
            add(iface, net, "direct", str(ipif.ip), choices[0][1] if choices else "", source="interface")

    for route in routes:
        if not isinstance(route, dict) or route.get("type", "unicast") != "unicast":
            continue
        iface, dst = str(route.get("dev") or ""), route.get("dst")
        if not iface or dst in (None, "default", "0.0.0.0/0", "::/0"):
            continue
        try:
            raw = ipaddress.ip_network(str(dst), strict=False)
        except ValueError:
            continue
        net = _lan_network(str(raw))
        if net is None or net.prefixlen == net.max_prefixlen:
            continue
        if (iface, str(net)) not in items:
            add(iface, net, "routed", gateway=str(route.get("gateway") or ""), source="route")

    for entry in manual or ():
        if isinstance(entry, str):
            entry = {"cidr": entry}
        if not isinstance(entry, dict):
            continue
        net = _lan_network(entry.get("cidr", ""))
        if net is None:
            continue
        iface = str(entry.get("iface") or "")
        item = add(iface, net, "manual", gateway=str(entry.get("gateway") or ""),
                   name=str(entry.get("name") or ""), source="manual")
        item["manual"] = True

    result = sorted(items.values(), key=lambda x: (x["iface"], x["cidr"], x["id"]))
    conflicts = []
    for i, left in enumerate(result):
        a = ipaddress.ip_network(left["cidr"])
        for right in result[i + 1:]:
            b = ipaddress.ip_network(right["cidr"])
            if left["id"] != right["id"] and a.version == b.version and a.overlaps(b):
                conflicts.append({"networks": [left["id"], right["id"]], "cidrs": [left["cidr"], right["cidr"]],
                                  "interfaces": [left["iface"], right["iface"]],
                                  "kind": "duplicate" if a == b else "overlap",
                                  "message": "Same CIDR is present on multiple interfaces" if a == b else
                                  "Network CIDRs overlap; keep their interface identities separate"})
    return {"networks": result, "conflicts": conflicts}


def discover_host_networks(timeout=5) -> dict:
    """Read current host addresses and routes using iproute2 JSON output."""
    import subprocess

    def read(args):
        try:
            p = subprocess.run(["ip", "-j", *args], capture_output=True, text=True, timeout=timeout, check=False)
            if p.returncode:
                log.warning("Could not read network state with ip %s: %s", " ".join(args), p.stderr.strip())
                return []
            return json.loads(p.stdout or "[]")
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            log.warning("Could not read network state with ip %s: %s", " ".join(args), exc)
            return []

    return discover_networks(read(["addr", "show"]), read(["route", "show", "table", "main"]))


def routed_ip_sweep(cidr: str, network_id: str, iface: str = "", timeout: int = 300, max_addresses: int = 16384) -> dict:
    """Discover live IPv4 hosts over an existing route; never sends ARP across a router.

    Nmap chooses the kernel route for the target CIDR. Results without a MAC are keyed by
    network ID plus IP so identical RFC1918 addresses on separate segments stay distinct.
    """
    import subprocess
    import xml.etree.ElementTree as ET

    net = _lan_network(str(cidr))
    if net is None or net.version != 4 or net.num_addresses > max_addresses:
        raise ValueError(f"Routed scan range must be private IPv4 and contain at most {max_addresses} addresses.")
    if not network_id or len(str(network_id)) > 64:
        raise ValueError("A valid network identity is required for routed discovery.")
    command = ["nmap", "-sn", "-n", "--max-retries", "1", "--host-timeout", "10s"]
    if iface:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", str(iface)):
            raise ValueError("Invalid interface name for routed discovery.")
        command.extend(["-e", str(iface)])
    command.extend(["-oX", "-", str(net)])
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError("Nmap is required for routed IP discovery.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Routed discovery of {net} exceeded {timeout} seconds.") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "no diagnostic output").strip()[-300:]
        raise RuntimeError(f"Nmap exited with status {proc.returncode} while discovering {net}: {detail}")
    try:
        root = ET.fromstring(proc.stdout or "")
    except ET.ParseError as exc:
        detail = (proc.stderr or proc.stdout or "no XML output").strip()[-300:]
        raise RuntimeError(f"Nmap could not complete routed discovery of {net}: {detail}") from exc
    found = {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip, mac = "", ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr", "").upper()
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if parsed not in net:
            continue
        key = mac if mac else f"IP-{network_id}-{parsed}"
        found[key] = {"mac": mac, "ip": str(parsed), "rtt": None, "network_id": str(network_id)}
    return found
