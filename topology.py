# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Network topology: who is connected to what.

LanPulse can see every device's address but not, by itself, which switch port or access point it hangs off. This module
builds that picture from the best source available, in this order:
  1. a manual choice you made for a device (works with any router or switch),
  2. UniFi, when a gateway is configured: it reports each client's access point or switch port, Wi-Fi details,
     VLANs, and each switch's and access point's uplink,
  3. where UniFi last saw it, for a device UniFi doesn't list right now (switched off or asleep),
  4. a sensible default: everything else hangs off the gateway.
Virtual machines are placed under their host when an API confirms the guest NIC and host relationship (Proxmox
or VMware), or when conservative network-card and switch-port evidence identifies a single unambiguous host.
API-confirmed placement takes precedence over heuristics; manual choices always win.
Devices are also grouped into zones (VLANs or subnets). Nothing here changes anything on your network.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import json
import logging
import threading
import time
from pathlib import Path

log = logging.getLogger("lanpulse.topology")

ZONE_COLORS = ["#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#f472b6", "#fb923c", "#2dd4bf", "#f87171", "#60a5fa", "#c084fc"]
RADIO_BAND = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz", "ax": "6 GHz"}
INFRA_KINDS = ("gateway", "switch", "ap")
ROLES = ("auto", "gateway", "switch", "ap", "host", "client")
# A virtual machine's network card carries its hypervisor's address prefix, so a VM can be told apart from a real machine.
VM_OUI = {"BC:24:11": "Proxmox", "52:54:00": "KVM", "00:0C:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware",
          "00:15:5D": "Hyper-V", "08:00:27": "VirtualBox", "00:16:3E": "Xen"}
# The hypervisor each VM platform runs on, as a host's name, vendor or open ports give it away
HOST_HINTS = {"Proxmox": (("proxmox", "pve"), {8006}), "KVM": (("proxmox", "pve", "kvm", "unraid", "truenas"), {8006}),
              "VMware": (("esxi", "vmware", "vsphere"), {902}), "Hyper-V": (("hyper-v", "hyperv"), set()),
              "VirtualBox": ((), set()), "Xen": (("xenserver", "xcp-ng"), set())}


def vm_platform(mac) -> str:
    """'Proxmox', 'VMware'... when this address belongs to a virtual machine's network card, else ''."""
    return VM_OUI.get(norm_mac(mac)[:8], "")


def host_platforms(d: dict) -> set:
    """The VM platforms a device looks like it hosts, from its name, vendor, OS and open ports."""
    text = " ".join(str(d.get(k) or "") for k in ("label", "name", "hostname", "vendor", "os", "model")).lower()
    ports = {p.get("port") if isinstance(p, dict) else p for p in (d.get("ports") or [])}
    return {plat for plat, (words, pp) in HOST_HINTS.items() if any(w in text for w in words) or ports & pp}

def infrastructure_kind(d: dict, snmp_record: dict | None = None) -> str:
    """Conservative vendor-neutral role hints for infrastructure outside the UniFi controller."""
    text = " ".join(str(d.get(k) or "") for k in ("label", "name", "hostname", "vendor", "model", "type")).lower()
    dtype = str(d.get("type") or "").lower()
    if dtype in ("ap", "access_point", "access-point", "wireless-ap"):
        return "ap"
    if dtype in ("switch", "bridge", "network_switch"):
        return "switch"
    # Require an explicit TP-Link vendor identity. A device merely named "Archer"
    # (or carrying a user-assigned alias) must not be reclassified as an AP.
    if ("tp-link" in text or "tplink" in text) and any(
        token in text for token in ("archer", "access point", "wireless ap", "wifi ap")
    ):
        return "ap"
    if any(token in text for token in ("powerconnect", "dell networking", "force10", "n2024", "n2048", "n3024", "n3048", "s4048")):
        return "switch"
    # A managed bridge with forwarding entries and LLDP neighbours is strong switch evidence.
    if snmp_record and (snmp_record.get("lldp") or snmp_record.get("fdb")):
        if snmp_record.get("lldp") or len(snmp_record.get("fdb") or []) > 1:
            return "switch"
    return ""
MEDIA = ("auto", "wired", "wifi")


def norm_mac(m) -> str:
    return (m or "").strip().upper().replace("-", ":")


def _color_for(name: str) -> str:
    return ZONE_COLORS[int(hashlib.md5(name.encode()).hexdigest(), 16) % len(ZONE_COLORS)]


def _signal_quality(dbm) -> str:
    if dbm is None:
        return ""
    return "good" if dbm >= -60 else "fair" if dbm >= -70 else "poor"

def _relationship_assessment(node: dict) -> tuple[str, str]:
    """Return a conservative confidence label and human-readable evidence for a parent link."""
    source = str(node.get("source") or "inferred")
    link = node.get("link") or {}
    if source == "manual":
        return "high", "Parent selected manually"
    if node.get("hypervisor_relationship"):
        provider = str(node["hypervisor_relationship"].get("provider") or "hypervisor").lower()
        provider = "VMware vSphere" if provider == "vmware" else "Proxmox" if provider == "proxmox" else provider.title()
        return "high", f"Physical attachment retained; guest-to-host ownership confirmed by the {provider} API"
    if source == "unifi":
        return "high", "Attachment reported by the UniFi controller"
    if source == "snmp":
        return "high", "Matched LLDP neighbor or switch forwarding-database entry"
    if source == "proxmox":
        return "high", "Guest virtual NIC MAC and host relationship reported by the Proxmox API"
    if source == "vmware":
        return "high", "Guest virtual NIC MAC and ESXi host relationship reported by the VMware vSphere API"
    if source == "vm":
        how = link.get("how")
        if how == "port":
            return "medium", "Virtual NIC address prefix matched devices sharing the hypervisor's switch port"
        if how == "platform-bridge":
            return "medium", "Virtual NIC shared a switch port with an IP-less bridge identity, and one known host for this platform was detected"
        if how == "platform-bridge-api":
            return "medium", "Proxmox API identified the host node; the VM NIC shares a switch port with an IP-less bridge identity"
        return "medium", "Virtual NIC address prefix matched the only detected host for this platform"
    if source == "behind":
        return "medium", "One third-party AP or switch shared an upstream controller port with these clients"
    if source == "remembered":
        return "low", "Previously observed attachment; no current attachment evidence is available"
    return "low", "No direct attachment evidence; shown under the gateway as a fallback"


def _apply_snmp_host_rates(node: dict, host_rates: dict | None) -> None:
    """Apply configured host IF-MIB counters even when UniFi also knows this client."""
    if not host_rates:
        return
    node["rate"] = host_rates.get("rate_bps")
    node["rate_dn"] = host_rates.get("rx_bps")
    node["rate_up"] = host_rates.get("tx_bps")
    node["traffic_source"] = "snmp-if-mib"
    node["traffic_interfaces"] = host_rates.get("interfaces", [])


class Topology:
    def __init__(self, nm, path: Path):
        self.nm = nm
        self.path = Path(path)
        self.lock = threading.Lock()
        self.state = {"manual": {}, "zones": [], "log": [], "last_parent": {}}
        self.unifi: dict = {}
        self.unifi_status: dict = {"configured": False, "ok": False, "error": "", "t": 0}
        self.snmp: dict = {}
        self.snmp_rates: dict = {}
        self.hypervisors: list[dict] = []
        self.hypervisor_status: dict = {"configured": False, "ok": False, "error": "", "t": 0, "guests": 0}
        self.snmp_status: dict = {"configured": False, "ok": False, "error": "", "t": 0, "hosts": 0, "links": 0}
        try:
            self.state.update(json.loads(self.path.read_text()))
        except Exception:
            pass

    # ------------------------------------------------------------------ persistence
    def _save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state))
            tmp.replace(self.path)
        except Exception:
            log.exception("could not save topology")

    def set_manual(self, dev_id: str, parent: str = "", role: str = "auto", medium: str = "auto", zone: str = ""):
        if role not in ROLES or medium not in MEDIA:
            raise ValueError("Unknown role or connection type.")
        parent, zone = str(parent or "")[:64], str(zone or "")[:40]
        with self.lock:
            if parent == dev_id:
                raise ValueError("A device can't connect to itself.")
            if (parent or "") in ("", "auto") and role == "auto" and medium == "auto" and not zone:
                self.state["manual"].pop(dev_id, None)
            else:
                self.state["manual"][dev_id] = {"parent": "" if parent == "auto" else parent, "role": role,
                                                "medium": medium, "zone": zone}
            self._save()

    def set_zones(self, zones: list):
        out = []
        for z in zones[:40]:
            if not isinstance(z, dict):
                continue
            name = str(z.get("name", "")).strip()[:40]
            try:
                net = str(ipaddress.ip_network(str(z.get("cidr", "")).strip(), strict=False))
            except ValueError:
                continue
            if name:
                col = str(z.get("color") or "")
                out.append({"cidr": net, "name": name,
                            "color": col if re.fullmatch(r"#[0-9A-Fa-f]{6}", col) else _color_for(name)})
        with self.lock:
            self.state["zones"] = out
            self._save()

    def set_unifi(self, data: dict | None, error: str = "", configured: bool = True):
        with self.lock:
            if data is not None:
                self.unifi = data
            self.unifi_status = {"configured": configured, "ok": data is not None and not error, "error": error, "t": time.time(),
                                 "devices": len((data or {}).get("devices", [])), "clients": len((data or {}).get("clients", []))}

    def set_snmp(self, data: dict, status: dict):
        with self.lock:
            self.snmp = data or {}
            self.snmp_status = dict(status)

    def set_snmp_rates(self, rates: dict):
        with self.lock:
            self.snmp_rates = rates or {}

    def set_hypervisors(self, inventory: list[dict] | None, status: dict | None = None):
        with self.lock:
            if inventory is not None:
                self.hypervisors = inventory
            if status is not None:
                self.hypervisor_status = dict(status)

    def _snmp_parents(self, nodes: dict, by_mac: dict, gateway) -> dict:
        """Resolve links from LLDP plus the most downstream unambiguous FDB observation.

        LLDP neighbors are matched by chassis MAC, network-address chassis ID, or a unique
        system name. FDB MACs seen on multiple switches are assigned to the deepest LLDP
        neighbor; equal-depth conflicts remain unresolved rather than being guessed.
        """
        data = self.snmp or {}
        if not data:
            return {}
        ip_candidates: dict[str, list[str]] = {}
        for nid, node in nodes.items():
            address = str(node.get("ip") or "").strip()
            if address:
                ip_candidates.setdefault(address, []).append(nid)
        by_ip = {address: ids[0] for address, ids in ip_candidates.items() if len(ids) == 1}
        names: dict[str, list[str]] = {}
        for nid, node in nodes.items():
            label = str(node.get("name") or "").strip().lower().rstrip(".")
            if label:
                names.setdefault(label, []).append(nid)
        by_name = {name: ids[0] for name, ids in names.items() if len(ids) == 1}

        edges: dict[str, dict[str, dict]] = {}
        lldp_ports: set[tuple[str, str]] = set()
        for ip, host in data.items():
            a = by_ip.get(ip)
            if not a:
                continue
            for record in host.get("lldp", []):
                local_port = str(record.get("local_port") or "")
                if local_port:
                    lldp_ports.add((a, local_port))
                b = by_ip.get(str(record.get("chassis_ip") or ""))
                if not b:
                    b = by_mac.get(norm_mac(record.get("chassis_mac")))
                if not b:
                    remote_name = str(record.get("sys_name") or "").strip().lower().rstrip(".")
                    b = by_name.get(remote_name)
                if not b or b == a:
                    continue
                edges.setdefault(a, {})[b] = {
                    "local_port": local_port,
                    "remote_port": str(record.get("port_id") or ""),
                    "remote_name": str(record.get("sys_name") or ""),
                }
                edges.setdefault(b, {}).setdefault(a, {
                    "local_port": str(record.get("port_id") or ""),
                    "remote_port": local_port,
                    "remote_name": nodes[a].get("name", ""),
                })

        out: dict[str, tuple] = {}
        depth: dict[str, int] = {}
        if gateway in nodes:
            seen, queue = {gateway}, [gateway]
            depth[gateway] = 0
            while queue:
                cur = queue.pop(0)
                for nxt, edge in edges.get(cur, {}).items():
                    if nxt in seen:
                        continue
                    seen.add(nxt)
                    depth[nxt] = depth[cur] + 1
                    queue.append(nxt)
                    link = {"medium": "wired", "port": edge.get("local_port") or None,
                            "evidence": "lldp"}
                    if edge.get("remote_port"):
                        link["remote_port"] = edge["remote_port"]
                    if edge.get("remote_name"):
                        link["neighbor"] = edge["remote_name"]
                    out[nxt] = (cur, link)

        candidates: dict[str, list[tuple[int, str, dict]]] = {}
        for ip, host in data.items():
            sw = by_ip.get(ip)
            if not sw:
                continue
            for record in host.get("fdb", []):
                nid = by_mac.get(norm_mac(record.get("mac")))
                port = str(record.get("port") or "")
                if not nid or nid == sw or not port or (sw, port) in lldp_ports:
                    continue
                if nodes[nid]["kind"] in ("switch", "ap", "gateway") and nid in edges:
                    continue
                link = {"medium": "wired", "port": port, "evidence": "fdb"}
                if record.get("vlan") is not None:
                    link["vlan"] = record["vlan"]
                candidates.setdefault(nid, []).append((depth.get(sw, -1), sw, link))

        for nid, found in candidates.items():
            best_depth = max(item[0] for item in found)
            best = {(sw, link.get("port")) for dep, sw, link in found if dep == best_depth}
            if len(best) != 1:
                continue
            sw, _port = next(iter(best))
            link = next(link for dep, candidate_sw, link in found
                        if dep == best_depth and candidate_sw == sw)
            out[nid] = (sw, link)
        return out

    # ------------------------------------------------------------------ build
    def _place_vms(self, nodes: dict, devs: dict, manual: dict, gateway, inventory=None) -> None:
        """Place guests using API evidence first, then conservative network heuristics."""
        _place_vms_impl(nodes, devs, manual, gateway, inventory)

    def build(self) -> dict:
        devs = {d["id"]: d for d in self.nm.devices.values()}
        by_mac = {norm_mac(d.get("mac")): d["id"] for d in devs.values() if d.get("mac")}
        u = self.unifi or {}
        ud = {norm_mac(x.get("mac")): x for x in u.get("devices", []) if x.get("mac")}
        uc = {norm_mac(x.get("mac")): x for x in u.get("clients", []) if x.get("mac")}
        # Discovery may identify a device by MAC before its own scan has learned
        # an address. Preserve UniFi's controller-reported client/infrastructure
        # IP so the topology and hypervisor endpoint matching use the same device.
        for device_id, device in list(devs.items()):
            mac = norm_mac(device.get("mac"))
            reported_ip = (uc.get(mac) or {}).get("ip") or (ud.get(mac) or {}).get("ip")
            if device.get("ip") or not reported_ip:
                continue
            try:
                reported_ip = str(ipaddress.ip_address(str(reported_ip).strip()))
            except ValueError:
                continue
            devs[device_id] = {**device, "ip": reported_ip}
        nets = u.get("networks", [])
        manual = self.state.get("manual", {})
        remembered = self.state.get("last_parent", {})

        gateway = next((d["id"] for d in devs.values() if d.get("is_gateway")), None)
        nodes: dict[str, dict] = {}

        def zone_of(d, uclient):
            m = manual.get(d["id"], {}).get("zone")
            if m:
                return m
            if uclient:
                nm_ = uclient.get("network") or ""
                if nm_:
                    return nm_
            try:
                ip = ipaddress.ip_address(d.get("ip", ""))
            except ValueError:
                return ""
            for z in self.state.get("zones", []):
                if ip in ipaddress.ip_network(z["cidr"]):
                    return z["name"]
            for n in nets:
                try:
                    if ip in ipaddress.ip_network(n.get("ip_subnet", ""), strict=False):
                        return n.get("name", "")
                except ValueError:
                    continue
            return ""

        for d in devs.values():
            mac = norm_mac(d.get("mac"))
            uinfra, uclient = ud.get(mac), uc.get(mac)
            role = manual.get(d["id"], {}).get("role", "auto")
            if role != "auto":
                kind = role
            elif d.get("id") == gateway:
                kind = "gateway"
            elif uinfra:
                t = str(uinfra.get("type", ""))
                kind = "ap" if t == "uap" else "switch" if t == "usw" else "gateway" if t in ("ugw", "udm", "uxg", "udr") else "client"
            elif (infra_kind := infrastructure_kind(d, self.snmp.get(str(d.get("ip") or "")))) :
                kind = infra_kind
            elif d.get("type") == "router":
                kind = "gateway" if not gateway else "client"
            else:
                kind = "client"
            if uinfra and uinfra.get("name") and not d.get("name"):
                d = {**d, "name": uinfra["name"]}      # the alias set in UniFi beats a vendor name
            nodes[d["id"]] = {"id": d["id"], "kind": kind, "name": self.nm.label(d), "ip": d.get("ip", ""), "mac": d.get("mac", ""),
                              "vendor": d.get("vendor", ""), "type": d.get("type", "unknown"), "online": (uinfra.get("state", 1) == 1) if uinfra else bool(d.get("online")),
                              "model": (uinfra or {}).get("model", "") or d.get("model", ""), "zone": zone_of(d, uclient),
                              "parent": None, "link": {}, "extra": {}, "source": "inferred", "first_seen": d.get("first_seen", 0),
                              "last_seen": d.get("last_seen", 0)}

        # UniFi infrastructure that LanPulse hasn't discovered itself still belongs on the map
        for mac, x in ud.items():
            if mac in by_mac:
                continue
            gid = "u:" + mac
            t = str(x.get("type", ""))
            kind = "ap" if t == "uap" else "switch" if t == "usw" else "gateway" if t in ("ugw", "udm", "uxg", "udr") else "client"
            nodes[gid] = {"id": gid, "kind": kind, "name": x.get("name") or x.get("model") or mac, "ip": x.get("ip", ""), "mac": mac,
                          "vendor": "Ubiquiti", "type": "ap" if kind == "ap" else "switch" if kind == "switch" else "router",
                          "online": x.get("state", 1) == 1, "model": x.get("model", ""), "zone": "", "parent": None, "link": {},
                          "extra": {}, "source": "unifi", "first_seen": 0, "last_seen": 0, "ghost": True}
            by_mac[mac] = gid

        # UniFi's client table is itself a discovery source. Keep clients visible even when
        # LanPulse's independent LAN scan has not found them (sleeping Wi-Fi clients,
        # filtered ICMP, isolated VLANs, etc.). MAC is the stable identity in this view.
        for mac, x in uc.items():
            if mac in by_mac:
                continue
            gid = "u:c:" + mac
            ip = str(x.get("ip") or "")
            name = str(x.get("name") or x.get("hostname") or x.get("display_name") or ip or mac)
            d = {"id": gid, "mac": mac, "ip": ip, "name": name, "hostname": x.get("hostname", ""),
                 "vendor": x.get("oui") or x.get("vendor") or "", "type": "unknown", "online": True}
            nodes[gid] = {"id": gid, "kind": "client", "name": name, "ip": ip, "mac": mac,
                          "vendor": d["vendor"], "type": "client", "online": True,
                          "model": x.get("model", ""), "zone": zone_of(d, x), "parent": None, "link": {},
                          "extra": {}, "source": "unifi", "first_seen": x.get("first_seen", 0),
                          "last_seen": x.get("last_seen", 0), "ghost": True, "unifi_only": True}
            by_mac[mac] = gid

        # No gateway flagged by LanPulse's scan? Find it another way so the map always has a root.
        if gateway is None or gateway not in nodes:
            gw_ip = ""
            try:
                gw_ip = str((getattr(self.nm, "net", None) or {}).get("gateway") or "")
            except Exception:
                pass
            pick = (next((i for i, n in nodes.items() if gw_ip and n["ip"] == gw_ip), None)
                    or next((i for i, n in nodes.items() if n["kind"] == "gateway"), None)
                    or next((i for i, n in nodes.items() if n["type"] == "router"), None))
            if pick is None and nodes:
                pick = "u:gateway"
                nodes[pick] = {"id": pick, "kind": "gateway", "name": "Gateway", "ip": gw_ip, "mac": "", "vendor": "", "type": "router",
                               "online": True, "model": "", "zone": "", "parent": None, "link": {}, "extra": {}, "source": "inferred",
                               "first_seen": 0, "last_seen": 0, "ghost": True}
            gateway = pick
            if gateway in nodes:
                nodes[gateway]["kind"] = "gateway"

        snmp_par = self._snmp_parents(nodes, by_mac, gateway)

        # ---- parents and links
        for nid, n in nodes.items():
            mac = norm_mac(n["mac"])
            man = manual.get(nid, {})
            uinfra, uclient = ud.get(mac), uc.get(mac)
            if n["kind"] == "gateway" and nid == gateway:
                n["parent"] = "__internet"
                for src in ((uinfra or {}).get("uplink"), (uinfra or {}).get("wan1")):    # the internet link, as the gateway sees it
                    wtx, wrx = _client_dirs(src or {})
                    if wtx is not None or wrx is not None:
                        n["uplink_tx"], n["uplink_rx"] = wtx, wrx
                        break
                continue
            parent = None
            if man.get("parent") and man["parent"] in nodes:
                parent = man["parent"]
                n["source"] = "manual"
            if parent is None and uclient:
                pm = norm_mac(uclient.get("ap_mac") if not uclient.get("is_wired") else uclient.get("sw_mac"))
                if pm in by_mac:
                    parent = by_mac[pm]
                    n["source"] = "unifi"
                wired = bool(uclient.get("is_wired"))
                n["rate"] = _client_rate(uclient)
                n["rate_tx"], n["rate_rx"] = _client_dirs(uclient)
                if wired:
                    sw = ud.get(pm) or {}
                    port = uclient.get("sw_port")
                    # A switch port's counters are the whole port's. When several devices share one (a VM host, a small switch
                    # behind it) that total belongs to none of them in particular, so it is not shown as theirs.
                    sharing = sum(1 for c in uc.values() if c.get("is_wired") and norm_mac(c.get("sw_mac")) == pm and c.get("sw_port") == port)
                    speed = None
                    port_dn = port_up = None
                    for p in sw.get("port_table", []) or []:
                        if p.get("port_idx") == port:
                            speed = p.get("speed")
                            # a switch port counts from the switch's side, so sent out the port is this device's download
                            ptx, prx = _client_dirs(p)
                            if sharing <= 1 and (ptx is not None or prx is not None):
                                n["rate_dn"], n["rate_up"] = ptx, prx
                            elif ptx is not None or prx is not None:
                                port_dn, port_up = ptx, prx      # shared: kept as the port's total, never as this device's own
                    n["link"] = {"medium": "wired", "port": port, "speed": speed or uclient.get("wired_rate_mbps"), "shared": sharing if sharing > 1 else 0,
                                 "port_dn": port_dn, "port_up": port_up}
                    if not n.get("rate") and sharing <= 1:
                        for p in sw.get("port_table", []) or []:
                            if p.get("port_idx") == port:
                                n["rate"] = _client_rate(p) or n.get("rate")
                else:
                    sig = uclient.get("signal") if uclient.get("signal") is not None else uclient.get("rssi")
                    n["link"] = {"medium": "wifi", "ssid": uclient.get("essid", ""), "band": RADIO_BAND.get(uclient.get("radio", ""), ""),
                                 "channel": uclient.get("channel"), "signal": sig, "quality": _signal_quality(sig),
                                 "tx": uclient.get("tx_rate"), "rx": uclient.get("rx_rate"), "uptime": uclient.get("uptime")}
            if parent is None and uinfra:
                up = uinfra.get("uplink") or {}
                pm = norm_mac(up.get("uplink_mac"))
                if pm in by_mac:
                    parent = by_mac[pm]
                    n["source"] = "unifi"
                    wireless = up.get("type") == "wireless"
                    n["link"] = {"medium": "wifi" if wireless else "wired", "port": up.get("uplink_remote_port") or up.get("port_idx"),
                                 "speed": up.get("speed"), "mesh": wireless}
                    n["uplink_rate"] = _client_rate(up)
                    n["uplink_tx"], n["uplink_rx"] = _client_dirs(up)
            if parent is None and nid in snmp_par:
                parent, n["link"] = snmp_par[nid][0], {**snmp_par[nid][1]}
                n["source"] = "snmp"
            host_rates = self.snmp_rates.get(n.get("ip", ""))
            _apply_snmp_host_rates(n, host_rates)
            if man.get("medium") in ("wired", "wifi"):
                n["link"] = {**n["link"], "medium": man["medium"]}
            if parent is None and not uclient and not uinfra:
                # UniFi doesn't list it right now (switched off, asleep, out of range): keep it where UniFi last saw it rather
                # than hanging it off the gateway, which piled every absent device onto one crowded fan of cables
                prev = remembered.get(nid)
                if isinstance(prev, dict) and prev.get("s") in ("unifi", "snmp", "vm", "behind") and prev.get("p") in nodes and prev.get("p") != nid:
                    parent = prev["p"]
                    n["source"] = "remembered"
                    if prev.get("m") in ("wired", "wifi", "virtual") and not n["link"]:
                        n["link"] = {"medium": prev["m"]}
            if parent is None or parent == nid:
                parent = gateway or "__internet"
            n["parent"] = parent

        self._place_vms(nodes, devs, manual, gateway, self.hypervisors)
        _place_behind_impl(nodes, manual, ud, snmp_par)

        # break cycles: anything that doesn't reach the gateway is re-parented to it
        for nid, n in nodes.items():
            seen, cur = {nid}, n.get("parent")
            while cur in nodes:
                if cur in seen:
                    n["parent"] = gateway or "__internet"
                    n["source"] = "inferred"
                    break
                seen.add(cur)
                cur = nodes[cur].get("parent")

        # Keep relationship provenance visible after cycle repair so fallback links are never mislabeled.
        for node in nodes.values():
            node["relationship_confidence"], node["relationship_evidence"] = _relationship_assessment(node)

        # ---- infrastructure details
        kids: dict[str, int] = {}
        for n in nodes.values():
            kids[n["parent"]] = kids.get(n["parent"], 0) + 1
        for nid, n in nodes.items():
            mac = norm_mac(n["mac"])
            x = ud.get(mac)
            ex = {"clients": kids.get(nid, 0),
                  "vms": sum(1 for guest in nodes.values()
                             if (guest.get("hypervisor_relationship") or {}).get("host_id") == nid)}
            if x:
                ex.update(version=x.get("version", ""), uptime=x.get("uptime"), satisfaction=x.get("satisfaction"))
                if n["kind"] == "ap":
                    ex["radios"] = [{"band": RADIO_BAND.get(r.get("radio", ""), r.get("radio", "")), "channel": r.get("channel"),
                                     "clients": r.get("num_sta"), "power": r.get("tx_power"), "satisfaction": r.get("satisfaction")}
                                    for r in (x.get("radio_table_stats") or [])]
                    ex["ssids"] = sorted({v.get("essid") for v in (x.get("vap_table") or []) if v.get("essid")})
                if n["kind"] == "switch":
                    ports = x.get("port_table") or []
                    ex["ports_total"] = len(ports)
                    ex["ports_up"] = sum(1 for p in ports if p.get("up"))
                    ex["poe_watts"] = round(sum(float(p.get("poe_power") or 0) for p in ports), 1)
            # Preserve metadata added by provider enrichment before the
            # inventory summary is assembled (for example, Proxmox node identity).
            if isinstance(n.get("extra"), dict):
                ex.update(n["extra"])
            n["extra"] = ex

        # ---- zones
        zone_names = sorted({n["zone"] for n in nodes.values() if n["zone"]})
        zones = []
        for i, name in enumerate(zone_names):
            custom = next((z for z in self.state.get("zones", []) if z["name"] == name), None)
            vlan = next((nn.get("vlan") for nn in nets if nn.get("name") == name), None)
            zones.append({"name": name, "color": (custom or {}).get("color") or ZONE_COLORS[i % len(ZONE_COLORS)], "vlan": vlan,
                          "count": sum(1 for n in nodes.values() if n["zone"] == name)})

        # ---- change log: record when a device's parent differs from the last time we looked
        now = time.time()
        with self.lock:
            last = self.state.setdefault("last_parent", {})
            lg = self.state.setdefault("log", [])
            changed = False
            for nid, n in nodes.items():
                if n.get("ghost"):
                    continue
                prev = last.get(nid)
                old = prev.get("p") if isinstance(prev, dict) else prev
                old_src = prev.get("s") if isinstance(prev, dict) else "inferred"
                # only real moves are news: both the old and new attachment must come from UniFi, not a guess or a manual edit
                if old is not None and old != n["parent"] and n["online"] and old_src == "unifi" and n["source"] == "unifi":
                    po = nodes.get(old, {}).get("name", "?")
                    pn = nodes.get(n["parent"], {}).get("name", "the gateway")
                    roam = nodes.get(old, {}).get("kind") == "ap" and nodes.get(n["parent"], {}).get("kind") == "ap"
                    lg.append({"t": now, "kind": "roamed" if roam else "moved", "id": nid, "name": n["name"],
                               "text": f"{n['name']} {'roamed' if roam else 'moved'} from {po} to {pn}"})
                    changed = True
                if n["source"] == "remembered":
                    continue      # a remembered place is only ever read back, so the real sighting it came from is kept
                m = (n.get("link") or {}).get("medium", "")
                if old != n["parent"] or old_src != n["source"] or (isinstance(prev, dict) and prev.get("m", "") != m):
                    last[nid] = {"p": n["parent"], "s": n["source"], "m": m}
                    changed = True
            if len(lg) > 200:
                del lg[:-200]
            if changed:
                self._save()
            log_out = list(lg[-60:])

        day = now - 86400
        changes = sorted(
            [{"t": n["first_seen"], "kind": "new", "id": n["id"], "name": n["name"], "text": f"{n['name']} joined the network"}
             for n in nodes.values() if n["first_seen"] > day and not n.get("ghost")] +
            [{"t": n["last_seen"], "kind": "gone", "id": n["id"], "name": n["name"], "text": f"{n['name']} went offline"}
             for n in nodes.values() if not n["online"] and n["last_seen"] > day and not n.get("ghost")] +
            [e for e in log_out if e["t"] > now - 7 * 86400],
            key=lambda e: -e["t"])[:80]

        rates = any((n.get("rate") or 0) > 0 or (n.get("uplink_rate") or 0) > 0 for n in nodes.values())
        return {"nodes": list(nodes.values()), "zones": zones, "changes": changes, "gateway": gateway,
                "sources": {"unifi": self.unifi_status, "snmp": self.snmp_status, "hypervisors": self.hypervisor_status, "manual": len(manual), "rates": rates},
                "custom_zones": self.state.get("zones", [])}


def _place_vms_impl(nodes: dict, devs: dict, manual: dict, gateway, inventory=None) -> None:
    def plat(n):
        return vm_platform(n.get("mac"))

    def info(nid):        # what LanPulse knows about a device, plus the name it shows under (a UniFi alias, say)
        return {**(devs.get(nid) or {}), "label": nodes[nid]["name"], "model": nodes[nid].get("model", "")}

    def free(nid):        # placed by LanPulse, not by you, so it may be moved under its host
        choice = manual.get(nid) or {}
        return (not choice.get("parent") and choice.get("role", "auto") == "auto"
                and nodes[nid]["kind"] == "client" and nodes[nid].get("source") not in ("proxmox", "vmware"))

    def unverified_bridge_identity(nid):
        """A controller-only MAC with no IP is not enough evidence to identify a hypervisor."""
        node = nodes[nid]
        return node.get("source") == "unifi" and node.get("unifi_only") and not str(node.get("ip") or "").strip()

    def make_host(hid, vms, how):
        h = nodes[hid]
        if h["kind"] == "client":
            h["kind"] = "host"
        for v in vms:
            n = nodes[v]
            n["parent"], n["source"] = hid, "vm"
            n["link"] = {"medium": "virtual", "platform": plat(n), "how": how}
            for k in ("rate_dn", "rate_up"):    # a VM has no switch port of its own; the host's port is the host's
                n.pop(k, None)
        hl = h.get("link") or {}
        if hl.get("shared"):
            # the switch port is the host's cable; what goes through it is the host and its VMs together
            if hl.get("port_dn") is not None or hl.get("port_up") is not None:
                h["rate_dn"], h["rate_up"] = hl.get("port_dn"), hl.get("port_up")
            h["link"] = {**hl, "shared": 0, "port_dn": None, "port_up": None, "vms": len(vms)}

    # 0. API-confirmed Proxmox guest NICs. Resolve the host conservatively:
    # exact unique node-name match first; for a single-node inventory, use the
    # configured API endpoint IP. Never infer a multi-node cluster host from
    # the cluster endpoint alone.
    ip_matches: dict[str, list[str]] = {}
    for nid, device in devs.items():
        address = str((device or {}).get("ip") or "").strip()
        if address:
            ip_matches.setdefault(address, []).append(nid)
    by_ip = {address: ids[0] for address, ids in ip_matches.items() if len(ids) == 1}
    by_label: dict[str, list[str]] = {}
    for nid, node in nodes.items():
        for label in (node.get("name"), (devs.get(nid) or {}).get("hostname")):
            key = str(label or "").strip().lower().rstrip(".")
            if key:
                by_label.setdefault(key, []).append(nid)
    # Build all API-backed candidates before moving anything. A duplicated guest
    # MAC or conflicting host claims must remain unresolved, not be assigned to
    # whichever provider record happened to be processed first.
    guest_ids_by_mac: dict[str, list[str]] = {}
    for guest_id, guest in nodes.items():
        if not free(guest_id):
            continue
        guest_mac = norm_mac(guest.get("mac"))
        if guest_mac:
            guest_ids_by_mac.setdefault(guest_mac, []).append(guest_id)

    api_candidates: dict[str, list[tuple[str, str, dict, str]]] = {}
    proxmox_api_hosts: set[str] = set()
    for record in inventory or []:
        if not isinstance(record, dict) or record.get("provider") not in ("proxmox", "vmware"):
            continue
        provider = record["provider"]
        host_id = ""
        if provider == "proxmox":
            node_name = str(record.get("node") or "").strip().lower().rstrip(".")
            matches = list(dict.fromkeys(by_label.get(node_name, []))) if node_name else []
            if len(matches) == 1:
                host_id = matches[0]
            else:
                try:
                    cluster_node_count = int(record.get("cluster_node_count") or 0)
                except (TypeError, ValueError, OverflowError):
                    cluster_node_count = 0
                if cluster_node_count == 1:
                    host_id = by_ip.get(str(record.get("host") or ""), "")
        else:
            esxi_name = str(record.get("hypervisor_name") or "").strip().lower().rstrip(".")
            matches = list(dict.fromkeys(by_label.get(esxi_name, []))) if esxi_name else []
            if len(matches) == 1:
                host_id = matches[0]
            elif record.get("api_type") == "HostAgent":
                host_id = by_ip.get(str(record.get("host") or ""), "")
        if not host_id or host_id not in nodes:
            continue
        if provider == "proxmox":
            # The Proxmox API's node name is authoritative hostname evidence.
            # Use it when discovery only knows the host by its MAC/IP or a generic label;
            # preserve a meaningful user/controller alias otherwise.
            node_name = str(record.get("node") or "").strip()
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", node_name):
                host = nodes[host_id]
                host_mac = norm_mac(host.get("mac"))
                current_name = str(host.get("name") or "").strip()
                address_label = current_name == host_mac or current_name == str(host.get("ip") or "").strip()
                generic_label = current_name.lower() in {"server", "unknown", "device", "computer", "linux"}
                host["hostname"] = node_name
                host.setdefault("extra", {})["hypervisor"] = {"provider": "proxmox", "node": node_name}
                if not current_name or address_label or generic_label:
                    host["name"] = node_name
            if record.get("kind") == "host":
                nodes[host_id]["kind"] = "host"
                proxmox_api_hosts.add(host_id)
                continue
        guest_macs = {norm_mac(x.get("mac")) for x in (record.get("macs") or [])
                      if isinstance(x, dict) and x.get("mac")}
        matched_ids = set()
        for mac in guest_macs:
            guest_ids = guest_ids_by_mac.get(mac, [])
            if len(guest_ids) == 1 and guest_ids[0] != host_id:
                matched_ids.add(guest_ids[0])
        # VMware sometimes reports a guest IP but its virtual MAC is absent from
        # controller inventory. Use that IP only when it identifies one known device.
        if provider == "vmware" and not matched_ids:
            guest_ip = str(record.get("guest_ip") or "").strip()
            ip_guest = by_ip.get(guest_ip, "") if guest_ip else ""
            if ip_guest and ip_guest != host_id and free(ip_guest):
                matched_ids.add(ip_guest)
        for guest_id in matched_ids:
            api_candidates.setdefault(guest_id, []).append((host_id, provider, record, "mac" if any(guest_id in guest_ids_by_mac.get(mac, []) for mac in guest_macs) else "ip"))

    for guest_id, candidates in api_candidates.items():
        placements = {(host_id, provider) for host_id, provider, _record, _how in candidates}
        if len(placements) != 1:
            continue
        host_id, provider = next(iter(placements))
        record = candidates[0][2]
        guest = nodes[guest_id]
        if provider == "proxmox":
            # Preserve the established Proxmox parent model and behavior unchanged.
            guest["parent"], guest["source"] = host_id, provider
            guest["kind"] = "client"
            guest["link"] = {"medium": "virtual", "platform": "Proxmox", "how": "api",
                             "guest_name": str(record.get("name") or "")[:128],
                             "vmid": record.get("vmid"), "node": str(record.get("node") or "")[:64]}
            continue
        # Keep the established host-parent topology for API-confirmed guests.
        # Preserve the explicit ownership record for confidence and host VM counts.
        guest["parent"], guest["source"] = host_id, provider
        guest["kind"] = "client"
        guest["link"] = {"medium": "virtual", "platform": "VMware" if provider == "vmware" else "Proxmox",
                         "how": "api", "guest_name": str(record.get("name") or "")[:128]}
        guest["hypervisor_relationship"] = {
            "host_id": host_id, "provider": provider, "how": candidates[0][3],
            "guest_name": str(record.get("name") or "")[:128],
        }
        guest["hypervisor"] = {"host_id": host_id, "provider": provider}
        nodes[host_id]["kind"] = "host"
        if provider == "vmware":
            networks = sorted({str(item.get("network") or "").strip()[:128]
                               for item in (record.get("macs") or [])
                               if isinstance(item, dict) and str(item.get("network") or "").strip()})
            guest["link"].update({"uuid": str(record.get("uuid") or "")[:128],
                                  "power_state": str(record.get("status") or "unknown")[:32],
                                  "guest_os": str(record.get("guest_os") or "")[:128],
                                  "reported_ip": str(record.get("guest_ip") or "")[:64],
                                  "networks": networks[:16],
                                  "datastores": [str(x)[:128] for x in (record.get("datastores") or [])[:16]]})
        else:
            guest["link"].update({"vmid": record.get("vmid"), "node": str(record.get("node") or "")[:64]})

    # 1. several devices on one switch port, all but one of them VMs: that one is the host
    ports: dict = {}
    for nid, n in nodes.items():
        l = n.get("link") or {}
        if n["source"] == "unifi" and l.get("medium") == "wired" and l.get("shared"):
            ports.setdefault((n["parent"], l.get("port")), []).append(nid)
    for ids in ports.values():
        vms = [i for i in ids if plat(nodes[i]) and free(i)]
        # UniFi can report a Linux bridge MAC as a controller-only client with no
        # address. It shares the hypervisor's VM port, but is not a second host.
        real = [i for i in ids if not plat(nodes[i]) and not unverified_bridge_identity(i)]
        if not vms:
            continue
        hosts = real if len(real) == 1 else [i for i in real if host_platforms(info(i))]
        if len(hosts) == 1:          # only when it is clear-cut
            make_host(hosts[0], vms, "port")

    # Keep track of IP-less, controller-only bridge identities that share a
    # physical switch port with VM NICs. They can corroborate a unique known
    # hypervisor, but must never be promoted into a second host themselves.
    bridge_alias_ports = {
        (n.get("parent"), (n.get("link") or {}).get("port"))
        for nid, n in nodes.items()
        if unverified_bridge_identity(nid)
        and (n.get("link") or {}).get("medium") == "wired"
        and (n.get("link") or {}).get("shared")
    }

    # If the Proxmox API identifies an otherwise empty node, an IP-less
    # controller-only bridge MAC plus VM NICs on one shared switch port can
    # identify that node's guest-facing interface. Use this only when there is
    # exactly one API-identified Proxmox node and one such VM-bearing port group.
    bridge_vm_groups: dict[tuple, list[str]] = {}
    for nid, node in nodes.items():
        if (plat(node) == "Proxmox" and free(nid) and node.get("source") == "unifi"
                and (node.get("parent"), (node.get("link") or {}).get("port")) in bridge_alias_ports):
            key = (node.get("parent"), (node.get("link") or {}).get("port"))
            bridge_vm_groups.setdefault(key, []).append(nid)
    if len(proxmox_api_hosts) == 1 and len(bridge_vm_groups) == 1:
        api_host = next(iter(proxmox_api_hosts))
        make_host(api_host, next(iter(bridge_vm_groups.values())), "platform-bridge-api")

    # 2. VMs UniFi can't place (or that it puts beside one known host of their kind): the one host of that kind
    by_plat: dict = {}
    for nid, n in nodes.items():
        if nid == gateway or plat(n) or n["kind"] not in ("client", "host"):
            continue
        for p in host_platforms(info(nid)):
            by_plat.setdefault(p, []).append(nid)
    for p, hosts in by_plat.items():
        if len(hosts) != 1:
            continue
        hid = hosts[0]
        vms = [i for i, n in nodes.items() if plat(n) == p and free(i) and i != hid and
               (n["source"] in ("inferred", "remembered") or
                (n["parent"] == nodes[hid]["parent"] and (n.get("link") or {}).get("port") == (nodes[hid].get("link") or {}).get("port")) or
                (n["source"] == "unifi" and (n.get("parent"), (n.get("link") or {}).get("port")) in bridge_alias_ports))]
        if vms:
            how = "platform-bridge" if any(
                (nodes[i].get("parent"), (nodes[i].get("link") or {}).get("port")) in bridge_alias_ports
                for i in vms) else "platform"
            make_host(hid, vms, how)

    # 3. a server that something else hangs off (VMs its bridge reports over SNMP, say) and that is a hypervisor, or
    #    has VMs beneath it, is a VM host too
    under: dict = {}
    for nid, n in nodes.items():
        under.setdefault(n["parent"], []).append(nid)
    for nid, kids in under.items():
        if (nid in nodes and nodes[nid]["kind"] == "client"
                and (host_platforms(info(nid)) or
                     (not unverified_bridge_identity(nid) and any(plat(nodes[k]) for k in kids)))):
            nodes[nid]["kind"] = "host"

    # 4. a device you marked as a VM host keeps that look even before any VM is found on it
    for nid, m in manual.items():
        if m.get("role") == "host" and nid in nodes:
            nodes[nid]["kind"] = "host"


def _place_behind_impl(nodes: dict, manual: dict, ud: dict, snmp_par: dict) -> None:
    """Devices behind an access point or switch that UniFi doesn't manage (a TP-Link Archer in access point mode, a Dell
    switch) hang under it. UniFi can't see past such a device: everything behind it shows up as a wired client on the
    UniFi port the device is plugged into. So when one UniFi port is shared by exactly one access point or switch of
    another make and some ordinary devices, those devices sit behind that access point or switch."""
    ports: dict = {}
    for nid, n in nodes.items():
        l = n.get("link") or {}
        if n["source"] == "unifi" and l.get("medium") == "wired" and (l.get("shared") or l.get("vms")):    # a VM host's port was shared too
            ports.setdefault((n["parent"], l.get("port")), []).append(nid)
    for (up, port), ids in ports.items():
        holders = [i for i in ids if nodes[i]["kind"] in ("ap", "switch") and norm_mac(nodes[i]["mac"]) not in ud]
        if len(holders) != 1:        # none, or several (which is behind which?): leave it to "Connected to"
            continue
        hid = holders[0]
        h = nodes[hid]
        moved = [i for i in ids if i != hid and nodes[i]["kind"] in ("client", "host") and not (manual.get(i) or {}).get("parent")]
        if not moved:
            continue
        upname = nodes.get(up, {}).get("name", "")
        for i in moved:
            n = nodes[i]
            l = n.get("link") or {}
            n["parent"], n["source"] = hid, "behind"
            sp = snmp_par.get(i)
            own_port = sp[1].get("port") if sp and sp[0] == hid else None       # the switch's own table says which port
            medium = (manual.get(i) or {}).get("medium")
            n["link"] = {"medium": medium if medium in ("wired", "wifi") else "wired" if own_port or h["kind"] == "switch" else "",
                         "port": own_port, "via": upname, "via_port": port}
            if l.get("vms"):
                n["link"]["vms"] = l["vms"]
            for k in ("rate_dn", "rate_up"):    # the UniFi port's counters are the access point's or switch's cable, not this device's
                n.pop(k, None)
        hl = h.get("link") or {}
        # what goes through the UniFi port is the access point or switch and everything behind it
        if hl.get("port_dn") is not None or hl.get("port_up") is not None:
            h["rate_dn"], h["rate_up"] = hl.get("port_dn"), hl.get("port_up")
        h["link"] = {**hl, "shared": 0, "port_dn": None, "port_up": None, "behind": len(moved)}


def _client_rate(c: dict):
    """Bytes per second a UniFi client is moving right now (both directions together), or None if UniFi didn't say.
    Direction is left out on purpose: UniFi reports it from the access point's side, which is easy to read backwards."""
    try:
        v = c.get("bytes-r")
        if v is None:
            a, b = c.get("wired-tx_bytes-r"), c.get("wired-rx_bytes-r")      # wired clients report their speed under these names; same order as _client_dirs
            if a is None and b is None:
                a, b = c.get("tx_bytes-r"), c.get("rx_bytes-r")
            v = (a or 0) + (b or 0) if a is not None or b is not None else None
        return max(0.0, float(v)) if v is not None else None
    except (TypeError, ValueError):
        return None


def _client_dirs(c: dict):
    """(tx, rx) bytes per second exactly as UniFi reports them, or (None, None) if it gave neither. tx and rx are counted
    from the reporting device's side (a client's record is the access point's view), so which one is the device's upload
    is decided in the dashboard, where the Swap button fixes it if it looks backwards next to the UniFi app."""
    out = []
    for k in ("tx_bytes-r", "rx_bytes-r"):
        try:
            v = c.get("wired-" + k)      # wired clients report their speed under these names
            if v is None:
                v = c.get(k)
            out.append(max(0.0, float(v)) if v is not None else None)
        except (TypeError, ValueError):
            out.append(None)
    return (out[0], out[1]) if any(v is not None for v in out) else (None, None)


def demo_unifi(devices) -> dict:
    """Believable UniFi data for demo mode: one access point, one PoE switch, Wi-Fi and wired clients."""
    devs = list(devices)
    ap = next((d for d in devs if "u6" in (d.get("hostname", "") or "").lower() or d.get("type") == "ap"), None)
    sw_mac = "24:5A:4C:AA:BB:01"
    out_d = [{"mac": sw_mac, "type": "usw", "name": "Switch 8 PoE", "model": "USW-8-POE", "ip": "192.168.1.3", "version": "7.1.26",
              "uptime": 1209600, "uplink": {"uplink_mac": next((d["mac"] for d in devs if d.get("is_gateway")), ""), "uplink_remote_port": 5, "speed": 2500, "rx_bytes-r": 9_500_000, "tx_bytes-r": 4_000_000},
              "port_table": [{"port_idx": i, "up": i in (1, 2, 3, 4, 6, 7), "speed": 1000 if i != 8 else 2500,
                              "poe_power": "6.5" if i in (1, 2) else "0"} for i in range(1, 9)]}]
    if ap:
        out_d.append({"mac": ap["mac"], "type": "uap", "model": "U6-Lite", "version": "6.6.77", "uptime": 864000, "satisfaction": 96,
                      "uplink": {"uplink_mac": sw_mac, "uplink_remote_port": 1, "speed": 1000, "type": "wire", "rx_bytes-r": 1_200_000, "tx_bytes-r": 300_000},
                      "radio_table_stats": [{"radio": "ng", "channel": 6, "num_sta": 5, "tx_power": 17, "satisfaction": 91},
                                            {"radio": "na", "channel": 44, "num_sta": 7, "tx_power": 20, "satisfaction": 97}],
                      "vap_table": [{"essid": "Home"}, {"essid": "Home-IoT"}]})
    host_ports: dict = {}
    clients, port, sig = [], 2, [-48, -57, -61, -66, -72, -54, -69, -78, -59, -64]
    wifi_types = {"phone", "tablet", "laptop", "tv", "speaker", "game", "iot", "camera"}
    for i, d in enumerate(devs):
        if d.get("is_gateway") or d["mac"] in (sw_mac, (ap or {}).get("mac")):
            continue
        if d.get("type") in wifi_types and ap:
            iot = d.get("type") in ("iot", "speaker", "camera")
            clients.append({"mac": d["mac"], "is_wired": False, "ap_mac": ap["mac"], "essid": "Home-IoT" if iot else "Home",
                            "radio": "ng" if iot or d.get("type") == "tv" else "na", "channel": 6 if iot else 44, "signal": sig[i % len(sig)],
                            "bytes-r": (1_800_000 if d.get("type") in ("tv", "laptop") else 40_000 if iot else 260_000) * (0.3 + (i * 37 % 10) / 7),
                            "tx_rate": 866000 if not iot else 72000, "rx_rate": 780000 if not iot else 65000, "uptime": 3600 * (i + 2),
                            "network": "IoT" if iot else "LAN"})
        else:
            vm = vm_platform(d["mac"])
            on = host_ports.get(vm, min(8, port)) if vm else min(8, port)     # a VM shares its host's cable, as on a real Proxmox box
            clients.append({"mac": d["mac"], "is_wired": True, "sw_mac": sw_mac, "sw_port": on, "network": "LAN",
                            "bytes-r": (9_000_000 if d.get("type") in ("nas", "server", "desktop") else 35_000 if d.get("type") in ("printer", "scanner") else 600_000) * (0.2 + (i * 53 % 10) / 6)})
            if not vm:
                for plat in host_platforms(d):
                    host_ports.setdefault(plat, on)
                port += 1
    return {"devices": out_d, "clients": clients, "networks": [{"name": "LAN", "vlan": 1, "ip_subnet": "192.168.1.1/24"},
            {"name": "IoT", "vlan": 20, "ip_subnet": "192.168.1.1/24"}]}
