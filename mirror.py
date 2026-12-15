# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
See all traffic: is LanPulse blind to traffic between other devices, and how to fix that.

On a switched network a switch only sends a device the traffic meant for it, so an attack from one device to another
(a Kali VM against a Windows VM, a hacked camera against a NAS) never reaches LanPulse. The fix is a mirror port: the
switch sends a copy of a port's traffic to a spare port, where a second network card of the LanPulse machine listens.

This module:
  - reports whether LanPulse is seeing other devices' traffic right now (from ExploitWatch's own counters),
  - lists this machine's network cards that could receive mirrored traffic (up, no IP address),
  - works out the switch type (UniFi, a VM on Proxmox, another managed switch) so Settings can show the right steps,
  - and for UniFi switches plans, applies and undoes ONE port mirror with one click.

UniFi safety rules (the user confirms a preview before anything is sent):
  - Only one port's entry in one switch's port_overrides changes. Every other port and setting is sent back as read.
  - The destination port stops carrying normal traffic on most switches, so it must be a spare port: link up (the
    LanPulse capture card is plugged in), no clients, not an uplink, no UniFi device behind it, not LanPulse's own
    port, not aggregated, not powering a PoE device, not already a mirror port.
  - The port's previous entry is saved before the change, and Undo puts it back exactly. Undo refuses if somebody has
    changed the port since, rather than overwrite their change.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from topology import vm_platform
from unifi import UniFi, UniFiError

log = logging.getLogger("lanpulse.mirror")

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
# Interfaces that are never a physical card receiving a mirror: software bridges, containers, VPNs.
VIRTUAL_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "vmbr", "tap", "tun", "wg", "tailscale", "zt", "fwbr",
                    "fwpr", "fwln", "cni", "flannel", "kube", "lxc", "vnet", "dummy", "bond", "sit", "ip6tnl")


class MirrorError(Exception):
    pass


def norm_mac(m) -> str:
    return str(m or "").strip().lower()


def ipv4_ifaces() -> set:
    """Names of interfaces that have an IPv4 address."""
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return {line.split()[1].split("@")[0] for line in out.splitlines() if len(line.split()) > 1}


def capture_candidates(main_iface: str, root: str = "/", with_ip: set | None = None) -> list[dict]:
    """Network cards of this machine other than the main one. A card that is plugged in and has no IP address is the
    usual mirror receiver ("ready"). Cards with an address still show, but carry the user's normal traffic."""
    with_ip = ipv4_ifaces() if with_ip is None else with_ip
    base = Path(root) / "sys/class/net"
    out = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for n in names:
        if n == main_iface or n.startswith(VIRTUAL_PREFIXES) or not IFACE_RE.match(n):
            continue
        p = base / n

        def rd(f, default=""):
            try:
                return (p / f).read_text().strip()
            except OSError:
                return default
        wireless = (p / "wireless").exists()
        oper = rd("operstate", "unknown")
        carrier = rd("carrier", "0") == "1"
        has_ip = n in with_ip
        out.append({"name": n, "mac": rd("address").upper(), "state": oper, "link": carrier or oper == "up",
                    "has_ip": has_ip, "wireless": wireless,
                    "ready": (carrier or oper == "up") and not has_ip and not wireless})
    return out


def bring_up(iface: str, root: str = "/") -> bool:
    """Switch a mirror card on (link up) if it is down. No address is given to it and nothing else changes."""
    if not iface or not IFACE_RE.match(iface):
        return False
    try:
        with open(os.path.join(root, "sys/class/net", iface, "operstate")) as f:
            if f.read().strip() != "down":
                return True
    except OSError:
        return False
    try:
        return subprocess.run(["ip", "link", "set", "dev", iface, "up"], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _clients_on(clients: list, sw_mac: str) -> dict:
    by_port: dict[int, list] = {}
    for c in clients:
        if c.get("is_wired") is False or norm_mac(c.get("sw_mac")) != sw_mac:
            continue
        try:
            by_port.setdefault(int(c.get("sw_port")), []).append(c)
        except (TypeError, ValueError):
            continue
    return by_port


def _override(dev: dict, idx: int) -> dict | None:
    return next((o for o in dev.get("port_overrides") or [] if _int(o.get("port_idx")) == idx), None)


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def plan_ports(data: dict, my_mac: str, ours: dict | None = None, names: dict | None = None) -> list[dict]:
    """Every UniFi switch with its ports, and for each port whether it may receive a mirror and why not.
    `names` maps a MAC to the name LanPulse shows for it. `ours` is LanPulse's current mirror (undo record)."""
    my_mac, names = norm_mac(my_mac), names or {}
    devices = [d for d in data.get("devices") or [] if isinstance(d, dict)]
    clients = [c for c in data.get("clients") or [] if isinstance(c, dict)]
    dev_names = {norm_mac(d.get("mac")): d.get("name") or d.get("model") or d.get("mac") for d in devices}
    out = []
    for d in devices:
        if str(d.get("type", "")).lower() != "usw" or not d.get("port_table"):
            continue
        mac = norm_mac(d.get("mac"))
        on_port = _clients_on(clients, mac)
        downstream: dict[int, list] = {}
        for o in devices:
            up = o.get("uplink") or {}
            if norm_mac(up.get("uplink_mac")) == mac and up.get("uplink_remote_port") is not None:
                downstream.setdefault(_int(up.get("uplink_remote_port")), []).append(dev_names.get(norm_mac(o.get("mac"))))
        uplink_idx = _int((d.get("uplink") or {}).get("port_idx"), -1)
        ports = []
        for p in d.get("port_table") or []:
            idx = _int(p.get("port_idx"))
            if idx <= 0:
                continue
            ov = _override(d, idx) or {}
            op = ov.get("op_mode") or p.get("op_mode") or "switch"
            mirror_of = _int(ov.get("mirror_port_idx") or p.get("mirror_port_idx"), 0) or None
            cl = on_port.get(idx, [])
            uplink = bool(p.get("is_uplink")) or idx == uplink_idx
            try:
                poe = float(p.get("poe_power") or 0)
            except (TypeError, ValueError):
                poe = 0.0
            is_ours = bool(ours and norm_mac(ours.get("switch")) == mac and _int(ours.get("dst")) == idx)
            who = [names.get(norm_mac(c.get("mac"))) or c.get("hostname") or c.get("name") or c.get("ip") or c.get("mac")
                   for c in cl]
            reason = ""
            if any(norm_mac(c.get("mac")) == my_mac for c in cl):
                reason = "LanPulse's own port. A mirror here would cut LanPulse off the network."
            elif uplink:
                reason = "This switch's uplink. A mirror here would cut the switch off."
            elif downstream.get(idx):
                reason = f"{', '.join(map(str, downstream[idx]))} is connected here."
            elif op == "mirror":
                reason = "Already LanPulse's mirror port." if is_ours else f"Already a mirror port (copy of port {mirror_of})."
            elif op == "aggregate" or p.get("aggregated_by"):
                reason = "Part of a link aggregation."
            elif cl:
                one = len(cl) == 1
                reason = (f"{len(cl)} device{'' if one else 's'} use{'s' if one else ''} this port"
                          f" ({', '.join(map(str, who[:3]))}{'…' if len(who) > 3 else ''}). "
                          f"{'It' if one else 'They'} would lose {'its' if one else 'their'} network.")
            elif poe > 0.5:
                reason = "Powers a PoE device."
            elif not p.get("up"):
                reason = "Nothing is plugged in. Connect LanPulse's spare network port here."
            ports.append({"idx": idx, "name": p.get("name") or f"Port {idx}", "up": bool(p.get("up")),
                          "speed": _int(p.get("speed")), "uplink": uplink, "op_mode": op, "mirror_of": mirror_of,
                          "clients": len(cl), "who": who[:6], "devices": downstream.get(idx, []),
                          "lanpulse": any(norm_mac(c.get("mac")) == my_mac for c in cl), "ours": is_ours,
                          "dst_ok": not reason, "dst_why": reason,
                          "src_ok": op not in ("aggregate", "mirror") and not p.get("aggregated_by")})
        # Suggested ports to watch: the uplink first (everything between this switch and the rest of the network),
        # then the busiest ports.
        for p in ports:
            p["suggest"] = 100 if p["uplink"] else (p["clients"] + 3 * len(p["devices"]))
        out.append({"mac": mac, "id": d.get("_id", ""), "name": d.get("name") or d.get("model") or mac,
                    "model": d.get("model", ""), "ports": ports})
    return out


def override_token(entry: dict | None) -> str:
    """Fingerprint of one port's override, so Apply can refuse if it changed after the preview."""
    return hashlib.sha256(json.dumps(entry or {}, sort_keys=True).encode()).hexdigest()[:16]


def mirrored_entry(before: dict | None, dst: int, src: int) -> dict:
    after = copy.deepcopy(before) if before else {"port_idx": dst}
    after["port_idx"] = dst
    after["op_mode"] = "mirror"
    after["mirror_port_idx"] = src
    return after


def replace_entry(overrides: list, dst: int, entry: dict | None) -> list:
    """The same list with only port `dst`'s entry replaced (or removed when entry is None)."""
    out, done = [], False
    for o in overrides or []:
        if _int(o.get("port_idx")) == dst:
            done = True
            if entry is not None:
                out.append(entry)
        else:
            out.append(o)
    if not done and entry is not None:
        out.append(entry)
    return out


def demo_switch_data(devices) -> dict:
    """Demo mode: the demo UniFi data, with the switch's two SFP ports, one of them holding a spare card."""
    from topology import demo_unifi
    data = demo_unifi(devices)
    for d in data["devices"]:
        if d.get("type") == "usw":
            d["_id"] = "demo-switch-1"
            d["uplink"] = dict(d.get("uplink") or {}, port_idx=8)
            d["port_table"] = [dict(p) for p in d["port_table"]] + [
                {"port_idx": 9, "name": "SFP 1", "up": False, "speed": 0, "poe_power": "0"},
                {"port_idx": 10, "name": "SFP 2", "up": True, "speed": 1000, "poe_power": "0"}]
            for p in d["port_table"]:
                if p["port_idx"] == 8:
                    p["is_uplink"] = True
            d.setdefault("port_overrides", [])
    # clients on the uplink in the demo would be odd: move them to port 7
    for c in data["clients"]:
        if c.get("sw_port") == 8:
            c["sw_port"] = 7
    return data


class Mirror:
    def __init__(self, nm):
        self.nm = nm
        self.demo = bool(getattr(getattr(nm, "args", None), "demo", False))
        self.path = Path(nm.data_dir) / ("demo-mirror.json" if self.demo else "mirror.json")
        self.lock = threading.Lock()
        self.demo_data = None
        if self.demo:                       # the demo switch starts fresh on every run, so does its mirror
            self._save_record(None)

    # ---- the undo record of the mirror LanPulse set up
    def record(self) -> dict | None:
        try:
            r = json.loads(self.path.read_text())
            return r if isinstance(r, dict) and r.get("switch") else None
        except (OSError, ValueError):
            return None

    def _save_record(self, r: dict | None):
        if r is None:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            return
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(r, indent=1))
        os.replace(tmp, self.path)

    # ---- environment
    def client(self) -> UniFi:
        return UniFi(self.nm.settings.get("unifi") or {}, self.nm.net.get("gateway"))

    def unifi_configured(self) -> bool:
        return self.demo or self.client().configured

    def sight(self) -> dict:
        """Is LanPulse seeing other devices' traffic? Uses ExploitWatch's own counters, read-only."""
        ex = getattr(self.nm, "exploits", None)
        st = getattr(ex, "stats", {}) or {}
        now = time.time()
        foreign_t = float(st.get("foreign_t") or 0)
        seeing = st.get("foreign", 0) > 50 and now - foreign_t < 3600
        cap = getattr(ex, "capture", None) or {}
        foreign = int(st.get("foreign", 0))
        if self.demo and self.record():          # demo: the mirror "works" as soon as it is applied
            seeing, foreign, foreign_t = True, 18432, now
        iface = (self.nm.settings.get("exploits") or {}).get("capture_iface") or ""
        if self.demo and self.record():
            iface = iface or "enp3s0"
        return {"seeing": bool(seeing), "foreign": foreign, "last_foreign": foreign_t or None,
                "inspecting": bool(getattr(ex, "running", False)), "error": getattr(ex, "error", "") if ex else "",
                "capture_iface": iface,
                "capture_running": bool(cap.get("running")) or (self.demo and bool(self.record())),
                "capture_error": cap.get("error", "")}

    def status(self) -> dict:
        net = self.nm.net or {}
        main = net.get("iface", "")
        if self.demo:
            cards = [{"name": "enp3s0", "mac": "F4:8E:38:11:22:11", "state": "up", "link": True, "has_ip": False,
                      "wireless": False, "ready": True}]
        else:
            cards = capture_candidates(main)
        snmp_hosts = [h for h in ((self.nm.settings.get("snmp") or {}).get("hosts") or []) if h]
        hv = (self.nm.settings.get("hypervisors") or {})
        proxmox_cfg = bool(isinstance(hv, dict) and hv.get("proxmox"))
        vm = vm_platform(net.get("my_mac", ""))
        unifi = self.unifi_configured()
        kind = "unifi" if unifi else ("proxmox" if vm == "Proxmox" else ("managed" if snmp_hosts else "unknown"))
        return {"sight": self.sight(), "main_iface": main, "my_ip": net.get("my_ip", ""), "my_mac": net.get("my_mac", ""),
                "cards": cards, "vm": vm, "proxmox": proxmox_cfg or vm == "Proxmox", "unifi": unifi,
                "snmp": len(snmp_hosts), "kind": kind, "mirror": self.record(), "demo": self.demo}

    # ---- UniFi
    def _data(self) -> dict:
        if self.demo:
            if self.demo_data is None:
                self.demo_data = demo_switch_data(self.nm.devices.values())
            return self.demo_data
        c = self.client()
        if not c.configured:
            raise MirrorError("Connect your UniFi controller in Settings > UniFi first.")
        try:
            return c.switch_data()
        except UniFiError as e:
            raise MirrorError(str(e))

    def names(self) -> dict:
        out = {}
        for d in list(getattr(self.nm, "devices", {}).values()):
            try:
                out[norm_mac(d.get("mac"))] = self.nm.label(d)
            except Exception:
                out[norm_mac(d.get("mac"))] = d.get("hostname") or d.get("ip")
        return out

    def ports(self) -> dict:
        data = self._data()
        return {"switches": plan_ports(data, self.nm.net.get("my_mac", ""), self.record(), self.names()),
                "mirror": self.record()}

    def _check(self, switch: str, dst: int, src: int) -> tuple[dict, dict, dict, dict]:
        """Fresh read and every safety rule. Returns (device, plan switch, dst port, src port)."""
        if self.record():
            raise MirrorError("LanPulse already set up a mirror. Undo it first.")
        if dst == src:
            raise MirrorError("Pick two different ports.")
        data = self._data()
        dev = next((d for d in data.get("devices") or [] if norm_mac(d.get("mac")) == norm_mac(switch)), None)
        sw = next((s for s in plan_ports(data, self.nm.net.get("my_mac", ""), None, self.names())
                   if s["mac"] == norm_mac(switch)), None)
        if not dev or not sw:
            raise MirrorError("That switch isn't in UniFi any more.")
        pd = next((p for p in sw["ports"] if p["idx"] == dst), None)
        ps = next((p for p in sw["ports"] if p["idx"] == src), None)
        if not pd or not ps:
            raise MirrorError("That port doesn't exist on this switch.")
        if not pd["dst_ok"]:
            raise MirrorError(f"Port {dst} can't receive the copy: {pd['dst_why']}")
        if not ps["src_ok"]:
            raise MirrorError(f"Port {src} can't be watched (it is aggregated or already a mirror port).")
        if not dev.get("_id"):
            raise MirrorError("UniFi didn't give this switch's id, so LanPulse can't change it safely.")
        return dev, sw, pd, ps

    def preview(self, switch: str, dst: int, src: int) -> dict:
        dev, sw, pd, ps = self._check(switch, dst, src)
        before = _override(dev, dst)
        after = mirrored_entry(before, dst, src)
        watch = "the uplink" if ps["uplink"] else (", ".join(map(str, ps["who"][:3] + ps["devices"][:2])) or "nothing yet")
        return {"switch": sw["mac"], "switch_name": sw["name"], "dst": dst, "dst_name": pd["name"], "src": src,
                "src_name": ps["name"], "watching": watch, "before": before, "after": after,
                "token": override_token(before),
                "summary": f"On {sw['name']}, set {pd['name']} to Mirroring of {ps['name']}. Nothing else changes."}

    def apply(self, switch: str, dst: int, src: int, token: str) -> dict:
        with self.lock:
            dev, sw, pd, ps = self._check(switch, dst, src)
            before = _override(dev, dst)
            if override_token(before) != token:
                raise MirrorError(f"{pd['name']} was changed in UniFi after the preview. Check it and preview again.")
            after = mirrored_entry(before, dst, src)
            overrides = replace_entry(copy.deepcopy(dev.get("port_overrides") or []), dst, after)
            rec = {"switch": sw["mac"], "switch_name": sw["name"], "device_id": dev["_id"], "dst": dst, "src": src,
                   "dst_name": pd["name"], "src_name": ps["name"], "before": before, "after": after, "t": time.time()}
            # Save the undo record first: if the controller applies the change but the reply is lost, Undo still works.
            self._save_record(rec)
            try:
                self._put(dev["_id"], sw["mac"], overrides)
            except MirrorError:
                self._save_record(None)
                raise
            check = self._entry_now(sw["mac"], dst)
            rec["verified"] = bool(check and check.get("op_mode") == "mirror" and _int(check.get("mirror_port_idx")) == src)
            self._save_record(rec)
            log.info("Port mirror set on %s: port %s -> port %s", sw["name"], src, dst)
            return rec

    def undo(self) -> dict:
        with self.lock:
            rec = self.record()
            if not rec:
                raise MirrorError("LanPulse hasn't set up a mirror.")
            data = self._data()
            dev = next((d for d in data.get("devices") or [] if norm_mac(d.get("mac")) == norm_mac(rec["switch"])), None)
            if not dev:
                raise MirrorError(f"{rec.get('switch_name', 'The switch')} isn't in UniFi any more. Nothing was changed.")
            now = _override(dev, _int(rec["dst"]))
            if now is not None and (now.get("op_mode") != "mirror" or _int(now.get("mirror_port_idx")) != _int(rec["src"])):
                self._save_record(None)
                raise MirrorError(f"{rec.get('dst_name')} was changed in UniFi since LanPulse set the mirror, so LanPulse "
                                  "left it alone and forgot its mirror.")
            if now is None:                     # someone already removed it
                self._save_record(None)
                return {"undone": True, "note": "The mirror was already gone."}
            overrides = replace_entry(copy.deepcopy(dev.get("port_overrides") or []), _int(rec["dst"]), rec.get("before"))
            self._put(dev.get("_id") or rec["device_id"], rec["switch"], overrides)
            self._save_record(None)
            log.info("Port mirror removed on %s port %s", rec.get("switch_name"), rec["dst"])
            return {"undone": True}

    def _put(self, device_id: str, mac: str, overrides: list):
        if self.demo:
            for d in self.demo_data["devices"]:
                if norm_mac(d.get("mac")) == norm_mac(mac):
                    d["port_overrides"] = overrides
            return
        try:
            self.client().put_port_overrides(device_id, overrides)
        except UniFiError as e:
            raise MirrorError(str(e))

    def _entry_now(self, mac: str, idx: int) -> dict | None:
        try:
            if self.demo:
                dev = next(d for d in self.demo_data["devices"] if norm_mac(d.get("mac")) == norm_mac(mac))
            else:
                dev = self.client().device(mac)
        except (UniFiError, StopIteration):
            return None
        return _override(dev or {}, idx)
