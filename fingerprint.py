# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
Device fingerprinting: what each device is and what it does on your network.

classify() in app.py already picks an icon type (phone, camera, server...). A fingerprint goes one step further and
names the device's *role* (a virtual machine host, a DNS filter, a smart-home hub), says how sure LanPulse is, and
lists every clue that led there, so the owner can check the reasoning:

  * MAC address: the vendor, and virtual network cards (Proxmox BC:24:11, VMware, QEMU/KVM, Hyper-V...)
  * Open ports and OS from the nmap scans LanPulse already runs (read only: scanning itself is unchanged)
  * What the device says about itself: DHCP, mDNS/Bonjour, UPnP, its hostname
  * Traffic patterns from the router log and DNS: which internet ports and services it uses and when it is active

Everything here is a pure function of data LanPulse already has. Nothing is sent anywhere and nothing is scanned.
"""
from __future__ import annotations

import re

ROLES = {
    "vm_host": "Virtual machine host",
    "vm": "Virtual machine",
    "router": "Router",
    "network": "Network equipment",
    "dns": "DNS filter / resolver",
    "nas": "File server (NAS)",
    "home_hub": "Smart-home hub",
    "server": "Server",
    "camera": "Camera",
    "media": "TV / media player",
    "speaker": "Smart speaker",
    "printer": "Printer",
    "iot": "Smart-home device",
    "console": "Game console",
    "personal": "Personal device",
    "lanpulse": "LanPulse server",
    "honeypot": "Honeypot",
    "unknown": "Not sure yet",
}

# the icon type classify() picked counts as one clue for the matching role
TYPE_ROLE = {"router": "router", "switch": "network", "ap": "network", "nas": "nas", "server": "server",
             "raspberrypi": "server", "camera": "camera", "tv": "media", "speaker": "speaker", "printer": "printer",
             "iot": "iot", "game": "console", "phone": "personal", "tablet": "personal", "laptop": "personal",
             "desktop": "personal", "scanner": "lanpulse"}

TYPE_TEXT = {"ap": "a Wi-Fi access point", "switch": "a network switch", "router": "a router", "nas": "a NAS",
             "server": "a server", "raspberrypi": "a Raspberry Pi", "camera": "a camera", "tv": "a TV or streamer",
             "speaker": "a smart speaker", "printer": "a printer", "iot": "a smart-home gadget", "game": "a game console",
             "phone": "a phone", "tablet": "a tablet", "laptop": "a laptop", "desktop": "a desktop PC",
             "scanner": "LanPulse"}

# Virtual network cards. Matches topology.VM_OUI; copied so this module has no web-stack imports.
VM_OUI = {"BC:24:11": "Proxmox", "52:54:00": "KVM/QEMU", "00:0C:29": "VMware", "00:50:56": "VMware",
          "00:05:69": "VMware", "00:15:5D": "Hyper-V", "08:00:27": "VirtualBox", "00:16:3E": "Xen"}

# MAC vendors that make (almost) only one kind of device
VENDOR_CLUES = [
    (r"espressif|tuya|shelly|itead|sonoff|meross|govee|wiz connected|signify|philips lighting|ecobee|nest labs", "iot"),
    (r"hikvision|dahua|reolink|amcrest|axis comm|ubiquiti.*protect|wyze", "camera"),
    (r"roku|vizio|hisense|tcl", "media"),
    (r"sonos|bose", "speaker"),
    (r"synology|qnap|asustor|terramaster", "nas"),
    (r"nintendo|sony interactive|microsoft xbox", "console"),
    (r"raspberry pi", "server"),
]

# (port, role, weight, why)
PORT_CLUES = [
    (8006, "vm_host", 3, "Proxmox web interface on port 8006"),
    (902, "vm_host", 2, "VMware host agent on port 902"),
    (8123, "home_hub", 3, "Home Assistant on port 8123"),
    (1883, "home_hub", 1, "MQTT broker on port 1883"),
    (53, "dns", 2, "answers DNS on port 53"),
    (2049, "nas", 2, "NFS file sharing on port 2049"),
    (548, "nas", 1, "Apple file sharing on port 548"),
    (5000, "nas", 1, "port 5000 (Synology DSM and others)"),
    (5001, "nas", 1, "port 5001 (Synology DSM over HTTPS)"),
    (32400, "server", 2, "Plex media server on port 32400"),
    (9443, "server", 1, "Portainer on port 9443"),
    (2375, "server", 1, "Docker API on port 2375"),
    (554, "camera", 1, "video stream (RTSP) on port 554"),
    (9100, "printer", 2, "raw printing on port 9100"),
    (631, "printer", 2, "IPP printing on port 631"),
    (8008, "media", 1, "Chromecast control on port 8008"),
    (8060, "media", 2, "Roku control on port 8060"),
    (1400, "speaker", 2, "Sonos control on port 1400"),
    (62078, "personal", 2, "iPhone/iPad sync on port 62078"),
    (3389, "personal", 1, "Remote Desktop on port 3389"),
]

MDNS_CLUES = {
    "_home-assistant": ("home_hub", 3), "_hap": ("iot", 2), "_matter": ("iot", 2), "_matterc": ("iot", 2),
    "_esphomelib": ("iot", 2), "_hue": ("iot", 2), "_googlecast": ("media", 2), "_airplay": ("media", 1),
    "_raop": ("speaker", 1), "_sonos": ("speaker", 2), "_ipp": ("printer", 3), "_ipps": ("printer", 3),
    "_printer": ("printer", 3), "_companion-link": ("personal", 2), "_smb": ("nas", 1), "_afpovertcp": ("nas", 1),
    "_adisk": ("nas", 2), "_ssh": ("server", 1), "_workstation": ("server", 1),
}

NAME_CLUES = [
    (r"\b(proxmox|pve\d*)\b", "vm_host", 2, "name mentions Proxmox"),
    (r"\b(esxi|vsphere)\b", "vm_host", 2, "name mentions ESXi"),
    (r"\b(pi-?hole|adguard|unbound)\b", "dns", 3, "name mentions a DNS filter"),
    (r"\b(home-?assistant|hassio|homebridge|openhab)\b", "home_hub", 3, "name mentions a smart-home hub"),
    (r"\b(docker|k3s|k8s|portainer|plex|jellyfin|unraid|truenas)\b", "server", 1, "name suggests a server"),
    (r"\b(nas|diskstation)\b", "nas", 2, "name mentions a NAS"),
    (r"\b(cam|camera|doorbell|nvr)\b", "camera", 2, "name mentions a camera"),
]

# Internet services a device keeps talking to (its DNS lookups). Distinctive ones only: everyone visits google.com.
DOMAIN_CLUES = [
    ("hik-connect.com", "camera"), ("ezvizlife.com", "camera"), ("ring.com", "camera"), ("wyze.com", "camera"),
    ("reolink.com", "camera"), ("tplinkcloud.com", "iot"), ("tuyaus.com", "iot"), ("tuyaeu.com", "iot"),
    ("meross.com", "iot"), ("smartthings.com", "iot"), ("nest.com", "iot"), ("ecobee.com", "iot"),
    ("meethue.com", "iot"), ("roku.com", "media"), ("nflxvideo.net", "media"), ("netflix.com", "media"),
    ("plex.tv", "server"), ("sonos.com", "speaker"), ("alexa.amazon.com", "speaker"), ("xboxlive.com", "console"),
    ("playstation.net", "console"), ("nintendo.net", "console"), ("download.proxmox.com", "vm_host"),
    ("enterprise.proxmox.com", "vm_host"), ("pi-hole.net", "dns"), ("home-assistant.io", "home_hub"),
    ("nabucasa.com", "home_hub"), ("windowsupdate.com", "personal"), ("icloud.com", "personal"),
]

# Outbound ports that say something about a device (port, role, why)
TRAFFIC_PORT_CLUES = [
    (8883, "iot", "reports to a cloud service over secure MQTT (8883)"),
    (1883, "iot", "reports to a cloud service over MQTT (1883)"),
    (853, "dns", "forwards DNS lookups over TLS (853)"),
    (25, "server", "sends email directly (port 25)"),
]


# Names honeypot builds usually carry. A name alone only suggests the role: a device chooses its own DHCP hostname, so
# a name never switches off baselines or incidents (that needs honeypot_reason() below).
HONEYPOT_NAME = re.compile(r"(honey-?pot|honeypi|cowrie|t-?pot|dionaea|opencanary|canary-?box)")


def honeypot_reason(d: dict) -> str:
    """Why LanPulse treats this device as one of its honeypots, or '' when it does not.

    Only facts LanPulse controls count: the owner marked it, or it is a sensor that reports to LanPulse with its own
    key (honeypot_sensor is set by smart.py from the Add sensor list and the external-sensor intake). A honeypot's job
    is to be attacked, so its internet traffic (payload downloads, odd ports, many destinations) is lure traffic."""
    if d.get("is_self"):
        return ""
    if d.get("honeypot"):
        return "you marked it as a honeypot"
    if d.get("honeypot_sensor"):
        return f"it reports to LanPulse as the honeypot sensor \u201c{d['honeypot_sensor']}\u201d"
    return ""


def vm_platform(mac: str) -> str:
    return VM_OUI.get((mac or "").upper().replace("-", ":")[:8], "")


def _ports(d: dict) -> set:
    out = set()
    for p in d.get("ports") or []:
        try:
            out.add(int(p.get("port") if isinstance(p, dict) else p))
        except (TypeError, ValueError):
            pass
    return out


def _domain_matches(domain: str, suffix: str) -> bool:
    return domain == suffix or domain.endswith("." + suffix)


def fingerprint(d: dict, traffic: dict | None = None) -> dict:
    """The role of one device, how sure LanPulse is, and every clue behind it.

    traffic (optional) is this device's 7-day profile from the router log and DNS:
      {"ports": {dport: connections}, "domains": [names], "hours": active hours per day (0-24), "conns": total}
    """
    clues: list[dict] = []

    def add(source: str, role: str, weight: int, text: str):
        clues.append({"source": source, "role": role, "w": weight, "text": text})

    if d.get("is_self"):
        return {"role": "lanpulse", "label": ROLES["lanpulse"], "confidence": "confirmed", "group": "lanpulse",
                "virtual": False, "platform": "", "clues": [{"source": "lanpulse", "role": "lanpulse", "w": 9,
                                                             "text": "this is the machine LanPulse runs on"}]}
    hp = honeypot_reason(d)
    if hp:
        platform = vm_platform(d.get("mac", ""))
        cl = [{"source": "honeypot", "role": "honeypot", "w": 9, "text": hp}]
        if platform:
            cl.append({"source": "mac", "role": "vm", "w": 4,
                       "text": f"its network card is a {platform} virtual card ({d['mac'][:8]})"})
        cl.append({"source": "honeypot", "role": "", "w": 0, "text": "lure traffic is not learned as normal and does "
                   "not raise incidents; touching your other devices still does"})
        return {"role": "honeypot", "label": ROLES["honeypot"], "confidence": "confirmed", "group": "honeypot",
                "virtual": bool(platform), "platform": platform, "clues": cl}
    if d.get("is_gateway"):
        add("network", "router", 5, "it is your default gateway")

    ports = _ports(d)
    os_ = (d.get("os") or "").lower()
    names = " ".join(str(d.get(k) or "") for k in ("hostname", "friendly", "name", "model")).lower()
    vendor = (d.get("vendor") or "").lower()

    # 1. MAC address
    platform = vm_platform(d.get("mac", ""))
    if platform:
        add("mac", "vm", 4, f"its network card is a {platform} virtual card ({d['mac'][:8]})")
    elif "proxmox" in vendor or "vmware" in vendor:
        add("mac", "vm", 2, f"network card vendor is {d.get('vendor')}")
    for rx, role in VENDOR_CLUES:
        if not platform and re.search(rx, vendor):
            add("mac", role, 2, f"made by {d.get('vendor')}")
            break
    if d.get("randomized_mac"):
        add("mac", "personal", 1, "uses a private (randomised) MAC address, as phones and laptops do")

    # 2. nmap results (ports, OS, software)
    for port, role, w, why in PORT_CLUES:
        if port in ports and not (role == "dns" and d.get("is_gateway")):
            add("ports", role, w, why)
    products = " ".join(str(p.get("product") or "") for p in d.get("ports") or [] if isinstance(p, dict)).lower()
    if "proxmox" in products or "pve" in products.split():
        add("ports", "vm_host", 3, "nmap identified Proxmox software")
    if "esxi" in os_ or "vmware esx" in products:
        add("ports", "vm_host", 3, "nmap identified VMware ESXi")
    if "pi-hole" in products or "dnsmasq" in products or "unbound" in products:
        add("ports", "dns", 2, "nmap identified DNS server software")
    if re.search(r"\b(ios|ipados|android)\b", os_):
        add("ports", "personal", 2, f"nmap OS guess: {d.get('os')}")
    if "windows" in os_ and "server" not in os_:
        add("ports", "personal", 1, f"nmap OS guess: {d.get('os')}")

    # 3. What the device says about itself
    h = d.get("hints") or {}
    vc = ((h.get("dhcp") or {}).get("vendor_class") or "").lower()
    if vc.startswith("android-dhcp"):
        add("dhcp", "personal", 2, "DHCP says Android")
    elif vc.startswith("msft"):
        add("dhcp", "personal", 2, "DHCP says Windows")
    elif vc.startswith("udhcp"):
        add("dhcp", "iot", 1, "DHCP client typical of small embedded devices (udhcp)")
    for svc in (h.get("mdns") or {}).get("services") or []:
        if svc in MDNS_CLUES:
            role, w = MDNS_CLUES[svc]
            add("mdns", role, w, f"announces {svc.strip('_')} over mDNS")
    for rx, role, w, why in NAME_CLUES:
        if re.search(rx, names):
            add("name", role, w, why)
    if HONEYPOT_NAME.search(names):
        add("name", "honeypot", 3, "name mentions a honeypot (mark it as one to stop learning its traffic)")

    # 4. Traffic patterns
    t = traffic or {}
    tports = t.get("ports") or {}
    for port, role, why in TRAFFIC_PORT_CLUES:
        if int(tports.get(port, 0) or tports.get(str(port), 0) or 0) >= 3:
            add("traffic", role, 1, why)
    domains = [str(x).lower() for x in t.get("domains") or []]
    hit_roles: set = set()
    for suffix, role in DOMAIN_CLUES:
        if role in hit_roles:
            continue
        hit = next((x for x in domains if _domain_matches(x, suffix)), None)
        if hit:
            hit_roles.add(role)
            add("dns", role, 1, f"keeps looking up {suffix}")
    hours = t.get("hours")
    if hours is not None and t.get("conns", 0) >= 50:
        if hours >= 22:
            add("traffic", "", 0, f"always on: active about {hours:.0f} of 24 hours a day")
        elif hours <= 8:
            add("traffic", "", 0, f"used part of the day: active about {hours:.0f} of 24 hours")

    # 5. The icon type is one more clue (it already blends vendor, name and ports)
    typ = d.get("type") or d.get("type_auto") or "unknown"
    if typ in TYPE_ROLE:
        how = "you set its type to" if d.get("type_override") else "its vendor, name and ports look like"
        add("type", TYPE_ROLE[typ], 3 if d.get("type_override") else 2, f"{how} {TYPE_TEXT.get(typ, typ)}")

    score: dict[str, int] = {}
    sources: dict[str, set] = {}
    for c in clues:
        if c["role"]:
            score[c["role"]] = score.get(c["role"], 0) + c["w"]
            sources.setdefault(c["role"], set()).add(c["source"])
    # A VM that runs a hub/DNS/etc. is still a VM: the role it *serves* wins when it has strong clues of its own.
    vm = score.pop("vm", 0)
    role = max(score, key=lambda r: (score[r], len(sources[r]))) if score else ""
    if vm:
        score["vm"] = vm
        if not role or score.get(role, 0) < 3 or role in ("server", "personal"):
            role = "vm"
    if not role:
        role = "unknown"
    total, n_src = score.get(role, 0), len(sources.get(role, ()))
    confidence = "confirmed" if total >= 5 and n_src >= 2 else "likely" if total >= 3 else "weak"
    if role == "unknown":
        confidence = "weak"
    used = [c for c in clues if c["role"] in (role, "") or (c["role"] == "vm" and platform)]
    other = [c for c in clues if c not in used]
    return {"role": role, "label": ROLES.get(role, role), "confidence": confidence, "group": role,
            "virtual": bool(platform) or vm >= 2, "platform": platform,
            "clues": [{k: c[k] for k in ("source", "text")} | {"role": c["role"]} for c in (used + other)[:12]]}


def link_vms(devices: dict) -> None:
    """Attach each virtual machine to its host when LanPulse can tell which host it is: exactly one host of the
    matching kind (a Proxmox VM and the one Proxmox host). Adds fp.host / fp.host_name to VMs and fp.vms to hosts."""
    hosts = [d for d in devices.values() if (d.get("fp") or {}).get("role") == "vm_host"]
    for h in hosts:
        h["fp"]["vms"] = 0
    for d in devices.values():
        fp = d.get("fp") or {}
        fp.pop("host", None)
        fp.pop("host_name", None)
        if not fp.get("virtual") or fp.get("role") == "vm_host":
            continue
        plat = fp.get("platform", "")
        cands = [h for h in hosts if _host_platform(h) in ("", plat)] if plat else hosts
        if len(cands) == 1:
            h = cands[0]
            fp["host"] = h["id"]
            fp["host_name"] = h.get("name") or h.get("friendly") or h.get("hostname") or h.get("ip")
            h["fp"]["vms"] += 1


def _host_platform(h: dict) -> str:
    text = " ".join(c["text"] for c in (h.get("fp") or {}).get("clues", [])).lower()
    if "proxmox" in text:
        return "Proxmox"
    if "vmware" in text or "esxi" in text:
        return "VMware"
    return ""


def groups(devices: dict) -> list[dict]:
    """Devices grouped by role, biggest groups first, for the sidebar and the API."""
    out: dict[str, dict] = {}
    for d in devices.values():
        fp = d.get("fp") or {}
        r = fp.get("role") or "unknown"
        g = out.setdefault(r, {"role": r, "label": ROLES.get(r, r), "count": 0, "ids": []})
        g["count"] += 1
        g["ids"].append(d["id"])
    order = list(ROLES)
    return sorted(out.values(), key=lambda g: (g["role"] == "unknown", order.index(g["role"]) if g["role"] in order else 99))
