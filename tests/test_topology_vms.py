# SPDX-License-Identifier: GPL-2.0-or-later
"""Topology: VMs hang under their host, and absent devices stay where UniFi last saw them."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from topology import Topology, vm_platform, host_platforms
from snmpdisc import _lldp_chassis_ip

SW, GW = "24:5A:4C:00:00:01", "24:5A:4C:00:00:FF"


def dev(i, mac, name="", **kw):
    return {"id": i, "mac": mac, "ip": f"192.168.0.{len(i) + 10}", "name": name, "online": True, **kw}


def build(devices, clients, state=None, tmp=None):
    nm = SimpleNamespace(devices={d["id"]: d for d in devices}, label=lambda d: d.get("name") or d["ip"], net={})
    t = Topology(nm, Path(tmp) / "topo.json")
    if state:
        t.state.update(state)
    t.set_unifi({"devices": [{"mac": GW, "type": "udm", "name": "UDM"},
                             {"mac": SW, "type": "usw", "name": "Agg", "uplink": {"uplink_mac": GW}}],
                 "clients": clients, "networks": []})
    return t, {n["id"]: n for n in t.build()["nodes"]}


def wired(mac, port):
    return {"mac": mac, "is_wired": True, "sw_mac": SW, "sw_port": port}


class VmTopology(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.base = [dev("gw", GW, "UDM", is_gateway=True), dev("sw", SW, "Agg")]

    def test_platform_helpers(self):
        self.assertEqual(vm_platform("bc:24:11:aa:bb:cc"), "Proxmox")
        self.assertEqual(vm_platform("00:0c:29:01:02:03"), "VMware")
        self.assertEqual(vm_platform("AC:1F:6B:11:22:33"), "")
        self.assertIn("Proxmox", host_platforms({"name": "DL360G7Proxmox"}))
        self.assertIn("Proxmox", host_platforms({"ports": [{"port": 8006}]}))
        self.assertEqual(host_platforms({"name": "PLEXSERVER2022"}), set())

    def test_vmware_esxi_vms_go_under_their_host(self):
        devs = self.base + [dev("esxi", "AC:1F:6B:00:00:20", "VMware ESXi 8"),
                            dev("vm1", "00:0C:29:00:00:01", "win-server"),
                            dev("vm2", "00:50:56:00:00:02", "linux-vm")]
        cl = [wired("AC:1F:6B:00:00:20", 6), wired("00:0C:29:00:00:01", 6),
              wired("00:50:56:00:00:02", 6)]
        _, n = build(devs, cl, tmp=self.tmp)
        self.assertEqual(n["esxi"]["kind"], "host")
        for vm in ("vm1", "vm2"):
            self.assertEqual(n[vm]["parent"], "esxi")
            self.assertEqual(n[vm]["link"]["medium"], "virtual")
            self.assertEqual(n[vm]["link"]["platform"], "VMware")

    def test_vms_on_host_port_go_under_host(self):
        devs = self.base + [dev("pve", "AC:1F:6B:00:00:01", "DL360G7Proxmox"), dev("vm1", "BC:24:11:00:00:01", "ubuntu"),
                            dev("vm2", "BC:24:11:00:00:02", "pihole"), dev("plex", "AC:1F:6B:00:00:09", "PLEX")]
        cl = [wired("AC:1F:6B:00:00:01", 3), wired("BC:24:11:00:00:01", 3), wired("BC:24:11:00:00:02", 3), wired("AC:1F:6B:00:00:09", 4)]
        _, n = build(devs, cl, tmp=self.tmp)
        self.assertEqual(n["pve"]["kind"], "host")
        self.assertEqual(n["pve"]["parent"], "sw")
        for v in ("vm1", "vm2"):
            self.assertEqual(n[v]["parent"], "pve")
            self.assertEqual(n[v]["link"]["medium"], "virtual")
        self.assertEqual(n["pve"]["extra"]["clients"], 2)
        self.assertEqual(n["plex"]["parent"], "sw")

    def test_unplaced_vm_finds_its_only_proxmox_host(self):
        devs = self.base + [dev("pve", "AC:1F:6B:00:00:01", "", hostname="pve", ports=[{"port": 8006}]),
                            dev("vm1", "BC:24:11:00:00:01", "offline-vm", online=False)]
        _, n = build(devs, [wired("AC:1F:6B:00:00:01", 3)], tmp=self.tmp)
        self.assertEqual(n["vm1"]["parent"], "pve")

    def test_ipless_unifi_bridge_alias_does_not_become_a_second_host(self):
        bridge_mac = "D4:F5:EF:5F:C1:18"
        devs = self.base + [
            dev("pve", "94:40:C9:3F:96:7C", "DL360G7Proxmox"),
            dev("vm1", "BC:24:11:00:00:01", "ubuntu"),
        ]
        clients = [wired("94:40:C9:3F:96:7C", 3), wired(bridge_mac, 7), wired("BC:24:11:00:00:01", 7)]
        _, n = build(devs, clients, tmp=self.tmp)
        self.assertEqual(n["pve"]["kind"], "host")
        self.assertEqual(n["vm1"]["parent"], "pve")
        self.assertEqual(n["vm1"]["source"], "vm")
        self.assertEqual(n["vm1"]["link"]["how"], "platform-bridge")
        bridge = "u:c:" + bridge_mac
        self.assertEqual(n[bridge]["kind"], "client")
        self.assertEqual(n[bridge]["parent"], "sw")

    def test_ipless_bridge_alias_does_not_resolve_between_two_hypervisors(self):
        bridge_mac = "D4:F5:EF:5F:C1:18"
        devs = self.base + [
            dev("pve-a", "94:40:C9:3F:96:7C", "proxmox-a"),
            dev("pve-b", "94:40:C9:3F:96:7D", "proxmox-b"),
            dev("vm1", "BC:24:11:00:00:01", "ubuntu"),
        ]
        clients = [wired(bridge_mac, 7), wired("BC:24:11:00:00:01", 7)]
        _, n = build(devs, clients, tmp=self.tmp)
        self.assertNotEqual(n["vm1"]["parent"], "pve-a")
        self.assertNotEqual(n["vm1"]["parent"], "pve-b")
        self.assertEqual(n["u:c:" + bridge_mac]["kind"], "client")

    def test_empty_proxmox_api_node_identifies_bridge_vm_group_even_with_other_host(self):
        bridge_mac = "D4:F5:EF:5F:C1:18"
        devs = self.base + [
            dev("pve-api", "94:40:C9:3F:96:7C", "Proxmox API endpoint", ip="192.168.0.251"),
            dev("pve-other", "94:40:C9:3F:96:7D", "proxmox-other"),
            dev("vm-api", "BC:24:11:00:00:01", "ubuntu-api"),
            dev("vm-other", "BC:24:11:00:00:02", "ubuntu-other"),
        ]
        clients = [
            wired("94:40:C9:3F:96:7C", 4),
            wired("94:40:C9:3F:96:7D", 3), wired("BC:24:11:00:00:02", 3),
            wired(bridge_mac, 7), wired("BC:24:11:00:00:01", 7),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devs},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(self.tmp) / "empty-pve-api.json")
        t.set_unifi({"devices": [{"mac": GW, "type": "udm", "name": "UDM"},
                                 {"mac": SW, "type": "usw", "name": "Agg"}],
                     "clients": clients, "networks": []})
        t.set_hypervisors([{
            "provider": "proxmox", "kind": "host", "host": "192.168.0.251",
            "node": "pve-api", "cluster_node_count": 1, "status": "online",
        }], {"configured": True, "ok": True, "guests": 0})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["pve-api"]["kind"], "host")
        self.assertEqual(nodes["vm-api"]["parent"], "pve-api")
        self.assertEqual(nodes["vm-api"]["link"]["how"], "platform-bridge-api")
        self.assertEqual(nodes["vm-other"]["parent"], "pve-other")
        self.assertEqual(nodes["u:c:" + bridge_mac]["kind"], "client")

    def test_no_guess_with_two_hosts(self):
        devs = self.base + [dev("a", "AC:1F:6B:00:00:01", "proxmox-a"), dev("b", "AC:1F:6B:00:00:02", "proxmox-b"),
                            dev("vm1", "BC:24:11:00:00:01", "vm")]
        _, n = build(devs, [], tmp=self.tmp)
        self.assertEqual(n["vm1"]["parent"], "gw")

    def test_manual_parent_wins(self):
        devs = self.base + [dev("pve", "AC:1F:6B:00:00:01", "pve-host"), dev("vm1", "BC:24:11:00:00:01", "vm")]
        _, n = build(devs, [], state={"manual": {"vm1": {"parent": "sw", "role": "auto", "medium": "auto", "zone": ""}}}, tmp=self.tmp)
        self.assertEqual(n["vm1"]["parent"], "sw")

    def test_absent_device_stays_where_unifi_last_saw_it(self):
        devs = self.base + [dev("pc", "AC:1F:6B:00:00:05", "MYPC")]
        t, n = build(devs, [wired("AC:1F:6B:00:00:05", 6)], tmp=self.tmp)
        self.assertEqual(n["pc"]["parent"], "sw")
        t.set_unifi({**t.unifi, "clients": []})        # switched off: UniFi stops listing it
        n = {x["id"]: x for x in t.build()["nodes"]}
        self.assertEqual(n["pc"]["parent"], "sw")
        self.assertEqual(n["pc"]["source"], "remembered")
        n = {x["id"]: x for x in t.build()["nodes"]}  # and keeps remembering on later passes
        self.assertEqual(n["pc"]["parent"], "sw")

    def test_snmp_bridge_children_make_a_host(self):
        devs = self.base + [dev("pve", "AC:1F:6B:00:00:01", "DL360G7Proxmox", ip="192.168.0.115"),
                            dev("vm1", "00:0C:29:00:00:01", "VMware")]
        devs[-2]["ip"] = "192.168.0.115"
        nm = SimpleNamespace(devices={d["id"]: d for d in devs}, label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(self.tmp) / "t.json")
        t.set_snmp({"192.168.0.115": {"lldp": [], "fdb": [{"mac": "00:0C:29:00:00:01", "port": "vmbr0"}]}}, {"configured": True, "ok": True})
        n = {x["id"]: x for x in t.build()["nodes"]}
        self.assertEqual(n["vm1"]["parent"], "pve")
        self.assertEqual(n["pve"]["kind"], "host")


    def test_third_party_archer_ap_groups_shared_port_clients(self):
        archer = "A0:1B:29:00:00:01"
        clients = [wired(archer, 5), wired("10:20:30:00:00:01", 5), wired("10:20:30:00:00:02", 5),
                   wired("10:20:30:00:00:03", 5)]
        devs = self.base + [dev("archer", archer, "TP-Link Archer AP", vendor="TP-Link", model="Archer AX55"),
                            dev("c1", "10:20:30:00:00:01", "phone"),
                            dev("c2", "10:20:30:00:00:02", "tablet"),
                            dev("c3", "10:20:30:00:00:03", "laptop")]
        _, n = build(devs, clients, tmp=self.tmp)
        self.assertEqual(n["archer"]["kind"], "ap")
        for child in ("c1", "c2", "c3"):
            self.assertEqual(n[child]["parent"], "archer")
            self.assertEqual(n[child]["source"], "behind")

    def test_dell_switch_is_inferred_from_snmp_bridge_evidence(self):
        dell = "00:1B:21:00:00:01"
        devs = self.base + [dev("dell", dell, "Dell N2048", vendor="Dell", ip="192.168.0.20"),
                            dev("host", "10:20:30:00:00:10", "server")]
        nm = SimpleNamespace(devices={d["id"]: d for d in devs}, label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(self.tmp) / "dell.json")
        t.set_unifi({"devices": [{"mac": GW, "type": "udm"}, {"mac": SW, "type": "usw"}],
                     "clients": [wired(dell, 7), wired("10:20:30:00:00:10", 7)], "networks": []})
        t.set_snmp({"192.168.0.20": {"lldp": [{"local_port": "1", "chassis_mac": SW, "port_id": "7"}],
                                      "fdb": [{"mac": "10:20:30:00:00:10", "port": "12"}]}},
                   {"configured": True, "ok": True})
        n = {x["id"]: x for x in t.build()["nodes"]}
        self.assertEqual(n["dell"]["kind"], "switch")
        self.assertEqual(n["host"]["parent"], "dell")

    def test_never_seen_device_still_hangs_off_gateway(self):
        _, n = build(self.base + [dev("x", "AC:1F:6B:00:00:07", "new")], [], tmp=self.tmp)
        self.assertEqual(n["x"]["parent"], "gw")




class SnmpTopologyResolution(unittest.TestCase):
    def _topology(self, devices, snmp):
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "snmp-topology.json")
        infra = [{"mac": GW, "type": "udm", "name": "Gateway"}]
        infra.extend({"mac": d["mac"], "type": "usw", "name": d["name"]}
                     for d in devices if d.get("is_switch"))
        t.set_unifi({"devices": infra, "clients": [], "networks": []})
        t.set_snmp(snmp, {"configured": True, "ok": True})
        return {n["id"]: n for n in t.build()["nodes"]}

    def test_deepest_switch_fdb_observation_wins(self):
        a_mac, b_mac, host_mac = "24:5A:4C:00:00:11", "24:5A:4C:00:00:22", "10:20:30:00:00:10"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("a", a_mac, "Core switch", is_switch=True, ip="192.168.0.2"),
            dev("b", b_mac, "Access switch", is_switch=True, ip="192.168.0.3"),
            dev("host", host_mac, "Workstation", ip="192.168.0.40"),
        ]
        snmp = {
            "192.168.0.2": {"lldp": [{"local_port": "uplink", "chassis_mac": GW}],
                            "fdb": [{"mac": host_mac, "port": "port 8", "vlan": 20}]},
            "192.168.0.3": {"lldp": [{"local_port": "uplink", "chassis_mac": a_mac}],
                            "fdb": [{"mac": host_mac, "port": "port 4", "vlan": 20}]},
        }
        nodes = self._topology(devices, snmp)
        self.assertEqual(nodes["host"]["parent"], "b")
        self.assertEqual(nodes["host"]["link"]["port"], "port 4")
        self.assertEqual(nodes["host"]["link"]["vlan"], 20)

    def test_equal_depth_conflicting_fdb_observations_are_not_guessed(self):
        a_mac, b_mac, host_mac = "24:5A:4C:00:00:11", "24:5A:4C:00:00:22", "10:20:30:00:00:10"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("a", a_mac, "Switch A", is_switch=True, ip="192.168.0.2"),
            dev("b", b_mac, "Switch B", is_switch=True, ip="192.168.0.3"),
            dev("host", host_mac, "Workstation", ip="192.168.0.40"),
        ]
        snmp = {
            "192.168.0.2": {"lldp": [], "fdb": [{"mac": host_mac, "port": "port 8"}]},
            "192.168.0.3": {"lldp": [], "fdb": [{"mac": host_mac, "port": "port 4"}]},
        }
        nodes = self._topology(devices, snmp)
        self.assertEqual(nodes["host"]["parent"], "gw")
        self.assertEqual(nodes["host"]["source"], "inferred")




    def test_lldp_neighbor_can_match_by_unique_system_name(self):
        switch_mac = "24:5A:4C:00:00:11"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("sw", switch_mac, "access-switch", is_switch=True, ip="192.168.0.2"),
        ]
        nodes = self._topology(devices, {
            "192.168.0.1": {"lldp": [{"local_port": "port 24", "chassis_mac": "",
                                       "chassis_ip": "", "sys_name": "ACCESS-SWITCH"}], "fdb": []},
            "192.168.0.2": {"lldp": [], "fdb": []},
        })
        self.assertEqual(nodes["sw"]["parent"], "gw")
        self.assertEqual(nodes["sw"]["source"], "snmp")

    def test_lldp_neighbor_can_match_by_chassis_ip(self):
        switch_mac = "24:5A:4C:00:00:11"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("sw", switch_mac, "access-switch", is_switch=True, ip="192.168.0.2"),
        ]
        nodes = self._topology(devices, {
            "192.168.0.1": {"lldp": [{"local_port": "port 24", "chassis_mac": "",
                                       "chassis_ip": "192.168.0.2", "sys_name": ""}], "fdb": []},
            "192.168.0.2": {"lldp": [], "fdb": []},
        })
        self.assertEqual(nodes["sw"]["parent"], "gw")
        self.assertEqual(nodes["sw"]["link"]["port"], "port 24")

    def test_lldp_network_address_chassis_id_decoding(self):
        self.assertEqual(_lldp_chassis_ip(bytes([1, 192, 168, 0, 2]), 5), "192.168.0.2")
        self.assertEqual(_lldp_chassis_ip(bytes([2]) + bytes.fromhex("20010db8000000000000000000000001"), 5),
                         "2001:db8::1")
        self.assertEqual(_lldp_chassis_ip(bytes([1, 192, 168, 0, 2]), 4), "")



class VMwareTopologyEvidence(unittest.TestCase):
    def test_standalone_esxi_api_maps_guest_to_host_by_ip(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("esxi", "00:50:56:aa:bb:cc", "VMware", hostname="esxi", ip="192.168.0.119"),
            dev("guest", "00:0c:29:11:22:33", "guest", ip="192.168.0.22"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-topology.json")
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.119", "api_type": "HostAgent",
            "hypervisor_name": "esxi", "uuid": "vm-uuid-1", "name": "Ubuntu guest",
            "status": "poweredOn", "guest_os": "Ubuntu Linux",
            "macs": [{"mac": "00:0c:29:11:22:33", "interface": "Network adapter 1"}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["guest"]["parent"], "esxi")
        self.assertEqual(nodes["guest"]["hypervisor"]["host_id"], "esxi")
        self.assertEqual(nodes["guest"]["hypervisor"]["provider"], "vmware")
        self.assertEqual(nodes["guest"]["link"]["power_state"], "poweredOn")
        self.assertEqual(nodes["guest"]["relationship_confidence"], "high")
        self.assertIn("VMware vSphere API", nodes["guest"]["relationship_evidence"])
        self.assertEqual(nodes["esxi"]["kind"], "host")

    def test_vcenter_maps_guest_to_matching_esxi_host_name(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("vcenter", "00:50:56:aa:bb:cc", "vcenter", ip="192.168.0.10"),
            dev("esxi-a", "00:50:56:aa:bb:01", "esxi-a", hostname="esxi-a"),
            dev("esxi-b", "00:50:56:aa:bb:02", "server-b", hostname="server-b"),
            dev("guest", "00:0c:29:11:22:33", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-vcenter-match.json")
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
            "hypervisor_name": "server-b", "name": "Ubuntu guest", "guest_ip": "192.168.0.44",
            "macs": [{"mac": "00:0c:29:11:22:33", "network": "VM Network"}],
            "datastores": ["datastore1"],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["guest"]["parent"], "esxi-b")
        self.assertEqual(nodes["guest"]["hypervisor_relationship"]["host_id"], "esxi-b")
        self.assertEqual(nodes["guest"]["relationship_confidence"], "high")
        self.assertEqual(nodes["guest"]["link"]["networks"], ["VM Network"])
        self.assertEqual(nodes["guest"]["link"]["datastores"], ["datastore1"])
        self.assertEqual(nodes["guest"]["link"]["reported_ip"], "192.168.0.44")

    def test_vcenter_maps_multiple_guests_to_their_distinct_esxi_hosts(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("vcenter", "00:50:56:aa:bb:cc", "vcenter", ip="192.168.0.10"),
            dev("esxi-a", "00:50:56:aa:bb:01", "esxi-a", hostname="esxi-a"),
            dev("esxi-b", "00:50:56:aa:bb:02", "esxi-b", hostname="esxi-b"),
            dev("guest-a", "00:0c:29:11:22:31", "guest-a"),
            dev("guest-b", "00:0c:29:11:22:32", "guest-b"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-multi-host.json")
        t.set_hypervisors([
            {"provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
             "hypervisor_name": "esxi-a", "name": "Ubuntu", "macs": [{"mac": "00:0c:29:11:22:31"}]},
            {"provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
             "hypervisor_name": "esxi-b", "name": "Debian", "macs": [{"mac": "00:0c:29:11:22:32"}]},
        ], {"configured": True, "ok": True, "guests": 2})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["guest-a"]["parent"], "esxi-a")
        self.assertEqual(nodes["guest-b"]["parent"], "esxi-b")

    def test_duplicate_lan_guest_macs_are_not_assigned_by_api(self):
        shared_mac = "00:0c:29:11:22:33"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("esxi-a", "00:50:56:aa:bb:01", "esxi-a", hostname="esxi-a"),
            dev("guest-a", shared_mac, "guest-a"),
            dev("guest-b", shared_mac, "guest-b"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "duplicate-guest-mac.json")
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.10", "api_type": "HostAgent",
            "hypervisor_name": "esxi-a", "name": "Ubuntu",
            "macs": [{"mac": shared_mac}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        for guest_id in ("guest-a", "guest-b"):
            self.assertFalse(nodes[guest_id].get("hypervisor_relationship"))

    def test_conflicting_api_host_claims_leave_guest_unplaced(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("vcenter", "00:50:56:aa:bb:cc", "vcenter", ip="192.168.0.10"),
            dev("esxi-a", "00:50:56:aa:bb:01", "esxi-a", hostname="esxi-a"),
            dev("esxi-b", "00:50:56:aa:bb:02", "esxi-b", hostname="esxi-b"),
            dev("guest", "00:0c:29:11:22:33", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-conflicting-hosts.json")
        t.set_hypervisors([
            {"provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
             "hypervisor_name": "esxi-a", "name": "Ubuntu",
             "macs": [{"mac": "00:0c:29:11:22:33"}]},
            {"provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
             "hypervisor_name": "esxi-b", "name": "Ubuntu",
             "macs": [{"mac": "00:0c:29:11:22:33"}]},
        ])
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertFalse(nodes["guest"].get("hypervisor_relationship"))
        self.assertNotIn(nodes["guest"]["parent"], ("esxi-a", "esxi-b"))
        self.assertEqual(nodes["guest"]["relationship_confidence"], "low")

    def test_vcenter_does_not_guess_vm_host_from_vcenter_endpoint(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("vcenter", "00:50:56:aa:bb:cc", "vcenter", ip="192.168.0.10"),
            dev("esxi-a", "00:50:56:aa:bb:01", "esxi-a", hostname="esxi-a"),
            dev("guest", "00:0c:29:11:22:33", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-vcenter.json")
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.10", "api_type": "VirtualCenter",
            "hypervisor_name": "unseen-esxi", "name": "Ubuntu guest",
            "macs": [{"mac": "00:0c:29:11:22:33"}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertFalse(nodes["guest"].get("hypervisor_relationship"))


class VMwareDualRelationshipTests(unittest.TestCase):
    def test_vmware_unique_reported_ip_places_guest_under_esxi_host(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("sw", SW, "USW-16-PoE", ip="192.168.0.2"),
            dev("esxi", "00:50:56:aa:bb:01", "ESXi", hostname="esxi", ip="192.168.0.117"),
            dev("guest", "10:20:30:40:50:60", "VM guest", ip="192.168.0.50"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "vmware-dual-link.json")
        t.set_unifi({"devices": [{"mac": GW, "type": "udm", "name": "Gateway"},
                                  {"mac": SW, "type": "usw", "name": "USW-16-PoE"}],
                     "clients": [wired("10:20:30:40:50:60", 8)], "networks": []})
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.117", "api_type": "HostAgent",
            "hypervisor_name": "esxi", "name": "Ubuntu guest", "guest_ip": "192.168.0.50",
            "macs": [{"mac": "00:0c:29:aa:bb:cc"}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["guest"]["parent"], "esxi")
        self.assertEqual(nodes["guest"]["hypervisor"]["host_id"], "esxi")
        self.assertEqual(nodes["guest"]["hypervisor_relationship"]["how"], "ip")
        self.assertEqual(nodes["esxi"]["kind"], "host")
        self.assertEqual(nodes["esxi"]["extra"]["vms"], 1)


class ProxmoxTopologyEvidence(unittest.TestCase):
    def test_api_reported_guest_nic_maps_to_unique_node_host_with_high_confidence(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("pve", "AC:1F:6B:00:00:01", "pve", hostname="pve", ip="192.168.0.115"),
            dev("vm1", "BC:24:11:00:00:01", "guest", ip="192.168.0.44"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-topology.json")
        t.set_hypervisors([{
            "provider": "proxmox", "host": "192.168.0.115", "node": "pve",
            "vmid": 101, "name": "guest-101", "kind": "vm", "status": "running",
            "macs": [{"mac": "bc:24:11:00:00:01", "interface": "net0", "bridge": "vmbr0"}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["vm1"]["parent"], "pve")
        self.assertEqual(nodes["vm1"]["source"], "proxmox")
        self.assertEqual(nodes["vm1"]["link"]["how"], "api")
        self.assertEqual(nodes["vm1"]["relationship_confidence"], "high")
        self.assertIn("Proxmox API", nodes["vm1"]["relationship_evidence"])
        self.assertEqual(nodes["pve"]["kind"], "host")
        self.assertEqual(t.build()["sources"]["hypervisors"]["guests"], 1)

    def test_proxmox_hostname_enrichment_is_independent_of_host_mac_and_subnet(self):
        # API node names, not hardware OUIs or fixed LAN addresses, provide the hostname.
        cases = [
            ("D4:F5:EF:5F:C1:18", "192.168.0.115", "pve-edge"),
            ("A0:B1:C2:D3:E4:F5", "10.20.30.40", "compute-02"),
            ("02:AA:BB:CC:DD:EE", "172.20.5.9", "lab-node"),
        ]
        for index, (host_mac, host_ip, node_name) in enumerate(cases):
            with self.subTest(host_mac=host_mac, host_ip=host_ip, node_name=node_name):
                devices = [
                    dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
                    dev("pve", host_mac, host_mac, ip=host_ip),
                    dev("vm1", "BC:24:11:00:00:01", "guest", ip="192.168.0.44"),
                ]
                nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                                     label=lambda d: d.get("name") or d["ip"], net={})
                t = Topology(nm, Path(tempfile.mkdtemp()) / f"pve-hostname-{index}.json")
                t.set_hypervisors([{
                    "provider": "proxmox", "host": host_ip, "node": node_name,
                    "cluster_node_count": 1, "vmid": 101,
                    "macs": [{"mac": "bc:24:11:00:00:01"}],
                }], {"configured": True, "ok": True, "guests": 1})
                nodes = {n["id"]: n for n in t.build()["nodes"]}
                self.assertEqual(nodes["pve"]["name"], node_name)
                self.assertEqual(nodes["pve"]["hostname"], node_name)
                self.assertEqual(nodes["pve"]["mac"], host_mac)
                self.assertEqual(nodes["pve"]["extra"]["hypervisor"],
                                 {"provider": "proxmox", "node": node_name})
                self.assertEqual(nodes["pve"]["kind"], "host")
                self.assertEqual(nodes["vm1"]["parent"], "pve")
                self.assertEqual(nodes["vm1"]["source"], "proxmox")

    def test_multi_node_cluster_does_not_guess_host_from_shared_endpoint(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("pve-a", "AC:1F:6B:00:00:01", "node-a", ip="192.168.0.115"),
            dev("pve-b", "AC:1F:6B:00:00:02", "node-b", ip="192.168.0.116"),
            dev("vm1", "BC:24:11:00:00:01", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-cluster.json")
        t.set_hypervisors([
            {"provider": "proxmox", "host": "192.168.0.115", "node": "unknown-node",
             "vmid": 101, "macs": [{"mac": "bc:24:11:00:00:01"}]},
            {"provider": "proxmox", "host": "192.168.0.115", "node": "another-node",
             "vmid": 102, "macs": [{"mac": "bc:24:11:00:00:01"}]},
        ])
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertNotIn(nodes["vm1"]["source"], ("proxmox",))
        self.assertEqual(nodes["vm1"]["relationship_confidence"], "low")

    def test_invalid_cluster_node_count_does_not_assume_single_node(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("pve-a", "AC:1F:6B:00:00:01", "node-a", ip="192.168.0.115"),
            dev("vm1", "BC:24:11:00:00:01", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-invalid-cluster-count.json")
        t.set_hypervisors([{
            "provider": "proxmox", "host": "192.168.0.115", "node": "unseen-node",
            "cluster_node_count": "not-a-number", "vmid": 101,
            "macs": [{"mac": "bc:24:11:00:00:01"}],
        }])
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertNotEqual(nodes["vm1"]["source"], "proxmox")
        self.assertEqual(nodes["vm1"]["relationship_confidence"], "low")

    def test_partial_guest_inventory_does_not_mislabel_multinode_cluster_as_single_node(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("pve-a", "AC:1F:6B:00:00:01", "node-a", ip="192.168.0.115"),
            dev("pve-b", "AC:1F:6B:00:00:02", "node-b", ip="192.168.0.116"),
            dev("vm1", "BC:24:11:00:00:01", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-partial-cluster.json")
        # Only one node currently has guests, but the provider has confirmed
        # that the cluster itself contains two nodes.
        t.set_hypervisors([{
            "provider": "proxmox", "host": "192.168.0.115", "node": "unseen-node",
            "cluster_node_count": 2, "vmid": 101,
            "macs": [{"mac": "bc:24:11:00:00:01"}],
        }])
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertNotEqual(nodes["vm1"]["source"], "proxmox")
        self.assertEqual(nodes["vm1"]["relationship_confidence"], "low")

    def test_manual_guest_parent_is_never_overridden_by_api(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True),
            dev("pve", "AC:1F:6B:00:00:01", "pve", hostname="pve", ip="192.168.0.115"),
            dev("vm1", "BC:24:11:00:00:01", "guest"),
            dev("sw", SW, "switch"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-manual.json")
        t.set_manual("vm1", "sw")
        t.set_hypervisors([{
            "provider": "proxmox", "host": "192.168.0.115", "node": "pve",
            "vmid": 101, "macs": [{"mac": "bc:24:11:00:00:01"}],
        }])
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertEqual(nodes["vm1"]["parent"], "sw")
        self.assertEqual(nodes["vm1"]["source"], "manual")


if __name__ == "__main__":
    unittest.main()


class RelationshipEvidence(unittest.TestCase):
    def test_direct_controller_evidence_is_high_confidence(self):
        devices = [dev("gw", GW, "UDM", is_gateway=True), dev("sw", SW, "Agg"),
                   dev("pc", "10:20:30:00:00:10", "workstation")]
        _, nodes = build(devices, [wired("10:20:30:00:00:10", 8)], tmp=tempfile.mkdtemp())
        self.assertEqual(nodes["pc"]["relationship_confidence"], "high")
        self.assertIn("UniFi controller", nodes["pc"]["relationship_evidence"])

    def test_gateway_fallback_is_explicitly_low_confidence(self):
        devices = [dev("gw", GW, "UDM", is_gateway=True), dev("pc", "10:20:30:00:00:10", "workstation")]
        _, nodes = build(devices, [], tmp=tempfile.mkdtemp())
        self.assertEqual(nodes["pc"]["parent"], "gw")
        self.assertEqual(nodes["pc"]["relationship_confidence"], "low")
        self.assertIn("fallback", nodes["pc"]["relationship_evidence"])

    def test_manual_parent_is_high_confidence(self):
        devices = [dev("gw", GW, "UDM", is_gateway=True), dev("sw", SW, "Agg"),
                   dev("pc", "10:20:30:00:00:10", "workstation")]
        state = {"manual": {"pc": {"parent": "sw", "role": "auto", "medium": "auto", "zone": ""}}}
        _, nodes = build(devices, [], state=state, tmp=tempfile.mkdtemp())
        self.assertEqual(nodes["pc"]["relationship_confidence"], "high")
        self.assertEqual(nodes["pc"]["relationship_evidence"], "Parent selected manually")

    def test_vm_heuristic_is_medium_confidence(self):
        devices = [dev("gw", GW, "UDM", is_gateway=True), dev("sw", SW, "Agg"),
                   dev("pve", "AC:1F:6B:00:00:01", "DL360G7Proxmox"),
                   dev("vm", "BC:24:11:00:00:01", "guest")]
        clients = [wired("AC:1F:6B:00:00:01", 3), wired("BC:24:11:00:00:01", 3)]
        _, nodes = build(devices, clients, tmp=tempfile.mkdtemp())
        self.assertEqual(nodes["vm"]["source"], "vm")
        self.assertEqual(nodes["vm"]["relationship_confidence"], "medium")


class HypervisorAmbiguousEndpointTests(unittest.TestCase):
    def test_standalone_esxi_endpoint_ip_must_identify_one_device(self):
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="192.168.0.1"),
            dev("esxi", "00:50:56:aa:bb:01", "ESXi host", ip="192.168.0.10"),
            dev("duplicate", "10:20:30:aa:bb:cc", "Duplicate address", ip="192.168.0.10"),
            dev("guest", "00:0c:29:11:22:33", "guest"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "ambiguous-esxi-ip.json")
        t.set_hypervisors([{
            "provider": "vmware", "host": "192.168.0.10", "api_type": "HostAgent",
            "hypervisor_name": "not-discovered", "name": "Ubuntu guest",
            "macs": [{"mac": "00:0c:29:11:22:33"}],
        }], {"configured": True, "ok": True, "guests": 1})
        nodes = {n["id"]: n for n in t.build()["nodes"]}
        self.assertNotEqual(nodes["guest"]["parent"], "esxi")
        self.assertNotEqual(nodes["guest"]["parent"], "duplicate")
        self.assertNotEqual(nodes["guest"]["source"], "vmware")



class ProxmoxControllerAddressTests(unittest.TestCase):
    def test_unifi_reported_ip_fills_missing_proxmox_host_address(self):
        host_mac = "D4:F5:EF:5F:C1:18"
        host_ip = "10.30.40.12"
        guest_mac = "BC:24:11:00:00:01"
        devices = [
            dev("gw", GW, "Gateway", is_gateway=True, ip="10.30.40.1"),
            dev("sw", SW, "USW-Aggregation", ip="10.30.40.2"),
            dev("pve", host_mac, "", ip=""),
            dev("vm1", guest_mac, "guest", ip="10.30.40.44"),
        ]
        nm = SimpleNamespace(devices={d["id"]: d for d in devices},
                             label=lambda d: d.get("name") or d["ip"] or d["mac"], net={})
        t = Topology(nm, Path(tempfile.mkdtemp()) / "pve-controller-ip.json")
        t.set_unifi({
            "devices": [{"mac": GW, "type": "udm", "name": "Gateway"},
                        {"mac": SW, "type": "usw", "name": "USW-Aggregation"}],
            "clients": [
                {**wired(host_mac, 3), "ip": host_ip},
                {**wired(guest_mac, 3), "ip": "10.30.40.44"},
            ],
            "networks": [],
        })
        t.set_hypervisors([{
            "provider": "proxmox", "host": host_ip, "node": "compute-edge",
            "cluster_node_count": 1, "vmid": 101,
            "macs": [{"mac": guest_mac}],
        }], {"configured": True, "ok": True, "guests": 1})

        nodes = {node["id"]: node for node in t.build()["nodes"]}
        self.assertEqual(nodes["pve"]["ip"], host_ip)
        self.assertEqual(nodes["pve"]["name"], "compute-edge")
        self.assertEqual(nodes["pve"]["hostname"], "compute-edge")
        self.assertEqual(nodes["pve"]["mac"], host_mac)
        self.assertEqual(nodes["pve"]["parent"], "sw")
        self.assertEqual(nodes["vm1"]["parent"], "pve")
