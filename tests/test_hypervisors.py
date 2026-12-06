# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only Proxmox API provider tests."""
import json
import unittest
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

from hypervisors import HypervisorError, ProxmoxProvider, VMwareProvider


TOKEN = "lanpulse@pve!inventory=0123456789abcdef0123456789abcdef"


class Response:
    def __init__(self, payload):
        self.payload = json.dumps({"data": payload}).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit):
        return self.payload[:limit]


class ProxmoxProviderTests(unittest.TestCase):
    def provider(self):
        return ProxmoxProvider("192.168.0.115", TOKEN)

    def test_requires_private_host_and_complete_token(self):
        with self.assertRaises(ValueError):
            ProxmoxProvider("203.0.113.10", TOKEN)
        with self.assertRaises(ValueError):
            ProxmoxProvider("0.0.0.0", TOKEN)
        with self.assertRaises(ValueError):
            ProxmoxProvider("127.0.0.1", TOKEN)
        with self.assertRaises(ValueError):
            ProxmoxProvider("192.168.0.115", "not-a-token")

    def test_ipv6_host_is_bracketed_in_api_url(self):
        provider = ProxmoxProvider("fd00::115", TOKEN)
        seen = []

        def open_request(request, timeout):
            seen.append(request.full_url)
            return Response([])

        with patch.object(provider.opener, "open", side_effect=open_request):
            self.assertEqual(provider.inventory(), [])
        self.assertTrue(seen[0].startswith("https://[fd00::115]:8006/"))

    def test_parses_qemu_and_lxc_mac_formats(self):
        rows = ProxmoxProvider._interfaces({
            "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1",
            "net1": "e1000=BC:24:11:00:00:02,bridge=vmbr1",
            "net2": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,ip=dhcp",
            "ide0": "local:iso/test.iso",
            "net3": "virtio=not-a-mac,bridge=vmbr0",
        })
        self.assertEqual([x["mac"] for x in rows], [
            "bc:24:11:00:00:01", "bc:24:11:00:00:02", "bc:24:11:00:00:03"
        ])
        self.assertEqual(rows[0]["bridge"], "vmbr0")

    def test_inventory_uses_read_only_cluster_and_guest_config_endpoints(self):
        provider = self.provider()
        inventory_rows = [
            {"type": "qemu", "vmid": 101, "node": "pve-a", "name": "dns", "status": "running"},
            {"type": "lxc", "vmid": 102, "node": "pve-a", "name": "proxy", "status": "stopped"},
            {"type": "storage", "vmid": 999, "node": "pve-a"},
        ]
        seen = []

        def open_request(request, timeout):
            seen.append((request.full_url, request.get_method(), request.get_header("Authorization"), timeout))
            if request.full_url.endswith("/api2/json/nodes"):
                return Response([{"node": "pve-a", "status": "online"}])
            if "cluster/resources" in request.full_url:
                return Response(inventory_rows)
            if "/qemu/101/config" in request.full_url:
                return Response({"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"})
            if "/lxc/102/config" in request.full_url:
                return Response({"net0": "name=eth0,bridge=vmbr1,hwaddr=BC:24:11:00:00:02"})
            raise AssertionError("Unexpected Proxmox API path: " + request.full_url)

        with patch.object(provider.opener, "open", side_effect=open_request):
            inventory = provider.inventory()

        self.assertEqual(len(inventory), 2)
        self.assertEqual(inventory[0]["cluster_node_count"], 1)
        self.assertEqual(inventory[0]["kind"], "vm")
        self.assertEqual(inventory[0]["macs"][0]["mac"], "bc:24:11:00:00:01")
        self.assertEqual(inventory[1]["kind"], "container")
        self.assertEqual(inventory[1]["macs"][0]["bridge"], "vmbr1")
        self.assertEqual([x[1] for x in seen], ["GET", "GET", "GET", "GET"])
        self.assertTrue(all(x[2] == f"PVEAPIToken={TOKEN}" for x in seen))
        self.assertTrue(all("/api2/json/" in x[0] for x in seen))

    def test_nodes_returns_real_cluster_nodes(self):
        provider = self.provider()
        with patch.object(provider, "_get", return_value=[
            {"node": "pve-a", "status": "online"},
            {"node": "pve-b", "status": "offline"},
        ]):
            self.assertEqual(provider.nodes(), [
                {"node": "pve-a", "status": "online"},
                {"node": "pve-b", "status": "offline"},
            ])

    def test_nodes_rejects_invalid_entries_instead_of_under_counting_cluster(self):
        provider = self.provider()
        for rows in (
            [{"node": "pve-a"}, {"node": "../bad"}],
            [{"node": "pve-a"}, None],
            [{"node": "pve-a"}, {"node": "pve-a"}],
        ):
            with self.subTest(rows=rows), patch.object(provider, "_get", return_value=rows):
                with self.assertRaisesRegex(HypervisorError, "incomplete|ambiguous"):
                    provider.nodes()

    def test_inventory_records_full_cluster_node_count(self):
        provider = self.provider()
        rows = [{"type": "qemu", "vmid": 101, "node": "pve-a", "name": "dns"}]
        with patch.object(provider, "_get", side_effect=[
            [{"node": "pve-a"}, {"node": "pve-b"}],
            rows,
            {"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"},
        ]):
            inventory = provider.inventory()
        guests = [item for item in inventory if item.get("kind") != "host"]
        hosts = [item for item in inventory if item.get("kind") == "host"]
        self.assertEqual(len(guests), 1)
        self.assertEqual(guests[0]["cluster_node_count"], 2)
        self.assertEqual(guests[0]["node"], "pve-a")
        self.assertEqual(hosts[0]["node"], "pve-b")

    def test_inventory_returns_host_identity_when_node_has_no_guests(self):
        provider = self.provider()
        with patch.object(provider, "_get", side_effect=[
            [{"node": "pve-empty", "status": "online"}],
            [],
        ]):
            inventory = provider.inventory()
        self.assertEqual(inventory, [{
            "provider": "proxmox", "kind": "host", "host": "192.168.0.115",
            "node": "pve-empty", "status": "online", "cluster_node_count": 1,
        }])

    def test_rejects_unexpected_inventory_shape(self):
        provider = self.provider()
        with patch.object(provider, "_get", side_effect=[[], {"unexpected": True}]):
            with self.assertRaises(HypervisorError):
                provider.inventory()

    def test_rejects_truncated_proxmox_guest_inventory(self):
        provider = self.provider()
        rows = [{"type": "qemu", "vmid": n + 1, "node": "pve-a"} for n in range(2001)]
        with patch.object(provider, "_get", side_effect=[[], rows]):
            with self.assertRaisesRegex(HypervisorError, "incomplete inventory"):
                provider.inventory()

    def test_rejects_truncated_proxmox_node_inventory(self):
        provider = self.provider()
        rows = [{"node": f"pve-{n}", "status": "online"} for n in range(257)]
        with patch.object(provider, "_get", return_value=rows):
            with self.assertRaisesRegex(HypervisorError, "incomplete node inventory"):
                provider.nodes()


if __name__ == "__main__":
    unittest.main()



class VMwareProviderTests(unittest.TestCase):
    def provider(self, **kwargs):
        args = {"host": "192.168.0.119", "username": "lanpulse-ro", "password": "test-password"}
        args.update(kwargs)
        return VMwareProvider(**args)

    def test_rejects_public_or_invalid_targets(self):
        for host in ("8.8.8.8", "127.0.0.1", "192.168.1.2%eth0", "not-an-ip"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.provider(host=host)

    def test_requires_credentials(self):
        with self.assertRaises(ValueError):
            self.provider(username="")
        with self.assertRaises(ValueError):
            self.provider(password="")

    def test_extracts_virtual_nic_mac_and_portgroup(self):
        class DeviceInfo:
            label = "Network adapter 1"
        class Port:
            portgroupKey = "dvportgroup-42"
        class Backing:
            deviceName = "VM Network"
            port = Port()
        class Nic:
            macAddress = "00:0c:29:aa:bb:cc"
            deviceInfo = DeviceInfo()
            backing = Backing()
        self.assertEqual(VMwareProvider._macs([Nic()]), [{
            "mac": "00:0c:29:aa:bb:cc", "interface": "Network adapter 1",
            "network": "VM Network", "network_id": "dvportgroup-42",
        }])

    def test_inventory_reads_vm_state_nics_and_closes_session(self):
        provider = self.provider()
        nic = SimpleNamespace(macAddress="00:0c:29:11:22:33",
                              deviceInfo=SimpleNamespace(label="Network adapter 1"),
                              backing=SimpleNamespace(deviceName="VM Network",
                                                      port=SimpleNamespace(portgroupKey="pg-42")))
        vm = object()
        host_ref = SimpleNamespace(_moId="host-1")
        # PropertyCollector returns one DynamicProperty per requested path;
        # it does not synthesize a parent "config" object for config.* paths.
        props = [
            SimpleNamespace(name="name", val="Ubuntu"),
            SimpleNamespace(name="config.name", val="Ubuntu"),
            SimpleNamespace(name="config.instanceUuid", val="vm-uuid"),
            SimpleNamespace(name="config.uuid", val="uuid"),
            SimpleNamespace(name="config.guestFullName", val="Ubuntu Linux"),
            SimpleNamespace(name="config.guestId", val="ubuntu64Guest"),
            SimpleNamespace(name="config.hardware.device", val=[nic]),
            SimpleNamespace(name="config.datastoreUrl", val=[SimpleNamespace(name="datastore1")]),
            SimpleNamespace(name="runtime.powerState", val="poweredOn"),
            SimpleNamespace(name="runtime.host", val=host_ref),
            SimpleNamespace(name="summary.guest.ipAddress", val="192.168.0.22"),
        ]
        view = SimpleNamespace(Destroy=MagicMock())
        second_vm = object()
        second_props = [
            SimpleNamespace(name="name", val="Debian"),
            SimpleNamespace(name="config.name", val="Debian"),
            SimpleNamespace(name="runtime.host", val=host_ref),
            SimpleNamespace(name="runtime.powerState", val="poweredOff"),
        ]
        page = SimpleNamespace(objects=[SimpleNamespace(obj=vm, propSet=props)], token="vm-page-2")
        next_page = SimpleNamespace(objects=[SimpleNamespace(obj=second_vm, propSet=second_props)], token=None)
        host_page = SimpleNamespace(
            objects=[SimpleNamespace(obj=host_ref, propSet=[SimpleNamespace(name="name", val="esxi.lab")])],
            token=None,
        )
        collector = SimpleNamespace(
            RetrievePropertiesEx=MagicMock(side_effect=[page, host_page]),
            ContinueRetrievePropertiesEx=MagicMock(return_value=next_page),
        )
        content = SimpleNamespace(
            about=SimpleNamespace(apiType="HostAgent"),
            viewManager=SimpleNamespace(CreateContainerView=MagicMock(return_value=view)),
            propertyCollector=collector, rootFolder=object(),
        )
        service = SimpleNamespace(RetrieveContent=MagicMock(return_value=content))
        connect_module = ModuleType("pyVim.connect")
        connect_module.SmartConnect = MagicMock(return_value=service)
        connect_module.Disconnect = MagicMock()
        pyvim_module = ModuleType("pyVim")
        pyvim_module.__path__ = []
        factory = lambda **kwargs: SimpleNamespace(**kwargs)
        property_collector = SimpleNamespace(
            TraversalSpec=factory, ObjectSpec=factory, PropertySpec=factory,
            FilterSpec=factory, RetrieveOptions=factory,
        )
        pyvmomi_module = ModuleType("pyVmomi")
        pyvmomi_module.vim = SimpleNamespace(
            VirtualMachine=object, HostSystem=object, view=SimpleNamespace(ContainerView=object),
            PropertyCollector=property_collector,
        )
        with patch.dict("sys.modules", {
            "pyVim": pyvim_module, "pyVim.connect": connect_module, "pyVmomi": pyvmomi_module,
        }):
            result = provider.inventory()
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["status"], "poweredOn")
        self.assertEqual(result[0]["guest_ip"], "192.168.0.22")
        self.assertEqual(result[0]["hypervisor_name"], "esxi.lab")
        self.assertEqual(result[0]["api_type"], "HostAgent")
        self.assertEqual(result[0]["macs"][0]["network_id"], "pg-42")
        self.assertEqual(result[0]["datastores"], ["datastore1"])
        self.assertEqual(result[1]["name"], "Debian")
        self.assertEqual(result[1]["hypervisor_name"], "esxi.lab")
        view.Destroy.assert_called_once()
        connect_module.Disconnect.assert_called_once_with(service)
        self.assertEqual(collector.RetrievePropertiesEx.call_count, 2)
        collector.ContinueRetrievePropertiesEx.assert_called_once_with(token="vm-page-2")

    def test_host_lookup_follows_property_collector_pages(self):
        provider = self.provider()
        host_a = SimpleNamespace(_moId="host-1")
        host_b = SimpleNamespace(_moId="host-2")
        vm_page = SimpleNamespace(objects=[
            SimpleNamespace(obj=object(), propSet=[
                SimpleNamespace(name="config.name", val="Ubuntu"),
                SimpleNamespace(name="runtime.host", val=host_a),
            ]),
            SimpleNamespace(obj=object(), propSet=[
                SimpleNamespace(name="config.name", val="Debian"),
                SimpleNamespace(name="runtime.host", val=host_b),
            ]),
        ], token=None)
        host_page = SimpleNamespace(objects=[
            SimpleNamespace(obj=host_a, propSet=[SimpleNamespace(name="name", val="esxi-a")]),
        ], token="host-page-2")
        host_next_page = SimpleNamespace(objects=[
            SimpleNamespace(obj=host_b, propSet=[SimpleNamespace(name="name", val="esxi-b")]),
        ], token=None)
        view = SimpleNamespace(Destroy=MagicMock())
        collector = SimpleNamespace(
            RetrievePropertiesEx=MagicMock(side_effect=[vm_page, host_page]),
            ContinueRetrievePropertiesEx=MagicMock(return_value=host_next_page),
        )
        content = SimpleNamespace(
            about=SimpleNamespace(apiType="VirtualCenter"),
            viewManager=SimpleNamespace(CreateContainerView=MagicMock(return_value=view)),
            propertyCollector=collector, rootFolder=object(),
        )
        service = SimpleNamespace(RetrieveContent=MagicMock(return_value=content))
        connect_module = ModuleType("pyVim.connect")
        connect_module.SmartConnect = MagicMock(return_value=service)
        connect_module.Disconnect = MagicMock()
        pyvim_module = ModuleType("pyVim")
        pyvim_module.__path__ = []
        factory = lambda **kwargs: SimpleNamespace(**kwargs)
        property_collector = SimpleNamespace(
            TraversalSpec=factory, ObjectSpec=factory, PropertySpec=factory,
            FilterSpec=factory, RetrieveOptions=factory)
        pyvmomi_module = ModuleType("pyVmomi")
        pyvmomi_module.vim = SimpleNamespace(
            VirtualMachine=object, HostSystem=object,
            view=SimpleNamespace(ContainerView=object),
            PropertyCollector=property_collector)
        with patch.dict("sys.modules", {
            "pyVim": pyvim_module, "pyVim.connect": connect_module, "pyVmomi": pyvmomi_module,
        }):
            result = provider.inventory()
        self.assertEqual([guest["hypervisor_name"] for guest in result], ["esxi-a", "esxi-b"])
        collector.ContinueRetrievePropertiesEx.assert_called_once_with(token="host-page-2")
        view.Destroy.assert_called_once()
        connect_module.Disconnect.assert_called_once_with(service)

    def test_unresolved_esxi_host_name_fails_and_closes_session(self):
        provider = self.provider()
        host_ref = SimpleNamespace(_moId="host-missing")
        vm_props = [
            SimpleNamespace(name="config.name", val="Ubuntu"),
            SimpleNamespace(name="runtime.host", val=host_ref),
        ]
        view = SimpleNamespace(Destroy=MagicMock())
        vm_page = SimpleNamespace(
            objects=[SimpleNamespace(obj=object(), propSet=vm_props)], token=None)
        unresolved_host_page = SimpleNamespace(objects=[], token=None)
        collector = SimpleNamespace(
            RetrievePropertiesEx=MagicMock(side_effect=[vm_page, unresolved_host_page]),
            ContinueRetrievePropertiesEx=MagicMock())
        content = SimpleNamespace(
            about=SimpleNamespace(apiType="VirtualCenter"),
            viewManager=SimpleNamespace(CreateContainerView=MagicMock(return_value=view)),
            propertyCollector=collector, rootFolder=object())
        service = SimpleNamespace(RetrieveContent=MagicMock(return_value=content))
        connect_module = ModuleType("pyVim.connect")
        connect_module.SmartConnect = MagicMock(return_value=service)
        connect_module.Disconnect = MagicMock()
        pyvim_module = ModuleType("pyVim")
        pyvim_module.__path__ = []
        factory = lambda **kwargs: SimpleNamespace(**kwargs)
        property_collector = SimpleNamespace(
            TraversalSpec=factory, ObjectSpec=factory, PropertySpec=factory,
            FilterSpec=factory, RetrieveOptions=factory)
        pyvmomi_module = ModuleType("pyVmomi")
        pyvmomi_module.vim = SimpleNamespace(
            VirtualMachine=object, HostSystem=object,
            view=SimpleNamespace(ContainerView=object),
            PropertyCollector=property_collector)
        with patch.dict("sys.modules", {
            "pyVim": pyvim_module, "pyVim.connect": connect_module, "pyVmomi": pyvmomi_module,
        }):
            with self.assertRaisesRegex(HypervisorError, "could not resolve every ESXi host name"):
                provider.inventory()
        view.Destroy.assert_called_once()
        connect_module.Disconnect.assert_called_once_with(service)

    def test_missing_optional_sdk_is_reported_cleanly(self):
        provider = self.provider()
        with patch.dict("sys.modules", {"pyVim": None, "pyVim.connect": None, "pyVmomi": None}):
            with self.assertRaisesRegex(HypervisorError, "optional pyvmomi"):
                provider.inventory()
