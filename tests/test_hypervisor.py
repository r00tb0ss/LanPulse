# SPDX-License-Identifier: GPL-2.0-or-later
import io
import json
import unittest
from unittest.mock import patch

from hypervisor import ProxmoxClient, ProxmoxError, macs_from_config


class ProxmoxInventoryTests(unittest.TestCase):
    def test_extracts_unique_macs_only_from_network_config(self):
        config = {
            "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1",
            "net1": "e1000=BC:24:11:00:00:02,bridge=vmbr1",
            "description": "not a NIC: aa:bb:cc:dd:ee:ff",
            "net2": "link_down=1",
            "unused": "virtio=00:11:22:33:44:55",
        }
        self.assertEqual(macs_from_config(config), [
            "bc:24:11:00:00:01", "bc:24:11:00:00:02",
        ])

    def test_rejects_plain_http_and_embedded_credentials(self):
        with self.assertRaises(ValueError):
            ProxmoxClient("http://192.168.0.10:8006", "user@pve!lanpulse", "secret")
        with self.assertRaises(ValueError):
            ProxmoxClient("https://user:pass@pve.local:8006", "user@pve!lanpulse", "secret")

    def test_lists_qemu_and_lxc_with_configured_macs_using_get_only(self):
        payloads = [
            {"data": [
                {"type": "qemu", "vmid": 101, "node": "pve-a", "name": "LanPulse", "status": "running"},
                {"type": "lxc", "vmid": 202, "node": "pve-a", "name": "dns", "status": "running"},
                {"type": "storage", "vmid": 0, "node": "pve-a"},
            ]},
            {"data": {"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"}},
            {"data": {"net0": "eth0=name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:00:02"}},
        ]
        requests = []

        def fake_urlopen(request, timeout, context):
            requests.append(request)
            raw = json.dumps(payloads.pop(0)).encode()
            response = io.BytesIO(raw)
            response.__enter__ = lambda: response
            response.__exit__ = lambda *args: None
            return response

        client = ProxmoxClient("https://pve.local:8006", "lanpulse@pve!inventory", "token-secret")
        with patch("hypervisor.urllib.request.urlopen", side_effect=fake_urlopen):
            guests = client.list_guests()

        self.assertEqual([g["kind"] for g in guests], ["qemu", "lxc"])
        self.assertEqual(guests[0]["macs"], ["bc:24:11:00:00:01"])
        self.assertEqual(guests[1]["macs"], ["02:00:00:00:00:02"])
        self.assertTrue(all(r.get_method() == "GET" for r in requests))
        self.assertEqual(requests[0].get_header("Authorization"),
                         "PVEAPIToken=lanpulse@pve!inventory=token-secret")
        self.assertIn("/cluster/resources?type=vm", requests[0].full_url)

    def test_http_errors_do_not_expose_token(self):
        import urllib.error
        client = ProxmoxClient("https://pve.local:8006", "lanpulse@pve!inventory", "secret-value")
        error = urllib.error.HTTPError("https://pve.local", 403, "Forbidden", {}, None)
        with patch("hypervisor.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(ProxmoxError) as caught:
                client._get("version")
        self.assertNotIn("secret-value", str(caught.exception))
        self.assertIn("HTTP 403", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
