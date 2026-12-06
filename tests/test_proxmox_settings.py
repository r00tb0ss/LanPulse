# SPDX-License-Identifier: GPL-2.0-or-later
"""Settings regression tests for protected Proxmox API credentials."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import alerts  # noqa: E402


TOKEN = "lanpulse@pve!inventory=0123456789abcdef0123456789abcdef"


class ProxmoxSettingsTests(unittest.TestCase):
    def test_token_is_masked_and_mask_round_trips(self):
        current = alerts.with_defaults(None)
        current["hypervisors"]["proxmox"] = [{
            "id": "lab-pve", "host": "192.168.0.115", "token": TOKEN,
            "verify_tls": True, "enabled": True,
        }]
        public = alerts.masked(current)
        self.assertEqual(public["hypervisors"]["proxmox"][0]["token"], alerts.MASK)
        updated = alerts.apply_update(current, {"hypervisors": {"proxmox": [{
            "id": "lab-pve", "host": "192.168.0.115", "token": alerts.MASK,
            "verify_tls": True, "enabled": True,
        }]}})
        self.assertEqual(updated["hypervisors"]["proxmox"][0]["token"], TOKEN)

    def test_changing_host_drops_old_token_unless_retyped(self):
        current = alerts.with_defaults({"hypervisors": {"proxmox": [{
            "id": "lab-pve", "host": "192.168.0.115", "token": TOKEN,
        }]}})
        changed = alerts.apply_update(current, {"hypervisors": {"proxmox": [{
            "id": "lab-pve", "host": "192.168.0.116", "token": alerts.MASK,
        }]}})
        self.assertEqual(changed["hypervisors"]["proxmox"][0]["token"], "")
        retyped = alerts.apply_update(current, {"hypervisors": {"proxmox": [{
            "id": "lab-pve", "host": "192.168.0.116", "token": TOKEN,
        }]}})
        self.assertEqual(retyped["hypervisors"]["proxmox"][0]["token"], TOKEN)

    def test_rejects_public_loopback_invalid_and_duplicate_targets(self):
        current = alerts.with_defaults(None)
        updated = alerts.apply_update(current, {"hypervisors": {"proxmox": [
            {"id": "public", "host": "203.0.113.4", "token": TOKEN},
            {"id": "loopback", "host": "127.0.0.1", "token": TOKEN},
            {"id": "bad", "host": "not-an-ip", "token": TOKEN},
            {"id": "valid", "host": "192.168.0.115", "token": TOKEN},
            {"id": "valid", "host": "192.168.0.116", "token": TOKEN},
        ]}})
        self.assertEqual([x["id"] for x in updated["hypervisors"]["proxmox"]], ["valid"])

    def test_malformed_persisted_hypervisor_settings_are_normalized(self):
        self.assertEqual(alerts.with_defaults({"hypervisors": None})["hypervisors"], {"proxmox": [], "vmware": []})
        current = alerts.with_defaults({"hypervisors": {"proxmox": "invalid"}})
        self.assertEqual(alerts.masked(current)["hypervisors"]["proxmox"], [])
        self.assertEqual(alerts.masked(current)["hypervisors"]["vmware"], [])

    def test_invalid_token_is_not_saved(self):
        updated = alerts.apply_update(alerts.with_defaults(None), {
            "hypervisors": {"proxmox": [{
                "id": "lab", "host": "192.168.0.115", "token": "not-a-token",
            }]}
        })
        self.assertEqual(updated["hypervisors"]["proxmox"][0]["token"], "")



class VMwareSettingsTests(unittest.TestCase):
    def test_password_is_masked_and_round_trips(self):
        password = "VMware-secret-password"
        current = alerts.with_defaults(None)
        current["hypervisors"]["vmware"] = [{
            "id": "esxi-lab", "host": "192.168.0.119", "username": "lanpulse-ro",
            "password": password, "verify_tls": True, "enabled": True,
        }]
        public = alerts.masked(current)
        self.assertEqual(public["hypervisors"]["vmware"][0]["password"], alerts.MASK)
        updated = alerts.apply_update(current, {"hypervisors": {"vmware": [{
            "id": "esxi-lab", "host": "192.168.0.119", "username": "lanpulse-ro",
            "password": alerts.MASK, "verify_tls": True, "enabled": True,
        }]}})
        self.assertEqual(updated["hypervisors"]["vmware"][0]["password"], password)

    def test_changing_host_or_username_drops_password_unless_retyped(self):
        current = alerts.with_defaults({"hypervisors": {"vmware": [{
            "id": "esxi", "host": "192.168.0.119", "username": "root", "password": "secret",
        }]}})
        moved = alerts.apply_update(current, {"hypervisors": {"vmware": [{
            "id": "esxi", "host": "192.168.0.120", "username": "root", "password": alerts.MASK,
        }]}})
        self.assertEqual(moved["hypervisors"]["vmware"][0]["password"], "")
        account_changed = alerts.apply_update(current, {"hypervisors": {"vmware": [{
            "id": "esxi", "host": "192.168.0.119", "username": "lanpulse-ro", "password": alerts.MASK,
        }]}})
        self.assertEqual(account_changed["hypervisors"]["vmware"][0]["password"], "")

    def test_rejects_public_and_invalid_vmware_targets(self):
        current = alerts.with_defaults(None)
        updated = alerts.apply_update(current, {"hypervisors": {"vmware": [
            {"id": "public", "host": "203.0.113.10", "username": "u", "password": "p"},
            {"id": "loopback", "host": "127.0.0.1", "username": "u", "password": "p"},
            {"id": "bad", "host": "not-an-ip", "username": "u", "password": "p"},
            {"id": "valid", "host": "192.168.0.119", "username": "u", "password": "p"},
        ]}})
        self.assertEqual([x["id"] for x in updated["hypervisors"]["vmware"]], ["valid"])


if __name__ == "__main__":
    unittest.main()
