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
        self.assertEqual(alerts.with_defaults({"hypervisors": None})["hypervisors"], {"proxmox": []})
        current = alerts.with_defaults({"hypervisors": {"proxmox": "invalid"}})
        self.assertEqual(alerts.masked(current)["hypervisors"]["proxmox"], [])

    def test_invalid_token_is_not_saved(self):
        updated = alerts.apply_update(alerts.with_defaults(None), {
            "hypervisors": {"proxmox": [{
                "id": "lab", "host": "192.168.0.115", "token": "not-a-token",
            }]}
        })
        self.assertEqual(updated["hypervisors"]["proxmox"][0]["token"], "")


if __name__ == "__main__":
    unittest.main()
