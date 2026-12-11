#!/usr/bin/env python3
"""Unit tests for updater/site_schema.py (fast, no VM, stdlib + yaml).

Run: python3 tests/test-site-schema.py
Exit nonzero on any failure (suitable for run-static-checks.sh).
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "updater"))
import site_schema

DIGEST = (
    "ghcr.io/chalharu/dxp4800-smart@sha256:"
    "aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9"
)


def valid_doc():
    return {
        "schema_version": 1,
        "pause": False,
        "system": {
            "hostname": "nas102",
            "timezone": "Asia/Tokyo",
            "admin": {"user": "siteadmin", "ssh_key_ref": "admin.pub"},
            "network": {
                "interfaces": {
                    "enp6s0": {
                        "address": "203.0.113.12/24",
                        "gateway": "203.0.113.1",
                        "dns": ["203.0.113.1"],
                    },
                },
            },
            "zfs_arc_max": 8589934592,
            "zram_size_mb": 8192,
        },
        "storage": {"pools": ["tank"], "mountpoints": ["/mnt/tank"]},
        "base_image": {"release": "v0.1.0-alpha.13"},
        "reboot_policy": "manual",
        "fetch": {
            "repo": "example/dxp4800-plus-homelab",
            "ref": "main",
            "on_calendar": "hourly",
            "installation_id": 12345678,
        },
        "apps": [
            {
                "name": "smart",
                "image": DIGEST,
                "enabled": True,
            },
        ],
        "maintenance": {
            "smart": {
                "on_calendar": "daily",
                "on_boot": True,
                "warn_pending": 16,
                "warn_reallocated": 8,
                "warn_uncorrectable": 1,
            },
            "scrub": {"on_calendar": "Sun *-*-1..7 02:00:00"},
            "backup": {"on_calendar": "daily"},
            "tempmon": {
                "interval": "5min",
                "drive_warn_c": 50,
                "cpu_warn_c": 85,
            },
            "fan_min_rpm": 0,
        },
        "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
        "prune": {"disk_pressure_threshold_percent": 85},
    }


class TestSiteSchema(unittest.TestCase):
    def assert_valid(self, doc):
        errors = site_schema.validate(doc)
        self.assertEqual(errors, [], f"expected clean, got {errors}")

    def assert_invalid(self, doc, needle):
        errors = site_schema.validate(doc)
        self.assertTrue(errors, f"expected failure containing {needle!r}, got clean")
        self.assertTrue(
            any(needle in e for e in errors),
            f"expected {needle!r} in {errors}",
        )

    def test_valid_doc_passes(self):
        self.assertEqual(site_schema.validate(valid_doc()), [])

    def test_unknown_top_level_key_rejected(self):
        doc = valid_doc()
        doc["surprise"] = 1
        self.assert_invalid(doc, "unknown key")

    def test_missing_top_level_key_rejected(self):
        doc = valid_doc()
        del doc["apps"]
        self.assert_invalid(doc, "missing key")

    def test_unknown_nested_key_rejected(self):
        doc = valid_doc()
        doc["system"]["bogus"] = 1
        self.assert_invalid(doc, "system: unknown key")

    def test_bad_schema_version(self):
        doc = valid_doc()
        doc["schema_version"] = 2
        self.assert_invalid(doc, "schema_version")

    def test_bad_hostname(self):
        for bad in ["NAS102", "-lead", "toolong" * 10, "under_score"]:
            doc = valid_doc()
            doc["system"]["hostname"] = bad
            self.assert_invalid(doc, "system.hostname")

    def test_bad_timezone(self):
        doc = valid_doc()
        doc["system"]["timezone"] = "not-a-zone"
        self.assert_invalid(doc, "system.timezone")

    def test_bad_ifname_rejected(self):
        doc = valid_doc()
        doc["system"]["network"]["interfaces"]["bad name!"] = {"dhcp": True}
        self.assert_invalid(doc, "bad interface name")

    def test_glob_ifname_accepted(self):
        doc = valid_doc()
        doc["system"]["network"]["interfaces"] = {"en*": {"dhcp": True}}
        self.assertEqual(site_schema.validate(doc), [])

    def test_empty_pools_accepted(self):
        doc = valid_doc()
        doc["storage"]["pools"] = []
        self.assertEqual(site_schema.validate(doc), [])

    def test_zfs_data_refs_accepted(self):
        # Alpha.14: the zfs/ pair matches the private repo layout; the
        # fetch allowlist carries exactly these names.
        doc = valid_doc()
        doc["storage"]["datasets_ref"] = "zfs/datasets.yaml"
        doc["storage"]["snapshot_policy_ref"] = "zfs/snapshot-policy.yaml"
        self.assert_valid(doc)

    def test_root_data_refs_deprecated_but_accepted(self):
        # B-1 transition: the pre-alpha.14 root names are deprecated but
        # must still validate — refusing either spelling would open a
        # converge-failure window whatever the public/private merge order.
        doc = valid_doc()
        doc["storage"]["datasets_ref"] = "datasets.yaml"
        self.assert_valid(doc)
        doc = valid_doc()
        doc["storage"]["snapshot_policy_ref"] = "snapshot-policy.yaml"
        self.assert_valid(doc)

    def test_absolute_ssh_key_ref_rejected(self):
        doc = valid_doc()
        doc["system"]["admin"]["ssh_key_ref"] = "/etc/passwd"
        self.assert_invalid(doc, "ssh_key_ref")

    def test_traversal_ssh_key_ref_rejected(self):
        doc = valid_doc()
        doc["system"]["admin"]["ssh_key_ref"] = "../escape.pub"
        self.assert_invalid(doc, "ssh_key_ref")

    def test_dhcp_and_address_conflict(self):
        doc = valid_doc()
        iface = doc["system"]["network"]["interfaces"]["enp6s0"]
        iface["dhcp"] = True
        self.assert_invalid(doc, "conflict")

    def test_neither_dhcp_nor_address(self):
        doc = valid_doc()
        iface = doc["system"]["network"]["interfaces"]["enp6s0"]
        del iface["address"]
        self.assert_invalid(doc, "need dhcp")

    def test_bad_cidr(self):
        doc = valid_doc()
        doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = "999.1.1.1/24"
        self.assert_invalid(doc, "bad CIDR")

    def test_bad_release(self):
        doc = valid_doc()
        doc["base_image"]["release"] = "0.1.0-alpha.13"
        self.assert_invalid(doc, "base_image.release")

    def test_non_ghcr_image_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["image"] = "localhost/dxp4800-smart:1"
        self.assert_invalid(doc, "apps[0].image")

    def test_placeholder_digest_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["image"] = "ghcr.io/chalharu/dxp4800-smart@sha256:" + "0" * 64
        self.assert_invalid(doc, "placeholder digest")

    def test_placeholder_digest_allowed_when_disabled(self):
        # Alpha.14: a disabled app pins no bytes yet — the all-zero
        # marker is accepted as explicit "not yet pinned" and converge
        # renders nothing for it. Enabling with it stays refused.
        doc = valid_doc()
        doc["apps"][0]["image"] = "ghcr.io/chalharu/dxp4800-smart@sha256:" + "0" * 64
        doc["apps"][0]["enabled"] = False
        self.assert_valid(doc)

    def test_placeholder_digest_rejected_when_enabling(self):
        doc = valid_doc()
        doc["apps"][0]["image"] = "ghcr.io/chalharu/dxp4800-smart@sha256:" + "0" * 64
        doc["apps"][0]["enabled"] = True
        self.assert_invalid(doc, "placeholder digest")

    def test_unknown_app_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["name"] = "cryptominer"
        self.assert_invalid(doc, "apps[0].name")

    def test_duplicate_app_rejected(self):
        doc = valid_doc()
        doc["apps"].append(copy.deepcopy(doc["apps"][0]))
        self.assert_invalid(doc, "duplicate app")

    def test_removed_network_key_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["network"] = "none"
        self.assert_invalid(doc, "declaration-fixed")

    def test_removed_devices_key_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["devices"] = ["/dev/disk/by-id/ata-*"]
        self.assert_invalid(doc, "declaration-fixed")

    def test_removed_capabilities_key_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["capabilities"] = ["SYS_RAWIO"]
        self.assert_invalid(doc, "declaration-fixed")

    def test_removed_config_key_rejected(self):
        doc = valid_doc()
        doc["apps"][0]["config"] = {"volume": "/:/host:ro"}
        self.assert_invalid(doc, "declaration-fixed")

    def test_plaintext_secrets_ref_rejected(self):
        doc = valid_doc()
        doc["notify"]["secrets_ref"] = "secrets/notify.env"
        self.assert_invalid(doc, "secrets_ref")

    def test_bad_reboot_policy(self):
        doc = valid_doc()
        doc["reboot_policy"] = "sometimes"
        self.assert_invalid(doc, "reboot_policy")

    def test_bad_prune_threshold(self):
        doc = valid_doc()
        doc["prune"]["disk_pressure_threshold_percent"] = 100
        self.assert_invalid(doc, "prune")

    def test_non_map_top_level(self):
        self.assertTrue(site_schema.validate(["nope"]))

    def test_pause_must_be_bool(self):
        doc = valid_doc()
        doc["pause"] = "yes"
        self.assert_invalid(doc, "pause")


if __name__ == "__main__":
    unittest.main(verbosity=2)
