#!/usr/bin/env python3
"""Negative tests for the app-image contract (alpha.13 §1.4).

Each case MUST be rejected by validation: unknown params, out-of-range
values, capability over-max (now declaration-fixed, so any site attempt),
device glob bypass, raw volume strings, and plaintext secrets.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "updater"))
import site_schema

DIGEST = (
    "ghcr.io/chalharu/dxp4800-smart@sha256:"
    "aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9"
)
DIGEST2 = DIGEST.replace("smart", "borg")
SAMBA_DIGEST = (
    "ghcr.io/chalharu/dxp4800-samba@sha256:"
    "bb7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9"
)


def base_apps():
    return [
        {"name": "smart", "image": DIGEST, "enabled": True},
        {
            "name": "borg",
            "image": DIGEST2,
            "enabled": True,
            "params": {
                "source_dirs": ["/mnt/tank/backup-src", "/mnt/tank/containers-data"],
            },
        },
    ]


def doc_with(apps):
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
        "apps": apps,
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


class TestAppContract(unittest.TestCase):
    def assert_rejected(self, apps, needle):
        errors = site_schema.validate(doc_with(apps))
        self.assertTrue(errors, f"expected rejection with {needle!r}, got clean")
        self.assertTrue(
            any(needle in e for e in errors),
            f"expected {needle!r} in {errors}",
        )

    def test_raw_volume_string_rejected(self):
        # volume: /:/host:rw equivalent — raw Volume= strings are gone.
        apps = base_apps()
        apps[0]["config"] = {"volume": "/:/host:rw"}
        self.assert_rejected(apps, "declaration-fixed")

    def test_capabilities_over_max_rejected(self):
        apps = base_apps()
        apps[0]["capabilities"] = ["SYS_RAWIO", "SYS_ADMIN", "NET_ADMIN"]
        self.assert_rejected(apps, "declaration-fixed")

    def test_devices_glob_bypass_rejected(self):
        for evil in ("*", "/dev/../etc/passwd"):
            apps = base_apps()
            apps[0]["devices"] = [evil]
            self.assert_rejected(apps, "declaration-fixed")

    def test_unknown_param_rejected(self):
        apps = base_apps()
        apps[1]["params"] = {"exec": "/bin/sh"}
        self.assert_rejected(apps, "unknown param")

    def test_out_of_range_param_rejected(self):
        apps = base_apps()
        apps[1]["params"] = {"source_dirs": ["/etc/passwd"]}
        self.assert_rejected(apps, "outside")

    def test_plaintext_secret_rejected(self):
        apps = base_apps()
        apps[1]["params"] = {
            "source_dirs": ["/mnt/tank/backup-src"],
            "repokey": "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----",
        }
        # repokey is not even a declared param — unknown first.
        self.assert_rejected(apps, "unknown param")

    def test_secret_sounding_param_name_rejected(self):
        # A declared-shape bypass attempt: smuggle a token through a
        # free-form string param (samba share_users is the only string).
        apps = [
            {"name": "smart", "image": DIGEST, "enabled": True},
            {
                "name": "samba",
                "image": SAMBA_DIGEST,
                "enabled": True,
                "params": {
                    "workgroup": "WORKGROUP",
                    "server_string": "nas-test",
                    "share_host_path": "/mnt/tank/share",
                    "share_guest_path": "/mnt/share",
                    "share_users": "@ghp_" + "A" * 30,
                    "tm_host_path": "/mnt/tank/timemachine",
                    "tm_guest_path": "/mnt/timemachine",
                    "tm_user": "tm-user",
                    "tm_max_size": "1024G",
                },
            },
        ]
        self.assert_rejected(apps, "key material")

    def test_valid_contract_passes(self):
        self.assertEqual(site_schema.validate(doc_with(base_apps())), [])

    def test_path_traversal_rejected(self):
        # The declaration patterns allow dots and slashes, so `/mnt/../etc`
        # would otherwise pass as "under /mnt". Every string param refuses
        # `..` components (borg source_dirs + samba host/guest paths).
        for evil in (
            "/mnt/../etc",
            "/mnt/tank/../../persist/secrets",
            "/mnt/tank/backup-src/../..",
        ):
            apps = base_apps()
            apps[1]["params"] = {"source_dirs": [evil]}
            self.assert_rejected(apps, "must not contain '..'")
        apps = [
            {"name": "smart", "image": DIGEST, "enabled": True},
            {
                "name": "samba",
                "image": SAMBA_DIGEST,
                "enabled": True,
                "params": {
                    "workgroup": "WORKGROUP",
                    "server_string": "nas-test",
                    "share_host_path": "/mnt/tank/../../etc",
                    "share_guest_path": "/mnt/share",
                    "share_users": "@share-users",
                    "tm_host_path": "/mnt/tank/timemachine",
                    "tm_guest_path": "/mnt/timemachine",
                    "tm_user": "tm-user",
                    "tm_max_size": "1024G",
                },
            },
        ]
        self.assert_rejected(apps, "must not contain '..'")

    def test_image_repo_swap_rejected(self):
        # Only the digest is site-settable: the repo is declaration-fixed.
        # A borg image under smart's repo (or any foreign repo) is refused.
        apps = base_apps()
        apps[0]["image"] = DIGEST2
        self.assert_rejected(apps, "repo must be")
        apps = base_apps()
        apps[0]["image"] = (
            "ghcr.io/attacker/dxp4800-smart@sha256:"
            "aa7a62603e687200382cf023f2e29e2e41d0acf89125c5adef123f2a916c42f9"
        )
        self.assert_rejected(apps, "repo must be")

    def test_stub_app_cannot_be_enabled(self):
        # versitygw pins itself shut (enableable: false): the placeholder
        # image must never converge.
        apps = base_apps()
        apps.append(
            {
                "name": "versitygw",
                "image": DIGEST.replace("smart", "versitygw"),
                "enabled": True,
            }
        )
        self.assert_rejected(apps, "cannot be enabled")


if __name__ == "__main__":
    unittest.main(verbosity=2)
