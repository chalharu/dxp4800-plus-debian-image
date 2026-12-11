#!/usr/bin/env python3
"""Fixture tests for updater/site_fetch.py (no root, no outside network).

API is stubbed with a localhost HTTP server (DXP4800_GITHUB_API).
"""

import base64
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "updater"))
import site_fetch


def make_tarball(members: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in members.items():
            data = content.encode()
            info = tarfile.TarInfo(name=f"repo-abc123/{name}")
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class StubAPI:
    """Canned GitHub App API + tarball endpoint on localhost."""

    def __init__(self, tarball: bytes, sha: str):
        self.tarball = tarball
        self.sha = sha
        self.hits: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, payload: bytes, ctype: str):
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                outer.hits.append(f"POST {self.path}")
                assert self.headers.get("Authorization", "").startswith("Bearer "), (
                    "JWT missing"
                )
                self._send(
                    json.dumps({"token": "test-token"}).encode(),
                    "application/json",
                )

            def do_GET(self):
                outer.hits.append(f"GET {self.path}")
                if self.path.startswith("/repos/") and "/commits/" in self.path:
                    self._send(
                        json.dumps({"sha": outer.sha}).encode(),
                        "application/json",
                    )
                elif "/tarball/" in self.path:
                    assert (
                        self.headers.get("Authorization", "") == "Bearer test-token"
                    ), "installation token missing"
                    self._send(outer.tarball, "application/octet-stream")
                else:
                    self.send_response(404)
                    self.end_headers()

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.thread.join()


def gen_rsa_key(path: str):
    subprocess.run(
        ["openssl", "genrsa", "-out", path, "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.chmod(path, 0o600)


class FetchCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fetch-test-")
        self.user = os.path.join(self.tmp, "user-persist")
        os.makedirs(os.path.join(self.user, "secrets"))
        self.key = os.path.join(self.user, "secrets", "github-app.key")
        gen_rsa_key(self.key)
        self.env = dict(os.environ)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_site_yaml(self, repo="o/r", ref="main"):
        import yaml

        path = os.path.join(self.tmp, "site.yaml")
        with open(path, "w") as fh:
            yaml.safe_dump(
                {
                    "fetch": {
                        "repo": repo,
                        "ref": ref,
                        "installation_id": 1,
                        "app_id": 2,
                    },
                },
                fh,
            )
        return path

    def test_allowlist(self):
        self.assertEqual(site_fetch.allowed_member("x/site.yaml"), "site.yaml")
        self.assertEqual(site_fetch.allowed_member("x/admin.pub"), "admin.pub")
        self.assertEqual(
            site_fetch.allowed_member("x/zfs/datasets.yaml"),
            "zfs/datasets.yaml",
        )
        self.assertEqual(
            site_fetch.allowed_member("x/zfs/snapshot-policy.yaml"),
            "zfs/snapshot-policy.yaml",
        )
        self.assertEqual(
            site_fetch.allowed_member("x/secrets/notify.sops.yaml"),
            "secrets/notify.sops.yaml",
        )
        self.assertIsNone(site_fetch.allowed_member("x/zfs/README.md"))
        self.assertIsNone(site_fetch.allowed_member("x/deploy.sh"))
        self.assertIsNone(site_fetch.allowed_member("x/services/a.sh"))
        self.assertIsNone(site_fetch.allowed_member("x/secrets/plain.env"))
        self.assertIsNone(site_fetch.allowed_member("x/secrets/a/b.sops.yaml"))
        self.assertIsNone(site_fetch.allowed_member("top-only"))

    def test_extract_skips_code_and_evil(self):
        tarball = os.path.join(self.tmp, "s.tar.gz")
        members = {
            "site.yaml": "schema_version: 1\n",
            "deploy.sh": "evil\n",
            "zfs/datasets.yaml": "pool: tank\n",
            "zfs/README.md": "docs\n",
            "secrets/notify.sops.yaml": "ENC[x]\n",
            "../escape": "evil\n",
        }
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, content in members.items():
                data = content.encode()
                info = tarfile.TarInfo(name=f"repo-1/{name}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        with open(tarball, "wb") as fh:
            fh.write(buf.getvalue())
        staging = os.path.join(self.tmp, "staging")
        os.makedirs(staging)
        placed = site_fetch.extract_allowlisted(tarball, staging)
        self.assertEqual(
            sorted(placed),
            ["secrets/notify.sops.yaml", "site.yaml", "zfs/datasets.yaml"],
        )
        self.assertTrue(
            os.path.isfile(os.path.join(staging, "zfs", "datasets.yaml"))
        )
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape")))

    def test_mint_jwt_shape(self):
        token = site_fetch.mint_jwt(self.key, "Iv1.test")
        parts = token.split(".")
        self.assertEqual(len(parts), 3)
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        self.assertEqual(header["alg"], "RS256")
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        self.assertEqual(payload["iss"], "Iv1.test")

    def test_key_mode_refused(self):
        os.chmod(self.key, 0o644)
        with self.assertRaises(RuntimeError):
            site_fetch.check_key(self.key)

    def test_defaults_empty_repo_idle(self):
        defaults = os.path.join(self.tmp, "defaults")
        with open(defaults, "w") as fh:
            fh.write("repo: \nref: main\non_calendar: hourly\n")
        rc = site_fetch.main(
            [
                "--site-yaml",
                os.path.join(self.tmp, "nope.yaml"),
                "--user-persist",
                self.user,
                "--defaults",
                defaults,
                "--state-dir",
                os.path.join(self.tmp, "state"),
            ],
        )
        self.assertEqual(rc, 0)

    def test_end_to_end_and_idempotent(self):
        import yaml as _yaml

        staged = {
            "schema_version": 1,
            "pause": False,
            "system": {
                "hostname": "sitehost01",
                "timezone": "Asia/Tokyo",
                "admin": {"user": "siteadmin", "ssh_key_ref": "admin.pub"},
                "network": {
                    "interfaces": {
                        "lan0": {
                            "address": "203.0.113.12/24",
                            "gateway": "203.0.113.1",
                            "dns": ["203.0.113.1"],
                        }
                    }
                },
                "zfs_arc_max": 2147483648,
                "zram_size_mb": 4096,
            },
            "storage": {"pools": ["tank"], "mountpoints": ["/mnt/tank"]},
            "base_image": {"release": "v0.1.0-alpha.13"},
            "reboot_policy": "manual",
            "fetch": {
                "repo": "o/r",
                "ref": "main",
                "on_calendar": "hourly",
                "installation_id": 1,
                "app_id": 2,
            },
            "apps": [],
            "maintenance": {
                "smart": {
                    "on_calendar": "daily",
                    "on_boot": True,
                    "warn_pending": 1,
                    "warn_reallocated": 1,
                    "warn_uncorrectable": 1,
                },
                "scrub": {"on_calendar": "Sun *-*-1..7 02:00:00"},
                "backup": {"on_calendar": "daily"},
                "tempmon": {"interval": "5min", "drive_warn_c": 50, "cpu_warn_c": 85},
                "fan_min_rpm": 500,
            },
            "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
            "prune": {"disk_pressure_threshold_percent": 85},
        }
        members = {
            "site.yaml": _yaml.safe_dump(staged),
            "admin.pub": "ssh-ed25519 AAA test\n",
            "deploy.sh": "evil-sh\n",
            "notify-send.py": "evil-py\n",
            "secrets/notify.sops.yaml": "ENC[x]\n",
            "secrets/plain.env": "SECRET=1\n",
        }
        tarball = make_tarball(members)
        sha = hashlib.sha1(tarball).hexdigest()
        api = StubAPI(tarball, sha)
        try:
            self.env["DXP4800_GITHUB_API"] = api.base
            old_api = site_fetch.API
            site_fetch.API = api.base
            try:
                rc = site_fetch.main(
                    [
                        "--site-yaml",
                        self.write_site_yaml(),
                        "--user-persist",
                        self.user,
                        "--defaults",
                        os.path.join(self.tmp, "nope"),
                        "--state-dir",
                        os.path.join(self.tmp, "state"),
                    ],
                )
            finally:
                site_fetch.API = old_api
            self.assertEqual(rc, 0)
            with open(os.path.join(self.user, "site.yaml")) as fh:
                self.assertIn("schema_version", fh.read())
            with open(os.path.join(self.user, ".site-sha")) as fh:
                self.assertEqual(fh.read().strip(), sha)
            # code and plaintext never land
            self.assertFalse(os.path.exists(os.path.join(self.user, "deploy.sh")))
            self.assertFalse(
                os.path.exists(os.path.join(self.user, "secrets", "plain.env")),
            )
            mode = stat.S_IMODE(
                os.stat(os.path.join(self.user, "secrets", "notify.sops.yaml")).st_mode,
            )
            self.assertEqual(mode, 0o600)
            # second run: unchanged, no more hits
            hits_before = len(api.hits)
            site_fetch.API = api.base
            try:
                rc = site_fetch.main(
                    [
                        "--site-yaml",
                        self.write_site_yaml(),
                        "--user-persist",
                        self.user,
                        "--defaults",
                        os.path.join(self.tmp, "nope"),
                        "--state-dir",
                        os.path.join(self.tmp, "state"),
                    ],
                )
            finally:
                site_fetch.API = old_api
            self.assertEqual(rc, 0)
            self.assertTrue(any("commits" in h for h in api.hits[hits_before:]))
        finally:
            api.close()

    def test_sha_match_repairs_missing_files(self):
        # PM-5: SHA matches but a tracked file vanished locally -> re-fetch.
        import yaml as _yaml

        staged = {
            "schema_version": 1,
            "pause": False,
            "system": {
                "hostname": "sitehost01",
                "timezone": "Asia/Tokyo",
                "admin": {"user": "siteadmin", "ssh_key_ref": "admin.pub"},
                "network": {
                    "interfaces": {
                        "lan0": {
                            "address": "203.0.113.12/24",
                            "gateway": "203.0.113.1",
                            "dns": ["203.0.113.1"],
                        }
                    }
                },
                "zfs_arc_max": 2147483648,
                "zram_size_mb": 4096,
            },
            "storage": {"pools": ["tank"], "mountpoints": ["/mnt/tank"]},
            "base_image": {"release": "v0.1.0-alpha.13"},
            "reboot_policy": "manual",
            "fetch": {
                "repo": "o/r",
                "ref": "main",
                "on_calendar": "hourly",
                "installation_id": 1,
                "app_id": 2,
            },
            "apps": [],
            "maintenance": {
                "smart": {
                    "on_calendar": "daily",
                    "on_boot": True,
                    "warn_pending": 1,
                    "warn_reallocated": 1,
                    "warn_uncorrectable": 1,
                },
                "scrub": {"on_calendar": "Sun *-*-1..7 02:00:00"},
                "backup": {"on_calendar": "daily"},
                "tempmon": {
                    "interval": "5min",
                    "drive_warn_c": 50,
                    "cpu_warn_c": 85,
                },
                "fan_min_rpm": 500,
            },
            "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
            "prune": {"disk_pressure_threshold_percent": 85},
        }
        members = {
            "site.yaml": _yaml.safe_dump(staged),
            "admin.pub": "ssh-ed25519 AAA test\n",
            "secrets/notify.sops.yaml": "ENC[x]\n",
        }
        tarball = make_tarball(members)
        sha = hashlib.sha1(tarball).hexdigest()
        api = StubAPI(tarball, sha)
        old_api = site_fetch.API
        site_fetch.API = api.base
        try:
            argv = [
                "--site-yaml",
                self.write_site_yaml(),
                "--user-persist",
                self.user,
                "--defaults",
                os.path.join(self.tmp, "nope"),
                "--state-dir",
                os.path.join(self.tmp, "state"),
            ]
            self.assertEqual(site_fetch.main(argv), 0)
            # Damage the install, keep the SHA: the next run must repair.
            os.remove(os.path.join(self.user, "admin.pub"))
            hits_before = len(api.hits)
            self.assertEqual(site_fetch.main(argv), 0)
            self.assertTrue(len(api.hits) > hits_before)
            self.assertTrue(os.path.isfile(os.path.join(self.user, "admin.pub")))
        finally:
            site_fetch.API = old_api
            api.close()

    def test_repo_deleted_file_pruned(self):
        # PM-5: a file the repo deleted must not linger on the host.
        import yaml as _yaml

        staged = {
            "schema_version": 1,
            "pause": False,
            "system": {
                "hostname": "sitehost01",
                "timezone": "Asia/Tokyo",
                "admin": {"user": "siteadmin", "ssh_key_ref": "admin.pub"},
                "network": {
                    "interfaces": {
                        "lan0": {
                            "address": "203.0.113.12/24",
                            "gateway": "203.0.113.1",
                            "dns": ["203.0.113.1"],
                        }
                    }
                },
                "zfs_arc_max": 2147483648,
                "zram_size_mb": 4096,
            },
            "storage": {"pools": ["tank"], "mountpoints": ["/mnt/tank"]},
            "base_image": {"release": "v0.1.0-alpha.13"},
            "reboot_policy": "manual",
            "fetch": {
                "repo": "o/r",
                "ref": "main",
                "on_calendar": "hourly",
                "installation_id": 1,
                "app_id": 2,
            },
            "apps": [],
            "maintenance": {
                "smart": {
                    "on_calendar": "daily",
                    "on_boot": True,
                    "warn_pending": 1,
                    "warn_reallocated": 1,
                    "warn_uncorrectable": 1,
                },
                "scrub": {"on_calendar": "Sun *-*-1..7 02:00:00"},
                "backup": {"on_calendar": "daily"},
                "tempmon": {
                    "interval": "5min",
                    "drive_warn_c": 50,
                    "cpu_warn_c": 85,
                },
                "fan_min_rpm": 500,
            },
            "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
            "prune": {"disk_pressure_threshold_percent": 85},
        }
        members_v1 = {
            "site.yaml": _yaml.safe_dump(staged),
            "admin.pub": "ssh-ed25519 AAA test\n",
            "secrets/notify.sops.yaml": "ENC[x]\n",
            "secrets/old.sops.yaml": "ENC[old]\n",
        }
        tarball_v1 = make_tarball(members_v1)
        api = StubAPI(tarball_v1, hashlib.sha1(tarball_v1).hexdigest())
        old_api = site_fetch.API
        site_fetch.API = api.base
        try:
            argv = [
                "--site-yaml",
                self.write_site_yaml(),
                "--user-persist",
                self.user,
                "--defaults",
                os.path.join(self.tmp, "nope"),
                "--state-dir",
                os.path.join(self.tmp, "state"),
            ]
            self.assertEqual(site_fetch.main(argv), 0)
            self.assertTrue(
                os.path.isfile(os.path.join(self.user, "secrets", "old.sops.yaml"))
            )
        finally:
            site_fetch.API = old_api
            api.close()
        # Second snapshot drops old.sops.yaml under a new SHA.
        members_v2 = {
            "site.yaml": _yaml.safe_dump(staged),
            "admin.pub": "ssh-ed25519 AAA test\n",
            "secrets/notify.sops.yaml": "ENC[x]\n",
        }
        tarball2 = make_tarball(members_v2)
        api2 = StubAPI(tarball2, hashlib.sha1(tarball2).hexdigest())
        site_fetch.API = api2.base
        try:
            self.assertEqual(site_fetch.main(argv), 0)
            self.assertFalse(
                os.path.exists(os.path.join(self.user, "secrets", "old.sops.yaml"))
            )
            self.assertTrue(os.path.isfile(os.path.join(self.user, "admin.pub")))
        finally:
            site_fetch.API = old_api
            api2.close()

    def test_unparseable_snapshot_rejected(self):
        # PB-4: a syntax-broken site.yaml never replaces the live one.
        members = {"site.yaml": "schema_version: [unclosed\n  bad: : :\n"}
        tarball = make_tarball(members)
        api = StubAPI(tarball, hashlib.sha1(tarball).hexdigest())
        with open(os.path.join(self.user, "site.yaml"), "w") as fh:
            fh.write("schema_version: 1\n")
        old_api = site_fetch.API
        site_fetch.API = api.base
        try:
            rc = site_fetch.main(
                [
                    "--site-yaml",
                    self.write_site_yaml(),
                    "--user-persist",
                    self.user,
                    "--defaults",
                    os.path.join(self.tmp, "nope"),
                    "--state-dir",
                    os.path.join(self.tmp, "state"),
                ],
            )
        finally:
            site_fetch.API = old_api
            api.close()
        self.assertEqual(rc, 1)
        with open(os.path.join(self.user, "site.yaml")) as fh:
            self.assertEqual(fh.read(), "schema_version: 1\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
