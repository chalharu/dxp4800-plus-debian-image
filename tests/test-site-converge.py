#!/usr/bin/env python3
"""Fixture tests for updater/site_converge.py + site_generate.py.

Hermetic: temp dirs, stub podman/systemctl/update-sh/sops, file:// release
base, no root, no network. Exit nonzero on failure.
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "updater"))

CONVERGE = os.path.join(os.path.dirname(__file__), "..", "updater", "site_converge.py")
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


def base_doc():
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
            "installation_id": 42,
        },
        "apps": [
            {
                "name": "smart",
                "image": f"ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}",
                "enabled": True,
            },
            {
                "name": "borg",
                "image": f"ghcr.io/chalharu/dxp4800-borg@sha256:{DIGEST_B}",
                "enabled": False,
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
            "tempmon": {"interval": "5min", "drive_warn_c": 50, "cpu_warn_c": 85},
            "fan_min_rpm": 0,
        },
        "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
        "prune": {"disk_pressure_threshold_percent": 85},
    }


ENV_DOTENV = """\
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=sec
GMAIL_REFRESH_TOKEN=tok
LINE_CHANNEL_TOKEN=line
LINE_NOTIFY_ID=nid
"""


class ConvergeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="converge-test-")
        self.user = os.path.join(self.tmp, "user-persist")
        self.system = os.path.join(self.tmp, "system-persist")
        self.state = os.path.join(self.tmp, "state")
        self.run = os.path.join(self.tmp, "run")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.user)
        os.makedirs(self.system)
        os.makedirs(self.state)
        os.makedirs(self.run)
        os.makedirs(self.bin)
        os.makedirs(os.path.join(self.user, "secrets"))
        with open(os.path.join(self.user, "admin.pub"), "w") as fh:
            fh.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 test@example.invalid\n")
        with open(os.path.join(self.user, "secrets", "notify.sops.yaml"), "w") as fh:
            fh.write("ENC[DUMMY]\n")
        self.version_file = os.path.join(self.tmp, "dxp4800-version")
        with open(self.version_file, "w") as fh:
            fh.write("IMAGE_VERSION=v0.1.0-alpha.13\n")
        self.calls = os.path.join(self.tmp, "calls.log")
        self._stub("podman", "exit 0\n")
        self._stub("systemctl", "exit 0\n")
        # The nudge verifies the effective zone through timedatectl
        # (review 6, item-4): the stub reports the declared test zone.
        self._stub("timedatectl", 'echo "Asia/Tokyo"\n')
        self._stub("update-slot", "exit 0\n")
        self._stubsops()
        self.env = dict(os.environ)
        self.env.update(
            {
                "DXP4800_USER_PERSIST": self.user,
                "DXP4800_SYSTEM_PERSIST": self.system,
                "DXP4800_STATE_DIR": self.state,
                "DXP4800_RUN_DIR": self.run,
                # Effective-zone target (alpha.14 §2): fixtures must NEVER
                # touch the test host's /etc/localtime — every run pins a
                # scratch link instead (PM-8: production always reads the
                # real path, this hook only exists with ALLOW_ENV=1).
                "DXP4800_ETC_LOCALTIME": os.path.join(self.tmp, "etc-localtime"),
                "DXP4800_RUNNING_RELEASE": "v0.1.0-alpha.13",
                "DXP4800_IMAGE_VERSION_FILE": self.version_file,
                "DXP4800_UPDATE_SH": os.path.join(self.bin, "update-slot"),
                "DXP4800_PODMAN_BIN": os.path.join(self.bin, "podman"),
                "DXP4800_SYSTEMCTL_BIN": os.path.join(self.bin, "systemctl"),
                "DXP4800_TIMEDATECTL_BIN": os.path.join(self.bin, "timedatectl"),
                "DXP4800_NO_REBOOT": "1",
                "DXP4800_ALLOW_ENV": "1",
                "SOPS_BIN": os.path.join(self.bin, "sops"),
                "DXP4800_NOTIFY_SEND": "",
                # Review 10, item-1: the wants discovery reads the live
                # host dirs by default — pin it at an absent dir so every
                # run below is hermetic (no host timer leaks into the
                # re-zone set). The discovery itself is covered by the
                # dedicated wants unit test + the end-to-end merge run.
                "DXP4800_WANTS_DIRS": os.path.join(self.tmp, "no-such-wants"),
            },
        )

    def _stub(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "{name} $@" >> "{self.calls}"\n')
            fh.write(body)
        os.chmod(path, 0o755)

    def _stubsops(self):
        path = os.path.join(self.bin, "sops")
        with open(path, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "sops $@" >> "{self.calls}"\n')
            # Record the key-file channel: every decrypt must carry the
            # fixed operator-placed age key (alpha.14 §2), never an
            # environment-redirected decryptor input.
            fh.write(
                'echo "SOPS_AGE_KEY_FILE=${SOPS_AGE_KEY_FILE:-unset}" >> "'
                + self.calls
                + '"\n'
            )
            fh.write("cat <<'DOTENV_EOF'\n")
            fh.write(ENV_DOTENV)
            fh.write("DOTENV_EOF\n")
        os.chmod(path, 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_config(self, doc):
        import yaml

        path = os.path.join(self.tmp, "site.yaml")
        with open(path, "w") as fh:
            yaml.safe_dump(doc, fh)
        return path

    def run_converge(self, config, *extra, env=None):
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config, *extra],
            capture_output=True,
            text=True,
            check=False,
            env=self.env if env is None else env,
        )
        return proc

    def test_happy_path(self):
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        current = os.path.join(self.system, "current")
        self.assertTrue(os.path.islink(current))
        gen = os.readlink(current)
        with open(os.path.join(self.system, gen, "hostname")) as fh:
            self.assertEqual(fh.read(), "nas102\n")
        with open(
            os.path.join(self.system, gen, "network", "10-site-enp6s0.network"),
        ) as fh:
            body = fh.read()
            self.assertIn("Address=203.0.113.12/24", body)
        with open(os.path.join(self.system, gen, "userdb", "siteadmin.user")) as fh:
            record = json.load(fh)
            self.assertEqual(record["uid"], 1600)
            self.assertIn("sudo", record["memberOfGroups"])
        with open(os.path.join(self.system, gen, "userdb", "siteadmin.group")) as fh:
            group = json.load(fh)
            self.assertEqual(group["gid"], 1600)
            self.assertIn("siteadmin", group["members"])
        # Numeric aliases: DropIn by-ID lookup opens <uid>.user/<gid>.group
        # (never scans contents), so both spellings must ship identically.
        for alias in ("userdb/1600.user", "userdb/1600.group"):
            alias_path = os.path.join(self.system, gen, alias)
            self.assertTrue(os.path.isfile(alias_path), alias)
        with open(os.path.join(self.system, gen, "userdb", "1600.user")) as fh:
            self.assertEqual(json.load(fh)["userName"], "siteadmin")
        self.assertTrue(
            os.path.isfile(os.path.join(self.system, gen, "gate", "zfs-pools.conf")),
        )
        # smart is oneshot: parameterized .env + boot-want, never a quadlet
        self.assertFalse(
            os.path.isfile(
                os.path.join(
                    self.system,
                    gen,
                    "quadlets",
                    "dxp4800-app-smart.container",
                ),
            ),
        )
        with open(
            os.path.join(self.system, gen, "services", "dxp4800-smart-collect.env"),
        ) as fh:
            env_body = fh.read()
            self.assertIn(
                f"IMAGE='ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}'",
                env_body,
            )
            self.assertIn("NETWORK='none'", env_body)
        self.assertTrue(
            os.path.isfile(
                os.path.join(
                    self.system,
                    gen,
                    "services",
                    "dxp4800-smart-collect.boot-want",
                ),
            ),
        )
        self.assertTrue(
            os.path.isfile(os.path.join(self.system, gen, "keys", "siteadmin")),
        )
        # sshd reads the staged key AFTER setuid: user-owned 0600 (the
        # converger chowns when root; fixtures run unprivileged, so only
        # the mode is asserted here — the QEMU login proves ownership).
        self.assertEqual(
            stat.S_IMODE(
                os.stat(os.path.join(self.system, gen, "keys", "siteadmin")).st_mode,
            ),
            0o600,
        )
        # borg disabled: no env, no timer
        self.assertFalse(
            os.path.isfile(
                os.path.join(self.system, gen, "services", "dxp4800-borg-backup.env"),
            ),
        )
        self.assertFalse(
            os.path.isfile(
                os.path.join(self.system, gen, "timers", "dxp4800-borg-backup.timer"),
            ),
        )
        self.assertTrue(
            os.path.isfile(
                os.path.join(self.system, gen, "timers", "dxp4800-smart-collect.timer"),
            ),
        )
        self.assertFalse(
            os.path.isfile(
                os.path.join(
                    self.system,
                    gen,
                    "quadlets",
                    "dxp4800-app-borg.container",
                ),
            ),
        )
        mode = stat.S_IMODE(
            os.stat(os.path.join(self.system, gen, "secrets", "notify.env")).st_mode,
        )
        self.assertEqual(mode, 0o600)
        with open(os.path.join(self.state, "declaration.sha")) as fh:
            self.assertEqual(len(json.load(fh)["sha"]), 64)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("podman pull", calls)
        self.assertIn("daemon-reload", calls)

    def test_invalid_config_exit2_no_generation(self):
        doc = base_doc()
        doc["system"]["hostname"] = "BAD_NAME"
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(os.path.islink(os.path.join(self.system, "current")))

    def test_unknown_key_exit2(self):
        doc = base_doc()
        doc["nope"] = 1
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 2)

    def test_pause_flag_changes_nothing(self):
        doc = base_doc()
        doc["pause"] = True
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(os.path.islink(os.path.join(self.system, "current")))

    def test_pause_file_changes_nothing(self):
        open(os.path.join(self.run, "dxp4800-converge.pause"), "w").close()
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(os.path.islink(os.path.join(self.system, "current")))

    def test_dry_run_changes_nothing(self):
        proc = self.run_converge(self.write_config(base_doc()), "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("dry-run", proc.stdout)
        self.assertFalse(os.path.islink(os.path.join(self.system, "current")))
        self.assertFalse(os.path.isfile(os.path.join(self.state, "declaration.sha")))

    def test_nochange_rerun(self):
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no-change", proc.stdout)

    def test_timezone_link_applied_live(self):
        # Alpha.14 §2 revised: converge rewrites the effective
        # /etc/localtime symlink to the declared zone (fixture: scratch
        # hook path). The hook path keeps the test host's real
        # /etc/localtime untouched.
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        hook = os.path.join(self.tmp, "etc-localtime")
        with open(hook, "rb") as fh:
            hooked = fh.read()
        with open("/usr/share/zoneinfo/Asia/Tokyo", "rb") as fh:
            wanted = fh.read()
        self.assertEqual(hooked, wanted)

    def test_timezone_drift_stays_quiet_with_loud_note(self):
        # M-3: an unrepairable drift (read-only slot analogue is not
        # simulated here — the fixture fs IS writable) still converges,
        # but a drift on a second no-change run must not force a
        # perpetual full mutating converge: the quiet receipt carries the
        # drift note instead.
        import glob as _glob
        import json as _json

        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        self.assertEqual(self.run_converge(config).returncode, 0)
        receipts = sorted(_glob.glob(os.path.join(self.state, "receipts", "*.json")))
        self.assertTrue(receipts[-1].endswith("-nochange.json"), receipts[-1])
        hook = os.path.join(self.tmp, "etc-localtime")
        os.remove(hook)
        with open("/usr/share/zoneinfo/UTC", "rb") as fh:
            utc_bytes = fh.read()
        with open(hook, "wb") as fh:
            fh.write(utc_bytes)
        # Fixture fs is writable, so the normal path repairs the bytes
        # (first drift run is mutating) …
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(hook, "rb") as fh:
            hooked = fh.read()
        with open("/usr/share/zoneinfo/Asia/Tokyo", "rb") as fh:
            wanted = fh.read()
        self.assertEqual(hooked, wanted)
        # … and the run after the repair is quiet again (no perpetual
        # full converge once the effective zone matches).
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        receipts = sorted(_glob.glob(os.path.join(self.state, "receipts", "*.json")))
        self.assertTrue(receipts[-1].endswith("-nochange.json"), receipts[-1])
        with open(receipts[-1], encoding="utf-8") as fh:
            self.assertNotIn("drift", _json.load(fh).get("notes", []).__str__())

    def test_effective_timezone_fixed_when_writable(self):
        # Alpha.14 §2 revised: a stale /etc/localtime bake gets the
        # declared zone via symlink rewrite (fixture: scratch hook path;
        # copy fallback only when the hook symlink itself is unusable).
        # The hook path keeps the test host's real /etc/localtime
        # untouched (PM-8: production always reads the real path).
        hook = os.path.join(self.tmp, "etc-localtime")
        with open("/usr/share/zoneinfo/Etc/UTC", "rb") as fh:
            utc_bytes = fh.read()
        with open(hook, "wb") as fh:
            fh.write(utc_bytes)
        env = dict(self.env)
        env["DXP4800_ETC_LOCALTIME"] = hook
        config = self.write_config(base_doc())
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(hook, "rb") as fh:
            hooked = fh.read()
        with open("/usr/share/zoneinfo/Asia/Tokyo", "rb") as fh:
            wanted = fh.read()
        self.assertEqual(hooked, wanted)

    def test_unknown_timezone_fails_closed_with_notify(self):
        # Item-2 (2026-12-12 review): a declared zone with no zoneinfo on
        # this host (a typo that still matches the Area/Location shape,
        # so schema validation passes) fails the converge loud — refused
        # + notify + failed receipt — instead of converging green over a
        # stale zone with timers silently on the old zone.
        # Item-4 (2026-12-12 review): the failure lands BEFORE the
        # generation swap, so current stays on the good generation and
        # no directory for the typo generation appears on disk.
        import glob as _glob
        import json as _json

        # A good converge first: current points at a usable generation.
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        current_link = os.path.join(self.system, "current")
        self.assertTrue(os.path.islink(current_link))
        before = os.readlink(current_link)
        last_good_link = os.path.join(self.system, "last-good")
        self.assertTrue(os.path.islink(last_good_link))
        before_good = os.readlink(last_good_link)
        gens_before = sorted(
            d
            for d in os.listdir(self.system)
            if os.path.isdir(os.path.join(self.system, d)) and d.startswith("gen-")
        )
        self.assertTrue(gens_before)

        doc = base_doc()
        doc["system"]["timezone"] = "Asia/TypoFixture"
        config = self.write_config(doc)
        proc = self.run_converge(config)
        self.assertNotEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        receipts = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(receipts, "no failed receipt for the unknown timezone")
        with open(receipts[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        refused = rec.get("refused", [])
        self.assertTrue(
            any("unknown zone" in r for r in refused),
            f"failed receipt refuses nothing about the zone: {refused}",
        )
        self.assertIn("notify", rec)
        # Item-4: current stays on the good generation and the typo
        # leaves no generation directory behind.
        self.assertTrue(os.path.islink(current_link))
        self.assertEqual(
            os.readlink(current_link),
            before,
            "current must stay on the good generation",
        )
        # Minor (review 5): last-good is pinned to the same good
        # generation — the refused typo must not advance the fallback.
        self.assertTrue(os.path.islink(last_good_link))
        self.assertEqual(
            os.readlink(last_good_link),
            before_good,
            "last-good must stay on the good generation",
        )
        gens_after = sorted(
            d
            for d in os.listdir(self.system)
            if os.path.isdir(os.path.join(self.system, d)) and d.startswith("gen-")
        )
        self.assertEqual(
            gens_after,
            gens_before,
            "the typo generation must never reach disk",
        )

    def test_regular_file_with_correct_bytes_still_repairs(self):
        # Item-3 (review 5): a byte-correct regular file is NOT "already
        # correct" — v257 timedated resolves /etc/localtime with a single
        # readlink and shows empty for a non-link, so the converge must
        # rewrite it to the declared symlink instead of riding along.
        hook = os.path.join(self.tmp, "etc-localtime")
        with open("/usr/share/zoneinfo/Asia/Tokyo", "rb") as fh:
            tokyo = fh.read()
        with open(hook, "wb") as fh:
            fh.write(tokyo)
        self.assertFalse(os.path.islink(hook))
        config = self.write_config(base_doc())
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertTrue(os.path.islink(hook), "regular file must become a symlink")
        self.assertEqual(os.readlink(hook), "/usr/share/zoneinfo/Asia/Tokyo")
        with open(hook, "rb") as fh:
            self.assertEqual(fh.read(), tokyo)

    def test_quiet_tz_repair_nudges_timedated(self):
        # Minor (review 5): a quiet-path TZ repair is still a repair —
        # timedated keeps serving the cached zone until restarted, so
        # the quiet path must nudge it exactly like the normal path.
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        self.assertEqual(self.run_converge(config).returncode, 0)
        hook = os.path.join(self.tmp, "etc-localtime")
        os.remove(hook)
        with open("/usr/share/zoneinfo/UTC", "rb") as fh:
            utc = fh.read()
        with open(hook, "wb") as fh:
            fh.write(utc)
        with open(self.calls, "w"):
            pass
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls) as fh:
            calls = fh.read()
        self.assertIn(
            "systemctl try-restart systemd-timedated.service",
            calls,
            "quiet TZ repair must nudge timedated",
        )

    def test_direct_rewrite_helper_loud_and_quiet(self):
        # Minor (review 5): the shared direct-rewrite helper decides
        # loud-vs-note. A non-fixture failure returns ok=False (the
        # caller turns it into _fail); a fixture failure degrades to the
        # copy fallback and stays ok=True.
        import site_converge as _sc

        bad = os.path.join(self.tmp, "no-such-dir", "localtime")
        zone = "/usr/share/zoneinfo/Asia/Tokyo"
        ok, note, rebounded = _sc._tz_direct_rewrite(
            bad, zone, zone, "Asia/Tokyo", False, "on quiet path"
        )
        self.assertFalse(ok, "non-fixture direct failure must be loud-decided")
        self.assertIn("direct rewrite failed", note)
        self.assertFalse(rebounded)
        ok, note, rebounded = _sc._tz_direct_rewrite(
            bad, zone, zone, "Asia/Tokyo", True, "on quiet path"
        )
        self.assertTrue(ok, "fixture failure degrades, never loud")
        self.assertFalse(rebounded)
        self.assertIn("fix failed", note)
        good = os.path.join(self.tmp, "hook-direct")
        ok, note, rebounded = _sc._tz_direct_rewrite(
            good, zone, zone, "Asia/Tokyo", True, ""
        )
        self.assertTrue(ok and rebounded)
        self.assertTrue(os.path.islink(good))
        self.assertEqual(os.readlink(good), zone)

    def _stub_slot_detection(
        self,
        cmdline,
        get_fail=False,
        set_fail=False,
        mount_fail=False,
        root_opts="ro,relatime",
    ):
        # Stub btrfs slot detection (review 5, item-1): findmnt reports a
        # btrfs root, the btrfs stub serves the flag file, mount/umount
        # succeed. root_opts models the / mount (review 9, item-4:
        # healthy slots boot ro; the rw cell uses "rw,relatime").
        # Returns (env, flag_path) for the converge child.
        stubbin = os.path.join(self.tmp, "slotstub")
        os.makedirs(stubbin, exist_ok=True)
        flag_path = os.path.join(self.tmp, "stub-flag")
        with open(flag_path, "w") as fh:
            fh.write("ro=true\n")
        calls = os.path.join(self.tmp, "stub-calls")
        with open(os.path.join(stubbin, "findmnt"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "findmnt $@" >> "{calls}"\n')
            fh.write('if [[ "$*" == *"FSTYPE"* ]]; then echo "btrfs";\n')
            fh.write('elif [[ "$*" == *"SOURCE"* ]]; then echo "/dev/vda2";\n')
            fh.write(f'else echo "{root_opts}"; fi\nexit 0\n')
        with open(os.path.join(stubbin, "btrfs"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "btrfs $@" >> "{calls}"\n')
            fh.write('if [[ "$1 $2" == "property get" ]]; then\n')
            if get_fail:
                fh.write("  exit 5\n")
            else:
                fh.write(f'  cat "{flag_path}"; exit 0\n')
            fh.write("fi\n")
            fh.write('if [[ "$1 $2" == "property set" ]]; then\n')
            if set_fail:
                fh.write("  exit 3\n")
            else:
                fh.write(f"  printf 'ro=true\\n' > \"{flag_path}\"; exit 0\n")
            fh.write("fi\nexit 0\n")
        with open(os.path.join(stubbin, "mount"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "mount $@" >> "{calls}"\n')
            if mount_fail:
                fh.write("exit 1\n")
            else:
                fh.write("exit 0\n")
        with open(os.path.join(stubbin, "umount"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "umount $@" >> "{calls}"\n')
            fh.write("exit 0\n")
        for name in ("findmnt", "btrfs", "mount", "umount"):
            os.chmod(os.path.join(stubbin, name), 0o755)
        cmdline_path = os.path.join(self.tmp, "stub-cmdline")
        with open(cmdline_path, "w") as fh:
            fh.write(cmdline)
        # Review 7, item-5: the /proc/mounts fallback reads a stub
        # table too (ALLOW_ENV-gated hook), so the stubbed findmnt
        # and the fallback agree the way two live detectors would —
        # a stub-vs-host mismatch must never read as a lying detector.
        mounts_path = os.path.join(self.tmp, "stub-mounts")
        with open(mounts_path, "w") as fh:
            fh.write(f"/dev/vda2 / btrfs {root_opts} 0 0\n")
        env = dict(self.env)
        env["PATH"] = stubbin + os.pathsep + env.get("PATH", "")
        env["DXP4800_CMDLINE"] = cmdline_path
        env["DXP4800_PROC_MOUNTS"] = mounts_path
        return env, flag_path

    def test_slot_flag_cleared_heals_on_nochange(self):
        # Item-1 (review 5): a cleared flag with a correct zone on a
        # no-change run heals through the top-level view (success receipt
        # carries the re-assert note); an unhealable flag fails loud.
        import glob as _glob
        import json as _json

        env, flag_path = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config, env=env).returncode, 0)
        # Second run is the fast path (same declaration, correct zone).
        self.assertEqual(self.run_converge(config, env=env).returncode, 0)
        # Simulate a power cut inside a toggle window.
        with open(flag_path, "w") as fh:
            fh.write("ro=false\n")
        proc = self.run_converge(config, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(flag_path) as fh:
            self.assertEqual(fh.read(), "ro=true\n", "cleared flag must heal")
        receipts = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-nochange.json"))
        )
        self.assertTrue(receipts)
        with open(receipts[-1], encoding="utf-8") as fh:
            self.assertIn(
                "re-asserted",
                _json.load(fh).get("notes", []).__str__(),
            )
        # Unhealable (set fails) → loud, never a success receipt.
        env_loud, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
            set_fail=True,
        )
        with open(flag_path, "w") as fh:
            fh.write("ro=false\n")
        # Point the loud env at the same flag file the stubs serve.
        proc = self.run_converge(config, env=env_loud)
        self.assertNotEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "unhealable flag must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("slot ro flag check failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        self.assertIn("notify", rec)

    def test_undetectable_slot_on_btrfs_fails_loud(self):
        # Item-1 (review 5): btrfs-rooted but no detectable slot on a
        # real (non-hook) run fails loud BEFORE touching the slot — a
        # cleared flag plus a direct-rewrite success can never ride
        # along silently. The host clock link stays byte-identical.
        import glob as _glob
        import json as _json

        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        current_link = os.path.join(self.system, "current")
        before = os.readlink(current_link)
        gens_before = sorted(
            d
            for d in os.listdir(self.system)
            if os.path.isdir(os.path.join(self.system, d)) and d.startswith("gen-")
        )
        host_link = "/etc/localtime"
        host_before = None
        if os.path.isfile(host_link):
            with open(host_link, "rb") as fh:
                host_before = fh.read()
        env, _ = self._stub_slot_detection("root=/dev/vda2 ro console=ttyS0\n")
        # Production branch (non-hook) with hermetic dirs: keep
        # ALLOW_ENV=1 so the state-dir redirects still apply, but drop
        # the hook link so etc_link is the real /etc/localtime. The
        # loud gate fires BEFORE any rewrite — the host link is only
        # ever read, never written.
        env.pop("DXP4800_ETC_LOCALTIME", None)
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "undetectable slot must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("not detectable" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        self.assertIn("notify", rec)
        self.assertEqual(os.readlink(current_link), before)
        gens_after = sorted(
            d
            for d in os.listdir(self.system)
            if os.path.isdir(os.path.join(self.system, d)) and d.startswith("gen-")
        )
        self.assertEqual(gens_after, gens_before)
        if host_before is not None:
            with open(host_link, "rb") as fh:
                self.assertEqual(fh.read(), host_before, "host link untouched")

    def test_slot_subvol_parses_uki_rootflags(self):
        # The top-level TZ rewrite gates on the booted slot parsed from
        # the UKI cmdline (same field boot-complete reads): slot roots
        # take the topmount path, everything else the direct rewrite.
        import tempfile as _tempfile

        import site_converge as _sc

        def _slot(cmdline: str):
            with _tempfile.NamedTemporaryFile("w", delete=False) as fh:
                fh.write(cmdline)
                path = fh.name
            self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
            return _sc._tz_slot_subvol(path)

        self.assertEqual(
            _slot("root=LABEL=x rootflags=subvol=@slot-a,degraded ro console=ttyS0\n"),
            "@slot-a",
        )
        self.assertEqual(
            _slot("root=LABEL=x rootflags=subvol=@slot-b,degraded ro\n"),
            "@slot-b",
        )
        self.assertIsNone(_slot("root=/dev/sda1 ro\n"))
        self.assertIsNone(_slot(""))
        self.assertIsNone(_sc._tz_slot_subvol("/nonexistent-cmdline-xyz"))

    def test_root_fs_tristate_findmnt_outage_is_unknown(self):
        # Review 6, item-2: a findmnt outage must never read as "not
        # btrfs" — with both sources blind the answer is unknown (the
        # callers fail loud on unknown), and /proc/mounts alone still
        # detects a btrfs root when findmnt dies. Review 8, item-5: a
        # lone non-btrfs answer with the other source blind is also
        # unknown (an unreadable table proves nothing) — only BOTH
        # sources agreeing non-btrfs reads "other".
        import site_converge as _sc

        orig_findmnt = _sc._tz_findmnt_field
        orig_mounts = _sc._tz_proc_mounts_field
        try:
            _sc._tz_findmnt_field = lambda _f: ""
            _sc._tz_proc_mounts_field = lambda _i: ""
            self.assertEqual(_sc._tz_root_fs(), "unknown")
            self.assertFalse(_sc._tz_btrfs_root())
            _sc._tz_proc_mounts_field = lambda _i: "btrfs"
            self.assertEqual(_sc._tz_root_fs(), "btrfs")
            self.assertTrue(_sc._tz_btrfs_root())
            _sc._tz_findmnt_field = lambda _f: "ext4"
            _sc._tz_proc_mounts_field = lambda _i: ""
            self.assertEqual(_sc._tz_root_fs(), "unknown")
            self.assertFalse(_sc._tz_btrfs_root())
            _sc._tz_proc_mounts_field = lambda _i: "ext4"
            self.assertEqual(_sc._tz_root_fs(), "other")
            self.assertFalse(_sc._tz_btrfs_root())
            _sc._tz_findmnt_field = lambda _f: ""
            _sc._tz_proc_mounts_field = lambda _i: "ext4"
            self.assertEqual(_sc._tz_root_fs(), "unknown")
        finally:
            _sc._tz_findmnt_field = orig_findmnt
            _sc._tz_proc_mounts_field = orig_mounts

    def test_cmdline_hook_ignored_without_allow_env(self):
        # Review 6, item-7: DXP4800_CMDLINE is a fixture hook gated by
        # ALLOW_ENV — without it the detector always reads the real
        # /proc/cmdline, so environment can never redirect slot
        # detection on a real host.
        import site_converge as _sc

        env, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        env.pop("DXP4800_ALLOW_ENV", None)
        old_path, old_cmd = os.environ.get("PATH"), os.environ.get("DXP4800_CMDLINE")
        try:
            os.environ["PATH"] = env["PATH"]
            os.environ["DXP4800_CMDLINE"] = env["DXP4800_CMDLINE"]
            # The real /proc/cmdline names no @slot-* on a CI runner, so
            # no slot may be detected despite the hook file naming one.
            self.assertIsNone(_sc._tz_slot_topmount())
        finally:
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            if old_cmd is None:
                os.environ.pop("DXP4800_CMDLINE", None)
            else:
                os.environ["DXP4800_CMDLINE"] = old_cmd

    def test_garbage_flag_answer_heals_never_trusts(self):
        # Review 6, item-2: only an exact ro=true counts as already-ro.
        # A garbage answer (rc 0, unparseable) must take the heal path —
        # and, once re-asserted and verified, report the heal.
        import glob as _glob
        import json as _json

        env, flag_path = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        stubbin = os.path.join(self.tmp, "slotstub")
        with open(os.path.join(stubbin, "btrfs"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            # A lying-then-truthful detector: the first read is garbage
            # (rc 0, unparseable), the set heals, later reads verify.
            fh.write(
                'if [[ "$1 $2" == "property get" ]]; then cat "'
                + flag_path
                + '"; exit 0; fi\n'
            )
            fh.write('if [[ "$1 $2" == "property set" ]]; then ')
            fh.write(f"printf 'ro=true\\n' > \"{flag_path}\"; exit 0; fi\n")
            fh.write("exit 0\n")
        os.chmod(os.path.join(stubbin, "btrfs"), 0o755)
        with open(flag_path, "w") as fh:
            fh.write("ro=maybe\n")
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config, env=env).returncode, 0)
        # Second run is the fast path: garbage must not read as already-ro.
        proc = self.run_converge(config, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        receipts = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-nochange.json"))
        )
        self.assertTrue(receipts)
        with open(receipts[-1], encoding="utf-8") as fh:
            self.assertIn("re-asserted", _json.load(fh).get("notes", []).__str__())

    def test_direct_rewrite_directory_fails_loud(self):
        # Review 6, item-5 + review 9, minor-6: a directory at the
        # link path must never count as "fixed" — the rewrite refuses
        # it before touching it (naming the refusal), and the
        # read-back would refuse anything but the declared symlink
        # chain anyway.
        import site_converge as _sc

        zone = "/usr/share/zoneinfo/Asia/Tokyo"
        linkdir = os.path.join(self.tmp, "localtime-dir")
        os.makedirs(linkdir)
        ok, note, rebounded = _sc._tz_direct_rewrite(
            linkdir, zone, zone, "Asia/Tokyo", False, ""
        )
        self.assertFalse(ok, "directory must fail loud on a real path")
        self.assertIn("refusing to create a nested link", note)
        self.assertFalse(rebounded)
        self.assertTrue(os.path.isdir(linkdir), "directory must be untouched")
        self.assertFalse(
            os.path.exists(os.path.join(linkdir, "Tokyo")),
            "no nested link may pollute the directory",
        )

    def test_nudge_rejects_stale_zone_display(self):
        # Review 6, item-4: a repaired link with timedated still showing
        # the old zone is a failure on real-host runs (hook=False),
        # never a success receipt over a stale display. On hook runs
        # the repaired link is a scratch file the host's timedated never
        # reads, so the nudge stays best-effort there (helper level, so
        # the strict path is proven without touching the host clock).
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Etc/UTC'\n")
            with self.assertRaises(RuntimeError):
                _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
            # Hook runs stay best-effort (review-5 behavior): a stale
            # host display must not fail a scratch-link repair.
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Etc/UTC'\n")
            receipt: dict = {"notes": []}
            _sc._tz_nudge_consumers(receipt, "Asia/Tokyo", True)
            self.assertIn("hook nudge best-effort", str(receipt["notes"]))
        finally:
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)

    def test_nudge_rejects_failed_restart(self):
        # Review 6, item-4: an unchecked try-restart rc used to ride
        # along silently — now a nonzero rc fails loud on real-host
        # runs (helper level; hook runs stay best-effort).
        import site_converge as _sc

        shaky = os.path.join(self.bin, "systemctl-shaky")
        with open(shaky, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write('if [[ "$*" == *"try-restart"* ]]; then exit 3; fi\n')
            fh.write("exit 0\n")
        os.chmod(shaky, 0o755)
        real_systemctl = _sc.SYSTEMCTL
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            _sc.SYSTEMCTL = shaky
            with self.assertRaises(RuntimeError):
                _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
            # Best-effort on hook runs: the same failure is suppressed.
            receipt: dict = {"notes": []}
            _sc._tz_nudge_consumers(receipt, "Asia/Tokyo", True)
            self.assertIn("hook nudge best-effort", str(receipt["notes"]))
        finally:
            _sc.STATE_DIR = old_state
            _sc.SYSTEMCTL = real_systemctl

    def test_umount_residual_is_loud(self):
        # Review 6, item-6: a umount that leaves the topmount behind
        # (retry + lazy both fail) is a loud failure, never a noted
        # warning over a writable slot.
        import site_converge as _sc

        stubbin = os.path.join(self.tmp, "umountstub")
        os.makedirs(stubbin, exist_ok=True)
        for name in ("umount",):
            with open(os.path.join(stubbin, name), "w") as fh:
                fh.write("#!/usr/bin/env bash\nexit 1\n")
            os.chmod(os.path.join(stubbin, name), 0o755)
        mp = os.path.join(self.tmp, "tzswap-fake")
        os.makedirs(mp, exist_ok=True)
        mounts = os.path.join(self.tmp, "mounts")
        with open(mounts, "w") as fh:
            # Review 12, item-5: the gone-proof needs the / root entry
            # as well as entries — every umount fixture carries it.
            fh.write("/dev/vda2 / btrfs ro,relatime 0 0\n")
            fh.write(f"/dev/vda2 {mp} btrfs rw,relatime 0 0\n")
        old_path = os.environ.get("PATH")
        try:
            os.environ["PATH"] = stubbin + os.pathsep + (old_path or "")
            ok, detail = _sc._tz_umount_tree(mp, mounts_path=mounts)
        finally:
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
        self.assertFalse(ok, "residual topmount must be loud")
        self.assertIn("residual", detail)
        # Clean unmount still verifies.
        ok, _detail = _sc._tz_umount_tree(
            os.path.join(self.tmp, "tzswap-absent"), mounts_path=mounts
        )
        self.assertTrue(ok)

    def test_root_fs_disagreeing_detectors_is_unknown(self):
        # Review 7, item-5: a findmnt answer that disagrees with
        # /proc/mounts (a lying findmnt) is unknown, never a confident
        # "other" over the lie — and the slot detector refuses with it.
        import site_converge as _sc

        orig_findmnt = _sc._tz_findmnt_field
        orig_mounts = _sc._tz_proc_mounts_field
        try:
            _sc._tz_findmnt_field = lambda _f: "ext4"
            _sc._tz_proc_mounts_field = lambda _i: "btrfs"
            self.assertEqual(_sc._tz_root_fs(), "unknown")
            self.assertFalse(_sc._tz_btrfs_root())
            self.assertIsNone(_sc._tz_slot_topmount())
            _sc._tz_findmnt_field = lambda _f: "btrfs"
            _sc._tz_proc_mounts_field = lambda _i: "btrfs"
            self.assertEqual(_sc._tz_root_fs(), "btrfs")
        finally:
            _sc._tz_findmnt_field = orig_findmnt
            _sc._tz_proc_mounts_field = orig_mounts

    def test_cleanup_mp_never_descends_into_residual(self):
        # Review 7 blocker: the mountpoint cleanup must never rmtree
        # a residual mount — a listed mp is left alone (files intact),
        # only a provably-unmounted dir is removed, with rmdir.
        import site_converge as _sc

        mp = os.path.join(self.tmp, "tzswap-cleanup")
        os.makedirs(mp)
        sentinel = os.path.join(mp, "slot-data.txt")
        with open(sentinel, "w") as fh:
            fh.write("live slot data")
        mounts = os.path.join(self.tmp, "mounts-cleanup")
        with open(mounts, "w") as fh:
            fh.write(f"/dev/vda2 {mp} btrfs rw,relatime 0 0\n")
        self.assertFalse(_sc._tz_cleanup_mp(mp, mounts_path=mounts))
        self.assertTrue(os.path.isfile(sentinel), "residual data must survive")
        self.assertTrue(os.path.isdir(mp), "residual mountpoint must stay")
        with open(mounts, "w") as fh:
            fh.write("/dev/vda2 / btrfs rw,relatime 0 0\n")
        # The private dir is empty in production (only mount artifacts
        # live there); rmdir removes it, never a recursive delete.
        os.remove(sentinel)
        self.assertTrue(_sc._tz_cleanup_mp(mp, mounts_path=mounts))
        self.assertFalse(os.path.exists(mp), "unmounted dir must be removed")
        # Unverifiable (unreadable table) counts as still-mounted.
        os.makedirs(mp)
        with open(sentinel, "w") as fh:
            fh.write("live slot data")
        self.assertFalse(
            _sc._tz_cleanup_mp(mp, mounts_path=os.path.join(self.tmp, "no-such-mounts"))
        )
        self.assertTrue(os.path.isfile(sentinel), "unverifiable must not descend")

    def test_quiet_display_verify_stale_empty_and_spawn(self):
        # Review 7, item-3: on a real host the link-already-correct run
        # still verifies the timedated display — stale/empty/unreadable
        # raises (the caller fails loud), matching display passes, and
        # hook runs skip without touching the host timedated.
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            tctl = os.path.join(self.bin, "timedatectl")
            with open(tctl, "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Etc/UTC'\n")
            os.chmod(tctl, 0o755)
            with self.assertRaises(RuntimeError):
                _sc._tz_quiet_display_verify({"notes": []}, "Asia/Tokyo", False)
            with open(tctl, "w") as fh:
                fh.write("#!/usr/bin/env bash\necho ''\n")
            os.chmod(tctl, 0o755)
            with self.assertRaises(RuntimeError):
                _sc._tz_quiet_display_verify({"notes": []}, "Asia/Tokyo", False)
            with open(tctl, "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(tctl, 0o755)
            _sc._tz_quiet_display_verify({"notes": []}, "Asia/Tokyo", False)
            # Hook runs skip: even a stale host display passes, because
            # the scratch link (already verified) is the repaired state.
            with open(tctl, "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Etc/UTC'\n")
            os.chmod(tctl, 0o755)
            _sc._tz_quiet_display_verify({"notes": []}, "Asia/Tokyo", True)
            # Spawn failure (no timedatectl at all) is loud, never quiet.
            saved_tctl = _sc.TIMEDATECTL
            try:
                _sc.TIMEDATECTL = "/nonexistent-timedatectl-xyz"
                with self.assertRaises(RuntimeError):
                    _sc._tz_quiet_display_verify({"notes": []}, "Asia/Tokyo", False)
            finally:
                _sc.TIMEDATECTL = saved_tctl
        finally:
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)

    def test_nudge_timer_probe_unexpected_rc_is_loud(self):
        # Review 7, item-3: on a real host only rc 0 (re-zone) and rc
        # 3/4 (inactive/absent, nothing to re-zone) are answerable — any
        # other probe rc is unknown timer state and fails loud.
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            shaky = os.path.join(self.bin, "systemctl-probe")
            with open(shaky, "w") as fh:
                fh.write("#!/usr/bin/env bash\n")
                fh.write('if [[ "$1" == "is-active" ]]; then exit 1; fi\n')
                fh.write("exit 0\n")
            os.chmod(shaky, 0o755)
            real_systemctl = _sc.SYSTEMCTL
            try:
                _sc.SYSTEMCTL = shaky
                with self.assertRaises(RuntimeError):
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                with open(shaky, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n")
                    # Review 15, item-3: rc 3 still skips for non-static
                    # timers, but static timers stay active (exit 0) here
                    # so the skip path is proven without tripping the
                    # static loud bar (pinned separately below).
                    fh.write('if [[ "$1" == "is-active" ]]; then\n')
                    fh.write('  case "$3" in\n')
                    fh.write(
                        "    dxp4800-led.timer|monthly-report.timer|zfs-snapshot-*.timer) exit 0;;\n"
                    )
                    fh.write("    *) exit 3;;\n")
                    fh.write("  esac\n")
                    fh.write("fi\n")
                    fh.write("exit 0\n")
                os.chmod(shaky, 0o755)
                _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                # Review 15, item-3: a static timer that is inactive
                # (rc 3) fails loud — snapshots/reports would stop
                # silently if it were skipped.
                with open(shaky, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n")
                    fh.write(
                        'if [[ "$1" == "is-active" && "$3" == "dxp4800-led.timer" ]]; then exit 3; fi\n'
                    )
                    fh.write("exit 0\n")
                os.chmod(shaky, 0o755)
                with self.assertRaises(RuntimeError) as _ctx:
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                self.assertIn("dxp4800-led.timer", str(_ctx.exception))
                # A timer restart that fails is loud too (re-zone, not
                # fire-and-forget): active timer + failing restart.
                with open(shaky, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n")
                    fh.write('if [[ "$1" == "restart" ]]; then exit 2; fi\n')
                    fh.write("exit 0\n")
                os.chmod(shaky, 0o755)
                with self.assertRaises(RuntimeError):
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                # A timer probe that cannot spawn is unknown state,
                # loud — the try-restart succeeds, only is-active dies.
                import subprocess as _subprocess

                real_run = _subprocess.run

                def _fake_run(argv, **kwargs):
                    if "is-active" in argv:
                        raise OSError("simulated probe spawn failure")
                    return real_run(argv, **kwargs)

                _subprocess.run = _fake_run
                try:
                    with self.assertRaises(RuntimeError):
                        _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                finally:
                    _subprocess.run = real_run
            finally:
                _sc.SYSTEMCTL = real_systemctl
        finally:
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)

    def test_topmount_mount_failure_fails_loud(self):
        # Review 7, item-4: a topmount that never mounts fails loud
        # (no flag/link touched, umount correctly skipped — nothing
        # was mounted), never a quiet note or a residual.
        import glob as _glob
        import json as _json

        env, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
            mount_fail=True,
        )
        env.pop("DXP4800_ETC_LOCALTIME", None)
        config = self.write_config(base_doc())
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "topmount mount failure must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("topmount failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        with open(os.path.join(self.tmp, "stub-calls")) as fh:
            calls = fh.read()
        self.assertNotIn("umount", calls, "nothing mounted, nothing to unmount")

    def test_topmount_link_failure_fails_loud(self):
        # Review 7, item-4: mount ok + flag toggled, but the link swap
        # itself fails (here: the stub mount is fake so the slot dir is
        # absent under the private view) — loud after the heal and the
        # umount, never a success over an unverified link. The host
        # clock is untouched: the failure lands before any live verify.
        import glob as _glob
        import json as _json

        env, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        host_link = "/etc/localtime"
        host_before = None
        if os.path.isfile(host_link):
            with open(host_link, "rb") as fh:
                host_before = fh.read()
        env.pop("DXP4800_ETC_LOCALTIME", None)
        config = self.write_config(base_doc())
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "topmount link failure must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("link rewrite failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        with open(os.path.join(self.tmp, "stub-calls")) as fh:
            calls = fh.read()
        self.assertIn("umount", calls, "link failure must still unmount")
        self.assertIn("property set", calls, "link failure must re-assert the flag")
        if host_before is not None:
            with open(host_link, "rb") as fh:
                self.assertEqual(fh.read(), host_before, "host clock untouched")

    def test_topmount_flag_clear_failure_unmounts_and_fails_loud(self):
        # Review 7 blocker: when the flag clear fails the topmount is
        # already mounted — the failure exit must still unmount (never
        # a residual rw mount) and fail loud (never rmtree the point).
        import glob as _glob
        import json as _json

        env, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
            set_fail=True,
        )
        # Non-hook production branch (real /etc/localtime): the drift
        # repair takes the topmount path. The host clock is never
        # written — the rewrite fails inside the fake topmount (slot
        # dir absent under the stub mount) before any live verify.
        host_link = "/etc/localtime"
        host_before = None
        if os.path.isfile(host_link):
            with open(host_link, "rb") as fh:
                host_before = fh.read()
        env.pop("DXP4800_ETC_LOCALTIME", None)
        config = self.write_config(base_doc())
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "flag clear failure must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("flag clear failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        with open(os.path.join(self.tmp, "stub-calls")) as fh:
            calls = fh.read()
        self.assertIn("umount", calls, "flag-clear failure must still unmount")
        self.assertLess(
            calls.index("mount "), calls.index("umount"), "unmount follows the mount"
        )
        if host_before is not None:
            with open(host_link, "rb") as fh:
                self.assertEqual(fh.read(), host_before, "host clock untouched")

    def test_fast_path_probe_spawn_failure_is_loud(self):
        # Review 7, item-3: when the drift probe cannot even spawn, the
        # state is unknown — the run fails loud instead of recording a
        # no-change success over unknown unit state.
        import glob as _glob
        import json as _json

        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        self.assertEqual(self.run_converge(config).returncode, 0)
        env = dict(self.env)
        env["DXP4800_SYSTEMCTL_BIN"] = "/nonexistent-systemctl-xyz"
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "probe spawn failure must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("spawn failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        self.assertIn("notify", rec)

    def _host_zone(self):
        # The test host's real zone (read-only): non-hook link-ok runs
        # need want == host so no rewrite touches the real clock.
        link = "/etc/localtime"
        if not os.path.islink(link):
            self.skipTest("host /etc/localtime is not a symlink")
        target = os.readlink(link)
        prefix = "/usr/share/zoneinfo/"
        if not target.startswith(prefix):
            self.skipTest(f"host localtime target is not zoneinfo: {target}")
        zone = target[len(prefix) :]
        if not os.path.isfile(target):
            self.skipTest(f"host zone file missing: {target}")
        return zone

    def _stub_timedatectl(self, zone):
        with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
            fh.write(f"#!/usr/bin/env bash\necho '{zone}'\n")
        os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)

    def _tz_doc(self, zone):
        doc = base_doc()
        doc["system"]["timezone"] = zone
        return doc

    def _failed_receipt(self):
        import glob as _glob
        import json as _json

        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "a failed receipt must exist")
        with open(failed[-1], encoding="utf-8") as fh:
            return _json.load(fh)

    def test_normal_path_stale_display_fails_loud_real_run(self):
        # Review 9, item-5: the normal-path stale display is a real
        # converge run, not a helper/source pin. Baseline: hook run
        # converges, then a non-hook no-change run passes link-ok +
        # display-ok against the host zone. Then a stale display plus
        # a declaration tweak takes the normal path link-ok branch
        # and fails loud with the stale-display receipt — the host
        # clock is never rewritten (link already correct).
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        self.assertEqual(
            self.run_converge(config, env=env_nh).returncode,
            0,
            "link-ok + display-ok no-change must pass",
        )
        stale = "Asia/Tokyo" if zone != "Asia/Tokyo" else "Etc/UTC"
        self._stub_timedatectl(stale)
        doc = self._tz_doc(zone)
        doc["system"]["hostname"] = "nas103"
        config = self.write_config(doc)
        with open("/etc/localtime", "rb") as fh:
            host_before = fh.read()
        proc = self.run_converge(config, env=env_nh)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("stale zone display on normal path" in r for r in rec["refused"]),
            rec["refused"],
        )
        # The nudge wrote its retry marker and kept it (display never
        # verified) — the next run must retry, not ride along.
        pending = os.path.join(self.state, "tz-rezone-pending.json")
        self.assertTrue(os.path.isfile(pending), "failed nudge keeps the marker")
        with open("/etc/localtime", "rb") as fh:
            self.assertEqual(fh.read(), host_before, "host clock untouched")
        # Flag is evaluated first (review 8 order): an unhealable flag
        # plus a stale display reports the flag, never the display.
        env_loud, flag_path = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
            set_fail=True,
        )
        env_loud.pop("DXP4800_ETC_LOCALTIME", None)
        with open(flag_path, "w") as fh:
            fh.write("ro=false\n")
        proc = self.run_converge(config, env=env_loud)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("slot ro flag check failed" in r for r in rec["refused"]),
            rec["refused"],
        )

    def test_rezone_targets_match_wants_entities(self):
        # Review 9, item-1 + review 11, item-1: the nudge set is not a
        # handwritten list — it must equal (generated timers + static
        # OnCalendar timers + skeleton fetch default + distro wall-clock
        # targets + skeleton timers.target.wants entities + distro
        # template bases, none double-counted) minus the documented
        # exclusions, and every wants entity is classified exactly
        # once. A new timer file or wants link without a
        # classification fails here instead of drifting.
        import site_converge as _sc
        import site_generate as _sg

        doc = base_doc()
        for app in doc["apps"]:
            if app["name"] == "borg":
                app["enabled"] = True
        gen_names = {
            os.path.basename(key)
            for key in _sg.gen_timers(doc)
            if key.endswith(".timer")
        }
        units_dir = os.path.join(
            os.path.dirname(__file__), "..", "site-services", "units"
        )
        static_oncal = set()
        static_offcal = set()
        for name in sorted(os.listdir(units_dir)):
            if not name.endswith(".timer"):
                continue
            with open(os.path.join(units_dir, name), encoding="utf-8") as fh:
                body = fh.read()
            if "OnCalendar=" in body:
                static_oncal.add(name)
            else:
                static_offcal.add(name)
        # Skeleton wants entities: every timers.target.wants link in
        # the image skeleton names an enabled static timer.
        skel_wants = os.path.join(
            os.path.dirname(__file__),
            "..",
            "builder",
            "mkosi.skeleton",
            "etc",
            "systemd",
            "system",
            "timers.target.wants",
        )
        self.assertTrue(os.path.isdir(skel_wants), "skeleton wants dir must exist")
        skel_names = {
            name for name in os.listdir(skel_wants) if name.endswith(".timer")
        }
        self.assertTrue(skel_names, "skeleton must enable static timers via wants")
        skel_unit_dir = os.path.join(
            os.path.dirname(__file__),
            "..",
            "builder",
            "mkosi.skeleton",
            "usr",
            "lib",
            "systemd",
            "system",
        )
        for name in sorted(skel_names):
            link = os.path.join(skel_wants, name)
            if os.path.islink(link):
                target_base = os.path.basename(os.readlink(link))
                self.assertTrue(
                    os.path.isfile(os.path.join(units_dir, target_base))
                    or os.path.isfile(os.path.join(skel_unit_dir, target_base)),
                    f"wants link {name} must resolve to a shipped unit",
                )
            # The wall-clock content lives in site-services/units for
            # the static timers; the generated-shadowed site-fetch
            # default lives in the skeleton unit dir.
            content_path = os.path.join(units_dir, name)
            if not os.path.isfile(content_path):
                content_path = os.path.join(skel_unit_dir, name)
            with open(content_path, encoding="utf-8") as fh:
                self.assertIn(
                    "OnCalendar=",
                    fh.read(),
                    f"skeleton wants timer {name} must be wall-clock",
                )
        # Review 11, item-1 + review 12, item-2: the scan is
        # *.wants/*.requires-wide, so EVERY skeleton enablement dir is
        # enumerated — a timer enabled through any non-timers target
        # (mdmonitor.service.wants style) or via Requires= must be
        # classified too. The skeleton carries no such timer today;
        # the enumeration (not the count) is what pins the closure.
        skel_system = os.path.join(
            os.path.dirname(__file__),
            "..",
            "builder",
            "mkosi.skeleton",
            "etc",
            "systemd",
            "system",
        )
        skel_other_timers = set()
        for child in sorted(os.listdir(skel_system)):
            if not child.endswith((".wants", ".requires")) or child in (
                "timers.target.wants",
            ):
                continue
            for name in os.listdir(os.path.join(skel_system, child)):
                if name.endswith(".timer"):
                    skel_other_timers.add(name)
        self.assertEqual(
            skel_other_timers,
            set(),
            "a skeleton timer outside timers.target.wants needs a classification",
        )
        # The generator maps every generated timer into
        # timers.target.wants (the /run side of the same truth).
        gen_script = os.path.join(
            os.path.dirname(__file__),
            "..",
            "builder",
            "mkosi.skeleton",
            "usr",
            "lib",
            "systemd",
            "system-generators",
            "dxp4800-site-generator",
        )
        with open(gen_script, encoding="utf-8") as fh:
            gen_body = fh.read()
        self.assertIn("timers.target.wants", gen_body)
        self.assertIn("timers/*.timer", gen_body)
        targets = set(_sc._tz_rezone_targets({"smart", "borg"}))
        self.assertEqual(
            targets,
            (
                gen_names
                | static_oncal
                | skel_names
                | set(_sc._TZ_DISTRO_WALLCLOCK_TARGETS)
            )
            - set(_sc._TZ_MONOTONIC_ONLY_TIMERS),
        )
        # Every timer file under site-services/units is classified
        # exactly once: wall-clock timers are nudged, the rest are
        # documented exclusions.
        self.assertEqual(set(_sc._TZ_STATIC_WALLCLOCK_TIMERS), static_oncal)
        self.assertEqual(skel_names - {_sc._TZ_SKELETON_FETCH_DEFAULT}, static_oncal)
        self.assertEqual(
            set(_sc._TZ_MONOTONIC_ONLY_TIMERS),
            static_offcal | {"dxp4800-tempmon.timer", "systemd-tmpfiles-clean.timer"},
        )
        # Distro inventory closure (review 11, item-1): every
        # inventoried timer has a carrier entry; absent-claimed
        # carriers are truly outside the image set (explicit Packages
        # plus the installer-retained/Essential implicit set — the
        # build sets no RemovePackages=, pinned below); every carrier
        # entry carries a non-empty reason. A new package timer
        # without a classification fails here.
        distro_all = (
            set(_sc._TZ_DISTRO_WALLCLOCK_TARGETS)
            | set(_sc._TZ_MONOTONIC_ONLY_TIMERS)
            | set(_sc._TZ_DISTRO_WALLCLOCK_KNOWN)
        ) - {"dxp4800-tempmon.timer"}
        self.assertEqual(
            set(_sc._TZ_TIMER_CARRIERS),
            distro_all,
            "every inventoried distro timer needs a carrier entry",
        )
        for name, carrier in _sc._TZ_TIMER_CARRIERS.items():
            self.assertTrue(name.endswith(".timer"), name)
            self.assertTrue(carrier.strip(), f"{name} needs its carrier")
        mkosi_conf = os.path.join(
            os.path.dirname(__file__), "..", "builder", "mkosi.conf"
        )
        with open(mkosi_conf, encoding="utf-8") as fh:
            conf_body = fh.read()
        self.assertNotIn(
            "RemovePackages=",
            conf_body,
            "nothing is stripped post preset-all (implicit set stays)",
        )
        in_packages: set[str] = set()
        conf_lines = conf_body.splitlines()
        for i, line in enumerate(conf_lines):
            if line.startswith("Packages="):
                chunk = []
                rest = line.split("=", 1)[1].strip()
                if rest:
                    chunk.append(rest)
                j = i
                while j + 1 < len(conf_lines):
                    nxt = conf_lines[j + 1]
                    if not nxt.strip() or not nxt[:1].isspace():
                        break
                    j += 1
                    chunk.append(nxt)
                for part in chunk:
                    for token in part.split():
                        token = token.strip().rstrip(",")
                        if token and "=" not in token:
                            in_packages.add(token)
                break
        self.assertIn("zfsutils-linux", in_packages, "parser must see image packages")
        implicit = {"apt", "dpkg", "e2fsprogs"}
        absent_claimed = {
            name
            for name, reason in _sc._TZ_DISTRO_WALLCLOCK_KNOWN.items()
            if "not in the image package set" in reason
        }
        self.assertTrue(absent_claimed, "absent carriers must be named")
        for name in absent_claimed:
            carrier = _sc._TZ_TIMER_CARRIERS[name]
            self.assertNotIn(
                carrier,
                in_packages,
                f"{name}: carrier {carrier} claimed absent but listed in Packages",
            )
            self.assertNotIn(
                carrier,
                implicit,
                f"{name}: carrier {carrier} claimed absent but implicitly retained",
            )
        # The build gate enforces the same closure against the REAL
        # built tree (post preset-all): builder/image-timers.allow is
        # the build-visible copy of the tables below (only builder/
        # is visible in the mkosi sandbox), the unit test asserts
        # exact equality so the copy cannot drift, and mkosi.finalize
        # enforces it (executable, references the allow file).
        allow_file = os.path.join(
            os.path.dirname(__file__), "..", "builder", "image-timers.allow"
        )
        self.assertTrue(os.path.isfile(allow_file), "image-timers.allow must exist")
        allow_static: set[str] = set()
        allow_targets: set[str] = set()
        allow_monotonic: set[str] = set()
        allow_known: set[str] = set()
        allow_fetch: str | None = None
        with open(allow_file, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                name, _, cls = line.partition(":")
                name, cls = name.strip(), cls.strip()
                if cls == "static":
                    allow_static.add(name)
                elif cls == "distro-target":
                    allow_targets.add(name)
                elif cls == "monotonic":
                    allow_monotonic.add(name)
                elif cls == "known":
                    allow_known.add(name)
                elif cls == "fetch-default":
                    allow_fetch = name
                else:
                    self.fail(f"unknown class {cls} for {name} in allow file")
        self.assertEqual(allow_static, set(_sc._TZ_STATIC_WALLCLOCK_TIMERS))
        self.assertEqual(allow_targets, set(_sc._TZ_DISTRO_WALLCLOCK_TARGETS))
        self.assertEqual(allow_monotonic, set(_sc._TZ_MONOTONIC_ONLY_TIMERS))
        self.assertEqual(allow_known, set(_sc._TZ_DISTRO_WALLCLOCK_KNOWN))
        self.assertEqual(allow_fetch, _sc._TZ_SKELETON_FETCH_DEFAULT)
        finalize = os.path.join(
            os.path.dirname(__file__), "..", "builder", "mkosi.finalize"
        )
        self.assertTrue(os.path.isfile(finalize), "mkosi.finalize must exist")
        self.assertTrue(os.access(finalize, os.X_OK), "mkosi.finalize must run")
        with open(finalize, encoding="utf-8") as fh:
            fin_body = fh.read()
        self.assertIn(
            "image-timers.allow", fin_body, "finalize must pin the allow file"
        )
        self.assertIn(
            "unclassified", fin_body, "finalize must fail on unclassified timers"
        )
        # Distro inventory: every entry carries its reason — an
        # exclusion by image fact, never a silent omission.
        self.assertTrue(_sc._TZ_DISTRO_WALLCLOCK_KNOWN)
        for name, reason in _sc._TZ_DISTRO_WALLCLOCK_KNOWN.items():
            self.assertTrue(name.endswith(".timer"), name)
            self.assertTrue(reason.strip(), f"{name} needs its exclusion reason")
        # Runtime discovery merges an enabled timer even when no
        # hardcoded list names it; monotonic exclusions still apply.
        discovered = {"fstrim.timer", "custom-wall.timer"}
        merged = set(_sc._tz_rezone_targets({"smart", "borg"}, discovered))
        self.assertIn("fstrim.timer", merged)
        self.assertIn("custom-wall.timer", merged)
        # A template instance enabled per-pool rides the discovery too.
        merged_tpl = set(
            _sc._tz_rezone_targets({"smart", "borg"}, {"zfs-scrub-weekly@tank.timer"})
        )
        self.assertIn("zfs-scrub-weekly@tank.timer", merged_tpl)
        merged_mono = set(
            _sc._tz_rezone_targets({"smart", "borg"}, {"dxp4800-tempmon.timer"})
        )
        self.assertNotIn("dxp4800-tempmon.timer", merged_mono)
        merged_tmpfiles = set(
            _sc._tz_rezone_targets({"smart", "borg"}, {"systemd-tmpfiles-clean.timer"})
        )
        self.assertNotIn("systemd-tmpfiles-clean.timer", merged_tmpfiles)
        # Monotonic-only timers carry no OnCalendar anywhere (review
        # 12, item-1: body verified here, drop-ins verified by the
        # build gate against the real tree — a package update adding
        # a schedule must fail the build, never hide behind the
        # exclusion).
        for name in _sc._TZ_MONOTONIC_ONLY_TIMERS:
            if name in static_oncal:
                self.fail(f"{name} is wall-clock but excluded as monotonic")
            if name == "dxp4800-tempmon.timer":
                self.assertNotIn(
                    "OnCalendar=",
                    _sg.gen_timers(doc)["timers/dxp4800-tempmon.timer"][0].decode(),
                )
            if name == "systemd-tmpfiles-clean.timer":
                skel_unit = os.path.join(
                    os.path.dirname(__file__),
                    "..",
                    "builder",
                    "mkosi.skeleton",
                    "usr",
                    "lib",
                    "systemd",
                    "system",
                    name,
                )
                if os.path.isfile(skel_unit):
                    with open(skel_unit, encoding="utf-8") as fh:
                        self.assertNotIn(
                            "OnCalendar=",
                            fh.read(),
                            f"{name} body must stay monotonic (build gate re-verifies)",
                        )
        # Review 12, item-2 + review 13, item-1 + review 14, item-3:
        # the production roots
        # cover the FULL system unit search path (control/transient/
        # generator.early/system/attached/generator//usr/local/lib/
        # /usr/lib//lib/generator.late) — a regression to a
        # timers.target-only scan fails here.
        for _root in (
            "/etc/systemd/system.control",
            "/run/systemd/system.control",
            "/run/systemd/transient",
            "/run/systemd/generator.early",
            "/etc/systemd/system",
            "/etc/systemd/system.attached",
            "/run/systemd/system",
            "/run/systemd/system.attached",
            "/run/systemd/generator",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
            "/run/systemd/generator.late",
        ):
            self.assertIn(_root, _sc._WANTS_SYSTEM_ROOTS)
        self.assertEqual(tuple(_sc._WANTS_SUFFIXES), (".wants", ".requires"))

    def test_wants_discovery_lists_enabled_timers(self):
        # Review 11, item-1 + review 12, item-2 + review 13, item-1:
        # the enablement truth is mechanical — every *.timer entry
        # under any *.wants or *.requires dir is discovered, nothing
        # else is, and a missing dir reads as empty (never loud).
        # Scope: enablement ENTITIES only — `[Unit] Wants=`/
        # `Requires=` directives with no on-disk entity are out of
        # scope by design (documented, not claimed).
        import site_converge as _sc

        wants = os.path.join(self.tmp, "timers.target.wants")
        os.makedirs(wants)
        os.symlink("/usr/lib/systemd/system/a.timer", os.path.join(wants, "a.timer"))
        with open(os.path.join(wants, "b.timer"), "w") as fh:
            fh.write("[Timer]\n")
        with open(os.path.join(wants, "not-a-timer.service"), "w") as fh:
            fh.write("[Service]\n")
        self.assertEqual(_sc._tz_wants_timer_names([wants]), {"a.timer", "b.timer"})
        self.assertEqual(
            _sc._tz_wants_timer_names([os.path.join(self.tmp, "no-such-dir")]),
            set(),
        )
        # A sibling target's wants (mdadm's mdcheck pair is
        # WantedBy=mdmonitor.service, not timers.target) is covered
        # by the same scan through a system root. Review 12, item-2:
        # *.requires children, systemd-generator output, and
        # /usr/local vendor roots are covered too.
        root = os.path.join(self.tmp, "sysroot")
        os.makedirs(os.path.join(root, "timers.target.wants"))
        os.makedirs(os.path.join(root, "mdmonitor.service.wants"))
        os.makedirs(os.path.join(root, "multi-user.target.wants"))
        os.makedirs(os.path.join(root, "sockets.target.requires"))
        os.makedirs(os.path.join(root, "plain-dir"))
        with open(os.path.join(root, "timers.target.wants", "a.timer"), "w") as fh:
            fh.write("[Timer]\n")
        with open(
            os.path.join(root, "mdmonitor.service.wants", "mdcheck_start.timer"), "w"
        ) as fh:
            fh.write("[Timer]\n")
        with open(os.path.join(root, "multi-user.target.wants", "x.timer"), "w") as fh:
            fh.write("[Timer]\n")
        with open(
            os.path.join(root, "multi-user.target.wants", "y.service"), "w"
        ) as fh:
            fh.write("[Service]\n")
        with open(os.path.join(root, "sockets.target.requires", "r.timer"), "w") as fh:
            fh.write("[Timer]\n")
        with open(os.path.join(root, "plain-dir", "z.timer"), "w") as fh:
            fh.write("[Timer]\n")
        self.assertEqual(
            _sc._tz_wants_timer_names([root]),
            {"a.timer", "mdcheck_start.timer", "x.timer", "r.timer"},
        )
        self.assertEqual(
            _sc._tz_wants_timer_names([os.path.join(root, "mdmonitor.service.wants")]),
            {"mdcheck_start.timer"},
        )

    def test_wants_discovery_unreadable_is_loud(self):
        # Review 11, minor-5: only ENOENT reads as empty — any other
        # read failure (EACCES, ENOTDIR) raises loud at the nudge call
        # site, never a silent "no timers enabled".
        from unittest import mock as _mock

        import site_converge as _sc

        with _mock.patch.object(
            _sc.os, "listdir", side_effect=PermissionError("denied")
        ):
            with self.assertRaises(RuntimeError) as ctx:
                _sc._tz_wants_timer_names(
                    [os.path.join(self.tmp, "no-such-dir-denied")]
                )
            self.assertIn("unreadable", str(ctx.exception))
        with _mock.patch.object(
            _sc.os,
            "listdir",
            side_effect=lambda p: (_ for _ in ()).throw(FileNotFoundError("gone")),
        ):
            self.assertEqual(
                _sc._tz_wants_timer_names([os.path.join(self.tmp, "gone")]), set()
            )

    def test_slot_source_mismatch_is_unknown(self):
        # Review 10, item-4: a findmnt SOURCE naming another btrfs
        # device while /proc/mounts names this one is unknown (never
        # the findmnt side alone) — the wrong disk's same-named slot
        # must never be verified or rewritten. Normalization strips
        # the subvol annotation and resolves by-label links first.
        import site_converge as _sc

        self.assertEqual(_sc._tz_norm_dev("/dev/vda2[/@slot-a]"), "/dev/vda2")
        self.assertEqual(_sc._tz_norm_dev("/dev/vda2 extra"), "/dev/vda2")
        self.assertEqual(_sc._tz_norm_dev(""), "")
        link = os.path.join(self.tmp, "by-label-link")
        real = os.path.join(self.tmp, "real-dev")
        with open(real, "w"):
            pass
        os.symlink(real, link)
        self.assertEqual(_sc._tz_norm_dev(link), _sc._tz_norm_dev(real))
        cmdline = os.path.join(self.tmp, "cmdline-slot")
        with open(cmdline, "w") as fh:
            fh.write("root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n")
        old_env = dict(os.environ)
        orig_findmnt = _sc._tz_findmnt_field
        orig_mounts = _sc._tz_proc_mounts_field
        try:
            os.environ["DXP4800_ALLOW_ENV"] = "1"
            os.environ["DXP4800_CMDLINE"] = cmdline
            # Agreeing detectors (bracket annotation tolerated) detect.
            _sc._tz_findmnt_field = lambda f: (
                "btrfs" if f == "FSTYPE" else "/dev/vda2[/@slot-a]"
            )
            _sc._tz_proc_mounts_field = lambda i: "btrfs" if i == 2 else "/dev/vda2"
            self.assertEqual(_sc._tz_slot_topmount(), ("/dev/vda2", "@slot-a"))
            # Disagreeing devices refuse.
            _sc._tz_proc_mounts_field = lambda i: "btrfs" if i == 2 else "/dev/vdb1"
            self.assertIsNone(_sc._tz_slot_topmount())
            self.assertEqual(_sc._tz_root_fs(), "btrfs")
        finally:
            _sc._tz_findmnt_field = orig_findmnt
            _sc._tz_proc_mounts_field = orig_mounts
            os.environ.clear()
            os.environ.update(old_env)

    def test_proc_mounts_last_match_wins(self):
        # Review 10, item-5: mounts stack — the effective / entry is
        # the last one, not the first.
        import site_converge as _sc

        stacked = os.path.join(self.tmp, "stacked-mounts")
        with open(stacked, "w") as fh:
            fh.write("/dev/vda1 / overlay rw,relatime 0 0\n")
            fh.write("/dev/vda2 / btrfs ro,relatime 0 0\n")
        self.assertEqual(_sc._tz_proc_mounts_field(2, path=stacked), "btrfs")
        with open(stacked, "w") as fh:
            fh.write("/dev/vda2 / btrfs ro,relatime 0 0\n")
            fh.write("/dev/vda1 / overlay rw,relatime 0 0\n")
        self.assertEqual(_sc._tz_proc_mounts_field(2, path=stacked), "overlay")

    def test_residual_scan_generalized(self):
        # Review 10, item-2 + item-5: the success bar covers the slot
        # deployer's named topmount (basename match anywhere — it
        # mounts under $TMPDIR, not the run dir), while a bare
        # subvolid=5 mount with an unrelated basename is NOT a hit
        # (image tooling legitimately holds the top level mounted
        # while a host-side converge runs — the QEMU harness seeds
        # persist through $WORK/mnt first). An empty table never reads
        # as clean.
        import site_converge as _sc

        mounts = os.path.join(self.tmp, "general-mounts")
        with open(mounts, "w") as fh:
            fh.write("/dev/vda2 / btrfs ro,relatime 0 0\n")
            fh.write("/dev/vda2 /tmp/update-slot-top-ABC btrfs rw,relatime 0 0\n")
            fh.write("/dev/loop0 /tmp/tmp.harness123/mnt btrfs rw,relatime 0 0\n")
        found = _sc._tz_residual_topmounts(run_dir=self.run, mounts_path=mounts)
        self.assertIn("/tmp/update-slot-top-ABC", found)
        self.assertNotIn("/tmp/tmp.harness123/mnt", found)
        with open(mounts, "w") as fh:
            fh.write("")
        found = _sc._tz_residual_topmounts(run_dir=self.run, mounts_path=mounts)
        self.assertEqual(len(found), 1, "an empty table must not read as clean")
        self.assertIn("empty", found[0])
        # Review 12, item-5: entries without a / root (garbage line)
        # are unparseable residue, never clean.
        with open(mounts, "w") as fh:
            fh.write("garbage line without a root entry here\n")
        found = _sc._tz_residual_topmounts(run_dir=self.run, mounts_path=mounts)
        self.assertEqual(len(found), 1, "a root-less table must not read as clean")
        self.assertIn("no / entry", found[0])

    def test_rezone_pending_lstat_dangling(self):
        # Review 10, item-5: a dangling symlink marker is still a
        # marker (lstat, never stat) — "no record" would skip the
        # retry the previous run died trying to leave behind.
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            marker = os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE)
            os.symlink(os.path.join(self.tmp, "no-such-target"), marker)
            self.assertTrue(_sc._tz_rezone_pending(), "dangling marker still retries")
            self.assertEqual(_sc._tz_rezone_pending_clear(), None)
            self.assertFalse(os.path.lexists(marker), "symlink marker clears")
        finally:
            _sc.STATE_DIR = old_state

    def test_rezone_pending_clear_removal_failure_is_loud(self):
        # Review 10, item-5: a marker that cannot be removed fails
        # loud — a silent drop would strand the retry with no signal.
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        real_remove = _sc.os.remove
        try:
            with open(os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE), "w") as fh:
                fh.write("{}\n")

            def _boom(path):
                raise OSError("simulated removal failure")

            _sc.os.remove = _boom
            with self.assertRaises(RuntimeError) as ctx:
                _sc._tz_rezone_pending_clear()
            self.assertIn("marker removal failed", str(ctx.exception))
        finally:
            _sc.os.remove = real_remove
            _sc.STATE_DIR = old_state

    def test_rezone_pending_clear_dir_self_heal(self):
        # Review 10, item-5 + addendum16, minor: an EMPTY directory
        # at the marker path self-heals with rmdir — a dir can never
        # be "cleared" by os.remove. A NON-empty dir is refused loud
        # (unknown content on the success path must never be
        # rmtree'd away). Mounts are refused loud too (code path,
        # pinned by the static ismount cell — no mount fixture here).
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            marker = os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE)
            os.makedirs(marker)
            note = _sc._tz_rezone_pending_clear()
            self.assertIn("self-healed", note or "")
            self.assertFalse(os.path.exists(marker))
            self.assertFalse(_sc._tz_rezone_pending())
            os.makedirs(marker)
            with open(os.path.join(marker, "stray.txt"), "w") as fh:
                fh.write("stray\n")
            with self.assertRaises(RuntimeError) as ctx:
                _sc._tz_rezone_pending_clear()
            self.assertIn("not empty", str(ctx.exception))
            self.assertTrue(os.path.isdir(marker), "refused dir is left alone")
            self.assertTrue(
                os.path.isfile(os.path.join(marker, "stray.txt")),
                "refused dir keeps its content",
            )
        finally:
            _sc.STATE_DIR = old_state

    def test_rezone_pending_write_fsync_failure_is_loud(self):
        # Review 10, item-5: the pending write fsyncs loudly (data
        # AND dir) — a suppressed fsync would let the retry marker
        # die on the page cache with no signal.
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        real_fsync = _sc.os.fsync
        try:
            _sc.os.fsync = lambda fd: (_ for _ in ()).throw(
                OSError("simulated fsync failure")
            )
            with self.assertRaises(RuntimeError) as ctx:
                _sc._tz_rezone_pending_write("Asia/Tokyo")
            self.assertIn("pending record unwritable", str(ctx.exception))
        finally:
            _sc.os.fsync = real_fsync
            _sc.STATE_DIR = old_state

    def test_rezone_pending_is_existence_based(self):
        # Review 9, item-2 (read side): a corrupt, null, or unreadable
        # marker still forces the re-zone — only a proven-absent file
        # reads as "no retry needed".
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            self.assertFalse(_sc._tz_rezone_pending())
            with open(os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE), "w") as fh:
                fh.write("{not json\n")
            self.assertTrue(_sc._tz_rezone_pending(), "corrupt marker retries")
            with open(os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE), "w") as fh:
                fh.write("null\n")
            self.assertTrue(_sc._tz_rezone_pending(), "null marker retries")
            from unittest import mock as _mock

            real_lstat = os.lstat
            with _mock.patch.object(
                _sc.os, "lstat", side_effect=PermissionError("denied")
            ):
                self.assertTrue(_sc._tz_rezone_pending(), "unreadable marker retries")
            with _mock.patch.object(
                _sc.os,
                "lstat",
                side_effect=lambda p: (_ for _ in ()).throw(FileNotFoundError("gone")),
            ):
                self.assertFalse(_sc._tz_rezone_pending(), "absent marker skips")
            self.assertIs(real_lstat, os.lstat)
        finally:
            _sc.STATE_DIR = old_state

    def test_rezone_pending_write_failure_is_loud(self):
        # Review 9, item-2 + review 10, item-5 (write side): an
        # unwritable pending record fails the nudge loud — the write
        # fsyncs loudly (data AND dir), so suppressing it would let
        # the next run ride the old schedule with no retry marker.
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        old_systemctl = _sc.SYSTEMCTL
        old_makedirs = _sc.os.makedirs
        _sc.STATE_DIR = self.state
        _sc.SYSTEMCTL = os.path.join(self.bin, "systemctl")
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")

            def _boom(*args, **kwargs):
                raise OSError("simulated state-dir failure")

            _sc.os.makedirs = _boom
            with self.assertRaises(RuntimeError) as ctx:
                _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
            self.assertIn("pending record unwritable", str(ctx.exception))
        finally:
            _sc.os.makedirs = old_makedirs
            _sc.SYSTEMCTL = old_systemctl
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path

    def test_nudge_wants_unreadable_leaves_pending_for_retry(self):
        # Review 14, item-2: the pending write lands BEFORE the
        # enablement scan, so a scan failure still leaves the retry
        # marker behind. Real-run (hook=False): an unreadable wants
        # table fails the nudge loud AND leaves the marker; the next
        # run with a readable table retries and clears it. A hook
        # run under the same unreadable table stays best-effort
        # (suppressed), never loud.
        from unittest import mock as _mock

        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        old_systemctl = _sc.SYSTEMCTL
        _sc.STATE_DIR = self.state
        _sc.SYSTEMCTL = os.path.join(self.bin, "systemctl")
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            marker = os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE)
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)
            if os.path.exists(marker):
                if os.path.isdir(marker):
                    shutil.rmtree(marker)
                else:
                    os.remove(marker)
            with _mock.patch.object(
                _sc.os, "listdir", side_effect=PermissionError("denied")
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                self.assertIn("unreadable", str(ctx.exception))
                # Hook runs suppress the same failure (best-effort).
                receipt: dict = {"notes": []}
                _sc._tz_nudge_consumers(receipt, "Asia/Tokyo", True)
                self.assertIn("hook nudge best-effort", str(receipt["notes"]))
            self.assertTrue(
                _sc._tz_rezone_pending(),
                "a failed scan must leave the pending marker for retry",
            )
            # Next run with a readable table retries and clears.
            _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
            self.assertFalse(
                _sc._tz_rezone_pending(), "retry must clear the marker on success"
            )
        finally:
            _sc.SYSTEMCTL = old_systemctl
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)

    def test_wallclockified_monotonic_via_typewide_and_prefix(self):
        # Review 15, item-1 + addendum16, item-1: a post-deploy drop-in
        # under timer.d (type-wide) or a dash-prefix dir
        # wall-clock-ifies a monotonic-excluded timer — the runtime
        # must re-arm it instead of stranding it by name, with NO
        # discovery shortcut (undiscovered + per-unit/prefix drop-ins
        # re-include too).
        import site_converge as _sc

        roots = os.path.join(self.tmp, "unit-roots")
        os.makedirs(os.path.join(roots, "usr/lib/systemd/system"), exist_ok=True)
        mono = "dxp4800-tempmon.timer"
        with open(os.path.join(roots, "usr/lib/systemd/system", mono), "w") as fh:
            fh.write("[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n")
        r = (os.path.join(roots, "usr/lib/systemd/system"),)
        self.assertFalse(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertEqual(_sc._tz_wallclockified_monotonic(r), set())
        # Type-wide timer.d drop-in hits every timer.
        os.makedirs(
            os.path.join(roots, "usr/lib/systemd/system", "timer.d"),
            exist_ok=True,
        )
        with open(
            os.path.join(roots, "usr/lib/systemd/system", "timer.d", "10-wall.conf"),
            "w",
        ) as fh:
            fh.write("[Timer]\nOnCalendar=daily\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertIn(mono, _sc._tz_wallclockified_monotonic(r))
        # Prefix form (dxp4800-.timer.d for dxp4800-tempmon.timer)
        # counts too — remove the type-wide hit first.
        os.remove(
            os.path.join(roots, "usr/lib/systemd/system", "timer.d", "10-wall.conf")
        )
        self.assertFalse(_sc._tz_unit_has_oncalendar(mono, r))
        os.makedirs(
            os.path.join(roots, "usr/lib/systemd/system", "dxp4800-.timer.d"),
            exist_ok=True,
        )
        with open(
            os.path.join(
                roots,
                "usr/lib/systemd/system",
                "dxp4800-.timer.d",
                "10-wall.conf",
            ),
            "w",
        ) as fh:
            fh.write("[Timer]\nOnCalendar=hourly\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertIn(mono, _sc._tz_wallclockified_monotonic(r))
        # Addendum16, item-1: undiscovered (wants-link-gone) with a
        # per-unit drop-in still re-includes — the discovery shortcut
        # is gone, only the filesystem decides.
        os.remove(
            os.path.join(
                roots,
                "usr/lib/systemd/system",
                "dxp4800-.timer.d",
                "10-wall.conf",
            )
        )
        os.makedirs(
            os.path.join(roots, "usr/lib/systemd/system", f"{mono}.d"),
            exist_ok=True,
        )
        with open(
            os.path.join(roots, "usr/lib/systemd/system", f"{mono}.d", "10-wall.conf"),
            "w",
        ) as fh:
            fh.write("[Timer]\nOnCalendar=daily\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertIn(mono, _sc._tz_wallclockified_monotonic(r))
        # Addendum16, item-2: a backslash-continued OnCalendar is a
        # live schedule (systemd folds it) — detected in the body and
        # in a drop-in alike.
        with open(os.path.join(roots, "usr/lib/systemd/system", mono), "w") as fh:
            fh.write("[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n")
        os.remove(
            os.path.join(roots, "usr/lib/systemd/system", f"{mono}.d", "10-wall.conf")
        )
        with open(
            os.path.join(roots, "usr/lib/systemd/system", f"{mono}.d", "10-wall.conf"),
            "w",
        ) as fh:
            fh.write("[Timer]\nOnCalendar\\\n=daily\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertIn(mono, _sc._tz_wallclockified_monotonic(r))
        os.remove(
            os.path.join(roots, "usr/lib/systemd/system", f"{mono}.d", "10-wall.conf")
        )
        with open(os.path.join(roots, "usr/lib/systemd/system", mono), "w") as fh:
            fh.write("[Timer]\nOnCalendar\\\n   =weekly\nOnBootSec=5min\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(mono, r))
        self.assertIn(mono, _sc._tz_wallclockified_monotonic(r))

    def test_dropin_dirs_template_prefix(self):
        # Addendum16, minor: the template prefix form
        # (foo-@.timer.d for foo-bar@inst.timer) is scanned like the
        # template form — same truncation systemd applies to the
        # template name. The gate and the runtime share the expansion.
        import site_converge as _sc

        dirs = _sc._tz_dropin_dirs_for("dxp4800-foo@bar.timer")
        self.assertIn("dxp4800-foo@bar.timer.d", dirs)
        self.assertIn("dxp4800-foo@.timer.d", dirs)
        self.assertIn("dxp4800-@.timer.d", dirs)
        self.assertIn("timer.d", dirs)
        # No @: no template forms at all.
        plain = _sc._tz_dropin_dirs_for("dxp4800-foo-bar.timer")
        self.assertNotIn("dxp4800-@.timer.d", plain)
        self.assertIn("dxp4800-.timer.d", plain)
        self.assertIn("dxp4800-foo-.timer.d", plain)
        # Detection: a schedule in the template-prefix dir reaches
        # the instance.
        roots = os.path.join(self.tmp, "unit-roots-tmpl")
        os.makedirs(os.path.join(roots, "usr/lib/systemd/system"), exist_ok=True)
        inst = "dxp4800-foo@bar.timer"
        with open(os.path.join(roots, "usr/lib/systemd/system", inst), "w") as fh:
            fh.write("[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n")
        r = (os.path.join(roots, "usr/lib/systemd/system"),)
        self.assertFalse(_sc._tz_unit_has_oncalendar(inst, r))
        os.makedirs(
            os.path.join(roots, "usr/lib/systemd/system", "dxp4800-@.timer.d"),
            exist_ok=True,
        )
        with open(
            os.path.join(
                roots, "usr/lib/systemd/system", "dxp4800-@.timer.d", "10-wall.conf"
            ),
            "w",
        ) as fh:
            fh.write("[Timer]\nOnCalendar=daily\n")
        self.assertTrue(_sc._tz_unit_has_oncalendar(inst, r))

    def test_static_inactive_and_masked_are_loud(self):
        # Review 15, item-3: a static timer that is inactive (rc 3) or
        # masked fails the nudge loud — never a silent skip.
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)
            shaky = os.path.join(self.bin, "systemctl-static-loud")
            with open(shaky, "w") as fh:
                fh.write("#!/usr/bin/env bash\n")
                fh.write(
                    'if [[ "$1" == "is-active" && "$3" == "zfs-snapshot-hourly.timer" ]]; then exit 3; fi\n'
                )
                fh.write("exit 0\n")
            os.chmod(shaky, 0o755)
            real_systemctl = _sc.SYSTEMCTL
            try:
                _sc.SYSTEMCTL = shaky
                with self.assertRaises(RuntimeError) as ctx:
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                self.assertIn("zfs-snapshot-hourly.timer", str(ctx.exception))
                # Masked: is-active non-zero + is-enabled reports masked.
                with open(shaky, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n")
                    fh.write(
                        'if [[ "$1" == "is-active" && "$3" == "monthly-report.timer" ]]; then exit 3; fi\n'
                    )
                    fh.write(
                        'if [[ "$1" == "is-enabled" && "$2" == "monthly-report.timer" ]]; then echo "masked"; exit 1; fi\n'
                    )
                    fh.write("exit 0\n")
                os.chmod(shaky, 0o755)
                with self.assertRaises(RuntimeError) as ctx2:
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                self.assertIn("masked", str(ctx2.exception))
            finally:
                _sc.SYSTEMCTL = real_systemctl
        finally:
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path

    def test_changed_path_masked_static_fails_loud_real_run(self):
        # Addendum16, item-4 (real run): a masked static timer fails
        # loud on the changed path too — the fast-path-only cover
        # used to leave static timers unprobed whenever `changed`
        # was non-empty. First full converge (everything changed)
        # with monthly-report masked must fail on the mask.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        with open(os.path.join(self.bin, "systemctl"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(
                'if [[ "$1" == "is-enabled" && "$*" == *"monthly-report.timer"* ]]; then echo "masked"; exit 1; fi\n'
            )
            fh.write("exit 0\n")
        os.chmod(os.path.join(self.bin, "systemctl"), 0o755)
        config = self.write_config(self._tz_doc(zone))
        proc = self.run_converge(config)
        combined = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, combined)
        self.assertIn("monthly-report.timer", combined)
        self.assertIn("masked", combined)

    def test_fast_path_masked_active_timer_drifts_loud_real_run(self):
        # Addendum16, item-4 (real run): a masked-but-active
        # declaration timer rides is-active rc 0 quietly — the quiet
        # guard's is-enabled check must trip repair, and the normal
        # path then fails loud on the mask. Two baseline converges
        # (fast path quiet), then mask the still-active site-fetch
        # timer and prove the third converge fails loud.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        self.assertEqual(self.run_converge(config).returncode, 0)
        with open(os.path.join(self.bin, "systemctl"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(
                'if [[ "$1" == "is-enabled" && "$*" == *"dxp4800-site-fetch.timer"* ]]; then echo "masked"; exit 1; fi\n'
            )
            fh.write("exit 0\n")
        os.chmod(os.path.join(self.bin, "systemctl"), 0o755)
        proc = self.run_converge(config)
        combined = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, combined)
        self.assertIn("dxp4800-site-fetch.timer", combined)
        self.assertIn("masked", combined)

    def test_pending_write_failure_from_stale_link_real_run(self):
        # Addendum16, item-3 (replaces the review-15 link-ok order
        # test): the order proof must start from a STALE link — a
        # link-ok start has no rewrite to order against. Real
        # converge, non-hook: want != host zone so the effective link
        # is stale, state dir read-only. The pending write must fail
        # loud BEFORE the link rewrite: the real host link stays
        # stale (itself the retry signal — no marker file is
        # half-created). Restoring the dir and re-running with the
        # host zone converges clean with no marker (no wedge).
        # The host clock is never rewritten: the failing run dies
        # before any rewrite, and the retry run already reads link-ok.
        host_zone = self._host_zone()
        zone = "Asia/Tokyo" if host_zone != "Asia/Tokyo" else "America/New_York"
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        real_link = "/etc/localtime"
        before = os.readlink(real_link)
        config = self.write_config(self._tz_doc(zone))
        marker = os.path.join(self.state, "tz-rezone-pending.json")
        # Read-only state must fail at the pending write, not at the
        # lock: pre-create the lock file (opening an existing file
        # for writing needs no directory write) so the run reaches
        # the pending-before-rewrite order point.
        with open(os.path.join(self.state, "converge.lock"), "w") as fh:
            fh.write("")
        os.chmod(self.state, 0o555)
        try:
            proc = self.run_converge(config, env=env_nh)
            combined = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, combined)
            self.assertIn("pending timer re-zone record unwritable", combined)
            self.assertEqual(
                os.readlink(real_link),
                before,
                "a failed pending write must not touch the stale link",
            )
            self.assertFalse(
                os.path.lexists(marker),
                "a failed pending write must not half-create a marker",
            )
        finally:
            os.chmod(self.state, 0o755)
        # Retry with the host zone through the hook (scratch) link: the
        # failing run wrote no marker (pending died first) and swapped
        # no link, so the retry must converge clean with no marker —
        # no wedge. Hook mode keeps the retry off the real host clock
        # (the stubbed slot mount cannot complete a non-hook rewrite;
        # the production topmount path rides QEMU + hardware proof).
        self._stub_timedatectl(host_zone)
        config_ok = self.write_config(self._tz_doc(host_zone))
        proc = self.run_converge(config_ok, env=env)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(
            os.path.lexists(marker),
            "retry converges clean with no marker",
        )
        self.assertEqual(
            os.readlink(real_link), before, "the host clock was never rewritten"
        )

    def test_rezone_pending_write_dir_self_heal(self):
        # Review 11, item-3: a directory at the marker path must
        # self-heal on the WRITE side — otherwise every nudge entry
        # fails loud with EISDIR and the clear-side heal is never
        # reached, so all converges fail until manual removal.
        # Addendum16, item-3: the heal evacuates (rename aside) and
        # deletes only after the replace lands — and no evac litter
        # may remain after a successful heal.
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            marker = os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE)
            os.makedirs(marker)
            with open(os.path.join(marker, "stray.txt"), "w") as fh:
                fh.write("stray\n")
            _sc._tz_rezone_pending_write("Asia/Tokyo")
            self.assertTrue(os.path.isfile(marker), "dir marker heals into a file")
            self.assertTrue(_sc._tz_rezone_pending(), "written marker retries")
            with open(marker, encoding="utf-8") as fh:
                import json as _json

                self.assertEqual(_json.load(fh)["want_tz"], "Asia/Tokyo")
            leftovers = [
                n
                for n in os.listdir(self.state)
                if n.startswith(_sc.TZ_REZONE_PENDING_FILE + ".evac.")
            ]
            self.assertEqual(leftovers, [], "successful heal leaves no evac litter")
            note = _sc._tz_rezone_pending_clear()
            self.assertIsNone(note, "a healed file clears quietly")
            self.assertFalse(os.path.lexists(marker))
        finally:
            _sc.STATE_DIR = old_state

    def test_rezone_pending_write_replace_failure_restores_dir(self):
        # Addendum16, item-3 (failure injection): when the link
        # rewrite fails AFTER the dir heal, the evacuated dir must be
        # restored — a destroyed marker would let the next run see
        # link-ok + display-ok + pending-absent and bless old
        # schedules with a success receipt. The write fails loud and
        # the dir (with its content) is back afterwards; a later
        # successful write still heals it into a file.
        from unittest import mock as _mock

        import site_converge as _sc

        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            marker = os.path.join(self.state, _sc.TZ_REZONE_PENDING_FILE)
            os.makedirs(marker)
            with open(os.path.join(marker, "stray.txt"), "w") as fh:
                fh.write("stray\n")
            with (
                _mock.patch.object(
                    _sc.os, "replace", side_effect=OSError("simulated replace failure")
                ),
                self.assertRaises(RuntimeError) as ctx,
            ):
                _sc._tz_rezone_pending_write("Asia/Tokyo")
            self.assertIn("pending record unwritable", str(ctx.exception))
            self.assertTrue(os.path.isdir(marker), "evacuated dir is restored")
            self.assertTrue(
                os.path.isfile(os.path.join(marker, "stray.txt")),
                "restored dir keeps its content",
            )
            self.assertTrue(
                _sc._tz_rezone_pending(),
                "restored dir marker still forces a retry (nothing lost)",
            )
            leftovers = [
                n
                for n in os.listdir(self.state)
                if n.startswith(_sc.TZ_REZONE_PENDING_FILE + ".evac.")
            ]
            self.assertEqual(leftovers, [], "failed write leaves no evac litter")
            _sc._tz_rezone_pending_write("Asia/Tokyo")
            self.assertTrue(os.path.isfile(marker), "later write still heals")
        finally:
            _sc.STATE_DIR = old_state

    def test_umount_tree_empty_table_is_unverifiable(self):
        # Review 11, item-4: the gone-proof ("mp not listed") needs a
        # readable table WITH entries — an empty table proves nothing,
        # so a failed umount over it is unverifiable loud, never gone.
        import site_converge as _sc

        stubbin = os.path.join(self.tmp, "emptyumountstub")
        os.makedirs(stubbin, exist_ok=True)
        with open(os.path.join(stubbin, "umount"), "w") as fh:
            fh.write("#!/usr/bin/env bash\nexit 1\n")
        os.chmod(os.path.join(stubbin, "umount"), 0o755)
        mp = os.path.join(self.tmp, "tzswap-empty")
        os.makedirs(mp, exist_ok=True)
        mounts = os.path.join(self.tmp, "empty-mounts")
        with open(mounts, "w") as fh:
            fh.write("")
        old_path = os.environ.get("PATH")
        try:
            os.environ["PATH"] = stubbin + os.pathsep + (old_path or "")
            ok, detail = _sc._tz_umount_tree(mp, mounts_path=mounts)
        finally:
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
        self.assertFalse(ok, "empty table must not read as gone")
        self.assertIn("unverifiable", detail)
        self.assertIn("empty", detail)

    def test_umount_tree_garbage_without_root_is_unverifiable(self):
        # Review 12, item-5: a table with entries but no / root entry
        # (garbage single line, truncated read) proves nothing — "mp
        # not listed" over it is unverifiable loud, never gone.
        import site_converge as _sc

        stubbin = os.path.join(self.tmp, "garbageumountstub")
        os.makedirs(stubbin, exist_ok=True)
        with open(os.path.join(stubbin, "umount"), "w") as fh:
            fh.write("#!/usr/bin/env bash\nexit 1\n")
        os.chmod(os.path.join(stubbin, "umount"), 0o755)
        mp = os.path.join(self.tmp, "tzswap-garbage")
        os.makedirs(mp, exist_ok=True)
        mounts = os.path.join(self.tmp, "garbage-mounts")
        with open(mounts, "w") as fh:
            fh.write("garbage line without a root entry here\n")
        old_path = os.environ.get("PATH")
        try:
            os.environ["PATH"] = stubbin + os.pathsep + (old_path or "")
            ok, detail = _sc._tz_umount_tree(mp, mounts_path=mounts)
        finally:
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
        self.assertFalse(ok, "garbage table without / must not read as gone")
        self.assertIn("unverifiable", detail)
        self.assertIn("no / entry", detail)

    def test_dir_marker_self_heals_real_run(self):
        # Review 11, item-3: a directory planted at the pending marker
        # path (hand mkdir, stray) must self-heal on the next nudge
        # and converge to success with the marker gone — never a
        # permanent EISDIR failure.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        self.assertEqual(self.run_converge(config, env=env_nh).returncode, 0)
        marker = os.path.join(self.state, "tz-rezone-pending.json")
        if os.path.lexists(marker):
            os.remove(marker)
        os.makedirs(marker)
        with open(os.path.join(marker, "stray.txt"), "w") as fh:
            fh.write("stray\n")
        with open(self.calls, "w"):
            pass
        proc = self.run_converge(config, env=env_nh)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("pending record unwritable", proc.stdout + proc.stderr)
        self.assertFalse(
            os.path.lexists(marker), "dir marker heals and clears on success"
        )
        with open(self.calls) as fh:
            calls = fh.read()
        self.assertIn("restart", calls, "the healed nudge still re-arms timers")

    def test_pending_forces_nudge_quiet_real_run(self):
        # Review 9, item-5: a planted pending marker forces the nudge
        # on a link-ok quiet run (real converge): static wall-clock
        # timers are re-armed too (no tempmon — monotonic), the marker
        # clears on success.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        self.assertEqual(self.run_converge(config, env=env_nh).returncode, 0)
        import json as _json

        with open(os.path.join(self.state, "tz-rezone-pending.json"), "w") as fh:
            _json.dump({"want_tz": zone}, fh)
        with open(self.calls, "w"):
            pass
        proc = self.run_converge(config, env=env_nh)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        with open(self.calls) as fh:
            calls = fh.read()
        self.assertIn(
            "restart monthly-report.timer", calls, "static timers are re-zoned"
        )
        self.assertIn(
            "restart zfs-snapshot-hourly.timer", calls, "snapshot timers re-armed"
        )
        self.assertNotIn(
            "restart dxp4800-tempmon.timer",
            calls,
            "monotonic tempmon needs no re-zone",
        )
        import glob as _glob

        receipts = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-nochange.json"))
        )
        self.assertTrue(receipts)
        with open(receipts[-1], encoding="utf-8") as fh:
            import json as _json2

            notes = _json2.load(fh).get("notes", [])
        self.assertTrue(
            any("pending timer re-zone completed on quiet path" in n for n in notes),
            notes,
        )
        self.assertFalse(
            os.path.exists(os.path.join(self.state, "tz-rezone-pending.json")),
            "marker clears on full success",
        )

    def test_wants_discovery_merges_into_nudge_real_run(self):
        # Review 10, item-1: a timer enabled through a wants entity
        # but named in no hardcoded list is still re-armed (runtime
        # discovery merge), while a monotonic exclusion in the same
        # wants dir stays skipped. Real converge, quiet path.
        import json as _json

        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        self.assertEqual(self.run_converge(config, env=env_nh).returncode, 0)
        wants = os.path.join(self.tmp, "merge-wants")
        os.makedirs(wants)
        with open(os.path.join(wants, "custom-wall.timer"), "w") as fh:
            fh.write("[Timer]\nOnCalendar=daily\n")
        with open(os.path.join(wants, "dxp4800-tempmon.timer"), "w") as fh:
            fh.write("[Timer]\n")
        with open(os.path.join(self.state, "tz-rezone-pending.json"), "w") as fh:
            _json.dump({"want_tz": zone}, fh)
        with open(self.calls, "w"):
            pass
        env_merge = dict(env_nh)
        env_merge["DXP4800_WANTS_DIRS"] = wants
        proc = self.run_converge(config, env=env_merge)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        with open(self.calls) as fh:
            calls = fh.read()
        self.assertIn(
            "restart custom-wall.timer",
            calls,
            "a wants-enabled timer rides the nudge with no hardcoded entry",
        )
        self.assertNotIn(
            "restart dxp4800-tempmon.timer",
            calls,
            "monotonic exclusions survive the wants merge",
        )

    def test_pending_failure_retained_and_retried_real_run(self):
        # Review 9, item-5: a nudge that dies on the timers fails loud
        # with the marker retained; fixing the timer and re-running
        # retries to success and clears the marker.
        import json as _json

        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        flaky = os.path.join(self.bin, "systemctl-flaky")
        with open(flaky, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(
                'if [[ "$1 $2" == "restart dxp4800-site-fetch.timer" ]]; then exit 2; fi\n'
            )
            fh.write("exit 0\n")
        os.chmod(flaky, 0o755)
        env_flaky = dict(env_nh)
        env_flaky["DXP4800_SYSTEMCTL_BIN"] = flaky
        with open(os.path.join(self.state, "tz-rezone-pending.json"), "w") as fh:
            _json.dump({"want_tz": zone}, fh)
        doc = self._tz_doc(zone)
        doc["system"]["hostname"] = "nas104"
        config = self.write_config(doc)
        proc = self.run_converge(config, env=env_flaky)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("pending timer re-zone on normal path" in r for r in rec["refused"]),
            rec["refused"],
        )
        self.assertTrue(
            any("re-zone dxp4800-site-fetch.timer failed" in r for r in rec["refused"]),
            rec["refused"],
        )
        self.assertTrue(
            os.path.isfile(os.path.join(self.state, "tz-rezone-pending.json")),
            "failed nudge retains the marker",
        )
        with open(flaky, "w") as fh:
            fh.write("#!/usr/bin/env bash\nexit 0\n")
        os.chmod(flaky, 0o755)
        proc = self.run_converge(config, env=env_flaky)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(
            os.path.exists(os.path.join(self.state, "tz-rezone-pending.json")),
            "retry clears the marker",
        )

    def test_slot_flag_true_but_root_rw_fails_loud_real_run(self):
        # Review 9, item-4 (EBUSY cell): a ro=true flag over a
        # writable / mount is loud — the flag alone never verifies.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        env, _flag = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_nh = dict(env)
        env_nh.pop("DXP4800_ETC_LOCALTIME", None)
        self.assertEqual(self.run_converge(config, env=env_nh).returncode, 0)
        env_rw, _flag2 = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
            root_opts="rw,relatime",
        )
        env_rw.pop("DXP4800_ETC_LOCALTIME", None)
        doc = self._tz_doc(zone)
        doc["system"]["hostname"] = "nas105"
        config = self.write_config(doc)
        with open("/etc/localtime", "rb") as fh:
            host_before = fh.read()
        proc = self.run_converge(config, env=env_rw)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("root mount / is rw" in r for r in rec["refused"]),
            rec["refused"],
        )
        with open("/etc/localtime", "rb") as fh:
            self.assertEqual(fh.read(), host_before, "host clock untouched")

    def test_residual_topmount_blocks_success(self):
        # Review 9, item-3: a still-mounted private topmount (ours or
        # early-config's) fails the success receipt loud on both the
        # quiet and the normal path — never overwritten by success.
        import site_converge as _sc

        mounts = os.path.join(self.tmp, "residual-mounts")
        with open(mounts, "w") as fh:
            fh.write("/dev/vda2 / overlay rw,relatime 0 0\n")
            fh.write(f"tmpfs {self.run}/tzswap-fake btrfs rw,relatime 0 0\n")
            fh.write(f"tmpfs {self.run}/tzflag-fake btrfs rw,relatime 0 0\n")
            fh.write("tmpfs /run/docker overlay rw,relatime 0 0\n")
        found = _sc._tz_residual_topmounts(run_dir=self.run, mounts_path=mounts)
        self.assertEqual(found, [f"{self.run}/tzflag-fake", f"{self.run}/tzswap-fake"])
        # An unreadable table is itself a hit (unverifiable residue).
        found = _sc._tz_residual_topmounts(
            run_dir=self.run,
            mounts_path=os.path.join(self.tmp, "no-such-mounts"),
        )
        self.assertEqual(len(found), 1)
        # Real run: quiet path first, then normal path.
        zone = self._host_zone()
        self._stub_timedatectl(zone)
        config = self.write_config(self._tz_doc(zone))
        self.assertEqual(self.run_converge(config).returncode, 0)
        env_r = dict(self.env)
        env_r["DXP4800_RUN_DIR"] = self.run
        env_r["DXP4800_PROC_MOUNTS"] = mounts
        os.makedirs(os.path.join(self.run, "tzswap-fake"), exist_ok=True)
        proc = self.run_converge(config, env=env_r)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("residual private topmount" in r for r in rec["refused"]),
            rec["refused"],
        )
        doc = self._tz_doc(zone)
        doc["system"]["hostname"] = "nas106"
        config = self.write_config(doc)
        proc = self.run_converge(config, env=env_r)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rec = self._failed_receipt()
        self.assertTrue(
            any("residual private topmount" in r for r in rec["refused"]),
            rec["refused"],
        )

    def test_root_mount_ro_reads_dual_detectors(self):
        # Review 9, item-4 helper: findmnt first, /proc/mounts as the
        # independent fallback; disagreement or double-blind is
        # unknown (fail-closed at the call site).
        import site_converge as _sc

        orig_findmnt = _sc._tz_findmnt_field
        orig_mounts = _sc._tz_proc_mounts_field
        try:
            _sc._tz_findmnt_field = lambda _f: "ro,relatime"
            _sc._tz_proc_mounts_field = lambda _i: "ro,relatime"
            self.assertEqual(_sc._tz_root_mount_ro(), "ro")
            _sc._tz_findmnt_field = lambda _f: "rw,relatime"
            _sc._tz_proc_mounts_field = lambda _i: "rw,relatime"
            self.assertEqual(_sc._tz_root_mount_ro(), "rw")
            _sc._tz_findmnt_field = lambda _f: "ro,relatime"
            _sc._tz_proc_mounts_field = lambda _i: "rw,relatime"
            self.assertEqual(_sc._tz_root_mount_ro(), "unknown")
            _sc._tz_findmnt_field = lambda _f: ""
            _sc._tz_proc_mounts_field = lambda _i: ""
            self.assertEqual(_sc._tz_root_mount_ro(), "unknown")
            _sc._tz_findmnt_field = lambda _f: ""
            _sc._tz_proc_mounts_field = lambda _i: "ro,relatime"
            self.assertEqual(_sc._tz_root_mount_ro(), "ro")
        finally:
            _sc._tz_findmnt_field = orig_findmnt
            _sc._tz_proc_mounts_field = orig_mounts

    def test_ensure_ro_spawn_failure_keeps_umount_verdict(self):
        # Review 9, item-3: in ensure-ro, a spawn failure AFTER the
        # mount succeeded already ran the umount in the finally — the
        # umount verdict must ride along in the refused note, never be
        # erased by the exception. Hermetic PATH (stubbin only, no host
        # fallback): mount ok, bad-interpreter btrfs (OSError on exec),
        # umount stub ok.
        import site_converge as _sc

        stubbin = os.path.join(self.tmp, "ensurestub")
        os.makedirs(stubbin, exist_ok=True)
        for name, body in (
            ("mount", "#!/usr/bin/env bash\nexit 0\n"),
            ("umount", "#!/usr/bin/env bash\nexit 0\n"),
            ("btrfs", "#!/nonexistent-interp-xyz\n"),
        ):
            with open(os.path.join(stubbin, name), "w") as fh:
                fh.write(body)
            os.chmod(os.path.join(stubbin, name), 0o755)
        os.symlink("/bin/bash", os.path.join(stubbin, "bash"))
        old_path = os.environ.get("PATH")
        old_run = _sc.RUN_DIR
        _sc.RUN_DIR = self.run
        try:
            os.environ["PATH"] = stubbin
            ok, note = _sc._tz_ensure_slot_ro("/dev/vda2", "@slot-a")
        finally:
            _sc.RUN_DIR = old_run
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
        self.assertFalse(ok)
        self.assertIn("spawn failed", note)
        self.assertIn(
            "unmounted after spawn failure",
            note,
            "post-mount spawn failure must still own the unmount note",
        )
        # And when the umount itself reports a residual, the residue
        # is named instead of being erased by the exception.
        old_umount = _sc._tz_umount_tree
        old_path2 = os.environ.get("PATH")
        _sc.RUN_DIR = self.run
        _sc._tz_umount_tree = lambda mp, mounts_path="/proc/mounts": (
            False,
            f"umount FAILED (residual rw topmount at {mp} — slot writable)",
        )
        try:
            os.environ["PATH"] = stubbin
            ok, note = _sc._tz_ensure_slot_ro("/dev/vda2", "@slot-a")
        finally:
            _sc._tz_umount_tree = old_umount
            _sc.RUN_DIR = old_run
            if old_path2 is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path2
        self.assertFalse(ok)
        self.assertIn("spawn failed", note)
        self.assertIn("residual rw topmount", note)

    def test_live_link_ok_helper(self):
        # Review 9, minor-6: the live read-back is a behaviorally
        # pinned helper — declared chain with matching bytes passes,
        # wrong target / regular file / directory / missing all fail.
        import site_converge as _sc

        tokyo = "/usr/share/zoneinfo/Asia/Tokyo"
        utc = "/usr/share/zoneinfo/Etc/UTC"
        good = os.path.join(self.tmp, "live-good")
        os.symlink(tokyo, good)
        self.assertTrue(_sc._tz_live_link_ok(good, tokyo, tokyo))
        wrong = os.path.join(self.tmp, "live-wrong")
        os.symlink(utc, wrong)
        self.assertFalse(_sc._tz_live_link_ok(wrong, tokyo, tokyo))
        regular = os.path.join(self.tmp, "live-regular")
        with open(tokyo, "rb") as fh:
            blob = fh.read()
        with open(regular, "wb") as fh:
            fh.write(blob)
        self.assertFalse(_sc._tz_live_link_ok(regular, tokyo, tokyo))
        dank = os.path.join(self.tmp, "live-dir")
        os.makedirs(dank)
        self.assertFalse(_sc._tz_live_link_ok(dank, tokyo, tokyo))
        self.assertFalse(
            _sc._tz_live_link_ok(os.path.join(self.tmp, "live-missing"), tokyo, tokyo)
        )

    def test_topmount_spawn_failure_still_unmounts(self):
        # Review 8, item-2: a spawn failure AFTER the mount succeeded
        # still owns an unmount. The btrfs stub uses a bad interpreter
        # with a hermetic PATH (stubbin + fixture bin only, no host
        # /usr/bin fallback): shutil.which finds it (slot detection
        # passes) but exec raises OSError (post-mount spawn failure,
        # execvp has nowhere to fall through to). The run must fail
        # loud with an unmounted note and the umount stub must have
        # run. The hermetic PATH carries the few host tools the stubs
        # and the converge child need (bash/cat/ip).
        import glob as _glob
        import json as _json

        env, _ = self._stub_slot_detection(
            "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n"
        )
        stubbin = os.path.join(self.tmp, "slotstub")
        # Bad-interpreter btrfs: found by which, OSError on exec.
        with open(os.path.join(stubbin, "btrfs"), "w") as fh:
            fh.write("#!/nonexistent-interp-xyz\n")
        os.chmod(os.path.join(stubbin, "btrfs"), 0o755)
        # Hermetic host tools for the stubs/child (no host fallback).
        if not os.path.exists(os.path.join(stubbin, "bash")):
            os.symlink("/bin/bash", os.path.join(stubbin, "bash"))
        for _tool in ("cat", "ls", "rm", "mkdir"):
            _dest = os.path.join(stubbin, _tool)
            if not os.path.exists(_dest):
                try:
                    os.symlink(f"/bin/{_tool}", _dest)
                except OSError:
                    pass
        _ip = os.path.join(stubbin, "ip")
        if not os.path.exists(_ip):
            with open(_ip, "w") as fh:
                fh.write(
                    "#!/usr/bin/env bash\necho '2: eth0 inet 203.0.113.7/24 scope global'\n"
                )
            os.chmod(_ip, 0o755)
        # Hermetic PATH: stubbin + fixture bin only (no host dirs, so
        # the bad interpreter cannot fall through to /usr/bin/btrfs).
        env["PATH"] = stubbin + os.pathsep + self.bin
        env.pop("DXP4800_ETC_LOCALTIME", None)
        config = self.write_config(base_doc())
        proc = self.run_converge(config, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        failed = sorted(
            _glob.glob(os.path.join(self.state, "receipts", "converge-*-failed.json"))
        )
        self.assertTrue(failed, "spawn failure must fail loud")
        with open(failed[-1], encoding="utf-8") as fh:
            rec = _json.load(fh)
        self.assertTrue(
            any("spawn failed" in r for r in rec.get("refused", [])),
            rec.get("refused"),
        )
        with open(os.path.join(self.tmp, "stub-calls")) as fh:
            calls = fh.read()
        self.assertIn("mount ", calls, "mount must have run")
        self.assertIn("umount", calls, "spawn failure must still unmount")

    def test_live_symlink_mismatch_is_loud_direct(self):
        # Review 9, minor-6: the live /etc/localtime read-back is a
        # behaviorally pinned helper (a scratch top view that
        # verifies while the live chain points at the wrong zone is
        # loud). The same bar the topmount live branch enforces.
        import site_converge as _sc

        tokyo = "/usr/share/zoneinfo/Asia/Tokyo"
        utc = "/usr/share/zoneinfo/Etc/UTC"
        live = os.path.join(self.tmp, "live-direct")
        with open(utc, "rb") as fh:
            utc_bytes = fh.read()
        with open(live, "wb") as fh:
            fh.write(utc_bytes)
        os.remove(live)
        os.symlink(utc, live)
        # The live chain points at the wrong zone: not ok even
        # though a top view could still verify.
        self.assertFalse(_sc._tz_live_link_ok(live, tokyo, tokyo))
        # The declared chain verifies.
        os.remove(live)
        os.symlink(tokyo, live)
        self.assertTrue(_sc._tz_live_link_ok(live, tokyo, tokyo))

    def test_timer_probe_rc4_skips(self):
        # Review 8, minor: rc 4 (no such unit) skips like rc 3 — only
        # rc 0 re-zones, 3/4 skip, anything else is loud. The existing
        # rc-3 test proves 3; this pins 4 directly. Review 15, item-3:
        # the skip holds for non-static timers only — static timers
        # fail loud on rc 4 (pinned here too).
        import site_converge as _sc

        old_path = os.environ.get("PATH")
        old_state = _sc.STATE_DIR
        _sc.STATE_DIR = self.state
        try:
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            shaky = os.path.join(self.bin, "systemctl-rc4")
            with open(shaky, "w") as fh:
                fh.write("#!/usr/bin/env bash\n")
                fh.write('if [[ "$1" == "is-active" ]]; then\n')
                fh.write('  case "$3" in\n')
                fh.write(
                    "    dxp4800-led.timer|monthly-report.timer|zfs-snapshot-*.timer) exit 0;;\n"
                )
                fh.write("    *) exit 4;;\n")
                fh.write("  esac\n")
                fh.write("fi\n")
                fh.write("exit 0\n")
            os.chmod(shaky, 0o755)
            real_systemctl = _sc.SYSTEMCTL
            try:
                _sc.SYSTEMCTL = shaky
                _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                with open(shaky, "w") as fh:
                    fh.write("#!/usr/bin/env bash\n")
                    fh.write(
                        'if [[ "$1" == "is-active" && "$3" == "monthly-report.timer" ]]; then exit 4; fi\n'
                    )
                    fh.write("exit 0\n")
                os.chmod(shaky, 0o755)
                with self.assertRaises(RuntimeError) as _ctx:
                    _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
                self.assertIn("monthly-report.timer", str(_ctx.exception))
            finally:
                _sc.SYSTEMCTL = real_systemctl
        finally:
            _sc.STATE_DIR = old_state
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path

    def test_pending_rezone_forces_nudge_on_link_ok(self):
        # Review 8, item-3: a pending timer re-zone marker forces the
        # nudge on a link-ok run and clears on success. Hermetic:
        # patch STATE_DIR at the module into the fixture state dir so
        # the in-process nudge reads/writes the fixture marker (the
        # runner's /persist is never touched).
        import site_converge as _sc

        old_state = _sc.STATE_DIR
        old_systemctl = _sc.SYSTEMCTL
        old_path = os.environ.get("PATH")
        try:
            _sc.STATE_DIR = self.state
            _sc.SYSTEMCTL = os.path.join(self.bin, "systemctl")
            os.environ["PATH"] = self.bin + os.pathsep + (old_path or "")
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)
            _sc.write_state(_sc.TZ_REZONE_PENDING_FILE, {"want_tz": "Asia/Tokyo"})
            self.assertIsNotNone(_sc.read_state(_sc.TZ_REZONE_PENDING_FILE))
            _sc._tz_nudge_consumers({"notes": []}, "Asia/Tokyo", False)
        finally:
            _sc.STATE_DIR = old_state
            _sc.SYSTEMCTL = old_systemctl
            if old_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = old_path
            with open(os.path.join(self.bin, "timedatectl"), "w") as fh:
                fh.write("#!/usr/bin/env bash\necho 'Asia/Tokyo'\n")
            os.chmod(os.path.join(self.bin, "timedatectl"), 0o755)
        # Read back with the fixture state dir patched in again.
        try:
            _sc.STATE_DIR = self.state
            self.assertIsNone(_sc.read_state(_sc.TZ_REZONE_PENDING_FILE))
        finally:
            _sc.STATE_DIR = old_state

    def test_single_detector_lie_is_unknown(self):
        # Review 8, item-5: findmnt says non-btrfs while /proc/mounts
        # is unreadable — an unreadable table proves nothing, so the
        # answer is unknown (loud), never a confident "other".
        import site_converge as _sc

        orig_findmnt = _sc._tz_findmnt_field
        orig_mounts = _sc._tz_proc_mounts_field
        try:
            _sc._tz_findmnt_field = lambda _f: "ext4"
            _sc._tz_proc_mounts_field = lambda _i: ""
            self.assertEqual(_sc._tz_root_fs(), "unknown")
            self.assertIsNone(_sc._tz_slot_topmount())
        finally:
            _sc._tz_findmnt_field = orig_findmnt
            _sc._tz_proc_mounts_field = orig_mounts

    def test_phase_zero_order_network_before_base_and_pull(self):
        # M-1 recovery order: generation swap + early-config replay +
        # networkd restart run BEFORE the base fetch, the base deploy, and
        # the app pull. A recovery host with no generation has no declared
        # network yet — fetching first would fail before the swap that
        # provides it. Assert the call order hermetically (the live half
        # is scenario 8). The fetch position is recorded by the
        # DXP4800_FETCH_LOG hook: asserting only the deploy position
        # would let a fetch-moved-before-phase-0 regression through.
        import hashlib as _hashlib
        import tarfile as _tarfile

        stub = os.path.join(self.bin, "early-config")
        with open(stub, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "early-config replay $@" >> "{self.calls}"\n')
            fh.write("exit 0\n")
        os.chmod(stub, 0o755)
        env = dict(self.env)
        env["DXP4800_EARLY_CONFIG_BIN"] = stub
        env["DXP4800_FETCH_LOG"] = self.calls
        # First converge to establish baseline state.
        config = self.write_config(base_doc())
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        open(self.calls, "w").close()
        # Second run: network change (forces phase-0 restart) + new base
        # (forces fetch/deploy) + new app digest (forces pull).
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        release_dir = os.path.join(self.tmp, "rel", "v0.1.0-alpha.99")
        os.makedirs(release_dir, exist_ok=True)
        tarball = os.path.join(release_dir, "dxp4800-host_0.1.0-alpha.99.tar.gz")
        with _tarfile.open(tarball, "w:gz"):
            pass
        with open(tarball, "rb") as fh:
            hexsum = _hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(release_dir, "SHA256SUMS"), "w") as fh:
            fh.write(f"{hexsum}  dxp4800-host_0.1.0-alpha.99.tar.gz\n")
        env["DXP4800_RELEASE_BASE_URL"] = "file://" + os.path.join(self.tmp, "rel")
        doc = base_doc()
        doc["base_image"]["release"] = "v0.1.0-alpha.99"
        doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = "203.0.113.99/24"
        doc["apps"][0]["image"] = f"ghcr.io/chalharu/dxp4800-smart@sha256:{'e' * 64}"
        config2 = self.write_config(doc)
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config2],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        # All four phases must have run.
        self.assertIn("early-config replay", calls)
        self.assertIn("restart systemd-networkd.service", calls)
        self.assertIn("fetch v0.1.0-alpha.99", calls)
        self.assertIn("update-slot --slot auto --image", calls)
        self.assertIn("podman pull", calls)
        # Order: replay + networkd restart BEFORE base fetch, base
        # deploy, and the app pull. A pull-before-network order would
        # fail on a recovery host with no declared network yet — and a
        # fetch-before-network order would fail the same way, so the
        # fetch position is asserted too (deploy-only coverage would
        # miss a fetch moved above phase 0).
        replay_pos = calls.index("early-config replay")
        net_pos = calls.index("restart systemd-networkd.service")
        fetch_pos = calls.index("fetch v0.1.0-alpha.99")
        slot_pos = calls.index("update-slot --slot auto --image")
        pull_pos = calls.index("podman pull")
        self.assertLess(replay_pos, net_pos, "replay must precede networkd restart")
        self.assertLess(net_pos, fetch_pos, "networkd restart must precede base fetch")
        self.assertLess(fetch_pos, slot_pos, "base fetch must precede slot deploy")
        self.assertLess(net_pos, slot_pos, "networkd restart must precede base deploy")
        self.assertLess(net_pos, pull_pos, "networkd restart must precede app pull")

    def test_base_deploy_passes_declared_env_to_updater(self):
        # Addendum16, item-6 + minor (converge→update.sh env proof):
        # the base deploy passes the declared timezone, mountpoints
        # and hostname to update.sh via the environment EXPLICITLY —
        # never inherited. A hostile ambient HOSTNAME must not leak
        # through (update.sh ignores ambient HOSTNAME; the declaration
        # is the only source).
        import hashlib as _hashlib
        import tarfile as _tarfile

        env = dict(self.env)
        config = self.write_config(base_doc())
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        open(self.calls, "w").close()
        with open(os.path.join(self.bin, "update-slot"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "update-slot $@" >> "{self.calls}"\n')
            fh.write(
                'echo "DEPLOY_ENV TIMEZONE=${TIMEZONE-unset} '
                "MOUNTPOINT_DIRS=${MOUNTPOINT_DIRS-unset} "
                f'HOSTNAME=${{HOSTNAME-unset}}" >> "{self.calls}"\n'
            )
            fh.write("exit 0\n")
        os.chmod(os.path.join(self.bin, "update-slot"), 0o755)
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        release_dir = os.path.join(self.tmp, "rel", "v0.1.0-alpha.99")
        os.makedirs(release_dir, exist_ok=True)
        tarball = os.path.join(release_dir, "dxp4800-host_0.1.0-alpha.99.tar.gz")
        with _tarfile.open(tarball, "w:gz"):
            pass
        with open(tarball, "rb") as fh:
            hexsum = _hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(release_dir, "SHA256SUMS"), "w") as fh:
            fh.write(f"{hexsum}  dxp4800-host_0.1.0-alpha.99.tar.gz\n")
        env["DXP4800_RELEASE_BASE_URL"] = "file://" + os.path.join(self.tmp, "rel")
        env["HOSTNAME"] = "attacker000"
        doc = base_doc()
        doc["base_image"]["release"] = "v0.1.0-alpha.99"
        config2 = self.write_config(doc)
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config2],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("update-slot --slot auto --image", calls)
        self.assertIn(
            "DEPLOY_ENV TIMEZONE=Asia/Tokyo MOUNTPOINT_DIRS=/mnt/tank HOSTNAME=nas102",
            calls,
            "deploy env must carry the declaration (never the ambient HOSTNAME)",
        )
        self.assertNotIn("attacker000", calls)

    def test_boot_completeness_replay(self):
        # Alpha.14 §1: a converge that swaps the generation replays
        # early-config into /run (userdb/keys/hostname/...), so a healed
        # boot is reachable without a reboot. The replay target is a test
        # hook (production path fixed); a stub records the invocation.
        stub = os.path.join(self.bin, "early-config")
        with open(stub, "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "early-config replay $@" >> "{self.calls}"\n')
            fh.write("exit 0\n")
        os.chmod(stub, 0o755)
        env = dict(self.env)
        env["DXP4800_EARLY_CONFIG_BIN"] = stub
        config = self.write_config(base_doc())
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("early-config replay", calls)
        replays_before = calls.count("early-config replay")
        # A no-change rerun replays nothing (fast path stays quiet).
        proc = subprocess.run(
            [sys.executable, CONVERGE, "--config", config],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertEqual(fh.read().count("early-config replay"), replays_before)

    def test_declaration_rollback_returns_current(self):
        # Rolling the declaration back to an older revision must move
        # `current` back to that generation. The old directory already
        # exists (same fingerprint): the links must still be re-pointed,
        # never left on the newer generation.
        doc_a = base_doc()
        config = self.write_config(doc_a)
        self.assertEqual(self.run_converge(config).returncode, 0)
        gen_a = os.readlink(os.path.join(self.system, "current"))
        doc_b = base_doc()
        doc_b["system"]["hostname"] = "nas103"
        self.write_config(doc_b)
        self.assertEqual(self.run_converge(config).returncode, 0)
        gen_b = os.readlink(os.path.join(self.system, "current"))
        self.assertNotEqual(gen_a, gen_b)
        self.write_config(doc_a)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(os.readlink(os.path.join(self.system, "current")), gen_a)
        with open(os.path.join(self.system, gen_a, "hostname")) as fh:
            self.assertEqual(fh.read(), "nas102\n")

    def test_generation_failure_keeps_old(self):
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        before = os.readlink(os.path.join(self.system, "current"))
        os.remove(os.path.join(self.bin, "sops"))
        del self.env["SOPS_BIN"]
        self.env["PATH"] = self.bin  # no sops anywhere on PATH
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
        self.assertEqual(os.readlink(os.path.join(self.system, "current")), before)

    def test_missing_key_file_fails_loud(self):
        os.remove(os.path.join(self.user, "admin.pub"))
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 1)

    def test_pending_same_boot_is_waiting_not_rejected(self):
        # PB-3: staging then converging again WITHOUT a reboot must not mark
        # the pending base rejected. Same boot_id == "not rebooted yet".
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            this_boot = fh.read().strip()
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.13",
                    "declaration_sha": "x" * 64,
                    "boot_id": this_boot,
                },
                fh,
            )
        doc = base_doc()
        self.env["DXP4800_RELEASE_BASE_URL"] = "file:///nonexistent"
        proc = self.run_converge(self.write_config(doc))
        # The waiting note is recorded and the pending entry is kept; the
        # run then proceeds to deploy the wanted base and fails the fetch
        # against the nonexistent seed URL (rc 1) — the assertions below
        # cover the PB-3 property (pending kept, nothing rejected).
        self.assertIn("awaiting reboot", proc.stdout + proc.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.state, "pending-base.json")))
        self.assertFalse(os.path.isfile(os.path.join(self.state, "rejected-base.json")))

    def test_pending_other_boot_is_rejected(self):
        # Same situation one boot later (different boot_id, old release still
        # running) == the gate rolled back: recorded as rejected.
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.13",
                    "declaration_sha": "x" * 64,
                    "boot_id": "00000000-0000-0000-0000-000000000000",
                },
                fh,
            )
        doc = base_doc()
        self.env["DXP4800_RELEASE_BASE_URL"] = "file:///nonexistent"
        self.run_converge(self.write_config(doc))
        # Pending is gone, the gate fallback is recorded; the run then tries
        # the (unrejected-sha) deploy and fails the fetch against the
        # nonexistent seed URL — the PB-3 assertions are the state files.
        self.assertFalse(os.path.isfile(os.path.join(self.state, "pending-base.json")))
        with open(
            os.path.join(self.state, "rejected-base.json"), encoding="utf-8"
        ) as fh:
            rejected = json.load(fh)
        self.assertEqual(rejected["release"], "v0.1.0-alpha.13")

    def test_pending_superseded_when_declaration_walks_away(self):
        # Operator reverted the declaration before rebooting: the pending
        # entry is moot and must be dropped, not carried forever.
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.13"
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            this_boot = fh.read().strip()
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.99",
                    "declaration_sha": "x" * 64,
                    "boot_id": this_boot,
                },
                fh,
            )
        doc = base_doc()  # wants v0.1.0-alpha.13 == running
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertFalse(os.path.isfile(os.path.join(self.state, "pending-base.json")))
        self.assertIn("superseded", proc.stdout)

    def test_lock_timeout_is_loud_not_fake_success(self):
        # A second trigger that cannot get the lock must fail LOUD (rc 1),
        # never report success (rc 0) without converging.
        import fcntl

        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, "converge.lock"), "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            self.env["DXP4800_LOCK_WAIT"] = "2"
            proc = self.run_converge(self.write_config(base_doc()))
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("timed out", proc.stderr + proc.stdout)

    def test_rejected_base_not_retried(self):
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        config = self.write_config(base_doc())
        with open(config, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(self.state, "rejected-base.json"), "w") as fh:
            json.dump({"release": "v0.1.0-alpha.13", "declaration_sha": sha}, fh)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertNotIn("update-slot", fh.read())

    def test_pending_base_fallback_recorded(self):
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump({"release": "v0.1.0-alpha.12", "declaration_sha": "x" * 64}, fh)
        doc = base_doc()
        doc["base_image"]["release"] = "v0.1.0-alpha.12"
        self.env["DXP4800_RELEASE_BASE_URL"] = "file:///nonexistent"
        proc = self.run_converge(self.write_config(doc))
        # pending v0.1.0-alpha.12 vs running v0.1.0-alpha.12 -> cleared, then
        # base action none (running == want). Must not be stuck rejected.
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.isfile(os.path.join(self.state, "pending-base.json")))

    def test_base_deploy_reboot_pending(self):
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        release_dir = os.path.join(self.tmp, "rel", "v0.1.0-alpha.13")
        os.makedirs(release_dir)
        tarball = os.path.join(release_dir, "dxp4800-host_0.1.0-alpha.13.tar.gz")
        import tarfile

        with tarfile.open(tarball, "w:gz"):
            pass
        with open(tarball, "rb") as fh:
            hexsum = hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(release_dir, "SHA256SUMS"), "w") as fh:
            fh.write(f"{hexsum}  dxp4800-host_0.1.0-alpha.13.tar.gz\n")
        self.env["DXP4800_RELEASE_BASE_URL"] = "file://" + os.path.join(self.tmp, "rel")
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertIn("update-slot --slot auto --image", fh.read())
        with open(
            os.path.join(self.state, "pending-base.json"),
            encoding="utf-8",
        ) as fh:
            pending = json.load(fh)
        self.assertEqual(pending["release"], "v0.1.0-alpha.13")

    def test_write_back_base_pin_surgery(self):
        # Alpha.15 item-7: the pin write-back is comment-preserving line
        # surgery (never a YAML round-trip); equal pin is an idempotent
        # no-op; differing pin or moved release fails loud.
        import site_converge

        cfg = os.path.join(self.tmp, "pin.yaml")
        with open(cfg, "w") as fh:
            fh.write(
                "# operator comment stays\n"
                "schema_version: 1\n"
                "base_image:\n"
                "  release: v0.1.0-alpha.13\n"
                "# trailing comment stays\n"
                "pause: false\n"
            )
        note = site_converge.write_back_base_pin(cfg, "v0.1.0-alpha.13", "c" * 64)
        self.assertIn("pinned", note)
        with open(cfg, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("# operator comment stays", text)
        self.assertIn("# trailing comment stays", text)
        self.assertIn("  sha256: " + "c" * 64, text)
        self.assertIsNone(
            site_converge.write_back_base_pin(cfg, "v0.1.0-alpha.13", "c" * 64)
        )
        with self.assertRaises(RuntimeError):
            site_converge.write_back_base_pin(cfg, "v0.1.0-alpha.13", "d" * 64)
        with self.assertRaises(RuntimeError):
            site_converge.write_back_base_pin(cfg, "v0.1.0-alpha.14", "c" * 64)

    def test_base_pin_written_back_on_deploy(self):
        # Alpha.15 item-7: a verified fetch with no declared pin writes
        # the pin back into site.yaml (comments preserved); the receipt
        # says so and the run still converges (reboot pending).
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        release_dir = os.path.join(self.tmp, "rel", "v0.1.0-alpha.13")
        os.makedirs(release_dir)
        tarball = os.path.join(release_dir, "dxp4800-host_0.1.0-alpha.13.tar.gz")
        import tarfile

        with tarfile.open(tarball, "w:gz"):
            pass
        with open(tarball, "rb") as fh:
            hexsum = hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(release_dir, "SHA256SUMS"), "w") as fh:
            fh.write(f"{hexsum}  dxp4800-host_0.1.0-alpha.13.tar.gz\n")
        self.env["DXP4800_RELEASE_BASE_URL"] = "file://" + os.path.join(self.tmp, "rel")
        config = self.write_config(base_doc())
        with open(config, "a", encoding="utf-8") as fh:
            fh.write("# operator comment survives the pin write-back\n")
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(config, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(f"sha256: {hexsum}", text)
        self.assertIn("# operator comment survives", text)
        self.assertIn("pinned to", proc.stdout)

    def test_persist_dirs_clamped_invisible(self):
        # Alpha.15 item-7: user-persist and system-persist left
        # world-readable are clamped to 0700 on every converge (the
        # admin works through root; general users must not see the age
        # key or generation secrets).
        os.chmod(self.user, 0o755)
        os.chmod(self.system, 0o755)
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(self.user).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.system).st_mode), 0o700)

    def test_long_running_app_renders_quadlet(self):
        doc = base_doc()
        doc["apps"].append(
            {
                "name": "iscsi",
                "image": f"ghcr.io/chalharu/dxp4800-iscsi@sha256:{DIGEST_B}",
                "enabled": True,
                "secrets_ref": "secrets/iscsi.sops.yaml",
            },
        )
        with open(os.path.join(self.user, "secrets", "iscsi.sops.yaml"), "w") as fh:
            fh.write("ENC[DUMMY]\n")
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        gen = os.readlink(os.path.join(self.system, "current"))
        with open(
            os.path.join(self.system, gen, "quadlets", "dxp4800-app-iscsi.container"),
        ) as fh:
            body = fh.read()
            self.assertIn("Network=host", body)
            self.assertIn("AddCapability=DAC_OVERRIDE", body)
            self.assertIn("Volume=/dev/zvol:/dev/zvol", body)
            self.assertIn("Volume=/usr/libexec/dxp4800/iscsi-apply:/apply.sh:ro", body)
            self.assertIn("User=1731", body)
            self.assertIn("Exec=/apply.sh", body)
            self.assertIn("EnvironmentFile=/run/dxp4800/secrets/iscsi.env", body)
        self.assertTrue(
            os.path.isfile(os.path.join(self.system, gen, "secrets", "iscsi.env")),
        )

    def test_samba_renders_smb_conf(self):
        doc = base_doc()
        doc["apps"].append(
            {
                "name": "samba",
                "image": f"ghcr.io/chalharu/dxp4800-samba@sha256:{DIGEST_B}",
                "enabled": True,
                "params": {
                    "workgroup": "WORKGROUP",
                    "server_string": "nas-test",
                    "share_host_path": "/mnt/tank/share",
                    "share_guest_path": "/mnt/share",
                    "share_users": "@share-users",
                    "tm_host_path": "/mnt/tank/timemachine",
                    "tm_guest_path": "/mnt/timemachine",
                    "tm_user": "tm-user",
                    "tm_max_size": "1024G",
                },
            },
        )
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        gen = os.readlink(os.path.join(self.system, "current"))
        with open(os.path.join(self.system, gen, "samba", "smb.conf")) as fh:
            body = fh.read()
            self.assertIn("workgroup = WORKGROUP", body)
            self.assertIn("server string = nas-test", body)
            self.assertNotIn("@SMB_", body)
        with open(
            os.path.join(self.system, gen, "quadlets", "dxp4800-app-samba.container"),
        ) as fh:
            quad = fh.read()
            self.assertIn("PublishPort=445:445", quad)
            self.assertIn("/run/dxp4800/samba/smb.conf:/etc/samba/smb.conf:ro", quad)
        # out-of-range samba param fails loud, old generation kept
        doc["apps"][2]["params"]["tm_user"] = "BAD USER!"
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 2)

    def test_network_change_restarts_networkd(self):
        config = self.write_config(base_doc())
        self.assertEqual(self.run_converge(config).returncode, 0)
        open(self.calls, "w").close()
        doc = base_doc()
        doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = "203.0.113.99/24"
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertIn("restart systemd-networkd.service", fh.read())

    def test_pending_waiting_suppresses_redispatch(self):
        # PB-3: same declaration converges again while the staged base
        # still waits for its reboot: no second fetch, no slot rewrite.
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            this_boot = fh.read().strip()
        doc = base_doc()
        doc["base_image"]["release"] = "v0.1.0-alpha.99"
        config = self.write_config(doc)
        with open(config, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.99",
                    "declaration_sha": sha,
                    "boot_id": this_boot,
                    "timezone": "Asia/Tokyo",
                    "mountpoints": ["/mnt/tank"],
                },
                fh,
            )
        open(self.calls, "w").close()
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("already staged", proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertNotIn("update-slot", fh.read())
        self.assertTrue(os.path.isfile(os.path.join(self.state, "pending-base.json")))

    def test_pending_waiting_small_edit_no_slot_rewrite(self):
        # PB-3: a hostname-only edit while pending waits: the slot bakes
        # only timezone+mountpoints, so the staged slot stays correct.
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            this_boot = fh.read().strip()
        doc = base_doc()
        doc["base_image"]["release"] = "v0.1.0-alpha.99"
        doc["system"]["hostname"] = "renamed-host"
        config = self.write_config(doc)
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.99",
                    "declaration_sha": "old" * 21 + "x",
                    "boot_id": this_boot,
                    "timezone": "Asia/Tokyo",
                    "mountpoints": ["/mnt/tank"],
                },
                fh,
            )
        open(self.calls, "w").close()
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            self.assertNotIn("update-slot", fh.read())

    def test_missing_boot_id_never_rejects(self):
        # A pending record without a boot_id proves nothing about reboots:
        # keep waiting, never reject (pre-manifest records lack the key).
        self.env["DXP4800_RUNNING_RELEASE"] = "v0.1.0-alpha.12"
        with open(os.path.join(self.state, "pending-base.json"), "w") as fh:
            json.dump(
                {
                    "release": "v0.1.0-alpha.13",
                    "declaration_sha": "x" * 64,
                },
                fh,
            )
        doc = base_doc()
        self.env["DXP4800_RELEASE_BASE_URL"] = "file:///nonexistent"
        proc = self.run_converge(self.write_config(doc))
        self.assertIn("awaiting reboot", proc.stdout + proc.stderr)
        self.assertTrue(os.path.isfile(os.path.join(self.state, "pending-base.json")))
        self.assertFalse(os.path.isfile(os.path.join(self.state, "rejected-base.json")))

    def test_missing_config_leaves_receipt(self):
        # PM-7: a missing declaration still records a receipt + notify —
        # unless it is a fresh-install idle (no generation yet), which
        # exits 0 quietly so every boot does not page the operator.
        proc = self.run_converge(os.path.join(self.tmp, "absent.yaml"))
        self.assertEqual(proc.returncode, 0)
        # With a generation present, a vanished declaration is loud.
        self.assertEqual(self.run_converge(self.write_config(base_doc())).returncode, 0)
        proc = self.run_converge(os.path.join(self.tmp, "absent.yaml"))
        self.assertEqual(proc.returncode, 2)
        receipts = os.listdir(os.path.join(self.state, "receipts"))
        self.assertTrue(any("invalid" in name for name in receipts))

    def test_state_loss_discovers_live_units(self):
        # PM-6: with no apps.json, a disabled long-running app that is
        # still running must be stopped, not forgotten.
        doc = base_doc()
        doc["apps"].append(
            {
                "name": "iscsi",
                "image": f"ghcr.io/chalharu/dxp4800-iscsi@sha256:{DIGEST_B}",
                "enabled": False,
            },
        )
        config = self.write_config(doc)
        # The stock stub exits 0 immediately; teach this instance to also
        # answer the state-loss discovery probe (list-units).
        with open(os.path.join(self.bin, "systemctl"), "w") as fh:
            fh.write("#!/usr/bin/env bash\n")
            fh.write(f'echo "systemctl $@" >> "{self.calls}"\n')
            fh.write(
                'if [[ " $* " == *" list-units "* ]]; then '
                'echo "dxp4800-app-iscsi.service loaded active running iscsi app"; '
                "exit 0; fi\n"
            )
            fh.write("exit 0\n")
        os.chmod(os.path.join(self.bin, "systemctl"), 0o755)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        self.assertIn("stop dxp4800-app-iscsi.service", calls)

    def test_unpinned_base_warns(self):
        # PM-3: no base_image.sha256 pin -> loud note, still converges.
        proc = self.run_converge(self.write_config(base_doc()))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("not pinned", proc.stdout)

    def test_sops_decrypt_uses_fixed_age_key(self):
        # Alpha.14 §2: every decrypt (notify + app secrets) carries the
        # fixed operator-placed age key — the same file early-config
        # uses on the degraded path. Service/hand/path invocations all
        # exec this code path, so one converge proves all three.
        doc = base_doc()
        doc["apps"][1]["enabled"] = True  # borg with secrets_ref
        doc["apps"][1]["secrets_ref"] = "secrets/borg.sops.yaml"
        with open(os.path.join(self.user, "secrets", "borg.sops.yaml"), "w") as fh:
            fh.write("ENC[DUMMY]\n")
        proc = self.run_converge(self.write_config(doc))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(self.calls, encoding="utf-8") as fh:
            calls = fh.read()
        key_lines = [
            line for line in calls.splitlines() if line.startswith("SOPS_AGE_KEY_FILE=")
        ]
        # notify + borg decrypts, each carrying the fixed key path.
        self.assertEqual(len(key_lines), 2, calls)
        want = os.path.join(self.user, "secrets", "age-key.txt")
        for line in key_lines:
            self.assertEqual(line, f"SOPS_AGE_KEY_FILE={want}")

    def test_ref_transition_root_to_zfs_in_one_flow(self):
        # B-1: root refs (alpha.13 shape) converge on alpha.14 code, then
        # the same host converges after the private repo migrates to zfs/
        # refs — one flow, no failure window either way.
        import site_schema

        doc = base_doc()
        doc["storage"]["datasets_ref"] = "datasets.yaml"
        doc["storage"]["snapshot_policy_ref"] = "snapshot-policy.yaml"
        self.assertEqual(site_schema.validate(doc), [])
        # Root copies on disk (pre-migration snapshot).
        with open(os.path.join(self.user, "datasets.yaml"), "w") as fh:
            fh.write("pool: tank\n")
        with open(os.path.join(self.user, "snapshot-policy.yaml"), "w") as fh:
            fh.write("daily: 7\n")
        config = self.write_config(doc)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        # Post-migration: declaration points under zfs/, snapshot carries
        # the zfs/ pair (root copies pruned as repo-deleted).
        os.makedirs(os.path.join(self.user, "zfs"), exist_ok=True)
        with open(os.path.join(self.user, "zfs", "datasets.yaml"), "w") as fh:
            fh.write("pool: tank\n")
        with open(os.path.join(self.user, "zfs", "snapshot-policy.yaml"), "w") as fh:
            fh.write("daily: 7\n")
        os.remove(os.path.join(self.user, "datasets.yaml"))
        os.remove(os.path.join(self.user, "snapshot-policy.yaml"))
        doc["storage"]["datasets_ref"] = "zfs/datasets.yaml"
        doc["storage"]["snapshot_policy_ref"] = "zfs/snapshot-policy.yaml"
        self.assertEqual(site_schema.validate(doc), [])
        config = self.write_config(doc)
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        # Fallback either way: zfs/ declaration resolves to a root copy
        # left behind mid-migration (and vice versa).
        os.remove(os.path.join(self.user, "zfs", "datasets.yaml"))
        with open(os.path.join(self.user, "datasets.yaml"), "w") as fh:
            fh.write("pool: tank\n")
        proc = self.run_converge(config)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


class PruneCase(unittest.TestCase):
    """prune_oldest_first: oldest-first order + stop-on-recovery (alpha.14).

    The loop deletes one dangling image at a time and re-checks pressure
    after every removal: the first recovery stops the prune, so a receipt
    that claims pressure describes a store that is still pressured.
    """

    def _run(self, calls, listing, fail_on=None):
        def fake(argv, what):
            calls.append(list(argv))
            if argv[0] == "images":
                return listing
            if fail_on is not None and argv[1] == fail_on:
                raise RuntimeError("rmi boom")
            return ""

        return fake

    def test_stops_when_store_recovers(self):
        import site_converge

        calls = []
        notes = []
        usage = iter([90, 40])
        err = site_converge.prune_oldest_first(
            self._run(calls, "aaa 2024-01-01\nbbb 2024-02-01\nccc 2024-03-01\n"),
            lambda: next(usage),
            85,
            notes,
        )
        self.assertIsNone(err)
        self.assertEqual([c[1] for c in calls if c[0] == "rmi"], ["aaa", "bbb"])
        self.assertTrue(any("recovered to 40%" in n for n in notes))

    def test_drains_when_pressure_persists(self):
        import site_converge

        calls = []
        notes = []
        err = site_converge.prune_oldest_first(
            self._run(calls, "bbb 2024-02-01\naaa 2024-01-01\n"),
            lambda: 99,
            85,
            notes,
        )
        self.assertIsNone(err)
        # Listing order is newest-first; deletion must be oldest-first.
        self.assertEqual([c[1] for c in calls if c[0] == "rmi"], ["aaa", "bbb"])

    def test_rmi_failure_is_loud(self):
        import site_converge

        calls = []
        notes = []
        err = site_converge.prune_oldest_first(
            self._run(calls, "aaa 2024-01-01\n", fail_on="aaa"),
            lambda: 99,
            85,
            notes,
        )
        self.assertIsNotNone(err)
        self.assertIn("prune: image prune failed", err)

    def test_unreadable_store_reports_none(self):
        import site_converge

        self.assertIsNone(
            site_converge.store_usage_percent("/nonexistent-dxp4800-path")
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

if __name__ == "__main__":
    unittest.main(verbosity=2)
