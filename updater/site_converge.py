#!/usr/bin/env python3
"""Site converger (alpha.13 GitOps updater).

Usage: site_converge.py --config <site.yaml> [--dry-run]

Only the config location is an argument; every site value comes from the
YAML. Environment overrides exist for tests and fixed host paths:

  DXP4800_USER_PERSIST    user-persist root (default /persist/user-persist)
  DXP4800_SYSTEM_PERSIST  system-persist root (default /persist/system-persist)
  DXP4800_STATE_DIR       converge state (default /persist/dxp4800-converge)
  DXP4800_RUN_DIR         host-local flags (default /run)
  DXP4800_IMAGE_VERSION_FILE running release source (default /etc/dxp4800-version)
  DXP4800_UPDATE_SH       slot deployer (default /usr/libexec/dxp4800/update-slot)
  DXP4800_PODMAN_BIN      podman (default podman)
  DXP4800_SYSTEMCTL_BIN   systemctl (default systemctl)
  DXP4800_TIMEDATECTL_BIN timedatectl (default timedatectl)
  DXP4800_NO_REBOOT=1     never reboot (tests / degraded hosts)
  DXP4800_RELEASE_BASE_URL base for Release assets (default github releases)
  DXP4800_NOTIFY_SEND     notify sender (optional best-effort summary)

Phases (instruction §3): validate -> base image -> apps -> runtime config
(generate + restart affected services only) -> receipts. Idempotent;
--dry-run prints the diff and changes nothing. Failures are loud: partial
application never reports success, and an empty result never overwrites a
good generation (last-known-good stays).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import site_generate
import site_schema

USER_PERSIST = "/persist/user-persist"
SYSTEM_PERSIST = "/persist/system-persist"
STATE_DIR = "/persist/dxp4800-converge"
RUN_DIR = "/run"
# Production hardening (PM-8): every environment hook is test-only. On a
# real host they are ignored unless the operator explicitly opts in with
# DXP4800_ALLOW_ENV=1, so environment can never redirect execution,
# fake the running release, swap the slot tool, move the release source,
# substitute the secret decryptor, point the sender at an arbitrary
# binary, or suppress the policy reboot.
if os.environ.get("DXP4800_ALLOW_ENV") == "1":
    USER_PERSIST = os.environ.get("DXP4800_USER_PERSIST", USER_PERSIST)
    SYSTEM_PERSIST = os.environ.get("DXP4800_SYSTEM_PERSIST", SYSTEM_PERSIST)
    STATE_DIR = os.environ.get("DXP4800_STATE_DIR", STATE_DIR)
    RUN_DIR = os.environ.get("DXP4800_RUN_DIR", RUN_DIR)
    VERSION_FILE = os.environ.get("DXP4800_IMAGE_VERSION_FILE", "/etc/dxp4800-version")
    UPDATE_SH = os.environ.get(
        "DXP4800_UPDATE_SH", "/usr/libexec/dxp4800/site/update-slot"
    )
    PODMAN = os.environ.get("DXP4800_PODMAN_BIN", "podman")
    SYSTEMCTL = os.environ.get("DXP4800_SYSTEMCTL_BIN", "systemctl")
    TIMEDATECTL = os.environ.get("DXP4800_TIMEDATECTL_BIN", "timedatectl")
    # Test hook for the boot-completeness replay (fixtures point at a stub
    # early-config with DXP4800_ALLOW_ENV=1). On a real host the path is
    # fixed — the replay target must never move.
    EARLY_CONFIG = os.environ.get(
        "DXP4800_EARLY_CONFIG_BIN", "/usr/libexec/dxp4800/early-config"
    )
    RELEASE_BASE = os.environ.get(
        "DXP4800_RELEASE_BASE_URL",
        "https://github.com/chalharu/dxp4800-plus-debian-image/releases/download",
    )
    RUNNING_OVERRIDE = os.environ.get("DXP4800_RUNNING_RELEASE")
    NOTIFY_OVERRIDE = os.environ.get("DXP4800_NOTIFY_SEND")
    NO_REBOOT = os.environ.get("DXP4800_NO_REBOOT") == "1"
else:
    VERSION_FILE = "/etc/dxp4800-version"
    UPDATE_SH = "/usr/libexec/dxp4800/site/update-slot"
    PODMAN = "podman"
    SYSTEMCTL = "systemctl"
    TIMEDATECTL = "timedatectl"
    EARLY_CONFIG = "/usr/libexec/dxp4800/early-config"
    RELEASE_BASE = (
        "https://github.com/chalharu/dxp4800-plus-debian-image/releases/download"
    )
    RUNNING_OVERRIDE = None
    NOTIFY_OVERRIDE = None
    NO_REBOOT = False
# The sops binary lookup is gated inside site_generate.sops_binary()
# (SOPS_BIN is honored only with DXP4800_ALLOW_ENV=1).
if NOTIFY_OVERRIDE is not None:
    NOTIFY_SEND = NOTIFY_OVERRIDE
elif os.path.isfile("/usr/libexec/dxp4800/notify-send") and os.access(
    "/usr/libexec/dxp4800/notify-send", os.X_OK
):
    # Production wiring (PB-6): the unit ships notify-send; converge
    # reports through it unless the operator overrides the path.
    NOTIFY_SEND = "/usr/libexec/dxp4800/notify-send"
else:
    NOTIFY_SEND = ""

PAUSE_FILE = "dxp4800-converge.pause"
DECLARATION_FILE = "declaration.sha"
APPS_FILE = "apps.json"
PENDING_BASE_FILE = "pending-base.json"
REJECTED_BASE_FILE = "rejected-base.json"
# Review 8, item-3: a nudge that fails AFTER the timedated restart /
# display read-back (timer re-zone) must be retried on the next run
# even though the link + display already read correct. The pending
# file records the zone needing a full re-zone; link-ok runs with a
# pending entry force the nudge instead of skipping it.
TZ_REZONE_PENDING_FILE = "tz-rezone-pending.json"

# Review 9, item-1 + review 11, item-1 + review 12, item-2 +
# review 13, item-1: TZ re-zone targets = every wall-clock
# (OnCalendar) timer the host can run via an enablement entity.
# Declaration-generated timers come from site_generate.gen_timers();
# image-bundled static timers ship in site-services/units/*.timer AND
# are enabled through the skeleton enablement links
# (builder/mkosi.skeleton/etc/systemd/system/timers.target.wants/ —
# our site generator's /run/systemd/system/timers.target.wants links
# carry the generated ones at runtime; the runtime scan covers every
# *.wants/*.requires dir under the full unit search path roots, not
# timers.target alone; `[Unit] Wants=`/`Requires=` directives with no
# enablement entity are out of scope by design). Distro-bundled (Debian package) wall-clock timers are listed
# in _TZ_DISTRO_WALLCLOCK_TARGETS below. The list below is pinned by
# the nudge-correspondence unit test (generated set + static OnCalendar
# set + skeleton wants entities + distro targets, minus the monotonic
# exclusions), so a new timer file without a classification fails the
# suite instead of drifting silently.
_TZ_STATIC_WALLCLOCK_TIMERS = (
    "zfs-snapshot-hourly.timer",
    "zfs-snapshot-daily.timer",
    "zfs-snapshot-weekly.timer",
    "zfs-snapshot-monthly.timer",
    "monthly-report.timer",
    "dxp4800-led.timer",
)
# Monotonic-only timers carry no wall-clock schedule: a TZ repair
# changes nothing for them, so the re-zone skips them. Documented
# here with the reason — an exclusion by decision, not by omission.
# systemd-tmpfiles-clean.timer is monotonic AND statically enabled in
# the image (vendor static link
# /usr/lib/systemd/system/timers.target.wants/ in the systemd
# package, Debian trixie filelist): OnBootSec=15min +
# OnUnitActiveSec=1d with no OnCalendar — re-arming it after a TZ
# repair is meaningless, so it stays excluded even though the
# runtime wants discovery sees its link.
_TZ_MONOTONIC_ONLY_TIMERS = {
    "dxp4800-tempmon.timer": (
        "OnBootSec/OnUnitActiveSec only, no OnCalendar: monotonic clock, TZ-independent"
    ),
    "systemd-tmpfiles-clean.timer": (
        "OnBootSec=15min + OnUnitActiveSec=1d, no OnCalendar: monotonic, "
        "TZ-independent (statically enabled via the vendor /usr/lib wants "
        "link, needs no re-arm)"
    ),
}

# Review 11, item-1 + review 12, item-2: distro-bundled (Debian package) wall-clock
# timers as re-zone TARGETS. mkosi runs `systemctl preset-all` at build
# time (see builder/mkosi.conf header + builder/mkosi.finalize gate —
# the gate enforces this file against the real built tree post
# preset-all and dumps the inventory to the build log), and Debian's
# implied preset policy is enable-everything ("i.e. in Debian style",
# systemd PRESSET.md — no catchall disable), so package timers carrying
# [Install] come up ENABLED in the image unless a preset rule disables
# them (observed on Debian: mdcheck timers report `preset: enabled`;
# fresh trixie installs enable them). Whether a given one is enabled or
# absent in a particular build does not matter for correctness: the
# nudge probes each target and restarts only active timers (rc 0; rc
# 3/4 inactive-or-absent skips, anything else is loud), so over-listing
# a disabled or absent timer is a harmless probe, while under-listing
# an enabled wall-clock timer would strand its old schedule.
# Fail-safe direction: list every wall-clock candidate. The build gate
# (builder/mkosi.finalize, runs after preset-all) fails the image build
# if a wall-clock timer is enabled in the built tree without a
# classification here or in _TZ_MONOTONIC_ONLY_TIMERS /
# _TZ_DISTRO_WALLCLOCK_KNOWN — including a monotonic-classified unit
# that gained an OnCalendar (body or drop-in).
_TZ_DISTRO_WALLCLOCK_TARGETS = (
    # util-linux (image package): weekly unused-block discard.
    "fstrim.timer",
    # dpkg (Essential, always in a debootstrap image): daily DB backup.
    "dpkg-db-backup.timer",
    # e2fsprogs (Essential): monthly scrub-all.
    "e2scrub_all.timer",
    # apt (installer-retained: the build sets no RemovePackages=, so
    # the package manager stays in the image): daily update check +
    # upgrade. Enabled by the Debian enable-everything preset.
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    # mdadm (image package): monthly array scrub + daily continuation.
    # Installed WantedBy=mdmonitor.service (NOT timers.target) with
    # Also=mdcheck_continue.timer — the *.wants-wide scan covers the
    # mdmonitor.service.wants path that a timers.target-only scan
    # would miss.
    "mdcheck_start.timer",
    "mdcheck_continue.timer",
    # mdadm boot companion: one-shot monitor refresh, enabled in the
    # image (Debian preset) with an OnCalendar schedule — verified
    # enabled + wall-clock by the build gate (run 49050263836), so it
    # rides the nudge like the check pair.
    "mdmonitor-oneshot.timer",
    # podman (image package): daily auto-update check.
    "podman-auto-update.timer",
)

# Review 11, item-1: inventoried but NOT re-zone targets, each with
# the reason. Templates need a per-pool instance (no instance is
# enabled by default; an enabled instance such as
# zfs-scrub-weekly@tank.timer is discovered at runtime by the
# *.wants-wide scan and re-armed). Unconfirmed-schedule companions
# are covered by the same runtime discovery when enabled. Absent
# carriers are proven absent by the unit test parsing mkosi.conf
# Packages (WithRecommends=no stays thin). The Debian cron fallback
# (/etc/cron.d/zfsutils-linux second-Sunday scrub) is outside systemd
# scope: cron spawns fresh and reads the current zone per run.
_TZ_DISTRO_WALLCLOCK_KNOWN = {
    # zfsutils-linux (image package): per-pool template instances.
    "zfs-scrub-weekly@.timer": (
        "template (zfsutils-linux): per-pool instances only, none enabled "
        "by default; an enabled instance is nudged via runtime discovery"
    ),
    "zfs-scrub-monthly@.timer": (
        "template (zfsutils-linux): per-pool instances only, none enabled "
        "by default; an enabled instance is nudged via runtime discovery"
    ),
    "zfs-trim-weekly@.timer": (
        "template (zfsutils-linux): per-pool instances only, none enabled "
        "by default; an enabled instance is nudged via runtime discovery"
    ),
    "zfs-trim-monthly@.timer": (
        "template (zfsutils-linux): per-pool instances only, none enabled "
        "by default; an enabled instance is nudged via runtime discovery"
    ),
    # mdadm last-resort companion (template, no instance enabled by
    # default): an enabled instance is nudged via runtime discovery.
    # (The one-shot companion mdmonitor-oneshot.timer graduated to a
    # nudge target above: the build gate verified it enabled +
    # wall-clock in the real image.)
    "mdadm-last-resort@.timer": (
        "mdadm companion template: no instance enabled by default; an "
        "enabled instance is nudged via runtime discovery"
    ),
    # User-instance twin (podman also ships podman-auto-update.timer
    # under /usr/lib/systemd/user/): the system nudge manages system
    # timers only — no user sessions run on the host, so only the
    # system instance above is targeted.
    # Packages NOT in the image (absent from mkosi.conf Packages and
    # not Essential/retained): absent, nothing to nudge. Listed so the
    # inventory visibly accounts for the usual suspects instead of
    # omitting them.
    "logrotate.timer": "carrier (logrotate) not in the image package set: absent",
    "man-db.timer": "carrier (man-db) not in the image package set: absent",
    # btrfs periodic scrub timers live in btrfsmaintenance (balance /
    # defrag / scrub / trim), not in btrfs-progs: the carrier is not
    # in the image package set, so none of them can fire.
    "btrfs-scrub.timer": (
        "carrier (btrfsmaintenance) not in the image package set: absent"
    ),
    "btrfs-balance.timer": (
        "carrier (btrfsmaintenance) not in the image package set: absent"
    ),
    "btrfs-defrag.timer": (
        "carrier (btrfsmaintenance) not in the image package set: absent"
    ),
    "btrfs-trim.timer": (
        "carrier (btrfsmaintenance) not in the image package set: absent"
    ),
}

# Review 11, item-1: distro timer -> Debian source package, the
# mechanical link between the inventory above and mkosi.conf Packages.
# The unit test parses Packages and asserts every absent-claimed
# carrier is truly outside the image set (explicit Packages plus the
# installer-retained/Essential implicit set: apt, dpkg, e2fsprogs —
# the build sets no RemovePackages=, pinned by test).
_TZ_TIMER_CARRIERS = {
    "fstrim.timer": "util-linux",
    "dpkg-db-backup.timer": "dpkg",
    "e2scrub_all.timer": "e2fsprogs",
    "apt-daily.timer": "apt",
    "apt-daily-upgrade.timer": "apt",
    "mdcheck_start.timer": "mdadm",
    "mdcheck_continue.timer": "mdadm",
    "mdmonitor-oneshot.timer": "mdadm",
    "mdadm-last-resort@.timer": "mdadm",
    "podman-auto-update.timer": "podman",
    "zfs-scrub-weekly@.timer": "zfsutils-linux",
    "zfs-scrub-monthly@.timer": "zfsutils-linux",
    "zfs-trim-weekly@.timer": "zfsutils-linux",
    "zfs-trim-monthly@.timer": "zfsutils-linux",
    "systemd-tmpfiles-clean.timer": "systemd",
    "logrotate.timer": "logrotate",
    "man-db.timer": "man-db",
    "btrfs-scrub.timer": "btrfsmaintenance",
    "btrfs-balance.timer": "btrfsmaintenance",
    "btrfs-defrag.timer": "btrfsmaintenance",
    "btrfs-trim.timer": "btrfsmaintenance",
}  # fmt: skip

# The skeleton's generated-shadowed fetch default (image unit
# builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-fetch.timer,
# OnCalendar=hourly, enabled via the skeleton timers.target.wants):
# wall-clock and enabled in the image, but owned by the generator at
# runtime (/run shadows it), so it is neither a static target nor a
# distro one. Named here so the build gate and the correspondence
# test account for it instead of flagging it as unknown.
_TZ_SKELETON_FETCH_DEFAULT = "dxp4800-site-fetch.timer"


def _tz_scan_wants_dir(wants: str, found: set[str]) -> None:
    """Collect *.timer names from one enablement dir (review 11+12).

    Both *.wants and *.requires children are scanned — a timer pulled
    in via Requires= is as enabled as one via Wants=. Only
    FileNotFoundError reads as empty (an absent dir enables nothing).
    Any other read failure (EACCES, ENOTDIR, I/O) raises RuntimeError
    — review 11, minor-5: an unreadable table must fail loud at the
    nudge call site, never read as "no timers enabled".
    """
    try:
        names = os.listdir(wants)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RuntimeError(f"enablement dir {wants} unreadable: {exc}")
    for name in names:
        if name.endswith(".timer"):
            found.add(name)


# System enablement roots: every *.wants/*.requires dir under these is
# scanned (review 11, item-1; review 12, item-2; review 13, item-1;
# review 14, item-3: /lib compat alias listed explicitly to match the
# build gate — on Debian /lib is a symlink to /usr/lib, so the scan
# visits the same tree twice, which is harmless because names merge
# into a set — review 15, minor: no realpath dedupe happens here,
# the set merge is the dedupe).
# The roots are the full systemd system unit search path
# (`systemd-analyze unit-paths`: system.control, transient,
# generator.early, system, system.attached, generator,
# /usr/local/lib, /usr/lib (/lib compat alias), generator.late —
# plus the /lib compat alias, no realpath dedupe — the set merge
# makes the double visit harmless). Timers are not always
# wanted by timers.target (mdadm's mdcheck pair is
# WantedBy=mdmonitor.service, so a timers.target.wants-only scan would
# miss them); systemd's own generators emit into
# /run/systemd/generator (.early/.late flank the system/generator
# dirs), transient/system.control carry ephemeral and masked-hook
# state, attached dirs carry portable attachments, vendor units may
# live under /usr/local/lib/systemd/system, and a timer pulled via
# Requires= lives under *.requires — all of these are scanned. Our
# site generator links into /run/systemd/system/timers.target.wants
# (see builder/mkosi.skeleton/usr/lib/systemd/system-generators/
# dxp4800-site-generator), which is the /run/systemd/system entry
# below — not an unlisted generator path.
# Scope note (review 13, item-1): this scan covers ENABLEMENT
# ENTITIES (*.wants/*.requires entries) across the path above. A
# timer pulled only via a `[Unit] Wants=`/`Requires=` directive inside
# another unit (no enablement entity on disk) is NOT discovered here
# and NOT fail-closed by the build gate — the "mechanical" claim below
# is strictly about enablement entities, never about unit directives.
_WANTS_SYSTEM_ROOTS = (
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
)
_WANTS_SUFFIXES = (".wants", ".requires")


def _tz_wants_timer_names(
    wants_dirs: list[str] | tuple[str, ...] | None = None,
) -> set[str]:
    """Enabled timer names from systemd enablement entities (review 11-14).

    The mechanical enablement truth: every *.timer entry under any
    *.wants/*.requires dir in the system roots (the full unit search
    path: /etc + /run control/transient/generator.early/system/
    attached/generator + /usr/local/lib + /usr/lib (+ /lib compat,
    same tree on Debian) +
    generator.late) names an enabled timer — regardless of WHICH
    target or service pulls it. A new timer enabled through any of
    these paths is discovered here — the re-zone set tracks the
    enablement entities (it cannot see timers pulled only via
    `[Unit] Wants=`/`Requires=` directives with no on-disk
    enablement entity; see the _WANTS_SYSTEM_ROOTS scope note).
    wants_dirs is a test seam: each entry is scanned for *.timer
    files directly AND for *.wants/*.requires children (so both a
    fixture wants dir and a system root work). Production (None)
    scans the real roots, optionally redirected by DXP4800_WANTS_DIRS
    with DXP4800_ALLOW_ENV=1.
    """
    if wants_dirs is None:
        if os.environ.get("DXP4800_ALLOW_ENV") == "1":
            hook = os.environ.get("DXP4800_WANTS_DIRS")
            if hook:
                wants_dirs = hook.split(os.pathsep)
            else:
                wants_dirs = ()
        else:
            wants_dirs = ()
    found: set[str] = set()
    if not wants_dirs:
        roots = _WANTS_SYSTEM_ROOTS
    else:
        roots = ()
    for root in roots:
        try:
            children = os.listdir(root)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RuntimeError(f"enablement root {root} unreadable: {exc}")
        for child in sorted(children):
            if child.endswith(_WANTS_SUFFIXES):
                _tz_scan_wants_dir(os.path.join(root, child), found)
    for entry in wants_dirs:
        # Explicit entries keep the legacy shape (the dir itself is
        # scanned for *.timer files, so a fixture wants dir works) and
        # gain the root shape (*.wants/*.requires children are scanned
        # too, so a system root works). A missing entry reads as empty;
        # any other read failure is loud (review 11, minor-5).
        _tz_scan_wants_dir(entry, found)
        try:
            children = os.listdir(entry)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RuntimeError(f"enablement root {entry} unreadable: {exc}")
        for child in sorted(children):
            if child.endswith(_WANTS_SUFFIXES):
                _tz_scan_wants_dir(os.path.join(entry, child), found)
    return found


def _tz_dropin_dirs_for(name: str) -> list[str]:
    """Drop-in dir basenames systemd applies to a timer (review 15, item-1).

    Beyond <unit>.d: dash-prefix truncation (a-.timer.d, a-b-.timer.d
    for a-b-c.timer), the template form (base@.timer.d for
    base@inst.timer), the template prefix form (addendum16, minor:
    foo-@.timer.d for foo-bar@inst.timer — the same truncation
    systemd applies to the template name), and the type-wide timer.d
    that hits every timer. The build gate enforces the same expansion,
    so runtime and build agree on what "wall-clock-free" means.
    """
    dirs = [f"{name}.d"]
    if "@" in name:
        base = name.partition("@")[0]
        tmpl = f"{base}@.timer"
        if tmpl not in dirs:
            dirs.append(f"{tmpl}.d")
        for i in range(1, len(base.split("-"))):
            cand = "-".join(base.split("-")[:i]) + "-@.timer.d"
            if cand not in dirs:
                dirs.append(cand)
        stem = name[: -len(".timer")]
        parts = stem.split("-")
        for i in range(1, len(parts)):
            cand = "-".join(parts[:i]) + "-.timer.d"
            if cand not in dirs:
                dirs.append(cand)
    else:
        stem = name[: -len(".timer")]
        parts = stem.split("-")
        for i in range(1, len(parts)):
            cand = "-".join(parts[:i]) + "-.timer.d"
            if cand not in dirs:
                dirs.append(cand)
    dirs.append("timer.d")
    return dirs


def _tz_fold_continuations(text: str) -> str:
    """Fold systemd backslash-newline continuations (addendum16, item-2).

    systemd joins a line ending in "\\" with the next line (dropping the
    backslash, the newline, and the next line's leading whitespace), so
    `OnCalendar\\` + newline + `=daily` parses as a live daily schedule.
    A regex scan over the raw text misses it. Folding first keeps the
    gate and the runtime detection exact; the direction is fail-closed
    (a folded false positive only re-arms or fails loud, never hides).
    """
    import re as _re

    return _re.sub(r"\\\r?\n[ \t]*", "", text)


def _tz_unit_has_oncalendar(
    name: str, roots: tuple[str, ...] | None = None
) -> bool | None:
    """True if a wall-clock schedule reaches a timer (review 15, item-1).

    Checks the unit body plus every applicable drop-in dir
    (_tz_dropin_dirs_for: <unit>.d, dash-prefix, template, type-wide
    timer.d) across the unit search path. Body and drop-in text is
    continuation-folded first (addendum16, item-2: `OnCalendar\\` +
    newline + `=daily` is a live schedule). Returns None when no unit
    file exists under the name (dangling), True on any unreadable
    content (fail-safe: an unverifiable schedule must ride the nudge,
    never hide behind the monotonic exclusion).
    """
    if roots is None:
        roots = _WANTS_SYSTEM_ROOTS
    import re as _re

    _oncal = _re.compile(r"(?m)^\s*OnCalendar\s*=")
    seen_file = False
    cands = [name]
    if "@" in name:
        cands.append(f"{name.partition('@')[0]}@.timer")
    for cand in cands:
        for root in roots:
            path = os.path.join(root, cand)
            try:
                is_file = os.path.isfile(path)
            except OSError:
                return True
            if not is_file:
                continue
            seen_file = True
            try:
                with open(path, encoding="utf-8") as fh:
                    if _oncal.search(_tz_fold_continuations(fh.read())) is not None:
                        return True
            except (OSError, UnicodeError):
                return True
    for dname in _tz_dropin_dirs_for(name):
        for root in roots:
            ddir = os.path.join(root, dname)
            try:
                children = sorted(os.listdir(ddir))
            except FileNotFoundError:
                try:
                    os.lstat(ddir)
                except FileNotFoundError:
                    continue
                except OSError:
                    return True
                return True
            except OSError:
                return True
            for child in children:
                if not child.endswith(".conf"):
                    continue
                path = os.path.join(ddir, child)
                try:
                    with open(path, encoding="utf-8") as fh:
                        if _oncal.search(_tz_fold_continuations(fh.read())) is not None:
                            return True
                except (OSError, UnicodeError):
                    return True
    if not seen_file:
        return None
    return False


def _tz_wallclockified_monotonic(
    roots: tuple[str, ...] | None = None,
) -> set[str]:
    """Monotonic-excluded timers that must still ride the nudge.

    A post-deploy drop-in (<unit>.d, dash-prefix, or type-wide
    timer.d) can attach an OnCalendar to a monotonic-classified timer;
    the name-only exclusion would then strand the wall-clock schedule.
    Every excluded timer with a detectable (or unverifiable) schedule
    is returned so the caller re-arms it instead of skipping it.
    Addendum16, item-1: no discovery shortcut — the old code skipped
    timers outside the enablement discovery unless a type-wide
    timer.d drop-in existed, so an undiscovered (wants-link-gone) yet
    still-active timer with a per-unit/prefix drop-in schedule rode
    the old schedule with a success receipt. Every monotonic timer
    is now inspected unconditionally.
    """
    out: set[str] = set()
    for name in _TZ_MONOTONIC_ONLY_TIMERS:
        try:
            has = _tz_unit_has_oncalendar(name, roots)
        except (OSError, RuntimeError):
            has = True
        if has:
            out.add(name)
    return out


def _tz_expected_declaration_timers(want_enabled) -> list[str]:
    """Declaration timers the drift guard probes and the normal path starts.

    Addendum16, minor: single source of truth — the guard and the
    startup list cannot drift apart (a timer probed in one but not
    started in the other would ride quietly). Static wall-clock
    timers are appended by the callers (both paths always cover
    them: addendum16, item-4).
    """
    timers = [
        "dxp4800-site-fetch.timer",
        "dxp4800-scrub.timer",
        "dxp4800-tempmon.timer",
    ]
    if "smart" in want_enabled:
        timers.append("dxp4800-smart-collect.timer")
    if "borg" in want_enabled:
        timers.append("dxp4800-borg-backup.timer")
    return timers


def _tz_rezone_targets(want_enabled, wants_extra: set[str] | None = None) -> list[str]:
    """Every wall-clock timer a re-zone must re-arm after a TZ repair.

    Declaration timers (fetch always, smart/borg when enabled, scrub
    always) plus the image-bundled static wall-clock timers plus the
    distro-bundled wall-clock targets (review 11, item-1: listed
    whether or not enabled — the probe restarts only active timers,
    so over-listing is safe while under-listing would strand a
    schedule), minus the documented monotonic-only exclusions.
    wants_extra merges the runtime enablement discovery (timers enabled
    through any *.wants/*.requires entity — site-generator /run links,
    skeleton /etc links, vendor /usr/lib + /usr/local/lib links,
    systemd-generator output, mdmonitor.service.wants and friends)
    so an enabled timer is nudged even when no hardcoded list names
    it; monotonic-only exclusions still apply. want_enabled is the
    declaration's enabled-app names (None = all declaration timers,
    the direct helper-test shape). Review 15, item-1: the exclusion
    is name-only here — a post-deploy drop-in that wall-clock-ifies
    a monotonic timer is re-added by the nudge caller via
    _tz_wallclockified_monotonic (the build gate fails the image
    when the exclusion is wall-clock at build time; the runtime
    re-inclusion covers drop-ins added after deploy).
    """
    enabled = {"smart", "borg"} if want_enabled is None else set(want_enabled)
    targets = ["dxp4800-site-fetch.timer", "dxp4800-scrub.timer"]
    if "smart" in enabled:
        targets.append("dxp4800-smart-collect.timer")
    if "borg" in enabled:
        targets.append("dxp4800-borg-backup.timer")
    targets.extend(_TZ_STATIC_WALLCLOCK_TIMERS)
    targets.extend(_TZ_DISTRO_WALLCLOCK_TARGETS)
    if wants_extra:
        targets.extend(sorted(wants_extra))
    return sorted({t for t in targets if t not in _TZ_MONOTONIC_ONLY_TIMERS})


def _tz_rezone_pending() -> bool:
    """Pending iff the re-zone marker file exists in ANY form.

    Review 9, item-2: a corrupt, null, or unreadable marker still
    forces the re-zone — only a proven-absent file (ENOENT) reads as
    "no retry needed". Fail toward re-zone, never toward a silent
    old-schedule success.
    """
    path = os.path.join(STATE_DIR, TZ_REZONE_PENDING_FILE)
    try:
        # Review 10, item-5: lstat, never stat — a dangling symlink
        # marker is still a marker ("no record" would skip the retry
        # the previous run died trying to leave behind).
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def _tz_rezone_pending_write(want_tz: str) -> None:
    """Write the pending re-zone marker, loud on ANY failure (review 10, item-5).

    write_state suppresses fsync failures (best-effort state); the
    pending marker is load-bearing (the next run's retry depends on
    it), so its data fsync AND dir fsync failures raise instead of
    passing silently. A crash between the display verify and the
    last timer restart must still leave the retry marker behind.
    """
    path = os.path.join(STATE_DIR, TZ_REZONE_PENDING_FILE)
    tmp = os.path.join(STATE_DIR, f".{TZ_REZONE_PENDING_FILE}.{os.getpid()}.tmp")
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"want_tz": want_tz}, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        import errno as _errno
        import stat as _stat

        def _dir_at(p: str) -> bool:
            try:
                return _stat.S_ISDIR(os.lstat(p).st_mode)
            except FileNotFoundError:
                return False
            except OSError as exc:
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                raise RuntimeError(f"timer re-zone pending record unreadable: {exc}")

        # Addendum16, item-3: a directory at the marker path (hand
        # mkdir, stray) would make os.replace fail with EISDIR on
        # EVERY nudge entry — the clear-side self-heal would never be
        # reached and every converge would fail until someone removes
        # it by hand. Evacuate (rename aside) so the entry write
        # succeeds and the normal clear path removes the file
        # afterwards. The evac is deleted only AFTER the replace
        # lands; a failed replace restores it first — deleting before
        # a verified replace would destroy the marker state and let
        # the next run see link-ok + display-ok + pending-absent and
        # bless old schedules with a success receipt. A TOCTOU dir
        # (appearing between the check and the replace) retries once
        # through the same evacuate. Never evacuate through a mount:
        # a mount at the marker path fails loud instead of moving or
        # deleting through it.
        def _evacuate_dir(p: str) -> str | None:
            if not _dir_at(p):
                return None
            try:
                if os.path.ismount(p):
                    with contextlib.suppress(OSError):
                        os.remove(tmp)
                    raise RuntimeError(
                        "timer re-zone pending dir marker is a mount "
                        f"({p} is mounted — refusing to move through it)"
                    )
            except RuntimeError:
                raise
            except OSError as exc:
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                raise RuntimeError(
                    f"timer re-zone pending dir marker unreadable: {exc}"
                )
            evac = f"{p}.evac.{os.getpid()}"
            try:
                os.rename(p, evac)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                raise RuntimeError(
                    f"timer re-zone pending dir marker unevacuable: {exc}"
                )
            return evac

        def _restore_evacs(evacs: list[str]) -> str | None:
            # Best-effort restore after a failed replace; returns a
            # detail string when the marker state could not be put
            # back (loud at the caller — the retry state is unknown).
            problems: list[str] = []
            for evac in reversed(evacs):
                if os.path.lexists(path):
                    problems.append(f"{evac}: marker path occupied, cannot restore")
                    continue
                try:
                    os.rename(evac, path)
                except OSError as exc:
                    problems.append(f"{evac}: restore failed: {exc}")
            if problems:
                return "evac restore failed (" + "; ".join(problems) + ")"
            return None

        def _drop_evacs(evacs: list[str]) -> None:
            # Post-success cleanup only (the marker write landed, so a
            # leftover evac is litter, never a lost retry): never
            # delete through a mount, never fail the converge over
            # cleanup — warn loudly to the log instead.
            for evac in evacs:
                try:
                    if os.path.ismount(evac):
                        log(
                            "timer re-zone pending evac is a mount, "
                            f"leaving it in place: {evac}"
                        )
                        continue
                    os.listdir(evac)
                except OSError as exc:
                    log(f"timer re-zone pending evac cleanup skipped ({evac}): {exc}")
                    continue
                try:
                    shutil.rmtree(evac)
                except OSError as exc:
                    log(f"timer re-zone pending evac removal failed ({evac}): {exc}")

        evacs: list[str] = []
        ev = _evacuate_dir(path)
        if ev is not None:
            evacs.append(ev)
        try:
            os.replace(tmp, path)
        except OSError as exc:
            if exc.errno in (_errno.EISDIR, _errno.ENOTDIR):
                try:
                    ev2 = _evacuate_dir(path)
                except RuntimeError as exc2:
                    restore_note = _restore_evacs(evacs)
                    with contextlib.suppress(OSError):
                        os.remove(tmp)
                    msg = f"timer re-zone pending record unwritable: {exc2}"
                    if restore_note is not None:
                        msg += f"; {restore_note}"
                    raise RuntimeError(msg)
                if ev2 is not None:
                    evacs.append(ev2)
                try:
                    os.replace(tmp, path)
                except OSError as exc3:
                    restore_note = _restore_evacs(evacs)
                    with contextlib.suppress(OSError):
                        os.remove(tmp)
                    msg = f"timer re-zone pending record unwritable: {exc3}"
                    if restore_note is not None:
                        msg += f"; {restore_note}"
                    raise RuntimeError(msg)
            else:
                restore_note = _restore_evacs(evacs)
                with contextlib.suppress(OSError):
                    os.remove(tmp)
                msg = f"timer re-zone pending record unwritable: {exc}"
                if restore_note is not None:
                    msg += f"; {restore_note}"
                raise RuntimeError(msg)
        _drop_evacs(evacs)
        dirfd = os.open(STATE_DIR, os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise RuntimeError(f"timer re-zone pending record unwritable: {exc}")


def _tz_rezone_pending_clear() -> str | None:
    """Clear the pending re-zone marker, loud on failure (review 10, item-5).

    A removal failure raises (a silent drop would strand the retry:
    every later link-ok run would re-nudge forever with no signal).
    A directory at the marker path (hand edit, stray mkdir) is
    self-healed only when it is provably stray: a mount fails loud
    (never delete through a mount), an unreadable listing fails
    loud, and a non-empty dir is refused loud (unknown content on
    the success path must never be rmtree'd away) — only an empty
    dir is removed with rmdir. Returns a note when a self-heal
    happened, else None. Addendum16, minor: mount-table confirmation
    and the empty check apply here on the clear side too.
    """
    path = os.path.join(STATE_DIR, TZ_REZONE_PENDING_FILE)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError(f"timer re-zone pending marker unreadable: {exc}")
    import stat as _stat

    if _stat.S_ISDIR(st.st_mode):
        try:
            if os.path.ismount(path):
                raise RuntimeError(
                    "timer re-zone pending dir marker is a mount "
                    f"({path} is mounted — refusing to clear through it)"
                )
        except RuntimeError:
            raise
        except OSError as exc:
            raise RuntimeError(f"timer re-zone pending dir marker unreadable: {exc}")
        try:
            kids = os.listdir(path)
        except OSError as exc:
            raise RuntimeError(f"timer re-zone pending dir marker unreadable: {exc}")
        if kids:
            raise RuntimeError(
                "timer re-zone pending dir marker is not empty "
                f"({len(kids)} entries — refusing to delete unknown "
                "content on the clear path)"
            )
        try:
            os.rmdir(path)
        except OSError as exc:
            raise RuntimeError(f"timer re-zone pending marker removal failed: {exc}")
        return "pending marker was an empty directory (self-healed)"
    try:
        os.remove(path)
    except OSError as exc:
        raise RuntimeError(f"timer re-zone pending marker removal failed: {exc}")
    return None


def log(msg: str) -> None:
    print(f"site-converge: {msg}", flush=True)


def err(msg: str) -> None:
    print(f"site-converge: error: {msg}", file=sys.stderr, flush=True)


def read_state(name: str):
    path = os.path.join(STATE_DIR, name)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def write_state(name: str, obj) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = os.path.join(STATE_DIR, f".{name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    os.replace(tmp, os.path.join(STATE_DIR, name))
    try:
        dirfd = os.open(STATE_DIR, os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(dirfd)
    except OSError:
        pass
    finally:
        os.close(dirfd)


def current_boot_id() -> str:
    for candidate in ("/proc/sys/kernel/random/boot_id",):
        try:
            with open(candidate, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            continue
    return ""


def acquire_lock():
    """Serialize convergers (PM-8): path unit + fetch timer + hand runs.

    Blocking with a loud timeout (never a fake success): a second trigger
    that arrived while its predecessor still converges must wait and then
    converge the LATEST declaration — not skip with exit 0 (which would
    report "converged" without looking at the file) and not fail either
    (which would pollute receipts with false failures under overlap).
    """
    import fcntl
    import time

    os.makedirs(STATE_DIR, exist_ok=True)
    lock_path = os.path.join(STATE_DIR, "converge.lock")
    fh = open(lock_path, "w", encoding="utf-8")  # noqa: SIM115
    try:
        # PM-8: the wait override is a test hook (fixtures set a 2s wait
        # with DXP4800_ALLOW_ENV=1). On a real host the wait is fixed at
        # 180s — environment can never shorten the serialization window.
        if os.environ.get("DXP4800_ALLOW_ENV") == "1":
            wait_secs = int(os.environ.get("DXP4800_LOCK_WAIT", "180"))
        else:
            wait_secs = 180
    except ValueError:
        wait_secs = 180
    deadline = time.monotonic() + max(wait_secs, 1)
    first = True
    while True:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fh
        except OSError:
            pass
        if first:
            log("another converge is running; waiting for the lock")
            first = False
        if time.monotonic() >= deadline:
            fh.close()
            return None
        time.sleep(1)


def norm_release(value: str | None) -> str | None:
    """Release identity for comparison: one optional leading v is noise."""
    if value is None:
        return None
    value = value.strip()
    value = value.removeprefix("v")
    return value or None


def running_release() -> str | None:
    # Fixture hook first (tests pin the running release with
    # DXP4800_ALLOW_ENV=1 + DXP4800_RUNNING_RELEASE; production leaves
    # both unset and the slot marker decides — PM-8).
    if RUNNING_OVERRIDE:
        return norm_release(RUNNING_OVERRIDE)
    # /etc/dxp4800-version is the DEPLOYED-slot marker: update.sh stamps the
    # tarball version into the target slot on every deploy (and the image
    # build bakes the same file for installer-created slots), so this file
    # names the release this slot actually runs. The distro os-release
    # VERSION_ID (e.g. "13") is deliberately NOT consulted: it names the
    # distro, not the DXP release, and mistaking it for the running release
    # would re-dispatch the base deploy on every single converge.
    if os.path.isfile(VERSION_FILE):
        try:
            with open(VERSION_FILE, encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if line.startswith("IMAGE_VERSION="):
                        return norm_release(line.split("=", 1)[1].strip().strip("'\""))
                    if line.startswith("v"):
                        return norm_release(line)
        except OSError:
            pass
    return None


def current_generation() -> str | None:
    link = os.path.join(SYSTEM_PERSIST, "current")
    if os.path.islink(link):
        target = os.readlink(link)
        if not os.path.isabs(target):
            target = os.path.join(SYSTEM_PERSIST, target)
        if os.path.isdir(target):
            return target
    return None


def snapshot_generation(gen_dir: str) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for root, _dirs, files in os.walk(gen_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, gen_dir)
            if rel == "generation.json":
                continue
            try:
                with open(full, "rb") as fh:
                    snap[rel] = fh.read()
            except OSError:
                pass
    return snap


def write_generation(files: dict[str, tuple[bytes, int]], meta: dict) -> str:
    fingerprint = meta.get("fingerprint") or site_generate.generation_fingerprint(files)
    gen_name = f"gen-{meta['yaml_sha'][:12]}-{fingerprint[:12]}"
    staging = os.path.join(SYSTEM_PERSIST, f".staging-{os.getpid()}")
    if os.path.exists(staging):
        shutil.rmtree(staging)
    os.makedirs(staging)
    try:
        for rel, (content, mode) in files.items():
            dest = os.path.join(staging, rel)
            os.makedirs(os.path.dirname(dest) or staging, exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(content)
            os.chmod(dest, mode)
            # Container-read secrets: image-uid ownership (best effort).
            for app_name, uid in site_generate.APP_SECRET_UID.items():
                if rel == f"secrets/{app_name}.env":
                    with contextlib.suppress(OSError):
                        os.chown(dest, uid, uid)
            # sshd reads keys/<user> AFTER setuid to the user: the file
            # must be user-owned (a root-owned 0600 fails closed here).
            if rel.startswith("keys/"):
                with contextlib.suppress(OSError):
                    os.chown(
                        dest,
                        site_generate.SITE_ADMIN_UID,
                        site_generate.SITE_ADMIN_UID,
                    )
        meta_blob = json.dumps(meta, indent=2, sort_keys=True) + "\n"
        with open(
            os.path.join(staging, "generation.json"),
            "w",
            encoding="utf-8",
        ) as fh:
            fh.write(meta_blob)
        final = os.path.join(SYSTEM_PERSIST, gen_name)
        if os.path.isdir(final):
            # PM-2: same-generation re-render must never delete the live
            # directory out from under the `current` symlink. An identical
            # fingerprint means identical content: reuse the directory — but
            # still relink `current`/`last-good` below. (A rollback to an
            # older declaration reuses its old directory; without the
            # relink the links would keep pointing at the newer
            # generation and the rollback would silently not happen.)
            # Otherwise swap aside first so `current` never dangles.
            try:
                with open(
                    os.path.join(final, "generation.json"), encoding="utf-8"
                ) as fh:
                    old_meta = json.load(fh)
                same = old_meta.get("fingerprint") == meta.get("fingerprint")
            except (OSError, ValueError):
                same = False
            if not same:
                backup = os.path.join(SYSTEM_PERSIST, f".old-{os.getpid()}")
                if os.path.exists(backup):
                    shutil.rmtree(backup)
                os.rename(final, backup)
                try:
                    os.rename(staging, final)
                finally:
                    shutil.rmtree(backup, ignore_errors=True)
        else:
            os.rename(staging, final)
    finally:
        if os.path.exists(staging):
            shutil.rmtree(staging)
    # current always flips (the new generation is what boots next); last-good
    # only follows once the base is known-good (config-only changes flip it
    # immediately, base changes flip it after the gate blesses the boot).
    current = os.path.join(SYSTEM_PERSIST, "current")
    tmp_link = os.path.join(SYSTEM_PERSIST, f".current-{os.getpid()}")
    if os.path.islink(tmp_link) or os.path.exists(tmp_link):
        os.remove(tmp_link)
    os.symlink(gen_name, tmp_link)
    os.replace(tmp_link, current)
    mark_last_good = bool(meta.get("mark_last_good", True))
    if mark_last_good:
        # PM-2: atomic swap (a remove+symlink pair leaves readers with
        # no last-good between the two calls).
        last_good = os.path.join(SYSTEM_PERSIST, "last-good")
        tmp_good = os.path.join(SYSTEM_PERSIST, f".last-good-{os.getpid()}")
        if os.path.islink(tmp_good) or os.path.exists(tmp_good):
            os.remove(tmp_good)
        os.symlink(gen_name, tmp_good)
        os.replace(tmp_good, last_good)
    prune_generations(keep=5)
    return final


def prune_generations(keep: int = 5) -> None:
    """Keep the newest N generations + whatever current/last-good point at."""
    try:
        entries = [
            name
            for name in os.listdir(SYSTEM_PERSIST)
            if name.startswith("gen-")
            and os.path.isdir(os.path.join(SYSTEM_PERSIST, name))
        ]
    except OSError:
        return
    if len(entries) <= keep:
        return
    pinned: set[str] = set()
    for link in ("current", "last-good"):
        try:
            target = os.readlink(os.path.join(SYSTEM_PERSIST, link))
        except OSError:
            continue
        pinned.add(os.path.basename(target))
    entries.sort(key=lambda n: os.path.getmtime(os.path.join(SYSTEM_PERSIST, n)))
    for name in entries[: max(0, len(entries) - keep)]:
        if name in pinned:
            continue
        with contextlib.suppress(OSError):
            shutil.rmtree(os.path.join(SYSTEM_PERSIST, name))


def run_cmd(
    argv: list[str], what: str, env: dict | None = None
) -> subprocess.CompletedProcess:
    merged = None
    if env:
        merged = dict(os.environ)
        merged.update(env)
    proc = subprocess.run(argv, capture_output=True, text=True, check=False, env=merged)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{what} failed (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()[:500]}",
        )
    return proc


def fetch_url(url: str, dest: str) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "dxp4800-converge/1.0"})
    with urllib.request.urlopen(req) as resp, open(dest, "wb") as fh:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            fh.write(chunk)


def fetch_base_release(
    release: str, workdir: str, pin_sha256: str | None = None
) -> tuple[str, str]:
    """Fetch host tarball + SHA256SUMS for a release tag. Returns (tarball, hex).

    When the declaration carries base_image.sha256 (independent pin, PM-3),
    the tarball must match it; the Release SHA256SUMS check still applies
    as the transport checksum.
    """
    # M-1 order-test hook (fixtures only): record the fetch position so the
    # phase-zero order unit can prove the fetch runs AFTER the network
    # restart (a fetch moved before phase 0 would regress silently: the
    # deploy stub alone cannot see it). Production ignores this (no
    # ALLOW_ENV, no log path).
    if os.environ.get("DXP4800_ALLOW_ENV") == "1":
        _flog = os.environ.get("DXP4800_FETCH_LOG")
        if _flog:
            with (
                contextlib.suppress(OSError),
                open(_flog, "a", encoding="utf-8") as _fh,
            ):
                _fh.write(f"fetch {release}\n")
    version = release.removeprefix("v")
    tarball = f"dxp4800-host_{version}.tar.gz"
    sums = "SHA256SUMS"
    tarball_path = os.path.join(workdir, tarball)
    sums_path = os.path.join(workdir, sums)
    fetch_url(f"{RELEASE_BASE}/{release}/{tarball}", tarball_path)
    fetch_url(f"{RELEASE_BASE}/{release}/{sums}", sums_path)
    with open(sums_path, encoding="utf-8") as fh:
        expected = None
        for line in fh:
            parts = line.strip().split()
            if len(parts) == 2 and parts[1].lstrip("*") == tarball:
                expected = parts[0]
                break
    if not expected:
        raise RuntimeError(f"SHA256SUMS has no entry for {tarball}")
    digest = hashlib.sha256()
    with open(tarball_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual.lower() != expected.lower():
        raise RuntimeError(f"base tarball checksum mismatch for {tarball}")
    if pin_sha256 and actual.lower() != pin_sha256.lower():
        raise RuntimeError(
            f"base tarball does not match base_image.sha256 pin for {tarball}"
        )
    return tarball_path, actual


def write_back_base_pin(config_path: str, release: str, hexsum: str) -> str | None:
    """Insert base_image.sha256 into the declaration file (alpha.15 item-7).

    Comment/format-preserving line surgery — never a YAML round-trip, so
    operator comments and layout survive. Only inserts a missing pin;
    an equal pin is a no-op (returns None: idempotent rerun); a
    differing pin raises (fail loud: the fetched bytes disagree with the
    declared pin, which the fetch already rejects when a pin is set —
    reaching here with a different pin means the file changed mid-run).
    """
    try:
        with open(config_path, encoding="utf-8") as fh:
            lines = fh.read().splitlines(keepends=True)
    except OSError as exc:
        raise RuntimeError(f"cannot read declaration for pin write-back: {exc}")
    out: list[str] = []
    in_base = False
    base_indent: int | None = None
    release_idx = -1
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and ":" in line:
            in_base = line.split(":")[0].strip() == "base_image"
            base_indent = None
            out.append(line)
            continue
        if in_base:
            if base_indent is None:
                base_indent = indent
            if indent < base_indent:
                in_base = False
                out.append(line)
                continue
            key = stripped.split(":")[0].strip()
            if key == "release":
                val = stripped.partition(":")[2].strip().strip("\"'")
                # Trailing comments are not part of the value (release
                # tags never contain '#'; Renovate tracks this line and
                # keeps it comment-free, but be liberal on read).
                val = val.split("#")[0].strip().strip("\"'")
                if val != release:
                    raise RuntimeError(
                        f"declaration release moved during fetch (want {release}, "
                        f"file says {val}); refusing pin write-back"
                    )
                release_idx = len(out)
            elif key == "sha256":
                val = stripped.partition(":")[2].strip().strip("\"'")
                val = val.split("#")[0].strip().strip("\"'")
                if val.lower() == hexsum.lower():
                    return None
                raise RuntimeError(
                    "base_image.sha256 present but differs from the fetched "
                    "tarball; refusing pin write-back"
                )
        out.append(line)
    if release_idx < 0:
        raise RuntimeError("no base_image.release line for pin write-back")
    pad = " " * (base_indent if base_indent is not None else 2)
    out.insert(release_idx + 1, f"{pad}sha256: {hexsum}\n")
    try:
        with open(config_path, "w", encoding="utf-8") as fh:
            fh.write("".join(out))
    except OSError as exc:
        raise RuntimeError(f"cannot write declaration for pin write-back: {exc}")
    return f"base_image.sha256 pinned to {hexsum} (verified fetch)"


def _restrict_persist_dirs() -> list[str]:
    """Clamp persist roots invisible to general users (alpha.15 item-7).

    user-persist holds the age key + secrets references, system-persist
    holds generations with secrets: both must be 0700 (the admin works
    through root, never a direct read). Creation happens in several
    places with default modes, so converge re-asserts on every run.
    Returns loud failure notes (empty when clean); never fatal — the
    boot-time early-config owns the gate-visible enforcement, this
    closes the first-boot window between creation and the next boot.
    """
    failures: list[str] = []
    for path in (USER_PERSIST, SYSTEM_PERSIST):
        if not os.path.isdir(path):
            continue
        try:
            os.chmod(path, 0o700)
        except OSError as exc:
            failures.append(f"cannot restrict {path} to 0700 ({exc})")
    return failures


def notify_summary(subject: str, body: str) -> str:
    if not NOTIFY_SEND or not os.path.isfile(NOTIFY_SEND):
        return "notify skipped (no sender configured)"
    try:
        proc = subprocess.run(
            [NOTIFY_SEND, "send", "--subject", subject],
            input=body.encode(),
            capture_output=True,
            timeout=120,
            check=False,
        )
        if proc.returncode == 0:
            return "notify sent"
        # Exit 1 is the sender's at-least-once contract (queued, outbox
        # owns redelivery): the notification ARRIVED, the flush is what
        # is pending. Report it as queued, never as failed.
        if proc.returncode == 1:
            return "notify queued (outbox owns redelivery)"
        return "notify FAILED (recorded, converge unaffected)"
    except (subprocess.SubprocessError, OSError) as exc:
        return f"notify FAILED ({exc}; recorded, converge unaffected)"


def write_receipt(name: str, receipt: dict) -> str:
    receipts = os.path.join(STATE_DIR, "receipts")
    os.makedirs(receipts, exist_ok=True)
    # Unique per run (PM-7): same-second runs must never overwrite each
    # other. The kind suffix stays LAST (converge-<stamp>-<pid>-<kind>.json)
    # so filename-pattern consumers keep matching: the monthly report
    # counts (*-nochange.json, *-paused.json), the QEMU quiet asserts
    # (endswith -nochange.json) and the unit-failed glob. A pid-infixed
    # kind (…-nochange-<pid>.json) would silently evade all of them.
    receipt_kinds = ("nochange", "paused", "invalid", "failed")
    stem, dot, suffix = name.partition(".")
    kind = ""
    for candidate in receipt_kinds:
        if stem.endswith(f"-{candidate}"):
            stem, kind = stem[: -len(candidate) - 1], candidate
            break
    if kind:
        unique = f"{stem}-{os.getpid()}-{kind}{('.' + suffix) if dot else ''}"
    else:
        unique = f"{stem}-{os.getpid()}{('.' + suffix) if dot else ''}"
    path = os.path.join(receipts, unique)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(receipt, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except OSError:
            pass
    os.replace(tmp, path)
    try:
        dirfd = os.open(receipts, os.O_DIRECTORY)
    except OSError:
        return path
    try:
        os.fsync(dirfd)
    except OSError:
        pass
    finally:
        os.close(dirfd)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Converge the host toward the site YAML declaration.",
    )
    parser.add_argument("--config", required=True, help="path to site.yaml")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    receipt: dict = {
        "config": args.config,
        "dry_run": args.dry_run,
        "changed": [],
        "refused": [],
        "notes": [],
    }
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")

    lockfh = acquire_lock()
    if lockfh is None:
        err("another converge is running and the lock wait timed out (nothing changed)")
        return 1
    try:
        return _converge(args, receipt, stamp)
    finally:
        try:
            lockfh.close()
        except OSError:
            pass


def _converge(args, receipt: dict, stamp: str) -> int:
    # PM-7: a missing or unreadable declaration still leaves a receipt and
    # a notify — silent absence would look like a healthy idle host.
    # Exception (fresh-install idle): no declaration AND no generation yet
    # (first boot before the operator ports values) is "not configured",
    # not a failure — exit 0 quietly so every boot doesn't page the
    # operator. Once a generation exists, a vanished declaration is loud.
    if not os.path.isfile(args.config):
        err(f"config not found: {args.config} (nothing changed)")
        if args.dry_run:
            return 2
        if current_generation() is None:
            log("no declaration and no generation (fresh-install idle); doing nothing")
            return 0
        receipt["notify"] = notify_summary(
            "dxp4800 converge failed (config missing)",
            json.dumps({"error": "config not found", "config": args.config}),
        )
        write_receipt(
            f"converge-{stamp}-invalid.json",
            {**receipt, "refused": ["config not found"]},
        )
        return 2
    try:
        with open(args.config, "rb") as fh:
            raw = fh.read()
        try:
            data = site_schema.load_yaml_no_dup(args.config)
        except ValueError as exc:
            err(f"config duplicate key: {exc} (nothing changed)")
            if args.dry_run:
                return 2
            receipt["notify"] = notify_summary(
                "dxp4800 converge failed (duplicate key)",
                json.dumps({"error": str(exc), "config": args.config}),
            )
            write_receipt(
                f"converge-{stamp}-invalid.json", {**receipt, "refused": [str(exc)]}
            )
            return 2
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        err(f"config unreadable: {exc} (nothing changed)")
        if args.dry_run:
            return 2
        receipt["notify"] = notify_summary(
            "dxp4800 converge failed (unreadable)",
            json.dumps({"error": str(exc), "config": args.config}),
        )
        write_receipt(
            f"converge-{stamp}-invalid.json", {**receipt, "refused": [str(exc)]}
        )
        return 2

    errors = site_schema.validate(data)
    if errors:
        for item in errors:
            err(f"schema: {item}")
        err("schema validation failed (fail-closed: nothing changed)")
        if args.dry_run:
            return 2
        receipt["notify"] = notify_summary(
            "dxp4800 converge failed (schema)",
            json.dumps({"refused": errors, "config": args.config}),
        )
        write_receipt(f"converge-{stamp}-invalid.json", {**receipt, "refused": errors})
        return 2

    # Item-4 (2026-12-12 review): a declared zone with no zoneinfo on this
    # host fails BEFORE the generation swap, so a typo never pollutes
    # current/last-good with an unusable generation. The later phase
    # checks stay as defense-in-depth; this is the gate that keeps the
    # bad generation off disk (proven by the current-unchanged assert).
    _tz_declared = (data.get("system") or {}).get("timezone")
    if _tz_declared and not os.path.isfile(f"/usr/share/zoneinfo/{_tz_declared}"):
        _tz_msg = (
            f"system.timezone: unknown zone {_tz_declared} "
            f"(/usr/share/zoneinfo/{_tz_declared} absent on this host)"
        )
        err(f"{_tz_msg} (fail-closed: nothing changed)")
        if args.dry_run:
            return 2
        receipt["notify"] = notify_summary(
            "dxp4800 converge failed (timezone)",
            json.dumps({"refused": [_tz_msg], "config": args.config}),
        )
        write_receipt(
            f"converge-{stamp}-failed.json", {**receipt, "refused": [_tz_msg]}
        )
        return 2

    yaml_sha = hashlib.sha256(raw).hexdigest()
    receipt["declaration_sha"] = yaml_sha
    # Alpha.15 item-7: persist invisibility on every run (the boot-time
    # early-config owns the gate-visible enforcement; this closes the
    # window between creation and the next boot). Dry-run changes
    # nothing (PB-5), so the clamp is skipped there too.
    if not args.dry_run:
        for _perm_fail in _restrict_persist_dirs():
            log(_perm_fail)
            receipt["notes"].append(_perm_fail)
    # PM-3: the independent tarball pin is optional in the schema, but an
    # unset pin means Release-asset checksums are the only integrity anchor.
    # Say so loudly (receipt + notify) so an operator never assumes a pin
    # that is not there. (A verified fetch writes the pin back into the
    # declaration automatically — alpha.15 item-7 — so this note appears
    # only until the first fetch for the release lands.)
    if not data.get("base_image", {}).get("sha256"):
        note = (
            "base_image.sha256 is not pinned: trusting Release SHA256SUMS only "
            "(the verified fetch writes the pin back post-release)"
        )
        log(note)
        receipt["notes"].append(note)

    if data.get("pause") or os.path.exists(os.path.join(RUN_DIR, PAUSE_FILE)):
        log("paused (config flag or host-local pause file); changing nothing")
        if args.dry_run:
            return 0
        write_receipt(f"converge-{stamp}-paused.json", {**receipt, "notes": ["paused"]})
        return 0

    # Reconcile an in-flight base update: did the gate bless it, or roll back?
    # PB-3: a pending entry whose boot_id still matches this boot means "not
    # rebooted yet" (manual/maintenance-window policy) — never mark it
    # rejected. Only a *different* boot_id with the old release still running
    # proves the gate rolled back. A missing boot_id on either side proves
    # nothing (unreadable boot_id file): keep waiting, never reject on
    # missing data.
    pending = read_state(PENDING_BASE_FILE)
    running = running_release()
    receipt["running_release"] = running
    this_boot = current_boot_id()
    pending_cleared = False
    pending_action: str | None = None
    if isinstance(pending, dict) and pending.get("release"):
        if norm_release(running) == norm_release(pending["release"]):
            pending_action = "cleared"
        elif (
            pending.get("boot_id") and this_boot and pending.get("boot_id") != this_boot
        ):
            pending_action = "rejected"
        else:
            if not this_boot or not pending.get("boot_id"):
                log("boot_id unavailable; cannot prove a rollback (keeping pending)")
            note = (
                f"base {pending['release']} staged, awaiting reboot "
                f"(running {running}; policy {data.get('reboot_policy')})"
            )
            log(note)
            receipt["notes"].append(note)
            pending_action = "waiting"
    if pending_action == "cleared":
        receipt["notes"].append(f"base {running} arrived (pending cleared)")
        if not args.dry_run:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(STATE_DIR, PENDING_BASE_FILE))
        pending_cleared = True
    elif pending_action == "rejected":
        note = (
            f"base {pending['release']} did not bless "
            f"(running {running}); recorded as rejected, "
            "will not retry until the declaration changes"
        )
        log(note)
        receipt["notes"].append(note)
        receipt["refused"].append(f"base {pending['release']}: gate fallback")
        if not args.dry_run:
            rejected_rec = {
                "release": pending["release"],
                "declaration_sha": pending.get("declaration_sha"),
                "observed_running": running,
                "rejected_boot_id": this_boot,
            }
            write_state(REJECTED_BASE_FILE, rejected_rec)
            with contextlib.suppress(OSError):
                os.remove(os.path.join(STATE_DIR, PENDING_BASE_FILE))

    last_decl_state = read_state(DECLARATION_FILE)
    last_decl_sha = (
        last_decl_state.get("sha") if isinstance(last_decl_state, dict) else None
    )
    rejected = read_state(REJECTED_BASE_FILE)
    want_release = data["base_image"]["release"]
    pin_sha256 = data["base_image"].get("sha256")
    # A pending entry the declaration walked away from (operator reverted
    # before rebooting) is moot, not a gate verdict: drop it so a stale
    # pending can never block a later deploy or linger forever.
    if pending_action == "waiting" and norm_release(want_release) != norm_release(
        pending["release"]
    ):
        note = (
            f"pending base {pending['release']} superseded "
            f"(declaration now wants {want_release}); dropping"
        )
        log(note)
        receipt["notes"].append(note)
        if not args.dry_run:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(STATE_DIR, PENDING_BASE_FILE))
        pending_action = None

    # --- base decision (dispatched FIRST per design §4: base -> apps -> runtime) ---
    # PB-3: while a dispatch for this release is still waiting for its
    # reboot, a small unrelated YAML edit (hostname, schedule, comment)
    # must not re-fetch the tarball and rewrite the slot. The slot bakes
    # only timezone + mountpoints, so those two decide: unchanged means
    # the staged slot is already correct (suppress); changed means the
    # slot needs the new values (re-dispatch). A declaration the operator
    # walked away from is handled above (superseded).
    base_action = "none"
    tarball_path = tarball_hex = None
    pending_slot_keys = (
        data["system"]["timezone"],
        sorted(data["storage"]["mountpoints"]),
    )
    if (
        pending_action == "waiting"
        and norm_release(want_release) == norm_release(pending.get("release", ""))
        and pending.get("timezone") == pending_slot_keys[0]
        and sorted(pending.get("mountpoints", [])) == pending_slot_keys[1]
        and norm_release(running) != norm_release(want_release)
    ):
        note = (
            f"base {want_release} already staged (slot values unchanged; "
            "awaiting reboot; not re-fetching)"
        )
        log(note)
        receipt["notes"].append(note)
    elif norm_release(running) != norm_release(want_release):
        if (
            isinstance(rejected, dict)
            and norm_release(rejected.get("release")) == norm_release(want_release)
            and rejected.get("declaration_sha") == yaml_sha
        ):
            note = (
                f"base {want_release} was rejected by the gate and the "
                "declaration is unchanged; not retrying"
            )
            log(note)
            receipt["refused"].append(f"base {want_release}: rejected, unchanged")
        else:
            base_action = "deploy"
    receipt["base_action"] = base_action
    if data.get("reboot_policy") == "maintenance-window":
        # No in-window reboot mechanism ships (PB-3): treat as manual and
        # say so, so the operator is never led to expect an automatic
        # window reboot.
        receipt["notes"].append(
            "reboot_policy maintenance-window behaves as manual "
            "(no window reboot mechanism; pending reboot recorded)"
        )

    # --- apps set (PB-2: only long-running apps have units to start/stop;
    # oneshot smart/borg run via timers and static services) ---
    apps_prev_state = read_state(APPS_FILE)
    if isinstance(apps_prev_state, dict):
        apps_prev = apps_prev_state.get("enabled", [])
        apps_prev_images = apps_prev_state.get("images", {})
    else:
        # PM-6: state loss (wiped state dir) must still stop a disabled or
        # removed long-running app. With no record of what was enabled,
        # discover the live units instead of assuming "nothing was on".
        apps_prev = []
        apps_prev_images = {}
        try:
            probe = subprocess.run(
                [
                    SYSTEMCTL,
                    "list-units",
                    "dxp4800-app-*.service",
                    "--all",
                    "--no-legend",
                    "--plain",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in (probe.stdout or "").splitlines():
                unit = line.split()[0] if line.split() else ""
                if unit.startswith("dxp4800-app-") and unit.endswith(".service"):
                    apps_prev.append(unit[len("dxp4800-app-") : -len(".service")])
            if apps_prev:
                receipt["notes"].append(
                    f"state lost: discovered live app units {sorted(apps_prev)}"
                )
        except OSError:
            pass
    want_enabled = sorted(a["name"] for a in data["apps"] if a.get("enabled"))
    want_images = {a["name"]: a["image"] for a in data["apps"] if a.get("enabled")}
    long_running = set(site_generate.LONG_RUNNING_APPS)
    stopped = sorted((set(apps_prev) - set(want_enabled)) & long_running)
    receipt["apps_stop"] = stopped

    # --- generate phase (pure; old generation untouched until swap) ---
    try:
        files = site_generate.render_all(data, USER_PERSIST)
    except (RuntimeError, TypeError) as exc:
        err(f"generation failed: {exc} (old generation kept)")
        receipt["refused"].append(f"generation: {exc}")
        if args.dry_run:
            return 1
        receipt["notify"] = notify_summary(
            "dxp4800 converge failed (generation)",
            json.dumps({"error": str(exc), "config": args.config}),
        )
        write_receipt(f"converge-{stamp}-failed.json", receipt)
        return 1

    fingerprint = site_generate.generation_fingerprint(files)
    receipt["generation_fingerprint"] = fingerprint
    cur = current_generation()
    old_snap = snapshot_generation(cur) if cur else {}
    new_snap = {p: c for p, (c, _m) in files.items()}
    changed = sorted(
        {
            p
            for p in set(old_snap) | set(new_snap)
            if old_snap.get(p) != new_snap.get(p)
        },
    )
    receipt["changed"] = changed

    apps_start_long = sorted(
        set((set(want_enabled) - set(apps_prev)) & long_running)
        | {
            n
            for n in want_enabled
            if n in long_running
            and any(p.startswith("quadlets/") and n in p for p in changed)
        }
    )
    receipt["apps_start"] = apps_start_long
    # Pull set (PM: don't hit GHCR every run): pull when the digest is new
    # vs the recorded apps.json, or the quadlet changed, or first converge.
    pull_set = sorted(
        n
        for n in want_enabled
        if apps_prev_images.get(n) != want_images[n]
        or any(p.startswith("quadlets/") and n in p for p in changed)
        or n not in apps_prev
    )
    receipt["apps_pull_set"] = pull_set

    if args.dry_run:
        # PB-5: dry-run changes nothing (no receipts, no state, no reboot).
        log(f"dry-run: {len(changed)} generated file(s) would change")
        for path in changed:
            log(f"  change: {path}")
        if base_action == "deploy":
            log(f"dry-run: would deploy base {want_release} (running {running})")
        for name in pull_set:
            log(f"dry-run: would pull {name} {want_images[name]}")
        for name in stopped:
            log(f"dry-run: would stop disabled app {name}")
        for name in apps_start_long:
            log(f"dry-run: would start {name}")
        return 0

    def _fail(note: str, notify_subject: str) -> int:
        err(note)
        receipt["refused"].append(note)
        receipt["notify"] = notify_summary(
            notify_subject, json.dumps(receipt, indent=2, sort_keys=True)
        )
        write_receipt(f"converge-{stamp}-failed.json", receipt)
        return 1

    # Fast path: declaration already converged and generation matches.
    # Drift guard: a matching generation is not enough — a stopped or
    # missing long-running unit (hand-stopped, failed) or an inactive
    # declaration timer must be repaired, not skipped as "no-change".
    # Timezone drift does NOT block the fast path (M-3 revised
    # 2026-12-12): the effective zone is the generation-canonical
    # symlink (topmount rewrite works on read-only slots), so the
    # drift is repaired live here and the run stays quiet — a
    # declaration-only TZ edit takes effect with no base redeploy, no
    # full mutating converge.
    want_tz = data["system"]["timezone"]
    if os.environ.get("DXP4800_ALLOW_ENV") == "1":
        tz_etc_link = os.environ.get("DXP4800_ETC_LOCALTIME", "/etc/localtime")
    else:
        tz_etc_link = "/etc/localtime"
    want_target = f"/usr/share/zoneinfo/{want_tz}"

    def _tz_link_ok() -> bool:
        # Item-3 (review 5): "already correct" requires the real chain —
        # a symlink whose target is the declared zoneinfo — not just
        # matching bytes. A regular file with correct content still shows
        # an empty zone in v257 timedated (single-readlink display), so
        # it must repair, never ride along quietly.
        try:
            if not os.path.islink(tz_etc_link):
                return False
            if os.readlink(tz_etc_link) != want_link:
                return False
            with open(tz_etc_link, "rb") as fh:
                current = fh.read()
            with open(want_target, "rb") as fh:
                want = fh.read()
            return current == want
        except OSError:
            return False

    # Fixture or production symlink text (absolute: valid from /etc and
    # from any hook dir; v257 single-readlink display needs a symlink,
    # never a bind-mounted file — proven 2026-12-11).
    def _tz_rewrite_via_topmount(dev: str, slot: str) -> tuple[bool, str]:
        """Rewrite /etc/localtime through a private top-level mount.

        The btrfs ro flag cannot be cleared through the ro-mounted /
        itself (EROFS, proven 2026-12-12), and remounting / rw leaves a
        restore the running system can refuse (EBUSY with no attributable
        holder — fd+mmap+deleted scan clean across runs, no btrfs
        balance/scrub activity). So /'s mount table is never touched
        here at all: mount the top level (subvolid=5, always rw) at a
        private dir, toggle the slot flag through it (update.sh's proven
        in-guest pattern), swap the link, verify flag+bytes, unmount.
        Returns (ok, detail); ok requires the flag re-asserted AND the
        bytes to match (fail-closed: anything less is a loud failure at
        the call site).
        """
        try:
            mp = tempfile.mkdtemp(prefix="tzswap-", dir=RUN_DIR)
        except OSError as exc:
            return (False, f"tzswap mkdtemp failed: {exc}")
        detail = f"dev={dev} slot={slot}; "
        try:
            try:
                mnt = subprocess.run(
                    ["mount", "-o", "subvolid=5", dev, mp],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if mnt.returncode != 0:
                    return (
                        False,
                        detail
                        + f"topmount failed rc={mnt.returncode} err={(mnt.stderr or '').strip()[:160]}",
                    )
                try:
                    target = os.path.join(mp, slot, "etc", "localtime")
                    clear = subprocess.run(
                        [
                            "btrfs",
                            "property",
                            "set",
                            "-ts",
                            f"{mp}/{slot}",
                            "ro",
                            "false",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if clear.returncode != 0:
                        # Review 7 blocker: the topmount is already
                        # mounted here — return through the umount,
                        # never leave a residual rw mount behind.
                        _uok, _udetail = _tz_umount_tree(mp)
                        _note = (
                            detail
                            + f"flag clear failed rc={clear.returncode} err={(clear.stderr or '').strip()[:160]}"
                        )
                        if not _uok:
                            _note += f"; {_udetail}"
                        elif _udetail:
                            _note += f" ({_udetail})"
                        _tz_cleanup_mp(mp)
                        return (False, _note)
                    # Item-1 (2026-12-12 review): the flag is cleared from
                    # here on — every failure exit below re-asserts it
                    # first (finally-equivalent). A link/verify failure
                    # must never leave the slot writable for the next
                    # no-change run to bless with a success receipt.
                    _ok = False
                    _note = ""
                    try:
                        try:
                            if os.path.islink(target) or os.path.exists(target):
                                os.remove(target)
                            os.symlink(want_link, target)
                        except OSError as exc:
                            _note = f"link rewrite failed: {exc}"
                        else:
                            restore = subprocess.run(
                                [
                                    "btrfs",
                                    "property",
                                    "set",
                                    "-ts",
                                    f"{mp}/{slot}",
                                    "ro",
                                    "true",
                                ],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            if restore.returncode != 0:
                                _note = f"flag restore failed rc={restore.returncode} err={(restore.stderr or '').strip()[:160]}"
                            else:
                                get = subprocess.run(
                                    [
                                        "btrfs",
                                        "property",
                                        "get",
                                        "-ts",
                                        f"{mp}/{slot}",
                                        "ro",
                                    ],
                                    capture_output=True,
                                    text=True,
                                    check=False,
                                )
                                # Minor (review 5): the read-back needs its
                                # rc too — a failed get is unknown, not
                                # verified.
                                if (
                                    get.returncode != 0
                                    or (get.stdout or "").strip() != "ro=true"
                                ):
                                    _note = f"flag verify failed ({(get.stdout or '').strip()[:80] or f'rc={get.returncode}'})"
                                else:
                                    try:
                                        with open(target, "rb") as fh:
                                            current = fh.read()
                                        with open(want_target, "rb") as fh:
                                            want = fh.read()
                                    except OSError as exc:
                                        _note = f"bytes verify failed: {exc}"
                                    else:
                                        if current != want:
                                            _note = "bytes mismatch after rewrite"
                                        else:
                                            # Review 7, item-5: the live
                                            # host clock must show the same
                                            # chain — the topmount view
                                            # alone never counts. On a
                                            # real host (no hook) the
                                            # running slot's file IS the
                                            # live /etc/localtime, so a
                                            # live mismatch is loud.
                                            _live_hook = (
                                                os.environ.get("DXP4800_ALLOW_ENV")
                                                == "1"
                                                and tz_etc_link != "/etc/localtime"
                                            )
                                            _live_ok = True
                                            _live_note = ""
                                            if not _live_hook:
                                                # Review 9, item-4/minor-6:
                                                # the live read-back goes
                                                # through the shared helper
                                                # (behaviorally pinned),
                                                # and the / mount itself
                                                # must be ro too — a flag
                                                # of ro=true over a
                                                # writable / (lost
                                                # remount,ro, EBUSY or
                                                # hand remount) is loud.
                                                if not _tz_live_link_ok(
                                                    tz_etc_link, want_link, want_target
                                                ):
                                                    _live_ok = False
                                                    _live_note = (
                                                        "live symlink read-back mismatch "
                                                        f"(live {tz_etc_link} is not {want_link} "
                                                        "with matching bytes)"
                                                    )
                                                elif _tz_root_mount_ro() != "ro":
                                                    _live_ok = False
                                                    _live_note = (
                                                        "root mount / is not ro "
                                                        "(remount,ro lost — refusing "
                                                        "success over a writable root)"
                                                    )
                                            if not _live_ok:
                                                _note = _live_note
                                            else:
                                                _ok = True
                                                _note = "link swapped + flag ro + bytes verified"
                    finally:
                        if not _ok:
                            try:
                                heal = subprocess.run(
                                    [
                                        "btrfs",
                                        "property",
                                        "set",
                                        "-ts",
                                        f"{mp}/{slot}",
                                        "ro",
                                        "true",
                                    ],
                                    capture_output=True,
                                    text=True,
                                    check=False,
                                )
                            except OSError as exc:
                                _note += f" (flag heal spawn failed: {exc} — FLAG LEFT CLEARED)"
                            else:
                                try:
                                    heal_get = subprocess.run(
                                        [
                                            "btrfs",
                                            "property",
                                            "get",
                                            "-ts",
                                            f"{mp}/{slot}",
                                            "ro",
                                        ],
                                        capture_output=True,
                                        text=True,
                                        check=False,
                                    )
                                except OSError as exc:
                                    _note += f" (flag verify spawn failed: {exc} — FLAG LEFT CLEARED)"
                                else:
                                    if (
                                        heal.returncode == 0
                                        and heal_get.returncode == 0
                                        and (heal_get.stdout or "").strip() == "ro=true"
                                    ):
                                        _note += " (flag re-asserted after failure)"
                                    else:
                                        _note += " (FLAG LEFT CLEARED — slot writable)"
                    if _ok:
                        # Review 6, item-6: a residual rw topmount keeps the
                        # whole slot writable until reboot — the unmount is
                        # part of the success bar, never a noted warning.
                        _uok, _udetail = _tz_umount_tree(mp)
                        if not _uok:
                            return (False, detail + _note + f"; {_udetail}")
                        if _udetail:
                            _note += f" ({_udetail})"
                    else:
                        _uok, _udetail = _tz_umount_tree(mp)
                        if not _uok:
                            _note += f"; {_udetail}"
                        elif _udetail:
                            _note += f" ({_udetail})"
                    return (_ok, detail + _note)
                except OSError as exc:
                    # Review 8, item-2: a spawn failure AFTER the mount
                    # succeeded still owns an unmount — the mount is
                    # already up here, so return through the umount
                    # (never leave a residual rw topmount) with the
                    # residual state named, never an unmounted note.
                    try:
                        _uok, _udetail = _tz_umount_tree(mp)
                    except OSError as _uexc:
                        return (
                            False,
                            detail
                            + f"spawn failed: {exc} (umount spawn failed: {_uexc} — RESIDUAL TOPMOUNT AT {mp})",
                        )
                    _note = detail + f"spawn failed: {exc}"
                    if not _uok:
                        _note += f"; {_udetail}"
                    elif _udetail:
                        _note += f" ({_udetail})"
                    else:
                        _note += " (unmounted after spawn failure)"
                    return (False, _note)
            except OSError as exc:
                # Minor (review 5): a spawn failure (missing binary, bad
                # fd) is a failed receipt + notify at the call site, never
                # an uncaught traceback with no receipt.
                return (False, detail + f"spawn failed: {exc}")
        finally:
            # Review 7 blocker: NEVER rmtree the mountpoint — on a
            # residual umount that descends into the still-mounted rw
            # topmount and deletes live slot data. rmdir-only after the
            # umount proof (a residual mount leaves the dir behind).
            _tz_cleanup_mp(mp)

    want_link = f"/usr/share/zoneinfo/{want_tz}"
    tz_drifted = not _tz_link_ok()
    if (
        last_decl_sha == yaml_sha
        and not changed
        and base_action == "none"
        and not stopped
        and not receipt["apps_start"]
        and not pull_set
    ):
        drifted: list[str] = []
        for name in want_enabled:
            if name not in long_running:
                continue
            try:
                probe = subprocess.run(
                    [SYSTEMCTL, "is-active", f"dxp4800-app-{name}.service"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if probe.returncode != 0:
                    drifted.append(name)
            except OSError as exc:
                # Review 7, item-3: a probe that cannot even spawn
                # must fail loud — breaking out here used to record
                # a no-change success over unknown unit state.
                return _fail(
                    f"service probe spawn failed ({exc}); unit state unknown",
                    "dxp4800 converge failed (services)",
                )
        # Inactive declaration + static timers are drift too (a quiet
        # no-change must never leave a declared or static timer down):
        # probe the timers this generation would enable (fetch + scrub
        # + tempmon always, smart and borg when enabled) plus the
        # image-bundled static wall-clock timers (review 15, item-3:
        # zfs-snapshot-*, monthly-report, led — a stopped snapshot or
        # report timer must trip repair, never ride quietly). A masked
        # timer reads inactive here too (is-active non-zero) and trips
        # the same repair, which then fails loud on the masked entity.
        timer_drifted: list[str] = []
        try:
            expected_timers = _tz_expected_declaration_timers(want_enabled)
            expected_timers.extend(sorted(_TZ_STATIC_WALLCLOCK_TIMERS))
            for unit in expected_timers:
                try:
                    tprobe = subprocess.run(
                        [SYSTEMCTL, "is-active", "--quiet", unit],
                        capture_output=True,
                        check=False,
                    )
                    if tprobe.returncode != 0:
                        timer_drifted.append(unit)
                        continue
                    # Addendum16, item-4: masked-active / disabled-active
                    # ride is-active rc 0 quietly — an enablement check
                    # trips the same repair (the normal path then fails
                    # loud on a mask, or starts a drifted disablement).
                    enprobe = subprocess.run(
                        [SYSTEMCTL, "is-enabled", unit],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    enout = (enprobe.stdout or "") + (enprobe.stderr or "")
                    if enprobe.returncode != 0 or "masked" in enout:
                        timer_drifted.append(unit)
                except OSError as exc:
                    # Review 7, item-3: same loud rule as the app
                    # probe above — unknown timer state is loud.
                    return _fail(
                        f"timer probe spawn failed ({exc}); timer state unknown",
                        "dxp4800 converge failed (services)",
                    )
        except OSError:
            pass
        if timer_drifted:
            log(
                f"fast-path skipped: inactive timers need repair: {sorted(timer_drifted)}"
            )
            receipt["notes"].append(f"timer drift repair: {sorted(timer_drifted)}")
            # Fall through to the normal path (which starts them loudly).
            drifted.append(f"timers:{','.join(sorted(timer_drifted))}")
        if not drifted:
            # Item-2 (2026-12-12 review): the fixture hook is test-only
            # (never the real /etc/localtime). A non-fixture direct
            # rewrite failure is loud (_fail), never a quiet note — on a
            # real slot a broken detector must not slip past as success.
            _hook = (
                os.environ.get("DXP4800_ALLOW_ENV") == "1"
                and tz_etc_link != "/etc/localtime"
            )
            if tz_drifted:
                # Live repair on the quiet path: a real slot rewrites via
                # a private top-level mount (no / remount at all); fixtures
                # and non-slot roots rewrite the symlink directly.
                # Fixture copy fallback ONLY for the test-hook path (never
                # the real /etc/localtime: host converges run with
                # ALLOW_ENV=1 and must not rewrite the runner's clock).
                # Item-2 (fail-closed): a declared zone with no zoneinfo on
                # this host is a failed converge (refused + notify), never
                # a quiet note over a stale zone.
                try:
                    if not os.path.isfile(want_target):
                        return _fail(
                            f"system.timezone: unknown zone {want_tz} "
                            f"({want_target} absent on this host)",
                            "dxp4800 converge failed (timezone)",
                        )
                    # Slot rewrite via a private top-level mount (no /
                    # remount at all); fixtures/dev/ext4 take the direct
                    # symlink rewrite with the hook copy fallback.
                    _slot_mount = None if _hook else _tz_slot_topmount()
                    _root_fs = _tz_root_fs()
                    if _slot_mount is None and not _hook and _root_fs != "other":
                        # Item-1 (review 5) + item-2 (review 6): btrfs-rooted
                        # but the booted slot is not detectable — the flag
                        # state is unknowable without the slot path, so a
                        # cleared flag plus a direct-rewrite success must
                        # never ride along under a success receipt. An
                        # undetectable root ("unknown": both findmnt and
                        # /proc/mounts failed) is equally loud — a failed
                        # detector must never read as "not btrfs". Loud
                        # fail BEFORE touching the slot or the host clock
                        # (detection is reads/probes only; on the normal
                        # path the generation swap precedes this gate).
                        return _fail(
                            f"{'btrfs root but booted slot not detectable' if _root_fs == 'btrfs' else 'root filesystem undetectable (findmnt + /proc/mounts failed)'} "
                            "(flag state unknown); refusing a "
                            "possibly-writable success receipt",
                            "dxp4800 converge failed (slot flag)",
                        )
                    # Review 15, item-2: the retry marker lands BEFORE
                    # the link rewrite (repair decision time), not after
                    # it. A write failure or power cut between the link
                    # swap and the nudge entry would otherwise leave no
                    # marker: the next run would see link-ok + display-ok
                    # + pending-absent and bless old-schedule timers. On
                    # a real host an unwritable record fails loud BEFORE
                    # touching the link (the stale link itself forces the
                    # retry); hook runs skip (scratch link, best-effort).
                    if not _hook:
                        try:
                            _tz_rezone_pending_write(want_tz)
                        except RuntimeError as _exc_p:
                            return _fail(
                                f"pending timer re-zone record unwritable before TZ repair on quiet path: {_exc_p}",
                                "dxp4800 converge failed (services)",
                            )
                        receipt["notes"].append(
                            "pending timer re-zone recorded before TZ repair (quiet path)"
                        )
                    try:
                        if _slot_mount is None:
                            _dok, _dnote, _drebound = _tz_direct_rewrite(
                                tz_etc_link,
                                want_link,
                                want_target,
                                want_tz,
                                _hook,
                                "on quiet path",
                            )
                            if not _dok:
                                # Item-2 loud direct failure (non-fixture).
                                return _fail(
                                    f"effective timezone fix failed on quiet path: {_dnote} "
                                    f"(want {want_tz})",
                                    "dxp4800 converge failed (timezone)",
                                )
                            receipt["notes"].append(_dnote)
                            _rebound_q = _drebound
                        else:
                            _ok, _detail = _tz_rewrite_via_topmount(*_slot_mount)
                            if not _ok:
                                return _fail(
                                    f"effective timezone fix failed on quiet path: {_detail} "
                                    f"(want {want_tz})",
                                    "dxp4800 converge failed (timezone)",
                                )
                            receipt["notes"].append(
                                f"effective timezone fixed on quiet path via topmount (no / remount): {want_tz}"
                            )
                            _rebound_q = True
                    except OSError as _exc2:
                        # Item-2 loud direct failure (non-fixture).
                        return _fail(
                            f"effective timezone fix failed on quiet path: {_exc2} "
                            f"(want {want_tz})",
                            "dxp4800 converge failed (timezone)",
                        )
                    if _rebound_q:
                        # Minor (review 5): a quiet repair is still a
                        # repair — timedated caches the old zone and the
                        # declaration timers keep the old schedule until
                        # re-zoned. A re-zone failure fails loud, never
                        # an uncaught traceback.
                        try:
                            _tz_nudge_consumers(
                                receipt, want_tz, _hook, set(want_enabled)
                            )
                        except RuntimeError as _exc_n:
                            return _fail(
                                f"re-zone after quiet TZ repair failed: {_exc_n}",
                                "dxp4800 converge failed (services)",
                            )
                except OSError as exc:
                    if _hook:
                        receipt["notes"].append(
                            f"effective timezone fix failed on quiet path: {exc} "
                            f"(want {want_tz})"
                        )
                    else:
                        # Item-2 loud direct failure (non-fixture).
                        return _fail(
                            f"effective timezone fix failed on quiet path: {exc} "
                            f"(want {want_tz})",
                            "dxp4800 converge failed (timezone)",
                        )
            else:
                # Item-1 (2026-12-12 review + review 5): the zone is
                # already correct, but a cleared ro flag (power cut inside
                # a toggle window) must heal here or fail loud — never
                # ride along under a success receipt. The check is
                # decoupled from the hook: it runs whenever a slot is
                # detected (fixtures opt in via stubbed detection).
                _slot_mount = _tz_slot_topmount()
                if _slot_mount is not None:
                    _fok, _fdetail = _tz_ensure_slot_ro(*_slot_mount)
                    if not _fok:
                        return _fail(
                            f"slot ro flag check failed on quiet path: {_fdetail}",
                            "dxp4800 converge failed (slot flag)",
                        )
                    if "re-asserted" in _fdetail:
                        receipt["notes"].append(
                            f"slot ro flag {_fdetail} on quiet path"
                        )
                elif not _hook and _tz_root_fs() != "other":
                    # Item-1 (review 5) + item-2 (review 6): btrfs root
                    # with no detectable slot, or an undetectable root —
                    # the flag state is unknowable, so even a byte-correct
                    # zone must not pass silently.
                    return _fail(
                        "btrfs root but booted slot not detectable "
                        "(flag state unknown); refusing a "
                        "possibly-writable success receipt",
                        "dxp4800 converge failed (slot flag)",
                    )
                # Review 7, item-3: a byte-correct link is not yet
                # success — the timedated display must also read back
                # the declared zone on a real host (helper raises on
                # stale/empty/unreadable, hook skips).
                # Review 8, item-3 + review 9, item-2: a pending re-zone
                # (previous nudge failed after the display check, on the
                # timers) forces the nudge even when the link + display
                # already read correct — otherwise the old-schedule
                # timer rides along under a success receipt with no
                # retry. Existence-based: a corrupt/null/unreadable
                # marker still forces the re-zone.
                if not _hook:
                    try:
                        _tz_quiet_display_verify(
                            receipt, want_tz, False, set(want_enabled)
                        )
                    except RuntimeError as _exc_d:
                        return _fail(
                            f"stale zone display on quiet path: {_exc_d}",
                            "dxp4800 converge failed (timezone)",
                        )
                    if _tz_rezone_pending():
                        try:
                            _tz_nudge_consumers(
                                receipt, want_tz, False, set(want_enabled)
                            )
                        except RuntimeError as _exc_p:
                            return _fail(
                                f"pending timer re-zone on quiet path: {_exc_p}",
                                "dxp4800 converge failed (services)",
                            )
                        receipt["notes"].append(
                            "pending timer re-zone completed on quiet path"
                        )
            # Review 9, item-3 + review 10, item-2: a residual private
            # topmount (converge's, early-config's, or the slot
            # deployer's, matched by basename anywhere) keeps a
            # writable top-level view of the slot. Success must scan for
            # it: the early degraded record it left must not be
            # overwritten by a quiet no-change success.
            _resid = _tz_residual_topmounts()
            if _resid:
                return _fail(
                    f"residual private topmount(s) still mounted: {_resid} "
                    "(refusing no-change success over a writable view)",
                    "dxp4800 converge failed (stale mount)",
                )
            log("no-change converge (declaration already applied)")
            if pending_cleared:
                # The base this generation was staged for has now blessed
                # (running == pending release): last-good follows `current`
                # on this quiet path too, so a later fallback lands on the
                # blessed generation instead of its predecessor.
                cur_gen = current_generation()
                if cur_gen:
                    try:
                        last_good = os.path.join(SYSTEM_PERSIST, "last-good")
                        tmp_good = os.path.join(
                            SYSTEM_PERSIST, f".last-good-{os.getpid()}"
                        )
                        if os.path.islink(tmp_good) or os.path.exists(tmp_good):
                            os.remove(tmp_good)
                        os.symlink(os.path.basename(cur_gen), tmp_good)
                        os.replace(tmp_good, last_good)
                        receipt["notes"].append(
                            "last-good advanced to the blessed generation "
                            "(no-change fast path)"
                        )
                    except OSError as exc:
                        receipt["notes"].append(f"last-good advance skipped: {exc}")
            write_receipt(f"converge-{stamp}-nochange.json", receipt)
            return 0
        log(f"fast-path skipped: drifted units need repair: {sorted(drifted)}")
        receipt["notes"].append(f"drift repair: {sorted(drifted)}")
        # Timer pseudo-entries (timers:...) never become app restarts —
        # only real long-running app names do; timers are started loudly
        # by the normal path below.
        receipt["apps_start"] = sorted(
            n for n in drifted if not n.startswith("timers:")
        )

    # --- phase 0: runtime materialization FIRST (M-1 recovery order) ---
    # A host with no generation has no declared network yet: fetching the
    # base tarball or pulling app images first would fail for lack of
    # network and never reach the swap that would have provided it. Swap
    # the generation, replay it into /run, and restart networkd BEFORE
    # any network fetch — then base/pull run on the declared network.
    # A pull failure therefore never blocks materialization (the
    # generation is already on disk when the pull is attempted).
    # Declared data refs must exist when referenced (PM-4 + B-1 fallback):
    # resolve the declared path first, then the counterpart spelling, so
    # either snapshot shape converges with no merge-order window.
    def _resolve_data_ref(ref: str) -> str | None:
        candidates = [ref]
        if ref == "zfs/datasets.yaml":
            candidates.append("datasets.yaml")
        elif ref == "datasets.yaml":
            candidates.append("zfs/datasets.yaml")
        elif ref == "zfs/snapshot-policy.yaml":
            candidates.append("snapshot-policy.yaml")
        elif ref == "snapshot-policy.yaml":
            candidates.append("zfs/snapshot-policy.yaml")
        for cand in candidates:
            if os.path.isfile(os.path.join(USER_PERSIST, cand)):
                return cand
        return None

    for ref_key in ("datasets_ref", "snapshot_policy_ref"):
        ref = data["storage"].get(ref_key)
        if ref:
            resolved = _resolve_data_ref(ref)
            if resolved is None:
                return _fail(
                    f"storage.{ref_key}: referenced file missing: {ref}",
                    "dxp4800 converge failed (storage refs)",
                )
            if resolved != ref:
                note = f"storage.{ref_key}: {ref} not on disk, using {resolved} (deprecated spelling fallback)"
                log(note)
                receipt["notes"].append(note)
    try:
        # PM-2: the generation name stays a content hash (yaml_sha +
        # fingerprint), NOT the repo Git SHA. Reason: hand-placed and
        # bootstrap declarations have no Git SHA at all, and equality must
        # hold for identical content regardless of provenance. The fetch
        # commit SHA is recorded alongside for audit when it exists.
        source_sha = None
        sha_sidecar = os.path.join(USER_PERSIST, ".site-sha")
        try:
            with open(sha_sidecar, encoding="utf-8") as fh:
                candidate = fh.read().strip()
            if len(candidate) == 40 and all(
                c in "0123456789abcdef" for c in candidate.lower()
            ):
                source_sha = candidate.lower()
        except OSError:
            source_sha = None
        meta = {
            "yaml_sha": yaml_sha,
            "source": args.config,
            "source_sha": source_sha,
            "fingerprint": fingerprint,
            # PM-2: last-good follows only when no base reboot is pending
            # (a broken new base must not become the fallback).
            "mark_last_good": base_action == "none" or pending_cleared,
        }
        write_generation(files, meta)
    except OSError as exc:
        return _fail(
            f"generation swap failed ({exc})",
            "dxp4800 converge failed (generation)",
        )

    # Declared mountpoints exist (PM-4: storage.mountpoints is consumed).
    # The enforcer is the base deploy (update.sh bakes the skeleton into the
    # slot, which is writable then); the running slot root is read-only, so
    # a missing mountpoint here is a loud note, not a failure — failing
    # closed would brick every converge on a healthy ro-root host.
    for point in data["storage"]["mountpoints"]:
        if os.path.isdir(point):
            continue
        try:
            os.makedirs(point, exist_ok=True)
            receipt["notes"].append(f"mountpoint created live: {point}")
        except OSError as exc:
            note = (
                f"mountpoint {point}: not present and root is read-only "
                f"({exc}); baked at next base deploy (update.sh skeleton)"
            )
            log(note)
            receipt["notes"].append(note)

    # Boot-completeness replay (alpha.14 §1): a converge that (re)swapped
    # the generation must leave /run EXACTLY as early-config would have —
    # userdb (login), keys + homes (auth), gate conf (the gate reads it),
    # hostname, network files (networkd restarts below), timers replay.
    # Without this, a boot-time heal leaves a generation on disk but an
    # empty /run (no login, no gate config, no network files for the
    # restart) until the next reboot — a healed boot that stays
    # unreachable is not healed. Reuse early-config itself (idempotent,
    # never fails the boot) instead of duplicating it; gate recording is
    # suppressed here (gate records stay boot-only), and a missing script
    # (fixtures) is a loud note, never a failure.
    if changed:
        try:
            replay_env = dict(os.environ)
            replay_env["DXP4800_GATE_LOG"] = os.devnull
            replay_proc = subprocess.run(
                [EARLY_CONFIG],
                capture_output=True,
                text=True,
                check=False,
                env=replay_env,
            )
            replay_tail = (replay_proc.stdout or "").strip().splitlines()[-1:]
            receipt["notes"].append(
                "early-config replayed into /run"
                + (f": {replay_tail[0][:160]}" if replay_tail else "")
            )
        except OSError as exc:
            receipt["notes"].append(f"early-config replay skipped: {exc}")

    # Early network: the replayed network files only take effect after
    # the restart — which must precede any fetch (M-1). A restart alone
    # is not readiness: networkd reports active before addresses are
    # assigned, and an immediate fetch/pull would fail on a host whose
    # declared network is still coming up (caught by the order-
    # conditional test stub: a pre-address pull refuses loudly). Wait for
    # a global address before any network use; a timeout fails loudly
    # (declared network unavailable is degraded, never silent).
    def _wait_for_network_ready(timeout_secs: int = 60) -> None:
        import time as _time

        deadline = _time.monotonic() + max(timeout_secs, 1)
        while True:
            try:
                probe = subprocess.run(
                    ["ip", "-4", "addr", "show", "scope", "global"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if "inet " in (probe.stdout or ""):
                    return
            except OSError:
                pass
            if _time.monotonic() >= deadline:
                raise RuntimeError(
                    "declared network not ready: no global IPv4 address "
                    f"within {timeout_secs}s after networkd restart"
                )
            _time.sleep(2)

    try:
        if any(p.startswith("network/") for p in changed):
            run_cmd(
                [SYSTEMCTL, "restart", "systemd-networkd.service"],
                "restart networkd",
            )
            _wait_for_network_ready()
            receipt["notes"].append("declared network ready (global address assigned)")
    except RuntimeError as exc:
        return _fail(
            f"service: {exc} (generation swapped; service state needs attention)",
            "dxp4800 converge failed (services)",
        )

    # --- phase 1: base image (network is now the declared one) ---
    reboot_pending = False
    if base_action == "deploy":
        os.makedirs(STATE_DIR, exist_ok=True)
        workdir = tempfile.mkdtemp(prefix="site-converge-base-", dir=STATE_DIR)
        try:
            try:
                tarball_path, tarball_hex = fetch_base_release(
                    want_release, workdir, pin_sha256
                )
            except (RuntimeError, urllib.error.URLError, OSError) as exc:
                return _fail(
                    f"base {want_release}: fetch failed ({exc})",
                    "dxp4800 converge failed (base fetch)",
                )
            if not (UPDATE_SH and os.path.isfile(UPDATE_SH)):
                return _fail(
                    f"base: updater missing ({UPDATE_SH})",
                    "dxp4800 converge failed (base deploy)",
                )
            try:
                deploy_env = {
                    "TIMEZONE": data["system"]["timezone"],
                    "MOUNTPOINT_DIRS": " ".join(data["storage"]["mountpoints"]),
                    # Addendum16, item-6: the declared hostname rides the
                    # environment explicitly (update.sh never inherits an
                    # ambient HOSTNAME — bash auto-sets it — so the slot
                    # gets the declaration, never the converge host).
                    "HOSTNAME": data["system"]["hostname"],
                }
                run_cmd(
                    [
                        UPDATE_SH,
                        "--slot",
                        "auto",
                        "--image",
                        tarball_path,
                        "--sha256",
                        tarball_hex,
                        "--yes",
                    ],
                    "slot deploy",
                    env=deploy_env,
                )
            except RuntimeError as exc:
                return _fail(
                    f"base {want_release}: slot failed ({exc})",
                    "dxp4800 converge failed (base deploy)",
                )
            write_state(
                PENDING_BASE_FILE,
                {
                    "release": want_release,
                    "declaration_sha": yaml_sha,
                    "boot_id": this_boot,
                    # Slot-baked values at dispatch (PB-3): a later small
                    # edit that leaves these unchanged never re-dispatches.
                    "timezone": data["system"]["timezone"],
                    "mountpoints": sorted(data["storage"]["mountpoints"]),
                },
            )
            # Alpha.15 item-7: pin write-back. The fetch just verified the
            # tarball (Release SHA256SUMS + optional declared pin); when
            # the declaration carries no pin, record the verified hash
            # back into site.yaml so the next run pins independently of
            # the transport. Comment-preserving surgery (never a YAML
            # round-trip). Our own edit re-hashes yaml_sha so the
            # end-of-run re-check does not misread it as an external
            # change; a failed write-back stays a loud note (the pin
            # simply stays unset, like before).
            if not pin_sha256:
                try:
                    wb_note = write_back_base_pin(
                        args.config, want_release, tarball_hex
                    )
                except RuntimeError as exc:
                    note = (
                        "base_image.sha256 pin write-back failed "
                        f"({exc}); pin stays unset"
                    )
                    log(note)
                    receipt["notes"].append(note)
                else:
                    if wb_note is None:
                        note = "base_image.sha256 already pinned (unchanged)"
                    else:
                        note = wb_note
                        try:
                            with open(args.config, "rb") as _fh:
                                yaml_sha = hashlib.sha256(_fh.read()).hexdigest()
                        except OSError as exc:
                            return _fail(
                                "declaration re-read failed after pin "
                                f"write-back ({exc})",
                                "dxp4800 converge failed (pin write-back)",
                            )
                        receipt["declaration_sha"] = yaml_sha
                    log(note)
                    receipt["notes"].append(note)
            policy = data["reboot_policy"]
            if policy == "immediate" and not NO_REBOOT:
                log(f"rebooting into {want_release} (policy immediate)")
                subprocess.run([SYSTEMCTL, "reboot"], check=False)
            else:
                reboot_pending = True
                note = f"base {want_release} staged; reboot pending (policy {policy})"
                log(note)
                receipt["notes"].append(note)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    receipt["reboot_pending"] = reboot_pending

    # --- phase 2: apps pull (only changed digests; then restart below) ---
    pulled: list[str] = []
    for name in pull_set:
        try:
            run_cmd([PODMAN, "pull", want_images[name]], f"pull {name}")
            pulled.append(name)
        except (RuntimeError, OSError) as exc:
            return _fail(
                f"app {name}: pull failed ({exc})",
                "dxp4800 converge failed (app pull)",
            )
    receipt["apps_pulled"] = pulled

    # --- phase 3: runtime services (generation already swapped in phase 0) ---
    try:
        # Runtime sync (PB-1/PB-2): the newly swapped generation lives in
        # system-persist, but PID 1 only sees /run. Replay the boot generator
        # now (same symlinks early-config replays at boot), reload, then
        # operate on units that actually exist — including quadlet services
        # translated by the podman generator from /run/containers/systemd.
        # Without this, enable/restart of a first-converged quadlet fails
        # (unit unknown until the next reboot).
        gen_script = "/usr/lib/systemd/system-generators/dxp4800-site-generator"
        _gen_changed = any(
            p.startswith(("quadlets/", "timers/", "services/")) for p in changed
        )
        if _gen_changed and not (
            os.path.isfile(gen_script) and os.access(gen_script, os.X_OK)
        ):
            # Addendum16, minor: a missing generator with changed
            # generated units fails loud — silently skipping the sync
            # would operate (start/restart) on stale units and bless a
            # half-dark site as converged. Fixtures (ALLOW_ENV) record
            # the skip visibly instead: the test host carries no
            # generator, and a silent skip there would hide the same
            # staleness the production loud-fail exists to catch.
            if os.environ.get("DXP4800_ALLOW_ENV") == "1":
                receipt["notes"].append(
                    "runtime unit sync skipped in fixture "
                    f"(no {gen_script}; production fails loud)"
                )
            else:
                return _fail(
                    f"runtime unit sync unavailable ({gen_script} missing "
                    "or not executable) while generated units changed",
                    "dxp4800 converge failed (services)",
                )
        if (
            _gen_changed
            and os.path.isfile(gen_script)
            and os.access(gen_script, os.X_OK)
        ):
            try:
                run_cmd([gen_script, "/run/systemd/system"], "runtime unit sync")
            except RuntimeError as exc:
                # Review 15, minor: a failed runtime unit sync must fail
                # loud — a skipped sync would operate (start/restart)
                # on stale units and bless a half-dark site as converged.
                return _fail(
                    f"runtime unit sync failed ({exc})",
                    "dxp4800 converge failed (services)",
                )
        # PB-2: generated units are enabled BY the generator (its
        # default.target.wants symlink IS the enablement; `systemctl
        # enable` refuses generated units with "transient or generated").
        # So: stop removed/disabled apps while their units are still
        # loaded, THEN reload (which activates the generator outputs,
        # including the podman translation), then restart starters.
        # `enable/disable --runtime` must never touch generated units.
        for name in stopped:
            try:
                run_cmd(
                    [SYSTEMCTL, "stop", f"dxp4800-app-{name}.service"],
                    f"stop disabled {name}",
                )
            except RuntimeError as exc:
                probe = subprocess.run(
                    [SYSTEMCTL, "is-active", "--quiet", f"dxp4800-app-{name}.service"],
                    capture_output=True,
                    check=False,
                )
                if probe.returncode != 0:
                    receipt["notes"].append(f"already stopped: {name}")
                else:
                    raise RuntimeError(f"stop disabled {name} failed ({exc})")
        if any(p.startswith(("quadlets/", "timers/", "services/")) for p in changed):
            run_cmd([SYSTEMCTL, "daemon-reload"], "daemon-reload")
        # Pull-before-restart (PM): the new image must be local before the
        # unit restarts onto it.
        for name in receipt["apps_start"]:
            run_cmd(
                [SYSTEMCTL, "restart", f"dxp4800-app-{name}.service"],
                f"start {name}",
            )
        # (Network was already restarted in phase 0 before any fetch;
        # no second restart here — one application per converge.)
        # PM-4: timezone canonical is the generation (M-3 revised
        # 2026-12-12: declaration-only edits land with no base redeploy).
        # The slot file stays the direct zoneinfo symlink (v257 timedated
        # single-readlink display; bind-mounted files show empty —
        # proven 2026-12-11). On a real slot the rewrite goes through a
        # private top-level mount (no / remount at all); elsewhere the
        # direct rewrite applies. Fixture copy fallback ONLY for the
        # test-hook path, never the real /etc/localtime.
        want_target = f"/usr/share/zoneinfo/{want_tz}"
        want_link = f"/usr/share/zoneinfo/{want_tz}"
        if os.environ.get("DXP4800_ALLOW_ENV") == "1":
            etc_link = os.environ.get("DXP4800_ETC_LOCALTIME", "/etc/localtime")
        else:
            etc_link = "/etc/localtime"

        def _tz_link_ok() -> bool:
            # Item-3 (review 5): same real-chain bar as the fast path —
            # symlink + declared target + bytes, never bytes alone.
            try:
                if not os.path.islink(etc_link):
                    return False
                if os.readlink(etc_link) != want_link:
                    return False
                with open(etc_link, "rb") as fh:
                    current = fh.read()
                with open(want_target, "rb") as fh:
                    want = fh.read()
                return current == want
            except OSError:
                return False

        tz_rebound = False
        if "timezone" in changed or not _tz_link_ok():
            zone_file = want_target
            # Item-2 (fail-closed): a declared zone with no zoneinfo on
            # this host fails the converge (refused + notify) — a "live
            # skipped" note over a stale zone would leave timers on the
            # old zone with no signal.
            if not os.path.isfile(zone_file):
                return _fail(
                    f"system.timezone: unknown zone {want_tz} "
                    f"({zone_file} absent on this host)",
                    "dxp4800 converge failed (timezone)",
                )
            _hook = (
                os.environ.get("DXP4800_ALLOW_ENV") == "1"
                and etc_link != "/etc/localtime"
            )
            # Slot rewrite via a private top-level mount (no / remount
            # at all — /'s mount table is never touched, so there is no
            # rw window to restore and no remount,ro to wedge); fixtures
            # and non-slot roots take the direct symlink rewrite.
            # Item-2 (2026-12-12 review): a non-fixture direct rewrite
            # failure is loud (_fail) — on a real host a broken detector
            # must not slip past as success.
            _slot_mount = None if _hook else _tz_slot_topmount()
            _root_fs_n = _tz_root_fs()
            if _slot_mount is None and not _hook and _root_fs_n != "other":
                # Item-1 (review 5) + item-2 (review 6): btrfs root, no
                # detectable slot, or an undetectable root (same loud
                # gate as the quiet path) — fail BEFORE touching the
                # slot or the host clock, so a direct success can never
                # mask a cleared flag.
                return _fail(
                    f"{'btrfs root but booted slot not detectable' if _root_fs_n == 'btrfs' else 'root filesystem undetectable (findmnt + /proc/mounts failed)'} "
                    "(flag state unknown); refusing a "
                    "possibly-writable success receipt",
                    "dxp4800 converge failed (slot flag)",
                )
            # Review 15, item-2: record the retry marker BEFORE the
            # link rewrite (same bar as the quiet path). Hook runs
            # skip (scratch link, best-effort nudge below).
            if not _hook:
                try:
                    _tz_rezone_pending_write(want_tz)
                except RuntimeError as _exc_p:
                    return _fail(
                        f"pending timer re-zone record unwritable before TZ repair: {_exc_p}",
                        "dxp4800 converge failed (services)",
                    )
                receipt["notes"].append(
                    "pending timer re-zone recorded before TZ repair"
                )
            if _slot_mount is None:
                _dok, _dnote, _drebound = _tz_direct_rewrite(
                    etc_link, want_link, want_target, want_tz, _hook, ""
                )
                if not _dok:
                    return _fail(
                        f"effective timezone fix failed: {_dnote} (want {want_tz})",
                        "dxp4800 converge failed (timezone)",
                    )
                receipt["notes"].append(_dnote)
                tz_rebound = _drebound
            else:
                _ok, _detail = _tz_rewrite_via_topmount(*_slot_mount)
                if not _ok:
                    return _fail(
                        f"effective timezone fix failed: {_detail} (want {want_tz})",
                        "dxp4800 converge failed (timezone)",
                    )
                receipt["notes"].append(
                    f"effective timezone fixed via topmount (no / remount): {want_tz}"
                )
                tz_rebound = True
        else:
            # Item-1 (2026-12-12 review + review 5): the zone is already
            # correct, but a cleared ro flag (power cut inside a toggle
            # window) must heal here or fail loud — never ride along
            # under a success receipt. Decoupled from the hook: runs
            # whenever a slot is detected (fixtures opt in via stubbed
            # detection); btrfs-rooted but undetectable fails loud.
            _hook_n = (
                os.environ.get("DXP4800_ALLOW_ENV") == "1"
                and etc_link != "/etc/localtime"
            )
            _slot_mount_n = _tz_slot_topmount()
            if _slot_mount_n is not None:
                _fok_n, _fdetail_n = _tz_ensure_slot_ro(*_slot_mount_n)
                if not _fok_n:
                    return _fail(
                        f"slot ro flag check failed: {_fdetail_n}",
                        "dxp4800 converge failed (slot flag)",
                    )
                if "re-asserted" in _fdetail_n:
                    receipt["notes"].append(f"slot ro flag {_fdetail_n}")
            elif not _hook_n and _tz_root_fs() != "other":
                return _fail(
                    "btrfs root but booted slot not detectable "
                    "(flag state unknown); refusing a "
                    "possibly-writable success receipt",
                    "dxp4800 converge failed (slot flag)",
                )
            # Review 8, item-1: the normal-path link-ok run verifies the
            # timedated display too (flag first, then display — same
            # order as the quiet path). A stale display goes through
            # the verified nudge, loud on failure; hook runs skip.
            # Review 8, item-3 + review 9, item-2: a pending timer
            # re-zone forces the nudge even when link + display
            # already read correct (existence-based: corrupt/null/
            # unreadable markers still force the re-zone).
            if not _hook_n:
                try:
                    _tz_quiet_display_verify(receipt, want_tz, False, set(want_enabled))
                except RuntimeError as _exc_dn:
                    return _fail(
                        f"stale zone display on normal path: {_exc_dn}",
                        "dxp4800 converge failed (timezone)",
                    )
                if _tz_rezone_pending():
                    try:
                        _tz_nudge_consumers(receipt, want_tz, False, set(want_enabled))
                    except RuntimeError as _exc_pn:
                        return _fail(
                            f"pending timer re-zone on normal path: {_exc_pn}",
                            "dxp4800 converge failed (services)",
                        )
                    receipt["notes"].append(
                        "pending timer re-zone completed on normal path"
                    )
        if tz_rebound:
            _tz_nudge_consumers(receipt, want_tz, _hook, set(want_enabled))
        # Changed timers take effect without a reboot: the wants symlinks
        # only fire at timers.target, so start explicitly those that are not
        # already active. LOUD: a timer that cannot start is a failed
        # converge (receipt refused + notify), never a quiet note — an
        # unstarted declaration timer would silently leave the site
        # half-dark. Inactive timers with NO generation change are repaired
        # too (timer drift from the fast-path guard lands here with an
        # empty `changed`): probe the expected set, not just the diff.
        _timer_units: list[str] = []
        for path in changed:
            if path.startswith("timers/") and path.endswith(".timer"):
                _timer_units.append(os.path.basename(path))
        if not changed:
            # Drift repair path (fast-path saw inactive timers): start the
            # same expected set the fast-path probed (single source of
            # truth: _tz_expected_declaration_timers — the guard and the
            # startup list cannot drift apart). Static timers are
            # appended below on BOTH paths.
            _timer_units.extend(_tz_expected_declaration_timers(want_enabled))
        # Addendum16, item-4: static wall-clock timers ride the
        # probe/start loop on the changed path too — a masked or
        # inactive static timer must never slip through a generation
        # change quietly (the fast-path-only cover left them
        # unprobed whenever `changed` was non-empty).
        _timer_units.extend(sorted(_TZ_STATIC_WALLCLOCK_TIMERS))
        for unit in sorted(set(_timer_units)):
            # Disabled-app timers must never be started: a drift probe
            # only lists enabled apps, but a `changed`-driven unit could
            # name a timer whose app was just disabled in the same run.
            if unit == "dxp4800-borg-backup.timer" and "borg" not in want_enabled:
                continue
            if unit == "dxp4800-smart-collect.timer" and "smart" not in want_enabled:
                continue
            # Review 15, item-3: a masked timer must fail loud here,
            # never `start` into a mask (start on a masked unit errors,
            # but the is-enabled check names the cause up front).
            try:
                _en = subprocess.run(
                    [SYSTEMCTL, "is-enabled", "--quiet", unit],
                    capture_output=True,
                    check=False,
                )
            except OSError as exc:
                return _fail(
                    f"timer probe spawn failed ({exc}); timer state unknown",
                    "dxp4800 converge failed (services)",
                )
            if _en.returncode == 1:
                # rc 1 covers disabled AND masked for --quiet; read
                # the text to tell them apart (masked is loud).
                try:
                    _en_txt = subprocess.run(
                        [SYSTEMCTL, "is-enabled", unit],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                except OSError as exc:
                    return _fail(
                        f"timer probe spawn failed ({exc}); timer state unknown",
                        "dxp4800 converge failed (services)",
                    )
                if "masked" in ((_en_txt.stdout or "") + (_en_txt.stderr or "")):
                    return _fail(
                        f"timer {unit} is masked (would never fire)",
                        "dxp4800 converge failed (services)",
                    )
            try:
                probe = subprocess.run(
                    [SYSTEMCTL, "is-active", "--quiet", unit],
                    capture_output=True,
                    check=False,
                )
            except OSError as exc:
                return _fail(
                    f"timer probe spawn failed ({exc}); timer state unknown",
                    "dxp4800 converge failed (services)",
                )
            if probe.returncode != 0:
                run_cmd([SYSTEMCTL, "start", unit], f"start {unit}")
                receipt["notes"].append(f"timer started: {unit}")
        # PB-1: boot-want services are declaration-enabled via the generator
        # wants symlink (like timers, daemon-reload alone never starts
        # them). A newly enabled on_boot service (smart on_boot) must run
        # on this boot, not only after the next reboot — and when persist
        # mounted late, this converge is what guarantees the start.
        # --no-block: a oneshot collection can run for minutes; its runtime
        # must not become the converge's runtime (timers.target would also
        # fire it asynchronously).
        for path in changed:
            if path.startswith("services/") and path.endswith(".boot-want"):
                unit = os.path.basename(path)[: -len(".boot-want")] + ".service"
                with contextlib.suppress(RuntimeError, OSError):
                    probe = subprocess.run(
                        [SYSTEMCTL, "is-active", "--quiet", unit],
                        capture_output=True,
                        check=False,
                    )
                    if probe.returncode != 0:
                        run_cmd(
                            [SYSTEMCTL, "start", "--no-block", unit],
                            f"start {unit}",
                        )
    except RuntimeError as exc:
        return _fail(
            f"service: {exc} (generation swapped; service state needs attention)",
            "dxp4800 converge failed (services)",
        )

    # --- prune images only under disk pressure, oldest unused first ---
    # Stops as soon as the store recovers (see prune_oldest_first); a
    # receipt that claims pressure describes a still-pressured store.
    if _prune_under_pressure(data, receipt, _fail) is None:
        return 1

    # Declaration re-check (a change that landed mid-converge must not be
    # silently marked converged): re-hash the live file; a mismatch means
    # the generation just swapped is already stale — record loudly and let
    # the path unit's queued run converge the latest (do NOT advance the
    # declaration SHA / apps record on a stale run).
    try:
        with open(args.config, "rb") as fh:
            live_raw = fh.read()
        live_sha = hashlib.sha256(live_raw).hexdigest()
    except OSError as exc:
        return _fail(
            f"declaration re-read failed after converge ({exc})",
            "dxp4800 converge failed (declaration changed)",
        )
    if live_sha != yaml_sha:
        note = "declaration changed during converge; not marking converged (re-run converges the latest)"
        log(note)
        receipt["notes"].append(note)
        receipt["refused"].append(note)
        receipt["notify"] = notify_summary(
            "dxp4800 converge needs re-run (declaration changed)",
            json.dumps(receipt, indent=2, sort_keys=True),
        )
        write_receipt(f"converge-{stamp}-failed.json", receipt)
        return 1

    # Review 9, item-3 + review 10, item-2: the success receipt also
    # scans for residual private topmounts (this run's or a previous
    # run's — converge's, early-config's, or the deployer's, matched
    # by basename anywhere) — a leaked writable view must fail
    # loud here, never hide under a success receipt.
    _resid_final = _tz_residual_topmounts()
    if _resid_final:
        return _fail(
            f"residual private topmount(s) still mounted: {_resid_final} "
            "(refusing success over a writable view)",
            "dxp4800 converge failed (stale mount)",
        )
    write_state(DECLARATION_FILE, {"sha": yaml_sha})
    write_state(APPS_FILE, {"enabled": want_enabled, "images": want_images})
    receipt["notify"] = notify_summary(
        f"dxp4800 converge {stamp}",
        json.dumps(receipt, indent=2, sort_keys=True),
    )
    path = write_receipt(f"converge-{stamp}.json", receipt)
    log(f"converged (receipt {path})")
    return 0


def store_usage_percent(path: str = "/var/lib/containers") -> int | None:
    """Container-store usage percent, or None when unreadable (PM-6: the
    caller records the skip loudly on the receipt, never silently)."""
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return None
    if not usage.total:
        return None
    return round(100 * usage.used / usage.total)


def _tz_slot_subvol(cmdline_path: str = "/proc/cmdline") -> str | None:
    """Booted slot subvol (@slot-a/@slot-b) from kernel rootflags.

    The updater bakes rootflags=subvol=@slot-<x> into every UKI cmdline
    (boot-complete parses the same field); a host without it is not a
    slot and takes the direct rewrite instead.
    """
    try:
        with open(cmdline_path, encoding="utf-8") as fh:
            cmdline = fh.read()
    except OSError:
        return None
    match = re.search(r"subvol=@slot-(a|b)(?![a-z])", cmdline)
    return f"@slot-{match.group(1)}" if match else None


def _tz_findmnt_field(field: str) -> str:
    """findmnt value for / ("" on spawn failure/empty output)."""
    try:
        probe = subprocess.run(
            ["findmnt", "-n", "-o", field, "/"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    if probe.returncode != 0:
        return ""
    return (probe.stdout or "").strip()


def _tz_proc_mounts_field(index: int, path: str | None = None) -> str:
    """Independent / detector from /proc/mounts (review 6, item-2).

    index 0 = device, 2 = fstype for the / mount. Returns "" when the
    file is unreadable or carries no / entry — never raises.
    Review 10, item-5: the LAST / entry wins — mounts stack, so the
    effective entry is the last one, not the first.
    path is a test seam (review 7, item-5): fixtures pin a stub
    mounts table with DXP4800_ALLOW_ENV=1 + DXP4800_PROC_MOUNTS so
    the stubbed findmnt and the fallback agree the way two live
    detectors would; production always reads /proc/mounts.
    """
    if path is None:
        if os.environ.get("DXP4800_ALLOW_ENV") == "1":
            path = os.environ.get("DXP4800_PROC_MOUNTS", "/proc/mounts")
        else:
            path = "/proc/mounts"
    found = ""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) > index and parts[1] == "/":
                    found = parts[index]
    except OSError:
        pass
    return found


def _tz_root_fs() -> str:
    """Tri-state / filesystem: "btrfs", "other", or "unknown".

    findmnt is primary, /proc/mounts is the independent fallback —
    a findmnt outage must never read as "not btrfs" (review 6,
    item-2: that misread used to bless a success receipt over a
    cleared flag + failed detector). "unknown" when BOTH
    sources fail; callers fail loud on unknown. Review 7, item-5:
    when both sources answer but DISAGREE (a lying findmnt), the
    answer is also unknown — a wrong non-empty fstype must never
    read as a confident "other". Review 8, item-5: a single
    non-btrfs answer with the other source blind (findmnt says
    ext4 while /proc/mounts is unreadable, or vice versa) is also
    unknown — an unreadable table proves nothing, so a lone
    "other" can never bless a success over an unchecked flag.
    "other" requires BOTH sources to agree non-btrfs; a lone
    btrfs answer still reads btrfs (the loud path: flag checks
    run, never a silent success).
    """
    primary = _tz_findmnt_field("FSTYPE")
    fallback = _tz_proc_mounts_field(2)
    if primary and fallback:
        if primary != fallback:
            return "unknown"
        return "btrfs" if primary == "btrfs" else "other"
    lone = primary or fallback
    if not lone:
        return "unknown"
    if lone == "btrfs":
        return "btrfs"
    return "unknown"


def _tz_norm_dev(dev: str) -> str:
    """Normalize a / device string for detector agreement (review 10, item-4).

    Newer findmnt annotates btrfs subvol mounts ("/dev/vda2[/@slot-a]"):
    the kernel device node is the part before the bracket. /dev/disk
    symlinks (by-label/by-uuid) resolve to the same node as the direct
    path via realpath — best effort (a stub path that does not exist
    keeps its string form, so fixtures still compare). A findmnt
    SOURCE naming another btrfs device must never silently select
    another disk's same-named slot.
    """
    parts = (dev or "").split()
    if not parts:
        return ""
    node = parts[0].split("[", 1)[0]
    if not node:
        return ""
    try:
        return os.path.realpath(node)
    except OSError:
        return node


def _tz_slot_topmount() -> tuple[str, str] | None:
    """(device, slot) for the top-level rewrite, or None (not a slot).

    A real slot is btrfs-rooted with the booted slot named on the
    kernel cmdline (UKI rootflags). Anything else (fixtures with a
    hook path, dev machines, non-btrfs images) takes the direct
    rewrite instead — no top-level mount is attempted there.
    DXP4800_CMDLINE overrides the cmdline source ONLY with
    DXP4800_ALLOW_ENV=1 (fixtures); production always reads
    /proc/cmdline, so environment can never redirect slot
    detection on a real host. findmnt is the primary detector
    with /proc/mounts as the independent fallback (review 6,
    item-2): a findmnt outage must not read as non-btrfs.
    """
    if shutil.which("btrfs") is None:
        return None
    fstype = _tz_findmnt_field("FSTYPE")
    fallback_fstype = _tz_proc_mounts_field(2)
    if fstype and fallback_fstype and fstype != fallback_fstype:
        # Review 7, item-5: disagreeing detectors are unknown, never
        # a confident "other" over a lying findmnt.
        return None
    if not fstype:
        fstype = fallback_fstype
    if fstype != "btrfs":
        return None
    if os.environ.get("DXP4800_ALLOW_ENV") == "1":
        cmdline_src = os.environ.get("DXP4800_CMDLINE", "/proc/cmdline")
    else:
        cmdline_src = "/proc/cmdline"
    slot = _tz_slot_subvol(cmdline_src)
    if not slot:
        return None
    dev_find = _tz_norm_dev(_tz_findmnt_field("SOURCE"))
    dev_proc = _tz_norm_dev(_tz_proc_mounts_field(0))
    if dev_find and dev_proc and dev_find != dev_proc:
        # Review 10, item-4: the detectors name different devices —
        # verifying the wrong disk's same-named slot (or clearing its
        # flag) while the booted slot stays writable must never ride
        # under a success receipt. Unknown, never a confident slot.
        return None
    dev = dev_find or dev_proc
    if not dev:
        return None
    return (dev, slot)


def _tz_btrfs_root() -> bool:
    """True when / is provably btrfs-rooted (item-1, 2026-12-12 review).

    A slot detector that finds nothing on a btrfs root is abnormal:
    the flag state is unknowable without the slot path, so a
    non-fixture run must fail loud instead of blessing a
    possibly-writable slot. Fixture/non-slot roots take the direct
    path (False here). Spawn failure/empty reads are "unknown",
    never "not btrfs" (review 6, item-2) — the callers fail loud
    on unknown via _tz_root_fs, so this stays a strict predicate.
    """
    return _tz_root_fs() == "btrfs"


def _tz_root_mount_ro() -> str:
    """ro / rw / unknown for the / mount (review 9, item-4).

    The btrfs ro flag is not the whole story: a lost remount,ro
    (EBUSY in the same boot) or a hand remount leaves / writable
    while the flag still reads ro=true. findmnt is primary,
    /proc/mounts the independent fallback; disagreement or a
    double-blind read is unknown (fail-closed at the call site).
    """
    opts = _tz_findmnt_field("OPTIONS")
    fallback = _tz_proc_mounts_field(3)
    if opts and fallback:
        if (",ro," in f",{opts},") != (",ro," in f",{fallback},"):
            return "unknown"
    elif fallback:
        opts = fallback
    if not opts:
        return "unknown"
    return "ro" if ",ro," in f",{opts}," else "rw"


# Prefixes of private top-level mountpoints (converge tzswap-/tzflag-,
# early-config tzswap-, update.sh update-slot-top-): a still-mounted
# one keeps the slot writable, so success must never ride over it
# (review 9, item-3; review 10, item-2).
_TZ_TOPMOUNT_PREFIXES = ("tzswap-", "tzflag-", "update-slot-top-")


def _tz_residual_topmounts(
    run_dir: str | None = None, mounts_path: str | None = None
) -> list[str]:
    """Private topmount mountpoints still listed as mounted.

    Scans the mounts table for our private prefixes — converge's AND
    early-config's (tzswap-/tzflag-) plus the slot deployer's
    (update.sh update-slot-top-). Any hit means a previous rewrite or
    deploy leaked a writable top-level view, and the early degraded
    record it left must not be overwritten by a converge success.
    Review 10, item-2: the prefixes match by BASENAME anywhere, not
    just under the run dir — the deployer mounts under $TMPDIR, so a
    run-dir prefix alone would miss it. A bare subvolid=5 mount with
    an unrelated basename is NOT a hit: image-preparation tooling
    legitimately holds the top level mounted while a host-side
    converge runs (the QEMU harness seeds persist through $WORK/mnt
    and converges before unmounting) — only our named prefixes are
    ours, so only they can strand our residue. An unreadable — or
    empty — table is itself a hit (unverifiable or unparseable
    residue, fail-closed). Returns sorted residuals.
    """
    if run_dir is None:
        run_dir = RUN_DIR
    if mounts_path is None:
        if os.environ.get("DXP4800_ALLOW_ENV") == "1":
            mounts_path = os.environ.get("DXP4800_PROC_MOUNTS", "/proc/mounts")
        else:
            mounts_path = "/proc/mounts"
    found: list[str] = []
    entries = 0
    has_root = False
    try:
        with open(mounts_path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 4:
                    continue
                entries += 1
                if parts[1] == "/":
                    has_root = True
                mp = parts[1]
                # Review 10, item-2: the named private topmounts match
                # by basename anywhere — converge/early-config mount
                # under the run dir, but the slot deployer (update.sh)
                # mounts under $TMPDIR, so a run-dir prefix alone would
                # miss it. The prefixes are deployer-controlled
                # (mktemp templates), so a basename hit is ours.
                if os.path.basename(mp).startswith(_TZ_TOPMOUNT_PREFIXES):
                    found.append(mp)
    except OSError as exc:
        return [f"{mounts_path} unreadable (residue unverifiable: {exc})"]
    if entries == 0:
        # Review 11, item-4: the gone-proof ("no listed mp") needs a
        # readable table WITH entries as its premise — an empty table
        # proves nothing (a failed umount over an empty table used to
        # read as "gone"). Unverifiable is loud, never success.
        return [f"{mounts_path} empty (residue unverifiable: no entries parsed)"]
    if not has_root:
        # Review 12, item-5: a table with entries but no / (garbage
        # single line, truncated read) is unparseable — residue
        # unverifiable, never success.
        return [
            f"{mounts_path} has no / entry (residue unverifiable: table unparseable)"
        ]
    return sorted(set(found))


def _tz_live_link_ok(etc_link: str, want_link: str, want_target: str) -> bool:
    """Live /etc/localtime read-back (review 9, minor-6 helper).

    The running slot's file IS the live /etc/localtime: the chain
    must be the declared symlink with matching bytes, read live —
    never inferred from the top-level view alone.
    """
    try:
        if not os.path.islink(etc_link) or os.readlink(etc_link) != want_link:
            return False
        with open(etc_link, "rb") as fh:
            live = fh.read()
        with open(want_target, "rb") as fh:
            want = fh.read()
        return live == want
    except OSError:
        return False


def _tz_ensure_slot_ro(dev: str, slot: str) -> tuple[bool, str]:
    """Re-assert a cleared ro flag through the top-level view (item-1).

    Every converge verifies the flag even when the zone is already
    correct: a power cut inside a toggle window clears the flag on
    disk, and the next run must heal it or fail loud — never record
    success over a writable slot. Returns (ok, detail); ok requires
    the flag read-back to succeed (rc 0) AND read ro=true.
    """
    try:
        mp = tempfile.mkdtemp(prefix="tzflag-", dir=RUN_DIR)
    except OSError as exc:
        return (False, f"tzflag mkdtemp failed: {exc}")
    # Review 9, item-3: initialized before the try — the OSError
    # handler below must combine the umount verdict instead of
    # erasing it, and only when the mount actually succeeded.
    _mounted = False
    _result: tuple[bool, str] | None = None
    try:
        try:
            mnt = subprocess.run(
                ["mount", "-o", "subvolid=5", dev, mp],
                capture_output=True,
                text=True,
                check=False,
            )
            if mnt.returncode != 0:
                return (
                    False,
                    f"flag check topmount failed rc={mnt.returncode} err={(mnt.stderr or '').strip()[:160]}",
                )
            _mounted = True
            try:
                get = subprocess.run(
                    ["btrfs", "property", "get", "-ts", f"{mp}/{slot}", "ro"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                # Minor (review 5): a failed/empty read-back is
                # unknown, never "already ro". A non-false garbage
                # answer is unknown too (review 6, item-2): only an
                # exact ro=true counts as already-ro, anything else
                # goes through the heal path and its verify.
                if get.returncode != 0:
                    _result = (
                        False,
                        f"flag read-back failed rc={get.returncode} err={(get.stderr or '').strip()[:160]}",
                    )
                elif (get.stdout or "").strip() == "ro=true":
                    # Review 9, item-4: the flag is ro, but the /
                    # mount itself must be ro too (EBUSY or hand
                    # remount can leave / writable under ro=true).
                    _root_ro = _tz_root_mount_ro()
                    if _root_ro != "ro":
                        _result = (
                            False,
                            f"root mount / is {_root_ro} (remount,ro lost — refusing success over a writable root)",
                        )
                    else:
                        _result = (True, "flag already ro=true")
                else:
                    fix = subprocess.run(
                        [
                            "btrfs",
                            "property",
                            "set",
                            "-ts",
                            f"{mp}/{slot}",
                            "ro",
                            "true",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if fix.returncode != 0:
                        _result = (
                            False,
                            f"flag re-assert failed rc={fix.returncode} err={(fix.stderr or '').strip()[:160]}",
                        )
                    else:
                        get2 = subprocess.run(
                            [
                                "btrfs",
                                "property",
                                "get",
                                "-ts",
                                f"{mp}/{slot}",
                                "ro",
                            ],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        if (
                            get2.returncode == 0
                            and (get2.stdout or "").strip() == "ro=true"
                        ):
                            # Review 9, item-4: same /-mount bar on
                            # the healed path — a healed flag over a
                            # writable / is still loud.
                            _root_ro2 = _tz_root_mount_ro()
                            if _root_ro2 != "ro":
                                _result = (
                                    False,
                                    f"root mount / is {_root_ro2} (remount,ro lost — refusing success over a writable root)",
                                )
                            else:
                                _result = (
                                    True,
                                    "flag re-asserted (stale toggle healed)",
                                )
                        else:
                            _result = (
                                False,
                                f"flag still cleared after re-assert ({(get2.stdout or '').strip()[:80] or f'rc={get2.returncode}'})",
                            )
            finally:
                # Review 6, item-6: the unmount is part of the bar —
                # a residual rw topmount keeps the slot writable, so
                # it fails loud even when the flag itself verified.
                _uok, _udetail = _tz_umount_tree(mp)
                if not _uok:
                    _result = (
                        False,
                        f"{(_result[1] + '; ') if _result else ''}{_udetail}",
                    )
                elif _udetail and _result is not None and _result[0]:
                    _result = (_result[0], f"{_result[1]} ({_udetail})")
            return _result if _result is not None else (False, "flag check: no result")
        except OSError as exc:
            # Review 9, item-3: a spawn failure AFTER the mount
            # succeeded already ran the umount in the finally above —
            # its verdict lives in _result and must ride along,
            # never be erased by this exception. A pre-mount spawn
            # failure owns no umount (plain note, as before).
            _note = f"flag check spawn failed: {exc}"
            if _mounted:
                if _result is not None and _result[1]:
                    _note += f" ({_result[1]})" if _result[0] else f"; {_result[1]}"
                else:
                    _note += " (unmounted after spawn failure)"
            return (False, _note)
    finally:
        # Review 7 blocker: rmdir-only (never rmtree a possibly
        # still-mounted topmount).
        _tz_cleanup_mp(mp)


def _tz_cleanup_mp(mp: str, mounts_path: str = "/proc/mounts") -> bool:
    """Remove a private topmount dir ONLY when provably unmounted.

    Review 7 blocker: `shutil.rmtree(mp)` on a residual umount
    descends into the still-mounted rw topmount and deletes live
    slot data (@persist and friends are writable through it).
    This helper checks the mounts table first — a listed mp is
    left alone (loud residue, handled by the caller), never
    descended into — and otherwise removes the (empty) dir with
    rmdir, never rmtree. Returns True when the dir is gone.
    """
    try:
        with open(mounts_path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == mp:
                    return False
    except OSError:
        # Unverifiable counts as still-mounted: never descend.
        return False
    with contextlib.suppress(OSError):
        os.rmdir(mp)
    return not os.path.exists(mp)


def _tz_umount_tree(mp: str, mounts_path: str = "/proc/mounts") -> tuple[bool, str]:
    """Unmount a private top-level mount (review 6, item-6).

    A failed umount leaves the subvolid=5 rw top-level mount behind
    until reboot, and the whole slot stays writable through that
    path — so a residual mount is LOUD, never a noted warning.
    Retry once, then lazy-unmount, then check the mounts table for
    the residue. Returns (ok, detail); ok requires the mount gone.
    mounts_path is a test hook (production always reads
    /proc/mounts).
    """
    import time as _time

    last = ""
    entries = 0
    has_root = False
    for attempt in (1, 2):
        try:
            um = subprocess.run(
                ["umount", mp], capture_output=True, text=True, check=False
            )
        except OSError as exc:
            last = f"spawn failed: {exc}"
            break
        if um.returncode == 0:
            last = ""
            break
        last = (um.stderr or "").strip()[:160]
        _time.sleep(1)
    if last:
        with contextlib.suppress(OSError):
            subprocess.run(
                ["umount", "-l", mp], capture_output=True, text=True, check=False
            )
    try:
        with open(mounts_path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 2:
                    continue
                entries += 1
                if parts[1] == "/":
                    has_root = True
                if len(parts) >= 2 and parts[1] == mp:
                    return (
                        False,
                        f"umount FAILED (residual rw topmount at {mp} — slot writable; last: {last})",
                    )
    except OSError:
        # The residue cannot be proven gone — without the mounts table
        # the unmount is unverifiable, which is loud, not success.
        return (False, f"umount unverifiable ({mounts_path} unreadable; last: {last})")
    # Review 11, item-4 + review 12, item-5: the gone-proof ("mp not
    # listed") needs a readable table WITH entries AND the / root
    # entry as its premise — an empty table, or a table with no /
    # (garbage single line, truncated read), proves nothing. A failed
    # umount over such a table used to read as "gone". Unverifiable is
    # loud, never success.
    if entries == 0:
        return (
            False,
            f"umount unverifiable ({mounts_path} empty — no entries parsed; last: {last})",
        )
    if not has_root:
        return (
            False,
            f"umount unverifiable ({mounts_path} has no / entry — table unparseable; last: {last})",
        )
    if last:
        return (True, f"umount needed lazy fallback ({last})")
    return (True, "")


def _tz_direct_rewrite(
    link: str, want_link: str, want_target: str, want_tz: str, hook: bool, where: str
) -> tuple[bool, str, bool]:
    """Direct symlink rewrite shared by the quiet/normal paths.

    Returns (ok, note, rebounded). ok=False ONLY when a non-fixture
    (hook=False) rewrite fails — the caller turns it loud (_fail:
    refused + notify + failed receipt). Fixture (hook=True) failures
    degrade to the byte-copy fallback and stay ok=True with a note,
    never touching the real /etc/localtime.

    Success requires the read-back (review 6, item-5): the link is a
    symlink whose target is the declared zoneinfo AND the bytes match.
    A directory at the link path makes os.remove raise (or, via ln,
    would nest inside it) — either way the read-back refuses it, so a
    directory can never count as "fixed".
    """
    _w = f" {where}" if where else ""

    def _verify() -> bool:
        try:
            if not os.path.islink(link):
                return False
            if os.readlink(link) != want_link:
                return False
            with open(link, "rb") as fh:
                current = fh.read()
            with open(want_target, "rb") as fh:
                want = fh.read()
            return current == want
        except OSError:
            return False

    # Review 9, minor-6: refuse a directory at the link path BEFORE
    # touching it — never pollute the path with a nested link. (The
    # read-back below would refuse it anyway; the early refusal names
    # the cause instead of a bare OSError.)
    if os.path.isdir(link) and not os.path.islink(link):
        _dir_note = "link path is a directory (refusing to create a nested link)"
        if not hook:
            return (False, _dir_note, False)
        return (True, f"effective timezone fix failed{_w}: {_dir_note}", False)

    try:
        if os.path.islink(link) or os.path.exists(link):
            os.remove(link)
        os.symlink(want_link, link)
    except OSError as exc:
        if not hook:
            return (False, f"direct rewrite failed: {exc}", False)
        try:
            with open(want_target, "rb") as _src:
                _bytes = _src.read()
            with open(link, "wb") as _dst:
                _dst.write(_bytes)
        except OSError as exc2:
            return (
                True,
                f"effective timezone fix failed{_w}: {exc2} (want {want_tz})",
                False,
            )
        if not _verify():
            return (
                True,
                f"effective timezone copied{_w} but read-back mismatch (want {want_tz})",
                False,
            )
        return (
            True,
            f"effective timezone copied{_w} (fixture fallback): {want_tz}",
            True,
        )
    if not _verify():
        # The rewrite reported success but the effective state is not
        # the declared chain (directory nesting, raced replacement,
        # unreadable bytes) — loud on a real host, never "fixed".
        if not hook:
            return (
                False,
                (
                    "direct rewrite read-back mismatch "
                    f"(link is not {want_link} with matching bytes)"
                ),
                False,
            )
        return (
            True,
            f"effective timezone fix failed{_w}: read-back mismatch (want {want_tz})",
            False,
        )
    return (True, f"effective timezone fixed{_w}: {want_tz}", True)


def _tz_quiet_display_verify(
    receipt: dict, want_tz: str, hook: bool, want_enabled=None
) -> None:
    """Real-host effective-zone check for the link-already-correct run.

    Review 7, item-3: a byte-correct link is not yet success — the
    timedated display must also read back the declared zone. A
    stale/empty display (or an unreadable one) goes through the
    verified nudge (restart + read-back); a nudge failure raises
    RuntimeError, never a success receipt over a stale display.
    Hook runs skip (the scratch link is already verified by the
    direct-rewrite read-back; the host timedated never reads it).
    want_enabled threads the declaration's enabled apps into the
    nudge's re-zone target set (None = all declaration timers).
    """
    if hook:
        return
    try:
        show = subprocess.run(
            [TIMEDATECTL, "show", "-p", "Timezone", "--value"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"effective zone read-back spawn failed ({exc})")
    effective = (show.stdout or "").strip()
    if show.returncode != 0 or effective != want_tz:
        try:
            _tz_nudge_consumers(receipt, want_tz, False, want_enabled)
        except RuntimeError as exc:
            raise RuntimeError(
                f"stale zone display (timedated shows {effective!r}, "
                f"want {want_tz!r}): {exc}"
            )


def _tz_nudge_consumers(
    receipt: dict, want_tz: str, hook: bool, want_enabled=None
) -> None:
    """Restart timedated + re-zone active timers after a TZ repair.

    timedated serves a cached zone until restarted (proven
    2026-12-12), so the restart is load-bearing, not a courtesy —
    the quiet path needs it exactly like the normal path, or a
    repaired link keeps displaying the old zone with no signal.

    Verified, not fire-and-forget, on a REAL host (hook=False;
    review 6, item-4): the try-restart rc is checked, the effective
    zone is read back through timedatectl and must equal the declared
    zone (a stale or empty display is a failure), and timer re-zones
    that fail are loud. Every failure raises RuntimeError (never
    OSError: spawn failures are wrapped) — the caller fails loud.

    Re-zone targets (review 9, item-1; review 11, item-1) are every
    wall-clock timer from _tz_rezone_targets() — declaration timers
    for the enabled apps plus the image-bundled static wall-clock
    timers (zfs-snapshot-*, monthly-report, led) plus the
    distro-bundled wall-clock targets (fstrim, dpkg-db-backup,
    e2scrub_all, apt-daily*, mdcheck_*, podman-auto-update: listed
    whether enabled or not, the probe makes over-listing safe) —
    merged with the runtime *.wants-wide discovery, so a timer
    enabled through any wants entity (timers.target.wants,
    mdmonitor.service.wants, vendor /usr/lib links, ...) is re-armed
    even when no hardcoded list names it. want_enabled carries the
    declaration's enabled apps (None = all declaration timers, the
    direct-helper-test shape). Monotonic-only timers
    (tempmon, tmpfiles-clean: no OnCalendar) are excluded by decision,
    documented in _TZ_MONOTONIC_ONLY_TIMERS.

    On a HOOK run (fixtures/seeded persists) the repaired link is a
    scratch file the host's timedated never reads, so a host zone
    read-back would be a false positive — the nudge stays best-effort
    (review-5 behavior, failures suppressed): the scratch link itself
    is already verified by the direct-rewrite read-back.

    Review 8, item-3 + review 9, item-2 + review 14, item-2: the
    pending re-zone record. A nudge that fails AFTER the display
    read-back (timer probe/restart) must be retried on the next run
    even though the link + display already read correct — and a nudge
    that fails IN the enablement scan itself must be retried too (a
    scan failure with no marker would leave the next run
    link-ok+display-ok+pending-absent: a success receipt over
    old-schedule timers). The pending file is therefore written on
    real-host entry BEFORE the targets scan, and cleared only on full
    success (display + all timer re-zones); link-ok runs with a
    pending entry force the nudge instead of skipping it. The write
    itself is loud (a suppressed write would let the next run ride
    the old schedule with no retry marker), and the read side is
    existence-based via lstat (a corrupt/null/unreadable/dangling
    marker still forces the re-zone). Review 10, item-5: the write
    fsyncs loudly (data AND dir), the clear is loud too, and a
    directory at the marker path is self-healed (rmtree). The hook
    branch is decided BEFORE the scan so a scan failure stays
    best-effort there (suppressed), never loud.
    """
    if hook:
        try:
            _discovered_hook = _tz_wants_timer_names()
            targets = _tz_rezone_targets(want_enabled, _discovered_hook)
            # Addendum16, item-1 (best-effort here): a post-deploy
            # drop-in that wall-clock-ifies a monotonic timer must
            # still ride even the hook nudge (no discovery shortcut:
            # every monotonic timer is inspected unconditionally).
            with contextlib.suppress(RuntimeError, OSError):
                for _m in sorted(_tz_wallclockified_monotonic()):
                    if _m not in targets:
                        targets.append(_m)
        except (RuntimeError, OSError):
            # Review 14, item-2: an unreadable enablement table must
            # not turn a scratch-link hook run loud — fall back to the
            # hardcoded targets (still best-effort below).
            targets = _tz_rezone_targets(want_enabled, set())
        with contextlib.suppress(RuntimeError, OSError):
            subprocess.run(
                [SYSTEMCTL, "try-restart", "systemd-timedated.service"],
                capture_output=True,
                check=False,
            )
        for _unit in targets:
            with contextlib.suppress(RuntimeError, OSError):
                probe = subprocess.run(
                    [SYSTEMCTL, "is-active", "--quiet", _unit],
                    capture_output=True,
                    check=False,
                )
                if probe.returncode == 0:
                    subprocess.run(
                        [SYSTEMCTL, "restart", _unit],
                        capture_output=True,
                        check=False,
                    )
        receipt["notes"].append("hook nudge best-effort (host zone not re-read)")
        return
    # Real-host entry owns the pending record from here on: the write
    # lands BEFORE the enablement scan (review 14, item-2), so a scan
    # failure still leaves the retry marker behind. An unwritable
    # record is loud — suppressing it would let the next run succeed
    # over the old schedule with no retry marker. The write fsyncs
    # loudly (data AND dir; review 10, item-5).
    _tz_rezone_pending_write(want_tz)
    _discovered = _tz_wants_timer_names()
    targets = _tz_rezone_targets(want_enabled, _discovered)
    # Addendum16, item-1: a post-deploy drop-in (<unit>.d,
    # dash-prefix, type-wide timer.d) can wall-clock-ify a
    # monotonic-excluded timer — re-arm it instead of stranding it
    # (inspected unconditionally: no discovery shortcut).
    for _m in sorted(_tz_wallclockified_monotonic()):
        if _m not in targets:
            targets.append(_m)
            receipt["notes"].append(
                f"monotonic {_m} wall-clock-ified by drop-in, re-zoned"
            )
    try:
        proc = subprocess.run(
            [SYSTEMCTL, "try-restart", "systemd-timedated.service"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"timedated restart spawn failed: {exc}")
    if proc.returncode != 0:
        raise RuntimeError(
            f"timedated restart failed (rc={proc.returncode}): "
            f"{(proc.stderr or '').strip()[:160]}"
        )
    try:
        show = subprocess.run(
            [TIMEDATECTL, "show", "-p", "Timezone", "--value"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"effective zone read-back spawn failed: {exc}")
    effective = (show.stdout or "").strip()
    if show.returncode != 0 or effective != want_tz:
        raise RuntimeError(
            "effective zone read-back mismatch: "
            f"timedated shows {effective!r}, want {want_tz!r}"
        )
    for _unit in targets:
        try:
            probe = subprocess.run(
                [SYSTEMCTL, "is-active", "--quiet", _unit],
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            raise RuntimeError(f"timer {_unit} probe spawn failed: {exc}")
        # Review 7, item-3: only rc 0 (active → re-zone) and rc
        # 3 (inactive) / 4 (no such unit) are answerable. Any other
        # rc (1 failed, 2 incompatible, D-Bus down, …) is unknown
        # timer state — loud, never a silent skip over a timer that
        # may be running on the old schedule.
        if probe.returncode == 0:
            try:
                restarted = subprocess.run(
                    [SYSTEMCTL, "restart", _unit],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as exc:
                raise RuntimeError(f"re-zone {_unit} spawn failed: {exc}")
            if restarted.returncode != 0:
                raise RuntimeError(
                    f"re-zone {_unit} failed (rc={restarted.returncode}): "
                    f"{(restarted.stderr or '').strip()[:160]}"
                )
            receipt["notes"].append(f"timer re-zoned: {_unit}")
        elif probe.returncode in (3, 4):
            # Review 15, item-3: a static timer that is inactive or
            # absent can never fire its wall-clock schedule — skipping
            # it would strand snapshots/reports silently. Fail loud
            # (masked reads here too: masked is-active is non-zero,
            # and the is-enabled check below names it).
            if _unit in _TZ_STATIC_WALLCLOCK_TIMERS:
                _mask_note = ""
                try:
                    _en = subprocess.run(
                        [SYSTEMCTL, "is-enabled", _unit],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if "masked" in ((_en.stdout or "") + (_en.stderr or "")):
                        _mask_note = " (masked)"
                except OSError:
                    pass
                raise RuntimeError(
                    f"static timer {_unit} not active{_mask_note} "
                    f"(is-active rc={probe.returncode}): snapshots/reports "
                    "would stop with no signal"
                )
            continue
        else:
            raise RuntimeError(
                f"timer {_unit} probe unexpected rc={probe.returncode}: "
                f"{(probe.stderr or '').strip()[:160]}"
            )
    # Full success (display + every timer re-zone): the retry marker
    # is cleared — loudly (review 10, item-5: a silent drop would
    # strand the retry with no signal) with directory-marker
    # self-heal. Any raise above leaves it behind for the next run.
    _heal_note = _tz_rezone_pending_clear()
    if _heal_note:
        receipt["notes"].append(_heal_note)


def prune_oldest_first(
    run: callable,
    usage_pct: callable,
    threshold: int,
    receipt_notes: list,
) -> str | None:
    """Delete dangling images oldest-first until the store recovers below
    the threshold. Returns None on success, or an error string (loud:
    the caller fails the converge, never reports a pressured host as
    healthy). The recovery check runs after EVERY removal: a receipt that
    claims pressure must describe a store that is still pressured.
    `run` executes argv (raising RuntimeError on failure) so fixtures
    can drive the loop without podman; `usage_pct` reports the current
    store usage percent.
    """
    try:
        listed = run(
            [
                "images",
                "--filter",
                "dangling=true",
                "--format",
                "{{.ID}} {{.CreatedAt}}",
            ],
            "list dangling",
        )
    except RuntimeError as exc:
        return f"prune: cannot list dangling images ({exc})"
    rows = sorted(
        (line.split(None, 1) for line in listed.splitlines() if line.split()),
        key=lambda parts: parts[1] if len(parts) > 1 else "",
    )
    receipt_notes.append(
        "dangling images (oldest first): "
        + "; ".join(" ".join(parts) for parts in rows)
    )
    # Oldest-unused-first is the mechanism, not the listing: delete one
    # image at a time from the oldest, so a receipt that claims "oldest
    # first" describes the deletion order (a blanket `image prune -f`
    # would delete newest-first-or-arbitrary while claiming otherwise).
    for parts in rows:
        image_id = parts[0]
        try:
            run(["rmi", image_id], f"prune {image_id}")
        except RuntimeError as exc:
            return f"prune: image prune failed ({exc})"
        receipt_notes.append(f"pruned oldest-unused: {image_id}")
        # Stop as soon as the store recovers: deleting every dangling
        # image when the first removal already cleared the pressure
        # destroys the local image cache for no reason. An unreadable
        # usage is also a stop (never a drain-everything): without a
        # reading there is no proof the pressure persists.
        pct = usage_pct()
        if pct is None:
            receipt_notes.append("store usage unreadable during prune; stopping")
            break
        if pct < threshold:
            note = f"store recovered to {pct}% < {threshold}%; stopping prune"
            receipt_notes.append(note)
            break
    return None


def _prune_under_pressure(data: dict, receipt: dict, _fail: callable) -> int | None:
    """Prune entry for _converge: checks pressure, delegates the loop to
    prune_oldest_first, fails loudly on errors. Returns None on the loud
    failure path (the caller already returned), else 0."""
    # PM-6: prune failures are LOUD (receipt refused + notify + nonzero
    # exit), never a quiet note on a success receipt. A host that cannot
    # free a pressured store must page the operator, not look healthy.
    pct = store_usage_percent()
    if pct is None:
        receipt["notes"].append("prune skipped (store unreadable)")
        return 0
    threshold = data["prune"]["disk_pressure_threshold_percent"]
    if pct < threshold:
        return 0
    note = f"container store at {pct}% >= {threshold}%; pruning oldest first"
    log(note)
    receipt["notes"].append(note)

    def _run(argv: list[str], what: str) -> str:
        return run_cmd([PODMAN, *argv], what).stdout

    problem = prune_oldest_first(_run, store_usage_percent, threshold, receipt["notes"])
    if problem is not None:
        _fail(problem, "dxp4800 converge failed (image prune)")
        return None
    return 0


if __name__ == "__main__":
    sys.exit(main())
