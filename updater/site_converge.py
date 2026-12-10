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
import shutil
import subprocess
import sys
import tempfile
import urllib.request

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import site_generate
import site_schema

USER_PERSIST = os.environ.get("DXP4800_USER_PERSIST", "/persist/user-persist")
SYSTEM_PERSIST = os.environ.get("DXP4800_SYSTEM_PERSIST", "/persist/system-persist")
STATE_DIR = os.environ.get("DXP4800_STATE_DIR", "/persist/dxp4800-converge")
RUN_DIR = os.environ.get("DXP4800_RUN_DIR", "/run")
VERSION_FILE = os.environ.get("DXP4800_IMAGE_VERSION_FILE", "/etc/dxp4800-version")
UPDATE_SH = os.environ.get("DXP4800_UPDATE_SH", "/usr/libexec/dxp4800/site/update-slot")
PODMAN = os.environ.get("DXP4800_PODMAN_BIN", "podman")
SYSTEMCTL = os.environ.get("DXP4800_SYSTEMCTL_BIN", "systemctl")
RELEASE_BASE = os.environ.get(
    "DXP4800_RELEASE_BASE_URL",
    "https://github.com/chalharu/dxp4800-plus-debian-image/releases/download",
)
NO_REBOOT = os.environ.get("DXP4800_NO_REBOOT") == "1"
NOTIFY_SEND = os.environ.get("DXP4800_NOTIFY_SEND", "")

PAUSE_FILE = "dxp4800-converge.pause"
DECLARATION_FILE = "declaration.sha"
APPS_FILE = "apps.json"
PENDING_BASE_FILE = "pending-base.json"
REJECTED_BASE_FILE = "rejected-base.json"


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
    os.replace(tmp, os.path.join(STATE_DIR, name))


def norm_release(value: str | None) -> str | None:
    """Release identity for comparison: one optional leading v is noise."""
    if value is None:
        return None
    value = value.strip()
    value = value.removeprefix("v")
    return value or None


def running_release() -> str | None:
    # Fixture hook first (tests pin the running release; production leaves
    # it unset and the slot os-release decides).
    override = os.environ.get("DXP4800_RUNNING_RELEASE")
    if override:
        return norm_release(override)
    # Slot os-release first: update.sh bakes VERSION_ID=<tarball-ver>.g<gen>
    # (tarball-ver has no v prefix, e.g. 0.1.0-alpha.13). /etc/dxp4800-version
    # is the image-build fallback (IMAGE_VERSION from version.conf).
    try:
        with open("/etc/os-release", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VERSION_ID="):
                    ver = line.split("=", 1)[1].strip().strip("'\n\"")
                    return norm_release(ver.split(".g")[0])
    except OSError:
        pass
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
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    gen_name = f"gen-{stamp}-{meta['yaml_sha'][:12]}"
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
        if os.path.exists(final):
            shutil.rmtree(final)
        os.rename(staging, final)
    finally:
        if os.path.exists(staging):
            shutil.rmtree(staging)
    current = os.path.join(SYSTEM_PERSIST, "current")
    tmp_link = os.path.join(SYSTEM_PERSIST, f".current-{os.getpid()}")
    if os.path.islink(tmp_link) or os.path.exists(tmp_link):
        os.remove(tmp_link)
    os.symlink(gen_name, tmp_link)
    os.replace(tmp_link, current)
    last_good = os.path.join(SYSTEM_PERSIST, "last-good")
    if os.path.islink(last_good) or os.path.exists(last_good):
        os.remove(last_good)
    os.symlink(gen_name, last_good)
    return final


def run_cmd(argv: list[str], what: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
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


def fetch_base_release(release: str, workdir: str) -> tuple[str, str]:
    """Fetch host tarball + SHA256SUMS for a release tag. Returns (tarball, hex)."""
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
    return tarball_path, actual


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
        if proc.returncode != 0:
            return "notify FAILED (recorded, converge unaffected)"
        return "notify sent"
    except (subprocess.SubprocessError, OSError) as exc:
        return f"notify FAILED ({exc}; recorded, converge unaffected)"


def write_receipt(name: str, receipt: dict) -> str:
    receipts = os.path.join(STATE_DIR, "receipts")
    os.makedirs(receipts, exist_ok=True)
    path = os.path.join(receipts, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(receipt, fh, indent=2, sort_keys=True)
        fh.write("\n")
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

    if not os.path.isfile(args.config):
        err(f"config not found: {args.config} (nothing changed)")
        return 2
    try:
        with open(args.config, "rb") as fh:
            raw = fh.read()
        data = yaml.safe_load(raw)
    except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
        err(f"config unreadable: {exc} (nothing changed)")
        return 2

    errors = site_schema.validate(data)
    if errors:
        for item in errors:
            err(f"schema: {item}")
        err("schema validation failed (fail-closed: nothing changed)")
        write_receipt(f"converge-{stamp}-invalid.json", {**receipt, "refused": errors})
        return 2

    yaml_sha = hashlib.sha256(raw).hexdigest()
    receipt["declaration_sha"] = yaml_sha

    if data.get("pause") or os.path.exists(os.path.join(RUN_DIR, PAUSE_FILE)):
        log("paused (config flag or host-local pause file); changing nothing")
        write_receipt(f"converge-{stamp}-paused.json", {**receipt, "notes": ["paused"]})
        return 0

    # Reconcile an in-flight base update: did the gate bless it, or roll back?
    pending = read_state(PENDING_BASE_FILE)
    running = running_release()
    receipt["running_release"] = running
    if isinstance(pending, dict) and pending.get("release"):
        if norm_release(running) == norm_release(pending["release"]):
            receipt["notes"].append(f"base {running} arrived (pending cleared)")
            with contextlib.suppress(OSError):
                os.remove(os.path.join(STATE_DIR, PENDING_BASE_FILE))
        else:
            rejected = {
                "release": pending["release"],
                "declaration_sha": pending.get("declaration_sha"),
                "observed_running": running,
            }
            write_state(REJECTED_BASE_FILE, rejected)
            with contextlib.suppress(OSError):
                os.remove(os.path.join(STATE_DIR, PENDING_BASE_FILE))
            note = (
                f"base {pending['release']} did not bless "
                f"(running {running}); recorded as rejected, "
                "will not retry until the declaration changes"
            )
            log(note)
            receipt["notes"].append(note)
            receipt["refused"].append(f"base {pending['release']}: gate fallback")

    last_decl_state = read_state(DECLARATION_FILE)
    last_decl_sha = (
        last_decl_state.get("sha") if isinstance(last_decl_state, dict) else None
    )
    rejected = read_state(REJECTED_BASE_FILE)
    want_release = data["base_image"]["release"]

    # --- base decision (dispatch happens after the generation swap) ---
    base_action = "none"
    tarball_path = tarball_hex = None
    if norm_release(running) != norm_release(want_release):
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

    # --- apps set (pulls happen after the generation swap) ---
    apps_prev_state = read_state(APPS_FILE)
    apps_prev = (
        apps_prev_state.get("enabled", []) if isinstance(apps_prev_state, dict) else []
    )
    want_enabled = sorted(a["name"] for a in data["apps"] if a.get("enabled"))
    want_images = {a["name"]: a["image"] for a in data["apps"] if a.get("enabled")}

    # --- generate phase (pure; old generation untouched until swap) ---
    try:
        files = site_generate.render_all(data, USER_PERSIST)
    except RuntimeError as exc:
        err(f"generation failed: {exc} (old generation kept)")
        receipt["refused"].append(f"generation: {exc}")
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

    stopped = sorted(set(apps_prev) - set(want_enabled))
    receipt["apps_stop"] = stopped
    receipt["apps_start"] = sorted(set(want_enabled) - set(apps_prev)) + sorted(
        n
        for n in want_enabled
        if any(p.startswith("quadlets/") and n in p for p in changed)
    )

    if args.dry_run:
        log(f"dry-run: {len(changed)} generated file(s) would change")
        for path in changed:
            log(f"  change: {path}")
        if base_action == "deploy":
            log(f"dry-run: would deploy base {want_release} (running {running})")
        for name in want_enabled:
            log(f"dry-run: would pull {name} {want_images[name]}")
        for name in stopped:
            log(f"dry-run: would stop disabled app {name}")
        return 0

    # Fast path: declaration already converged and generation matches.
    if (
        last_decl_sha == yaml_sha
        and not changed
        and base_action == "none"
        and not stopped
        and not receipt["apps_start"]
    ):
        log("no-change converge (declaration already applied)")
        write_receipt(f"converge-{stamp}-nochange.json", receipt)
        return 0

    # --- swap generation, restart only affected services ---
    try:
        meta = {"yaml_sha": yaml_sha, "source": args.config, "fingerprint": fingerprint}
        write_generation(files, meta)
    except OSError as exc:
        err(f"generation swap failed: {exc} (old generation kept)")
        receipt["refused"].append("generation swap failed")
        write_receipt(f"converge-{stamp}-failed.json", receipt)
        return 1

    try:
        unit_changes = any(p.startswith(("quadlets/", "timers/")) for p in changed)
        if unit_changes:
            run_cmd([SYSTEMCTL, "daemon-reload"], "daemon-reload")
        for name in stopped:
            run_cmd(
                [SYSTEMCTL, "stop", f"dxp4800-app-{name}.service"],
                f"stop disabled {name}",
            )
            with contextlib.suppress(RuntimeError):
                run_cmd(
                    [SYSTEMCTL, "disable", f"dxp4800-app-{name}.service"],
                    f"disable {name}",
                )
        for name in receipt["apps_start"]:
            run_cmd(
                [SYSTEMCTL, "enable", f"dxp4800-app-{name}.service"],
                f"enable {name}",
            )
            run_cmd(
                [SYSTEMCTL, "restart", f"dxp4800-app-{name}.service"],
                f"start {name}",
            )
        if any(p.startswith("network/") for p in changed):
            run_cmd(
                [SYSTEMCTL, "restart", "systemd-networkd.service"],
                "restart networkd",
            )
    except RuntimeError as exc:
        err(f"{exc} (generation swapped; service state needs attention)")
        receipt["refused"].append(f"service: {exc}")
        write_receipt(f"converge-{stamp}-failed.json", receipt)
        return 1

    # --- apps pull phase (loud; generation already swapped) ---
    pulled: list[str] = []
    for name in want_enabled:
        try:
            run_cmd([PODMAN, "pull", want_images[name]], f"pull {name}")
            pulled.append(name)
        except (RuntimeError, OSError) as exc:
            err(str(exc))
            receipt["refused"].append(f"app {name}: pull failed")
            write_receipt(f"converge-{stamp}-failed.json", receipt)
            return 1
    receipt["apps_pulled"] = pulled

    # --- dispatch base deploy (slot expand + one-shot; reboot per policy) ---
    reboot_pending = False
    if base_action == "deploy":
        os.makedirs(STATE_DIR, exist_ok=True)
        workdir = tempfile.mkdtemp(prefix="site-converge-base-", dir=STATE_DIR)
        try:
            try:
                tarball_path, tarball_hex = fetch_base_release(want_release, workdir)
            except (RuntimeError, urllib.error.URLError, OSError) as exc:
                err(f"base fetch failed: {exc} (nothing deployed)")
                receipt["refused"].append(f"base {want_release}: fetch failed")
                write_receipt(f"converge-{stamp}-failed.json", receipt)
                return 1
            if not (UPDATE_SH and os.path.isfile(UPDATE_SH)):
                err(f"slot deployer missing: {UPDATE_SH} (nothing deployed)")
                receipt["refused"].append("base: updater missing")
                write_receipt(f"converge-{stamp}-failed.json", receipt)
                return 1
            try:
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
                )
            except RuntimeError as exc:
                err(f"{exc} (slot deploy failed)")
                receipt["refused"].append(f"base {want_release}: slot failed")
                write_receipt(f"converge-{stamp}-failed.json", receipt)
                return 1
            write_state(
                PENDING_BASE_FILE,
                {"release": want_release, "declaration_sha": yaml_sha},
            )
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

    # --- prune images only under disk pressure (capacity, not enablement) ---
    try:
        usage = shutil.disk_usage("/var/lib/containers")
        pct = round(100 * usage.used / usage.total)
        threshold = data["prune"]["disk_pressure_threshold_percent"]
        if pct >= threshold:
            note = f"container store at {pct}% >= {threshold}%; pruning"
            log(note)
            receipt["notes"].append(note)
            run_cmd([PODMAN, "image", "prune", "-f"], "image prune")
    except RuntimeError as exc:
        receipt["notes"].append(f"prune skipped: {exc}")
    except FileNotFoundError:
        receipt["notes"].append("prune skipped (no container store yet)")

    write_state(DECLARATION_FILE, {"sha": yaml_sha})
    write_state(APPS_FILE, {"enabled": want_enabled})
    receipt["notify"] = notify_summary(
        f"dxp4800 converge {stamp}",
        json.dumps(receipt, indent=2, sort_keys=True),
    )
    path = write_receipt(f"converge-{stamp}.json", receipt)
    log(f"converged (receipt {path})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
