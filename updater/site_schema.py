"""Canonical site-YAML schema (alpha.13) and validator.

The site YAML is the single source of truth for site values. The updater
(`site_converge.py`) takes only a path to this file, validates it with
`validate()`, and converges the host toward it. Validation is fail-closed:
any error (or any unknown key) aborts the converge with no changes.

Only the standard library plus PyYAML is used (the host image ships
python3-yaml; see builder/mkosi.conf).
"""

from __future__ import annotations

import ipaddress
import re

SCHEMA_VERSION = 1

_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}\*?$")
_POOL_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_RELEASE_RE = re.compile(r"^v\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")
_REF_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")
_DIGEST_RE = re.compile(r"^ghcr\.io/[a-z0-9_.\-]+/[a-z0-9_.\-]+@sha256:[0-9a-f]{64}$")
_CAP_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_TZ_RE = re.compile(r"^[A-Za-z0-9_+\-]+/[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)?$")
_SCHEDULE_SAFE_RE = re.compile(r"^[A-Za-z0-9 _\-:/.,*~]+$")
_CONFIG_KEY_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
_DEVICE_RE = re.compile(r"^/dev/[A-Za-z0-9_.\-/]+$")
_DURATION_RE = re.compile(r"^[0-9]+(s|min|h|d|w)?$")

KNOWN_APPS = ("smart", "iscsi", "borg", "samba", "versitygw")
KNOWN_NETWORKS = ("none", "host", "pasta")
ZERO_DIGEST = "sha256:" + "0" * 64


def _rel_path(value: object, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value:
        errors.append(f"{field}: must be a non-empty relative path")
        return
    if value.startswith(("/", "~")) or ".." in value.split("/"):
        errors.append(f"{field}: must be relative without '..': {value!r}")


def _is_bool(value: object) -> bool:
    # bool is a subclass of int: isinstance(True, int) is True, so gate on
    # exact type. A 0/1 YAML int must never pass as a boolean.
    return type(value) is bool


def _check_schedule(value: object, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field}: non-empty schedule")
        return
    if "\n" in value or "\r" in value:
        errors.append(f"{field}: must not contain newlines")
        return
    if not _SCHEDULE_SAFE_RE.match(value):
        errors.append(f"{field}: unsafe characters for systemd timer: {value!r}")


def _check_duration(value: object, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field}: non-empty duration")
        return
    if "\n" in value or "\r" in value:
        errors.append(f"{field}: must not contain newlines")
        return
    if not _DURATION_RE.match(value.strip()):
        errors.append(f"{field}: must look like 5min/10s/1h: {value!r}")


def _validate_network(interfaces: object, errors: list[str]) -> None:
    if not isinstance(interfaces, dict) or not interfaces:
        errors.append("system.network.interfaces: must be a non-empty map")
        return
    for name, cfg in interfaces.items():
        if not isinstance(name, str) or not _IFNAME_RE.match(name):
            errors.append(f"system.network.interfaces: bad interface name {name!r}")
            continue
        if not isinstance(cfg, dict):
            errors.append(f"system.network.interfaces.{name}: must be a map")
            continue
        allowed = {"dhcp", "address", "gateway", "dns"}
        for key in cfg:
            if key not in allowed:
                errors.append(f"system.network.interfaces.{name}: unknown key {key!r}")
        dhcp = cfg.get("dhcp", False)
        if not _is_bool(dhcp):
            errors.append(f"system.network.interfaces.{name}.dhcp: must be a boolean")
        address = cfg.get("address")
        if dhcp and address:
            errors.append(
                f"system.network.interfaces.{name}: dhcp and address conflict",
            )
        if not dhcp and address is None:
            errors.append(
                f"system.network.interfaces.{name}: need dhcp: true or address",
            )
        if address is not None:
            try:
                ipaddress.ip_interface(address)
            except ValueError:
                errors.append(
                    f"system.network.interfaces.{name}.address: bad CIDR {address!r}",
                )
        gateway = cfg.get("gateway")
        if gateway is not None:
            try:
                ipaddress.ip_address(gateway)
            except ValueError:
                errors.append(
                    f"system.network.interfaces.{name}.gateway: bad IP {gateway!r}",
                )
        dns = cfg.get("dns", [])
        if address is not None and (not isinstance(dns, list) or not dns):
            # Static addresses need explicit DNS; DHCP learns it.
            errors.append(
                f"system.network.interfaces.{name}.dns: need a non-empty list",
            )
        elif isinstance(dns, list):
            for server in dns:
                try:
                    ipaddress.ip_address(server)
                except ValueError:
                    errors.append(
                        f"system.network.interfaces.{name}.dns: bad IP {server!r}",
                    )
        else:
            errors.append(f"system.network.interfaces.{name}.dns: must be a list")


def _validate_apps(apps: object, errors: list[str]) -> None:
    # Contract (alpha.13, docs/app-image-contract.md): the site holds only
    # name/image/enabled/params(+secrets_ref). Network, devices,
    # capabilities and the old config structural keys are declaration-fixed
    # and rejected here with a migration hint.
    import app_contract

    if not isinstance(apps, list):
        errors.append("apps: must be a list")
        return
    seen: set[str] = set()
    for index, app in enumerate(apps):
        where = f"apps[{index}]"
        if not isinstance(app, dict):
            errors.append(f"{where}: must be a map")
            continue
        allowed = {
            "name",
            "image",
            "enabled",
            "params",
            "secrets_ref",
        }
        for key in app:
            if key not in allowed:
                if key in ("network", "devices", "capabilities", "config"):
                    errors.append(
                        f"{where}.{key}: removed (declaration-fixed; "
                        "see docs/app-image-contract.md §4)"
                    )
                else:
                    errors.append(f"{where}: unknown key {key!r}")
        name = app.get("name")
        if name not in KNOWN_APPS:
            errors.append(f"{where}.name: must be one of {list(KNOWN_APPS)}")
        elif name in seen:
            errors.append(f"{where}.name: duplicate app {name!r}")
        else:
            seen.add(name)
        image = app.get("image")
        if not isinstance(image, str) or not _DIGEST_RE.match(image):
            errors.append(f"{where}.image: must be ghcr.io/<org>/<app>@sha256:<64hex>")
        elif ZERO_DIGEST in image and app.get("enabled"):
            errors.append(f"{where}.image: placeholder digest is not deployable")
        elif ZERO_DIGEST in image and not app.get("enabled"):
            # Alpha.14: a disabled app pins no bytes yet (digest unknown
            # until the GHCR mirror lands). The placeholder is accepted as
            # an explicit "not yet pinned" marker — converge renders
            # nothing for a disabled app, so no unpinned bytes can run.
            # Enabling with the placeholder stays refused (fail-closed).
            pass
        else:
            # The declaration owns the repo; the site owns only the digest.
            # An arbitrary GHCR repo (even another dxp4800 image) must never
            # run under this app's declaration-fixed caps/devices.
            try:
                want_repo = (
                    app_contract.expected_image_repo(name)
                    if isinstance(name, str) and name in KNOWN_APPS
                    else ""
                )
            except (RuntimeError, TypeError):
                want_repo = ""
            if want_repo and image.split("@")[0] != want_repo:
                errors.append(
                    f"{where}.image: repo must be {want_repo} "
                    "(declaration-fixed; only the digest is site-settable)"
                )
        if not _is_bool(app.get("enabled")):
            errors.append(f"{where}.enabled: must be a boolean")
        elif app.get("enabled") and isinstance(name, str) and name in KNOWN_APPS:
            # Stubs pin themselves shut (versitygw enableable: false): a
            # stub must never converge onto a placeholder image.
            try:
                decl = app_contract.load_declaration(name)
            except (RuntimeError, TypeError):
                decl = {}
            if isinstance(decl, dict) and decl.get("enableable") is False:
                errors.append(f"{where}.enabled: {name} is a stub and cannot be enabled")
        # Params: only declared names, within bounds, no plaintext secrets.
        if isinstance(name, str) and name in KNOWN_APPS:
            params = app.get("params", {}) or {}
            for problem in app_contract.validate_site_params(name, params):
                errors.append(f"{where}.{problem}")
        secrets_ref = app.get("secrets_ref")
        if secrets_ref is not None:
            if not isinstance(secrets_ref, str) or not secrets_ref.endswith(
                ".sops.yaml",
            ):
                errors.append(f"{where}.secrets_ref: must be a *.sops.yaml reference")
            elif not secrets_ref.startswith("secrets/"):
                # PM-5: the fetcher allowlist carries only secrets/ directly;
                # any other ref would never arrive on the host, so refuse it
                # at validation time instead of converging toward a file
                # pull-GitOps can never deliver.
                errors.append(f"{where}.secrets_ref: must live directly under secrets/")
            elif "/" in secrets_ref[len("secrets/") :]:
                errors.append(
                    f"{where}.secrets_ref: no subdirectories (fetch allowlist)"
                )
            else:
                _rel_path(secrets_ref, f"{where}.secrets_ref", errors)
            if name == "smart":
                errors.append(
                    f"{where}.secrets_ref: smart takes no secrets "
                    "(thresholds live under maintenance.smart)"
                )


def validate(data: object) -> list[str]:
    """Validate decoded site YAML. Returns a list of error strings (empty = OK)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["top level: must be a map"]
    allowed = {
        "schema_version",
        "pause",
        "system",
        "storage",
        "base_image",
        "reboot_policy",
        "fetch",
        "apps",
        "maintenance",
        "notify",
        "prune",
    }
    for key in data:
        if key not in allowed:
            errors.append(f"top level: unknown key {key!r}")
    for key in allowed:
        if key not in data:
            errors.append(f"top level: missing key {key!r}")
    if errors:
        return errors

    if data["schema_version"] != SCHEMA_VERSION:
        errors.append(
            f"schema_version: must be {SCHEMA_VERSION}, got {data['schema_version']!r}",
        )
    if not _is_bool(data["pause"]):
        errors.append("pause: must be a boolean")

    system = data["system"]
    if not isinstance(system, dict):
        errors.append("system: must be a map")
    else:
        for key in system:
            if key not in {
                "hostname",
                "timezone",
                "admin",
                "network",
                "zfs_arc_max",
                "zram_size_mb",
            }:
                errors.append(f"system: unknown key {key!r}")
        hostname = system.get("hostname")
        if not isinstance(hostname, str) or not _HOSTNAME_RE.match(hostname):
            errors.append(
                "system.hostname: must match ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$",
            )
        timezone = system.get("timezone")
        if not isinstance(timezone, str) or not _TZ_RE.match(timezone):
            errors.append("system.timezone: must look like Area/Location")
        admin = system.get("admin")
        if not isinstance(admin, dict):
            errors.append("system.admin: must be a map")
        else:
            for key in admin:
                if key not in {"user", "ssh_key_ref"}:
                    errors.append(f"system.admin: unknown key {key!r}")
            user = admin.get("user")
            if not isinstance(user, str) or not _USER_RE.match(user):
                errors.append("system.admin.user: bad unix name")
            _rel_path(admin.get("ssh_key_ref"), "system.admin.ssh_key_ref", errors)
            # The fetcher allowlist carries exactly one admin key name; any
            # other ref would never arrive, so refuse it here.
            if admin.get("ssh_key_ref") != "admin.pub":
                errors.append(
                    'system.admin.ssh_key_ref: must be "admin.pub" (fetch allowlist)'
                )
        network = system.get("network")
        if not isinstance(network, dict):
            errors.append("system.network: must be a map")
        else:
            for key in network:
                if key != "interfaces":
                    errors.append(f"system.network: unknown key {key!r}")
            _validate_network(network.get("interfaces"), errors)
        for key in ("zfs_arc_max", "zram_size_mb"):
            value = system.get(key)
            if type(value) is not int or value <= 0:
                errors.append(f"system.{key}: must be a positive integer")

    storage = data["storage"]
    if not isinstance(storage, dict):
        errors.append("storage: must be a map")
    else:
        for key in storage:
            if key not in {
                "pools",
                "mountpoints",
                "datasets_ref",
                "snapshot_policy_ref",
            }:
                errors.append(f"storage: unknown key {key!r}")
        pools = storage.get("pools")
        if not isinstance(pools, list) or not all(
            isinstance(p, str) and _POOL_RE.match(p) for p in pools
        ):
            errors.append(
                "storage.pools: need a list of pool names (may be empty: gates nothing)",
            )
        mountpoints = storage.get("mountpoints")
        if (
            not isinstance(mountpoints, list)
            or not mountpoints
            or not all(isinstance(m, str) and m.startswith("/") for m in mountpoints)
        ):
            errors.append("storage.mountpoints: need absolute paths")
        for key in ("datasets_ref", "snapshot_policy_ref"):
            ref = storage.get(key)
            if ref is not None:
                _rel_path(ref, f"storage.{key}", errors)
                # PM-5: the fetcher only carries these fixed data names; an
                # arbitrary ref would never arrive on the host, so refuse it
                # at validation time instead of converging toward a file that
                # pull-GitOps can never deliver. The zfs/ pair matches the
                # private repo layout (zfs/datasets.yaml lives beside the
                # zedlet memo and policy doc); the bare root names are
                # deprecated but still accepted (B-1 transition: an alpha.13
                # declaration carrying root refs must converge on alpha.14
                # code, and a fetched snapshot may still carry root copies
                # until the private repo migrates — refusing either side
                # would open a converge-failure window whatever the merge
                # order). New declarations should use the zfs/ form.
                want_zfs = (
                    "zfs/datasets.yaml" if key == "datasets_ref" else "zfs/snapshot-policy.yaml"
                )
                want_root = (
                    "datasets.yaml" if key == "datasets_ref" else "snapshot-policy.yaml"
                )
                if ref != want_zfs and ref != want_root:
                    errors.append(f"storage.{key}: must be {want_zfs!r} (deprecated {want_root!r} still accepted) (fetch allowlist)")

    base_image = data["base_image"]
    if not isinstance(base_image, dict):
        errors.append("base_image: must be a map")
    else:
        for key in base_image:
            if key not in {"release", "sha256"}:
                errors.append(f"base_image: unknown key {key!r}")
        release = base_image.get("release")
        if not isinstance(release, str) or not _RELEASE_RE.match(release):
            errors.append("base_image.release: must look like v0.1.0-alpha.13")
        pin = base_image.get("sha256")
        if pin is not None and (
            not isinstance(pin, str) or not re.match(r"^[0-9a-f]{64}$", pin)
        ):
            errors.append("base_image.sha256: must be 64 lowercase hex")

    if data["reboot_policy"] not in ("manual", "maintenance-window", "immediate"):
        errors.append("reboot_policy: must be manual, maintenance-window or immediate")

    fetch = data["fetch"]
    if not isinstance(fetch, dict):
        errors.append("fetch: must be a map")
    else:
        for key in fetch:
            if key not in {
                "repo",
                "ref",
                "on_calendar",
                "app_id",
                "client_id",
                "installation_id",
            }:
                errors.append(f"fetch: unknown key {key!r}")
        repo = fetch.get("repo")
        if not isinstance(repo, str) or not _REPO_RE.match(repo):
            errors.append("fetch.repo: must look like owner/name")
        ref = fetch.get("ref")
        if not isinstance(ref, str) or not _REF_RE.match(ref) or not ref:
            errors.append("fetch.ref: must be a non-empty branch or tag")
        on_calendar = fetch.get("on_calendar")
        _check_schedule(on_calendar, "fetch.on_calendar", errors)
        for key in ("app_id", "installation_id"):
            value = fetch.get(key)
            if value is not None and (type(value) is not int or value <= 0):
                errors.append(f"fetch.{key}: must be a positive integer")
        client_id = fetch.get("client_id")
        if client_id is not None and (
            not isinstance(client_id, str) or not client_id.strip()
        ):
            errors.append("fetch.client_id: must be a non-empty string")

    _validate_apps(data["apps"], errors)

    maintenance = data["maintenance"]
    if not isinstance(maintenance, dict):
        errors.append("maintenance: must be a map")
    else:
        for key in maintenance:
            if key not in {"smart", "scrub", "tempmon", "backup", "fan_min_rpm"}:
                errors.append(f"maintenance: unknown key {key!r}")
        smart = maintenance.get("smart")
        if not isinstance(smart, dict):
            errors.append("maintenance.smart: must be a map")
        else:
            for key in smart:
                if key not in {
                    "on_calendar",
                    "on_boot",
                    "warn_pending",
                    "warn_reallocated",
                    "warn_uncorrectable",
                }:
                    errors.append(f"maintenance.smart: unknown key {key!r}")
            _check_schedule(
                smart.get("on_calendar"), "maintenance.smart.on_calendar", errors
            )
            if not _is_bool(smart.get("on_boot")):
                errors.append("maintenance.smart.on_boot: must be a boolean")
            for key in (
                "warn_pending",
                "warn_reallocated",
                "warn_uncorrectable",
            ):
                value = smart.get(key)
                if type(value) is not int or value < 0:
                    errors.append(f"maintenance.smart.{key}: non-negative integer")
        scrub = maintenance.get("scrub")
        if not isinstance(scrub, dict):
            errors.append("maintenance.scrub: must be a map")
        else:
            for key in scrub:
                if key != "on_calendar":
                    errors.append(f"maintenance.scrub: unknown key {key!r}")
            _check_schedule(
                scrub.get("on_calendar"), "maintenance.scrub.on_calendar", errors
            )
        backup = maintenance.get("backup")
        if not isinstance(backup, dict):
            errors.append("maintenance.backup: must be a map")
        else:
            for key in backup:
                if key != "on_calendar":
                    errors.append(f"maintenance.backup: unknown key {key!r}")
            _check_schedule(
                backup.get("on_calendar"), "maintenance.backup.on_calendar", errors
            )
        tempmon = maintenance.get("tempmon")
        if not isinstance(tempmon, dict):
            errors.append("maintenance.tempmon: must be a map")
        else:
            for key in tempmon:
                if key not in {"interval", "drive_warn_c", "cpu_warn_c"}:
                    errors.append(f"maintenance.tempmon: unknown key {key!r}")
            _check_duration(
                tempmon.get("interval"), "maintenance.tempmon.interval", errors
            )
            for key in ("drive_warn_c", "cpu_warn_c"):
                value = tempmon.get(key)
                if type(value) not in (int, float):
                    errors.append(f"maintenance.tempmon.{key}: must be a number")
        fan = maintenance.get("fan_min_rpm")
        if type(fan) is not int or fan < 0:
            errors.append("maintenance.fan_min_rpm: non-negative integer")

    notify = data["notify"]
    if not isinstance(notify, dict):
        errors.append("notify: must be a map")
    else:
        for key in notify:
            if key != "secrets_ref":
                errors.append(f"notify: unknown key {key!r}")
        secrets_ref = notify.get("secrets_ref")
        if not isinstance(secrets_ref, str) or not secrets_ref.endswith(".sops.yaml"):
            errors.append("notify.secrets_ref: must be a *.sops.yaml reference")
        elif not secrets_ref.startswith("secrets/"):
            # PM-5: fetch allowlist carries only secrets/ directly.
            errors.append("notify.secrets_ref: must live directly under secrets/")
        elif "/" in secrets_ref[len("secrets/") :]:
            errors.append("notify.secrets_ref: no subdirectories (fetch allowlist)")
        else:
            _rel_path(secrets_ref, "notify.secrets_ref", errors)

    prune = data["prune"]
    if not isinstance(prune, dict):
        errors.append("prune: must be a map")
    else:
        for key in prune:
            if key != "disk_pressure_threshold_percent":
                errors.append(f"prune: unknown key {key!r}")
        threshold = prune.get("disk_pressure_threshold_percent")
        if type(threshold) is not int or not 1 <= threshold <= 99:
            errors.append("prune.disk_pressure_threshold_percent: integer 1..99")

    return errors


def load_yaml_no_dup(path: str):
    """Load YAML with duplicate-key rejection (fail-closed on dup keys).

    PyYAML silently keeps the last duplicate; a duplicated map key is
    almost always an operator typo that would silently change meaning,
    so refuse it here.
    """
    import yaml

    class _DupLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader, node, deep=False):
        keys: set = set()
        for key_node, _value_node in node.value:
            key = loader.construct_object(key_node, deep=True)
            if key in keys:
                raise ValueError(f"duplicate key: {key!r}")
            keys.add(key)
        return loader.construct_mapping(node, deep)

    _DupLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
    )
    with open(path, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_DupLoader)
