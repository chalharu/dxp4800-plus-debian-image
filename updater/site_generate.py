"""Renderers: site YAML -> system-persist generation (derivative files).

Each gen_* function takes the validated site doc plus a context and returns
a dict of {relative path: (content_bytes, mode)}. The converger writes the
whole set atomically as one generation. Generation never reads the live
system: pure function of (YAML bytes, user-persist files, image defaults).

Secrets: renderers that need plaintext (notify.env, app env files) call
sops_decrypt() which shells out to the image-shipped sops binary
(command -v sops, else /persist/deploy/tools/bin/sops, else $SOPS_BIN).
The age key is fixed at <user-persist>/secrets/age-key.txt (operator
data, passed via SOPS_AGE_KEY_FILE — never an environment hook).
No sops binary + referenced secrets = loud error (fail-closed); the old
generation stays.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess

SITE_ADMIN_UID = 1600
SOPS_FALLBACK = "/persist/deploy/tools/bin/sops"

_IF_ESCAPE = re.compile(r"[^A-Za-z0-9_.\-]")
_UNSAFE_QUADLET_RE = re.compile(r"[\n\r]")
_UNSAFE_ENV_RE = re.compile(r"[\n\r]")
_SAFE_TIMER_RE = re.compile(r"^[A-Za-z0-9 _\-:/.,*~]+$")
_SAFE_DURATION_RE = re.compile(r"^[0-9]+(s|min|h|d|w)?$")


def _require_safe_timer(value: str, field: str) -> str:
    if _UNSAFE_QUADLET_RE.search(value) or not _SAFE_TIMER_RE.match(value):
        raise RuntimeError(f"{field}: unsafe systemd schedule {value!r}")
    return value


def _require_safe_duration(value: str, field: str) -> str:
    if _UNSAFE_QUADLET_RE.search(value) or not _SAFE_DURATION_RE.match(value.strip()):
        raise RuntimeError(f"{field}: unsafe duration {value!r}")
    return value


def _require_safe_env(key: str, value: str, field: str) -> None:
    if not re.match(r"^[a-z_][a-z0-9_]*$", key, re.IGNORECASE):
        raise RuntimeError(f"{field}: bad env key {key!r}")
    if _UNSAFE_ENV_RE.search(value):
        raise RuntimeError(f"{field}: env value has newline {key!r}")


def sops_binary() -> str | None:
    # PM-8: the SOPS_BIN override is a test hook. On a real host it is
    # ignored unless the operator explicitly opts in with
    # DXP4800_ALLOW_ENV=1, so environment can never redirect the secret
    # decryptor. Priority is the image-bundled binary first (supply
    # chain: pinned upstream bytes verified by SHA256 at build), then
    # PATH (operator tooling), then the legacy deploy fallback.
    bundled = "/usr/bin/sops"
    if os.path.isfile(bundled) and os.access(bundled, os.X_OK):
        return bundled
    if os.environ.get("DXP4800_ALLOW_ENV") == "1":
        override = os.environ.get("SOPS_BIN")
        if override:
            return override
    for directory in os.environ.get("PATH", "").split(":"):
        candidate = os.path.join(directory, "sops")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    if os.path.isfile(SOPS_FALLBACK) and os.access(SOPS_FALLBACK, os.X_OK):
        return SOPS_FALLBACK
    return None


def sops_decrypt_to_dotenv(sops_path: str, user_persist: str = "") -> str:
    """Decrypt a *.sops.yaml to dotenv KEY=VALUE text (values never logged).

    The age key file is a fixed operator-placed path
    (<user-persist>/secrets/age-key.txt), passed to sops via
    SOPS_AGE_KEY_FILE — never an environment hook (PM-8: on a real host
    the decryptor input must not move). `user_persist` is the same root
    the caller renders from; empty means "let sops use its default".
    """
    binary = sops_binary()
    if binary is None:
        raise RuntimeError(
            "sops binary not found (PATH or "
            f"{SOPS_FALLBACK}); cannot render {sops_path}",
        )
    env = dict(os.environ)
    # Never inherit a parent SOPS_AGE_KEY: the decryptor input is the
    # fixed operator-placed key file only (SOPS_AGE_KEY_FILE below).
    # An inherited key variable would let ambient environment override
    # the fixed path's key material.
    env.pop("SOPS_AGE_KEY", None)
    if user_persist:
        # Fixed key path (alpha.14 §2): every decrypt — service, hand,
        # path-driven — uses the same operator-placed key. sops reads
        # SOPS_AGE_KEY_FILE natively; without the file it fail-closes.
        env["SOPS_AGE_KEY_FILE"] = os.path.join(
            user_persist, "secrets", "age-key.txt"
        )
    proc = subprocess.run(
        [binary, "--output-type", "dotenv", "-d", sops_path],
        capture_output=True,
        check=False,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"sops decrypt failed for {sops_path}")
    return proc.stdout


def gen_network(data: dict) -> dict[str, tuple[bytes, int]]:
    out: dict[str, tuple[bytes, int]] = {}
    for name, cfg in data["system"]["network"]["interfaces"].items():
        safe = _IF_ESCAPE.sub("_", name)
        lines = [f"[Match]\nName={name}\n", "\n[Network]\n"]
        if cfg.get("dhcp"):
            lines.append("DHCP=yes\n")
        else:
            lines.append(f"Address={cfg['address']}\n")
            if cfg.get("gateway"):
                lines.append(f"Gateway={cfg['gateway']}\n")
            for server in cfg.get("dns", []):
                lines.append(f"DNS={server}\n")
        lines.append("\n[DHCPv4]\nClientIdentifier=mac\n")
        out[f"network/10-site-{safe}.network"] = (
            "".join(lines).encode(),
            0o644,
        )
    return out


def gen_hostname(data: dict) -> dict[str, tuple[bytes, int]]:
    return {"hostname": ((data["system"]["hostname"] + "\n").encode(), 0o644)}


def gen_userdb(data: dict, user_persist: str) -> dict[str, tuple[bytes, int]]:
    admin = data["system"]["admin"]
    user = admin["user"]
    key_path = os.path.join(user_persist, admin["ssh_key_ref"])
    if not os.path.isfile(key_path):
        raise RuntimeError(f"admin ssh key not found: {admin['ssh_key_ref']}")
    with open(key_path, "rb") as fh:
        key_line = fh.read().decode().strip().splitlines()
    if not key_line or not key_line[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise RuntimeError(f"admin ssh key has no key line: {admin['ssh_key_ref']}")
    record = {
        "userName": user,
        "uid": SITE_ADMIN_UID,
        "gid": SITE_ADMIN_UID,
        "realName": "Site admin (GitOps userdb)",
        "homeDirectory": f"/persist/homes/{user}",
        "shell": "/bin/bash",
        "memberOfGroups": ["sudo"],
        "sshAuthorizedKeys": [key_line[0]],
    }
    blob = json.dumps(record, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(blob.encode()).hexdigest()[:16]
    _ = digest  # name is stable by user; content hash recorded in generation.json
    # Companion group record: the admin's primary gid (== uid) must resolve
    # via getgrgid/initgroups too (id, sudo group checks, ls -l). Without a
    # group record, only the name lookup succeeds and groups stay numeric.
    group_record = {
        "groupName": user,
        "gid": SITE_ADMIN_UID,
        "description": "Site admin primary group (GitOps userdb)",
        "members": [user],
    }
    group_blob = json.dumps(group_record, indent=2, sort_keys=True) + "\n"
    # Filename convention (upstream DropIn design, verified against
    # systemd-userdbd source): by-NAME lookups open <name>.user/.group,
    # but by-ID lookups (getpwuid/getgrgid: id, sudo, ls -l) open
    # <uid>.user/<gid>.group — they never scan file contents. Both
    # spellings must exist with identical content, or UID/GID resolution
    # fails with "you do not exist in the passwd database" while the
    # same user still resolves (and logs in) by name.
    return {
        f"userdb/{user}.user": (blob.encode(), 0o644),
        f"userdb/{SITE_ADMIN_UID}.user": (blob.encode(), 0o644),
        f"userdb/{user}.group": (group_blob.encode(), 0o644),
        f"userdb/{SITE_ADMIN_UID}.group": (group_blob.encode(), 0o644),
    }


def gen_gate(data: dict) -> dict[str, tuple[bytes, int]]:
    pools = " ".join(data["storage"]["pools"])
    content = (
        "# Generated by site-converge from site.yaml (system-persist).\n"
        f'POOLS="{pools}"\n'
    )
    return {"gate/zfs-pools.conf": (content.encode(), 0o644)}


def gen_zram(data: dict) -> dict[str, tuple[bytes, int]]:
    size_mb = data["system"]["zram_size_mb"]
    content = (
        "# Generated by site-converge from site.yaml (system-persist).\n"
        f"ZRAM_SIZE_MB={size_mb}\n"
    )
    return {"defaults/dxp4800-zram": (content.encode(), 0o644)}


def gen_modprobe(data: dict) -> dict[str, tuple[bytes, int]]:
    arc = data["system"]["zfs_arc_max"]
    content = (
        "# Generated by site-converge from site.yaml (system-persist).\n"
        f"options zfs zfs_arc_max={arc}\n"
    )
    return {"modprobe/99-site-zfs.conf": (content.encode(), 0o644)}


# Apps whose secret env file is bind-mounted INTO the container (read by the
# image user, not by root podman): the converger chowns the generated file
# to the image uid (best effort; skipped when not root, e.g. fixtures).
APP_SECRET_UID = {
    "borg": 1730,
}

# Oneshot apps run to completion via podman-run services (static units in
# the image, parameterized by a generated .env); long-running apps are
# rendered as Quadlet .container files (the digest varies per release, so
# the unit itself is generated).
ONESHOT_APPS = ("smart", "borg")
LONG_RUNNING_APPS = ("iscsi", "samba", "versitygw")

STATIC_SERVICE = {
    "smart": "dxp4800-smart-collect.service",
    "borg": "dxp4800-borg-backup.service",
}


def gen_timers(data: dict) -> dict[str, tuple[bytes, int]]:
    out: dict[str, tuple[bytes, int]] = {}
    fetch_cal = _require_safe_timer(data["fetch"]["on_calendar"], "fetch.on_calendar")
    out["timers/dxp4800-site-fetch.timer"] = (
        (
            "[Unit]\nDescription=Pull site snapshot per site.yaml fetch schedule\n"
            "\n[Timer]\n"
            f"OnCalendar={fetch_cal}\n"
            "Persistent=true\n"
            "\n[Install]\nWantedBy=timers.target\n"
        ).encode(),
        0o644,
    )
    enabled = {a["name"] for a in data["apps"] if a.get("enabled")}
    if "smart" in enabled:
        smart = data["maintenance"]["smart"]
        _require_safe_timer(smart["on_calendar"], "maintenance.smart.on_calendar")
        out["timers/dxp4800-smart-collect.timer"] = (
            (
                "[Unit]\nDescription=SMART collection per site.yaml maintenance\n"
                "\n[Timer]\n"
                f"OnCalendar={smart['on_calendar']}\n"
                "Persistent=true\n"
                "\n[Install]\nWantedBy=timers.target\n"
            ).encode(),
            0o644,
        )
        if smart.get("on_boot"):
            # Marker (no YAML parsing in the generator): link the static
            # oneshot service into multi-user.target.wants at boot.
            out["services/dxp4800-smart-collect.boot-want"] = (b"", 0o644)
    if "borg" in enabled:
        backup_cal = data["maintenance"]["backup"]["on_calendar"]
        _require_safe_timer(backup_cal, "maintenance.backup.on_calendar")
        out["timers/dxp4800-borg-backup.timer"] = (
            (
                "[Unit]\nDescription=Borg backup per site.yaml maintenance\n"
                "\n[Timer]\n"
                f"OnCalendar={backup_cal}\n"
                "Persistent=true\n"
                "\n[Install]\nWantedBy=timers.target\n"
            ).encode(),
            0o644,
        )
    scrub_cal = data["maintenance"]["scrub"]["on_calendar"]
    _require_safe_timer(scrub_cal, "maintenance.scrub.on_calendar")
    out["timers/dxp4800-scrub.timer"] = (
        (
            "[Unit]\nDescription=Pool scrub per site.yaml maintenance\n"
            "\n[Timer]\n"
            f"OnCalendar={scrub_cal}\n"
            "Persistent=true\n"
            "\n[Install]\nWantedBy=timers.target\n"
        ).encode(),
        0o644,
    )
    interval = data["maintenance"]["tempmon"]["interval"]
    _require_safe_duration(interval, "maintenance.tempmon.interval")
    out["timers/dxp4800-tempmon.timer"] = (
        (
            "[Unit]\nDescription=Temperature monitor per site.yaml maintenance\n"
            "\n[Timer]\n"
            "OnBootSec=5min\n"
            f"OnUnitActiveSec={interval}\n"
            "Persistent=false\n"
            "\n[Install]\nWantedBy=timers.target\n"
        ).encode(),
        0o644,
    )
    return out


_APP_CONTAINER_TEMPLATE = """\
# Generated by site-converge from site.yaml (system-persist).
[Unit]
Description=Site app {name} (GitOps quadlet)
After=zfs-import-cache.service zfs-mount.service network-online.target
Wants=network-online.target
{requires_mounts_for}[Container]
Image={image}
{container_name}{user}{network_line}{device_lines}{cap_lines}{env_file}{env_lines}{volume_lines}{publish_lines}{exec_line}
[Service]
Restart=always
TimeoutStartSec=120

[Install]
WantedBy=default.target
"""

_APP_EXEC = {
    # Long-running apps only (oneshot apps use static services + .env).
    "iscsi": "/apply.sh",
}

_APP_ENV_FILE = {
    "iscsi": "/run/dxp4800/secrets/iscsi.env",
    "borg": "/run/dxp4800/secrets/borg.env",
    "samba": "/run/dxp4800/secrets/samba.env",
    "versitygw": "/run/dxp4800/secrets/versitygw.env",
}

# smb.conf template variables (PUBLIC values only; accounts come from the
# samba.env secrets file via the ServerContainers entrypoint).
_SMB_TEMPLATE_VARS = (
    "SMB_WORKGROUP",
    "SMB_SERVER_STRING",
    "SMB_SHARE_PATH",
    "SMB_SHARE_USERS",
    "SMB_TM_PATH",
    "SMB_TM_USER",
    "SMB_TM_MAX_SIZE",
)

_SMB_TEMPLATE_CANDIDATES = (
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "smb.conf.tmpl"),
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "site-services",
        "samba",
        "smb.conf.tmpl",
    ),
)


def _smb_template() -> str:
    for candidate in _SMB_TEMPLATE_CANDIDATES:
        if os.path.isfile(candidate):
            with open(candidate, encoding="utf-8") as fh:
                return fh.read()
    raise RuntimeError("smb.conf.tmpl not found (image staging or repo tree)")


def render_smb_conf(params: dict) -> bytes:
    # Samba params use host/guest split names (contract §4); the template
    # wants the GUEST paths (container-local) plus the plain SMB strings.
    template = _smb_template()
    mapping = {
        "SMB_WORKGROUP": params.get("workgroup", ""),
        "SMB_SERVER_STRING": params.get("server_string", ""),
        "SMB_SHARE_PATH": params.get("share_guest_path", ""),
        "SMB_SHARE_USERS": params.get("share_users", ""),
        "SMB_TM_PATH": params.get("tm_guest_path", ""),
        "SMB_TM_USER": params.get("tm_user", ""),
        "SMB_TM_MAX_SIZE": params.get("tm_max_size", ""),
    }
    for var, value in mapping.items():
        if not value:
            raise RuntimeError(f"samba enabled but param {var!r} is empty")
    rendered = template
    for var, value in mapping.items():
        rendered = rendered.replace(f"@{var}@", str(value))
    import re as _re

    leftovers = sorted(set(_re.findall(r"@SMB_[A-Z_]+@", rendered)))
    if leftovers:
        raise RuntimeError(f"samba smb.conf has unfilled placeholders: {leftovers}")
    return rendered.encode()


# Contract-driven rendering (alpha.13, docs/app-image-contract.md): the site
# holds only name/image/enabled/params(+secrets_ref). Everything fixed
# (model, user, network, devices, capabilities, volumes, ports, exec)
# comes from tools/tool-images/dxp4800-<name>.app.yaml via app_contract.
# Old config structural keys (volume/exec/user/publish/...) are rejected
# by the schema with a migration hint and never reach this renderer.


def _merged_params(app: dict) -> dict:
    import app_contract

    merged = app_contract.site_defaults(app["name"])
    site_params = app.get("params", {}) or {}
    if not isinstance(site_params, dict):
        raise TypeError(f"apps[{app['name']}].params: must be a map")
    merged.update(site_params)
    return merged


def render_app_quadlet(app: dict) -> str:
    import app_contract

    name = app["name"]
    decl = app_contract.load_declaration(name)
    if decl.get("model") != "service":
        raise RuntimeError(f"apps[{name}]: model {decl.get('model')!r} has no Quadlet")
    merged = _merged_params(app)
    # Re-validate here (defense in depth: the generator never trusts an
    # unvalidated doc; direct render calls in tests hit this too).
    for key, value in merged.items():
        entry = app_contract.declared_param(decl, key)
        if entry is None:
            raise RuntimeError(f"apps[{name}].params: unknown param {key!r}")
        problem = app_contract.validate_param_value(name, entry, value)
        if problem:
            raise RuntimeError(f"apps[{name}].{problem}")
        if isinstance(value, str):
            _require_safe_env(key, value, f"apps[{name}].params")
    network = (decl.get("network") or {}).get("default", "none")
    if network == "none":
        network_line = "Network=none\n"
    elif network == "host":
        network_line = "Network=host\n"
    elif network == "pasta":
        network_line = "Network=pasta\n"
    else:  # pragma: no cover - declaration bug
        raise RuntimeError(f"apps[{name}]: unknown declaration network {network!r}")
    device_lines = ""
    for d in (decl.get("devices") or {}).get("patterns", []) or []:
        if _UNSAFE_QUADLET_RE.search(d) or not (
            re.match(r"^/dev/[A-Za-z0-9_.\-/]+$", d) or "*" in d
        ):
            raise RuntimeError(f"apps[{name}]: unsafe declaration device {d!r}")
        if d.strip() == "*" or ".." in d:
            raise RuntimeError(f"apps[{name}]: glob bypass {d!r}")
        device_lines += f"AddDevice={d}\n"
    caps = decl.get("capabilities_max", []) or []
    if "ALL" in caps:
        raise RuntimeError(f"apps[{name}]: declaration capabilities ALL is forbidden")
    cap_lines = "".join(f"AddCapability={c}\n" for c in caps)
    env_file = ""
    if name in _APP_ENV_FILE and app.get("secrets_ref"):
        env_file = f"EnvironmentFile={_APP_ENV_FILE[name]}\n"
    # Volumes: declaration templates with {{param}} holes filled from the
    # validated params. No raw Volume= string ever comes from the site.
    volume_lines = ""
    for tmpl in decl.get("volumes", []) or []:
        rendered = tmpl
        for hole in sorted(set(re.findall(r"\{\{([a-z_][a-z0-9_]*)\}\}", tmpl))):
            if hole not in merged:
                raise RuntimeError(
                    f"apps[{name}]: volume template needs param {hole!r}"
                )
            replacement = merged[hole]
            if isinstance(replacement, list):
                raise TypeError(
                    f"apps[{name}]: list param {hole!r} cannot fill a volume template"
                )
            rendered = rendered.replace("{{" + hole + "}}", str(replacement))
        if "{{" in rendered or "}}" in rendered:
            raise RuntimeError(f"apps[{name}]: unfilled volume template {tmpl!r}")
        if _UNSAFE_QUADLET_RE.search(rendered):
            raise RuntimeError(f"apps[{name}]: unsafe volume {rendered!r}")
        volume_lines += f"Volume={rendered}\n"
    # RequiresMountsFor: host paths among the merged string params (the
    # guest paths are container-local). samba declares both; the host ones
    # start with /mnt/tank. iscsi needs none (kernel + fixed mounts).
    requires_mounts_for = ""
    if name == "samba":
        hosts = [
            str(merged.get("share_host_path", "")),
            str(merged.get("tm_host_path", "")),
        ]
        hosts = [h for h in hosts if h]
        if hosts:
            requires_mounts_for = f"RequiresMountsFor={' '.join(hosts)}\n"
    user = decl.get("user", "")
    publish = "".join(f"PublishPort={p}\n" for p in decl.get("ports", []) or [])
    exec_line = decl.get("exec", "") or _APP_EXEC.get(name, "")
    env_lines = ""
    for key in sorted(merged):
        value = merged[key]
        if isinstance(value, list):
            if not all(isinstance(v, str) for v in value):
                raise RuntimeError(f"apps[{name}].params: bad list {key!r}")
            env_lines += f"Environment={key}={' '.join(value)}\n"
        elif isinstance(value, bool):
            env_lines += f"Environment={key}={'true' if value else 'false'}\n"
        elif isinstance(value, int):
            env_lines += f"Environment={key}={value}\n"
        else:
            env_lines += f"Environment={key}={value}\n"
    container_name = name
    return _APP_CONTAINER_TEMPLATE.format(
        name=name,
        requires_mounts_for=requires_mounts_for,
        image=app["image"],
        container_name=f"ContainerName={container_name}\n",
        user=f"User={user}\n" if str(user) != "" else "",
        network_line=network_line,
        device_lines=device_lines,
        cap_lines=cap_lines,
        env_file=env_file,
        env_lines=env_lines,
        volume_lines=volume_lines,
        publish_lines=publish,
        exec_line=f"Exec={exec_line}\n" if exec_line else "",
    )


def sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def gen_apps(data: dict, user_persist: str) -> dict[str, tuple[bytes, int]]:
    import app_contract

    out: dict[str, tuple[bytes, int]] = {}
    for app in data["apps"]:
        if not app.get("enabled"):
            continue
        name = app["name"]
        decl = app_contract.load_declaration(name)
        secrets_ref = app.get("secrets_ref")
        if secrets_ref:
            sops_path = os.path.join(user_persist, secrets_ref)
            dotenv = sops_decrypt_to_dotenv(sops_path, user_persist)
            out[f"secrets/{name}.env"] = (dotenv.encode(), 0o600)
        if decl.get("model") == "service" and name in LONG_RUNNING_APPS:
            out[f"quadlets/dxp4800-app-{name}.container"] = (
                render_app_quadlet(app).encode(),
                0o644,
            )
            if name == "samba":
                out["samba/smb.conf"] = (render_smb_conf(_merged_params(app)), 0o644)
        elif decl.get("model") == "job" and name in ONESHOT_APPS:
            # Static oneshot service in the image, parameterized here.
            # Devices/caps/network are declaration-fixed (contract §2);
            # enumeration happens at run time on the host, where zero
            # devices is a LOUD failure (never an empty overwrite).
            networks = (decl.get("network") or {}).get("default", "none")
            dev_globs = " ".join((decl.get("devices") or {}).get("patterns", []) or [])
            caps = " ".join(decl.get("capabilities_max", []) or [])
            lines = [
                "# Generated by site-converge from site.yaml (system-persist).",
                f"IMAGE={sh_quote(app['image'])}",
                f"NETWORK={sh_quote(networks)}",
                f"DEV_GLOBS={sh_quote(dev_globs)}",
                f"CAPS={sh_quote(caps)}",
            ]
            merged = _merged_params(app)
            for key in sorted(merged):
                value = merged[key]
                if isinstance(value, list):
                    flat = " ".join(value)
                    _require_safe_env(key, flat, f"apps[{name}].params")
                    lines.append(f"{key.upper()}={sh_quote(flat)}")
                elif isinstance(value, bool):
                    lines.append(f"{key.upper()}={'true' if value else 'false'}")
                elif isinstance(value, int):
                    lines.append(f"{key.upper()}={value}")
                else:
                    _require_safe_env(key, value, f"apps[{name}].params")
                    lines.append(f"{key.upper()}={sh_quote(value)}")
            if name == "smart":
                smart = data["maintenance"]["smart"]
                lines.append(f"WARN_PENDING={smart['warn_pending']}")
                lines.append(f"WARN_REALLOCATED={smart['warn_reallocated']}")
                lines.append(f"WARN_UNCORRECTABLE={smart['warn_uncorrectable']}")
                lines.append("STATE_DIR=/persist/dxp4800-smart")
            elif name == "borg":
                lines.append("STATE_DIR=/persist/dxp4800-borg")
            out[f"services/{STATIC_SERVICE[name].removesuffix('.service')}.env"] = (
                ("\n".join(lines) + "\n").encode(),
                0o644,
            )
        else:  # pragma: no cover - validator rejects
            raise RuntimeError(f"unknown app {name!r}")
    return out


def gen_notify(data: dict, user_persist: str) -> dict[str, tuple[bytes, int]]:
    sops_path = os.path.join(user_persist, data["notify"]["secrets_ref"])
    dotenv = sops_decrypt_to_dotenv(sops_path, user_persist)
    required = (
        "REPORT_EMAIL_FROM",
        "REPORT_EMAIL_TO",
        "GMAIL_CLIENT_ID",
        "GMAIL_CLIENT_SECRET",
        "GMAIL_REFRESH_TOKEN",
        "LINE_CHANNEL_TOKEN",
        "LINE_NOTIFY_ID",
    )
    keys = {
        line.split("=", 1)[0]
        for line in dotenv.splitlines()
        if "=" in line and not line.startswith("#")
    }
    missing = [k for k in required if k not in keys]
    if missing:
        raise RuntimeError("notify secrets incomplete, missing: " + ", ".join(missing))
    empty = [
        line.split("=", 1)[0]
        for line in dotenv.splitlines()
        if "=" in line
        and not line.startswith("#")
        and not line.split("=", 1)[1].strip()
    ]
    if empty:
        raise RuntimeError("notify secrets has empty values: " + ", ".join(empty))
    return {"secrets/notify.env": (dotenv.encode(), 0o600)}


def gen_timezone(data: dict) -> dict[str, tuple[bytes, int]]:
    """Timezone record (canonical source, revised 2026-12-12).

    The effective zone is enforced from this record on every boot
    (early-config) and every converge via direct-symlink rewrite; on a
    read-only slot through a private top-level btrfs mount (subvolid=5,
    always rw) with flag toggle + read-back verify — /'s mount table is
    never touched, so there is no rw window to restore. A
    declaration-only TZ edit takes effect with no base redeploy and
    v257 timedated keeps displaying via single readlink (bind-mounted
    files show empty — proven 2026-12-11 — so no bind is used).
    The base bake is only the initial value for diskless boots.
    """
    tz = data["system"]["timezone"]
    return {"timezone": ((tz + "\n").encode(), 0o644)}


def gen_mountpoints(data: dict) -> dict[str, tuple[bytes, int]]:
    """Mountpoint directories are declared, not assumed: the converger
    creates them on the host (mkdir -p) and the updater guarantees them in
    fresh slots. The marker records the declared set for auditing."""
    points = data["storage"]["mountpoints"]
    return {
        "mountpoints": (("\n".join(sorted(points)) + "\n").encode(), 0o644),
    }


def gen_keys(data: dict, user_persist: str) -> dict[str, tuple[bytes, int]]:
    """Stage the admin key as keys/<user> (0600).

    sshd reads /run/dxp4800/keys/%u (populated by early boot from here);
    the userdb record carries the same key for userdbctl visibility.
    Single source: system.admin.ssh_key_ref under user-persist.
    Only the first key line is staged (a multi-line file would otherwise
    smuggle extra keys; the userdb record carries the same single line).
    """
    admin = data["system"]["admin"]
    user = admin["user"]
    key_path = os.path.join(user_persist, admin["ssh_key_ref"])
    if not os.path.isfile(key_path):
        raise RuntimeError(f"admin ssh key not found: {admin['ssh_key_ref']}")
    with open(key_path, "rb") as fh:
        blob = fh.read()
    first = ""
    for line in blob.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        first = line
        break
    if not first or not first.startswith(("ssh-", "ecdsa-", "sk-")):
        raise RuntimeError(f"admin ssh key has no key line: {admin['ssh_key_ref']}")
    return {f"keys/{user}": ((first + "\n").encode(), 0o600)}


def gen_maint(data: dict) -> dict[str, tuple[bytes, int]]:
    """Single maintenance threshold file for tempmon/led/report readers."""
    maint = data["maintenance"]
    smart = maint["smart"]
    tempmon = maint["tempmon"]
    lines = [
        "# Generated by site-converge from site.yaml (system-persist).",
        f"TEMP_DRIVE_WARN_C={tempmon['drive_warn_c']}",
        f"TEMP_CPU_WARN_C={tempmon['cpu_warn_c']}",
        f"FAN_MIN_RPM={maint['fan_min_rpm']}",
        f"SMART_WARN_PENDING={smart['warn_pending']}",
        f"SMART_WARN_REALLOCATED={smart['warn_reallocated']}",
        f"SMART_WARN_UNCORRECTABLE={smart['warn_uncorrectable']}",
    ]
    return {
        "services/site-maintenance.env": (("\n".join(lines) + "\n").encode(), 0o644),
    }


def render_all(data: dict, user_persist: str) -> dict[str, tuple[bytes, int]]:
    """Run every renderer. Raises RuntimeError on the first failure."""
    merged: dict[str, tuple[bytes, int]] = {}
    for part in (
        gen_network(data),
        gen_hostname(data),
        gen_timezone(data),
        gen_mountpoints(data),
        gen_userdb(data, user_persist),
        gen_keys(data, user_persist),
        gen_gate(data),
        gen_zram(data),
        gen_modprobe(data),
        gen_maint(data),
        gen_timers(data),
        gen_apps(data, user_persist),
        gen_notify(data, user_persist),
    ):
        for path, value in part.items():
            if path in merged:
                raise RuntimeError(f"renderer collision on {path}")
            merged[path] = value
    return merged


def generation_fingerprint(files: dict[str, tuple[bytes, int]]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        content, mode = files[path]
        digest.update(path.encode())
        digest.update(b"\x00")
        digest.update(oct(mode).encode())
        digest.update(b"\x00")
        digest.update(content)
        digest.update(b"\x00")
    return digest.hexdigest()


def b64_stable_file_list(files: dict[str, tuple[bytes, int]]) -> str:
    names = sorted(files)
    return base64.b64encode("\n".join(names).encode()).decode()
