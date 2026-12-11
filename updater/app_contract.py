"""App-image contract loader and site-params validator (alpha.13).

Canonical declarations: tools/tool-images/dxp4800-<name>.app.yaml
(contract正本 docs/app-image-contract.md). The site YAML holds only
name/image/enabled/params(+secrets_ref); everything fixed (model, user,
network, devices, capabilities, volumes, ports) comes from here.

Only stdlib + PyYAML. Used by site_schema (fail-closed validation),
site_generate (rendering) and the static gate (example in-range proof).
"""

from __future__ import annotations

import os
import re

_CONTRACT_DIR_CANDIDATES = (
    "/usr/libexec/dxp4800/site/app-declarations",
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "tools", "tool-images"
    ),
)

_SECRET_PATTERNS = (
    # Detector pattern, not key material (the static gate excludes this
    # line via the 'detector-pattern' marker below).
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),  # detector-pattern
    re.compile(r"gh[op]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[bap]-"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)

_SECRET_KEY_HINT = re.compile(
    r"(password|passwd|secret|token|private_key|repokey)", re.IGNORECASE
)

_SNAKE_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def contract_dir() -> str:
    for candidate in _CONTRACT_DIR_CANDIDATES:
        if os.path.isdir(candidate):
            return candidate
    return _CONTRACT_DIR_CANDIDATES[0]


def declaration_path(app: str) -> str:
    return os.path.join(contract_dir(), f"dxp4800-{app}.app.yaml")


def load_declaration(app: str):
    """Load and minimally check one app declaration. Raises RuntimeError."""
    import yaml

    path = declaration_path(app)
    if not os.path.isfile(path):
        raise RuntimeError(f"app {app!r}: no declaration at {path}")
    with open(path, encoding="utf-8") as fh:
        decl = yaml.safe_load(fh)
    if not isinstance(decl, dict):
        raise TypeError(f"app {app!r}: declaration is not a map")
    for key in ("app", "model", "user", "network", "params"):
        if key not in decl:
            raise RuntimeError(f"app {app!r}: declaration missing {key!r}")
    if decl["app"] != app:
        raise RuntimeError(f"app {app!r}: declaration app mismatch {decl['app']!r}")
    if decl["model"] not in ("job", "service"):
        raise RuntimeError(f"app {app!r}: bad model {decl['model']!r}")
    return decl


def declared_param(decl: dict, name: str):
    for entry in decl.get("params", []) or []:
        if isinstance(entry, dict) and entry.get("name") == name:
            return entry
    return None


def _looks_like_secret(name: str, value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    for pat in _SECRET_PATTERNS:
        if pat.search(value):
            return (
                f"param {name!r}: looks like committed key material (refuse plaintext)"
            )
    if _SECRET_KEY_HINT.search(name) and len(value) >= 12:
        return f"param {name!r}: secret-sounding name must arrive via secrets_ref, not plaintext"
    if len(value) >= 40 and re.fullmatch(r"[A-Za-z0-9+/=_-]{40,}", value):
        return f"param {name!r}: looks like a committed token (refuse plaintext)"
    return None


def _has_dotdot(value: str) -> bool:
    # Path traversal guard (applies to EVERY string param, not just known
    # path params): a `..` component survives the declaration patterns
    # (`^/mnt/[A-Za-z0-9_./-]+$` allows dots and slashes), so
    # `/mnt/../etc` or `/mnt/tank/../../persist/secrets` would otherwise
    # validate. Reject the component, not the substring: `..` only counts
    # between slashes (a literal `..` inside a filename is still refused —
    # fail-closed beats cleverness for host paths).
    return any(part == ".." for part in value.split("/"))


def expected_image_repo(app: str) -> str:
    """The only GHCR repo the site may pin for this app (declaration-fixed).

    The site holds just the digest; the repo comes from the declaration's
    `image:` ref with the `:tag` stripped. A swapped repo (even another
    dxp4800 image) is rejected at validation, so an arbitrary image can
    never ride the declaration-fixed caps/devices.
    """
    decl = load_declaration(app)
    ref = decl.get("image")
    if not isinstance(ref, str) or "/" not in ref:
        raise RuntimeError(f"app {app!r}: declaration has no image ref")
    return ref.split(":")[0]


def validate_param_value(decl_name: str, entry: dict, value: object) -> str | None:
    """Validate one site param value against its declaration. None = OK."""
    ptype = entry.get("type", "string")
    if ptype == "string":
        if not isinstance(value, str):
            return f"param {entry['name']!r}: must be a string"
    elif ptype == "integer":
        if type(value) is not int:
            return f"param {entry['name']!r}: must be an integer"
        if "min" in entry and value < entry["min"]:
            return f"param {entry['name']!r}: below minimum {entry['min']}"
        if "max" in entry and value > entry["max"]:
            return f"param {entry['name']!r}: above maximum {entry['max']}"
    elif ptype == "boolean":
        if type(value) is not bool:
            return f"param {entry['name']!r}: must be a boolean"
    elif ptype == "string-list":
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return f"param {entry['name']!r}: must be a list of strings"
        item_pat = entry.get("item_pattern")
        if item_pat:
            rx = re.compile(item_pat)
            for item in value:
                if not rx.match(item):
                    return f"param {entry['name']!r}: entry {item!r} outside {item_pat}"
    else:
        return f"param {entry['name']!r}: unknown declaration type {ptype!r}"
    if ptype == "string":
        if "enum" in entry and value not in entry["enum"]:
            return f"param {entry['name']!r}: must be one of {entry['enum']}"
        if "pattern" in entry and not re.match(entry["pattern"], value):
            return f"param {entry['name']!r}: outside {entry['pattern']}"
    if ptype == "string-list" and "enum" in entry:
        bad = [v for v in value if v not in entry["enum"]]
        if bad:
            return f"param {entry['name']!r}: {bad!r} not in {entry['enum']}"
    if isinstance(value, str):
        hit = _looks_like_secret(entry["name"], value)
        if hit:
            return hit
    if isinstance(value, list):
        for item in value:
            hit = _looks_like_secret(entry["name"], item)
            if hit:
                return hit
    # Newlines never survive Quadlet/env rendering.
    needles = (
        [value]
        if isinstance(value, str)
        else (value if isinstance(value, list) else [])
    )
    for needle in needles:
        if isinstance(needle, str) and ("\n" in needle or "\r" in needle):
            return f"param {entry['name']!r}: must not contain newlines"
        # `..` components never survive either: patterns allow dots, so
        # `/mnt/../etc` would otherwise pass as "under /mnt".
        if isinstance(needle, str) and _has_dotdot(needle):
            return f"param {entry['name']!r}: must not contain '..'"
    return None


def validate_site_params(app_name: str, params: object) -> list[str]:
    """Validate a site apps[] params map against the declaration."""
    try:
        decl = load_declaration(app_name)
    except (RuntimeError, TypeError) as exc:
        return [str(exc)]
    errors: list[str] = []
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return [f"apps[{app_name}].params: must be a map"]
    for key in params:
        if not isinstance(key, str) or not _SNAKE_RE.match(key):
            errors.append(f"apps[{app_name}].params: bad key {key!r} (snake_case)")
    for key, value in params.items():
        entry = declared_param(decl, key)
        if entry is None:
            errors.append(
                f"apps[{app_name}].params: unknown param {key!r} "
                f"(declaration allows {[e.get('name') for e in decl.get('params', []) or []]})"
            )
            continue
        problem = validate_param_value(app_name, entry, value)
        if problem:
            errors.append(f"apps[{app_name}].{problem}")
    return errors


def site_defaults(app_name: str) -> dict:
    """Declared defaults for params the site omits."""
    try:
        decl = load_declaration(app_name)
    except RuntimeError:
        return {}
    out: dict = {}
    for entry in decl.get("params", []) or []:
        if isinstance(entry, dict) and "name" in entry and "default" in entry:
            out[entry["name"]] = entry["default"]
    return out
