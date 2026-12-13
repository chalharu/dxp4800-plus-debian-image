#!/usr/bin/env python3
"""Site snapshot fetcher (pull-GitOps fetch job, public code).

Fetches the private site repo as a GitHub tarball snapshot (no git on the
host) and converges /persist/user-persist toward it. Only data files cross
the channel (allowlist below); the fetcher never installs code, so a
compromised site repo can only change declaration values that still pass
schema validation at converge time.

Usage: site_fetch.py [--site-yaml PATH] [--user-persist DIR] [--defaults PATH]

  --site-yaml    current declaration (default /persist/user-persist/site.yaml);
                 its fetch section (repo/ref/app identity) drives the fetch.
                 Missing file -> fall back to --defaults.
  --defaults     image-shipped fetch defaults
                 (default /etc/dxp4800/site-fetch.defaults). Empty repo means
                 "not configured yet": exit 0 doing nothing (first boot
                 before the operator ports values).
  --user-persist destination root (default /persist/user-persist).

Identity: <user-persist>/secrets/github-app.key (must be 0600/0400, else
refuse). JWT iss prefers fetch.client_id, falls back to fetch.app_id;
installation token via the App API. Token and key material never reach
logs; errors are redacted.

Idempotent: the fetched commit SHA is recorded in .site-sha; an unchanged
SHA exits 0 without touching anything (so the path unit stays silent).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

import yaml

API = os.environ.get("DXP4800_GITHUB_API", "https://api.github.com")
if os.environ.get("DXP4800_ALLOW_ENV") != "1" and "DXP4800_GITHUB_API" in os.environ:
    # PM-8: the API endpoint override is a test hook. On a real host it is
    # ignored unless the operator opts in, so environment can never
    # redirect the token destination.
    API = "https://api.github.com"

# Data-only channel: nothing executable or outside these names ever lands
# in user-persist from the network. The zfs/ pair matches the private repo
# layout (storage.datasets_ref / snapshot_policy_ref). The bare root names
# are legacy: no current snapshot carries them, but they stay allowlisted
# so a previously installed root copy is pruned as repo-deleted instead of
# lingering after the migration (PM-5).
ALLOW_TOP = {
    "site.yaml",
    "admin.pub",
    "zfs/datasets.yaml",
    "zfs/snapshot-policy.yaml",
    "datasets.yaml",
    "snapshot-policy.yaml",
}
ALLOW_SECRETS_SUFFIX = ".sops.yaml"

# Fetch tunables (PM): bounded snapshot size, atomic install.
MAX_TARBALL_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 32


def log(msg: str) -> None:
    print(f"site-fetch: {msg}", flush=True)


def err(msg: str) -> None:
    print(f"site-fetch: error: {msg}", file=sys.stderr, flush=True)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def load_simple_kv(path: str) -> dict:
    """Parse KEY=VALUE-ish defaults (also tolerates 'key: value' lines)."""
    out: dict = {}
    with open(path, encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line and ":" not in line.split("=", 1)[0]:
                key, value = line.split("=", 1)
            elif ":" in line:
                key, value = line.split(":", 1)
            else:
                continue
            out[key.strip()] = value.strip().strip("'\"")
    return out


def load_fetch_params(site_yaml: str | None, defaults: str) -> dict:
    # PM-5: the fetch source is bootstrap data, not the declaration itself.
    # Priority: <user-persist>/fetch.conf (operator-placed, outside the
    # snapshot) wins when present; the declaration's fetch section is the
    # fallback for first-boot compat; the image defaults cover the rest.
    # Reading the declaration to find the declaration is self-referential:
    # a broken site.yaml must never strand the fetcher, so the bootstrap
    # file is authoritative once it exists.
    bootstrap = None
    if site_yaml:
        bootstrap = os.path.join(os.path.dirname(site_yaml), "fetch.conf")
    if bootstrap and os.path.isfile(bootstrap):
        kv = load_simple_kv(bootstrap)
        return {
            "repo": kv.get("repo", ""),
            "ref": kv.get("ref", "main"),
            "app_id": _as_int_or_none(kv.get("app_id")),
            "client_id": kv.get("client_id"),
            "installation_id": _as_int_or_none(kv.get("installation_id")),
            "source": "fetch.conf",
        }
    if site_yaml and os.path.isfile(site_yaml):
        try:
            with open(site_yaml, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
            raise ValueError(f"site YAML unreadable: {exc}")
        if not isinstance(data, dict):
            raise ValueError(f"site YAML top level must be a map: {site_yaml}")
        fetch = data.get("fetch") or {}
        return {
            "repo": str(fetch.get("repo", "")),
            "ref": str(fetch.get("ref", "")) or "main",
            "app_id": fetch.get("app_id"),
            "client_id": fetch.get("client_id"),
            "installation_id": fetch.get("installation_id"),
            "source": "site.yaml",
        }
    if os.path.isfile(defaults):
        kv = load_simple_kv(defaults)
        return {
            "repo": kv.get("repo", ""),
            "ref": kv.get("ref", "main"),
            "app_id": _as_int_or_none(kv.get("app_id")),
            "client_id": kv.get("client_id"),
            "installation_id": _as_int_or_none(kv.get("installation_id")),
            "source": "defaults",
        }
    return {}


def _as_int_or_none(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def check_key(key_path: str) -> None:
    st = os.stat(key_path)
    import stat as statmod

    mode = statmod.S_IMODE(st.st_mode)
    if mode & 0o077:
        raise RuntimeError(f"refusing: key {key_path} is group/other-visible")
    if st.st_size == 0 or st.st_size > 16384:
        raise RuntimeError(f"refusing: key {key_path} has implausible size")


def mint_jwt(key_path: str, iss: str) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = b64url(
        json.dumps({"iat": now - 60, "exp": now + 600, "iss": iss}).encode(),
    )
    signing_input = f"{header}.{payload}".encode()
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("JWT signing failed")
    return f"{header}.{payload}.{b64url(proc.stdout)}"


def api_json(
    method: str,
    url: str,
    token: str | None = None,
    payload: dict | None = None,
) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "dxp4800-site-fetch/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    except Exception as exc:
        raise RuntimeError(f"API request failed: {method} {url}") from exc


def installation_token(jwt: str, installation_id: int) -> str:
    data = api_json(
        "POST",
        f"{API}/app/installations/{installation_id}/access_tokens",
        token=jwt,
    )
    token = data.get("token")
    if not token:
        raise RuntimeError("token endpoint returned no token")
    return str(token)


def resolve_sha(repo: str, ref: str, token: str) -> str:
    data = api_json("GET", f"{API}/repos/{repo}/commits/{ref}", token=token)
    sha = data.get("sha")
    if not sha or len(str(sha)) != 40:
        raise RuntimeError("ref resolution returned no commit SHA")
    return str(sha)


def download_tarball(repo: str, sha: str, token: str, dest: str) -> None:
    req = urllib.request.Request(
        f"{API}/repos/{repo}/tarball/{sha}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.raw",
            "User-Agent": "dxp4800-site-fetch/1.0",
        },
    )
    try:
        total = 0
        with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_TARBALL_BYTES:
                    raise RuntimeError(
                        f"snapshot exceeds {MAX_TARBALL_BYTES} bytes (refusing)"
                    )
                fh.write(chunk)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
    except Exception as exc:
        if isinstance(exc, RuntimeError):
            raise
        raise RuntimeError("snapshot download failed") from exc


def allowed_member(name: str) -> str | None:
    """Map a tarball member to its user-persist destination, or None."""
    parts = name.split("/", 1)
    if len(parts) != 2:
        return None
    rel = parts[1]
    if rel in ALLOW_TOP:
        return rel
    if rel.startswith("secrets/") and rel.endswith(ALLOW_SECRETS_SUFFIX):
        rest = rel[len("secrets/") :]
        if "/" not in rest and rest:
            return rel
    return None


def extract_allowlisted(tarball: str, staging: str) -> list[str]:
    placed: list[str] = []
    total = 0
    with tarfile.open(tarball, "r:*") as tar:
        members = [m for m in tar.getmembers() if m.isfile()]
        if len(members) > MAX_MEMBERS * 4:
            raise RuntimeError("snapshot has too many files (refusing)")
        for member in members:
            dest_rel = allowed_member(member.name)
            if dest_rel is None:
                continue
            if member.size > MAX_MEMBER_BYTES:
                raise RuntimeError(f"snapshot member too large: {dest_rel}")
            total += member.size
            if total > MAX_TARBALL_BYTES:
                raise RuntimeError("snapshot unpacked size exceeds limit (refusing)")
            dest = os.path.join(staging, dest_rel)
            if not os.path.abspath(dest).startswith(os.path.abspath(staging) + os.sep):
                continue
            os.makedirs(os.path.dirname(dest) or staging, exist_ok=True)
            with tar.extractfile(member) as src, open(dest, "wb") as fh:
                assert src is not None
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    fh.write(chunk)
            # Least-privilege staging modes (PM-9): site.yaml is 0600, only
            # root reads the declaration.
            mode = (
                0o600
                if dest_rel == "site.yaml" or dest_rel.startswith("secrets/")
                else 0o644
            )
            os.chmod(dest, mode)
            placed.append(dest_rel)
    return placed


def _fsync_tree(root: str) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                with open(path, "rb") as fh:
                    os.fsync(fh.fileno())
            except OSError:
                pass
        try:
            dirfd = os.open(dirpath, os.O_DIRECTORY)
        except OSError:
            continue
        try:
            os.fsync(dirfd)
        except OSError:
            pass
        finally:
            os.close(dirfd)


def _fetch_notify(subject: str, body: str) -> None:
    # Best-effort fetch failure notice (PB-6): uses the shipped notify-send
    # when present; never fails the fetch (converge stays the decider).
    sender = "/usr/libexec/dxp4800/notify-send"
    if not (os.path.isfile(sender) and os.access(sender, os.X_OK)):
        return
    try:
        subprocess.run(
            [sender, "send", "--subject", subject],
            input=body.encode(),
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        pass


def _file_sha256(path: str) -> str | None:
    import hashlib as _hashlib

    try:
        digest = _hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _read_manifest(manifest_file: str) -> dict:
    try:
        with open(manifest_file, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def _snapshot_incomplete(user_persist: str, manifest_file: str) -> bool:
    """True when installed files are missing or hashed differently (PM-5)."""
    manifest = _read_manifest(manifest_file)
    files = manifest.get("files", {})
    if not isinstance(files, dict) or not files:
        # No manifest (pre-manifest install): verify at least site.yaml.
        return not os.path.isfile(os.path.join(user_persist, "site.yaml"))
    for rel, want in files.items():
        if not isinstance(rel, str) or "/" in rel and rel.startswith("/"):
            return True
        if _file_sha256(os.path.join(user_persist, rel)) != want:
            return True
    return False


def _write_manifest(manifest_file: str, placed: list[str], user_persist: str) -> None:
    files = {}
    for rel in placed:
        digest = _file_sha256(os.path.join(user_persist, rel))
        if digest is not None:
            files[rel] = digest
    tmp = manifest_file + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"files": files}, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, manifest_file)
    except OSError:
        with contextlib.suppress(OSError):
            os.remove(tmp)


def _prune_snapshot_gone(
    user_persist: str, manifest_file: str, placed: set[str]
) -> None:
    """Remove previously installed snapshot files the repo deleted (PM-5).

    A deleted admin key or secret must not linger: the old file would keep
    authorizing (or decrypting) after the operator removed it upstream.
    Only files the manifest recorded are candidates — never operator
    key material (github-app.key is outside the allowlist and untracked).
    """
    manifest = _read_manifest(manifest_file)
    files = manifest.get("files", {})
    if not isinstance(files, dict):
        return
    for rel in sorted(files):
        if rel in placed:
            continue
        if allowed_member("x/" + rel) is None:
            continue
        if rel == "site.yaml":
            # The snapshot without site.yaml is rejected before install;
            # reaching here means this run carries it, so never delete it.
            continue
        with contextlib.suppress(OSError):
            os.remove(os.path.join(user_persist, rel))
            log(f"removed repo-deleted file: {rel}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pull the site snapshot.")
    parser.add_argument("--site-yaml", default="/persist/user-persist/site.yaml")
    parser.add_argument("--user-persist", default="/persist/user-persist")
    parser.add_argument("--defaults", default="/etc/dxp4800/site-fetch.defaults")
    # PM-8: the state-dir override is a test hook (fixtures point at a
    # temp dir with DXP4800_ALLOW_ENV=1). On a real host the lock lives at
    # the fixed path — environment can never move the shared lock.
    _allow_env = os.environ.get("DXP4800_ALLOW_ENV") == "1"
    parser.add_argument(
        "--state-dir",
        default=(
            os.environ.get("DXP4800_STATE_DIR", "/persist/dxp4800-converge")
            if _allow_env
            else "/persist/dxp4800-converge"
        ),
        help="converge state dir (lock shared with the converger)",
    )
    args = parser.parse_args(argv)

    # PB-4: the install runs under the converge lock. A converge that reads
    # the declaration mid-install could otherwise mix a half-old/half-new
    # snapshot (new secrets + old site.yaml or vice versa).
    lockfh = _acquire_converge_lock(args.state_dir)
    if lockfh is None:
        err("converge lock busy (converge in progress); fetch deferred to next tick")
        return 1
    try:
        return _fetch(args)
    finally:
        try:
            lockfh.close()
        except OSError:
            pass


def _acquire_converge_lock(state_dir: str):
    import fcntl
    import time

    try:
        os.makedirs(state_dir, exist_ok=True)
    except OSError:
        return None
    try:
        # Held open past return (the lock lives as long as the process holds
        # the fd); closed by the caller in main's finally.
        fh = open(os.path.join(state_dir, "converge.lock"), "w", encoding="utf-8")  # noqa: SIM115
    except OSError:
        return None
    deadline = time.monotonic() + 30
    while True:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fh
        except OSError:
            pass
        if time.monotonic() >= deadline:
            try:
                fh.close()
            except OSError:
                pass
            return None
        time.sleep(1)


def _fetch(args) -> int:

    try:
        params = load_fetch_params(args.site_yaml, args.defaults)
    except (yaml.YAMLError, UnicodeDecodeError, OSError, ValueError) as exc:
        err(f"cannot read fetch params: {exc}")
        return 1
    repo = str(params.get("repo") or "")
    ref = str(params.get("ref") or "main")
    if not repo:
        log("no repo configured (first boot before operator setup); idle")
        return 0

    installation_id = params.get("installation_id")
    try:
        installation_id = int(installation_id)
    except (TypeError, ValueError):
        err("fetch.installation_id must be numeric (nothing changed)")
        return 1
    client_id = str(params.get("client_id") or "")
    app_id = params.get("app_id")
    iss = client_id or str(app_id or "")
    if not iss:
        err("fetch needs client_id or app_id (nothing changed)")
        return 1

    key_path = os.path.join(args.user_persist, "secrets", "github-app.key")
    if not os.path.isfile(key_path):
        err(f"missing {key_path} (operator places it; nothing changed)")
        return 1
    try:
        check_key(key_path)
        jwt = mint_jwt(key_path, iss)
        try:
            token = installation_token(jwt, installation_id)
        finally:
            jwt = ""
        sha = resolve_sha(repo, ref, token)
    except RuntimeError as exc:
        err(f"{exc} (nothing changed)")
        return 1

    sha_file = os.path.join(args.user_persist, ".site-sha")
    manifest_file = os.path.join(args.user_persist, ".site-files")
    try:
        with open(sha_file, encoding="utf-8") as fh:
            recorded = fh.read().strip()
    except OSError:
        recorded = ""
    if recorded == sha and not _snapshot_incomplete(args.user_persist, manifest_file):
        log(f"{repo}@{ref} unchanged ({sha[:12]}); nothing to do")
        return 0
    if recorded == sha:
        # PM-5: the SHA matches but local files are missing or their
        # hashes drifted (hand edit, disk fault, partial install): the
        # "unchanged" fast path would leave the damage unrepaired
        # forever. Re-download and reinstall below.
        log(f"{repo}@{ref} SHA matches but local files need repair; re-fetching")

    tmpdir = tempfile.mkdtemp(prefix="site-fetch-", dir=args.user_persist)
    try:
        tarball = os.path.join(tmpdir, "snapshot.tar.gz")
        try:
            download_tarball(repo, sha, token, tarball)
        except RuntimeError as exc:
            err(f"{exc} (nothing changed)")
            return 1
        staging = os.path.join(tmpdir, "staging")
        os.makedirs(staging)
        placed = extract_allowlisted(tarball, staging)
        if "site.yaml" not in placed:
            err("snapshot has no site.yaml at top level (nothing changed)")
            return 1
        # PB-4: validate the fetched declaration BEFORE it replaces the
        # live one. A broken commit must never destroy the last-known-good
        # site.yaml; keep the old file and report loudly instead.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        staged_yaml = os.path.join(staging, "site.yaml")
        staged_data = None
        try:
            import site_schema as _schema

            try:
                staged_data = _schema.load_yaml_no_dup(staged_yaml)
            except ValueError as exc:
                err(
                    f"fetched site.yaml duplicate key: {exc} (keeping live declaration)"
                )
                _fetch_notify(
                    "dxp4800 fetch rejected invalid declaration",
                    f"{repo}@{ref} -> {sha[:12]} duplicate key",
                )
                return 1
            except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
                # PB-4: a syntax-broken YAML raises here (not ValueError).
                # Old kept + notify, like every other rejection.
                err(f"fetched site.yaml unreadable: {exc} (keeping live declaration)")
                _fetch_notify(
                    "dxp4800 fetch rejected unreadable declaration",
                    f"{repo}@{ref} -> {sha[:12]} does not parse",
                )
                return 1
            schema_errors = _schema.validate(staged_data)
            if schema_errors:
                for item in schema_errors:
                    err(f"fetched site.yaml schema: {item}")
                err("fetched declaration invalid (keeping live declaration)")
                _fetch_notify(
                    "dxp4800 fetch rejected invalid declaration",
                    f"{repo}@{ref} -> {sha[:12]} failed schema validation",
                )
                return 1
        except ImportError:
            # Image without the schema module next to the fetcher: fall back
            # to a parse check so a truncated YAML can never replace the live one.
            try:
                with open(staged_yaml, encoding="utf-8") as fh:
                    parsed = yaml.safe_load(fh)
                if not isinstance(parsed, dict):
                    err("fetched site.yaml is not a map (keeping live declaration)")
                    return 1
            except (yaml.YAMLError, UnicodeDecodeError, OSError) as exc:
                err(f"fetched site.yaml unreadable: {exc} (keeping live declaration)")
                _fetch_notify(
                    "dxp4800 fetch rejected unreadable declaration",
                    f"{repo}@{ref} -> {sha[:12]} does not parse",
                )
                return 1
        # Atomic multi-file install (PB-4): fsync staging, rename every file
        # with site.yaml LAST (the path unit fires on it, so everything else
        # is already in place when converge reads the new declaration), and
        # only after ALL renames succeed does the SHA advance. Files the
        # snapshot no longer carries are removed via the manifest (PM-5: a
        # deleted admin key or secret must not linger on the host); key
        # material outside the allowlist is never touched.
        _fsync_tree(staging)
        ordered = [rel for rel in placed if rel != "site.yaml"] + (
            ["site.yaml"] if "site.yaml" in placed else []
        )
        for rel in ordered:
            dest = os.path.join(args.user_persist, rel)
            os.makedirs(os.path.dirname(dest) or args.user_persist, exist_ok=True)
            os.replace(os.path.join(staging, rel), dest)
        _prune_snapshot_gone(args.user_persist, manifest_file, set(placed))
        _write_manifest(manifest_file, placed, args.user_persist)
        try:
            dirfd = os.open(args.user_persist, os.O_DIRECTORY)
        except OSError:
            dirfd = -1
        if dirfd >= 0:
            try:
                os.fsync(dirfd)
            except OSError:
                pass
            finally:
                os.close(dirfd)
        tmp_sha = os.path.join(args.user_persist, ".site-sha.tmp")
        with open(tmp_sha, "w", encoding="utf-8") as fh:
            fh.write(sha + "\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_sha, sha_file)
        log(f"{repo}@{ref} -> {sha[:12]} ({len(placed)} data files)")
        return 0
    finally:
        token = ""
        import shutil as _shutil

        with contextlib.suppress(OSError):
            _shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
