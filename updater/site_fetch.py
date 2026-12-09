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
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

API = os.environ.get("DXP4800_GITHUB_API", "https://api.github.com")

# Data-only channel: nothing executable or outside these names ever lands
# in user-persist from the network.
ALLOW_TOP = {"site.yaml", "admin.pub", "datasets.yaml", "snapshot-policy.yaml"}
ALLOW_SECRETS_SUFFIX = ".sops.yaml"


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
        for line in fh:
            line = line.strip()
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
    if site_yaml and os.path.isfile(site_yaml):
        import yaml  # noqa: PLC0415

        with open(site_yaml, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        fetch = data.get("fetch") or {}
        return {
            "repo": str(fetch.get("repo", "")),
            "ref": str(fetch.get("ref", "")),
            "app_id": fetch.get("app_id"),
            "client_id": fetch.get("client_id"),
            "installation_id": fetch.get("installation_id"),
        }
    if os.path.isfile(defaults):
        kv = load_simple_kv(defaults)
        return {
            "repo": kv.get("repo", ""),
            "ref": kv.get("ref", "main"),
            "app_id": kv.get("app_id"),
            "client_id": kv.get("client_id"),
            "installation_id": kv.get("installation_id"),
        }
    return {}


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
        json.dumps({"iat": now - 60, "exp": now + 600, "iss": iss}).encode()
    )
    signing_input = f"{header}.{payload}".encode()
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("JWT signing failed")
    return f"{header}.{payload}.{b64url(proc.stdout)}"


def api_json(method: str, url: str, token: str | None = None,
             payload: dict | None = None) -> dict:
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
    except Exception as exc:  # noqa: BLE001 - redacted surface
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
        with urllib.request.urlopen(req, timeout=300) as resp, open(
            dest, "wb"
        ) as fh:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                fh.write(chunk)
    except Exception as exc:  # noqa: BLE001 - redacted surface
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
        rest = rel[len("secrets/"):]
        if "/" not in rest and rest:
            return rel
    return None


def extract_allowlisted(tarball: str, staging: str) -> list[str]:
    placed: list[str] = []
    with tarfile.open(tarball, "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            dest_rel = allowed_member(member.name)
            if dest_rel is None:
                continue
            dest = os.path.join(staging, dest_rel)
            if not os.path.abspath(dest).startswith(
                os.path.abspath(staging) + os.sep
            ):
                continue
            os.makedirs(os.path.dirname(dest) or staging, exist_ok=True)
            with tar.extractfile(member) as src, open(dest, "wb") as fh:
                assert src is not None
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    fh.write(chunk)
            placed.append(dest_rel)
    return placed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pull the site snapshot.")
    parser.add_argument("--site-yaml",
                        default="/persist/user-persist/site.yaml")
    parser.add_argument("--user-persist", default="/persist/user-persist")
    parser.add_argument("--defaults",
                        default="/etc/dxp4800/site-fetch.defaults")
    args = parser.parse_args(argv)

    try:
        params = load_fetch_params(args.site_yaml, args.defaults)
    except Exception as exc:  # noqa: BLE001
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
    iss = client_id if client_id else (str(app_id) if app_id else "")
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
    try:
        with open(sha_file, encoding="utf-8") as fh:
            recorded = fh.read().strip()
    except OSError:
        recorded = ""
    if recorded == sha:
        log(f"{repo}@{ref} unchanged ({sha[:12]}); nothing to do")
        return 0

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
        for rel in placed:
            dest = os.path.join(args.user_persist, rel)
            os.makedirs(os.path.dirname(dest) or args.user_persist,
                        exist_ok=True)
            mode = 0o600 if rel.startswith("secrets/") else 0o644
            os.replace(os.path.join(staging, rel), dest)
            os.chmod(dest, mode)
        with open(sha_file, "w", encoding="utf-8") as fh:
            fh.write(sha + "\n")
        log(f"{repo}@{ref} -> {sha[:12]} ({len(placed)} data files)")
        return 0
    finally:
        token = ""
        for root, _dirs, files in os.walk(tmpdir):
            for name in files:
                try:
                    os.remove(os.path.join(root, name))
                except OSError:
                    pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
