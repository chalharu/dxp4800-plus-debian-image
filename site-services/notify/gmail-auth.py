#!/usr/bin/env python3
"""Gmail OAuth consent helper (stdlib only, no extra packages).

The site sender (notify-send.py) mails through the Gmail API with the
send-to-self-only `gmail.send.self` scope. This helper gets the operator a refresh
token WITHOUT ever writing a secret to disk:

  Step 1 (operator workstation or the machine):
    gmail-auth.py auth-url --client-id <ID>
  -> prints ONE consent URL (scope gmail.send.self only, access_type=offline,
     prompt=consent so a refresh token is always issued, redirect
     http://localhost, PKCE S256). The PKCE verifier + state are saved
     to a 0600 temp file for step 2 — no secret in that file.

  Step 2 (open the URL, approve, the browser lands on a dead
  http://localhost/?code=...&state=... page — copy the code):
    gmail-auth.py exchange <CODE> --client-id <ID> --client-secret <SECRET>
  -> prints ONLY the refresh token on stdout (paste it straight into
     secrets/notify.sops.yaml on the machine; it never touches a file).
     The client secret comes from an argument or $GMAIL_CLIENT_SECRET
     and is never logged or stored.

Usage:
    gmail-auth.py auth-url --client-id ID [--redirect-uri URI]
        [--state-file PATH]
    gmail-auth.py exchange CODE --client-id ID
        [--client-secret SECRET] [--redirect-uri URI]
        [--state-file PATH] [--token-url URL]
"""

import argparse
import base64
import contextlib
import hashlib
import json
import os
import secrets
import sys
import tempfile
import urllib.parse
import urllib.request

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL_DEFAULT = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/gmail.send.self"
# Self-only by owner decision (2026-12-08): this scope permits sending
# ONLY to the account itself (REPORT_EMAIL_FROM = REPORT_EMAIL_TO).
# Never widen back to gmail.send without asking the owner first.
REDIRECT_DEFAULT = "http://localhost"
STATE_FILE_DEFAULT = os.path.join(tempfile.gettempdir(), "dxp4800-gmail-auth.json")
NET_TIMEOUT = 30


def die(msg, code=2):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def token_url(args):
    return (
        getattr(args, "token_url", None)
        or os.environ.get("GMAIL_TOKEN_URL")
        or os.environ.get("NOTIFY_GMAIL_TOKEN_URL")
        or TOKEN_URL_DEFAULT
    )


def save_state(path, payload):
    """Write the PKCE state file with 0600 (no secrets inside, still private)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, sort_keys=True)
            fh.write("\n")
    except OSError as exc:
        die(f"cannot write state file {path}: {exc}")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        die(f"cannot read state file {path} (run auth-url first): {exc}")
    if not isinstance(data, dict) or not data.get("verifier") or not data.get("state"):
        die(f"state file {path} is incomplete (run auth-url first)")
    return data


def cmd_auth_url(args):
    client_id = args.client_id or os.environ.get("GMAIL_CLIENT_ID")
    if not client_id:
        die("missing --client-id (or $GMAIL_CLIENT_ID)")
    verifier = secrets.token_urlsafe(32)  # 43 chars, RFC 7636 43-128 range
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    state = secrets.token_urlsafe(16)
    save_state(
        args.state_file,
        {
            "client_id": client_id,
            "redirect_uri": args.redirect_uri,
            "verifier": verifier,
            "state": state,
        },
    )
    params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": args.redirect_uri,
            "scope": SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    print(f"{AUTH_URL}?{params}")
    print(
        "open the URL above, approve (gmail.send.self only), then copy the code "
        "from the http://localhost/?code=... page and run: "
        "gmail-auth.py exchange <CODE> --client-id ... --client-secret ...",
        file=sys.stderr,
    )
    return 0


def cmd_exchange(args):
    client_id = args.client_id or os.environ.get("GMAIL_CLIENT_ID")
    client_secret = args.client_secret or os.environ.get("GMAIL_CLIENT_SECRET")
    if not client_id:
        die("missing --client-id (or $GMAIL_CLIENT_ID)")
    if not client_secret:
        die("missing --client-secret (or $GMAIL_CLIENT_SECRET)")
    saved = load_state(args.state_file)
    if saved.get("client_id") != client_id:
        die("client_id differs from the auth-url step (re-run auth-url)")
    if args.state and args.state != saved.get("state"):
        die("state mismatch (possible CSRF — re-run auth-url)")
    form = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": args.code,
            "grant_type": "authorization_code",
            "redirect_uri": args.redirect_uri
            or saved.get("redirect_uri")
            or REDIRECT_DEFAULT,
            "code_verifier": saved["verifier"],
        },
    ).encode("ascii")
    req = urllib.request.Request(
        token_url(args),
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=NET_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        status = getattr(exc, "code", None)
        hint = f" (HTTP {status})" if status else ""
        die(f"token exchange failed{hint} ({type(exc).__name__})", code=1)
    if not isinstance(data, dict) or not data.get("refresh_token"):
        err = data.get("error") if isinstance(data, dict) else None
        die(
            f"no refresh_token issued ({err or 'unknown error'}): "
            "re-run auth-url (prompt=consent is required)",
            code=1,
        )
    # The refresh token goes to STDOUT ONLY: the operator pastes it into
    # sops right away. It is never written to a file and never logged.
    print(data["refresh_token"])
    with contextlib.suppress(OSError):
        # single use: the verifier cannot be replayed
        os.unlink(args.state_file)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_auth = sub.add_parser("auth-url", help="print the consent URL (step 1)")
    p_auth.add_argument("--client-id", default=None)
    p_auth.add_argument("--redirect-uri", default=REDIRECT_DEFAULT)
    p_auth.add_argument("--state-file", default=STATE_FILE_DEFAULT)
    p_ex = sub.add_parser(
        "exchange",
        help="trade a code for the refresh token (step 2)",
    )
    p_ex.add_argument("code")
    p_ex.add_argument("--client-id", default=None)
    p_ex.add_argument("--client-secret", default=None)
    p_ex.add_argument("--redirect-uri", default=None)
    p_ex.add_argument(
        "--state",
        default=None,
        help="verify the state returned with the code",
    )
    p_ex.add_argument("--state-file", default=STATE_FILE_DEFAULT)
    p_ex.add_argument("--token-url", default=None)
    args = parser.parse_args(argv)
    if args.command == "auth-url":
        return cmd_auth_url(args)
    return cmd_exchange(args)


if __name__ == "__main__":
    sys.exit(main())
