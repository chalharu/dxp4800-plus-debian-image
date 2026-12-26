#!/usr/bin/env bash
# dxp4800-versitygw -- the site's S3 endpoint (Versity Gateway, posix backend).
#
# The gateway translates S3 to the existing tank mirror target: top-level
# subdirectories of the data dir are buckets (the 8 minio-mirrored bucket
# names land there at cutover; no migration or re-copy happens here).
# TLS terminates here on :443 with the lego-published per-app bundle
# (/tls-le/versitygw/{cert.pem,key.pem,chain.pem}). The only socket is
# :443 and it serves TLS only: plain HTTP gets a 400 TLS-only refusal,
# never S3. Port 7070 is never bound, even for probes.
#
# Credentials: root access/secret arrive ONLY as the environment
# (ROOT_ACCESS_KEY_ID / ROOT_SECRET_ACCESS_KEY, rendered by Quadlet from
# the 0600 host secrets file versitygw.env — the sops-encrypted envelope
# lives in the Private repo). Per-bucket users are managed through the
# gateway admin API into --iam-dir on the state dataset (operator action,
# persisted, never in params). The entrypoint never logs credential
# values (not even their lengths).
#
# Modes:
#   (none)    assert TLS + creds, assemble the chain bundle, exec gateway
#   --smoke   throwaway self-test (own CA, temp dirs, loopback high port):
#             missing-bundle loud fail, TLS+S3 round-trip, no plaintext,
#             version pin; requires DXP4800_VGW_SMOKE=1
#   --version print the gateway version
set -euo pipefail

s3_fqdn="${s3_fqdn:-}"
region="${region:-us-east-1}"
TLS_DIR="${DXP4800_VGW_TLS_DIR:-/tls-le/versitygw}"
DATA_DIR="${DXP4800_VGW_DATA_DIR:-/data}"
STATE_DIR="${DXP4800_VGW_STATE_DIR:-/var/lib/versitygw}"
PORT="${DXP4800_VGW_PORT:-443}"
IAM_DIR="${STATE_DIR}/iam"
COMBINED="${STATE_DIR}/tls/combined.pem"
SMOKE_PORT="${DXP4800_VGW_SMOKE_PORT:-18443}"
SMOKE_CLIENT="${DXP4800_VGW_SMOKE_CLIENT:-/usr/local/lib/dxp4800-versitygw-smoke.py}"

log() { printf 'dxp4800-versitygw: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

require_site() {
    [[ -n "${s3_fqdn}" ]] || die "s3_fqdn is required (the S3 endpoint name, e.g. s3.example.test)"
    [[ "${s3_fqdn}" == *.* ]] || die "s3_fqdn must be an FQDN (got ${s3_fqdn})"
    [[ -n "${region}" ]] || die "region is required"
    [[ "${region}" != *[[:space:]]* ]] || die "region must not contain whitespace"
}

require_creds() {
    # Presence only: values never reach the log.
    [[ -n "${ROOT_ACCESS_KEY_ID:-}" ]] \
        || die "ROOT_ACCESS_KEY_ID is missing (render the secrets file first)"
    [[ -n "${ROOT_SECRET_ACCESS_KEY:-}" ]] \
        || die "ROOT_SECRET_ACCESS_KEY is missing (render the secrets file first)"
}

# assert_bundle <dir> <fqdn>: the LE bundle is complete, unexpired, covers
# the endpoint name, and the key matches the leaf. Anything else is a loud
# startup failure — never a plaintext fallback, never an old bundle.
assert_bundle() {
    local dir="$1" want="$2" f
    for f in cert.pem key.pem chain.pem; do
        [[ -s "${dir}/${f}" ]] \
            || die "tls bundle ${dir}/${f} is missing (lego has not published versitygw yet?)"
    done
    # Capture-then-grep (never producer | grep -q): pipefail races.
    local san
    san="$(openssl x509 -in "${dir}/cert.pem" -noout -ext subjectAltName 2>/dev/null || true)"
    grep -qF "${want}" <<<"${san}" \
        || die "leaf lacks SAN ${want} (got: ${san:-unreadable})"
    openssl x509 -in "${dir}/cert.pem" -noout -checkend 0 2>/dev/null \
        || die "leaf is expired (renew first)"
    local cert_pub key_pub
    cert_pub="$(openssl x509 -in "${dir}/cert.pem" -noout -pubkey 2>/dev/null || true)"
    key_pub="$(openssl pkey -in "${dir}/key.pem" -pubout 2>/dev/null || true)"
    [[ -n "${cert_pub}" && "${cert_pub}" == "${key_pub}" ]] \
        || die "key does not match the leaf (not logging key material)"
    log "TLS bundle OK (${dir}: SAN ${want} present, unexpired, key matches)"
}

assemble_chain() {
    # Go serves the intermediates from the --cert file: concatenate leaf
    # + chain (0600, gateway uid owns the state dir). Rebuilt every start
    # so a renewed bundle can never serve a stale chain.
    mkdir -p "$(dirname "${COMBINED}")"
    cat "${TLS_DIR}/cert.pem" "${TLS_DIR}/chain.pem" >"${COMBINED}.tmp"
    chmod 600 "${COMBINED}.tmp"
    mv -f -- "${COMBINED}.tmp" "${COMBINED}"
    openssl x509 -in "${COMBINED}" -noout -checkend 0 2>/dev/null \
        || die "assembled chain does not load (not serving)"
}

serve() { # $1 = port, runs the gateway in the FOREGROUND (exec)
    local port="$1"
    [[ -d "${DATA_DIR}" ]] || die "data dir ${DATA_DIR} is missing (mount the mirror target first)"
    [[ -r "${DATA_DIR}" && -x "${DATA_DIR}" ]] \
        || die "data dir ${DATA_DIR} is not accessible to uid $(id -u)"
    mkdir -p "${IAM_DIR}"
    log "serving S3 on :${port} for ${s3_fqdn} (region ${region}, posix ${DATA_DIR})"
    # Env carries the root credential (never the command line: visible in
    # ps). Log level stays at the upstream default (silent): debug/unsafe
    # would print request material. No --admin-port (no second socket);
    # no --webui (no management browser surface); no 7070 anywhere.
    exec versitygw \
        --port ":${port}" \
        --cert "${COMBINED}" \
        --key "${TLS_DIR}/key.pem" \
        --region "${region}" \
        --iam-dir "${IAM_DIR}" \
        posix "${DATA_DIR}"
}

smoke() {
    [[ "${DXP4800_VGW_SMOKE:-}" == "1" ]] \
        || die "--smoke is offline-only; set DXP4800_VGW_SMOKE=1 to allow it"
    # Version pin read-back (capture-then-grep, never | grep -q).
    _ver="$(versitygw --version 2>&1 || true)"
    grep -q "1.12.0" <<<"${_ver}" \
        || die "smoke: versitygw is not v1.12.0 ($(head -n 1 <<<"${_ver}"))"
    log "smoke: version pin proven (v1.12.0)"
    local tmp s_fqdn="smoke-s3.smoke.test"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp}'" EXIT
    mkdir -p "${tmp}/tls" "${tmp}/data" "${tmp}/state"
    chmod 777 "${tmp}/tls" "${tmp}/data" "${tmp}/state"
    # Throwaway CA + server cert (P-384 like production, SAN = smoke
    # name). The CA carries basicConstraints/keyUsage: modern TLS stacks
    # (Python 3.14) refuse to verify against an extension-less CA.
    printf '[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign,digitalSignature\n' \
        >"${tmp}/tls/ca.cnf"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${tmp}/tls/ca-key.pem" -out "${tmp}/tls/ca-req.pem" -nodes \
        -subj "/CN=smoke-ca" 2>/dev/null \
        || die "smoke: CA key generation failed"
    openssl x509 -req -in "${tmp}/tls/ca-req.pem" \
        -signkey "${tmp}/tls/ca-key.pem" \
        -days 2 -extensions v3_ca -extfile "${tmp}/tls/ca.cnf" \
        -out "${tmp}/tls/ca.pem" 2>/dev/null \
        || die "smoke: CA self-signing failed"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${tmp}/tls/key.pem" -out "${tmp}/tls/req.pem" -nodes \
        -subj "/CN=${s_fqdn}" 2>/dev/null \
        || die "smoke: server key generation failed"
    printf '[v3_req]\nsubjectAltName=DNS:%s\n' "${s_fqdn}" >"${tmp}/tls/san.cnf"
    openssl x509 -req -in "${tmp}/tls/req.pem" \
        -CA "${tmp}/tls/ca.pem" -CAkey "${tmp}/tls/ca-key.pem" -CAcreateserial \
        -days 2 -extensions v3_req -extfile "${tmp}/tls/san.cnf" \
        -out "${tmp}/tls/cert.pem" 2>/dev/null \
        || die "smoke: server certificate signing failed"
    cp "${tmp}/tls/ca.pem" "${tmp}/tls/chain.pem"
    # The production bundle assertion (the shipped function, not a copy)
    # runs against the throwaway bundle: SAN/expiry/key-match proven.
    assert_bundle "${tmp}/tls" "${s_fqdn}"
    # The gateway refuses to start when --iam-dir does not exist (loud
    # init error, no TLS to probe), so both state subdirs are pre-made.
    mkdir -p "${tmp}/state/tls" "${tmp}/state/iam"
    cat "${tmp}/tls/cert.pem" "${tmp}/tls/chain.pem" >"${tmp}/state/tls/combined.pem"
    chmod 600 "${tmp}/state/tls/combined.pem"
    # Missing-bundle negative: the same assertion must die loud on an
    # empty dir (proves the plaintext-fallback refusal, not just words).
    mkdir -p "${tmp}/empty"
    if ( assert_bundle "${tmp}/empty" "${s_fqdn}" ) >/dev/null 2>&1; then
        die "smoke: empty bundle SUCCEEDED (must fail loud)"
    fi
    log "smoke: missing bundle refused loud"
    # Serve on loopback high port (TLS + auth + posix path identical to
    # :443 production; only the port differs). Throwaway root credential
    # generated fresh per run (never the production value, never logged,
    # never committed: no literal secret exists anywhere in this file).
    _smoke_secret="$(openssl rand -hex 16)"
    ROOT_ACCESS_KEY_ID="smoke-root-access" \
    ROOT_SECRET_ACCESS_KEY="${_smoke_secret}" \
    versitygw \
        --port "127.0.0.1:${SMOKE_PORT}" \
        --cert "${tmp}/state/tls/combined.pem" \
        --key "${tmp}/tls/key.pem" \
        --region "us-east-1" \
        --iam-dir "${tmp}/state/iam" \
        posix "${tmp}/data" >"${tmp}/gw.log" 2>&1 &
    local gw_pid="$!"
    # shellcheck disable=SC2064
    trap "kill '${gw_pid}' 2>/dev/null || true; rm -rf '${tmp}'" EXIT
    local i=0
    while ! timeout 2 openssl s_client -connect "127.0.0.1:${SMOKE_PORT}" \
            -servername "${s_fqdn}" -verify_hostname "${s_fqdn}" \
            -CAfile "${tmp}/tls/ca.pem" </dev/null >/dev/null 2>&1; do
        i=$((i + 1))
        if (( i > 60 )); then
            log "gateway log tail:"; tail -n 20 "${tmp}/gw.log" || true
            die "smoke: gateway did not answer TLS in 60s"
        fi
        sleep 1
    done
    log "smoke: TLS handshake with hostname verification OK"
    # No plaintext S3: the TLS socket answers plain HTTP with a 400
    # TLS-only refusal ("Client sent an HTTP request to an HTTPS
    # server"), never S3. Demand that refusal text and no S3 XML error.
    _plain="$(curl -sS --max-time 5 "http://127.0.0.1:${SMOKE_PORT}/" 2>&1 || true)"
    grep -q "HTTPS server" <<<"${_plain}" \
        || die "smoke: plaintext did not get the TLS-only refusal"
    if grep -q "<Code>" <<<"${_plain}"; then
        die "smoke: plaintext HTTP answered S3 (must be TLS-only)"
    fi
    log "smoke: plaintext refused (TLS-only)"
    # Full S3 round-trip with hostname-verified TLS.
    # The smoke FQDN must resolve at loopback: the build smoke passes
    # --add-host for it (same pattern as the LDAP smoke); fail loud here
    # otherwise instead of testing the wrong name.
    getent hosts "${s_fqdn}" >/dev/null \
        || die "smoke: ${s_fqdn} does not resolve (run with --add-host ${s_fqdn}:127.0.0.1)"
    local _out="" _rc=0
    _out="$(python3 "${SMOKE_CLIENT}" --endpoint "https://${s_fqdn}:${SMOKE_PORT}" \
        --ca "${tmp}/tls/ca.pem" \
        --access "smoke-root-access" --secret "${_smoke_secret}" \
        --region "us-east-1" 2>&1)" || _rc=$?
    unset _smoke_secret
    printf '%s\n' "${_out}"
    if [[ "${_rc}" -ne 0 ]]; then
        die "smoke: S3 round-trip failed (rc=${_rc})"
    fi
    grep -q "SMOKE-S3-OK" <<<"${_out}" \
        || die "smoke: S3 round-trip did not report success"
    # Host!=guest mount readback: the smoke ran with guest paths; prove
    # the state dir received the IAM database (persistence works).
    [[ -n "$(ls -A "${tmp}/state/iam" 2>/dev/null || true)" ]] \
        || die "smoke: IAM dir is empty (persistence broken?)"
    log "smoke: IAM persisted in state dir"
    kill "${gw_pid}" 2>/dev/null || true
    wait "${gw_pid}" 2>/dev/null || true
    rm -rf "${tmp}"
    trap - EXIT
    log "versitygw offline proof complete (version + TLS + S3 round-trip + negatives)"
    printf 'SMOKE-OK versitygw %s\n' "$(versitygw --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
}

run() {
    require_site
    require_creds
    assert_bundle "${TLS_DIR}" "${s3_fqdn}"
    assemble_chain
    serve "${PORT}"
}

case "${1:-}" in
    --version|-V) versitygw --version ;;
    --smoke) smoke ;;
    --assert-only) assert_bundle "${TLS_DIR}" "${2:?--assert-only needs an FQDN}" ;;
    --help|-h) sed -n '2,22p' "$0" ;;
    "") run ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
