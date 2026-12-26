#!/usr/bin/env bash
# dxp4800-lego -- ACME client for the site's server certificates.
#
# Principle (alpha.15.1): server certificates are Let's Encrypt;
# client certificates stay on the internal CA. This app issues one
# key+certificate per service (ldap, versitygw) with Cloudflare DNS-01,
# ARI-driven renewal and ECDSA P-384 keys. Each service fails
# independently: one service's issuance/renewal failure never removes or
# blocks another service's bundle (per-service loud failure, proven by
# the Pebble E2E isolation cell).
#
# Per-service SAN triple (separate key each):
#   <primary_fqdn>, <service>.<short_host>.<parent>, <service>.<dns_zone>
# where <parent> is dns_zone minus its first label's host part... in
# practice: primary=nas102.example.test, short_host=nas102,
# dns_zone=example.test gives ldap.nas102.example.test and
# ldap.example.test (the failover ldaps name).
#
# Service-to-hostname mapping: the lego service name is the bundle
# directory under output_host_dir, NOT necessarily the public endpoint
# name. Service `versitygw` terminates the public S3 endpoint
# `s3.<dns_zone>`, so its bundle carries one extra SAN beyond the
# triple: s3.<dns_zone> (e.g. s3.example.test). The ldap triple is
# unchanged by this mapping (same three names as before).
#
# Token model: CLOUDFLARE_DNS_API_TOKEN from the decrypted lego.env.
# Least privilege is a CNAME-delegated _acme-challenge token; a
# whole-zone token also works. The token is mounted ONLY here (uid
# 1736) and never leaves this container. LEGO_EMAIL defaults to
# acme_email when the secrets file omits it.
#
# Renewal: daily loop. lego follows ARI by default (--ari-disable is
# never passed); the entrypoint additionally treats 2/3 of the
# validity as due (LE short-lifetime ready). Consumers restart on
# renewal (alpha.15.1: restart-allowed; receipt records the presented
# leaf).
#
# Propagation checks: production always passes
# --dns.propagation.disable-rns. The recursive-NS pre-check queries the
# system/site resolvers, which can split-horizon, negative-cache the
# pre-insert CNAME lookup, or lag the CA's view, and then stop a valid
# issuance. The authoritative-NS pre-check (ANS) stays enabled and the
# CA validation remains the final gate. The Cloudflare provider's ANS
# wait window is 300s (overriding its 120s default). The CI-only
# DXP4800_LEGO_DNS_SKIP_PROPAGATION=1 branch disables both pre-checks
# for mock DNS.
#
# Account state: the .account-registered marker records the ACME server
# + email; a server/email mismatch re-evaluates registration. An
# interrupted key-only state is healed only for the current server/email
# when lego reports accountDoesNotExist, then re-registered once; other
# failures preserve state and fail loud.
#
# Modes:
#   (none)    issue missing bundles, then renew-due loop (24h)
#   --smoke   offline proof (version + SAN render + P-384 + ARI +
#             token-shape refusal); requires DXP4800_LEGO_SMOKE=1
#   --version print lego version
set -euo pipefail

primary_fqdn="${primary_fqdn:-}"
short_host="${short_host:-}"
dns_zone="${dns_zone:-}"
services="${services:-ldap}"
acme_email="${acme_email:-}"
acme_server="${acme_server:-https://acme-v02.api.letsencrypt.org/directory}"

STATE_DIR="${DXP4800_LEGO_STATE_DIR:-/var/lib/lego}"
OUT_DIR="${DXP4800_LEGO_OUT_DIR:-/lego-out}"
SECRETS_FILE="${DXP4800_LEGO_SECRETS_FILE:-/run/secrets/lego.env}"
ACCOUNT_MARKER="${STATE_DIR}/.account-registered"
ACCOUNT_REGISTER_OUTPUT=""

log() { printf 'dxp4800-lego: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

require_site() {
    [[ -n "${primary_fqdn}" ]] || die "primary_fqdn is required"
    [[ -n "${short_host}" ]] || die "short_host is required"
    [[ -n "${dns_zone}" ]] || die "dns_zone is required"
    [[ "${primary_fqdn}" == *.* ]] || die "primary_fqdn must be an FQDN"
    [[ "${primary_fqdn}" == *."${dns_zone}" ]] \
        || die "primary_fqdn ${primary_fqdn} must sit inside dns_zone ${dns_zone}"
    [[ -n "${services}" ]] || die "services must list at least ldap"
    [[ -n "${acme_server}" ]] || die "acme_server is required"
}

dns_provider() {
    # CI-only override (Pebble E2E); production is always cloudflare.
    # Not a declared param, hence unreachable from site.yaml.
    local p="${DXP4800_LEGO_DNS:-cloudflare}"
    case "${p}" in
        cloudflare|exec) printf '%s' "${p}" ;;
        *) die "DXP4800_LEGO_DNS must be cloudflare or exec (got ${p})" ;;
    esac
}

load_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty"
    CLOUDFLARE_DNS_API_TOKEN=""
    LEGO_EMAIL=""
    local line key value
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in ''|'#'*|';'*) continue ;; esac
        [[ "${line}" == *=* ]] || continue
        key="${line%%=*}"
        value="${line#*=}"
        case "${value}" in
            \"*\") value="${value:1:${#value}-2}" ;;
            \'*\') value="${value:1:${#value}-2}" ;;
        esac
        case "${key}" in
            CLOUDFLARE_DNS_API_TOKEN) CLOUDFLARE_DNS_API_TOKEN="${value}" ;;
            LEGO_EMAIL) LEGO_EMAIL="${value}" ;;
        esac
    done <"${SECRETS_FILE}"
    if [[ "$(dns_provider)" == "cloudflare" ]]; then
        [[ -n "${CLOUDFLARE_DNS_API_TOKEN}" ]] \
            || die "CLOUDFLARE_DNS_API_TOKEN is missing (least-privilege CNAME token preferred)"
        [[ "${CLOUDFLARE_DNS_API_TOKEN}" != *$'\n'* ]] \
            || die "token must be a single line"
    fi
    if [[ -z "${LEGO_EMAIL}" ]]; then
        [[ -n "${acme_email}" ]] || die "LEGO_EMAIL missing and acme_email empty"
        LEGO_EMAIL="${acme_email}"
    fi
    export CLOUDFLARE_DNS_API_TOKEN LEGO_EMAIL
}

service_sans() { # $1 = service -> prints the SAN set, one per line
    local svc="$1" parent="${dns_zone}"
    printf '%s\n' "${primary_fqdn}" "${svc}.${short_host}.${parent}" "${svc}.${parent}"
    if [[ "${svc}" == "versitygw" ]]; then
        # Service-to-hostname mapping (header): the versitygw bundle
        # terminates the public S3 endpoint s3.<dns_zone>, so it carries
        # that name as an additional SAN. ldap keeps its exact triple.
        printf '%s\n' "s3.${parent}"
    fi
}

account_dir_for_current() {
    # Same layout lego v5 uses: accounts/<sanitized server host>/<account id>.
    local server="${1:-${acme_server_url}}"
    local host="${server#*://}"
    host="${host%%/*}"
    host="$(printf '%s' "${host}" | sed 's/[:/\\]/_/g')"
    local id="${LEGO_EMAIL:-noemail@example.com}"
    printf '%s/accounts/%s/%s' "${STATE_DIR}" "${host}" "${id}"
}

account_server_prefix() {
    local server="${1:-${acme_server_url}}"
    local host="${server#*://}"
    host="${host%%/*}"
    host="$(printf '%s' "${host}" | sed 's/[:/\\]/_/g')"
    printf '%s/accounts/%s/' "${STATE_DIR}" "${host}"
}

account_locally_registered() { # $1 = account dir
    local acct_json="${1}/account.json"
    [[ -s "${acct_json}" ]] \
        && grep -Eq '"registration"[[:space:]]*:[[:space:]]*\{' "${acct_json}" \
        && grep -Eq '"accountURL"[[:space:]]*:[[:space:]]*"' "${acct_json}"
}

account_marker_matches_current() {
    local server="${1:-${acme_server_url}}"
    [[ -s "${ACCOUNT_MARKER}" ]] || return 1
    local m_server="" m_email="" key value
    while IFS='=' read -r key value; do
        case "${key}" in
            server) m_server="${value}" ;;
            email) m_email="${value}" ;;
        esac
    done <"${ACCOUNT_MARKER}"
    [[ "${m_server}" == "${server}" && "${m_email}" == "${LEGO_EMAIL}" ]]
}

write_account_marker() {
    local server="${1:-${acme_server_url}}"
    local tmp="${ACCOUNT_MARKER}.tmp.$$"
    printf 'server=%s\nemail=%s\nregistered_at=%s\n' \
        "${server}" "${LEGO_EMAIL}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"${tmp}"
    chmod 600 "${tmp}"
    mv -f -- "${tmp}" "${ACCOUNT_MARKER}"
}

run_account_register() {
    local server="${1:-${acme_server_url}}"
    local out
    if out="$(lego accounts register --accept-tos \
        --path "${STATE_DIR}" --server "${server}" \
        --email "${LEGO_EMAIL}" --key-type ec384 2>&1)"; then
        if [[ -n "${out}" ]]; then printf '%s\n' "${out}" >&2; fi
        ACCOUNT_REGISTER_OUTPUT="${out}"
        return 0
    fi
    if [[ -n "${out}" ]]; then printf '%s\n' "${out}" >&2; fi
    ACCOUNT_REGISTER_OUTPUT="${out}"
    return 1
}

ensure_account_registered() {
    local server="${1:-${acme_server_url}}"
    local acct_dir err
    acct_dir="$(account_dir_for_current "${server}")"

    if account_marker_matches_current "${server}" && account_locally_registered "${acct_dir}"; then
        log "ACME account marker matches ${server} / ${LEGO_EMAIL}; skipping registration"
        return 0
    fi
    if [[ -e "${ACCOUNT_MARKER}" ]]; then
        log "ACME account marker mismatched for ${server} / ${LEGO_EMAIL}; re-evaluating registration"
    else
        log "ACME account marker absent; registering/checking ${LEGO_EMAIL} at ${server}"
    fi

    # A: fresh state registers. B mismatch: lego no-ops for an already
    # registered local account. D: key + account.json already exist and
    # are registered server-side (crash before local save/marker), so
    # lego resolves the existing key and saves its account URL.
    if run_account_register "${server}"; then
        write_account_marker "${server}"
        return 0
    fi

    err="${ACCOUNT_REGISTER_OUTPUT}"
    if [[ "${err}" != *accountDoesNotExist* ]]; then
        # E: network/TOS/rate-limit/etc. Keep every state file and fail
        # loud; a later retry must not fall into the C removal path.
        die "account registration failed for ${LEGO_EMAIL} at ${server}; state preserved (error was not accountDoesNotExist)"
    fi

    # C: the key/account.json was created locally but never registered
    # on this server. Remove ONLY this server/email account directory
    # (other servers/emails, certificates and the rest of state stay)
    # and re-register exactly once. Validate the prefix structurally so a
    # malformed server/email can never widen rm -rf beyond its account dir.
    local want_prefix
    want_prefix="$(account_server_prefix "${server}")"
    case "${acct_dir}" in
        "${want_prefix}"*) ;;
        *) die "refusing to remove account directory outside prefix ${want_prefix}: ${acct_dir}" ;;
    esac
    [[ "${acct_dir}" != "${want_prefix}" && "${acct_dir}" != "${want_prefix}."* && "${acct_dir}" != *".."* ]] \
        || die "refusing unsafe account directory path: ${acct_dir}"
    log "accountDoesNotExist for ${LEGO_EMAIL} at ${server}; removing only unregistered account directory ${acct_dir} (other accounts/certs preserved)"
    rm -rf -- "${acct_dir}"
    if ! run_account_register "${server}"; then
        die "account registration retry failed after removing unregistered account directory ${acct_dir}"
    fi
    write_account_marker "${server}"
}

ensure_service() { # $1 = service (issue when missing; renew when due)
    local svc="$1"
    local dir="${OUT_DIR}/${svc}"
    local sans=() d
    while IFS= read -r d; do sans+=(-d "$d"); done < <(service_sans "$svc")
    mkdir -p "${STATE_DIR}" "${dir}"
    # Provider dispatch (review-3): cloudflare in production; exec only
    # via the CI-only DXP4800_LEGO_DNS override. DXP4800_* overrides are
    # never rendered by generate (declared params only become
    # Environment= lines), hence unreachable from site.yaml — the
    # converge negative cells prove unknown test knobs fail closed.
    # The same holds for DXP4800_LEGO_ACME_SERVER (test ACME endpoint),
    # DXP4800_LEGO_CA_CERT (test trust bundle, exported as
    # LEGO_CA_CERTIFICATES), DXP4800_LEGO_RESOLVERS (test resolvers for
    # --dns.resolvers), DXP4800_LEGO_DNS_SKIP_PROPAGATION=1 (mock DNS
    # has no NS/SOA apex; both client pre-checks off in CI) and
    # DXP4800_LEGO_FORCE_RENEW (CI-only renewal trigger). Production
    # knows one server (LE), one provider (cloudflare), the system trust
    # pool, system DNS, RNS pre-check disabled, ANS pre-check enabled
    # with a 300s Cloudflare propagation window, and CA validation.
    local dns_provider
    dns_provider="$(dns_provider)"
    local acme_server_url="${DXP4800_LEGO_ACME_SERVER:-${acme_server}}"
    local lego_extra=()
    if [[ -n "${DXP4800_LEGO_CA_CERT:-}" ]]; then
        [[ -s "${DXP4800_LEGO_CA_CERT}" ]] \
            || die "DXP4800_LEGO_CA_CERT points at a missing bundle (${DXP4800_LEGO_CA_CERT})"
        export LEGO_CA_CERTIFICATES="${DXP4800_LEGO_CA_CERT}"
    fi
    if [[ -n "${DXP4800_LEGO_RESOLVERS:-}" ]]; then
        # Space-separated "host:port" list (lego takes repeats).
        # shellcheck disable=SC2086
        for _r in ${DXP4800_LEGO_RESOLVERS}; do
            lego_extra+=(--dns.resolvers "${_r}")
        done
    fi
    if [[ "${dns_provider}" == "cloudflare" ]]; then
        # Cloudflare provider default is 120s; widen the ANS propagation
        # window to 300s (observed 120s timeout while other names
        # validated seconds later). exec provider (CI) is unaffected.
        export CLOUDFLARE_PROPAGATION_TIMEOUT="${CLOUDFLARE_PROPAGATION_TIMEOUT:-300}"
    else
        unset CLOUDFLARE_PROPAGATION_TIMEOUT
    fi
    if [[ "${DXP4800_LEGO_DNS_SKIP_PROPAGATION:-0}" == "1" ]]; then
        # CI-only (mock DNS has no NS/SOA apex, so lego's own
        # propagation pre-checks could never pass). The real gate is
        # CA-side validation, proven via challtestsrv
        # dns-request-history.
        lego_extra+=(--dns.propagation.disable-ans --dns.propagation.disable-rns)
    else
        # Production: disable ONLY the recursive-NS pre-check. System
        # and site DNS can split-horizon, cache the pre-insert CNAME
        # NXDOMAIN, or lag the CA's view; ANS stays enabled as the
        # meaningful pre-check and CA validation remains the final gate.
        lego_extra+=(--dns.propagation.disable-rns)
    fi
    if [[ "${dns_provider}" == "exec" ]]; then
        [[ -n "${EXEC_PATH:-}" && -x "${EXEC_PATH}" ]] \
            || die "exec provider needs an executable EXEC_PATH (CI mounts the challtestsrv script)"
    fi
    local force_args=()
    if [[ "${DXP4800_LEGO_FORCE_RENEW:-0}" == "1" ]]; then
        # CI-only renewal-equivalence trigger (Pebble E2E second
        # issuance). Never set in production: without it lego renews
        # only when ARI + its dynamic clock (~1/3 of lifetime left,
        # i.e. ~2/3 elapsed for 90d/45d profiles) say due.
        force_args+=(--renew-force --no-random-sleep)
    fi
    # Account registration is explicit in v5: `run` carries no
    # --accept-tos (that flag lives on `accounts register` only).
    # ensure_account_registered implements states A-E: marker
    # match/mismatch, idempotent local re-check, accountDoesNotExist
    # recovery (only the current server/email directory), and
    # state-preserving loud failure for every other error.
    ensure_account_registered "${acme_server_url}"
    # lego v5: `run` obtains or renews (there is no `renew`
    # subcommand). ARI (renewalInfo) is consulted by default unless
    # --ari-disable is passed — which this entrypoint never does
    # (proven by the smoke's call-line read-back).
    log "issuing/renewing ${svc} via ${dns_provider} (${sans[*]})"
    # v5 takes subcommand-first: everything except the global log/config
    # flags must follow `run` (pre-subcommand app flags die loud with
    # "flag provided but not defined").
    lego run \
        --path "${STATE_DIR}" --server "${acme_server_url}" \
        --email "${LEGO_EMAIL}" --dns "${dns_provider}" --key-type ec384 \
        "${lego_extra[@]}" "${sans[@]}" "${force_args[@]}" \
        || die "issuance/renewal failed for ${svc} (token scope? CNAME delegation? check Cloudflare)"
    install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.crt" "${dir}/cert.pem"
    install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.key" "${dir}/key.pem"
    install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.issuer.crt" "${dir}/chain.pem"
    # Consumer contract: bundles are 0640 1736:1734. install(1) stamps
    # the primary gid (1736), but the LDAP reader is uid 1734 with no
    # shared group — so re-group explicitly. Legal for non-root: the
    # image joins the issuer to supplementary group 1734, and the
    # owner stays 1736. Without this the directory cannot even read
    # the leaf (loud startup failure on the consumer side).
    chgrp 1734 "${dir}/cert.pem" "${dir}/key.pem" "${dir}/chain.pem" \
        || die "cannot group-share the bundle with uid 1734 for ${svc}"
    chmod 640 "${dir}/cert.pem" "${dir}/key.pem" "${dir}/chain.pem"
    # Read-back: leaf covers the triple, key is P-384, not expired.
    # Capture-then-grep (never producer | grep -q): pipefail races.
    local san
    san="$(openssl x509 -in "${dir}/cert.pem" -noout -ext subjectAltName 2>/dev/null || true)"
    local want
    while IFS= read -r want; do
        grep -qF "${want}" <<<"${san}" || die "${svc}: leaf lacks SAN ${want}"
    done < <(service_sans "$svc")
    _pkey="$(openssl pkey -in "${dir}/key.pem" -noout -text 2>/dev/null || true)"
    grep -q "384 bit" <<<"${_pkey}" \
        || die "${svc}: key is not P-384"
    openssl x509 -in "${dir}/cert.pem" -noout -checkend 0 2>/dev/null \
        || die "${svc}: cert expired"
    log "${svc}: presented leaf OK (triple + P-384 + valid)"
}

run_lego() {
    require_site
    load_secrets
    local svc s delay=300 max_delay=86400 pass_ok=1 initial_delay=300
    while true; do
        pass_ok=1
        for svc in ${services}; do
            # services arrives space-joined from Quadlet (string-list).
            # shellcheck disable=SC2086
            for s in ${svc}; do
                if ! ( ensure_service "$s" ); then
                    pass_ok=0
                    log "initial issuance/renewal failed for $s (loud; exponential backoff before retry)"
                fi
            done
        done
        if [[ "${pass_ok}" -eq 1 ]]; then
            break
        fi
        if [[ "${DXP4800_LEGO_INITIAL_BACKOFF:-1}" == "0" ]]; then
            # CI-only negative cell: keep the terminal exit-code contract.
            die "initial issuance/renewal pass failed; failing loud (converge/systemd will retry)"
        fi
        log "initial issuance/renewal pass failed; retrying in ${initial_delay}s (loud exponential backoff, cap ${max_delay}s)"
        sleep "${initial_delay}"
        if (( initial_delay >= max_delay )); then
            initial_delay="${max_delay}"
        else
            initial_delay=$(( initial_delay * 2 ))
            (( initial_delay > max_delay )) && initial_delay="${max_delay}"
        fi
    done
    delay="${max_delay}"
    log "initial issuance/renewal pass done; entering 24h loop"
    while true; do
        sleep "${delay}"
        pass_ok=1
        for svc in ${services}; do
            # shellcheck disable=SC2086
            for s in ${svc}; do
                if ! ( ensure_service "$s" ); then
                    pass_ok=0
                    log "renewal pass failed for $s (retry after backoff)"
                fi
            done
        done
        if [[ "${pass_ok}" -eq 1 ]]; then
            delay="${max_delay}"
        else
            # Renewal failure: do not wait a fixed 24h before retrying.
            # After a successful 24h cycle, reset to the base retry delay
            # (300s) and back off exponentially up to max_delay.
            if (( delay >= max_delay )); then
                delay=300
            else
                delay=$(( delay * 2 ))
                (( delay > max_delay )) && delay="${max_delay}"
            fi
            log "renewal pass had failures; next backoff ${delay}s"
        fi
    done
}

smoke() {
    [[ "${DXP4800_LEGO_SMOKE:-}" == "1" ]] \
        || die "--smoke is offline-only; set DXP4800_LEGO_SMOKE=1 to allow it"
    # Version pin read-back (capture-then-grep, never | grep -q).
    _ver="$(lego --version 2>&1 || true)"
    grep -q "5.10.3" <<<"${_ver}" \
        || die "smoke: lego is not v5.10.3 ($(lego --version 2>&1 | head -n 1))"
    log "smoke: version pin proven (v5.10.3)"
    # SAN render read-back (triple premise).
    primary_fqdn="${primary_fqdn:-nas.home.arpa}"
    short_host="${short_host:-nas}"
    dns_zone="${dns_zone:-home.arpa}"
    _sans="$(service_sans ldap)"
    grep -qF "nas.home.arpa" <<<"${_sans}" || die "smoke: SAN lacks primary"
    grep -qF "ldap.nas.home.arpa" <<<"${_sans}" || die "smoke: SAN lacks service.short"
    grep -qF "ldap.home.arpa" <<<"${_sans}" || die "smoke: SAN lacks failover"
    [[ "$(wc -l <<<"${_sans}")" == "3" ]] \
        || die "smoke: ldap SAN set is not exactly the triple"
    log "smoke: SAN triple proven"
    # Service-to-hostname mapping: the versitygw bundle is the triple
    # plus the public S3 endpoint name (s3.<dns_zone>), four SANs total.
    _vsans="$(service_sans versitygw)"
    grep -qF "nas.home.arpa" <<<"${_vsans}" || die "smoke: versitygw SAN lacks primary"
    grep -qF "versitygw.nas.home.arpa" <<<"${_vsans}" || die "smoke: versitygw SAN lacks service.short"
    grep -qF "versitygw.home.arpa" <<<"${_vsans}" || die "smoke: versitygw SAN lacks service zone"
    grep -qF "s3.home.arpa" <<<"${_vsans}" || die "smoke: versitygw SAN lacks the S3 endpoint name"
    [[ "$(wc -l <<<"${_vsans}")" == "4" ]] \
        || die "smoke: versitygw SAN set is not exactly triple-plus-S3"
    log "smoke: versitygw SAN set proven (triple + S3 endpoint name)"
    # P-384 default: generate an ephemeral key and read it back.
    _tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${_tmp}'" EXIT
    openssl ecparam -name secp384r1 -genkey -noout -out "${_tmp}/k.pem" 2>/dev/null \
        || die "smoke: openssl P-384 generation failed"
    _pkey="$(openssl pkey -in "${_tmp}/k.pem" -noout -text 2>/dev/null || true)"
    grep -q "384 bit" <<<"${_pkey}" \
        || die "smoke: P-384 read-back failed"
    log "smoke: P-384 proven"
    # ARI default: lego v5 enables ARI unless --ari-disable is passed;
    # assert no lego invocation disables it (read back only lego call
    # lines — the check itself and its message mention the flag, so a
    # bare grep of this file would always match itself).
    if grep -E '^[[:space:]]*lego .*--ari-disable([[:space:]]|$)' "$0"; then
        die "smoke: entrypoint must never pass --ari-disable"
    fi
    log "smoke: ARI enabled (no --ari-disable on any lego call)"
    # Token-shape refusal (no network): empty file must fail loud, and
    # the token must stay inside this container (no other app mounts
    # lego.env — asserted by the app-contract volumes, not here).
    : >"${_tmp}/empty.env"
    if ( SECRETS_FILE="${_tmp}/empty.env" load_secrets ) >/dev/null 2>&1; then
        die "smoke: empty token SUCCEEDED (must be loud)"
    fi
    log "smoke: empty token refused loud"
    rm -rf "${_tmp}"
    trap - EXIT
    if [[ "${DXP4800_LEGO_SMOKE_HOST_MOUNTS:-}" == "1" ]]; then
        # Host!=guest mount readback: create a persistent-side proof in the
        # guest paths (/var/lib/lego, /lego-out) and ensure no *_host_* path
        # was created inside the container.
        mkdir -p "${STATE_DIR}" "${OUT_DIR}"
        printf 'state-write-proof\n' >"${STATE_DIR}/.smoke-write-proof"
        printf 'output-write-proof\n' >"${OUT_DIR}/.smoke-write-proof"
        for host_only in "${state_host_path:-}" "${output_host_dir:-}"; do
            [[ -z "${host_only}" ]] && continue
            [[ ! -e "${host_only}" ]] \
                || die "smoke: host-only path ${host_only} was created inside the container (host/guest mix-up)"
        done
        log "smoke: host!=guest persistent mount readback proof written"
    fi
    log "lego offline proof complete (version + SAN + P-384 + ARI + token)"
    printf 'SMOKE-OK lego %s\n' "$(lego --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
}

case "${1:-}" in
    --version|-V) lego --version ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_lego ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
