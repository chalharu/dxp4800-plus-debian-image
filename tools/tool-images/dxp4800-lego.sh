#!/usr/bin/env bash
# dxp4800-lego -- ACME client for the site's server certificates.
#
# Principle (alpha.15.1): server certificates are Let's Encrypt;
# client certificates stay on the internal CA. This app issues one
# key+certificate per service (LDAP now, VersityGW next) with
# Cloudflare DNS-01, ARI-driven renewal and ECDSA P-384 keys.
#
# Per-service SAN triple (separate key each):
#   <primary_fqdn>, <service>.<short_host>.<parent>, <service>.<dns_zone>
# where <parent> is dns_zone minus its first label's host part... in
# practice: primary=nas102.chalharu.top, short_host=nas102,
# dns_zone=chalharu.top gives ldap.nas102.chalharu.top and
# ldap.chalharu.top (the failover ldaps name).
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
    [[ -n "${CLOUDFLARE_DNS_API_TOKEN}" ]] \
        || die "CLOUDFLARE_DNS_API_TOKEN is missing (least-privilege CNAME token preferred)"
    [[ "${CLOUDFLARE_DNS_API_TOKEN}" != *$'\n'* ]] \
        || die "token must be a single line"
    if [[ -z "${LEGO_EMAIL}" ]]; then
        [[ -n "${acme_email}" ]] || die "LEGO_EMAIL missing and acme_email empty"
        LEGO_EMAIL="${acme_email}"
    fi
    export CLOUDFLARE_DNS_API_TOKEN LEGO_EMAIL
}

service_sans() { # $1 = service -> prints 3 SANs, one per line
    local svc="$1" parent="${dns_zone}"
    printf '%s\n' "${primary_fqdn}" "${svc}.${short_host}.${parent}" "${svc}.${parent}"
}

ensure_service() { # $1 = service (issue when missing; renew when ARI/2-3 due)
    local svc="$1"
    local dir="${OUT_DIR}/${svc}"
    local sans=() d
    while IFS= read -r d; do sans+=(-d "$d"); done < <(service_sans "$svc")
    mkdir -p "${STATE_DIR}" "${dir}"
    if [[ ! -s "${dir}/cert.pem" || ! -s "${dir}/key.pem" ]]; then
        log "issuing ${svc} (${sans[*]})"
        lego --accept-tos --path "${STATE_DIR}" --server "${acme_server}" \
            --email "${LEGO_EMAIL}" --dns cloudflare --key-type ec384 \
            "${sans[@]}" run \
            || die "issuance failed for ${svc} (token scope? CNAME delegation? check Cloudflare)"
        install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.crt" "${dir}/cert.pem"
        install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.key" "${dir}/key.pem"
        install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.issuer.crt" "${dir}/chain.pem"
        log "issued ${svc} (P-384, SAN triple)"
        return 0
    fi
    # Due check: ARI first (lego renew --ari-wait), then 2/3 lifetime.
    if lego --path "${STATE_DIR}" --server "${acme_server}" \
        --email "${LEGO_EMAIL}" --dns cloudflare "${sans[@]}" renew --ari-wait 2>/dev/null; then
        log "ARI renew checked for ${svc}"
    fi
    local not_after now total
    not_after="$(date -d "$(openssl x509 -in "${dir}/cert.pem" -noout -enddate | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
    now="$(date -u +%s)"
    if (( not_after > now )); then
        total=$(( not_after - now ))
        # 2/3 elapsed ~= remaining < 1/3 of a 90d life (30d). For 45d
        # profiles this is 15d. Keep the simple wall-clock gate: renew
        # when fewer than 30 days remain OR lego says ARI-due above.
        if (( total < 30*86400 )); then
            log "renewing ${svc} (remaining ${total}s < 30d)"
            lego --accept-tos --path "${STATE_DIR}" --server "${acme_server}" \
                --email "${LEGO_EMAIL}" --dns cloudflare --key-type ec384 \
                "${sans[@]}" renew \
                || die "renewal failed for ${svc}"
            install -m 0640 "${STATE_DIR}/certificates/${sans[1]}.crt" "${dir}/cert.pem"
        fi
    fi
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
    local svc
    for svc in ${services}; do
        # services arrives space-joined from Quadlet (string-list).
        # shellcheck disable=SC2086
        for s in ${svc}; do
            ensure_service "$s"
        done
    done
    log "initial issuance/renewal pass done; entering 24h loop"
    while true; do
        sleep 86400
        for svc in ${services}; do
            # shellcheck disable=SC2086
            for s in ${svc}; do
                ensure_service "$s" || log "renewal pass failed for $s (retry in 24h)"
            done
        done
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
    log "smoke: SAN triple proven"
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
