#!/usr/bin/env bash
# dxp4800-kdc -- the site's MIT Kerberos KDC (independent app).
#
# The site's Samba server is a STANDALONE member (`security = user`,
# `kerberos method = dedicated keytab`), not an AD DC: this KDC issues
# realm tickets and the Samba service keytab; there is no LDAP, no AD
# DNS zone, no SYSVOL and no GPO. The KDC owns nothing but the realm
# database and the exported service keytab:
#   /var/lib/krb5kdc           principal DB + stash (state volume, 0700)
#   <keytab dir>/nas.keytab    cifs/<fqdn> + host/<fqdn> (shared volume)
#
# Accounts come from the decrypted samba.env (ACCOUNT_/UID_/GROUP_/
# GROUPS_), parsed here because usernames such as `tm-user` are not valid
# EnvironmentFile identifiers. Passwords are the single source of truth:
# a changed ACCOUNT_<user> updates the principal (`cpw`).
#
# One-shot realm creation: realm/FQDN are recorded in the state volume;
# a mismatch refuses to start instead of serving a half-migrated realm.
# The master key is generated once and kept in the state volume (0600);
# KDC_MASTER_PASS overrides it for restore drills only.
#
# Modes:
#   (none)      provision if needed, sync accounts, export keytab, run
#   --smoke     destructive self-test in a throwaway temp dir (KDC only:
#               kinit + klist + keytab read-back); requires
#               DXP4800_KDC_SMOKE=1
#   --version   print the MIT krb5 version
set -euo pipefail

STATE_DIR="${DXP4800_KDC_STATE_DIR:-/var/lib/krb5kdc}"
CONF_DIR="${DXP4800_KDC_CONF_DIR:-/etc/krb5kdc}"
KRB5_CONF="${DXP4800_KRB5_CONF:-/etc/krb5.conf}"
KEYTAB="${DXP4800_KDC_KEYTAB:-/keytab/nas.keytab}"
SECRETS_FILE="${DXP4800_KDC_SECRETS_FILE:-/run/secrets/samba.env}"
META="${STATE_DIR}/dxp4800-realm.env"
MASTER_FILE="${STATE_DIR}/master.pass"
KDC_PORT="${DXP4800_KDC_PORT:-88}"
TEST_PORT="${DXP4800_KDC_TEST_PORT:-88}"

log() { printf 'dxp4800-kdc: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { local n="$1" why="$2"; [ -n "${!n:-}" ] || die "${n} is required (${why})"; }

flush_state() { sync 2>/dev/null || true; }

write_conf() { # $1 = state dir, $2 = port, $3 = realm
    local state="$1" port="$2" realm="$3"
    mkdir -p "${CONF_DIR}"
    cat >"${KRB5_CONF}" <<EOF
[libdefaults]
	default_realm = ${realm}
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	forwardable = true
[realms]
	${realm} = {
		kdc = 127.0.0.1:${port}
		admin_server = 127.0.0.1:$((port + 1661))
	}
[domain_realm]
	.${realm,,} = ${realm}
EOF
    cat >"${CONF_DIR}/kdc.conf" <<EOF
[kdcdefaults]
	kdc_ports = ${port}
	kdc_tcp_ports = ${port}
[realms]
	${realm} = {
		database_name = ${state}/principal
		key_stash_file = ${state}/.k5.${realm}
		acl_file = ${CONF_DIR}/kadm5.acl
		max_life = 12h
		max_renewable_life = 7d
		supported_enctypes = aes256-cts:normal aes128-cts:normal
	}
EOF
    printf '*/admin@%s *\n' "${realm}" >"${CONF_DIR}/kadm5.acl"
    export KRB5_CONFIG="${KRB5_CONF}"
    export KRB5_KDC_PROFILE="${CONF_DIR}/kdc.conf"
}

master_pass() {
    if [[ -n "${KDC_MASTER_PASS:-}" ]]; then
        printf '%s' "${KDC_MASTER_PASS}"
        return 0
    fi
    if [[ ! -s "${MASTER_FILE}" ]]; then
        umask 077
        openssl rand -hex 24 >"${MASTER_FILE}"
        chmod 600 "${MASTER_FILE}"
    fi
    cat "${MASTER_FILE}"
}

provision() { # $1 = realm
    local realm="$1" master
    master="$(master_pass)"
    rm -f "${STATE_DIR}/principal" "${STATE_DIR}/principal."* "${STATE_DIR}/.k5.${realm}"
    kdb5_util create -s -r "${realm}" -P "${master}" >/dev/null \
        || die "kdb5_util create failed (state ${STATE_DIR})"
    [[ -s "${STATE_DIR}/principal" ]] || die "kdb5_util reported success but the principal DB is missing"
    {
        printf 'realm=%s\n' "${realm}"
        printf 'fqdn=%s\n' "${WANT_FQDN}"
        printf 'provisioned_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"${META}"
    chmod 600 "${META}"
    log "realm ${realm} provisioned (realm/FQDN are immutable)"
}

verify() { # $1 = realm
    local realm="$1"
    [[ -f "${META}" ]] || die "principal DB exists but ${META} is missing (refusing to guess the realm)"
    # shellcheck disable=SC1090
    . "${META}"
    [[ "${realm:-}" == "$1" && "${fqdn:-}" == "${WANT_FQDN}" ]] \
        || die "state volume is realm=${realm:-?} fqdn=${fqdn:-?}, site declares ${1}/${WANT_FQDN}; restore the matching state volume or wipe it deliberately"
}

parse_secrets() {
    local line key value
    declare -gA ACCOUNTS=() UIDS=()
    # Review6 item-3: an unreadable (or missing) secrets file must fail
    # loud here, never degrade to an empty account set. The volume
    # /run/secrets/samba.env is required in production (0600 owned by
    # uid 1733); the KDC runs as uid 1733 and must be able to read it.
    # Review7 item-4: empty files, directories and account-less files are
    # loud failures too — an empty account set must never read as success.
    if [[ ! -e "${SECRETS_FILE}" ]]; then
        die "secrets file ${SECRETS_FILE} is missing (mount /run/dxp4800/secrets/samba.env first)"
    fi
    if [[ ! -f "${SECRETS_FILE}" ]]; then
        die "secrets file ${SECRETS_FILE} is not a regular file (got a directory or special file; mount the decrypted samba.env)"
    fi
    if [[ ! -s "${SECRETS_FILE}" ]]; then
        die "secrets file ${SECRETS_FILE} is empty (no account material; refusing to serve a realm with zero principals)"
    fi
    if [[ ! -r "${SECRETS_FILE}" ]]; then
        die "secrets file ${SECRETS_FILE} is not readable by uid $(id -u) (chown it to the KDC uid 1733; mode 0600 owned by 1733)"
    fi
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
            ACCOUNT_*) ACCOUNTS["${key#ACCOUNT_}"]="${value}" ;;
            UID_*) UIDS["${key#UID_}"]="${value}" ;;
        esac
    done <"${SECRETS_FILE}"
    if (( ${#ACCOUNTS[@]} == 0 )); then
        die "secrets file ${SECRETS_FILE} holds no ACCOUNT_ entries (refusing to serve a realm with zero principals)"
    fi
}

principal_exists() { # $1 = principal
    # kadmin.local exits 0 even for a missing principal on some MIT
    # releases; judge the output, not just the status.
    local out
    out="$(kadmin.local -q "getprinc $1" 2>&1)" || return 1
    ! grep -qiE "does not exist|not found" <<<"${out}"
}

sync_principals() {
    local realm="$1" user pass
    for user in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        pass="${ACCOUNTS[$user]}"
        [[ "${user}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
            || die "ACCOUNT name '${user}' is not a safe Kerberos principal name"
        # kadmin.local parses its command string; a password containing
        # whitespace/quotes cannot be quoted reliably. Fail closed instead
        # of silently provisioning a different password.
        [[ "${pass}" =~ ^[^[:space:]\"\']+$ ]] \
            || die "ACCOUNT_${user} password contains whitespace/quotes (unsupported by kadmin.local; use a shell-safe password)"
        [[ -n "${UIDS[$user]:-}" ]] || die "UID_${user} is required (POSIX identity for share ownership)"
        if principal_exists "${user}@${realm}"; then
            kadmin.local -q "cpw -pw ${pass} ${user}" >/dev/null || die "cpw ${user} failed"
        else
            kadmin.local -q "addprinc -pw ${pass} ${user}" >/dev/null || die "addprinc ${user} failed"
        fi
    done
}

export_keytab() { # $1 = fqdn, $2 = keytab
    local fqdn="$1" keytab="$2" tmp dir
    dir="$(dirname "${keytab}")"
    mkdir -p "${dir}"
    tmp="${dir}/.nas.keytab.$$"
    rm -f "${tmp}"
    # Service principals must exist before the keytab is exported; -norandkey
    # keeps the keys stable across restarts (clients' tickets stay valid).
    for spn in "cifs/${fqdn}" "host/${fqdn}"; do
        # Never re-key an existing service principal: the exported keytab
        # must stay valid across KDC/container restarts.
        principal_exists "${spn}" \
            || kadmin.local -q "addprinc -randkey ${spn}" >/dev/null \
            || die "addprinc ${spn} failed"
    done
    kadmin.local -q "ktadd -k ${tmp} -norandkey cifs/${fqdn} host/${fqdn}" >/dev/null \
        || { rm -f "${tmp}"; die "ktadd failed"; }
    [[ -s "${tmp}" ]] || die "ktadd produced an empty keytab"
    # Production perms: 0644 owned by the KDC uid. The parent dataset is
    # 0700 owned by 1733 (operator chown), so the mode is effectively
    # restricted by the directory; the :ro mount lets the rootful Samba
    # container read it, and the rootless CI throwaway dirs (777) prove
    # the same bytes without a smoke-only chmod.
    chmod 644 "${tmp}"
    mv -f "${tmp}" "${keytab}"
    flush_state
    log "service keytab exported: ${keytab} (cifs/host ${fqdn})"
}

require_site() {
    need realm "apps[kdc].params.realm"
    need server_fqdn "apps[kdc].params.server_fqdn"
    [[ "${realm}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${server_fqdn}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${server_fqdn,,}" == *.${realm,,} ]] || die "server_fqdn must sit inside realm ${realm}"
}

run_kdc() {
    require_site
    WANT_FQDN="${server_fqdn}"
    mkdir -p "${STATE_DIR}" "${CONF_DIR}"
    # The image layer ships these 0700/owned; a mounted volume keeps the
    # host's ownership. Harden when possible, never fail on a correctly
    # owned volume: writability is the real gate (production volumes are
    # chown 1733:1733 by the operator; the smoke chmods its throwaway
    # dirs world-writable).
    chmod 700 "${STATE_DIR}" 2>/dev/null || true
    [[ -w "${STATE_DIR}" ]] \
        || die "state dir ${STATE_DIR} is not writable by uid $(id -u) (chown it to the KDC uid 1733)"
    write_conf "${STATE_DIR}" "${KDC_PORT}" "${realm}"
    if [[ ! -s "${STATE_DIR}/principal" ]]; then
        provision "${realm}"
    else
        verify "${realm}"
    fi
    parse_secrets
    sync_principals "${realm}"
    export_keytab "${server_fqdn}" "${KEYTAB}"
    log "starting KDC for ${realm} on :${KDC_PORT}"
    exec krb5kdc -n
}

smoke() {
    [[ "${DXP4800_KDC_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive (throwaway realm); set DXP4800_KDC_SMOKE=1"
    local tmp realm="SMOKE.TEST" fqdn="kdc.smoke.test" pass="Smoke-Kdc-Pass-9"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp}'; pkill -f 'krb5kdc -n' 2>/dev/null || true" EXIT
    STATE_DIR="${tmp}/state"
    CONF_DIR="${tmp}/etc"
    KRB5_CONF="${tmp}/krb5.conf"
    KEYTAB="${tmp}/keytab/nas.keytab"
    SECRETS_FILE="${tmp}/secrets.env"
    mkdir -p "${STATE_DIR}" "${CONF_DIR}" "${tmp}/keytab"
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\n' "${pass}" >"${SECRETS_FILE}"
    server_fqdn="${fqdn}"
    WANT_FQDN="${fqdn}"
    printf '%s\n' "${pass}" >"${tmp}/master"
    MASTER_FILE="${tmp}/master"
    write_conf "${STATE_DIR}" "${TEST_PORT}" "${realm}"
    provision "${realm}"
    parse_secrets
    sync_principals "${realm}"
    export_keytab "${fqdn}" "${KEYTAB}"
    KRB5_CONFIG="${KRB5_CONF}" krb5kdc -n -P "${tmp}/kdc.pid" >"${tmp}/kdc.log" 2>&1 &
    local pid=$!
    local ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${pass}" | KRB5_CONFIG="${KRB5_CONF}" kinit "smokeuser@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || { cat "${tmp}/kdc.log" >&2; die "smoke: kinit failed against the throwaway KDC"; }
    tgt_list="$(KRB5_CONFIG="${KRB5_CONF}" klist)"
    grep -q "krbtgt/${realm}@${realm}" <<<"${tgt_list}" \
        || die "smoke: no TGT after kinit"
    keytab_list="$(KRB5_CONFIG="${KRB5_CONF}" klist -k "${KEYTAB}")"
    grep -q "cifs/${fqdn}@${realm}" <<<"${keytab_list}" \
        || die "smoke: service keytab lacks cifs/${fqdn}"
    # Review6 item-3 negative: an unreadable secrets file must fail loud,
    # never degrade to an empty account set.
    _unreadable="${tmp}/secrets-unreadable.env"
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\n' "${pass}" >"${_unreadable}"
    chmod 000 "${_unreadable}"
    if ( SECRETS_FILE="${_unreadable}" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with an unreadable secrets file (must be loud)"
    fi
    log "smoke: unreadable secrets refused loud (no silent empty accounts)"
    # Review7 item-4 negatives: empty, directory and account-less secrets
    # must all fail loud (never an empty realm served as success).
    _empty="${tmp}/secrets-empty.env"
    : >"${_empty}"
    if ( SECRETS_FILE="${_empty}" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with an empty secrets file (must be loud)"
    fi
    log "smoke: empty secrets refused loud"
    _dir="${tmp}/secrets-dir"
    mkdir -p "${_dir}"
    if ( SECRETS_FILE="${_dir}" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with a directory as secrets file (must be loud)"
    fi
    log "smoke: directory secrets refused loud"
    _noacct="${tmp}/secrets-noacct.env"
    printf '# no accounts here\nOTHER_THING=1\n' >"${_noacct}"
    if ( SECRETS_FILE="${_noacct}" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with zero ACCOUNT_ entries (must be loud)"
    fi
    log "smoke: zero-account secrets refused loud"
    # Review6 item-4: bind proof inside the container on the production
    # port (:88). The throwaway KDC must hold 88 while serving, with
    # only NET_BIND_SERVICE (capsh isolation is proven in CI).
    # No ss/iproute2 in this minimal image: read the kernel tables
    # directly (krb5kdc serves UDP; TCP appears for large tickets).
    # Port 88 == hex 0058. Capture-then-grep, never `cat | grep -q`.
    _hexport="$(printf '%04X' "${TEST_PORT}")"
    _proc_nets="$(cat /proc/net/udp /proc/net/udp6 /proc/net/tcp /proc/net/tcp6 2>/dev/null || true)"
    if ! grep -qi ":${_hexport}" <<<"${_proc_nets}"; then
        die "smoke: KDC does not hold :${TEST_PORT} inside the container (bind proof missing)"
    fi
    log "smoke: KDC holds :${TEST_PORT} inside the container (bind proven)"
    kill "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
    log "kinit + TGT + service keytab read-back proven"
    printf 'SMOKE-OK kdc %s\n' "$(dpkg-query -W -f='${Version}' krb5-kdc 2>/dev/null || echo unknown)"
}

case "${1:-}" in
    --version|-V) krb5kdc --version 2>&1 | head -n 1 ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_kdc ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
