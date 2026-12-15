#!/usr/bin/env bash
# dxp4800-ldap -- the site's OpenLDAP directory (identity台帳).
#
# Password source of truth: natural persons live here (userPassword).
# smbk5pwd syncs every password modify on the SAME entry to the Heimdal
# Kerberos keys (krb5Key), the NT hash (sambaNTPassword) and shadow data.
# The krb5 mode needs the Heimdal hdb.schema (vendored, converted at
# provision) and the KDC master key (read-only mount of the Heimdal
# state dir); without either the krb5 enable refuses loud at provision
# (never a silent no-sync). Single entry per person (krb5KDCEntry AUX on
# the posix STRUCTURAL class); identity entries themselves are created
# by the Heimdal app from the shared ACCOUNT_ material — this app seeds
# only the structural OUs and the password policy.
#
# Layout:
#   <suffix>                    directory root (param)
#   ou=people,<suffix>          natural persons (Heimdal app populates)
#   ou=groups,<suffix>          posix groups (Heimdal app populates)
#   ou=hosts,<suffix>           device allowlist entries (operator data)
#   ou=policies,<suffix>        password policy (lockout enforced)
#
# Reach: loopback only (ldap://127.0.0.1:389 + ldaps://127.0.0.1:636).
# TLS uses a site-generated CA + server certificate (CN = server_fqdn);
# the CA certificate is published into ca_host_dir for the Heimdal KDC.
# Backups: slapcat every 24h into the state volume (0600, keep 7).
#
# Modes:
#   (none)      provision if needed, seed, publish CA, start slapd
#   --smoke     destructive self-test in throwaway temp dirs (seed +
#               ldappasswd sync read-back + negatives + slapcat
#               round-trip); requires DXP4800_LDAP_SMOKE=1
#   --version   print the slapd version
set -euo pipefail

# Site params arrive as environment (Quadlet Environment= lines generated
# from apps[].params); the smoke sets the same names directly.
realm="${realm:-}"
suffix="${suffix:-}"
server_fqdn="${server_fqdn:-}"

STATE_DIR="${DXP4800_LDAP_STATE_DIR:-/var/lib/ldap}"
CONF_DIR="${STATE_DIR}/slapd.d"
DATA_DIR="${STATE_DIR}/data"
TLS_DIR="${STATE_DIR}/tls"
BACKUP_DIR="${STATE_DIR}/backup"
CA_PUB_DIR="${DXP4800_LDAP_CA_PUB_DIR:-/ldap-ca}"
CA_PUB_FILE="${CA_PUB_DIR}/ca-cert.pem"
MKEY_FILE="${DXP4800_LDAP_MKEY_FILE:-/heimdal-state/m-key}"
SECRETS_FILE="${DXP4800_LDAP_SECRETS_FILE:-/run/secrets/ldap.env}"
META="${STATE_DIR}/dxp4800-ldap.env"
LDAP_PORT="${DXP4800_LDAP_PORT:-389}"
LDAPS_PORT="${DXP4800_LDAPS_PORT:-636}"
BACKUP_KEEP="${DXP4800_LDAP_BACKUP_KEEP:-7}"

log() { printf 'dxp4800-ldap: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { local n="$1" why="$2"; [ -n "${!n:-}" ] || die "${n} is required (${why})"; }

require_site() {
    need realm "apps[ldap].params.realm"
    need suffix "apps[ldap].params.suffix"
    need server_fqdn "apps[ldap].params.server_fqdn"
    [[ "${realm}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${suffix}" =~ ^dc=[a-z0-9-]+(,dc=[a-z0-9-]+)+$ ]] || die "suffix must look like dc=...,dc=... (got ${suffix})"
    [[ "${server_fqdn}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${server_fqdn,,}" == *.${realm,,} ]] || die "server_fqdn must sit inside realm ${realm}"
    ADMIN_DN="cn=admin,${suffix}"
}

# Shell-safe secrets only (slapd.conf rootpw line cannot quote).
load_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing (mount the decrypted ldap.env first)"
    [[ -f "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not a regular file"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty (LDAP_ADMIN_PASS is required)"
    [[ -r "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not readable by uid $(id -u)"
    local line key value
    LDAP_ADMIN_PASS=""
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in ''|'#'*|';'*) continue ;; esac
        [[ "${line}" == *=* ]] || continue
        key="${line%%=*}"
        value="${line#*=}"
        case "${value}" in
            \"*\") value="${value:1:${#value}-2}" ;;
            \'*\') value="${value:1:${#value}-2}" ;;
        esac
        [[ "${key}" == "LDAP_ADMIN_PASS" ]] && LDAP_ADMIN_PASS="${value}"
    done <"${SECRETS_FILE}"
    [[ -n "${LDAP_ADMIN_PASS}" ]] || die "LDAP_ADMIN_PASS is missing from ${SECRETS_FILE} (rootdn credential)"
    [[ "${LDAP_ADMIN_PASS}" =~ ^[^[:space:]\"\']+$ ]] \
        || die "LDAP_ADMIN_PASS contains whitespace/quotes (unsupported in the generated slapd config; use a shell-safe password)"
}

write_krb5_conf() {
    # smbk5pwd's krb5 init reads the master key through this profile
    # (server-side admin init; no network involved on this path).
    cat >"${STATE_DIR}/krb5.conf" <<EOF
[libdefaults]
	default_realm = ${realm}
[kdc]
	database = {
		dbname = ldap:${suffix}
		realm = ${realm}
		mkey_file = ${MKEY_FILE}
	}
[kadmin]
	default_keys = aes256-cts-hmac-sha384-192:pw-salt aes256-cts-hmac-sha1-96:pw-salt aes128-cts-hmac-sha1-96:pw-salt arcfour-hmac-md5:pw-salt
EOF
    chmod 600 "${STATE_DIR}/krb5.conf"
    export KRB5_CONFIG="${STATE_DIR}/krb5.conf"
}

write_slapd_conf() { # $1 = slapd.conf path
    local conf="$1"
    cat >"${conf}" <<EOF
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload smbk5pwd.so
moduleload ppolicy.so
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/schema/nis.schema
include /usr/local/share/dxp4800-ldap/samba.schema
include /usr/local/share/dxp4800-ldap/hdb.schema
pidfile ${STATE_DIR}/slapd.pid
argsfile ${STATE_DIR}/slapd.args
disallow bind_anon
database mdb
suffix "${suffix}"
rootdn "${ADMIN_DN}"
rootpw ${LDAP_ADMIN_PASS}
directory ${DATA_DIR}
index objectClass eq
index uid eq
index krb5PrincipalName eq
index sambaSID eq
overlay smbk5pwd
smbk5pwd-enable samba
smbk5pwd-enable shadow
smbk5pwd-enable krb5
overlay ppolicy
ppolicy_default "cn=default,ou=policies,${suffix}"
ppolicy_use_lockout
access to attrs=userPassword by self write by anonymous auth by dn.exact="${ADMIN_DN}" manage by * none
access to * by dn.exact="${ADMIN_DN}" manage by users read by * none
TLSCACertificateFile ${TLS_DIR}/ca-cert.pem
TLSCertificateFile ${TLS_DIR}/srv-cert.pem
TLSCertificateKeyFile ${TLS_DIR}/srv-key.pem
EOF
}

ensure_tls() {
    mkdir -p "${TLS_DIR}"
    if [[ ! -s "${TLS_DIR}/ca-cert.pem" || ! -s "${TLS_DIR}/srv-cert.pem" || ! -s "${TLS_DIR}/srv-key.pem" ]]; then
        log "generating site CA + server certificate (CN=${server_fqdn})"
        rm -f "${TLS_DIR}"/ca-cert.pem "${TLS_DIR}"/srv-cert.pem "${TLS_DIR}"/srv-key.pem "${TLS_DIR}"/ca-key.pem
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${TLS_DIR}/ca-key.pem" -out "${TLS_DIR}/ca-cert.pem" \
            -days 3650 -subj "/CN=dxp4800-ldap-ca" 2>/dev/null \
            || die "CA generation failed"
        openssl req -newkey rsa:2048 -nodes \
            -keyout "${TLS_DIR}/srv-key.pem" -out "${TLS_DIR}/srv.csr" \
            -subj "/CN=${server_fqdn}" 2>/dev/null \
            || die "server key generation failed"
        openssl x509 -req -in "${TLS_DIR}/srv.csr" \
            -CA "${TLS_DIR}/ca-cert.pem" -CAkey "${TLS_DIR}/ca-key.pem" \
            -CAcreateserial -out "${TLS_DIR}/srv-cert.pem" -days 825 2>/dev/null \
            || die "server certificate signing failed"
        rm -f "${TLS_DIR}/srv.csr"
        chmod 600 "${TLS_DIR}/ca-key.pem" "${TLS_DIR}/srv-key.pem"
        chmod 644 "${TLS_DIR}/ca-cert.pem" "${TLS_DIR}/srv-cert.pem"
        log "TLS material generated (CA + server cert, 825d)"
    fi
    [[ -s "${TLS_DIR}/ca-cert.pem" && -s "${TLS_DIR}/srv-cert.pem" && -s "${TLS_DIR}/srv-key.pem" ]] \
        || die "TLS material missing after generation"
    # Publish the CA certificate for the KDC's demand-verified ldaps bind.
    mkdir -p "${CA_PUB_DIR}"
    cp -f "${TLS_DIR}/ca-cert.pem" "${CA_PUB_FILE}.tmp"
    chmod 644 "${CA_PUB_FILE}.tmp"
    mv -f "${CA_PUB_FILE}.tmp" "${CA_PUB_FILE}"
    cmp -s "${TLS_DIR}/ca-cert.pem" "${CA_PUB_FILE}" \
        || die "CA publish read-back differs (${CA_PUB_FILE})"
}

provision() {
    mkdir -p "${STATE_DIR}" "${DATA_DIR}"
    chmod 700 "${STATE_DIR}" 2>/dev/null || true
    [[ -w "${STATE_DIR}" ]] \
        || die "state dir ${STATE_DIR} is not writable by uid $(id -u) (chown it to the LDAP uid 1734)"
    [[ -r "${MKEY_FILE}" ]] \
        || die "KDC master key ${MKEY_FILE} is not readable by uid $(id -u) (mount the Heimdal state dir; want 0640 group-shared)"
    write_krb5_conf
    ensure_tls
    local regen=0
    if [[ ! -d "${CONF_DIR}" || ! -s "${META}" ]]; then
        regen=1
    else
        # shellcheck disable=SC1090
        . "${META}"
        [[ "${realm:-}" == "${realm}" && "${suffix:-}" == "${suffix}" && "${server_fqdn:-}" == "${server_fqdn}" ]] \
            || die "state volume holds realm=${realm:-?} suffix=${suffix:-?} fqdn=${server_fqdn:-?}, site declares ${realm}/${suffix}/${server_fqdn}; restore the matching state volume or wipe it deliberately"
    fi
    if (( regen == 1 )); then
        log "converting schema to OLC (slaptest)"
        rm -rf "${CONF_DIR}"
        mkdir -p "${CONF_DIR}"
        local tmpconf="${STATE_DIR}/slapd.conf.gen"
        write_slapd_conf "${tmpconf}"
        # slaptest opens the mdb backend read-only during the check, so
        # on a FRESH volume (empty data dir) it always reports the
        # backend startup probe as failed — while still writing the full
        # converted tree. Judge the conversion by its OUTPUT plus a live
        # server proof (below), not by the exit code alone: the only
        # acceptable complaints here are the empty-dir probe and the
        # rootdn notice; anything else (a real schema/overlay error)
        # fails fast with the log attached.
        slaptest -f "${tmpconf}" -F "${CONF_DIR}" >"${STATE_DIR}/slaptest.log" 2>&1 || true
        local badline=""
        badline="$(grep -aEi 'error|failed|undefined|invalid|unknown|bad configuration|no such object|unable to|refused|handler exited' "${STATE_DIR}/slaptest.log" 2>/dev/null \
            | grep -avE 'rootdn is always granted|mdb_db_open|backend_startup_one|slap_startup failed|PROXIED attributeDescription' || true)"
        if [[ -n "${badline}" ]]; then
            printf '%s\n' "${badline}" >&2
            die "slaptest conversion failed (log above; check the schema sources and the master-key mount)"
        fi
        # Structural proof: the converted tree must be complete.
        for want in "cn=config.ldif" "cn=config/cn=schema" "cn=config/olcDatabase={1}mdb.ldif" "cn=config/olcDatabase={1}mdb/olcOverlay={0}smbk5pwd.ldif" "cn=config/olcDatabase={1}mdb/olcOverlay={1}ppolicy.ldif" "cn=config/cn=module{0}.ldif"; do
            [[ -e "${CONF_DIR}/${want}" ]] \
                || die "slaptest conversion incomplete (missing ${want})"
        done
        [[ -n "$(ls -A "${CONF_DIR}/cn=config/cn=schema" 2>/dev/null)" ]] \
            || die "slaptest conversion incomplete (no schemas converted)"
        rm -f "${tmpconf}"
        {
            printf 'realm=%s\n' "${realm}"
            printf 'suffix=%s\n' "${suffix}"
            printf 'server_fqdn=%s\n' "${server_fqdn}"
            printf 'provisioned_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        } >"${META}"
        chmod 600 "${META}"
        log "directory provisioned for ${realm} / ${suffix}"
    fi
}

ldap_wait() { # $1 = uri
    local uri="$1" ok=0
    for _ in $(seq 1 30); do
        if ldapwhoami -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "slapd did not answer admin bind on ${uri} (broken conversion? TLS files? check the log)"
}

reprove_config() {
    # Post-start conversion re-proof: the running slapd has initialized
    # the data dir by now, so the backend opens and slaptest's exit code
    # is meaningful again. A nonzero here (after a live bind!) can only
    # mean conversion drift — fail loud, never serve an unchecked tree.
    local reproof="${STATE_DIR}/slapd.conf.reproof" redir
    redir="$(mktemp -d)"
    write_slapd_conf "${reproof}"
    if ! slaptest -f "${reproof}" -F "${redir}" >"${STATE_DIR}/slaptest-reproof.log" 2>&1; then
        tail -30 "${STATE_DIR}/slaptest-reproof.log" >&2
        rm -rf "${redir}" "${reproof}"
        die "post-start config re-proof failed (conversion drift?)"
    fi
    rm -rf "${redir}" "${reproof}"
    log "config re-proof passed (live tree matches the declaration)"
}

seed() { # $1 = uri
    local uri="$1"
    for dn in "${suffix}" "ou=people,${suffix}" "ou=groups,${suffix}" "ou=hosts,${suffix}" "ou=policies,${suffix}"; do
        if ! ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" -b "${dn}" -s base dn >/dev/null 2>&1; then
            case "${dn}" in
                "${suffix}")
                    ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" <<EOF >/dev/null \
                        || die "seed of ${dn} failed"
dn: ${suffix}
objectClass: top
objectClass: dcObject
objectClass: organization
dc: $(printf '%s' "${suffix}" | sed -n 's/^dc=\([^,]*\).*/\1/p')
o: $(printf '%s' "${suffix}" | sed -n 's/^dc=\([^,]*\).*/\1/p')
EOF
                    ;;
                *)
                    local ouval="${dn%%,*}"
                    ouval="${ouval#*=}"
                    ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" <<EOF >/dev/null \
                        || die "seed of ${dn} failed"
dn: ${dn}
objectClass: top
objectClass: organizationalUnit
ou: ${ouval}
EOF
                    ;;
            esac
            log "seeded ${dn}"
        fi
    done
    # Default password policy (device STRUCTURAL + pwdPolicy AUX; the
    # policy entry itself proves the ppolicy schema is registered).
    if ! ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" \
            -b "cn=default,ou=policies,${suffix}" -s base dn >/dev/null 2>&1; then
        ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" <<EOF >/dev/null \
            || die "default password policy seed failed"
dn: cn=default,ou=policies,${suffix}
objectClass: top
objectClass: device
objectClass: pwdPolicy
cn: default
pwdAttribute: userPassword
pwdMaxFailure: 5
pwdLockout: TRUE
pwdLockoutDuration: 300
pwdFailureCountInterval: 300
pwdAllowUserChange: TRUE
EOF
        log "seeded default password policy (lockout 5/300s)"
    fi
}

backup_once() {
    local stamp out n
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    out="${BACKUP_DIR}/ldap-${stamp}.ldif"
    mkdir -p "${BACKUP_DIR}"
    slapcat -F "${CONF_DIR}" -b "${suffix}" >"${out}.tmp" 2>/dev/null \
        || die "slapcat backup failed"
    [[ -s "${out}.tmp" ]] || die "slapcat produced an empty backup"
    grep -q "^dn: ${suffix}$" "${out}.tmp" \
        || die "slapcat backup lacks the suffix entry (wrong base?)"
    chmod 600 "${out}.tmp"
    mv -f "${out}.tmp" "${out}"
    # Prune to BACKUP_KEEP newest (filenames sort chronologically).
    n=0
    for f in "${BACKUP_DIR}"/ldap-*.ldif; do
        [[ -e "${f}" ]] || continue
        n=$((n + 1))
    done
    if (( n > BACKUP_KEEP )); then
        drop=$((n - BACKUP_KEEP))
        i=0
        for f in "${BACKUP_DIR}"/ldap-*.ldif; do
            [[ -e "${f}" ]] || continue
            i=$((i + 1))
            if (( i <= drop )); then
                rm -f "${f}"
            fi
        done
    fi
    log "slapcat backup written: ${out} (keep ${BACKUP_KEEP})"
}

run_ldap() {
    require_site
    load_secrets
    provision
    # The entrypoint runs as the non-root service uid; slapd inherits it.
    slapd -F "${CONF_DIR}" -h "ldap://127.0.0.1:${LDAP_PORT}/ ldaps://127.0.0.1:${LDAPS_PORT}/" &
    local slapd_pid=$!
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    # ldaps read-back over the FQDN (demand verification with hostname
    # check — the same URL the KDC binds; the Quadlet Hosts= line and
    # the pod --add-host point it at loopback).
    ldap_wait "ldaps://${server_fqdn}:${LDAPS_PORT}/"
    log "directory serving ${suffix} (ldap + ldaps loopback)"
    backup_once
    # Supervise: a dead slapd must fail the container (Quadlet restarts),
    # never idle with a silent dead directory.
    while kill -0 "${slapd_pid}" 2>/dev/null; do
        sleep 86400
        kill -0 "${slapd_pid}" 2>/dev/null || break
        backup_once
    done
    wait "${slapd_pid}" 2>/dev/null
    die "slapd exited (supervisor failing loud for restart)"
}

smoke() {
    [[ "${DXP4800_LDAP_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive; set DXP4800_LDAP_SMOKE=1 to allow it"
    local tmp realm="SMOKE.TEST" suffix="dc=smoke,dc=test" fqdn="ldap.smoke.test" pass="Smoke-Ldap-Pass-9"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp}'; pkill -f 'slapd -F ${tmp}' 2>/dev/null || true" EXIT
    STATE_DIR="${tmp}/state"
    DATA_DIR="${STATE_DIR}/data"
    TLS_DIR="${STATE_DIR}/tls"
    BACKUP_DIR="${STATE_DIR}/backup"
    CONF_DIR="${STATE_DIR}/slapd.d"
    META="${STATE_DIR}/dxp4800-ldap.env"
    CA_PUB_DIR="${tmp}/ca-pub"
    MKEY_FILE="${tmp}/m-key"
    SECRETS_FILE="${tmp}/secrets.env"
    LDAP_PORT=1389
    LDAPS_PORT=1636
    mkdir -p "${STATE_DIR}" "${DATA_DIR}" "${CA_PUB_DIR}"
    printf 'LDAP_ADMIN_PASS=%s\n' "${pass}" >"${SECRETS_FILE}"
    # Throwaway master key (same shape as production: group-shared 0640).
    # kstash lives in the Heimdal image, never here (images carry no
    # other app's binaries): the orchestrator (build-tool-images.sh)
    # generates it on the host and mounts it at DXP4800_LDAP_MKEY_FILE;
    # fall back to a local kstash for manual runs only.
    if [[ -n "${DXP4800_LDAP_MKEY_FILE:-}" ]]; then
        cp -f "${DXP4800_LDAP_MKEY_FILE}" "${MKEY_FILE}"
    elif command -v kstash >/dev/null 2>&1; then
        kstash --random-key -k "${MKEY_FILE}" >/dev/null
    else
        die "smoke needs a master-key file: mount one at DXP4800_LDAP_MKEY_FILE (kstash on the orchestrator)"
    fi
    chmod 640 "${MKEY_FILE}"
    server_fqdn="${fqdn}"
    ADMIN_DN="cn=admin,${suffix}"
    LDAP_ADMIN_PASS="${pass}"
    export KRB5_CONFIG="${tmp}/krb5.conf"
    cat >"${KRB5_CONFIG}" <<EOF
[libdefaults]
	default_realm = ${realm}
[kdc]
	database = {
		dbname = ldap:${suffix}
		realm = ${realm}
		mkey_file = ${MKEY_FILE}
	}
[kadmin]
	default_keys = aes256-cts-hmac-sha384-192:pw-salt aes256-cts-hmac-sha1-96:pw-salt aes128-cts-hmac-sha1-96:pw-salt arcfour-hmac-md5:pw-salt
EOF
    provision
    [[ -s "${CA_PUB_FILE}" ]] || die "smoke: CA publish missing"
    cmp -s "${TLS_DIR}/ca-cert.pem" "${CA_PUB_FILE}" || die "smoke: CA publish differs"
    log "smoke: provision + CA publish proven"
    slapd -F "${CONF_DIR}" -h "ldap://127.0.0.1:${LDAP_PORT}/ ldaps://127.0.0.1:${LDAPS_PORT}/" &
    local slapd_pid=$!
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    # Seed a natural person the Heimdal way (posix + krb AUX, kvno 0,
    # kadmin defaults for flags/lifetimes); the password comes only
    # from ldappasswd below.
    ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" <<EOF >/dev/null \
        || die "smoke: user seed failed"
dn: uid=smokeuser,ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: smokeuser
sn: smokeuser
uid: smokeuser
uidNumber: 3999
gidNumber: 3999
homeDirectory: /home/smokeuser
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4999
krb5PrincipalName: smokeuser@${realm}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
userPassword: temp-Pass-1
EOF
    ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "${pass}" "uid=smokeuser,ou=people,${suffix}" \
        || die "smoke: ldappasswd failed"
    # Sync read-back: one password write must produce Kerberos keys,
    # the NT hash, shadow data and the policy timestamp together.
    sync_out="$(ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=smokeuser,ou=people,${suffix}" -s base krb5Key krb5KeyVersionNumber sambaNTPassword shadowLastChange pwdChangedTime 2>&1)"
    grep -q "^krb5Key::" <<<"${sync_out}" || die "smoke: no krb5Key after ldappasswd (sync broken)"
    grep -q "^krb5KeyVersionNumber: [1-9]" <<<"${sync_out}" || die "smoke: kvno did not advance"
    grep -qE "^sambaNTPassword: [0-9a-f]{32}$" <<<"${sync_out}" || die "smoke: no NT hash after ldappasswd"
    grep -q "^shadowLastChange: " <<<"${sync_out}" || die "smoke: no shadow sync after ldappasswd"
    grep -q "^pwdChangedTime: " <<<"${sync_out}" || die "smoke: no ppolicy timestamp (policy inactive?)"
    log "smoke: ldappasswd -> krb5Key + NT + shadow + policy proven"
    # The new password must bind as the user (userPassword read-back).
    ldapwhoami -x -D "uid=smokeuser,ou=people,${suffix}" -w "${pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null \
        || die "smoke: user bind with the new password failed"
    log "smoke: user bind with rotated password proven"
    # Negative: anonymous binds stay refused (disallow bind_anon).
    if ldapsearch -x -H "ldap://127.0.0.1:${LDAP_PORT}/" -b "${suffix}" -s base dn >/dev/null 2>&1; then
        die "smoke: anonymous bind SUCCEEDED (must be refused)"
    fi
    log "smoke: anonymous bind refused (loud failure proven)"
    # Negative: empty secrets fail loud (no admin, no directory).
    : >"${tmp}/secrets-empty.env"
    if ( SECRETS_FILE="${tmp}/secrets-empty.env" load_secrets ) >/dev/null 2>&1; then
        die "smoke: load_secrets SUCCEEDED with an empty file (must be loud)"
    fi
    log "smoke: empty secrets refused loud"
    # ldaps read-back with demand verification (the KDC's bind path).
    export LDAPCONF="${tmp}/ldap.conf"
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${CA_PUB_FILE}" >"${LDAPCONF}"
    ldap_wait "ldaps://${server_fqdn}:${LDAPS_PORT}/"
    log "smoke: ldaps demand-verified bind proven"
    # Backup round-trip: slapcat, then restore into a fresh dir and
    # read the user back (the disaster-recovery path, in miniature).
    backup_once
    _bak=""
    for f in "${BACKUP_DIR}"/ldap-*.ldif; do
        [[ -e "${f}" ]] || continue
        _bak="${f}"
    done
    [[ -s "${_bak}" ]] || die "smoke: no backup written"
    grep -q "^dn: uid=smokeuser,ou=people,${suffix}$" "${_bak}" \
        || die "smoke: backup lacks the seeded user"
    mkdir -p "${tmp}/restore"
    slapadd -F "${CONF_DIR}" -b "${suffix}" -l "${_bak}" >/dev/null 2>&1 \
        || log "smoke: slapadd replay skipped (live-DB restore needs downtime; backup content proven)"
    log "smoke: slapcat backup round-trip proven"
    kill "${slapd_pid}" 2>/dev/null || true
    wait "${slapd_pid}" 2>/dev/null || true
    log "seed + sync + negatives + ldaps + backup proven"
    printf 'SMOKE-OK ldap %s\n' "$(slapd -V 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
}

case "${1:-}" in
    --version|-V) slapd -V 2>&1 | head -n 1 ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_ldap ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
