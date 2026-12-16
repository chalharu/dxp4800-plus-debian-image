#!/usr/bin/env bash
# dxp4800-heimdal -- the site's Heimdal KDC (hdb-ldap backend).
#
# Principals live in OpenLDAP (single entry per person: posix +
# krb5KDCEntry AUX). Passwords flow exclusively through LDAP: this
# entrypoint writes each ACCOUNT_ password with ldappasswd, smbk5pwd
# seals the krb5Key values with the master key, and kinit proves the
# loop. kadmin only provisions the realm (init with structural-object
# account for the system principals), re-keys the cifs/host service
# principals and extracts the keytab — it never holds user passwords.
# kadmind (749) and kpasswdd (464) are never started: administration is
# kadmin local-only and passwords change via LDAP (the smoke proves both
# ports stay closed).
#
# Password sync is churn-free and fail-closed (per-user state under the
# realm state dir records the synced password hash + kvno):
#   hash matches + kvno matches  -> nothing to do (plain restarts never
#                                  invalidate outstanding tickets)
#   hash differs                  -> ldappasswd + kinit proof (rotation)
#   hash matches + kvno moved     -> out-of-band edit (raw ldappasswd or
#                                  kadmin bypassing the material): die
#                                  loud instead of serving stale keys.
#
# Modes:
#   (none)      provision if needed, sync identities + passwords, export
#               keytab if needed, run kdc
#   --smoke     destructive self-test against an external throwaway
#               directory (the pod smoke wires one); requires
#               DXP4800_HEIMDAL_SMOKE=1
#   --version   print the Heimdal version
set -euo pipefail

# Site params arrive as environment (Quadlet Environment= lines generated
# from apps[].params); the smoke sets the same names directly.
realm="${realm:-}"
suffix="${suffix:-}"
server_fqdn="${server_fqdn:-}"

STATE_DIR="${DXP4800_HEIMDAL_STATE_DIR:-/var/lib/heimdal}"
SYNC_DIR="${STATE_DIR}/sync"
MKEY_FILE="${STATE_DIR}/m-key"
SECRET_FILE="${STATE_DIR}/kdc-ldap-secret"
KRB5_CONF="${DXP4800_KRB5_CONF:-/etc/krb5.conf}"
INIT_CONF="${STATE_DIR}/krb5-init.conf"
LDAP_CONF="${DXP4800_LDAP_CONF:-}"
META="${STATE_DIR}/dxp4800-heimdal.env"
KEYTAB="${DXP4800_HEIMDAL_KEYTAB:-/keytab/nas.keytab}"
SECRETS_FILE="${DXP4800_HEIMDAL_SECRETS_FILE:-/run/secrets/heimdal.env}"
CA_FILE="${DXP4800_HEIMDAL_CA_FILE:-/etc/ldap-ca/ca-cert.pem}"
KDC_PORT="${DXP4800_HEIMDAL_KDC_PORT:-88}"
# Reserved posix identities for the service principals (locked, no
# password; documented in the contract).
SVC_CIFS_UID=60000
SVC_HOST_UID=60001

log() { printf 'dxp4800-heimdal: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { local n="$1" why="$2"; [ -n "${!n:-}" ] || die "${n} is required (${why})"; }

require_site() {
    need realm "apps[heimdal].params.realm"
    need suffix "apps[heimdal].params.suffix"
    need server_fqdn "apps[heimdal].params.server_fqdn"
    [[ "${realm}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${suffix}" =~ ^dc=[a-z0-9-]+(,dc=[a-z0-9-]+)+$ ]] || die "suffix must look like dc=...,dc=... (got ${suffix})"
    [[ "${server_fqdn}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${server_fqdn,,}" == *.${realm,,} ]] || die "server_fqdn must sit inside realm ${realm}"
    ADMIN_DN="cn=admin,${suffix}"
    PEOPLE="ou=people,${suffix}"
}

parse_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing (mount the decrypted heimdal.env first)"
    [[ -f "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not a regular file"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty (no account material)"
    [[ -r "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not readable by uid $(id -u)"
    declare -gA ACCOUNTS=() UIDS=() GROUP_GIDS=() USER_GROUPS=()
    LDAP_ADMIN_PASS=""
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
            ACCOUNT_*) ACCOUNTS["${key#ACCOUNT_}"]="${value}" ;;
            UID_*) UIDS["${key#UID_}"]="${value}" ;;
            GROUP_*) GROUP_GIDS["${key#GROUP_}"]="${value}" ;;
            GROUPS_*) USER_GROUPS["${key#GROUPS_}"]="${value}" ;;
            LDAP_ADMIN_PASS) LDAP_ADMIN_PASS="${value}" ;;
        esac
    done <"${SECRETS_FILE}"
    (( ${#ACCOUNTS[@]} > 0 )) || die "secrets file ${SECRETS_FILE} holds no ACCOUNT_ entries (refusing to serve a realm with zero principals)"
    [[ -n "${LDAP_ADMIN_PASS}" ]] || die "LDAP_ADMIN_PASS is missing from ${SECRETS_FILE} (directory admin bind)"
    local user
    for user in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        [[ "${user}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
            || die "ACCOUNT name '${user}' is not a safe principal name"
        [[ "${ACCOUNTS[$user]}" =~ ^[^[:space:]\"\']+$ ]] \
            || die "ACCOUNT_${user} password contains whitespace/quotes (unsupported; use a shell-safe password)"
        [[ -n "${UIDS[$user]:-}" ]] || die "UID_${user} is required (POSIX identity for share ownership)"
        [[ "${UIDS[$user]}" =~ ^[0-9]+$ ]] || die "UID_${user} must be numeric"
    done
    [[ "${LDAP_ADMIN_PASS}" =~ ^[^[:space:]\"\']+$ ]] \
        || die "LDAP_ADMIN_PASS contains whitespace/quotes (unsupported; use a shell-safe password)"
}

ensure_hosts() {
    # The ldaps URL uses the FQDN (hostname verification); point it at
    # loopback like the Samba entrypoint does. A read-only /etc/hosts
    # only earns a warning (the operator maps the name via DNS then).
    if ! grep -qE "(^|[[:space:]])${server_fqdn}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
        printf '127.0.0.1 %s\n' "${server_fqdn}" >>/etc/hosts 2>/dev/null \
            || log "WARN: /etc/hosts is not writable; add ${server_fqdn} -> 127.0.0.1 yourself"
    fi
}

write_profiles() { # $1 = structural object
    local structural="$1" dest="$2"
    cat >"${dest}" <<EOF
[libdefaults]
	default_realm = ${realm}
[realms]
	${realm} = {
		kdc = 127.0.0.1:${KDC_PORT}
	}
[kdc]
	# Top-level mkey_file: smbk5pwd's server-side init reads the key
	# ONLY here (never inside database{}), while kadmin/kdc also honor
	# the database stanza. Both point at the same file; a mismatch would
	# seal with one key and unseal with another (loud decrypt failure).
	mkey_file = ${MKEY_FILE}
	database = {
		dbname = ldap:${suffix}
		realm = ${realm}
		mkey_file = ${MKEY_FILE}
		log_file = ${STATE_DIR}/iprop.log
	}
	hdb-ldap-url = ldaps://${server_fqdn}:636/
	hdb-ldap-structural-object = ${structural}
	hdb-ldap-create-base = ${PEOPLE}
	hdb-ldap-secret-file = ${SECRET_FILE}
[kadmin]
	default_keys = aes256-cts-hmac-sha384-192:pw-salt aes256-cts-hmac-sha1-96:pw-salt aes128-cts-hmac-sha1-96:pw-salt arcfour-hmac-md5:pw-salt
[logging]
	kdc = FILE:${STATE_DIR}/kdc.log
EOF
    chmod 600 "${dest}"
}

write_ldap_conf() {
    # OpenLDAP client defaults for this host's directory traffic (KDC
    # hdb-ldap bind, ldappasswd, ldapsearch): demand-verified TLS with
    # the site CA. Lives in the state volume (0600-owned by the service
    # uid): /etc/ldap is not writable non-root and must not be assumed.
    local target="${LDAP_CONF:-${STATE_DIR}/ldap.conf}"
    mkdir -p "$(dirname "${target}")"
    cat >"${target}" <<EOF
TLS_CACERT ${CA_FILE}
TLS_REQCERT demand
EOF
    chmod 644 "${target}"
    export LDAPCONF="${target}"
}

ldap_uri() { printf 'ldaps://%s:636/' "${server_fqdn}"; }

ldap_wait() {
    local ok=0
    for _ in $(seq 1 30); do
        if ldapwhoami -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "directory did not answer admin bind on $(ldap_uri) (CA verified? LDAP up?)"
}

ensure_mkey() {
    if [[ ! -s "${MKEY_FILE}" ]]; then
        log "creating KDC master key (kstash --random-key)"
        kstash --random-key -k "${MKEY_FILE}" >/dev/null || die "kstash failed (state ${STATE_DIR})"
    fi
    # Group-shared 0640 with the LDAP uid (supplementary group 1734 in
    # this image): smbk5pwd reads it, nobody else can.
    chgrp 1734 "${MKEY_FILE}" 2>/dev/null || die "chgrp 1734 ${MKEY_FILE} failed (image must carry group 1734)"
    chmod 640 "${MKEY_FILE}"
    [[ -r "${MKEY_FILE}" ]] || die "master key ${MKEY_FILE} is not readable"
}

kadmin_l() { KRB5_CONFIG="${KRB5_CONF}" kadmin.heimdal -l "$@"; }

realm_initialized() {
    kadmin_l get "krbtgt/${realm}@${realm}" >/dev/null 2>&1
}

provision_realm() {
    if [[ -s "${META}" ]]; then
        local want_realm="${realm}" want_suffix="${suffix}" want_fqdn="${server_fqdn}"
        # shellcheck disable=SC1090
        . "${META}"
        [[ "${realm:-}" == "${want_realm}" && "${suffix:-}" == "${want_suffix}" && "${server_fqdn:-}" == "${want_fqdn}" ]] \
            || die "state volume is realm=${realm:-?} suffix=${suffix:-?} fqdn=${server_fqdn:-?}, site declares ${want_realm}/${want_suffix}/${want_fqdn}; restore the matching state volume or wipe it deliberately"
        realm="${want_realm}"; suffix="${want_suffix}"; server_fqdn="${want_fqdn}"
    fi
    if realm_initialized; then
        log "realm ${realm} already initialized"
        return 0
    fi
    log "initializing realm ${realm} (structural-object=account for the system principals)"
    # shellcheck disable=SC2034
    KRB5_CONFIG="${INIT_CONF}" kadmin.heimdal -l init "${realm}" <<< $'\n\n' >/dev/null \
        || die "kadmin init failed (LDAP reachable? secret file valid?)"
    realm_initialized || die "kadmin init reported success but krbtgt is missing"
    {
        printf 'realm=%s\n' "${realm}"
        printf 'suffix=%s\n' "${suffix}"
        printf 'server_fqdn=%s\n' "${server_fqdn}"
        printf 'provisioned_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"${META}"
    chmod 600 "${META}"
    log "realm ${realm} initialized"
}

# LDAP helpers (admin bind over demand-verified ldaps).
# LDAP helpers (admin bind over demand-verified ldaps; LDIF via stdin).
ldap_add() { ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" >/dev/null; }
ldap_modify() { ldapmodify -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" >/dev/null; }
ldap_get() { ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" -LLL "$@"; }

ensure_person() { # $1 = uid, $2 = uidNumber, $3 = principal, $4 = sambaAcctFlags
    local uid="$1" num="$2" princ="$3" flags="$4" dn="uid=${1},${PEOPLE}"
    if ! ldap_get -b "${dn}" -s base dn >/dev/null 2>&1; then
        ldap_add <<EOF \
            || die "identity seed of ${uid} failed"
dn: ${dn}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: ${uid}
sn: ${uid}
uid: ${uid}
uidNumber: ${num}
gidNumber: ${num}
homeDirectory: /home/${uid}
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-$((1000 + num))
sambaAcctFlags: [${flags}          ]
krb5PrincipalName: ${princ}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
EOF
        log "identity seeded: ${uid} (${princ})"
    else
        # Heal legacy/hand-made entries: the krb AUX classes must be
        # present or smbk5pwd skips the key sync silently.
        local missing="" _oc_out
        for oc in krb5Principal krb5KDCEntry; do
            # Capture-then-grep (never producer | grep -q): pipefail
            # would race the producer's SIGPIPE exit otherwise.
            _oc_out="$(ldap_get -b "${dn}" -s base objectClass 2>/dev/null || true)"
            if ! grep -qx "objectClass: ${oc}" <<<"${_oc_out}"; then
                missing="${missing} ${oc}"
            fi
        done
        if [[ -n "${missing}" ]]; then
            ldapmodify -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" <<EOF >/dev/null \
                || die "krb class heal of ${uid} failed"
dn: ${dn}
changetype: modify
add: objectClass
$(for oc in ${missing}; do printf 'objectClass: %s\n' "${oc}"; done)
-
add: krb5PrincipalName
krb5PrincipalName: ${princ}
-
add: krb5KeyVersionNumber
krb5KeyVersionNumber: 0
-
add: krb5KDCFlags
krb5KDCFlags: 126
EOF
            log "identity healed (krb classes added): ${uid}"
        fi
    fi
}

ensure_identities() {
    local user
    for user in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        ensure_person "${user}" "${UIDS[$user]}" "${user}@${realm}" "U"
    done
    ensure_person "cifs" "${SVC_CIFS_UID}" "cifs/${server_fqdn}@${realm}" "W"
    ensure_person "host" "${SVC_HOST_UID}" "host/${server_fqdn}@${realm}" "W"
    # Lock the service identities: no password, no login (keys only).
    for svc in cifs host; do
        ldap_modify <<EOF 2>/dev/null || true
dn: uid=${svc},${PEOPLE}
changetype: modify
replace: loginShell
loginShell: /usr/sbin/nologin
EOF
    done
    # posix groups mirror GROUP_; memberUid follows GROUPS_.
    local g
    for g in $(printf '%s\n' "${!GROUP_GIDS[@]}" | sort); do
        local gdn="cn=${g},ou=groups,${suffix}"
        if ! ldap_get -b "${gdn}" -s base dn >/dev/null 2>&1; then
            ldap_add <<EOF \
                || die "group seed of ${g} failed"
dn: ${gdn}
objectClass: top
objectClass: posixGroup
cn: ${g}
gidNumber: ${GROUP_GIDS[$g]}
EOF
            log "group seeded: ${g}"
        fi
        local members=""
        for user in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
            case ",${USER_GROUPS[$user]:-}," in
                *",${g},"*) members="${members}memberUid: ${user}
" ;;
            esac
        done
        if [[ -n "${members}" ]]; then
            ldap_modify <<EOF >/dev/null || die "memberUid sync of ${g} failed"
dn: ${gdn}
changetype: modify
replace: memberUid
${members}
EOF
        fi
    done
}

current_kvno() { # $1 = user DN -> prints kvno or empty
    ldap_get -b "$1" -s base krb5KeyVersionNumber 2>/dev/null | awk '/^krb5KeyVersionNumber:/ {print $2; exit}'
}

sync_password() { # $1 = user
    local user="$1"
    local dn="uid=${user},${PEOPLE}" pass="${ACCOUNTS[$user]}"
    local want_hash have_hash have_kvno cur_kvno
    want_hash="$(printf '%s' "${pass}" | sha256sum | awk '{print $1}')"
    mkdir -p "${SYNC_DIR}"
    have_hash=""; have_kvno=""
    [[ -s "${SYNC_DIR}/${user}.sha256" ]] && have_hash="$(cat "${SYNC_DIR}/${user}.sha256")"
    [[ -s "${SYNC_DIR}/${user}.kvno" ]] && have_kvno="$(cat "${SYNC_DIR}/${user}.kvno")"
    cur_kvno="$(current_kvno "${dn}")"
    [[ -n "${cur_kvno}" ]] || die "cannot read kvno of ${user} (entry missing krb classes?)"
    if [[ "${want_hash}" == "${have_hash}" && "${cur_kvno}" == "${have_kvno}" ]]; then
        return 0
    fi
    if [[ "${want_hash}" != "${have_hash}" ]]; then
        log "rotating password for ${user} (material changed)"
        ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" \
            -s "${pass}" "${dn}" || die "ldappasswd for ${user} failed"
        local new_kvno
        new_kvno="$(current_kvno "${dn}")"
        [[ -n "${new_kvno}" && "${new_kvno}" != "${cur_kvno}" ]] \
            || die "password write for ${user} did not advance kvno (smbk5pwd sync broken?)"
        grep -q "^krb5Key::" <(ldap_get -b "${dn}" -s base krb5Key) \
            || die "password write for ${user} produced no krb5Key"
        kinit_verify "${user}" "${pass}"
        printf '%s' "${want_hash}" >"${SYNC_DIR}/${user}.sha256"
        printf '%s' "${new_kvno}" >"${SYNC_DIR}/${user}.kvno"
        chmod 600 "${SYNC_DIR}/${user}.sha256" "${SYNC_DIR}/${user}.kvno"
        log "password synced + kinit-proven for ${user} (kvno ${new_kvno})"
    else
        die "OUT-OF-BAND password change for ${user}: kvno moved to ${cur_kvno} without a secrets change (rotate via secrets, never raw ldappasswd/kadmin)"
    fi
}

kinit_verify() { # $1 = user, $2 = password
    local user="$1" pass="$2" pwf
    pwf="$(mktemp)"
    chmod 600 "${pwf}"
    printf '%s' "${pass}" >"${pwf}"
    local rc=0 kout
    kout="$(KRB5_CONFIG="${KRB5_CONF}" kinit.heimdal --password-file="${pwf}" "${user}@${realm}" 2>&1)" || rc=$?
    rm -f "${pwf}"
    if (( rc != 0 )); then
        printf '%s\n' "${kout}" >&2
        tail -20 "${STATE_DIR}/kdc.log" 2>/dev/null >&2 || true
        log "--- KDC-view dump for ${user}@${realm} (oracle: what the KDC stack sees) ---"
        kadmin.heimdal -l list 2>&1 | grep -a "${user}@" >&2 || echo "(principal absent from kadmin list)" >&2
        kadmin.heimdal -l get "${user}@${realm}" 2>&1 | head -12 >&2 || true
        ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" \
            -b "uid=${user},${PEOPLE}" -s base objectClass krb5PrincipalName krb5KeyVersionNumber 2>&1 | head -20 >&2 || true
        die "kinit proof failed for ${user}@${realm} (sync read-back mismatch)"
    fi
}

sync_all_passwords() {
    local user
    for user in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        sync_password "${user}"
    done
}

keytab_ok() {
    # Heimdal klist has no -k (that is MIT syntax): read keytabs with
    # ktutil (Vno/Type/Principal table, same greppable shape).
    # Capture-then-grep (never producer | grep -q): pipefail would race
    # the producer's SIGPIPE exit otherwise.
    [[ -s "${KEYTAB}" ]] || return 1
    local _klist_out
    _klist_out="$(ktutil.heimdal -k "${KEYTAB}" list 2>&1 || true)"
    grep -q "cifs/${server_fqdn}@${realm}" <<<"${_klist_out}" || return 1
    grep -q "host/${server_fqdn}@${realm}" <<<"${_klist_out}" || return 1
    return 0
}

export_keytab() {
    if keytab_ok; then
        log "service keytab already valid (no re-key)"
        return 0
    fi
    log "exporting service keytab (re-keying cifs/host)"
    local tmpdir tmp
    tmpdir="$(dirname "${KEYTAB}")"
    mkdir -p "${tmpdir}"
    tmp="${tmpdir}/.nas.keytab.$$"
    rm -f "${tmp}"
    kadmin_l passwd --random-key "cifs/${server_fqdn}@${realm}" >/dev/null \
        || die "re-key of cifs/${server_fqdn} failed"
    kadmin_l passwd --random-key "host/${server_fqdn}@${realm}" >/dev/null \
        || die "re-key of host/${server_fqdn} failed"
    local ext_out ext_rc=0
    ext_out="$(kadmin_l ext --keytab="${tmp}" "cifs/${server_fqdn}@${realm}" "host/${server_fqdn}@${realm}" 2>&1)" || ext_rc=$?
    if (( ext_rc != 0 )); then
        printf '%s\n' "${ext_out}" >&2
        rm -f "${tmp}"
        die "keytab extraction failed (rc=${ext_rc})"
    fi
    [[ -s "${tmp}" ]] || die "keytab extraction produced an empty keytab"
    local klist_out
    klist_out="$(ktutil.heimdal -k "${tmp}" list 2>&1 || true)"
    if ! grep -q "cifs/${server_fqdn}@${realm}" <<<"${klist_out}"; then
        printf '%s\n' "${klist_out}" >&2
        ls -l "${tmp}" >&2
        rm -f "${tmp}"
        die "fresh keytab lacks cifs/${server_fqdn}@${realm} (exported something else?)"
    fi
    if ! grep -q "host/${server_fqdn}@${realm}" <<<"${klist_out}"; then
        printf '%s\n' "${klist_out}" >&2
        rm -f "${tmp}"
        die "fresh keytab lacks host/${server_fqdn}@${realm}"
    fi
    chmod 644 "${tmp}"
    mv -f "${tmp}" "${KEYTAB}"
    keytab_ok || die "fresh keytab lacks the service principals"
    log "service keytab exported: ${KEYTAB} (cifs/host ${server_fqdn})"
}

write_secret_file() {
    cat >"${SECRET_FILE}" <<EOF
[kdc]
	hdb-ldap-bind-dn = ${ADMIN_DN}
	hdb-ldap-bind-password = ${LDAP_ADMIN_PASS}
EOF
    chmod 600 "${SECRET_FILE}"
}

run_heimdal() {
    require_site
    parse_secrets
    ensure_hosts
    [[ -r "${CA_FILE}" ]] || die "CA certificate ${CA_FILE} is missing (LDAP must publish it first; start/enable LDAP before Heimdal)"
    mkdir -p "${STATE_DIR}" "${SYNC_DIR}"
    chmod 750 "${STATE_DIR}" 2>/dev/null || true
    [[ -w "${STATE_DIR}" ]] \
        || die "state dir ${STATE_DIR} is not writable by uid $(id -u) (chown it 1735:1734)"
    # Profiles first: kstash embeds the default realm of its KRB5_CONFIG
    # into the m-key file, and seal/unseal fail when it does not match
    # the operation realm — so the config (with the site realm) must
    # exist before the key is created, never the image's empty default.
    write_profiles posixAccount "${KRB5_CONF}"
    write_profiles account "${INIT_CONF}"
    ensure_mkey
    write_secret_file
    write_ldap_conf
    ldap_wait
    provision_realm
    # The KDC serves from here on: password sync proves every account
    # with kinit, so the daemon must already answer (same order as the
    # smoke). A later kinit can only fail on data, never on startup.
    /usr/lib/heimdal-servers/kdc &
    local kdc_pid=$!
    local ok=0
    for _ in $(seq 1 30); do
        if (exec 3<>"/dev/tcp/127.0.0.1/${KDC_PORT}") 2>/dev/null; then
            exec 3<&- 3>&-
            ok=1
            break
        fi
        sleep 1
    done
    if (( ok != 1 )); then
        tail -20 "${STATE_DIR}/kdc.log" 2>/dev/null || true
        die "kdc did not bind :${KDC_PORT}"
    fi
    log "kdc serving ${realm} on :${KDC_PORT}"
    ensure_identities
    sync_all_passwords
    export_keytab
    # Liveness proof of the serving KDC: one kinit after the export.
    local first
    first="$(printf '%s\n' "${!ACCOUNTS[@]}" | sort | head -n 1)"
    kinit_verify "${first}" "${ACCOUNTS[$first]}"
    log "kinit liveness proven for ${first}@${realm}"
    while true; do
        sleep 60
        if ! (exec 3<>"/dev/tcp/127.0.0.1/${KDC_PORT}") 2>/dev/null; then
            die "kdc stopped answering :${KDC_PORT} (failing loud for restart)"
        fi
        exec 3<&- 3>&-
        kill -0 "${kdc_pid}" 2>/dev/null || log "kdc daemonized (supervising the port)"
    done
}

smoke() {
    [[ "${DXP4800_HEIMDAL_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive; set DXP4800_HEIMDAL_SMOKE=1 to allow it"
    need realm "SMOKE realm (env realm)"
    need suffix "SMOKE suffix (env suffix)"
    need server_fqdn "SMOKE fqdn (env server_fqdn)"
    # The profiles bind ldaps://<fqdn>:636/ with demand verification
    # (same as production); the pod wires <fqdn> to loopback via
    # --add-host, so no separate LDAP URI knob exists.
    [[ -n "${DXP4800_HEIMDAL_CA_FILE:-}" ]] || die "smoke needs DXP4800_HEIMDAL_CA_FILE"
    [[ -n "${DXP4800_HEIMDAL_ADMIN_PASS:-}" ]] || die "smoke needs DXP4800_HEIMDAL_ADMIN_PASS"
    local tmp pass="Smoke-Heimdal-Pass-9"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp}'" EXIT
    STATE_DIR="${tmp}/state"
    SYNC_DIR="${STATE_DIR}/sync"
    MKEY_FILE="${STATE_DIR}/m-key"
    SECRET_FILE="${STATE_DIR}/kdc-ldap-secret"
    KRB5_CONF="${tmp}/krb5.conf"
    INIT_CONF="${tmp}/krb5-init.conf"
    LDAP_CONF="${tmp}/ldap.conf"
    META="${STATE_DIR}/dxp4800-heimdal.env"
    KEYTAB="${tmp}/keytab/nas.keytab"
    SECTMP="${tmp}/secrets.env"
    KDC_PORT=1088
    mkdir -p "${STATE_DIR}" "${SYNC_DIR}" "${tmp}/keytab"
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\nGROUP_smoke=3999\nGROUPS_smokeuser=smoke\nLDAP_ADMIN_PASS=%s\n' \
        "${pass}" "${DXP4800_HEIMDAL_ADMIN_PASS}" >"${SECTMP}"
    SECRETS_FILE="${SECTMP}"
    CA_FILE="${DXP4800_HEIMDAL_CA_FILE}"
    ADMIN_DN="cn=admin,${suffix}"
    PEOPLE="ou=people,${suffix}"
    parse_secrets
    # Profiles before any key material: the m-key embeds the default
    # realm of its KRB5_CONFIG, and seal/unseal fail on a mismatch (same
    # rule as production run_heimdal).
    write_profiles posixAccount "${KRB5_CONF}"
    write_profiles account "${INIT_CONF}"
    export KRB5_CONFIG="${KRB5_CONF}"
    # The master key comes from the orchestrator (realm-embedded by its
    # configured kstash, same as production restore); a local kstash is
    # only a manual-run fallback and runs under the profiles above.
    if [[ -n "${DXP4800_HEIMDAL_MKEY_FILE:-}" ]]; then
        cp -f "${DXP4800_HEIMDAL_MKEY_FILE}" "${MKEY_FILE}" \
            || die "smoke: cannot stage the orchestrator m-key"
    elif command -v kstash >/dev/null 2>&1; then
        kstash --random-key -k "${MKEY_FILE}" >/dev/null || die "smoke: kstash failed"
    else
        die "smoke needs a master-key file: mount one at DXP4800_HEIMDAL_MKEY_FILE (kstash on the orchestrator)"
    fi
    chmod 640 "${MKEY_FILE}"
    [[ -s "${MKEY_FILE}" ]] || die "smoke: master key missing after staging"
    cat >"${LDAP_CONF}" <<EOF
TLS_CACERT ${CA_FILE}
TLS_REQCERT demand
EOF
    export LDAPCONF="${LDAP_CONF}"
    write_secret_file
    ldap_wait
    provision_realm
    # The KDC serves from here on (all kinit proofs below need it).
    /usr/lib/heimdal-servers/kdc --ports=${KDC_PORT} &
    local kdc_pid=$!
    local ok=0
    for _ in $(seq 1 30); do
        if (exec 3<>"/dev/tcp/127.0.0.1/${KDC_PORT}") 2>/dev/null; then
            exec 3<&- 3>&-
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || { cat "${STATE_DIR}/kdc.log" 2>/dev/null >&2; die "smoke: kdc did not bind :${KDC_PORT}"; }
    ensure_identities
    # Full rotation loop with read-back (the acceptance criterion).
    sync_all_passwords
    kinit_verify "smokeuser" "${pass}"
    log "smoke: ldappasswd -> kinit read-back proven"
    # Rotation: new password via the same path, old password dies.
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\nGROUP_smoke=3999\nGROUPS_smokeuser=smoke\nLDAP_ADMIN_PASS=%s\n' \
        "Smoke-Heimdal-Pass-10" "${DXP4800_HEIMDAL_ADMIN_PASS}" >"${SECTMP}"
    parse_secrets
    sync_all_passwords
    kinit_verify "smokeuser" "Smoke-Heimdal-Pass-10"
    if ( KRB5_CONFIG="${KRB5_CONF}" kinit.heimdal --password-file=<(printf '%s' "${pass}") "smokeuser@${realm}" ) >/dev/null 2>&1; then
        die "smoke: kinit with the OLD password SUCCEEDED after rotation (must fail)"
    fi
    log "smoke: rotation (new works, old refused) proven"
    # Negative: out-of-band edit dies loud (raw ldappasswd behind our back).
    ldappasswd -x -D "${ADMIN_DN}" -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" \
        -s "Smoke-OOB-11" "uid=smokeuser,${PEOPLE}" || die "smoke: raw ldappasswd setup failed"
    if ( sync_password "smokeuser" ) >/dev/null 2>&1; then
        die "smoke: out-of-band password change was NOT detected (must die loud)"
    fi
    log "smoke: out-of-band drift refused loud"
    # Service keytab + read-back.
    export_keytab
    keytab_ok || die "smoke: fresh keytab invalid"
    log "smoke: service keytab export proven"
    # kadmind (749) and kpasswdd (464) must stay closed: administration
    # is local-only and passwords change via LDAP (the KDC above has
    # been serving since provisioning — no second instance needed).
    if (exec 3<>/dev/tcp/127.0.0.1/749) 2>/dev/null; then
        exec 3<&- 3>&-
        kill -KILL "${kdc_pid}" 2>/dev/null || true
        die "smoke: kadmind port 749 is OPEN (administration must stay local-only)"
    fi
    if (exec 3<>/dev/tcp/127.0.0.1/464) 2>/dev/null; then
        exec 3<&- 3>&-
        kill -KILL "${kdc_pid}" 2>/dev/null || true
        die "smoke: kpasswdd port 464 is OPEN (passwords change via LDAP, never kpasswd)"
    fi
    log "smoke: 749/464 closed (local-only administration proven)"
    kill "${kdc_pid}" 2>/dev/null || true
    wait "${kdc_pid}" 2>/dev/null || true
    # Negative: empty secrets fail loud.
    : >"${tmp}/secrets-empty.env"
    if ( SECRETS_FILE="${tmp}/secrets-empty.env" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with an empty file (must be loud)"
    fi
    log "smoke: empty secrets refused loud"
    log "realm + sync + rotation + drift + keytab + closed-admin proven"
    printf 'SMOKE-OK heimdal %s\n' "$(/usr/lib/heimdal-servers/kdc --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)"
}

case "${1:-}" in
    --version|-V) /usr/lib/heimdal-servers/kdc --version 2>&1 | head -n 1 ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_heimdal ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
