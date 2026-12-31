#!/usr/bin/env bash
# dxp4800-heimdal -- the site's Heimdal KDC (hdb-ldap backend).
#
# Principals live in OpenLDAP (single entry per person: posix +
# krb5KDCEntry AUX, operator-added with ldapadd — LDAP is the canonical
# ledger, never secrets). Passwords flow exclusively through LDAP:
# the operator (or the person) changes them with ldappasswd, smbk5pwd
# seals the krb5Key values with the master key, and kinit proves the
# loop. This entrypoint NEVER writes user passwords and NEVER creates
# natural persons/groups: it provisions the realm (init with
# structural-object account for the system principals), ensures only
# the cifs/host service principals, warns loud about LDAP entries
# missing the krb classes (no silent kinit failure, no auto-heal —
# the ledger stays operator-owned), and extracts the keytab.
# kadmind (749) and kpasswdd (464) are never started: administration is
# kadmin local-only and passwords change via LDAP (the smoke proves both
# ports stay closed). Zero natural persons is a valid state (the KDC
# starts with only the service principals).
#
# Modes:
#   (none)      provision if needed, ensure service identities, export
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
SYSTEM_CA_BUNDLE="${DXP4800_HEIMDAL_SYSTEM_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
CA_BUNDLE_FILE=""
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

# Canonical (LDAP-first): the only secret is LDAP_ADMIN_PASS (directory
# admin bind for service-principal provisioning + keytab export).
# Old ACCOUNT_/UID_/GROUP_/GROUPS_ keys fail loud (no silent dual ledger);
# LDAP_READ_PASS must NOT appear here (reader credential is least-
# privilege for Samba/LDAP only — its presence in the KDC env is a leak).
parse_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing (mount the decrypted heimdal.env first)"
    [[ -f "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not a regular file"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty (LDAP_ADMIN_PASS is required)"
    [[ -r "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not readable by uid $(id -u)"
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
            LDAP_ADMIN_PASS) LDAP_ADMIN_PASS="${value}" ;;
            LDAP_READ_PASS)
                die "secrets file ${SECRETS_FILE} holds LDAP_READ_PASS (reader credential must never reach the KDC; keep it in ldap/samba env only)" ;;
            ACCOUNT_*|UID_*|GROUP_*|GROUPS_*)
                die "secrets file ${SECRETS_FILE} holds legacy ${key%%_*}_ material (LDAP is the canonical ledger now; remove ${key} and add the person with ldapadd)" ;;
        esac
    done <"${SECRETS_FILE}"
    [[ -n "${LDAP_ADMIN_PASS}" ]] || die "LDAP_ADMIN_PASS is missing from ${SECRETS_FILE} (directory admin bind)"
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

assert_iprop_readiness() { # $1 = profile path; generated-config readback
    local conf="$1"
    [[ -s "${conf}" ]] || die "replica readiness: KDC profile ${conf} missing"
    # Master-side iprop needs a writable per-realm update log in the kdc
    # database stanza; do not accidentally disable propagation.
    grep -qE '^[[:space:]]*log_file = .*/iprop\.log$' "${conf}" \
        || die "replica readiness: KDC profile ${conf} lacks database log_file (*/iprop.log)"
    if grep -qE '^[[:space:]]*(iprop_disable|no_iprop|disable_iprop)[[:space:]]*=' "${conf}"; then
        die "replica readiness: KDC profile ${conf} explicitly disables iprop"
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
    assert_iprop_readiness "${dest}"
}

prepare_ldap_trust_bundle() {
    # LDAP client trust anchor = published CA file + system
    # ca-certificates bundle, concatenated at startup into the
    # STATE_DIR-anchored bundle (NAS-20: persistent, never a mktemp
    # file — a temp bundle leaks one file per (re)start outside state
    # management and leaves the verification anchor unpredictable).
    # With tls_source=site-ca the published file is the site
    # root; with tls_source=letsencrypt it is the LE intermediate chain
    # (no root), so the root comes from the system bundle. The root is
    # never grafted into the published LDAP artifact itself.
    # Third-round item 5: the staging tmp is an unpredictable mktemp
    # file created with O_EXCL — a predictable `.tmp.$$` name can be
    # pre-planted as a symlink and followed by the `cat >` redirect.
    # Crash-hygiene: stale `ldap-trust-bundle.pem.tmp.*` leftovers from
    # a killed earlier run are inert (never read) and removed here.
    # No fsync before rename, by decision: the bundle is regenerated
    # from the CA sources on every start, so a power cut between write
    # and rename at worst leaves the PREVIOUS good bundle in place
    # (still valid unless the CA itself rotated, which the next start
    # rebuilds) — durability of the new bytes across power loss is not
    # required, only atomicity of the switch, which rename(2) gives.
    [[ -r "${CA_FILE}" && -s "${CA_FILE}" ]] \
        || die "CA certificate ${CA_FILE} is missing or empty (LDAP must publish it first; start/enable LDAP before Heimdal)"
    [[ -r "${SYSTEM_CA_BUNDLE}" && -s "${SYSTEM_CA_BUNDLE}" ]] \
        || die "system CA bundle ${SYSTEM_CA_BUNDLE} is missing or empty (ca-certificates must be installed)"
    CA_BUNDLE_FILE="${STATE_DIR}/ldap-trust-bundle.pem"
    rm -f "${CA_BUNDLE_FILE}".tmp.* 2>/dev/null || true
    local tmp
    tmp="$(mktemp "${CA_BUNDLE_FILE}.tmp.XXXXXX")" \
        || die "cannot stage LDAP trust bundle ${CA_BUNDLE_FILE} (mktemp failed)"
    cat "${CA_FILE}" "${SYSTEM_CA_BUNDLE}" >"${tmp}" \
        || { rm -f "${tmp}"; die "cannot write LDAP trust bundle ${CA_BUNDLE_FILE}"; }
    chmod 600 "${tmp}" \
        || { rm -f "${tmp}"; die "cannot chmod LDAP trust bundle ${CA_BUNDLE_FILE}"; }
    mv -f -- "${tmp}" "${CA_BUNDLE_FILE}" \
        || die "cannot install LDAP trust bundle ${CA_BUNDLE_FILE}"
}

write_ldap_conf() {
    # OpenLDAP client defaults for this host's directory traffic (KDC
    # hdb-ldap bind, ldappasswd, ldapsearch): demand-verified TLS with
    # the concatenated trust bundle. Lives in the state volume
    # (0600-owned by the service uid): /etc/ldap is not writable
    # non-root and must not be assumed.
    [[ -n "${CA_BUNDLE_FILE}" && -r "${CA_BUNDLE_FILE}" ]] \
        || die "LDAP trust bundle is not prepared (internal error)"
    local target="${LDAP_CONF:-${STATE_DIR}/ldap.conf}"
    mkdir -p "$(dirname "${target}")"
    cat >"${target}" <<EOF
TLS_CACERT ${CA_BUNDLE_FILE}
TLS_REQCERT demand
EOF
    chmod 644 "${target}"
    export LDAPCONF="${target}"
}

ldap_uri() { printf 'ldaps://%s:636/' "${server_fqdn}"; }

ldap_wait() {
    local ok=0 _probe_out=""
    for _ in $(seq 1 30); do
        if _probe_out="$(ldapwhoami -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "$(ldap_uri)" 2>&1)"; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "directory did not answer admin bind on $(ldap_uri) (CA verified? LDAP up?): ${_probe_out:-no output}"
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

ensure_service_person() { # $1 = uid, $2 = uidNumber, $3 = principal
    # Service identities ONLY (cifs/host): keys, no password, no login.
    # Natural persons are operator data in LDAP — never seeded here.
    local uid="$1" num="$2" princ="$3" dn="uid=${1},${PEOPLE}"
    if ! ldap_get -b "${dn}" -s base dn >/dev/null 2>&1; then
        ldap_add <<EOF \
            || die "service identity seed of ${uid} failed"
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
homeDirectory: /nonexistent
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-$((1000 + num))
sambaAcctFlags: [W           ]
krb5PrincipalName: ${princ}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
EOF
        log "service identity seeded: ${uid} (${princ})"
    fi
}

ensure_service_identities() {
    ensure_service_person "cifs" "${SVC_CIFS_UID}" "cifs/${server_fqdn}@${realm}"
    ensure_service_person "host" "${SVC_HOST_UID}" "host/${server_fqdn}@${realm}"
    # Lock the service identities: no password, no login (keys only).
    for svc in cifs host; do
        ldap_modify <<EOF 2>/dev/null || true
dn: uid=${svc},${PEOPLE}
changetype: modify
replace: loginShell
loginShell: /usr/sbin/nologin
EOF
    done
}

# LDAP-canonical warning (no heal, no write): list natural persons whose
# entries lack the krb classes/attrs the operator procedure requires.
# A missing set makes smbk5pwd SKIP the sync (no krb5Key) so kinit fails —
# warn loud here instead of failing silent. Returns 0 always (warning,
# never a start gate); the Samba sync enforces the same skip per user.
check_krb_missing() {
    local _dns _dn _oc _warn=0
    _dns="$(ldap_get -b "${PEOPLE}" -s one dn 2>/dev/null | awk '/^dn: /{print substr($0,5)}' || true)"
    for _dn in ${_dns}; do
        case "${_dn}" in
            uid=cifs,*|uid=host,*) continue ;;
            uid=*,${PEOPLE}) : ;;
            *) continue ;; # Heimdal-internal entries (krb5PrincipalName=...)
        esac
        _oc="$(ldap_get -b "${_dn}" -s base objectClass krb5PrincipalName 2>/dev/null || true)"
        if ! grep -qx "objectClass: krb5Principal" <<<"${_oc}" \
            || ! grep -qx "objectClass: krb5KDCEntry" <<<"${_oc}" \
            || ! grep -q "^krb5PrincipalName: " <<<"${_oc}"; then
            log "WARN: ${_dn} lacks krb5Principal/krb5KDCEntry or krb5PrincipalName (smbk5pwd will skip the sync; add the krb classes per docs/auth-ops.md, no auto-heal)"
            _warn=1
        fi
    done
    if (( _warn == 1 )); then
        log "WARN: one or more people entries lack krb material (see above; kinit for them will fail until fixed)"
    fi
    return 0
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
    mkdir -p "${STATE_DIR}" "${SYNC_DIR}"
    chmod 750 "${STATE_DIR}" 2>/dev/null || true
    [[ -w "${STATE_DIR}" ]] \
        || die "state dir ${STATE_DIR} is not writable by uid $(id -u) (chown it 1735:1734)"
    prepare_ldap_trust_bundle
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
    ensure_service_identities
    check_krb_missing
    export_keytab
    # Liveness proof of the serving KDC: the service principals resolve
    # and the keytab is valid (no user kinit here — persons are LDAP data
    # and may be zero; user kinit is proven in the smoke with an
    # operator-added entry).
    kadmin_l get "krbtgt/${realm}@${realm}" >/dev/null 2>&1 \
        || die "kinit liveness: krbtgt missing after provision"
    log "kinit liveness proven (krbtgt present, keytab valid)"
    # NAS-89: no periodic port probe. The KDC process is supervised with
    # wait (event: process exit), so a KDC stop is detected without any
    # sleep-driven polling. The single startup readiness probe above is
    # the only port check; it runs once, never periodically.
    # A daemonizing KDC (parent exit with the port still bound) is a
    # loud failure: silent port supervision would reintroduce polling.
    local _kdc_rc=0
    if ! kill -0 "${kdc_pid}" 2>/dev/null; then
        if (exec 3<>"/dev/tcp/127.0.0.1/${KDC_PORT}") 2>/dev/null; then
            exec 3<&- 3>&-
            die "kdc daemonized (starter pid exited while :${KDC_PORT} answers); run the KDC in the foreground so wait supervises it"
        fi
        set +e
        wait "${kdc_pid}"
        _kdc_rc=$?
        set -e
        die "kdc exited during startup (rc=${_kdc_rc}); failing loud for restart"
    fi
    set +e
    wait "${kdc_pid}"
    _kdc_rc=$?
    set -e
    die "kdc exited (rc=${_kdc_rc}); failing loud for restart"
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
    MKEY_FILE="${tmp}/m-key"
    KRB5_CONF="${tmp}/krb5.conf"
    INIT_CONF="${tmp}/krb5-init.conf"
    LDAP_CONF="${tmp}/ldap.conf"
    SECTMP="${tmp}/secrets.env"
    KDC_PORT=1088
    if [[ "${DXP4800_HEIMDAL_SMOKE_HOST_MOUNTS:-}" == "1" ]]; then
        STATE_DIR="${DXP4800_HEIMDAL_STATE_DIR:-/var/lib/heimdal}"
        KEYTAB="${DXP4800_HEIMDAL_KEYTAB:-/keytab/nas.keytab}"
    else
        STATE_DIR="${tmp}/state"
        KEYTAB="${tmp}/keytab/nas.keytab"
    fi
    SYNC_DIR="${STATE_DIR}/sync"
    SECRET_FILE="${STATE_DIR}/kdc-ldap-secret"
    META="${STATE_DIR}/dxp4800-heimdal.env"
    mkdir -p "${STATE_DIR}" "${SYNC_DIR}" "$(dirname "${KEYTAB}")"
    printf 'LDAP_ADMIN_PASS=%s\n' "${DXP4800_HEIMDAL_ADMIN_PASS}" >"${SECTMP}"
    SECRETS_FILE="${SECTMP}"
    CA_FILE="${DXP4800_HEIMDAL_CA_FILE}"
    ADMIN_DN="cn=admin,${suffix}"
    PEOPLE="ou=people,${suffix}"
    parse_secrets
    # Zero persons is valid: the KDC must start with only services.
    # (No ACCOUNT_ material exists anymore — LDAP is canonical.)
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
    prepare_ldap_trust_bundle
    write_ldap_conf
    _conf_ca="$(awk '$1 == "TLS_CACERT" {print $2}' "${LDAP_CONF}")"
    [[ -n "${_conf_ca}" && "${_conf_ca}" != "${CA_FILE}" && -s "${_conf_ca}" ]] \
        || die "smoke: TLS_CACERT does not point at the persistent trust bundle (${_conf_ca:-empty})"
    cmp -s "${_conf_ca}" <(cat "${CA_FILE}" "${SYSTEM_CA_BUNDLE}") \
        || die "smoke: trust bundle is not published CA + system bundle concatenation"
    # Third-round item 5: the bundle path is STABLE across prepares (no
    # per-run random names) and a symlink pre-planted at the PREDICTABLE
    # tmp name (`bundle.tmp.$$`, the old construction) is never followed:
    # mktemp stages under an unpredictable O_EXCL name instead, so the
    # plant cannot collide — the victim file must survive byte-identical
    # and the bundle must land correct. (With the old predictable tmp,
    # the `cat >` redirect writes the bundle straight through the link
    # into the victim.)
    # Establish the in-shell bundle path with one prepare first (earlier
    # prepares may have run in subshells), then prove the next prepare
    # keeps it stable.
    prepare_ldap_trust_bundle
    _bundle_before="${CA_BUNDLE_FILE}"
    prepare_ldap_trust_bundle
    [[ "${CA_BUNDLE_FILE}" == "${_bundle_before}" && -f "${CA_BUNDLE_FILE}" && ! -L "${CA_BUNDLE_FILE}" ]] \
        || die "smoke: trust bundle path is not stable across prepares"
    if compgen -G "${CA_BUNDLE_FILE}.tmp.*" >/dev/null; then
        die "smoke: staging tmp files leaked after prepare"
    fi
    printf 'victim\n' >"${tmp}/victim.txt"
    ln -sf "${tmp}/victim.txt" "${CA_BUNDLE_FILE}.tmp.$$"
    prepare_ldap_trust_bundle
    cmp -s "${CA_BUNDLE_FILE}" <(cat "${CA_FILE}" "${SYSTEM_CA_BUNDLE}") \
        || die "smoke: trust bundle content wrong after symlink plant"
    [[ "$(cat "${tmp}/victim.txt")" == "victim" ]] \
        || die "smoke: symlink planted at the predictable tmp name was followed (victim clobbered)"
    if compgen -G "${CA_BUNDLE_FILE}.tmp.*" >/dev/null; then
        die "smoke: staging tmp files leaked after prepare"
    fi
    write_secret_file
    ldap_wait
    # Negative: a self-signed chain with its root left out of the
    # published file must still fail demand verification loud even with
    # the system bundle appended.
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "${tmp}/untrusted-root.key" -out "${tmp}/untrusted-root.pem" \
        -days 1 -subj "/CN=untrusted-root" >/dev/null 2>&1 \
        || die "smoke: untrusted root fixture generation failed"
    openssl req -new -newkey rsa:2048 -nodes \
        -keyout "${tmp}/untrusted-leaf.key" -out "${tmp}/untrusted-leaf.csr" \
        -subj "/CN=untrusted-chain-only" >/dev/null 2>&1 \
        || die "smoke: untrusted leaf CSR generation failed"
    _bad_ca="${tmp}/untrusted-chain.pem"
    openssl x509 -req -in "${tmp}/untrusted-leaf.csr" \
        -CA "${tmp}/untrusted-root.pem" -CAkey "${tmp}/untrusted-root.key" \
        -CAcreateserial -out "${_bad_ca}" -days 1 >/dev/null 2>&1 \
        || die "smoke: untrusted chain fixture signing failed"
    _good_ca="${CA_FILE}"
    CA_FILE="${_bad_ca}"
    prepare_ldap_trust_bundle
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${CA_BUNDLE_FILE}" >"${tmp}/ldap-bad.conf"
    _bad_rc=0
    _bad_out="$(LDAPCONF="${tmp}/ldap-bad.conf" ldapwhoami -x -D "${ADMIN_DN}" \
        -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" 2>&1)" || _bad_rc=$?
    (( _bad_rc != 0 )) \
        || die "smoke: untrusted chain-only bundle SUCCEEDED (must fail loud)"
    # Restore the good persistent bundle the negative test overwrote
    # (NAS-20: the bundle path is fixed, so a bad-envelope run must be
    # followed by an explicit good regeneration, never a dangling rm).
    CA_FILE="${_good_ca}"
    prepare_ldap_trust_bundle
    [[ -n "${_bad_out}" ]] \
        || die "smoke: untrusted chain-only bundle failed silently (no diagnostic)"
    log "smoke: untrusted chain-only refused loud (system bundle does not trust unmatched roots: ${_bad_out})"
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
    ensure_service_identities
    # LDAP-first: the operator adds a natural person with ldapadd (the
    # canonical path — no secrets material). Password via ldappasswd,
    # smbk5pwd seals, kinit proves. Zero persons before this is valid.
    ldapadd -x -D "${ADMIN_DN}" -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" <<EOF >/dev/null \
        || die "smoke: operator-style user add failed"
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
    ldappasswd -x -D "${ADMIN_DN}" -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" \
        -s "${pass}" "uid=smokeuser,${PEOPLE}" || die "smoke: ldappasswd for operator-added user failed"
    KRB5_CONFIG="${KRB5_CONF}" kinit.heimdal --password-file=<(printf '%s' "${pass}") "smokeuser@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit for LDAP-added user failed"
    log "smoke: ldapadd + ldappasswd -> kinit proven (LDAP-canonical)"
    # Rotation via ldappasswd (the single password door): new works, old refused.
    ldappasswd -x -D "${ADMIN_DN}" -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" \
        -s "Smoke-Heimdal-Pass-10" "uid=smokeuser,${PEOPLE}" || die "smoke: rotation ldappasswd failed"
    KRB5_CONFIG="${KRB5_CONF}" kinit.heimdal --password-file=<(printf '%s' "Smoke-Heimdal-Pass-10") "smokeuser@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit with rotated password failed"
    if ( KRB5_CONFIG="${KRB5_CONF}" kinit.heimdal --password-file=<(printf '%s' "${pass}") "smokeuser@${realm}" ) >/dev/null 2>&1; then
        die "smoke: kinit with the OLD password SUCCEEDED after rotation (must fail)"
    fi
    log "smoke: rotation (new works, old refused) proven"
    # Negative: krb-less LDAP entry warns loud via check_krb_missing
    # (no heal, no write) and gets no krb5Key.
    ldapadd -x -D "${ADMIN_DN}" -w "${DXP4800_HEIMDAL_ADMIN_PASS}" -H "$(ldap_uri)" <<EOF >/dev/null \
        || die "smoke: krb-less seed failed"
dn: uid=nokrb,ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
cn: nokrb
sn: nokrb
uid: nokrb
uidNumber: 3998
gidNumber: 3998
homeDirectory: /home/nokrb
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4998
userPassword: temp-Pass-2
EOF
    _krb_warn="$(check_krb_missing 2>&1 || true)"
    grep -q "nokrb" <<<"${_krb_warn}" \
        || die "smoke: check_krb_missing did NOT warn about the krb-less entry (must warn loud)"
    _nokrb_keys="$(ldap_get -b "uid=nokrb,${PEOPLE}" -s base krb5Key 2>/dev/null || true)"
    if grep -q "^krb5Key::" <<<"${_nokrb_keys}"; then
        die "smoke: krb-less entry GOT krb5Key (must have none)"
    fi
    log "smoke: krb-less warn + no-key skip proven"
    # Negative: legacy ACCOUNT_ material is refused loud.
    printf 'ACCOUNT_smokeuser=%s\nLDAP_ADMIN_PASS=%s\n' "${pass}" "${DXP4800_HEIMDAL_ADMIN_PASS}" >"${tmp}/secrets-legacy.env"
    if ( SECRETS_FILE="${tmp}/secrets-legacy.env" parse_secrets ) >/dev/null 2>&1; then
        die "smoke: parse_secrets SUCCEEDED with legacy ACCOUNT_ material (must be loud)"
    fi
    log "smoke: legacy ACCOUNT_ refused loud"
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
    log "realm + ldap-add + rotation + krb-warn + keytab + closed-admin proven"
    if [[ "${DXP4800_HEIMDAL_SMOKE_HOST_MOUNTS:-}" == "1" ]]; then
        for host_only in "${state_host_path:-}" "${keytab_host_dir:-}"; do
            [[ -z "${host_only}" ]] && continue
            [[ ! -e "${host_only}" ]] \
                || die "smoke: host-only path ${host_only} was created inside the container (host/guest mix-up)"
        done
    fi
    printf 'SMOKE-OK heimdal %s\n' "$(/usr/lib/heimdal-servers/kdc --version 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)"
}

case "${1:-}" in
    --version|-V) /usr/lib/heimdal-servers/kdc --version 2>&1 | head -n 1 ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_heimdal ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
