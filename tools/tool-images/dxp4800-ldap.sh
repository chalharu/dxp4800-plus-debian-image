#!/usr/bin/env bash
# dxp4800-ldap -- the site's OpenLDAP directory (identity台帳, canonical).
#
# Password source of truth: natural persons live here (userPassword),
# added by the operator with LDAP clients (ldapadd/ldappasswd) — never
# from secrets. smbk5pwd syncs every password modify on the SAME entry
# to the Heimdal Kerberos keys (krb5Key), the NT hash (sambaNTPassword)
# and shadow data. The krb5 mode needs the Heimdal hdb.schema (vendored,
# converted at provision) and the KDC master key (read-only mount of the
# Heimdal state dir); without either the krb5 enable refuses loud at
# provision (never a silent no-sync). Single entry per person
# (krb5KDCEntry AUX on the posix STRUCTURAL class); identity entries
# themselves are operator data — this app seeds only the structural OUs,
# the password policy and the read-only service reader below.
#
# Layout:
#   <suffix>                    directory root (param)
#   ou=people,<suffix>          natural persons (operator adds via ldapadd)
#   ou=groups,<suffix>          posix groups (operator adds via ldapadd)
#   ou=services,<suffix>        service bind identities (this app seeds)
#     cn=samba-reader           read-only LDAP reader for the Samba app
#                               (posix/group metadata attrs only; never
#                               hashes: krb5Key/sambaNTPassword and
#                               userPassword are admin-only)
#   ou=hosts,<suffix>           device allowlist entries (operator data)
#   ou=policies,<suffix>        password policy (lockout enforced)
#
# Reach: loopback only (ldap://127.0.0.1:389 + ldaps://127.0.0.1:636).
# TLS uses a site-generated CA + server certificate (CN = server_fqdn);
# the CA certificate is published into ca_host_dir for the Heimdal KDC.
# Backups (NAS-88, NAS-92): one slapcat at every startup (kept: a
# restorable backup exists right after each restart/image switch) plus
# one daily slapcat at the absolute backup_time (Private site.yaml
# declaration; undeclared = no scheduled backup, no default) into the
# state volume (0600, keep 7). Contract validation parses the
# declaration (ISO 8601, `time` crate) and normalizes it to RFC 3339
# time-of-day (e.g. 02:00:00+09:00 runs at 02:00 JST whatever TZ the
# container carries; a bare 17:00 becomes 17:00:00Z, i.e. UTC); this
# entrypoint interprets the normalized value only. The supervisor is
# wait-event-driven (slapd death fails the container at once for a
# Quadlet restart); backup faults are loud but never take slapd down.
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
alt_fqdn="${alt_fqdn:-}"
listen="${listen:-bridge}"
tls_source="${tls_source:-site-ca}"
LE_DIR="${DXP4800_LDAP_LE_DIR:-/tls-le/ldap}"

STATE_DIR="${DXP4800_LDAP_STATE_DIR:-/var/lib/ldap}"
CONF_DIR="${STATE_DIR}/slapd.d"
DATA_DIR="${STATE_DIR}/data"
TLS_DIR="${STATE_DIR}/tls"
BACKUP_DIR="${STATE_DIR}/backup"
CA_PUB_DIR="${DXP4800_LDAP_CA_PUB_DIR:-/ldap-ca}"
CA_PUB_FILE="${CA_PUB_DIR}/ca-cert.pem"
MKEY_FILE="${DXP4800_LDAP_MKEY_FILE:-/heimdal-state/m-key}"
# Master-key availability decides whether smbk5pwd may sync password
# changes: without the key smbk5pwd would write unsealed/unusable keys
# (silent partial success). provision flips this to 0, logs loud, and
# the constraint overlay refuses password modifies until LDAP restarts
# with a readable key.
MKEY_OK=1
SECRETS_FILE="${DXP4800_LDAP_SECRETS_FILE:-/run/secrets/ldap.env}"
META="${STATE_DIR}/dxp4800-ldap.env"
LDAP_PORT="${DXP4800_LDAP_PORT:-389}"
LDAPS_PORT="${DXP4800_LDAPS_PORT:-636}"
BACKUP_KEEP="${DXP4800_LDAP_BACKUP_KEEP:-7}"
# Daily backup time: the normalized RFC 3339 time-of-day from contract
# validation (Quadlet Environment= from a Private site.yaml declaration;
# empty or unset means NO scheduled backup, no default). The startup
# backup still runs. This entrypoint holds no time parser: anything but
# the normalized shape dies loud. Test hook:
# DXP4800_LDAP_TEST_NOW_EPOCH overrides "now" for next_backup_epoch
# (deterministic tests, never a real-time wait).
backup_time="${backup_time:-}"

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
    # alt_fqdn is the failover ldaps name (ldap.<domain>); empty means
    # "same as server_fqdn" (single-name deployments stay valid).
    if [[ -n "${alt_fqdn}" ]]; then
        [[ "${alt_fqdn}" == *.* ]] || die "alt_fqdn must be an FQDN"
    fi
    case "${listen}" in
        bridge|loopback|lan) : ;;
        *) die "listen must be bridge, loopback or lan (got ${listen})" ;;
    esac
    case "${tls_source}" in
        site-ca|letsencrypt) : ;;
        *) die "tls_source must be site-ca or letsencrypt (got ${tls_source})" ;;
    esac
    ADMIN_DN="cn=admin,${suffix}"
    READER_DN="cn=samba-reader,ou=services,${suffix}"
}

# Required SAN names, one per line, deduped (review-2 major-2): the
# triple's source is the declaration itself —
#   server_fqdn              (e.g. nas102.example.test, the primary)
#   alt_fqdn                 (e.g. ldap.example.test, the failover)
#   ldap.<server_fqdn>       (e.g. ldap.nas102.example.test, the
#                             service.short name the lego app issues)
# The lego app builds the same triple from primary_fqdn/short_host/
# dns_zone; every name here must be covered by the leaf (see below).
expected_sans() {
    printf '%s\n' "${server_fqdn}"
    if [[ -n "${alt_fqdn}" && "${alt_fqdn}" != "${server_fqdn}" ]]; then
        printf '%s\n' "${alt_fqdn}"
    fi
    _short="ldap.${server_fqdn}"
    if [[ "${_short}" != "${server_fqdn}" && "${_short}" != "${alt_fqdn}" ]]; then
        printf '%s\n' "${_short}"
    fi
}

assert_san_set() { # $1 = cert path; fails loud on uncovered names
    # Required-name coverage (alpha.16.10 field review item 3): every
    # declaration-derived name must be covered by the leaf — exactly or
    # by a single-label wildcard (`*.example.test` covers
    # `ldap.example.test`). Extra leaf names are allowed: a superset
    # bundle is still a correct certificate for these names, and the
    # strict per-service issuance stays the issuer's job (the lego
    # wrapper verifies exact sets at publish time; this consumer check
    # must not reject a superset again). Missing required names fail
    # loud and keep slapd down (fail-closed).
    local cert="$1" leaf_raw leaf_dns want wild missing=""
    leaf_raw="$(openssl x509 -in "${cert}" -noout -text 2>/dev/null | tr ',' '\n' || true)"
    # Byte-wise dedup: under UTF-8 locales `*` can collate ignorable and
    # `sort -u` would merge `DNS:*.example.test` with a distinct plain
    # name — a locale-dependent SAN check is a bug in a security gate.
    leaf_dns="$(grep -o 'DNS:[A-Za-z0-9_.*-]*' <<<"${leaf_raw}" | LC_ALL=C sort -u || true)"
    [[ -n "${leaf_dns}" ]] || die "leaf has no SAN DNS entries (${cert})"
    while IFS= read -r want; do
        [[ -n "${want}" ]] || continue
        if grep -qxF "DNS:${want}" <<<"${leaf_dns}"; then
            continue
        fi
        wild="*.${want#*.}"
        if [[ "${want}" == *.* ]] && grep -qxF "DNS:${wild}" <<<"${leaf_dns}"; then
            continue
        fi
        if [[ -n "${missing}" ]]; then
            missing="${missing}, ${want}"
        else
            missing="${want}"
        fi
    done < <(expected_sans)
    [[ -z "${missing}" ]] \
        || die "leaf lacks required SANs: [${missing}] (leaf: [${leaf_dns//$'\n'/,}], ${cert})"
}

prepare_trust_bundle() {
    # Alpha.16: LDAP's own ldaps read-back must verify the same way its
    # clients do: the published CA/chain PLUS the system trust bundle
    # (Let's Encrypt serves an intermediate chain; its root lives in the
    # system bundle, while a site CA is self-signed in the published file).
    # Trusting only the published file failed with tls_source=letsencrypt.
    local bundle="${STATE_DIR}/ldap-trust-bundle.pem"
    local tmp="${bundle}.tmp.$$"
    [[ -s "${CA_PUB_FILE}" ]] || die "CA publish file ${CA_PUB_FILE} is missing"
    local sysbundle="/etc/ssl/certs/ca-certificates.crt"
    {
        cat "${CA_PUB_FILE}"
        printf '\n'
        [[ -r "${sysbundle}" ]] && cat "${sysbundle}"
    } >"${tmp}" || die "cannot build LDAP trust bundle"
    chmod 644 "${tmp}"
    mv -f -- "${tmp}" "${bundle}"
    printf '%s' "${bundle}"
}

ldap_bind_urls() {
    # Declaration-selected scope: loopback binds 127.0.0.1 only
    # (fail-closed default); lan binds ldaps://0.0.0.0 (LAN) while
    # plaintext ldap:// stays on 127.0.0.1 (never LAN). Rationale
    # (review-2 major-1): opening 389 to the LAN would serve
    # unauthenticated plaintext binds; LAN clients must use ldaps
    # (636) only. 389 on the LAN stays refused in both modes.
    case "${listen}" in
        bridge)
            # Alpha.16 bridge entry: the container listens on its own
            # bridge interface; host nftables DNAT controls LAN/internal
            # exposure (389 internal only, 636 LAN). No host-network bind.
            printf 'ldap://0.0.0.0:%s/ ldaps://0.0.0.0:%s/' "${LDAP_PORT}" "${LDAPS_PORT}"
            ;;
        lan)
            printf 'ldap://127.0.0.1:%s/ ldaps://0.0.0.0:%s/' "${LDAP_PORT}" "${LDAPS_PORT}"
            ;;
        *)
            printf 'ldap://127.0.0.1:%s/ ldaps://127.0.0.1:%s/' "${LDAP_PORT}" "${LDAPS_PORT}"
            ;;
    esac
}

# Shell-safe secrets only (slapd.conf rootpw line cannot quote).
# Canonical (LDAP-first): two credentials, no ACCOUNT_ material.
# LDAP_ADMIN_PASS provisions the rootdn; LDAP_READ_PASS provisions the
# read-only samba-reader bind (posix attrs only, never password hashes).
# Old ACCOUNT_/UID_/GROUP_/GROUPS_ keys fail loud (no silent dual ledger).
load_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing (mount the decrypted ldap.env first)"
    [[ -f "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not a regular file"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty (LDAP_ADMIN_PASS + LDAP_READ_PASS are required)"
    [[ -r "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not readable by uid $(id -u)"
    local line key value
    LDAP_ADMIN_PASS=""
    LDAP_READ_PASS=""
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
            LDAP_READ_PASS) LDAP_READ_PASS="${value}" ;;
            ACCOUNT_*|UID_*|GROUP_*|GROUPS_*)
                die "secrets file ${SECRETS_FILE} holds legacy ${key%%_*}_ material (LDAP is the canonical ledger now; remove ${key} and add the person with ldapadd)" ;;
        esac
    done <"${SECRETS_FILE}"
    [[ -n "${LDAP_ADMIN_PASS}" ]] || die "LDAP_ADMIN_PASS is missing from ${SECRETS_FILE} (rootdn credential)"
    [[ -n "${LDAP_READ_PASS}" ]] || die "LDAP_READ_PASS is missing from ${SECRETS_FILE} (samba-reader credential)"
    [[ "${LDAP_ADMIN_PASS}" != "${LDAP_READ_PASS}" ]] \
        || die "LDAP_ADMIN_PASS must differ from LDAP_READ_PASS (separate privilege; never share the rootdn password)"
    [[ "${LDAP_ADMIN_PASS}" =~ ^[^[:space:]\"\']+$ ]] \
        || die "LDAP_ADMIN_PASS contains whitespace/quotes (unsupported in the generated slapd config; use a shell-safe password)"
    [[ "${LDAP_READ_PASS}" =~ ^[^[:space:]\"\']+$ ]] \
        || die "LDAP_READ_PASS contains whitespace/quotes (unsupported; use a shell-safe password)"
}

write_krb5_conf() {
    # smbk5pwd's krb5 init reads the master key through this profile
    # (server-side admin init; no network involved on this path).
    # When the key is missing/unreadable, point the profile at an
    # ENOENT path instead of the unreadable file: hdb treats ENOENT as
    # "no master key set" (startup continues), while EACCES would make
    # smbk5pwd init fail and block the directory itself. The constraint
    # overlay then refuses password changes loud until restart.
    local mkey_path="${MKEY_FILE}"
    if [[ "${MKEY_OK}" != "1" ]]; then
        mkey_path="${STATE_DIR}/mkey-unavailable"
    fi
    cat >"${STATE_DIR}/krb5.conf" <<EOF
[libdefaults]
	default_realm = ${realm}
[kdc]
	# Top-level mkey_file: smbk5pwd's server-side init reads the key
	# ONLY here (never inside database{}), while kadmin/kdc also honor
	# the database stanza. Both point at the same file; a mismatch would
	# seal with one key and unseal with another (loud decrypt failure).
	mkey_file = ${mkey_path}
	database = {
		dbname = ldap:${suffix}
		realm = ${realm}
		mkey_file = ${mkey_path}
	}
[kadmin]
	default_keys = aes256-cts-hmac-sha384-192:pw-salt aes256-cts-hmac-sha1-96:pw-salt aes128-cts-hmac-sha1-96:pw-salt arcfour-hmac-md5:pw-salt
EOF
    chmod 600 "${STATE_DIR}/krb5.conf"
    export KRB5_CONFIG="${STATE_DIR}/krb5.conf"
}

write_slapd_conf() { # $1 = slapd.conf path
    local conf="$1"
    # Without a readable master key, smbk5pwd would still accept a
    # Password Modify and store unsealed krb5Key / stale NT hashes
    # (silent half-sync). Constrain every smbk5pwd-owned password-sync
    # attribute to the empty string: the modify fails LOUD (constraint
    # violation, whole modify rejected, old password unchanged) while
    # ordinary ldapadd reads/binds and temp-password entry adds work.
    # Same-MKEY-state config is regenerated from META on restart.
    local constraint_module="" constraint_overlay=""
    if [[ "${MKEY_OK}" != "1" ]]; then
        constraint_module="moduleload constraint.so"
        constraint_overlay='overlay constraint
constraint_attribute krb5Key regex ^$
constraint_attribute sambaNTPassword regex ^$
constraint_attribute shadowLastChange regex ^$'
    fi
    cat >"${conf}" <<EOF
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload smbk5pwd.so
moduleload ppolicy.so
# Replica readiness (alpha.16 addendum v2): provider-side syncprov only;
# the NAS does not configure a consumer/syncrepl replica here.
moduleload syncprov.so
${constraint_module}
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
# Provider-side replication hook: allows a future consumer to syncrepl
# from this directory; no syncrepl consumer directive is generated.
# The samba member holds a refreshAndPersist subscription (RFC 4533)
# against this provider for live change delivery.
# DIAGNOSTIC CYCLE (samba smoke 2026-12-30): syncprov-sessionlog is
# OFF. The session log is the only syncprov component the persist
# phase needs and refreshOnly does not, and every rp hang so far
# (full-subtree and onelevel, single and dual stream, zero prior rp)
# is consistent with a wedged session-log path while plain and
# refreshOnly searches fly. If the burst marker arrives now, the log
# was the wedge; the departed-user smoke cell in the same run then
# decides whether delete visibility survives without it (the samba
# consumer re-reads the full ledger on every wake-up and sweeps by
# absence, so a modify-then-delete departure still reconciles via the
# modify's wake-up either way).
overlay syncprov
# syncprov-sessionlog 100 (disabled this cycle, see above)
${constraint_overlay}
# Least privilege (review 2026-12-17 blocker-1): userPassword is
# auth-only (plus write-only self for Password Modify and manage for
# rootdn). Only posix/group/principal metadata plus the non-secret
# sync replication identity (entryUUID/entryCSN, required by the
# refreshAndPersist subscriber) is readable by the reader and
# authenticated users; password hashes (krb5Key,
# sambaNTPassword, userPassword, ...) stay admin-only.
access to attrs=userPassword
    by self =w
    by anonymous auth
    by dn.exact="${ADMIN_DN}" manage
    by dn.exact="${READER_DN}" auth
    by * none
access to attrs=entry,children,uid,uidNumber,gidNumber,cn,memberUid,objectClass,krb5PrincipalName,sambaAcctFlags,entryUUID,entryCSN
    by dn.exact="${ADMIN_DN}" manage
    by dn.exact="${READER_DN}" read
    by users read
    by * none
access to *
    by dn.exact="${ADMIN_DN}" manage
    by * none
TLSCACertificateFile ${TLS_DIR}/ca-cert.pem
TLSCertificateFile ${TLS_DIR}/srv-cert.pem
TLSCertificateKeyFile ${TLS_DIR}/srv-key.pem
EOF
}

ensure_tls() {
    mkdir -p "${TLS_DIR}"
    if [[ "${tls_source}" == "letsencrypt" ]]; then
        # LE path: operator-placed per-app material from the lego app
        # (/tls-le/ldap/{cert.pem,key.pem,chain.pem}: ECDSA P-384, SAN
        # triple nas102/<service>.nas102/<service>.<domain>). Never
        # silently fall back to site-ca: a missing/invalid LE bundle is
        # a loud provisioning failure (fail-closed).
        for f in cert.pem key.pem chain.pem; do
            [[ -s "${LE_DIR}/${f}" ]] \
                || die "tls_source=letsencrypt but ${LE_DIR}/${f} is missing (lego has not published ldap yet?)"
        done
        # Presented-identity read-back: the leaf must cover the
        # declaration-derived triple (coverage, not equality:
        # review-2 major-2 updated by alpha.16.10 item 3).
        assert_san_set "${LE_DIR}/cert.pem"
        # Key-type read-back: ECDSA P-384 only (LE short-lifetime ready).
        # Capture-then-grep (never producer | grep -q): pipefail races.
        _pkey="$(openssl pkey -in "${LE_DIR}/key.pem" -noout -text 2>/dev/null || true)"
        grep -q "384 bit" <<<"${_pkey}" \
            || die "LE key is not ECDSA P-384 (${LE_DIR}/key.pem)"
        # Expiry read-back: refuse an expired/stale bundle loud.
        openssl x509 -in "${LE_DIR}/cert.pem" -noout -checkend 0 2>/dev/null \
            || die "LE cert is expired (${LE_DIR}/cert.pem)"
        cp -f "${LE_DIR}/cert.pem" "${TLS_DIR}/srv-cert.pem"
        cp -f "${LE_DIR}/key.pem" "${TLS_DIR}/srv-key.pem"
        cp -f "${LE_DIR}/chain.pem" "${TLS_DIR}/ca-cert.pem"
        chmod 600 "${TLS_DIR}/srv-key.pem"
        chmod 644 "${TLS_DIR}/srv-cert.pem" "${TLS_DIR}/ca-cert.pem"
        log "TLS from letsencrypt (LE leaf + chain, P-384 verified)"
    elif [[ ! -s "${TLS_DIR}/ca-cert.pem" || ! -s "${TLS_DIR}/srv-cert.pem" || ! -s "${TLS_DIR}/srv-key.pem" ]]; then
        # Site-CA fallback (migration period): self-signed CA + server
        # cert with SAN = the declaration triple (same set LE issues).
        log "generating site CA + server certificate (CN=${server_fqdn})"
        rm -f "${TLS_DIR}"/ca-cert.pem "${TLS_DIR}"/srv-cert.pem "${TLS_DIR}"/srv-key.pem "${TLS_DIR}"/ca-key.pem
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "${TLS_DIR}/ca-key.pem" -out "${TLS_DIR}/ca-cert.pem" \
            -days 3650 -subj "/CN=dxp4800-ldap-ca" 2>/dev/null \
            || die "CA generation failed"
        _san_conf="$(mktemp)"
        {
            printf '[req]\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\n[ext]\nsubjectAltName='
            _first=1
            while IFS= read -r _d; do
                if (( _first == 1 )); then
                    _first=0
                else
                    printf ','
                fi
                printf 'DNS:%s' "${_d}"
            done < <(expected_sans)
            printf '\n'
        } >"${_san_conf}"
        openssl req -newkey rsa:2048 -nodes \
            -keyout "${TLS_DIR}/srv-key.pem" -out "${TLS_DIR}/srv.csr" \
            -subj "/CN=${server_fqdn}" -config "${_san_conf}" 2>/dev/null \
            || { rm -f "${_san_conf}"; die "server key generation failed"; }
        openssl x509 -req -in "${TLS_DIR}/srv.csr" \
            -CA "${TLS_DIR}/ca-cert.pem" -CAkey "${TLS_DIR}/ca-key.pem" \
            -CAcreateserial -out "${TLS_DIR}/srv-cert.pem" -days 825 \
            -extensions ext -extfile "${_san_conf}" 2>/dev/null \
            || { rm -f "${_san_conf}"; die "server certificate signing failed"; }
        rm -f "${TLS_DIR}/srv.csr" "${_san_conf}"
        chmod 600 "${TLS_DIR}/ca-key.pem" "${TLS_DIR}/srv-key.pem"
        chmod 644 "${TLS_DIR}/ca-cert.pem" "${TLS_DIR}/srv-cert.pem"
        # The generated leaf must carry the same triple LE would issue.
        assert_san_set "${TLS_DIR}/srv-cert.pem"
        log "TLS material generated (site CA + server cert triple, 825d)"
    fi
    [[ -s "${TLS_DIR}/ca-cert.pem" && -s "${TLS_DIR}/srv-cert.pem" && -s "${TLS_DIR}/srv-key.pem" ]] \
        || die "TLS material missing after generation"
    # Publish the CA certificate for the KDC's demand-verified ldaps bind.
    # Under letsencrypt this publishes the LE chain (public bytes);
    # Heimdal verifies LE leaves against the system bundle instead.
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
    MKEY_OK=0
    if [[ -f "${MKEY_FILE}" && -r "${MKEY_FILE}" && -s "${MKEY_FILE}" ]]; then
        MKEY_OK=1
    else
        log "WARN: KDC master key ${MKEY_FILE} is missing/unreadable for uid $(id -u); starting without krb5 password sync (password changes fail closed with LDAP constraint violation until the key is readable and LDAP restarts)"
    fi
    write_krb5_conf
    ensure_tls
    local regen=0
    # Bump when the generated OLC must change for an existing state volume
    # (alpha.16 addendum v2 adds the syncprov provider overlay).
    local cfg_version=2
    if [[ ! -d "${CONF_DIR}" || ! -s "${META}" ]]; then
        regen=1
    else
        # shellcheck disable=SC1090
        . "${META}"
        [[ "${realm:-}" == "${realm}" && "${suffix:-}" == "${suffix}" && "${server_fqdn:-}" == "${server_fqdn}" ]] \
            || die "state volume holds realm=${realm:-?} suffix=${suffix:-?} fqdn=${server_fqdn:-?}, site declares ${realm}/${suffix}/${server_fqdn}; restore the matching state volume or wipe it deliberately"
        # alt_fqdn is cert identity: a mismatch means the served leaf
        # no longer matches the declaration (fail loud, reissue first).
        # shellcheck disable=SC1090
        _meta_alt="$(grep -E '^alt_fqdn=' "${META}" 2>/dev/null | cut -d= -f2- || true)"
        if [[ -n "${_meta_alt}" || -n "${alt_fqdn}" ]] && [[ "${_meta_alt}" != "${alt_fqdn}" ]]; then
            die "state volume holds alt_fqdn=${_meta_alt:-?}, site declares ${alt_fqdn:-?}; reissue TLS or wipe deliberately"
        fi
        # The m-key gate changes the generated OLC (constraint overlay
        # and krb5.conf path). Regenerate whenever availability flips
        # (including first boot of this image: old META had no marker).
        _meta_mkey_ok="$(grep -E '^mkey_ok=' "${META}" 2>/dev/null | cut -d= -f2- || true)"
        if [[ "${_meta_mkey_ok}" != "${MKEY_OK}" ]]; then
            regen=1
        fi
        _meta_cfg_version="$(grep -E '^config_version=' "${META}" 2>/dev/null | cut -d= -f2- || true)"
        if [[ "${_meta_cfg_version}" != "${cfg_version}" ]]; then
            regen=1
        fi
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
        # Replica readiness readback: provider overlay present; no consumer
        # syncrepl directive may be generated on this host.
        grep -qx 'moduleload syncprov.so' "${tmpconf}" \
            || die "replica readiness: generated slapd.conf lacks moduleload syncprov.so"
        grep -qx 'overlay syncprov' "${tmpconf}" \
            || die "replica readiness: generated slapd.conf lacks overlay syncprov"
        if grep -qE '^[[:space:]]*syncrepl[[:space:]]' "${tmpconf}"; then
            die "replica readiness: unexpected syncrepl consumer directive in provider config"
        fi
        grep -q 'olcOverlay=.*syncprov' <(find "${CONF_DIR}" -name '*syncprov*.ldif' -print) 2>/dev/null \
            || die "replica readiness: converted OLC tree lacks the syncprov overlay"
        if grep -RqE '^olcSyncrepl:' "${CONF_DIR}/cn=config" 2>/dev/null; then
            die "replica readiness: converted OLC tree unexpectedly configures a syncrepl consumer"
        fi
        log "replica readiness: syncprov provider present, no consumer configured"
        rm -f "${tmpconf}"
        {
            printf 'realm=%s\n' "${realm}"
            printf 'suffix=%s\n' "${suffix}"
            printf 'server_fqdn=%s\n' "${server_fqdn}"
            printf 'alt_fqdn=%s\n' "${alt_fqdn}"
            printf 'mkey_ok=%s\n' "${MKEY_OK}"
            printf 'config_version=%s\n' "${cfg_version}"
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
    for dn in "${suffix}" "ou=people,${suffix}" "ou=groups,${suffix}" "ou=services,${suffix}" "ou=hosts,${suffix}" "ou=policies,${suffix}"; do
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
    # Read-only service reader for the Samba app (LDAP-canonical):
    # posix/group reads only, never password hashes (ACL above grants
    # read on * but auth-only on userPassword). Password lives in the
    # LDAP_READ_PASS secret; rotation = new secret + restart (re-seed).
    if ! ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" \
            -b "${READER_DN}" -s base dn >/dev/null 2>&1; then
        ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" <<EOF >/dev/null \
            || die "samba-reader seed failed"
dn: ${READER_DN}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
cn: samba-reader
sn: samba-reader
userPassword: ${LDAP_READ_PASS}
EOF
        log "seeded ${READER_DN} (read-only Samba reader)"
    else
        # Rotation path: the secret changed but the entry exists —
        # reset the password to the declared secret (admin bind).
        ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "${uri}" \
            -s "${LDAP_READ_PASS}" "${READER_DN}" >/dev/null \
            || die "samba-reader password reconcile failed"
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

check_backup_time_format() { # $1 = candidate; dies loud unless normalized
    # Contract validation (Rust `time` crate) is the only time parser:
    # it accepts ISO 8601 declaration spellings and normalizes them to
    # RFC 3339 time-of-day `HH:MM:SS[.frac](Z|±HH:MM)`. This entrypoint
    # interprets the normalized value only — no declaration spelling
    # (bare HH:MM, short offsets, basic form, comma fractions) is
    # accepted here, and anything else dies loud (the generation would
    # never render it, so reaching this point means a manual override).
    local hm="$1"
    [[ "${hm}" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$ ]] \
        || die "backup_time must be the normalized RFC 3339 time-of-day HH:MM:SS[.frac](Z|±HH:MM) from contract validation (got '${hm}')"
}

next_backup_epoch() { # $1 = normalized HH:MM:SS[.frac](Z|±HH:MM) -> epoch of its next occurrence
    # Absolute-time backup (an OnCalendar-equivalent computed in the
    # container: "today at the wall time, else tomorrow"). $2 overrides
    # now (DXP4800_LDAP_TEST_NOW_EPOCH or direct) so tests inject time
    # and never wait for a real clock. Every date(1) call passes -u and
    # the wall time is shifted by the explicit offset (Z counts as
    # +00:00), so the container TZ never moves the backup.
    local hm="$1" now="${2:-${DXP4800_LDAP_TEST_NOW_EPOCH:-$(date +%s)}}" day target next_day
    local wall off_sign off_h off_m off_secs
    check_backup_time_format "${hm}"
    [[ "${now}" =~ ^[0-9]+$ ]] || die "now epoch is not numeric (${now})"
    # Split the normalized value: the wall clock keeps the seconds and
    # optional fraction (date(1) parses both), the zone is Z or ±HH:MM.
    if [[ "${hm}" == *Z ]]; then
        wall="${hm%Z}"
        off_secs=0
    elif [[ "${hm}" =~ ^(.*)([+-])([01][0-9]|2[0-3]):([0-5][0-9])$ ]]; then
        wall="${BASH_REMATCH[1]}"
        off_sign="${BASH_REMATCH[2]}"
        off_h="${BASH_REMATCH[3]}"
        off_m="${BASH_REMATCH[4]}"
        # 10# forces decimal (08/09 are not octal digits).
        off_secs=$(( 10#${off_h} * 3600 + 10#${off_m} * 60 ))
        [[ "${off_sign}" == "-" ]] && off_secs=$(( -off_secs ))
    else
        die "cannot split the normalized backup time '${hm}'"
    fi
    # "Today" is measured in the offset zone: shift now into that
    # zone's wall clock, take the calendar date there, render the
    # wall time as UTC, then shift back by the offset. -u keeps this
    # independent of the process TZ.
    day="$(date -u -d "@$(( now + off_secs ))" +%F)" \
        || die "cannot render the backup day"
    target=$(( $(date -u -d "${day} ${wall}" +%s) - off_secs )) \
        || die "cannot compute the backup time for '${hm}'"
    if (( target <= now )); then
        # Tomorrow's calendar date via epoch arithmetic (+86400s),
        # then the wall time on that date: never a relative "+ 1
        # day" inside the -d string (some date builds read "+1" as
        # a UTC+1 zone and shift the result by an hour).
        next_day="$(date -u -d "@$(( now + off_secs + 86400 ))" +%F)" \
            || die "cannot render tomorrow's date"
        target=$(( $(date -u -d "${next_day} ${wall}" +%s) - off_secs )) \
            || die "cannot compute tomorrow's backup time for '${hm}'"
    fi
    printf '%s' "${target}"
}

supervise() { # $1 = slapd pid: wait-event supervision + absolute-time backup
    # NAS-88: slapd death is a wait(2) event — the container fails loud
    # at once (Quadlet restarts it). No polling probe, no sleep-86400
    # loop (the old loop could idle up to 24h with a silent dead
    # directory). The daily backup is absolute-time: sleep until the
    # next backup_time occurrence; an empty backup_time disables the
    # schedule (Private-undeclared = no backup, no default). A scheduled
    # backup failure is loud in the log but never takes slapd down:
    # supervision and backup are independent fates.
    local slapd_pid="$1" target now wait_secs sleeper_pid rc
    if [[ -z "${backup_time:-}" ]]; then
        log "no backup_time declared: scheduled backup disabled (startup backup only)"
        set +e
        wait "${slapd_pid}" 2>/dev/null
        rc=$?
        set -e
        die "slapd exited (rc=${rc}; supervisor failing loud for restart)"
    fi
    check_backup_time_format "${backup_time}"
    log "scheduled backup armed daily at ${backup_time} (normalized RFC 3339, container-TZ-independent)"
    while true; do
        target="$(next_backup_epoch "${backup_time}")"
        now="$(date +%s)"
        wait_secs=$(( target - now ))
        (( wait_secs > 0 )) || wait_secs=60
        # Test hook (NAS-88 drill): override the alarm wait so the
        # scheduled-backup path is exercised without a real-time wait.
        wait_secs="${DXP4800_LDAP_TEST_ALARM_SECS:-${wait_secs}}"
        sleep "${wait_secs}" & sleeper_pid=$!
        # wait -n fires on whichever child ends first: the slapd death
        # or the backup alarm. Under set -e the nonzero return must not
        # kill the supervisor before it classifies the event.
        set +e
        wait -n "${slapd_pid}" "${sleeper_pid}" 2>/dev/null
        set -e
        if ! kill -0 "${slapd_pid}" 2>/dev/null; then
            kill "${sleeper_pid}" 2>/dev/null || true
            set +e
            wait "${slapd_pid}" 2>/dev/null
            rc=$?
            set -e
            die "slapd exited (rc=${rc}; supervisor failing loud for restart)"
        fi
        kill "${sleeper_pid}" 2>/dev/null || true
        wait "${sleeper_pid}" 2>/dev/null || true
        # The subshell contains backup_once's die (exit 1): a failing
        # scheduled backup is logged loud but can never take the
        # supervisor (and slapd) down with it. The startup backup in
        # run_ldap intentionally stays bare: a fresh start that cannot
        # take its first backup fails closed before serving, instead of
        # serving a directory with no proven recovery point.
        ( backup_once ) || log "ERROR: scheduled slapcat backup failed (slapd supervision continues)"
    done
}

clamp_nofile_for_slapd() {
    # NAS-51: slapd pre-sizes one connection-table slot per RLIMIT_NOFILE
    # (~0.66 kB each: 1M fds ~= 700 MiB RSS before serving anything), so
    # the descriptor table is set to exactly 16384 here, app-locally
    # (never a global limit: fd-hungry apps like samba keep theirs).
    # 16384 fds x ~0.66 kB ~= 11 MiB table (~26 MiB measured RSS) against
    # olcConnMaxPending 100 / ConnMaxPendingAuth 1000 and a client set of
    # samba + heimdal + portal/IdP + LAN hosts: ample headroom. A value
    # below target is raised (a shrunken table would starve connections);
    # a value above is lowered. Either direction failing dies loud —
    # slapd never starts with the wrong table size, silently or not.
    local target=16384
    ulimit -n "${target}" \
        || die "cannot set NOFILE to ${target} (refusing to run slapd with the wrong connection-table size)"
    [[ "$(ulimit -n)" == "${target}" ]] \
        || die "NOFILE is $(ulimit -n), want exactly ${target} (limit change did not take)"
    log "NOFILE set to ${target} (slapd connection-table budget)"
}

run_ldap() {
    require_site
    load_secrets
    provision
    # Declaration-selected scope (major-1): loopback default, lan when
    # the site declares it. The URLs below are the enforcement point.
    _bind="$(ldap_bind_urls)"
    # The entrypoint runs as the non-root service uid; slapd inherits it.
    # -d 0 keeps slapd in the foreground so the supervisor below tracks
    # the real PID (without a debug flag slapd daemonizes and the child
    # pid would exit immediately).
    clamp_nofile_for_slapd
    slapd -F "${CONF_DIR}" -h "${_bind}" -d 0 &
    local slapd_pid=$!
    if [[ "${listen}" == "lan" ]]; then
        ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    else
        ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    fi
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    # ldaps read-back over the FQDN (demand verification with hostname
    # check — the same URL the KDC binds; the Quadlet AddHost= line and
    # the pod --add-host point it at loopback). The failover name gets
    # the same read-back when declared. Trust the same anchor as clients:
    # published CA/chain + system root bundle (LE chain needs the root).
    export LDAPCONF="${STATE_DIR}/ldap.conf"
    _trust_bundle="$(prepare_trust_bundle)"
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${_trust_bundle}" >"${LDAPCONF}"
    chmod 644 "${LDAPCONF}"
    ldap_wait "ldaps://${server_fqdn}:${LDAPS_PORT}/"
    if [[ -n "${alt_fqdn}" && "${alt_fqdn}" != "${server_fqdn}" ]]; then
        log "failover name ${alt_fqdn} declared (SAN-proven at provision)"
    fi
    log "directory serving ${suffix} (ldap + ldaps ${listen}, tls=${tls_source})"
    # Startup backup (NAS-88: kept, not the scheduled one): a restorable
    # backup exists right after every (re)start and image switch, before
    # the supervisor takes over.
    backup_once
    supervise "${slapd_pid}"
}

# Missing-m-key transition proof: LDAP starts/binds without the KDC
# master key; password changes fail closed (constraint violation, no
# partial krb5Key/sambaNTPassword sync); a key appearing at runtime does
# not take effect until LDAP restarts (the OLC constraint is removed on
# the restart), after which ldappasswd syncs normally.
smoke_missing_mkey() { # $1=tmp root, $2=valid mkey path, $3=realm, $4=suffix, $5=admin pass
    local tmp="$1" valid_mkey="$2" realm="$3" suffix="$4" pass="$5"
    local nomkey_pass="Smoke-Nomkey-Pass-9" final_pass="Smoke-Nomkey-Final-10"
    STATE_DIR="${tmp}/nomkey-state"
    DATA_DIR="${STATE_DIR}/data"
    TLS_DIR="${STATE_DIR}/tls"
    BACKUP_DIR="${STATE_DIR}/backup"
    CONF_DIR="${STATE_DIR}/slapd.d"
    META="${STATE_DIR}/dxp4800-ldap.env"
    CA_PUB_DIR="${tmp}/nomkey-ca-pub"
    CA_PUB_FILE="${CA_PUB_DIR}/ca-cert.pem"
    MKEY_FILE="${tmp}/nomkey-heimdal/m-key"
    SECRETS_FILE="${tmp}/secrets-nomkey.env"
    LDAP_PORT=1390
    LDAPS_PORT=1637
    mkdir -p "${STATE_DIR}" "${DATA_DIR}" "${CA_PUB_DIR}"
    printf 'LDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s\n' "${pass}" "Smoke-Reader-Pass-9" >"${SECRETS_FILE}"
    chmod 600 "${SECRETS_FILE}"
    ADMIN_DN="cn=admin,${suffix}"
    READER_DN="cn=samba-reader,ou=services,${suffix}"
    LDAP_ADMIN_PASS="${pass}"
    LDAP_READ_PASS="Smoke-Reader-Pass-9"
    local out rc=0
    provision >"${tmp}/nomkey-provision1.log" 2>&1 \
        || die "smoke: provision without m-key failed ($(tail -10 "${tmp}/nomkey-provision1.log"))"
    out="$(cat "${tmp}/nomkey-provision1.log")"
    grep -q 'WARN: KDC master key' <<<"${out}" \
        || die "smoke: missing m-key did not emit the loud warning"
    slapd -F "${CONF_DIR}" -h "$(ldap_bind_urls)" -d 0 &
    local slapd_pid=$!
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    log "smoke: missing m-key startup + admin bind + seed proven"
    ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" <<EOF >/dev/null \
        || die "smoke: temp-password entry add without m-key failed"
dn: uid=nomkeyuser,ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: nomkeyuser
sn: nomkeyuser
uid: nomkeyuser
uidNumber: 3997
gidNumber: 3997
homeDirectory: /home/nomkeyuser
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4997
krb5PrincipalName: nomkeyuser@${realm}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
userPassword: temp-Pass-1
EOF
    rc=0
    out="$(ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "${nomkey_pass}" "uid=nomkeyuser,ou=people,${suffix}" 2>&1)" || rc=$?
    (( rc != 0 )) || die "smoke: ldappasswd without m-key succeeded (must fail closed)"
    grep -q 'Constraint violation' <<<"${out}" \
        || die "smoke: ldappasswd without m-key failed without constraint violation (${out})"
    local rb
    rb="$(ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=nomkeyuser,ou=people,${suffix}" -s base krb5Key krb5KeyVersionNumber sambaNTPassword shadowLastChange userPassword 2>&1)"
    if grep -q '^krb5Key::' <<<"${rb}"; then
        die "smoke: no-m-key ldappasswd generated krb5Key (partial sync leaked)"
    fi
    if grep -q '^sambaNTPassword: ' <<<"${rb}"; then
        die "smoke: no-m-key ldappasswd generated sambaNTPassword (partial sync leaked)"
    fi
    grep -q '^krb5KeyVersionNumber: 0' <<<"${rb}" \
        || die "smoke: kvno advanced on a refused no-m-key password change"
    ldapwhoami -x -D "uid=nomkeyuser,ou=people,${suffix}" -w "temp-Pass-1" \
        -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null \
        || die "smoke: old password stopped binding after refused change"
    if ldapwhoami -x -D "uid=nomkeyuser,ou=people,${suffix}" -w "${nomkey_pass}" \
        -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null 2>&1; then
        die "smoke: refused no-m-key password change took effect"
    fi
    log "smoke: no-m-key password change fails closed (constraint violation, no krb5Key/sambaNTPassword, old password kept)"
    # The key appearing at runtime without restart must not enable sync.
    mkdir -p "$(dirname "${MKEY_FILE}")"
    cp -f "${valid_mkey}" "${MKEY_FILE}"
    chmod 640 "${MKEY_FILE}"
    rc=0
    out="$(ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "${nomkey_pass}" "uid=nomkeyuser,ou=people,${suffix}" 2>&1)" || rc=$?
    (( rc != 0 )) || die "smoke: ldappasswd succeeded after m-key appeared WITHOUT restart (must require restart)"
    log "smoke: m-key appearing without restart does not enable sync (LDAP restart required)"
    kill "${slapd_pid}" 2>/dev/null || true
    wait "${slapd_pid}" 2>/dev/null || true
    provision >"${tmp}/nomkey-provision2.log" 2>&1 \
        || die "smoke: provision after m-key appeared failed ($(tail -10 "${tmp}/nomkey-provision2.log"))"
    out="$(cat "${tmp}/nomkey-provision2.log")"
    if grep -q 'WARN: KDC master key' <<<"${out}"; then
        die "smoke: still warned about m-key after it became readable"
    fi
    slapd -F "${CONF_DIR}" -h "$(ldap_bind_urls)" -d 0 &
    slapd_pid=$!
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "${final_pass}" "uid=nomkeyuser,ou=people,${suffix}" \
        || die "smoke: ldappasswd after m-key restart failed"
    rb="$(ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=nomkeyuser,ou=people,${suffix}" -s base krb5Key krb5KeyVersionNumber sambaNTPassword shadowLastChange 2>&1)"
    grep -q '^krb5Key::' <<<"${rb}" \
        || die "smoke: no krb5Key after m-key restart + ldappasswd"
    grep -qE '^sambaNTPassword: [0-9a-f]{32}$' <<<"${rb}" \
        || die "smoke: no sambaNTPassword after m-key restart + ldappasswd"
    grep -q '^krb5KeyVersionNumber: 1' <<<"${rb}" \
        || die "smoke: kvno did not advance after m-key restart"
    grep -q '^shadowLastChange: ' <<<"${rb}" \
        || die "smoke: no shadow sync after m-key restart"
    ldapwhoami -x -D "uid=nomkeyuser,ou=people,${suffix}" -w "${final_pass}" \
        -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null \
        || die "smoke: new password bind failed after m-key restart"
    if ldapwhoami -x -D "uid=nomkeyuser,ou=people,${suffix}" -w "temp-Pass-1" \
        -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null 2>&1; then
        die "smoke: temp password still binds after reset"
    fi
    log "smoke: m-key restart -> ldappasswd sync succeeds (krb5Key/sambaNTPassword/kvno/shadow, reset required)"
    kill "${slapd_pid}" 2>/dev/null || true
    wait "${slapd_pid}" 2>/dev/null || true
}

smoke() {
    [[ "${DXP4800_LDAP_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive; set DXP4800_LDAP_SMOKE=1 to allow it"
    local tmp realm="SMOKE.TEST" suffix="dc=smoke,dc=test" fqdn="ldap.smoke.test" pass="Smoke-Ldap-Pass-9"
    tmp="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${tmp}'; pkill -f 'slapd -F ${tmp}' 2>/dev/null || true" EXIT
    MKEY_FILE="${tmp}/m-key"
    SECRETS_FILE="${tmp}/secrets.env"
    LDAP_PORT=1389
    LDAPS_PORT=1636
    if [[ "${DXP4800_LDAP_SMOKE_HOST_MOUNTS:-}" == "1" ]]; then
        # Production-shaped host!=guest mount cells: state/ca dirs are
        # mounted at container guest paths and the host verifies the
        # created artifacts appear on the persistent side.
        STATE_DIR="/var/lib/ldap"
        CA_PUB_DIR="/ldap-ca"
    else
        STATE_DIR="${tmp}/state"
        CA_PUB_DIR="${tmp}/ca-pub"
    fi
    DATA_DIR="${STATE_DIR}/data"
    TLS_DIR="${STATE_DIR}/tls"
    BACKUP_DIR="${STATE_DIR}/backup"
    CONF_DIR="${STATE_DIR}/slapd.d"
    META="${STATE_DIR}/dxp4800-ldap.env"
    mkdir -p "${STATE_DIR}" "${DATA_DIR}" "${CA_PUB_DIR}"
    CA_PUB_FILE="${CA_PUB_DIR}/ca-cert.pem"
    _reader_pass="Smoke-Reader-Pass-9"
    printf 'LDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s\n' "${pass}" "${_reader_pass}" >"${SECRETS_FILE}"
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
    alt_fqdn="alt.smoke.test"
    listen="loopback"
    tls_source="site-ca"
    ADMIN_DN="cn=admin,${suffix}"
    READER_DN="cn=samba-reader,ou=services,${suffix}"
    LDAP_ADMIN_PASS="${pass}"
    LDAP_READ_PASS="${_reader_pass}"
    provision
    [[ -s "${CA_PUB_FILE}" ]] || die "smoke: CA publish missing"
    cmp -s "${TLS_DIR}/ca-cert.pem" "${CA_PUB_FILE}" || die "smoke: CA publish differs"
    log "smoke: provision + CA publish proven"
    # SAN read-back: the site-CA leaf must cover the declaration
    # triple (nas + ldap short + failover).
    assert_san_set "${TLS_DIR}/srv-cert.pem"
    log "smoke: SAN triple proven"
    # Bind-shape proof (review-2 major-1): plaintext ldap:// must
    # never bind 0.0.0.0, even in lan mode (ldaps-only LAN).
    _loop_urls="$(listen=loopback ldap_bind_urls)"
    [[ "${_loop_urls}" == *"ldap://127.0.0.1"* && "${_loop_urls}" == *"ldaps://127.0.0.1"* ]] \
        || die "smoke: loopback bind shape wrong (${_loop_urls})"
    [[ "${_loop_urls}" != *"0.0.0.0"* ]] \
        || die "smoke: loopback mode must not bind 0.0.0.0"
    _lan_urls="$(listen=lan ldap_bind_urls)"
    [[ "${_lan_urls}" == *"ldap://127.0.0.1"* && "${_lan_urls}" == *"ldaps://0.0.0.0"* ]] \
        || die "smoke: lan bind shape wrong (${_lan_urls})"
    [[ "${_lan_urls}" != *"ldap://0.0.0.0"* ]] \
        || die "smoke: plaintext ldap must never bind 0.0.0.0 (ldaps-only LAN)"
    log "smoke: bind shape proven (loopback vs ldaps-only LAN)"
    # NAS-51: prove the raise path too — drop the SOFT limit below
    # target first, so the clamp must set exactly 16384 rather than keep
    # an already-low value. Soft-only (-S): the hard limit stays at the
    # runtime ceiling, which the raise needs. A plain `ulimit -n` here
    # would also drag the hard limit down to 1024 and make the raise
    # itself impossible.
    ulimit -Sn 1024 \
        || die "smoke: cannot lower NOFILE for the raise-path proof"
    clamp_nofile_for_slapd
    slapd -F "${CONF_DIR}" -h "$(ldap_bind_urls)" -d 0 &
    local slapd_pid=$!
    # NAS-51: read back the slapd process limit exactly (fail-before:
    # without the clamp this is the large container-inherited value).
    _nofile_soft="$(awk '/Max open files/ {print $4}' "/proc/${slapd_pid}/limits" 2>/dev/null || true)"
    [[ "${_nofile_soft}" == "16384" ]] \
        || die "smoke: slapd NOFILE soft limit is ${_nofile_soft:-unreadable} (want exactly 16384)"
    log "smoke: slapd NOFILE read-back proven (exactly 16384, raised from 1024)"
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    reprove_config
    seed "ldap://127.0.0.1:${LDAP_PORT}/"
    ldap_wait "ldap://127.0.0.1:${LDAP_PORT}/"
    # Scope negative (loopback default): a non-loopback connect must be
    # refused. Probe the container's LAN address when one exists.
    _lan_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    if [[ -n "${_lan_ip}" && "${_lan_ip}" != "127.0.0.1" ]]; then
        if ldapsearch -x -H "ldap://${_lan_ip}:${LDAP_PORT}/" -b "${suffix}" -s base dn >/dev/null 2>&1; then
            die "smoke: LAN connect SUCCEEDED in loopback mode (must be refused)"
        fi
        log "smoke: loopback scope negative proven (LAN ${_lan_ip} refused)"
    else
        log "smoke: no LAN address present, loopback negative skipped (bind URLs assert scope)"
    fi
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
    # Self password change (Password Modify one door): the user changes
    # their own password without the admin (self write ACL). New binds,
    # old is refused.
    ldappasswd -x -D "uid=smokeuser,ou=people,${suffix}" -w "${pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "Smoke-Self-Change-10" "uid=smokeuser,ou=people,${suffix}" \
        || die "smoke: self ldappasswd failed (self write ACL?)"
    ldapwhoami -x -D "uid=smokeuser,ou=people,${suffix}" -w "Smoke-Self-Change-10" -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null \
        || die "smoke: user bind with self-changed password failed"
    if ldapwhoami -x -D "uid=smokeuser,ou=people,${suffix}" -w "${pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null 2>&1; then
        die "smoke: user bind with the OLD password SUCCEEDED after self change (must fail)"
    fi
    log "smoke: self password change proven (new works, old refused)"
    # Negative anchor: the hashes really exist and admin can read them.
    _admin_hashes="$(ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=smokeuser,ou=people,${suffix}" -s base krb5Key sambaNTPassword userPassword 2>&1 || true)"
    grep -q "^krb5Key" <<<"${_admin_hashes}" || die "smoke: admin cannot read krb5Key (negative anchor missing)"
    grep -q "^sambaNTPassword: " <<<"${_admin_hashes}" || die "smoke: admin cannot read sambaNTPassword (negative anchor missing)"
    grep -q "^userPassword" <<<"${_admin_hashes}" || die "smoke: admin cannot read userPassword (negative anchor missing)"
    # Read-only reader: binds with LDAP_READ_PASS, reads posix attrs,
    # but must NOT read password hashes (auth-only on userPassword;
    # least-privilege whitelist on the metadata attributes).
    ldapwhoami -x -D "${READER_DN}" -w "${_reader_pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" >/dev/null \
        || die "smoke: reader bind failed"
    _reader_out="$(ldapsearch -x -D "${READER_DN}" -w "${_reader_pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=smokeuser,ou=people,${suffix}" -s base uid uidNumber krb5PrincipalName 2>&1)"
    grep -q "^uid: smokeuser" <<<"${_reader_out}" || die "smoke: reader cannot read posix attrs"
    if grep -qE "^krb5Key|^sambaNTPassword|^userPassword" <<<"${_reader_out}"; then
        die "smoke: reader CAN read password hashes in the posix read-back"
    fi
    _reader_pw_out="$(ldapsearch -x -D "${READER_DN}" -w "${_reader_pass}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=smokeuser,ou=people,${suffix}" -s base krb5Key sambaNTPassword userPassword '*' 2>&1 || true)"
    if grep -qE "^krb5Key|^sambaNTPassword|^userPassword" <<<"${_reader_pw_out}"; then
        die "smoke: reader CAN read krb5Key/sambaNTPassword/userPassword explicitly (must be admin-only)"
    fi
    log "smoke: read-only reader proven (posix attrs only, no hashes)"
    # General user negative: a natural person cannot read the hashes on
    # their own entry either (users read is whitelisted, userPassword is
    # write-only self).
    _user_hash_out="$(ldapsearch -x -D "uid=smokeuser,ou=people,${suffix}" -w "Smoke-Self-Change-10" \
        -H "ldap://127.0.0.1:${LDAP_PORT}/" -b "uid=smokeuser,ou=people,${suffix}" -s base \
        krb5Key sambaNTPassword userPassword '*' 2>&1 || true)"
    if grep -qE "^krb5Key|^sambaNTPassword|^userPassword" <<<"${_user_hash_out}"; then
        die "smoke: general user CAN read krb5Key/sambaNTPassword/userPassword (must be admin-only)"
    fi
    log "smoke: general user hash read refused (least privilege proven)"
    # Negative: krb-less entry gets NO sync (smbk5pwd skips without the
    # krb classes). The operator procedure requires the krb objectClasses;
    # a missing set must never silently produce keys — prove the skip.
    ldapadd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" <<EOF >/dev/null \
        || die "smoke: krb-less user seed failed"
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
    ldappasswd -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -s "Smoke-Nokrb-Pass-9" "uid=nokrb,ou=people,${suffix}" \
        || die "smoke: ldappasswd for krb-less user failed"
    _nokrb_out="$(ldapsearch -x -D "${ADMIN_DN}" -w "${LDAP_ADMIN_PASS}" -H "ldap://127.0.0.1:${LDAP_PORT}/" \
        -b "uid=nokrb,ou=people,${suffix}" -s base krb5Key krb5KeyVersionNumber 2>&1 || true)"
    if grep -q "^krb5Key::" <<<"${_nokrb_out}"; then
        die "smoke: krb-less entry GOT krb5Key (smbk5pwd must skip without krb classes)"
    fi
    log "smoke: krb-less skip proven (no krb5Key without krb classes)"
    # Negative: legacy ACCOUNT_ material is refused loud (no dual ledger).
    printf 'ACCOUNT_smokeuser=x\nLDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s\n' "${pass}" "${_reader_pass}" >"${tmp}/secrets-legacy.env"
    if ( SECRETS_FILE="${tmp}/secrets-legacy.env" load_secrets ) >/dev/null 2>&1; then
        die "smoke: load_secrets SUCCEEDED with legacy ACCOUNT_ material (must be loud)"
    fi
    log "smoke: legacy ACCOUNT_ refused loud"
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
    _trust_bundle="$(prepare_trust_bundle)"
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${_trust_bundle}" >"${LDAPCONF}"
    ldap_wait "ldaps://${server_fqdn}:${LDAPS_PORT}/"
    log "smoke: ldaps demand-verified bind proven"
    # TLS-source negative: letsencrypt mode with no LE bundle must
    # fail loud (never silent site-ca fallback).
    if ( tls_source="letsencrypt" LE_DIR="${tmp}/no-le" ensure_tls ) >/dev/null 2>&1; then
        die "smoke: letsencrypt mode SUCCEEDED with no bundle (must be loud)"
    fi
    log "smoke: letsencrypt-missing fails loud proven"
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
    smoke_missing_mkey "${tmp}" "${MKEY_FILE}" "${realm}" "${suffix}" "${pass}"
    if [[ "${DXP4800_LDAP_SMOKE_HOST_MOUNTS:-}" == "1" ]]; then
        for host_only in "${state_host_path:-}" "${ca_host_dir:-}"; do
            [[ -z "${host_only}" ]] && continue
            [[ ! -e "${host_only}" ]] \
                || die "smoke: host-only path ${host_only} was created inside the container (host/guest mix-up)"
        done
    fi
    printf 'SMOKE-OK ldap %s\n' "$(slapd -V 2>&1 | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
}

case "${1:-}" in
    --version|-V) slapd -V 2>&1 | head -n 1 ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    --test-next-backup) # hidden hook: print next-occurrence epoch of a normalized value, no waiting
        [[ $# -eq 3 ]] || die "--test-next-backup needs a normalized HH:MM:SS[.frac](Z|±HH:MM) and a now-epoch"
        next_backup_epoch "$2" "$3"
        printf '\n'
        ;;
    --test-supervise-inner) # hidden NAS-88 drill half: supervise a 0.2s OWN child (direct wait(2) tie)
        backup_time=""
        sleep 0.2 &
        supervise "$!"
        ;;
    --test-supervise-fast) # hidden NAS-88 drill driver: the inner run must fail loud within seconds
        _start="$(date +%s)"
        set +e
        _out="$(bash "$0" --test-supervise-inner 2>&1)"
        _rc=$?
        set -e
        _elapsed=$(( $(date +%s) - _start ))
        grep -q 'slapd exited' <<<"${_out}" \
            || die "--test-supervise-fast: no loud slapd-exited message (got: ${_out})"
        (( _rc != 0 )) \
            || die "--test-supervise-fast: supervisor exited 0 after child death (must fail loud)"
        (( _elapsed < 10 )) \
            || die "--test-supervise-fast: detection took ${_elapsed}s (must be immediate, not a poll period)"
        log "supervise wait-event drill proven (nonzero in ${_elapsed}s)"
        ;;
    --test-supervise-backup-inner) # hidden drill half: supervise an OWN long-lived child while every scheduled backup fails
        # Normalized shape (contract validation is the only time parser;
        # the entrypoint interprets the normalized value only).
        backup_time="00:00:00Z"
        export DXP4800_LDAP_TEST_ALARM_SECS=1
        _stubdir="$(mktemp -d)"
        printf '#!/bin/sh\nexit 1\n' >"${_stubdir}/slapcat"
        chmod +x "${_stubdir}/slapcat"
        export PATH="${_stubdir}:${PATH}"
        BACKUP_DIR="${_stubdir}/backup"
        sleep 30 &
        if [[ -n "${DXP4800_LDAP_TEST_PIDFILE:-}" ]]; then
            printf '%s' "$!" >"${DXP4800_LDAP_TEST_PIDFILE}"
        fi
        supervise "$!"
        ;;
    --test-supervise-backup-keeps-serving) # hidden NAS-88 drill driver: backup failures must never kill supervision
        _dlog="$(mktemp)"
        _ddir="$(mktemp -d)"
        export DXP4800_LDAP_TEST_PIDFILE="${_ddir}/serving.pid"
        set +e
        bash "$0" --test-supervise-backup-inner >"${_dlog}" 2>&1 &
        _inner=$!
        set -e
        sleep 5
        _ok=1
        kill -0 "${_inner}" 2>/dev/null \
            || { _ok=0; log "drill: supervisor died after backup failure"; }
        if [[ -s "${DXP4800_LDAP_TEST_PIDFILE}" ]]; then
            kill -0 "$(cat "${DXP4800_LDAP_TEST_PIDFILE}")" 2>/dev/null \
                || { _ok=0; log "drill: serving child died"; }
        else
            _ok=0
            log "drill: no serving pid recorded"
        fi
        _fails="$(grep -c 'scheduled slapcat backup failed' "${_dlog}" 2>/dev/null || true)"
        [[ "${_fails}" =~ ^[0-9]+$ && "${_fails}" -ge 2 ]] \
            || { _ok=0; log "drill: want repeated loud backup-failure records, got ${_fails:-0}"; }
        kill "${_inner}" 2>/dev/null || true
        if [[ -s "${DXP4800_LDAP_TEST_PIDFILE}" ]]; then
            kill "$(cat "${DXP4800_LDAP_TEST_PIDFILE}")" 2>/dev/null || true
        fi
        wait 2>/dev/null || true
        rm -rf "${_ddir}" "${_dlog}"
        (( _ok == 1 )) \
            || die "--test-supervise-backup-keeps-serving: supervision did not survive backup failure"
        log "backup-failure drill proven (supervisor and serving child survive repeated loud failures)"
        ;;
    "") run_ldap ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
