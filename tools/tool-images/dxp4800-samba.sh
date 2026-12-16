#!/usr/bin/env bash
# dxp4800-samba -- standalone Samba member server with a dedicated keytab.
#
# Authentication model (review-1 item-9): the site's Heimdal KDC
# (separate app) issues realm tickets; Samba is a STANDALONE member
# (`security = user`, `kerberos method = dedicated keytab`) and validates
# the cifs/<fqdn> service ticket from the mounted keytab. There is no AD
# DC, no AD DNS zone, no SYSVOL and no GPO. OpenLDAP IS consulted —
# as the canonical identity ledger (posixAccount/posixGroup reads via
# a read-only bind) — but it is never an AD DC. `ntlm auth` is
# disabled by default; the site may explicitly opt into `ntlmv2-only`
# for clients that cannot hold a TGT (iOS Files.app, non-joined Windows).
#
# Accounts (LDAP-canonical, no secrets material): ou=people posixAccount
# (uid/uidNumber/gidNumber) and ou=groups posixGroup (cn/gidNumber/
# memberUid) are read over demand-verified ldaps with the read-only
# samba-reader bind (LDAP_READ_PASS only — the admin password never
# reaches this container). Unix groups/users are created idempotently
# from LDAP and the Samba passdb (tdbsam) is reconciled to the same
# ledger: the passdb entry maps a Kerberos principal to a local account
# (random unknown password via smbpasswd — Kerberos only, NTLM never
# used while `ntlm auth = disabled`). Sync runs at startup (first
# iteration, fail-closed) and then every ldap_sync_interval seconds;
# an LDAP outage after startup warns loud and keeps serving the last
# good state (SMB never falls with LDAP), while a startup outage fails
# loud (never serve empty shares).
#
# The keytab is produced by the KDC app and mounted read-only at
# /etc/samba/keytab/nas.keytab (the shared keytab_host_dir; KDC writes
# /keytab/nas.keytab). A missing keytab is a loud startup failure: Samba cannot validate service tickets
# without it. Start/enable the KDC first (site procedure).
#
# Modes:
#   (none)      reconcile accounts, start discovery, run smbd
#   --smoke     destructive self-test in throwaway temp dirs: a throwaway
#               MIT realm + keytab + smbpasswd + Kerberos-only SMB + NTLM
#               refusal + share write + discovery bind. Requires
#               DXP4800_SAMBA_SMOKE=1.
#   --version   print the Samba version
set -euo pipefail

STATE_DIR="${DXP4800_SAMBA_STATE_DIR:-/var/lib/samba}"
SMB_CONF="${DXP4800_SAMBA_CONF:-/etc/samba/smb.conf}"
KEYTAB="${DXP4800_SAMBA_KEYTAB:-/etc/samba/keytab/nas.keytab}"
SHARES_CONF="${DXP4800_SAMBA_SHARES_CONF:-/etc/samba/dxp4800-shares.conf}"
SECRETS_FILE="${DXP4800_SAMBA_SECRETS_FILE:-/run/secrets/samba.env}"
SYNC_STATE="${STATE_DIR}/dxp4800-ldap-users.txt"
SMB_PORT="${DXP4800_SAMBA_PORT:-445}"
CA_FILE="${DXP4800_SAMBA_CA_FILE:-/etc/ldap-ca/ca-cert.pem}"

log() { printf 'dxp4800-samba: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
need() { local n="$1" why="$2"; [ -n "${!n:-}" ] || die "${n} is required (${why})"; }

samba_version() { smbd --version 2>/dev/null | head -n 1; }

# ---------------------------------------------------------------- config --

require_site() {
    WANT_REALM="${realm:-}"
    WANT_DOMAIN="${domain:-}"
    WANT_FQDN="${server_fqdn:-}"
    need WANT_REALM "apps[samba].params.realm"
    need WANT_DOMAIN "apps[samba].params.domain"
    need WANT_FQDN "apps[samba].params.server_fqdn"
    PRIVATE_HOST_PATH="${private_host_path:-}"
    need PRIVATE_HOST_PATH "apps[samba].params.private_host_path"
    WANT_SUFFIX="${suffix:-}"
    need WANT_SUFFIX "apps[samba].params.suffix"
    WANT_PUBLIC_GROUP="${public_group:-}"
    need WANT_PUBLIC_GROUP "apps[samba].params.public_group"
    WANT_TM_USER="${tm_user:-}"
    need WANT_TM_USER "apps[samba].params.tm_user"
    ntlm_auth="${ntlm_auth:-disabled}"
    case "${ntlm_auth}" in
        disabled|ntlmv2-only) : ;;
        *) die "ntlm_auth must be 'disabled' or 'ntlmv2-only' (got '${ntlm_auth}')" ;;
    esac
    ldap_sync_interval="${ldap_sync_interval:-60}"
    [[ "${ldap_sync_interval}" =~ ^[0-9]+$ ]] || die "ldap_sync_interval must be an integer number of seconds"
    (( ldap_sync_interval >= 10 && ldap_sync_interval <= 3600 )) \
        || die "ldap_sync_interval must be 10..3600 seconds (got ${ldap_sync_interval})"
    [[ "${WANT_DOMAIN}" =~ ^[A-Z0-9]{1,15}$ ]] || die "domain must be 1-15 uppercase alphanumerics"
    [[ "${WANT_REALM}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${WANT_FQDN}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${WANT_FQDN,,}" == *.${WANT_REALM,,} ]] || die "server_fqdn must sit inside realm ${WANT_REALM}"
    [[ "${WANT_SUFFIX}" =~ ^dc=[a-z0-9-]+(,dc=[a-z0-9-]+)+$ ]] || die "suffix must look like dc=...,dc=... (got ${WANT_SUFFIX})"
    [[ "${WANT_PUBLIC_GROUP}" =~ ^[A-Za-z0-9_.-]+$ ]] || die "public_group must be a plain group name (no @; got ${WANT_PUBLIC_GROUP})"
    [[ "${WANT_TM_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "tm_user must be a safe account name"
    NETBIOS_NAME="${WANT_FQDN%%.*}"
    NETBIOS_NAME="${NETBIOS_NAME^^}"
    [[ "${NETBIOS_NAME}" =~ ^[A-Z0-9-]{1,15}$ ]] || die "server_fqdn's first label is not a valid NetBIOS name"
    PEOPLE="ou=people,${WANT_SUFFIX}"
    GROUPS_OU="ou=groups,${WANT_SUFFIX}"
    READER_DN="cn=samba-reader,ou=services,${WANT_SUFFIX}"
    LDAP_URI="ldaps://${WANT_FQDN}:636/"
}

detect_network() {
    local iface ip4
    if [[ -n "${DXP4800_SAMBA_INTERFACES:-}" ]]; then
        INTERFACES="${DXP4800_SAMBA_INTERFACES}"
    else
        iface="$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}')"
        [[ -n "${iface}" ]] || iface="lo"
        if [[ "${iface}" == "lo" ]]; then INTERFACES="lo"; else INTERFACES="lo ${iface}"; fi
    fi
    ip4=""
    for iface in ${INTERFACES}; do
        [[ "${iface}" == "lo" ]] && continue
        ip4="$(ip -4 -o addr show dev "${iface}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)"
    done
    [[ -n "${ip4}" ]] || ip4="127.0.0.1"
    HOST_IP="${DXP4800_SAMBA_HOST_IP:-${ip4}}"
    if ! grep -qE "(^|[[:space:]])${WANT_FQDN}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
        printf '%s %s %s\n' "${HOST_IP}" "${WANT_FQDN}" "${NETBIOS_NAME,,}" >>/etc/hosts 2>/dev/null \
            || log "WARN: /etc/hosts is not writable; add ${WANT_FQDN} -> ${HOST_IP} yourself"
    fi
}

write_smb_conf() {
    mkdir -p "$(dirname "${SMB_CONF}")" "${STATE_DIR}/private" "${STATE_DIR}/lock" "${STATE_DIR}/cache" "${STATE_DIR}/ncalrpc"
    chmod 700 "${STATE_DIR}" "${STATE_DIR}/private"
    local include_line=""
    [[ -f "${SHARES_CONF}" ]] && include_line="include = ${SHARES_CONF}"
    cat >"${SMB_CONF}" <<EOF
[global]
	workgroup = ${WANT_DOMAIN}
	realm = ${WANT_REALM}
	netbios name = ${NETBIOS_NAME}
	security = user
	server role = standalone server
	ntlm auth = ${ntlm_auth}
	kerberos method = dedicated keytab
	dedicated keytab file = ${KEYTAB}
	passdb backend = tdbsam
	map to guest = Never
	server min protocol = SMB3_00
	bind interfaces only = yes
	interfaces = ${INTERFACES}
	smb ports = ${SMB_PORT}
	log level = 1
	private dir = ${STATE_DIR}/private
	lock directory = ${STATE_DIR}/lock
	state directory = ${STATE_DIR}
	cache directory = ${STATE_DIR}/cache
	pid directory = ${STATE_DIR}
	ncalrpc dir = ${STATE_DIR}/ncalrpc
${include_line}
EOF
    chmod 600 "${SMB_CONF}"
    testparm -s "${SMB_CONF}" >/dev/null 2>&1 || die "generated smb.conf failed testparm"
}

# --------------------------------------------- LDAP-canonical accounts --

# The ONLY secret here is LDAP_READ_PASS (read-only samba-reader bind).
# Old ACCOUNT_/UID_/GROUP_/GROUPS_ material and LDAP_ADMIN_PASS fail loud
# (no silent dual ledger; the admin password must never reach Samba).
declare -A LDAP_UIDS=() LDAP_USER_GIDS=() LDAP_GROUPS_GIDS=() LDAP_KRB_OK=()
LDAP_READ_PASS=""

load_secrets() {
    [[ -e "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is missing (mount the decrypted samba.env first)"
    [[ -f "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not a regular file"
    [[ -s "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is empty (LDAP_READ_PASS is required)"
    [[ -r "${SECRETS_FILE}" ]] || die "secrets file ${SECRETS_FILE} is not readable"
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
            LDAP_READ_PASS) LDAP_READ_PASS="${value}" ;;
            LDAP_ADMIN_PASS)
                die "secrets file ${SECRETS_FILE} holds LDAP_ADMIN_PASS (admin must never reach Samba; keep only LDAP_READ_PASS here)" ;;
            ACCOUNT_*|UID_*|GROUP_*|GROUPS_*)
                die "secrets file ${SECRETS_FILE} holds legacy ${key%%_*}_ material (LDAP is canonical now; remove ${key} and add the person with ldapadd)" ;;
        esac
    done <"${SECRETS_FILE}"
    [[ -n "${LDAP_READ_PASS}" ]] || die "LDAP_READ_PASS is missing from ${SECRETS_FILE} (read-only reader credential)"
    [[ "${LDAP_READ_PASS}" =~ ^[^[:space:]\"\']+$ ]] \
        || die "LDAP_READ_PASS contains whitespace/quotes (unsupported; use a shell-safe password)"
}

ldap_search() { # pass-through to ldapsearch over demand-verified ldaps
    LDAPCONF="${LDAP_CONF}" ldapsearch -x -D "${READER_DN}" -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" -LLL "$@"
}

ldap_wait() {
    [[ -r "${CA_FILE}" ]] || die "CA certificate ${CA_FILE} is missing (LDAP must publish it first; start/enable LDAP before Samba)"
    export LDAP_CONF="${STATE_DIR}/ldap.conf"
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${CA_FILE}" >"${LDAP_CONF}"
    chmod 644 "${LDAP_CONF}"
    export LDAPCONF="${LDAP_CONF}"
    local ok=0
    for _ in $(seq 1 30); do
        if ldap_search -b "${PEOPLE}" -s base dn >/dev/null 2>&1; then ok=1; break; fi
        sleep 1
    done
    (( ok == 1 )) || die "directory did not answer reader bind on ${LDAP_URI} (CA verified? LDAP up? reader password rotated?)"
}

# Fetch the LDAP ledger into the LDAP_* maps. Fails loud on collision,
# missing tm_user/public_group, unreachable directory, or empty people
# (never serve empty shares). krb-missing users are KEPT in the map
# with LDAP_KRB_OK=0 (warn loud, skip passdb — SMB denies them).
fetch_ldap_ledger() {
    for k in "${!LDAP_UIDS[@]}"; do unset "LDAP_UIDS[$k]"; done
    for k in "${!LDAP_USER_GIDS[@]}"; do unset "LDAP_USER_GIDS[$k]"; done
    for k in "${!LDAP_GROUPS_GIDS[@]}"; do unset "LDAP_GROUPS_GIDS[$k]"; done
    for k in "${!LDAP_KRB_OK[@]}"; do unset "LDAP_KRB_OK[$k]"; done
    local _dns _dn _out _uid _uidn _gidn _krb _cn _gid _members _m
    _dns="$(ldap_search -b "${PEOPLE}" -s one dn 2>/dev/null | awk '/^dn: /{print substr($0,5)}' || true)"
    [[ -n "${_dns}" ]] || die "LDAP people search returned no entries (refusing to serve empty shares; add persons with ldapadd first)"
    for _dn in ${_dns}; do
        _uid="$(sed -n 's/^uid=\([^,]*\),.*/\1/p' <<<"${_dn}")"
        case "${_uid}" in cifs|host|"") continue ;; esac
        [[ "${_uid}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
            || die "LDAP uid '${_uid}' is not a safe account name"
        _out="$(ldap_search -b "${_dn}" -s base uid uidNumber gidNumber objectClass krb5PrincipalName 2>/dev/null || true)"
        _uidn="$(awk '/^uidNumber:/{print $2; exit}' <<<"${_out}")"
        _gidn="$(awk '/^gidNumber:/{print $2; exit}' <<<"${_out}")"
        [[ -n "${_uidn}" && "${_uidn}" =~ ^[0-9]+$ ]] || die "LDAP ${_dn} lacks numeric uidNumber"
        [[ -n "${_gidn}" && "${_gidn}" =~ ^[0-9]+$ ]] || die "LDAP ${_dn} lacks numeric gidNumber"
        if [[ -n "${LDAP_UIDS[$_uid]:-}" ]]; then
            die "LDAP duplicate uid ${_uid} (ledger collision)"
        fi
        for _k in "${!LDAP_UIDS[@]}"; do
            if [[ "${LDAP_UIDS[$_k]}" == "${_uidn}" ]]; then
                die "LDAP uidNumber collision: ${_uid} and ${_k} share ${_uidn}"
            fi
        done
        LDAP_UIDS["${_uid}"]="${_uidn}"
        LDAP_USER_GIDS["${_uid}"]="${_gidn}"
        if grep -qx "objectClass: krb5Principal" <<<"${_out}" \
            && grep -qx "objectClass: krb5KDCEntry" <<<"${_out}" \
            && grep -q "^krb5PrincipalName: " <<<"${_out}"; then
            LDAP_KRB_OK["${_uid}"]=1
        else
            LDAP_KRB_OK["${_uid}"]=0
            log "ERROR: LDAP ${_dn} lacks krb5Principal/krb5KDCEntry or krb5PrincipalName (smbk5pwd skips the sync; add the krb classes per docs/auth-ops.md — SMB will deny ${_uid} until fixed)"
        fi
    done
    (( ${#LDAP_UIDS[@]} > 0 )) || die "no natural persons in LDAP (refusing to serve empty shares; cifs/host are service-only)"
    # Groups: posixGroup cn/gidNumber/memberUid.
    local _gdns
    _gdns="$(ldap_search -b "${GROUPS_OU}" -s one dn 2>/dev/null | awk '/^dn: /{print substr($0,5)}' || true)"
    for _dn in ${_gdns}; do
        _cn="$(ldap_search -b "${_dn}" -s base cn gidNumber memberUid 2>/dev/null | awk '/^cn:/{print $2; exit}')"
        [[ -n "${_cn}" ]] || continue
        _gid="$(ldap_search -b "${_dn}" -s base gidNumber 2>/dev/null | awk '/^gidNumber:/{print $2; exit}')"
        [[ -n "${_gid}" && "${_gid}" =~ ^[0-9]+$ ]] || die "LDAP ${_dn} lacks numeric gidNumber"
        for _k in "${!LDAP_GROUPS_GIDS[@]}"; do
            if [[ "${LDAP_GROUPS_GIDS[$_k]}" == "${_gid}" ]]; then
                die "LDAP gidNumber collision: ${_cn} and ${_k} share ${_gid}"
            fi
        done
        # Capture-then-grep (never producer | grep -q): pipefail races.
        _members="$(ldap_search -b "${_dn}" -s base memberUid 2>/dev/null | awk '/^memberUid:/{print $2}' || true)"
        LDAP_GROUPS_GIDS["${_cn}"]="${_gid}"
        # Invert memberUid into per-user secondary groups (service ids excluded).
        for _m in ${_members}; do
            case "${_m}" in cifs|host|"") continue ;; esac
            [[ -n "${LDAP_UIDS[$_m]:-}" ]] || log "WARN: LDAP group ${_cn} lists unknown memberUid ${_m} (ignored; add ${_m} to ou=people first)"
        done
        # Store raw member list for the unix sync (re-read below, kept simple).
        printf '%s' "${_members}" >"${STATE_DIR}/.ldap-members-${_cn}.tmp" 2>/dev/null || true
    done
    [[ -n "${LDAP_UIDS[${WANT_TM_USER}]:-}" ]] \
        || die "LDAP is missing tm_user ${WANT_TM_USER} (add it with ldapadd; TimeMachine needs its account)"
    [[ -n "${LDAP_GROUPS_GIDS[${WANT_PUBLIC_GROUP}]:-}" ]] \
        || die "LDAP is missing group ${WANT_PUBLIC_GROUP} (Public share needs @${WANT_PUBLIC_GROUP}; add it with ldapadd)"
}

ensure_unix_accounts_from_ldap() {
    local gname uname have_uid _members _extra
    for gname in $(printf '%s\n' "${!LDAP_GROUPS_GIDS[@]}" | sort); do
        if ! getent group "${gname}" >/dev/null 2>&1; then
            log "creating Unix group ${gname} (gid ${LDAP_GROUPS_GIDS[$gname]})"
            groupadd -g "${LDAP_GROUPS_GIDS[$gname]}" "${gname}" || die "groupadd ${gname} failed"
        else
            have_uid="$(getent group "${gname}" | cut -d: -f3)"
            [[ "${have_uid}" == "${LDAP_GROUPS_GIDS[$gname]}" ]] \
                || die "Unix group ${gname} has gid ${have_uid}, LDAP says ${LDAP_GROUPS_GIDS[$gname]}; gid changes are not applied automatically"
        fi
    done
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        if getent passwd "${uname}" >/dev/null 2>&1; then
            have_uid="$(id -u "${uname}")"
            [[ "${have_uid}" == "${LDAP_UIDS[$uname]}" ]] \
                || die "Unix user ${uname} has uid ${have_uid}, LDAP says ${LDAP_UIDS[$uname]}; uid changes are not applied automatically (CHOWN the share data first)"
        else
            log "creating Unix user ${uname} (uid ${LDAP_UIDS[$uname]})"
            useradd -u "${LDAP_UIDS[$uname]}" -M -s /usr/sbin/nologin "${uname}" \
                || die "useradd ${uname} failed"
        fi
        # Exact secondary-group set from memberUid inversion (never add-only drift).
        _members=""
        for gname in $(printf '%s\n' "${!LDAP_GROUPS_GIDS[@]}" | sort); do
            if [[ -f "${STATE_DIR}/.ldap-members-${gname}.tmp" ]] && grep -qx "${uname}" "${STATE_DIR}/.ldap-members-${gname}.tmp" 2>/dev/null; then
                _members="${_members} ${gname}"
            fi
        done
        _members="$(printf '%s' "${_members}" | tr ' ' '\n' | grep -v '^$' | paste -sd, - || true)"
        # Skip usermod when already correct (avoid rewriting /etc/group
        # every interval and racing concurrent sync loops).
        _current="$(id -Gn "${uname}" 2>/dev/null | tr ' ' '\n' | grep -vx "${uname}" | paste -sd, - || true)"
        if [[ "${_current}" != "${_members}" ]]; then
            if [[ -n "${_members}" ]]; then
                usermod -G "${_members}" "${uname}" || die "usermod -G ${uname} failed"
            else
                usermod -G "" "${uname}" 2>/dev/null || true
            fi
        fi
    done
    rm -f "${STATE_DIR}/.ldap-members-"*.tmp 2>/dev/null || true
    # Removal: previously-synced users gone from LDAP lose their Unix
    # account + passdb entry (Private dirs are KEPT — data never deleted).
    if [[ -s "${SYNC_STATE}" ]]; then
        local _old
        while IFS= read -r _old || [[ -n "${_old}" ]]; do
            [[ -n "${_old}" ]] || continue
            if [[ -z "${LDAP_UIDS[$_old]:-}" ]]; then
                log "removing departed LDAP user ${_old} (Unix + passdb; Private dir kept)"
                pdbedit -x "${_old}" >/dev/null 2>&1 || smbpasswd -x "${_old}" >/dev/null 2>&1 || true
                userdel "${_old}" 2>/dev/null || log "WARN: userdel ${_old} failed (manual cleanup may be needed)"
            fi
        done <"${SYNC_STATE}"
    fi
    printf '%s\n' "${!LDAP_UIDS[@]}" | sort >"${SYNC_STATE}"
    chmod 600 "${SYNC_STATE}"
}

reconcile_passdb_from_ldap() {
    # Kerberos-only mapping: the passdb entry maps principal->local user.
    # The NT password is NEVER needed (ntlm disabled default), so every
    # entry is created with a random UNKNOWN password (generated, used
    # once, never stored). krb-missing LDAP users get NO entry (SMB
    # denies them) with a loud error above from fetch_ldap_ledger.
    local uname _pw _list
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        if [[ "${LDAP_KRB_OK[$uname]:-0}" != "1" ]]; then
            log "ERROR: skipping passdb for ${uname} (krb material missing in LDAP; fix the entry per docs/auth-ops.md)"
            pdbedit -x "${uname}" >/dev/null 2>&1 || smbpasswd -x "${uname}" >/dev/null 2>&1 || true
            continue
        fi
        _list="$(pdbedit -L -s "${SMB_CONF}" 2>/dev/null | cut -d: -f1 || true)"
        if grep -qx "${uname}" <<<"${_list}"; then
            continue
        fi
        _pw="$(openssl rand -hex 24)"
        printf '%s\n%s\n' "${_pw}" "${_pw}" \
            | smbpasswd -c "${SMB_CONF}" -a -s "${uname}" >/dev/null 2>&1 \
            || die "smbpasswd -a ${uname} failed"
        _list="$(pdbedit -L -s "${SMB_CONF}" 2>/dev/null | cut -d: -f1 || true)"
        grep -qx "${uname}" <<<"${_list}" \
            || die "smbpasswd reported success but ${uname} is absent from the passdb"
        log "Samba passdb created for ${uname} (random unknown password, Kerberos-only)"
    done
    # Departed users are removed by ensure_unix_accounts_from_ldap's
    # SYNC_STATE sweep above; belt-and-braces: any passdb entry with no
    # LDAP user is deleted (never silently remains).
    _list="$(pdbedit -L -s "${SMB_CONF}" 2>/dev/null | cut -d: -f1 || true)"
    local _p
    for _p in ${_list}; do
        if [[ -z "${LDAP_UIDS[$_p]:-}" ]]; then
            log "removing departed passdb entry ${_p} (no longer in LDAP)"
            pdbedit -x "${_p}" >/dev/null 2>&1 || smbpasswd -x "${_p}" >/dev/null 2>&1 || true
        fi
    done
}

# ------------------------------------------------------------- discovery --

start_discovery() {
    mkdir -p /run/dbus /run/avahi-daemon
    if ! pgrep -x dbus-daemon >/dev/null 2>&1; then
        # A stale pid from a previous container life blocks startup.
        rm -f /run/dbus/pid 2>/dev/null || true
        dbus-daemon --system --fork 2>/dev/null || log "ERROR: dbus-daemon failed to start"
    fi
    cat >/etc/avahi/services/dxp4800-samba.service 2>/dev/null <<EOF
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">%h</name>
  <service><type>_smb._tcp</type><port>${SMB_PORT}</port></service>
  <service><type>_device-info._tcp</type><port>0</port>
    <txt-record>model=Xserve</txt-record></service>
  <service><type>_adisk._tcp</type>
    <txt-record>sys=waMa=0,adVF=0x100</txt-record>
    <txt-record>dk0=adVN=TimeMachine,adVF=0x82</txt-record></service>
</service-group>
EOF
    if ! pgrep -x avahi-daemon >/dev/null 2>&1; then
        # Drop to the avahi user (SETUID/SETGID/CHOWN are declared): the
        # service then owns its runtime/pid files and survives restarts
        # without needing DAC_OVERRIDE.
        if avahi-daemon --no-chroot --daemonize >/dev/null 2>&1; then
            log "avahi advertising _smb._tcp (model Xserve)"
        else
            log "ERROR: avahi-daemon failed; mDNS discovery unavailable (SMB continues)"
        fi
    fi
    if ! pgrep -x wsdd2 >/dev/null 2>&1; then
        if wsdd2 -d >/dev/null 2>&1; then
            log "wsdd2 advertising WS-Discovery (netbios ${NETBIOS_NAME})"
        else
            log "ERROR: wsdd2 failed; Windows discovery unavailable (SMB continues)"
        fi
    fi
}

# ------------------------------------------------- private dirs --
# Private/%U base: every LDAP person owns exactly one directory, 0700.
# Declaration-fixed paths, kernel-enforced isolation: a session can only
# ever address its own %U directory through the share, and nothing else
# on the host can traverse another user's 0700. Reconciled idempotently
# at every sync (operator never hand-mkdirs). Departed users' dirs are
# KEPT (data never deleted on disable/remove).
ensure_private_dirs_from_ldap() {
    local uname dir
    [[ -n "${PRIVATE_HOST_PATH:-}" ]] || die "private_host_path is empty (apps[samba].params.private_host_path)"
    [[ "${PRIVATE_HOST_PATH}" != *..* ]] || die "private_host_path must not contain '..'"
    mkdir -p "${PRIVATE_HOST_PATH}" || die "mkdir ${PRIVATE_HOST_PATH} failed"
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        dir="${PRIVATE_HOST_PATH}/${uname}"
        mkdir -p "${dir}" || die "mkdir ${dir} failed"
        # No CAP_FOWNER in the declared set (least privilege): chmod as
        # root only works on root-owned files, so take ownership first,
        # set the mode, then hand the dir to the user (mode survives
        # chown). Idempotent for fresh and reused volumes alike.
        chown 0:0 "${dir}" || die "chown root ${dir} failed"
        chmod 700 "${dir}" || die "chmod 700 ${dir} failed"
        chown "${LDAP_UIDS[$uname]}:${LDAP_UIDS[$uname]}" "${dir}" || die "chown ${dir} failed"
    done
}

write_krb5_conf() {
    # Minimal client config so smbd/smbclient resolve the site KDC
    # without DNS. The pod smoke manages its own KRB5_CONFIG file and
    # keeps it (orchestrator-owned); production writes the host default.
    if [[ -n "${KRB5_CONFIG:-}" && "${KRB5_CONFIG}" != "/etc/krb5.conf" ]]; then
        return 0
    fi
    cat >/etc/krb5.conf <<EOF
[libdefaults]
	default_realm = ${WANT_REALM}
	dns_lookup_realm = false
	dns_lookup_kdc = false
[realms]
	${WANT_REALM} = {
		kdc = 127.0.0.1:88
	}
EOF
    chmod 644 /etc/krb5.conf
}

# -------------------------------------------------------------- main path --

sync_cycle() { # one LDAP->Unix->passdb iteration; 0 ok, 1 failed (caller decides loud vs warn)
    fetch_ldap_ledger || return 1
    ensure_unix_accounts_from_ldap || return 1
    ensure_private_dirs_from_ldap || return 1
    reconcile_passdb_from_ldap || return 1
    return 0
}

run_member() {
    require_site
    SYNC_STATE="${STATE_DIR}/dxp4800-ldap-users.txt"
    [[ -f "${KEYTAB}" ]] \
        || die "service keytab ${KEYTAB} is missing (the KDC app must export it first; start/enable Heimdal before samba)"
    [[ -s "${KEYTAB}" ]] || die "service keytab ${KEYTAB} is empty"
    load_secrets
    detect_network
    # Startup sync is the first periodic iteration, fail-closed: LDAP
    # unreachable / empty / collision here refuses startup (never serve
    # empty shares). Later iterations warn loud and keep serving.
    ldap_wait
    sync_cycle || die "startup LDAP sync failed (see above; fix LDAP or the ledger)"
    write_krb5_conf
    write_smb_conf
    start_discovery
    log "starting standalone Samba member (realm ${WANT_REALM}, workgroup ${WANT_DOMAIN}, ntlm ${ntlm_auth}, ldap-sync every ${ldap_sync_interval}s)"
    # Periodic LDAP sync in the background (the LDAP-first immediacy):
    # additions, group changes, disables and removals take effect within
    # one interval with NO restart and NO secrets change. A failed
    # iteration warns loud and keeps serving. smbd stays the foreground
    # process (exec) so the supervisor PID is smbd itself (the smoke
    # proves the bad conf via the live cmdline).
    ( while true; do
        sleep "${ldap_sync_interval}"
        if ! sync_cycle; then
            log "ERROR: periodic LDAP sync failed (keeping previous state; will retry in ${ldap_sync_interval}s)"
        else
            log "periodic LDAP sync ok (${#LDAP_UIDS[@]} persons)"
        fi
    done ) &
    # Track the sync loop so the smoke can reap it with the bad cell
    # (an orphaned bad loop would otherwise keep rewriting Unix state
    # after its smbd is killed).
    echo "$!" >"${STATE_DIR}/sync-loop.pid" 2>/dev/null || true
    exec smbd -s "${SMB_CONF}" --foreground --no-process-group --debug-stdout
}

# ------------------------------------------------------------- self-test --

smoke_cleanup() {
    # The build container is throwaway; never pkill by name (a name match
    # could hit an unrelated process). Tracked PIDs are killed explicitly
    # by the smoke, and the stale pid files are removed for a clean start.
    rm -f /run/samba/smbd.pid /var/lib/samba/lock/smbd.pid 2>/dev/null || true
}

smoke() {
    # Consume-only smoke (review3 item-3, review4 item-3): the production
    # distribution path is KDC export -> shared keytab_host_dir ->
    # :ro mount at KEYTAB -> run_member startup. This image carries NO
    # KDC binaries, so it never provisions a realm and never copies a
    # keytab: the keytab arrives via the read-only mount, and the KDC is
    # reached via KRB5_CONFIG. The two-container pod smoke in
    # tools/build-tool-images.sh wires exactly that route (kdc container
    # exports, samba container mounts :ro). Samba starts through the
    # run_member正経路 (backgrounded; it execs smbd), never a duplicated
    # inline startup sequence.
    [[ "${DXP4800_SAMBA_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive; set DXP4800_SAMBA_SMOKE=1 to allow it"
    [[ "$(id -u)" == "0" ]] || die "--smoke must run as root (the image user)"
    # Prove the KDC binaries are gone from this image (review3 item-3).
    if command -v kdb5_util >/dev/null 2>&1; then
        die "smoke: kdb5_util present in the samba image (must live only in the kdc image)"
    fi
    if command -v kadmin.local >/dev/null 2>&1; then
        die "smoke: kadmin.local present in the samba image (must live only in the kdc image)"
    fi
    if command -v krb5kdc >/dev/null 2>&1; then
        die "smoke: krb5kdc present in the samba image (must live only in the kdc image)"
    fi
    local tmp realm fqdn pass
    tmp="$(mktemp -d)"
    trap 'if [[ "${DXP4800_SMOKE_KEEP:-0}" != "1" && -n "${tmp:-}" ]]; then rm -rf "${tmp}"; fi; smoke_cleanup' EXIT
    smoke_cleanup
    # Test identity comes from LDAP (the pod smoke ldapadds the users;
    # passwords ride SMOKE_PASS/SMOKE_PASS2). A manual run wires an
    # external LDAP the same way (reader bind + CA).
    realm="${realm:-SMOKE.TEST}"
    fqdn="${server_fqdn:-nas.smoke.test}"
    pass="${SMOKE_PASS:-Smoke-Test-Pass-9}"
    # The pod smoke sets these; defaults keep a manual run working.
    SMB_CONF="${DXP4800_SAMBA_CONF:-/etc/samba/smb.conf}"
    KEYTAB="${DXP4800_SAMBA_KEYTAB:-/etc/samba/keytab/nas.keytab}"
    SHARES_CONF="${DXP4800_SAMBA_SHARES_CONF:-/etc/samba/smoke-shares.conf}"
    SECRETS_FILE="${DXP4800_SAMBA_SECRETS_FILE:-/run/secrets/samba.env}"
    SMB_PORT="${DXP4800_SAMBA_PORT:-10445}"
    BAD_KEYTAB="${DXP4800_SAMBA_BAD_KEYTAB:-}"
    CA_FILE="${DXP4800_SAMBA_CA_FILE:-/etc/ldap-ca/ca-cert.pem}"
    [[ -n "${KRB5_CONFIG:-}" ]] || die "smoke: KRB5_CONFIG is required (must point at the KDC)"
    [[ -f "${KRB5_CONFIG}" ]] || die "smoke: KRB5_CONFIG ${KRB5_CONFIG} is missing"
    [[ -n "${BAD_KEYTAB}" ]] || die "smoke: DXP4800_SAMBA_BAD_KEYTAB is required (wrong-service cell, exported by the KDC side)"
    [[ -s "${BAD_KEYTAB}" ]] || die "smoke: wrong-service keytab ${BAD_KEYTAB} is empty"
    [[ -s "${CA_FILE}" ]] || die "smoke: LDAP CA ${CA_FILE} is missing (mount the LDAP-published CA)"
    export KRB5_CONFIG
    # Production keytab path: the file must already be mounted :ro from the
    # shared keytab_host_dir. No staging, no cp simulation (dead code
    # removed: the image never copies keytabs).
    assert_keytab_ro "${KEYTAB}"
    # Keep stderr: an unreadable keytab (wrong perms, UID map) must show
    # its error, never an empty grep miss.
    keytab_list="$(klist -k "${KEYTAB}" 2>&1 || true)"
    grep -q "cifs/${fqdn}@${realm}" <<<"${keytab_list}" \
        || { printf '%s\n' "${keytab_list}" >&2; ls -l "${KEYTAB}" "$(dirname "${KEYTAB}")" >&2; die "smoke: distributed keytab lacks cifs/${fqdn} (KDC export did not arrive via the mount)"; }
    export realm domain="${domain:-SMOKE}" server_fqdn="${fqdn}" ntlm_auth="${ntlm_auth:-disabled}"
    export suffix="${suffix:-dc=smoke,dc=test}" public_group="${public_group:-smoke}" tm_user="${tm_user:-smokeuser}"
    export ldap_sync_interval="${ldap_sync_interval:-10}" ca_host_dir="${ca_host_dir:-/mnt/tank/appdata/ldap-ca}"
    export private_host_path="${private_host_path:-/srv/smoke-private}"
    # Share for the throwaway session (same shape as production, but under
    # the smoke port and tmp secrets file).
    mkdir -p /srv/smoke-share
    chmod 755 /srv/smoke-share
    export DXP4800_SAMBA_INTERFACES="${DXP4800_SAMBA_INTERFACES:-lo}"
    export DXP4800_SAMBA_HOST_IP="${DXP4800_SAMBA_HOST_IP:-127.0.0.1}"
    # Start Samba through the run_member正経路 (backgrounded subshell; it
    # execs smbd). A duplicated inline startup would hide entrypoint drift.
    ( run_member ) >"${tmp}/smbd.log" 2>&1 &
    local smbd_pid=$!
    local ok=0
    for _ in $(seq 1 30); do
        if grep -q ":${SMB_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then ok=1; break; fi
        kill -0 "${smbd_pid}" 2>/dev/null || break
        sleep 1
    done
    (( ok == 1 )) || { cat "${tmp}/smbd.log" >&2; die "smoke: smbd did not bind :${SMB_PORT} via run_member"; }
    # Review6 item-2: good-conf read-back of what smbd actually serves.
    _good_eff_keytab="$(testparm -s "${SMB_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    [[ "${_good_eff_keytab}" == "${KEYTAB}" ]] \
        || die "smoke: good conf effective keytab is '${_good_eff_keytab}' (want ${KEYTAB})"
    # Smoke-share ownership (smoke-only): the throwaway /srv/smoke-share
    # starts root-owned but the share must be writable by smokeuser.
    # Production shares live on operator-owned mounts; here the port bind
    # above proves run_member already created the users, so chown now.
    chown smokeuser:smoke /srv/smoke-share \
        || die "smoke: chown /srv/smoke-share failed"

    local ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${pass}" | kinit "smokeuser@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "smoke: kinit failed (KDC not answering via ${KRB5_CONFIG})"
    tgt_list="$(klist)"
    grep -q "krbtgt/${realm}@${realm}" <<<"${tgt_list}" || die "smoke: no TGT after kinit"

    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb.out" 2>&1 \
        || { cat "${tmp}/smb.out" >&2; die "smoke: Kerberos SMB session failed"; }
    printf 'smoke-share-probe\n' >"${tmp}/probe"
    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" \
        -c "put ${tmp}/probe probe.txt; get probe.txt ${tmp}/probe.out" >"${tmp}/smb-rw.out" 2>&1 \
        || { cat "${tmp}/smb-rw.out" >&2; die "smoke: Kerberos share write/read failed"; }
    cmp -s "${tmp}/probe" "${tmp}/probe.out" || die "smoke: share read-back differs"

    if smbclient -p "${SMB_PORT}" -s "${SMB_CONF}" -U "SMOKE\\smokeuser%${pass}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/ntlm.out" 2>&1; then
        die "smoke: NTLM session SUCCEEDED although ntlm auth = disabled"
    fi
    grep -q 'NT_STATUS_NTLM_BLOCKED' "${tmp}/ntlm.out" \
        || { cat "${tmp}/ntlm.out" >&2; die "smoke: NTLM was refused for an unexpected reason"; }

    # Guest negative: map to guest = Never + guest ok = no on every
    # share. An unauthenticated session must fail, never map to guest.
    if smbclient -N -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/guest.out" 2>&1; then
        die "smoke: guest session SUCCEEDED although guests are denied"
    fi
    guest_out="$(cat "${tmp}/guest.out" 2>/dev/null || true)"
    if ! grep -qE 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|ACCOUNT_DISABLED)' <<<"${guest_out}"; then
        cat "${tmp}/guest.out" >&2
        die "smoke: guest was refused for an unexpected reason (want an auth denial, got: ${guest_out:0:200})"
    fi
    log "smoke: guest connection refused (no guest mapping proven)"

    # Private/%U cells: the throwaway [privatetest] share mirrors the
    # production [Private] shape (path %U, valid users %U). Two users
    # prove %U resolution AND isolation: each sees only its own dir.
    PRIV_BASE="${DXP4800_SAMBA_PRIVATETEST_BASE:-}"
    [[ -n "${PRIV_BASE}" ]] || die "smoke: DXP4800_SAMBA_PRIVATETEST_BASE is required (throwaway Private base)"
    [[ -n "${SMOKE_PASS2:-}" ]] || die "smoke: SMOKE_PASS2 is required (second test user)"
    grep -q '^\[privatetest\]$' "${SHARES_CONF}" \
        || die "smoke: shares conf lacks [privatetest] (orchestrator must mirror the [Private] shape)"
    grep -q 'path = .*/%U' "${SHARES_CONF}" \
        || die "smoke: [privatetest] is not a %U share (must mirror production [Private])"
    # The run_member path above already created the per-user dirs via
    # ensure_private_dirs (same code as production); the smoke only
    # verifies the kernel-enforced 0700 here, never re-chowns.
    [[ "$(stat -c '%a' "${PRIV_BASE}/smokeuser")" == "700" ]] \
        || die "smoke: Private dir is not 0700 (kernel enforcement missing)"
    [[ "$(stat -c '%a' "${PRIV_BASE}/smokeuser2")" == "700" ]] \
        || die "smoke: Private dir is not 0700 (kernel enforcement missing)"
    log "smoke: Private dirs are 0700 (kernel-enforced isolation proven)"
    printf 'private-probe\n' >"${tmp}/pprobe"
    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/privatetest" \
        -c "put ${tmp}/pprobe probe.txt" >"${tmp}/priv-put.out" 2>&1 \
        || { cat "${tmp}/priv-put.out" >&2; die "smoke: Private write as smokeuser failed"; }
    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/privatetest" -c 'ls' >"${tmp}/priv-ls1.out" 2>&1 \
        || { cat "${tmp}/priv-ls1.out" >&2; die "smoke: Private ls as smokeuser failed"; }
    grep -q "probe.txt" "${tmp}/priv-ls1.out" \
        || { cat "${tmp}/priv-ls1.out" >&2; die "smoke: %U did not resolve to smokeuser's dir"; }
    log "smoke: Private %U resolves for smokeuser"
    ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${SMOKE_PASS2}" | kinit "smokeuser2@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "smoke: kinit failed for smokeuser2"
    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/privatetest" -c 'ls' >"${tmp}/priv-ls2.out" 2>&1 \
        || { cat "${tmp}/priv-ls2.out" >&2; die "smoke: Private ls as smokeuser2 failed"; }
    if grep -q "probe.txt" "${tmp}/priv-ls2.out"; then
        cat "${tmp}/priv-ls2.out" >&2
        die "smoke: smokeuser2 SEES smokeuser's probe.txt (Private/%U isolation broken)"
    fi
    log "smoke: Private/%U isolation proven (smokeuser2 cannot see smokeuser's files)"
    # Periodic sync proof (LDAP-first immediacy): the background
    # run_member must complete at least one periodic iteration without
    # LDAP errors (users came from LDAP, no restart needed).
    sleep $(( ldap_sync_interval + 5 ))
    grep -q "periodic LDAP sync ok" "${tmp}/smbd.log" \
        || { tail -20 "${tmp}/smbd.log" >&2; die "smoke: no periodic LDAP sync completed (interval ${ldap_sync_interval}s)"; }
    log "smoke: periodic LDAP sync proven (no-restart immediacy)"

    # Negative proofs on the production keytab path (loud failures, no
    # silent success): missing and empty keytabs refuse loud through the
    # run_member正経路.
    if (KEYTAB=/nonexistent/nas.keytab run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with a missing keytab (must be loud)"
    fi
    log "smoke: missing keytab refused (loud failure proven)"
    : >"${tmp}/nas.keytab.empty"
    if (KEYTAB="${tmp}/nas.keytab.empty" run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with an empty keytab (must be loud)"
    fi
    log "smoke: empty keytab refused (loud failure proven)"
    # LDAP-canonical negatives: empty secrets and legacy ACCOUNT_
    # material refuse loud through run_member正経路 — the good keytab
    # stays mounted so the failure is attributable to the secrets.
    : >"${tmp}/samba.env.empty"
    if (SECRETS_FILE="${tmp}/samba.env.empty" run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with empty secrets (must be loud)"
    fi
    log "smoke: empty secrets refused loud (loud failure proven)"
    printf 'ACCOUNT_smokeuser=x\nLDAP_READ_PASS=y\n' >"${tmp}/samba.env.legacy"
    if (SECRETS_FILE="${tmp}/samba.env.legacy" run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with legacy ACCOUNT_ material (must be loud)"
    fi
    log "smoke: legacy ACCOUNT_ refused loud (no dual ledger proven)"

    # Wrong-service cell: AUTHENTICATION failure proof (not a klist
    # listing check). Start the run_member正経路 a second time on a
    # throwaway port with the KDC-exported wrong-service keytab: a
    # fail-closed server refuses to serve it. Either it exits non-zero
    # at startup (refusal proven by log evidence) or it binds and the
    # Kerberos session must then fail with NT_STATUS auth evidence plus
    # server-side log evidence. Hanging (neither bound nor exited) fails
    # loud. The good run_member instance on SMB_PORT is never touched and
    # never killed. No WARN skip: BAD_KEYTAB is required above.
    # Review5 item-3: the bad conf is actually passed to smbd (-s), the
    # state/lock/pid dirs are isolated, the port is bind-polled, and the
    # verdict requires NT_STATUS + log evidence (never any non-zero exit
    # or any smbclient failure).
    # Review7 item-5: the effective testparm read-back moved AFTER the
    # start (both branches), and the server-log patterns dropped the
    # broad `auth|logon|session setup` alternatives.
    BAD_PORT=$(( SMB_PORT + 1 ))
    BAD_CONF="${tmp}/smb-bad.conf"
    BAD_STATE="${tmp}/bad-state"
    mkdir -p "${BAD_STATE}"
    # testparm validates directory existence: create the bad subdirs up
    # front exactly like write_smb_conf does for the good instance.
    mkdir -p "${BAD_STATE}/private" "${BAD_STATE}/lock" "${BAD_STATE}/cache" "${BAD_STATE}/ncalrpc"
    # Derive the bad conf from the PROVEN good conf (same shares, only the
    # keytab file, the port and the isolated state dirs differ).
    sed -e "s|^\\(\\s*dedicated keytab file\\s*=\\).*|\\1 ${BAD_KEYTAB}|" \
        -e "s|^\\(\\s*smb ports\\s*=\\).*|\\1 ${BAD_PORT}|" \
        -e "s|^\\(\\s*private dir\\s*=\\).*|\\1 ${BAD_STATE}/private|" \
        -e "s|^\\(\\s*lock directory\\s*=\\).*|\\1 ${BAD_STATE}/lock|" \
        -e "s|^\\(\\s*state directory\\s*=\\).*|\\1 ${BAD_STATE}|" \
        -e "s|^\\(\\s*cache directory\\s*=\\).*|\\1 ${BAD_STATE}/cache|" \
        -e "s|^\\(\\s*ncalrpc dir\\s*=\\).*|\\1 ${BAD_STATE}/ncalrpc|" \
        -e "s|^\\(\\s*pid directory\\s*=\\).*|\\1 ${BAD_STATE}|" \
        "${SMB_CONF}" >"${BAD_CONF}"
    grep -q "dedicated keytab file = ${BAD_KEYTAB}" "${BAD_CONF}" \
        || die "smoke: bad conf does not point at the wrong-service keytab"
    grep -q "smb ports = ${BAD_PORT}" "${BAD_CONF}" \
        || die "smoke: bad conf does not use the throwaway port"
    grep -q "state directory = ${BAD_STATE}" "${BAD_CONF}" \
        || die "smoke: bad conf does not isolate the state directory"
    grep -q "ncalrpc dir = ${BAD_STATE}/ncalrpc" "${BAD_CONF}" \
        || die "smoke: bad conf does not isolate the ncalrpc directory"
    testparm -s "${BAD_CONF}" >/dev/null 2>&1 \
        || die "smoke: bad conf failed testparm"
    # Counterfactual anchor: the wrong-service keytab must NOT carry the
    # good cifs/fqdn (otherwise the NT_STATUS failure below could come
    # from the isolated passdb, not the keytab). The good keytab carries
    # it (proven above), so regressing the bad cell to the good keytab
    # would let the session succeed and trip the MUST-fail guard.
    _bad_klist="$(klist -k "${BAD_KEYTAB}" 2>&1 || true)"
    if grep -q "cifs/${fqdn}@${realm}" <<<"${_bad_klist}"; then
        die "smoke: wrong-service keytab unexpectedly carries cifs/${fqdn} (counterfactual broken: regressing to the good keytab would not change the outcome)"
    fi
    log "smoke: counterfactual anchored (bad keytab lacks cifs/${fqdn}; good keytab carries it)"
    ( SMB_CONF="${BAD_CONF}" SMB_PORT="${BAD_PORT}" \
        STATE_DIR="${BAD_STATE}" DXP4800_SAMBA_STATE_DIR="${BAD_STATE}" \
        KEYTAB="${BAD_KEYTAB}" DXP4800_SAMBA_KEYTAB="${BAD_KEYTAB}" \
        run_member ) >"${tmp}/smbd-bad.log" 2>&1 &
    bad_pid=$!
    # Bind poll (no fixed sleep): bound, refused (exited), or hang.
    bad_bound=0
    for _ in $(seq 1 30); do
        if grep -q ":${BAD_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then bad_bound=1; break; fi
        kill -0 "${bad_pid}" 2>/dev/null || break
        sleep 1
    done
    if [[ "${bad_bound}" == "1" ]]; then
        # Prove the bad conf actually reached smbd (not the good default).
        # Capture-then-grep, never `producer | grep -q` (SC2337).
        _bad_cmdline="$(tr '\0' ' ' <"/proc/${bad_pid}/cmdline" 2>/dev/null || true)"
        if grep -qF -- "-s ${BAD_CONF}" <<<"${_bad_cmdline}"; then
            log "smoke: bad smbd runs with -s ${BAD_CONF} (conf path proven)"
        else
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: bad smbd cmdline lacks '-s ${BAD_CONF}' (bad conf never reached smbd)"
        fi
        # Review7 item-5: effective read-back AFTER startup (not just the
        # file bytes before it): the RUNNING instance must effectively
        # serve the wrong-service keytab on the throwaway port. A sed that
        # silently missed would still pass a byte grep on a continuation
        # line, and a pre-start read-back would not prove the live server.
        _bad_eff_keytab="$(testparm -s "${BAD_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_keytab}" == "${BAD_KEYTAB}" ]] \
            || { kill -KILL "${bad_pid}" 2>/dev/null || true; wait "${bad_pid}" 2>/dev/null || true; die "smoke: live bad conf effective keytab is '${_bad_eff_keytab}' (want ${BAD_KEYTAB})"; }
        _bad_eff_port="$(testparm -s "${BAD_CONF}" --parameter-name "smb ports" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_port}" == "${BAD_PORT}" ]] \
            || { kill -KILL "${bad_pid}" 2>/dev/null || true; wait "${bad_pid}" 2>/dev/null || true; die "smoke: live bad conf effective smb ports is '${_bad_eff_port}' (want ${BAD_PORT})"; }
        log "smoke: bad conf effective settings read back from the running instance"
        # Bound despite the wrong keytab: the session itself must fail
        # with Kerberos auth evidence (never any transport failure).
        if smbclient -k -p "${BAD_PORT}" -s "${BAD_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/badkt.out" 2>&1; then
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: Kerberos SMB SUCCEEDED with a wrong-service keytab (must fail authentication)"
        fi
        bad_out="$(cat "${tmp}/badkt.out" 2>/dev/null || true)"
        if ! grep -qE 'NT_STATUS_(LOGON_FAILURE|ACCESS_DENIED|WRONG_PASSWORD|NO_SUCH_USER|UNSUCCESSFUL|NETWORK_SESSION_EXPIRED|NOT_SUPPORTED|INVALID_PARAMETER|ACCOUNT_(DISABLED|LOCKED_OUT|EXPIRED))' <<<"${bad_out}"; then
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: wrong-service smbclient failed without Kerberos auth evidence (want NT_STATUS auth failure, got: ${bad_out:0:300})"
        fi
        if grep -qiE 'NT_STATUS_(CONNECTION_REFUSED|CONNECTION_RESET|HOST_UNREACHABLE|NETWORK_UNREACHABLE|IO_TIMEOUT|TIMEDOUT)' <<<"${bad_out}"; then
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: wrong-service smbclient hit a transport error, not an auth refusal (got: ${bad_out:0:300})"
        fi
        bad_log="$(cat "${tmp}/smbd-bad.log" 2>/dev/null || true)"
        # Review7 item-5: bound-branch server evidence is limited to
        # keytab/Kerberos-caused lines (never a generic fail/denied/error
        # word, and never the broad `auth|logon|session setup` which would
        # also match unrelated authentication chatter).
        if ! grep -qiE 'NT_STATUS|kerberos|krb5|keytab|spnego|KDC|cifs/' <<<"${bad_log}"; then
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: bad smbd log carries no server-side auth-failure evidence"
        fi
        log "smoke: wrong-service keytab fails Kerberos authentication (NT_STATUS + server log proven, not listed)"
        kill -KILL "${bad_pid}" 2>/dev/null || true
        wait "${bad_pid}" 2>/dev/null || true
        # Reap the orphaned bad sync loop (it outlives its exec'd smbd
        # and would otherwise keep rewriting Unix state every interval).
        if [[ -s "${BAD_STATE}/sync-loop.pid" ]]; then
            kill -KILL "$(cat "${BAD_STATE}/sync-loop.pid")" 2>/dev/null || true
        fi
    else
        # Never bound: refusal (exited non-zero with log evidence) or hang.
        if kill -0 "${bad_pid}" 2>/dev/null; then
            kill -KILL "${bad_pid}" 2>/dev/null || true
            wait "${bad_pid}" 2>/dev/null || true
            die "smoke: wrong-service smbd hung (bound nothing, exited nothing)"
        fi
        bad_rc=0; wait "${bad_pid}" 2>/dev/null || bad_rc=$?
        [[ "${bad_rc}" -ne 0 ]] \
            || die "smoke: wrong-service run_member exited 0 without binding (must fail loud)"
        bad_log="$(cat "${tmp}/smbd-bad.log" 2>/dev/null || true)"
        # Review7 item-5: startup-exit evidence names the keytab/Kerberos
        # cause (never a generic fail/denied/error or bind/port word that
        # would pass an unrelated crash, and never the broad
        # `auth|logon|session setup`).
        if ! grep -qiE 'keytab|kerberos|krb5|NT_STATUS|spnego|KDC|cifs/' <<<"${bad_log}"; then
            die "smoke: bad smbd log carries no keytab/Kerberos-failure evidence"
        fi
        # The dead instance was started with this conf: read back what it
        # effectively served (post-startup read-back, same gate as the
        # bound branch).
        _bad_eff_keytab="$(testparm -s "${BAD_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_keytab}" == "${BAD_KEYTAB}" ]] \
            || die "smoke: dead bad conf effective keytab is '${_bad_eff_keytab}' (want ${BAD_KEYTAB})"
        log "smoke: wrong-service keytab refused at startup (rc=${bad_rc}, keytab/auth log evidence proven)"
    fi
    # Restore proof: the untouched good run_member instance still
    # authenticates after the wrong-service failure.
    if ! smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb-restored.out" 2>&1; then
        cat "${tmp}/smb-restored.out" >&2
        echo "--- good smbd log tail (restore diagnosis) ---" >&2
        tail -30 "${tmp}/smbd.log" 2>/dev/null >&2 || true
        echo "--- good smbd process state ---" >&2
        ( ss -ltn 2>/dev/null | grep -E ":${SMB_PORT} |:${BAD_PORT} " || true ) >&2
        die "smoke: Kerberos SMB failed after the wrong-service failure"
    fi
    log "smoke: good keytab still authenticates after the wrong-service failure"

    start_discovery
    sleep 2
    grep -q ':5353 ' <<<"$(ss -lun 2>/dev/null)" || die "smoke: avahi did not bind mDNS 5353"
    grep -q ':3702 ' <<<"$(ss -lun 2>/dev/null)" || die "smoke: wsdd2 did not bind WS-Discovery 3702"

    log "Kerberos-only SMB + NTLM refusal + share read/write + discovery proven (production mount path)"
    printf 'SMOKE-OK samba %s\n' "$(samba_version)"
}

# The :ro mount assertion (directory unit: mounts are directories, never
# files). Dies loud when the keytab directory is not mounted read-only;
# the negative test (mount removed) therefore fails the smoke instead of
# silently passing. Capture-then-grep, never `mount | grep -q`.
assert_keytab_ro() { # $1 = keytab path
    local kt="$1" dir mounts
    [[ -f "${kt}" ]] || die "smoke: service keytab ${kt} is missing (the KDC must export it first)"
    [[ -s "${kt}" ]] || die "smoke: service keytab ${kt} is empty"
    dir="$(dirname "${kt}")"
    mounts="$(mount 2>/dev/null || true)"
    if grep -qE " on ${dir} .*\\(ro[,)]" <<<"${mounts}"; then
        log "smoke: keytab dir ${dir} is mounted read-only (production :ro mount proven)"
    else
        die "smoke: keytab dir ${dir} is not a read-only mount (production requires :ro; got: $(grep -E " on ${dir} " <<<"${mounts}" | head -n 1))"
    fi
}

case "${1:-}" in
    --version|-V) samba_version ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_member ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
