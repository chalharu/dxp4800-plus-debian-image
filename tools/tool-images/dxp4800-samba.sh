#!/usr/bin/env bash
# dxp4800-samba -- standalone Samba member server with a dedicated keytab.
#
# Authentication model (review-1 item-9): the site's MIT KDC (separate
# app) issues realm tickets; Samba is a STANDALONE member
# (`security = user`, `kerberos method = dedicated keytab`) and validates
# the cifs/<fqdn> service ticket from the mounted keytab. There is no AD
# DC, no LDAP, no AD DNS zone, no SYSVOL and no GPO. `ntlm auth` is
# disabled by default; the site may explicitly opt into `ntlmv2-only`
# for clients that cannot hold a TGT (iOS Files.app, non-joined Windows).
#
# Accounts: the decrypted samba.env (ACCOUNT_/UID_/GROUP_/GROUPS_) is
# parsed here (usernames such as `tm-user` are not EnvironmentFile
# identifiers). Unix groups/users are created idempotently and the Samba
# passdb (tdbsam) is reconciled only when the secret material changes.
# The passdb entry is what maps a Kerberos principal to a local account;
# NTLM is never used while `ntlm auth = disabled`.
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
SECRETS_HASH="${STATE_DIR}/dxp4800-secrets.sha256"
SMB_PORT="${DXP4800_SAMBA_PORT:-445}"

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
    ntlm_auth="${ntlm_auth:-disabled}"
    case "${ntlm_auth}" in
        disabled|ntlmv2-only) : ;;
        *) die "ntlm_auth must be 'disabled' or 'ntlmv2-only' (got '${ntlm_auth}')" ;;
    esac
    [[ "${WANT_DOMAIN}" =~ ^[A-Z0-9]{1,15}$ ]] || die "domain must be 1-15 uppercase alphanumerics"
    [[ "${WANT_REALM}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${WANT_FQDN}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${WANT_FQDN,,}" == *.${WANT_REALM,,} ]] || die "server_fqdn must sit inside realm ${WANT_REALM}"
    NETBIOS_NAME="${WANT_FQDN%%.*}"
    NETBIOS_NAME="${NETBIOS_NAME^^}"
    [[ "${NETBIOS_NAME}" =~ ^[A-Z0-9-]{1,15}$ ]] || die "server_fqdn's first label is not a valid NetBIOS name"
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
    mkdir -p "$(dirname "${SMB_CONF}")" "${STATE_DIR}/private" "${STATE_DIR}/lock" "${STATE_DIR}/cache"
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
${include_line}
EOF
    chmod 600 "${SMB_CONF}"
    testparm -s "${SMB_CONF}" >/dev/null 2>&1 || die "generated smb.conf failed testparm"
}

# -------------------------------------------------------------- accounts --

declare -A ACCOUNTS=() UIDS=() GROUP_GIDS=() USER_GROUPS=()

load_secrets_line() { # <KEY> <VALUE>
    case "$1" in
        ACCOUNT_*) ACCOUNTS["${1#ACCOUNT_}"]="$2" ;;
        UID_*) UIDS["${1#UID_}"]="$2" ;;
        GROUPS_*) USER_GROUPS["${1#GROUPS_}"]="$2" ;;
        GROUP_*) GROUP_GIDS["${1#GROUP_}"]="$2" ;;
    esac
}

load_secrets() {
    local line key value
    if [[ -r "${SECRETS_FILE}" ]]; then
        while IFS= read -r line || [[ -n "${line}" ]]; do
            case "${line}" in ''|'#'*|';'*) continue ;; esac
            [[ "${line}" == *=* ]] || continue
            key="${line%%=*}"
            value="${line#*=}"
            case "${value}" in
                \"*\") value="${value:1:${#value}-2}" ;;
                \'*\') value="${value:1:${#value}-2}" ;;
            esac
            load_secrets_line "${key}" "${value}"
        done <"${SECRETS_FILE}"
    fi
    local envfile="/tmp/.dxp4800-samba-env.$$"
    env >"${envfile}"
    while IFS= read -r line; do
        case "${line}" in
            ACCOUNT_*|UID_*|GROUP_*|GROUPS_*) : ;;
            *) continue ;;
        esac
        load_secrets_line "${line%%=*}" "${line#*=}"
    done <"${envfile}"
    rm -f "${envfile}"
}

canonical_secrets() {
    local key
    for key in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        printf 'A %s %s\n' "${key}" "${ACCOUNTS[$key]}"
    done
    for key in $(printf '%s\n' "${!UIDS[@]}" | sort); do
        printf 'U %s %s\n' "${key}" "${UIDS[$key]}"
    done
    for key in $(printf '%s\n' "${!GROUP_GIDS[@]}" | sort); do
        printf 'G %s %s\n' "${key}" "${GROUP_GIDS[$key]}"
    done
    for key in $(printf '%s\n' "${!USER_GROUPS[@]}" | sort); do
        printf 'M %s %s\n' "${key}" "${USER_GROUPS[$key]}"
    done
}

ensure_unix_accounts() {
    local gname uname have_uid memberships extra
    for gname in $(printf '%s\n' "${!GROUP_GIDS[@]}" | sort); do
        if ! getent group "${gname}" >/dev/null 2>&1; then
            log "creating Unix group ${gname} (gid ${GROUP_GIDS[$gname]})"
            groupadd -g "${GROUP_GIDS[$gname]}" "${gname}" || die "groupadd ${gname} failed"
        fi
    done
    for uname in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        [[ -n "${UIDS[$uname]:-}" ]] || die "UID_${uname} is required (POSIX ownership of the shares)"
        if getent passwd "${uname}" >/dev/null 2>&1; then
            have_uid="$(id -u "${uname}")"
            [[ "${have_uid}" == "${UIDS[$uname]}" ]] \
                || die "Unix user ${uname} has uid ${have_uid}, UID_${uname}=${UIDS[$uname]}; uid changes are not applied automatically (CHOWN the share data first)"
        else
            log "creating Unix user ${uname} (uid ${UIDS[$uname]})"
            useradd -u "${UIDS[$uname]}" -M -s /usr/sbin/nologin "${uname}" \
                || die "useradd ${uname} failed"
        fi
        memberships="${USER_GROUPS[$uname]:-}"
        if [[ -n "${memberships}" ]]; then
            # Exact secondary-group set (comma list), never a silent add-only
            # drift; the primary group stays useradd's default.
            for extra in ${memberships//,/ }; do
                getent group "${extra}" >/dev/null 2>&1 || die "GROUPS_${uname} names unknown group ${extra}"
            done
            usermod -G "${memberships// /,}" "${uname}" || die "usermod -G ${uname} failed"
        fi
    done
}

reconcile_passdb() {
    local hash uname
    hash="$(canonical_secrets | sha256sum | awk '{print $1}')"
    if [[ -f "${SECRETS_HASH}" && "$(cat "${SECRETS_HASH}")" == "${hash}" ]]; then
        return 0
    fi
    for uname in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        printf '%s\n%s\n' "${ACCOUNTS[$uname]}" "${ACCOUNTS[$uname]}" \
            | smbpasswd -c "${SMB_CONF}" -a -s "${uname}" >/dev/null 2>&1 \
            || die "smbpasswd -a ${uname} failed"
        passdb_list="$(pdbedit -L -s "${SMB_CONF}" 2>/dev/null | cut -d: -f1)"
        grep -qx "${uname}" <<<"${passdb_list}" \
            || die "smbpasswd reported success but ${uname} is absent from the passdb"
        log "Samba passdb reconciled for ${uname}"
    done
    printf '%s\n' "${hash}" >"${SECRETS_HASH}"
    chmod 600 "${SECRETS_HASH}"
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

# -------------------------------------------------------------- main path --

run_member() {
    require_site
    [[ -f "${KEYTAB}" ]] \
        || die "service keytab ${KEYTAB} is missing (the KDC app must export it first; start/enable the KDC before samba)"
    [[ -s "${KEYTAB}" ]] || die "service keytab ${KEYTAB} is empty"
    load_secrets
    detect_network
    ensure_unix_accounts
    write_smb_conf
    reconcile_passdb
    start_discovery
    log "starting standalone Samba member (realm ${WANT_REALM}, workgroup ${WANT_DOMAIN}, ntlm ${ntlm_auth})"
    exec smbd --foreground --no-process-group --debug-stdout
}

# ------------------------------------------------------------- self-test --

smoke_cleanup() {
    # The build container is throwaway; never pkill by name (a name match
    # could hit an unrelated process). Tracked PIDs are killed explicitly
    # by the smoke, and the stale pid files are removed for a clean start.
    rm -f /run/samba/smbd.pid /var/lib/samba/lock/smbd.pid 2>/dev/null || true
}

smoke() {
    [[ "${DXP4800_SAMBA_SMOKE:-}" == "1" ]] \
        || die "--smoke is destructive; set DXP4800_SAMBA_SMOKE=1 to allow it"
    [[ "$(id -u)" == "0" ]] || die "--smoke must run as root (the image user)"
    local tmp realm="SMOKE.TEST" fqdn="nas.smoke.test" pass="Smoke-Test-Pass-9"
    tmp="$(mktemp -d)"
    # Test hook: DXP4800_SMOKE_KEEP=1 keeps the throwaway tree for debugging.
    trap 'if [[ "${DXP4800_SMOKE_KEEP:-0}" != "1" && -n "${tmp:-}" ]]; then rm -rf "${tmp}"; fi; smoke_cleanup' EXIT
    smoke_cleanup
    # The smoke runs in a throwaway build container, so it uses the real
    # Samba paths (the same ones the production entrypoint uses) instead
    # of redirecting the passdb. Only the throwaway KDC lives in tmp.
    rm -rf "${STATE_DIR:?}"/*
    mkdir -p "${STATE_DIR}" "${STATE_DIR}/private" "${STATE_DIR}/lock" "${STATE_DIR}/cache" \
        "${tmp}/kdc" /srv/smoke-share
    chmod 700 "${STATE_DIR}"
    chmod 755 /srv/smoke-share
    SMB_CONF="/etc/samba/smb.conf"
    # Production distribution path: the KDC exports <sharedir>/nas.keytab
    # (container path /keytab/nas.keytab) and Samba consumes the same file
    # via the read-only mount /etc/samba/keytab/nas.keytab. The smoke
    # reproduces exactly that route (stage, then distribute, then start),
    # never a shortcut ktadd straight into the consumer path.
    STAGE_DIR="${tmp}/shared"
    KDC_KEYTAB="${STAGE_DIR}/nas.keytab"
    KEYTAB="/etc/samba/keytab/nas.keytab"
    SHARES_CONF="/etc/samba/smoke-shares.conf"
    SECRETS_FILE="${tmp}/samba.env"
    SMB_PORT=10445
    export DXP4800_SAMBA_STATE_DIR="${STATE_DIR}"
    export DXP4800_SAMBA_CONF="${SMB_CONF}"
    export DXP4800_SAMBA_KEYTAB="${KEYTAB}"
    export DXP4800_SAMBA_SHARES_CONF="${SHARES_CONF}"
    export DXP4800_SAMBA_SECRETS_FILE="${SECRETS_FILE}"
    export DXP4800_SAMBA_PORT="${SMB_PORT}"
    export DXP4800_SAMBA_INTERFACES=lo DXP4800_SAMBA_HOST_IP=127.0.0.1
    export realm domain="SMOKE" server_fqdn="${fqdn}" ntlm_auth="disabled"
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\nGROUP_smoke=3998\nGROUPS_smokeuser=smoke\n' \
        "${pass}" >"${DXP4800_SAMBA_SECRETS_FILE}"
    cat >"${SHARES_CONF}" <<EOF
[smoke]
	path = /srv/smoke-share
	read only = No
	valid users = @smoke
	vfs objects = fruit streams_xattr
EOF

    # Throwaway MIT KDC (the production KDC is a separate app; this reuses
    # the same export semantics as dxp4800-kdc.sh export_keytab: stable
    # service principals, ktadd -norandkey into a staging file, then an
    # atomic move into the shared directory).
    cat >"${tmp}/krb5.conf" <<EOF
[libdefaults]
	default_realm = ${realm}
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
[realms]
	${realm} = {
		kdc = 127.0.0.1:10088
	}
EOF
    cat >"${tmp}/kdc.conf" <<EOF
[kdcdefaults]
	kdc_ports = 10088
	kdc_tcp_ports = 10088
[realms]
	${realm} = {
		database_name = ${tmp}/kdc/principal
		key_stash_file = ${tmp}/kdc/.k5.${realm}
		acl_file = ${tmp}/kdc/kadm5.acl
		max_life = 12h
		max_renewable_life = 7d
		supported_enctypes = aes256-cts:normal aes128-cts:normal
	}
EOF
    printf '*/admin@%s *\n' "${realm}" >"${tmp}/kdc/kadm5.acl"
    export KRB5_CONFIG="${tmp}/krb5.conf" KRB5_KDC_PROFILE="${tmp}/kdc.conf"
    kdb5_util create -s -r "${realm}" -P "smoke-master" >/dev/null 2>&1 \
        || die "smoke: kdb5_util create failed"
    kadmin.local -q "addprinc -pw ${pass} smokeuser" >/dev/null 2>&1 \
        || die "smoke: addprinc smokeuser failed"
    mkdir -p "${STAGE_DIR}" /etc/samba/keytab
    kadmin.local -q "addprinc -randkey cifs/${fqdn}" >/dev/null 2>&1
    kadmin.local -q "addprinc -randkey host/${fqdn}" >/dev/null 2>&1
    rm -f "${STAGE_DIR}/.nas.keytab.$$" "${KDC_KEYTAB}"
    kadmin.local -q "ktadd -k ${STAGE_DIR}/.nas.keytab.$$ -norandkey cifs/${fqdn} host/${fqdn}" >/dev/null 2>&1 \
        || die "smoke: ktadd failed"
    chmod 600 "${STAGE_DIR}/.nas.keytab.$$"
    mv -f "${STAGE_DIR}/.nas.keytab.$$" "${KDC_KEYTAB}"
    # Simulate the production :ro mount (shared keytab_host_dir).
    rm -f "${KEYTAB}"
    cp -p "${KDC_KEYTAB}" "${KEYTAB}"
    chmod 600 "${KEYTAB}"
    cmp -s "${KDC_KEYTAB}" "${KEYTAB}" || die "smoke: distributed keytab differs from KDC export"
    # Capture-then-grep (never `klist | grep -q`: grep -q quitting early
    # kills the producer with SIGPIPE under pipefail — see SC2337).
    keytab_list="$(klist -k "${KEYTAB}" 2>/dev/null || true)"
    grep -q "cifs/${fqdn}@${realm}" <<<"${keytab_list}" \
        || die "smoke: distributed keytab lacks cifs/${fqdn}"

    printf '127.0.0.1 %s %s\n' "${fqdn}" "${fqdn%%.*}" >>/etc/hosts
    require_site
    load_secrets
    detect_network
    ensure_unix_accounts
    chown smokeuser:smoke /srv/smoke-share
    write_smb_conf
    reconcile_passdb

    krb5kdc -n -P "${tmp}/kdc.pid" >"${tmp}/kdc.log" 2>&1 &
    local ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${pass}" | kinit "smokeuser@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || { cat "${tmp}/kdc.log" >&2; die "smoke: kinit failed (KDC not answering)"; }
    tgt_list="$(klist)"
    grep -q "krbtgt/${realm}@${realm}" <<<"${tgt_list}" || die "smoke: no TGT after kinit"

    smbd -s "${SMB_CONF}" --foreground --no-process-group --debug-stdout >"${tmp}/smbd.log" 2>&1 &
    local smbd_pid=$!
    ok=0
    for _ in $(seq 1 30); do
        if grep -q ":${DXP4800_SAMBA_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then ok=1; break; fi
        kill -0 "${smbd_pid}" 2>/dev/null || break
        sleep 1
    done
    (( ok == 1 )) || { cat "${tmp}/smbd.log" >&2; die "smoke: smbd did not bind :${DXP4800_SAMBA_PORT}"; }

    smbclient -k -p "${DXP4800_SAMBA_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb.out" 2>&1 \
        || { cat "${tmp}/smb.out" >&2; die "smoke: Kerberos SMB session failed"; }
    printf 'smoke-share-probe\n' >"${tmp}/probe"
    smbclient -k -p "${DXP4800_SAMBA_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" \
        -c "put ${tmp}/probe probe.txt; get probe.txt ${tmp}/probe.out" >"${tmp}/smb-rw.out" 2>&1 \
        || { cat "${tmp}/smb-rw.out" >&2; die "smoke: Kerberos share write/read failed"; }
    cmp -s "${tmp}/probe" "${tmp}/probe.out" || die "smoke: share read-back differs"

    if smbclient -p "${DXP4800_SAMBA_PORT}" -s "${SMB_CONF}" -U "SMOKE\\smokeuser%${pass}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/ntlm.out" 2>&1; then
        die "smoke: NTLM session SUCCEEDED although ntlm auth = disabled"
    fi
    grep -q 'NT_STATUS_NTLM_BLOCKED' "${tmp}/ntlm.out" \
        || { cat "${tmp}/ntlm.out" >&2; die "smoke: NTLM was refused for an unexpected reason"; }

    # Negative proofs on the production keytab path (loud failures, no
    # silent success): missing, empty, and wrong-service keytabs.
    cp -p "${KEYTAB}" "${tmp}/nas.keytab.good"
    if (KEYTAB=/nonexistent/nas.keytab run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with a missing keytab (must be loud)"
    fi
    log "smoke: missing keytab refused (loud failure proven)"
    : >"${tmp}/nas.keytab.empty"
    if (KEYTAB="${tmp}/nas.keytab.empty" run_member) >/dev/null 2>&1; then
        die "smoke: run_member SUCCEEDED with an empty keytab (must be loud)"
    fi
    log "smoke: empty keytab refused (loud failure proven)"
    kadmin.local -q "addprinc -randkey cifs/wrong.smoke.test" >/dev/null 2>&1 || true
    kadmin.local -q "ktadd -k ${tmp}/nas.keytab.bad -norandkey cifs/wrong.smoke.test" >/dev/null 2>&1 \
        || die "smoke: bad-keytab ktadd failed"
    cp -p "${tmp}/nas.keytab.bad" "${KEYTAB}"
    if smbclient -k -p "${DXP4800_SAMBA_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/badkt.out" 2>&1; then
        cp -p "${tmp}/nas.keytab.good" "${KEYTAB}"
        die "smoke: Kerberos SMB SUCCEEDED with a wrong-service keytab (path mismatch must fail)"
    fi
    bad_keytab_list="$(klist -k "${KEYTAB}" 2>/dev/null || true)"
    if grep -q "cifs/${fqdn}@${realm}" <<<"${bad_keytab_list}"; then
        cp -p "${tmp}/nas.keytab.good" "${KEYTAB}"
        die "smoke: wrong-service keytab still lists cifs/${fqdn}"
    fi
    cp -p "${tmp}/nas.keytab.good" "${KEYTAB}"
    cmp -s "${tmp}/nas.keytab.good" "${KEYTAB}" || die "smoke: keytab restore differs"
    smbclient -k -p "${DXP4800_SAMBA_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb-restored.out" 2>&1 \
        || { cat "${tmp}/smb-restored.out" >&2; die "smoke: Kerberos SMB failed after keytab restore"; }
    log "smoke: wrong-service keytab refused, restore re-authenticated"

    start_discovery
    sleep 2
    grep -q ':5353 ' <<<"$(ss -lun 2>/dev/null)" || die "smoke: avahi did not bind mDNS 5353"
    grep -q ':3702 ' <<<"$(ss -lun 2>/dev/null)" || die "smoke: wsdd2 did not bind WS-Discovery 3702"

    # Do not signal the background smbd/kdc here: the build container's
    # PID1 is this script, and the runtime tears the children down when it
    # exits. (An explicit kill raced the harness in local chroot trials.)
    log "Kerberos-only SMB + NTLM refusal + share read/write + discovery proven"
    printf 'SMOKE-OK samba %s\n' "$(samba_version)"
}

case "${1:-}" in
    --version|-V) samba_version ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_member ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
