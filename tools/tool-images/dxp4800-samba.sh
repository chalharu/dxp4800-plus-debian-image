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
    # Test identity comes from the environment (the pod smoke sets the
    # SMOKE.* values; a manual run may export them the same way).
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
    [[ -n "${KRB5_CONFIG:-}" ]] || die "smoke: KRB5_CONFIG is required (must point at the KDC)"
    [[ -f "${KRB5_CONFIG}" ]] || die "smoke: KRB5_CONFIG ${KRB5_CONFIG} is missing"
    [[ -n "${BAD_KEYTAB}" ]] || die "smoke: DXP4800_SAMBA_BAD_KEYTAB is required (wrong-service cell, exported by the KDC side)"
    [[ -s "${BAD_KEYTAB}" ]] || die "smoke: wrong-service keytab ${BAD_KEYTAB} is empty"
    export KRB5_CONFIG
    # Production keytab path: the file must already be mounted :ro from the
    # shared keytab_host_dir. No staging, no cp simulation (dead code
    # removed: the image never copies keytabs).
    assert_keytab_ro "${KEYTAB}"
    keytab_list="$(klist -k "${KEYTAB}" 2>/dev/null || true)"
    grep -q "cifs/${fqdn}@${realm}" <<<"${keytab_list}" \
        || die "smoke: distributed keytab lacks cifs/${fqdn} (KDC export did not arrive via the mount)"
    export realm domain="${domain:-SMOKE}" server_fqdn="${fqdn}" ntlm_auth="${ntlm_auth:-disabled}"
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

    # Wrong-service cell: AUTHENTICATION failure proof (not a klist
    # listing check). A second smbd on a throwaway port serves the SAME
    # shares with the KDC-exported wrong-service keytab; the Kerberos
    # session against it must FAIL. The good run_member instance on
    # SMB_PORT is never killed (an explicit kill of the run_member smbd
    # raced the harness; the runtime tears children down on exit).
    # No WARN skip: BAD_KEYTAB is required above.
    BAD_PORT=$(( SMB_PORT + 1 ))
    BAD_CONF="${tmp}/smb-bad.conf"
    # Derive the bad conf from the PROVEN good conf (run_member wrote and
    # testparm-checked it): same shares, only the keytab file and the port
    # differ. No write_smb_conf re-entry here (its WANT_* inputs live in
    # the run_member subshell and must not be duplicated).
    sed -e "s|^\(\s*dedicated keytab file\s*=\).*|\1 ${BAD_KEYTAB}|" \
        -e "s|^\(\s*smb ports\s*=\).*|\1 ${BAD_PORT}|" \
        "${SMB_CONF}" >"${BAD_CONF}"
    grep -q "dedicated keytab file = ${BAD_KEYTAB}" "${BAD_CONF}" \
        || die "smoke: bad conf does not point at the wrong-service keytab"
    grep -q "smb ports = ${BAD_PORT}" "${BAD_CONF}" \
        || die "smoke: bad conf does not use the throwaway port"
    testparm -s "${BAD_CONF}" >/dev/null 2>&1 \
        || die "smoke: bad conf failed testparm"
    ( smbd -s "${BAD_CONF}" --foreground --no-process-group --debug-stdout >"${tmp}/smbd-bad.log" 2>&1 & echo $! >"${tmp}/smbd-bad.pid" )
    bad_pid="$(cat "${tmp}/smbd-bad.pid")"
    [[ "${bad_pid}" =~ ^[0-9]+$ ]] || die "smoke: could not track the bad-keytab smbd"
    ok=0
    for _ in $(seq 1 30); do
        if grep -q ":${BAD_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then ok=1; break; fi
        kill -0 "${bad_pid}" 2>/dev/null || break
        sleep 1
    done
    (( ok == 1 )) || { cat "${tmp}/smbd-bad.log" >&2; die "smoke: bad-keytab smbd did not bind :${BAD_PORT}"; }
    if smbclient -k -p "${BAD_PORT}" -s "${BAD_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/badkt.out" 2>&1; then
        kill "${bad_pid}" 2>/dev/null || true
        die "smoke: Kerberos SMB SUCCEEDED with a wrong-service keytab (must fail authentication)"
    fi
    log "smoke: wrong-service keytab fails Kerberos authentication (proven, not listed)"
    kill "${bad_pid}" 2>/dev/null || true
    wait "${bad_pid}" 2>/dev/null || true
    # Restore proof: the untouched good run_member instance still
    # authenticates after the wrong-service failure.
    smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb-restored.out" 2>&1 \
        || { cat "${tmp}/smb-restored.out" >&2; die "smoke: Kerberos SMB failed after the wrong-service failure"; }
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
