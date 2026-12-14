#!/bin/bash
# dxp4800-samba-dc -- Samba 4 AD DC (the site's Local KDC) + file shares.
#
# One container: the AD DC is the KDC/LDAP/SMB server AND serves the site
# shares (decision 2026-12-14: DC + file server in one, no member server).
# The site's declarative layer owns exactly two things here: the receive
# directory (a `shares.conf` include rendered by site-converge from
# site.yaml) and the account list (ACCOUNT_/UID_/GROUP_/GROUPS_ entries in
# the decrypted samba.env). Everything AD-internal -- sam.ldb, the KDC
# keys, DNS zones, sysvol -- lives in the persisted state volume and is
# never rendered by the site converger.
#
# Authentication contract: Kerberos is the only accepted SMB mech by
# default (`ntlm auth = disabled`); the site can opt into NTLMv2 fallback
# (`ntlm_auth: ntlmv2-only`) for clients that cannot hold a TGT (iOS
# Files.app, non-joined Windows). NTLMv1 is never available.
#
# Provisioning is one-shot: the realm/domain/FQDN are baked into the
# domain database and cannot change without re-provisioning (which
# destroys the domain). A metadata file records them; a mismatch fails
# loudly instead of silently serving a half-migrated domain.
#
# Modes:
#   (none)      provision if needed, reconcile accounts, start discovery
#               daemons, exec samba in the foreground (container PID 1)
#   --version   print the Samba version
#   --smoke     DESTRUCTIVE self-test (provision a throwaway domain in the
#               container's own filesystem, prove kinit + Kerberos-only
#               SMB against it, then exit). Refused unless
#               DXP4800_SAMBA_SMOKE=1, so it can never run on a live DC.
set -euo pipefail

STATE_DIR="${DXP4800_SAMBA_STATE_DIR:-/var/lib/samba}"
SMB_CONF="${DXP4800_SAMBA_CONF:-${STATE_DIR}/dxp4800-smb.conf}"
SHARES_CONF="${DXP4800_SAMBA_SHARES_CONF:-/etc/samba/dxp4800-shares.conf}"
SECRETS_FILE="${DXP4800_SAMBA_SECRETS_FILE:-/run/secrets/samba.env}"
META="${STATE_DIR}/dxp4800-provision.env"
SECRETS_HASH="${STATE_DIR}/dxp4800-secrets.sha256"
MARK_BEGIN="# >>> dxp4800 managed >>>"
MARK_END="# <<< dxp4800 managed <<<"

log() { printf 'dxp4800-samba: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

need() { # need <env-name> <why>
    local name="$1" why="$2"
    [ -n "${!name:-}" ] || die "${name} is required (${why})"
}

samba_version() { samba-tool --version 2>/dev/null | head -n 1; }

# ---------------------------------------------------------------- config --

# render_managed_block: (re)write the site-managed [global] lines.
# The block MUST be the tail of the [global] section: a Samba include
# parsed right after the [global] header would leave the parser inside the
# included file's last share, and the remaining globals would be read as
# share parameters ("Global parameter realm found in service section").
render_managed_block() {
    local block tmp
    block="$(mktemp)"
    tmp="$(mktemp)"
    {
        printf '%s\n' "${MARK_BEGIN}"
        printf '\tbind interfaces only = yes\n'
        printf '\tinterfaces = %s\n' "${INTERFACES}"
        printf '\tdns forwarder = %s\n' "${dns_forwarder}"
        printf '\tntlm auth = %s\n' "${ntlm_auth}"
        printf '\tserver min protocol = SMB3_00\n'
        printf '\tinclude = %s\n' "${SHARES_CONF}"
        printf '%s\n' "${MARK_END}"
    } >"${block}"
    # Drop any previous managed block, then insert the fresh one just
    # before the first section header that follows [global].
    awk -v begin="${MARK_BEGIN}" -v end="${MARK_END}" '
        $0 == begin { skip = 1; next }
        $0 == end   { skip = 0; next }
        !skip       { print }
    ' "${SMB_CONF}" >"${tmp}"
    awk -v block="${block}" '
        seen && /^\[/ && !done {
            while ((getline line < block) > 0) print line
            done = 1
        }
        /^\[global\]/ { seen = 1 }
        { print }
    ' "${tmp}" >"${SMB_CONF}.new"
    mv -f "${SMB_CONF}.new" "${SMB_CONF}"
    rm -f "${block}" "${tmp}"
}

# ensure_conf_link: the DC's smb.conf lives in the state volume; /etc is
# container-local and is recreated on every container start.
ensure_conf_link() {
    mkdir -p /etc/samba "${STATE_DIR}"
    chmod 700 "${STATE_DIR}"
    if [ -L /etc/samba/smb.conf ] && [ "$(readlink /etc/samba/smb.conf)" = "${SMB_CONF}" ]; then
        return 0
    fi
    rm -f /etc/samba/smb.conf
    ln -s "${SMB_CONF}" /etc/samba/smb.conf
}

# write_krb5_conf: local tooling (samba-tool, kinit, smbclient) must reach
# this DC's KDC without depending on the host resolver; clients on the LAN
# use the DC's DNS SRV records instead.
write_krb5_conf() {
    cat >/etc/krb5.conf <<EOF
[libdefaults]
	default_realm = ${realm}
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
[realms]
	${realm} = {
		kdc = 127.0.0.1:88
		admin_server = 127.0.0.1:749
	}
[domain_realm]
	.${realm,,} = ${realm}
EOF
}

# ---------------------------------------------------------- provisioning --

provision_domain() {
    local host="${server_fqdn%%.*}"
    log "provisioning ${realm} (${domain}) as ${server_fqdn} on ${HOST_IP}"
    rm -f "${SMB_CONF}"
    # Provision writes through the /etc/samba/smb.conf symlink into the
    # state volume (proven: the symlink survives, the target receives the
    # generated file).
    samba-tool domain provision \
        --realm="${realm}" \
        --domain="${domain}" \
        --server-role=dc \
        --dns-backend=SAMBA_INTERNAL \
        --adminpass="${ADMIN_PASS}" \
        --host-name="${host}" \
        --host-ip="${HOST_IP}" \
        --use-rfc2307 \
        --option="netbios name=${NETBIOS_NAME}" \
        --option="dns forwarder=${dns_forwarder}" \
        >/dev/null || die "domain provision failed (state: ${STATE_DIR})"
    [ -f "${STATE_DIR}/private/sam.ldb" ] || die "provision reported success but sam.ldb is missing"
    {
        printf 'realm=%s\n' "${realm}"
        printf 'domain=%s\n' "${domain}"
        printf 'server_fqdn=%s\n' "${server_fqdn}"
        printf 'provisioned_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } >"${META}"
    chmod 600 "${META}"
    log "domain provisioned (this is one-shot: realm/domain/FQDN are now immutable)"
}

verify_provision() {
    [ -f "${META}" ] || die "sam.ldb exists but ${META} is missing: refusing to guess the domain identity"
    # shellcheck disable=SC1090
    . "${META}"
    if [ "${realm}" != "${WANT_REALM}" ] || [ "${domain}" != "${WANT_DOMAIN}" ] || [ "${server_fqdn}" != "${WANT_FQDN}" ]; then
        die "state volume was provisioned for realm=${realm} domain=${domain} fqdn=${server_fqdn}, but the site declares realm=${WANT_REALM} domain=${WANT_DOMAIN} fqdn=${WANT_FQDN}: the AD domain cannot be renamed; restore the matching state volume or wipe it deliberately"
    fi
}

# -------------------------------------------------------------- accounts --

# The secrets contract (sops -> dotenv): ACCOUNT_<user>=password,
# UID_<user>=uid, GROUP_<group>=gid, GROUPS_<user>=g1,g2, and
# SAMBA_ADMIN_PASS for the one-time provision. Usernames may contain a
# dash (e.g. `tm-user`), which systemd's EnvironmentFile would reject as
# an invalid shell identifier -- so the entrypoint parses the decrypted
# dotenv file itself (mounted read-only) and falls back to the process
# environment for tests/smoke.
declare -A ACCOUNTS=() UIDS=() GROUP_GIDS=() USER_GROUPS=()
ADMIN_PASS="${SAMBA_ADMIN_PASS:-}"

load_secrets_line() { # <KEY> <VALUE>
    case "$1" in
        ACCOUNT_*) ACCOUNTS["${1#ACCOUNT_}"]="$2" ;;
        UID_*) UIDS["${1#UID_}"]="$2" ;;
        GROUPS_*) USER_GROUPS["${1#GROUPS_}"]="$2" ;;
        GROUP_*) GROUP_GIDS["${1#GROUP_}"]="$2" ;;
        SAMBA_ADMIN_PASS) ADMIN_PASS="$2" ;;
    esac
}

load_secrets() {
    local line key value
    if [ -r "${SECRETS_FILE}" ]; then
        while IFS= read -r line || [ -n "${line}" ]; do
            case "${line}" in ''|'#'*|';'*) continue ;; esac
            case "${line}" in *=*) : ;; *) continue ;; esac
            key="${line%%=*}"
            value="${line#*=}"
            # sops' dotenv writer quotes values that need it; strip one
            # matching quote layer, never interpret the content.
            case "${value}" in
                \"*\") value="${value:1:${#value}-2}" ;;
                \'*\') value="${value:1:${#value}-2}" ;;
            esac
            load_secrets_line "${key}" "${value}"
        done <"${SECRETS_FILE}"
    fi
    # Environment fallback: smoke mode, and container runtimes that inject
    # the env file by other means.
    local envfile="/tmp/.dxp4800-samba-env.$$"
    env >"${envfile}"
    while IFS= read -r line; do
        case "${line}" in
            ACCOUNT_*|UID_*|GROUP_*|GROUPS_*|SAMBA_ADMIN_PASS=*) : ;;
            *) continue ;;
        esac
        load_secrets_line "${line%%=*}" "${line#*=}"
    done <"${envfile}"
    rm -f "${envfile}"
}

canonical_secrets() {
    local key
    {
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
        printf 'P %s\n' "${ADMIN_PASS}"
    }
}

# reconcile_accounts runs only when the account material changed (hash),
# so a container restart does not reset passwords or invalidate tickets.
reconcile_accounts() {
    local hash
    hash="$(canonical_secrets | sha256sum | awk '{print $1}')"
    if [ -f "${SECRETS_HASH}" ] && [ "$(cat "${SECRETS_HASH}")" = "${hash}" ]; then
        return 0
    fi
    local group_list user_list gname uname extra
    group_list="$(samba-tool group list 2>/dev/null || true)"
    user_list="$(samba-tool user list 2>/dev/null || true)"
    for gname in $(printf '%s\n' "${!GROUP_GIDS[@]}" | sort); do
        if ! grep -qx "${gname}" <<<"${group_list}"; then
            log "creating group ${gname} (gid ${GROUP_GIDS[$gname]})"
            samba-tool group add "${gname}" --gid-number="${GROUP_GIDS[$gname]}" --nis-domain="${domain}" >/dev/null \
                || die "group add ${gname} failed"
        fi
    done
    for uname in $(printf '%s\n' "${!ACCOUNTS[@]}" | sort); do
        [ -n "${UIDS[$uname]:-}" ] || die "UID_${uname} is required (POSIX ownership of the shares needs an explicit uid)"
        if ! grep -qx "${uname}" <<<"${user_list}"; then
            log "creating account ${uname} (uid ${UIDS[$uname]})"
            samba-tool user create "${uname}" "${ACCOUNTS[$uname]}" \
                --uid-number="${UIDS[$uname]}" --gid-number="${UIDS[$uname]}" \
                --description="dxp4800 site account" >/dev/null \
                || die "user create ${uname} failed"
        else
            # sops stays the source of truth: an unchanged secret is not
            # re-applied (no ticket churn on restart).
            samba-tool user setpassword "${uname}" --newpassword="${ACCOUNTS[$uname]}" >/dev/null \
                || die "password sync for ${uname} failed"
            local have_uid
            have_uid="$(samba-tool user show "${uname}" 2>/dev/null | awk '$1 == "uidNumber:" {print $2; exit}')"
            [ "${have_uid}" = "${UIDS[$uname]}" ] \
                || die "account ${uname} has uidNumber ${have_uid:-<none>} but UID_${uname}=${UIDS[$uname]}: uid changes are not applied automatically (CHOWN the share data first)"
        fi
        local memberships="${USER_GROUPS[$uname]:-}"
        for extra in ${memberships//,/ }; do
            samba-tool group addmembers "${extra}" "${uname}" >/dev/null \
                || die "group addmembers ${extra} ${uname} failed"
        done
    done
    printf '%s\n' "${hash}" >"${SECRETS_HASH}"
    chmod 600 "${SECRETS_HASH}"
    log "accounts reconciled"
}

# ------------------------------------------------------------- discovery --

# start_discovery: avahi (mDNS/Finder) and wsdd2 (WS-Discovery/Windows).
# Both bind the host network namespace. A failure here disables discovery
# only -- it must never take the SMB/KDC service down -- so it is logged
# loudly and the container keeps serving.
start_discovery() {
    mkdir -p /run/dbus /run/avahi-daemon
    if ! pgrep -x dbus-daemon >/dev/null 2>&1; then
        dbus-daemon --system --fork 2>/dev/null || log "ERROR: dbus-daemon failed to start"
    fi
    cat >/etc/avahi/services/dxp4800-samba.service <<EOF
<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">%h</name>
  <service><type>_smb._tcp</type><port>445</port></service>
  <service><type>_device-info._tcp</type><port>0</port>
    <txt-record>model=Xserve</txt-record></service>
  <service><type>_adisk._tcp</type>
    <txt-record>sys=waMa=0,adVF=0x100</txt-record>
    <txt-record>dk0=adVN=TimeMachine,adVF=0x82</txt-record></service>
</service-group>
EOF
    if pgrep -x avahi-daemon >/dev/null 2>&1; then
        : # already running
    elif avahi-daemon --no-drop-root --no-chroot --daemonize >/dev/null 2>&1; then
        log "avahi advertising _smb._tcp (model Xserve)"
    else
        log "ERROR: avahi-daemon failed; mDNS discovery is unavailable (SMB continues)"
    fi
    if ! pgrep -x wsdd2 >/dev/null 2>&1; then
        if wsdd2 -d >/dev/null 2>&1; then
            log "wsdd2 advertising WS-Discovery (netbios name ${NETBIOS_NAME})"
        else
            log "ERROR: wsdd2 failed; Windows discovery is unavailable (SMB continues)"
        fi
    fi
}

# -------------------------------------------------------------- main paths --

detect_network() {
    local iface ip4
    if [ -n "${DXP4800_SAMBA_INTERFACES:-}" ]; then
        INTERFACES="${DXP4800_SAMBA_INTERFACES}"
    else
        iface="$(ip -o -4 route show to default 2>/dev/null | awk '{print $5; exit}')"
        [ -n "${iface}" ] || iface="lo"
        if [ "${iface}" = "lo" ]; then INTERFACES="lo"; else INTERFACES="lo ${iface}"; fi
    fi
    if [ -n "${DXP4800_SAMBA_HOST_IP:-}" ]; then
        HOST_IP="${DXP4800_SAMBA_HOST_IP}"
    else
        ip4=""
        # The last interface in INTERFACES is the LAN one (lo first).
        for iface in ${INTERFACES}; do
            [ "${iface}" = "lo" ] && continue
            ip4="$(ip -4 -o addr show dev "${iface}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)"
        done
        [ -n "${ip4}" ] || ip4="127.0.0.1"
        HOST_IP="${ip4}"
    fi
    # Samba resolves its own SPN/hostname; the runtime's /etc/hosts may not
    # carry the site FQDN.
    if ! grep -qE "(^|[[:space:]])${server_fqdn}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
        printf '%s %s %s\n' "${HOST_IP}" "${server_fqdn}" "${server_fqdn%%.*}" >>/etc/hosts 2>/dev/null \
            || log "WARN: /etc/hosts is not writable; add ${server_fqdn} -> ${HOST_IP} yourself"
    fi
}

require_site() {
    WANT_REALM="${realm:-}"
    WANT_DOMAIN="${domain:-}"
    WANT_FQDN="${server_fqdn:-}"
    need WANT_REALM "apps[samba].params.realm"
    need WANT_DOMAIN "apps[samba].params.domain"
    need WANT_FQDN "apps[samba].params.server_fqdn"
    need dns_forwarder "apps[samba].params.dns_forwarder"
    ntlm_auth="${ntlm_auth:-disabled}"
    case "${ntlm_auth}" in
        disabled|ntlmv2-only) : ;;
        *) die "ntlm_auth must be 'disabled' or 'ntlmv2-only' (got '${ntlm_auth}')" ;;
    esac
    [[ "${WANT_DOMAIN}" =~ ^[A-Z0-9]{1,15}$ ]] || die "domain must be 1-15 uppercase alphanumerics"
    [[ "${WANT_REALM}" =~ ^[A-Z0-9.-]+$ ]] || die "realm must be uppercase DNS"
    [[ "${WANT_FQDN}" == *.* ]] || die "server_fqdn must be an FQDN inside the realm"
    [[ "${WANT_FQDN,,}" == *.${WANT_REALM,,} ]] || die "server_fqdn must sit inside realm ${WANT_REALM}"
    NETBIOS_NAME="${WANT_FQDN%%.*}"
    NETBIOS_NAME="${NETBIOS_NAME^^}"
    [[ "${NETBIOS_NAME}" =~ ^[A-Z0-9-]{1,15}$ ]] || die "server_fqdn's first label is not a valid NetBIOS name"
}

run_dc() {
    require_site
    load_secrets
    detect_network
    ensure_conf_link
    if [ ! -f "${STATE_DIR}/private/sam.ldb" ]; then
        [ -n "${ADMIN_PASS}" ] || die "SAMBA_ADMIN_PASS is required for the one-time provision"
        provision_domain
    else
        verify_provision
    fi
    render_managed_block
    write_krb5_conf
    reconcile_accounts
    start_discovery
    log "starting Samba AD DC (realm ${realm}, interfaces ${INTERFACES}, ntlm ${ntlm_auth})"
    exec samba --foreground --no-process-group --debug-stdout
}

# ------------------------------------------------------------- self-test --

smoke_cleanup() {
    pkill -f "samba --foreground" 2>/dev/null || true
    pkill -x avahi-daemon 2>/dev/null || true
    pkill -x wsdd2 2>/dev/null || true
}

smoke() {
    [ "${DXP4800_SAMBA_SMOKE:-}" = "1" ] \
        || die "--smoke is destructive (it provisions a throwaway domain); set DXP4800_SAMBA_SMOKE=1 to allow it"
    [ "$(id -u)" = "0" ] || die "--smoke must run as root (the image default user)"
    local pass="Smoke-Test-Pass-9"
    export realm="SMOKE.TEST" domain="SMOKE" server_fqdn="dc1.smoke.test"
    export dns_forwarder="1.1.1.1" ntlm_auth="disabled"
    export SAMBA_ADMIN_PASS="${pass}"
    export DXP4800_SAMBA_INTERFACES="lo" DXP4800_SAMBA_HOST_IP="127.0.0.1"
    export ACCOUNT_smokeuser="${pass}" UID_smokeuser="3999" GROUP_smoke="3998" GROUPS_smokeuser="smoke"
    require_site
    load_secrets
    detect_network
    trap 'smoke_cleanup' EXIT
    smoke_cleanup
    rm -rf "${STATE_DIR:?}/"* "${STATE_DIR:?}/".[!.]* 2>/dev/null || true
    rm -f /etc/samba/smb.conf /etc/krb5.conf
    mkdir -p /srv/smoke-share /etc/samba
    cat >"${SHARES_CONF}" <<'EOF'
[smoke]
	path = /srv/smoke-share
	read only = No
	valid users = @smoke
	vfs objects = fruit streams_xattr
EOF
    printf '127.0.0.1 dc1.smoke.test dc1\n' >>/etc/hosts
    ensure_conf_link
    provision_domain
    render_managed_block
    write_krb5_conf
    reconcile_accounts
    grep -q '^\[global\]' "${SMB_CONF}" || die "smoke: provision did not generate smb.conf"
    grep -q 'ntlm auth = disabled' "${SMB_CONF}" || die "smoke: managed block did not land in [global]"
    local samba_pid
    samba --foreground --no-process-group --debug-stdout >/tmp/smoke-samba.log 2>&1 &
    samba_pid=$!
    for _ in $(seq 1 30); do
        if grep -q ':445 ' <<<"$(ss -ltn 2>/dev/null)"; then
            break
        fi
        kill -0 "${samba_pid}" 2>/dev/null || break
        sleep 1
    done
    kill -0 "${samba_pid}" 2>/dev/null \
        || { cat /tmp/smoke-samba.log >&2; die "smoke: samba exited before serving"; }
    grep -q ':445 ' <<<"$(ss -ltn 2>/dev/null)" \
        || die "smoke: smbd/KDC did not start (see /tmp/smoke-samba.log)"
    # Kerberos-only admin session.
    printf '%s\n' "${pass}" | kinit "administrator@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit administrator failed (KDC not answering)"
    grep -q "krbtgt/${realm}@${realm}" <<<"$(klist 2>/dev/null)" \
        || die "smoke: no TGT after kinit"
    smbclient -k "//${server_fqdn}/sysvol" -c 'ls' >/tmp/smoke-sysvol.out 2>&1 \
        || { cat /tmp/smoke-sysvol.out >&2; die "smoke: Kerberos SMB session to sysvol failed"; }
    # A real share with an AD account and a private-group uid.
    printf '%s\n' "${pass}" | kinit "smokeuser@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit smokeuser failed"
    smbclient -k "//${server_fqdn}/smoke" -c 'ls' >/tmp/smoke-share.out 2>&1 \
        || { cat /tmp/smoke-share.out >&2; die "smoke: Kerberos SMB session to a share failed"; }
    # NTLM must be refused (the whole point of the Local KDC).
    if smbclient "//${server_fqdn}/smoke" -U "SMOKE\\smokeuser%${pass}" -c 'ls' >/tmp/smoke-ntlm.out 2>&1; then
        die "smoke: NTLM session SUCCEEDED although ntlm auth = disabled"
    fi
    grep -q 'NT_STATUS_NTLM_BLOCKED' /tmp/smoke-ntlm.out \
        || { cat /tmp/smoke-ntlm.out >&2; die "smoke: NTLM was refused for an unexpected reason"; }
    # Discovery: avahi and wsdd2 must actually bind their multicast
    # sockets (Finder/Windows browsing is part of this image, not a
    # separate app).
    start_discovery
    sleep 2
    grep -q ':5353 ' <<<"$(ss -lun 2>/dev/null)" \
        || die "smoke: avahi-daemon did not bind mDNS 5353"
    grep -q ':3702 ' <<<"$(ss -lun 2>/dev/null)" \
        || die "smoke: wsdd2 did not bind WS-Discovery 3702"
    log "provisioned ${realm}; kinit + Kerberos SMB + NTLM refusal proven"
    log "discovery bound: avahi 5353, wsdd2 3702"
    printf 'SMOKE-OK samba %s\n' "$(samba_version)"
    smoke_cleanup
    trap - EXIT
}

case "${1:-}" in
    --version|-V) samba_version ;;
    --smoke) smoke ;;
    --help|-h)
        sed -n '2,30p' "$0"
        ;;
    "") run_dc ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
