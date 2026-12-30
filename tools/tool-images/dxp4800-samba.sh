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
# (uid/uidNumber/gidNumber/sambaAcctFlags) and ou=groups posixGroup (cn/
# gidNumber/memberUid) are read over demand-verified ldaps with the
# read-only samba-reader bind (LDAP_READ_PASS only — the admin password
# never reaches this container). Unix groups/users are created idempotently
# from LDAP (the person's gidNumber is the Unix primary group and Private
# dirs are owned uidNumber:gidNumber) and the Samba passdb (tdbsam) is
# reconciled to the same ledger: the passdb entry maps a Kerberos
# principal to a local account (random unknown password via smbpasswd —
# Kerberos only, NTLM never used while `ntlm auth = disabled`). A person
# with sambaAcctFlags containing D is disabled: its Unix login and
# passdb entry are removed so SMB denies (including Kerberos tickets),
# while its Private dir/data stay; re-enabling restores the Unix login
# and passdb. Sync runs at startup
# (first iteration, fail-closed) and then on change events only: the
# sync loop holds a persistent LDAP search subscription (refreshAndPersist)
# and reconciles once per change burst it delivers. No interval, no
# timeout, no poll. An LDAP outage after startup warns loud and keeps
# serving the last good state; resubscription is event-driven (a
# disconnect triggers one probe, a trigger FIFO wakes a DOWN loop) —
# SMB never falls with LDAP, while a startup outage fails loud (never
# serve empty shares).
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
SYSTEM_CA_BUNDLE="${DXP4800_SAMBA_SYSTEM_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
LDAP_TRUST_BUNDLE=""

log() { printf 'dxp4800-samba: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
# All passdb/LDAP writer timeouts below run with --foreground: GNU timeout
# otherwise places its child in a NEW process group, so the fence's group
# kill would stop the timeout wrapper while smbpasswd/pdbedit/ldapsearch
# survived orphaned and kept writing (split-brain after cluster lock
# loss). With --foreground the writers stay in the sync loop's group and
# die with it; the fence additionally pkill-fallbacks the writer names.
kinit_t() { timeout --foreground -k 5 15 kinit "$@"; }
need() { local n="$1" why="$2"; [ -n "${!n:-}" ] || die "${n} is required (${why})"; }

samba_version() { smbd --version 2>/dev/null | head -n 1; }

# Passdb helpers: success output is suppressed, but a non-zero exit must
# always surface the tool's own stderr/stdout (never swallow the reason).
passdb_list_users() {
    local _out _err _tmp _rc=0
    _tmp="$(mktemp)" || { log "ERROR: mktemp failed (pdbedit list)"; return 1; }
    _out="$(timeout --foreground -k 5 10 pdbedit -L -s "${SMB_CONF}" 2>"${_tmp}")" || _rc=$?
    _err="$(cat "${_tmp}" 2>/dev/null || true)"
    rm -f "${_tmp}" 2>/dev/null || true
    if (( _rc != 0 )); then
        log "ERROR: pdbedit -L failed (rc=${_rc}): ${_err:-${_out:-no output}}"
        log "--- ctdb cluster state at pdbedit failure (diagnostic-only) ---"
        timeout -k 5 10 ctdb status 2>&1 | head -n 25 || true
        if [[ -n "${CTDB_GEN_DIR:-}" && -f "${CTDB_GEN_DIR}/ctdb.log" ]]; then
            log "--- ctdb.log tail at pdbedit failure ---"
            tail -n 60 "${CTDB_GEN_DIR}/ctdb.log" >&2 || true
        fi
        if [[ -f /var/log/ctdb/log.ctdb ]]; then
            log "--- /var/log/ctdb/log.ctdb tail at pdbedit failure ---"
            tail -n 60 /var/log/ctdb/log.ctdb >&2 || true
        fi
        if timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/4379' 2>/dev/null; then
            log "ctdb 4379 self-connect OK"
        else
            log "ctdb 4379 self-connect FAILED (local daemon not listening?)"
        fi
        if [[ -f /etc/ctdb/nodes ]]; then
            while IFS= read -r _peer || [[ -n "${_peer}" ]]; do
                case "${_peer}" in \#*|'') continue ;; esac
                if timeout 3 bash -c "exec 3<>/dev/tcp/${_peer}/4379" 2>/dev/null; then
                    log "ctdb peer ${_peer}:4379 REACHABLE"
                else
                    log "ctdb peer ${_peer}:4379 UNREACHABLE"
                fi
            done < /etc/ctdb/nodes || true
        fi
        return 1
    fi
    printf '%s\n' "${_out}" | cut -d: -f1 | sed '/^$/d'
}

passdb_add_user() {
    local uname="$1" _pw _out _rc=0
    _pw="$(openssl rand -hex 24)"
    _out="$(printf '%s\n%s\n' "${_pw}" "${_pw}" \
        | timeout --foreground -k 5 15 smbpasswd -c "${SMB_CONF}" -a -s "${uname}" 2>&1)" || _rc=$?
    if (( _rc != 0 )); then
        log "ERROR: smbpasswd -a ${uname} failed (rc=${_rc}): ${_out:-no output}"
        return 1
    fi
    return 0
}

passdb_remove_user() {
    local uname="$1" _users _out _out2 _rc=0 _rc2=0
    _users="$(passdb_list_users)" || return 1
    if ! grep -qxF -- "${uname}" <<<"${_users}"; then
        return 0
    fi
    _out="$(timeout --foreground -k 5 10 pdbedit -s "${SMB_CONF}" -x "${uname}" 2>&1)" || _rc=$?
    if (( _rc == 0 )); then
        return 0
    fi
    _out2="$(timeout --foreground -k 5 15 smbpasswd -c "${SMB_CONF}" -x "${uname}" 2>&1)" || _rc2=$?
    if (( _rc2 == 0 )); then
        return 0
    fi
    log "ERROR: removing passdb entry ${uname} failed: pdbedit rc=${_rc}: ${_out:-no output}; smbpasswd rc=${_rc2}: ${_out2:-no output}"
    return 1
}

# ---------------------------------------------------------------- config --

require_site() {
    WANT_REALM="${realm:-}"
    WANT_DOMAIN="${domain:-}"
    WANT_FQDN="${server_fqdn:-}"
    need WANT_REALM "apps[samba].params.realm"
    need WANT_DOMAIN "apps[samba].params.domain"
    need WANT_FQDN "apps[samba].params.server_fqdn"
    # Production always renders the contract parameter into the Quadlet
    # environment (AddHost maps it to Heimdal's stable entry VIP; never
    # loopback). Direct smoke/E2E container invocations that omit the env
    # fall back to their own server FQDN so the writeback still uses a
    # concrete KDC name rather than an unbound variable.
    KDC_FQDN="${kdc_fqdn:-${WANT_FQDN}}"
    [[ "${KDC_FQDN}" == *.* ]] || die "kdc_fqdn must be an FQDN"
    PRIVATE_GUEST_PATH="${private_guest_path:-}"
    need PRIVATE_GUEST_PATH "apps[samba].params.private_guest_path"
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
    # No sync interval: LDAP sync is purely event-driven (persistent
    # subscription + trigger FIFO). A leftover ldap_sync_interval knob
    # is ignored, never paced on.
    [[ "${WANT_DOMAIN}" =~ ^[A-Z0-9]{1,15}$ ]] || die "domain must be 1-15 uppercase alphanumerics"
    [[ "${WANT_REALM}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "realm must be uppercase DNS"
    [[ "${WANT_FQDN}" == *.* ]] || die "server_fqdn must be an FQDN"
    [[ "${WANT_FQDN,,}" == *.${WANT_REALM,,} ]] || die "server_fqdn must sit inside realm ${WANT_REALM}"
    [[ "${WANT_SUFFIX}" =~ ^dc=[a-z0-9-]+(,dc=[a-z0-9-]+)+$ ]] || die "suffix must look like dc=...,dc=... (got ${WANT_SUFFIX})"
    [[ "${WANT_PUBLIC_GROUP}" =~ ^[A-Za-z0-9_.-]+$ ]] || die "public_group must be a plain group name (no @; got ${WANT_PUBLIC_GROUP})"
    [[ "${WANT_TM_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "tm_user must be a safe account name"
    CTDB_NODES_RAW="${ctdb_nodes:-}"
    CTDB_CONFIGURED_NODES=()
    validate_ctdb_ip() {
        local _n="$1"
        [[ "${_n}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] \
            || die "ctdb_nodes entry '${_n}' is not an IPv4 address"
        IFS='.' read -r _o1 _o2 _o3 _o4 <<<"${_n}"
        (( 10#${_o1} <= 255 && 10#${_o2} <= 255 && 10#${_o3} <= 255 && 10#${_o4} <= 255 )) \
            || die "ctdb_nodes entry '${_n}' has an invalid octet"
    }
    for _n in ${CTDB_NODES_RAW}; do
        # Quadlet joins string-list params with spaces.
        validate_ctdb_ip "${_n}"
        CTDB_CONFIGURED_NODES+=("${_n}")
    done
    CTDB_SELF_IP="${DXP4800_CTDB_SELF_IP:-}"
    if [[ -z "${CTDB_SELF_IP}" ]]; then
        CTDB_SELF_IP="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)"
    fi
    [[ -n "${CTDB_SELF_IP}" ]] \
        || die "cannot determine this generation's bridge IP for CTDB (set DXP4800_CTDB_SELF_IP or attach dxp4800-net)"
    validate_ctdb_ip "${CTDB_SELF_IP}"
    CTDB_GEN_ID="${DXP4800_CTDB_GEN_ID:-${CTDB_SELF_IP}}"
    [[ "${CTDB_GEN_ID}" =~ ^[A-Za-z0-9._-]+$ ]] \
        || die "DXP4800_CTDB_GEN_ID '${CTDB_GEN_ID}' is not a safe generation id (allowed: A-Za-z0-9._-)"
    CTDB_BASE="${STATE_DIR}/ctdb"
    CTDB_GEN_DIR="${CTDB_BASE}/nodes/${CTDB_GEN_ID}"
    CTDB_FENCE_FLAG="${CTDB_GEN_DIR}/fenced"
    CTDB_NODES=("${CTDB_SELF_IP}")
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
    mkdir -p "$(dirname "${SMB_CONF}")" "${STATE_DIR}/private" "${STATE_DIR}/lock" "${STATE_DIR}/cache" "${STATE_DIR}/ncalrpc" "${CTDB_GEN_DIR}/pid"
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
	# Node-local runtime IPC must never be shared across the blue/green
	# PID namespaces: the messaging lockfile (msg.lock under the lock
	# dir) is a per-PID single-owner mutex, and a newcomer smbd sharing
	# the survivor's path dies with a messaging_dgm fcntl EAGAIN whenever
	# its PID collides with a live lockfile. NCALRPC sockets have the
	# same hazard. /run is container-private, so this isolates
	# generations; lock/cache contents (brlock, gencache, serverid) are
	# per-boot runtime state or regenerable caches, never cross-generation
	# contracts (passdb/secrets stay shared via private/state dirs).
	lock directory = /run/samba/lock
	ncalrpc dir = /run/samba/ncalrpc
	cache directory = /run/samba/cache
	state directory = ${STATE_DIR}
	# Ninth-review finding 7: the pid directory is per generation, not
	# shared. A shared pid dir lets a new generation delete the
	# survivor's smbd.pid at startup; per-generation pid files can only
	# go stale on a same-generation restart (fence-cleared same-IP
	# retry reuses the gen dir), which the startup cleanup below
	# handles. Nothing signals via pid files (all stops are pkill /
	# process-group based), so the move is behavior-preserving.
	pid directory = ${CTDB_GEN_DIR}/pid
	clustering = yes
	ctdbd socket = /var/run/ctdb/ctdbd.socket
	# CTDB blue/green overlap: explicitly opt into running two smbd
	# generations at once. smbd refuses to start when another version is
	# already in the cluster unless this global parameter is set (smb.conf
	# (5)); AllowMixedVersions in ctdb.tunables covers ctdbd itself.
	allow unsafe cluster upgrade = true
${include_line}
EOF
    chmod 600 "${SMB_CONF}"
    local _testparm_out
    _testparm_out="$(timeout -k 5 10 timeout -k 5 10 testparm -s "${SMB_CONF}" 2>&1)" \
        || die "generated smb.conf failed testparm: ${_testparm_out:-no output}"
    # Ninth-review finding 7: read back the effective pid directory (a
    # later-wins shadow would silently point it at a shared path). This
    # lives here, not in start_ctdbd, because the ctdb smoke tests drive
    # start_ctdbd with fake generation dirs while the smb.conf on disk
    # belongs to the real generation.
    local _eff_pid
    _eff_pid="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "pid directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    [[ "${_eff_pid}" == "${CTDB_GEN_DIR}/pid" ]] \
        || die "smb.conf effective pid directory is '${_eff_pid}' (want ${CTDB_GEN_DIR}/pid: a new generation must not delete the survivor's pid files)"
}

# --------------------------------------------- LDAP-canonical accounts --

# The ONLY secret here is LDAP_READ_PASS (read-only samba-reader bind).
# Old ACCOUNT_/UID_/GROUP_/GROUPS_ material and LDAP_ADMIN_PASS fail loud
# (no silent dual ledger; the admin password must never reach Samba).
declare -A LDAP_UIDS=() LDAP_USER_GIDS=() LDAP_GROUPS_GIDS=() LDAP_KRB_OK=() LDAP_DISABLED=() LDAP_GROUP_MEMBERS=()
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
    LDAPCONF="${LDAP_CONF}" timeout --foreground -k 5 20 ldapsearch -x -D "${READER_DN}" \
        -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" -LLL -o ldif-wrap=no -o nettimeout=5 -l 10 "$@"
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
        || die "CA certificate ${CA_FILE} is missing or empty (LDAP must publish it first; start/enable LDAP before Samba)"
    [[ -r "${SYSTEM_CA_BUNDLE}" && -s "${SYSTEM_CA_BUNDLE}" ]] \
        || die "system CA bundle ${SYSTEM_CA_BUNDLE} is missing or empty (ca-certificates must be installed)"
    LDAP_TRUST_BUNDLE="${STATE_DIR}/ldap-trust-bundle.pem"
    rm -f "${LDAP_TRUST_BUNDLE}".tmp.* 2>/dev/null || true
    local tmp
    tmp="$(mktemp "${LDAP_TRUST_BUNDLE}.tmp.XXXXXX")" \
        || die "cannot stage LDAP trust bundle ${LDAP_TRUST_BUNDLE} (mktemp failed)"
    cat "${CA_FILE}" "${SYSTEM_CA_BUNDLE}" >"${tmp}" \
        || { rm -f "${tmp}"; die "cannot write LDAP trust bundle ${LDAP_TRUST_BUNDLE}"; }
    chmod 600 "${tmp}" \
        || { rm -f "${tmp}"; die "cannot chmod LDAP trust bundle ${LDAP_TRUST_BUNDLE}"; }
    mv -f -- "${tmp}" "${LDAP_TRUST_BUNDLE}" \
        || die "cannot install LDAP trust bundle ${LDAP_TRUST_BUNDLE}"
}

ldap_wait() {
    prepare_ldap_trust_bundle
    export LDAP_CONF="${STATE_DIR}/ldap.conf"
    printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${LDAP_TRUST_BUNDLE}" >"${LDAP_CONF}"
    chmod 644 "${LDAP_CONF}"
    export LDAPCONF="${LDAP_CONF}"
    local ok=0 _probe_out=""
    for _ in $(seq 1 30); do
        if _probe_out="$(ldap_search -b "${PEOPLE}" -s base dn 2>&1)"; then ok=1; break; fi
        sleep 1
    done
    (( ok == 1 )) || die "directory did not answer reader bind on ${LDAP_URI} (CA verified? LDAP up? reader password rotated?): ${_probe_out:-no output}"
}

# NAS-83: true iff the people search backing the share ledger returns
# at least one entry. Same base/scope as the fetch_ldap_ledger people
# search below (which requires '^dn: ' lines or dies), but no ledger
# write and quiet on failure: this is a readiness probe for the
# startup wait, not the sync itself.
ldap_people_ready() {
    require_site
    load_secrets
    load_mapping
    local out
    out="$(ldap_search -b "${PEOPLE}" -s one uid 2>/dev/null)" || return 1
    grep -q '^dn: ' <<<"${out}"
}

# NAS-83: bounded wait until the people search returns entries (not
# just LDAP reachability). run_member used to fail its startup sync
# when the directory answered the base-DN probe but the people search
# still came back empty/unreachable — LDAP still starting, or seeded
# a moment after the probe — killing the member (and the smoke) with
# "LDAP people search returned no entries". Wait bounded and loud
# instead; an unreachable/empty directory at the deadline still fails
# loud, never serving empty shares (fail-closed unchanged).
# Bound: the orchestrator waits up to 30s for the CA plus 30s for the
# ou=people seed before starting samba, so 90s covers the worst-case
# CI seed window plus flap margin. Override with
# LDAP_PEOPLE_WAIT_ATTEMPTS=N (attempts, 1s apart).
ldap_wait_for_people() {
    local attempt=0
    local max="${LDAP_PEOPLE_WAIT_ATTEMPTS:-90}"
    while (( attempt < max )); do
        if ldap_people_ready 2>/dev/null; then
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    die "LDAP people search returned no entries after ${max}s (refusing to serve empty shares)"
}

# Fetch the LDAP ledger into the LDAP_* maps. Fails loud on collision,
# invalid/unsafe names/ids, missing tm_user/public_group, unreachable
# directory, or empty people (never serve empty shares). krb-missing
# users are KEPT with LDAP_KRB_OK=0 (warn loud, skip passdb — SMB
# denies them). sambaAcctFlags containing D marks a disabled person
# (passdb entry removed, Unix/Private kept — SMB denies). One search
# per OU (no N+1, no DN word-splitting, no predictable temp files).
fetch_ldap_ledger() {
    local k
    for k in "${!LDAP_UIDS[@]}"; do unset "LDAP_UIDS[$k]"; done
    for k in "${!LDAP_USER_GIDS[@]}"; do unset "LDAP_USER_GIDS[$k]"; done
    for k in "${!LDAP_GROUPS_GIDS[@]}"; do unset "LDAP_GROUPS_GIDS[$k]"; done
    for k in "${!LDAP_KRB_OK[@]}"; do unset "LDAP_KRB_OK[$k]"; done
    for k in "${!LDAP_DISABLED[@]}"; do unset "LDAP_DISABLED[$k]"; done
    for k in "${!LDAP_GROUP_MEMBERS[@]}"; do unset "LDAP_GROUP_MEMBERS[$k]"; done
    local _ldif _ldif_err _rows _dn _uid _uidn _gidn _kv _kd _kp _flags
    _ldif="$(ldap_search -b "${PEOPLE}" -s one uid uidNumber gidNumber objectClass krb5PrincipalName sambaAcctFlags 2>&1 || true)"
    if ! grep -q '^dn: ' <<<"${_ldif}"; then
        _ldif_err="$(head -n 1 <<<"${_ldif}" 2>/dev/null || true)"
        die "LDAP people search returned no entries (${_ldif_err:-empty output}; refusing to serve empty shares; add persons with ldapadd first)"
    fi
    _rows="$(awk -v RS='' '
        {
            dn=""; uid=""; uidn=""; gidn=""; kv=0; kd=0; kp="-"; flags="-";
            n=split($0, lines, "\n");
            for (i=1; i<=n; i++) {
                l=lines[i];
                if (l ~ /^dn: /) { v=l; sub(/^dn: /, "", v); dn=v; }
                else if (l ~ /^uid: /) { v=l; sub(/^uid: /, "", v); uid=v; }
                else if (l ~ /^uidNumber: /) { v=l; sub(/^uidNumber: /, "", v); uidn=v; }
                else if (l ~ /^gidNumber: /) { v=l; sub(/^gidNumber: /, "", v); gidn=v; }
                else if (l ~ /^sambaAcctFlags: /) { v=l; sub(/^sambaAcctFlags: /, "", v); flags=v; }
                else if (l ~ /^krb5PrincipalName: /) { v=l; sub(/^krb5PrincipalName: /, "", v); kp=v; }
                else if (l == "objectClass: krb5Principal") kv=1;
                else if (l == "objectClass: krb5KDCEntry") kd=1;
            }
            printf "%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n", dn, uid, uidn, gidn, kv, kd, kp, flags;
        }' <<<"${_ldif}")"
    while IFS=$'\037' read -r _dn _uid _uidn _gidn _kv _kd _kp _flags; do
        [[ -n "${_dn}" && -n "${_uid}" ]] || continue
        # Natural persons live at uid=<name>,ou=people,...; skip Heimdal
        # internal entries (e.g. krb5PrincipalName=default@...,ou=people)
        # and service identities.
        [[ "${_dn}" == uid=* ]] || continue
        case "${_uid}" in cifs|host) continue ;; esac
        [[ "${_uid}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
            || die "LDAP uid '${_uid}' is not a safe account name"
        [[ -n "${_uidn}" && "${_uidn}" =~ ^[0-9]+$ ]] || die "LDAP ${_dn} lacks numeric uidNumber"
        (( 10#${_uidn} >= 3000 )) \
            || die "LDAP ${_dn} uidNumber ${_uidn} is below the allocation floor 3000"
        [[ -n "${_gidn}" && "${_gidn}" =~ ^[0-9]+$ ]] || die "LDAP ${_dn} lacks numeric gidNumber"
        (( 10#${_gidn} >= 3000 )) \
            || die "LDAP ${_dn} gidNumber ${_gidn} is below the allocation floor 3000"
        [[ -z "${LDAP_UIDS[$_uid]:-}" ]] || die "LDAP duplicate uid ${_uid} (ledger collision)"
        for k in "${!LDAP_UIDS[@]}"; do
            if [[ "${LDAP_UIDS[$k]}" == "${_uidn}" ]]; then
                die "LDAP uidNumber collision: ${_uid} and ${k} share ${_uidn}"
            fi
        done
        LDAP_UIDS["${_uid}"]="${_uidn}"
        LDAP_USER_GIDS["${_uid}"]="${_gidn}"
        if [[ "${_flags}" == "-" ]]; then
            LDAP_DISABLED["${_uid}"]=0
        elif [[ "${_flags}" == *D* ]]; then
            LDAP_DISABLED["${_uid}"]=1
        else
            LDAP_DISABLED["${_uid}"]=0
        fi
        [[ "${_kp}" == "-" ]] && _kp=""
        if [[ "${_kv}" == "1" && "${_kd}" == "1" && -n "${_kp}" ]]; then
            LDAP_KRB_OK["${_uid}"]=1
        else
            LDAP_KRB_OK["${_uid}"]=0
            log "ERROR: LDAP ${_dn} lacks krb5Principal/krb5KDCEntry or krb5PrincipalName (smbk5pwd skips the sync; add the krb classes per docs/auth-ops.md — SMB will deny ${_uid} until fixed)"
        fi
    done <<<"${_rows}"
    (( ${#LDAP_UIDS[@]} > 0 )) || die "no natural persons in LDAP (refusing to serve empty shares; cifs/host are service-only)"
    # Groups: posixGroup cn/gidNumber/memberUid in one search.
    local _gldif _gldif_err _grows _cn _gid _members _m
    _gldif="$(ldap_search -b "${GROUPS_OU}" -s one cn gidNumber memberUid 2>&1 || true)"
    if [[ -n "${_gldif}" ]] && ! grep -q '^dn: ' <<<"${_gldif}"; then
        _gldif_err="$(head -n 1 <<<"${_gldif}" 2>/dev/null || true)"
        die "LDAP groups search failed (${_gldif_err:-no entries})"
    fi
    _grows="$(awk -v RS='' '
        {
            cn=""; gid=""; members="-";
            n=split($0, lines, "\n");
            for (i=1; i<=n; i++) {
                l=lines[i];
                if (l ~ /^cn: /) { v=l; sub(/^cn: /, "", v); cn=v; }
                else if (l ~ /^gidNumber: /) { v=l; sub(/^gidNumber: /, "", v); gid=v; }
                else if (l ~ /^memberUid: /) {
                    v=l; sub(/^memberUid: /, "", v);
                    if (members == "-") members=v; else members=members " " v;
                }
            }
            if (cn != "") printf "%s\037%s\037%s\n", cn, gid, members;
        }' <<<"${_gldif}")"
    while IFS=$'\037' read -r _cn _gid _members; do
        [[ -n "${_cn}" ]] || continue
        [[ "${_cn}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
            || die "LDAP group cn '${_cn}' is not a safe name"
        [[ -n "${_gid}" && "${_gid}" =~ ^[0-9]+$ ]] || die "LDAP group ${_cn} lacks numeric gidNumber"
        (( 10#${_gid} >= 3000 )) \
            || die "LDAP group ${_cn} gidNumber ${_gid} is below the allocation floor 3000"
        [[ -z "${LDAP_GROUPS_GIDS[$_cn]:-}" ]] \
            || die "LDAP duplicate group cn ${_cn} (ledger collision)"
        for k in "${!LDAP_GROUPS_GIDS[@]}"; do
            if [[ "${LDAP_GROUPS_GIDS[$k]}" == "${_gid}" ]]; then
                die "LDAP gidNumber collision: ${_cn} and ${k} share ${_gid}"
            fi
        done
        [[ "${_members}" == "-" ]] && _members=""
        LDAP_GROUPS_GIDS["${_cn}"]="${_gid}"
        LDAP_GROUP_MEMBERS["${_cn}"]="${_members}"
        # Invert memberUid into per-user secondary groups (service ids excluded).
        local -a _member_arr=()
        read -r -a _member_arr <<<"${_members}"
        for _m in "${_member_arr[@]}"; do
            case "${_m}" in cifs|host|"") continue ;; esac
            [[ "${_m}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
                || { log "WARN: LDAP group ${_cn} lists unsafe memberUid '${_m}' (ignored)"; continue; }
            [[ -n "${LDAP_UIDS[$_m]:-}" ]] || log "WARN: LDAP group ${_cn} lists unknown memberUid ${_m} (ignored; add ${_m} to ou=people first)"
        done
    done <<<"${_grows}"
    [[ -n "${LDAP_UIDS[${WANT_TM_USER}]:-}" ]] \
        || die "LDAP is missing tm_user ${WANT_TM_USER} (add it with ldapadd; TimeMachine needs its account)"
    [[ -n "${LDAP_GROUPS_GIDS[${WANT_PUBLIC_GROUP}]:-}" ]] \
        || die "LDAP is missing group ${WANT_PUBLIC_GROUP} (Public share needs @${WANT_PUBLIC_GROUP}; add it with ldapadd)"
}

ensure_unix_accounts_from_ldap() {
    local gname uname have_uid have_gid _members _current _gid _primary_name _out
    for gname in $(printf '%s\n' "${!LDAP_GROUPS_GIDS[@]}" | sort); do
        if ! getent group "${gname}" >/dev/null 2>&1; then
            log "creating Unix group ${gname} (gid ${LDAP_GROUPS_GIDS[$gname]})"
            groupadd -g "${LDAP_GROUPS_GIDS[$gname]}" "${gname}" || die "groupadd ${gname} failed"
        else
            have_gid="$(getent group "${gname}" | cut -d: -f3)"
            [[ "${have_gid}" == "${LDAP_GROUPS_GIDS[$gname]}" ]] \
                || die "Unix group ${gname} has gid ${have_gid}, LDAP says ${LDAP_GROUPS_GIDS[$gname]}; gid changes are not applied automatically"
        fi
    done
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        _gid="${LDAP_USER_GIDS[$uname]}"
        if [[ "${LDAP_DISABLED[$uname]:-0}" == "1" ]]; then
            # Disabled (sambaAcctFlags D): drop the Unix login and the
            # passdb entry so SMB (including KDC-ticket auth) denies;
            # Private dir/data stay (ensure_private_dirs runs below).
            if getent passwd "${uname}" >/dev/null 2>&1; then
                log "disabling Unix login for ${uname} (LDAP sambaAcctFlags D; Private dir kept)"
                passdb_remove_user "${uname}" \
                    || die "passdb removal for disabled ${uname} failed"
                _out="$(userdel "${uname}" 2>&1)" \
                    || die "userdel ${uname} failed: ${_out:-no output} (manual cleanup may be needed)"
            fi
            continue
        fi
        # The LDAP gidNumber is the Unix primary group (never useradd's
        # implicit gid=uid default). Ensure a Unix group carries it: an
        # LDAP posixGroup above, or a user-private group when the ledger
        # defines no group entry for that gidNumber.
        if ! getent group "${_gid}" >/dev/null 2>&1; then
            _primary_name=""
            for gname in $(printf '%s\n' "${!LDAP_GROUPS_GIDS[@]}" | sort); do
                if [[ "${LDAP_GROUPS_GIDS[$gname]}" == "${_gid}" ]]; then
                    _primary_name="${gname}"
                    break
                fi
            done
            if [[ -z "${_primary_name}" ]]; then
                _primary_name="${uname}"
                if getent group "${_primary_name}" >/dev/null 2>&1; then
                    die "Unix group ${_primary_name} exists with a different gid; LDAP ${uname} needs primary gid ${_gid}"
                fi
                log "creating primary Unix group ${_primary_name} (gid ${_gid} from LDAP gidNumber)"
                groupadd -g "${_gid}" "${_primary_name}" \
                    || die "groupadd primary group ${_primary_name} failed"
            fi
        fi
        if getent passwd "${uname}" >/dev/null 2>&1; then
            have_uid="$(id -u "${uname}")"
            [[ "${have_uid}" == "${LDAP_UIDS[$uname]}" ]] \
                || die "Unix user ${uname} has uid ${have_uid}, LDAP says ${LDAP_UIDS[$uname]}; uid changes are not applied automatically (CHOWN the share data first)"
            have_gid="$(id -g "${uname}")"
            if [[ "${have_gid}" != "${_gid}" ]]; then
                log "reconciling primary gid of ${uname} from ${have_gid} to LDAP gidNumber ${_gid}"
                usermod -g "${_gid}" "${uname}" || die "usermod -g ${uname} failed"
            fi
        else
            log "creating Unix user ${uname} (uid ${LDAP_UIDS[$uname]}, gid ${_gid})"
            useradd -u "${LDAP_UIDS[$uname]}" -g "${_gid}" -M -s /usr/sbin/nologin "${uname}" \
                || die "useradd ${uname} failed"
        fi
        # Exact secondary-group set from memberUid inversion (never add-only drift).
        _members=""
        for gname in $(printf '%s\n' "${!LDAP_GROUPS_GIDS[@]}" | sort); do
            if [[ " ${LDAP_GROUP_MEMBERS[$gname]:-} " == *" ${uname} "* ]]; then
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
                _out="$(usermod -G "" "${uname}" 2>&1)" \
                    || die "usermod -G '' ${uname} failed: ${_out:-no output}"
            fi
        fi
    done
    # Removal: previously-synced users gone from LDAP lose their Unix
    # account + passdb entry (Private dirs are KEPT — data never deleted).
    if [[ -s "${SYNC_STATE}" ]]; then
        local _old
        while IFS= read -r _old || [[ -n "${_old}" ]]; do
            [[ -n "${_old}" ]] || continue
            if [[ -z "${LDAP_UIDS[$_old]:-}" ]]; then
                log "removing departed LDAP user ${_old} (Unix + passdb; Private dir kept)"
                passdb_remove_user "${_old}" \
                    || die "passdb removal for departed ${_old} failed"
                _out="$(userdel "${_old}" 2>&1)" \
                    || die "userdel ${_old} failed: ${_out:-no output} (manual cleanup may be needed)"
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
    local uname _list
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        if [[ "${LDAP_DISABLED[$uname]:-0}" == "1" ]]; then
            log "LDAP user ${uname} is disabled (sambaAcctFlags D); removing passdb entry (Private dir kept)"
            passdb_remove_user "${uname}" \
                || die "passdb removal for disabled ${uname} failed"
            continue
        fi
        if [[ "${LDAP_KRB_OK[$uname]:-0}" != "1" ]]; then
            log "ERROR: skipping passdb for ${uname} (krb material missing in LDAP; fix the entry per docs/auth-ops.md)"
            passdb_remove_user "${uname}" \
                || die "passdb removal for krb-missing ${uname} failed"
            continue
        fi
        _list="$(passdb_list_users)" || die "pdbedit -L failed during passdb sync"
        if grep -qxF -- "${uname}" <<<"${_list}"; then
            continue
        fi
        passdb_add_user "${uname}" \
            || die "smbpasswd -a ${uname} failed"
        _list="$(passdb_list_users)" || die "pdbedit -L failed after smbpasswd -a ${uname}"
        grep -qxF -- "${uname}" <<<"${_list}" \
            || die "smbpasswd reported success but ${uname} is absent from the passdb"
        log "Samba passdb created for ${uname} (random unknown password, Kerberos-only)"
    done
    # Departed users are removed by ensure_unix_accounts_from_ldap's
    # SYNC_STATE sweep above; belt-and-braces: any passdb entry with no
    # LDAP user is deleted (never silently remains).
    _list="$(passdb_list_users)" || die "pdbedit -L failed during departed passdb sweep"
    local _p
    for _p in ${_list}; do
        if [[ -z "${LDAP_UIDS[$_p]:-}" || "${LDAP_DISABLED[$_p]:-0}" == "1" ]]; then
            log "removing passdb entry ${_p} (no longer enabled in LDAP)"
            passdb_remove_user "${_p}" \
                || die "passdb removal for ${_p} failed"
        fi
    done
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
    [[ -n "${PRIVATE_GUEST_PATH:-}" ]] || die "private_guest_path is empty (apps[samba].params.private_guest_path)"
    [[ "${PRIVATE_GUEST_PATH}" != *..* ]] || die "private_guest_path must not contain '..'"
    mkdir -p "${PRIVATE_GUEST_PATH}" || die "mkdir ${PRIVATE_GUEST_PATH} failed"
    for uname in $(printf '%s\n' "${!LDAP_UIDS[@]}" | sort); do
        dir="${PRIVATE_GUEST_PATH}/${uname}"
        mkdir -p "${dir}" || die "mkdir ${dir} failed"
        # No CAP_FOWNER in the declared set (least privilege): chmod as
        # root only works on root-owned files, so take ownership first,
        # set the mode, then hand the dir to the user (mode survives
        # chown). Idempotent for fresh and reused volumes alike.
        chown 0:0 "${dir}" || die "chown root ${dir} failed"
        chmod 700 "${dir}" || die "chmod 700 ${dir} failed"
        chown "${LDAP_UIDS[$uname]}:${LDAP_USER_GIDS[$uname]}" "${dir}" \
            || die "chown ${dir} (${LDAP_UIDS[$uname]}:${LDAP_USER_GIDS[$uname]}) failed"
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
		kdc = ${KDC_FQDN}:88
	}
EOF
    chmod 644 /etc/krb5.conf
}

# -------------------------------------------------------------- main path --

# Resubscribe trigger FIFOs, one per subscription stream
# (people|groups). A byte written here wakes a DOWN sync loop (LDAP
# was unreachable) to retry its subscription. The writer opens
# read-write and never blocks; the loop reads only while DOWN.
# Trigger sources are operator/host actions (echo into the FIFO) or a
# future LDAP-side hook — change delivery itself needs no trigger:
# the persistent subscription below carries every LDAP change live.
# The people FIFO keeps the historic ldap-sync.req path; the groups
# stream gets its own so one trigger byte cannot wake only one of two
# parked loops (a shared FIFO would deliver a single byte to a single
# reader and leave the other parked).
ldap_sync_reqfifo() { # $1 = people|groups (default people)
    case "${1:-people}" in
        people) printf '%s/ldap-sync.req' "${STATE_DIR}" ;;
        groups) printf '%s/ldap-sync-groups.req' "${STATE_DIR}" ;;
        *) die "unknown LDAP subscription stream '${1:-}' (want people|groups)" ;;
    esac
}

request_ldap_sync() {
    local _stream fifo _w
    for _stream in people groups; do
        fifo="$(ldap_sync_reqfifo "${_stream}")"
        if [[ ! -p "${fifo}" ]]; then
            log "WARN: LDAP resubscribe channel is missing (${fifo} is not a FIFO)"
            continue
        fi
        if exec {_w}<>"${fifo}" 2>/dev/null; then
            printf '\n' >&"${_w}" \
                || log "WARN: cannot signal the LDAP resubscribe channel"
            exec {_w}>&- 2>/dev/null || true
        else
            log "WARN: cannot open the LDAP resubscribe channel"
        fi
    done
}

# Drain stale bytes queued on a FIFO path (best effort, nonblocking):
# a trigger that arrived while the loop was subscribed must not fire
# a phantom resubscribe later. Never blocks, never sleeps.
drain_reqfifo() { # $1 = fifo path
    local _f="$1" _d _b
    exec {_d}<>"${_f}" 2>/dev/null || return 0
    while IFS= read -t 0 -r _b <&"${_d}" 2>/dev/null; do
        IFS= read -r _b <&"${_d}" 2>/dev/null || break
    done
    exec {_d}>&- 2>/dev/null || true
}

# One-shot directory reachability probe (bounded, like every startup
# probe): decides whether a dropped subscription is worth resubscribing
# immediately or the loop must park DOWN. Never a loop, never a timer.
ldap_probe_once() {
    ldap_search -b "${PEOPLE}" -s base dn >/dev/null 2>&1
}

# One subscription stream watches one ledger scope (people|groups):
# the ledger reads exactly two onelevel scopes (fetch_ldap_ledger:
# ou=people plus ou=groups), so one persistent stream per scope
# covers the consumer exactly — nothing subscribed that the consumer
# ignores, nothing consumed that is unwatched. Onelevel (never
# subtree) keeps each present phase small: the samba smoke of
# 2026-12-30 proved a full-subtree refreshAndPersist present hangs
# emitting zero bytes (while a sizelimited probe on the same
# base/scope/filter delivers entry #1 and a plain full walk
# completes), so the subscription no longer uses the poisoned scope.
# Two independent loops also isolate faults: a wedged people stream
# resubscribes on its own while group changes keep flowing.
ldap_stream_base() { # $1 = people|groups; prints the search base
    case "${1:?}" in
        people) printf '%s' "${PEOPLE}" ;;
        groups) printf '%s' "${GROUPS_OU}" ;;
        *) die "unknown LDAP subscription stream '${1}' (want people|groups)" ;;
    esac
}

ldap_stream_errfile() { # $1 = people|groups; prints the stream stderr path
    printf '%s/ldap-subscribe-%s.err' "${STATE_DIR}" "${1:?}"
}

# Persistent change subscription (RFC 4533 refreshAndPersist): the
# directory pushes every change in the stream's scope down this
# connection, so the loop below reconciles on delivery instead of on
# a timer. The initial refresh burst triggers exactly one full
# reconcile (it IS the current state); reconnects likewise start from
# a full refresh. No sizelimit, no nettimeout, no client-side idle
# kill: an idle subscription is healthy silence, and any disconnect
# surfaces as EOF. Deliberately requests no attributes (1.1): the
# stream is only the wake-up; every reconcile re-reads the
# authoritative ledger itself.
ldap_sync_serve() { # $1 = resubscribe trigger FIFO path, $2 = people|groups; the serving loop, extracted for testing
    # The serving half of the LDAP sync loop. Blocks on the
    # subscription stream; on disconnect probes once and either
    # resubscribes immediately (refresh burst reconciles once) or
    # parks DOWN until an explicit resubscribe trigger arrives. No
    # timer, no poll — a quiet directory is healthy silence, and an
    # unreachable one keeps serving last-good state loudly.
    local _reqfifo="${1:?}" _stream="${2:?}" _stream_rc=0 _req="" _req_hold=""
    # Hold the trigger FIFO open read-write for the loop's lifetime: a
    # trigger byte written while nobody reads would be lost with the
    # writer's close, and a bare open-for-read could then block
    # forever on a trigger that already came and went. The held end
    # queues every byte; each DOWN episode below opens (immediate —
    # a writer is always present) and reads one.
    exec {_req_hold}<>"${_reqfifo}" \
        || die "cannot hold LDAP resubscribe channel ${_reqfifo} open (refusing unwatched serving)"
    while true; do
        # The `||` capture keeps the nonzero stream end from tripping
        # errexit.
        _stream_rc=0
        run_subscribed_stream "${_stream}" || _stream_rc=$?
        # Every stream end is an event worth one line: a healthy
        # subscription ends only on disconnect (resubscribe or DOWN
        # follows), and a silent loop exit here would otherwise be
        # indistinguishable from healthy silence.
        log "LDAP ${_stream} subscription stream ended (rc=${_stream_rc})"
        if (( _stream_rc == 2 )); then
            log "LDAP sync loop stopping (fenced)"
            break
        fi
        if ldap_probe_once; then
            log "LDAP subscription dropped while the directory is reachable; resubscribing"
            continue
        fi
        log "ERROR: LDAP unreachable; serving last-good state until a resubscribe trigger arrives (${_reqfifo})"
        drain_reqfifo "${_reqfifo}"
        if [[ ! -p "${_reqfifo}" ]]; then
            die "LDAP resubscribe channel lost (refusing unwatched serving)"
        fi
        if IFS= read -r _req <"${_reqfifo}"; then
            log "resubscribe triggered; retrying the LDAP subscription"
        else
            die "LDAP resubscribe channel lost (refusing unwatched serving)"
        fi
    done
}

run_subscribed_stream() {
    # $1 = people|groups (which ledger scope this stream watches).
    # The pipeline's right side runs in a subshell, so it communicates
    # via exit code only (exit, never return): 0 = stream ended
    # (disconnect; the caller probes and resubscribes or parks DOWN),
    # 2 = fenced stop requested.
    local _stream="${1:?}" _base line _drain _sync_rc=0 _fenced=0
    _base="$(ldap_stream_base "${_stream}")"
    # stdbuf is load-bearing, not cosmetic: ldapsearch block-buffers a
    # pipe, and a healthy refreshAndPersist connection never closes to
    # flush it — the initial refresh burst would sit in libc's buffer
    # forever, no line would ever reach the loop below, and no change
    # would ever reconcile. Unbuffered delivery only; never a timer.
    command -v stdbuf >/dev/null 2>&1 \
        || die "stdbuf is missing (LDAP subscription needs unbuffered delivery; refusing unwatched serving)"
    # One line per attempt: reaching the pipeline at all distinguishes
    # "loop never runs" from "stream connects but never delivers".
    log "LDAP ${_stream} subscription stream starting (refreshAndPersist)"
    LDAPCONF="${LDAP_CONF}" stdbuf -o0 -e0 ldapsearch -x -D "${READER_DN}" \
        -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" -LLL -o ldif-wrap=no \
        -E sync=rp -b "${_base}" -s one \
        '(|(objectClass=posixAccount)(objectClass=posixGroup))' 1.1 \
        2>"$(ldap_stream_errfile "${_stream}")" | {
        set +e
        while IFS= read -r line; do
            # One full reconcile per change burst: whatever else is
            # already queued belongs to the same burst (overflow
            # collapses to a single pass), so drain it first.
            while IFS= read -t 0 -r _drain 2>/dev/null; do
                IFS= read -r _drain 2>/dev/null || break
            done
            if [[ -e "${CTDB_FENCE_FLAG}" ]]; then
                log "ERROR: CTDB fence flag present; stopping LDAP sync"
                _fenced=1
                break
            fi
            # Each reconcile runs in its own subshell with errexit
            # active (the outer `set +e` allows capturing the status
            # instead of exiting the stream): a die/exit or unguarded
            # failure kills only that attempt. The failure is loud and
            # the next change event retries; serving never stops.
            ( set -e; sync_cycle )
            _sync_rc=$?
            if (( _sync_rc == 0 )); then
                log "LDAP sync ok (subscribed change event)"
            else
                log "ERROR: LDAP sync failed on change event (keeping previous state; will retry on next change event)"
            fi
        done
        (( _fenced == 1 )) && exit 2
        exit 0
    }
}

# Startup preflight: prove the exact sync present phase the serving
# stream needs delivers on each ledger scope (RFC 4533 refreshOnly) —
# one bounded attempt per scope, never a retry loop. A refreshOnly
# request runs the full present phase (same walk, same filter as the
# stream) and closes cleanly with refreshDone: unlike a killed
# refreshAndPersist probe it leaves no lingering persist search on
# the server. DELIVERY IS REQUIRED, not just an open connection: a
# server that accepts the control but never emits the present (or a
# buffered client that never delivers it) would park the serving
# stream in silent healthy-looking death. Startup already guaranteed
# non-empty ou=people, so the people present always has entry bytes
# to show; ou=groups may legitimately be empty (mirror
# fetch_ldap_ledger: a clean done with zero bytes passes there, a
# held or failed search fails loud). Loud and fail-closed — without
# delivery there is no event path, and polling is not an acceptable
# substitute.
ldap_sync_preflight() { # $1 = people|groups
    local _stream="${1:?}" _base _probe_out="" _probe_rc=0 _t0=$SECONDS
    _base="$(ldap_stream_base "${_stream}")"
    command -v ldapsearch >/dev/null 2>&1 \
        || die "ldapsearch is missing (no subscription path without it; refusing unwatched serving)"
    # No client timelimit (-l): a slow-but-working present must not be
    # mistaken for a wedged one; the outer timeout bounds it instead.
    # Captured output needs no stdbuf (process exit flushes everything).
    if _probe_out="$(LDAPCONF="${LDAP_CONF}" timeout --foreground -k 5 30 ldapsearch -x \
        -D "${READER_DN}" -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" \
        -LLL -o ldif-wrap=no -E sync=ro -b "${_base}" -s one \
        '(|(objectClass=posixAccount)(objectClass=posixGroup))' 1.1 2>&1)"; then
        _probe_rc=0
    else
        _probe_rc=$?
    fi
    # Entries on the wire prove the control was accepted AND the
    # present phase delivers: a clean done (rc 0) or a server-side
    # sizelimit-truncated done (rc 4) with entries. A refreshOnly
    # search must END (it has no persist phase), so a timeout kill
    # (rc 124) or any other nonzero rc means the present never
    # completed — loud, even with partial entries.
    if (( _probe_rc == 0 )) || { (( _probe_rc == 4 )) && grep -q '^dn: ' <<<"${_probe_out}"; }; then
        if [[ "${_stream}" == "groups" ]] || grep -q '^dn: ' <<<"${_probe_out}"; then
            log "directory ${_stream} sync present ok (refreshOnly delivered in $((SECONDS - _t0))s)"
            return 0
        fi
    fi
    if grep -qiE 'critical extension|unavailable|unsupported.*control|unknown.*control' <<<"${_probe_out}"; then
        die "directory rejects the sync request control (RFC 4533 refresh unavailable; refusing unwatched serving)"
    fi
    die "sync present probe for ${_stream} delivered nothing usable (rc=${_probe_rc} in $((SECONDS - _t0))s; a present phase that never completes would park serving silent; refusing unwatched serving): ${_probe_out:0:500}"
}

# Walk probe: run the exact subscription filter as a PLAIN onelevel
# search per ledger scope (bounded by ldap_search: 20s outer, 5s net,
# 10s server limit) and require a clean walk. A walk that hangs or
# fails means the subscription never had a chance, and startup
# refuses loud here with the layer named (walk vs sync present)
# instead of parking the serving stream silent. Fail-closed on both
# the exit code and the bytes: a walk that delivers entries then fails
# did not complete cleanly. ou=groups mirrors fetch_ldap_ledger (a
# clean empty result passes; a non-empty result without entries is a
# broken search and fails).
ldap_walk_probe() { # $1 = people|groups
    local _stream="${1:?}" _base _walk_out="" _walk_rc=0
    _base="$(ldap_stream_base "${_stream}")"
    if _walk_out="$(ldap_search -b "${_base}" -s one '(|(objectClass=posixAccount)(objectClass=posixGroup))' 1.1 2>&1)"; then
        _walk_rc=0
    else
        _walk_rc=$?
    fi
    (( _walk_rc == 0 )) \
        || die "directory ${_stream} walk failed (rc=${_walk_rc}; the subscription refresh needs the walk; refusing unwatched serving): ${_walk_out:0:300}"
    if [[ "${_stream}" == "groups" ]] && [[ -z "${_walk_out}" ]]; then
        log "directory ${_stream} walk ok (clean empty scope)"
        return 0
    fi
    grep -q '^dn: ' <<<"${_walk_out}" \
        || die "directory ${_stream} walk returned no entries (empty directory; refusing to serve empty shares)"
    log "directory ${_stream} walk ok (candidate walk completes; sync present probed next)"
}

# DIAGNOSTIC CYCLE (samba smoke 2026-12-30): filter bisection for the
# silent rp present. refreshOnly delivers instantly and the plain walk
# completes, yet full refreshAndPersist emits zero bytes while the
# server idles with the connection held (slapd-state: worker
# futex-idle, conn ESTABLISHED, no CPU burn — the op is parked
# pre-emit, never dispatched, not spinning). Probe bounded full-rp
# searches with narrowing people filters and LOG deliver-vs-hang per
# filter. Log-only, never fails: the PATTERN is the data. Delivery is
# judged by BYTES ONLY (one line through head -1); exit codes are
# meaningless here (persist never closes: delivery ends by
# SIGPIPE-abandon, hang ends by timeout-kill — both unwind
# server-side via abandon). Uids come from the just-read ledger map
# (validated safe at ledger build), so no filter hardcodes smoke
# names. Groups scope skipped: people carries the entries.
# Expected patterns: singletons deliver + exclusions hang =
# later-entry poison (quarantine the entry); every proper subset
# delivers + full set hangs = count-structural; singletons hang =
# per-connection structural (server-side debug next).
ldap_bisect_present() {
    local _base _u _out
    local -a _keys=()
    _base="$(ldap_stream_base people)"
    for _u in "${!LDAP_UIDS[@]}"; do _keys+=("${_u}"); done
    local _i
    for _i in 0 1 2; do
        (( _i < ${#_keys[@]} )) || break
        _u="${_keys[${_i}]}"
        _out="$(LDAPCONF="${LDAP_CONF}" timeout --foreground -k 2 8 ldapsearch -x \
            -D "${READER_DN}" -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" \
            -LLL -o ldif-wrap=no -E sync=rp -b "${_base}" -s one \
            "(&(objectClass=posixAccount)(uid=${_u}))" 1.1 2>/dev/null | head -1 || true)"
        if [[ -n "${_out}" ]]; then
            log "bisect rp singleton (uid=${_u}): DELIVERED"
        else
            log "bisect rp singleton (uid=${_u}): silent"
        fi
    done
    if (( ${#_keys[@]} > 1 )); then
        _out="$(LDAPCONF="${LDAP_CONF}" timeout --foreground -k 2 8 ldapsearch -x \
            -D "${READER_DN}" -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" \
            -LLL -o ldif-wrap=no -E sync=rp -b "${_base}" -s one \
            "(&(|(objectClass=posixAccount)(objectClass=posixGroup))(!(uid=${_keys[0]})))" 1.1 2>/dev/null | head -1 || true)"
        if [[ -n "${_out}" ]]; then
            log "bisect rp exclusion (not uid=${_keys[0]}): DELIVERED"
        else
            log "bisect rp exclusion (not uid=${_keys[0]}): silent"
        fi
    fi
    return 0
}

sync_cycle() { # one LDAP->Unix->passdb iteration; 0 ok, 1 failed (caller decides loud vs warn)
    fetch_ldap_ledger || return 1
    ensure_unix_accounts_from_ldap || return 1
    ensure_private_dirs_from_ldap || return 1
    reconcile_passdb_from_ldap || return 1
    return 0
}

desired_ctdb_nodes() {
    # Order-preserving union: shared peers file order (old generation first,
    # new appended by lifecycle) is authoritative so BOTH generations assign
    # the same stable PNN (line index in /etc/ctdb/nodes). Never sort/reorder
    # existing nodes — including tombstones, which keep their PNN slot
    # position so a retry newcomer deriving its list AFTER a rollback
    # agrees with the survivor (hoisting `# ip` lines first renumbers every
    # later node and split-brains the retry join). Configured peers and
    # self are appended only if absent. Removed peers stay in the file as
    # `# ip` tombstones and are emitted here as PNN slots in file order:
    # a newcomer deriving its node list from the shared file must assign
    # the SAME PNNs as the survivor's acknowledged /etc/ctdb/nodes.
    local ordered=() n seen=" " canon is_tomb
    if [[ -f "${CTDB_BASE}/peers" ]]; then
        while IFS= read -r n || [[ -n "${n}" ]]; do
            case "${n}" in '') continue ;; esac
            is_tomb=0
            if [[ "${n}" =~ ^#[[:space:]]* ]]; then
                canon="$(printf '%s' "${n}" | sed -E 's/^#[[:space:]]*//')"
                [[ -n "${canon}" ]] || continue
                is_tomb=1
            else
                canon="${n}"
            fi
            validate_ctdb_ip "${canon}"
            case "${seen}" in *" ${canon} "*) continue ;; esac
            seen="${seen}${canon} "
            if (( is_tomb == 1 )) && [[ "${canon}" != "${CTDB_SELF_IP}" ]]; then
                ordered+=("# ${canon}")
            else
                # Self-tombstone revival (ninth-review finding 6): a
                # same-IP retry newcomer is alive, so its own slot must
                # be active — otherwise write_ctdb_config's self-check
                # (grep -qx) dies and the retry can never boot. The slot
                # position is unchanged, so PNN order is preserved and
                # both generations keep assigning identical PNNs.
                ordered+=("${canon}")
            fi
        done <"${CTDB_BASE}/peers"
    fi
    for n in "${CTDB_CONFIGURED_NODES[@]}" "${CTDB_SELF_IP}"; do
        [[ -n "${n}" ]] || continue
        case "${seen}" in *" ${n} "*) continue ;; esac
        seen="${seen}${n} "
        ordered+=("${n}")
    done
    if (( ${#ordered[@]} > 0 )); then
        printf '%s\n' "${ordered[@]}"
    fi
}

write_ctdb_config() {
    # Both generations run on the same host/state volume: every writable
    # CTDB database/log directory is per generation (CTDB_GEN_ID) so
    # simultaneous daemons never share TDB files. The recovery lock is
    # the exception: CTDB requires all cluster nodes to arbitrate on the
    # SAME lock file, so it lives next to the shared peers file (per
    # generation locks make every recovery fail with "lock configuration
    # inconsistent" and shut the joining daemon down).
    mkdir -p /etc/ctdb /run/ctdb /run/samba/ctdb /run/samba/cache /run/samba/lock /run/samba/ncalrpc "${CTDB_GEN_DIR}/private" \
        "${CTDB_GEN_DIR}/persistent" "${CTDB_GEN_DIR}/state" "${CTDB_GEN_DIR}/volatile" \
        "${CTDB_GEN_DIR}/pid" "${CTDB_GEN_DIR}" 2>/dev/null \
        || die "cannot create CTDB runtime/state dirs for generation ${CTDB_GEN_ID}"
    # Node-local event channels (per-container /run, never the shared
    # state volume): the daemon logs to the log FIFO, the holder
    # archives it and forwards the stream to the monitor FIFO, and the
    # CTDB event script pokes the monitor FIFO on unhealthy ticks. The
    # monitor reads; a missing channel fails loud (req: no event path,
    # no quiet serving).
    for _fifo in "${CTDB_LOG_FIFO}" "${CTDB_MON_FIFO}"; do
        if [[ -e "${_fifo}" && ! -p "${_fifo}" ]]; then
            die "ctdb event channel ${_fifo} exists and is not a FIFO (refusing a non-event path)"
        fi
        if [[ ! -p "${_fifo}" ]]; then
            mkfifo -m 600 "${_fifo}" \
                || die "cannot create ctdb event FIFO ${_fifo} (no event path without it)"
        fi
    done
    # Health notifier: runs inside CTDB's own event system on every
    # monitor tick and pokes the monitor FIFO after 3 consecutive
    # unhealthy ticks (counted in the generation state file). Advisory
    # only — it always exits 0 and never fails a cluster event; the
    # monitor verifies with its own status read before fencing.
    if [[ -f "${DXP4800_CTDB_EVENT_SCRIPT_SRC:-/usr/local/sbin/10-dxp4800-fence-health.script}" ]]; then
        mkdir -p /etc/ctdb/events.d 2>/dev/null \
            || die "cannot create CTDB event script dir (no event path without it)"
        sed -e "s|@CTDB_GEN_DIR@|${CTDB_GEN_DIR}|g" \
            -e "s|@CTDB_MON_FIFO@|${CTDB_MON_FIFO}|g" \
            "${DXP4800_CTDB_EVENT_SCRIPT_SRC:-/usr/local/sbin/10-dxp4800-fence-health.script}" \
            > /etc/ctdb/events.d/10-dxp4800-fence-health.script \
            || die "cannot install CTDB health notifier (no event path without it)"
        chmod 0755 /etc/ctdb/events.d/10-dxp4800-fence-health.script \
            || die "cannot chmod CTDB health notifier (no event path without it)"
        log "CTDB health notifier installed: /etc/ctdb/events.d/10-dxp4800-fence-health.script (state ${CTDB_GEN_DIR}/health-notify.state)"
    else
        die "CTDB health notifier source is missing (no degraded-event path without it; refusing unwatched serving)"
    fi
    mapfile -t CTDB_NODES < <(desired_ctdb_nodes)
    (( ${#CTDB_NODES[@]} > 0 )) || die "CTDB node list is empty"
    [[ " ${CTDB_NODES[*]} " == *" ${CTDB_SELF_IP} "* ]] \
        || die "CTDB node list lacks this generation's IP ${CTDB_SELF_IP}"
    : > /etc/ctdb/nodes.tmp
    local n
    for n in "${CTDB_NODES[@]}"; do
        printf '%s\n' "${n}" >> /etc/ctdb/nodes.tmp
    done
    mv -f /etc/ctdb/nodes.tmp /etc/ctdb/nodes || die "cannot write /etc/ctdb/nodes"
    chmod 644 /etc/ctdb/nodes
    # Mixed-version blue/green policy: explicitly opt into mixed ctdbd
    # versions (ctdb.tunables) and the smbd startup safety bypass (written
    # into smb.conf [global] by write_smb_conf) before starting any daemon
    # so a minor upgrade never silently lets the loser shut down. Both are
    # read back in start/probe; docs retain the full-cluster-stop fallback
    # whenever parallel mixed-version switch is not accepted.
    cat > /etc/ctdb/ctdb.tunables <<EOF
AllowMixedVersions=1
EOF
    chmod 644 /etc/ctdb/ctdb.tunables
    cat > /etc/ctdb/ctdb.conf <<EOF
[logging]
 location = file:${CTDB_LOG_FIFO}
 log level = NOTICE
[cluster]
 transport = tcp
 nodes list = /etc/ctdb/nodes
 node address = ${CTDB_SELF_IP}
 cluster lock = ${CTDB_BASE}/cluster.lock
[database]
 persistent database directory = ${CTDB_GEN_DIR}/persistent
 state database directory = ${CTDB_GEN_DIR}/state
 volatile database directory = ${CTDB_GEN_DIR}/volatile
[legacy]
 # Containers run without CAP_SYS_NICE; CTDB must not abort on SCHED_FIFO.
 realtime scheduling = false
EOF
    chmod 644 /etc/ctdb/ctdb.conf
    # Read back the generated cluster definition (never start on stale/empty).
    # The log location MUST be the event FIFO (monitor death detection
    # depends on the daemon holding this writer); a file here would
    # silently unwire the fence.
    grep -q "^ location = file:${CTDB_LOG_FIFO}$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks FIFO log location (fence death detection unwired)"
    grep -q . /etc/ctdb/nodes || die "CTDB nodes file is empty"
    grep -qx "${CTDB_SELF_IP}" /etc/ctdb/nodes \
        || die "CTDB nodes file lacks this generation IP ${CTDB_SELF_IP}"
    grep -q '^ nodes list = /etc/ctdb/nodes$' /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks nodes list"
    grep -q "^ node address = ${CTDB_SELF_IP}$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks generation node address"
    grep -q "^ cluster lock = ${CTDB_BASE}/cluster.lock$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks shared cluster lock"
    grep -q "^ persistent database directory = ${CTDB_GEN_DIR}/persistent$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks per-generation persistent TDB dir"
    grep -q "^ state database directory = ${CTDB_GEN_DIR}/state$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks per-generation state TDB dir"
    grep -q "^ volatile database directory = ${CTDB_GEN_DIR}/volatile$" /etc/ctdb/ctdb.conf \
        || die "CTDB config readback lacks per-generation volatile TDB dir"
    grep -q '^AllowMixedVersions=1$' /etc/ctdb/ctdb.tunables \
        || die "CTDB tunables readback lacks AllowMixedVersions=1"
}

# Merge the last acknowledged nodes file content with the desired
# active set without deleting or reordering lines: `ctdb reloadnodes`
# rejects node files that delete lines (PNN positions must stay
# stable), so removed peers are kept as '#'-comments and added peers
# appended at the end, per the documented remove-nodes procedure.
merge_ctdb_nodes() { # $1 = last acknowledged file content, $2 = desired active set
    # `known` carries a leading space so the ` ${ip} ` membership
    # patterns match the first entry too.
    local prev="$1" want="$2" line canon wcanon out="" known=" "
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ -n "${line}" ]] || continue
        canon="$(printf '%s' "${line}" | sed -E 's/^#[[:space:]]*//')"
        case "${known}" in *" ${canon} "*) continue ;; esac
        known="${known}${canon} "
        if grep -qxF "${canon}" <<<"${want}"; then
            out+="${canon}"$'\n'
        else
            out+="# ${canon}"$'\n'
        fi
    done <<<"${prev}"
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ -n "${line}" ]] || continue
        # The desired set may itself carry `# ip` tombstones (PNN slots
        # from the shared file); match them canonically so they are not
        # appended a second time.
        wcanon="$(printf '%s' "${line}" | sed -E 's/^#[[:space:]]*//')"
        [[ -n "${wcanon}" ]] || continue
        case "${known}" in *" ${wcanon} "*) continue ;; esac
        known="${known}${wcanon} "
        out+="${line}"$'\n'
    done <<<"${want}"
    printf '%s' "${out%$'\n'}"
}

# Drain whatever is already queued on an event FIFO's read fd: a burst
# of queued notifications reconciles once (overflow collapses to a
# single pass), and stale bytes from an earlier generation never cause
# a phantom wake. A plain nonblocking check, never a timed wait.
drain_fifo_fd() { # $1 = fd number
    local _fd="$1" _
    while IFS= read -t 0 -r _ <&"${_fd}" 2>/dev/null; do
        IFS= read -r _ <&"${_fd}" 2>/dev/null || break
    done
}

# Per-generation peers event FIFO. The lifecycle (write_ctdb_peers_file
# on the host) notifies every present peers.fifo.* after rewriting the
# shared peers file — the producer explicitly signals, and every
# running generation wakes on its own FIFO. No watcher, no timeout,
# no poll: open/read block in the kernel until a notification arrives.
peers_event_fifo() {
    printf '%s/peers.fifo.%s' "${CTDB_BASE}" "${CTDB_GEN_ID}"
}

watch_ctdb_peers() {
    # A generation started earlier must learn about the new peer through
    # the shared state volume without being restarted; reloadnodes makes
    # both CTDB daemons see the two-node cluster for the blue/green window.
    local last="" cur merged="" reload_out="" fifo
    # The acknowledged-nodes path is overridable for tests (production
    # always uses /etc/ctdb/nodes); the shared peers file never is.
    local _nodes_file="${DXP4800_CTDB_NODES_FILE:-/etc/ctdb/nodes}"
    fifo="$(peers_event_fifo)"
    if [[ -e "${fifo}" && ! -p "${fifo}" ]]; then
        die "peers event channel ${fifo} exists and is not a FIFO (refusing to watch a non-event path)"
    fi
    if [[ ! -p "${fifo}" ]]; then
        mkfifo -m 600 "${fifo}" \
            || die "cannot create peers event FIFO ${fifo} (no event path without it)"
    fi
    # Open read-write: the open never blocks (no writer needed), while
    # reads still block until a notification arrives. Our own write end
    # stays open so a transient writer close never delivers a spurious
    # EOF; only queued bytes wake us.
    exec {_peers_fd}<>"${fifo}" \
        || die "cannot open peers event FIFO ${fifo} (no event path without it)"
    # Stale bytes queued by an earlier generation reconcile once below
    # via the initial pass; drain them so they cannot wake us twice.
    drain_fifo_fd "${_peers_fd}"
    # Seed from the on-disk nodes file (what the daemon last
    # acknowledged): a reloadnodes failure below reverts the file to
    # this so the mismatch — and the retry — survives the next event.
    last="$(cat "${_nodes_file}" 2>/dev/null || true)"
    # The first pass runs immediately (startup state), every later pass
    # runs only on a producer notification.
    local _first_peers=1 _line
    while true; do
        if (( _first_peers == 1 )); then
            _first_peers=0
        else
            IFS= read -r _line <&"${_peers_fd}" \
                || die "peers event channel lost (read failed; refusing unwatched serving)"
            # A burst of queued notifications reconciles once.
            drain_fifo_fd "${_peers_fd}"
        fi
        cur="$(desired_ctdb_nodes 2>/dev/null || true)"
        [[ -n "${cur}" ]] || continue
        merged="$(merge_ctdb_nodes "${last}" "${cur}")"
        if ! cmp -s <(printf '%s\n' "${merged}") "${_nodes_file}" 2>/dev/null; then
            if ! { printf '%s\n' "${merged}" > "${_nodes_file}.tmp" \
                && mv -f "${_nodes_file}.tmp" "${_nodes_file}"; }; then
                log "ERROR: CTDB peer node update write failed (shared peers file)"
                continue
            fi
            if reload_out="$(timeout -k 5 10 ctdb reloadnodes 2>&1)"; then
                log "CTDB nodes reloaded from shared peers file: $(tr '\n' ' ' < "${_nodes_file}")"
                last="${merged}"
            else
                log "ERROR: CTDB reloadnodes failed after shared peers update (will retry): $(printf '%s' "${reload_out}" | head -c 300)"
                # Revert the on-disk file to the last reloaded
                # content: without this the next event sees the file
                # already matching (via cmp) and concludes the update
                # is done, so the daemon keeps the stale list
                # forever and the retry never happens.
                if ! { printf '%s\n' "${last}" > "${_nodes_file}.tmp" \
                    && mv -f "${_nodes_file}.tmp" "${_nodes_file}"; }; then
                    log "ERROR: CTDB peer node revert failed (shared peers file)"
                fi
                continue
            fi
        else
            last="${merged}"
        fi
    done
}

start_ctdbd() {
    if pgrep -x ctdbd >/dev/null 2>&1; then
        log "ctdbd already running"
        return 0
    fi
    command -v ctdbd >/dev/null 2>&1 || die "ctdbd missing from image (cluster lock cannot be enforced)"
    # The daemon logs to the log FIFO (ctdb.conf [logging] location):
    # it blocks opening the FIFO until the holder reads it, so the
    # holder must exist first. The holder archives to the generation
    # logfile and forwards the stream to the monitor FIFO; its death
    # (EOF) is how the fence learns of a silent daemon death.
    spawn_ctdb_log_holder
    # ctdbd has no command-line cluster options in modern CTDB: it
    # daemonizes itself and reads /etc/ctdb/ctdb.conf + /etc/ctdb/nodes.
    timeout -k 5 15 ctdbd || die "ctdbd failed to start (config/log/nodes readback above)"
    local ok=0 _st_err=""
    for _ in $(seq 1 20); do
        if timeout -k 5 10 ctdb status >/dev/null 2>&1; then ok=1; break; fi
        _st_err="$(timeout -k 5 10 ctdb status 2>&1 || true)"
        sleep 0.5
    done
    if (( ok != 1 )); then
        log "ctdb status probe error: ${_st_err:-<none>}"
        if [[ -f "${CTDB_GEN_DIR}/ctdb.log" ]]; then
            log "--- ctdb.log tail ---"
            tail -30 "${CTDB_GEN_DIR}/ctdb.log" >&2 || true
        fi
        if [[ -f /var/log/ctdb/log.ctdb ]]; then
            log "--- /var/log/ctdb/log.ctdb tail ---"
            tail -30 /var/log/ctdb/log.ctdb >&2 || true
        fi
        die "ctdbd did not become ready (no status/socket readback)"
    fi
    local st
    # Mixed-version blue/green tunable read-back (ctdb.tunables is loaded
    # at daemon start; ensure and verify the running value explicitly).
    timeout -k 5 10 ctdb setvar AllowMixedVersions 1 >/dev/null 2>&1 || true
    local mixed
    mixed="$(timeout -k 5 10 ctdb getvar AllowMixedVersions 2>&1 || true)"
    grep -Eq 'AllowMixedVersions[[:space:]]*=[[:space:]]*1' <<<"${mixed}" \
        || die "CTDB AllowMixedVersions read-back is not 1 (${mixed:-no output}); refusing mixed-version blue/green"
    grep -Eq '^[[:space:]]+allow unsafe cluster upgrade = true$' "${SMB_CONF}" \
        || die "smb.conf allow unsafe cluster upgrade opt-in missing from readback"
    local _eff_lock _eff_ncalrpc _eff_cache
    _eff_lock="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "lock directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    _eff_ncalrpc="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "ncalrpc dir" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    _eff_cache="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "cache directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    [[ "${_eff_lock}" == "/run/samba/lock" ]] \
        || die "smb.conf effective lock directory is '${_eff_lock}' (want /run/samba/lock: node-local IPC must not be shared)"
    [[ "${_eff_ncalrpc}" == "/run/samba/ncalrpc" ]] \
        || die "smb.conf effective ncalrpc dir is '${_eff_ncalrpc}' (want /run/samba/ncalrpc: node-local sockets must not be shared)"
    [[ "${_eff_cache}" == "/run/samba/cache" ]] \
        || die "smb.conf effective cache directory is '${_eff_cache}' (want /run/samba/cache)"
    # The pid readback lives in write_smb_conf (per-generation value),
    # not here: these ctdb smoke paths drive start_ctdbd with fake
    # generation dirs.
    log "CTDB AllowMixedVersions=1 + allow unsafe cluster upgrade read back (${mixed})"
    st="$(timeout -k 5 10 ctdb status 2>&1)" || die "ctdb status failed: ${st}"
    grep -q '^Number of nodes:' <<<"${st}" || die "ctdb status lacks node count: ${st}"
    # ctdbd counts `# ip` tombstone slots as deleted nodes (observed:
    # `Number of nodes:3 (including 1 deleted nodes)` for a two-active
    # nodes file), so the slot total — every non-blank nodes-file line —
    # is compared against the leading status count, and the live set
    # (`Size:`) against the active (non-comment) lines. Comparing the
    # active lines against the raw count bricks every second switch.
    # Writers (desired_ctdb_nodes, merge_ctdb_nodes, Rust merge_ctdb_peers)
    # emit col-0 `# ip`/`ip` lines with no blanks, so `^[^#[:space:]]`
    # is exactly the active set.
    local got_nodes expected_nodes got_active expected_active
    got_nodes="$(sed -nE 's/^Number of nodes:[[:space:]]*([0-9]+).*/\1/p' <<<"${st}" | head -n 1)"
    expected_nodes="$(grep -c '[^[:space:]]' /etc/ctdb/nodes)"
    [[ "${got_nodes}" =~ ^[0-9]+$ && "${got_nodes}" -eq "${expected_nodes}" ]] \
        || die "ctdb status node slots (${got_nodes:-missing}) differ from /etc/ctdb/nodes lines (${expected_nodes}); refusing partial cluster view: ${st}"
    got_active="$(sed -nE 's/^Size:[[:space:]]*([0-9]+).*/\1/p' <<<"${st}" | head -n 1)"
    expected_active="$(grep -c '^[^#[:space:]]' /etc/ctdb/nodes)"
    grep -q '^Size:' <<<"${st}" || die "ctdb status lacks Size (cannot verify the live set): ${st}"
    [[ "${got_active}" =~ ^[0-9]+$ && "${got_active}" -eq "${expected_active}" ]] \
        || die "ctdb status active nodes (${got_active:-missing}) differ from /etc/ctdb/nodes active lines (${expected_active}); refusing partial cluster view: ${st}"
    # Before smbd starts the Samba event script may legitimately report
    # UNHEALTHY; the convergence probe and the background monitor require
    # healthy status once the service is running.
    log "ctdbd started (slots=${expected_nodes} active=${expected_active}: ${CTDB_NODES[*]})"
}

# Monitor cluster lock health. On lock loss/unhealthy status, fence BOTH
# generations by terminating the local smbd immediately (no writes) and
# exiting the container loudly; every samba generation runs this monitor
# against the shared cluster.
# Thirteenth-review finding 4 readback helpers: kill -0 and pgrep both
# report reaped-but-unwaited zombies as alive, but a zombie writes
# nothing — for fencing purposes it is dead. These helpers read /proc
# directly (pure bash, no awk/procps parsing quirks) so a zombie never
# blocks a fence that already stopped its writers, while any really
# running survivor is named loudly. Unparseable-but-present reads bias
# loud (a fence must not call live writers dead); the bounded settle in
# the caller absorbs transient races.
_fence_proc_live() { # $1 = pid; 0 = present and not provably reaped
    [[ "${1:-}" =~ ^[0-9]+$ ]] || return 1
    [[ -e "/proc/$1" ]] || return 1
    local _stat _state
    _stat="$(cat "/proc/$1/stat" 2>/dev/null || true)"
    _stat="${_stat##*) }"
    _state="${_stat%% *}"
    [[ "${_state}" != "Z" && "${_state}" != "X" ]]
}
_fence_group_live() { # $1 = pgid; 0 = a non-reaped member exists
    [[ "${1:-}" =~ ^[0-9]+$ ]] || return 1
    local _st _pid _rest _state _ppid _pgrp
    for _st in /proc/[0-9]*/stat; do
        _pid="${_st%/stat}"
        _pid="${_pid#/proc/}"
        _rest="$(cat "${_st}" 2>/dev/null || true)"
        [[ -n "${_rest}" ]] || continue
        _rest="${_rest##*) }"
        _state="${_rest%% *}"
        _rest="${_rest#* }"
        _ppid="${_rest%% *}"
        _rest="${_rest#* }"
        _pgrp="${_rest%% *}"
        if [[ "${_state}" != "Z" && "${_state}" != "X" && "${_pgrp}" == "$1" ]]; then
            return 0
        fi
    done
    return 1
}

fence_local_samba_writes() {
    # Fence BOTH smbd and the subscribed passdb/Unix sync loop: killing smbd
    # alone would leave the sync loop writing passdb.tdb against the shared
    # state after the cluster lock is lost.
    # Eleventh-review finding 1, hardened by twelfth-review finding 2:
    # the writers stop FIRST, before ANY fallible setup — including the
    # generation-dir mkdir. A fence that cannot record its flag or even
    # create its dir must still leave the writers stopped: dying before
    # the stop would leave smbd and the sync loop writing with no flag
    # for the restart gate to observe. The pid-file read below works
    # with or without the dir existing, so stopping first loses nothing.
    # Two sync loops (people + groups streams) each record their own
    # pidfile; both must stop, or the surviving loop keeps writing
    # passdb after lock loss.
    local _sync_pid_file _p
    for _sync_pid_file in "${CTDB_GEN_DIR}/sync-loop.pid" "${CTDB_GEN_DIR}/sync-loop-groups.pid"; do
        [[ -s "${_sync_pid_file}" ]] || continue
        _p="$(cat "${_sync_pid_file}" 2>/dev/null || true)"
        if [[ "${_p}" =~ ^[0-9]+$ ]]; then
            # The sync loop runs in its own process group (scoped job
            # control at launch): stop the whole group so an in-flight
            # sync_cycle child is stopped together with the loop parent.
            # Killing the recorded parent PID alone would orphan the
            # child and let it keep writing passdb after lock loss.
            # Fall back to the parent PID when the group is already gone.
            kill -TERM -- -"${_p}" 2>/dev/null \
                || kill -TERM "${_p}" 2>/dev/null || true
            sleep 0.5
            kill -KILL -- -"${_p}" 2>/dev/null \
                || kill -KILL "${_p}" 2>/dev/null || true
        fi
    done
    # Belt-and-suspenders for the writer binaries themselves: with
    # --foreground above they already die with the loop's group, but a
    # future non---foreground timeout (or a writer that double-forks)
    # must not survive the fence. Names are matched exactly (-x) inside
    # this container's PID namespace, so nothing outside can match.
    pkill -TERM -x smbpasswd 2>/dev/null || true
    pkill -TERM -x pdbedit 2>/dev/null || true
    pkill -TERM -x ldapsearch 2>/dev/null || true
    pkill -TERM -x smbd 2>/dev/null || true
    sleep 1
    pkill -KILL -x smbpasswd 2>/dev/null || true
    pkill -KILL -x pdbedit 2>/dev/null || true
    pkill -KILL -x ldapsearch 2>/dev/null || true
    pkill -KILL -x smbd 2>/dev/null || true
    # Thirteenth-review finding 4, readback: never report fenced success
    # while a writer may still run. The recorded sync loop (pid AND its
    # process group) and every writer name must be gone; reap lag gets a
    # bounded settle, then any survivor dies loud WITHOUT the flag (a
    # fenced flag with live writers is the split-brain cell). pkill
    # failures (suppressed above by || true) surface here as survivors.
    # Zombies read dead via the helpers above (kill -0/pgrep alone would
    # block the fence on already-reaped children).
    local _fence_wait_until="" _fence_left="" _w="" _fp=""
    _fence_wait_until=$(( SECONDS + 5 ))
    _fence_left=""
    while :; do
        _fence_left=""
        for _sync_pid_file in "${CTDB_GEN_DIR}/sync-loop.pid" "${CTDB_GEN_DIR}/sync-loop-groups.pid"; do
            [[ -s "${_sync_pid_file}" ]] || continue
            _fp="$(cat "${_sync_pid_file}" 2>/dev/null || true)"
            [[ "${_fp}" =~ ^[0-9]+$ ]] || continue
            if _fence_proc_live "${_fp}"; then
                _fence_left="${_fence_left} sync-loop pid ${_fp}"
            fi
            if _fence_group_live "${_fp}"; then
                _fence_left="${_fence_left} sync-loop group ${_fp}"
            fi
        done
        for _w in smbd smbpasswd pdbedit ldapsearch; do
            if [[ -n "$(pgrep -x "${_w}" 2>/dev/null || true)" ]]; then
                _fence_left="${_fence_left} ${_w}"
            fi
        done
        if [[ -z "${_fence_left}" ]]; then
            break
        fi
        if (( SECONDS >= _fence_wait_until )); then
            break
        fi
        sleep 1
    done
    if [[ -n "${_fence_left}" ]]; then
        die "fence could not stop writers (survivors:${_fence_left}); refusing fenced success"
    fi
    # Tenth-review finding 5: a fence that cannot record itself is not a
    # fence — swallowing this write would leave no flag for the restart
    # gate to observe. Fail loud instead. The writers above are already
    # stopped at this point (eleventh-review finding 1), so the loud exit
    # never leaves them running.
    # Twelfth-review finding 2: the generation dir is created only now,
    # AFTER the writers are stopped — a mkdir failure still dies loud,
    # but never before the stops above have run.
    mkdir -p "${CTDB_GEN_DIR}" 2>/dev/null \
        || die "fence cannot create its generation dir ${CTDB_GEN_DIR}; writers stopped, refusing unfenced writes after lock loss"
    : > "${CTDB_FENCE_FLAG}" 2>/dev/null \
        || die "fence cannot write the fence flag ${CTDB_FENCE_FLAG}; writers stopped, refusing unfenced restart after lock loss"
}

# The fence arming predicate, shared with the startup gate below: the
# cluster reads fully healthy on this node (ctdbd answering, node count
# present, none of the degraded/partition flags). During a switch overlap
# the joining peer legitimately reads UNHEALTHY, so this is strictly
# stronger than "alive and answering".
ctdb_cluster_fully_healthy() {
    pgrep -x ctdbd >/dev/null 2>&1 || return 1
    local _st
    _st="$(timeout -k 5 10 ctdb status 2>&1)" || return 1
    grep -q '^Number of nodes:' <<<"${_st}" || return 1
    # Tenth-review finding 2: same bar as the Rust solo gate — merged
    # recovery, the live set equal to the active nodes, and this node
    # itself OK. A restarting daemon in RECOVERY, a shrunk Size, or a
    # self line without OK never reads fully healthy, so the fence flag
    # cannot clear mid-merge.
    grep -q 'Recovery mode:NORMAL' <<<"${_st}" || return 1
    local _total _size _deleted
    _total="$(grep -o '^Number of nodes:[[:space:]]*[0-9][0-9]*' <<<"${_st}" | grep -o '[0-9][0-9]*$' || true)"
    _size="$(grep -o '^Size:[[:space:]]*[0-9][0-9]*' <<<"${_st}" | grep -o '[0-9][0-9]*$' || true)"
    _deleted="$(grep -o 'including [0-9][0-9]*' <<<"${_st}" | grep -o '[0-9][0-9]*$' || true)"
    [[ "${_total}" =~ ^[0-9]+$ && "${_size}" =~ ^[0-9]+$ ]] || return 1
    (( _size == _total - ${_deleted:-0} )) || return 1
    grep -Eq 'OK.*\(THIS NODE\)' <<<"${_st}" || return 1
    ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_st}"
}

# Gate the first (startup) passdb write on a responsive cluster lock AND on
# fence state: the fence monitor is already running (started before
# ctdbd), so an unconditional startup sync could write against a dead
# cluster. A failing
# ctdb status refuses startup loudly instead of syncing blind. A fence
# flag left by a previous lock-loss fence in this generation's dir has a
# documented way back (ninth-review finding 2, bar raised by tenth-review
# finding 2): when the cluster reads FULLY healthy above — Recovery
# mode:NORMAL (merge complete), Size equal to the active nodes, this
# node itself OK, no split flags — resuming is safe, so the flag is
# cleared loudly (audit copy kept beside it) and startup proceeds to
# the normal lock check + LDAP re-sync, which heals any diverged local
# passdb from the authoritative ledger. Anything less than full health
# still refuses loudly: a fenced generation never resumes writes against
# a dead, partitioned, or still-merging cluster, and clearing is never
# unconditional (the flag's meaning is preserved). Full health is NOT
# required for the unfenced path (UNHEALTHY before smbd serves is
# legitimate); the daemon must simply be alive and answering.
require_ctdb_lock_for_first_sync() {
    if [[ -e "${CTDB_FENCE_FLAG}" ]]; then
        # Bounded patience for post-restart startup transients: ctdbd
        # was just (re)started and may still be recovering when the
        # gate first probes, so a single shot would refuse a
        # healthy-soon cluster (B1 restart flaked this way). A
        # persistently unhealthy cluster still refuses loudly after
        # the bound (fail-closed); only the verdict is delayed, never
        # weakened. ctdbd absence fails fast (no lock to wait for).
        if ! pgrep -x ctdbd >/dev/null 2>&1; then
            die "CTDB fence flag present at startup and ctdbd is not running (no cluster lock to rejoin; refusing first passdb write without a fresh switch)"
        fi
        local _t=0
        while ! ctdb_cluster_fully_healthy && (( _t < 60 )); do
            sleep 1
            _t=$((_t + 1))
        done
        if ctdb_cluster_fully_healthy; then
            local _cleared
            _cleared="${CTDB_FENCE_FLAG}.cleared.$(date +%s 2>/dev/null || echo 0)"
            mv "${CTDB_FENCE_FLAG}" "${_cleared}" 2>/dev/null \
                || die "CTDB fence flag present at startup and the healthy-cluster clear failed to retire it (refusing to proceed with the flag in an unknown state)"
            log "CTDB fence flag cleared after fully-healthy cluster readback (audit copy ${_cleared}); proceeding to the startup passdb sync"
        else
            die "CTDB fence flag present at startup (previous lock-loss fence in this generation); refusing first passdb write without a fresh switch"
        fi
    fi
    pgrep -x ctdbd >/dev/null 2>&1 \
        || die "ctdbd is not running before the startup passdb sync; refusing to write without the cluster lock"
    timeout -k 5 10 ctdb status >/dev/null 2>&1 \
        || die "ctdb status failed before the startup passdb sync; refusing to write without the cluster lock"
}

# Blue/green overlap: the lifecycle writes ${CTDB_BASE}/switch_active
# while both generations run. A joining peer looks exactly like a dead
# cluster (UNHEALTHY/DISCONNECTED) until the joint recovery merges, so
# fencing during the overlap would kill a generation mid-join and
# guarantee the split-brain the fence is meant to prevent. Suppress
# fencing while the marker is fresh (15min bound: a crashed switch
# cannot suppress fencing forever; afterwards fencing resumes loudly).
ctdb_switch_overlap() {
    local marker="${CTDB_BASE}/switch_active" now start age content old new overlap_re
    [[ -f "${marker}" ]] || return 1
    # Content (switch start epoch + overlapping generation IPs, written by
    # the lifecycle) decides, not mtime: a touched, garbage, or
    # UNRELATED-generation marker must not suppress fencing. The marker is
    # honored only for the generations named in it, so a leftover marker
    # from a crashed switch cannot suppress this generation's fence.
    content="$(cat "${marker}" 2>/dev/null || echo)"
    overlap_re='^[0-9]+ [A-Za-z0-9._-]+ [A-Za-z0-9._-]+$'
    [[ "${content}" =~ ${overlap_re} ]] || return 1
    read -r start old new <<<"${content}"
    [[ "${CTDB_GEN_ID:-}" == "${old}" || "${CTDB_GEN_ID:-}" == "${new}" ]] || return 1
    now="$(date +%s 2>/dev/null || echo 0)"
    [[ "${now}" =~ ^[0-9]+$ ]] || return 1
    age=$((now - start))
    [[ "${age}" -ge 0 && "${age}" -lt 900 ]]
}

# Node-local CTDB monitor channel. ctdbd logs to CTDB_LOG_FIFO; the
# log holder (tee, spawned below) archives every line to CTDB_GEN_DIR's
# ctdb.log and forwards the stream to CTDB_MON_FIFO, which this monitor
# reads. ctdbd's death closes its log writer, the holder sees EOF and
# exits, and the monitor's read returns EOF: silent death is detected by
# the kernel delivering EOF, never by polling. The CTDB event script
# (10-dxp4800-fence-health, installed by write_ctdb_config) pokes the
# monitor FIFO on unhealthy monitor ticks so a live-but-degraded daemon
# is also observed through CTDB's own event system.
CTDB_LOG_FIFO="/run/samba/ctdb-log.fifo"
CTDB_MON_FIFO="/run/samba/ctdb-mon.fifo"
CTDB_LOG_HOLDER_PID_FILE="/run/samba/ctdb-log-holder.pid"

# Spawn the ctdb log holder: archives the daemon's log FIFO to the
# generation logfile and forwards the stream to the monitor FIFO.
# Called once from start_ctdbd (before ctdbd opens the log FIFO);
# the monitor only reads. Idempotent via the pid file: a holder
# already forwarding (smoke rerun in one container) is reused, never
# duplicated (duplicate tees would split the stream).
spawn_ctdb_log_holder() {
    local _holder="" _logfile="${CTDB_GEN_DIR}/ctdb.log"
    if [[ -s "${CTDB_LOG_HOLDER_PID_FILE}" ]]; then
        _holder="$(cat "${CTDB_LOG_HOLDER_PID_FILE}" 2>/dev/null || true)"
        if [[ "${_holder}" =~ ^[0-9]+$ ]] && kill -0 "${_holder}" 2>/dev/null; then
            log "ctdb log holder already running (pid ${_holder}); reusing"
            return 0
        fi
    fi
    for _fifo in "${CTDB_LOG_FIFO}" "${CTDB_MON_FIFO}"; do
        if [[ -e "${_fifo}" && ! -p "${_fifo}" ]]; then
            die "ctdb event channel ${_fifo} exists and is not a FIFO (refusing a non-event path)"
        fi
        if [[ ! -p "${_fifo}" ]]; then
            mkfifo -m 600 "${_fifo}" \
                || die "cannot create ctdb event FIFO ${_fifo} (no event path without it)"
        fi
    done
    # The shell opens the tee redirections in the forked child, so the
    # spawn itself never blocks: tee waits for ctdbd to open the log
    # FIFO, and the monitor FIFO is opened read-write (never blocks).
    # tee -a: a second holder (smoke rerun in one container) appends
    # instead of truncating the archived log. (stdout IS the monitor
    # FIFO — no >/dev/null after the 1<> redirect, or the forwarding
    # would be lost.)
    tee -a "${_logfile}" <"${CTDB_LOG_FIFO}" 1<>"${CTDB_MON_FIFO}" 2>/dev/null &
    _holder=$!
    echo "${_holder}" >"${CTDB_LOG_HOLDER_PID_FILE}" 2>/dev/null \
        || die "cannot record ctdb log holder pid (refusing unwatched serving)"
    log "ctdb log holder started (pid ${_holder}): ${CTDB_LOG_FIFO} -> ${_logfile} + ${CTDB_MON_FIFO}"
}

fence_on_ctdb_lock_loss() {
    local st armed=0 tries=0 overlap_logged=0
    # The log holder must exist before ctdbd opens its log FIFO (the
    # daemon blocks opening a FIFO with no reader): spawn it here, so
    # this monitor owns the whole event chain it waits on.
    spawn_ctdb_log_holder
    # Open the monitor FIFO read-only: the open blocks only until the
    # log holder (spawned by start_ctdbd below, before ctdbd starts)
    # opens its write end. ctdbd cannot be dead yet — it starts after
    # this monitor — so the wait always terminates: either the holder
    # appears, or the entrypoint dies starting ctdbd and takes this
    # monitor with it. Reads then block until a log line or a health
    # poke arrives, and EOF arrives exactly when every writer is gone
    # (holder death = daemon death, see below). A read-only open is
    # essential: a read-write open would hold our own write end and
    # mask the death EOF forever.
    exec {_mon_fd}<"${CTDB_MON_FIFO}" \
        || die "cannot open ctdb monitor FIFO ${CTDB_MON_FIFO} (no event path without it)"
    # Stale bytes from an earlier holder in this container reconcile
    # once below via verification; drain them so they cannot wake us.
    drain_fifo_fd "${_mon_fd}"
    # Wait for the first healthy status (Samba's event script
    # legitimately reports UNHEALTHY during startup, and ctdbd itself
    # may still be starting: the holder was just spawned). Only then
    # arm the fence; persistent lock loss still fences loudly. A switch
    # overlap defers arming instead of fencing the join. Bounded
    # one-time readiness, never periodic supervision: the loop below
    # runs purely on events once armed.
    while [[ "${tries}" -lt 180 ]]; do
        sleep 1
        if ctdb_switch_overlap; then
            if [[ "${overlap_logged}" -eq 0 ]]; then
                log "CTDB switch overlap active; deferring fence arming until the join settles (15min bound)"
                overlap_logged=1
            fi
            continue
        fi
        tries=$((tries + 1))
        if pgrep -x ctdbd >/dev/null 2>&1 \
            && st="$(timeout -k 5 10 ctdb status 2>&1)" \
            && grep -q '^Number of nodes:' <<<"${st}" \
            && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${st}"; then
            armed=1
            break
        fi
    done
    if [[ "${armed}" != 1 ]]; then
        log "ERROR: CTDB did not reach healthy status within 180s; fencing local Samba writes + passdb sync"
        fence_local_samba_writes
        exit 1
    fi
    # Serving reads happen here; EOF (every writer gone) returns 0 and
    # the caller runs the death path. Only the log holder is permanent,
    # so EOF means it exited, which happens only when ctdbd closes its
    # log (death) or is killed.
    if fence_serve_events "${_mon_fd}"; then
        log "ERROR: CTDB log stream ended (ctdbd gone); fencing local Samba writes + passdb sync and exiting loud"
        fence_local_samba_writes
        exit 1
    else
        exit 1
    fi
}

fence_serve_events() { # $1 = monitor FIFO fd; 0 = EOF (daemon gone), 1 = fenced
    # The serving half of the fence monitor, extracted for testing.
    # Every wake is a genuine event: a POKE line from the CTDB health
    # script, or a log line forwarded by the holder (discarded — log
    # text is not a health signal). Each POKE verifies the cluster once
    # with its own status read; three consecutive unhealthy verifies
    # fence. A quiet healthy cluster produces no wakes and needs none.
    local _mfd="${1:?}" _line st unhealthy=0
    while IFS= read -r _line <&"${_mfd}"; do
        case "${_line}" in
            POKE*) ;;
            *) continue ;;
        esac
        if ctdb_switch_overlap; then
            log "CTDB switch overlap active; suppressing fence while the join settles (unhealthy=${st:-unknown}, 15min bound)"
            unhealthy=0
            continue
        fi
        if st="$(timeout -k 5 10 ctdb status 2>&1)" \
            && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${st}"; then
            unhealthy=0
            continue
        fi
        unhealthy=$((unhealthy + 1))
        log "ERROR: CTDB cluster unhealthy/lock loss observed (${unhealthy}/3): ${st:-<no status>}"
        if [[ "${unhealthy}" -ge 3 ]]; then
            log "ERROR: CTDB cluster unhealthy/lock loss persisted; fencing local Samba writes + passdb sync"
            fence_local_samba_writes
            return 1
        fi
    done
    return 0
}

# Supervisor backstop for smbd death (tenth-review finding 5): the fence
# monitor is a background job of this container, so a lock-loss-shaped
# smbd exit that takes the container down would otherwise fence nothing.
# Fences when ctdbd is gone, or when ctdbd answers degraded (the
# ctdbd-alive-UNHEALTHY cell) outside a switch overlap; a healthy answer
# means smbd died for another reason (killer/watchdog/operator stop) and
# propagates without fencing, preserving the abort/rollback path. A
# fenced exit never reports success, even when smbd itself exited 0 —
# silent success would hide the lock loss from the restart gate.
supervise_smbd_exit() { # $1 = smbd child pid, $2 = smbd wait rc
    local _child="$1" _rc="$2" _fenced=0 _st
    if ! pgrep -x ctdbd >/dev/null 2>&1; then
        log "ERROR: smbd exited while ctdbd is gone (cluster lock loss observed by the supervisor; fencing local writes)"
        fence_local_samba_writes
        _fenced=1
    elif ! ctdb_switch_overlap; then
        # Eleventh-review finding 5: the fence condition is the absence
        # of a PROVEN healthy answer, not the presence of a degraded
        # word. A status that cannot be read (timeout/empty/malformed)
        # and a cluster still in RECOVERY are both unproven — smbd died
        # against an unknown or merging lock, so fence.
        _st=""; _st_rc=0
        _st="$(timeout -k 5 10 ctdb status 2>&1)" || _st_rc=$?
        _fence_reason=""
        if (( _st_rc != 0 )); then
            _fence_reason="ctdb status unreachable (rc=${_st_rc})"
        elif ! grep -q '^Number of nodes:' <<<"${_st}"; then
            _fence_reason="ctdb status unreadable (no node count)"
        elif ! grep -q 'Recovery mode:NORMAL' <<<"${_st}"; then
            _fence_reason="cluster still merging (Recovery mode not NORMAL)"
        elif grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_st}"; then
            _fence_reason="ctdbd answers degraded"
        fi
        if [[ -n "${_fence_reason}" ]]; then
            log "ERROR: smbd exited while ${_fence_reason} outside a switch overlap (lock loss observed by the supervisor; fencing local writes)"
            fence_local_samba_writes
            _fenced=1
        fi
    fi
    kill "${_child}" 2>/dev/null || true
    if (( _fenced )); then
        log "ERROR: fenced smbd exit (smbd rc=${_rc}); refusing success terminal after lock loss"
        return 1
    fi
    return "${_rc}"
}

# Fourteenth-review finding 2: serving supervision shared by the
# entrypoint and the smoke. Waits for EITHER the supervised smbd or the
# lock-loss monitor: when the monitor dies first, writers are fenced,
# serving is stopped, and the function returns 1 (loud terminal, never
# success) — an unwatched monitor death must never leave smbd and the
# sync loop writing with no fence and no flag. When smbd dies first, the
# function reaps it, sets _SUP_SMBD_RC, and returns 0 so the caller takes
# the smbd supervisor path (the monitor keeps running until the container
# stops). Callers under `set -e` must guard the call (`|| rc=$?`).
_SUP_SMBD_RC=0
supervise_serving_with_fence() { # $1 = smbd pid, $2 = fence-monitor pid
    local _smbd="$1" _mon="$2"
    set +e
    wait -n "${_smbd}" "${_mon}"
    set -e
    if kill -0 "${_smbd}" 2>/dev/null; then
        local _mon_rc=0
        wait "${_mon}" 2>/dev/null || _mon_rc=$?
        log "ERROR: CTDB lock-loss monitor exited (rc=${_mon_rc}) while smbd still serves; fencing writers and stopping serving (no unfenced writes without the monitor)"
        # Fence first: stops the sync loop plus the writer names and
        # records the flag. Run it in a subshell: a fence failure (a
        # surviving writer, an unwritable flag — see the 4i/4k cells)
        # must end loud, never success, and the subshell keeps that loud
        # death observable (rc) so the supervisor can still stop smbd
        # and return loud instead of exiting mid-function. Production
        # behavior is unchanged: the container still stops non-zero.
        if ( fence_local_samba_writes ); then
            :
        else
            log "ERROR: fence failed after lock-loss monitor death (writers may survive pkill); stopping serving loud anyway"
        fi
        kill -TERM "${_smbd}" 2>/dev/null || true
        sleep 1
        kill -KILL "${_smbd}" 2>/dev/null || true
        wait "${_smbd}" 2>/dev/null || true
        log "ERROR: serving stopped after lock-loss monitor death (loud terminal, never success)"
        return 1
    fi
    wait "${_smbd}" 2>/dev/null || _SUP_SMBD_RC=$?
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
    ldap_wait
    # Prepare the generated smb.conf and the state subdirectories
    # (private/lock/cache/ncalrpc) BEFORE the LDAP sync: reconcile runs
    # pdbedit/smbpasswd against this conf, and a fresh production state
    # volume has no private dir yet (Samba does not create it; smbpasswd
    # fails to open private/secrets.tdb). This also keeps the first sync
    # off Debian's stock smb.conf.
    write_krb5_conf
    write_ctdb_config
    # No rm -f of ${CTDB_FENCE_FLAG} here: a flag left by a previous
    # lock-loss fence must reach require_ctdb_lock_for_first_sync below,
    # which clears it only on a fully-healthy cluster readback (loud,
    # audit-kept) and otherwise refuses startup loudly.
    write_smb_conf
    # The pid directory is per generation (ninth-review finding 7), so a
    # pid file found here can only be stale from a same-generation
    # restart (a fence-cleared same-IP retry reuses the gen dir): it
    # would refuse our startup, and its PID belongs to another PID
    # namespace so any liveness check on it lies. A fresh container never
    # has a live smbd yet, so a pid file found here is stale by
    # construction. Nothing signals via pid files (all stops are pkill /
    # process-group based), so no live generation depends on them.
    for _pidf in smbd.pid nmbd.pid winbindd.pid; do
        if [[ -e "${CTDB_GEN_DIR}/pid/${_pidf}" ]]; then
            log "removing stale same-generation pid file ${CTDB_GEN_DIR}/pid/${_pidf}"
            rm -f "${CTDB_GEN_DIR}/pid/${_pidf}" \
                || die "cannot remove stale pid file ${CTDB_GEN_DIR}/pid/${_pidf}"
        fi
    done
    # The peers watcher and the fence monitor start BEFORE ctdbd: both
    # wait on event channels whose writers appear only once the daemon
    # runs (producer FIFO writes; log FIFO writes), so starting them
    # first cannot miss anything — and the fence owns the whole death
    # chain (holder spawn, FIFO opens, first read) before the daemon
    # it watches exists. The smoke skips both (it drives its own
    # assertions); start_ctdbd still spawns the log holder there so
    # the daemon never blocks opening its log FIFO.
    local _fence_pid=""
    if [[ "${DXP4800_SAMBA_SMOKE:-}" != "1" ]]; then
        watch_ctdb_peers &
        echo "$!" >"${CTDB_GEN_DIR}/ctdb-peers.pid" 2>/dev/null || true
        fence_on_ctdb_lock_loss &
        _fence_pid=$!
        echo "${_fence_pid}" >"${CTDB_GEN_DIR}/ctdb-fence.pid" 2>/dev/null || true
    fi
    start_ctdbd
    # Startup sync is the first reconcile, fail-closed: LDAP
    # unreachable / empty / collision here refuses startup (never serve
    # empty shares). Later iterations warn loud and keep serving.
    # NAS-83: wait (bounded) for the people search to return entries
    # BEFORE the first sync. The base-DN probe in ldap_wait can succeed
    # while slapd is still starting (or before the seed lands), and the
    # single sync attempt below used to die on that transient with
    # "LDAP people search returned no entries".
    ldap_wait_for_people
    # The peers watcher and fence monitor are already running (started
    # before ctdbd so their event chains are complete); verify the
    # cluster lock is responsive before the first write anyway (never
    # sync blind against a dead cluster at boot).
    require_ctdb_lock_for_first_sync
    sync_cycle || die "startup LDAP sync failed (see above; fix LDAP or the ledger)"
    # The subscription needs the walk AND the sync present on each
    # ledger scope; without any of them there is no event path (loud
    # fail, never a polling fallback). Walk first: a stalled walk
    # parks the stream silent, so prove it completes before probing
    # the sync layer. Each scope is gated separately so the failure
    # names the scope and the layer (walk vs present).
    ldap_walk_probe people
    ldap_walk_probe groups
    ldap_sync_preflight people
    ldap_sync_preflight groups
    # Diagnostic filter bisection (log-only, never fails): maps which
    # candidate subsets deliver under full refreshAndPersist.
    ldap_bisect_present
    log "starting standalone Samba member (realm ${WANT_REALM}, workgroup ${WANT_DOMAIN}, ntlm ${ntlm_auth}, LDAP sync via persistent subscription)"
    # Persistent-subscription LDAP sync in the background: one serving
    # loop per ledger scope (people, groups). The directory pushes
    # every change in scope down that scope's refreshAndPersist
    # connection, and each change burst runs exactly one full reconcile
    # with NO restart and NO secrets change. A failed reconcile warns
    # loud and keeps serving; the next change event retries. smbd stays
    # the foreground process (exec) so the supervisor PID is smbd
    # itself (the smoke proves the bad conf via the live cmdline).
    # Each loop runs in its own process group (scoped job control) so
    # the fence can stop an in-flight sync_cycle child together with
    # the loop parent; killing the parent PID alone would orphan the
    # child. Two pidfiles (one per stream) so the fence and the smoke
    # reap stop BOTH loops — an orphaned second loop would otherwise
    # keep rewriting Unix state after its smbd is killed.
    local _stream _fifo
    for _stream in people groups; do
        _fifo="$(ldap_sync_reqfifo "${_stream}")"
        if [[ -e "${_fifo}" && ! -p "${_fifo}" ]]; then
            die "LDAP resubscribe channel ${_fifo} exists and is not a FIFO (refusing unwatched serving)"
        fi
        if [[ ! -p "${_fifo}" ]]; then
            mkfifo -m 600 "${_fifo}" \
                || die "cannot create LDAP resubscribe FIFO ${_fifo} (no event path without it)"
        fi
        drain_reqfifo "${_fifo}"
    done
    set -m
    ldap_sync_serve "$(ldap_sync_reqfifo people)" people &
    local _sync_loop_pgid=$!
    ldap_sync_serve "$(ldap_sync_reqfifo groups)" groups &
    local _sync_loop_groups_pgid=$!
    set +m
    # Track both sync loop process groups so the smoke can reap them
    # with the bad cell (an orphaned bad loop would otherwise keep
    # rewriting Unix state after its smbd is killed).
    echo "${_sync_loop_pgid}" >"${CTDB_GEN_DIR}/sync-loop.pid" 2>/dev/null || true
    echo "${_sync_loop_groups_pgid}" >"${CTDB_GEN_DIR}/sync-loop-groups.pid" 2>/dev/null || true
    # Keep the entrypoint as supervisor so a CTDB lock-loss fence can
    # terminate smbd and exit non-zero loudly (container stops; both
    # generations observe the shared cluster and fence).
    smbd -s "${SMB_CONF}" --foreground --no-process-group --debug-stdout &
    local smbd_child=$!
    # A bare `wait` under `set -e` kills the entrypoint on ANY smbd
    # death before the lines below run (the old `local smbd_rc=$?`
    # never executed on failure either); guard it so the fence hook
    # and the rc propagation always run.
    local smbd_rc=0
    if [[ -n "${_fence_pid}" ]]; then
        # Fourteenth-review finding 2: the lock-loss monitor IS the fence —
        # its death must end serving (see supervise_serving_with_fence).
        _SUP_SMBD_RC=0
        if supervise_serving_with_fence "${smbd_child}" "${_fence_pid}"; then
            smbd_rc="${_SUP_SMBD_RC}"
        else
            return 1
        fi
    else
        wait "${smbd_child}" || smbd_rc=$?
    fi
    # smbd suicides immediately when its ctdbd socket dies (cluster
    # fatal event), beating the event-driven fence monitor and taking
    # the container -- and the monitor -- down with it (proven by the B1
    # cell: no flag without this hook). The supervisor backstop below
    # fences that cell plus the ctdbd-alive-but-degraded cell, and
    # never reports success after fencing.
    supervise_smbd_exit "${smbd_child}" "${smbd_rc}"
}

# ------------------------------------------------------------- self-test --

smoke_cleanup() {
    # The build container is throwaway; never pkill by name (a name match
    # could hit an unrelated process). Tracked PIDs are killed explicitly
    # by the smoke, and the stale pid files are removed for a clean start.
    rm -f /run/samba/smbd.pid /var/lib/samba/lock/smbd.pid 2>/dev/null || true
}

# Failure diagnostics for the subscription proof (never dies, never
# hangs): are the sync loops alive, are their ldapsearches connected,
# and what did ldapsearch itself report on stderr? All best-effort —
# the caller already decided to die loud; this only locates
# loop-vs-server. The dump NEVER opens a sync-control search itself:
# every persist connection opened post-mortem leaks server-side when
# killed, and a barrage of them wedges the very server under
# diagnosis (proven samba smoke 2026-12-30: repeated killed sync
# probes degraded the directory from slow to refusing). One plain
# read-only probe is the only new LDAP traffic.
smoke_dump_sync_state() {
    # /proc scan: no ps/pgrep dependency (slim images may lack procps).
    # State+wchan locate the stall: connect-wait (e.g. inet_csk_) vs an
    # idle persist read (pipe_wait) vs a missing process.
    local _pidfile _looppid _p _cmd _found=0 _st _wch _ppid _tcp_tables _udp_tables _r1 _r2 _pf
    _pidfile="$(find "${STATE_DIR}/ctdb/nodes" -maxdepth 2 -name 'sync-loop*.pid' 2>/dev/null || true)"
    printf '%s\n' '--- smoke sync-state dump ---'
    if [[ -n "${_pidfile}" ]]; then
        while IFS= read -r _pf; do
            [[ -n "${_pf}" ]] || continue
            _looppid="$(cat "${_pf}" 2>/dev/null || true)"
            printf 'sync-loop pidfile %s: pid=%s alive=%s\n' "${_pf}" "${_looppid:-<empty>}" "$([ -n "${_looppid}" ] && kill -0 "${_looppid}" 2>/dev/null && echo yes || echo no)"
        done <<<"${_pidfile}"
    else
        printf '<no sync-loop pidfile>\n'
    fi
    printf '%s\n' '--- ldap processes (cmdline/state/wchan) ---'
    for _p in /proc/[0-9]*/cmdline; do
        _cmd="$(tr '\0' ' ' <"${_p}" 2>/dev/null || true)"
        case "${_cmd}" in *ldapsearch*|*ldap_sync_serve*)
            _p="${_p%/cmdline}"
            _st="$(awk '/^State:/{print $2}' "${_p}/status" 2>/dev/null || true)"
            _wch="$(cat "${_p}/wchan" 2>/dev/null || true)"
            _ppid="$(awk '/^PPid:/{print $2}' "${_p}/status" 2>/dev/null || true)"
            printf 'pid %s ppid=%s state=%s wchan=%s :: %s\n' "${_p#/proc/}" "${_ppid:-?}" "${_st:-?}" "${_wch:-?}" "${_cmd}"
            printf '  fds: %s\n' "$(ls -l "${_p}/fd" 2>/dev/null | awk '/socket:|pipe:/{printf "%s ", $NF}' || true)"
            printf '  stack: %s\n' "$(tr '\n' ' ' <"${_p}/stack" 2>/dev/null || true)"
            # rchar growth with zero printed lines = bytes arrived from
            # the server but ldapsearch never wrote them out (userspace
            # buffering stdbuf cannot touch); static rchar = the server
            # truly sent nothing since establishment.
            _r1="$(awk '/^rchar:/{print $2}' "${_p}/io" 2>/dev/null || true)"
            sleep 3
            _r2="$(awk '/^rchar:/{print $2}' "${_p}/io" 2>/dev/null || true)"
            printf '  rchar: %s -> %s\n' "${_r1:-?}" "${_r2:-?}"
            _found=1
            ;;
        esac
    done
    (( _found == 1 )) || printf '<no ldap sync processes>\n'
    printf '%s\n' '--- tcp sockets (01=ESTABLISHED 02=SYN_SENT) ---'
    _tcp_tables="$(cat /proc/net/tcp 2>/dev/null; cat /proc/net/tcp6 2>/dev/null)"
    if [[ -z "${_tcp_tables}" ]]; then
        printf '<tcp tables unreadable or empty>\n'
    else
        # shellcheck disable=SC2002
        printf '%s\n' "${_tcp_tables}" | awk 'NR>1 && NF>=4 && $2 !~ /local/ {print $2, $3, $4}'
    fi
    printf '%s\n' '--- ss established (Send-Q/Recv-Q + timers; nonzero Recv-Q = server sent, client not reading) ---'
    ss -t -n -o state established 2>/dev/null || printf '<ss unavailable>\n'
    printf '%s\n' '--- ldap-subscribe err files ---'
    cat "${STATE_DIR}"/ldap-subscribe-*.err 2>/dev/null || printf '<unreadable>\n'
    printf '%s\n' '--- resubscribe fifos ---'
    ls -l "${STATE_DIR}/ldap-sync.req" 2>/dev/null || printf '<people fifo missing>\n'
    ls -l "${STATE_DIR}/ldap-sync-groups.req" 2>/dev/null || printf '<groups fifo missing>\n'
    printf '%s\n' '--- name resolution (hosts/resolv/nsswitch/getent) ---'
    grep -a . /etc/hosts 2>/dev/null | grep -aF "${WANT_FQDN:-nas.smoke.test}" || printf '<fqdn missing from /etc/hosts>\n'
    cat /etc/resolv.conf 2>/dev/null || printf '<no resolv.conf>\n'
    grep -a '^hosts:' /etc/nsswitch.conf 2>/dev/null || printf '<no nsswitch hosts line>\n'
    if command -v getent >/dev/null 2>&1; then
        timeout -k 2 5 getent hosts "${WANT_FQDN:-nas.smoke.test}" 2>&1 || printf '<getent failed or timed out>\n'
    else
        printf '<no getent>\n'
    fi
    printf '%s\n' '--- udp sockets ---'
    _udp_tables="$(cat /proc/net/udp 2>/dev/null; cat /proc/net/udp6 2>/dev/null)"
    if [[ -z "${_udp_tables}" ]]; then
        printf '<udp tables unreadable or empty>\n'
    else
        printf '%s\n' "${_udp_tables}" | awk 'NR>1 && NF>=4 && $2 !~ /local/ {print $2, $3, $4}'
    fi
    # On-hang probes (bounded, best-effort): is the directory answering
    # NEW connections while the stream sits silent? A working plain
    # search with a hung stream means the stream's own connection is
    # wedged (per-flow), not the server. A hung plain search means the
    # server stopped answering new LDAP ops after the preflight.
    printf '%s\n' '--- on-hang probes (bounded 8s) ---'
    if ( require_site; load_secrets; LDAPCONF="${STATE_DIR}/ldap.conf" \
        timeout -k 2 8 ldapsearch -x -D "${READER_DN}" -w "${LDAP_READ_PASS}" \
        -H "${LDAP_URI}" -LLL -o ldif-wrap=no -o nettimeout=5 -b "${PEOPLE}" -s one dn ) >/dev/null 2>&1; then
        printf 'PLAIN_DURING_HANG=ok\n'
    else
        printf 'PLAIN_DURING_HANG=failed\n'
    fi
    # No sync-control probes here, ever (see the function header): the
    # killed persist searches they leave behind wedge the directory
    # under diagnosis. The plain probe above is the only new LDAP
    # traffic in this dump.
    # Server side, read-only, via the operator proxy (best effort):
    # slapd's log tail plus its live thread/wchan/CPU and socket
    # tables, so the client's "connected but silent" can be told
    # apart as a spinning worker, a lock-blocked pool, or an op the
    # server never dispatched. Never opens LDAP traffic itself.
    printf '%s\n' '--- slapd log tail (via operator proxy) ---'
    if ! smoke_slapd_read slapdlogs; then
        printf '<slapd-logs unavailable>\n'
    fi
    printf '%s\n' '--- slapd threads/sockets (via operator proxy) ---'
    if ! smoke_slapd_read slapdstate; then
        printf '<slapd-state unavailable>\n'
    fi
    printf '%s\n' '--- end sync-state dump ---'
}
smoke_ldap_admin() { # $1 = add|modify|delete, $2 = LDIF/DN payload
    # The throwaway pod smoke pairs this with a host-side operator proxy
    # (it holds the throwaway admin password and runs ldapmodify/
    # ldapdelete in the LDAP container); Samba itself never receives the
    # admin credential. Requests/responses are atomic files in the shared
    # control directory.
    local op="$1" payload="$2" ctl token req tmp resp line rc _i
    ctl="${DXP4800_SAMBA_SMOKE_CTL_DIR:-}"
    [[ -n "${ctl}" && -d "${ctl}" ]] \
        || die "smoke: LDAP operator proxy dir is missing (set DXP4800_SAMBA_SMOKE_CTL_DIR)"
    token="smoke-$$-$(date +%s%N)-${RANDOM}"
    req="${ctl}/req-${op}-${token}"
    tmp="${ctl}/.req-${token}"
    printf '%s\n' "${payload}" >"${tmp}" || die "smoke: cannot write LDAP operator request"
    mv "${tmp}" "${req}" || die "smoke: cannot submit LDAP operator request"
    for _i in $(seq 1 300); do
        resp="${ctl}/resp-${op}-${token}"
        if [[ -f "${resp}" ]]; then
            line="$(head -n 1 "${resp}" 2>/dev/null || true)"
            if [[ "${line}" != rc=* ]]; then
                cat "${resp}" >&2
                rm -f "${resp}"
                die "smoke: LDAP operator ${op} returned a malformed response"
            fi
            rc="${line#rc=}"
            if [[ "${rc}" != "0" ]]; then
                cat "${resp}" >&2
                rm -f "${resp}"
                die "smoke: LDAP operator ${op} failed (rc=${rc})"
            fi
            rm -f "${resp}"
            return 0
        fi
        sleep 0.2
    done
    die "smoke: LDAP operator ${op} timed out (no response from host proxy)"
}

# Server-side introspection via the operator proxy (best effort,
# never dies): posts a slapdlogs/slapdstate request and prints the
# response body. The dump calls this while the subscription hangs, so
# slapd's own threads/sockets/log-tail land next to the client-side
# state. Bounded ~40s (same 0.2s step as the operator waits); returns
# 1 on any failure and prints nothing usable.
smoke_slapd_read() { # $1 = slapdlogs|slapdstate
    local op="$1" ctl token req tmp resp line _i
    ctl="${DXP4800_SAMBA_SMOKE_CTL_DIR:-}"
    [[ -n "${ctl}" && -d "${ctl}" ]] || return 1
    token="smoke-$$-$(date +%s%N)-${RANDOM}"
    req="${ctl}/req-${op}-${token}"
    tmp="${ctl}/.req-${token}"
    printf '%s\n' "${op}" >"${tmp}" || return 1
    mv "${tmp}" "${req}" || return 1
    for _i in $(seq 1 200); do
        resp="${ctl}/resp-${op}-${token}"
        if [[ -f "${resp}" ]]; then
            line="$(head -n 1 "${resp}" 2>/dev/null || true)"
            if [[ "${line}" != rc=0 ]]; then
                cat "${resp}" >&2 || true
                rm -f "${resp}"
                return 1
            fi
            tail -n +2 "${resp}" 2>/dev/null || true
            rm -f "${resp}"
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# NAS-83: children fork asynchronously after `&`: the first pgrep can
# run before the child exists and report empty. Retry briefly
# (bounded, same 0.2s step as the neighboring waits) so a slow fork
# cannot flake the topology proof; a truly missing child still fails
# loud at the deadline. Echoes the child pid.
wait_for_pgid_child() { # $1 = parent pid (own pgid)
    local parent="$1" child="" _i
    for _i in $(seq 1 25); do
        child="$(pgrep -P "${parent}" 2>/dev/null | head -n 1 || true)"
        [[ -n "${child}" ]] && { printf '%s\n' "${child}"; return 0; }
        sleep 0.2
    done
    return 1
}

# CTDB blue/green script contract fixture (runs inside the throwaway smoke
# container): PNN order stability, per-generation state separation, the
# explicit smb.conf/tunables opt-ins, expected-node-count mismatch
# rejection, and the fence stopping the passdb sync loop.
smoke_ctdb_contract_checks() { # $1 = tmp dir
    local tmp="$1" base out cfg20 cfg21 ip fakebin syncpid dead
    local orig="${tmp}/orig-ctdb"
    # Establish the production globals (validate_ctdb_ip, CONFIGURED_NODES,
    # STATE_DIR/CTDB_BASE...) in this shell; run_member ran in a child.
    require_site
    mkdir -p "${orig}"
    for _f in ctdb.conf nodes ctdb.tunables; do
        [[ -e "/etc/ctdb/${_f}" ]] && cp -a "/etc/ctdb/${_f}" "${orig}/${_f}"
    done

    log "smoke: entering CTDB contract checks"
    # DIAGNOSTIC (exit-143 chase): trace every command through the
    # historical death window (sections 1-3). A short-lived in-container
    # killer would appear here with its arguments; a clean trace ending in
    # SIGTERM proves the killer is outside the container.
    set -x
    # DIAGNOSTIC-TRACE-ON (moved): kept on through the gate tests below.
    # 1) PNN order: peers file order first (never sorted), then configured,
    # then self, deduplicated while preserving first occurrence.
    base="${tmp}/ctdb-order"
    mkdir -p "${base}/ctdb"
    printf '10.89.200.30\n10.89.200.10\n' >"${base}/ctdb/peers"
    out="$(CTDB_BASE="${base}/ctdb"
        CTDB_CONFIGURED_NODES=("10.89.200.20" "10.89.200.30")
        CTDB_SELF_IP="10.89.200.20"
        desired_ctdb_nodes)"
    [[ "${out}" == $'10.89.200.30\n10.89.200.10\n10.89.200.20' ]] \
        || die "smoke: desired_ctdb_nodes reordered/dropped peers (${out//$'\n'/,})"

    # 1b) Rollback-retry order: a middle tombstone keeps its PNN slot
    # position (never hoisted first), so a retry newcomer deriving its
    # list after a rollback agrees with the survivor. Hoisting renumbered
    # every later node and split-brained the retry join.
    printf '10.89.200.11\n# 10.89.200.12\n10.89.200.13\n' >"${base}/ctdb/peers"
    out="$(CTDB_BASE="${base}/ctdb"
        CTDB_CONFIGURED_NODES=()
        CTDB_SELF_IP="10.89.200.13"
        desired_ctdb_nodes)"
    [[ "${out}" == $'10.89.200.11\n# 10.89.200.12\n10.89.200.13' ]] \
        || die "smoke: desired_ctdb_nodes hoisted the retry tombstone (${out//$'\n'/,})"
    log "smoke: contract checks PNN order proven"

    # 2) Both-generation state separation + stable shared nodes file.
    base="${tmp}/ctdb-state"
    mkdir -p "${base}/ctdb"
    printf '10.89.200.20\n10.89.200.21\n' >"${base}/ctdb/peers"
    for ip in 10.89.200.20 10.89.200.21; do
        (
            CTDB_BASE="${base}/ctdb"
            CTDB_GEN_ID="${ip}"
            CTDB_GEN_DIR="${base}/ctdb/nodes/${ip}"
            CTDB_SELF_IP="${ip}"
            CTDB_CONFIGURED_NODES=()
            write_ctdb_config
        ) || die "smoke: write_ctdb_config failed for generation ${ip}"
        [[ "$(cat /etc/ctdb/nodes)" == $'10.89.200.20\n10.89.200.21' ]] \
            || die "smoke: /etc/ctdb/nodes order changed for generation ${ip}"
        for _d in private persistent state volatile; do
            [[ -d "${base}/ctdb/nodes/${ip}/${_d}" ]] \
                || die "smoke: generation ${ip} missing CTDB dir ${_d}"
        done
        grep -q "^ node address = ${ip}$" /etc/ctdb/ctdb.conf \
            || die "smoke: ctdb.conf lacks node address for ${ip}"
        grep -q "^ persistent database directory = ${base}/ctdb/nodes/${ip}/persistent$" /etc/ctdb/ctdb.conf \
            || die "smoke: ctdb.conf persistent dir not per-generation for ${ip}"
        if grep -q 'unsafe cluster upgrade' /etc/ctdb/ctdb.conf; then
            die "smoke: allow unsafe cluster upgrade must be in smb.conf [global], not ctdb.conf"
        fi
        [[ "$(cat /etc/ctdb/ctdb.tunables)" == "AllowMixedVersions=1" ]] \
            || die "smoke: ctdb.tunables missing AllowMixedVersions=1"
        cp -a /etc/ctdb/ctdb.conf "${tmp}/ctdb-${ip}.conf"
    done
    cfg20="$(cat "${tmp}/ctdb-10.89.200.20.conf")"
    cfg21="$(cat "${tmp}/ctdb-10.89.200.21.conf")"
    [[ "${cfg20}" != "${cfg21}" ]] \
        || die "smoke: generation ctdb.conf files are identical"
    grep -Eq '^[[:space:]]+allow unsafe cluster upgrade = true$' "${SMB_CONF}" \
        || die "smoke: production smb.conf lacks allow unsafe cluster upgrade = true"
    log "smoke: contract checks state separation proven"

    # 3) Node slot/active mismatch is loud; matching counts succeed.
    # ctdbd counts `# ip` tombstones as deleted slots, so the gate
    # compares slots (Number of nodes leading count vs every nodes-file
    # line) and the live set (Size vs active lines) separately.
    printf '10.89.200.20\n10.89.200.21\n' >/etc/ctdb/nodes
    fakebin="${tmp}/fake-ctdb-bin"
    mkdir -p "${fakebin}"
    cat >"${fakebin}/pgrep" <<'PGREP_EOF'
#!/usr/bin/env bash
exit 1
PGREP_EOF
    cat >"${fakebin}/ctdbd" <<'CTDBD_EOF'
#!/usr/bin/env bash
exit 0
CTDBD_EOF
    cat >"${fakebin}/ctdb" <<'CTDB_EOF'
#!/usr/bin/env bash
case "${1:-}" in
    status) printf 'Number of nodes:%s\nSize:%s\nRecovery mode:NORMAL (0)\n' "${FAKE_CTDB_NODES:-1}" "${FAKE_CTDB_SIZE:-1}" ;;
    getvar) printf 'AllowMixedVersions = 1\n' ;;
    setvar) exit 0 ;;
    *) exit 1 ;;
esac
CTDB_EOF
    chmod 0755 "${fakebin}/pgrep" "${fakebin}/ctdbd" "${fakebin}/ctdb"
    if ( PATH="${fakebin}:${PATH}" FAKE_CTDB_NODES=1 FAKE_CTDB_SIZE=1 \
        CTDB_GEN_ID="10.89.200.20" CTDB_GEN_DIR="${tmp}/ctdb-mismatch" \
        CTDB_SELF_IP="10.89.200.20" start_ctdbd ) \
        >"${tmp}/ctdb-mismatch.out" 2>&1; then
        die "smoke: start_ctdbd accepted ctdb status node slots != /etc/ctdb/nodes"
    fi
    grep -q 'differ from /etc/ctdb/nodes' "${tmp}/ctdb-mismatch.out" \
        || { cat "${tmp}/ctdb-mismatch.out" >&2; die "smoke: node-slot mismatch failed for the wrong reason"; }
    if ! ( PATH="${fakebin}:${PATH}" FAKE_CTDB_NODES=2 FAKE_CTDB_SIZE=2 \
        CTDB_GEN_ID="10.89.200.20" CTDB_GEN_DIR="${tmp}/ctdb-match" \
        CTDB_SELF_IP="10.89.200.20" start_ctdbd ) \
        >"${tmp}/ctdb-match.out" 2>&1; then
        cat "${tmp}/ctdb-match.out" >&2
        die "smoke: start_ctdbd rejected matching ctdb status node slots"
    fi
    grep -q 'ctdbd started (slots=2 active=2:' "${tmp}/ctdb-match.out" \
        || { cat "${tmp}/ctdb-match.out" >&2; die "smoke: matching node-slot start lacked readback log"; }
    # 3b) Tombstone file from a second switch: the `# ip` line is a
    # deleted slot (real gen3 status shape), so slots=3/active=2 must
    # start. The pre-tombstone gate died here and bricked the switch.
    printf '# 10.89.200.19\n10.89.200.20\n10.89.200.21\n' >/etc/ctdb/nodes
    if ! ( PATH="${fakebin}:${PATH}" FAKE_CTDB_NODES='3 (including 1 deleted nodes)' FAKE_CTDB_SIZE=2 \
        CTDB_GEN_ID="10.89.200.21" CTDB_GEN_DIR="${tmp}/ctdb-tombstone" \
        CTDB_SELF_IP="10.89.200.21" start_ctdbd ) \
        >"${tmp}/ctdb-tombstone.out" 2>&1; then
        cat "${tmp}/ctdb-tombstone.out" >&2
        die "smoke: start_ctdbd rejected tombstone node slots (second-switch shape)"
    fi
    grep -q 'ctdbd started (slots=3 active=2:' "${tmp}/ctdb-tombstone.out" \
        || { cat "${tmp}/ctdb-tombstone.out" >&2; die "smoke: tombstone start lacked readback log"; }
    # 3c) Live set smaller than the file's active lines is loud (a peer
    # the file declares is missing from the daemon's view).
    if ( PATH="${fakebin}:${PATH}" FAKE_CTDB_NODES='3 (including 1 deleted nodes)' FAKE_CTDB_SIZE=1 \
        CTDB_GEN_ID="10.89.200.21" CTDB_GEN_DIR="${tmp}/ctdb-partial" \
        CTDB_SELF_IP="10.89.200.21" start_ctdbd ) \
        >"${tmp}/ctdb-partial.out" 2>&1; then
        die "smoke: start_ctdbd accepted a partial live set (Size < active lines)"
    fi
    grep -q 'active nodes.*differ from /etc/ctdb/nodes active lines' "${tmp}/ctdb-partial.out" \
        || { cat "${tmp}/ctdb-partial.out" >&2; die "smoke: partial live set failed for the wrong reason"; }

    # 4) Fence stops the subscribed passdb sync loop and sets the fence flag.
    fakebin="${tmp}/fake-fence-bin"
    mkdir -p "${fakebin}" "${tmp}/ctdb-fence"
    cat >"${fakebin}/pkill" <<PKILL_EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${tmp}/fence-pkill.log"
exit 0
PKILL_EOF
    chmod 0755 "${fakebin}/pkill"
    # Thirteenth-review finding 4: the product stop-readback queries
    # `pgrep -x <writer>`, so the fixture pgrep must answer for the
    # SCOPE of this cell — exactly like 4h (empty pgrep) and 4i
    # (standin oracle) already do. No in-scope writer exists here (the
    # sync standin is a sleep, and the smoke's own production smbd is
    # deliberately out of scope — the stubbed pkill must never touch
    # it), so writer-name queries report absent while every other query
    # delegates to the real pgrep. Without this scope the readback
    # would (correctly, per F4) refuse the fence on the live
    # production smbd and this cell could never pass.
    _real_pgrep_4="$(command -v pgrep)"
    [[ -n "${_real_pgrep_4}" ]] || die "smoke: no real pgrep for the scoped cell-4 fixture"
    cat >"${fakebin}/pgrep" <<PGREP_EOF
#!/usr/bin/env bash
if [[ "\$1" == -x ]]; then
  case "\${2:-}" in
    smbd|smbpasswd|pdbedit|ldapsearch) exit 1 ;;
  esac
fi
exec "${_real_pgrep_4}" "\$@"
PGREP_EOF
    chmod 0755 "${fakebin}/pgrep"
    # The production smbd this fixture protects: it must still be alive
    # after both fence runs below (4 and 4b).
    _4_prod_smbd="$(pgrep -x smbd 2>/dev/null | head -n 1 || true)"
    [[ -n "${_4_prod_smbd}" ]] || die "smoke: no production smbd to protect in cell 4"
    sleep 60 &
    syncpid=$!
    printf '%s\n' "${syncpid}" >"${tmp}/ctdb-fence/sync-loop.pid"
    ( PATH="${fakebin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-fence" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-fence/fenced" fence_local_samba_writes )
    dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${syncpid}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${syncpid}/stat" 2>/dev/null || true)" == "Z" ]]; then
            dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${dead}" == "1" ]] \
        || die "smoke: fence did not terminate the subscribed passdb sync loop"
    wait "${syncpid}" 2>/dev/null || true
    [[ -e "${tmp}/ctdb-fence/fenced" ]] \
        || die "smoke: fence did not write the fence flag"
    grep -q -- '-TERM -x smbd' "${tmp}/fence-pkill.log" \
        || die "smoke: fence did not signal smbd"
    kill -0 "${_4_prod_smbd}" 2>/dev/null \
        || die "smoke: cell-4 fence signalled the smoke's own production smbd"
    # 4b) Fence stops the whole sync process group INCLUDING timeout-wrapped
    # writer children: production runs every passdb/LDAP writer under
    # `timeout --foreground`, so the writers stay in the loop's group (a
    # bare GNU timeout would move them to a new pgid where the group kill
    # cannot reach them). The fixture reproduces the production topology
    # exactly — loop (own pgid) running a foreground `timeout
    # --foreground` writer — and then requires the topology proof (child
    # shares the loop pgid; a bare-timeout child would not) plus the death
    # of every member. Killing the parent PID alone would orphan the child
    # and let it keep writing passdb after lock loss.
    mkdir -p "${tmp}/ctdb-fence2"
    set -m
    ( timeout --foreground -k 5 300 sleep 300 ) &
    _fence2_pgid=$!
    set +m
    printf '%s\n' "${_fence2_pgid}" >"${tmp}/ctdb-fence2/sync-loop.pid"
    _fence2_child="$(wait_for_pgid_child "${_fence2_pgid}" || true)"
    [[ -n "${_fence2_child}" ]] \
        || die "smoke: sync loop test topology produced no writer child"
    # /proc/PID/stat field 5 is the process group: the writer child must
    # share the loop's group (the --foreground form), otherwise the group
    # kill below proves nothing about the production topology.
    [[ "$(awk '{print $5}' "/proc/${_fence2_child}/stat" 2>/dev/null || true)" == "${_fence2_pgid}" ]] \
        || die "smoke: writer child escaped to its own pgid (bare-timeout topology)"
    ( PATH="${fakebin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-fence2" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced" fence_local_samba_writes )
    for _p in "${_fence2_pgid}" "${_fence2_child}"; do
        dead=0
        for _try in $(seq 1 40); do
            if [[ ! -e "/proc/${_p}" ]] \
                || [[ "$(awk '{print $3}' "/proc/${_p}/stat" 2>/dev/null || true)" == "Z" ]]; then
                dead=1
                break
            fi
            sleep 0.1
        done
        [[ "${dead}" == "1" ]] \
            || die "smoke: fence left a sync process-group member alive (${_p})"
    done
    wait "${_fence2_pgid}" 2>/dev/null || true
    kill -0 "${_4_prod_smbd}" 2>/dev/null \
        || die "smoke: cell-4b fence signalled the smoke's own production smbd"
    # 4c) The startup gate refuses the first passdb write without a
    # responsive cluster lock, and passes when ctdbd answers.
    gatebin="${tmp}/fake-gate-bin"
    mkdir -p "${gatebin}"
    printf '#!/usr/bin/env bash\nexit 1\n' >"${gatebin}/pgrep"
    printf '#!/usr/bin/env bash\nexit 0\n' >"${gatebin}/ctdb"
    # Fixture-clock fast-forward: the gate's 60-iteration patience loop
    # (production B1-restart tolerance, default unchanged) would burn 60s
    # of wall time in every refusal test below (4d/4f/4g) and blow the
    # smoke's 300s harness budget (exit 143). The loop still runs all 60
    # iterations against the fake status — only the wall clock is
    # collapsed — so the refusal verdict, loudness, and flag-kept
    # assertions below prove the same path.
    printf '#!/usr/bin/env bash\nexit 0\n' >"${gatebin}/sleep"
    chmod 0755 "${gatebin}/pgrep" "${gatebin}/ctdb" "${gatebin}/sleep"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-missing" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        && die "smoke: startup gate passed without ctdbd"
    grep -q "refusing to write without the cluster lock" <<<"${out}" \
        || die "smoke: startup gate refusal was not loud: ${out}"
    printf '#!/usr/bin/env bash\nexit 0\n' >"${gatebin}/pgrep"
    printf '#!/usr/bin/env bash\nexit 1\n' >"${gatebin}/ctdb"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-missing" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        && die "smoke: startup gate passed with failing ctdb status"
    grep -q "refusing to write without the cluster lock" <<<"${out}" \
        || die "smoke: startup gate refusal was not loud: ${out}"
    printf '#!/usr/bin/env bash\nexit 0\n' >"${gatebin}/ctdb"
    PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-missing" \
        require_ctdb_lock_for_first_sync \
        || die "smoke: startup gate refused a responsive cluster lock"
    # 4d) A fence flag left by a previous lock-loss fence refuses startup:
    # a fenced generation comes back only via a fresh switch, never by
    # silently resuming writes on restart.
    : >"${tmp}/ctdb-fence2/fenced-present"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-present" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        && die "smoke: startup gate passed with a fence flag present"
    grep -q "fresh switch" <<<"${out}" \
        || die "smoke: startup gate fence refusal was not loud: ${out}"
    # 4e) Ninth-review finding 2: a fence flag HAS a documented way back.
    # When the cluster reads fully healthy, the gate clears the flag
    # loudly (audit copy kept) and proceeds — same-IP restart,
    # rollback-to-fenced-old, and same-IP retry all re-enter through
    # this gate, so the clear condition decides every cell.
    printf '#!/usr/bin/env bash\nexit 0\n' >"${gatebin}/pgrep"
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 OK\\nSize:2\\nRecovery mode:NORMAL\\nThe cluster is healthy\\n"\n' >"${gatebin}/ctdb"
    : >"${tmp}/ctdb-fence2/fenced-clearable"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-clearable" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        || die "smoke: startup gate refused a fence flag under a fully-healthy cluster: ${out}"
    grep -q "fence flag cleared after fully-healthy cluster readback" <<<"${out}" \
        || die "smoke: healthy-cluster fence clear was not loud: ${out}"
    if [[ -e "${tmp}/ctdb-fence2/fenced-clearable" ]]; then
        die "smoke: cleared fence flag must be retired"
    fi
    [[ -n "$(ls "${tmp}"/ctdb-fence2/fenced-clearable.cleared.* 2>/dev/null)" ]] \
        || die "smoke: cleared fence flag must keep an audit copy"
    # 4f) The same flag with an unhealthy cluster still refuses loudly
    # and the flag is kept (no unconditional clear).
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\nSize:1\\nRecovery mode:NORMAL\\nNode:0:0.0.0.0:UNHEALTHY\\n"\n' >"${gatebin}/ctdb"
    : >"${tmp}/ctdb-fence2/fenced-stays"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-stays" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        && die "smoke: startup gate passed a fence flag under an unhealthy cluster"
    grep -q "fresh switch" <<<"${out}" \
        || die "smoke: unhealthy-cluster fence refusal was not loud: ${out}"
    if [[ ! -e "${tmp}/ctdb-fence2/fenced-stays" ]]; then
        die "smoke: refused fence flag must be kept (never cleared blind)"
    fi
    # 4g) Tenth-review finding 2: a cluster mid-merge (Recovery mode
    # RECOVERY, both nodes answering OK) is NOT fully healthy — the
    # flag stays and startup refuses loudly instead of clearing
    # mid-recovery and running the first passdb sync too early.
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 OK\\nSize:2\\nRecovery mode:RECOVERY\\nThe cluster is unhealthy\\n"\n' >"${gatebin}/ctdb"
    : >"${tmp}/ctdb-fence2/fenced-recovering"
    out="$(PATH="${gatebin}:${PATH}" CTDB_FENCE_FLAG="${tmp}/ctdb-fence2/fenced-recovering" \
        require_ctdb_lock_for_first_sync 2>&1)" \
        && die "smoke: startup gate cleared a fence flag during recovery"
    grep -q "fresh switch" <<<"${out}" \
        || die "smoke: recovery-time fence refusal was not loud: ${out}"
    if [[ ! -e "${tmp}/ctdb-fence2/fenced-recovering" ]]; then
        die "smoke: recovery-time refused fence flag must be kept (never cleared mid-merge)"
    fi
    # 4h) Tenth-review finding 5: the supervisor backstop fences the
    # ctdbd-alive-but-degraded cell (smbd exits against a partitioned
    # cluster outside a switch overlap), preserves a healthy smbd death
    # without fencing (abort/rollback path), and never reports success
    # after fencing even when smbd itself exited 0.
    # DIAGNOSTIC-TRACE-OFF: gate-test trace window ends here.
    set +x
    supbin="${tmp}/fake-sup-bin"
    mkdir -p "${supbin}"
    printf '#!/usr/bin/env bash\nexit 0\n' >"${supbin}/pgrep"
    chmod 0755 "${supbin}/pgrep"
    # The supervisor fence below must never signal the smoke's own
    # production smbd: record the live smbd pid first, stub pkill in the
    # fixture bin (calls are logged so the test still proves the fence
    # engaged its smbd stop), and assert liveness afterwards.
    _prod_smbd="$(pgrep -x smbd 2>/dev/null | head -n 1)"
    [[ -n "${_prod_smbd}" ]] || die "smoke: no production smbd to protect before the supervisor fence test"
    cat >"${supbin}/pkill" <<PKILL_EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${tmp}/sup-pkill.log"
exit 0
PKILL_EOF
    chmod 0755 "${supbin}/pkill"
    (exit 0) &
    _dead_smbd=$!
    wait "${_dead_smbd}" 2>/dev/null || true
    # UNHEALTHY, no overlap: fence, flag, loud non-zero (rc 0 is not success).
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 DISCONNECTED\\nSize:1\\nRecovery mode:NORMAL\\nThe cluster is unhealthy\\n"\n' >"${supbin}/ctdb"
    chmod 0755 "${supbin}/ctdb"
    mkdir -p "${tmp}/ctdb-sup-unhealthy"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-unhealthy" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-unhealthy/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 0 2>&1)" \
        && die "smoke: supervisor backstop passed a degraded-cluster smbd death"
    grep -q "fencing local writes" <<<"${out}" \
        || die "smoke: degraded-cluster fence was not loud: ${out}"
    grep -q "refusing success terminal" <<<"${out}" \
        || die "smoke: fenced exit must refuse success terminal: ${out}"
    [[ -e "${tmp}/ctdb-sup-unhealthy/fenced" ]] \
        || die "smoke: degraded-cluster smbd death must set the fence flag"
    grep -q -- "smbd" "${tmp}/sup-pkill.log" \
        || die "smoke: degraded-cluster fence never attempted its smbd stop"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: supervisor fence signalled the smoke's own production smbd"
    # Healthy cluster: no fence, smbd rc propagates unchanged.
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 OK\\nSize:2\\nRecovery mode:NORMAL\\nThe cluster is healthy\\n"\n' >"${supbin}/ctdb"
    mkdir -p "${tmp}/ctdb-sup-healthy"
    if PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-healthy" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-healthy/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 3 >"${tmp}/ctdb-sup-healthy.out" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    out="$(cat "${tmp}/ctdb-sup-healthy.out" 2>/dev/null || true)"
    [[ "${rc}" == "3" ]] \
        || die "smoke: healthy smbd death must propagate smbd rc (got ${rc}): ${out}"
    [[ ! -e "${tmp}/ctdb-sup-healthy/fenced" ]] \
        || die "smoke: healthy smbd death must not set the fence flag"
    # ctdbd gone with smbd rc 0: fence and refuse success (fail-before:
    # the old hook fenced but returned smbd rc 0, a silent success).
    printf '#!/usr/bin/env bash\nexit 1\n' >"${supbin}/pgrep"
    mkdir -p "${tmp}/ctdb-sup-gone"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-gone" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-gone/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 0 2>&1)" \
        && die "smoke: supervisor backstop passed a ctdbd-gone smbd death with rc 0"
    [[ -e "${tmp}/ctdb-sup-gone/fenced" ]] \
        || die "smoke: ctdbd-gone smbd death must set the fence flag"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: ctdbd-gone fence signalled the smoke's own production smbd"
    # Eleventh-review finding 5: a status that cannot be READ (timeout /
    # failure / empty output) and a RECOVERY-only status (no degraded
    # word, merge still in flight) are both unproven lock states —
    # smbd rc 0 must still fence, flag, and refuse success. Fail-before:
    # the old grep-only condition fenced neither cell and returned
    # smbd rc 0 as success.
    printf '#!/usr/bin/env bash\nexit 0\n' >"${supbin}/pgrep"
    chmod 0755 "${supbin}/pgrep"
    printf '#!/usr/bin/env bash\nexit 1\n' >"${supbin}/ctdb"
    chmod 0755 "${supbin}/ctdb"
    mkdir -p "${tmp}/ctdb-sup-nostatus"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-nostatus" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-nostatus/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 0 2>&1)" \
        && die "smoke: supervisor backstop passed an unreadable-status smbd death with rc 0"
    grep -q "ctdb status unreachable" <<<"${out}" \
        || die "smoke: unreachable-status fence was not loud about its reason: ${out}"
    grep -q "refusing success terminal" <<<"${out}" \
        || die "smoke: unreachable-status fenced exit must refuse success terminal: ${out}"
    [[ -e "${tmp}/ctdb-sup-nostatus/fenced" ]] \
        || die "smoke: unreadable-status smbd death must set the fence flag"
    printf '#!/usr/bin/env bash\nexit 0\n' >"${supbin}/ctdb"
    chmod 0755 "${supbin}/ctdb"
    mkdir -p "${tmp}/ctdb-sup-empty"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-empty" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-empty/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 0 2>&1)" \
        && die "smoke: supervisor backstop passed an empty-status smbd death with rc 0"
    grep -q "status unreadable" <<<"${out}" \
        || die "smoke: empty-status fence was not loud about its reason: ${out}"
    [[ -e "${tmp}/ctdb-sup-empty/fenced" ]] \
        || die "smoke: empty-status smbd death must set the fence flag"
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 OK\\nSize:2\\nRecovery mode:RECOVERY\\n"\n' >"${supbin}/ctdb"
    chmod 0755 "${supbin}/ctdb"
    mkdir -p "${tmp}/ctdb-sup-recovery"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-recovery" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-recovery/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 0 2>&1)" \
        && die "smoke: supervisor backstop passed a RECOVERY-mode smbd death with rc 0"
    grep -q "still merging" <<<"${out}" \
        || die "smoke: RECOVERY-mode fence was not loud about its reason: ${out}"
    grep -q "refusing success terminal" <<<"${out}" \
        || die "smoke: RECOVERY-mode fenced exit must refuse success terminal: ${out}"
    [[ -e "${tmp}/ctdb-sup-recovery/fenced" ]] \
        || die "smoke: RECOVERY-mode smbd death must set the fence flag"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: finding-5 fence cells signalled the smoke's own production smbd"
    # Switch overlap suppresses the UNHEALTHY fence (the join may read
    # UNHEALTHY while settling): no flag, rc propagates.
    printf '#!/usr/bin/env bash\nexit 0\n' >"${supbin}/pgrep"
    printf '#!/usr/bin/env bash\nprintf "Number of nodes:2\\npnn:0 10.89.200.20 OK (THIS NODE)\\npnn:1 10.89.200.21 DISCONNECTED\\nSize:1\\nRecovery mode:NORMAL\\nThe cluster is unhealthy\\n"\n' >"${supbin}/ctdb"
    _ovbase="${tmp}/ctdb-sup-overlap"
    mkdir -p "${_ovbase}/ctdb" "${tmp}/ctdb-sup-ov"
    printf '%s 10.89.200.20 10.89.200.21\n' "$(date +%s)" >"${_ovbase}/ctdb/switch_active"
    if PATH="${supbin}:${PATH}" CTDB_BASE="${_ovbase}/ctdb" CTDB_GEN_ID=10.89.200.20 \
        CTDB_GEN_DIR="${tmp}/ctdb-sup-ov" CTDB_FENCE_FLAG="${tmp}/ctdb-sup-ov/fenced" \
        supervise_smbd_exit "${_dead_smbd}" 5 >"${tmp}/ctdb-sup-ov.out" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    out="$(cat "${tmp}/ctdb-sup-ov.out" 2>/dev/null || true)"
    [[ "${rc}" == "5" ]] \
        || die "smoke: overlap smbd death must propagate smbd rc (got ${rc}): ${out}"
    [[ ! -e "${tmp}/ctdb-sup-ov/fenced" ]] \
        || die "smoke: overlap smbd death must not set the fence flag"
    # 4i) Tenth-review finding 5: a fence that cannot record itself is
    # loud, never swallowed. A directory at the flag path fails the
    # write, so fence_local_samba_writes must die instead of fencing
    # silently (fail-before: the old `|| true` swallowed it).
    mkdir -p "${tmp}/ctdb-sup-nodir/fenced"
    # Eleventh-review finding 1: the loud exit must still leave the
    # writers stopped, so run a sync-loop writer under the failing fence.
    sleep 60 &
    _4i_sync=$!
    printf '%s\n' "${_4i_sync}" >"${tmp}/ctdb-sup-nodir/sync-loop.pid"
    # Twelfth-review finding 2: 4i must also read back the smbd stop, not
    # just the sync-writer stop. The fence's `pkill -x smbd` stays
    # stub-shadowed (the production smbd must survive this cell), but the
    # stub now resolves the exact name FOR REAL and delivers ONLY to a
    # recorded standin pid — never to production. The standin is a copied
    # sleep binary executed as `smbd`, so its comm really is `smbd`
    # (read back from /proc/PID/comm before the fence): the logged
    # `-x smbd` argv would match it under a real pkill too.
    mkdir -p "${tmp}/smbd-standin"
    cp "$(command -v sleep)" "${tmp}/smbd-standin/smbd"
    "${tmp}/smbd-standin/smbd" 60 &
    _4i_smbd=$!
    [[ "$(cat "/proc/${_4i_smbd}/comm" 2>/dev/null || true)" == "smbd" ]] \
        || die "smoke: smbd standin does not read back as comm=smbd"
    printf '%s\n' "${_4i_smbd}" >"${tmp}/standin-smbd.pid"
    _4i_real_pgrep="$(command -v pgrep)"
    [[ -n "${_4i_real_pgrep}" ]] || die "smoke: no real pgrep for the scoped 4i pkill stub"
    # Thirteenth-review finding 4 oracle: the product stop-readback
    # queries pgrep -x <writer>. The fixture pgrep must answer truthfully
    # from the recorded standin pids (kill -0 plus the zombie check on the
    # real processes), never from host-namespace matches and never empty
    # by default — otherwise the readback would pass vacuously on the
    # success cell or miss a real survivor on the pkill-failure cell.
    # (Unrecorded writer names report absent: none is ever started here.)
    _4i_saved_pgrep="$(cat "${supbin}/pgrep")"
    cat >"${supbin}/pgrep" <<PGREP_EOF
#!/usr/bin/env bash
# 4i oracle: report the recorded smbd standin iff it is really alive
# (non-zombie). Mirrors real pgrep exit semantics: 0 with output,
# 1 without. Inner $ are backslash-escaped: only ${tmp} expands at
# generation time (outer scope); everything else belongs to the stub.
_found=0
if [[ "\$1" == -x && "\${2:-}" == smbd ]]; then
    _o="\$(cat "${tmp}/standin-smbd.pid" 2>/dev/null || true)"
    if [[ "\${_o}" =~ ^[0-9]+$ ]] && kill -0 "\${_o}" 2>/dev/null && [[ -e "/proc/\${_o}/stat" ]]; then
        _r="\$(cat "/proc/\${_o}/stat" 2>/dev/null || true)"
        _r="\${_r##*) }"
        if [[ "\${_r%% *}" != "Z" && "\${_r%% *}" != "X" ]]; then
            printf '%s\n' "\${_o}"
            _found=1
        fi
    fi
fi
if (( _found )); then
    exit 0
else
    exit 1
fi
PGREP_EOF
    chmod 0755 "${supbin}/pgrep"
    cat >"${supbin}/pkill" <<PKILL_EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${tmp}/sup-pkill.log"
# Scoped 4i delivery: resolve exact names with the REAL pgrep and signal
# only the recorded standin pid. Production smbd (a different pid, and
# its children) is never touched.
_spid="\$(cat "${tmp}/standin-smbd.pid" 2>/dev/null || true)"
if [[ "\${_spid}" =~ ^[0-9]+\$ && "\$*" == *"-x"* ]]; then
  _nm=""; _sig="TERM"; _next=0
  for _a in "\$@"; do
    if (( _next )); then _nm="\${_a}"; _next=0
    elif [[ "\${_a}" == "-x" ]]; then _next=1
    elif [[ "\${_a}" =~ ^-[A-Z]+\$ ]]; then _sig="\${_a#-}"
    fi
  done
  if [[ -n "\${_nm}" ]] && "${_4i_real_pgrep}" -x "\${_nm}" 2>/dev/null | grep -qx "\${_spid}"; then
    kill "-\${_sig}" "\${_spid}" 2>/dev/null || true
  fi
fi
exit 0
PKILL_EOF
    chmod 0755 "${supbin}/pkill"
    _4i_pkills_before="$(wc -l <"${tmp}/sup-pkill.log")"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-nodir" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-nodir/fenced" \
        fence_local_samba_writes 2>&1)" \
        && die "smoke: fence passed with an unwritable flag path"
    grep -q "cannot write the fence flag" <<<"${out}" \
        || die "smoke: unwritable-flag fence failure was not loud: ${out}"
    _4i_dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${_4i_sync}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${_4i_sync}/stat" 2>/dev/null || true)" == "Z" ]]; then
            _4i_dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${_4i_dead}" == "1" ]] \
        || die "smoke: unwritable-flag fence died loud but left the sync writer running"
    wait "${_4i_sync}" 2>/dev/null || true
    # The smbd standin must be dead too — read back from /proc, not from
    # the stub log. The fence's exact-name stop for THIS cell is proven
    # by the new stub-log lines (not the earlier 4h entries).
    _4i_smbd_dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${_4i_smbd}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${_4i_smbd}/stat" 2>/dev/null || true)" == "Z" ]]; then
            _4i_smbd_dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${_4i_smbd_dead}" == "1" ]] \
        || die "smoke: unwritable-flag fence died loud but left the smbd standin running"
    grep -q -- "-x smbd" < <(sed -n "$((_4i_pkills_before + 1)),\$p" "${tmp}/sup-pkill.log") \
        || die "smoke: 4i fence never issued its exact-name smbd stop"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: 4i fence signalled the smoke's own production smbd"
    [[ ! -f "${tmp}/ctdb-sup-nodir/fenced" ]] \
        || die "smoke: unwritable-flag fence must not record a flag"
    wait "${_4i_smbd}" 2>/dev/null || true
    # Thirteenth-review finding 4, mkdir-failure cell: the generation dir
    # itself is unusable (a file blocks it), so no pid file can exist —
    # but the dir-independent smbd stop must still run before the loud
    # mkdir death. Fail-before: the old order died at mkdir before any
    # stop. The sync standin is deliberately absent here: without a pid
    # record the fence cannot address a plain sleep, and the writer-name
    # kills must never match arbitrary sleeps (documented limit: the
    # readback polices recorded pids and writer names only).
    : >"${tmp}/ctdb-sup-nomkdir"
    "${tmp}/smbd-standin/smbd" 60 &
    _4i_smbd_b=$!
    printf '%s\n' "${_4i_smbd_b}" >"${tmp}/standin-smbd.pid"
    _4i_pkills_before_b="$(wc -l <"${tmp}/sup-pkill.log")"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-nomkdir" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-nomkdir/fenced" \
        fence_local_samba_writes 2>&1)" \
        && die "smoke: fence passed with an unusable generation dir"
    grep -q "cannot create its generation dir" <<<"${out}" \
        || die "smoke: mkdir-failure fence death was not loud: ${out}"
    _4i_smbd_b_dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${_4i_smbd_b}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${_4i_smbd_b}/stat" 2>/dev/null || true)" == "Z" ]]; then
            _4i_smbd_b_dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${_4i_smbd_b_dead}" == "1" ]] \
        || die "smoke: mkdir-failure fence died loud but never stopped smbd (stops must precede the mkdir gate)"
    grep -q -- "-x smbd" < <(sed -n "$((_4i_pkills_before_b + 1)),\$p" "${tmp}/sup-pkill.log") \
        || die "smoke: mkdir-failure fence never issued its exact-name smbd stop"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: mkdir-failure fence signalled the smoke's own production smbd"
    wait "${_4i_smbd_b}" 2>/dev/null || true
    # Thirteenth-review finding 4, pkill-failure cell: the writer stop
    # itself fails (pkill delivers nothing), so the readback must catch
    # the surviving smbd standin and die loud WITHOUT the flag.
    # Fail-before: the old code swallowed pkill failures with || true,
    # wrote the flag, and reported fenced success while smbd kept
    # serving writes after lock loss.
    _4i_saved_pkill="$(cat "${supbin}/pkill")"
    cat >"${supbin}/pkill" <<PKILL_FAIL_EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${tmp}/sup-pkill.log"
exit 1
PKILL_FAIL_EOF
    chmod 0755 "${supbin}/pkill"
    mkdir -p "${tmp}/ctdb-sup-pkillfail"
    sleep 60 &
    _4i_sync_c=$!
    printf '%s\n' "${_4i_sync_c}" >"${tmp}/ctdb-sup-pkillfail/sync-loop.pid"
    "${tmp}/smbd-standin/smbd" 60 &
    _4i_smbd_c=$!
    printf '%s\n' "${_4i_smbd_c}" >"${tmp}/standin-smbd.pid"
    _4i_pkills_before_c="$(wc -l <"${tmp}/sup-pkill.log")"
    out="$(PATH="${supbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-pkillfail" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-pkillfail/fenced" \
        fence_local_samba_writes 2>&1)" \
        && die "smoke: fence passed while pkill delivered nothing (smbd survives)"
    grep -q "could not stop writers" <<<"${out}" \
        || die "smoke: pkill-failure fence death was not loud: ${out}"
    grep -q "smbd" <<<"${out}" \
        || die "smoke: pkill-failure fence death must name the surviving smbd: ${out}"
    [[ ! -e "${tmp}/ctdb-sup-pkillfail/fenced" ]] \
        || die "smoke: pkill-failure fence must not record a flag while writers survive"
    grep -q -- "-x smbd" < <(sed -n "$((_4i_pkills_before_c + 1)),\$p" "${tmp}/sup-pkill.log") \
        || die "smoke: pkill-failure fence never attempted its exact-name smbd stop"
    if [[ ! -e "/proc/${_4i_smbd_c}" ]] \
        || [[ "$(awk '{print $3}' "/proc/${_4i_smbd_c}/stat" 2>/dev/null || true)" == "Z" ]]; then
        die "smoke: pkill-failure standin died on its own; the cell proves nothing (the standin must survive to trip the readback)"
    fi
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: pkill-failure fence signalled the smoke's own production smbd"
    # Reap the survivors the failing fence could not stop, then restore
    # the working pkill stub and the pre-4i pgrep for the cells below.
    kill -KILL "${_4i_sync_c}" "${_4i_smbd_c}" 2>/dev/null || true
    wait "${_4i_sync_c}" "${_4i_smbd_c}" 2>/dev/null || true
    printf '%s' "${_4i_saved_pkill}" >"${supbin}/pkill"
    chmod 0755 "${supbin}/pkill"
    printf '%s' "${_4i_saved_pgrep}" >"${supbin}/pgrep"
    chmod 0755 "${supbin}/pgrep"
    # 4j) Fourteenth-review finding 2: a dead lock-loss monitor ends
    # serving. The entrypoint supervises BOTH the smbd child and the
    # monitor: when the monitor dies first, the supervision fences the
    # writers, stops serving, and returns loud — never success.
    # Acceptance shape (fifteenth review): the monitor IS the real
    # fence with a FAILING pkill injected, so the smbd standin survives
    # the fence readback and the monitor dies loud without the flag —
    # the exact monitor-path pkill-failure death of the finding. The
    # supervision must still end loud (serving stopped, never success)
    # instead of writing with no fence and no flag. Fail-before: the
    # old entrypoint only waited on the smbd child, so a dead monitor
    # left smbd and the sync loop writing with no fence and no flag —
    # and this cell fails there because the rc/loud-declaration asserts
    # below never hold.
    mkdir -p "${tmp}/ctdb-sup-mondead"
    sleep 60 &
    _4j_sync=$!
    printf '%s\n' "${_4j_sync}" >"${tmp}/ctdb-sup-mondead/sync-loop.pid"
    "${tmp}/smbd-standin/smbd" 60 &
    _4j_smbd=$!
    printf '%s\n' "${_4j_smbd}" >"${tmp}/mon-standin-smbd.pid"
    [[ "$(cat "/proc/${_4j_smbd}/comm" 2>/dev/null || true)" == "smbd" ]] \
        || die "smoke: 4j smbd standin does not read back as comm=smbd"
    monbin="${tmp}/fake-mon-bin"
    mkdir -p "${monbin}"
    cat >"${monbin}/pgrep" <<PGREP_EOF
#!/usr/bin/env bash
_found=0
if [[ "\$1" == -x && "\${2:-}" == smbd ]]; then
    _o="\$(cat "${tmp}/mon-standin-smbd.pid" 2>/dev/null || true)"
    if [[ "\${_o}" =~ ^[0-9]+$ ]] && kill -0 "\${_o}" 2>/dev/null && [[ -e "/proc/\${_o}/stat" ]]; then
        _r="\$(cat "/proc/\${_o}/stat" 2>/dev/null || true)"
        _r="\${_r##*) }"
        if [[ "\${_r%% *}" != "Z" && "\${_r%% *}" != "X" ]]; then
            printf '%s\n' "\${_o}"
            _found=1
        fi
    fi
fi
if (( _found )); then
    exit 0
else
    exit 1
fi
PGREP_EOF
    chmod 0755 "${monbin}/pgrep"
    # The monitor runs the REAL fence with a failing pkill injected via
    # monbin (its pkill logs and exits 1, so nothing can die by name).
    # The smbd standin survives the fence readback, so the monitor dies
    # loud without the flag; serving (sync plus smbd standins) is still
    # up when supervision starts — exactly the unwatched-monitor cell.
    cat >"${monbin}/pkill" <<PKILL_EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"${tmp}/mon-pkill.log"
exit 1
PKILL_EOF
    chmod 0755 "${monbin}/pkill"
    ( PATH="${monbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-mondead" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-mondead/fenced" \
        fence_local_samba_writes ) >"${tmp}/mon-fence.log" 2>&1 &
    _4j_mon=$!
    _4j_rc=0
    : >"${tmp}/mon-pkill.log"
    PATH="${monbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-mondead" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-mondead/fenced" \
        supervise_serving_with_fence "${_4j_smbd}" "${_4j_mon}" \
        >"${tmp}/mon-out.log" 2>&1 || _4j_rc=$?
    [[ "${_4j_rc}" == "1" ]] \
        || die "smoke: monitor-death supervision reported success (rc=${_4j_rc}); serving must end loud"
    grep -q "lock-loss monitor exited" "${tmp}/mon-out.log" \
        || die "smoke: monitor-death supervision was not loud about the monitor"
    grep -q "fence could not stop writers" "${tmp}/mon-fence.log" \
        || die "smoke: monitor-path fence never proved the pkill failure (no survivor readback)"
    grep -q "survivors:.*smbd" "${tmp}/mon-fence.log" \
        || die "smoke: monitor-path fence did not name the surviving smbd writer"
    [[ ! -e "${tmp}/ctdb-sup-mondead/fenced" ]] \
        || die "smoke: monitor-path fence recorded fenced success with a live writer (split-brain cell)"
    grep -q "fence failed after lock-loss monitor death" "${tmp}/mon-out.log" \
        || die "smoke: supervision hid the fence failure instead of ending loud about it"
    grep -q "serving stopped after lock-loss monitor death" "${tmp}/mon-out.log" \
        || die "smoke: monitor-death supervision never declared the serving stop"
    _4j_sync_dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${_4j_sync}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${_4j_sync}/stat" 2>/dev/null || true)" == "Z" ]]; then
            _4j_sync_dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${_4j_sync_dead}" == "1" ]] \
        || die "smoke: monitor-death supervision left the sync writer running (unfenced writes)"
    _4j_smbd_dead=0
    for _try in $(seq 1 40); do
        if [[ ! -e "/proc/${_4j_smbd}" ]] \
            || [[ "$(awk '{print $3}' "/proc/${_4j_smbd}/stat" 2>/dev/null || true)" == "Z" ]]; then
            _4j_smbd_dead=1
            break
        fi
        sleep 0.1
    done
    [[ "${_4j_smbd_dead}" == "1" ]] \
        || die "smoke: monitor-death supervision left smbd serving (unfenced writes)"
    grep -q -- "-x smbd" "${tmp}/mon-pkill.log" \
        || die "smoke: monitor-path fence never attempted its exact-name smbd stop (injection unverified)"
    kill -0 "${_prod_smbd}" 2>/dev/null \
        || die "smoke: monitor-death supervision signalled the smoke's own production smbd"
    wait "${_4j_sync}" "${_4j_smbd}" "${_4j_mon}" 2>/dev/null || true
    # The other branch: smbd dies first while the monitor lives. The
    # supervision must reap smbd, report its rc via _SUP_SMBD_RC, and
    # return success WITHOUT fencing (no flag) so the caller takes the
    # smbd supervisor path.
    mkdir -p "${tmp}/ctdb-sup-smbddied"
    ( sleep 0.2; exit 7 ) &
    _4j_smbd2=$!
    sleep 60 &
    _4j_mon2=$!
    _4j_rc2=0
    _SUP_SMBD_RC=0
    PATH="${monbin}:${PATH}" CTDB_GEN_DIR="${tmp}/ctdb-sup-smbddied" \
        CTDB_FENCE_FLAG="${tmp}/ctdb-sup-smbddied/fenced" \
        supervise_serving_with_fence "${_4j_smbd2}" "${_4j_mon2}" \
        >"${tmp}/mon-out2.log" 2>&1 || _4j_rc2=$?
    [[ "${_4j_rc2}" == "0" ]] \
        || die "smoke: smbd-first supervision must return success for the supervisor path (rc=${_4j_rc2})"
    [[ "${_SUP_SMBD_RC}" == "7" ]] \
        || die "smoke: smbd-first supervision lost the smbd rc (want 7, got ${_SUP_SMBD_RC})"
    [[ ! -e "${tmp}/ctdb-sup-smbddied/fenced" ]] \
        || die "smoke: smbd-first supervision must not fence a live monitor's cluster"
    kill -KILL "${_4j_mon2}" 2>/dev/null || true
    wait "${_4j_smbd2}" "${_4j_mon2}" 2>/dev/null || true
    # 5) Switch-overlap marker suppresses the fence only while fresh AND
    # bound to this generation: missing/stale/unrelated markers fence as
    # before, so a crashed switch cannot suppress fencing forever or for
    # an unrelated generation.
    base="${tmp}/ctdb-overlap"
    mkdir -p "${base}/ctdb"
    if CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.22 ctdb_switch_overlap; then
        die "smoke: overlap without marker must not suppress the fence"
    fi
    printf '%s 10.89.0.21 10.89.0.22\n' "$(date +%s)" >"${base}/ctdb/switch_active"
    if ! CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.22 ctdb_switch_overlap; then
        die "smoke: fresh overlap marker bound to this generation must suppress the fence"
    fi
    if ! CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.21 ctdb_switch_overlap; then
        die "smoke: fresh overlap marker bound to the sibling generation must suppress the fence"
    fi
    if CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.99 ctdb_switch_overlap; then
        die "smoke: fresh overlap marker for unrelated generations must not suppress this generation's fence"
    fi
    printf '%s 10.89.0.21 10.89.0.22\n' "$(date -d '30 minutes ago' +%s)" >"${base}/ctdb/switch_active"
    if CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.22 ctdb_switch_overlap; then
        die "smoke: stale overlap marker must not suppress the fence"
    fi
    printf 'not-a-switch\n' >"${base}/ctdb/switch_active"
    if CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.22 ctdb_switch_overlap; then
        die "smoke: garbage overlap marker must not suppress the fence"
    fi
    date +%s >"${base}/ctdb/switch_active"
    if CTDB_BASE="${base}/ctdb" CTDB_GEN_ID=10.89.0.22 ctdb_switch_overlap; then
        die "smoke: unbound (bare timestamp) overlap marker must not suppress the fence"
    fi
    log "smoke: CTDB PNN order/state separation/node-count/fence/overlap fixture OK"

    for _f in ctdb.conf nodes ctdb.tunables; do
        if [[ -e "${orig}/${_f}" ]]; then
            cp -a "${orig}/${_f}" "/etc/ctdb/${_f}"
        else
            rm -f "/etc/ctdb/${_f}"
        fi
    done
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
    # Loud-TERM discriminator (CI exit-143 diagnosis): PID 1 dying of an
    # external SIGTERM and `set -e` propagating a TERM'd child's 143 look
    # identical from the outside. This trap fires only when the smoke
    # shell itself is signalled, so its presence/absence in the log tells
    # which of the two killed the container.
    trap 'log "FATAL: smoke shell received SIGTERM (external kill of the container, not a script error)"; ps -ef >&2 || true; jobs -l >&2 || true; exit 143' TERM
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
    export ldap_sync_interval="${ldap_sync_interval:-10}"
    export private_guest_path="${private_guest_path:-/srv/smoke-private}"
    # Share for the throwaway session (same shape as production, but under
    # the smoke port and tmp secrets file).
    mkdir -p /srv/smoke-share
    chmod 755 /srv/smoke-share
    export DXP4800_SAMBA_INTERFACES="${DXP4800_SAMBA_INTERFACES:-lo}"
    export DXP4800_SAMBA_HOST_IP="${DXP4800_SAMBA_HOST_IP:-127.0.0.1}"
    # Production-shaped host!=guest Private cell: the guest path is a real
    # mount (bind/volume) and the host path must never be touched in-container.
    PRIV_BASE="${DXP4800_SAMBA_PRIVATE_BASE:-}"
    HOST_UNUSED="${DXP4800_SAMBA_SMOKE_UNUSED_HOST_DIR:-}"
    [[ -n "${PRIV_BASE}" ]] || die "smoke: DXP4800_SAMBA_PRIVATE_BASE is required (mounted Private guest base)"
    [[ "${PRIV_BASE}" == "${private_guest_path}" ]] \
        || die "smoke: DXP4800_SAMBA_PRIVATE_BASE must equal private_guest_path (${private_guest_path})"
    [[ -n "${HOST_UNUSED}" ]] \
        || die "smoke: DXP4800_SAMBA_SMOKE_UNUSED_HOST_DIR is required (host!=guest negative guard)"
    [[ "${HOST_UNUSED}" != "${PRIV_BASE}" ]] \
        || die "smoke: host and guest Private paths must differ (production-shaped host!=guest cell)"
    [[ ! -e "${HOST_UNUSED}" ]] \
        || die "smoke: precondition: unused host path ${HOST_UNUSED} exists inside the container"
    mounts="$(mount 2>/dev/null || true)"
    grep -qF " on ${PRIV_BASE} " <<<"${mounts}" \
        || die "smoke: Private guest path ${PRIV_BASE} is not a real mount (bind/volume required)"
    # Fresh-state regression (2026-12-17 nas102): the production state
    # volume is empty (no private dir), unlike the image layer's
    # package-created /var/lib/samba/private. Assert the smoke really
    # starts from an empty state; startup must create private/passdb.
    # The real-image three-point switch leg sets REUSE_STATE=1 to prove
    # the next generation starts on the retained production state volume
    # (existing passdb) instead of silently returning to image defaults.
    local reuse_state="${DXP4800_SAMBA_SMOKE_REUSE_STATE:-0}"
    if [[ "${reuse_state}" == "1" ]]; then
        passdb_pre="$(find "${STATE_DIR}" -type f -name 'passdb.tdb*' -size +0c 2>/dev/null | head -n 1 || true)"
        [[ -n "${passdb_pre}" ]] \
            || die "smoke: REUSE_STATE=1 requires an existing non-empty passdb.tdb in ${STATE_DIR}"
    else
        [[ ! -e "${STATE_DIR}/private" && ! -e "${STATE_DIR}/passdb.tdb" ]] \
            || die "smoke: STATE_DIR is not empty (fresh-state regression requires an empty state volume with no private dir/passdb)"
    fi
    # Start Samba through the run_member正経路 (backgrounded subshell; it
    # execs smbd). A duplicated inline startup would hide entrypoint drift.
    ( run_member ) >"${tmp}/smbd.log" 2>&1 &
    local smbd_pid=$!
    local ok=0
    # NAS-83: the bind wait must cover run_member's bounded LDAP waits
    # (30s base-DN + 90s people search) plus smbd settle, or slow LDAP
    # fails the smoke while run_member would still have succeeded. 180s
    # with margin; a dead LDAP still fails loud (log shows which wait
    # timed out), never silently.
    for _ in $(seq 1 180); do
        if grep -q ":${SMB_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then ok=1; break; fi
        kill -0 "${smbd_pid}" 2>/dev/null || break
        sleep 1
    done
    # Reap the background member on bind failure: with the bounded LDAP
    # waits it may still be waiting (old code died fast on its own), and
    # a lingering waiter would hold the smoke's tmp/state after a loud
    # failure. The kill is best-effort; the EXIT trap still cleans tmp.
    (( ok == 1 )) || { kill "${smbd_pid}" 2>/dev/null || true; cat "${tmp}/smbd.log" >&2; die "smoke: smbd did not bind :${SMB_PORT} via run_member"; }
    # With clustering = yes Samba's persistent databases live in the
    # CTDB persistent directory (inside the state volume); accept either
    # the clustered location or the legacy private dir, but it must be a
    # non-empty file inside STATE_DIR.
    passdb_file="$(find "${STATE_DIR}" -type f -name 'passdb.tdb*' -size +0c 2>/dev/null | head -n 1 || true)"
    [[ -n "${passdb_file}" ]] \
        || { ls -laR "${STATE_DIR}" >&2 || true; cat "${tmp}/smbd.log" >&2; die "smoke: fresh-state startup did not create a non-empty passdb.tdb in STATE_DIR"; }
    if [[ "${reuse_state}" == "1" ]]; then
        log "smoke: existing-state startup retained private/passdb and bound SMB"
    else
        log "smoke: empty-state startup created smb.conf/private/passdb and bound SMB"
    fi
    _conf_ca="$(awk '$1 == "TLS_CACERT" {print $2}' "${STATE_DIR}/ldap.conf")"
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
    # run_member boots in a background subshell, so this shell has no
    # bundle path yet: establish it with one prepare, then prove the
    # second prepare keeps it stable.
    prepare_ldap_trust_bundle
    _bundle_before="${LDAP_TRUST_BUNDLE}"
    prepare_ldap_trust_bundle
    [[ "${LDAP_TRUST_BUNDLE}" == "${_bundle_before}" && -f "${LDAP_TRUST_BUNDLE}" && ! -L "${LDAP_TRUST_BUNDLE}" ]] \
        || die "smoke: trust bundle path is not stable across prepares"
    if compgen -G "${LDAP_TRUST_BUNDLE}.tmp.*" >/dev/null; then
        die "smoke: staging tmp files leaked after prepare"
    fi
    printf 'victim\n' >"${tmp}/victim.txt"
    ln -sf "${tmp}/victim.txt" "${LDAP_TRUST_BUNDLE}.tmp.$$"
    prepare_ldap_trust_bundle
    cmp -s "${LDAP_TRUST_BUNDLE}" <(cat "${CA_FILE}" "${SYSTEM_CA_BUNDLE}") \
        || die "smoke: trust bundle content wrong after symlink plant"
    [[ "$(cat "${tmp}/victim.txt")" == "victim" ]] \
        || die "smoke: symlink planted at the predictable tmp name was followed (victim clobbered)"
    if compgen -G "${LDAP_TRUST_BUNDLE}.tmp.*" >/dev/null; then
        die "smoke: staging tmp files leaked after prepare"
    fi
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
    if ( require_site; load_secrets; CA_FILE="${_bad_ca}"; prepare_ldap_trust_bundle; \
        printf 'TLS_CACERT %s\nTLS_REQCERT demand\n' "${LDAP_TRUST_BUNDLE}" >"${tmp}/ldap-bad.conf"; \
        rc=0; LDAPCONF="${tmp}/ldap-bad.conf" ldapsearch -x -D "${READER_DN}" \
            -w "${LDAP_READ_PASS}" -H "${LDAP_URI}" -LLL -b "${PEOPLE}" -s base dn 2>&1 || rc=$?; \
        exit "${rc}" ) >"${tmp}/bad-ca.log" 2>&1; then
        die "smoke: untrusted chain-only bundle SUCCEEDED (must fail loud)"
    fi
    # Restore the good persistent bundle the negative test overwrote
    # (NAS-20: fixed path — regenerate, never leave a bad envelope or a
    # dangling rm behind).
    prepare_ldap_trust_bundle
    [[ -s "${tmp}/bad-ca.log" ]] \
        || die "smoke: untrusted chain-only bundle failed silently (no diagnostic)"
    log "smoke: untrusted chain-only refused loud (system bundle does not trust unmatched roots: $(head -n 1 "${tmp}/bad-ca.log"))"
    if [[ -e "${HOST_UNUSED}" ]]; then
        ls -la "${HOST_UNUSED}" >&2 || true
        die "smoke: container-local host path ${HOST_UNUSED} was created (entrypoint must use private_guest_path only)"
    fi
    log "smoke: host!=guest Private paths separated (guest path mounted; host path untouched in container)"
    # Review6 item-2: good-conf read-back of what smbd actually serves.
    _good_eff_keytab="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    [[ "${_good_eff_keytab}" == "${KEYTAB}" ]] \
        || die "smoke: good conf effective keytab is '${_good_eff_keytab}' (want ${KEYTAB})"
    # Review9 item-1: node-local IPC dirs must resolve per-generation.
    local _eff_lock _eff_ncalrpc _eff_cache _eff_pid
    _eff_lock="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "lock directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    _eff_ncalrpc="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "ncalrpc dir" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    _eff_cache="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "cache directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    _eff_pid="$(timeout -k 5 10 testparm -s "${SMB_CONF}" --parameter-name "pid directory" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
    [[ "${_eff_lock}" == "/run/samba/lock" ]] \
        || die "smoke: effective lock directory is '${_eff_lock}' (want /run/samba/lock)"
    [[ "${_eff_ncalrpc}" == "/run/samba/ncalrpc" ]] \
        || die "smoke: effective ncalrpc dir is '${_eff_ncalrpc}' (want /run/samba/ncalrpc)"
    [[ "${_eff_cache}" == "/run/samba/cache" ]] \
        || die "smoke: effective cache directory is '${_eff_cache}' (want /run/samba/cache)"
    # run_member boots in a background subshell, so the CTDB generation
    # variables it derives are not visible in this shell. Mirror the
    # production derivation exactly (same commands, same defaults) to
    # compute the expected per-generation pid dir for the readback.
    _smoke_self_ip="${DXP4800_CTDB_SELF_IP:-$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)}"
    _smoke_gen_id="${DXP4800_CTDB_GEN_ID:-${_smoke_self_ip}}"
    [[ -n "${_smoke_gen_id}" ]] \
        || die "smoke: cannot determine the CTDB generation id for the pid readback"
    [[ "${_eff_pid}" == "${STATE_DIR}/ctdb/nodes/${_smoke_gen_id}/pid" ]] \
        || die "smoke: effective pid directory is '${_eff_pid}' (want ${STATE_DIR}/ctdb/nodes/${_smoke_gen_id}/pid)"
    # Smoke-share ownership (smoke-only): the throwaway /srv/smoke-share
    # starts root-owned but the share must be writable by smokeuser.
    # Production shares live on operator-owned mounts; here the port bind
    # above proves run_member already created the users, so chown now.
    chown smokeuser:smoke /srv/smoke-share \
        || die "smoke: chown /srv/smoke-share failed"

    local ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${pass}" | kinit_t "smokeuser@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "smoke: kinit failed (KDC not answering via ${KRB5_CONFIG})"
    tgt_list="$(klist)"
    grep -q "krbtgt/${realm}@${realm}" <<<"${tgt_list}" || die "smoke: no TGT after kinit"

    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb.out" 2>&1 \
        || { cat "${tmp}/smb.out" >&2; die "smoke: Kerberos SMB session failed"; }
    printf 'smoke-share-probe\n' >"${tmp}/probe"
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" \
        -c "put ${tmp}/probe probe.txt; get probe.txt ${tmp}/probe.out" >"${tmp}/smb-rw.out" 2>&1 \
        || { cat "${tmp}/smb-rw.out" >&2; die "smoke: Kerberos share write/read failed"; }
    cmp -s "${tmp}/probe" "${tmp}/probe.out" || die "smoke: share read-back differs"
    # Explicit three-point authentication E2E on real built images:
    # 1) LDAP ldaps reader bind (demand-verified CA/chain), 2) kinit TGT
    # above, 3) Kerberos SMB login/write/read above.
    if ! ( require_site; load_secrets; LDAPCONF="${STATE_DIR}/ldap.conf" \
        timeout -k 5 20 ldapwhoami -x -D "${READER_DN}" -w "${LDAP_READ_PASS}" \
        -H "${LDAP_URI}" ) >/dev/null 2>&1; then
        die "smoke: ldaps reader bind failed (auth three-point point 1)"
    fi
    log "smoke: auth three-point E2E OK (ldaps bind + kinit TGT + Kerberos SMB login/write/read)"

    if timeout -k 5 20 smbclient -p "${SMB_PORT}" -s "${SMB_CONF}" -U "SMOKE\\smokeuser%${pass}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/ntlm.out" 2>&1; then
        die "smoke: NTLM session SUCCEEDED although ntlm auth = disabled"
    fi
    grep -q 'NT_STATUS_NTLM_BLOCKED' "${tmp}/ntlm.out" \
        || { cat "${tmp}/ntlm.out" >&2; die "smoke: NTLM was refused for an unexpected reason"; }

    # Guest negative: map to guest = Never + guest ok = no on every
    # share. An unauthenticated session must fail, never map to guest.
    if timeout -k 5 20 smbclient -N -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/guest.out" 2>&1; then
        die "smoke: guest session SUCCEEDED although guests are denied"
    fi
    guest_out="$(cat "${tmp}/guest.out" 2>/dev/null || true)"
    if ! grep -qE 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|ACCOUNT_DISABLED)' <<<"${guest_out}"; then
        cat "${tmp}/guest.out" >&2
        die "smoke: guest was refused for an unexpected reason (want an auth denial, got: ${guest_out:0:200})"
    fi
    log "smoke: guest connection refused (no guest mapping proven)"

    # Private/%U cells: the production-shaped [Private] share (path
    # <private_guest_path>/%U, valid users %U) on the real guest mount.
    # Two users prove %U resolution AND isolation: each sees only its own dir.
    [[ -n "${SMOKE_PASS2:-}" ]] || die "smoke: SMOKE_PASS2 is required (second test user)"
    grep -q '^\[Private\]$' "${SHARES_CONF}" \
        || die "smoke: shares conf lacks [Private] (orchestrator must mirror the production share)"
    grep -qF "path = ${PRIV_BASE}/%U" "${SHARES_CONF}" \
        || die "smoke: [Private] path is not ${PRIV_BASE}/%U (must mirror production [Private])"
    # The run_member path above already created the per-user dirs via
    # ensure_private_dirs (same code as production); the smoke only
    # verifies the kernel-enforced 0700 here, never re-chowns.
    [[ "$(stat -c '%a' "${PRIV_BASE}/smokeuser")" == "700" ]] \
        || die "smoke: Private dir is not 0700 (kernel enforcement missing)"
    [[ "$(stat -c '%a' "${PRIV_BASE}/smokeuser2")" == "700" ]] \
        || die "smoke: Private dir is not 0700 (kernel enforcement missing)"
    [[ "$(id -g smokeuser2)" == "3990" ]] \
        || die "smoke: smokeuser2 primary gid does not follow LDAP gidNumber (want 3990, got $(id -g smokeuser2))"
    for _priv_u in smokeuser smokeuser2; do
        [[ "$(stat -c '%u:%g' "${PRIV_BASE}/${_priv_u}")" == "$(id -u "${_priv_u}"):$(id -g "${_priv_u}")" ]] \
            || die "smoke: Private dir ${_priv_u} owner/group does not follow LDAP uid:gidNumber"
    done
    log "smoke: Private dirs are 0700 with LDAP uid:gidNumber ownership on the guest mount"
    printf 'private-probe\n' >"${tmp}/pprobe"
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/Private" \
        -c "put ${tmp}/pprobe probe.txt" >"${tmp}/priv-put.out" 2>&1 \
        || { cat "${tmp}/priv-put.out" >&2; die "smoke: Private write as smokeuser failed"; }
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/Private" -c 'ls' >"${tmp}/priv-ls1.out" 2>&1 \
        || { cat "${tmp}/priv-ls1.out" >&2; die "smoke: Private ls as smokeuser failed"; }
    grep -q "probe.txt" "${tmp}/priv-ls1.out" \
        || { cat "${tmp}/priv-ls1.out" >&2; die "smoke: %U did not resolve to smokeuser's dir"; }
    log "smoke: Private %U resolves for smokeuser"
    ok=0
    for _ in $(seq 1 30); do
        if printf '%s\n' "${SMOKE_PASS2}" | kinit_t "smokeuser2@${realm}" >/dev/null 2>&1; then
            ok=1
            break
        fi
        sleep 1
    done
    (( ok == 1 )) || die "smoke: kinit failed for smokeuser2"
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/Private" -c 'ls' >"${tmp}/priv-ls2.out" 2>&1 \
        || { cat "${tmp}/priv-ls2.out" >&2; die "smoke: Private ls as smokeuser2 failed"; }
    if grep -q "probe.txt" "${tmp}/priv-ls2.out"; then
        cat "${tmp}/priv-ls2.out" >&2
        die "smoke: smokeuser2 SEES smokeuser's probe.txt (Private/%U isolation broken)"
    fi
    log "smoke: Private/%U isolation proven (smokeuser2 cannot see smokeuser's files)"
    # Subscription proof (LDAP-first immediacy): the persistent
    # subscription's initial refresh burst must already have reconciled
    # exactly once above (marker below) — users came from LDAP with no
    # restart and no timer. Bounded wait for the async event only; a
    # missing marker is loud.
    # TEMPORARY DIAGNOSTIC (2026-12-30): +140s (165s total) to test
    # whether the burst arrives late (transient ~35s server stall) or
    # never (hard stall). Revert to +15 once the dump below root-causes
    # it; the generous bound here is evidence-gathering, not policy.
    _sync_seen=0
    for _i in $(seq 1 $(( ldap_sync_interval + 140 ))); do
        if grep -q "LDAP sync ok (subscribed change event)" "${tmp}/smbd.log" 2>/dev/null; then
            _sync_seen=1
            break
        fi
        sleep 1
    done
    (( _sync_seen == 1 )) \
        || { tail -30 "${tmp}/smbd.log" >&2; smoke_dump_sync_state >&2; die "smoke: no subscribed LDAP sync completed (initial refresh burst never reconciled)"; }
    log "smoke: subscribed LDAP sync proven (no-restart immediacy, no timer)"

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

    # Loud passdb failure injection: smbpasswd and pdbedit failures must
    # surface the tool's own stderr in the log (the old >/dev/null 2>&1
    # swallowed the 2026-12-17 smbpasswd failure reason). Fresh throwaway
    # state keeps the good instance's passdb untouched.
    mkdir -p "${tmp}/failbin-smbpasswd" "${tmp}/failbin-pdbedit" \
        "${tmp}/failstate-smbpasswd" "${tmp}/failstate-pdbedit"
    cat >"${tmp}/failbin-smbpasswd/smbpasswd" <<'EOF'
#!/bin/sh
printf 'smoke-injected smbpasswd failure reason\n' >&2
exit 1
EOF
    # With clustering=yes the passdb is shared via CTDB, so the throwaway
    # state dir still sees the good instance's users; present an empty
    # listing here so the reconciliation path reaches smbpasswd -a.
    cat >"${tmp}/failbin-smbpasswd/pdbedit" <<'EOF'
#!/bin/sh
case " $* " in
    *" -L "*) exit 0 ;;
esac
exit 1
EOF
    chmod 755 "${tmp}/failbin-smbpasswd/smbpasswd" "${tmp}/failbin-smbpasswd/pdbedit"
    if ( PATH="${tmp}/failbin-smbpasswd:${PATH}" \
            STATE_DIR="${tmp}/failstate-smbpasswd" \
            DXP4800_SAMBA_STATE_DIR="${tmp}/failstate-smbpasswd" \
            SMB_CONF="${tmp}/fail-smbpasswd.conf" \
            run_member ) >"${tmp}/fail-smbpasswd.log" 2>&1; then
        die "smoke: run_member SUCCEEDED with injected smbpasswd failure (must be loud)"
    fi
    grep -q 'smoke-injected smbpasswd failure reason' "${tmp}/fail-smbpasswd.log" \
        || { cat "${tmp}/fail-smbpasswd.log" >&2; die "smoke: injected smbpasswd failure reason missing from log (swallowed)"; }
    log "smoke: injected smbpasswd failure reason surfaced loud"
    cat >"${tmp}/failbin-pdbedit/pdbedit" <<'EOF'
#!/bin/sh
printf 'smoke-injected pdbedit failure reason\n' >&2
exit 1
EOF
    chmod 755 "${tmp}/failbin-pdbedit/pdbedit"
    if ( PATH="${tmp}/failbin-pdbedit:${PATH}" \
            STATE_DIR="${tmp}/failstate-pdbedit" \
            DXP4800_SAMBA_STATE_DIR="${tmp}/failstate-pdbedit" \
            SMB_CONF="${tmp}/fail-pdbedit.conf" \
            run_member ) >"${tmp}/fail-pdbedit.log" 2>&1; then
        die "smoke: run_member SUCCEEDED with injected pdbedit failure (must be loud)"
    fi
    grep -q 'smoke-injected pdbedit failure reason' "${tmp}/fail-pdbedit.log" \
        || { cat "${tmp}/fail-pdbedit.log" >&2; die "smoke: injected pdbedit failure reason missing from log (swallowed)"; }
    log "smoke: injected pdbedit failure reason surfaced loud"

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
    timeout -k 5 10 testparm -s "${BAD_CONF}" >/dev/null 2>&1 \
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
    bad_smbd_pid=""
    bad_cleanup() {
        # SIGKILL only: a graceful smbd shutdown can signal its whole
        # process group (the smoke shares it), which would kill the
        # smoke shell itself.
        if [[ -n "${bad_smbd_pid}" ]]; then
            kill -KILL "${bad_smbd_pid}" 2>/dev/null || true
        fi
        kill -KILL "${bad_pid}" 2>/dev/null || true
        wait "${bad_pid}" 2>/dev/null || true
        # Both stream pidfiles (people + groups): reaping one loop
        # while the other survives would leave it rewriting state.
        while IFS= read -r _pidf; do
            [[ -n "${_pidf}" ]] && kill -KILL "$(cat "${_pidf}")" 2>/dev/null || true
        done < <(find "${BAD_STATE}" -name 'sync-loop*.pid' -type f 2>/dev/null)
    }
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
        # run_member supervises smbd now (no exec), so prove the actual
        # bad smbd child carries -s BAD_CONF, not the supervising shell.
        for _proc in /proc/[0-9]*; do
            _pid="${_proc##*/}"
            _cmdline="$(tr '\0' ' ' <"${_proc}/cmdline" 2>/dev/null || true)"
            if grep -qF -- "smbd" <<<"${_cmdline}" \
                && grep -qF -- "-s ${BAD_CONF}" <<<"${_cmdline}"; then
                bad_smbd_pid="${_pid}"
                break
            fi
        done
        _bad_cmdline="$(tr '\0' ' ' <"/proc/${bad_smbd_pid:-none}/cmdline" 2>/dev/null || true)"
        if [[ -n "${bad_smbd_pid}" ]] && grep -qF -- "-s ${BAD_CONF}" <<<"${_bad_cmdline}"; then
            log "smoke: bad smbd runs with -s ${BAD_CONF} (conf path proven)"
        else
            bad_cleanup
            die "smoke: bad smbd cmdline lacks '-s ${BAD_CONF}' (bad conf never reached smbd)"
        fi
        # Review7 item-5: effective read-back AFTER startup (not just the
        # file bytes before it): the RUNNING instance must effectively
        # serve the wrong-service keytab on the throwaway port. A sed that
        # silently missed would still pass a byte grep on a continuation
        # line, and a pre-start read-back would not prove the live server.
        _bad_eff_keytab="$(timeout -k 5 10 testparm -s "${BAD_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_keytab}" == "${BAD_KEYTAB}" ]] \
            || { bad_cleanup; die "smoke: live bad conf effective keytab is '${_bad_eff_keytab}' (want ${BAD_KEYTAB})"; }
        _bad_eff_port="$(timeout -k 5 10 testparm -s "${BAD_CONF}" --parameter-name "smb ports" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_port}" == "${BAD_PORT}" ]] \
            || { bad_cleanup; die "smoke: live bad conf effective smb ports is '${_bad_eff_port}' (want ${BAD_PORT})"; }
        log "smoke: bad conf effective settings read back from the running instance"
        # Bound despite the wrong keytab: the session itself must fail
        # with Kerberos auth evidence (never any transport failure).
        if timeout -k 5 20 smbclient -k -p "${BAD_PORT}" -s "${BAD_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/badkt.out" 2>&1; then
            bad_cleanup
            die "smoke: Kerberos SMB SUCCEEDED with a wrong-service keytab (must fail authentication)"
        fi
        bad_out="$(cat "${tmp}/badkt.out" 2>/dev/null || true)"
        if ! grep -qE 'NT_STATUS_(LOGON_FAILURE|ACCESS_DENIED|WRONG_PASSWORD|NO_SUCH_USER|UNSUCCESSFUL|NETWORK_SESSION_EXPIRED|NOT_SUPPORTED|INVALID_PARAMETER|ACCOUNT_(DISABLED|LOCKED_OUT|EXPIRED))' <<<"${bad_out}"; then
            bad_cleanup
            die "smoke: wrong-service smbclient failed without Kerberos auth evidence (want NT_STATUS auth failure, got: ${bad_out:0:300})"
        fi
        if grep -qiE 'NT_STATUS_(CONNECTION_REFUSED|CONNECTION_RESET|HOST_UNREACHABLE|NETWORK_UNREACHABLE|IO_TIMEOUT|TIMEDOUT)' <<<"${bad_out}"; then
            bad_cleanup
            die "smoke: wrong-service smbclient hit a transport error, not an auth refusal (got: ${bad_out:0:300})"
        fi
        bad_log="$(cat "${tmp}/smbd-bad.log" 2>/dev/null || true)"
        # Review7 item-5: bound-branch server evidence is limited to
        # keytab/Kerberos-caused lines (never a generic fail/denied/error
        # word, and never the broad `auth|logon|session setup` which would
        # also match unrelated authentication chatter).
        if ! grep -qiE 'NT_STATUS|kerberos|krb5|keytab|spnego|KDC|cifs/' <<<"${bad_log}"; then
            bad_cleanup
            die "smoke: bad smbd log carries no server-side auth-failure evidence"
        fi
        log "smoke: wrong-service keytab fails Kerberos authentication (NT_STATUS + server log proven, not listed)"
        bad_cleanup
    else
        # Never bound: refusal (exited non-zero with log evidence) or hang.
        if kill -0 "${bad_pid}" 2>/dev/null; then
            bad_cleanup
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
        _bad_eff_keytab="$(timeout -k 5 10 testparm -s "${BAD_CONF}" --parameter-name "dedicated keytab file" 2>/dev/null | tail -n 1 | tr -d '\r' || true)"
        [[ "${_bad_eff_keytab}" == "${BAD_KEYTAB}" ]] \
            || die "smoke: dead bad conf effective keytab is '${_bad_eff_keytab}' (want ${BAD_KEYTAB})"
        log "smoke: wrong-service keytab refused at startup (rc=${bad_rc}, keytab/auth log evidence proven)"
    fi
    # Restore proof: the untouched good run_member instance still
    # authenticates after the wrong-service failure.
    if ! timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/smb-restored.out" 2>&1; then
        cat "${tmp}/smb-restored.out" >&2
        echo "--- good smbd log tail (restore diagnosis) ---" >&2
        tail -30 "${tmp}/smbd.log" 2>/dev/null >&2 || true
        echo "--- good smbd process state ---" >&2
        ( ss -ltn 2>/dev/null | grep -E ":${SMB_PORT} |:${BAD_PORT} " || true ) >&2
        die "smoke: Kerberos SMB failed after the wrong-service failure"
    fi
    log "smoke: good keytab still authenticates after the wrong-service failure"

    # --- LDAP-first dynamic reconciliation proofs (subscribed sync) ----
    # The host-side operator proxy applies admin LDAP modifies/deletes in
    # the throwaway LDAP container; Samba never holds the admin
    # credential.
    local ctl_dir="${DXP4800_SAMBA_SMOKE_CTL_DIR:-}"
    [[ -n "${ctl_dir}" && -d "${ctl_dir}" ]] \
        || die "smoke: DXP4800_SAMBA_SMOKE_CTL_DIR is required (LDAP operator proxy for subscribed-sync change proofs)"
    local _i _pdb _grp_now _down_before _down_after=0 _ok_before _ok_after=0
    local _grp_deny_out _disabled_out _departed_out _ldap_up=0
    # 1) Subscription survival: stop the LDAP container (real outage).
    # The dropped subscription must park DOWN loud (serving last-good
    # state, no phantom reconcile) while smbd stays up and listening;
    # after LDAP returns, exactly one explicit resubscribe trigger must
    # resubscribe, and the refresh burst must reconcile exactly once.
    smoke_ldap_admin stop ""
    _down_before="$(grep -c "serving last-good state until a resubscribe trigger arrives" "${tmp}/smbd.log" 2>/dev/null || true)"
    [[ -n "${_down_before}" ]] || _down_before=0
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _down_after="$(grep -c "serving last-good state until a resubscribe trigger arrives" "${tmp}/smbd.log" 2>/dev/null || true)"
        [[ -n "${_down_after}" ]] || _down_after=0
        if (( _down_after > _down_before )); then break; fi
        sleep 1
    done
    if (( _down_after <= _down_before )); then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: subscription did not park DOWN loud during the LDAP outage"
    fi
    kill -0 "${smbd_pid}" 2>/dev/null \
        || { tail -30 "${tmp}/smbd.log" >&2; die "smoke: smbd exited during the LDAP outage (must keep serving)"; }
    if ! grep -q ":${SMB_PORT} " <<<"$(ss -ltn 2>/dev/null)"; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: smbd stopped listening during the LDAP outage (must keep serving)"
    fi
    log "smoke: LDAP outage parks DOWN loud; smbd stays up and listening"
    smoke_ldap_admin start ""
    # One trigger resubscribes exactly once, but only if slapd really
    # answers again: triggering against a still-starting directory
    # parks DOWN again and would need another trigger. Bounded
    # readiness gate first (same demand-verified bind as the auth
    # E2E), then the single trigger.
    for _i in $(seq 1 60); do
        if ( require_site; load_secrets; LDAPCONF="${STATE_DIR}/ldap.conf" \
            timeout -k 5 20 ldapwhoami -x -D "${READER_DN}" -w "${LDAP_READ_PASS}" \
            -H "${LDAP_URI}" ) >/dev/null 2>&1; then
            _ldap_up=1
            break
        fi
        sleep 1
    done
    (( _ldap_up == 1 )) \
        || { tail -30 "${tmp}/smbd.log" >&2; die "smoke: LDAP did not answer after restart (cannot resubscribe)"; }
    request_ldap_sync
    _ok_before="$(grep -c "LDAP sync ok (subscribed change event)" "${tmp}/smbd.log" 2>/dev/null || true)"
    [[ -n "${_ok_before}" ]] || _ok_before=0
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _ok_after="$(grep -c "LDAP sync ok (subscribed change event)" "${tmp}/smbd.log" 2>/dev/null || true)"
        [[ -n "${_ok_after}" ]] || _ok_after=0
        if (( _ok_after > _ok_before )); then break; fi
        sleep 1
    done
    if (( _ok_after <= _ok_before )); then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: subscription did not resubscribe after the LDAP outage returned"
    fi
    printf '%s\n' "${pass}" | kinit_t "smokeuser@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit smokeuser failed after LDAP recovered"
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/recovered.out" 2>&1 \
        || { cat "${tmp}/recovered.out" >&2; die "smoke: SMB did not recover after the LDAP outage"; }
    log "smoke: subscribed sync loop survived the failure and recovered"

    # 2) Group membership change reflected by subscribed sync (remove then
    # restore): Unix supplementary groups update and @smoke access follows.
    smoke_ldap_admin modify "dn: cn=smoke,ou=groups,${suffix}
changetype: modify
delete: memberUid
memberUid: smokeuser2"
    _grp_now=""
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _grp_now="$(id -Gn smokeuser2 2>/dev/null || true)"
        if [[ " ${_grp_now} " != *" smoke "* ]]; then break; fi
        sleep 1
    done
    if [[ " ${_grp_now} " == *" smoke "* ]]; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: group removal (memberUid) was not reflected in Unix groups"
    fi
    printf '%s\n' "${SMOKE_PASS2}" | kinit_t "smokeuser2@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit smokeuser2 failed before the group-denial proof"
    if timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/grp-deny.out" 2>&1; then
        die "smoke: smokeuser2 still reached //${fqdn}/smoke after removal from @smoke"
    fi
    _grp_deny_out="$(cat "${tmp}/grp-deny.out" 2>/dev/null || true)"
    if grep -qiE 'NT_STATUS_(CONNECTION_REFUSED|CONNECTION_RESET|HOST_UNREACHABLE|NETWORK_UNREACHABLE|IO_TIMEOUT|TIMEDOUT)' <<<"${_grp_deny_out}" \
        || ! grep -qE 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|NO_SUCH_USER|WRONG_PASSWORD|ACCOUNT_DISABLED)' <<<"${_grp_deny_out}"; then
        cat "${tmp}/grp-deny.out" >&2
        die "smoke: @smoke denial failed for an unexpected reason"
    fi
    smoke_ldap_admin modify "dn: cn=smoke,ou=groups,${suffix}
changetype: modify
add: memberUid
memberUid: smokeuser2"
    _grp_now=""
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _grp_now="$(id -Gn smokeuser2 2>/dev/null || true)"
        if [[ " ${_grp_now} " == *" smoke "* ]]; then break; fi
        sleep 1
    done
    if [[ " ${_grp_now} " != *" smoke "* ]]; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: group restore (memberUid add) was not reflected in Unix groups"
    fi
    timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/grp-allow.out" 2>&1 \
        || { cat "${tmp}/grp-allow.out" >&2; die "smoke: smokeuser2 lost //${fqdn}/smoke after group restore"; }
    log "smoke: group membership change reflected without restart (deny + restore proven)"

    # 3) Disable via sambaAcctFlags D: passdb entry removed, SMB denied,
    # Private dir/data kept; re-enable restores access.
    printf 'private-keep\n' >"${PRIV_BASE}/smokeuser2/keep.txt" \
        || die "smoke: cannot stage Private keep file for smokeuser2"
    chown "$(id -u smokeuser2):$(id -g smokeuser2)" "${PRIV_BASE}/smokeuser2/keep.txt" \
        || die "smoke: cannot chown Private keep file"
    smoke_ldap_admin modify "dn: uid=smokeuser2,ou=people,${suffix}
changetype: modify
replace: sambaAcctFlags
sambaAcctFlags: [DU         ]"
    _pdb=""
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _pdb="$(passdb_list_users || true)"
        # Require the passdb query to work (smokeuser still listed) and
        # the disabled user gone; a transient empty listing must not pass.
        if grep -qx "smokeuser" <<<"${_pdb}" && ! grep -qx "smokeuser2" <<<"${_pdb}"; then break; fi
        sleep 1
    done
    if ! grep -qx "smokeuser" <<<"${_pdb:-}" || grep -qx "smokeuser2" <<<"${_pdb:-}"; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: disabled LDAP user smokeuser2 still has a passdb entry (or listing failed)"
    fi
    if getent passwd smokeuser2 >/dev/null 2>&1; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: disabled LDAP user smokeuser2 still has a Unix login (SMB would fall back)"
    fi
    [[ -d "${PRIV_BASE}/smokeuser2" && -f "${PRIV_BASE}/smokeuser2/keep.txt" ]] \
        || die "smoke: disabled user's Private dir/data was removed (must be kept)"
    # Use the TGT already in the ccache (the KDC may itself refuse a
    # disabled sambaAcctFlags user; Samba passdb removal must deny SMB).
    if timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/disabled.out" 2>&1; then
        die "smoke: disabled LDAP user smokeuser2 still logged in over SMB"
    fi
    _disabled_out="$(cat "${tmp}/disabled.out" 2>/dev/null || true)"
    if grep -qiE 'NT_STATUS_(CONNECTION_REFUSED|CONNECTION_RESET|HOST_UNREACHABLE|NETWORK_UNREACHABLE|IO_TIMEOUT|TIMEDOUT)' <<<"${_disabled_out}" \
        || ! grep -qE 'NT_STATUS_(ACCOUNT_DISABLED|LOGON_FAILURE|ACCESS_DENIED|NO_SUCH_USER|WRONG_PASSWORD)' <<<"${_disabled_out}"; then
        cat "${tmp}/disabled.out" >&2
        die "smoke: disabled-user SMB denial failed for an unexpected reason"
    fi
    if printf '%s\n' "${SMOKE_PASS2}" | KRB5CCNAME="${tmp}/disabled.ccache" kinit_t "smokeuser2@${realm}" >/dev/null 2>&1; then
        log "smoke: KDC still issues a TGT for the disabled user (Samba passdb is the gate)"
    else
        log "smoke: KDC also refuses a TGT for the disabled user (defense in depth)"
    fi
    [[ "$(stat -c '%a' "${PRIV_BASE}/smokeuser2")" == "700" ]] \
        || die "smoke: disabled user's Private dir lost mode 0700"
    log "smoke: LDAP disable removes passdb/SMB while keeping Private dir/data"
    smoke_ldap_admin modify "dn: uid=smokeuser2,ou=people,${suffix}
changetype: modify
replace: sambaAcctFlags
sambaAcctFlags: [U          ]"
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _pdb="$(passdb_list_users || true)"
        if grep -qx "smokeuser" <<<"${_pdb}" && grep -qx "smokeuser2" <<<"${_pdb}"; then break; fi
        sleep 1
    done
    if ! grep -qx "smokeuser2" <<<"${_pdb:-}"; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: re-enabled LDAP user smokeuser2 did not get a passdb entry back"
    fi
    printf '%s\n' "${SMOKE_PASS2}" | KRB5CCNAME="${tmp}/reenabled.ccache" kinit_t "smokeuser2@${realm}" >/dev/null 2>&1 \
        || die "smoke: kinit smokeuser2 failed after re-enable"
    KRB5CCNAME="${tmp}/reenabled.ccache" timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" \
        "//${fqdn}/smoke" -c 'ls' >"${tmp}/reenabled.out" 2>&1 \
        || { cat "${tmp}/reenabled.out" >&2; die "smoke: re-enabled smokeuser2 SMB login failed"; }
    log "smoke: LDAP re-enable restores SMB access (subscribed sync proven)"

    # 4) Deletion (departure): Unix account + passdb swept, Private
    # dir/data kept; the existing ticket no longer passes SMB and the KDC
    # refuses new kinit for the removed LDAP entry.
    smoke_ldap_admin modify "dn: cn=smoke,ou=groups,${suffix}
changetype: modify
delete: memberUid
memberUid: smokeuser2"
    smoke_ldap_admin delete "uid=smokeuser2,ou=people,${suffix}"
    for _i in $(seq 1 $(( ldap_sync_interval * 3 + 15 ))); do
        _pdb="$(passdb_list_users || true)"
        if ! getent passwd smokeuser2 >/dev/null 2>&1 && ! grep -qx "smokeuser2" <<<"${_pdb}"; then break; fi
        sleep 1
    done
    if getent passwd smokeuser2 >/dev/null 2>&1 || grep -qx "smokeuser2" <<<"${_pdb:-}"; then
        tail -30 "${tmp}/smbd.log" >&2
        die "smoke: departed LDAP user smokeuser2 still has Unix account or passdb entry"
    fi
    [[ -d "${PRIV_BASE}/smokeuser2" && -f "${PRIV_BASE}/smokeuser2/keep.txt" ]] \
        || die "smoke: departed user's Private dir/data was removed (must be kept)"
    if timeout -k 5 20 smbclient -k -p "${SMB_PORT}" -s "${SMB_CONF}" "//${fqdn}/smoke" -c 'ls' >"${tmp}/departed.out" 2>&1; then
        die "smoke: departed LDAP user smokeuser2 still authenticated over SMB"
    fi
    _departed_out="$(cat "${tmp}/departed.out" 2>/dev/null || true)"
    if grep -qiE 'NT_STATUS_(CONNECTION_REFUSED|CONNECTION_RESET|HOST_UNREACHABLE|NETWORK_UNREACHABLE|IO_TIMEOUT|TIMEDOUT)' <<<"${_departed_out}" \
        || ! grep -qE 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|NO_SUCH_USER|WRONG_PASSWORD|ACCOUNT_DISABLED)' <<<"${_departed_out}"; then
        cat "${tmp}/departed.out" >&2
        die "smoke: departed-user SMB denial failed for an unexpected reason"
    fi
    if printf '%s\n' "${SMOKE_PASS2}" | KRB5CCNAME="${tmp}/departed.ccache" kinit_t "smokeuser2@${realm}" >/dev/null 2>&1; then
        die "smoke: kinit succeeded for the deleted LDAP user (KDC still has the entry)"
    fi
    log "smoke: LDAP deletion sweeps Unix+passdb, keeps Private, and KDC/SMB deny"

    # DIAGNOSTIC (exit-143 chase): stream smbd's last words plus a 1s
    # process-table heartbeat across the historical death window. Both
    # self-terminate (tail via timeout, heartbeat via bounded loop) so a
    # healthy smoke run is unaffected.
    ( timeout -s KILL 150 tail -n 30 -F "${tmp}/smbd.log" 2>/dev/null || true ) &
    ( for _i in $(seq 1 25); do echo "--- ps heartbeat ${_i} ---" >&2; ps -eo pid,ppid,pgid,etime,comm 2>/dev/null | head -22 >&2; sleep 1; done ) &

    sleep 2
    # Discovery moved to the separate contract-driven discovery app.
    smoke_ctdb_contract_checks "${tmp}"

    log "Kerberos-only SMB + NTLM refusal + share read/write proven (production mount path)"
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

# Only dispatch when executed, not when sourced: the NAS-83 wait unit
# tests source this file (stubbing ldap_search/die/sleep) to exercise
# ldap_people_ready/ldap_wait_for_people/wait_for_pgid_child without
# starting a member.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
case "${1:-}" in
    --version|-V) samba_version ;;
    --smoke) smoke ;;
    --help|-h) sed -n '2,40p' "$0" ;;
    "") run_member ;;
    *) die "unknown argument: $1 (try --help)" ;;
esac
fi
