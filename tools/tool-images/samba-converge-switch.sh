#!/usr/bin/env bash
# Real-image auth switch through the production converge/lifecycle path.
#
# Reuses the populated production-shaped state directories from the Samba
# pod smoke, runs the real dxp4800-site-converge binary with lifecycle
# enforcement, real containers on the dxp4800-net bridge, real ldaps/kinit/
# SMB probes and real nftables DNAT, then switches LDAP+Heimdal+Samba to a
# new generation (new image digests/instance ids, same minor/patch version)
# and repeats the auth readbacks.
#
# Honest stub boundary (only host/converge edges are stubbed):
#   - systemctl -> real podman container start/stop (the generated Quadlet
#     is parsed for ContainerName/Image/Environment/Volume/AddHost/
#     AddCapability/Network/HostName; the local built image tag is used
#     because the synthetic generation digests are not pullable);
#   - podman pull -> records the pull and succeeds (digests synthetic);
#   - early-config -> no-op (mounts are explicit in this harness);
#   - sops -> fixed throwaway test credentials matching the pod smoke.
# Everything else is real: dxp4800-site-converge, lifecycle switch/rollback,
# ready probes via podman exec, nftables DNAT, containers, bridge, and the
# ldaps/kinit/SMB readbacks.
#
# Usage: samba-converge-switch.sh <args...>
set -euo pipefail

BUILDER="$1"; SAMBA_IMG="$2"; LDAP_IMG="$3"; HEIMDAL_IMG="$4"
WORK_SMOKE="$5"; LDAPSTATE="$6"; HEIMDALSTATE="$7"; CASTATE="$8"; SHARED="$9"
SAMBASTATE="${10}"; PRIVATEGUEST="${11}"; REALM="${12}"; SUFFIX="${13}"
FQDN="${14}"; PASS="${15}"; PASS2="${16}"; CONVERGE_BIN="${17}"
READER_PASS="${18}"

: "${WORK_SMOKE}" "${PASS2}" "${READER_PASS}"
LAN_IP="203.0.113.12"
log() { printf 'converge-switch: %s\n' "$*" >&2; }
die() { printf 'converge-switch: error: %s\n' "$*" >&2; exit 1; }
# Phase timing for the CI-speedup investigation: every cell boundary logs
# wall-clock epoch seconds so a completed run yields a measured breakdown
# (the runner flushes step output at step end, so per-line CI timestamps
# cannot be used for this).
phase() { printf 'converge-switch: phase %s at %s\n' "$1" "$(date +%s)" >&2; }

[[ -x "${CONVERGE_BIN}" ]] || die "converge binary missing/not executable: ${CONVERGE_BIN}"
[[ "${REALM}" =~ ^[A-Z0-9][A-Z0-9.-]*$ ]] || die "bad realm: ${REALM}"
[[ "${SUFFIX}" =~ ^dc=[a-z0-9-]+(,dc=[a-z0-9-]+)+$ ]] || die "bad suffix: ${SUFFIX}"
[[ "${FQDN}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] \
    || die "bad server FQDN: ${FQDN}"
command -v nft >/dev/null || die "nft missing (real DNAT requires nftables)"
command -v python3 >/dev/null || die "python3 missing"
command -v ip >/dev/null || die "ip missing"
command -v "${BUILDER}" >/dev/null || die "builder missing: ${BUILDER}"
REAL_PODMAN="$(command -v podman || true)"
[[ -n "${REAL_PODMAN}" ]] || die "podman missing"
NFT_BIN="$(command -v nft)"

WORK="$(mktemp -d)"

# Thirteenth-review finding B (fifteenth-review item 1: `base` added so
# the union of the cells is the old full chain): samba E2E cell matrix.
# Each CI cell runs this script with CELL set to one scope (`base` runs
# gen1+gen2+gen3+phase_retry with no scenario; the rest run gen1+gen2
# plus one scenario); every cell performs its own independent setup
# (fresh WORK, reset bridge/state) and shares nothing with other cells.
# `all` preserves the historical full-chain order.
CELL="${CELL:-all}"
case "${CELL}" in
    all|base|A|C|B1|B2|D1|D23) ;;
    *) echo "error: unknown CELL: ${CELL} (want all|base|A|C|B1|B2|D1|D23)" >&2; exit 2 ;;
esac

# Thirteenth-review B: helper verbs hoisted to top level. The phase
# functions below used to carry these definitions inline, which broke
# single-cell runs whose path skips the defining phase (e.g. cell_C
# calling smbd_kill_after_join without phase_a_prep). Top-level
# definition restores the historical source-time availability.
samba_version_bundle() { # $1 container
    "${REAL_PODMAN}" exec "$1" sh -c \
        'LC_ALL=C dpkg-query -W samba ctdb samba-common-bin smbclient; smbd --version' \
        2>/dev/null
}
ldap_version_bundle() { # $1 container
    "${REAL_PODMAN}" exec "$1" sh -c \
        'LC_ALL=C dpkg-query -W slapd slapd-contrib ldap-utils' 2>/dev/null
}
heimdal_version_bundle() { # $1 container
    "${REAL_PODMAN}" exec "$1" sh -c \
        'LC_ALL=C dpkg-query -W heimdal-kdc heimdal-clients ldap-utils' 2>/dev/null
}
readback_auth() { # $1 samba container, $2 ldap container, $3 label
    local sc="$1" lc="$2" label="$3" out=""
    # Resolution witness: which address the FQDN resolves to inside the
    # Samba container (AddHost must pin it to the LDAP entry VIP).
    log "${label}: fqdn resolution in ${sc}: $("${REAL_PODMAN}" exec "${sc}" sh -c 'getent hosts "'"${FQDN}"'"; grep "'"${FQDN}"'" /etc/hosts' 2>&1 || true)"
    # Point 1: real internal-VIP ldaps bind from the Samba container with
    # the production CA + hostname verification (ldap VIP DNAT + TLS SAN).
    # shellcheck disable=SC2016 # script must expand inside the container
    if ! out="$("${REAL_PODMAN}" exec -i "${sc}" sh -c '
set -eu
fqdn="$1"; suffix="$2"
umask 077
tmp="$(mktemp -d)"
trap "rm -rf "$tmp"" EXIT
cat /etc/ldap-ca/ca-cert.pem /etc/ssl/certs/ca-certificates.crt >"$tmp/ca.pem"
printf "TLS_CACERT %s\nTLS_REQCERT demand\n" "$tmp/ca.pem" >"$tmp/ldap.conf"
pw="$(sed -n "s/^LDAP_READ_PASS=//p" /run/secrets/samba.env | head -n 1)"
[ -n "$pw" ]
# No trailing newline: ldapwhoami -y reads the file raw and a trailing
# newline becomes part of the password (Invalid credentials), while -w
# callers elsewhere pass the exact string.
printf "%s" "$pw" >"$tmp/pw"
chmod 600 "$tmp/pw"
LDAPCONF="$tmp/ldap.conf" timeout 15 ldapwhoami -x \
    -H "ldaps://${fqdn}:636/" \
    -D "cn=samba-reader,ou=services,${suffix}" -y "$tmp/pw"
' sh "${FQDN}" "${SUFFIX}" 2>&1)"; then
        # Contrast from the directory side (same secrets, loopback path):
        # reader bind to localhost plus an admin search proving the entry
        # exists. Localhost-OK + VIP-fail means the VIP reaches the wrong
        # server; both-fail means entry/password skew in the directory.
        # shellcheck disable=SC2016 # script must expand inside the container
        out="${out}; ldap-side contrast: $("${REAL_PODMAN}" exec "${lc}" sh -c '
set -eu
fqdn="$1"; suffix="$2"
pw="$(sed -n "s/^LDAP_READ_PASS=//p" /run/secrets/ldap.env | head -n 1)"
[ -n "$pw" ]
echo "pw_lines=$(grep -c "^LDAP_READ_PASS=" /run/secrets/ldap.env) pw_len=$(printf "%s" "$pw" | wc -c)"
if LDAPCONF=/var/lib/ldap/ldap.conf timeout 10 ldapwhoami -x -H "ldaps://${fqdn}:636/" -D "cn=samba-reader,ou=services,${suffix}" -w "$pw" 2>&1; then echo READER_VIP_OK; else echo READER_VIP_FAIL; fi
admin_pw="$(sed -n "s/^LDAP_ADMIN_PASS=//p" /run/secrets/ldap.env | head -n 1)"
[ -n "$admin_pw" ]
LDAPCONF=/var/lib/ldap/ldap.conf timeout 10 ldapsearch -x -H "ldaps://${fqdn}:636/" -D "cn=admin,${suffix}" -w "$admin_pw" -LLL -b "cn=samba-reader,ou=services,${suffix}" dn pwdChangedTime pwdAccountLockedTime pwdFailureTime 2>&1 || echo ADMIN_SEARCH_FAIL
' sh "${FQDN}" "${SUFFIX}" 2>&1 || true)"
        die "${label}: real ldaps bind readback failed (${FQDN}:636 CA-verified): ${out}"
    fi
    log "${label}: ldaps bind OK (VIP ${FQDN}:636, CA/hostname verified): ${out}"
    # Points 2 + 3: real kinit service+user against the KDC VIP, then
    # Kerberos SMB login/write/read through the LAN entry DNAT (the same
    # target family the contract's entry probe uses). Password arrives on
    # stdin, never in the repo or process arguments.
    # A freshly restarted container reports CTDB healthy before smbd
    # accepts on 445, so retry the identical real check a bounded number
    # of times instead of failing single-shot on startup skew. Every
    # attempt is the full real login/write/read; only a pass ends this.
    # shellcheck disable=SC2016 # script must expand inside the container
    local _attempt
    out=""
    for _attempt in $(seq 1 4); do
        if out="$(printf '%s\n' "${PASS}" | "${REAL_PODMAN}" exec -i "${sc}" sh -c '
set -eu
label="$1"; fqdn="$2"; realm="$3"; lan_ip="$4"
IFS= read -r user_pass || exit 1
umask 077
tmp="$(mktemp -d)"
trap "rm -rf "$tmp"" EXIT
KRB5CCNAME="$tmp/service.ccache" timeout 15 kinit -k \
    -t /etc/samba/keytab/nas.keytab "cifs/${fqdn}@${realm}"
KRB5CCNAME="$tmp/service.ccache" timeout 15 klist -s
printf "%s\n" "$user_pass" | KRB5CCNAME="$tmp/user.ccache" timeout 15 kinit "smokeuser@${realm}"
KRB5CCNAME="$tmp/user.ccache" timeout 15 klist -s
printf "switch-%s\n" "$label" >"$tmp/put.txt"
KRB5CCNAME="$tmp/user.ccache" timeout 25 smbclient -k --use-krb5-ccache="$tmp/user.ccache" -I "$lan_ip" \
    "//${fqdn}/Public" \
    -c "put $tmp/put.txt switch-put.txt; get switch-put.txt $tmp/got.txt" >/dev/null
cmp -s "$tmp/put.txt" "$tmp/got.txt"
' sh "${label}" "${FQDN}" "${REALM}" "${LAN_IP}" 2>&1)"; then
            break
        fi
        if [[ "${_attempt}" -ge 4 ]]; then
            die "${label}: real kinit/SMB login/write/read readback failed: ${out}"
        fi
        log "${label}: kinit/SMB attempt ${_attempt}/4 failed, retrying in 15s: ${out}"
        sleep 15
    done
    log "${label}: kinit + Kerberos SMB login/write/read OK (LAN DNAT ${LAN_IP}->VIP)"
    # The LDAP container argument remains part of the signature for callers;
    # confirm it is running as expected.
    [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${lc}" 2>/dev/null)" == "true" ]] \
        || die "${label}: LDAP container ${lc} is not running"
}
capture_join_bundle() { # $1 tag, $2 survivor container, $3 survivor IP, $4 newcomer IP
    # Deterministic join-bundle capture (low-latency, unlike the cadence
    # sampler): polls the newcomer status until it shows the joined
    # both-OK view, then captures a same-sample bundle (both sides'
    # status + getdbmap, shared peers) that the tenth-review finding 1
    # proof consumes unchanged. The blind sampler can miss the seconds
    # short both-OK window after join entirely; this watcher waits for
    # the moment instead of racing it — but the survivor is drained and
    # stopped seconds later, so the capture uses one exec per side
    # (survivor first) rather than six sequential execs. A residual race
    # remains when the drain is instant; holding the old generation
    # open until a newcomer-joined readback lands would need a product
    # semantic change (open operator decision, not made here). Up to two
    # bundles, then exits; on timeout it leaves a best-effort note and
    # the proof fails loudly on the file as usual.
    local tag="$1" surv_c="$2" surv_ip="$3" new_ip="$4"
    local clog="${WORK}/capture-${tag}.log"
    : >"${clog}" || die "capture ${tag}: cannot reset log"
    (
    _captured=0
    for _ctry in $(seq 1 300); do
        for _kc in $("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true); do
            [[ "${_kc}" == "${surv_c}" ]] && continue
            case " ${_known_cnames} " in *" ${_kc} "*) continue ;; esac
            case "${_kc}" in *samba*) ;; *) continue ;; esac
            _cst="$("${REAL_PODMAN}" exec "${_kc}" timeout -k 5 15 ctdb status 2>&1 || true)"
            if grep -qF "${surv_ip}" <<<"${_cst}" && grep -qF "${new_ip}" <<<"${_cst}" \
                && grep -q "Size:2" <<<"${_cst}" && grep -q "Recovery mode:NORMAL" <<<"${_cst}" \
                && [[ "$(grep -c ' OK' <<<"${_cst}")" -ge 2 ]] \
                && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_cst}"; then
                # Latency-critical: the survivor is drained (the drain
                # fixture always reads zero live sessions) and stopped
                # seconds after the newcomer first shows joined, so the
                # bundle is captured with two execs — one per side,
                # status+map in a single shell each, survivor first (it
                # is the side that disappears). Six sequential execs
                # used to land after the survivor was already stopped.
                # Nodes files are left to the blind sampler (it captures
                # them every 2s); the proof consumes status+map only.
                _surv_all="$("${REAL_PODMAN}" exec "${surv_c}" sh -c 'ctdb status 2>&1; printf "\n---BUNDLE-SPLIT---\n"; ctdb getdbmap 2>&1' 2>&1 || true)"
                _newc_all="$("${REAL_PODMAN}" exec "${_kc}" sh -c 'ctdb status 2>&1; printf "\n---BUNDLE-SPLIT---\n"; ctdb getdbmap 2>&1' 2>&1 || true)"
                case "${_surv_all}" in
                    *---BUNDLE-SPLIT---*)
                        _surv_st="${_surv_all%%---BUNDLE-SPLIT---*}"
                        _surv_map="${_surv_all#*---BUNDLE-SPLIT---}" ;;
                    *) _surv_st="${_surv_all}"; _surv_map="" ;;
                esac
                case "${_newc_all}" in
                    *---BUNDLE-SPLIT---*)
                        _newc_st="${_newc_all%%---BUNDLE-SPLIT---*}"
                        _newc_map="${_newc_all#*---BUNDLE-SPLIT---}" ;;
                    *) _newc_st="${_newc_all}"; _newc_map="" ;;
                esac
                {
                    echo "=== sample captured-${tag}-${_captured} $(date -u +%FT%TZ)";
                    echo "--- shared peers:"; cat /mnt/tank/appdata/samba/ctdb/peers 2>&1 || true;
                    echo "--- survivor ${surv_c} ctdb status:"; printf '%s\n' "${_surv_st}";
                    echo "--- survivor ${surv_c} getdbmap:"; printf '%s\n' "${_surv_map}";
                    echo "--- newcomer ${_kc} ctdb status:"; printf '%s\n' "${_newc_st}";
                    echo "--- newcomer ${_kc} getdbmap:"; printf '%s\n' "${_newc_map}";
                } >>"${clog}" 2>&1
                _captured=$((_captured + 1))
                if [[ "${_captured}" -ge 2 ]]; then exit 0; fi
            fi
        done
        sleep 1
    done
    echo "capture ${tag}: newcomer ${new_ip} never showed a joined both-OK status within 300 polls; best-effort only" >>"${clog}" 2>&1
    exit 0
    ) &
    printf -v "_KILLER_PID_${tag}" '%s' "$!"
    log "capture ${tag}: watching for newcomer ${new_ip} to join survivor ${surv_ip} (deterministic bundle, race-free)"
}
smbd_killer_stop() { # $1 tag
    local tag="$1"
    local var="_KILLER_PID_${tag}" pid=""
    pid="${!var:-}" || true
    if [[ -n "${pid}" ]]; then
        kill "${pid}" >/dev/null 2>&1 || true
        wait "${pid}" >/dev/null 2>&1 || true
    fi
    log "killer ${tag}: stopped"
}
smbd_kill_after_join() { # $1 tag, $2 survivor container, $3 survivor IP, $4 newcomer IP
    local tag="$1" surv_c="$2" surv_ip="$3" new_ip="$4"
    local klog="${WORK}/killer-${tag}.log"
    : >"${klog}" || die "killer ${tag}: cannot reset log"
    (
    for _ktry in $(seq 1 300); do
        for _kc in $("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true); do
            # Never touch the survivor: during overlap its own status
            # also lists both generations and would match below.
            [[ "${_kc}" == "${surv_c}" ]] && continue
            case " ${_known_f6_cnames:-} " in *" ${_kc} "*) continue ;; esac
            _kst="$("${REAL_PODMAN}" exec "${_kc}" timeout -k 5 15 ctdb status 2>&1 || true)"
            if grep -qF "${surv_ip}" <<<"${_kst}" && grep -qF "${new_ip}" <<<"${_kst}" \
                && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_kst}"; then
                {
                    echo "=== killer ${tag}: join observed in ${_kc} ==="
                    echo "--- newcomer ${_kc} ctdb status:"
                    printf '%s\n' "${_kst}"
                    echo "--- newcomer ${_kc} nodes:"
                    "${REAL_PODMAN}" exec "${_kc}" cat /etc/ctdb/nodes 2>&1 || true
                    echo "--- survivor ${surv_c} ctdb status:"
                    "${REAL_PODMAN}" exec "${surv_c}" ctdb status 2>&1 || true
                    echo "--- survivor ${surv_c} nodes:"
                    "${REAL_PODMAN}" exec "${surv_c}" cat /etc/ctdb/nodes 2>&1 || true
                    echo "--- killing smbd in ${_kc} ---"
                    "${REAL_PODMAN}" exec "${_kc}" pkill -9 -x smbd 2>&1 || true
                    for _wt in $(seq 1 30); do
                        [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${_kc}" 2>/dev/null || true)" == "false" ]] && break
                        sleep 1
                    done
                    echo "--- ${_kc} running after kill: $("${REAL_PODMAN}" inspect -f '{{.State.Running}} {{.State.ExitCode}}' "${_kc}" 2>/dev/null || true) ---"
                } >>"${klog}" 2>&1
                exit 0
            fi
        done
        sleep 1
    done
    echo "killer ${tag}: newcomer ${new_ip} never joined within 300s" >>"${klog}" 2>&1
    exit 1
    ) &
    printf -v "_KILLER_PID_${tag}" '%s' "$!"
    log "killer ${tag}: watching for newcomer ${new_ip} to join survivor ${surv_ip}"
}
smbd_kill_after_solo_healthy() { # $1 tag, $2 newcomer IP (tenth-review finding 4, cell D1)
    # Variant of smbd_kill_after_join for a rollback whose survivor is
    # down (fenced): no two-generation agreement can ever appear, so the
    # killer fires when the NEWCOMER ALONE answers healthy (singleton
    # counts) and kills its smbd, forcing the probe failure that rolls
    # back to the fenced old generation. If the newcomer never gets
    # healthy the switch fails on its own and the cell still asserts
    # rollback + SMB; the killer timing out is therefore not fatal.
    local tag="$1" new_ip="$2"
    local klog="${WORK}/killer-${tag}.log"
    : >"${klog}" || die "killer ${tag}: cannot reset log"
    (
    _seen_healthy=""
    for _ktry in $(seq 1 150); do
        for _kc in $("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true); do
            case " ${_known_f6_cnames:-} " in *" ${_kc} "*) continue ;; esac
            _kst="$("${REAL_PODMAN}" exec "${_kc}" timeout -k 5 15 ctdb status 2>&1 || true)"
            if grep -qF "${new_ip}" <<<"${_kst}" \
                && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_kst}"; then
                # Solo-healthy ctdb is not enough: smbd may not serve yet
                # (a solo newcomer answers healthy before the first sync
                # finishes) and a kill now would miss. Fire only once
                # smbd exists, so the forced death always lands in the
                # serving window the probe checks.
                if [[ -z "${_seen_healthy}" ]]; then
                    echo "killer ${tag}: newcomer solo-healthy in ${_kc}, waiting for smbd" >>"${klog}" 2>&1
                    _seen_healthy=1
                fi
                if "${REAL_PODMAN}" exec "${_kc}" pgrep -x smbd >/dev/null 2>&1; then
                    {
                        echo "=== killer ${tag}: newcomer solo-healthy in ${_kc} ==="
                        printf '%s\n' "${_kst}"
                        echo "--- killing smbd in ${_kc} ---"
                        "${REAL_PODMAN}" exec "${_kc}" pkill -9 -x smbd 2>&1 || true
                        for _wt in $(seq 1 30); do
                            [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${_kc}" 2>/dev/null || true)" == "false" ]] && break
                            sleep 1
                        done
                        echo "--- ${_kc} running after kill: $("${REAL_PODMAN}" inspect -f '{{.State.Running}} {{.State.ExitCode}}' "${_kc}" 2>/dev/null || true) ---"
                    } >>"${klog}" 2>&1
                    exit 0
                fi
            fi
        done
        sleep 1
    done
    echo "killer ${tag}: newcomer ${new_ip} never solo-healthy within 150s (switch fails on its own)" >>"${klog}" 2>&1
    exit 0
    ) &
    printf -v "_KILLER_PID_${tag}" '%s' "$!"
    log "killer ${tag}: watching for newcomer ${new_ip} to answer healthy alone"
}
kill_family() {
    pkill -"${1}" -x ctdbd 2>/dev/null || true
    pkill -"${1}" -x ctdb-eventd 2>/dev/null || true
    pkill -"${1}" -x ctdb-recoverd 2>/dev/null || true
    pkill -"${1}" -f 'ctdb_mutex_fcntl_helper /tmp/b2/cluster\.lock' 2>/dev/null || true
}
cleared_audit_count() { # $1 = fence-flag path; prints cleared.* copy count
    find "$(dirname "$1")" -maxdepth 1 -name "$(basename "$1").cleared.*" 2>/dev/null | wc -l
}
cleanup() {
    local _u _c
    # Stop background helpers first: on a die() path the F6 sampler (and a
    # possibly still-watching smbd killer) would otherwise keep appending
    # to ${WORK} while it is removed below, printing confusing
    # "No such file" noise after the real error.
    if [[ -n "${_f6_sampler_pid:-}" ]]; then
        kill "${_f6_sampler_pid}" >/dev/null 2>&1 || true
    fi
    local _kvar _kpid
    for _kvar in $(compgen -v _KILLER_PID_ 2>/dev/null || true); do
        _kpid="${!_kvar:-}" || true
        [[ -n "${_kpid}" ]] && kill "${_kpid}" >/dev/null 2>&1 || true
    done
    if [[ -d "${WORK}/active" ]]; then
        for _u in "${WORK}"/active/*; do
            [[ -f "${_u}" ]] || continue
            _c="$(cat "${_u}" 2>/dev/null || true)"
            [[ -n "${_c}" ]] && "${REAL_PODMAN}" rm -f "${_c}" >/dev/null 2>&1 || true
        done
    fi
    # Sweep untracked leftovers too: a never-started newcomer (e.g. the
    # squatted gen4, Created and never recorded in active/) would
    # otherwise keep its IPAM lease and poison the next pass/roundtrip
    # with an address-in-use failure for the wrong reason.
    "${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null \
        | grep -E '^dxp4800-(app|squat)-' | while IFS= read -r _c; do
        "${REAL_PODMAN}" rm -f "${_c}" >/dev/null 2>&1 || true
    done || true
    "${NFT_BIN}" delete table inet dxp4800_entry >/dev/null 2>&1 || true
    "${NFT_BIN}" delete table inet diag >/dev/null 2>&1 || true
    "${REAL_PODMAN}" network rm -f dxp4800-net >/dev/null 2>&1 || true
    rm -rf "${WORK}"
}

latest_receipt() {
    python3 - "${WORK}/state/receipts" "$1" <<'PY'
import glob, os, sys
d, pat = sys.argv[1], sys.argv[2]
fs = sorted(glob.glob(os.path.join(d, pat)), key=os.path.getmtime)
print(fs[-1] if fs else "")
PY
}

active_unit() { # $1 = app
    local app="$1" f
    for f in "${WORK}/active/dxp4800-app-${app}-"*; do
        [[ -f "${f}" ]] || continue
        basename "${f}"
        return 0
    done
    return 1
}

instance_id_for() { # $1 = full unit name
    local u="$1"
    u="${u#dxp4800-app-}"
    u="${u%.service}"
    printf '%s\n' "${u##*-}"
}

net_sampler() { # background: sample bridge/container/nft/in-container reachability
    local tag="$1" _cprobe _cip _hcip
    while true; do
        {
            printf '%s\n' "--- sample ${tag} $(date -u +%FT%TZ) ---"
            ip -o link show dxp4800br0 2>&1 || true
            ip -o addr show dxp4800br0 2>&1 || true
            ip neigh show dev dxp4800br0 2>&1 || true
            sysctl -n net.ipv4.ip_forward 2>&1 || true
            if command -v bridge >/dev/null 2>&1; then bridge link 2>&1 || true; fi
            # FDB pinpoints L2 misdelivery (duplicate MAC on two ports, a
            # stale entry pointing at a dead veth): the CTDB join is the
            # first cross-generation traffic, so a poisoned entry wedges
            # exactly the new-old TCP while ARP (broadcast) still works.
            # sysfs first: the bridge tool may be missing on the host.
            for _br in /sys/class/net/*/brforward; do
                [[ -f "${_br}" ]] || continue
                printf '%s\n' "--- fdb ${_br} ---"
                cat "${_br}" 2>&1 || true
            done
            if command -v bridge >/dev/null 2>&1; then bridge fdb show br dxp4800br0 2>&1 || true; fi
            # Policy routing / NAT tables can blackhole one direction
            # while the filter table stays empty: capture them all.
            if command -v ip >/dev/null 2>&1; then ip rule show 2>&1 || true; fi
            if command -v iptables >/dev/null 2>&1; then
                for _t in filter nat mangle; do
                    printf '%s\n' "--- iptables -t ${_t} ---"
                    iptables -t "${_t}" -L -n --line-numbers 2>&1 | head -n 30 || true
                done
            fi
            if command -v ebtables >/dev/null 2>&1; then ebtables -L FORWARD 2>&1 | head -n 10 || true; fi
            "${REAL_PODMAN}" ps --format '{{.Names}} {{.Status}}' 2>&1 || true
            "${NFT_BIN}" list table inet dxp4800_entry 2>&1 | head -n 30 || true
            "${NFT_BIN}" list table inet diag 2>&1 || true
            ip -s link show dxp4800br0 2>&1 | head -n 12 || true
            for _rf in net.ipv4.conf.dxp4800br0.rp_filter net.ipv4.conf.all.rp_filter net.ipv4.conf.dxp4800br0.forwarding; do
                sysctl -n "${_rf}" 2>&1 || true
            done
            if command -v conntrack >/dev/null 2>&1; then
                conntrack -L -d 10.89.0.10 2>&1 | head -n 20 || true
            fi
            if command -v iptables >/dev/null 2>&1; then
                iptables -S 2>&1 | head -n 40 || true
            fi
            # In-container reachability: VIP (DNAT hairpin path) vs the
            # container's own bridge IP (control: no DNAT involved).
            _cprobe="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-ldap-' | head -n 1 || true)"
            if [[ -n "${_cprobe}" ]]; then
                _cip="$("${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${_cprobe}" 2>/dev/null || true)"
                if timeout 5 "${REAL_PODMAN}" exec "${_cprobe}" bash -c 'exec 3<>/dev/tcp/10.89.0.10/636' 2>&1; then
                    printf '%s\n' "--- in-container ${_cprobe}: VIP 10.89.0.10:636 REACHABLE ---"
                else
                    printf '%s\n' "--- in-container ${_cprobe}: VIP 10.89.0.10:636 UNREACHABLE (rc=$?) ---"
                fi
                if [[ -n "${_cip}" ]]; then
                    if timeout 5 "${REAL_PODMAN}" exec "${_cprobe}" bash -c "exec 3<>/dev/tcp/${_cip}/636" 2>&1; then
                        printf '%s\n' "--- in-container ${_cprobe}: own ${_cip}:636 REACHABLE ---"
                    else
                        printf '%s\n' "--- in-container ${_cprobe}: own ${_cip}:636 UNREACHABLE (rc=$?) ---"
                    fi
                fi
                # Control: LAN-side DNAT rule has no iifname constraint, so it
                # exercises DNAT+forward while bypassing the bridge-iifname
                # question entirely.
                if timeout 5 "${REAL_PODMAN}" exec "${_cprobe}" bash -c 'exec 3<>/dev/tcp/203.0.113.12/636' 2>&1; then
                    printf '%s\n' "--- in-container ${_cprobe}: LAN 203.0.113.12:636 REACHABLE ---"
                else
                    printf '%s\n' "--- in-container ${_cprobe}: LAN 203.0.113.12:636 UNREACHABLE (rc=$?) ---"
                fi
                # Host-originated controls (no container stack involved):
                # direct to container IP (no DNAT, no FORWARD) and via VIP
                # (OUTPUT DNAT, no FORWARD).
                _hcip="${_cip:-10.89.218.10}"
                if timeout 5 bash -c "exec 3<>/dev/tcp/${_hcip}/636" 2>&1; then
                    printf '%s\n' "--- host: direct ${_hcip}:636 REACHABLE ---"
                else
                    printf '%s\n' "--- host: direct ${_hcip}:636 UNREACHABLE (rc=$?) ---"
                fi
                if timeout 5 bash -c 'exec 3<>/dev/tcp/10.89.0.10/636' 2>&1; then
                    printf '%s\n' "--- host: VIP 10.89.0.10:636 REACHABLE (OUTPUT DNAT) ---"
                else
                    printf '%s\n' "--- host: VIP 10.89.0.10:636 UNREACHABLE (rc=$?) ---"
                fi
                for _diag in "cat /proc/net/route" "cat /proc/net/arp" "cat /sys/class/net/eth0/address /sys/class/net/eth0/operstate" "cat /proc/net/fib_trie"; do
                    printf '%s\n' "--- in-container ${_cprobe}: ${_diag} => $("${REAL_PODMAN}" exec "${_cprobe}" bash -c "${_diag}" 2>&1 | head -n 12 | tr '\n' '|')"
                done
                # Socket-level proof of SYN arrival: a stuck handshake piles
                # SYN-RECV entries (03) and ListenDrops/Overflows in netstat.
                printf '%s\n' "--- in-container ${_cprobe}: syn-recv count => $("${REAL_PODMAN}" exec "${_cprobe}" bash -c 'grep -c " 03 " /proc/net/tcp /proc/net/tcp6 2>/dev/null; grep -E "ListenDrops|ListenOverflows|SyncCookiesSent" /proc/net/netstat 2>/dev/null | head -n 4' 2>&1 | tr '\n' '|')"
            fi
            # Every other app container: does it hold the IP inspect
            # reports, and is its own service port reachable locally?
            # (Answers whether a probe target is local at all.)
            for _ac in $("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-' || true); do
                [[ "${_ac}" == "${_cprobe}" ]] && continue
                _aport=88
                case "${_ac}" in
                    *samba*) _aport=445 ;;
                    *ldap*) _aport=636 ;;
                esac
                _aip="$("${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${_ac}" 2>/dev/null || true)"
                printf '%s\n' "--- in-container ${_ac}: ip=${_aip} local-addrs => $("${REAL_PODMAN}" exec "${_ac}" bash -c 'grep -B1 "LOCAL" /proc/net/fib_trie' 2>&1 | head -n 8 | tr '\n' '|')"
                if [[ -n "${_aip}" ]]; then
                    if timeout 5 "${REAL_PODMAN}" exec "${_ac}" bash -c "exec 3<>/dev/tcp/${_aip}/${_aport}" 2>&1; then
                        printf '%s\n' "--- in-container ${_ac}: own ${_aip}:${_aport} REACHABLE ---"
                    else
                        printf '%s\n' "--- in-container ${_ac}: own ${_aip}:${_aport} UNREACHABLE (rc=$?) ---"
                    fi
                fi
            done || true
            # Heimdal KDC drill-down: loopback kinit bypasses the bridge
            # (proves KDC+hdb-LDAP vs bridge delivery), and the two TCP
            # checks split VIP DNAT hairpin vs direct container reachability.
            _hheim="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-heimdal-' | head -n 1 || true)"
            _hldap="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-ldap-' | head -n 1 || true)"
            if [[ -n "${_hheim}" ]]; then
                _hlip="$("${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${_hldap}" 2>/dev/null || true)"
                if timeout 5 "${REAL_PODMAN}" exec "${_hheim}" bash -c 'exec 3<>/dev/tcp/10.89.0.10/636' 2>&1; then
                    printf '%s\n' "--- heimdal ${_hheim}: VIP 10.89.0.10:636 REACHABLE ---"
                else
                    printf '%s\n' "--- heimdal ${_hheim}: VIP 10.89.0.10:636 UNREACHABLE (rc=$?) ---"
                fi
                if [[ -n "${_hlip}" ]]; then
                    if timeout 5 "${REAL_PODMAN}" exec "${_hheim}" bash -c "exec 3<>/dev/tcp/${_hlip}/636" 2>&1; then
                        printf '%s\n' "--- heimdal ${_hheim}: ldap-direct ${_hlip}:636 REACHABLE ---"
                    else
                        printf '%s\n' "--- heimdal ${_hheim}: ldap-direct ${_hlip}:636 UNREACHABLE (rc=$?) ---"
                    fi
                fi
                timeout 20 "${REAL_PODMAN}" exec "${_hheim}" sh -c "printf '[libdefaults]\n\tdefault_realm = %s\n[realms]\n\t%s = {\n\t\tkdc = %s:%s\n\t}\n' '${REALM}' '${REALM}' '127.0.0.1' '88' > /tmp/dxp4800-diag-krb5.conf && KRB5_CONFIG=/tmp/dxp4800-diag-krb5.conf KRB5CCNAME=/tmp/dxp4800-diag-loop.ccache kinit -k -t /keytab/nas.keytab 'cifs/${FQDN}@${REALM}' 2>&1; echo diag-kinit-127-rc=\$?" 2>&1 || printf '%s\n' "--- heimdal ${_hheim}: diag loopback kinit exec failed ---"
                timeout 5 "${REAL_PODMAN}" exec "${_hheim}" sh -c 'tail -n 15 /var/lib/heimdal/kdc.log 2>&1' 2>&1 || true
            fi
            # CTDB cross-generation mesh: the join is the first traffic that
            # spans generations. Record every samba container's cluster view
            # and test 4379 in both directions for each pair.
            _sambas="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-samba-' | head -n 4 || true)"
            if [[ -n "${_sambas}" ]]; then
                for _sc in ${_sambas}; do
                    printf '%s\n' "--- samba ${_sc}: ctdb status ---"
                    timeout 10 "${REAL_PODMAN}" exec "${_sc}" sh -c 'ctdb status 2>&1 | head -n 12' 2>&1 || true
                    printf '%s\n' "--- samba ${_sc}: addr/route/neigh ---"
                    timeout 10 "${REAL_PODMAN}" exec "${_sc}" sh -c 'ip -o addr show; ip route show; ip neigh show' 2>&1 || true
                    printf '%s\n' "--- samba ${_sc}: 4379 sockets ---"
                    timeout 10 "${REAL_PODMAN}" exec "${_sc}" sh -c 'ss -tn state all "( dport = :4379 or sport = :4379 )"' 2>&1 || true
                    _scip="$("${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${_sc}" 2>/dev/null || true)"
                    if [[ -n "${_scip}" ]]; then
                        printf '%s\n' "--- samba ${_sc}: ctdb.log tail ---"
                        timeout 10 "${REAL_PODMAN}" exec "${_sc}" sh -c "tail -n 30 /var/lib/samba/ctdb/nodes/${_scip}/ctdb.log 2>&1" 2>&1 || true
                        timeout 10 "${REAL_PODMAN}" exec "${_sc}" sh -c "grep -aiE 'starting|started|election|leader|recovery|generation|reject|connect|disconnect|cluster|takeover|healthy|unhealthy|startup|runstate|event' /var/lib/samba/ctdb/nodes/${_scip}/ctdb.log 2>&1 | tail -n 60" 2>&1 || true
                    fi
                    for _oc in ${_sambas}; do
                        [[ "${_oc}" == "${_sc}" ]] && continue
                        _oip="$("${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${_oc}" 2>/dev/null || true)"
                        if [[ -n "${_oip}" ]]; then
                            if timeout 5 "${REAL_PODMAN}" exec "${_sc}" bash -c "exec 3<>/dev/tcp/${_oip}/4379" 2>&1; then
                                printf '%s\n' "--- ctdb-mesh ${_sc} -> ${_oc} (${_oip}):4379 REACHABLE ---"
                            else
                                printf '%s\n' "--- ctdb-mesh ${_sc} -> ${_oc} (${_oip}):4379 UNREACHABLE (rc=$?) ---"
                            fi
                            if ! timeout 5 "${REAL_PODMAN}" exec "${_sc}" sh -c 'command -v ping' >/dev/null 2>&1; then
                                printf '%s\n' "--- ctdb-mtu ${_sc} -> ${_oc} (${_oip}): SKIP (no ping in container) ---"
                            elif timeout 8 "${REAL_PODMAN}" exec "${_sc}" ping -M "do" -s 1472 -c 1 -W 2 "${_oip}" >/dev/null 2>&1; then
                                printf '%s\n' "--- ctdb-mtu ${_sc} -> ${_oc} (${_oip}): 1472B DF OK ---"
                            else
                                printf '%s\n' "--- ctdb-mtu ${_sc} -> ${_oc} (${_oip}): 1472B DF FAILED (rc=$?) ---"
                            fi
                        fi
                    done
                done
            fi
            # Samba Kerberos drill-down: kvno proves the KDC issues service
            # tickets for the SMB SPN (the contract probe asserts the same).
            _hsamba="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-samba-' | head -n 1 || true)"
            if [[ -n "${_hsamba}" ]]; then
                timeout 25 "${REAL_PODMAN}" exec "${_hsamba}" bash -c "export KRB5CCNAME=/tmp/dxp4800-diag-smb.ccache; kinit -k -t /etc/samba/keytab/nas.keytab 'cifs/${FQDN}@${REALM}' 2>&1; echo diag-smb-kinit-rc=\$?; kvno 'cifs/${FQDN}@${REALM}' 2>&1; echo diag-smb-kvno-rc=\$?" 2>&1 || printf '%s\n' "--- samba ${_hsamba}: diag kvno exec failed ---"
                timeout 10 "${REAL_PODMAN}" exec "${_hsamba}" sh -c 'grep -c "^LDAP_READ_PASS=" /run/secrets/samba.env 2>&1; sed -n "s/^LDAP_READ_PASS=//p" /run/secrets/samba.env 2>&1 | head -n 1 | od -c 2>&1 | head -n 4' 2>&1 || true
            fi
            # Entry VIPs are claimed by production entry-commit; the harness
            # only observes them (see the addr show above).
        } >>"${WORK}/net-sample.log" 2>&1 || true
        sleep 5 || break
    done
}

run_converge() { # $1 = label
    local label="$1" rc=0 sampler_pid=""
    : >"${WORK}/net-sample.log"
    net_sampler "${label}" &
    sampler_pid="$!"
    "${CONVERGE_BIN}" --config "${WORK}/user/site.yaml" >"${WORK}/${label}.out" 2>"${WORK}/${label}.err" || rc=$?
    kill "${sampler_pid}" 2>/dev/null || true
    wait "${sampler_pid}" 2>/dev/null || true
    cat "${WORK}/${label}.out" "${WORK}/${label}.err" >&2
    if [[ "${rc}" -ne 0 ]]; then
        dump_switch_debug "${label}"
    fi
    return "${rc}"
}

dump_switch_debug() { # $1 = label (diagnostic-only; never fails the run)
    local c
    log "--- switch debug dump after ${1} failure (diagnostic-only) ---"
    "${REAL_PODMAN}" ps -a >&2 || true
    "${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null | grep '^dxp4800-app-' | while IFS= read -r c; do
        log "--- container ${c} ---"
        # shellcheck disable=SC2016 # $k/$v are Go-template range vars for podman, not shell
        "${REAL_PODMAN}" inspect -f '{{.Name}} {{.State.Status}} {{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "${c}" >&2 || true
        "${REAL_PODMAN}" logs --tail 50 "${c}" >&2 || true
    done || true
    ip addr >&2 || true
    "${NFT_BIN}" list table inet dxp4800_entry >&2 || true
    log "--- diagnostic counters ---"
    "${NFT_BIN}" list table inet diag >&2 || true
    log "--- full host ruleset (tables, chains, policies) ---"
    "${NFT_BIN}" list ruleset >&2 || true
    log "--- mid-run network samples (full) ---"
    cat "${WORK}/net-sample.log" >&2 || true
    log "--- systemctl call record (tail) ---"
    tail -n 100 "${WORK}/calls.log" >&2 || true
    if [[ -f "${WORK}/state/last-converge-degraded.json" ]]; then
        log "--- degraded marker (tail) ---"
        tail -c 3000 "${WORK}/state/last-converge-degraded.json" >&2 || true
    fi
    log "--- latest converge receipt (tail) ---"
    _rec_dump="$(latest_receipt 'converge-*Z-[0-9]*.json')"
    if [[ -n "${_rec_dump}" ]]; then
        tail -c 4000 "${_rec_dump}" >&2 || true
    else
        log "(no converge success-pattern receipt; failure receipts use -failed/-invalid suffixes)"
        for _fr in "${WORK}"/state/receipts/converge-*failed*.json "${WORK}"/state/receipts/converge-*invalid*.json; do
            [[ -f "${_fr}" ]] || continue
            log "--- ${_fr} (tail) ---"
            tail -c 4000 "${_fr}" >&2 || true
        done
    fi
    log "--- captured container logs (pre-stop, tail each) ---"
    for _cl in "${WORK}"/container-logs/*.log; do
        [[ -f "${_cl}" ]] || continue
        log "--- ${_cl} ---"
        tail -n 80 "${_cl}" >&2 || true
    done
}

container_ip() {
    "${REAL_PODMAN}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

wait_new_ctdb_healthy() { # $1 samba container, $2 surviving IP
    local c="$1" want_ip="$2" nodes st total deleted active
    for _try in $(seq 1 90); do
        # Active nodes only: shrink keeps removed peers as '#'-comments
        # (ctdb reloadnodes forbids deleting lines), so compare the
        # uncommented set against the survivor. A shrunk cluster reports
        # "N (including M deleted nodes)"; solo means N-M == 1.
        nodes="$("${REAL_PODMAN}" exec "${c}" sh -c 'grep -v "^#" /etc/ctdb/nodes 2>/dev/null' || true)"
        st="$("${REAL_PODMAN}" exec "${c}" sh -c 'ctdb status 2>&1' 2>/dev/null || true)"
        total="$(grep -o '^Number of nodes:[[:space:]]*[0-9][0-9]*' <<<"${st}" | grep -o '[0-9][0-9]*$' || true)"
        deleted="$(grep -o 'including [0-9][0-9]*' <<<"${st}" | grep -o '[0-9][0-9]*$' || true)"
        active=""
        if [[ "${total}" =~ ^[0-9]+$ ]]; then
            active="$(( total - ${deleted:-0} ))"
        fi
        if [[ "${nodes}" == "${want_ip}" ]] \
            && [[ "${active}" == "1" ]] \
            && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${st}"; then
            return 0
        fi
        sleep 1
    done
    die "new Samba CTDB did not become healthy single-node after old stop (nodes='${nodes}' status='${st}')"
}

harness_setup() {
    # Independent per-cell setup: drop the previous WORK dir (if any),
    # start a fresh one, then replay the historical top-level setup
    # verbatim (bridge/state reset, stubs, site.yaml, env).
    if [[ -n "${WORK:-}" && -d "${WORK}" ]]; then rm -rf "${WORK}"; fi
    WORK="$(mktemp -d)"
trap cleanup EXIT

# ---- production-shaped mounts under /mnt/tank -----------------------------
# Prologue sweep (mirrors the EXIT trap): a crashed previous run may
# have left app/squat containers holding IPAM leases; without this the
# squat injection fails for the wrong reason (stale lease instead of a
# live holder) and the retry newcomer can collide with a ghost.
"${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null \
    | grep -E '^dxp4800-(app|squat)-' | while IFS= read -r _c; do
    "${REAL_PODMAN}" rm -f "${_c}" >/dev/null 2>&1 || true
done || true
"${REAL_PODMAN}" network rm -f dxp4800-net >/dev/null 2>&1 || true
rm -rf /mnt/tank/appdata /mnt/tank/share /mnt/tank/private /mnt/tank/timemachine
mkdir -p /mnt/tank/appdata/ldap /mnt/tank/appdata/ldap-ca /mnt/tank/appdata/tls-le \
    /mnt/tank/appdata/heimdal /mnt/tank/appdata/krb5 /mnt/tank/appdata/samba \
    /mnt/tank/share /mnt/tank/private /mnt/tank/timemachine "${WORK}/bin" \
    "${WORK}/user/secrets" "${WORK}/system" "${WORK}/state" "${WORK}/run" \
    "${WORK}/active" "${WORK}/wants"
cp -a "${LDAPSTATE}/." /mnt/tank/appdata/ldap/
cp -a "${CASTATE}/." /mnt/tank/appdata/ldap-ca/
cp -a "${HEIMDALSTATE}/." /mnt/tank/appdata/heimdal/
cp -a "${SHARED}/." /mnt/tank/appdata/krb5/
cp -a "${SAMBASTATE}/." /mnt/tank/appdata/samba/
cp -a "${PRIVATEGUEST}/." /mnt/tank/private/
chown -R 1734:1734 /mnt/tank/appdata/ldap
chmod 0700 /mnt/tank/appdata/ldap
chown -R 1734:1735 /mnt/tank/appdata/ldap-ca
chmod 0750 /mnt/tank/appdata/ldap-ca
chown 1736:1734 /mnt/tank/appdata/tls-le
chmod 0750 /mnt/tank/appdata/tls-le
chown -R 1735:1734 /mnt/tank/appdata/heimdal
chmod 0750 /mnt/tank/appdata/heimdal
chown -R 1735:1735 /mnt/tank/appdata/krb5
chmod 0700 /mnt/tank/appdata/krb5
chown -R 0:0 /mnt/tank/appdata/samba
chmod 0700 /mnt/tank/appdata/samba
chmod 0777 /mnt/tank/share /mnt/tank/private /mnt/tank/timemachine

# ---- stub helpers (only host/converge contract boundaries are stubbed) ----
cat >"${WORK}/bin/sops" <<SOPS_EOF
#!/usr/bin/env bash
cat <<'DOTENV_EOF'
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=sec
GMAIL_REFRESH_TOKEN=tok
LINE_CHANNEL_TOKEN=line
LINE_NOTIFY_ID=nid
LDAP_ADMIN_PASS=${PASS}
LDAP_READ_PASS=${READER_PASS}
DOTENV_EOF
SOPS_EOF
chmod 0755 "${WORK}/bin/sops"

cat >"${WORK}/bin/early-config" <<'EARLY_EOF'
#!/usr/bin/env bash
# Converge runtime/network materialization is exercised in QEMU; this
# container harness makes every mount explicit on the generated quadlets.
exit 0
EARLY_EOF
chmod 0755 "${WORK}/bin/early-config"

cat >"${WORK}/bin/podman" <<PODMAN_EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "pull" ]]; then
    printf 'pull %s\n' "\${*:2}" >>"${WORK}/podman-wrapper.log"
    exit 0
fi
exec "${REAL_PODMAN}" "\$@"
PODMAN_EOF
chmod 0755 "${WORK}/bin/podman"
cat >"${WORK}/bin/systemctl" <<'SYSCTL_EOF'
#!/usr/bin/env bash
set -u
ACTIVE="${SMOKE_ACTIVE_DIR}"
GPOD="${SMOKE_GEN_PODMAN}"
LOGF="${SMOKE_CALLS}"
find_quadlet() {
    local stem="$1" f first=""
    [[ "${stem}" =~ ^dxp4800-app-(ldap|heimdal|samba)-[0-9a-f]{8}$ ]] || return 1
    for f in "${SMOKE_SYSTEM_PERSIST}"/gen-*/quadlets/"${stem}".container; do
        [[ -f "${f}" ]] || continue
        if [[ -z "${first}" ]]; then
            first="${f}"
        elif ! cmp -s "${first}" "${f}"; then
            echo "systemctl: ambiguous generated quadlet for ${stem}: ${first} vs ${f}" >&2
            return 2
        fi
    done
    [[ -n "${first}" ]] || return 1
    printf '%s\n' "${first}"
}
start_app() {
    local unit="$1" stem="${1%.service}" qf image cname app line val rest guest host opts p
    local suffix declared expected_re
    local -a envs=() vols=() hosts=() caps=() net=() hostname_args=()
    if ! qf="$(find_quadlet "${stem}")"; then
        echo "systemctl: no generated quadlet for ${unit}" >&2
        return 1
    fi
    cname="$(sed -n 's/^ContainerName=//p' "${qf}" | head -n 1)"
    [[ -n "${cname}" ]] || { echo "systemctl: quadlet ${qf} has no ContainerName" >&2; return 1; }
    declared="$(sed -n 's/^Image=//p' "${qf}" | head -n 1)"
    case "${stem}" in
        dxp4800-app-ldap-*) app=ldap; image="${SMOKE_LDAP_IMG}"; expected_re='^ghcr\.io/chalharu/dxp4800-ldap@sha256:[0-9a-f]{64}$' ;;
        dxp4800-app-heimdal-*) app=heimdal; image="${SMOKE_HEIMDAL_IMG}"; expected_re='^ghcr\.io/chalharu/dxp4800-heimdal@sha256:[0-9a-f]{64}$' ;;
        dxp4800-app-samba-*) app=samba; image="${SMOKE_SAMBA_IMG}"; expected_re='^ghcr\.io/chalharu/dxp4800-samba@sha256:[0-9a-f]{64}$' ;;
        *) echo "systemctl: unexpected app unit ${unit}" >&2; return 1 ;;
    esac
    [[ "${declared}" =~ ${expected_re} ]] \
        || { echo "systemctl: ${unit} declares unexpected Image=${declared}" >&2; return 1; }
    while IFS= read -r line; do
        case "${line}" in
            Environment=*)
                envs+=( -e "${line#Environment=}" )
                ;;
            Volume=*)
                val="${line#Volume=}"
                host="${val%%:*}"; rest="${val#*:}"
                if [[ "${rest}" == *:* ]]; then
                    guest="${rest%%:*}"; opts="${rest#*:}"
                    suffix=""
                    IFS=',' read -r -a _parts <<<"${opts}"
                    for p in "${_parts[@]}"; do
                        case "${p}" in
                            ''|z|Z) ;;
                            *) suffix="${suffix:+${suffix},}${p}" ;;
                        esac
                    done
                    suffix="${suffix:+:${suffix}}"
                else
                    guest="${rest}"; suffix=""
                fi
                case "${host}" in
                    /run/dxp4800/secrets/*)
                        host="$(dirname "${qf}")/../secrets/$(basename "${host}")"
                        ;;
                    /run/dxp4800/samba/*)
                        host="$(dirname "${qf}")/../samba/$(basename "${host}")"
                        ;;
                esac
                vols+=( -v "${host}:${guest}${suffix}" )
                ;;
            AddHost=*)
                hosts+=( --add-host "${line#AddHost=}" )
                ;;
            HostName=*)
                hostname_args=( --hostname "${line#HostName=}" )
                ;;
            AddCapability=*)
                caps+=( --cap-add "${line#AddCapability=}" )
                ;;
            Network=dxp4800-net:ip=*)
                net=( --network "dxp4800-net:ip=${line#Network=dxp4800-net:ip=}" )
                ;;
        esac
    done <"${qf}"
    [[ ${#net[@]} -gt 0 ]] || { echo "systemctl: ${unit} has no bridge IP assignment" >&2; return 1; }
    "${GPOD}" rm -f "${cname}" >/dev/null 2>&1 || true
    if ! "${GPOD}" run -d --name "${cname}" --pull=never "${hostname_args[@]}" \
        --cap-drop ALL "${caps[@]}" "${net[@]}" "${hosts[@]}" "${vols[@]}" "${envs[@]}" \
        "${image}" >/dev/null 2>>"${LOGF}.stderr"; then
        echo "systemctl: podman run failed for ${unit} (${cname})" >&2
        return 1
    fi
    printf '%s\n' "${cname}" >"${ACTIVE}/${unit}"
    printf 'started app=%s unit=%s container=%s declared=%s local=%s at=%s\n' \
        "${app}" "${unit}" "${cname}" "${declared}" "${image}" "$(date -u +%FT%TZ)" >>"${LOGF}"
    return 0
}
stop_app() {
    local unit="$1" cname="" logs_dir=""
    if [[ -f "${ACTIVE}/${unit}" ]]; then
        cname="$(cat "${ACTIVE}/${unit}")"
        logs_dir="$(dirname "${ACTIVE}")/container-logs"
        mkdir -p "${logs_dir}" 2>/dev/null || true
        "${GPOD}" logs --tail 100 --timestamps "${cname}" >"${logs_dir}/${unit}.log" 2>&1 || true
        if ! "${GPOD}" stop -t 15 "${cname}" >/dev/null 2>>"${LOGF}.stderr"; then
            echo "systemctl: podman stop failed for ${unit} (${cname})" >&2
            return 1
        fi
        "${GPOD}" rm -f "${cname}" >/dev/null 2>&1 || true
        rm -f "${ACTIVE}/${unit}"
    fi
    return 0
}
cmd="${1:-}"; shift || true
case "${cmd}" in
    daemon-reload|restart)
        if [[ "${cmd}" == "restart" && "${1:-}" == "systemd-networkd.service" ]]; then exit 0; fi
        exit 0
        ;;
    is-active)
        quiet=0; unit=""
        for a in "$@"; do if [[ "${a}" == "--quiet" ]]; then quiet=1; else unit="${a}"; fi; done
        case "${unit}" in
            dxp4800-app-*)
                # A marker for a dead container must not read active: the
                # supervisor exits the container out of band on fence (D1),
                # and real systemd likewise reports the unit down once its
                # process is gone. Read container reality, not just the
                # marker, or a fenced survivor is never recorded down and
                # rollback never restarts it. Print the state word like
                # real systemctl (unit_liveness parses stdout: only
                # "inactive"/"failed"/"unknown" count as confirmed down).
                if [[ -f "${ACTIVE}/${unit}" ]] \
                    && _cname="$(cat "${ACTIVE}/${unit}" 2>/dev/null || true)" \
                    && [[ -n "${_cname}" ]] \
                    && [[ "$("${GPOD}" inspect -f '{{.State.Running}}' "${_cname}" 2>/dev/null || echo false)" == "true" ]]; then
                    echo active
                    exit 0
                else
                    echo inactive
                    exit 3
                fi ;;
            *) exit 3 ;;
        esac
        ;;
    is-enabled)
        # Timer enablement checks: report enabled so phase_three does not
        # attempt unrelated host timer start side effects.
        exit 0
        ;;
    start)
        unit=""
        for a in "$@"; do
            case "${a}" in
                --no-block|--quiet) ;;
                *) unit="${a}" ;;
            esac
        done
        case "${unit}" in
            dxp4800-app-ldap-*|dxp4800-app-heimdal-*|dxp4800-app-samba-*)
                printf 'systemctl start %s\n' "${unit}" >>"${LOGF}"
                start_app "${unit}"
                ;;
            *) exit 0 ;;
        esac
        ;;
    stop)
        unit=""
        for a in "$@"; do
            case "${a}" in
                --quiet) ;;
                *) unit="${a}" ;;
            esac
        done
        case "${unit}" in
            dxp4800-app-ldap-*|dxp4800-app-heimdal-*|dxp4800-app-samba-*)
                printf 'systemctl stop %s\n' "${unit}" >>"${LOGF}"
                stop_app "${unit}"
                ;;
            *) exit 0 ;;
        esac
        ;;
    *) exit 0 ;;
esac
SYSCTL_EOF
chmod 0755 "${WORK}/bin/systemctl"
# ---- site.yaml -----------------------------------------------------------
cat >"${WORK}/user/admin.pub" <<'KEY_EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 test@example.invalid
KEY_EOF
# Throwaway test envelope: the sops stub above returns the fixed fixture
# credentials; no real key material or production secret enters this repo.
printf 'ENC[DUMMY]\n' >"${WORK}/user/secrets/auth.sops.yaml"
cat >"${WORK}/user/site.yaml" <<EOF
schema_version: 1
pause: false
system:
  hostname: smoke-converge
  timezone: Asia/Tokyo
  admin:
    user: smokeadmin
    ssh_key_ref: admin.pub
  network:
    interfaces:
      enp6s0:
        address: ${LAN_IP}/24
        gateway: 203.0.113.1
        dns: [203.0.113.1]
  zfs_arc_max: 1073741824
  zram_size_mb: 1024
storage:
  pools: []
  mountpoints: [/mnt/tank]
base_image:
  release: v0.1.0-alpha.13
healthchecks_url: https://hc-ping.com/00000000-0000-0000-0000-000000000000
reboot_policy: manual
fetch:
  repo: example/dxp4800-plus-homelab
  ref: main
  on_calendar: hourly
  installation_id: 42
apps:
  - name: ldap
    image: ghcr.io/chalharu/dxp4800-ldap@sha256:1111111111111111111111111111111111111111111111111111111111111111
    enabled: true
    secrets_ref: secrets/auth.sops.yaml
    params:
      realm: ${REALM}
      suffix: ${SUFFIX}
      server_fqdn: ${FQDN}
      alt_fqdn: ldap.smoke.test
      state_host_path: /mnt/tank/appdata/ldap
      ca_host_dir: /mnt/tank/appdata/ldap-ca
      heimdal_state_host_path: /mnt/tank/appdata/heimdal
      le_host_dir: /mnt/tank/appdata/tls-le
  - name: heimdal
    image: ghcr.io/chalharu/dxp4800-heimdal@sha256:2222222222222222222222222222222222222222222222222222222222222222
    enabled: true
    secrets_ref: secrets/auth.sops.yaml
    params:
      realm: ${REALM}
      suffix: ${SUFFIX}
      server_fqdn: ${FQDN}
      state_host_path: /mnt/tank/appdata/heimdal
      keytab_host_dir: /mnt/tank/appdata/krb5
      ca_host_dir: /mnt/tank/appdata/ldap-ca
  - name: samba
    image: ghcr.io/chalharu/dxp4800-samba@sha256:3333333333333333333333333333333333333333333333333333333333333333
    enabled: true
    secrets_ref: secrets/auth.sops.yaml
    params:
      realm: ${REALM}
      domain: SMOKE
      server_fqdn: ${FQDN}
      kdc_fqdn: kdc.smoke.test
      suffix: ${SUFFIX}
      state_host_path: /mnt/tank/appdata/samba
      keytab_host_dir: /mnt/tank/appdata/krb5
      public_host_path: /mnt/tank/share
      public_guest_path: /mnt/share
      public_group: smoke
      ldap_sync_interval: 10
      ntlm_auth: disabled
      private_host_path: /mnt/tank/private
      private_guest_path: /mnt/private
      tm_host_path: /mnt/tank/timemachine
      tm_guest_path: /mnt/timemachine
      tm_user: smokeuser
      tm_max_size: 1024G
      ca_host_dir: /mnt/tank/appdata/ldap-ca
maintenance:
  disk:
    on_calendar: daily
    on_boot: true
    warn_pending: 16
    warn_reallocated: 8
    warn_uncorrectable: 1
  scrub: {on_calendar: "Sun *-*-1..7 02:00:00"}
  backup: {on_calendar: daily}
  tempmon: {interval: 5min, drive_warn_c: 50, cpu_warn_c: 85}
  fan_min_rpm: 0
notify:
  secrets_ref: secrets/auth.sops.yaml
prune:
  disk_pressure_threshold_percent: 85
EOF

# ---- network + converge env ----------------------------------------------
"${NFT_BIN}" delete table inet dxp4800_entry >/dev/null 2>&1 || true
"${REAL_PODMAN}" network rm -f dxp4800-net >/dev/null 2>&1 || true
# NAS-38 A案: the harness models the declared definition byte-for-byte
# (DisableDNS=true, same as quadlets/dxp4800-net.network). A legacy
# dns_enabled network here would trip the converge migration, whose
# recreate step runs through the quadlet network unit this harness
# stubs out — so the legacy shape cannot converge in this harness.
"${REAL_PODMAN}" network create --subnet 10.89.0.0/16 --gateway 10.89.0.1 \
    --disable-dns --opt com.docker.network.bridge.name=dxp4800br0 dxp4800-net
# Diagnose the live backend (netavark creates the bridge device lazily on
# first container attach and may ignore the docker-compat bridge-name opt).
# This must stay diagnostic-only: the real acceptance is the converge
# receipt plus nft/auth readbacks below, never this early interface check.
"${REAL_PODMAN}" network inspect dxp4800-net >&2 || true
"${REAL_PODMAN}" network ls >&2 || true
ip link >&2 || true
if ! ip link show dxp4800br0 >/dev/null 2>&1; then
    _live_if="$("${REAL_PODMAN}" network inspect dxp4800-net --format '{{.NetworkInterface}}' 2>/dev/null || true)"
    log "warning: dxp4800br0 not present right after network create (live inspect: '${_live_if:-unknown}'); continuing — bridge appears on first container attach on netavark backends"
fi
# Container-to-VIP DNAT hairpins are host-forwarded traffic (bridge in,
# bridge out). The runner must forward: record and ensure it. This is
# environment preparation for a DNAT test, not a behavior under test.
for _sys in net.ipv4.ip_forward net.ipv4.conf.all.forwarding net.ipv4.conf.default.forwarding; do
    log "sysctl ${_sys} = $(sysctl -n "${_sys}" 2>&1 || echo MISSING)"
done
sysctl -w net.ipv4.ip_forward=1 2>&1 || log "warning: cannot enable net.ipv4.ip_forward"
sysctl -w net.ipv4.conf.all.forwarding=1 2>&1 || log "warning: cannot enable net.ipv4.conf.all.forwarding"
# DIAGNOSTIC packet counters (separate table, counter-only rules: zero
# behavior change). They localize where VIP-bound SYNs die: arrival at
# host prerouting (pre-DNAT match), after DNAT (post-DNAT match), and
# late in the forward path (past the runtime filter hook).
"${NFT_BIN}" delete table inet diag >/dev/null 2>&1 || true
"${NFT_BIN}" add table inet diag >/dev/null 2>&1 || true
"${NFT_BIN}" add chain inet diag pre '{ type filter hook prerouting priority -150; policy accept; }' >/dev/null 2>&1 || true
"${NFT_BIN}" add rule inet diag pre 'ip daddr 10.89.0.10 tcp dport 636 counter' >/dev/null 2>&1 || true
"${NFT_BIN}" add chain inet diag post '{ type filter hook prerouting priority -50; policy accept; }' >/dev/null 2>&1 || true
"${NFT_BIN}" add rule inet diag post 'ip daddr 10.89.218.10 tcp dport 636 counter' >/dev/null 2>&1 || true
for _pri in "filter" "filter - 10" "5"; do
    _tag="$(printf '%s' "${_pri}" | tr ' ' '_')"
    "${NFT_BIN}" add chain inet diag "fwd_${_tag}" "{ type filter hook forward priority ${_pri}; policy accept; }" 2>&1 || log "warning: diag fwd chain with priority [${_pri}] rejected"
    "${NFT_BIN}" add rule inet diag "fwd_${_tag}" 'oifname "dxp4800br0" ip daddr 10.89.218.10 tcp dport 636 counter' 2>&1 || log "warning: diag fwd rule with priority [${_pri}] rejected"
done
# (Diagnostic mutating inserts — catch-all accepts and same-chain
# accepts — were removed: production entry-commit now owns the hairpin
# path via its forward chain plus masquerade. The diag table keeps
# counter-only rules, which never change packet fate.)
# Entry VIPs are claimed by production entry-commit (lifecycle), not here:
# the harness only observes (see the sampler's addr show below).

: >"${WORK}/calls.log"
: >"${WORK}/conntrack"
: >"${WORK}/podman-wrapper.log"
cat >"${WORK}/bin/notify-enqueue" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod 0755 "${WORK}/bin/notify-enqueue"
ln -sfn /usr/share/zoneinfo/Asia/Tokyo "${WORK}/etc-localtime"
[[ -f /usr/share/zoneinfo/Asia/Tokyo ]] || die "host zoneinfo Asia/Tokyo missing for hermetic TZ hook"
printf 'IMAGE_VERSION=v0.1.0-alpha.13\n' >"${WORK}/version"

export DXP4800_ALLOW_ENV=1
export DXP4800_ENFORCE_LIFECYCLE=1
export DXP4800_USER_PERSIST="${WORK}/user"
export DXP4800_SYSTEM_PERSIST="${WORK}/system"
export DXP4800_STATE_DIR="${WORK}/state"
export DXP4800_RUN_DIR="${WORK}/run"
export DXP4800_IMAGE_VERSION_FILE="${WORK}/version"
export DXP4800_RUNNING_RELEASE=v0.1.0-alpha.13
export DXP4800_ETC_LOCALTIME="${WORK}/etc-localtime"
export DXP4800_WANTS_DIRS="${WORK}/wants"
export DXP4800_NO_REBOOT=1
_contract_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export DXP4800_CONTRACT_DIR="${_contract_dir}"
export DXP4800_EARLY_CONFIG_BIN="${WORK}/bin/early-config"
export DXP4800_PODMAN_BIN="${WORK}/bin/podman"
export DXP4800_SYSTEMCTL_BIN="${WORK}/bin/systemctl"
export DXP4800_TIMEDATECTL_BIN=/usr/bin/timedatectl
export DXP4800_NFT_BIN="${NFT_BIN}"
export DXP4800_CONNTRACK_FILE="${WORK}/conntrack"
export DXP4800_NOTIFY_ENQUEUE="${WORK}/bin/notify-enqueue"
export SOPS_BIN="${WORK}/bin/sops"
export DXP4800_PROBE_TIMEOUT_SECS=120
export DXP4800_BRIDGE_IFNAME=dxp4800br0
export SMOKE_ACTIVE_DIR="${WORK}/active"
export SMOKE_GEN_PODMAN="${WORK}/bin/podman"
export SMOKE_CALLS="${WORK}/calls.log"
export SMOKE_SYSTEM_PERSIST="${WORK}/system"
export SMOKE_LDAP_IMG="${LDAP_IMG}"
export SMOKE_HEIMDAL_IMG="${HEIMDAL_IMG}"
export SMOKE_SAMBA_IMG="${SAMBA_IMG}"
}
phase_gen1() {
# ---- first generation (existing populated state) -------------------------
phase e2e-start
log "converge generation 1 (baseline ldap+heimdal+samba on retained state)"
run_converge gen1 || die "baseline converge failed"
REC1="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC1}" ]] || die "baseline converge wrote no success receipt"
python3 - "${REC1}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "baseline receipt is not a successful non-degraded convergence"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert not r.get("dry_run"), r
assert r.get("reboot_pending", False) in (False,), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after baseline converge"
print("baseline receipt:", r.get("apps_pulled"), "notes:", len(r.get("notes", [])))
PY

# Locate the running generation unit/container names from active state.
old_ldap_unit="$(active_unit ldap || true)"
old_heimdal_unit="$(active_unit heimdal || true)"
old_samba_unit="$(active_unit samba || true)"
[[ -n "${old_ldap_unit}" && -n "${old_heimdal_unit}" && -n "${old_samba_unit}" ]] \
    || die "baseline generation did not activate all three units"
old_samba_c="$(cat "${WORK}/active/${old_samba_unit}")"
old_ldap_c="$(cat "${WORK}/active/${old_ldap_unit}")"
old_heimdal_c="$(cat "${WORK}/active/${old_heimdal_unit}")"
old_ldap_ip="$(container_ip "${old_ldap_c}")"
old_heimdal_ip="$(container_ip "${old_heimdal_c}")"
old_samba_ip="$(container_ip "${old_samba_c}")"
[[ -n "${old_ldap_ip}" && -n "${old_heimdal_ip}" && -n "${old_samba_ip}" ]] \
    || die "old generation containers lack bridge IPs"

OLD_SAMBA_VERSIONS="$(samba_version_bundle "${old_samba_c}")" \
    || die "old generation Samba/CTDB package version readback failed"
[[ -n "${OLD_SAMBA_VERSIONS}" ]] || die "old generation Samba/CTDB package version readback empty"
OLD_LDAP_VERSIONS="$(ldap_version_bundle "${old_ldap_c}")" \
    || die "old generation LDAP package version readback failed"
OLD_HEIMDAL_VERSIONS="$(heimdal_version_bundle "${old_heimdal_c}")" \
    || die "old generation Heimdal package version readback failed"
[[ -n "${OLD_LDAP_VERSIONS}" && -n "${OLD_HEIMDAL_VERSIONS}" ]] \
    || die "old generation package version readback empty"
log "old generation: samba/ctdb='${OLD_SAMBA_VERSIONS//$'\n'/ | }' ldap='${OLD_LDAP_VERSIONS//$'\n'/ | }' heimdal='${OLD_HEIMDAL_VERSIONS//$'\n'/ | }' ip(ldap/heimdal/samba)=${old_ldap_ip}/${old_heimdal_ip}/${old_samba_ip}"

# Auth readback helper (old and new generation).
readback_auth "${old_samba_c}" "${old_ldap_c}" gen1
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${old_samba_ip}" ]] \
    || die "baseline CTDB peers file is not the single old generation IP"

# ---- pick collision-free gen2 digests and verify the IP prediction --------
# Compute new instance ids/container IPs exactly as the Rust generator does
# (json_sorted_string + sha256) from the persisted gen1 contracts and the
# app declarations, and prove the model against the live old-generation
# unit ids/IPs before touching site.yaml.
python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" \
    "${old_ldap_unit}" "${old_heimdal_unit}" "${old_samba_unit}" \
    "${old_ldap_ip}" "${old_heimdal_ip}" "${old_samba_ip}" \
    "${WORK}/gen2-meta.env" <<'PY' || die "gen2 instance/IP model did not match the live old generation"
import hashlib, json, os, sys
work, realm, suffix, fqdn, old_ldap_unit, old_heimdal_unit, old_samba_unit, \
    old_ldap_ip, old_heimdal_ip, old_samba_ip, meta_path = sys.argv[1:12]
contracts_dir = os.path.join(work, "system", "current", "contracts")
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(app, contract, dns):
    blob = {"app": app, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(name, image):
    if name == "ldap":
        params = {
            "realm": realm, "suffix": suffix, "server_fqdn": fqdn,
            "alt_fqdn": "ldap.smoke.test",
            "state_host_path": "/mnt/tank/appdata/ldap",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "heimdal_state_host_path": "/mnt/tank/appdata/heimdal",
            "le_host_dir": "/mnt/tank/appdata/tls-le",
        }
    elif name == "heimdal":
        params = {
            "realm": realm, "suffix": suffix, "server_fqdn": fqdn,
            "state_host_path": "/mnt/tank/appdata/heimdal",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
        }
    elif name == "samba":
        params = {
            "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
            "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
            "state_host_path": "/mnt/tank/appdata/samba",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "public_host_path": "/mnt/tank/share",
            "public_guest_path": "/mnt/share",
            "public_group": "smoke", "ldap_sync_interval": 10,
            "ntlm_auth": "disabled",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "smokeuser", "tm_max_size": "1024G",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
        }
    else:
        raise SystemExit(f"unknown app {name}")
    return {
        "name": name, "image": image, "enabled": True,
        "secrets_ref": "secrets/auth.sops.yaml", "params": params,
    }
old_images = {
    "ldap": "ghcr.io/chalharu/dxp4800-ldap@sha256:" + "1" * 64,
    "heimdal": "ghcr.io/chalharu/dxp4800-heimdal@sha256:" + "2" * 64,
    "samba": "ghcr.io/chalharu/dxp4800-samba@sha256:" + "3" * 64,
}
octets = {"ldap": 10, "heimdal": 20, "samba": 30}
old_units = {"ldap": old_ldap_unit, "heimdal": old_heimdal_unit, "samba": old_samba_unit}
old_ips = {"ldap": old_ldap_ip, "heimdal": old_heimdal_ip, "samba": old_samba_ip}
contracts = {}
old_inst = {}
for app in ("ldap", "heimdal", "samba"):
    path = os.path.join(contracts_dir, f"{app}.json")
    blob = json.load(open(path))
    contract = blob["contract"]
    contracts[app] = contract
    obj = app_decl(app, old_images[app])
    inst = instance_id(obj, contract, site_dns_servers(work))
    want_unit = f"dxp4800-app-{app}-{inst}.service"
    if old_units[app] != want_unit:
        raise SystemExit(
            f"old-generation model mismatch for {app}: predicted unit {want_unit}, "
            f"active unit {old_units[app]} (persisted {path})")
    ip = container_ip(old_images[app], octets[app], inst)
    if old_ips[app] != ip:
        raise SystemExit(
            f"old-generation model mismatch for {app}: predicted IP {ip}, "
            f"live IP {old_ips[app]}")
    old_inst[app] = inst
new = {}
for trial in range(1, 10000):
    cand = {}
    for app in ("ldap", "heimdal", "samba"):
        digest = sha(f"dxp4800-converge-switch-{app}-{trial}")
        image = f"ghcr.io/chalharu/dxp4800-{app}@sha256:{digest}"
        obj = app_decl(app, image)
        inst = instance_id(obj, contracts[app], site_dns_servers(work))
        ip = container_ip(image, octets[app], inst)
        cand[app] = {"image": image, "instance": inst, "ip": ip}
    if any(cand[a]["ip"] == old_ips[a] for a in cand):
        continue
    if any(cand[a]["instance"] == old_inst[a] for a in cand):
        continue
    if len({cand[a]["ip"] for a in cand}) != 3:
        continue
    new = cand
    break
if not new:
    raise SystemExit("could not choose collision-free gen2 digests")
lines = []
for app in ("ldap", "heimdal", "samba"):
    d = new[app]
    lines.append(f"NEW_{app.upper()}_IMAGE={d['image']}")
    lines.append(f"NEW_{app.upper()}_INSTANCE={d['instance']}")
    lines.append(f"NEW_{app.upper()}_IP={d['ip']}")
lines.append(f"OLD_LDAP_IMAGE={old_images['ldap']}")
lines.append(f"OLD_HEIMDAL_IMAGE={old_images['heimdal']}")
lines.append(f"OLD_SAMBA_IMAGE={old_images['samba']}")
open(meta_path, "w").write("\n".join(lines) + "\n")
PY
while IFS='=' read -r _k _v; do
    [[ -n "${_k}" && -n "${_v}" ]] || continue
    case "${_k}" in
        NEW_LDAP_IMAGE|NEW_LDAP_INSTANCE|NEW_LDAP_IP|\
        NEW_HEIMDAL_IMAGE|NEW_HEIMDAL_INSTANCE|NEW_HEIMDAL_IP|\
        NEW_SAMBA_IMAGE|NEW_SAMBA_INSTANCE|NEW_SAMBA_IP|\
        OLD_LDAP_IMAGE|OLD_HEIMDAL_IMAGE|OLD_SAMBA_IMAGE)
            printf -v "${_k}" '%s' "${_v}" ;;
        *) die "unexpected gen2 metadata key: ${_k}" ;;
    esac
done <"${WORK}/gen2-meta.env"
# shellcheck disable=SC2153 # assigned dynamically above from gen2-meta.env
log "gen2 predicted: ldap=${NEW_LDAP_INSTANCE}@${NEW_LDAP_IP} heimdal=${NEW_HEIMDAL_INSTANCE}@${NEW_HEIMDAL_IP} samba=${NEW_SAMBA_INSTANCE}@${NEW_SAMBA_IP}"

}
phase_gen2() {
# ---- second generation: simultaneous LDAP+Heimdal+Samba switch -----------
python3 - "${WORK}/user/site.yaml" "${OLD_LDAP_IMAGE}" "${NEW_LDAP_IMAGE}" \
    "${OLD_HEIMDAL_IMAGE}" "${NEW_HEIMDAL_IMAGE}" \
    "${OLD_SAMBA_IMAGE}" "${NEW_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
for old, new in zip(sys.argv[2::2], sys.argv[3::2]):
    assert s.count(old) == 1, f"expected exactly one {old} in site.yaml"
    s = s.replace(old, new)
open(path, "w").write(s)
PY
: >"${WORK}/podman-wrapper.log"
log "converge generation 2 (simultaneous LDAP+Heimdal+Samba switch)"
run_converge gen2 || die "switch converge failed"
REC2="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC2}" ]] || die "switch converge wrote no success receipt"
python3 - "${REC2}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "switch receipt did not prove direct-probe -> commit -> entry-probe transitions"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert r.get("reboot_pending", False) is False, r
assert not r.get("dry_run"), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after switch converge"
pulled = r.get("apps_pulled") or []
for app in ("ldap", "heimdal", "samba"):
    assert app in pulled, (app, pulled)
traces = r.get("switch_traces") or []
events = [(t.get("app"), t.get("event")) for t in traces]
def idx(app, ev):
    for i, (a, e) in enumerate(events):
        if a in (app, "*") and e == ev:
            return i
    raise AssertionError(f"missing trace {app}/{ev}: {events}")
assert idx("ldap", "DirectProbe") < idx("*", "CommitDnat")
assert idx("ldap", "DirectProbe") < idx("heimdal", "DirectProbe") < idx("samba", "DirectProbe")
max_commit = max(i for i, e in enumerate(events) if e[1] == "CommitDnat")
min_entry = min(i for i, e in enumerate(events) if e[1] == "EntryProbe")
assert idx("samba", "DirectProbe") < min_entry, events
assert max_commit < min_entry, events
assert max_commit < idx("*", "LastGoodFlip"), events
assert events[-1][1] == "Done", events
for app in ("ldap", "heimdal", "samba"):
    assert idx(app, "DirectProbe") < idx(app, "EntryProbe"), (app, events)
assert any(e == "StartNew" for _, e in events), events
assert any(e == "StopOld" for _, e in events), events
assert any(e == "EntryProbe" for _, e in events), events
print("switch trace order OK:", events)
PY

old_ldap_unit2="$(active_unit ldap || true)"
old_heimdal_unit2="$(active_unit heimdal || true)"
old_samba_unit2="$(active_unit samba || true)"
new_samba_c="$(cat "${WORK}/active/${old_samba_unit2}")"
new_ldap_c="$(cat "${WORK}/active/${old_ldap_unit2}")"
new_heimdal_c="$(cat "${WORK}/active/${old_heimdal_unit2}")"
[[ "${new_samba_c}" != "${old_samba_c}" ]] || die "Samba did not switch to a new container"
[[ "${new_ldap_c}" != "${old_ldap_c}" ]] || die "LDAP did not switch to a new container"
[[ "${new_heimdal_c}" != "${old_heimdal_c}" ]] || die "Heimdal did not switch to a new container"
[[ "${old_ldap_unit2}" == "dxp4800-app-ldap-${NEW_LDAP_INSTANCE}.service" ]] \
    || die "LDAP unit/instance mismatch after switch (got ${old_ldap_unit2}, want ${NEW_LDAP_INSTANCE})"
[[ "${old_heimdal_unit2}" == "dxp4800-app-heimdal-${NEW_HEIMDAL_INSTANCE}.service" ]] \
    || die "Heimdal unit/instance mismatch after switch (got ${old_heimdal_unit2}, want ${NEW_HEIMDAL_INSTANCE})"
[[ "${old_samba_unit2}" == "dxp4800-app-samba-${NEW_SAMBA_INSTANCE}.service" ]] \
    || die "Samba unit/instance mismatch after switch (got ${old_samba_unit2}, want ${NEW_SAMBA_INSTANCE})"
for app in ldap heimdal samba; do
    case "${app}" in
        ldap) want_img="${NEW_LDAP_IMAGE}" ;;
        heimdal) want_img="${NEW_HEIMDAL_IMAGE}" ;;
        samba) want_img="${NEW_SAMBA_IMAGE}" ;;
    esac
    grep -q "^started app=${app} .* declared=${want_img} " "${WORK}/calls.log" \
        || die "${app}: converge never started the declared gen2 image (${want_img})"
done
new_ldap_ip="$(container_ip "${new_ldap_c}")"
new_heimdal_ip="$(container_ip "${new_heimdal_c}")"
new_samba_ip="$(container_ip "${new_samba_c}")"
[[ "${new_ldap_ip}" == "${NEW_LDAP_IP}" ]] \
    || die "actual LDAP IP ${new_ldap_ip} differs from collision-checked prediction ${NEW_LDAP_IP}"
[[ "${new_heimdal_ip}" == "${NEW_HEIMDAL_IP}" ]] \
    || die "actual Heimdal IP ${new_heimdal_ip} differs from collision-checked prediction ${NEW_HEIMDAL_IP}"
[[ "${new_samba_ip}" == "${NEW_SAMBA_IP}" ]] \
    || die "actual Samba IP ${new_samba_ip} differs from collision-checked prediction ${NEW_SAMBA_IP}"
[[ "${new_samba_ip}" != "${old_samba_ip}" && "${new_ldap_ip}" != "${old_ldap_ip}" && "${new_heimdal_ip}" != "${old_heimdal_ip}" ]] \
    || die "old/new generation container IP collision"
grep -q '^pull ghcr.io/chalharu/dxp4800-ldap@sha256:' "${WORK}/podman-wrapper.log" \
    || die "converge did not issue the new LDAP pull"
grep -q '^pull ghcr.io/chalharu/dxp4800-heimdal@sha256:' "${WORK}/podman-wrapper.log" \
    || die "converge did not issue the new Heimdal pull"
grep -q '^pull ghcr.io/chalharu/dxp4800-samba@sha256:' "${WORK}/podman-wrapper.log" \
    || die "converge did not issue the new Samba pull"

NEW_SAMBA_VERSIONS="$(samba_version_bundle "${new_samba_c}")" \
    || die "new generation Samba/CTDB package version readback failed"
[[ "${NEW_SAMBA_VERSIONS}" == "${OLD_SAMBA_VERSIONS}" ]] \
    || die "same-minor/patch switch Samba/CTDB version mismatch: old='${OLD_SAMBA_VERSIONS}' new='${NEW_SAMBA_VERSIONS}'"
NEW_LDAP_VERSIONS="$(ldap_version_bundle "${new_ldap_c}")" \
    || die "new generation LDAP package version readback failed"
[[ "${NEW_LDAP_VERSIONS}" == "${OLD_LDAP_VERSIONS}" ]] \
    || die "same-minor/patch switch LDAP version mismatch: old='${OLD_LDAP_VERSIONS}' new='${NEW_LDAP_VERSIONS}'"
NEW_HEIMDAL_VERSIONS="$(heimdal_version_bundle "${new_heimdal_c}")" \
    || die "new generation Heimdal package version readback failed"
[[ "${NEW_HEIMDAL_VERSIONS}" == "${OLD_HEIMDAL_VERSIONS}" ]] \
    || die "same-minor/patch switch Heimdal version mismatch: old='${OLD_HEIMDAL_VERSIONS}' new='${NEW_HEIMDAL_VERSIONS}'"
log "same-minor/patch packages read back on both generations: samba/ctdb='${NEW_SAMBA_VERSIONS//$'\n'/ | }' ldap='${NEW_LDAP_VERSIONS//$'\n'/ | }' heimdal='${NEW_HEIMDAL_VERSIONS//$'\n'/ | }'"

# Shared two-generation CTDB peer file must have contained old then new and
# tombstoned (never deleted) the stopped generation: `# old` keeps its PNN
# slot so the next switch assigns identical PNNs on both generations.
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "# ${old_samba_ip}
${new_samba_ip}" ]] \
    || die "CTDB peers file did not tombstone the stopped generation (want '# old' then new)"
# Per-generation CTDB TDB/state dirs must be separate for old/new IPs and
# both daemons must have written logs/TDB state during the switch.
for _ip_role in "old:${old_samba_ip}" "new:${new_samba_ip}"; do
    _role="${_ip_role%%:*}"; _ip="${_ip_role#*:}"
    _gen_dir="/mnt/tank/appdata/samba/ctdb/nodes/${_ip}"
    for _sub in persistent state volatile; do
        [[ -d "${_gen_dir}/${_sub}" ]] \
            || die "${_role} generation CTDB ${_sub} dir missing (${_gen_dir}/${_sub})"
    done
    [[ -s "${_gen_dir}/ctdb.log" ]] \
        || die "${_role} generation CTDB daemon wrote no log (${_gen_dir}/ctdb.log)"
done
[[ "${new_samba_ip}" != "${old_samba_ip}" ]] || die "old/new Samba shared a container IP"
_new_ctdb_conf="$("${REAL_PODMAN}" exec "${new_samba_c}" cat /etc/ctdb/ctdb.conf 2>/dev/null)" \
    || die "cannot read new generation /etc/ctdb/ctdb.conf"
grep -q "^ persistent database directory = /var/lib/samba/ctdb/nodes/${new_samba_ip}/persistent$" <<<"${_new_ctdb_conf}" \
    || die "new generation runtime CTDB config does not use its per-generation persistent dir"
grep -q "^ state database directory = /var/lib/samba/ctdb/nodes/${new_samba_ip}/state$" <<<"${_new_ctdb_conf}" \
    || die "new generation runtime CTDB config does not use its per-generation state dir"
grep -q "^ node address = ${new_samba_ip}$" <<<"${_new_ctdb_conf}" \
    || die "new generation runtime CTDB config has wrong node address"
log "waiting for surviving CTDB generation to converge to healthy single-node after old stop"
wait_new_ctdb_healthy "${new_samba_c}" "${new_samba_ip}"
log "surviving CTDB generation healthy with only ${new_samba_ip} in /etc/ctdb/nodes"
readback_auth "${new_samba_c}" "${new_ldap_c}" gen2

# Verify the switch actually used real nft DNAT and real lifecycle stops/starts.
python3 - "${WORK}/calls.log" "${NEW_LDAP_INSTANCE}" "${NEW_HEIMDAL_INSTANCE}" "${NEW_SAMBA_INSTANCE}" <<'PY' \
    || die "converge switch calls lack lifecycle start/stop/DNAT evidence"
import sys
lines = open(sys.argv[1]).read().splitlines()
ldap_i, heimdal_i, samba_i = sys.argv[2:5]
def has(prefix):
    return any(l.startswith(prefix) for l in lines)
assert has(f"systemctl start dxp4800-app-ldap-{ldap_i}.service"), lines
assert has(f"systemctl start dxp4800-app-heimdal-{heimdal_i}.service"), lines
assert has(f"systemctl start dxp4800-app-samba-{samba_i}.service"), lines
assert has("systemctl stop dxp4800-app-ldap-"), lines
assert has("systemctl stop dxp4800-app-heimdal-"), lines
assert has("systemctl stop dxp4800-app-samba-"), lines
print("lifecycle start/stop calls OK")
PY
# Real nftables production table must now target the new generation IPs.
NFT_TABLE="$("${NFT_BIN}" list table inet dxp4800_entry 2>&1)" \
    || die "nft table inet dxp4800_entry missing after switch"
# Live `nft list` prints the family-qualified form (`dnat ip to ...`)
# while the renderer writes `dnat to ...`; match both spellings.
for _ip in "${new_ldap_ip}" "${new_heimdal_ip}" "${new_samba_ip}"; do
    grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE}" \
        || die "nft production table lacks DNAT to new generation IP ${_ip} (dnat lines: $(grep -o 'dnat.*' <<<"${NFT_TABLE}" | tr '\n' ';'))"
done
for _ip in "${old_ldap_ip}" "${old_heimdal_ip}" "${old_samba_ip}"; do
    if grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE}"; then
        die "nft production table still targets stopped old generation IP ${_ip}"
    fi
done
log "real nftables DNAT readback OK: production table targets new IPs ${new_ldap_ip}/${new_heimdal_ip}/${new_samba_ip} and no old IPs"
log "real-image auth switch E2E OK: converge/lifecycle/DNAT single-writer LDAP/Heimdal + CTDB same-minor Samba, new LDAP ${new_ldap_c} + new Heimdal ${new_heimdal_c} + new Samba ${new_samba_c} (ldaps VIP bind + kinit + SMB login/write/read through LAN DNAT)"
echo "auth three-point switch E2E OK (converge path): new LDAP ${new_ldap_c} + new Heimdal ${new_heimdal_c} + new Samba ${new_samba_c} (same-minor packages, ldaps bind + kinit + SMB login/write/read)"

}
phase_gen3() {
# ---- second switch gen2 -> gen3 (F1 PNN cross-generation proof) ---------
# The first switch proved tombstoning (`# old` keeps its PNN slot). The
# second consecutive switch proves the actual F1 invariant: survivor (gen2)
# and newcomer (gen3) derive IDENTICAL PNN assignments during overlap,
# because both read the same append-only peers file where every stopped
# generation keeps its line as a `# ip` comment slot.
# Pick collision-free gen3 digests avoiding BOTH gen1 and gen2 IPs/instances.
_gen1_ldap_inst="$(instance_id_for "${old_ldap_unit}")"
_gen1_heimdal_inst="$(instance_id_for "${old_heimdal_unit}")"
_gen1_samba_inst="$(instance_id_for "${old_samba_unit}")"
python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" \
    "${old_ldap_unit2}" "${old_heimdal_unit2}" "${old_samba_unit2}" \
    "${new_ldap_ip}" "${new_heimdal_ip}" "${new_samba_ip}" \
    "${old_ldap_ip}" "${old_heimdal_ip}" "${old_samba_ip}" \
    "${NEW_LDAP_IMAGE}" "${NEW_HEIMDAL_IMAGE}" "${NEW_SAMBA_IMAGE}" \
    "${_gen1_ldap_inst}" "${_gen1_heimdal_inst}" "${_gen1_samba_inst}" \
    "${WORK}/gen3-meta.env" <<'PY' || die "gen3 instance/IP model did not match the live gen2 generation"
import hashlib, json, os, sys
(work, realm, suffix, fqdn, old_ldap_unit, old_heimdal_unit, old_samba_unit,
    old_ldap_ip, old_heimdal_ip, old_samba_ip,
    prev_ldap_ip, prev_heimdal_ip, prev_samba_ip,
    gen2_ldap_image, gen2_heimdal_image, gen2_samba_image,
    gen1_ldap_inst, gen1_heimdal_inst, gen1_samba_inst,
    meta_path) = sys.argv[1:21]
contracts_dir = os.path.join(work, "system", "current", "contracts")
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(app, contract, dns):
    blob = {"app": app, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(name, image):
    if name == "ldap":
        params = {
            "realm": realm, "suffix": suffix, "server_fqdn": fqdn,
            "alt_fqdn": "ldap.smoke.test",
            "state_host_path": "/mnt/tank/appdata/ldap",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "heimdal_state_host_path": "/mnt/tank/appdata/heimdal",
            "le_host_dir": "/mnt/tank/appdata/tls-le",
        }
    elif name == "heimdal":
        params = {
            "realm": realm, "suffix": suffix, "server_fqdn": fqdn,
            "state_host_path": "/mnt/tank/appdata/heimdal",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
        }
    elif name == "samba":
        params = {
            "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
            "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
            "state_host_path": "/mnt/tank/appdata/samba",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "public_host_path": "/mnt/tank/share",
            "public_guest_path": "/mnt/share",
            "public_group": "smoke", "ldap_sync_interval": 10,
            "ntlm_auth": "disabled",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "smokeuser", "tm_max_size": "1024G",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
        }
    else:
        raise SystemExit(f"unknown app {name}")
    return {
        "name": name, "image": image, "enabled": True,
        "secrets_ref": "secrets/auth.sops.yaml", "params": params,
    }
# The live "old" generation for the second switch is gen2 (trial digests),
# not the gen1 fake digests: prove the model against the gen2 declarations.
old_images = {
    "ldap": gen2_ldap_image,
    "heimdal": gen2_heimdal_image,
    "samba": gen2_samba_image,
}
octets = {"ldap": 10, "heimdal": 20, "samba": 30}
old_units = {"ldap": old_ldap_unit, "heimdal": old_heimdal_unit, "samba": old_samba_unit}
old_ips = {"ldap": old_ldap_ip, "heimdal": old_heimdal_ip, "samba": old_samba_ip}
prev_ips = {"ldap": prev_ldap_ip, "heimdal": prev_heimdal_ip, "samba": prev_samba_ip}
gen1_inst = {"ldap": gen1_ldap_inst, "heimdal": gen1_heimdal_inst, "samba": gen1_samba_inst}
contracts = {}
old_inst = {}
for app in ("ldap", "heimdal", "samba"):
    path = os.path.join(contracts_dir, f"{app}.json")
    blob = json.load(open(path))
    contract = blob["contract"]
    contracts[app] = contract
    obj = app_decl(app, old_images[app])
    inst = instance_id(obj, contract, site_dns_servers(work))
    want_unit = f"dxp4800-app-{app}-{inst}.service"
    if old_units[app] != want_unit:
        raise SystemExit(
            f"gen2 model mismatch for {app}: predicted unit {want_unit}, "
            f"active unit {old_units[app]} (persisted {path})")
    ip = container_ip(old_images[app], octets[app], inst)
    if old_ips[app] != ip:
        raise SystemExit(
            f"gen2 model mismatch for {app}: predicted IP {ip}, "
            f"live IP {old_ips[app]}")
    old_inst[app] = inst
new = {}
for trial in range(1, 10000):
    cand = {}
    for app in ("ldap", "heimdal", "samba"):
        digest = sha(f"dxp4800-converge-switch3-{app}-{trial}")
        image = f"ghcr.io/chalharu/dxp4800-{app}@sha256:{digest}"
        obj = app_decl(app, image)
        inst = instance_id(obj, contracts[app], site_dns_servers(work))
        ip = container_ip(image, octets[app], inst)
        cand[app] = {"image": image, "instance": inst, "ip": ip}
    if any(cand[a]["ip"] == old_ips[a] for a in cand):
        continue
    if any(cand[a]["ip"] == prev_ips[a] for a in cand):
        continue
    if any(cand[a]["instance"] == old_inst[a] for a in cand):
        continue
    if any(cand[a]["instance"] == gen1_inst[a] for a in cand):
        continue
    if len({cand[a]["ip"] for a in cand}) != 3:
        continue
    new = cand
    break
if not new:
    raise SystemExit("could not choose collision-free gen3 digests")
lines = []
for app in ("ldap", "heimdal", "samba"):
    d = new[app]
    lines.append(f"GEN3_{app.upper()}_IMAGE={d['image']}")
    lines.append(f"GEN3_{app.upper()}_INSTANCE={d['instance']}")
    lines.append(f"GEN3_{app.upper()}_IP={d['ip']}")
open(meta_path, "w").write("\n".join(lines) + "\n")
PY
while IFS='=' read -r _k _v; do
    [[ -n "${_k}" && -n "${_v}" ]] || continue
    case "${_k}" in
        GEN3_LDAP_IMAGE|GEN3_LDAP_INSTANCE|GEN3_LDAP_IP|\
        GEN3_HEIMDAL_IMAGE|GEN3_HEIMDAL_INSTANCE|GEN3_HEIMDAL_IP|\
        GEN3_SAMBA_IMAGE|GEN3_SAMBA_INSTANCE|GEN3_SAMBA_IP)
            printf -v "${_k}" '%s' "${_v}" ;;
        *) die "unexpected gen3 metadata key: ${_k}" ;;
    esac
done <"${WORK}/gen3-meta.env"
# shellcheck disable=SC2153 # assigned dynamically above from gen3-meta.env
log "gen3 predicted: ldap=${GEN3_LDAP_INSTANCE}@${GEN3_LDAP_IP} heimdal=${GEN3_HEIMDAL_INSTANCE}@${GEN3_HEIMDAL_IP} samba=${GEN3_SAMBA_INSTANCE}@${GEN3_SAMBA_IP}"
# The shared peers file entering the second switch must already carry the
# first switch tombstone: `# gen1` keeps PNN slot 0, gen2 holds PNN 1.
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "# ${old_samba_ip}
${new_samba_ip}" ]] \
    || die "pre-gen3 CTDB peers file lost the gen1 tombstone (want '# gen1' then gen2)"

# ---- second generation switch with live overlap PNN sampling --------------
# shellcheck disable=SC2153 # assigned dynamically above from gen3-meta.env
python3 - "${WORK}/user/site.yaml" "${NEW_LDAP_IMAGE}" "${GEN3_LDAP_IMAGE}" \
    "${NEW_HEIMDAL_IMAGE}" "${GEN3_HEIMDAL_IMAGE}" \
    "${NEW_SAMBA_IMAGE}" "${GEN3_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
for old, new in zip(sys.argv[2::2], sys.argv[3::2]):
    assert s.count(old) == 1, f"expected exactly one {old} in site.yaml"
    s = s.replace(old, new)
open(path, "w").write(s)
PY
# Watcher helpers: defined before first use (gen3join capture below calls
# capture_join_bundle/smbd_killer_stop; forward references fail shellcheck
# SC2218 and would die at runtime under set -e).
: >"${WORK}/podman-wrapper.log"
: >"${WORK}/pnn-overlap-gen3.log" || die "cannot reset PNN overlap log"
# Sample the overlap window both generations see: survivor (gen2) nodes file
# + ctdb status, the shared peers file, and any newcomer container nodes
# files (discovered as podman names outside the known gen1/gen2 set).
_known_cnames="${old_ldap_c} ${old_heimdal_c} ${old_samba_c} ${new_ldap_c} ${new_heimdal_c} ${new_samba_c}"
( _n=0
  while [[ ${_n} -lt 600 ]]; do
    _n=$((_n + 1))
    { echo "=== sample ${_n} $(date -u +%FT%TZ)";
      echo "--- shared peers:"; cat /mnt/tank/appdata/samba/ctdb/peers 2>&1 || true;
      echo "--- survivor ${new_samba_c} nodes:"; "${REAL_PODMAN}" exec "${new_samba_c}" cat /etc/ctdb/nodes 2>&1 || true;
      echo "--- survivor ${new_samba_c} ctdb status:"; "${REAL_PODMAN}" exec "${new_samba_c}" ctdb status 2>&1 || true;
      echo "--- survivor ${new_samba_c} getdbmap:"; "${REAL_PODMAN}" exec "${new_samba_c}" ctdb getdbmap 2>&1 || true;
      _psnames="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true)";
      # shellcheck disable=SC2086 # intentional word-splitting over ps names
      for _c in ${_psnames}; do
        case " ${_known_cnames} " in *" ${_c} "*) continue ;; esac
        # The F1 proofs only ever read the samba newcomer: sampling the
        # LDAP/Heimdal newcomers triples the per-sample podman exec cost
        # (nodes+status+getdbmap each) and the both-OK window after join
        # is only tens of seconds — a slow sampler misses it by luck.
        case "${_c}" in *samba*) ;; *) continue ;; esac
        echo "--- newcomer ${_c} nodes:"; "${REAL_PODMAN}" exec "${_c}" cat /etc/ctdb/nodes 2>&1 || true;
        echo "--- newcomer ${_c} ctdb status:"; "${REAL_PODMAN}" exec "${_c}" ctdb status 2>&1 || true;
        echo "--- newcomer ${_c} getdbmap:"; "${REAL_PODMAN}" exec "${_c}" ctdb getdbmap 2>&1 || true;
      done; } >>"${WORK}/pnn-overlap-gen3.log" 2>&1 || true
    sleep 2
  done ) & _pnn_pid=$!
# Deterministic join-bundle capture alongside the blind sampler: the
# both-OK window after join is only tens of seconds and the sampler can
# miss it by luck (proof failed with zero proving samples despite a
# healthy switch). The watcher waits for the moment instead of racing it.
capture_join_bundle gen3join "${new_samba_c}" "${new_samba_ip}" "${GEN3_SAMBA_IP}"
log "converge generation 3 (second consecutive LDAP+Heimdal+Samba switch)"
if ! run_converge gen3; then
    kill "${_pnn_pid}" 2>/dev/null || true
    wait "${_pnn_pid}" 2>/dev/null || true
    dump_switch_debug gen3-second-switch
    die "second switch converge failed"
fi
kill "${_pnn_pid}" 2>/dev/null || true
wait "${_pnn_pid}" 2>/dev/null || true
smbd_killer_stop gen3join
REC3="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC3}" ]] || die "second switch converge wrote no success receipt"
python3 - "${REC3}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "second switch receipt did not prove direct-probe -> commit -> entry-probe transitions"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert r.get("reboot_pending", False) is False, r
assert not r.get("dry_run"), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after second switch converge"
pulled = r.get("apps_pulled") or []
for app in ("ldap", "heimdal", "samba"):
    assert app in pulled, (app, pulled)
traces = r.get("switch_traces") or []
events = [(t.get("app"), t.get("event")) for t in traces]
def idx(app, ev):
    for i, (a, e) in enumerate(events):
        if a in (app, "*") and e == ev:
            return i
    raise AssertionError(f"missing trace {app}/{ev}: {events}")
assert idx("ldap", "DirectProbe") < idx("*", "CommitDnat")
assert idx("ldap", "DirectProbe") < idx("heimdal", "DirectProbe") < idx("samba", "DirectProbe")
max_commit = max(i for i, e in enumerate(events) if e[1] == "CommitDnat")
min_entry = min(i for i, e in enumerate(events) if e[1] == "EntryProbe")
assert idx("samba", "DirectProbe") < min_entry, events
assert max_commit < min_entry, events
assert max_commit < idx("*", "LastGoodFlip"), events
assert events[-1][1] == "Done", events
for app in ("ldap", "heimdal", "samba"):
    assert idx(app, "DirectProbe") < idx(app, "EntryProbe"), (app, events)
assert any(e == "StartNew" for _, e in events), events
assert any(e == "StopOld" for _, e in events), events
assert any(e == "EntryProbe" for _, e in events), events
print("second switch trace order OK:", events)
PY
gen3_ldap_unit="$(active_unit ldap || true)"
gen3_heimdal_unit="$(active_unit heimdal || true)"
gen3_samba_unit="$(active_unit samba || true)"
gen3_samba_c="$(cat "${WORK}/active/${gen3_samba_unit}")"
gen3_ldap_c="$(cat "${WORK}/active/${gen3_ldap_unit}")"
gen3_heimdal_c="$(cat "${WORK}/active/${gen3_heimdal_unit}")"
[[ "${gen3_samba_c}" != "${new_samba_c}" && "${gen3_samba_c}" != "${old_samba_c}" ]] \
    || die "Samba did not switch to a third-generation container"
[[ "${gen3_ldap_c}" != "${new_ldap_c}" && "${gen3_heimdal_c}" != "${new_heimdal_c}" ]] \
    || die "LDAP/Heimdal did not switch to third-generation containers"
[[ "${gen3_ldap_unit}" == "dxp4800-app-ldap-${GEN3_LDAP_INSTANCE}.service" ]] \
    || die "LDAP unit/instance mismatch after second switch (got ${gen3_ldap_unit}, want ${GEN3_LDAP_INSTANCE})"
[[ "${gen3_heimdal_unit}" == "dxp4800-app-heimdal-${GEN3_HEIMDAL_INSTANCE}.service" ]] \
    || die "Heimdal unit/instance mismatch after second switch (got ${gen3_heimdal_unit}, want ${GEN3_HEIMDAL_INSTANCE})"
[[ "${gen3_samba_unit}" == "dxp4800-app-samba-${GEN3_SAMBA_INSTANCE}.service" ]] \
    || die "Samba unit/instance mismatch after second switch (got ${gen3_samba_unit}, want ${GEN3_SAMBA_INSTANCE})"
for app in ldap heimdal samba; do
    case "${app}" in
        ldap) want_img="${GEN3_LDAP_IMAGE}" ;;
        heimdal) want_img="${GEN3_HEIMDAL_IMAGE}" ;;
        samba) want_img="${GEN3_SAMBA_IMAGE}" ;;
    esac
    grep -q "^started app=${app} .* declared=${want_img} " "${WORK}/calls.log" \
        || die "${app}: converge never started the declared gen3 image (${want_img})"
done
GEN3_SAMBA_IP_LIVE="$(container_ip "${gen3_samba_c}")"
GEN3_LDAP_IP_LIVE="$(container_ip "${gen3_ldap_c}")"
GEN3_HEIMDAL_IP_LIVE="$(container_ip "${gen3_heimdal_c}")"
[[ "${GEN3_SAMBA_IP_LIVE}" == "${GEN3_SAMBA_IP}" ]] \
    || die "actual gen3 Samba IP ${GEN3_SAMBA_IP_LIVE} differs from collision-checked prediction ${GEN3_SAMBA_IP}"
[[ "${GEN3_LDAP_IP_LIVE}" == "${GEN3_LDAP_IP}" && "${GEN3_HEIMDAL_IP_LIVE}" == "${GEN3_HEIMDAL_IP}" ]] \
    || die "actual gen3 LDAP/Heimdal IPs differ from collision-checked prediction"
[[ "${GEN3_SAMBA_IP}" != "${new_samba_ip}" && "${GEN3_SAMBA_IP}" != "${old_samba_ip}" ]] \
    || die "gen3 Samba IP collides with an earlier generation"
grep -q '^pull ghcr.io/chalharu/dxp4800-samba@sha256:' "${WORK}/podman-wrapper.log" \
    || die "second switch converge did not issue the new Samba pull"
GEN3_SAMBA_VERSIONS="$(samba_version_bundle "${gen3_samba_c}")" \
    || die "gen3 Samba/CTDB package version readback failed"
[[ "${GEN3_SAMBA_VERSIONS}" == "${NEW_SAMBA_VERSIONS}" ]] \
    || die "same-minor chain broken at gen3: samba/ctdb='${GEN3_SAMBA_VERSIONS//$'\n'/ | }' gen2='${NEW_SAMBA_VERSIONS//$'\n'/ | }'"
log "same-minor packages read back on gen3: samba/ctdb='${GEN3_SAMBA_VERSIONS//$'\n'/ | }'"
# The second switch must extend the tombstone chain, never renumber it:
# `# gen1` keeps PNN slot 0, `# gen2` keeps PNN slot 1, gen3 takes PNN 2.
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "# ${old_samba_ip}
# ${new_samba_ip}
${GEN3_SAMBA_IP}" ]] \
    || die "CTDB peers file did not extend the tombstone chain (want '# gen1', '# gen2', gen3)"
# F1 core proof: during the overlap window the survivor (gen2) and the
# newcomer (gen3) must assign the SAME PNN to every shared node. Both
# derive PNNs as line indexes into the same append-only peers file, so the
# gen2 slot seen by the survivor must equal the gen2 slot seen by the
# newcomer in the same sample, with the gen1 tombstone occupying slot 0.
# Zero matching snapshots is a test failure, never a pass.
python3 - "${WORK}/pnn-overlap-gen3.log" "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" <<'PY' \
    || die "PNN cross-generation agreement proof failed"
import sys
log_path, gen1_ip, gen2_ip, gen3_ip = sys.argv[1:5]
samples = open(log_path).read().split("=== sample ")
overlap = 0
for blk in samples:
    if gen3_ip not in blk:
        continue
    cur, buf = None, []
    surv_nodes, newcomers = [], []
    for ln in blk.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            cleaned = [b.strip() for b in buf if b.strip() != ""]
            if cur == "surv" and not surv_nodes:
                surv_nodes = cleaned
            elif cur == "newc":
                newcomers.append(cleaned)
            if ln.startswith("--- survivor ") and ln.endswith(" nodes:"):
                cur, buf = "surv", []
            elif ln.startswith("--- newcomer ") and ln.endswith(" nodes:"):
                cur, buf = "newc", []
            else:
                cur, buf = None, []
        elif cur is not None:
            buf.append(ln)
    s_ips = [l.lstrip("# ") for l in surv_nodes]
    if gen2_ip not in s_ips:
        continue
    for nc in newcomers:
        n_ips = [l.lstrip("# ") for l in nc]
        if gen3_ip not in n_ips or gen2_ip not in n_ips:
            continue
        s_idx, n_idx = s_ips.index(gen2_ip), n_ips.index(gen2_ip)
        assert s_idx == n_idx, (s_idx, n_idx, surv_nodes, nc)
        assert nc and nc[0] == f"# {gen1_ip}", nc
        overlap += 1
assert overlap >= 1, "no overlap snapshot captured both generations; sampler missed the window"
print(f"PNN agreement OK in {overlap} overlap snapshot(s): gen2 slot consistent, gen1 tombstone at slot 0")
PY
# Tenth-review finding 1: clustered-join establishment is read back,
# not assumed. Dbid agreement alone proves nothing (same smb.conf
# serves identical dbids unjoined), so the same sample must show a
# joined cluster on BOTH sides (Size=2, Recovery NORMAL, both nodes OK)
# bundled with agreeing clustered dbmaps carrying the lock DBs.
# Implemented in prove_ctdb_overlap.py so the same file runs in CI and
# in the static-check negative fixtures. The proof consumes the blind
# sampler log plus the deterministic capture (watcher waits for the
# both-OK moment instead of racing the tens-of-seconds window).
cat "${WORK}/pnn-overlap-gen3.log" "${WORK}/capture-gen3join.log" >"${WORK}/pnn-proof-gen3.log" 2>/dev/null \
    || die "cannot assemble join-proof input"
if ! python3 "${_contract_dir}/prove_ctdb_overlap.py" "${WORK}/pnn-proof-gen3.log" "${new_samba_ip}" "${GEN3_SAMBA_IP}"; then
    # The proof is the only loud witness when the overlap never clusters:
    # dump the decisive readback (last matching blocks, bounded) so the
    # next failure names the cluster state instead of just failing.
    log "--- join-proof input: last blocks mentioning ${GEN3_SAMBA_IP} (bounded) ---"
    python3 - "${WORK}/pnn-proof-gen3.log" "${GEN3_SAMBA_IP}" <<'PY' || true
import sys
path, ip = sys.argv[1:3]
blocks = [b for b in open(path).read().split("=== sample ") if ip in b]
print(f"blocks mentioning newcomer: {len(blocks)}")
for b in blocks[-2:]:
    print("=== sample " + "\n".join(b.splitlines()[:110]))
PY
    log "--- end join-proof input ---"
    die "clustered join proof failed"
fi
log "waiting for gen3 CTDB generation to converge to healthy single-node after gen2 stop"
wait_new_ctdb_healthy "${gen3_samba_c}" "${GEN3_SAMBA_IP}"
log "gen3 CTDB generation healthy with only ${GEN3_SAMBA_IP} in /etc/ctdb/nodes"
readback_auth "${gen3_samba_c}" "${gen3_ldap_c}" gen3
python3 - "${WORK}/calls.log" "${GEN3_LDAP_INSTANCE}" "${GEN3_HEIMDAL_INSTANCE}" "${GEN3_SAMBA_INSTANCE}" <<'PY' \
    || die "second switch converge calls lack lifecycle start/stop evidence"
import sys
lines = open(sys.argv[1]).read().splitlines()
ldap_i, heimdal_i, samba_i = sys.argv[2:5]
def has(prefix):
    return any(l.startswith(prefix) for l in lines)
assert has(f"systemctl start dxp4800-app-ldap-{ldap_i}.service"), lines
assert has(f"systemctl start dxp4800-app-heimdal-{heimdal_i}.service"), lines
assert has(f"systemctl start dxp4800-app-samba-{samba_i}.service"), lines
assert has("systemctl stop dxp4800-app-samba-"), lines
print("gen3 lifecycle start/stop calls OK")
PY
NFT_TABLE3="$("${NFT_BIN}" list table inet dxp4800_entry 2>&1)" \
    || die "nft table inet dxp4800_entry missing after second switch"
for _ip in "${GEN3_LDAP_IP}" "${GEN3_HEIMDAL_IP}" "${GEN3_SAMBA_IP}"; do
    grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE3}" \
        || die "nft production table lacks DNAT to gen3 IP ${_ip} (dnat lines: $(grep -o 'dnat.*' <<<"${NFT_TABLE3}" | tr '\n' ';'))"
done
for _ip in "${old_ldap_ip}" "${old_heimdal_ip}" "${old_samba_ip}" "${new_ldap_ip}" "${new_heimdal_ip}" "${new_samba_ip}"; do
    if grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE3}"; then
        die "nft production table still targets stopped generation IP ${_ip}"
    fi
done
log "real nftables DNAT readback OK after second switch: production table targets gen3 IPs ${GEN3_LDAP_IP}/${GEN3_HEIMDAL_IP}/${GEN3_SAMBA_IP} and no gen1/gen2 IPs"
log "second consecutive switch E2E OK: PNN agreement across generations, tombstone chain '# gen1'/'# gen2'/gen3, gen3 Samba ${gen3_samba_c} (SMB login/write/read through LAN DNAT)"
echo "second consecutive switch E2E OK (F1 PNN proof): gen3 Samba ${gen3_samba_c} (tombstone chain + overlap PNN agreement + SMB login/write/read)"

}
phase_retry() {
# ---- rollback then retry with a different IP (F1 retry cell, samba-only) ---
# The failure injection is a live IP squat: a holder container reserves the
# predicted gen4 IP, so the newcomer's podman run fails deterministically
# (address in use) on the real path. Rollback must tombstone the failed
# newcomer in place (old / #failed), never delete or renumber it; the
# retry with a different IP must then agree with the survivor on every
# PNN. LDAP/Heimdal stay on gen3 (the PNN/order cell is samba/CTDB
# specific; their switch mechanics already passed twice above).
log "predicting failed-retry gen4 and retry gen5 (samba-only) avoiding gen1/gen2/gen3"
_gen1_samba_inst2="$(instance_id_for "${old_samba_unit}")"
_gen2_samba_inst2="$(instance_id_for "${old_samba_unit2}")"
python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" \
    "${gen3_samba_unit}" "${GEN3_SAMBA_IP}" "${GEN3_SAMBA_IMAGE}" "${GEN3_SAMBA_INSTANCE}" \
    "${new_samba_ip}" "${_gen2_samba_inst2}" \
    "${old_samba_ip}" "${_gen1_samba_inst2}" \
    "${WORK}/gen-retry-meta.env" <<'PY' || die "retry instance/IP model did not match the live gen3 generation"
import hashlib, json, os, sys
(work, realm, suffix, fqdn, old_samba_unit, old_samba_ip, old_samba_image,
    old_samba_inst, prev_samba_ip, prev_samba_inst,
    gen1_samba_ip, gen1_samba_inst, meta_path) = sys.argv[1:14]
contracts_dir = os.path.join(work, "system", "current", "contracts")
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share",
        "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {
        "name": "samba", "image": image, "enabled": True,
        "secrets_ref": "secrets/auth.sops.yaml", "params": params,
    }
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
obj = app_decl(old_samba_image)
inst = instance_id(obj, contract, site_dns_servers(work))
if old_samba_unit != f"dxp4800-app-samba-{inst}.service":
    raise SystemExit(f"gen3 model mismatch: predicted {inst}, live {old_samba_unit}")
if old_samba_ip != container_ip(old_samba_image, 30, inst):
    raise SystemExit(f"gen3 model mismatch: predicted IP, live {old_samba_ip}")
if inst != old_samba_inst:
    raise SystemExit(f"gen3 model mismatch: predicted inst {inst}, live {old_samba_inst}")
avoid_ips = {old_samba_ip, prev_samba_ip, gen1_samba_ip}
avoid_insts = {old_samba_inst, prev_samba_inst, gen1_samba_inst}
found = {}
for seed, tag in (("dxp4800-converge-switch-retry4-samba", "RETRY4"),
                  ("dxp4800-converge-switch-retry5-samba", "RETRY5")):
    for trial in range(1, 10000):
        digest = sha(f"{seed}-{trial}")
        image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
        obj = app_decl(image)
        inst = instance_id(obj, contract, site_dns_servers(work))
        ip = container_ip(image, 30, inst)
        if ip in avoid_ips or inst in avoid_insts:
            continue
        found[tag] = {"image": image, "instance": inst, "ip": ip}
        avoid_ips.add(ip)
        avoid_insts.add(inst)
        break
    if tag not in found:
        raise SystemExit(f"could not choose collision-free {tag} digests")
lines = []
for tag in ("RETRY4", "RETRY5"):
    d = found[tag]
    lines.append(f"{tag}_SAMBA_IMAGE={d['image']}")
    lines.append(f"{tag}_SAMBA_INSTANCE={d['instance']}")
    lines.append(f"{tag}_SAMBA_IP={d['ip']}")
open(meta_path, "w").write("\n".join(lines) + "\n")
PY
while IFS='=' read -r _k _v; do
    [[ -n "${_k}" && -n "${_v}" ]] || continue
    case "${_k}" in
        RETRY4_SAMBA_IMAGE|RETRY4_SAMBA_INSTANCE|RETRY4_SAMBA_IP|\
        RETRY5_SAMBA_IMAGE|RETRY5_SAMBA_INSTANCE|RETRY5_SAMBA_IP)
            printf -v "${_k}" '%s' "${_v}" ;;
        *) die "unexpected retry metadata key: ${_k}" ;;
    esac
done <"${WORK}/gen-retry-meta.env"
# shellcheck disable=SC2153 # assigned dynamically above from gen-retry-meta.env
log "retry predicted: failed gen4=${RETRY4_SAMBA_INSTANCE}@${RETRY4_SAMBA_IP} retry gen5=${RETRY5_SAMBA_INSTANCE}@${RETRY5_SAMBA_IP}"
[[ "${RETRY4_SAMBA_IP}" != "${RETRY5_SAMBA_IP}" && "${RETRY4_SAMBA_INSTANCE}" != "${RETRY5_SAMBA_INSTANCE}" ]] \
    || die "retry gen4/gen5 collision"
for _ip in "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}"; do
    [[ "${RETRY4_SAMBA_IP}" != "${_ip}" && "${RETRY5_SAMBA_IP}" != "${_ip}" ]] \
        || die "retry IP collides with an earlier generation: ${_ip}"
done
# Squat the gen4 IP with a live holder (entrypoint overridden so the image
# entrypoint never runs): the newcomer's podman run then fails
# deterministically with address-in-use on the real path.
"${REAL_PODMAN}" run -d --name dxp4800-squat-gen4 \
    --network "dxp4800-net:ip=${RETRY4_SAMBA_IP}" --entrypoint /bin/sleep \
    "${SMOKE_SAMBA_IMG}" infinity \
    || die "could not start the gen4 IP squat holder"
_squat_inspect="$("${REAL_PODMAN}" inspect dxp4800-squat-gen4 2>/dev/null || true)"
[[ "${_squat_inspect}" == *"${RETRY4_SAMBA_IP}"* ]] \
    || die "squat holder did not reserve ${RETRY4_SAMBA_IP}; the injection is void"
python3 - "${WORK}/user/site.yaml" "${GEN3_SAMBA_IMAGE}" "${RETRY4_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one gen3 samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
log "converge gen4fail (squat forces newcomer start failure; rollback must tombstone in place)"
if run_converge gen4fail; then
    "${REAL_PODMAN}" rm -f dxp4800-squat-gen4 >/dev/null 2>&1 || true
    die "gen4fail switch unexpectedly succeeded with a squatted IP (injection void)"
fi
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    || die "failed retry switch did not end degraded"
[[ "$(active_unit samba || true)" == "${gen3_samba_unit}" ]] \
    || die "rollback did not keep the gen3 survivor active (got $(active_unit samba || true))"
"${REAL_PODMAN}" exec "${gen3_samba_c}" ctdb status >/dev/null 2>&1 \
    || die "gen3 survivor CTDB is not answering after the failed retry"
# Rollback must tombstone the failed newcomer in place: old / #failed.
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "# ${old_samba_ip}
# ${new_samba_ip}
${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}" ]] \
    || die "rollback did not tombstone the failed gen4 newcomer in place (want '# gen1', '# gen2', gen3, '# gen4')"
readback_auth "${gen3_samba_c}" "${gen3_ldap_c}" gen3afterfailedretry
"${REAL_PODMAN}" rm -f dxp4800-squat-gen4 >/dev/null 2>&1 \
    || die "could not remove the gen4 IP squat holder"
log "failed retry rolled back clean: survivor gen3 healthy, peers carry '# gen4' in place, SMB login/read OK"
# ---- retry with a different IP -------------------------------------------
python3 - "${WORK}/user/site.yaml" "${RETRY4_SAMBA_IMAGE}" "${RETRY5_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one gen4 samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
: >"${WORK}/podman-wrapper.log"
: >"${WORK}/pnn-overlap-retry.log" || die "cannot reset PNN overlap log"
# Sample the retry overlap window: survivor (gen3) plus any newcomer.
_known_retry_cnames="${old_ldap_c} ${old_heimdal_c} ${old_samba_c} ${new_ldap_c} ${new_heimdal_c} ${new_samba_c} ${gen3_ldap_c} ${gen3_heimdal_c} ${gen3_samba_c}"
( _n=0
  while [[ ${_n} -lt 600 ]]; do
    _n=$((_n + 1))
    { echo "=== sample ${_n} $(date -u +%FT%TZ)";
      echo "--- shared peers:"; cat /mnt/tank/appdata/samba/ctdb/peers 2>&1 || true;
      echo "--- survivor ${gen3_samba_c} nodes:"; "${REAL_PODMAN}" exec "${gen3_samba_c}" cat /etc/ctdb/nodes 2>&1 || true;
      echo "--- survivor ${gen3_samba_c} ctdb status:"; "${REAL_PODMAN}" exec "${gen3_samba_c}" ctdb status 2>&1 || true;
      "${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null | while IFS= read -r _c; do
        [[ -n "${_c}" ]] || continue
        case " ${_known_retry_cnames} " in *" ${_c} "*) continue ;; esac
        echo "--- newcomer ${_c} ps:"; "${REAL_PODMAN}" ps -a --format '{{.Names}}|{{.Status}}' 2>/dev/null | awk -F'|' -v n="${_c}" '$1==n{print $2}' || true;
        echo "--- newcomer ${_c} nodes:"; "${REAL_PODMAN}" exec "${_c}" cat /etc/ctdb/nodes 2>&1 || true;
        echo "--- newcomer ${_c} state:"; "${REAL_PODMAN}" inspect --format 'status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} err={{.State.Error}}' "${_c}" 2>&1 || true;
        echo "--- newcomer ${_c} log tail:"; "${REAL_PODMAN}" logs --tail 50 "${_c}" 2>&1 || true;
      done; } >>"${WORK}/pnn-overlap-retry.log" 2>&1 || true
    sleep 2
  done ) & _pnn_pid=$!
log "converge gen5retry (different-IP retry after rollback)"
if ! run_converge gen5retry; then
    kill "${_pnn_pid}" 2>/dev/null || true
    wait "${_pnn_pid}" 2>/dev/null || true
    dump_switch_debug gen5retry
    if [[ -f "${WORK}/pnn-overlap-retry.log" ]]; then
        log "--- retry overlap sampler: newcomer states and log tails (crash-loop evidence) ---"
        grep -E "newcomer .* (ps|state):" "${WORK}/pnn-overlap-retry.log" 2>/dev/null | tail -20 || true
        grep -A55 "newcomer .* log tail" "${WORK}/pnn-overlap-retry.log" 2>/dev/null | tail -60 || true
        log "--- retry overlap sampler: last sample ---"
        tail -40 "${WORK}/pnn-overlap-retry.log" 2>/dev/null || true
    fi
    die "retry switch converge failed"
fi
kill "${_pnn_pid}" 2>/dev/null || true
wait "${_pnn_pid}" 2>/dev/null || true
REC5="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC5}" ]] || die "retry switch converge wrote no success receipt"
python3 - "${REC5}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "retry receipt did not prove samba direct-probe -> commit -> entry-probe transitions"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert r.get("reboot_pending", False) is False, r
assert not r.get("dry_run"), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after retry switch converge"
pulled = r.get("apps_pulled") or []
assert "samba" in pulled, pulled
traces = r.get("switch_traces") or []
events = [(t.get("app"), t.get("event")) for t in traces]
def idx(app, ev):
    for i, (a, e) in enumerate(events):
        if a in (app, "*") and e == ev:
            return i
    raise AssertionError(f"missing trace {app}/{ev}: {events}")
assert idx("samba", "DirectProbe") < idx("*", "CommitDnat")
max_commit = max(i for i, e in enumerate(events) if e[1] == "CommitDnat")
min_entry = min(i for i, e in enumerate(events) if e[1] == "EntryProbe")
assert idx("samba", "DirectProbe") < min_entry, events
assert max_commit < min_entry, events
assert max_commit < idx("*", "LastGoodFlip"), events
assert events[-1][1] == "Done", events
assert any(e == "StartNew" for _, e in events), events
# No StopOld here by design: StopOld is emitted only for single-writer
# apps, while samba switches via ctdb (the old generation drains with
# grace and stops on the drain path; the stop itself is proven by the
# calls.log start/stop check below, exactly like the gen3 phase).
assert any(e == "DrainOldAfterGrace" for _, e in events), events
print("retry switch trace order OK:", events)
PY
gen5_samba_unit="$(active_unit samba || true)"
gen5_samba_c="$(cat "${WORK}/active/${gen5_samba_unit}")"
[[ "${gen5_samba_c}" != "${gen3_samba_c}" ]] \
    || die "Samba did not switch to a retry-generation container"
[[ "${gen5_samba_unit}" == "dxp4800-app-samba-${RETRY5_SAMBA_INSTANCE}.service" ]] \
    || die "Samba unit/instance mismatch after retry (got ${gen5_samba_unit}, want ${RETRY5_SAMBA_INSTANCE})"
[[ "$(active_unit ldap || true)" == "${gen3_ldap_unit}" ]] \
    || die "LDAP switched unexpectedly during the samba-only retry"
[[ "$(active_unit heimdal || true)" == "${gen3_heimdal_unit}" ]] \
    || die "Heimdal switched unexpectedly during the samba-only retry"
grep -q "^started app=samba .* declared=${RETRY5_SAMBA_IMAGE} " "${WORK}/calls.log" \
    || die "converge never started the declared gen5 image (${RETRY5_SAMBA_IMAGE})"
GEN5_SAMBA_IP_LIVE="$(container_ip "${gen5_samba_c}")"
[[ "${GEN5_SAMBA_IP_LIVE}" == "${RETRY5_SAMBA_IP}" ]] \
    || die "actual gen5 Samba IP ${GEN5_SAMBA_IP_LIVE} differs from collision-checked prediction ${RETRY5_SAMBA_IP}"
grep -q '^pull ghcr.io/chalharu/dxp4800-samba@sha256:' "${WORK}/podman-wrapper.log" \
    || die "retry switch converge did not issue the new Samba pull"
GEN5_SAMBA_VERSIONS="$(samba_version_bundle "${gen5_samba_c}")" \
    || die "gen5 Samba/CTDB package version readback failed"
[[ "${GEN5_SAMBA_VERSIONS}" == "${GEN3_SAMBA_VERSIONS}" ]] \
    || die "same-minor chain broken at gen5: samba/ctdb='${GEN5_SAMBA_VERSIONS//$'\n'/ | }' gen3='${GEN3_SAMBA_VERSIONS//$'\n'/ | }'"
log "same-minor packages read back on gen5: samba/ctdb='${GEN5_SAMBA_VERSIONS//$'\n'/ | }'"
# The retry must preserve the middle tombstone in place: every stopped
# generation stays `# ip` in file order, the live retry generation stays
# plain. The stopped gen3 is tombstoned by the post-stop peers rewrite
# (same synchronous prune that tombstoned gen1/gen2), so the final file
# is all-tombstones-plus-gen5. Never hoisted, never deleted, never
# renumbered.
_peers_now="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
[[ "${_peers_now}" == "# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}
${RETRY5_SAMBA_IP}" ]] \
    || die "CTDB peers file lost the retry order (want '# gen1'..'# gen4', gen5; got [${_peers_now}])"
# Retry core proof: survivor (gen3) and newcomer (gen5) assign the same
# PNN to gen3, and the newcomer nodes file keeps the exact
# old/#failed/retry order with the failed gen4 tombstone in the middle.
python3 - "${WORK}/pnn-overlap-retry.log" "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" "${RETRY4_SAMBA_IP}" "${RETRY5_SAMBA_IP}" <<'PY' \
    || die "PNN retry agreement proof failed"
import sys
log_path, gen1_ip, gen2_ip, gen3_ip, gen4_ip, gen5_ip = sys.argv[1:7]
samples = open(log_path).read().split("=== sample ")
overlap = 0
for blk in samples:
    if gen5_ip not in blk:
        continue
    cur, buf = None, []
    surv_nodes, newcomers = [], []
    for ln in blk.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            cleaned = [b.strip() for b in buf if b.strip() != ""]
            if cur == "surv" and not surv_nodes:
                surv_nodes = cleaned
            elif cur == "newc":
                newcomers.append(cleaned)
            if ln.startswith("--- survivor ") and ln.endswith(" nodes:"):
                cur, buf = "surv", []
            elif ln.startswith("--- newcomer ") and ln.endswith(" nodes:"):
                cur, buf = "newc", []
            else:
                cur, buf = None, []
        elif cur is not None:
            buf.append(ln)
    s_ips = [l.lstrip("# ") for l in surv_nodes]
    if gen3_ip not in s_ips:
        continue
    for nc in newcomers:
        n_ips = [l.lstrip("# ") for l in nc]
        if gen5_ip not in n_ips or gen3_ip not in n_ips:
            continue
        s_idx, n_idx = s_ips.index(gen3_ip), n_ips.index(gen3_ip)
        assert s_idx == n_idx, (s_idx, n_idx, surv_nodes, nc)
        assert s_idx == 2, (s_idx, surv_nodes)
        # Exact retry order: the failed gen4 tombstone stays in the middle,
        # never hoisted, never deleted. Any reorder fails here.
        assert nc == [f"# {gen1_ip}", f"# {gen2_ip}", gen3_ip,
                      f"# {gen4_ip}", gen5_ip], nc
        overlap += 1
assert overlap >= 1, "no retry overlap snapshot captured both generations; sampler missed the window"
print(f"PNN retry agreement OK in {overlap} overlap snapshot(s): gen3 slot consistent, middle tombstone kept")
PY
log "waiting for gen5 CTDB generation to converge to healthy single-node after gen3 stop"
wait_new_ctdb_healthy "${gen5_samba_c}" "${RETRY5_SAMBA_IP}"
log "gen5 CTDB generation healthy with only ${RETRY5_SAMBA_IP} in /etc/ctdb/nodes"
readback_auth "${gen5_samba_c}" "${gen3_ldap_c}" gen5retry
python3 - "${WORK}/calls.log" "${RETRY5_SAMBA_INSTANCE}" <<'PY' \
    || die "retry switch converge calls lack lifecycle start/stop evidence"
import sys
lines = open(sys.argv[1]).read().splitlines()
samba_i = sys.argv[2]
def has(prefix):
    return any(l.startswith(prefix) for l in lines)
assert has(f"systemctl start dxp4800-app-samba-{samba_i}.service"), lines
assert has("systemctl stop dxp4800-app-samba-"), lines
print("gen5 lifecycle start/stop calls OK")
PY
NFT_TABLE5="$("${NFT_BIN}" list table inet dxp4800_entry 2>&1)" \
    || die "nft table inet dxp4800_entry missing after retry switch"
grep -Eq "dnat( ip6?)? to ${RETRY5_SAMBA_IP}:" <<<"${NFT_TABLE5}" \
    || die "nft production table lacks DNAT to gen5 IP ${RETRY5_SAMBA_IP}"
for _ip in "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" "${RETRY4_SAMBA_IP}"; do
    if grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE5}"; then
        die "nft production table still targets retired Samba IP ${_ip}"
    fi
done
for _ip in "${GEN3_LDAP_IP}" "${GEN3_HEIMDAL_IP}"; do
    grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE5}" \
        || die "nft production table lost untouched gen3 LDAP/Heimdal IP ${_ip}"
done
log "real nftables DNAT readback OK after retry: production targets gen5 Samba + gen3 LDAP/Heimdal, no retired Samba IPs"
log "rollback-then-retry E2E OK: failed gen4 tombstoned in place, retry gen5 agrees with survivor gen3 on every PNN, SMB login/write/read"
echo "rollback-then-retry E2E OK (F1 retry proof): failed ${RETRY4_SAMBA_INSTANCE} tombstoned in place, gen5 Samba ${gen5_samba_c} (middle-tombstone order + PNN agreement + SMB login/write/read)"
}
phase_a_prep() {
# ---- ninth-review finding 6: joined-failure rollback + retries --------
# gen4 failed BEFORE joining (IP squat: the newcomer never started), so
# no E2E has ever proven a JOINED newcomer failing, rolling back, and
# being retried. Cells A/C fail a joined newcomer by killing its smbd
# AFTER it joins (a drain-abort variant is not executable here: the
# harness points the converge at a static empty conntrack fixture, so
# the drain cannot observe live sessions). Cell A retries a different
# IP; cell C retries the SAME IP (needs the self-tombstone revival in
# desired_ctdb_nodes). Cell B1 fences the current generation and proves
# the F2 flag-clear path via same-IP restart. Cell B2 pins the
# flag+unhealthy loud refusal with a real ctdbd (no stubbed status).
log "predicting F6 generations gen6/gen7/gen8 avoiding gen1-gen5"
python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" \
    "${gen5_samba_unit}" "${RETRY5_SAMBA_IP}" "${RETRY5_SAMBA_IMAGE}" "${RETRY5_SAMBA_INSTANCE}" \
    "${RETRY4_SAMBA_IP}" "${RETRY4_SAMBA_INSTANCE}" \
    "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" \
    "${WORK}/gen-f6-meta.env" <<'PY' || die "F6 instance/IP model did not match the live gen5 generation"
import hashlib, json, os, sys
(work, realm, suffix, fqdn, old_samba_unit, old_samba_ip, old_samba_image,
    old_samba_inst, prev_samba_ip, prev_samba_inst,
    gen1_ip, gen2_ip, gen3_ip, meta_path) = sys.argv[1:15]
contracts_dir = os.path.join(work, "system", "current", "contracts")
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share",
        "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {
        "name": "samba", "image": image, "enabled": True,
        "secrets_ref": "secrets/auth.sops.yaml", "params": params,
    }
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
obj = app_decl(old_samba_image)
inst = instance_id(obj, contract, site_dns_servers(work))
if old_samba_unit != f"dxp4800-app-samba-{inst}.service":
    raise SystemExit(f"F6 model mismatch: predicted {inst}, live {old_samba_unit}")
if old_samba_ip != container_ip(old_samba_image, 30, inst):
    raise SystemExit(f"F6 model mismatch: predicted IP, live {old_samba_ip}")
avoid_ips = {old_samba_ip, prev_samba_ip, gen1_ip, gen2_ip, gen3_ip}
avoid_insts = {old_samba_inst, prev_samba_inst}
found = {}
for seed, tag in (("dxp4800-converge-switch-retry6-samba", "GEN6"),
                  ("dxp4800-converge-switch-retry7-samba", "GEN7"),
                  ("dxp4800-converge-switch-retry8-samba", "GEN8")):
    for trial in range(1, 10000):
        digest = sha(f"{seed}-{trial}")
        image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
        obj = app_decl(image)
        inst = instance_id(obj, contract, site_dns_servers(work))
        ip = container_ip(image, 30, inst)
        if ip in avoid_ips or inst in avoid_insts:
            continue
        found[tag] = {"image": image, "instance": inst, "ip": ip}
        avoid_ips.add(ip)
        avoid_insts.add(inst)
        break
    if tag not in found:
        raise SystemExit(f"could not choose collision-free {tag} digests")
lines = []
for tag in ("GEN6", "GEN7", "GEN8"):
    d = found[tag]
    lines.append(f"{tag}_SAMBA_IMAGE={d['image']}")
    lines.append(f"{tag}_SAMBA_INSTANCE={d['instance']}")
    lines.append(f"{tag}_SAMBA_IP={d['ip']}")
open(meta_path, "w").write("\n".join(lines) + "\n")
PY
while IFS='=' read -r _k _v; do
    [[ -n "${_k}" && -n "${_v}" ]] || continue
    case "${_k}" in
        GEN6_SAMBA_IMAGE|GEN6_SAMBA_INSTANCE|GEN6_SAMBA_IP|\
        GEN7_SAMBA_IMAGE|GEN7_SAMBA_INSTANCE|GEN7_SAMBA_IP|\
        GEN8_SAMBA_IMAGE|GEN8_SAMBA_INSTANCE|GEN8_SAMBA_IP)
            printf -v "${_k}" '%s' "${_v}" ;;
        *) die "unexpected F6 retry metadata key: ${_k}" ;;
    esac
done <"${WORK}/gen-f6-meta.env"
# shellcheck disable=SC2153 # assigned dynamically above from gen-f6-meta.env
log "F6 predicted: fail gen6=${GEN6_SAMBA_INSTANCE}@${GEN6_SAMBA_IP} retry gen7=${GEN7_SAMBA_INSTANCE}@${GEN7_SAMBA_IP} fail/retry gen8=${GEN8_SAMBA_INSTANCE}@${GEN8_SAMBA_IP}"
for _ip in "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" "${RETRY4_SAMBA_IP}" "${RETRY5_SAMBA_IP}"; do
    for _new in "${GEN6_SAMBA_IP}" "${GEN7_SAMBA_IP}" "${GEN8_SAMBA_IP}"; do
        [[ "${_new}" != "${_ip}" ]] || die "F6 IP collides with an earlier generation: ${_new}"
    done
done
[[ "${GEN6_SAMBA_IP}" != "${GEN7_SAMBA_IP}" && "${GEN6_SAMBA_IP}" != "${GEN8_SAMBA_IP}" && "${GEN7_SAMBA_IP}" != "${GEN8_SAMBA_IP}" ]] \
    || die "F6 predicted IPs collide"
# Post-join killer: the E2E harness points the converge at a static
# (empty) conntrack fixture (DXP4800_CONNTRACK_FILE), so a drain-abort
# cell cannot observe live sessions here — the drain always reads zero
# and succeeds. Instead a joined newcomer fails by losing its smbd
# AFTER joining: the watcher waits until the newcomer's ctdb status
# shows both generations with none of the gate's unhealthy flags
# (joined with a real PNN slot), captures both sides' status and nodes
# files as the deterministic PNN agreement readback, then kills smbd
# once. run_member supervises smbd without restart, so the container
# exits, the next probe fails, and the joined newcomer rolls back.
# Fail-before: without the kill the switch succeeds and the cell dies
# at "unexpectedly succeeded".
# One sampler for all F6 cells (running newcomers only for log tails;
# stopped generations contribute a one-line state so the log stays
# small). Every cell asserts on this log immediately after its converge.
: >"${WORK}/pnn-overlap-f6.log" || die "cannot reset F6 PNN overlap log"
_known_f6_cnames="${old_ldap_c} ${old_heimdal_c} ${old_samba_c} ${new_ldap_c} ${new_heimdal_c} ${new_samba_c} ${gen3_ldap_c} ${gen3_heimdal_c} ${gen3_samba_c} ${gen5_samba_c}"
# History expectations for the shared cell bodies (deep chain: four
# tombstones precede the gen5 survivor; the retry adds a fifth and sixth
# for cell C). Single-cell preps set the same variables with the shallow
# history, so the bodies stay mode-free: no CELL branches in the asserts.
_A_SURV_IMAGE="${RETRY5_SAMBA_IMAGE}"
_A_TOMBS_PRE="${old_samba_ip} ${new_samba_ip} ${GEN3_SAMBA_IP} ${RETRY4_SAMBA_IP}"
_A_SLOT=4
_A_FAIL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}
${RETRY5_SAMBA_IP}
# ${GEN6_SAMBA_IP}"
_A_FINAL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}
# ${RETRY5_SAMBA_IP}
# ${GEN6_SAMBA_IP}
${GEN7_SAMBA_IP}"
_A_RETIRED="${old_samba_ip} ${new_samba_ip} ${GEN3_SAMBA_IP} ${RETRY4_SAMBA_IP} ${RETRY5_SAMBA_IP} ${GEN6_SAMBA_IP}"
_C_SURV_IMAGE="${GEN7_SAMBA_IMAGE}"
_C_TOMBS_PRE="${old_samba_ip} ${new_samba_ip} ${GEN3_SAMBA_IP} ${RETRY4_SAMBA_IP} ${RETRY5_SAMBA_IP} ${GEN6_SAMBA_IP}"
_C_SLOT=6
_C_FAIL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}
# ${RETRY5_SAMBA_IP}
# ${GEN6_SAMBA_IP}
${GEN7_SAMBA_IP}
# ${GEN8_SAMBA_IP}"
_C_FINAL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN3_SAMBA_IP}
# ${RETRY4_SAMBA_IP}
# ${RETRY5_SAMBA_IP}
# ${GEN6_SAMBA_IP}
# ${GEN7_SAMBA_IP}
${GEN8_SAMBA_IP}"
_C_RETIRED="${old_samba_ip} ${new_samba_ip} ${GEN3_SAMBA_IP} ${RETRY4_SAMBA_IP} ${RETRY5_SAMBA_IP} ${GEN6_SAMBA_IP} ${GEN7_SAMBA_IP}"
( _n=0
  while [[ ${_n} -lt 900 ]]; do
    _n=$((_n + 1))
    { echo "=== sample ${_n} $(date -u +%FT%TZ)";
      echo "--- shared peers:"; cat /mnt/tank/appdata/samba/ctdb/peers 2>&1 || true;
      echo "--- survivor ${gen5_samba_c} nodes:"; "${REAL_PODMAN}" exec "${gen5_samba_c}" cat /etc/ctdb/nodes 2>&1 || true;
      echo "--- survivor ${gen5_samba_c} ctdb status:"; "${REAL_PODMAN}" exec "${gen5_samba_c}" ctdb status 2>&1 || true;
      _run_cnames="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true)";
      "${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null | while IFS= read -r _c; do
        [[ -n "${_c}" ]] || continue
        case " ${_known_f6_cnames} " in *" ${_c} "*) continue ;; esac
        if grep -qx "${_c}" <<<"${_run_cnames}"; then
          echo "--- newcomer ${_c} nodes:"; "${REAL_PODMAN}" exec "${_c}" cat /etc/ctdb/nodes 2>&1 || true;
          echo "--- newcomer ${_c} ctdb status:"; "${REAL_PODMAN}" exec "${_c}" ctdb status 2>&1 || true;
          echo "--- newcomer ${_c} log tail:"; "${REAL_PODMAN}" logs --tail 15 "${_c}" 2>&1 || true;
        else
          echo "--- stopped ${_c} state:"; "${REAL_PODMAN}" ps -a --format '{{.Names}}|{{.Status}}' 2>/dev/null | awk -F'|' -v n="${_c}" '$1==n{print $2}' || true;
        fi
      done; } >>"${WORK}/pnn-overlap-f6.log" 2>&1 || true
    sleep 2
  done ) & _f6_sampler_pid=$!
}
# ---- shallow single-cell preps (B matrix) ----------------------------------
# Independent per-cell setup from the gen1+gen2 base: the survivor is the
# gen2 generation (new_*), so the history is one tombstone deep. The same
# _A_* / _C_* contract as the deep path is provided with the shallow
# history, and the cell bodies stay mode-free.
_site_samba_image() { # prints the samba app image from the live site.yaml
    awk '/- name: samba$/{f=1} f && /^[[:space:]]*image:/{print $2; exit}' "${WORK}/user/site.yaml"
}
_samba_instance_of() { # $1 = unit name -> instance id
    local _u="$1"
    _u="${_u#dxp4800-app-samba-}"
    printf '%s' "${_u%.service}"
}
_shallow_survivor_check() { # $1=image $2=unit $3=ip $4=label: predictor model reproduces live state
    python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" "$1" "$2" "$3" <<'PY' || die "$4: survivor instance/IP model did not match the live generation"
import hashlib, json, os, sys
(work, realm, suffix, fqdn, img, unit, ip) = sys.argv[1:8]
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share", "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {"name": "samba", "image": image, "enabled": True,
            "secrets_ref": "secrets/auth.sops.yaml", "params": params}
contracts_dir = os.path.join(work, "system", "current", "contracts")
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
obj = app_decl(img)
inst = instance_id(obj, contract, site_dns_servers(work))
if unit != f"dxp4800-app-samba-{inst}.service":
    raise SystemExit(f"model mismatch: image {img} predicts instance {inst} but live unit is {unit}")
pred_ip = container_ip(img, 30, inst)
if ip != pred_ip:
    raise SystemExit(f"model mismatch: image {img} + instance {inst} predicts IP {pred_ip} but live IP is {ip}")
PY
}
_mint_fresh_samba() { # $1=seed $2=avoid-ips $3=avoid-insts -> prints "image instance ip"
    python3 - "$1" "$2" "$3" "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" <<'PY' || return 1
import hashlib, json, os, sys
(seed, avoid_ips, avoid_insts, work, realm, suffix, fqdn) = sys.argv[1:8]
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share", "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {"name": "samba", "image": image, "enabled": True,
            "secrets_ref": "secrets/auth.sops.yaml", "params": params}
contracts_dir = os.path.join(work, "system", "current", "contracts")
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
avoid_ips = set(avoid_ips.split())
avoid_insts = set(avoid_insts.split())
for trial in range(1, 10000):
    digest = sha(f"{seed}-{trial}")
    image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
    obj = app_decl(image)
    inst = instance_id(obj, contract, site_dns_servers(work))
    ip = container_ip(image, 30, inst)
    if ip in avoid_ips or inst in avoid_insts:
        continue
    print(f"{image} {inst} {ip}")
    break
else:
    raise SystemExit(f"could not choose collision-free {seed} digest")
PY
}
_mint_same_ip_samba() { # $1=seed-base $2=want-ip $3=avoid-insts -> prints "image instance ip"
    python3 - "$1" "$2" "$3" "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" <<'PY' || return 1
import hashlib, json, os, sys
(seed, want_ip, avoid_insts, work, realm, suffix, fqdn) = sys.argv[1:8]
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share", "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {"name": "samba", "image": image, "enabled": True,
            "secrets_ref": "secrets/auth.sops.yaml", "params": params}
contracts_dir = os.path.join(work, "system", "current", "contracts")
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
avoid_insts = set(avoid_insts.split())
for trial in range(1, 100000):
    digest = sha(f"{seed}-{trial}")
    image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
    obj = app_decl(image)
    inst = instance_id(obj, contract, site_dns_servers(work))
    if inst in avoid_insts:
        continue
    if container_ip(image, 30, inst) == want_ip:
        print(f"{image} {inst} {want_ip}")
        break
else:
    raise SystemExit(f"could not mint a same-IP digest for {want_ip}")
PY
}
_start_f6_sampler() { # $1 = survivor samba container
    local _surv_c="$1"
    : >"${WORK}/pnn-overlap-f6.log" || die "cannot reset F6 PNN overlap log"
    _known_f6_cnames="${old_ldap_c} ${old_heimdal_c} ${old_samba_c} ${new_ldap_c} ${new_heimdal_c} ${new_samba_c}"
    gen3_ldap_c="${new_ldap_c}"
    ( _n=0
      while [[ ${_n} -lt 900 ]]; do
        _n=$((_n + 1))
        { echo "=== sample ${_n} $(date -u +%FT%TZ)";
          echo "--- shared peers:"; cat /mnt/tank/appdata/samba/ctdb/peers 2>&1 || true;
          echo "--- survivor ${_surv_c} nodes:"; "${REAL_PODMAN}" exec "${_surv_c}" cat /etc/ctdb/nodes 2>&1 || true;
          echo "--- survivor ${_surv_c} ctdb status:"; "${REAL_PODMAN}" exec "${_surv_c}" ctdb status 2>&1 || true;
          _run_cnames="$("${REAL_PODMAN}" ps --format '{{.Names}}' 2>/dev/null || true)";
          "${REAL_PODMAN}" ps -a --format '{{.Names}}' 2>/dev/null | while IFS= read -r _c; do
            [[ -n "${_c}" ]] || continue
            case " ${_known_f6_cnames} " in *" ${_c} "*) continue ;; esac
            if grep -qx "${_c}" <<<"${_run_cnames}"; then
              echo "--- newcomer ${_c} nodes:"; "${REAL_PODMAN}" exec "${_c}" cat /etc/ctdb/nodes 2>&1 || true;
              echo "--- newcomer ${_c} ctdb status:"; "${REAL_PODMAN}" exec "${_c}" ctdb status 2>&1 || true;
              echo "--- newcomer ${_c} log tail:"; "${REAL_PODMAN}" logs --tail 15 "${_c}" 2>&1 || true;
            else
              echo "--- stopped ${_c} state:"; "${REAL_PODMAN}" ps -a --format '{{.Names}}|{{.Status}}' 2>/dev/null | awk -F'|' -v n="${_c}" '$1==n{print $2}' || true;
            fi
          done; } >>"${WORK}/pnn-overlap-f6.log" 2>&1 || true
        sleep 2
      done ) & _f6_sampler_pid=$!
}
prepA() {
# ---- shallow prep for single-cell A: survivor is gen2 ----------------------
log "predicting shallow A generations gen6fail/gen7retry from the gen2 base"
_P_SURV_UNIT="$(active_unit samba || true)"
_P_SURV_C="${new_samba_c}"
_P_SURV_IP="${new_samba_ip}"
_A_SURV_IMAGE="$(_site_samba_image)"
[[ -n "${_P_SURV_UNIT}" && -n "${_A_SURV_IMAGE}" ]] || die "prepA: no live samba survivor (unit=[${_P_SURV_UNIT}] image=[${_A_SURV_IMAGE}])"
_shallow_survivor_check "${_A_SURV_IMAGE}" "${_P_SURV_UNIT}" "${_P_SURV_IP}" "prepA"
_A_AVOID_IPS="${old_samba_ip} ${new_samba_ip}"
_A_AVOID_INSTS="$(_samba_instance_of "${old_samba_unit}") $(_samba_instance_of "${_P_SURV_UNIT}")"
_GEN6_MINTED="$(_mint_fresh_samba "dxp4800-converge-switch-retry6-samba" "${_A_AVOID_IPS}" "${_A_AVOID_INSTS}")" \
    || die "prepA: GEN6 mint failed"
read -r GEN6_SAMBA_IMAGE GEN6_SAMBA_INSTANCE GEN6_SAMBA_IP <<<"${_GEN6_MINTED}"
_GEN7_MINTED="$(_mint_fresh_samba "dxp4800-converge-switch-retry7-samba" "${_A_AVOID_IPS} ${GEN6_SAMBA_IP}" "${_A_AVOID_INSTS} ${GEN6_SAMBA_INSTANCE}")" \
    || die "prepA: GEN7 mint failed"
read -r GEN7_SAMBA_IMAGE GEN7_SAMBA_INSTANCE GEN7_SAMBA_IP <<<"${_GEN7_MINTED}"
[[ -n "${GEN6_SAMBA_IMAGE:-}" && -n "${GEN6_SAMBA_INSTANCE:-}" && -n "${GEN6_SAMBA_IP:-}" ]] \
    || die "prepA: GEN6 mint empty"
[[ -n "${GEN7_SAMBA_IMAGE:-}" && -n "${GEN7_SAMBA_INSTANCE:-}" && -n "${GEN7_SAMBA_IP:-}" ]] \
    || die "prepA: GEN7 mint empty"
log "shallow A predicted: fail gen6=${GEN6_SAMBA_INSTANCE}@${GEN6_SAMBA_IP} retry gen7=${GEN7_SAMBA_INSTANCE}@${GEN7_SAMBA_IP}"
for _new in "${GEN6_SAMBA_IP}" "${GEN7_SAMBA_IP}"; do
    [[ "${_new}" != "${old_samba_ip}" && "${_new}" != "${new_samba_ip}" ]] \
        || die "shallow A IP collides with the gen1/gen2 base: ${_new}"
done
[[ "${GEN6_SAMBA_IP}" != "${GEN7_SAMBA_IP}" ]] || die "shallow A predicted IPs collide"
_A_TOMBS_PRE="${old_samba_ip}"
_A_SLOT=1
_A_FAIL_PEERS="# ${old_samba_ip}
${new_samba_ip}
# ${GEN6_SAMBA_IP}"
_A_FINAL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
# ${GEN6_SAMBA_IP}
${GEN7_SAMBA_IP}"
_A_RETIRED="${old_samba_ip} ${new_samba_ip} ${GEN6_SAMBA_IP}"
_start_f6_sampler "${new_samba_c}"
}
prepC() {
# ---- shallow prep for single-cell C: survivor is gen2, fail is fresh ------
log "predicting shallow C generation gen8fail from the gen2 base"
_P_SURV_UNIT="$(active_unit samba || true)"
_P_SURV_C="${new_samba_c}"
_P_SURV_IP="${new_samba_ip}"
_C_SURV_IMAGE="$(_site_samba_image)"
[[ -n "${_P_SURV_UNIT}" && -n "${_C_SURV_IMAGE}" ]] || die "prepC: no live samba survivor (unit=[${_P_SURV_UNIT}] image=[${_P_SURV_IMAGE}])"
_shallow_survivor_check "${_C_SURV_IMAGE}" "${_P_SURV_UNIT}" "${_P_SURV_IP}" "prepC"
GEN7_SAMBA_IMAGE="${_C_SURV_IMAGE}"
GEN7_SAMBA_INSTANCE="$(_samba_instance_of "${_P_SURV_UNIT}")"
GEN7_SAMBA_IP="${_P_SURV_IP}"
_GEN8_MINTED="$(_mint_fresh_samba "dxp4800-converge-switch-retry8-samba" "${old_samba_ip} ${new_samba_ip}" "$(_samba_instance_of "${old_samba_unit}") $(_samba_instance_of "${_P_SURV_UNIT}")")" \
    || die "prepC: GEN8 mint failed"
read -r GEN8_SAMBA_IMAGE GEN8_SAMBA_INSTANCE GEN8_SAMBA_IP <<<"${_GEN8_MINTED}"
[[ -n "${GEN8_SAMBA_IMAGE:-}" && -n "${GEN8_SAMBA_INSTANCE:-}" && -n "${GEN8_SAMBA_IP:-}" ]] \
    || die "prepC: GEN8 mint empty"
log "shallow C predicted: survivor gen7=${GEN7_SAMBA_INSTANCE}@${GEN7_SAMBA_IP} fail gen8=${GEN8_SAMBA_INSTANCE}@${GEN8_SAMBA_IP}"
[[ "${GEN8_SAMBA_IP}" != "${old_samba_ip}" && "${GEN8_SAMBA_IP}" != "${new_samba_ip}" ]] \
    || die "shallow C IP collides with the gen1/gen2 base: ${GEN8_SAMBA_IP}"
_C_TOMBS_PRE="${old_samba_ip}"
_C_SLOT=1
_C_FAIL_PEERS="# ${old_samba_ip}
${new_samba_ip}
# ${GEN8_SAMBA_IP}"
_C_FINAL_PEERS="# ${old_samba_ip}
# ${new_samba_ip}
${GEN8_SAMBA_IP}"
_C_RETIRED="${old_samba_ip} ${new_samba_ip}"
_start_f6_sampler "${new_samba_c}"
}
cell_A() {
phase cellA-start
# ---- Cell A: joined newcomer fails post-join, different-IP retry ----
# Live survivor readback (mode-free): in the deep chain this is the gen5
# generation, in a single-cell run it is gen2. The prep-provided history
# variables (_A_*) describe whichever history is live.
_A_SURV_UNIT="$(active_unit samba || true)"
_A_SURV_C="$(cat "${WORK}/active/${_A_SURV_UNIT}")"
_A_SURV_IP="$(container_ip "${_A_SURV_C}")"
_A_LDAP_C="$(cat "${WORK}/active/$(active_unit ldap || true)")"
[[ -n "${_A_SURV_UNIT}" && -n "${_A_SURV_C}" && -n "${_A_SURV_IP}" && -n "${_A_LDAP_C}" ]] \
    || die "Cell A: no live samba/ldap survivor (unit=[${_A_SURV_UNIT}] samba=[${_A_SURV_C}] ldap=[${_A_LDAP_C}])"
python3 - "${WORK}/user/site.yaml" "${_A_SURV_IMAGE}" "${GEN6_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one survivor samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
smbd_kill_after_join cellA "${_A_SURV_C}" "${_A_SURV_IP}" "${GEN6_SAMBA_IP}"
log "converge gen6fail (joined newcomer loses smbd post-join, then rolls back)"
if run_converge gen6fail; then
    smbd_killer_stop cellA
    die "gen6fail switch unexpectedly succeeded with the newcomer smbd killed post-join"
fi
smbd_killer_stop cellA
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    || die "joined-failure switch did not end degraded"
[[ "$(active_unit samba || true)" == "${_A_SURV_UNIT}" ]] \
    || die "post-join-failure rollback did not keep the survivor active (want ${_A_SURV_UNIT}, got $(active_unit samba || true))"
"${REAL_PODMAN}" exec "${_A_SURV_C}" ctdb status >/dev/null 2>&1 \
    || die "survivor CTDB is not answering after the post-join-failure rollback"
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${_A_FAIL_PEERS}" ]] \
    || die "post-join-failure rollback did not tombstone the joined fail newcomer in place (peers: [$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)])"
log "post-join-failure rollback OK: survivor healthy, peers carry the fail tombstone in place"
# Join proof from the deterministic killer capture (race-free, unlike
# the sampler): the newcomer's own status showed both generations with
# none of the gate's unhealthy flags, its nodes file kept the exact
# order with gen6 appended plain, and both sides agreed on gen5's slot.
python3 - "${WORK}/killer-cellA.log" "${_A_SURV_IP}" "${GEN6_SAMBA_IP}" "${_A_SLOT}" "${_A_TOMBS_PRE}" <<'PY' \
    || die "Cell A join proof failed (newcomer never demonstrably joined)"
import re, sys
log_path, surv, newc, slot, tombs = sys.argv[1:6]
slot = int(slot)
tombs = tombs.split()
text = open(log_path).read()
assert "join observed" in text, "killer never observed the newcomer join"
m_new_st = re.search(r"--- newcomer \S+ ctdb status:\n(.*?)\n--- newcomer \S+ nodes:", text, re.S)
m_new_nodes = re.search(r"--- newcomer \S+ nodes:\n(.*?)\n--- survivor ", text, re.S)
m_surv_nodes = re.search(r"--- survivor \S+ nodes:\n(.*?)\n--- killing", text, re.S)
assert m_new_st and m_new_nodes and m_surv_nodes, "killer log lacks the join capture sections"
new_st, new_nodes = m_new_st.group(1), [l.strip() for l in m_new_nodes.group(1).splitlines() if l.strip()]
surv_nodes = [l.strip() for l in m_surv_nodes.group(1).splitlines() if l.strip()]
assert surv in new_st and newc in new_st, "newcomer status did not show both generations"
assert not re.search(r"DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED", new_st), \
    "newcomer status showed an unhealthy flag at kill time"
n_ips = [l.lstrip("# ") for l in new_nodes]
s_ips = [l.lstrip("# ") for l in surv_nodes]
assert surv in s_ips and surv in n_ips, (surv_nodes, new_nodes)
s_idx, n_idx = s_ips.index(surv), n_ips.index(surv)
assert s_idx == n_idx == slot, (s_idx, n_idx, surv_nodes, new_nodes)
assert new_nodes == ["# " + t for t in tombs] + [surv, newc], new_nodes
print(f"Cell A join proof OK: killer-captured newcomer status showed both generations healthy, survivor slot {slot} on both sides, fail newcomer appended plain")
PY
readback_auth "${_A_SURV_C}" "${_A_LDAP_C}" cellAafterabort
log "Cell A failure half OK: joined gen6 failed post-join, rolled back, gen5 still serves"
# ---- Cell A retry: different IP -----------------------------------------
python3 - "${WORK}/user/site.yaml" "${GEN6_SAMBA_IMAGE}" "${GEN7_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one gen6 samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
log "converge gen7retry (different-IP retry after joined failure)"
if ! run_converge gen7retry; then
    die "different-IP retry switch converge failed"
fi
REC7="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC7}" ]] || die "retry switch converge wrote no success receipt"
python3 - "${REC7}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "gen7 retry receipt did not prove the switch transitions"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert r.get("reboot_pending", False) is False, r
assert not r.get("dry_run"), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after retry switch converge"
pulled = r.get("apps_pulled") or []
assert "samba" in pulled, pulled
traces = r.get("switch_traces") or []
events = [(t.get("app"), t.get("event")) for t in traces]
def idx(app, ev):
    for i, (a, e) in enumerate(events):
        if a in (app, "*") and e == ev:
            return i
    raise AssertionError(f"missing trace {app}/{ev}: {events}")
assert idx("samba", "DirectProbe") < idx("*", "CommitDnat")
max_commit = max(i for i, e in enumerate(events) if e[1] == "CommitDnat")
min_entry = min(i for i, e in enumerate(events) if e[1] == "EntryProbe")
assert idx("samba", "DirectProbe") < min_entry, events
assert max_commit < min_entry, events
assert max_commit < idx("*", "LastGoodFlip"), events
assert events[-1][1] == "Done", events
assert any(e == "DrainOldAfterGrace" for _, e in events), events
print("gen7 retry switch trace order OK:", events)
PY
gen7_samba_unit="$(active_unit samba || true)"
gen7_samba_c="$(cat "${WORK}/active/${gen7_samba_unit}")"
[[ "${gen7_samba_unit}" == "dxp4800-app-samba-${GEN7_SAMBA_INSTANCE}.service" ]] \
    || die "Samba unit/instance mismatch after retry (got ${gen7_samba_unit}, want ${GEN7_SAMBA_INSTANCE})"
GEN7_SAMBA_IP_LIVE="$(container_ip "${gen7_samba_c}")"
[[ "${GEN7_SAMBA_IP_LIVE}" == "${GEN7_SAMBA_IP}" ]] \
    || die "actual gen7 Samba IP ${GEN7_SAMBA_IP_LIVE} differs from collision-checked prediction ${GEN7_SAMBA_IP}"
python3 - "${WORK}/pnn-overlap-f6.log" "${_A_SURV_IP}" "${GEN6_SAMBA_IP}" "${GEN7_SAMBA_IP}" "${_A_SLOT}" "${_A_TOMBS_PRE}" "${gen7_samba_c}" <<'PY' \
    || die "PNN retry agreement proof failed"
import sys
log_path, surv, fail, retry, slot, tombs, cname = sys.argv[1:8]
slot = int(slot)
tombs = tombs.split()
own = slot + 2
samples = open(log_path).read().split("=== sample ")
overlap = 0
pruned = 0
# Name-filtered like Cell C: only the retry newcomer's own container
# proves the agreement (the sampler labels every running generation
# as a newcomer; other generations' files legitimately differ).
want_hdr = f"--- newcomer {cname} nodes:"
for blk in samples:
    if retry not in blk:
        continue
    cur, buf = None, []
    surv_nodes, newcomers = [], []
    for ln in blk.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            cleaned = [b.strip() for b in buf if b.strip() != ""]
            if cur == "surv" and not surv_nodes:
                surv_nodes = cleaned
            elif cur == "newc":
                newcomers.append(cleaned)
            if ln.startswith("--- survivor ") and ln.endswith(" nodes:"):
                cur, buf = "surv", []
            elif ln == want_hdr:
                cur, buf = "newc", []
            else:
                cur, buf = None, []
        elif cur is not None:
            buf.append(ln)
    s_ips = [l.lstrip("# ") for l in surv_nodes]
    if surv not in s_ips:
        continue
    for nc in newcomers:
        n_ips = [l.lstrip("# ") for l in nc]
        if retry not in n_ips or surv not in n_ips:
            continue
        # Own slot is never a tombstone on a different-IP retry (the
        # IP is fresh, so no self-revival transient exists): any
        # non-plain own slot is a renumbering bug and fails here.
        assert len(nc) > own and nc[own] == retry, (nc,)
        s_idx, n_idx = s_ips.index(surv), n_ips.index(surv)
        assert s_idx == n_idx == slot, (s_idx, n_idx, surv_nodes, nc)
        # Era split (race-free): overlap era keeps the live survivor
        # active; post-switch prune propagates the survivor as a
        # tombstone via watch_ctdb_peers while it still drains. Both
        # shapes are asserted exactly -- any renumbering fails either
        # branch.
        if nc[slot] == surv:
            assert nc == ["# " + t for t in tombs] + [surv, "# " + fail, retry], nc
            overlap += 1
        else:
            assert nc == ["# " + t for t in tombs] + ["# " + surv, "# " + fail, retry], nc
            pruned += 1
assert overlap >= 1, "no retry overlap snapshot captured both generations; sampler missed the window"
print(f"retry PNN agreement OK in {overlap} overlap snapshot(s) + {pruned} post-prune snapshot(s): survivor slot {slot}, fail tombstone in the middle")
PY
log "waiting for gen7 CTDB generation to converge to healthy single-node"
wait_new_ctdb_healthy "${gen7_samba_c}" "${GEN7_SAMBA_IP}"
readback_auth "${gen7_samba_c}" "${_A_LDAP_C}" gen7retry
_gen7_peers="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
[[ "${_gen7_peers}" == "${_A_FINAL_PEERS}" ]] \
    || die "CTDB peers file lost the retry order (got [${_gen7_peers}])"
NFT_TABLE7="$("${NFT_BIN}" list table inet dxp4800_entry 2>&1)" \
    || die "nft table inet dxp4800_entry missing after retry switch"
grep -Eq "dnat( ip6?)? to ${GEN7_SAMBA_IP}:" <<<"${NFT_TABLE7}" \
    || die "nft production table lacks DNAT to gen7 IP ${GEN7_SAMBA_IP}"
# shellcheck disable=SC2086 # intentional word-split of the prep-built retired-IP list
for _ip in ${_A_RETIRED}; do
    if grep -Eq "dnat( ip6?)? to ${_ip}:" <<<"${NFT_TABLE7}"; then
        die "nft production table still targets retired Samba IP ${_ip}"
    fi
done
log "Cell A OK: joined gen6 failed post-join and rolled back; different-IP retry gen7 agrees on every PNN, SMB login/write/read"
}
cell_C() {
phase cellC-start
# ---- Cell C: same-IP retry after a joined failure ------------------------
# The retry newcomer carries the failed generation's own IP. Its nodes
# file lists its own slot as a tombstone, so without the self-tombstone
# revival the container dies at the self-check and the retry can never
# boot (this cell fails on unfixed code: fail-before is proven locally
# and re-proven here on the real path).
# Live survivor readback (mode-free): in the deep chain this is the gen7
# generation (cell A's retry), in a single-cell run it is gen2.
_C_SURV_UNIT="$(active_unit samba || true)"
_C_SURV_C="$(cat "${WORK}/active/${_C_SURV_UNIT}")"
_C_SURV_IP="$(container_ip "${_C_SURV_C}")"
_C_LDAP_C="$(cat "${WORK}/active/$(active_unit ldap || true)")"
[[ -n "${_C_SURV_UNIT}" && -n "${_C_SURV_C}" && -n "${_C_SURV_IP}" && -n "${_C_LDAP_C}" ]] \
    || die "Cell C: no live samba/ldap survivor (unit=[${_C_SURV_UNIT}] samba=[${_C_SURV_C}] ldap=[${_C_LDAP_C}])"
python3 - "${WORK}/user/site.yaml" "${_C_SURV_IMAGE}" "${GEN8_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one survivor samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
smbd_kill_after_join cellC "${_C_SURV_C}" "${_C_SURV_IP}" "${GEN8_SAMBA_IP}"
log "converge gen8fail (joined gen8 loses smbd post-join, then rolls back)"
if run_converge gen8fail; then
    smbd_killer_stop cellC
    die "gen8fail switch unexpectedly succeeded with the newcomer smbd killed post-join"
fi
smbd_killer_stop cellC
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    || die "joined-failure switch did not end degraded"
[[ "$(active_unit samba || true)" == "${_C_SURV_UNIT}" ]] \
    || die "post-join-failure rollback did not keep the survivor active (want ${_C_SURV_UNIT}, got $(active_unit samba || true))"
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${_C_FAIL_PEERS}" ]] \
    || die "post-join-failure rollback did not tombstone the joined fail newcomer in place (peers: [$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)])"
log "post-join-failure rollback OK: survivor healthy, peers carry the fail tombstone in place"
# Join proof from the deterministic killer capture: the newcomer's own
# status showed both generations healthy, its nodes file kept the exact
# order with gen8 appended plain, and both sides agreed on gen7's slot.
python3 - "${WORK}/killer-cellC.log" "${_C_SURV_IP}" "${GEN8_SAMBA_IP}" "${_C_SLOT}" "${_C_TOMBS_PRE}" <<'PY' \
    || die "Cell C join proof failed (fail newcomer never demonstrably joined)"
import re, sys
log_path, surv, newc, slot, tombs = sys.argv[1:6]
slot = int(slot)
tombs = tombs.split()
text = open(log_path).read()
assert "join observed" in text, "killer never observed the newcomer join"
m_new_st = re.search(r"--- newcomer \S+ ctdb status:\n(.*?)\n--- newcomer \S+ nodes:", text, re.S)
m_new_nodes = re.search(r"--- newcomer \S+ nodes:\n(.*?)\n--- survivor ", text, re.S)
m_surv_nodes = re.search(r"--- survivor \S+ nodes:\n(.*?)\n--- killing", text, re.S)
assert m_new_st and m_new_nodes and m_surv_nodes, "killer log lacks the join capture sections"
new_st, new_nodes = m_new_st.group(1), [l.strip() for l in m_new_nodes.group(1).splitlines() if l.strip()]
surv_nodes = [l.strip() for l in m_surv_nodes.group(1).splitlines() if l.strip()]
assert surv in new_st and newc in new_st, "newcomer status did not show both generations"
assert not re.search(r"DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED", new_st), \
    "newcomer status showed an unhealthy flag at kill time"
n_ips = [l.lstrip("# ") for l in new_nodes]
s_ips = [l.lstrip("# ") for l in surv_nodes]
assert surv in s_ips and surv in n_ips, (surv_nodes, new_nodes)
s_idx, n_idx = s_ips.index(surv), n_ips.index(surv)
assert s_idx == n_idx == slot, (s_idx, n_idx, surv_nodes, new_nodes)
assert new_nodes == ["# " + t for t in tombs] + [surv, newc], new_nodes
print(f"Cell C join proof OK: killer-captured newcomer status showed both generations healthy, survivor slot {slot} on both sides, fail newcomer appended plain")
PY
readback_auth "${_C_SURV_C}" "${_C_LDAP_C}" cellCafterabort
log "Cell C failure half OK: joined gen8 failed post-join, rolled back, gen7 still serves"
# ---- Cell C retry: the SAME IP (self-tombstone revival) ------------------
log "converge gen8retry (same-IP retry of the tombstoned gen8; site image unchanged)"
if ! run_converge gen8retry; then
    die "same-IP retry switch converge failed (self-tombstone revival broken?)"
fi
REC8="$(latest_receipt 'converge-*Z-[0-9]*.json')"
[[ -n "${REC8}" ]] || die "retry switch converge wrote no success receipt"
python3 - "${REC8}" "${WORK}/state/last-converge-degraded.json" <<'PY' || die "gen8 retry receipt did not prove the switch transitions"
import json, os, sys
r = json.load(open(sys.argv[1]))
assert r.get("reboot_pending", False) is False, r
assert not r.get("dry_run"), r
assert r.get("refused", []) == [], r
assert not os.path.exists(sys.argv[2]), "degraded marker present after retry switch converge"
pulled = r.get("apps_pulled") or []
assert "samba" in pulled, pulled
traces = r.get("switch_traces") or []
events = [(t.get("app"), t.get("event")) for t in traces]
def idx(app, ev):
    for i, (a, e) in enumerate(events):
        if a in (app, "*") and e == ev:
            return i
    raise AssertionError(f"missing trace {app}/{ev}: {events}")
assert idx("samba", "DirectProbe") < idx("*", "CommitDnat")
max_commit = max(i for i, e in enumerate(events) if e[1] == "CommitDnat")
min_entry = min(i for i, e in enumerate(events) if e[1] == "EntryProbe")
assert idx("samba", "DirectProbe") < min_entry, events
assert max_commit < min_entry, events
assert max_commit < idx("*", "LastGoodFlip"), events
assert events[-1][1] == "Done", events
assert any(e == "DrainOldAfterGrace" for _, e in events), events
print("gen8 retry switch trace order OK:", events)
PY
gen8_samba_unit="$(active_unit samba || true)"
gen8_samba_c="$(cat "${WORK}/active/${gen8_samba_unit}")"
[[ "${gen8_samba_unit}" == "dxp4800-app-samba-${GEN8_SAMBA_INSTANCE}.service" ]] \
    || die "Samba unit/instance mismatch after same-IP retry (got ${gen8_samba_unit}, want ${GEN8_SAMBA_INSTANCE})"
GEN8_SAMBA_IP_LIVE="$(container_ip "${gen8_samba_c}")"
[[ "${GEN8_SAMBA_IP_LIVE}" == "${GEN8_SAMBA_IP}" ]] \
    || die "actual gen8 Samba IP ${GEN8_SAMBA_IP_LIVE} differs from collision-checked prediction ${GEN8_SAMBA_IP}"
# Revival proof: the retry newcomer derives its own slot ACTIVE (not
# "# gen8") at the same position while agreeing with the survivor.
python3 - "${WORK}/pnn-overlap-f6.log" "${_C_SURV_IP}" "${GEN8_SAMBA_IP}" "${_C_SLOT}" "${_C_TOMBS_PRE}" "${gen8_samba_c}" <<'PY' \
    || die "Cell C revival agreement proof failed"
import sys
log_path, surv, retry, slot, tombs, cname = sys.argv[1:7]
slot = int(slot)
tombs = tombs.split()
own = slot + 1
samples = open(log_path).read().split("=== sample ")
overlap = 0
pruned = 0
# Only the retry newcomer's own container proves its revival: the
# sampler labels every running generation as a newcomer, and the live
# survivor's file legitimately carries the failed retry as a
# tombstone after the failure-half rollback -- asserting
# on that file as if it were the newcomer's is a harness bug, not a
# product bug (it failed CI this way once). Filter by container name.
want_hdr = f"--- newcomer {cname} nodes:"
for blk in samples:
    if retry not in blk or surv not in blk:
        continue
    newcomers = []
    cur, buf = None, []
    for ln in blk.splitlines() + ["--- end"]:
        if ln.startswith("--- "):
            if cur == "newc":
                cleaned = [b.strip() for b in buf if b.strip() != ""]
                newcomers.append(cleaned)
                cur = None
            if ln == want_hdr:
                cur, buf = "newc", []
            else:
                cur, buf = None, []
        elif cur is not None:
            buf.append(ln)
    retrysecs = [nc for nc in newcomers if retry in [l.lstrip("# ") for l in nc]]
    for nc in retrysecs:
        n_ips = [l.lstrip("# ") for l in nc]
        if surv not in n_ips:
            continue
        # Own slot distinguishes the pre-revival transient from
        # renumbering: a tombstoned own slot is the not-yet-revived
        # startup state (skip without counting -- a genuinely broken
        # revival kills the container, so no overlap sample ever
        # appears and the proof below still fails loudly), while any
        # other non-plain shape is a renumbering bug and fails here.
        assert len(nc) > own, (nc,)
        if nc[own] == f"# {retry}":
            continue
        assert nc[own] == retry, (nc,)
        assert n_ips.index(surv) == slot, (n_ips, nc)
        # The retried generation's own slot is revived in place: plain
        # retry IP at the tombstone position, never hoisted, never duplicated.
        # Era split (race-free): while the switch overlaps, the survivor is
        # live (active in the newcomer's view); after the
        # post-switch prune propagates via watch_ctdb_peers, the same
        # file carries the survivor as a tombstone. Both shapes are asserted
        # exactly -- any renumbering fails either branch.
        if nc[slot] == surv:
            assert nc == ["# " + t for t in tombs] + [surv, retry], nc
            overlap += 1
        else:
            assert nc == ["# " + t for t in tombs] + ["# " + surv, retry], nc
            pruned += 1
assert overlap >= 1, "no retry overlap snapshot captured the revived nodes; sampler missed the window"
print(f"Cell C revival proof OK in {overlap} overlap snapshot(s) + {pruned} post-prune snapshot(s): own slot active in place, survivor slot {slot}")
PY
log "waiting for gen8 CTDB generation to converge to healthy single-node"
wait_new_ctdb_healthy "${gen8_samba_c}" "${GEN8_SAMBA_IP}"
readback_auth "${gen8_samba_c}" "${_C_LDAP_C}" gen8retry
_gen8_peers="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
[[ "${_gen8_peers}" == "${_C_FINAL_PEERS}" ]] \
    || die "CTDB peers file lost the retry order (got [${_gen8_peers}])"
NFT_TABLE8="$("${NFT_BIN}" list table inet dxp4800_entry 2>&1)" \
    || die "nft table inet dxp4800_entry missing after same-IP retry switch"
grep -Eq "dnat( ip6?)? to ${GEN8_SAMBA_IP}:" <<<"${NFT_TABLE8}" \
    || die "nft production table lacks DNAT to gen8 IP ${GEN8_SAMBA_IP}"
log "Cell C OK: same-IP retry gen8 revived its own slot in place, PNN agreement + SMB login/write/read"
}
cell_B1() {
phase cellB1-start
# ---- Cell B1: fence the current generation, restart the same IP ---------
# A real lock-loss fence: killing ctdbd makes the fence monitor fire
# within seconds (pgrep-gone path), killing smbd and writing the flag.
# The restart must then clear the flag loudly (healthy-cluster readback)
# and serve again. Old code dies at the flag with no way back, so this
# cell fails on unfixed code.
# Live survivor readback (mode-free): fences whichever generation is
# active (post-retry in the deep chain, gen2 in a single-cell run).
# Everything below derives from the live active unit, so no prep is
# needed for this cell.
_B1_UNIT="$(active_unit samba || true)"
_B1_C="$(cat "${WORK}/active/${_B1_UNIT}")"
_B1_IP="$(container_ip "${_B1_C}")"
_B1_INST="$(_samba_instance_of "${_B1_UNIT}")"
_B1_LDAP_C="$(cat "${WORK}/active/$(active_unit ldap || true)")"
_B1_PEERS_BEFORE="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
[[ -n "${_B1_UNIT}" && -n "${_B1_C}" && -n "${_B1_IP}" && -n "${_B1_LDAP_C}" ]] \
    || die "Cell B1: no live samba/ldap survivor (unit=[${_B1_UNIT}] samba=[${_B1_C}] ldap=[${_B1_LDAP_C}])"
_B1_GENDIR="/mnt/tank/appdata/samba/ctdb/nodes/${_B1_IP}"
_B1_FLAG="${_B1_GENDIR}/fenced"
_B1_STARTED_BEFORE="$("${REAL_PODMAN}" inspect -f '{{.State.StartedAt}}' "${_B1_C}" 2>/dev/null || true)"
# Pre-kill diagnostics: the fence verdict depends on the monitor being
# alive and armed, so record its state before injecting lock loss.
log "B1 pre-kill: marker=[$(cat /mnt/tank/appdata/samba/ctdb/switch_active 2>/dev/null || echo ABSENT)]"
log "B1 pre-kill: fence-pidfile=[$(cat "${_B1_GENDIR}/ctdb-fence.pid" 2>/dev/null || echo MISSING)]"
"${REAL_PODMAN}" exec "${_B1_C}" sh -c 'ps -o pid,stat,comm | grep -E "ctdbd|fence|smbd|COMMAND" | head -20' \
    || log "B1 pre-kill: container ps unavailable"
"${REAL_PODMAN}" exec "${_B1_C}" pkill -9 ctdbd \
    || die "could not inject lock loss into the survivor"
# Post-kill death proof: ctdbd must be GONE, not a zombie (a zombie keeps
# pgrep matching and would blind the pgrep-gone path; record STAT).
_B1_DEAD=0
for _try in $(seq 1 10); do
    _B1_PS="$("${REAL_PODMAN}" exec "${_B1_C}" ps -o pid,stat,comm 2>/dev/null | grep -w ctdbd || true)"
    if [[ -z "${_B1_PS}" ]]; then _B1_DEAD=1; break; fi
    log "B1 post-kill: ctdbd still listed: ${_B1_PS}"
    sleep 1
done
[[ "${_B1_DEAD}" == "1" ]] || log "B1 post-kill: ctdbd process entry lingers after 10s (zombie blinds pgrep-gone; fence must come via the unhealthy-status path)"
_B1_FIRED=0
for _try in $(seq 1 90); do
    if [[ -e "${_B1_FLAG}" ]] || [[ -n "$(ls "${_B1_FLAG}".cleared.* 2>/dev/null || true)" ]]; then
        _B1_FIRED=1
        break
    fi
    if (( _try % 15 == 0 )); then
        log "B1 waiting ${_try}s: marker=[$(cat /mnt/tank/appdata/samba/ctdb/switch_active 2>/dev/null || echo ABSENT)]"
        "${REAL_PODMAN}" exec "${_B1_C}" sh -c 'pgrep -x ctdbd >/dev/null && echo "pgrep: ctdbd present" || echo "pgrep: ctdbd gone"; timeout -k 5 10 ctdb status >/dev/null 2>&1 && echo "status: ok" || echo "status: FAILED"' \
            || log "B1 waiting ${_try}s: container exec unavailable"
    fi
    sleep 1
done
if [[ "${_B1_FIRED}" != "1" ]]; then
    log "--- B1 fence-miss diagnostics ---"
    log "B1 marker=[$(cat /mnt/tank/appdata/samba/ctdb/switch_active 2>/dev/null || echo ABSENT)]"
    log "B1 gendir listing: [$(ls -la "${_B1_GENDIR}" 2>&1 || echo UNREADABLE)]"
    "${REAL_PODMAN}" exec "${_B1_C}" sh -c 'ps -o pid,stat,comm | head -30' \
        || log "B1 container ps unavailable (container may have exited without fencing)"
    "${REAL_PODMAN}" logs --tail 40 "${_B1_C}" 2>&1 | tail -40 || true
    die "fence never fired after ctdbd kill (no flag and no audit copy)"
fi
# The flag lands ~1s after the kill (supervisor hook) but the fenced
# container needs a few more seconds to exit: asserting instantly is a
# harness race (failed CI this way -- flag present, still Running).
# Poll for the stop with a grace period instead.
_B1_STOPPED=0
for _try in $(seq 1 60); do
    if [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${_B1_C}" 2>/dev/null || true)" == "false" ]]; then
        _B1_STOPPED=1
        break
    fi
    sleep 1
done
[[ "${_B1_STOPPED}" == "1" ]] \
    || die "fenced container is still running 60s after the flag (fence did not stop the generation)"
# NOTE: the E2E systemctl is a shim (stop/start are real, restart is a
# no-op, is-active is rc-only): restart the unit as stop+start and poll
# the active-file the shim maintains.
"${DXP4800_SYSTEMCTL_BIN}" stop "dxp4800-app-samba-${_B1_INST}.service" \
    || log "B1 stop returned non-zero (dead-container stop races are expected; ensuring state below)"
"${REAL_PODMAN}" rm -f "${_B1_C}" >/dev/null 2>&1 || true
rm -f "${WORK}/active/dxp4800-app-samba-${_B1_INST}.service"
[[ ! -f "${WORK}/active/dxp4800-app-samba-${_B1_INST}.service" ]] \
    || die "B1 stop left the active unit file behind"
"${DXP4800_SYSTEMCTL_BIN}" start "dxp4800-app-samba-${_B1_INST}.service" \
    || die "same-IP start of the fenced unit failed"
for _try in $(seq 1 120); do
    if "${DXP4800_SYSTEMCTL_BIN}" is-active "dxp4800-app-samba-${_B1_INST}.service" >/dev/null 2>&1 \
        && [[ -n "$(ls "${_B1_FLAG}".cleared.* 2>/dev/null || true)" ]]; then
        break
    fi
    sleep 1
done
if [[ -z "$(ls "${_B1_FLAG}".cleared.* 2>/dev/null || true)" ]]; then
    log "--- B1 restart-miss diagnostics ---"
    log "B1 flag present=[$(test -e "${_B1_FLAG}" && echo yes || echo no)] is-active-rc=[ $("${DXP4800_SYSTEMCTL_BIN}" is-active "dxp4800-app-samba-${_B1_INST}.service" >/dev/null 2>&1; echo $?) ]"
    log "B1 container state=[$( "${REAL_PODMAN}" inspect -f '{{.State.Status}} {{.State.ExitCode}}' "${_B1_C}" 2>&1 || echo INSPECT-FAILED)]"
    log "B1 marker=[$(cat /mnt/tank/appdata/samba/ctdb/switch_active 2>/dev/null || echo ABSENT)]"
    log "--- restarted ${_B1_C} log tail (gate/startup forensics) ---"
    "${REAL_PODMAN}" logs --tail 60 "${_B1_C}" 2>&1 | tail -60 || true
    log "--- fenced-incarnation saved log tail (supervisor hook forensics) ---"
    tail -30 "${WORK}/container-logs/dxp4800-app-samba-${_B1_INST}.service.log" 2>&1 || true
    die "fence flag was not cleared loudly on same-IP restart (no audit copy)"
fi
[[ ! -e "${_B1_FLAG}" ]] || die "fence flag still present after the healthy-cluster clear"
"${DXP4800_SYSTEMCTL_BIN}" is-active "dxp4800-app-samba-${_B1_INST}.service" >/dev/null 2>&1 \
    || die "fenced-then-restarted unit is not active"
_B1_STARTED_AFTER="$("${REAL_PODMAN}" inspect -f '{{.State.StartedAt}}' "${_B1_C}" 2>/dev/null || true)"
[[ -n "${_B1_STARTED_AFTER}" && "${_B1_STARTED_AFTER}" != "${_B1_STARTED_BEFORE}" ]] \
    || die "restarted container never cycled through the fence exit (StartedAt [${_B1_STARTED_BEFORE}] -> [${_B1_STARTED_AFTER}])"
# The shim reuses the quadlet ContainerName, so the restarted container
# keeps the container name.
_B1_RESTART_LOG="$("${REAL_PODMAN}" logs "${_B1_C}" 2>&1 || true)"
grep -q "fence flag cleared after fully-healthy cluster readback" <<<"${_B1_RESTART_LOG}" \
    || die "healthy-cluster fence clear was not loud in the restarted container log"
[[ "$(container_ip "${_B1_C}")" == "${_B1_IP}" ]] \
    || die "restarted container IP differs from the fenced IP"
wait_new_ctdb_healthy "${_B1_C}" "${_B1_IP}"
readback_auth "${_B1_C}" "${_B1_LDAP_C}" cellB1restart
[[ "$(active_unit samba || true)" == "${_B1_UNIT}" ]] \
    || die "B1 restart changed the active unit (no switch should have happened)"
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${_B1_PEERS_BEFORE}" ]] \
    || die "B1 restart changed the peers file"
log "Cell B1 OK: fenced generation restarted on the same IP, flag cleared loudly with audit, SMB login/write/read"
}
cell_B2() {
phase cellB2-start
# ---- Cell B2: flag + unhealthy refuses loudly (real ctdbd, no stubs) ----
# A scratch container runs a REAL ctdbd whose only peer is unroutable, so
# `ctdb status` really reads DISCONNECTED. The REAL gate function
# (extracted verbatim from the shipped image script) must then refuse a
# REAL flag loudly and keep it. The positive control (single-node healthy
# + flag) proves the harness can observe both outcomes, so a perpetual
# refusal cannot pass vacuously.
# The dead peer is loopback (nothing listens on 4379 there), so TCP
# RST fails the join immediately: a blackholed TEST-NET address needs
# minutes of SYN timeouts before ctdbd reports it, which the poll
# cannot afford (failed CI this way -- 120s of never-reported peer).
# The gate only reads the resulting real status output, so the faster
# failure mode proves the same contract on the real path.
_B2_DEAD_PEER="127.0.0.2"
_B2C="dxp4800-fence-gate-unhealthy"
"${REAL_PODMAN}" rm -f "${_B2C}" >/dev/null 2>&1 || true
"${REAL_PODMAN}" run -d --name "${_B2C}" --network dxp4800-net --entrypoint /bin/sleep "${SMOKE_SAMBA_IMG}" infinity \
    || die "could not start the B2 scratch container"
_B2IP="$(container_ip "${_B2C}")"
[[ -n "${_B2IP}" ]] || die "B2 scratch container has no IP"
"${REAL_PODMAN}" exec -i "${_B2C}" sh -s "${_B2IP}" "${_B2_DEAD_PEER}" <<'EOSH' || die "B2 scratch ctdb setup failed"
set -eu
# Guard against silent stdin drops (exec without -i feeds EOF and the
# whole setup would "pass" vacuously): the positional args prove the
# heredoc arrived.
[ -n "${1:-}" ] && [ -n "${2:-}" ] || { echo "B2 setup got no args (stdin was not attached?)"; exit 1; }
self="$1"
dead="$2"
# Mirror the production entrypoint (dxp4800-samba.sh runtime-dir setup):
# the scratch container runs /bin/sleep, so the image entrypoint never
# creates /run/samba/ctdb and ctdbd dies on its compiled-default PID file
# path before creating the socket (observed: "Failed to create PID file
# /run/samba/ctdb/ctdbd.pid").
mkdir -p /etc/ctdb /run/ctdb /run/samba/ctdb /tmp/b2/persistent /tmp/b2/state /tmp/b2/volatile /tmp/b2/gen
touch /tmp/b2/cluster.lock
printf '%s\n%s\n' "${self}" "${dead}" >/etc/ctdb/nodes
cat >/etc/ctdb/ctdb.conf <<EOF
[logging]
 location = file:/tmp/b2/ctdb.log
 log level = NOTICE
[cluster]
 transport = tcp
 nodes list = /etc/ctdb/nodes
 node address = ${self}
 cluster lock = /tmp/b2/cluster.lock
 ctdbd socket = /var/run/ctdb/ctdbd.socket
[database]
 persistent database directory = /tmp/b2/persistent
 state database directory = /tmp/b2/state
 volatile database directory = /tmp/b2/volatile
[legacy]
 realtime scheduling = false
EOF
# NOTE: the socket path is explicit (mirroring production write_smb_conf)
# so daemon and client agree by construction instead of relying on
# matched compile-time defaults.
setsid ctdbd </dev/null >/tmp/b2/ctdbd.log 2>&1 &
sleep 2
pgrep -x ctdbd >/dev/null || { echo "ctdbd did not start:"; cat /tmp/b2/ctdbd.log /tmp/b2/ctdb.log 2>/dev/null || true; exit 1; }
# The daemon double-forks: pgrep may have caught the transient parent.
# Wait for the socket itself (what ctdb status actually needs) and show
# the daemon log when it never appears.
for _s in $(seq 1 30); do
    test -S /var/run/ctdb/ctdbd.socket && break
    pgrep -x ctdbd >/dev/null || { echo "ctdbd died during startup:"; cat /tmp/b2/ctdbd.log /tmp/b2/ctdb.log 2>/dev/null || true; exit 1; }
    sleep 1
done
test -S /var/run/ctdb/ctdbd.socket || { echo "ctdbd socket never appeared:"; cat /tmp/b2/ctdbd.log /tmp/b2/ctdb.log 2>/dev/null || true; exit 1; }
EOSH
_B2_UNHEALTHY=0
_B2_LASTST=""
_B2_DUMPED=0
for _try in $(seq 1 120); do
    # Bounded like the gate itself: a bare ctdb status against a dead
    # peer must not stall the poll loop.
    _b2st="$("${REAL_PODMAN}" exec "${_B2C}" timeout -k 5 15 ctdb status 2>&1 || true)"
    _B2_LASTST="${_b2st}"
    if grep -q "${_B2_DEAD_PEER}" <<<"${_b2st}" \
        && grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_b2st}"; then
        _B2_UNHEALTHY=1
        log "B2 real ctdb status reads the dead peer as unhealthy"
        break
    fi
    # Forensics on the FIRST connect failure (not after the timeout):
    # by the end of the poll the daemon log may already be gone.
    if [[ "${_B2_DUMPED}" == "0" ]] && grep -q "Failed to connect to CTDB daemon" <<<"${_b2st}"; then
        _B2_DUMPED=1
        log "--- B2 first connect-failure forensics (pgrep / socket dir / daemon log tail / nodes file) ---"
        "${REAL_PODMAN}" exec "${_B2C}" sh -c 'pgrep -x ctdbd >/dev/null && echo "pgrep: ctdbd present" || echo "pgrep: ctdbd gone"; ls -la /var/run/ctdb/ /etc/ctdb/ /tmp/b2/ 2>&1; echo "--- ctdbd.log + ctdb.log tails:"; for _lf in /tmp/b2/ctdbd.log /tmp/b2/ctdb.log; do echo "--- ${_lf}:"; tail -n 30 "${_lf}" 2>&1 || true; done' || true
        log "--- B2 container identity (recreate check) ---"
        "${REAL_PODMAN}" inspect -f 'created={{.Created}} image={{.Image}} state={{.State.Status}}' "${_B2C}" 2>&1 || true
    fi
    # 1s pacing with a preserved 120-try bound (was 60 tries x 2s):
    # finer polling, same wait budget; the daemon drives event timing.
    sleep 1
done
if [[ "${_B2_UNHEALTHY}" != "1" ]]; then
    log "--- B2 unhealthy-miss diagnostics (last status) ---"
    printf '%s\n' "${_B2_LASTST}" | tail -25 || true
    log "--- B2 daemon state (pgrep / socket dir / daemon log tail) ---"
    "${REAL_PODMAN}" exec "${_B2C}" sh -c 'pgrep -x ctdbd >/dev/null && echo "pgrep: ctdbd present" || echo "pgrep: ctdbd gone"; ls -la /var/run/ctdb/ 2>&1; echo "--- ctdbd.log + ctdb.log tails:"; for _lf in /tmp/b2/ctdbd.log /tmp/b2/ctdb.log; do echo "--- ${_lf}:"; tail -n 30 "${_lf}" 2>&1 || true; done' || true
    die "real ctdbd never reported the dead peer ${_B2_DEAD_PEER} (no unhealthy readback to gate on)"
fi
"${REAL_PODMAN}" exec "${_B2C}" cat /usr/local/sbin/dxp4800-samba >"${WORK}/b2-image-script.sh" \
    || die "could not read the shipped image script from the B2 container"
{ grep -E '^(log|die)\(\)' "${WORK}/b2-image-script.sh";
  awk '/^ctdb_cluster_fully_healthy\(\)/,/^}/' "${WORK}/b2-image-script.sh";
  awk '/^require_ctdb_lock_for_first_sync\(\)/,/^}/' "${WORK}/b2-image-script.sh"; } >"${WORK}/b2-gate-funcs.sh"
bash -n "${WORK}/b2-gate-funcs.sh" || die "extracted gate functions do not parse"
for _fn in log die ctdb_cluster_fully_healthy require_ctdb_lock_for_first_sync; do
    grep -q "${_fn}()" "${WORK}/b2-gate-funcs.sh" || die "extracted gate bundle lacks ${_fn}"
done
cat >"${WORK}/b2-gate-run.sh" <<'EOSH2'
#!/usr/bin/env bash
. /tmp/b2-gate-funcs.sh
require_ctdb_lock_for_first_sync
EOSH2
"${REAL_PODMAN}" cp "${WORK}/b2-gate-funcs.sh" "${_B2C}:/tmp/b2-gate-funcs.sh" \
    || die "could not copy the gate bundle into the B2 container"
"${REAL_PODMAN}" cp "${WORK}/b2-gate-run.sh" "${_B2C}:/tmp/b2-gate-run.sh" \
    || die "could not copy the gate runner into the B2 container"
"${REAL_PODMAN}" exec "${_B2C}" sh -c ': > /tmp/b2/gen/fenced' \
    || die "could not plant the B2 fence flag"
_B2_OUT="$("${REAL_PODMAN}" exec -e CTDB_GEN_DIR=/tmp/b2/gen -e CTDB_FENCE_FLAG=/tmp/b2/gen/fenced "${_B2C}" bash /tmp/b2-gate-run.sh 2>&1 || true)"
if "${REAL_PODMAN}" exec -e CTDB_GEN_DIR=/tmp/b2/gen -e CTDB_FENCE_FLAG=/tmp/b2/gen/fenced "${_B2C}" bash /tmp/b2-gate-run.sh >/dev/null 2>&1; then
    die "startup gate passed a fence flag under a really-unhealthy cluster (output: ${_B2_OUT})"
fi
grep -q "fresh switch" <<<"${_B2_OUT}" \
    || die "unhealthy-cluster fence refusal was not loud (output: ${_B2_OUT})"
"${REAL_PODMAN}" exec "${_B2C}" test -e /tmp/b2/gen/fenced \
    || die "refused fence flag was cleared blind (must be kept)"
log "Cell B2 negative OK: real unhealthy cluster + real flag refuses loudly, flag kept"
# Positive control in the same harness: single healthy node clears.
"${REAL_PODMAN}" exec -i "${_B2C}" sh -s "${_B2IP}" <<'EOSH' || die "B2 positive-control ctdb re-setup failed"
set -eu
[ -n "${1:-}" ] || { echo "B2 re-setup got no args (stdin was not attached?)"; exit 1; }
self="$1"
# Track the incumbent daemon PIDs, not the name: a dead-but-unreaped
# ctdbd keeps matching `pgrep -x ctdbd` forever. The scratch container
# runs /bin/sleep as PID 1, which never reaps children, so the old
# daemon (reparented there after its starter shell exited) lingers as
# `<defunct>` once killed (observed: `8 [ctdbd] <defunct>`). A zombie
# holds no sockets or ports, so it must not block the replacement --
# only a really-alive old daemon does (it still holds TCP 4379, and a
# new daemon started over it exits on the port conflict while pgrep
# keeps matching the dying old process: every later `ctdb status`
# then fails with connect-refused).
# Kill the WHOLE old daemon family, not just the main process. The old
# ctdbd spawns ctdb-eventd (holds /run/samba/ctdb/eventd.socket),
# ctdb-recoverd, and ctdb_mutex_fcntl_helper (holds the cluster lock file);
# they are reparented to the container's sleep PID 1 and survive the main
# daemon. A replacement started over the live old eventd dies with
# "Failed to initialize event daemon" (observed), and the surviving lock
# helper would serialize the cluster lock behind a dead cluster.
# (Patterns are full-command anchored so the starter shell itself, whose
# cmdline is just `sh -s`, can never match.)
# NB: every pgrep carries its own `|| true`: under `set -e` a bare
# failing pgrep inside this command substitution would abort the shell
# silently (its stderr is /dev/null), which is exactly the silent
# re-setup death seen when a family member is already absent.
old_pids="$(pgrep -x ctdbd 2>/dev/null || true; pgrep -x ctdb-eventd 2>/dev/null || true; pgrep -x ctdb-recoverd 2>/dev/null || true; pgrep -f 'ctdb_mutex_fcntl_helper /tmp/b2/cluster\.lock' 2>/dev/null || true)"
[ -n "${old_pids}" ] || { echo "no ctdbd was running for the negative phase"; exit 1; }
echo "B2 re-setup: old family PIDs [${old_pids}]"
# Inline the family kill: this heredoc runs in the scratch container's
# sh, where the host-side kill_family function does not exist (calling
# it died with "kill_family: not found" and failed the re-setup).
pkill -TERM -x ctdbd 2>/dev/null || true
pkill -TERM -x ctdb-eventd 2>/dev/null || true
pkill -TERM -x ctdb-recoverd 2>/dev/null || true
pkill -TERM -f 'ctdb_mutex_fcntl_helper /tmp/b2/cluster\.lock' 2>/dev/null || true
echo "B2 re-setup: TERM sent, waiting for old PIDs to die or zombify"
still=0
killed9=0
for _w in $(seq 1 30); do
    still=0
    for _p in ${old_pids}; do
        [ -d "/proc/${_p}" ] || continue
        case "$(ps -o stat= -p "${_p}" 2>/dev/null || echo ?)" in
            *Z*) ;;
            *) still=1 ;;
        esac
    done
    [ "${still}" = "0" ] && break
    if [ "${_w}" = "15" ] && [ "${killed9}" = "0" ]; then
        # Still really alive after 15s of SIGTERM: force the whole family
        # (inline: the host-side helper is not visible in this shell).
        pkill -KILL -x ctdbd 2>/dev/null || true
        pkill -KILL -x ctdb-eventd 2>/dev/null || true
        pkill -KILL -x ctdb-recoverd 2>/dev/null || true
        pkill -KILL -f 'ctdb_mutex_fcntl_helper /tmp/b2/cluster\.lock' 2>/dev/null || true
        killed9=1
    fi
    sleep 1
done
[ "${still}" = "0" ] || { echo "old ctdb family would not die:"; pgrep -af '[c]tdb' 2>&1 || true; exit 1; }
echo "B2 re-setup: old family gone, starting single-node replacement"
# Fresh single-node cluster: drop the 2-node-era database state. The old
# daemon served [self, dead-peer]; restarting the replacement on those
# TDBs leaves it silent after "Starting CTDBD" with no listener (observed:
# socket file present, connect-refused, no further log lines). A new
# single node on empty state dirs is exactly a fresh deployment, which is
# all the positive control needs (proving the harness can observe healthy).
rm -f /var/run/ctdb/ctdbd.socket /run/samba/ctdb/ctdbd.pid
rm -rf /tmp/b2/persistent /tmp/b2/state /tmp/b2/volatile
mkdir -p /tmp/b2/persistent /tmp/b2/state /tmp/b2/volatile
printf '%s\n' "${self}" >/etc/ctdb/nodes
setsid ctdbd </dev/null >/tmp/b2/ctdbd2.log 2>&1 &
for _w in $(seq 1 30); do
    test -S /var/run/ctdb/ctdbd.socket && break
    pgrep -x ctdbd >/dev/null || { echo "ctdbd died during restart:"; cat /tmp/b2/ctdbd2.log /tmp/b2/ctdb.log 2>/dev/null || true; exit 1; }
    sleep 1
done
test -S /var/run/ctdb/ctdbd.socket || { echo "ctdbd socket never reappeared:"; cat /tmp/b2/ctdbd2.log /tmp/b2/ctdb.log 2>/dev/null || true; exit 1; }
echo "B2 re-setup: replacement socket up"
EOSH
_B2_HEALTHY=0
_B2_HLAST=""
for _try in $(seq 1 120); do
    _b2st="$("${REAL_PODMAN}" exec "${_B2C}" timeout -k 5 15 ctdb status 2>&1 || true)"
    _B2_HLAST="${_b2st}"
    if grep -q '^Number of nodes:' <<<"${_b2st}" \
        && ! grep -Eq 'DISCONNECTED|UNHEALTHY|INCONSISTENT|SPLITBRAIN|INACTIVE|BANNED|STOPPED' <<<"${_b2st}"; then
        _B2_HEALTHY=1
        break
    fi
    # 1s pacing with a preserved 120-try bound (was 60 tries x 2s):
    # finer polling, same wait budget; the daemon drives event timing.
    sleep 1
done
if [[ "${_B2_HEALTHY}" != "1" ]]; then
    log "--- B2 healthy-miss diagnostics (last status) ---"
    printf '%s\n' "${_B2_HLAST}" | tail -25 || true
    log "--- B2 restarted-daemon evidence (pgrep / socket dir / daemon logs) ---"
    "${REAL_PODMAN}" exec "${_B2C}" sh -c 'pgrep -x ctdbd >/dev/null && echo "pgrep: ctdbd present" || echo "pgrep: ctdbd gone"; ls -la /var/run/ctdb/ 2>&1; echo "--- ctdb process states (Z=zombie/crashed, wchan=where a live one sleeps):"; ps -eo pid,ppid,stat,wchan:25,args 2>&1 | grep -i ctdb | grep -v grep || true; echo "--- dmesg tail (segfault/oOM evidence):"; dmesg 2>&1 | tail -n 20 || true; for _lf in /tmp/b2/ctdbd2.log /tmp/b2/ctdb.log; do echo "--- ${_lf}:"; tail -n 60 "${_lf}" 2>&1 || true; done' || true
    die "single-node ctdbd never read healthy (positive control void)"
fi
"${REAL_PODMAN}" exec "${_B2C}" sh -c ': > /tmp/b2/gen/fenced2' \
    || die "could not plant the B2 positive-control flag"
_B2_OUT2="$("${REAL_PODMAN}" exec -e CTDB_GEN_DIR=/tmp/b2/gen -e CTDB_FENCE_FLAG=/tmp/b2/gen/fenced2 "${_B2C}" bash /tmp/b2-gate-run.sh 2>&1 || true)"
_B2_RC=0
"${REAL_PODMAN}" exec -e CTDB_GEN_DIR=/tmp/b2/gen -e CTDB_FENCE_FLAG=/tmp/b2/gen/fenced2 "${_B2C}" bash /tmp/b2-gate-run.sh >/dev/null 2>&1 || _B2_RC=$?
[[ "${_B2_RC}" == "0" ]] || die "startup gate refused a fence flag under a really-healthy cluster (output: ${_B2_OUT2})"
grep -q "fence flag cleared after fully-healthy cluster readback" <<<"${_B2_OUT2}" \
    || die "healthy-cluster fence clear was not loud (output: ${_B2_OUT2})"
"${REAL_PODMAN}" exec "${_B2C}" test ! -e /tmp/b2/gen/fenced2 \
    || die "cleared fence flag was not retired"
[[ -n "$("${REAL_PODMAN}" exec "${_B2C}" sh -c 'ls /tmp/b2/gen/fenced2.cleared.* 2>/dev/null' || true)" ]] \
    || die "cleared fence flag kept no audit copy"
log "Cell B2 positive control OK: real healthy cluster clears loudly with audit"
"${REAL_PODMAN}" rm -f "${_B2C}" >/dev/null 2>&1 || true
}
phase_d_prep() {
# ---- tenth-review finding 4: fenced-old rollback, same-IP retry + flag
# clear, drain-failure rollback (cells D1/D2/D3) ----
# Gen8 serves here (rolled back in A, revived in C, restarted in B1; B2
# used scratch containers only). Mint GEN9 (D1 failing newcomer), GEN10
# (D2 newcomer forced onto gen8's own IP so the fence flag in the
# per-IP generation dir is observed by the retry), GEN11 (D3 newcomer).
log "predicting F4 generations gen9/gen10(same-IP-as-gen8)/gen11"
python3 - "${WORK}" "${REALM}" "${SUFFIX}" "${FQDN}" \
    "${gen8_samba_c}" "${GEN8_SAMBA_IP}" "${GEN8_SAMBA_IMAGE}" "${GEN8_SAMBA_INSTANCE}" \
    "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" "${RETRY4_SAMBA_IP}" "${RETRY5_SAMBA_IP}" \
    "${GEN6_SAMBA_IP}" "${GEN7_SAMBA_IP}" "${WORK}/gen-f4-meta.env" <<'PY' || die "F4 instance/IP model did not match the live gen8 generation"
import hashlib, json, os, sys
(work, realm, suffix, fqdn, gen8_c, gen8_ip, gen8_image, gen8_inst,
    g1, g2, g3, g4, g5, g6, g7, meta_path) = sys.argv[1:17]
def sorted_pretty(v):
    return json.dumps(v, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
def site_dns_servers(work):
    # NAS-38 A案: bridge instance ids fold in the site-declared DNS
    # (system.network.interfaces.*.dns), exactly as the Rust generator
    # derives it (derivation order, duplicate-free; the E2E site declares
    # a single interface). Read from the live site.yaml so predictions
    # track declaration edits; a missing declaration fails loud (bridge
    # converge refuses without it, too). A DNS reorder rotates the bridge
    # instance, so the order here must not be sorted.
    import re
    text = open(os.path.join(work, "user", "site.yaml")).read()
    found = re.findall(r"dns:\s*\[(.*?)\]", text)
    if not found:
        raise SystemExit("site.yaml declares no interfaces.*.dns (required for bridge predictions)")
    servers = []
    for group in found:
        for s in group.split(","):
            s = s.strip().strip("'\"")
            if s and s not in servers:
                servers.append(s)
    if not servers:
        raise SystemExit("site.yaml dns lists are empty (required for bridge predictions)")
    return servers
def instance_id(obj, contract, dns):
    blob = {"app": obj, "contract": contract}
    if (contract.get("network") or {}).get("default") == "bridge":
        blob["dns"] = dns
    return sha(sorted_pretty(blob))[:8]
def container_ip(image, octet, inst):
    b = int(sha(image + "\0" + inst)[:2], 16)
    return f"10.89.{1 + (b % 254)}.{octet}"
def app_decl(image):
    params = {
        "realm": realm, "domain": "SMOKE", "server_fqdn": fqdn,
        "kdc_fqdn": "kdc.smoke.test", "suffix": suffix,
        "state_host_path": "/mnt/tank/appdata/samba",
        "keytab_host_dir": "/mnt/tank/appdata/krb5",
        "public_host_path": "/mnt/tank/share",
        "public_guest_path": "/mnt/share",
        "public_group": "smoke", "ldap_sync_interval": 10,
        "ntlm_auth": "disabled",
        "private_host_path": "/mnt/tank/private",
        "private_guest_path": "/mnt/private",
        "tm_host_path": "/mnt/tank/timemachine",
        "tm_guest_path": "/mnt/timemachine",
        "tm_user": "smokeuser", "tm_max_size": "1024G",
        "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
    }
    return {"name": "samba", "image": image, "enabled": True,
            "secrets_ref": "secrets/auth.sops.yaml", "params": params}
contracts_dir = os.path.join(work, "system", "current", "contracts")
blob = json.load(open(os.path.join(contracts_dir, "samba.json")))
contract = blob["contract"]
obj = app_decl(gen8_image)
if instance_id(obj, contract, site_dns_servers(work)) != gen8_inst:
    raise SystemExit(f"F4 model mismatch: live gen8 instance is not reproducible")
if container_ip(gen8_image, 30, gen8_inst) != gen8_ip:
    raise SystemExit(f"F4 model mismatch: live gen8 IP is not reproducible")
avoid_ips = {g1, g2, g3, g4, g5, g6, g7, gen8_ip}
avoid_insts = {gen8_inst}
found = {}
for seed, tag in (("dxp4800-converge-switch-retry9-samba", "GEN9"),
                  ("dxp4800-converge-switch-retry11-samba", "GEN11")):
    for trial in range(1, 10000):
        digest = sha(f"{seed}-{trial}")
        image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
        obj = app_decl(image)
        inst = instance_id(obj, contract, site_dns_servers(work))
        ip = container_ip(image, 30, inst)
        if ip in avoid_ips or inst in avoid_insts:
            continue
        found[tag] = {"image": image, "instance": inst, "ip": ip}
        avoid_ips.add(ip)
        avoid_insts.add(inst)
        break
    if tag not in found:
        raise SystemExit(f"could not choose collision-free {tag} digest")
# GEN10 must land on gen8's own IP (different instance): the retry
# observes the fence flag left in the per-IP generation dir.
for trial in range(1, 100000):
    digest = sha(f"dxp4800-converge-switch-retry10-samba-{trial}")
    image = f"ghcr.io/chalharu/dxp4800-samba@sha256:{digest}"
    obj = app_decl(image)
    inst = instance_id(obj, contract, site_dns_servers(work))
    if inst in avoid_insts:
        continue
    if container_ip(image, 30, inst) == gen8_ip:
        found["GEN10"] = {"image": image, "instance": inst, "ip": gen8_ip}
        avoid_insts.add(inst)
        break
if "GEN10" not in found:
    raise SystemExit("could not mint a same-IP GEN10 digest")
lines = []
for tag in ("GEN9", "GEN10", "GEN11"):
    d = found[tag]
    lines.append(f"{tag}_SAMBA_IMAGE={d['image']}")
    lines.append(f"{tag}_SAMBA_INSTANCE={d['instance']}")
    lines.append(f"{tag}_SAMBA_IP={d['ip']}")
open(meta_path, "w").write("\n".join(lines) + "\n")
PY
while IFS='=' read -r _k _v; do
    [[ -n "${_k}" && -n "${_v}" ]] || continue
    case "${_k}" in
        GEN9_SAMBA_IMAGE|GEN9_SAMBA_INSTANCE|GEN9_SAMBA_IP|\
        GEN10_SAMBA_IMAGE|GEN10_SAMBA_INSTANCE|GEN10_SAMBA_IP|\
        GEN11_SAMBA_IMAGE|GEN11_SAMBA_INSTANCE|GEN11_SAMBA_IP)
            printf -v "${_k}" '%s' "${_v}" ;;
        *) die "unexpected F4 retry metadata key: ${_k}" ;;
    esac
done <"${WORK}/gen-f4-meta.env"
# shellcheck disable=SC2153 # assigned dynamically above from gen-f4-meta.env
log "F4 predicted: fail gen9=${GEN9_SAMBA_INSTANCE}@${GEN9_SAMBA_IP} same-IP gen10=${GEN10_SAMBA_INSTANCE}@${GEN10_SAMBA_IP} drainfail gen11=${GEN11_SAMBA_INSTANCE}@${GEN11_SAMBA_IP}"
[[ "${GEN10_SAMBA_IP}" == "${GEN8_SAMBA_IP}" ]] || die "GEN10 must reuse the gen8 IP"
[[ "${GEN10_SAMBA_INSTANCE}" != "${GEN8_SAMBA_INSTANCE}" ]] || die "GEN10 must be a new instance"
# Shared D-cell contract (deep chain: gen8 is live here; single-cell runs
# use prepD, which sets the same variables with the gen2 survivor).
gen8_samba_unit="$(active_unit samba || true)"
gen8_samba_c="$(cat "${WORK}/active/${gen8_samba_unit}")"
_D1_GENDIR="/mnt/tank/appdata/samba/ctdb/nodes/${GEN8_SAMBA_IP}"
_D1_FLAG="${_D1_GENDIR}/fenced"
_D2_SWAP_FROM="${GEN9_SAMBA_IMAGE}"
for _ip in "${old_samba_ip}" "${new_samba_ip}" "${GEN3_SAMBA_IP}" "${RETRY4_SAMBA_IP}" "${RETRY5_SAMBA_IP}" "${GEN6_SAMBA_IP}" "${GEN7_SAMBA_IP}"; do
    for _new in "${GEN9_SAMBA_IP}" "${GEN11_SAMBA_IP}"; do
        [[ "${_new}" != "${_ip}" ]] || die "F4 IP collides with an earlier generation: ${_new}"
    done
done
kill "${_f6_sampler_pid}" 2>/dev/null || true
wait "${_f6_sampler_pid}" 2>/dev/null || true
}
prepD() {
# ---- shallow prep for single-cell D1/D23: survivor is gen2 ---------------
log "predicting shallow D generations gen9fail/gen10sameip/gen11drain from the gen2 base"
_P_SURV_UNIT="$(active_unit samba || true)"
_P_SURV_C="${new_samba_c}"
_P_SURV_IP="${new_samba_ip}"
_P_SURV_IMAGE="$(_site_samba_image)"
[[ -n "${_P_SURV_UNIT}" && -n "${_P_SURV_IMAGE}" ]] || die "prepD: no live samba survivor (unit=[${_P_SURV_UNIT}] image=[${_P_SURV_IMAGE}])"
_shallow_survivor_check "${_P_SURV_IMAGE}" "${_P_SURV_UNIT}" "${_P_SURV_IP}" "prepD"
GEN8_SAMBA_IMAGE="${_P_SURV_IMAGE}"
GEN8_SAMBA_INSTANCE="$(_samba_instance_of "${_P_SURV_UNIT}")"
GEN8_SAMBA_IP="${_P_SURV_IP}"
gen8_samba_unit="${_P_SURV_UNIT}"
gen8_samba_c="${_P_SURV_C}"
gen3_ldap_c="${new_ldap_c}"
_P_AVOID_IPS="${old_samba_ip} ${new_samba_ip}"
_P_AVOID_INSTS="$(_samba_instance_of "${old_samba_unit}") $(_samba_instance_of "${_P_SURV_UNIT}")"
_GEN9_MINTED="$(_mint_fresh_samba "dxp4800-converge-switch-retry9-samba" "${_P_AVOID_IPS}" "${_P_AVOID_INSTS}")" \
    || die "prepD: GEN9 mint failed"
read -r GEN9_SAMBA_IMAGE GEN9_SAMBA_INSTANCE GEN9_SAMBA_IP <<<"${_GEN9_MINTED}"
_GEN11_MINTED="$(_mint_fresh_samba "dxp4800-converge-switch-retry11-samba" "${_P_AVOID_IPS} ${GEN9_SAMBA_IP}" "${_P_AVOID_INSTS} ${GEN9_SAMBA_INSTANCE}")" \
    || die "prepD: GEN11 mint failed"
read -r GEN11_SAMBA_IMAGE GEN11_SAMBA_INSTANCE GEN11_SAMBA_IP <<<"${_GEN11_MINTED}"
_GEN10_MINTED="$(_mint_same_ip_samba "dxp4800-converge-switch-retry10-samba" "${GEN8_SAMBA_IP}" "${_P_AVOID_INSTS} ${GEN9_SAMBA_INSTANCE} ${GEN11_SAMBA_INSTANCE}")" \
    || die "prepD: GEN10 mint failed"
read -r GEN10_SAMBA_IMAGE GEN10_SAMBA_INSTANCE GEN10_SAMBA_IP <<<"${_GEN10_MINTED}"
[[ -n "${GEN9_SAMBA_IMAGE:-}" && -n "${GEN9_SAMBA_IP:-}" ]] || die "prepD: GEN9 mint empty"
[[ -n "${GEN11_SAMBA_IMAGE:-}" && -n "${GEN11_SAMBA_IP:-}" ]] || die "prepD: GEN11 mint empty"
[[ -n "${GEN10_SAMBA_IMAGE:-}" && -n "${GEN10_SAMBA_INSTANCE:-}" ]] || die "prepD: GEN10 mint empty"
log "shallow D predicted: fail gen9=${GEN9_SAMBA_INSTANCE}@${GEN9_SAMBA_IP} same-IP gen10=${GEN10_SAMBA_INSTANCE}@${GEN10_SAMBA_IP} drainfail gen11=${GEN11_SAMBA_INSTANCE}@${GEN11_SAMBA_IP}"
[[ "${GEN10_SAMBA_IP}" == "${GEN8_SAMBA_IP}" ]] || die "GEN10 must reuse the survivor IP"
[[ "${GEN10_SAMBA_INSTANCE}" != "${GEN8_SAMBA_INSTANCE}" ]] || die "GEN10 must be a new instance"
for _new in "${GEN9_SAMBA_IP}" "${GEN11_SAMBA_IP}"; do
    [[ "${_new}" != "${old_samba_ip}" && "${_new}" != "${new_samba_ip}" ]] \
        || die "shallow D IP collides with the gen1/gen2 base: ${_new}"
done
_D1_GENDIR="/mnt/tank/appdata/samba/ctdb/nodes/${GEN8_SAMBA_IP}"
_D1_FLAG="${_D1_GENDIR}/fenced"
_D2_SWAP_FROM="${GEN8_SAMBA_IMAGE}"
}
cell_D1() {
phase cellD1-start
# ---- Cell D1: rollback to a FENCED old generation ----
# Gen8 serves here. Fence it (kill ctdbd: the supervisor backstop writes
# the flag and the container exits), then fail a gen9 newcomer with the
# solo-healthy killer: rollback must restart the FENCED gen8, whose
# startup gate clears the flag via a healthy-cluster readback and serves
# again. Old code either never restarts into the flag or dies at it.
# Audit-copy counter (SC2012: find, never ls, for the glob count).
_D1_PEERS_BEFORE="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
_D1_CLEARED_BEFORE="$(cleared_audit_count "${_D1_FLAG}")"
"${REAL_PODMAN}" exec "${gen8_samba_c}" pkill -9 ctdbd \
    || die "D1 could not fence gen8 (ctdbd kill failed)"
_D1_FIRED=0
for _try in $(seq 1 60); do
    # Twelfth-review finding 5: assert the flag FILE, not mere existence —
    # a directory at the flag path (the 4i injection shape) must not read
    # as a firing.
    if [[ -f "${_D1_FLAG}" ]]; then _D1_FIRED=1; break; fi
    sleep 1
done
[[ "${_D1_FIRED}" == "1" ]] || die "D1 fence never fired after ctdbd kill (no flag file; an audit copy without a flag is not a firing)"
for _try in $(seq 1 30); do
    [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${gen8_samba_c}" 2>/dev/null || true)" == "false" ]] && break
    sleep 1
done
[[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${gen8_samba_c}" 2>/dev/null || true)" == "false" ]] \
    || die "D1 fenced gen8 container is still running 30s after the flag"
log "D1 gen8 fenced and stopped; failing a gen9 newcomer to force rollback onto the fenced old"
python3 - "${WORK}/user/site.yaml" "${GEN8_SAMBA_IMAGE}" "${GEN9_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one gen8 samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
smbd_kill_after_solo_healthy cellD1 "${GEN9_SAMBA_IP}"
log "converge gen9fail (rollback onto the fenced gen8)"
if run_converge gen9fail; then
    smbd_killer_stop cellD1
    die "gen9fail switch unexpectedly succeeded against a fenced survivor"
fi
smbd_killer_stop cellD1
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    || die "D1 gen9fail switch did not end degraded"
[[ "$(active_unit samba || true)" == "${gen8_samba_unit}" ]] \
    || die "D1 rollback did not keep the fenced gen8 survivor active (got $(active_unit samba || true))"
grep -q "killer cellD1: newcomer solo-healthy" "${WORK}/killer-cellD1.log" \
    || log "D1 note: gen9 never reached solo-healthy; the switch failed on its own and still rolled back"
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${_D1_PEERS_BEFORE}
# ${GEN9_SAMBA_IP}" ]] \
    || die "D1 rollback did not tombstone the failed gen9 newcomer in place (peers: [$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)])"
log "waiting for rolled-back gen8 CTDB to converge after the fenced restart"
wait_new_ctdb_healthy "${gen8_samba_c}" "${GEN8_SAMBA_IP}"
"${REAL_PODMAN}" exec "${gen8_samba_c}" ctdb status >/dev/null 2>&1 \
    || die "D1 rolled-back gen8 CTDB is not answering after the fenced restart"
[[ ! -e "${_D1_FLAG}" ]] || die "D1 fence flag still present after the rollback restart"
[[ "$(cleared_audit_count "${_D1_FLAG}")" -gt "${_D1_CLEARED_BEFORE}" ]] \
    || die "D1 fence flag was not cleared loudly on rollback restart (no new audit copy)"
grep -q "fence flag cleared after fully-healthy cluster readback" <<<"$("${REAL_PODMAN}" logs "${gen8_samba_c}" 2>&1 | tail -50 || true)" \
    || log "D1 note: clear line not in last-50 log lines (audit copy + missing flag are the readback)"
readback_auth "${gen8_samba_c}" "${gen3_ldap_c}" cellD1afterrollback
log "Cell D1 OK: rollback restarted the fenced gen8, flag cleared loudly, gen8 serves"
}
cell_D2() {
phase cellD2-start
# ---- Cell D2: same-IP retry with a fence flag set (flag-clear combo) ----
# Gen8 serves again after D1. Fence it once more, then switch a NEW
# instance onto the SAME IP: the newcomer observes the flag in the
# per-IP generation dir, its startup gate waits for a healthy cluster,
# and the singleton merge clears the flag loudly mid-switch. This is
# the fence-then-same-IP-retry compound the ninth review left
# unexecuted; Cell C proved same-IP revival without a flag, B1 proved
# flag clear on restart — D2 proves both together on the real path.
"${REAL_PODMAN}" exec "${gen8_samba_c}" pkill -9 ctdbd \
    || die "D2 could not fence gen8 (ctdbd kill failed)"
_D2_FIRED=0
for _try in $(seq 1 60); do
    # Twelfth-review finding 5: assert the flag FILE, not mere existence —
    # a directory at the flag path (the 4i injection shape) must not read
    # as a firing.
    if [[ -f "${_D1_FLAG}" ]]; then _D2_FIRED=1; break; fi
    sleep 1
done
[[ "${_D2_FIRED}" == "1" ]] || die "D2 fence never fired after ctdbd kill (no flag file; an audit copy without a flag is not a firing)"
for _try in $(seq 1 30); do
    [[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${gen8_samba_c}" 2>/dev/null || true)" == "false" ]] && break
    sleep 1
done
[[ "$("${REAL_PODMAN}" inspect -f '{{.State.Running}}' "${gen8_samba_c}" 2>/dev/null || true)" == "false" ]] \
    || die "D2 fenced gen8 container is still running 30s after the flag"
# Production shape (eleventh-review finding 6): no manual container or
# mapping removal here. Converge normalizes the verified-down old unit
# through systemctl itself before the newcomer starts, so the same-IP
# retry reuses the fenced IP with a clean mapping.
log "D2 gen8 fenced and stopped; retrying the same IP with a new instance"
python3 - "${WORK}/user/site.yaml" "${_D2_SWAP_FROM}" "${GEN10_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one swap-source samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
_D2_CLEARED_BEFORE="$(cleared_audit_count "${_D1_FLAG}")"
log "converge gen10sameip (new instance, fenced IP, flag must clear mid-switch)"
run_converge gen10sameip || die "gen10sameip switch failed against the fenced IP"
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    && die "gen10sameip unexpectedly ended degraded"
gen10_samba_unit="dxp4800-app-samba-${GEN10_SAMBA_INSTANCE}.service"
if [[ "$(active_unit samba || true)" != "${gen10_samba_unit}" ]]; then
    log "--- D2 activation-miss diagnostics ---"
    log "D2 active dir: $(ls "${WORK}/active" 2>&1 || true)"
    log "D2 gen10 start calls: $(grep -h "started app=samba unit=${gen10_samba_unit} " "${WORK}/calls.log" 2>&1 || echo NONE)"
    # shellcheck disable=SC2016 # $k/$v are Go-template range vars for podman, not shell
    log "D2 samba containers: $("${REAL_PODMAN}" ps -a --format '{{.Names}}|{{.Status}}' 2>/dev/null | grep samba || echo NONE)"
    die "D2 same-IP retry did not activate the gen10 unit (got $(active_unit samba || true))"
fi
gen10_samba_c="$(cat "${WORK}/active/${gen10_samba_unit}")"
[[ "$(container_ip "${gen10_samba_c}")" == "${GEN8_SAMBA_IP}" ]] \
    || die "D2 gen10 container does not serve the fenced IP (got $(container_ip "${gen10_samba_c}"))"
[[ ! -e "${_D1_FLAG}" ]] || die "D2 fence flag still present after the same-IP retry"
[[ "$(cleared_audit_count "${_D1_FLAG}")" -gt "${_D2_CLEARED_BEFORE}" ]] \
    || die "D2 fence flag was not cleared loudly during the same-IP retry (no new audit copy)"
"${REAL_PODMAN}" exec "${gen10_samba_c}" ctdb status >/dev/null 2>&1 \
    || die "D2 gen10 CTDB is not answering after the same-IP retry"
readback_auth "${gen10_samba_c}" "${gen3_ldap_c}" cellD2sameip
# Eleventh-review finding 2: the old-down success must prune the peers
# to the newcomer and clear the overlap marker (fencing resumes). The
# peers file is append-only (tombstones are never garbage-collected, or
# PNNs would renumber), so the prune readback asserts the ACTIVE set —
# exactly the newcomer line, no other live entry — rather than
# whole-file equality, which no successful switch can produce.
[[ "$(grep -vE '^[[:space:]]*(#|$)' /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${GEN8_SAMBA_IP}" ]] \
    || die "D2 same-IP retry did not prune peers to the newcomer alone (got [$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)])"
[[ ! -e /mnt/tank/appdata/samba/ctdb/switch_active ]] \
    || die "D2 same-IP retry left the switch overlap marker behind (fencing stays suppressed)"
log "Cell D2 OK: same-IP retry cleared the fence flag mid-switch and serves"
}
cell_D3() {
phase cellD3-start
# ---- Cell D3: drain-failure rollback (overrun abort) ----
# Gen10 serves here. Plant ESTABLISHED sessions for gen10's IP in the
# conntrack fixture the drain reads (the harness fixture is static, so
# these sessions never drain), then switch a gen11 newcomer: the old
# generation's drain must wait out the FULL production grace (300s,
# proven by the abort message naming it), hit overrun=abort, roll back
# to gen10, and serve again. A skipped or shortened wait cannot produce
# the abort line, so the message itself is the wait readback.
{
    echo "ipv4 2 tcp 6 431999 ESTABLISHED src=10.0.9.9 dst=${GEN10_SAMBA_IP} sport=50001 dport=445 src=${GEN10_SAMBA_IP} dst=10.0.9.9 sport=445 dport=50001 [ASSURED] mark=0"
    echo "ipv4 2 tcp 6 431999 ESTABLISHED src=10.0.9.9 dst=${GEN10_SAMBA_IP} sport=50002 dport=139 src=${GEN10_SAMBA_IP} dst=10.0.9.9 sport=139 dport=50002 [ASSURED] mark=0"
} >"${WORK}/conntrack" || die "D3 could not plant drain sessions"
_D3_PEERS_BEFORE="$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null || true)"
python3 - "${WORK}/user/site.yaml" "${GEN10_SAMBA_IMAGE}" "${GEN11_SAMBA_IMAGE}" <<'PY'
import sys
path = sys.argv[1]
s = open(path).read()
assert s.count(sys.argv[2]) == 1, "expected exactly one gen10 samba image in site.yaml"
open(path, "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
_D3_START="$(date +%s)"
log "converge gen11drainfail (sessions persist; drain must overrun and roll back)"
if run_converge gen11drainfail; then
    die "gen11drainfail switch unexpectedly succeeded with sessions pinned on the old IP"
fi
_D3_END="$(date +%s)"
[[ -f "${WORK}/state/last-converge-degraded.json" ]] \
    || die "D3 gen11drainfail switch did not end degraded"
_D3_DEGRADED="$(cat "${WORK}/state/last-converge-degraded.json")" \
    || die "D3 degraded marker exists but is unreadable (NotFound-excluded read error)"
grep -q "drain grace 300s exceeded with overrun=abort" <<<"${_D3_DEGRADED}" \
    || die "D3 did not abort on drain overrun after the full grace (degraded: ${_D3_DEGRADED:0:600})"
[[ "$((_D3_END - _D3_START))" -ge 300 ]] \
    || die "D3 converge finished in $((_D3_END - _D3_START))s; the 300s drain grace was not waited out"
[[ "$(active_unit samba || true)" == "${gen10_samba_unit}" ]] \
    || die "D3 drain-abort rollback did not keep gen10 serving (got $(active_unit samba || true))"
[[ "$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)" == "${_D3_PEERS_BEFORE}
# ${GEN11_SAMBA_IP}" ]] \
    || die "D3 rollback did not tombstone the failed gen11 newcomer in place (peers: [$(cat /mnt/tank/appdata/samba/ctdb/peers 2>/dev/null)])"
"${REAL_PODMAN}" exec "${gen10_samba_c}" ctdb status >/dev/null 2>&1 \
    || die "D3 rolled-back gen10 CTDB is not answering"
readback_auth "${gen10_samba_c}" "${gen3_ldap_c}" cellD3afterrollback
log "Cell D3 OK: drain waited out 300s, overrun aborted, rollback kept gen10 serving"
: >"${WORK}/conntrack" || die "D3 could not reset the conntrack fixture"
}
phase_done() {
phase e2e-done
log "ninth-review finding 6 + tenth-review finding 4 E2E OK: joined-failure rollback (A: different-IP retry, C: same-IP revival), fence restart clear (B1), real-daemon flag refusal (B2), fenced-old rollback (D1), same-IP retry + flag clear (D2), drain-overrun abort rollback (D3)"

}

# Dispatcher: `all` preserves the historical order bit-for-bit. Single
# cells run their own prefix chain (each starts with harness_setup, so
# no state crosses cell boundaries even within one runner).
case "${CELL}" in
    all) harness_setup; phase_gen1; phase_gen2; phase_gen3; phase_retry; phase_a_prep; cell_A; cell_C; cell_B1; cell_B2; phase_d_prep; cell_D1; cell_D2; cell_D3; phase_done ;;
    base) harness_setup; phase_gen1; phase_gen2; phase_gen3; phase_retry; phase_done ;;
    A) harness_setup; phase_gen1; phase_gen2; prepA; cell_A; phase_done ;;
    C) harness_setup; phase_gen1; phase_gen2; prepC; cell_C; phase_done ;;
    B1) harness_setup; phase_gen1; phase_gen2; cell_B1; phase_done ;;
    B2) harness_setup; phase_gen1; phase_gen2; cell_B2; phase_done ;;
    D1) harness_setup; phase_gen1; phase_gen2; prepD; cell_D1; phase_done ;;
    D23) harness_setup; phase_gen1; phase_gen2; prepD; cell_D2; cell_D3; phase_done ;;
esac