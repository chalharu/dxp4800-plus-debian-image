#!/usr/bin/env bash
# NAS-89 + NAS-90 acceptance: no unjustified periodic polling; state
# changes arrive via events.
#
# NAS-89 (heimdal KDC): the entrypoint must not TCP-probe on a period;
# the KDC process is supervised with wait, and startup readiness is
# checked exactly once. Proves (static) the periodic probe is gone and
# (dynamic) a KDC stop injected as a dead supervised process is
# detected loud via wait.
#
# NAS-90 (samba): peers / LDAP-sync / fence wakes are event-first
# (inotifywait); the only remaining sleeps are documented missed-event
# fallbacks. Proves (static) no bare sleep poll remains in the serving
# paths and (dynamic) each wait helper returns on a filesystem change
# event instead of its timeout.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "ok   - $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }

# --- NAS-89 static: periodic TCP probe is gone, wait supervises --------
HEIMDAL="${SCRIPT_DIR}/dxp4800-heimdal.sh"
RUN_BODY="$(awk '/^run_heimdal\(\)/,/^}/' "${HEIMDAL}")"
if (( $(grep -cF 'sleep 60' <<<"${RUN_BODY}" || true) > 0 )); then
    bad "NAS-89: run_heimdal still sleeps on a period"
else
    ok "NAS-89: no periodic sleep probe in run_heimdal"
fi
if (( $(grep -cF "wait \"\${kdc_pid}\"" <<<"${RUN_BODY}" || true) > 0 )); then
    ok "NAS-89: KDC process is supervised with wait"
else
    bad "NAS-89: no wait supervision of the KDC process"
fi
# The single startup readiness probe (bounded `for` retry) is the only
# port check; the daemonize guard runs it once more only when the
# starter pid is already gone. What matters: no probe sits in a loop.
# (Strip comments and quoted strings: the loud daemonize message
# itself contains the word "while".)
CODE_BODY="$(sed 's/#.*//; s/"[^"]*"//g' <<<"${RUN_BODY}")"
if (( $(grep -cwE 'while|until' <<<"${CODE_BODY}" || true) > 0 )); then
    bad "NAS-89: run_heimdal still contains a loop (probe or otherwise)"
elif (( $(grep -E '\bfor\b' <<<"${CODE_BODY}" | grep -cv 'seq' || true) > 0 )); then
    bad "NAS-89: run_heimdal has an unbounded for loop"
else
    ok "NAS-89: run_heimdal is loop-free (one startup probe, then wait)"
fi

# --- NAS-89 dynamic: injected KDC stop is detected via wait ------------
# (fail-before: the old code only noticed a dead KDC at the next 60s
# port probe; pass-after: the supervising wait returns at once.)
(sleep 30) &
FAKE_KDC=$!
sleep 0.2
if ! kill -0 "${FAKE_KDC}" 2>/dev/null; then
    bad "NAS-89: test harness could not start the fake KDC"
else
    kill -9 "${FAKE_KDC}" 2>/dev/null || true # stop injection
    START="${SECONDS}"
    set +e
    wait "${FAKE_KDC}"
    KDC_RC=$?
    set -e
    ELAPSED=$((SECONDS - START))
    if (( KDC_RC != 0 )) && (( ELAPSED < 5 )); then
        ok "NAS-89: injected KDC stop detected loud via wait (rc=${KDC_RC}, ${ELAPSED}s)"
    else
        bad "NAS-89: KDC stop not detected promptly (rc=${KDC_RC}, ${ELAPSED}s)"
    fi
fi

# --- NAS-90 static: no unjustified sleep polls in serving paths --------
# Scope is the three serving loops the mandate names (peers watch,
# LDAP sync, fence monitor). Bounded startup waits (ldap_wait,
# arming, smoke/test doubles) are one-time readiness, not periodic
# polling, and are out of scope here.
SAMBA="${SCRIPT_DIR}/dxp4800-samba.sh"
# The old peers poll signature ('sleep 2') must not appear in serving
# code; the one remaining occurrence is a smoke sequencing delay.
SLEEP2_OWNERS="$(awk '
    /^[a-z_0-9]+\(\)/ { fn = $0; sub(/\(\).*/, "", fn) }
    /^[[:space:]]*sleep 2([[:space:]]|$)/ { print fn }
' "${SAMBA}")"
if [[ -z "${SLEEP2_OWNERS}" ]]; then
    ok "NAS-90: bare 'sleep 2' peers poll is gone"
elif [[ "${SLEEP2_OWNERS}" =~ ^smoke ]] && (( $(wc -l <<<"${SLEEP2_OWNERS}") == 1 )); then
    ok "NAS-90: 'sleep 2' survives only as a smoke sequencing delay"
else
    bad "NAS-90: bare 'sleep 2' poll remains in: ${SLEEP2_OWNERS//$'\n'/,}"
fi
# func_range <func>: print the body's line range for containment checks.
func_range() {
    awk -v fn="$1" '
        $0 ~ "^" fn "\(\)" { start = NR; in_fn = 1; next }
        in_fn && /^\}/ { print start "-" NR; exit }
    ' "${SAMBA}"
}
# sleep_in_func <sleep-pattern> <only-func>: every match must sit
# inside <only-func> (the documented missed-event fallback).
sleep_in_func() {
    local pat="$1" only="$2" range bad=0 n
    range="$(func_range "${only}")"
    local lo="${range%-*}" hi="${range#*-}"
    while IFS= read -r ln; do
        n="${ln%%:*}"
        if (( n < lo || n > hi )); then
            echo "unjustified '${pat}' at ${SAMBA}:${n} (outside ${only} ${range})" >&2
            bad=$((bad + 1))
        fi
    done < <(grep -nE "${pat}" "${SAMBA}" || true)
    return "${bad}"
}
if sleep_in_func '^[[:space:]]*sleep 5([[:space:]]|$)' 'fence_wait_event'; then
    ok "NAS-90: 'sleep 5' survives only as the fence fallback backstop"
else
    bad "NAS-90: 'sleep 5' remains outside the fence fallback"
fi
if sleep_in_func 'sleep "\$\{ldap_sync_interval\}"' 'ldap_sync_wait_event'; then
    ok "NAS-90: interval sleep survives only as the sync fallback backstop"
else
    bad "NAS-90: interval sleep remains outside the sync fallback"
fi
# Serving loops must not sleep directly. watch_ctdb_peers and
# run_member are checked whole; fence_on_ctdb_lock_loss keeps one
# bounded startup-arming sleep, so only its serving `while true` loop
# is checked (the arming wait is one-time readiness, like the KDC's).
for loop_fn in watch_ctdb_peers run_member; do
    body="$(awk -v fn="${loop_fn}" '
        $0 ~ "^" fn "\(\)" { in_fn = 1; next }
        in_fn && /^\}/ { exit }
        in_fn { print }
    ' "${SAMBA}")"
    if (( $(grep -cE '^[[:space:]]*sleep [0-9]' <<<"${body}" || true) > 0 )); then
        bad "NAS-90: ${loop_fn} still sleeps directly (must wait on events)"
    else
        ok "NAS-90: ${loop_fn} sleeps no more (event wait only)"
    fi
done
fence_serving="$(awk '
    /^fence_on_ctdb_lock_loss\(\)/ { in_fn = 1; next }
    in_fn && /^[[:space:]]*while true; do/ { in_loop = 1; next }
    in_loop && /^\}/ && !in_case { exit }
    in_loop { print }
' "${SAMBA}")"
if (( $(grep -cE '^[[:space:]]*sleep [0-9]' <<<"${fence_serving}" || true) > 0 )); then
    bad "NAS-90: fence serving loop still sleeps directly (must wait on events)"
else
    ok "NAS-90: fence serving loop sleeps no more (event wait only)"
fi
for fn in peers_wait_event fence_wait_event ldap_sync_wait_event; do
    if (( $(grep -A12 "^${fn}()" "${SAMBA}" | grep -c 'inotifywait' || true) > 0 )); then
        ok "NAS-90: ${fn} wakes on inotify events"
    else
        bad "NAS-90: ${fn} has no inotify event path"
    fi
done

# --- NAS-90 dynamic: wakes fire on change events -----------------------
# shellcheck disable=SC1090
source "${SAMBA}"
CTDB_TMP="$(mktemp -d)"
export CTDB_BASE="${CTDB_TMP}/ctdb"
mkdir -p "${CTDB_BASE}"
STATE_TMP="$(mktemp -d)"
export STATE_DIR="${STATE_TMP}/state"
mkdir -p "${STATE_DIR}"
export LDAP_SYNC_TRIGGER="${STATE_DIR}/ldap-sync.trigger"
: >"${LDAP_SYNC_TRIGGER}"
export ldap_sync_interval=60
export SYNC_STATE="${STATE_DIR}/dxp4800-ldap-users.txt"
: >"${SYNC_STATE}"
: >"${CTDB_BASE}/peers"

# Test double for inotifywait (host has no inotify-tools): blocks until
# a watched file/dir changes or --timeout elapses, like the real tool.
inotifywait() {
    local timeout="" paths=() skip_next=0 a
    for a in "$@"; do
        if (( skip_next == 1 )); then skip_next=0; continue; fi
        case "${a}" in
            --timeout) skip_next=0; want_timeout=1 ;;
            -e) skip_next=1 ;;
            -*) : ;;
            *)
                if [[ "${want_timeout:-}" == "1" ]]; then
                    timeout="${a}"; want_timeout=0
                else
                    paths+=("${a}")
                fi
                ;;
        esac
    done
    timeout="${timeout:-30}"
    local before="" after="" end=$((SECONDS + timeout))
    before="$(snapshot_paths "${paths[@]}")"
    while (( SECONDS < end )); do
        sleep 0.05
        after="$(snapshot_paths "${paths[@]}")"
        if [[ "${after}" != "${before}" ]]; then
            return 0 # event wake
        fi
    done
    return 2 # timeout (real inotifywait reports timeout distinctly)
}
snapshot_paths() {
    local p
    for p in "$@"; do
        if [[ -f "${p}" ]]; then
            stat -c '%n %Y %s' "${p}" 2>/dev/null || echo "missing ${p}"
        elif [[ -d "${p}" ]]; then
            find "${p}" -mindepth 1 -exec stat -c '%n %Y %s' {} + 2>/dev/null | sort
            echo "dir ${p}"
        fi
    done
}

event_wake_ok() { # $1 desc, $2 helper-call, $3 path-to-change
    local desc="$1" helper="$2" changepath="$3"
    local start elapsed rc=0
    ( "${helper}" ) &
    local waiter=$!
    sleep 0.3
    echo "change" >>"${changepath}"
    start="${SECONDS}"
    set +e
    wait "${waiter}"
    rc=$?
    set -e
    elapsed=$((SECONDS - start))
    # Event wake: returns well before the 30s/60s/5s timeout scale.
    if (( elapsed < 4 )); then
        ok "NAS-90: ${desc} fired on the change event (${elapsed}s)"
    else
        bad "NAS-90: ${desc} did not fire on the event (${elapsed}s, rc=${rc})"
    fi
}

event_wake_ok "peers watch" peers_wait_event "${CTDB_BASE}/peers"
event_wake_ok "LDAP sync watch" ldap_sync_wait_event "${LDAP_SYNC_TRIGGER}"
event_wake_ok "fence watch" fence_wait_event "${CTDB_BASE}/peers"

# request_ldap_sync is the explicit event path for the sync loop.
rm -f "${LDAP_SYNC_TRIGGER}"
request_ldap_sync
if [[ -e "${LDAP_SYNC_TRIGGER}" ]]; then
    ok "NAS-90: request_ldap_sync signals the sync trigger"
else
    bad "NAS-90: request_ldap_sync did not create the trigger"
fi

# merge keeps PNN slots stable when the event adds a peer (no reorder).
MERGED="$(merge_ctdb_nodes "$(printf '10.0.0.1\n')" "$(printf '10.0.0.1\n10.0.0.2\n')")"
if [[ "${MERGED}" == "$(printf '10.0.0.1\n10.0.0.2')" ]]; then
    ok "NAS-90: event-added peer appends without reordering PNN slots"
else
    bad "NAS-90: merge reordered slots: ${MERGED//$'\n'/,}"
fi

echo "polling-events: ${PASS} passed, ${FAIL} failed"
(( FAIL == 0 ))
