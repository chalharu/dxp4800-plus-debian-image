#!/usr/bin/env bash
# Event-driven supervision acceptance (NAS-89/90 follow-up, 2026-12-30
# mandate): no periodic sleeps, no --timeout wakeups. Every serving
# loop blocks on a genuine event channel:
#
#   peers watch  — per-generation FIFO, producer-notified on rewrite
#   fence        — log-stream EOF (daemon death) + CTDB event-script
#                  POKEs (degraded ticks); reads block, EOF is death
#   LDAP sync    — one persistent refreshAndPersist subscription per
#                  ledger scope (people/groups, onelevel) + a resubscribe
#                  trigger FIFO per stream when DOWN
#
# Static part proves no inotifywait/--timeout/sleep remains in the
# serving paths; dynamic part fires each event path (node change,
# daemon stop, LDAP change) plus disconnect/reconnect with a single
# reconcile, all with fakes — never against production daemons.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "ok   - $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }

SAMBA="${SCRIPT_DIR}/dxp4800-samba.sh"
HEIMDAL="${SCRIPT_DIR}/dxp4800-heimdal.sh"

# --- NAS-89 (unchanged): no periodic probe, wait supervises ----------
RUN_BODY="$(awk '/^run_heimdal\(\)/,/^}/' "${HEIMDAL}")"
if grep -q 'sleep 60' <<<"${RUN_BODY}"; then
    bad "NAS-89: run_heimdal still sleeps on a period"
else
    ok "NAS-89: no periodic sleep probe in run_heimdal"
fi
if (( $(grep -cF "wait \"\${kdc_pid}\"" <<<"${RUN_BODY}" || true) > 0 )); then
    ok "NAS-89: KDC process is supervised with wait"
else
    bad "NAS-89: no wait supervision of the KDC process"
fi
CODE_BODY="$(sed 's/#.*//; s/"[^"]*"//g' <<<"${RUN_BODY}")"
if grep -qwE 'while|until' <<<"${CODE_BODY}"; then
    bad "NAS-89: run_heimdal still contains a loop"
elif (( $(grep -E '\bfor\b' <<<"${CODE_BODY}" | grep -cv 'seq' || true) > 0 )); then
    bad "NAS-89: run_heimdal has an unbounded for loop"
else
    ok "NAS-89: run_heimdal is loop-free (one startup probe, then wait)"
fi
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

# --- static proof: no timers in the serving paths --------------------
for f in "${SAMBA}" "${HEIMDAL}"; do
    if grep -q 'inotifywait' "${f}"; then
        bad "no-inotify design violated: inotifywait referenced in $(basename "${f}")"
    else
        ok "no inotifywait in $(basename "${f}")"
    fi
    if grep -q -- '--timeout' "${f}"; then
        bad "--timeout periodic wakeup remains in $(basename "${f}")"
    else
        ok "no --timeout wakeup in $(basename "${f}")"
    fi
done
# Serving loops must never sleep; every remaining sleep is a bounded
# one-shot (startup arming/readiness, kill-escalation settle) or lives
# in the smoke/test harness — never a supervision period.
for loop_fn in watch_ctdb_peers fence_serve_events ldap_sync_serve run_subscribed_stream spawn_ctdb_log_holder drain_fifo_fd drain_reqfifo; do
    body="$(awk -v fn="${loop_fn}" '
        $0 ~ "^" fn "\(\)" { in_fn = 1; next }
        in_fn && /^\}/ { exit }
        in_fn { print }
    ' "${SAMBA}")"
    if (( $(grep -cE '^[[:space:]]*sleep [0-9]' <<<"${body}" || true) > 0 )); then
        bad "event loop ${loop_fn} still sleeps (must block on events)"
    else
        ok "event loop ${loop_fn} never sleeps"
    fi
done
echo "--- remaining sleeps (all bounded one-shot/test-harness, for the record) ---"
grep -nE '^[[:space:]]*sleep [0-9]' "${SAMBA}" || true
grep -nE '^[[:space:]]*sleep [0-9]' "${HEIMDAL}" || true
echo "--- end of sleep inventory ---"

# --- dynamic tests: source the entrypoint with stubs -----------------
# shellcheck disable=SC1090
source "${SAMBA}"
CTDB_BASE="$(mktemp -d)/ctdb"
export CTDB_BASE
mkdir -p "${CTDB_BASE}"
export CTDB_GEN_ID="testgen"
export CTDB_SELF_IP="10.0.9.9"
DXP4800_CTDB_NODES_FILE="$(mktemp -d)/nodes"
export DXP4800_CTDB_NODES_FILE
printf '10.0.9.9\n' >"${DXP4800_CTDB_NODES_FILE}"
STATE_DIR="$(mktemp -d)/state"
export STATE_DIR
mkdir -p "${STATE_DIR}"
# shellcheck disable=SC2034
# Read by the sourced desired_ctdb_nodes (empty cluster config for tests).
CTDB_CONFIGURED_NODES=()
export WANT_SUFFIX="dc=test,dc=invalid"
export PEOPLE="ou=people,${WANT_SUFFIX}"
export GROUPS_OU="ou=groups,${WANT_SUFFIX}"
export READER_DN="cn=reader,${WANT_SUFFIX}"
export LDAP_READ_PASS="test"
export LDAP_URI="ldaps://127.0.0.1:636"
export LDAP_CONF="${STATE_DIR}/ldap.conf"
: >"${LDAP_CONF}"
export CTDB_FENCE_FLAG="${STATE_DIR}/fence/flag"
export SYNC_STATE="${STATE_DIR}/dxp4800-ldap-users.txt"
: >"${SYNC_STATE}"

TEST_TMP="$(mktemp -d)"
FAKEBIN="${TEST_TMP}/fakebin"
mkdir -p "${FAKEBIN}"
export PATH="${FAKEBIN}:/usr/bin:/bin"

# Fake ctdb: reloadnodes appends to a journal; status prints whatever
# the mode file says (healthy vs UNHEALTHY words).
cat >"${FAKEBIN}/ctdb" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "reloadnodes" ]]; then
    echo "reloadnodes $(date +%s%N)" >>"${FAKE_CTDB_JOURNAL:?}"
    exit 0
fi
if [[ "$1" == "status" ]]; then
    cat "${FAKE_CTDB_STATUS:?}"
    exit 0
fi
echo "unexpected ctdb args: $*" >&2
exit 99
EOF
chmod +x "${FAKEBIN}/ctdb"
export FAKE_CTDB_JOURNAL="${TEST_TMP}/ctdb-journal.log"
: >"${FAKE_CTDB_JOURNAL}"
export FAKE_CTDB_STATUS="${TEST_TMP}/ctdb-status.txt"
printf 'Number of nodes:1\npnn:0 10.0.9.9 OK\n' >"${FAKE_CTDB_STATUS}"

# Bounded helper: wait up to N seconds for a file to gain lines.
wait_for_lines() { # $1 file, $2 min-lines, $3 timeout-s
    local end=$((SECONDS + $3))
    while (( SECONDS < end )); do
        if (( $(wc -l <"$1" 2>/dev/null || echo 0) >= $2 )); then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# --- peers: producer notify wakes the watcher, exactly once ---------
printf '10.0.0.1\n' >"${CTDB_BASE}/peers"
watch_ctdb_peers >>"${TEST_TMP}/peers-watch.log" 2>&1 &
PEERS_WATCHER=$!
sleep 0.5
# The initial pass reconciles the seed (desired has 10.0.0.1+self, the
# nodes file has self only) without any producer action.
if wait_for_lines "${FAKE_CTDB_JOURNAL}" 1 10; then
    ok "peers: initial pass reconciles at startup with no event"
else
    bad "peers: no initial reconcile (journal: $(cat "${FAKE_CTDB_JOURNAL}" 2>/dev/null))"
fi
BEFORE_RELOADS="$(wc -l <"${FAKE_CTDB_JOURNAL}")"
printf '10.0.0.1\n10.0.0.2\n' >"${CTDB_BASE}/peers"
# Producer-style notify: open read-write (never blocks), write, close.
PEERS_FIFO="${CTDB_BASE}/peers.fifo.${CTDB_GEN_ID}"
exec {notify_fd}<>"${PEERS_FIFO}"
printf '\n' >&"${notify_fd}"
exec {notify_fd}>&-
if wait_for_lines "${FAKE_CTDB_JOURNAL}" $((BEFORE_RELOADS + 1)) 10; then
    ok "peers: producer notify wakes exactly one reconcile"
else
    bad "peers: no reconcile after producer notify"
fi
sleep 1
AFTER_RELOADS="$(wc -l <"${FAKE_CTDB_JOURNAL}")"
if (( AFTER_RELOADS == BEFORE_RELOADS + 1 )); then
    ok "peers: quiet afterwards (no spurious wakes, no polling)"
else
    bad "peers: ${AFTER_RELOADS} reloads, want $((BEFORE_RELOADS + 1)) (spurious wake or poll?)"
fi
NODES_CONTENT="$(cat "${DXP4800_CTDB_NODES_FILE}")"
if [[ "${NODES_CONTENT}" == "$(printf '10.0.9.9\n10.0.0.1\n10.0.0.2')" ]]; then
    ok "peers: newcomer appended after the acknowledged slot (PNN stable)"
else
    bad "peers: nodes content wrong: ${NODES_CONTENT//$'\n'/,}"
fi
kill "${PEERS_WATCHER}" 2>/dev/null || true
wait "${PEERS_WATCHER}" 2>/dev/null || true

# --- fence: POKEs verify, EOF means death -----------------------------
ctdb_switch_overlap() { return 1; }
FENCE_LOG="${TEST_TMP}/fence.log"
: >"${FENCE_LOG}"
fence_local_samba_writes() { echo "FENCED $(date +%s%N)" >>"${FENCE_LOG}"; return 0; }

MON_FIFO="${TEST_TMP}/mon.fifo"
mkfifo -m 600 "${MON_FIFO}"
# Hold the write end read-write like the log holder does: the
# monitor's read-only open then succeeds immediately, and closing
# this end later delivers EOF. (O_WRONLY would block here until the
# reader opens; read-write never does.)
exec {holder_w}<>"${MON_FIFO}"
exec {mon_fd}<"${MON_FIFO}"

# Case A: three consecutive unhealthy POKEs fence exactly once.
printf 'Number of nodes:1\npnn:0 10.0.9.9 UNHEALTHY\n' >"${FAKE_CTDB_STATUS}"
( exec {holder_w}>&- 2>/dev/null; fence_serve_events "${mon_fd}" >>"${TEST_TMP}/fence-serve.log" 2>&1 ) &
FENCE_SERVE=$!
for _i in 1 2 3; do
    exec {poke_w}>"${MON_FIFO}"
    printf 'POKE unhealthy monitor count=%s\n' "${_i}" >&"${poke_w}"
    exec {poke_w}>&-
    sleep 0.3
done
if wait_for_lines "${FENCE_LOG}" 1 10; then
    ok "fence: three unhealthy POKEs verify-and-fence"
else
    bad "fence: no fence after three unhealthy POKEs"
fi
FENCE_RC=0
wait "${FENCE_SERVE}" 2>/dev/null || FENCE_RC=$?
if (( FENCE_RC == 1 )); then
    ok "fence: serving loop exits 1 after fencing"
else
    bad "fence: serving loop exit code wrong after fence (${FENCE_RC})"
fi

# Case B: log lines are discarded, never verified.
exec {mon_fd2}<"${MON_FIFO}"
( exec {holder_w}>&- 2>/dev/null; fence_serve_events "${mon_fd2}" >>"${TEST_TMP}/fence-serve2.log" 2>&1 ) &
FENCE_SERVE2=$!
exec {log_w}>"${MON_FIFO}"
printf '2026-01-01 ctdb eventd[1]: monitor event OK\n' >&"${log_w}"
printf '2026-01-01 ctdbd[1]: recovery finished\n' >&"${log_w}"
exec {log_w}>&-
sleep 1
if kill -0 "${FENCE_SERVE2}" 2>/dev/null; then
    ok "fence: log lines do not fence and do not kill the loop"
else
    bad "fence: loop died on plain log lines"
fi
kill "${FENCE_SERVE2}" 2>/dev/null || true
wait "${FENCE_SERVE2}" 2>/dev/null || true
exec {mon_fd2}>&- 2>/dev/null || true

# Case C: EOF (holder gone = daemon gone) ends the loop with 0.
exec {mon_fd3}<"${MON_FIFO}"
( exec {holder_w}>&- 2>/dev/null; fence_serve_events "${mon_fd3}" >>"${TEST_TMP}/fence-serve3.log" 2>&1; echo "rc=$?" >>"${TEST_TMP}/fence-serve3.rc" ) &
FENCE_SERVE3=$!
sleep 0.5
# Close every writer: the test holder and (no event script running).
exec {holder_w}>&-
sleep 0.5
if wait_for_lines "${TEST_TMP}/fence-serve3.rc" 1 10; then
    if grep -q 'rc=0' "${TEST_TMP}/fence-serve3.rc"; then
        ok "fence: log-stream EOF (daemon death) returns 0"
    else
        bad "fence: EOF path returned wrong code: $(cat "${TEST_TMP}/fence-serve3.rc")"
    fi
else
    bad "fence: loop did not end on log-stream EOF"
    kill "${FENCE_SERVE3}" 2>/dev/null || true
fi
wait "${FENCE_SERVE3}" 2>/dev/null || true

# --- LDAP: subscription delivers, disconnect resubscribes ------------
# Fake ldapsearch: behavior from FAKE_LDAP_MODE; counts invocations.
cat >"${FAKEBIN}/ldapsearch" <<'EOF'
#!/usr/bin/env bash
echo "run $(date +%s%N) $*" >>"${FAKE_LDAP_COUNT:?}"
case "${FAKE_LDAP_MODE:-burst}" in
    burst)
        printf 'dn: uid=alice,ou=people,dc=test,dc=invalid\n\n'
        printf 'dn: uid=bob,ou=people,dc=test,dc=invalid\n\n'
        printf 'dn: cn=devs,ou=groups,dc=test,dc=invalid\n\n'
        exit 0
        ;;
    silent-exit) exit 0 ;;
    flap-once)
        # First subscription drops at once (idle-timeout shape);
        # later ones are held open (healthy silence), like a real
        # refreshAndPersist connection.
        if (( $(wc -l <"${FAKE_LDAP_COUNT:?}") >= 2 )); then
            sleep 30
        fi
        exit 0
        ;;
    preflight-ok)
        printf 'dn: uid=alice,ou=people,dc=test,dc=invalid\n\n'
        printf '# SyncInfoValue = refreshDone\n'
        exit 0
        ;;
    preflight-limit)
        # Server-side sizelimit on a non-empty scope: one entry, then
        # the server closes with sizelimitExceeded (rc 4). The entry on
        # the wire still proves the present phase delivers.
        printf 'dn: uid=alice,ou=people,dc=test,dc=invalid\n\n'
        echo "ldap_result: Size limit exceeded (4)" >&2
        exit 4
        ;;
    preflight-empty)
        # Clean done on an empty scope: zero bytes, rc 0. Legit for
        # ou=groups (may be empty), loud for ou=people (guaranteed
        # non-empty at startup).
        exit 0
        ;;
    preflight-bad)
        echo "ldapsearch: critical extension is unavailable" >&2
        exit 12
        ;;
    preflight-hung)
        # Held sync connection that never delivers the refresh: the
        # probe timeout kills us (rc 124) with zero bytes on the wire.
        # Accepting that as "supported" parks the serving stream in
        # silent healthy-looking death, so it must fail loud.
        sleep 30
        ;;
esac
EOF
chmod +x "${FAKEBIN}/ldapsearch"
# Fake stdbuf: records the requested buffering flags, strips them, and
# execs the real command. Proves the serving stream (and the preflight
# probe) run ldapsearch unbuffered; the passthrough keeps the fake
# ldapsearch behavior identical.
export STDBUF_LOG="${TEST_TMP}/stdbuf-args.log"
: >"${STDBUF_LOG}"
cat >"${FAKEBIN}/stdbuf" <<'EOF'
#!/usr/bin/env bash
echo "stdbuf $*" >>"${STDBUF_LOG:?}"
_args=()
for _a in "$@"; do
    case "${_a}" in -o*|-e*) continue ;; *) _args+=("${_a}") ;; esac
done
exec "${_args[@]}"
EOF
chmod +x "${FAKEBIN}/stdbuf"
export FAKE_LDAP_COUNT="${TEST_TMP}/ldap-runs.log"
: >"${FAKE_LDAP_COUNT}"
SYNC_LOG="${TEST_TMP}/sync.log"
: >"${SYNC_LOG}"
sync_cycle() { echo "SYNC $(date +%s%N)" >>"${SYNC_LOG}"; return "${STUB_SYNC_RC:-0}"; }
ldap_search() { return "${STUB_LDAP_PROBE_RC:-0}"; }
export -f sync_cycle ldap_search
export STUB_SYNC_RC=0 STUB_LDAP_PROBE_RC=0

# Case A: one change burst reconciles exactly once, on the people scope.
export FAKE_LDAP_MODE=burst
if ( run_subscribed_stream people >>"${TEST_TMP}/sub-a.log" 2>&1 ); then
    ok "LDAP: stream end returns 0"
else
    bad "LDAP: stream end returned nonzero"
fi
if (( $(wc -l <"${SYNC_LOG}") == 1 )); then
    ok "LDAP: one change burst reconciles exactly once"
else
    bad "LDAP: $(wc -l <"${SYNC_LOG}") syncs for one burst (want 1)"
fi
if grep -q -- "-b ou=people,${WANT_SUFFIX} -s one" "${FAKE_LDAP_COUNT}"; then
    ok "LDAP: people stream searches its own ledger scope onelevel"
else
    bad "LDAP: people stream did not search ou=people onelevel (log: $(cat "${FAKE_LDAP_COUNT}" 2>/dev/null))"
fi
# Case A2: the groups stream watches its own scope, not the subtree.
# FAKE_LDAP_COUNT stays cumulative so the no-subtree check below
# covers both streams.
: >"${SYNC_LOG}"
if ( run_subscribed_stream groups >>"${TEST_TMP}/sub-a2.log" 2>&1 ); then
    ok "LDAP: groups stream end returns 0"
else
    bad "LDAP: groups stream end returned nonzero"
fi
if (( $(wc -l <"${SYNC_LOG}") == 1 )); then
    ok "LDAP: groups change burst reconciles exactly once"
else
    bad "LDAP: $(wc -l <"${SYNC_LOG}") syncs for one groups burst (want 1)"
fi
if grep -q -- "-b ou=groups,${WANT_SUFFIX} -s one" "${FAKE_LDAP_COUNT}"; then
    ok "LDAP: groups stream searches its own ledger scope onelevel"
else
    bad "LDAP: groups stream did not search ou=groups onelevel (log: $(cat "${FAKE_LDAP_COUNT}" 2>/dev/null))"
fi
# Neither stream may use the poisoned full-subtree scope (samba smoke
# 2026-12-30: full-subtree refreshAndPersist delivers zero bytes).
if grep -q -- '-s sub' "${FAKE_LDAP_COUNT}"; then
    bad "LDAP: a stream used subtree scope (poisoned; must be onelevel)"
else
    ok "LDAP: no stream uses subtree scope"
fi
# Regression (samba smoke 2026-12-30): ldapsearch block-buffers a pipe
# and a healthy persist connection never closes to flush it, so the
# burst must be delivered unbuffered — the stream has to run under
# stdbuf -o0 -e0, never bare.
if grep -q '^stdbuf -o0 -e0 ldapsearch' "${STDBUF_LOG}"; then
    ok "LDAP: subscription stream runs ldapsearch unbuffered (stdbuf -o0 -e0)"
else
    bad "LDAP: stream did not run ldapsearch under stdbuf -o0 -e0 (log: $(cat "${STDBUF_LOG}" 2>/dev/null))"
fi

# Case B: disconnect with a reachable directory resubscribes at once.
export FAKE_LDAP_MODE=flap-once
export STUB_LDAP_PROBE_RC=0
: >"${SYNC_LOG}"
: >"${FAKE_LDAP_COUNT}"
REQFIFO="$(ldap_sync_reqfifo people)"
[[ -p "${REQFIFO}" ]] || mkfifo -m 600 "${REQFIFO}"
( ldap_sync_serve "${REQFIFO}" people >>"${TEST_TMP}/serve-b.log" 2>&1 ) &
SERVE_B=$!
if wait_for_lines "${FAKE_LDAP_COUNT}" 2 10; then
    ok "LDAP: disconnect resubscribes immediately when directory is reachable"
else
    bad "LDAP: no immediate resubscribe (runs: $(wc -l <"${FAKE_LDAP_COUNT}"))"
fi
sleep 2
if (( $(wc -l <"${FAKE_LDAP_COUNT}") == 2 )); then
    ok "LDAP: resubscribed stream parks quietly (no spin)"
else
    bad "LDAP: subscribe attempts kept growing ($(wc -l <"${FAKE_LDAP_COUNT}") runs — polling?)"
fi
kill "${SERVE_B}" 2>/dev/null || true
wait "${SERVE_B}" 2>/dev/null || true

# Case C: unreachable directory parks DOWN until a trigger arrives.
export STUB_LDAP_PROBE_RC=1
: >"${FAKE_LDAP_COUNT}"
( ldap_sync_serve "${REQFIFO}" people >>"${TEST_TMP}/serve-c.log" 2>&1 ) &
SERVE_C=$!
# Wait for the DOWN marker itself, not just any line: the stream now
# logs lifecycle lines (starting/ended) before the park, so a first-line
# check would race the DOWN marker that follows milliseconds later.
_down_end=$((SECONDS + 10))
_down_ok=0
while (( SECONDS < _down_end )); do
    if grep -q 'serving last-good state' "${TEST_TMP}/serve-c.log" 2>/dev/null; then
        _down_ok=1
        break
    fi
    sleep 0.2
done
if (( _down_ok == 1 )); then
    ok "LDAP: unreachable directory parks DOWN serving last-good state"
else
    bad "LDAP: no DOWN park on unreachable directory"
fi
sleep 1
RUNS_BEFORE_TRIGGER="$(wc -l <"${FAKE_LDAP_COUNT}")"
request_ldap_sync
if wait_for_lines "${FAKE_LDAP_COUNT}" $((RUNS_BEFORE_TRIGGER + 1)) 10; then
    ok "LDAP: resubscribe trigger wakes exactly one retry"
else
    bad "LDAP: trigger did not wake a resubscribe"
fi
sleep 2
if (( $(wc -l <"${FAKE_LDAP_COUNT}") == RUNS_BEFORE_TRIGGER + 1 )); then
    ok "LDAP: DOWN loop stays parked without further triggers (no timer)"
else
    bad "LDAP: DOWN loop retried without a trigger (periodic?)"
fi
kill "${SERVE_C}" 2>/dev/null || true
wait "${SERVE_C}" 2>/dev/null || true

# Case D: preflight proves the full present delivers per scope, loud
# when missing. The probe is refreshOnly (full present, clean close):
# unlike a killed persist probe it leaves no lingering search behind.
export FAKE_LDAP_MODE=preflight-ok
if ( ldap_sync_preflight people >>"${TEST_TMP}/preflight-ok.log" 2>&1 ); then
    ok "LDAP: preflight accepts a working people present"
else
    bad "LDAP: preflight rejected a working people present"
fi
if ( ldap_sync_preflight groups >>"${TEST_TMP}/preflight-ok-groups.log" 2>&1 ); then
    ok "LDAP: preflight accepts a working groups present"
else
    bad "LDAP: preflight rejected a working groups present"
fi
export FAKE_LDAP_MODE=preflight-bad
if ( ldap_sync_preflight people >>"${TEST_TMP}/preflight-bad.log" 2>&1 ); then
    bad "LDAP: preflight accepted a directory without sync support"
else
    ok "LDAP: preflight fails loud without the sync control"
fi
export FAKE_LDAP_MODE=preflight-limit
if ( ldap_sync_preflight people >>"${TEST_TMP}/preflight-limit.log" 2>&1 ); then
    ok "LDAP: preflight accepts a sizelimit-truncated present (rc 4 with entries)"
else
    bad "LDAP: preflight rejected a sizelimit-truncated present"
fi
# Regression (samba smoke 2026-12-30): a held sync connection with zero
# refresh bytes (rc 124, no output) must NOT pass as "supported" — that
# false positive parks the serving stream silent forever. A refreshOnly
# search must END (no persist phase), so a timeout kill fails loud
# even if partial entries arrived.
export FAKE_LDAP_MODE=preflight-hung
if ( ldap_sync_preflight people >>"${TEST_TMP}/preflight-hung.log" 2>&1 ); then
    bad "LDAP: preflight accepted a held connection with no refresh bytes (silent-death false positive)"
else
    ok "LDAP: preflight fails loud on a held connection with no refresh bytes"
fi
# ou=groups may legitimately be empty (mirror fetch_ldap_ledger): a
# clean done with zero bytes passes there, while the guaranteed
# non-empty ou=people fails loud on the same output.
export FAKE_LDAP_MODE=preflight-empty
if ( ldap_sync_preflight groups >>"${TEST_TMP}/preflight-empty-groups.log" 2>&1 ); then
    ok "LDAP: preflight accepts a clean empty groups present"
else
    bad "LDAP: preflight rejected a clean empty groups present"
fi
if ( ldap_sync_preflight people >>"${TEST_TMP}/preflight-empty-people.log" 2>&1 ); then
    bad "LDAP: preflight accepted an empty people present (ou=people is guaranteed non-empty)"
else
    ok "LDAP: preflight fails loud on an empty people present"
fi

# --- event script: counts unhealthy ticks, pokes at three ------------
GEN_DIR="${TEST_TMP}/gen"
mkdir -p "${GEN_DIR}"
EVT_FIFO="${TEST_TMP}/evt.fifo"
mkfifo -m 600 "${EVT_FIFO}"
SCRIPT_BAKED="${TEST_TMP}/health-notify.sh"
sed -e "s|@CTDB_GEN_DIR@|${GEN_DIR}|g" -e "s|@CTDB_MON_FIFO@|${EVT_FIFO}|g" "${SCRIPT_DIR}/10-dxp4800-fence-health.script" >"${SCRIPT_BAKED}"
chmod +x "${SCRIPT_BAKED}"
exec {evt_hold}<>"${EVT_FIFO}"
export PATH="${FAKEBIN}:/usr/bin:/bin"
if "${SCRIPT_BAKED}" startup; then
    ok "event script: non-monitor events are a no-op success"
else
    bad "event script: non-monitor event failed"
fi
printf 'Number of nodes:1\npnn:0 10.0.9.9 UNHEALTHY\n' >"${FAKE_CTDB_STATUS}"
"${SCRIPT_BAKED}" monitor
"${SCRIPT_BAKED}" monitor
if IFS= read -t 5 -r POKE_LINE <&"${evt_hold}"; then
    bad "event script: poked before the third tick (line: ${POKE_LINE})"
else
    ok "event script: silent on the first two unhealthy ticks"
fi
"${SCRIPT_BAKED}" monitor
if IFS= read -t 5 -r POKE_LINE <&"${evt_hold}"; then
    if [[ "${POKE_LINE}" == POKE* ]]; then
        ok "event script: third consecutive unhealthy tick pokes (${POKE_LINE})"
    else
        bad "event script: poke line malformed: ${POKE_LINE}"
    fi
else
    bad "event script: no poke on the third unhealthy tick"
fi
printf 'Number of nodes:1\npnn:0 10.0.9.9 OK\n' >"${FAKE_CTDB_STATUS}"
"${SCRIPT_BAKED}" monitor
if [[ -f "${GEN_DIR}/health-notify.state" ]]; then
    bad "event script: healthy tick did not reset the count"
else
    ok "event script: healthy tick resets the count"
fi
# A failing ctdb binary must never fail the event.
cat >"${FAKEBIN}/ctdb" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "${FAKEBIN}/ctdb"
if "${SCRIPT_BAKED}" monitor; then
    ok "event script: always exits 0 (never fails a cluster event)"
else
    bad "event script: nonzero exit with a failing ctdb"
fi

# --- request path: one trigger wakes BOTH loops --------------------
# The reader must hold the FIFO open before the writer writes: a byte
# written with no holding reader is lost with the writer's close, and
# a later open-for-read would block forever on the trigger that
# already came and went. The production loop holds its end for life.
# Two parked loops share nothing: one byte on a shared FIFO would
# wake a single reader and leave the other parked, so request_ldap_sync
# pokes each stream's own FIFO and the test holds both.
STATE_DIR_SAVED="${STATE_DIR}"
export STATE_DIR="${TEST_TMP}/reqstate"
mkdir -p "${STATE_DIR}"
mkfifo -m 600 "$(ldap_sync_reqfifo people)"
mkfifo -m 600 "$(ldap_sync_reqfifo groups)"
exec {req_hold}<>"$(ldap_sync_reqfifo people)"
exec {req_hold_g}<>"$(ldap_sync_reqfifo groups)"
( request_ldap_sync ) &
sleep 0.5
if IFS= read -t 5 -r _req <&"${req_hold}"; then
    ok "request_ldap_sync: explicit trigger reaches the people FIFO"
else
    bad "request_ldap_sync: no byte arrived on the people FIFO"
fi
if IFS= read -t 5 -r _req <&"${req_hold_g}"; then
    ok "request_ldap_sync: explicit trigger reaches the groups FIFO"
else
    bad "request_ldap_sync: no byte arrived on the groups FIFO"
fi
wait 2>/dev/null || true
exec {req_hold}>&- 2>/dev/null || true
exec {req_hold_g}>&- 2>/dev/null || true
export STATE_DIR="${STATE_DIR_SAVED}"

# --- slapd introspection path: req/resp naming the proxy serves ------
# The failure dump reads slapd's threads/sockets through the host-side
# operator proxy (req-<op>-<token> in, resp-<op>-<token> out). A fake
# proxy answers one request; the test pins the naming round-trip plus
# the body passthrough and the fail-closed no-dir path.
export DXP4800_SAMBA_SMOKE_CTL_DIR="${TEST_TMP}/slapdctl"
mkdir -p "${DXP4800_SAMBA_SMOKE_CTL_DIR}"
( for _pi in $(seq 1 50); do
    for _pr in "${DXP4800_SAMBA_SMOKE_CTL_DIR}"/req-slapdstate-*; do
        [[ -f "${_pr}" ]] || continue
        _ptoken="${_pr##*/req-slapdstate-}"
        printf 'rc=0\nslapd pid=4242\n' >"${DXP4800_SAMBA_SMOKE_CTL_DIR}/resp-slapdstate-${_ptoken}"
        rm -f "${_pr}"
        exit 0
    done
    sleep 0.2
done ) &
if _pout="$(smoke_slapd_read slapdstate 2>/dev/null)"; then
    if grep -q 'slapd pid=4242' <<<"${_pout}"; then
        ok "smoke_slapd_read: proxy response body passes through"
    else
        bad "smoke_slapd_read: body lost (got: ${_pout:-<empty>})"
    fi
else
    bad "smoke_slapd_read: failed against an answering proxy"
fi
wait 2>/dev/null || true
if ( DXP4800_SAMBA_SMOKE_CTL_DIR="${TEST_TMP}/no-such-dir" smoke_slapd_read slapdstate >/dev/null 2>&1 ); then
    bad "smoke_slapd_read: succeeded with no proxy dir (must fail closed)"
else
    ok "smoke_slapd_read: fails closed with no proxy dir"
fi
unset DXP4800_SAMBA_SMOKE_CTL_DIR

echo "polling-events: ${PASS} passed, ${FAIL} failed"
(( FAIL == 0 ))
