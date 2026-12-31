#!/usr/bin/env bash
# Event-driven supervision acceptance (NAS-89/90 follow-up, 2026-12-30
# mandate): no periodic sleeps, no --timeout wakeups. Every serving
# loop blocks on a genuine event channel:
#
#   peers watch  — per-generation FIFO, producer-notified on rewrite
#   fence        — log-stream EOF (daemon death) + CTDB event-script
#                  POKEs (degraded ticks); reads block, EOF is death
#   LDAP sync    — one dxp4800-ldap-sync process for the whole ledger
#                  subscribed via RFC 4533 refreshAndPersist with cookie
#                  resume and reconnect; each change pokes the single
#                  ledger notify FIFO and the reconcile pump collapses
#                  the burst into one sync. A supervise_ldap_sync
#                  pair-watcher on wait -n restarts a dead client or
#                  pump loud.
#
# Static part proves no inotifywait/--timeout remains and sleeps only
# as documented bounded one-shots; dynamic part fires each event path
# (node change, daemon stop, LDAP notify, client death) with fakes —
# never against production daemons. The Rust client's own reconnect
# backoff is covered by its unit tests plus the CI smoke's client-kill
# and cookie-resume cells; here the shell proves the plumbing around
# it (notify delivery, burst collapse, restart, cookie-file continuity).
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
# one-shot (startup arming/readiness, kill-escalation settle,
# crash-loop backoff after a death event) or lives in the smoke/test
# harness — never a supervision period.
for loop_fn in watch_ctdb_peers fence_serve_events ldap_sync_pump spawn_ctdb_log_holder drain_fifo_fd drain_notify_fifo; do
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
# supervise_ldap_sync restarts a dead pair, so a crash-loop backoff
# is load-bearing — but it must stay exactly the two documented
# bounded one-shots (TERM-escalation settle, death-triggered 1s
# backoff), both under wait -n, never a supervision period.
sup_body="$(awk '/^supervise_ldap_sync\(\)/ { in_fn = 1; next } in_fn && /^\}/ { exit } in_fn { print }' "${SAMBA}")"
if grep -q 'wait -n' <<<"${sup_body}"; then
    ok "LDAP supervisor blocks on wait -n (child death is the event)"
else
    bad "LDAP supervisor does not wait on its children"
fi
if (( $(grep -cE '^[[:space:]]*sleep [0-9]' <<<"${sup_body}" || true) == 2 )) \
    && ! grep -qE '^[[:space:]]*sleep [2-9]' <<<"${sup_body}" \
    && grep -q 'respawning the pair in 1s (crash-loop backoff)' <<<"${sup_body}"; then
    ok "LDAP supervisor sleeps only the two documented one-shots (settle + loud backoff)"
else
    bad "LDAP supervisor sleep shape drifted (want exactly 0.5s settle + loud 1s backoff)"
fi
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
export LDAP_TRUST_BUNDLE="${STATE_DIR}/ldap-trust-bundle.pem"
: >"${LDAP_TRUST_BUNDLE}"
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

# --- LDAP: shell plumbing around the Rust client --------------------
# Removed shell subscription machinery must stay removed (the client
# owns subscribe/resubscribe/preflight now; the trigger FIFOs and the
# ldapsearch+stdbuf stream are gone with it).
for _dead in run_subscribed_stream ldap_sync_serve ldap_sync_preflight ldap_sync_reqfifo request_ldap_sync drain_reqfifo smoke_slapd_read supervise_ldap_scope ldap_sync_scope_base ldap_sync_scope_filter; do
    if grep -qwF "${_dead}" "${SAMBA}"; then
        bad "LDAP: removed shell subscription helper ${_dead} is referenced again"
    else
        ok "LDAP: removed helper ${_dead} stays removed"
    fi
done
unset _dead
if grep -q 'stdbuf' "${SAMBA}"; then
    bad "LDAP: stdbuf workaround from the ldapsearch era remains"
else
    ok "LDAP: no stdbuf workaround (Rust client, no pipe buffering)"
fi
# The supervisor must spawn the real client per scope with its resume
# point and its wake-up channel, and refuse unwatched serving without
# it. (Literal `--` needs `--` before the pattern for grep.)
for _wire in "dxp4800-ldap-sync \\" '--scope-name' '--scope sub' '--cookie-file' '--notify-fifo' 'ldap_sync_base' 'ldap_sync_filter' 'supervise_ldap_sync' 'DXP4800_LDAP_READ_PASS' 'command -v dxp4800-ldap-sync'; do
    if grep -qF -- "${_wire}" "${SAMBA}"; then
        ok "LDAP: supervisor wires ${_wire}"
    else
        bad "LDAP: supervisor wiring lost: ${_wire}"
    fi
done
unset _wire

# The Rust client's timers are reconnect backoff only: the single
# sleep call site must be the failure-path backoff, never a serving
# loop. (The sync state machine and cookie store are covered by
# `cargo test -p dxp4800-ldap-sync`; the CI smoke covers change
# delivery, client-kill recovery and cookie resume end to end.)
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
_sleep_sites="$(grep -rn 'std::thread::sleep\|tokio::time::sleep' "${REPO_ROOT}/rust/dxp4800-ldap-sync/src/" || true)"
if (( $(grep -c '' <<<"${_sleep_sites}" || true) == 1 )) && grep -q 'main.rs' <<<"${_sleep_sites}"; then
    ok "LDAP: Rust client has exactly one sleep call site (reconnect backoff)"
else
    bad "LDAP: Rust client sleep sites drifted (want only the reconnect backoff): ${_sleep_sites:-<none>}"
fi
unset _sleep_sites
if grep -q 'fn backoff_sleep' "${REPO_ROOT}/rust/dxp4800-ldap-sync/src/main.rs" \
    && grep -q 'never a timer' "${REPO_ROOT}/rust/dxp4800-ldap-sync/src/main.rs"; then
    ok "LDAP: Rust backoff is failure-triggered with a loud cause (never a timer)"
else
    bad "LDAP: Rust backoff helper lost its failure-trigger contract"
fi
unset REPO_ROOT

# --- dynamic: pump collapses bursts, survives failures ---------------
SYNC_LOG="${TEST_TMP}/sync.log"
: >"${SYNC_LOG}"
# The reconcile verdict travels via a FILE, not the environment: the
# pump is forked before the verdict changes, and a forked child never
# sees later parent exports. (This exact staleness once made the
# failure-injection case pass vacuously.)
STUB_RC_FILE="${TEST_TMP}/stub-rc"
printf '0' >"${STUB_RC_FILE}"
sync_cycle() { echo "SYNC $(date +%s%N)" >>"${SYNC_LOG}"; return "$(cat "${STUB_RC_FILE}")"; }
export -f sync_cycle
PUMP_FIFO="$(ldap_notify_fifo)"
[[ -p "${PUMP_FIFO}" ]] || mkfifo -m 600 "${PUMP_FIFO}"
# Stale bytes queued with no pump reading must never fire a phantom
# reconcile later: seed the fifo, drain, and prove silence.
exec {seed_w}<>"${PUMP_FIFO}"
printf '\n\n\n' >&"${seed_w}"
exec {seed_w}>&-
drain_notify_fifo "${PUMP_FIFO}"
( ldap_sync_pump ledger >>"${TEST_TMP}/pump.log" 2>&1 ) &
PUMP_PID=$!
sleep 1
if kill -0 "${PUMP_PID}" 2>/dev/null && (( $(wc -l <"${SYNC_LOG}") == 0 )); then
    ok "LDAP: stale notify bytes drained (no phantom reconcile)"
else
    bad "LDAP: phantom reconcile from stale bytes ($(wc -l <"${SYNC_LOG}") syncs)"
fi
# Hold the fifo read-write like the supervisor's pair does, then fire
# one change: exactly one reconcile.
exec {poke_w}<>"${PUMP_FIFO}"
printf '\n' >&"${poke_w}"
if wait_for_lines "${SYNC_LOG}" 1 10; then
    ok "LDAP: one notify wakes exactly one reconcile"
else
    bad "LDAP: no reconcile after one notify"
fi
# A burst queued atomically collapses into exactly one more reconcile
# (the pump drains everything queued behind the first byte).
printf '\n\n\n' >&"${poke_w}"
if wait_for_lines "${SYNC_LOG}" 2 10; then
    ok "LDAP: burst collapses into exactly one reconcile"
else
    bad "LDAP: burst did not collapse ($(wc -l <"${SYNC_LOG}") syncs, want 2)"
fi
sleep 1
if (( $(wc -l <"${SYNC_LOG}") == 2 )); then
    ok "LDAP: pump quiet afterwards (no spurious wakes, no polling)"
else
    bad "LDAP: pump kept reconciling ($(wc -l <"${SYNC_LOG}") syncs, want 2)"
fi
# A failed reconcile is loud but keeps serving: the next change event
# retries, and the pump never exits on a sync failure.
printf '1' >"${STUB_RC_FILE}"
printf '\n' >&"${poke_w}"
if wait_for_lines "${SYNC_LOG}" 3 10; then
    ok "LDAP: failed reconcile still counts the attempt (no silent skip)"
else
    bad "LDAP: failed reconcile attempt missing"
fi
sleep 0.5
if kill -0 "${PUMP_PID}" 2>/dev/null \
    && grep -q 'keeping previous state, will retry on next change event' "${TEST_TMP}/pump.log"; then
    ok "LDAP: failed reconcile warns loud and the pump keeps serving"
else
    bad "LDAP: pump died or stayed silent on reconcile failure"
fi
printf '0' >"${STUB_RC_FILE}"
printf '\n' >&"${poke_w}"
if wait_for_lines "${SYNC_LOG}" 4 10 \
    && grep -q 'LDAP sync ok (subscribed change event, scope ledger)' "${TEST_TMP}/pump.log"; then
    ok "LDAP: next change event retries and reconciles clean"
else
    bad "LDAP: no clean retry on the next change event"
fi
exec {poke_w}>&-
kill "${PUMP_PID}" 2>/dev/null || true
wait "${PUMP_PID}" 2>/dev/null || true

# --- dynamic: supervisor restarts a dead client loud ------------------
# Fake dxp4800-ldap-sync: first life pokes the notify fifo then dies
# (client-death injection); later lives persist a cookie marker and
# park healthy. Every spawn records its cookie-file path and content.
export FAKE_CLIENT_LOG="${TEST_TMP}/client-spawns.log"
: >"${FAKE_CLIENT_LOG}"
cat >"${FAKEBIN}/dxp4800-ldap-sync" <<'EOF'
#!/usr/bin/env bash
SCOPE=""; COOKIE=""; FIFOPATH=""
while (( $# > 0 )); do
    case "$1" in
        --scope-name) SCOPE="$2"; shift 2 ;;
        --cookie-file) COOKIE="$2"; shift 2 ;;
        --notify-fifo) FIFOPATH="$2"; shift 2 ;;
        *) shift ;;
    esac
done
echo "spawn scope=${SCOPE} cookie_file=${COOKIE} cookie_content=$(cat "${COOKIE}" 2>/dev/null || echo MISSING)" >>"${FAKE_CLIENT_LOG:?}"
SPAWNS="$(wc -l <"${FAKE_CLIENT_LOG:?}" | tr -d ' ')"
if (( SPAWNS == 1 )); then
    exec {w}>"${FIFOPATH}"
    printf '\n' >&"${w}"
    exec {w}>&-
    exit 3
fi
printf 'appended-by-spawn-%s;' "${SPAWNS}" >>"${COOKIE}"
sleep 30
EOF
chmod +x "${FAKEBIN}/dxp4800-ldap-sync"
SEED_COOKIE="seed-cookie-bytes"
printf '%s' "${SEED_COOKIE}" >"$(ldap_sync_cookie_file)"
: >"${SYNC_LOG}"
# setsid detaches the supervisor tree so the test can reap the whole
# group (supervisor plus pump plus fake client) with one group kill.
# Sourcing resets the script's own defaults (notably STATE_DIR), so
# the child re-exports the test environment AFTER sourcing and
# redefines the counting sync_cycle stub (source installs the real
# one). Inherited exports (PATH with the fake client first, log
# paths) survive sourcing untouched.
setsid bash -c "source '${SAMBA}'
export STATE_DIR='${STATE_DIR}' PEOPLE='${PEOPLE}' GROUPS_OU='${GROUPS_OU}' READER_DN='${READER_DN}' LDAP_READ_PASS='${LDAP_READ_PASS}' LDAP_URI='${LDAP_URI}' LDAP_TRUST_BUNDLE='${LDAP_TRUST_BUNDLE}'
sync_cycle() { echo \"SYNC \$(date +%s%N)\" >>\"${SYNC_LOG}\"; return \"\$(cat \"${STUB_RC_FILE}\")\"; }
export -f sync_cycle
supervise_ldap_sync >>'${TEST_TMP}/sup.log' 2>&1" &
sleep 0.5
SUP_PID="$(pgrep -f 'supervise_ldap_sync' | head -n 1 || true)"
SUP_PGID=""
if [[ -n "${SUP_PID}" ]]; then
    SUP_PGID="$(ps -o pgid= -p "${SUP_PID}" | tr -d ' ' || true)"
fi
if [[ -n "${SUP_PID}" && -n "${SUP_PGID}" ]]; then
    ok "LDAP: supervisor tree started detached (pid ${SUP_PID}, pgid ${SUP_PGID})"
else
    bad "LDAP: supervisor did not start (no detached process found)"
fi
if wait_for_lines "${FAKE_CLIENT_LOG}" 2 15; then
    ok "LDAP: dead client restarted (second spawn after the death event)"
else
    bad "LDAP: no client restart after the death (spawns: $(wc -l <"${FAKE_CLIENT_LOG}"))"
fi
WANT_COOKIE_FILE="$(ldap_sync_cookie_file)"
if grep -q "cookie_file=${WANT_COOKIE_FILE} " "${FAKE_CLIENT_LOG}" \
    && (( $(grep -c "cookie_file=${WANT_COOKIE_FILE} " "${FAKE_CLIENT_LOG}") == 2 )); then
    ok "LDAP: both spawns share one STATE_DIR cookie file (resume plumbing)"
else
    bad "LDAP: spawns disagree on the cookie file (log: $(cat "${FAKE_CLIENT_LOG}" 2>/dev/null))"
fi
if grep -q "cookie_content=${SEED_COOKIE}" "${FAKE_CLIENT_LOG}"; then
    ok "LDAP: seeded cookie content reaches the respawn (continuity)"
else
    bad "LDAP: respawn lost the seeded cookie (log: $(cat "${FAKE_CLIENT_LOG}" 2>/dev/null))"
fi
if (( $(grep -c "scope=ledger " "${FAKE_CLIENT_LOG}" || true) == 2 )); then
    ok "LDAP: both spawns subscribe the single ledger scope"
else
    bad "LDAP: spawns do not use the ledger scope (log: $(cat "${FAKE_CLIENT_LOG}" 2>/dev/null))"
fi
if wait_for_lines "${SYNC_LOG}" 1 10; then
    ok "LDAP: death-poke reconciled exactly once through the pump"
else
    bad "LDAP: death-poke never reconciled"
fi
sleep 2
if (( $(wc -l <"${FAKE_CLIENT_LOG}") == 2 )) && (( $(wc -l <"${SYNC_LOG}") == 1 )); then
    ok "LDAP: healthy pair parks quietly (no respin, no repoke, no polling)"
else
    bad "LDAP: healthy pair did not park (spawns: $(wc -l <"${FAKE_CLIENT_LOG}"), syncs: $(wc -l <"${SYNC_LOG}"))"
fi
if grep -q 'sync client died' "${TEST_TMP}/sup.log" \
    && grep -q 'respawning the pair in 1s (crash-loop backoff)' "${TEST_TMP}/sup.log"; then
    ok "LDAP: client death and backoff are loud in the supervisor log"
else
    bad "LDAP: supervisor death log missing (see ${TEST_TMP}/sup.log)"
fi
if grep -q "${SEED_COOKIE}appended-by-spawn-2;" "${WANT_COOKIE_FILE}"; then
    ok "LDAP: cookie file survives the restart and keeps client writes"
else
    bad "LDAP: cookie file lost content across the restart"
fi
if [[ -n "${SUP_PGID}" ]]; then
    kill -- -"${SUP_PGID}" 2>/dev/null || true
fi
sleep 1
if [[ -z "$(pgrep -f 'supervise_ldap_sync' || true)" ]] \
    && [[ -z "$(pgrep -f "${FAKEBIN}/dxp4800-ldap-sync" || true)" ]]; then
    ok "LDAP: supervisor tree reaped clean (no orphaned client or pump)"
else
    bad "LDAP: supervisor tree left orphans"
    pkill -f "${FAKEBIN}/dxp4800-ldap-sync" 2>/dev/null || true
fi
unset SUP_PID SUP_PGID WANT_COOKIE_FILE SEED_COOKIE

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

# (No request-trigger section: the resubscribe trigger FIFOs and
# request_ldap_sync were removed with the shell subscription —
# reconnect is the Rust client's own job. The supervisor test above
# plus `cargo test -p dxp4800-ldap-sync` and the CI smoke's
# client-kill/cookie-resume cells cover that path.)
# (End of LDAP section. The trigger-FIFO request path and the
# slapd introspection path were removed with the shell subscription:
# request_ldap_sync and smoke_slapd_read no longer exist.)

echo "polling-events: ${PASS} passed, ${FAIL} failed"
(( FAIL == 0 ))
