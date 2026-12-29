#!/usr/bin/env bash
# test-cancel-kill.sh -- unit tests for run-with-cancel-kill.sh.
#
# Hermetic and fast (no network, no QEMU): every case uses sleep/trap
# stand-ins for TERM-ignoring harnesses. Called by
# tests/run-static-checks.sh, so a wrapper regression fails the lint gate.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WRAP="${SCRIPT_DIR}/run-with-cancel-kill.sh"

PASS=0; FAIL=0
ok() { echo "ok   - $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL - $*"; FAIL=$((FAIL + 1)); }

# Unique per-run marker so pgrep can never match an unrelated process.
TAG="cancel-kill-probe-$$-${RANDOM}"

# --- 1. normal completion propagates the child exit code ---
rc=0; "${WRAP}" -- true || rc=$?
if [[ "${rc}" -eq 0 ]]; then ok "exit code 0 propagates"; else bad "exit 0 became ${rc}"; fi

rc=0; "${WRAP}" -- bash -c 'exit 42' || rc=$?
if [[ "${rc}" -eq 42 ]]; then ok "exit code 42 propagates"; else bad "exit 42 became ${rc}"; fi

rc=0; "${WRAP}" -- bash -c 'exit 7' || rc=$?
if [[ "${rc}" -eq 7 ]]; then ok "exit code 7 propagates"; else bad "exit 7 became ${rc}"; fi

# --- 2. SIGTERM kills a TERM-ignoring child promptly (no silent hang) ---
# Stand-in for QEMU: ignores SIGTERM, would sleep 300s without the SIGKILL
# escalation. The wrapper must reap it after ~grace seconds, not 300.
"${WRAP}" --kill-timeout 2 -- bash -c "trap '' TERM; exec -a '${TAG}-ignorer' sleep 300" &
WPID=$!
sleep 1 # let the child exec into sleep
START="${SECONDS}"
kill -TERM "${WPID}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 143 ]]; then
    ok "SIGTERM wrapper exits 143 (got ${rc})"
else
    bad "SIGTERM wrapper exit: want 143, got ${rc}"
fi
if [[ "${ELAPSED}" -lt 30 ]]; then
    ok "TERM-ignoring child reaped in ${ELAPSED}s (not 300s)"
else
    bad "TERM-ignoring child took ${ELAPSED}s to die"
fi
if pgrep -f "${TAG}-ignorer" >/dev/null 2>&1; then
    bad "ignorer process survived the wrapper"
    pkill -KILL -f "${TAG}-ignorer" 2>/dev/null || true
else
    ok "no ignorer process left behind"
fi

# --- 3. grandchildren die too (process-group kill, no orphans) ---
# Child spawns a TERM-ignoring grandchild with its own marker, then waits.
"${WRAP}" --kill-timeout 2 -- bash -c \
    "trap '' TERM; ( trap '' TERM; exec -a '${TAG}-grandchild' sleep 300 ) & wait" &
WPID=$!
sleep 1
kill -TERM "${WPID}"
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 143 ]]; then
    ok "group-kill wrapper exits 143 (got ${rc})"
else
    bad "group-kill wrapper exit: want 143, got ${rc}"
fi
sleep 1 # give init a beat to adopt anything we missed, then check
if pgrep -f "${TAG}-grandchild" >/dev/null 2>&1; then
    bad "grandchild process survived (orphan)"
    pkill -KILL -f "${TAG}-grandchild" 2>/dev/null || true
else
    ok "no grandchild (orphan) process left behind"
fi

# --- 4. misuse fails loud ---
rc=0; "${WRAP}" || rc=$?
if [[ "${rc}" -eq 2 ]]; then ok "missing -- fails with rc=2"; else bad "missing -- rc=${rc}"; fi

echo "== cancel polling: self-kill switch =="
# Probe fixtures live in per-run files (never one fixed path: parallel
# runs must not observe each other).
echo "completed cancelled" > "/tmp/poll-cancelled-${TAG}"
echo "in_progress null" > "/tmp/poll-healthy-${TAG}"

# --- 5. two consecutive cancelled reads kill a TERM-ignoring child ---
CANCEL_STATUS_CMD="cat /tmp/poll-cancelled-${TAG}" \
CANCEL_POLL_INTERVAL=1 \
    "${WRAP}" --kill-timeout 2 -- bash -c "trap '' TERM; exec -a '${TAG}-pollkill' sleep 300" &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 143 ]]; then
    ok "poll-triggered kill exits 143 (got ${rc})"
else
    bad "poll-triggered kill exit: want 143, got ${rc}"
fi
if [[ "${ELAPSED}" -lt 30 ]]; then
    ok "poll-triggered kill reaped child in ${ELAPSED}s"
else
    bad "poll-triggered kill took ${ELAPSED}s"
fi
if pgrep -f "${TAG}-pollkill" >/dev/null 2>&1; then
    bad "pollkill child survived the poll-triggered kill"
    pkill -KILL -f "${TAG}-pollkill" 2>/dev/null || true
else
    ok "no pollkill child left behind"
fi

# --- 6. a single cancelled read never kills (flapping probe) ---
printf '0\n' > "/tmp/poll-flap-n-${TAG}"
cat > "/tmp/poll-flap-${TAG}.sh" <<EOF
#!/usr/bin/env bash
n="\$(cat /tmp/poll-flap-n-${TAG})"
echo "\$((n + 1))" > "/tmp/poll-flap-n-${TAG}"
if [[ "\${n}" -lt 2 ]]; then echo "completed cancelled"; else echo "in_progress null"; fi
EOF
chmod +x "/tmp/poll-flap-${TAG}.sh"
# Pattern is cancelled, cancelled, healthy, ... with CONSECUTIVE=3 the
# third read resets the streak, so the 5s child must survive intact.
CANCEL_STATUS_CMD="/tmp/poll-flap-${TAG}.sh" \
CANCEL_POLL_INTERVAL=1 CANCEL_POLL_CONSECUTIVE=3 \
    "${WRAP}" -- sleep 5 &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 0 ]]; then
    ok "flapping probe never kills (rc=${rc})"
else
    bad "flapping probe killed or broke completion (rc=${rc})"
fi
if [[ "${ELAPSED}" -ge 4 && "${ELAPSED}" -lt 30 ]]; then
    ok "flapping child ran its full course (${ELAPSED}s)"
else
    bad "flapping child ran ${ELAPSED}s (want 4-30s)"
fi

# --- 7. a failing probe is fail-safe (never kills) ---
CANCEL_STATUS_CMD="exit 3" \
CANCEL_POLL_INTERVAL=1 \
    "${WRAP}" -- bash -c 'exit 5' &
WPID=$!
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 5 ]]; then
    ok "failing probe keeps normal completion (rc=${rc})"
else
    bad "failing probe broke completion (rc=${rc})"
fi

rm -f "/tmp/poll-cancelled-${TAG}" "/tmp/poll-healthy-${TAG}" \
    "/tmp/poll-flap-n-${TAG}" "/tmp/poll-flap-${TAG}.sh"

echo "PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
