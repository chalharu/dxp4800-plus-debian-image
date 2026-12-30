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
# runs must not observe each other). Our fake run id is 100 on branch-b
# in repo acme/repo; every fixture run carries a head_repository so the
# fork-collision guard is exercised too.
runs_json() { # $1 = extra run objects (or empty)
    printf '{"workflow_runs": [{"id": 100, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "acme/repo"}, "status": "in_progress", "conclusion": null}%s]}' "$1"
}
fork_run() { # $1 = newer run id
    printf '{"id": %s, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "mallory/fork"}, "status": "queued", "conclusion": null}' "$1"
}
own_run() { # $1 = id, $2 = status, $3 = conclusion-or-null
    printf '{"id": %s, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "acme/repo"}, "status": "%s", "conclusion": %s}' "$1" "$2" "$3"
}
runs_json '' > "/tmp/poll-current-${TAG}.json"
runs_json "$(printf ', %s' "$(own_run 101 queued null)")" \
    > "/tmp/poll-superseded-${TAG}.json"
runs_json "$(printf ', %s' "$(own_run 101 completed '"success"')")" \
    > "/tmp/poll-newer-done-${TAG}.json"
runs_json "$(printf ', %s' "$(fork_run 101)")" \
    > "/tmp/poll-fork-${TAG}.json"
printf '{"workflow_runs": [{"id": 100, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "acme/repo"}, "status": "completed", "conclusion": "cancelled"}]}' \
    > "/tmp/poll-self-cancelled-${TAG}.json"
echo "not json at all" > "/tmp/poll-broken-${TAG}.json"
POLL_ENV=(env GITHUB_RUN_ID=100 GITHUB_HEAD_REF=branch-b GITHUB_REPOSITORY=acme/repo
    CANCEL_WORKFLOW_PATH=.github/workflows/ci.yml CANCEL_POLL_INTERVAL=1)

# late_json <name> <file>: a probe that reads "current" once (so the
# start-of-job check passes and the child actually starts) and then serves
# <file> on every later poll (so the mid-run poller path is exercised,
# not the start refusal).
late_json() {
    printf '0\n' > "/tmp/poll-late-n-${TAG}-$1"
    {
        echo '#!/usr/bin/env bash'
        echo "n=\"\$(cat /tmp/poll-late-n-${TAG}-$1)\""
        echo "echo \"\$((n + 1))\" > /tmp/poll-late-n-${TAG}-$1"
        echo "if [[ \"\${n}\" -eq 0 ]]; then cat \"/tmp/poll-current-${TAG}.json\"; else cat \"$2\"; fi"
    } > "/tmp/poll-late-${TAG}-$1.sh"
    chmod +x "/tmp/poll-late-${TAG}-$1.sh"
}
late_json superseded "/tmp/poll-superseded-${TAG}.json"
late_json cancelled "/tmp/poll-self-cancelled-${TAG}.json"

# --- 5. a newer non-completed run kills a TERM-ignoring child ---
# (First read is current, so this proves the mid-run poller kill with
# process-group reap — not the start-of-job refusal.)
CANCEL_RUNS_JSON="/tmp/poll-late-${TAG}-superseded.sh" \
"${POLL_ENV[@]}" \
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

# --- 6. a flapping supersede read never kills (current, 2x, then healthy) ---
# The first read is current (so the start-of-job check passes), then the
# pattern is superseded, superseded, current, ... with CONSECUTIVE=3 the
# fourth read resets the streak, so the 5s child must survive intact.
printf '0\n' > "/tmp/poll-flap-n-${TAG}"
cat > "/tmp/poll-flap-${TAG}.sh" <<EOF
#!/usr/bin/env bash
n="\$(cat /tmp/poll-flap-n-${TAG})"
echo "\$((n + 1))" > "/tmp/poll-flap-n-${TAG}"
if [[ "\${n}" -eq 1 || "\${n}" -eq 2 ]]; then cat "/tmp/poll-superseded-${TAG}.json"; else cat "/tmp/poll-current-${TAG}.json"; fi
EOF
chmod +x "/tmp/poll-flap-${TAG}.sh"
CANCEL_RUNS_JSON="/tmp/poll-flap-${TAG}.sh" \
CANCEL_WORKFLOW_PATH=.github/workflows/ci.yml \
GITHUB_RUN_ID=100 GITHUB_HEAD_REF=branch-b GITHUB_REPOSITORY=acme/repo \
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

# --- 7. a newer but already-completed run never kills ---
CANCEL_RUNS_JSON="/tmp/poll-newer-done-${TAG}.json" \
"${POLL_ENV[@]}" \
    "${WRAP}" -- sleep 3 &
WPID=$!
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 0 ]]; then
    ok "completed newer run never kills (rc=${rc})"
else
    bad "completed newer run broke completion (rc=${rc})"
fi

# --- 8. our own cancelled status kills too (manual-cancel path) ---
# (First read is current, so this proves the mid-run poller kill on the
# manual-cancel verdict — not the start-of-job refusal.)
CANCEL_RUNS_JSON="/tmp/poll-late-${TAG}-cancelled.sh" \
"${POLL_ENV[@]}" \
    "${WRAP}" --kill-timeout 2 -- bash -c "trap '' TERM; exec -a '${TAG}-selfkill' sleep 300" &
WPID=$!
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 143 ]]; then
    ok "self-cancelled read kills with rc=143 (got ${rc})"
else
    bad "self-cancelled read exit: want 143, got ${rc}"
fi
if pgrep -f "${TAG}-selfkill" >/dev/null 2>&1; then
    bad "selfkill child survived"
    pkill -KILL -f "${TAG}-selfkill" 2>/dev/null || true
else
    ok "no selfkill child left behind"
fi

# --- 9. an unparseable probe payload is fail-safe (never kills) ---
# The child outlives several polls (interval 1s, sleep 3s): with the old
# `!= current` comparison the empty verdict killed it at ~2s (rc=143);
# with exact matching it completes normally (rc=5).
CANCEL_RUNS_JSON="/tmp/poll-broken-${TAG}.json" \
"${POLL_ENV[@]}" \
    "${WRAP}" -- bash -c 'sleep 3; exit 5' &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 5 ]]; then
    ok "broken payload keeps normal completion (rc=${rc})"
else
    bad "broken payload broke completion (rc=${rc})"
fi
if [[ "${ELAPSED}" -ge 2 ]]; then
    ok "broken-payload child outlived polls (${ELAPSED}s)"
else
    bad "broken-payload child died too fast (${ELAPSED}s; polls never ran?)"
fi

# --- 10. a missing probe file is fail-safe (never kills) ---
CANCEL_RUNS_JSON="/tmp/poll-missing-${TAG}.json" \
"${POLL_ENV[@]}" \
    "${WRAP}" -- bash -c 'sleep 3; exit 6' &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 6 ]]; then
    ok "missing probe file keeps normal completion (rc=${rc})"
else
    bad "missing probe file broke completion (rc=${rc})"
fi
if [[ "${ELAPSED}" -ge 2 ]]; then
    ok "missing-probe child outlived polls (${ELAPSED}s)"
else
    bad "missing-probe child died too fast (${ELAPSED}s; polls never ran?)"
fi

# --- 11. a same-branch fork run never kills (head-repository guard) ---
CANCEL_RUNS_JSON="/tmp/poll-fork-${TAG}.json" \
"${POLL_ENV[@]}" \
    "${WRAP}" -- bash -c 'sleep 3; exit 0' &
WPID=$!
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 0 ]]; then
    ok "fork-branch run never kills (rc=${rc})"
else
    bad "fork-branch run broke completion (rc=${rc})"
fi

# --- 12. NAS-47: a single positive read kills (no 2x streak needed) ---
# First read current (start check passes), then alternating
# superseded/current: with the default 1x verdict the first mid-run poll
# already kills (rc=143 in seconds); the old 2-consecutive default could
# never reach a streak here, so the child would run its full 30s and
# exit 0.
printf '0\n' > "/tmp/poll-alt-n-${TAG}"
{
    echo '#!/usr/bin/env bash'
    echo "n=\"\$(cat /tmp/poll-alt-n-${TAG})\""
    echo "echo \"\$((n + 1))\" > /tmp/poll-alt-n-${TAG}"
    echo "if [[ \"\${n}\" -eq 0 ]]; then cat \"/tmp/poll-current-${TAG}.json\"; elif (( n % 2 == 1 )); then cat \"/tmp/poll-superseded-${TAG}.json\"; else cat \"/tmp/poll-current-${TAG}.json\"; fi"
} > "/tmp/poll-alt-${TAG}.sh"
chmod +x "/tmp/poll-alt-${TAG}.sh"
CANCEL_RUNS_JSON="/tmp/poll-alt-${TAG}.sh" \
"${POLL_ENV[@]}" \
    "${WRAP}" --kill-timeout 2 -- bash -c "trap '' TERM; exec -a '${TAG}-altkill' sleep 30" &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 143 ]]; then
    ok "single positive read kills with the default (got ${rc})"
else
    bad "single-read kill exit: want 143, got ${rc}"
fi
if [[ "${ELAPSED}" -lt 20 ]]; then
    ok "single-read kill reaped child in ${ELAPSED}s (not the full 30s)"
else
    bad "single-read kill took ${ELAPSED}s"
fi
if pgrep -f "${TAG}-altkill" >/dev/null 2>&1; then
    bad "altkill child survived the single-read kill"
    pkill -KILL -f "${TAG}-altkill" 2>/dev/null || true
else
    ok "no altkill child left behind"
fi

# --- 13. NAS-47: an already-superseded run refuses to start the child ---
# The start-of-job probe fires before the first poll interval: with
# interval 60 the child (sleep 5, then exit 7) must never run — the
# wrapper exits 143 at once and the marker file never appears. Without
# the start check the child would complete first (rc=7).
rm -f "/tmp/poll-started-${TAG}.marker"
CANCEL_RUNS_JSON="/tmp/poll-superseded-${TAG}.json" \
GITHUB_RUN_ID=100 GITHUB_HEAD_REF=branch-b GITHUB_REPOSITORY=acme/repo \
CANCEL_WORKFLOW_PATH=.github/workflows/ci.yml CANCEL_POLL_INTERVAL=60 \
    "${WRAP}" -- bash -c "touch /tmp/poll-started-${TAG}.marker; sleep 5; exit 7" &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 143 ]]; then
    ok "superseded start refuses with rc=143 (got ${rc})"
else
    bad "superseded start exit: want 143, got ${rc}"
fi
if [[ ! -e "/tmp/poll-started-${TAG}.marker" ]]; then
    ok "superseded start never ran the child"
else
    bad "superseded start ran the child (marker exists)"
fi
if [[ "${ELAPSED}" -lt 5 ]]; then
    ok "superseded start refused in ${ELAPSED}s (no 60s poll wait, no 5s child)"
else
    bad "superseded start took ${ELAPSED}s"
fi

# --- 14. NAS-47: the start-of-job probe is fail-safe (broken payload starts) ---
# A broken probe at start reads as current: the child runs normally.
CANCEL_RUNS_JSON="/tmp/poll-broken-${TAG}.json" \
GITHUB_RUN_ID=100 GITHUB_HEAD_REF=branch-b GITHUB_REPOSITORY=acme/repo \
CANCEL_WORKFLOW_PATH=.github/workflows/ci.yml CANCEL_POLL_INTERVAL=60 \
    "${WRAP}" -- bash -c 'exit 9' &
WPID=$!
rc=0; wait "${WPID}" || rc=$?
if [[ "${rc}" -eq 9 ]]; then
    ok "broken start probe keeps normal completion (rc=${rc})"
else
    bad "broken start probe broke completion (rc=${rc})"
fi

# --- 15. NAS-81: the fork's OWN repo runs still self-cancel ---
# GITHUB_REPOSITORY is the run-owning repository: a run owned by the
# fork (its own Actions tab) matches the fork's newer same-branch runs
# and kills. Only base-repo-owned fork PR runs stay unmatchable.
printf '{"workflow_runs": [{"id": 100, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "mallory/fork"}, "status": "in_progress", "conclusion": null}, {"id": 101, "path": ".github/workflows/ci.yml", "head_branch": "branch-b", "head_repository": {"full_name": "mallory/fork"}, "status": "queued", "conclusion": null}]}' \
    > "/tmp/poll-ownfork-${TAG}.json"
CANCEL_RUNS_JSON="/tmp/poll-ownfork-${TAG}.json" \
GITHUB_RUN_ID=100 GITHUB_HEAD_REF=branch-b GITHUB_REPOSITORY=mallory/fork \
CANCEL_WORKFLOW_PATH=.github/workflows/ci.yml CANCEL_POLL_INTERVAL=1 \
    "${WRAP}" --kill-timeout 2 -- bash -c "trap '' TERM; exec -a '${TAG}-ownfork' sleep 300" &
WPID=$!
START="${SECONDS}"
rc=0; wait "${WPID}" || rc=$?
ELAPSED=$((SECONDS - START))
if [[ "${rc}" -eq 143 ]]; then
    ok "fork-owned run self-cancels on a newer fork run (got ${rc})"
else
    bad "fork-owned run self-cancel exit: want 143, got ${rc}"
fi
if [[ "${ELAPSED}" -lt 30 ]]; then
    ok "fork-owned self-cancel reaped child in ${ELAPSED}s"
else
    bad "fork-owned self-cancel took ${ELAPSED}s"
fi
if pgrep -f "${TAG}-ownfork" >/dev/null 2>&1; then
    bad "ownfork child survived"
    pkill -KILL -f "${TAG}-ownfork" 2>/dev/null || true
else
    ok "no ownfork child left behind"
fi

rm -f "/tmp/poll-current-${TAG}.json" "/tmp/poll-superseded-${TAG}.json" \
    "/tmp/poll-newer-done-${TAG}.json" "/tmp/poll-self-cancelled-${TAG}.json" \
    "/tmp/poll-broken-${TAG}.json" "/tmp/poll-fork-${TAG}.json" \
    "/tmp/poll-flap-n-${TAG}" "/tmp/poll-flap-${TAG}.sh" \
    "/tmp/poll-alt-n-${TAG}" "/tmp/poll-alt-${TAG}.sh" \
    "/tmp/poll-ownfork-${TAG}.json" "/tmp/poll-started-${TAG}.marker" \
    "/tmp/poll-late-${TAG}-superseded.sh" "/tmp/poll-late-n-${TAG}-superseded" \
    "/tmp/poll-late-${TAG}-cancelled.sh" "/tmp/poll-late-n-${TAG}-cancelled"

echo "PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
