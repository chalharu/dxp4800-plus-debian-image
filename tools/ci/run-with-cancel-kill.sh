#!/usr/bin/env bash
# run-with-cancel-kill.sh -- run a long CI step so a cancelled workflow run
# actually kills the child tree instead of leaving orphan processes.
#
# GitHub cancels a step by sending SIGTERM to the step shell. QEMU and some
# E2E harnesses ignore (or never observe) SIGTERM while polling, so without
# help the runner waits out the step and orphaned qemu-system-x86_64 /
# podman children keep burning CPU. This wrapper traps SIGINT/SIGTERM,
# forwards SIGTERM to the whole child process group, escalates to SIGKILL
# after a grace period, reaps the child, and exits 143 (SIGTERM) / 130
# (SIGINT) so the superseded run reports cancelled, never silently green.
#
# Usage: run-with-cancel-kill.sh [--kill-timeout SECS] -- cmd [args...]
#   The `--` separator is required. CANCEL_KILL_GRACE sets the default
#   grace (seconds) before SIGKILL; --kill-timeout overrides it for one
#   invocation. A normally completing child propagates its exit code
#   unchanged (0 stays 0, nonzero stays nonzero).
#
# Self-cancel polling: the GitHub runner does not reliably deliver
# SIGTERM to a running step when its run is superseded, and a superseded
# run's own status flips to cancelled only after its jobs settle — so the
# wrapper instead watches for a NEWER run of the same workflow on the same
# branch (which is exactly what supersedes this run) and stops the child
# tree itself, still reporting cancelled (exit 143).
# Polling is enabled automatically when GH_TOKEN (or GITHUB_TOKEN),
# GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_HEAD_REF and CANCEL_WORKFLOW_PATH
# (this workflow's own path, set once per workflow file) are all present,
# and skipped otherwise (plain trap behavior, e.g. local runs). Knobs:
#   CANCEL_POLL=1 forces polling on, =0/off forces it off;
#   CANCEL_POLL_INTERVAL=N seconds between polls (default 60);
#   CANCEL_POLL_CONSECUTIVE=N consecutive positive reads before killing
#     (default 1: a single positive read kills; raise to tolerate flapping
#     probes at the cost of slower reaction);
#   CANCEL_RUNS_JSON=/path/to/file overrides the API probe for tests: it
#     must contain a workflow-runs list payload ({"workflow_runs": [...]}),
#     or be an executable printing one (lets tests flap the answer).
# NAS-47: a poll kills on a single positive read by default (a superseded
# run stops ~1 poll interval after the newer run appears, not ~2), and the
# wrapper additionally probes once BEFORE starting the child: a job whose
# run is already superseded exits 143 immediately instead of beginning new
# work. Both paths kill only on the exact verdicts "superseded" or
# "cancelled" for our own run, or a newer non-completed run of the same
# workflow file on the same branch. API errors, other shapes, or missing
# inputs never kill. The kill reuses the SIGTERM trap path, so the exit
# code stays 143.
set -euo pipefail

GRACE="${CANCEL_KILL_GRACE:-10}"
if [[ "${1:-}" == "--kill-timeout" ]]; then
    GRACE="${2:?--kill-timeout needs a value in seconds}"
    shift 2
fi
[[ "${1:-}" == "--" ]] || {
    echo "error: usage: run-with-cancel-kill.sh [--kill-timeout SECS] -- cmd [args...]" >&2
    exit 2
}
shift
[[ "$#" -gt 0 ]] || {
    echo "error: no command given" >&2
    exit 2
}
[[ "${GRACE}" =~ ^[0-9]+$ ]] || {
    echo "error: grace must be a non-negative integer, got '${GRACE}'" >&2
    exit 2
}

# Self-cancel polling configuration. Auto mode enables polling only when
# every probe input is present (token, repo, run id, head branch, workflow
# path, or the test seam); explicit 1 forces it on (and fails loud below
# if the token is missing), 0/off forces it off.
CANCEL_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
CANCEL_REPO="${GITHUB_REPOSITORY:-}"
CANCEL_RUN_ID="${GITHUB_RUN_ID:-}"
CANCEL_BRANCH="${GITHUB_HEAD_REF:-}"
CANCEL_PATH="${CANCEL_WORKFLOW_PATH:-}"
POLL_INTERVAL="${CANCEL_POLL_INTERVAL:-60}"
POLL_CONSECUTIVE="${CANCEL_POLL_CONSECUTIVE:-1}"
[[ "${POLL_INTERVAL}" =~ ^[1-9][0-9]*$ ]] || {
    echo "error: CANCEL_POLL_INTERVAL must be a positive integer, got '${POLL_INTERVAL}'" >&2
    exit 2
}
[[ "${POLL_CONSECUTIVE}" =~ ^[1-9][0-9]*$ ]] || {
    echo "error: CANCEL_POLL_CONSECUTIVE must be a positive integer, got '${POLL_CONSECUTIVE}'" >&2
    exit 2
}
POLL_ENABLED=0
case "${CANCEL_POLL:-auto}" in
    1|on|yes) POLL_ENABLED=1 ;;
    0|off|no) POLL_ENABLED=0 ;;
    auto)
        # An explicit probe payload is itself an opt-in (used by tests to
        # enable polling without a token).
        if [[ -n "${CANCEL_RUNS_JSON:-}" ]]; then
            POLL_ENABLED=1
        elif [[ -n "${CANCEL_TOKEN}" && -n "${CANCEL_REPO}" && -n "${CANCEL_RUN_ID}" \
            && -n "${CANCEL_BRANCH}" && -n "${CANCEL_PATH}" ]]; then
            POLL_ENABLED=1
        fi
        ;;
    *)
        echo "error: CANCEL_POLL must be 1/0/on/off/yes/no/auto, got '${CANCEL_POLL}'" >&2
        exit 2
        ;;
esac
if [[ "${POLL_ENABLED}" == "1" ]]; then
    if [[ -z "${CANCEL_RUNS_JSON:-}" && -z "${CANCEL_TOKEN}" ]]; then
        echo "error: polling forced on but no GH_TOKEN/GITHUB_TOKEN is set" >&2
        exit 2
    fi
    if [[ -z "${CANCEL_RUNS_JSON:-}" && ( -z "${CANCEL_REPO}" || -z "${CANCEL_RUN_ID}" \
        || -z "${CANCEL_BRANCH}" || -z "${CANCEL_PATH}" ) ]]; then
        echo "error: polling forced on but repo/run/branch/workflow-path inputs are missing" >&2
        exit 2
    fi
fi
WRAPPER_PID=$$

# Run the child as a process-group leader (setsid): one kill to -$CHILD
# reaches the harness, QEMU/podman, and any grandchildren, so no orphan
# survives even when the direct child ignores SIGTERM.
# Traps are installed BEFORE forking (CHILD starts empty and guarded), so
# a signal arriving in the fork window still runs the handler instead of
# killing the wrapper with default disposition and orphaning the child.
CHILD=""

# kill_group <signal>: signal every live member of the child group once.
# shellcheck disable=SC2329 # invoked from on_signal, which runs via trap
kill_group() {
    [[ -n "${CHILD}" ]] || return 0
    kill "-${1}" -- "-${CHILD}" 2>/dev/null || true
}

# Poller handle: empty until the poller subshell below starts.
POLLER_PID=""

# shellcheck disable=SC2329 # invoked from on_signal and the normal path
stop_poller() {
    [[ -n "${POLLER_PID}" ]] || return 0
    kill "${POLLER_PID}" 2>/dev/null || true
    wait "${POLLER_PID}" 2>/dev/null || true
}

# on_signal <INT|TERM>: forward, wait out the grace while the child is
# alive, then SIGKILL the group and reap. The sleeps are 1-second slices
# so a second signal still interrupts promptly.
# shellcheck disable=SC2329 # invoked via the trap commands below
on_signal() {
    local sig="$1" waited=0 code
    if [[ "${sig}" == "INT" ]]; then code=130; else code=143; fi
    echo "run-with-cancel-kill: caught SIG${sig}; SIGTERM to process group ${CHILD}, SIGKILL after ${GRACE}s" >&2
    kill_group TERM
    while kill -0 -- "${CHILD}" 2>/dev/null && [[ "${waited}" -lt "${GRACE}" ]]; do
        sleep 1
        waited=$((waited + 1))
    done
    if kill -0 -- "${CHILD}" 2>/dev/null; then
        echo "run-with-cancel-kill: grace expired; SIGKILL to process group ${CHILD}" >&2
        kill_group KILL
    fi
    wait "${CHILD}" 2>/dev/null || true
    echo "run-with-cancel-kill: child group ${CHILD} reaped after SIG${sig}" >&2
    stop_poller
    exit "${code}"
}

trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

# cancel_observed: true iff this run is stale — either it reads cancelled
# itself, or a newer non-completed run of the same workflow file exists on
# the same head branch with the same head repository as GITHUB_REPOSITORY
# (the repository owning this run), which is exactly what supersedes this
# run. NAS-81: the head-repository comparison is deliberately against the
# run-owning repository, NOT against this run's own head repository (which
# would need an extra API read per poll). Consequence: a fork PR built in
# the BASE repository never matches the fork's newer same-branch runs, so
# fork-PR self-cancel stays disabled there — the fork's own repository
# runs still self-cancel (their GITHUB_REPOSITORY is the fork, and the
# fork's newer runs match). Same-named branches across unrelated forks
# can never cancel each other. Only the exact verdicts "superseded" or
# "cancelled" return true; any probe failure (no network, bad token,
# empty or unparseable reply, our own run missing from the list, an
# unexpected verdict string) reads as not-cancelled: the wrapper only ever
# kills on positive evidence.
cancel_observed() {
    local payload="" verdict=""
    if [[ -n "${CANCEL_RUNS_JSON:-}" ]]; then
        # An executable seam is run (lets tests flap the answer over
        # time); anything else is read as a fixed payload.
        if [[ -x "${CANCEL_RUNS_JSON}" ]]; then
            payload="$("${CANCEL_RUNS_JSON}" 2>/dev/null)" || return 1
        else
            payload="$(cat "${CANCEL_RUNS_JSON}" 2>/dev/null)" || return 1
        fi
    else
        payload="$(curl -fsSL --max-time 20 -G \
            --data-urlencode "event=pull_request" \
            --data-urlencode "branch=${CANCEL_BRANCH}" \
            --data-urlencode "per_page=20" \
            -H "Authorization: Bearer ${CANCEL_TOKEN}" \
            -H "Accept: application/vnd.github+json" \
            "${GITHUB_API_URL:-https://api.github.com}/repos/${CANCEL_REPO}/actions/runs" \
            2>/dev/null)" || return 1
    fi
    verdict="$(printf '%s' "${payload}" | python3 -c 'import json,sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
runs = data.get("workflow_runs") or []
me = [r for r in runs if str(r.get("id")) == sys.argv[1]]
if me and me[0].get("status") == "completed" and me[0].get("conclusion") == "cancelled":
    print("cancelled")
    sys.exit(0)
mine = [r for r in runs
        if r.get("path") == sys.argv[2] and r.get("head_branch") == sys.argv[3]
        and (r.get("head_repository") or {}).get("full_name") == sys.argv[4]]
newer = [r for r in mine
         if int(r.get("id") or 0) > int(sys.argv[1] or 0) and r.get("status") != "completed"]
print("superseded" if newer else "current")' \
        "${CANCEL_RUN_ID}" "${CANCEL_PATH}" "${CANCEL_BRANCH}" "${CANCEL_REPO}" 2>/dev/null)" || return 1
    [[ "${verdict}" == "superseded" || "${verdict}" == "cancelled" ]]
}

# shellcheck disable=SC2329 # runs as the background poller subshell below
cancel_poller() {
    trap - INT TERM
    set +e
    local consecutive=0
    while true; do
        sleep "${POLL_INTERVAL}" || exit 0
        kill -0 "${WRAPPER_PID}" 2>/dev/null || exit 0
        if cancel_observed; then
            consecutive=$((consecutive + 1))
        else
            consecutive=0
        fi
        if [[ "${consecutive}" -ge "${POLL_CONSECUTIVE}" ]]; then
            echo "run-with-cancel-kill: superseded run detected (${consecutive}x); stopping child group" >&2
            kill -TERM "${WRAPPER_PID}" 2>/dev/null || true
            exit 0
        fi
    done
}

# NAS-47: probe once BEFORE starting the child. A job whose run is already
# superseded (or cancelled) at step start exits 143 immediately instead of
# beginning new work — this is what keeps a stale run's LATER jobs from
# starting after a newer run appears. cancel_observed is fail-safe: a
# probe failure (or polling disabled) reads as current, so a healthy run
# always starts its child.
if [[ "${POLL_ENABLED}" == "1" ]]; then
    if cancel_observed; then
        echo "run-with-cancel-kill: run is already superseded/cancelled; refusing to start child" >&2
        exit 143
    fi
fi

setsid "$@" &
CHILD=$!

# Start the self-cancel poller when opted in (or auto-enabled with a
# token). The poller reuses the SIGTERM trap path, so a poll-triggered
# kill exits 143 exactly like a runner-delivered one.
if [[ "${POLL_ENABLED}" == "1" ]]; then
    echo "run-with-cancel-kill: polling own run status every ${POLL_INTERVAL}s (kill after ${POLL_CONSECUTIVE}x cancelled)" >&2
    cancel_poller &
    POLLER_PID=$!
fi

wait "${CHILD}"
rc=$?
stop_poller
exit "${rc}"
