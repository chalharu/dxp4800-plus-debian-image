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
# Self-cancel polling: the GitHub runner does not always deliver SIGTERM
# to a running step promptly when its run is superseded, so the wrapper
# can also watch its own run status and stop the child tree itself.
# Polling is enabled automatically when GH_TOKEN (or GITHUB_TOKEN),
# GITHUB_REPOSITORY and GITHUB_RUN_ID are all present, and skipped
# otherwise (plain trap behavior, e.g. local runs). Knobs:
#   CANCEL_POLL=1 forces polling on, =0/off forces it off;
#   CANCEL_POLL_INTERVAL=N seconds between polls (default 60);
#   CANCEL_POLL_CONSECUTIVE=N consecutive cancelled reads before killing
#     (default 2; a single or flapping read never kills);
#   CANCEL_STATUS_CMD="..." overrides the status probe for tests: it must
#     print "<status> <conclusion>" (e.g. "completed cancelled").
# Fail-safe by construction: only two consecutive "completed cancelled"
# reads kill; API errors, other statuses, or a missing token never kill.
# The kill reuses the SIGTERM trap path, so the exit code stays 143.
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
# every probe input is present (token, repo, run id); explicit 1 forces it
# on (and fails loud below if the token is missing), 0/off forces it off.
CANCEL_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
POLL_INTERVAL="${CANCEL_POLL_INTERVAL:-60}"
POLL_CONSECUTIVE="${CANCEL_POLL_CONSECUTIVE:-2}"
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
        # An explicit probe command is itself an opt-in (used by tests to
        # enable polling without a token).
        if [[ -n "${CANCEL_STATUS_CMD:-}" ]]; then
            POLL_ENABLED=1
        elif [[ -n "${CANCEL_TOKEN}" && -n "${GITHUB_REPOSITORY:-}" && -n "${GITHUB_RUN_ID:-}" ]]; then
            POLL_ENABLED=1
        fi
        ;;
    *)
        echo "error: CANCEL_POLL must be 1/0/on/off/yes/no/auto, got '${CANCEL_POLL}'" >&2
        exit 2
        ;;
esac
if [[ "${POLL_ENABLED}" == "1" && -z "${CANCEL_STATUS_CMD:-}" && -z "${CANCEL_TOKEN}" ]]; then
    echo "error: polling forced on but no GH_TOKEN/GITHUB_TOKEN is set" >&2
    exit 2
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

# cancel_observed: true iff our own run now reads "completed cancelled".
# Any probe failure (no network, bad token, unparseable reply) reads as
# not-cancelled: the poller only ever kills on positive evidence.
cancel_observed() {
    local out=""
    if [[ -n "${CANCEL_STATUS_CMD:-}" ]]; then
        out="$(bash -c "${CANCEL_STATUS_CMD}" 2>/dev/null)" || return 1
    else
        out="$(curl -fsSL --max-time 20 \
            -H "Authorization: Bearer ${CANCEL_TOKEN}" \
            -H "Accept: application/vnd.github+json" \
            "${GITHUB_API_URL:-https://api.github.com}/repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}" \
            2>/dev/null | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
print((d.get("status") or ""), (d.get("conclusion") or ""))' 2>/dev/null)" || return 1
    fi
    [[ "${out}" == "completed cancelled" ]]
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
            echo "run-with-cancel-kill: own run reads cancelled (${consecutive}x); stopping child group" >&2
            kill -TERM "${WRAPPER_PID}" 2>/dev/null || true
            exit 0
        fi
    done
}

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
