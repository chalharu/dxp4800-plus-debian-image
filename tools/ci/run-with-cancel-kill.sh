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

# Run the child as a process-group leader (setsid): one kill to -$CHILD
# reaches the harness, QEMU/podman, and any grandchildren, so no orphan
# survives even when the direct child ignores SIGTERM.
# Traps are installed BEFORE forking (CHILD starts empty and guarded), so
# a signal arriving in the fork window still runs the handler instead of
# killing the wrapper with default disposition and orphaning the child.
CHILD=""

# kill_group <signal>: signal every live member of the child group once.
kill_group() {
    [[ -n "${CHILD}" ]] || return 0
    kill "-${1}" -- "-${CHILD}" 2>/dev/null || true
}

# on_signal <INT|TERM>: forward, wait out the grace while the child is
# alive, then SIGKILL the group and reap. The sleeps are 1-second slices
# so a second signal still interrupts promptly.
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
    exit "${code}"
}

trap 'on_signal INT' INT
trap 'on_signal TERM' TERM

setsid "$@" &
CHILD=$!

wait "${CHILD}"
rc=$?
exit "${rc}"
