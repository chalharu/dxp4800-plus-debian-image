#!/usr/bin/env bash
# gate-expects.sh -- compute aggregate-gate expectations from the detector
# verdict and the event shape. NAS-8: the "which jobs should have run"
# decision lives here (locally unit-tested, including dispatch scoping),
# not inside GitHub expressions. Prints `scope=0/1` lines, one per scope
# the calling workflow gates.
#
# Usage:
#   gate-expects.sh --workflow app-images --event NAME
#     --detect-verify 0/1 --detect-publish 0/1 --detect-pebble 0/1
#     --detect-failed 0/1 --dispatch-app APPS...
#   gate-expects.sh --workflow ci --event NAME --ref REF
#     --detect-os 0/1 --detect-failed 0/1
#
# Scopes (the gate step maps each job to one):
#   app-images: static (always 1), mverify/mpublish (the 11-app matrix),
#     sverify/spublish (the samba legs + samba cells), pebble (the Pebble
#     ACME E2E). The m/s split exists because dispatch scopes the matrix
#     and the samba legs differently: a named dispatch legitimately skips
#     one side while the other runs. Pebble follows the same dispatch
#     scoping (only pebble-proven apps admit it).
#   ci: static (always 1), os (build/verify/QEMU), publish (tag release).
# A broken detector (or empty inputs) fails open: every scope expects 1.
set -euo pipefail

WORKFLOW=""; EVENT=""; REF=""
DET_V=""; DET_P=""; DET_O=""; DET_PEBBLE=""; DET_FAILED=""
DISPATCH_APP=""

# Apps whose publish bytes the Pebble E2E proves (it builds and issues
# through exactly these images). A dispatch of any other single app
# legitimately skips pebble; 'all' always admits it.
PEBBLE_APPS="lego ldap heimdal samba discovery"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --workflow) WORKFLOW="${2:?}"; shift 2 ;;
        --event) EVENT="${2:?}"; shift 2 ;;
        --ref) REF="${2:?}"; shift 2 ;;
        --detect-verify) DET_V="${2:?}"; shift 2 ;;
        --detect-publish) DET_P="${2:?}"; shift 2 ;;
        --detect-pebble) DET_PEBBLE="${2:?}"; shift 2 ;;
        --detect-os) DET_O="${2:?}"; shift 2 ;;
        --detect-failed) DET_FAILED="${2:?}"; shift 2 ;;
        --dispatch-app) DISPATCH_APP="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        --*) echo "error: unknown option '$1'" >&2; exit 2 ;;
        *) echo "error: unexpected operand '$1'" >&2; exit 2 ;;
    esac
done

[[ "${WORKFLOW}" == "app-images" || "${WORKFLOW}" == "ci" ]] \
    || { echo "error: --workflow must be app-images or ci" >&2; exit 2; }

fail_open() {
    case "${WORKFLOW}" in
        app-images) printf 'static=1\nmverify=1\nmpublish=1\nsverify=1\nspublish=1\npebble=1\n' ;;
        ci) printf 'static=1\nos=1\npublish=1\n' ;;
    esac
}

if [[ "${DET_FAILED}" == "1" || -z "${DET_FAILED}" ]]; then
    # No detector verdict (job failed, or the caller passed nothing):
    # expect everything so skipped jobs fail loud instead of passing.
    [[ -n "${DET_FAILED}" ]] || echo "gate-expects: no detector verdict (fail open)" >&2
    fail_open
    exit 0
fi

if [[ "${WORKFLOW}" == "ci" ]]; then
    [[ "${DET_O}" == "0" || "${DET_O}" == "1" ]] \
        || { echo "error: --detect-os must be 0/1" >&2; exit 2; }
    EXPECT_O="${DET_O}"
    EXPECT_P=0
    if [[ "${REF}" == refs/tags/v* && "${EXPECT_O}" == "1" ]]; then
        EXPECT_P=1
    fi
    printf 'static=1\nos=%s\npublish=%s\n' "${EXPECT_O}" "${EXPECT_P}"
    exit 0
fi

# app-images below.
[[ "${DET_V}" == "0" || "${DET_V}" == "1" ]] \
    || { echo "error: --detect-verify must be 0/1" >&2; exit 2; }
[[ "${DET_P}" == "0" || "${DET_P}" == "1" ]] \
    || { echo "error: --detect-publish must be 0/1" >&2; exit 2; }
[[ "${DET_PEBBLE}" == "0" || "${DET_PEBBLE}" == "1" ]] \
    || { echo "error: --detect-pebble must be 0/1" >&2; exit 2; }

pebble_admits() { # $1 = app -> 0/1: does this dispatch target need the E2E?
    local want="$1" a
    [[ "${want}" == "all" ]] && return 0
    for a in ${PEBBLE_APPS}; do
        [[ "${a}" == "${want}" ]] && return 0
    done
    return 1
}

# The matrix legs that the dispatch scope admits. Kept next to the
# workflow matrices by the static gate (MATRIX_SYNC below).
MATRIX_APPS="smart iscsi borg ldap heimdal lego discovery versitygw notify-gmail notify-line sni-divert"

matrix_admits() { # $1 = app -> 0/1: does the 11-app matrix run this app?
    local want="$1" a
    [[ "${want}" == "all" ]] && return 0
    for a in ${MATRIX_APPS}; do
        [[ "${a}" == "${want}" ]] && return 0
    done
    return 1
}

if [[ "${EVENT}" == "pull_request" ]]; then
    # Publish legs never run on PRs (event rule); expecting them there
    # would fail every app PR.
    printf 'static=1\nmverify=%s\nmpublish=0\nsverify=%s\nspublish=0\npebble=%s\n' "${DET_V}" "${DET_V}" "${DET_PEBBLE}"
elif [[ "${EVENT}" == "workflow_dispatch" ]]; then
    MV=0; MP=0; SV=0; SP=0; PEB=0
    if matrix_admits "${DISPATCH_APP}"; then
        MV="${DET_V}"; MP="${DET_P}"
    fi
    if [[ "${DISPATCH_APP}" == "all" || "${DISPATCH_APP}" == "samba" ]]; then
        SV="${DET_V}"; SP="${DET_P}"
    fi
    if pebble_admits "${DISPATCH_APP}"; then
        PEB="${DET_PEBBLE}"
    fi
    printf 'static=1\nmverify=%s\nmpublish=%s\nsverify=%s\nspublish=%s\npebble=%s\n' "${MV}" "${MP}" "${SV}" "${SP}" "${PEB}"
else
    # push to main (and any other event): publish what the detector said.
    printf 'static=1\nmverify=%s\nmpublish=%s\nsverify=%s\nspublish=%s\npebble=%s\n' "${DET_V}" "${DET_P}" "${DET_V}" "${DET_P}" "${DET_PEBBLE}"
fi
