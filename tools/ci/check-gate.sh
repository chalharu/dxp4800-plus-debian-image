#!/usr/bin/env bash
# check-gate.sh -- decide the aggregate gate verdict from job results.
#
# NAS-8 gate方式: one stable required check (`gate`) per workflow. Each
# heavy job reports through its job-side `if` (driven by
# detect-changes.sh); this script verifies that every job that should
# have run succeeded and every skip was legitimate.
#
# Usage:
#   check-gate.sh --expect verify=0/1 --expect publish=0/1 --expect os=0/1
#                 --result <scope>:<job>=<conclusion> ...
#
# Scopes: static (always runs: lint), verify, publish, os. Conclusions
# are GitHub job conclusions: success, skipped, failure, cancelled, ...
#
# Verdict:
#   success                      -> the job did its work (pass)
#   skipped + scope expected     -> UNJUSTIFIED skip (FAIL, loud)
#   skipped + scope not expected -> legitimate skip (pass)
#   failure/cancelled/* (other)  -> FAIL, whatever the scope
#   success + scope not expected -> over-run (pass with a note; coverage
#                                   only exceeds the requirement)
# No --result at all, a malformed operand, or a missing --expect is a
# FAIL (the gate must observe evidence, never assume it).
set -euo pipefail

EXPECT_VERIFY=""; EXPECT_PUBLISH=""; EXPECT_OS=""
declare -a RESULTS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --expect)
            case "${2:?--expect needs a value}" in
                verify=0|verify=1) EXPECT_VERIFY="${2#verify=}" ;;
                publish=0|publish=1) EXPECT_PUBLISH="${2#publish=}" ;;
                os=0|os=1) EXPECT_OS="${2#os=}" ;;
                *) echo "error: bad --expect value '$2' (want verify/publish/os =0/1)" >&2; exit 2 ;;
            esac
            shift 2 ;;
        --result)
            RESULTS+=("${2:?--result needs a value}"); shift 2 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        --*) echo "error: unknown option '$1'" >&2; exit 2 ;;
        *) echo "error: unexpected operand '$1'" >&2; exit 2 ;;
    esac
done

[[ -n "${EXPECT_VERIFY}" ]] || { echo "error: --expect verify=0/1 is required" >&2; exit 2; }
[[ -n "${EXPECT_PUBLISH}" ]] || { echo "error: --expect publish=0/1 is required" >&2; exit 2; }
[[ -n "${EXPECT_OS}" ]] || { echo "error: --expect os=0/1 is required" >&2; exit 2; }
[[ "${#RESULTS[@]}" -gt 0 ]] || { echo "gate: FAIL (no job results observed)" >&2; exit 1; }

scope_expected() { # $1 = scope -> 0/1
    case "$1" in
        static) printf '1' ;;
        verify) printf '%s' "${EXPECT_VERIFY}" ;;
        publish) printf '%s' "${EXPECT_PUBLISH}" ;;
        os) printf '%s' "${EXPECT_OS}" ;;
        *) printf '?' ;;
    esac
}

FAIL=0; NOTES=()
for r in "${RESULTS[@]}"; do
    # shellcheck disable=SC2162
    if ! [[ "${r}" == *:*=* ]]; then
        echo "gate: FAIL (malformed result '${r}': want scope:job=conclusion)" >&2
        FAIL=1; continue
    fi
    scope="${r%%:*}"; rest="${r#*:}"
    job="${rest%%=*}"; conclusion="${rest#*=}"
    [[ -n "${scope}" && -n "${job}" && -n "${conclusion}" ]] \
        || { echo "gate: FAIL (malformed result '${r}')" >&2; FAIL=1; continue; }
    want="$(scope_expected "${scope}")"
    if [[ "${want}" == "?" ]]; then
        echo "gate: FAIL (${job}: unknown scope '${scope}')" >&2
        FAIL=1; continue
    fi
    case "${conclusion}" in
        success)
            if [[ "${want}" == "1" ]]; then
                echo "gate: ok ${job} (${scope} expected, success)"
            else
                echo "gate: ok ${job} (${scope} not expected, over-run success)"
                NOTES+=("${job} ran without being required")
            fi ;;
        skipped)
            if [[ "${want}" == "1" ]]; then
                echo "gate: FAIL ${job} (${scope} expected but skipped: unjustified skip)" >&2
                FAIL=1
            else
                echo "gate: ok ${job} (${scope} not expected, legitimately skipped)"
            fi ;;
        failure|cancelled|timed_out|action_required|stale)
            echo "gate: FAIL ${job} (${scope} conclusion=${conclusion})" >&2
            FAIL=1 ;;
        *)
            echo "gate: FAIL ${job} (${scope} unknown conclusion '${conclusion}')" >&2
            FAIL=1 ;;
    esac
done

if [[ "${FAIL}" -ne 0 ]]; then
    echo "gate: FAIL" >&2
    exit 1
fi
if [[ "${#NOTES[@]}" -gt 0 ]]; then
    printf 'gate: PASS (notes: %s)\n' "${NOTES[*]}"
else
    echo "gate: PASS"
fi
