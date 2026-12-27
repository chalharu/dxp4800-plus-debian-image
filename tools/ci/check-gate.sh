#!/usr/bin/env bash
# check-gate.sh -- decide the aggregate gate verdict from job results.
#
# NAS-8 gate方式: one stable required check per workflow. Each heavy job
# reports through its job-side `if` (driven by detect-changes.sh); this
# script verifies that every job the gate expected succeeded while every
# skipped job was legitimately skipped. Expectations come from
# gate-expects.sh (one `scope=0/1` per scope); scopes are caller-defined
# (`--expect` once per scope), so the matrix legs and the samba legs can
# carry different dispatch expectations.
#
# Usage:
#   check-gate.sh --expect <scope>=0/1 ... --result <scope>:<job>=<conclusion> ...
#
# Verdict:
#   success                      -> the job did its work (pass)
#   skipped + scope expected     -> UNJUSTIFIED skip (FAIL, loud)
#   skipped + scope not expected -> legitimate skip (pass)
#   failure/cancelled/* (other)  -> FAIL, whatever the scope
#   success + scope not expected -> over-run (pass with a note; coverage
#                                   only exceeds the requirement)
# No --expect at all, no --result at all, a result whose scope has no
# --expect, or a malformed operand is a FAIL (the gate must observe
# evidence, never assume it).
set -euo pipefail

declare -A EXPECTS=()
declare -a RESULTS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --expect)
            case "${2:?--expect needs a value}" in
                *=0|*=1)
                    scope="${2%%=*}"; want="${2#*=}"
                    [[ -n "${scope}" ]] || { echo "error: bad --expect value '$2'" >&2; exit 2; }
                    EXPECTS["${scope}"]="${want}" ;;
                *) echo "error: bad --expect value '$2' (want scope=0/1)" >&2; exit 2 ;;
            esac
            shift 2 ;;
        --result)
            RESULTS+=("${2:?--result needs a value}"); shift 2 ;;
        -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
        --*) echo "error: unknown option '$1'" >&2; exit 2 ;;
        *) echo "error: unexpected operand '$1'" >&2; exit 2 ;;
    esac
done

[[ "${#EXPECTS[@]}" -gt 0 ]] || { echo "gate: FAIL (no --expect given)" >&2; exit 1; }
[[ "${#RESULTS[@]}" -gt 0 ]] || { echo "gate: FAIL (no job results observed)" >&2; exit 1; }

FAIL=0; NOTES=()
for r in "${RESULTS[@]}"; do
    if ! [[ "${r}" == *:*=* ]]; then
        echo "gate: FAIL (malformed result '${r}': want scope:job=conclusion)" >&2
        FAIL=1; continue
    fi
    scope="${r%%:*}"; rest="${r#*:}"
    job="${rest%%=*}"; conclusion="${rest#*=}"
    [[ -n "${scope}" && -n "${job}" && -n "${conclusion}" ]] \
        || { echo "gate: FAIL (malformed result '${r}')" >&2; FAIL=1; continue; }
    if [[ -z "${EXPECTS[${scope}]+set}" ]]; then
        echo "gate: FAIL (${job}: scope '${scope}' has no expectation)" >&2
        FAIL=1; continue
    fi
    want="${EXPECTS[${scope}]}"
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
