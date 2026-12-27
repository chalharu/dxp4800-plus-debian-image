#!/usr/bin/env bash
# CI-only DNS-01 exec provider for the Pebble E2E (review-3).
#
# lego calls this script (EXEC_PATH) as:
#   present <fqdn-with-trailing-dot> <txt-value>
#   cleanup <fqdn-with-trailing-dot> <txt-value>
# and it programs the throwaway pebble-challtestsrv via its
# (unauthenticated) management API. The API is reachable only inside
# the isolated E2E pod (no published ports) — never from site.yaml:
# EXEC_PATH is a lego-native variable the generator never renders
# (not a declared param), so the production declaration cannot
# enable this path (converge negative cells prove unknown test
# knobs fail closed).
#
# CNAME-delegation cell: names listed in E2E_CNAME_FROM (space
# separated, no trailing dot) are answered by challtestsrv with a
# CNAME to E2E_CNAME_TARGET; the TXT is then placed at the target
# (mirrors the production CNAME-delegation token shape). All other
# names get the TXT placed directly.
set -euo pipefail

API="${CHALLTESTSRV_URL:-http://127.0.0.1:8055}"
action="${1:?usage: $0 present|cleanup <fqdn> [value]}"
fqdn="${2:?usage: $0 present|cleanup <fqdn> [value]}"
value="${3:-}"

with_dot() { # $1 = name -> name with exactly one trailing dot
    local n="$1"
    n="${n%.}"
    printf '%s.\n' "${n}"
}

target="$(with_dot "${fqdn}")"
if [[ -n "${E2E_CNAME_FROM:-}" && -n "${E2E_CNAME_TARGET:-}" ]]; then
    bare="${fqdn%.}"
    # shellcheck disable=SC2086
    for _n in ${E2E_CNAME_FROM}; do
        if [[ "${bare}" == "${_n}" ]]; then
            target="$(with_dot "${E2E_CNAME_TARGET}")"
        fi
    done
fi

case "${action}" in
    present)
        [[ -n "${value}" ]] || { echo "present needs a value" >&2; exit 2; }
        # CI-only wrong-TXT negatives: E2E_CORRUPT=1 poisons every name
        # (the PN cell); E2E_CORRUPT_NAMES (space-separated bare names,
        # no trailing dot) poisons only the listed names so a sibling
        # service with honest names still issues (the isolation cell).
        _corrupt=0
        if [[ "${E2E_CORRUPT:-0}" == "1" ]]; then
            _corrupt=1
        elif [[ -n "${E2E_CORRUPT_NAMES:-}" ]]; then
            _bare="${fqdn%.}"
            # shellcheck disable=SC2086
            for _n in ${E2E_CORRUPT_NAMES}; do
                if [[ "${_bare}" == "${_n}" ]]; then _corrupt=1; fi
            done
        fi
        if (( _corrupt == 1 )); then
            # Post a value Pebble will reject, proving loud issuance
            # failure (never silent).
            value="${value}-corrupt"
        fi
        curl -sS -m 15 -X POST --data "{\"host\":\"${target}\", \"value\":\"${value}\"}" \
            "${API}/set-txt" >/dev/null \
            || { echo "set-txt failed for ${target}" >&2; exit 1; }
        ;;
    cleanup)
        curl -sS -m 15 -X POST --data "{\"host\":\"${target}\"}" \
            "${API}/clear-txt" >/dev/null \
            || { echo "clear-txt failed for ${target}" >&2; exit 1; }
        ;;
    *)
        echo "usage: $0 present|cleanup <fqdn> [value]" >&2
        exit 2
        ;;
esac
