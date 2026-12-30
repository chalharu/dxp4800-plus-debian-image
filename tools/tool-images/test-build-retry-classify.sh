#!/usr/bin/env bash
# NAS-84 acceptance: builder-error classification.
# Injects recorded/fault-shaped builder outputs (including the app-images
# CI `layer not known` flake) and proves transient-vs-loud classification,
# bounded loud retry, and no silent retry.
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${HERE}/build-retry-classify.sh"

pass=0
fail=0
check() { # $1 desc, $2 want-prefix, $3 log-content
    local desc="$1" want="$2" content="$3" got log
    log="$(mktemp)"
    printf '%s\n' "${content}" >"${log}"
    got="$(classify_builder_error "${log}")"
    rm -f "${log}"
    if [[ "${got}" == "${want}"* ]]; then
        pass=$((pass + 1))
        echo "ok: ${desc} -> ${got}"
    else
        fail=$((fail + 1))
        echo "FAIL: ${desc}: got '${got}', want prefix '${want}'" >&2
    fi
}

# The CI flake shape (podman build, layer-store race).
check "layer not known is transient" "TRANSIENT:" \
    'STEP 7/9: COPY dxp4800-samba.sh /usr/local/sbin/dxp4800-samba
Error: layer not known'
# Storage lock contention is the same family.
check "storage lock is transient" "TRANSIENT:" \
    'Error: database is locked'
# Registry transport flakes retry.
check "TLS handshake timeout is transient" "TRANSIENT:" \
    'Error: TLS handshake timeout'
# Containerfile errors never retry.
check "bad Containerfile step is persistent" "PERSISTENT:" \
    'STEP 3/9: RUN apt-get install -y foo
error: build step exited with non-zero code: 100'
check "missing package is persistent" "PERSISTENT:" \
    'E: Unable to locate package inotify-tools'
# Unknown output fails loud without retry (never silently absorbed).
check "unclassified error is persistent" "PERSISTENT:" \
    'Error: something completely new happened (exit 125)'

# Bounded loud retry: a transient flake succeeds on the second attempt,
# and both attempts are visible (no silent retry).
flaky_log="$(mktemp)"
attempt_file="$(mktemp)"
printf '0' >"${attempt_file}"
flaky_build() {
    local n
    n="$(cat "${attempt_file}")"
    n=$((n + 1))
    printf '%s' "${n}" >"${attempt_file}"
    echo "build output attempt ${n}"
    if (( n < 2 )); then
        echo "Error: layer not known" >&2
        return 1
    fi
    return 0
}
out="$(run_with_classified_retry "${flaky_log}" 2 -- flaky_build 2>&1)"
if (( $(grep -cF 'attempt 1/2 failed: TRANSIENT' <<<"${out}" || true) > 0 )) \
    && (( $(grep -cF 'retrying (transient classification, attempt 2/2)' <<<"${out}" || true) > 0 )); then
    pass=$((pass + 1))
    echo "ok: transient flake retried loudly and visibly"
else
    fail=$((fail + 1))
    echo "FAIL: transient retry was not loud/visible: ${out}" >&2
fi
rm -f "${flaky_log}" "${attempt_file}"

# Persistent errors fail fast: exactly one attempt, no retry.
always_fail() { echo "E: Unable to locate package foo" >&2; return 1; }
n_calls="$(mktemp)"
printf '0' >"${n_calls}"
counted_fail() {
    local n
    n="$(cat "${n_calls}")"
    printf '%s' $((n + 1)) >"${n_calls}"
    always_fail
}
if run_with_classified_retry "$(mktemp)" 3 -- counted_fail >/dev/null 2>&1; then
    fail=$((fail + 1))
    echo "FAIL: persistent error unexpectedly succeeded" >&2
else
    if [[ "$(cat "${n_calls}")" == "1" ]]; then
        pass=$((pass + 1))
        echo "ok: persistent error failed fast with no retry (1 attempt)"
    else
        fail=$((fail + 1))
        echo "FAIL: persistent error retried $(cat "${n_calls}") times (want 1)" >&2
    fi
fi
rm -f "${n_calls}"

echo "classifier: ${pass} passed, ${fail} failed"
(( fail == 0 ))
