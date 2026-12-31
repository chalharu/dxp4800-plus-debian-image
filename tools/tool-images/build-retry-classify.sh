#!/usr/bin/env bash
# NAS-84: builder error classification for `podman/docker build`.
#
# Root cause of the app-images CI `layer not known` flake: the builder's
# local layer store raced the build (parallel matrix legs sharing one
# storage, or a layer GC/prune interleaving with the build), so a layer
# the build just referenced is momentarily unresolvable. The failing step
# then passed on a plain re-run with no code change — the classic shape
# of a transient store race, not a bad Containerfile. Retrying such a
# failure blindly (or silently) would hide a real defect, so this file
# classifies every build failure instead:
#
#   - transient (bounded retry, LOUD: each attempt is logged) — the
#     store-race family: `layer not known`, overlay lock contention,
#     registry transport flakes.
#   - persistent (loud fail, no retry) — everything else, notably
#     Containerfile/dependency errors that a retry could never fix.
#
# Silent retry is forbidden: callers log the classification and the
# attempt count, and the full build log is preserved on final failure.
# shellcheck disable=SC2317

# classify_builder_error <log-file>: print TRANSIENT:<reason> or
# PERSISTENT:<reason> for the recorded builder output.
classify_builder_error() {
    local log_file="${1:?usage: classify_builder_error <log-file>}"
    local blob=""
    blob="$(tail -n 80 "${log_file}" 2>/dev/null || true)"
    # Transient: the builder's layer-store race family. `layer not known`
    # is podman's message when a referenced layer vanishes from local
    # storage mid-build (parallel builds sharing one store, or a
    # concurrent prune/GC); the content is fine, so a fresh attempt
    # re-resolves it. Same for overlay/storage lock contention and
    # registry transport flakes.
    if (( $(grep -cE 'layer not known' <<<"${blob}" || true) > 0 )); then
        printf 'TRANSIENT:layer-store race (layer not known)\n'
        return 0
    fi
    if (( $(grep -ciE 'storage (is |.*)locked|database is locked|layer .* locked|overlay.* (busy|locked)|device or resource busy.*layer' <<<"${blob}" || true) > 0 )); then
        printf 'TRANSIENT:storage lock contention\n'
        return 0
    fi
    if (( $(grep -ciE 'TLS handshake timeout|connection reset by peer|unexpected EOF|proxyconnect tcp|dial tcp.*(timeout|refused)|net/http: request canceled|error retrieving blob|manifest unknown.*retry|too many requests' <<<"${blob}" || true) > 0 )); then
        printf 'TRANSIENT:registry transport flake\n'
        return 0
    fi
    # Persistent: Containerfile and dependency errors a retry cannot fix.
    # Matched for the log line only (the caller still fails loud either
    # way); listed here so the loud message names the evidence.
    if (( $(grep -ciE 'no such file|not found|failed to compute cache key|non-zero code|E: (Unable|Version)|Unable to locate package|GPG error|unauthorized|authentication required|denied.*requested access|invalid reference format|FROM.*not found' <<<"${blob}" || true) > 0 )); then
        printf 'PERSISTENT:containerfile/dependency error (retry cannot fix)\n'
        return 0
    fi
    # Unknown: fail loud without retry. An unclassified error must never
    # be absorbed into a silent-retry bucket.
    printf 'PERSISTENT:unclassified builder error (no retry without a classification)\n'
    return 0
}

# run_with_classified_retry <log-file> <max-attempts> -- <cmd...>:
# run the build, retrying ONLY transient classifications, loudly.
run_with_classified_retry() {
    local log_file="${1:?}" max_attempts="${2:?}"
    shift 2
    [[ "${1:-}" == "--" ]] && shift
    local attempt=1 verdict
    while (( attempt <= max_attempts )); do
        : >"${log_file}" 2>/dev/null || true
        if "$@" >>"${log_file}" 2>&1; then
            (( attempt > 1 )) && echo "build succeeded on attempt ${attempt}/${max_attempts} (earlier attempts were classified-transient; see ${log_file})"
            return 0
        fi
        verdict="$(classify_builder_error "${log_file}")"
        echo "build attempt ${attempt}/${max_attempts} failed: ${verdict}"
        if [[ "${verdict}" == TRANSIENT:* && "${attempt}" -lt "${max_attempts}" ]]; then
            attempt=$((attempt + 1))
            echo "retrying (transient classification, attempt ${attempt}/${max_attempts})"
            continue
        fi
        echo "error: build failed (${verdict}); full log above/preserved at ${log_file}" >&2
        return 1
    done
    echo "error: build failed after ${max_attempts} attempts (see ${log_file})" >&2
    return 1
}
