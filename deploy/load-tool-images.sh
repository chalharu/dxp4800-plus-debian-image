#!/usr/bin/env bash
# Tool image loader: podman-load the CI-built tool images and record receipts.
#
# Usage:
#   deploy/load-tool-images.sh --tar-dir DIR
#       [--receipt-dir DIR] [--apps-conf FILE] [--dry-run]
#
# The three tool images (smart/iscsi/borg) are built in this repo's CI and
# published as release tarballs (dxp4800-tool-<job>_<ver>.tar.gz); the
# deploy mechanism fetches them next to the host tarball and calls this
# loader. Runs standalone too (re-load after a manual fetch, or state check).
#
# Idempotent: loading the same tarball twice is a no-op content-wise, and
# receipts always describe the OBSERVED store state afterwards (present in
# `podman images` or not), never the attempt. Missing tarball: loud warning
# + skip (a previous receipt is left alone — the store may still hold an
# older :1). Load failure or image absent afterwards: loud warning +
# UNLOADED receipt and a nonzero exit — except the deploy keeps going
# anyway (the mechanism calls guarded): tool images are unrelated to boot
# success, but an unloaded state must stay visible, never silent.
#
# Enabled/disabled (site declaration, --apps-conf): the site declares each
# tool app enabled (1) or disabled (0) in ONE place, a KEY=VALUE file with
#   TOOL_SMART_ENABLED="1"
#   TOOL_ISCSI_ENABLED="1"
#   TOOL_BORG_ENABLED="1"
# (same declarative model as maintenance.conf: values, never secrets).
# No --apps-conf, or a missing file, means all enabled (behavior unchanged).
# A malformed value (anything but 0/1) fails closed (exit 2): a typo must
# never silently disable an app. The loader loads enabled apps only;
# disabled apps are SKIPPED and receipted status=disabled (distinct from
# the UNLOADED failure state), and do not affect the exit status.
#
# Receipts (default /persist/dxp4800-tool-images/<job>.receipt, shared
# across A/B slots like the @containers image store itself):
#   image= / status=loaded|unloaded|disabled / digest=<image Id or none> /
#   tarball=<source file or none> / timestamp=<UTC>
#
# Host builds are NOT a fallback: plain `podman build` needs netavark and
# netavark needs host nftables the thin image must not carry (the 2026-12-09
# hardware failure). Build in CI here, ship the tarballs, load them here.
#
# Test hook: DXP4800_PODMAN_BIN overrides the podman lookup; --receipt-dir
# redirects receipts — the static gate drives both against stubs.
set -euo pipefail

TAR_DIR=""; RECEIPT_DIR="/persist/dxp4800-tool-images"; APPS_CONF=""; DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar-dir) TAR_DIR="${2:?}"; shift 2 ;;
        --receipt-dir) RECEIPT_DIR="${2:?}"; shift 2 ;;
        --apps-conf) APPS_CONF="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR_DIR}" ]] || { echo "error: --tar-dir is required (directory holding dxp4800-tool-<job>_<ver>.tar.gz)" >&2; exit 2; }

JOBS="smart iscsi borg"

# Enabled map: default all enabled; --apps-conf declares per-app 0/1.
app_enabled() { # $1 = job; 0 = enabled, 1 = disabled
    local job="$1"
    local var val
    var="TOOL_$(printf '%s' "${job}" | tr '[:lower:]' '[:upper:]')_ENABLED"
    val=""
    if [[ -z "${APPS_CONF}" || ! -f "${APPS_CONF}" ]]; then
        return 0
    fi
    # shellcheck disable=SC1090
    source "${APPS_CONF}"
    eval "val=\${${var}:-1}"
    case "${val}" in
        1) return 0 ;;
        0) return 1 ;;
        *) echo "error: ${var} in ${APPS_CONF} must be 0 or 1 (got '${val}'); refusing a typo-disabled app" >&2; exit 2 ;;
    esac
}

PODMAN="podman"
if [[ -n "${DXP4800_PODMAN_BIN:-}" ]]; then
    PODMAN="${DXP4800_PODMAN_BIN}"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- dry-run plan (no loads, no receipts) ---"
    if [[ -n "${APPS_CONF}" && -f "${APPS_CONF}" ]]; then
        echo "  [dry-run] apps declarations from ${APPS_CONF}"
    elif [[ -n "${APPS_CONF}" ]]; then
        echo "  [dry-run] --apps-conf ${APPS_CONF} not found (all apps enabled)"
    else
        echo "  [dry-run] no --apps-conf (all apps enabled)"
    fi
    for job in ${JOBS}; do
        if app_enabled "${job}"; then
            echo "  [dry-run] load ${TAR_DIR}/dxp4800-tool-${job}_<ver>.tar.gz -> localhost/dxp4800-${job}:1 (${PODMAN} load)"
            echo "  [dry-run] verify ${PODMAN} image exists localhost/dxp4800-${job}:1 (inspect Id)"
            echo "  [dry-run] write ${RECEIPT_DIR}/${job}.receipt (status=loaded|unloaded)"
        else
            echo "  [dry-run] skip ${job} (disabled in ${APPS_CONF}; receipt status=disabled)"
        fi
    done
    echo "  [dry-run] exit nonzero iff any ENABLED image ends unloaded (the deploy calls guarded and continues loudly)"
    echo "--- end of plan ---"
    exit 0
fi

# Validate the declaration values up front (fail-closed before touching
# the store): sourcing happens per job above, so pre-check every var here.
if [[ -n "${APPS_CONF}" && -f "${APPS_CONF}" ]]; then
    # shellcheck disable=SC1090
    source "${APPS_CONF}"
    for job in ${JOBS}; do
        var="TOOL_$(printf '%s' "${job}" | tr '[:lower:]' '[:upper:]')_ENABLED"
        eval "val=\${${var}:-1}"
        case "${val}" in
            0|1) : ;;
            *) echo "error: ${var} in ${APPS_CONF} must be 0 or 1 (got '${val}'); refusing a typo-disabled app" >&2; exit 2 ;;
        esac
    done
fi

command -v "${PODMAN}" >/dev/null 2>&1 \
    || { echo "error: podman not found (${PODMAN}); tool images cannot load on a host without podman" >&2; exit 1; }
mkdir -p "${RECEIPT_DIR}"

ANY_UNLOADED=0
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

for job in ${JOBS}; do
    img="localhost/dxp4800-${job}:1"
    receipt_tmp="$(mktemp "${RECEIPT_DIR}/.${job}.receipt.XXXXXX")"
    if ! app_enabled "${job}"; then
        {
            printf 'image=%s\n' "${img}"
            printf 'status=disabled\n'
            printf 'digest=none\n'
            printf 'tarball=none\n'
            printf 'timestamp=%s\n' "${NOW}"
        } > "${receipt_tmp}"
        mv "${receipt_tmp}" "${RECEIPT_DIR}/${job}.receipt"
        echo "    skip: ${job} disabled (receipt: disabled)"
        continue
    fi
    # Exactly one tarball per job (the deploy workdir is version-scoped):
    # zero skips loudly, several fail closed (ambiguous version).
    matches=()
    while IFS= read -r f; do
        [[ -n "${f}" ]] && matches+=("${f}")
    done < <(compgen -G "${TAR_DIR}/dxp4800-tool-${job}_*.tar.gz" || true)
    tarball=""
    if [[ "${#matches[@]}" -eq 1 ]]; then
        tarball="${matches[0]}"
        echo "==> loading ${img} from ${tarball##*/}"
        if "${PODMAN}" load -i "${tarball}" >/dev/null 2>&1; then
            echo "    loaded ${img}"
        else
            echo "WARNING: podman load failed for ${tarball##*/} (${img} may be stale or absent)" >&2
        fi
    elif [[ "${#matches[@]}" -eq 0 ]]; then
        echo "WARNING: no tarball for ${job} in ${TAR_DIR} (expected dxp4800-tool-${job}_<ver>.tar.gz); leaving store as-is" >&2
    else
        echo "WARNING: several tarballs for ${job} in ${TAR_DIR} (ambiguous version, refusing all): ${matches[*]##*/}" >&2
    fi
    # Receipt the observed state, never the attempt.
    digest="none"; status="unloaded"
    if "${PODMAN}" image exists "${img}" >/dev/null 2>&1; then
        digest="$("${PODMAN}" image inspect --format '{{.Id}}' "${img}" 2>/dev/null || echo none)"
        status="loaded"
    fi
    {
        printf 'image=%s\n' "${img}"
        printf 'status=%s\n' "${status}"
        printf 'digest=%s\n' "${digest}"
        printf 'tarball=%s\n' "${tarball:-none}"
        printf 'timestamp=%s\n' "${NOW}"
    } > "${receipt_tmp}"
    mv "${receipt_tmp}" "${RECEIPT_DIR}/${job}.receipt"
    if [[ "${status}" == "loaded" ]]; then
        echo "    receipt: ${job} loaded (${digest})"
    else
        echo "WARNING: ${img} NOT in the image store after load (receipt: unloaded)" >&2
        ANY_UNLOADED=1
    fi
done

if [[ "${ANY_UNLOADED}" -ne 0 ]]; then
    echo "WARNING: one or more ENABLED tool images are unloaded (see receipts in ${RECEIPT_DIR}); boot is unaffected, reload and re-run this loader" >&2
    exit 1
fi
echo "tool images loaded: ${JOBS}"
