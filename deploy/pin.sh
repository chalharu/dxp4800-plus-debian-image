#!/usr/bin/env bash
# Release pin validation (sourced, never executed).
#
# The pin is the ONLY version input the deploy mechanism takes: three
# VAR=VALUE lines (IMAGE_VERSION / RELEASE_TAG / TARBALL_SHA256). The site
# keeps the pin FILE (its value); this library owns the FORMAT and its
# validation. Source it, then call pin_validate <file>:
#
#   source deploy/pin.sh
#   pin_validate "${PIN}"   # exports IMAGE_VERSION/RELEASE_TAG/TARBALL_SHA256
#
# IMAGE_VERSION tracks the upstream Release tag (v<IMAGE_VERSION>); the
# SHA is the Release's SHA256SUMS entry for the host tarball (filled by
# --refresh-pin, never invented). Renovate only bumps the version; the
# maintainer fills the SHA from the published Release before merging.
# Sourced twice is fine (idempotent). Fails closed on any shape drift.
# shellcheck disable=SC2034 # exported for the deploy mechanism
# shellcheck disable=SC2317 # library, sourced not executed: re-source returns here
if [[ "${DXP4800_PIN_SH_LOADED:-0}" -eq 1 ]]; then
    return 0 2>/dev/null || exit 0
fi
DXP4800_PIN_SH_LOADED=1

pin_validate() { # $1 = pin file; validates + exports the three vars
    local pin_file="$1"
    [[ -f "${pin_file}" ]] || { echo "error: pin file not found: ${pin_file}" >&2; return 2; }
    # shellcheck disable=SC1090
    source "${pin_file}"
    : "${IMAGE_VERSION:?IMAGE_VERSION missing in ${pin_file}}"
    : "${RELEASE_TAG:?RELEASE_TAG missing in ${pin_file}}"
    : "${TARBALL_SHA256:?TARBALL_SHA256 missing in ${pin_file}}"
    [[ "${IMAGE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] \
        || { echo "error: IMAGE_VERSION is not semver: ${IMAGE_VERSION}" >&2; return 2; }
    [[ "${RELEASE_TAG}" == "v${IMAGE_VERSION}" ]] \
        || { echo "error: RELEASE_TAG (${RELEASE_TAG}) must be v${IMAGE_VERSION}" >&2; return 2; }
    [[ "${TARBALL_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] \
        || { echo "error: TARBALL_SHA256 is not a 64-hex digest" >&2; return 2; }
    export IMAGE_VERSION RELEASE_TAG TARBALL_SHA256
}
