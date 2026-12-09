#!/usr/bin/env bash
# Build, smoke-test and save the tool images (smart/iscsi/borg).
#
# Usage:
#   tools/build-tool-images.sh [--version X.Y.Z[-suffix]] [--output-dir DIR]
#                              [--builder podman|docker] [--roundtrip] [--dry-run]
#
# The three Containerfiles live next to this script (tools/tool-images/);
# their shared base pin (base.pin) is the digest anchor. Tags stay the
# consumer contract (localhost/dxp4800-<job>:1). Each image is smoke-tested
# by running a harmless probe INSIDE the image (smartctl/borg --version,
# targetcli --version — never a daemon, never a network peer), then saved
# with `podman save` + deterministic gzip to
#   <output-dir>/dxp4800-tool-<job>_<version>.tar.gz
# plus a SHA256SUMS.tools covering exactly those three tarballs.
#
# The acceptance bar is "built" PLUS "the artifact loads and runs": with
# --roundtrip (CI sets it) the script removes the built images, reloads
# them from the just-written tarballs with `podman load`, and smokes the
# RELOADED images — so what is published is byte-for-byte what was proven.
# Without --roundtrip (local default) the built images stay loaded and the
# smoke runs on them; the tarballs are still the distribution payload.
#
# Host builds are NOT supported: plain `podman build` needs netavark, and
# netavark needs the host nftables the thin image deliberately lacks (the
# 2026-12-09 hardware failure). Build here (CI/dev machine) and ship the
# tarballs via the Release; the site loads them in deploy.sh.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
IMG_DIR="${SCRIPT_DIR}/tool-images"

VERSION=""
OUTPUT_DIR="${REPO_ROOT}/out"
BUILDER=""
ROUNDTRIP=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="${2:?}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
        --builder) BUILDER="${2:?}"; shift 2 ;;
        --roundtrip) ROUNDTRIP=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/builder/version.conf"
    : "${IMAGE_VERSION:?IMAGE_VERSION missing in builder/version.conf}"
    VERSION="${IMAGE_VERSION}"
fi
[[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] \
    || { echo "error: --version is not semver: ${VERSION}" >&2; exit 2; }

if [[ -z "${BUILDER}" ]]; then
    if command -v podman >/dev/null 2>&1; then
        BUILDER="podman"
    elif command -v docker >/dev/null 2>&1; then
        BUILDER="docker"
    else
        echo "error: neither podman nor docker found (one must build the images)" >&2
        exit 1
    fi
fi
case "${BUILDER}" in
    podman|docker) ;;
    *) echo "error: --builder must be podman or docker" >&2; exit 2 ;;
esac

JOBS="smart iscsi borg"

# smoke_probe <job> <image>: harmless in-image probe; fails loudly otherwise.
smoke_probe() {
    local job="$1" img="$2" out=""
    case "${job}" in
        smart) out="$("${BUILDER}" run --rm "${img}" --version 2>&1)" ;;
        borg)  out="$("${BUILDER}" run --rm "${img}" --version 2>&1)" ;;
        iscsi) out="$("${BUILDER}" run --rm "${img}" targetcli --version 2>&1)" ;;
    esac
    printf '%s\n' "${out}"
    case "${job}:${out}" in
        smart:*smartctl*) : ;;
        borg:*borg*) : ;;
        iscsi:*targetcli*) : ;;
        *) echo "error: smoke probe failed for ${img} (unexpected output above)" >&2; return 1 ;;
    esac
    echo "smoke OK: ${img}"
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- dry-run plan (no builds, no images touched) ---"
    for job in ${JOBS}; do
        echo "  [dry-run] ${BUILDER} build -t localhost/dxp4800-${job}:1 -f ${IMG_DIR}/dxp4800-${job}.Containerfile ${IMG_DIR}"
    done
    for job in ${JOBS}; do
        case "${job}" in
            smart) echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect smartctl)" ;;
            borg)  echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect borg)" ;;
            iscsi) echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 targetcli --version (expect targetcli)" ;;
        esac
    done
    if [[ "${ROUNDTRIP}" -eq 1 ]]; then
        echo "  [dry-run] save 3 tarballs, remove images, podman load + re-smoke the reloaded images"
    else
        echo "  [dry-run] save 3 tarballs (images stay loaded; pass --roundtrip for the load-back proof)"
    fi
    for job in ${JOBS}; do
        echo "  [dry-run] save ${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz + SHA256SUMS.tools"
    done
    echo "--- end of plan ---"
    exit 0
fi

# The FROM pins must agree with the shared base pin before anything builds
# (one digest in base.pin, every Containerfile carries exactly it).
# shellcheck disable=SC1091
source "${IMG_DIR}/base.pin"
: "${DEBIAN_IMAGE:?DEBIAN_IMAGE missing in tools/tool-images/base.pin}"
for job in ${JOBS}; do
    cf="${IMG_DIR}/dxp4800-${job}.Containerfile"
    [[ -f "${cf}" ]] || { echo "error: missing Containerfile: ${cf}" >&2; exit 1; }
    from_line="$(grep -E '^FROM ' "${cf}" | head -n 1)"
    [[ "${from_line}" == "FROM ${DEBIAN_IMAGE}" ]] \
        || { echo "error: ${cf} FROM does not match base.pin DEBIAN_IMAGE" >&2; exit 1; }
    echo "base pin OK: ${job} (${from_line#FROM })"
done

mkdir -p "${OUTPUT_DIR}"

for job in ${JOBS}; do
    img="localhost/dxp4800-${job}:1"
    echo "==> building ${img}"
    "${BUILDER}" build -t "${img}" -f "${IMG_DIR}/dxp4800-${job}.Containerfile" "${IMG_DIR}"
    smoke_probe "${job}" "${img}"
    tarball="${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz"
    echo "==> saving ${tarball}"
    # Deterministic gzip (-n: no timestamp/name) so rebuilds hash stable.
    "${BUILDER}" save "${img}" | gzip -9 -n > "${tarball}"
    [[ -s "${tarball}" ]] || { echo "error: save produced no output for ${img}" >&2; exit 1; }
done

if [[ "${ROUNDTRIP}" -eq 1 ]]; then
    # Prove the published artifact: drop the built images, reload from the
    # tarballs exactly as the site loader does, smoke the reloaded images.
    echo "==> roundtrip: reload every tarball and re-smoke"
    for job in ${JOBS}; do
        "${BUILDER}" rmi "localhost/dxp4800-${job}:1" >/dev/null
    done
    for job in ${JOBS}; do
        tarball="${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz"
        "${BUILDER}" load -i "${tarball}"
        smoke_probe "${job}" "localhost/dxp4800-${job}:1"
    done
fi

(cd "${OUTPUT_DIR}" && sha256sum dxp4800-tool-smart_*.tar.gz dxp4800-tool-iscsi_*.tar.gz dxp4800-tool-borg_*.tar.gz > SHA256SUMS.tools)
cat "${OUTPUT_DIR}/SHA256SUMS.tools"
echo "tool images ready in ${OUTPUT_DIR}"
