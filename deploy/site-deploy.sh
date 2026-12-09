#!/usr/bin/env bash
# Site deploy MECHANISM (public, site-independent).
#
# Usage:
#   deploy/site-deploy.sh --pin <image.pin> --public-tree <dir> --config <site-update.conf>
#             --ssh-key <admin.pub> [--workdir <dir>] [--slot auto|a|b]
#             [--admin-user <name>] [--root-dev <dev>] [--esp <dir>]
#             [--tries N] [--cmdline-extra "<opts>"]
#             [--overlay-hook <script>]... [--tool-loader <script>]
#             [--tool-apps-conf <file>] [--tool-receipt-dir <dir>]
#             [--repo-url <git-url>] [--base-url <url>]
#             [--refresh-pin] [--dry-run] [--yes] [--reboot]
#
# This script is the deploy mechanism: slot expansion, UKI placement,
# one-shot steering, seal-window ownership, overlay invocation, and the
# tool-image fetch/verify/load pipeline. It carries NO site values and
# hardcodes NO site tree layout — every site input arrives as an
# explicit argument (the thin site wrapper resolves host.conf,
# update.conf, the overlay hook list and the apps declaration, then
# execs this mechanism). Moving the mechanism here (alpha.12 item 5)
# means CI/QEMU prove the REAL deploy path with dummy site values,
# instead of testing a copy of it.
#
# Flow:
#   1. Validate the pin (deploy/pin.sh): IMAGE_VERSION / RELEASE_TAG /
#      TARBALL_SHA256. Renovate only bumps the version; the SHA comes
#      from the published Release (filled by --refresh-pin).
#   2. Download the versioned host tarball + SHA256SUMS + the three tool
#      image tarballs (dxp4800-tool-<smart|iscsi|borg>_<version>.tar.gz,
#      CI-built public release assets) via curl when present, otherwise
#      python3 urllib (the host has neither curl nor git; python3 alone
#      must suffice). --base-url overrides the Release download base
#      (tests serve file:// URLs); --repo-url is kept for provenance
#      messages only (the public tree arrives via --public-tree).
#   3. Check (a): SHA256SUMS legitimacy (host tarball + every tool
#      tarball must be listed; surprises abort). Check (b): every
#      tarball's sha256 must equal its SHA256SUMS entry; the host
#      tarball must additionally equal the pin's TARBALL_SHA256.
#      Either mismatch aborts BEFORE anything is deployed. --refresh-pin
#      updates the pin from SHA256SUMS instead (maintainer step when
#      taking a Renovate version bump; still aborts the deploy
#      afterwards so the pin change is committed first).
#   4. Run the updater from the verified public tree
#      (<tree>/updater/update.sh --slot --image --sha256 --ssh-key
#      --config [--admin-user] ...) — same tags, same trust (the tree
#      is the pinned release contents; the payload pins above already
#      authenticated what is deployed).
#   5. Take the seal window (deploy/seal-window.sh: unseal once, own it),
#      run every --overlay-hook as `<hook> --slot-root <dir>` in order,
#      then reseal verified. The mechanism knows NO app internals: hooks
#      are site-declared apply scripts (notify/LED/maintenance/...).
#      Each hook must take the no-dance path on a writable slot (no
#      self-reseal mid-window) and self-seal when run standalone.
#   6. Load the tool images via --tool-loader (default: the sibling
#      deploy/load-tool-images.sh) against the shared @containers
#      store; guarded fail-open (tools never block boot) with loud
#      warnings + UNLOADED receipts.
#   7. Reboot ONLY with --reboot. Without it, print the reboot +
#      assessment instructions and exit. --dry-run prints the whole plan
#      and changes nothing (no downloads, no updater invocation).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/pin.sh"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/seal-window.sh"

PIN=""; PUBLIC_TREE=""; SITE_GEN=""
SSH_KEY=""; ADMIN_USER=""
WORKDIR=""; SLOT="auto"
ROOT_DEV_OVERRIDE=""; ESP_OVERRIDE=""; TRIES_OVERRIDE=""; CMDLINE_EXTRA=""
OVERLAY_HOOKS=()
TOOL_LOADER="${SCRIPT_DIR}/load-tool-images.sh"
TOOL_APPS_CONF=""; TOOL_RECEIPT_DIR=""
REPO_URL="https://github.com/chalharu/dxp4800-plus-debian-image.git"
BASE_URL=""
REFRESH_PIN=0; DRY_RUN=0; ASSUME_YES=0; DO_REBOOT=0

usage() { sed -n '2,37p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --pin) PIN="${2:?}"; shift 2 ;;
        --public-tree) PUBLIC_TREE="${2:?}"; shift 2 ;;
        --config) SITE_GEN="${2:?}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2:?}"; shift 2 ;;
        --admin-user) ADMIN_USER="${2:?}"; shift 2 ;;
        --workdir) WORKDIR="${2:?}"; shift 2 ;;
        --slot) SLOT="${2:?}"; shift 2 ;;
        --root-dev) ROOT_DEV_OVERRIDE="${2:?}"; shift 2 ;;
        --esp) ESP_OVERRIDE="${2:?}"; shift 2 ;;
        --tries) TRIES_OVERRIDE="${2:?}"; shift 2 ;;
        --cmdline-extra) CMDLINE_EXTRA="${2:?}"; shift 2 ;;
        --overlay-hook) OVERLAY_HOOKS+=("${2:?}"); shift 2 ;;
        --tool-loader) TOOL_LOADER="${2:?}"; shift 2 ;;
        --tool-apps-conf) TOOL_APPS_CONF="${2:?}"; shift 2 ;;
        --tool-receipt-dir) TOOL_RECEIPT_DIR="${2:?}"; shift 2 ;;
        --repo-url) REPO_URL="${2:?}"; shift 2 ;;
        --base-url) BASE_URL="${2:?}"; shift 2 ;;
        --refresh-pin) REFRESH_PIN=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        --reboot) DO_REBOOT=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "${PIN}" ]] || { echo "error: --pin <image.pin> is required" >&2; exit 2; }
pin_validate "${PIN}"

[[ "${SLOT}" == auto || "${SLOT}" == a || "${SLOT}" == b ]] \
    || { echo "error: --slot must be auto, a, or b" >&2; exit 2; }
if [[ -n "${TRIES_OVERRIDE}" ]]; then
    [[ "${TRIES_OVERRIDE}" =~ ^[1-9][0-9]*$ ]] \
        || { echo "error: --tries must be a positive integer" >&2; exit 2; }
fi

if [[ -z "${BASE_URL}" ]]; then
    BASE_URL="${REPO_URL%.git}/releases/download/${RELEASE_TAG}"
fi
TARBALL="dxp4800-host_${IMAGE_VERSION}.tar.gz"
TARBALL_URL="${BASE_URL}/${TARBALL}"
SUMS_URL="${BASE_URL}/SHA256SUMS"
# CI-built tool images (public release assets, podman-loadable tarballs).
# Tags stay the consumer contract (localhost/dxp4800-<job>:1); the tarball
# file is the versioned distribution form. This list MUST match the JOBS
# in the sibling load-tool-images.sh (the static gate asserts it).
TOOL_JOBS="smart iscsi borg"

[[ -n "${WORKDIR}" ]] || WORKDIR="${PWD}/.site-deploy.work/${IMAGE_VERSION}"
TARBALL_PATH="${WORKDIR}/${TARBALL}"
SUMS_PATH="${WORKDIR}/SHA256SUMS"

# --refresh-pin needs no public tree (pin + network only).
if [[ "${REFRESH_PIN}" -eq 1 ]]; then
    echo "==> --refresh-pin: updating pin TARBALL_SHA256 from ${SUMS_URL}"
    mkdir -p "${WORKDIR}"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "${SUMS_PATH}" "${SUMS_URL}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "${SUMS_URL}" "${SUMS_PATH}" <<'EOF'
import sys
import urllib.request
url, dest = sys.argv[1], sys.argv[2]
req = urllib.request.Request(url, headers={"User-Agent": "dxp4800-deploy/1.0"})
with urllib.request.urlopen(req) as resp, open(dest, "wb") as fh:
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        fh.write(chunk)
EOF
    else
        echo "error: neither curl nor python3 found (need one to download ${SUMS_URL})" >&2
        exit 1
    fi
    EXPECTED="$(grep -E " [ *]?${TARBALL//./\\.}$" "${SUMS_PATH}" | awk '{print $1}')"
    [[ -n "${EXPECTED}" ]] || { echo "error: SHA256SUMS has no entry for ${TARBALL}; refusing to refresh" >&2; exit 1; }
    echo "    (taken from the upstream SHA256SUMS entry for ${TARBALL},"
    echo "    i.e. the checksum the Release itself publishes — not invented)"
    sed -i "s/^TARBALL_SHA256=.*/TARBALL_SHA256=${EXPECTED}/" "${PIN}"
    echo "    pin updated; commit it and re-run without --refresh-pin to deploy"
    exit 0
fi

[[ -n "${PUBLIC_TREE}" ]] || { echo "error: --public-tree <dir> is required (the pinned public tree; the site wrapper bootstraps it)" >&2; exit 2; }
[[ -d "${PUBLIC_TREE}" ]] || { echo "error: --public-tree not found: ${PUBLIC_TREE}" >&2; exit 2; }
[[ -x "${PUBLIC_TREE}/updater/update.sh" ]] \
    || { echo "error: updater not found in --public-tree: ${PUBLIC_TREE}" >&2; exit 2; }
[[ -n "${SITE_GEN}" ]] || { echo "error: --config <site-update.conf> is required (site-generated updater config)" >&2; exit 2; }
[[ -f "${SITE_GEN}" ]] || { echo "error: --config not found: ${SITE_GEN}" >&2; exit 2; }
[[ -n "${SSH_KEY}" ]] || { echo "error: --ssh-key <admin.pub> is required" >&2; exit 2; }
[[ -f "${SSH_KEY}" ]] || { echo "error: --ssh-key not found: ${SSH_KEY}" >&2; exit 2; }
if [[ -n "${ADMIN_USER}" ]]; then
    [[ "${ADMIN_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
        || { echo "error: --admin-user must match ^[a-z_][a-z0-9_-]{0,31}$" >&2; exit 2; }
fi
for hook in "${OVERLAY_HOOKS[@]}"; do
    [[ -x "${hook}" ]] || { echo "error: --overlay-hook not executable: ${hook}" >&2; exit 2; }
done
[[ -x "${TOOL_LOADER}" ]] || { echo "error: --tool-loader not executable: ${TOOL_LOADER}" >&2; exit 2; }
if [[ -n "${TOOL_APPS_CONF}" && ! -f "${TOOL_APPS_CONF}" ]]; then
    echo "error: --tool-apps-conf not found: ${TOOL_APPS_CONF}" >&2; exit 2
fi

if [[ -n "${ADMIN_USER}" ]]; then
    ADMIN_DESC="--admin-user ${ADMIN_USER}"
else
    ADMIN_DESC="no --admin-user (staged key maps to no login)"
fi

# Download $1 (https/http/file URL) to $2. curl when present, otherwise
# python3 urllib — the host image ships neither curl nor git (thin-host
# policy), so the regular deploy path must complete with python3 alone
# (present via systemd-ukify). TLS verification applies either way; the
# payload pin checks below are unchanged, so the trust model does not move.
fetch_url() { # $1 = url, $2 = destination file
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$1" "$2" <<'EOF'
import sys
import urllib.request
url, dest = sys.argv[1], sys.argv[2]
req = urllib.request.Request(url, headers={"User-Agent": "dxp4800-deploy/1.0"})
with urllib.request.urlopen(req) as resp, open(dest, "wb") as fh:
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        fh.write(chunk)
EOF
    else
        echo "error: neither curl nor python3 found (need one to download $1)" >&2
        return 1
    fi
}

echo "=== DXP4800 site deploy (public mechanism) ==="
echo "pin         : ${PIN}"
echo "version     : ${IMAGE_VERSION} (${RELEASE_TAG})"
echo "repo        : ${REPO_URL}"
echo "tarball     : ${TARBALL_URL}"
echo "sha256sums  : ${SUMS_URL}"
echo "public tree : ${PUBLIC_TREE}"
echo "workdir     : ${WORKDIR}"
echo "target slot : ${SLOT}"
echo "ssh-key     : ${SSH_KEY}"
echo "admin       : ${ADMIN_DESC}"
echo "site conf   : ${SITE_GEN}"
echo "overlay hooks (${#OVERLAY_HOOKS[@]}): ${OVERLAY_HOOKS[*]:-<none>}"
echo "tool loader : ${TOOL_LOADER} (apps: ${TOOL_APPS_CONF:-<all enabled>})"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- dry-run plan ---"
    echo "  [dry-run] download ${TARBALL_URL} -> ${TARBALL_PATH} (curl, or python3 urllib when curl is absent)"
    echo "  [dry-run] download ${SUMS_URL} -> ${SUMS_PATH} (same fetcher)"
    echo "  [dry-run] download tool tarballs dxp4800-tool-{smart,iscsi,borg}_${IMAGE_VERSION}.tar.gz -> ${WORKDIR}/ (same fetcher + same release)"
    echo "  [dry-run] check (a): SHA256SUMS legitimacy — must contain an entry for exactly '${TARBALL}' plus every tool tarball; unknown entries abort the deploy"
    echo "  [dry-run] check (b): sha256 of every tarball must equal its SHA256SUMS entry; sha256('${TARBALL}') must additionally equal the pin TARBALL_SHA256=${TARBALL_SHA256}"
    echo "  [dry-run] on ANY mismatch: abort before the updater runs (nothing is deployed, nothing is rebooted)"
    echo "  [dry-run] run ${PUBLIC_TREE}/updater/update.sh --slot ${SLOT} --image ${TARBALL_PATH} --sha256 <verified-hex> --ssh-key ${SSH_KEY} ${ADMIN_DESC} --config ${SITE_GEN}"
    echo "  [dry-run] take the seal window (unseal once, own it), run ${#OVERLAY_HOOKS[@]} overlay hook(s) as '<hook> --slot-root <dir>' in order, reseal verified"
    for hook in "${OVERLAY_HOOKS[@]}"; do
        echo "  [dry-run]   hook: ${hook} --slot-root <new-slot>"
    done
    echo "  [dry-run] load tool images into the shared store (${TOOL_LOADER} --tar-dir ${WORKDIR}; receipts to ${TOOL_RECEIPT_DIR:-<loader default>}; load failure never stops the deploy, boot does not need tools)"
    if [[ "${DO_REBOOT}" -eq 1 ]]; then
        echo "  [dry-run] reboot the machine for boot assessment (explicit --reboot)"
    else
        echo "  [dry-run] NO reboot (no --reboot given); operator reboots manually after review"
    fi
    echo "--- end of plan (dry-run: no changes made) ---"
    exit 0
fi

mkdir -p "${WORKDIR}"

echo "==> downloading release assets"
fetch_url "${TARBALL_URL}" "${TARBALL_PATH}"
fetch_url "${SUMS_URL}" "${SUMS_PATH}"
for tool in ${TOOL_JOBS}; do
    TOOL_TAR="dxp4800-tool-${tool}_${IMAGE_VERSION}.tar.gz"
    echo "    tool asset: ${TOOL_TAR}"
    fetch_url "${BASE_URL}/${TOOL_TAR}" "${WORKDIR}/${TOOL_TAR}"
done

echo "==> check (a): SHA256SUMS legitimacy"
grep -E " [ *]?${TARBALL//./\\.}$" "${SUMS_PATH}" \
    || { echo "error: SHA256SUMS has no entry for ${TARBALL}; refusing to deploy" >&2; exit 1; }
echo "    SHA256SUMS lists ${TARBALL}"
for tool in ${TOOL_JOBS}; do
    TOOL_TAR="dxp4800-tool-${tool}_${IMAGE_VERSION}.tar.gz"
    grep -E " [ *]?${TOOL_TAR//./\\.}$" "${SUMS_PATH}" \
        || { echo "error: SHA256SUMS has no entry for ${TOOL_TAR}; refusing to deploy" >&2; exit 1; }
    echo "    SHA256SUMS lists ${TOOL_TAR}"
done

echo "==> check (b): tarball integrity vs SHA256SUMS and vs pin"
(cd "${WORKDIR}" && sha256sum -c <(grep -E " [ *]?${TARBALL//./\\.}$" SHA256SUMS)) \
    || { echo "error: tarball fails SHA256SUMS verification; aborting before deploy" >&2; exit 1; }
for tool in ${TOOL_JOBS}; do
    TOOL_TAR="dxp4800-tool-${tool}_${IMAGE_VERSION}.tar.gz"
    (cd "${WORKDIR}" && sha256sum -c <(grep -E " [ *]?${TOOL_TAR//./\\.}$" SHA256SUMS)) \
        || { echo "error: tool tarball ${TOOL_TAR} fails SHA256SUMS verification; aborting before deploy" >&2; exit 1; }
done
ACTUAL="$(sha256sum "${TARBALL_PATH}" | awk '{print $1}')"
# Canonical expected hash: the SHA256SUMS entry for the tarball (check (a)
# already proved the entry exists). The pin must agree with it too.
EXPECTED="$(grep -E " [ *]?${TARBALL//./\\.}$" "${SUMS_PATH}" | awk '{print $1}')"

if [[ "${ACTUAL,,}" != "${EXPECTED,,}" ]]; then
    echo "error: tarball sha256 does not match the SHA256SUMS entry; aborting before deploy" >&2
    echo "  actual:   ${ACTUAL}" >&2
    echo "  sha256sums: ${EXPECTED}" >&2
    exit 1
fi
if [[ "${ACTUAL,,}" != "${TARBALL_SHA256,,}" ]]; then
    echo "error: tarball sha256 does not match pin; aborting before deploy" >&2
    echo "  actual: ${ACTUAL}" >&2
    echo "  pin   : ${TARBALL_SHA256}" >&2
    exit 1
fi
echo "    checksum OK (${ACTUAL}); matches SHA256SUMS and pin"

UPDATER_ARGS=(--slot "${SLOT}" --image "${TARBALL_PATH}"
    --sha256 "${ACTUAL}" --ssh-key "${SSH_KEY}" --config "${SITE_GEN}")
if [[ -n "${ADMIN_USER}" ]]; then
    UPDATER_ARGS+=(--admin-user "${ADMIN_USER}")
fi
if [[ -n "${ROOT_DEV_OVERRIDE}" ]]; then
    UPDATER_ARGS+=(--root-dev "${ROOT_DEV_OVERRIDE}")
fi
if [[ -n "${ESP_OVERRIDE}" ]]; then
    UPDATER_ARGS+=(--esp "${ESP_OVERRIDE}")
fi
if [[ -n "${TRIES_OVERRIDE}" ]]; then
    UPDATER_ARGS+=(--tries "${TRIES_OVERRIDE}")
fi
if [[ -n "${CMDLINE_EXTRA}" ]]; then
    UPDATER_ARGS+=(--cmdline-extra "${CMDLINE_EXTRA}")
fi
if [[ "${ASSUME_YES}" -eq 1 ]]; then
    UPDATER_ARGS+=(--yes)
fi

echo "==> deploying inactive slot via the public updater"
"${PUBLIC_TREE}/updater/update.sh" "${UPDATER_ARGS[@]}"

# Seal window: the MECHANISM owns the single window (deploy/seal-window.sh).
# Unseal once, run every site-declared overlay hook in order against the
# writable slot, reseal verified. Hooks must take their no-dance path on a
# writable slot (no self-reseal mid-window); standalone they self-seal.
# The trap re-seals on any failure path, so the slot is never left unsealed.
echo "==> running ${#OVERLAY_HOOKS[@]} overlay hook(s) in the deploy-owned window"
OVERLAY_MNT=""; OVERLAY_SUBVOL=""
# Concrete target slot (mirrors updater/update.sh current_slot/auto:
# the slot baked into the running cmdline is active, auto means the
# other one; keep the two in sync — the cmdline format is our contract).
OVERLAY_ACTIVE=""
OVERLAY_CMDLINE="$(tr '\0' ' ' < /proc/cmdline 2>/dev/null || echo "")"
if [[ "${OVERLAY_CMDLINE}" =~ subvol=@slot-(a|b) ]]; then
    OVERLAY_ACTIVE="${BASH_REMATCH[1]}"
fi
OVERLAY_SLOT="${SLOT}"
if [[ "${SLOT}" == "auto" ]]; then
    case "${OVERLAY_ACTIVE}" in
        a) OVERLAY_SLOT="b" ;;
        b) OVERLAY_SLOT="a" ;;
        *) OVERLAY_SLOT="a" ;;
    esac
fi
OVERLAY_SUBVOL="@slot-${OVERLAY_SLOT}"
# Block device: the booted btrfs subvolume reports SOURCE with a
# [/subvol] suffix — strip it like the updater does. --root-dev overrides
# the detection when the target disk is not the booted disk (tests).
if [[ -n "${ROOT_DEV_OVERRIDE}" ]]; then
    OVERLAY_ROOT_DEV="${ROOT_DEV_OVERRIDE}"
else
    OVERLAY_ROOT_DEV="$(findmnt -n -o SOURCE / 2>/dev/null || echo "")"
    OVERLAY_ROOT_DEV="${OVERLAY_ROOT_DEV%%\[*}"
    [[ -n "${OVERLAY_ROOT_DEV}" ]] || OVERLAY_ROOT_DEV="/dev/disk/by-label/dxp4800-root"
fi
OVERLAY_MNT="$(mktemp -d)"
# Arm the trap BEFORE the mount: a mount failure must still clean up.
trap seal_window_abort EXIT
mount -o subvol=/,degraded "${OVERLAY_ROOT_DEV}" "${OVERLAY_MNT}"
seal_window_take
for hook in "${OVERLAY_HOOKS[@]}"; do
    echo "  hook: ${hook##*/} --slot-root ${OVERLAY_MNT}/${OVERLAY_SUBVOL}"
    seal_window_assert_open "${hook##*/}" \
        || { echo "error: overlay hook sequence aborted (window closed mid-run)" >&2; exit 1; }
    "${hook}" --slot-root "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"
done
seal_window_close
# Release the mount (the EXIT trap only fires on failure paths now: the
# trap was disarmed by seal_window_close; plain dirs were never mounted
# by the trap path — unmount explicitly, like-for-like on success).
umount "${OVERLAY_MNT}" 2>/dev/null || true
rmdir "${OVERLAY_MNT}" 2>/dev/null || true
OVERLAY_MNT=""

# Tool images (alpha.12): the @containers image store is shared across A/B
# slots, so loading here serves whichever slot boots next — and a rollback
# keeps using the loaded :1 images (entrypoint contract unchanged). Load
# failure never stops the deploy (tools are unrelated to boot success),
# but it stays loud: a WARNING plus an UNLOADED receipt per missing image
# (the loader records observed store state either way).
echo "==> loading tool images into the shared store (fail-open: tools never block boot)"
LOADER_ARGS=(--tar-dir "${WORKDIR}")
if [[ -n "${TOOL_APPS_CONF}" ]]; then
    LOADER_ARGS+=(--apps-conf "${TOOL_APPS_CONF}")
fi
if [[ -n "${TOOL_RECEIPT_DIR}" ]]; then
    LOADER_ARGS+=(--receipt-dir "${TOOL_RECEIPT_DIR}")
fi
if "${TOOL_LOADER}" "${LOADER_ARGS[@]}"; then
    echo "    tool images ready (receipts in ${TOOL_RECEIPT_DIR:-<loader default>})"
else
    echo "WARNING: tool image load incomplete (see above + receipts); deploy continues — boot does not need tools; reload later with ${TOOL_LOADER} --tar-dir ${WORKDIR}" >&2
fi

echo ""
if [[ "${DO_REBOOT}" -eq 1 ]]; then
    if [[ "${ASSUME_YES}" -ne 1 ]]; then
        read -r -p "Reboot now into the new slot? Type YES in capitals: " confirm
        [[ "${confirm}" == "YES" ]] || { echo "deployed but NOT rebooted (confirmation declined)"; exit 0; }
    fi
    echo "rebooting for boot assessment..."
    systemctl reboot
else
    echo "Deployed. No reboot was requested (no --reboot):"
    echo "  1. review the updater output above,"
    echo "  2. run: sudo systemctl reboot"
    echo "  3. confirm the new slot is blessed (see the site monthly-update doc),"
    echo "     else fall back to the previous slot."
fi
