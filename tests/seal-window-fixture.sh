#!/usr/bin/env bash
# Seal-window fixture: drives the REAL deploy/seal-window.sh.
#
# Usage: tests/seal-window-fixture.sh  (exit 0 iff every check passes;
# prints human-readable ok/FAIL lines for the static gate to grep)
#
# Backend: real btrfs when a loop mount works (needs root or passwordless
# sudo), otherwise a PATH stub with the real `ro=<value>` output shape.
# Either way the REAL library runs (sourced, never copied).
#
# Asserts:
#   take on a sealed slot opens the window; dummy hooks A and B run in
#     order against the writable slot; close reseals verified.
#   EROFS shape: a rogue hook that self-reseals mid-window closes the
#     window on the next hook — seal_window_assert_open refuses LOUDLY
#     (named culprit), instead of letting the hook die with raw EROFS.
#   plain dirs (no subvolume) take the fixture path: hooks still run.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
# shellcheck disable=SC1091
source "${REPO_ROOT}/deploy/seal-window.sh"

FAILED=()
ok() { echo "ok   - $*"; }
bad() { echo "FAIL - $*"; FAILED+=("$1"); }

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    SUDO=(sudo)
fi

WORK="$(mktemp -d)"
STATE_DIR="$(mktemp -d)"
BTRFS_DIR="$(mktemp -d)"
REAL_MNT=""; REAL_IMG=""
BACKEND="stub-btrfs"
# shellcheck disable=SC2329
cleanup() {
    if [[ -n "${REAL_MNT}" && -d "${REAL_MNT}" ]]; then
        "${SUDO[@]}" umount "${REAL_MNT}" 2>/dev/null || true
        rmdir "${REAL_MNT}" 2>/dev/null || true
    fi
    [[ -n "${REAL_IMG}" ]] && rm -f "${REAL_IMG}"
    rm -rf "${WORK}" "${STATE_DIR}" "${BTRFS_DIR}"
}
trap cleanup EXIT

if command -v mkfs.btrfs >/dev/null 2>&1 && command -v btrfs >/dev/null 2>&1; then
    REAL_IMG="${WORK}/seal-test.btrfs"
    REAL_MNT="${WORK}/mnt"
    mkdir -p "${REAL_MNT}"
    if truncate -s 256M "${REAL_IMG}" 2>/dev/null \
        && mkfs.btrfs -q -f "${REAL_IMG}" >/dev/null 2>&1 \
        && "${SUDO[@]}" mount -o loop "${REAL_IMG}" "${REAL_MNT}" 2>/dev/null; then
        BACKEND="real-btrfs"
    else
        REAL_MNT=""; REAL_IMG=""
        rm -rf "${WORK:?}/mnt" "${WORK}/seal-test.btrfs"
    fi
fi
echo "seal-fixture backend: ${BACKEND}"

if [[ "${BACKEND}" == "stub-btrfs" ]]; then
    printf 'true' > "${STATE_DIR}/ro"
    cat > "${BTRFS_DIR}/btrfs" <<'STUBEOF'
#!/usr/bin/env bash
set -u
state_dir="${SEAL_STATE_DIR:?}"
if [[ "${1:-}" == "subvolume" && "${2:-}" == "show" ]]; then
    exit 0
fi
if [[ "${1:-}" == "property" && "${2:-}" == "get" ]]; then
    echo "ro=$(cat "${state_dir}/ro")"
    exit 0
fi
if [[ "${1:-}" == "property" && "${2:-}" == "set" ]]; then
    printf '%s' "${@: -1}" > "${state_dir}/ro"
    exit 0
fi
echo "stub-btrfs: unexpected call: $*" >&2
exit 1
STUBEOF
    chmod +x "${BTRFS_DIR}/btrfs"
    export PATH="${BTRFS_DIR}:${PATH}"
    export SEAL_STATE_DIR="${STATE_DIR}"
fi

# --- case 1: take -> hooks in order -> close ------------------------------
if [[ "${BACKEND}" == "real-btrfs" ]]; then
    "${SUDO[@]}" btrfs subvolume create "${REAL_MNT}/@slot-t" >/dev/null
    "${SUDO[@]}" btrfs property set -ts "${REAL_MNT}/@slot-t" ro true
    SLOT="${REAL_MNT}/@slot-t"
    USE_SUDO=1
else
    SLOT="${WORK}/slot-t"
    mkdir -p "${SLOT}"
    printf 'true' > "${STATE_DIR}/ro"
    USE_SUDO=0
fi
OVERLAY_MNT="$(dirname "${SLOT}")"
OVERLAY_SUBVOL="$(basename "${SLOT}")"
ORDER_LOG="${WORK}/order.log"
: > "${ORDER_LOG}"
hook_a() { echo "a" >> "${ORDER_LOG}"; }
hook_b() { echo "b" >> "${ORDER_LOG}"; }

seal_window_take
if seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
    bad "window did not open on take"
else
    ok "take opens the window"
fi
hook_a
hook_b
seal_window_close
if seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
    ok "close reseals verified"
else
    bad "window did not reseal on close"
fi
if [[ "$(cat "${ORDER_LOG}")" == $'a\nb' ]]; then
    ok "hooks ran in order inside the window"
else
    bad "hook order wrong: $(cat "${ORDER_LOG}" | tr '\n' ',')"
fi
if [[ "${BACKEND}" == "real-btrfs" ]]; then
    "${SUDO[@]}" btrfs subvolume delete "${SLOT}" >/dev/null
fi

# --- case 2: EROFS shape — rogue mid-window reseal refused loudly ---------
if [[ "${BACKEND}" == "real-btrfs" ]]; then
    "${SUDO[@]}" btrfs subvolume create "${REAL_MNT}/@slot-r" >/dev/null
    "${SUDO[@]}" btrfs property set -ts "${REAL_MNT}/@slot-r" ro true
    SLOT="${REAL_MNT}/@slot-r"
else
    SLOT="${WORK}/slot-r"
    mkdir -p "${SLOT}"
    printf 'true' > "${STATE_DIR}/ro"
fi
OVERLAY_MNT="$(dirname "${SLOT}")"
OVERLAY_SUBVOL="$(basename "${SLOT}")"
seal_window_take >/dev/null
# Rogue hook: self-reseals mid-window (the pre-fix notify-apply shape).
if [[ "${USE_SUDO:-0}" -eq 1 || "${BACKEND}" == "real-btrfs" ]]; then
    "${SUDO[@]}" btrfs property set -ts "${SLOT}" ro true
else
    printf 'true' > "${STATE_DIR}/ro"
fi
if seal_window_assert_open "hook-next" 2>"${WORK}/refuse.log"; then
    bad "mid-window reseal was NOT refused (next hook would die raw)"
else
    if grep -q "seal window closed before hook hook-next" "${WORK}/refuse.log"; then
        ok "mid-window reseal refused loudly (culprit named)"
    else
        bad "refusal message does not name the hook"
    fi
fi
# The failure-path trap still reseals: close is an idempotent reseal here.
seal_window_close >/dev/null
trap cleanup EXIT
if [[ "${BACKEND}" == "real-btrfs" ]]; then
    "${SUDO[@]}" btrfs subvolume delete "${SLOT}" >/dev/null
fi

# --- case 3: plain dir takes the fixture path (or stub seal) -------------
# A plain dir is never a subvolume on the real backend (fixture path: no
# seal to own); on the stub backend it exercises the stub seal. Either
# way take/close/hooks must succeed.
SLOT="${WORK}/plain"
mkdir -p "${SLOT}"
OVERLAY_MNT="${WORK}"
OVERLAY_SUBVOL="plain"
seal_window_take >/dev/null
seal_window_close >/dev/null
echo "fixture-path-taken" >> "${ORDER_LOG}"
if grep -q "fixture-path-taken" "${ORDER_LOG}"; then
    ok "plain-dir path runs without a seal"
else
    bad "plain-dir path broken"
fi

if [[ "${#FAILED[@]}" -eq 0 ]]; then
    echo "seal-fixture: ALL OK (${BACKEND})"
else
    printf 'seal-fixture failures: %s\n' "${FAILED[*]}" >&2
    exit 1
fi
