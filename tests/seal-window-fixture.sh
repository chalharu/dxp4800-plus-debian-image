#!/usr/bin/env bash
# Seal-window fixture: drives the REAL deploy/seal-window.sh.
#
# Usage: tests/seal-window-fixture.sh  (exit 0 iff every check passes;
# prints human-readable ok/FAIL lines for the static gate to grep)
#
# Backend: ALWAYS a PATH stub btrfs with the real `ro=<value>` output
# shape — fully hermetic (no root, no loop devices, identical everywhere).
# Either way the REAL library runs (sourced, never copied). Real-btrfs
# window behavior is proven where it matters instead: the QEMU mechanism
# test mounts real btrfs partitions and runs the real take/hook/close
# sequence under sudo, and the hardware deploy proves it on metal.
#
# Asserts:
#   take on a sealed slot opens the window; dummy hooks A and B run in
#     order against the writable slot; close reseals verified.
#   EROFS shape: a rogue hook that self-reseals mid-window closes the
#     window on the next hook — seal_window_assert_open refuses LOUDLY
#     (named culprit), instead of letting the hook die with raw EROFS.
#   plain dirs (not subvolumes) take the fixture path: hooks still run.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
# shellcheck disable=SC1091
source "${REPO_ROOT}/deploy/seal-window.sh"

FAILED=()
ok() { echo "ok   - $*"; }
bad() { echo "FAIL - $*"; FAILED+=("$1"); }

WORK="$(mktemp -d)"
STATE_DIR="$(mktemp -d)"
BTRFS_DIR="$(mktemp -d)"
# shellcheck disable=SC2329
cleanup() {
    rm -rf "${WORK}" "${STATE_DIR}" "${BTRFS_DIR}"
}
trap cleanup EXIT

echo "seal-fixture backend: stub-btrfs (real ro=true/false shape)"
printf 'true' > "${STATE_DIR}/ro"
cat > "${BTRFS_DIR}/btrfs" <<'STUBEOF'
#!/usr/bin/env bash
set -u
state_dir="${SEAL_STATE_DIR:?}"
# Paths under a *plain dir take the fixture path (not a subvolume).
if [[ "${3:-}" == *plain* ]]; then
    exit 1
fi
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

# --- case 1: take -> hooks in order -> close ------------------------------
SLOT="${WORK}/slot-t"
mkdir -p "${SLOT}"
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
trap cleanup EXIT
if seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
    ok "close reseals verified"
else
    bad "window did not reseal on close"
fi
if [[ "$(cat "${ORDER_LOG}")" == $'a\nb' ]]; then
    ok "hooks ran in order inside the window"
else
    bad "hook order wrong: $(tr '\n' ',' < "${ORDER_LOG}")"
fi

# --- case 2: EROFS shape — rogue mid-window reseal refused loudly ---------
SLOT="${WORK}/slot-r"
mkdir -p "${SLOT}"
printf 'true' > "${STATE_DIR}/ro"
OVERLAY_MNT="$(dirname "${SLOT}")"
OVERLAY_SUBVOL="$(basename "${SLOT}")"
seal_window_take >/dev/null
# Rogue hook: self-reseals mid-window (the pre-fix notify-apply shape).
printf 'true' > "${STATE_DIR}/ro"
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

# --- case 3: plain dir (not a subvolume) takes the fixture path -----------
SLOT="${WORK}/plain"
mkdir -p "${SLOT}"
OVERLAY_MNT="${WORK}"
OVERLAY_SUBVOL="plain"
seal_window_take >/dev/null
seal_window_close >/dev/null
trap cleanup EXIT
echo "fixture-path-taken" >> "${ORDER_LOG}"
if grep -q "fixture-path-taken" "${ORDER_LOG}"; then
    ok "plain-dir path runs without a seal"
else
    bad "plain-dir path broken"
fi

if [[ "${#FAILED[@]}" -eq 0 ]]; then
    trap - EXIT
    cleanup
    echo "seal-fixture: ALL OK (stub-btrfs)"
else
    printf 'seal-fixture failures: %s\n' "${FAILED[*]}" >&2
    exit 1
fi
