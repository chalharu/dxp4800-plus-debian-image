#!/usr/bin/env bash
# Seal-window ownership (sourced, never executed).
#
# Lineage: moved from the private site deploy.sh (2026-12-09 hardware
# EROFS fix) so the deploy MECHANISM owns the single window and fixtures
# drive the REAL code by sourcing this file (never a sed-extracted copy).
#
# Contract: slots are sealed read-only at rest. The deploy takes the
# window ONCE (unseal), runs every overlay hook against the writable
# slot, then closes the window (reseal, verified). A hook that arrives
# at a writable slot takes its no-dance path (no self-reseal), so no
# mid-window reseal can close the window on the later steps. The EXIT
# trap re-seals on any failure path, so the slot is never left unsealed.
#
# Usage:
#   source deploy/seal-window.sh
#   OVERLAY_MNT="<btrfs root mount>" OVERLAY_SUBVOL="<slot subvol, e.g. @slot-a>"
#   seal_window_take    # unseal once (fail closed), arm the EXIT trap
#   ... overlay hooks ...   # every hook sees a writable slot
#   seal_window_close   # reseal verified (fail closed), disarm the trap
#
# Non-subvolume dirs (fixtures) skip the dance: there is no seal to own.
# Every unreadable / unexpected ro state fails closed (never blind).
# shellcheck disable=SC2317 # library, sourced not executed: re-source returns here
if [[ "${DXP4800_SEAL_WINDOW_SH_LOADED:-0}" -eq 1 ]]; then
    return 0 2>/dev/null || exit 0
fi
DXP4800_SEAL_WINDOW_SH_LOADED=1

# Predicate: 0 = sealed read-only, 1 = writable. Anything unreadable or
# unexpected exits nonzero (fail closed) — callers use it in if-conditions,
# so it must never return 0 on doubt. Compares the full `ro=<value>`
# token, never a bare boolean.
seal_window_is_sealed() { # $1 = slot path
    local raw
    if ! raw="$(btrfs property get -ts "$1" ro 2>/dev/null)"; then
        echo "error: cannot read ro property of slot $1 (refusing blind install)" >&2
        return 2
    fi
    case "${raw}" in
        *ro=true*) return 0 ;;
        *ro=false*) return 1 ;;
        *)
            echo "error: unexpected ro property for slot $1: '${raw}' (refusing blind install)" >&2
            return 2
            ;;
    esac
}

seal_window_on_slot() { # 0 iff OVERLAY_MNT/OVERLAY_SUBVOL is a subvolume
    command -v btrfs >/dev/null 2>&1 \
        && btrfs subvolume show "${OVERLAY_MNT:?}/${OVERLAY_SUBVOL:?}" >/dev/null 2>&1
}

seal_window_take() { # unseal once (fail closed), arm the EXIT trap
    if seal_window_on_slot; then
        if seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
            echo "  unsealing ${OVERLAY_SUBVOL} (ro -> rw; the deploy owns the window)"
            btrfs property set -ts "${OVERLAY_MNT}/${OVERLAY_SUBVOL}" ro false
            if seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
                echo "error: slot ${OVERLAY_SUBVOL} did not unseal (still read-only)" >&2
                return 1
            fi
        else
            echo "  slot ${OVERLAY_SUBVOL} already writable (taking the open window)"
        fi
    else
        echo "  slot ${OVERLAY_SUBVOL} is not a subvolume (no seal to own; fixture path)"
    fi
    trap seal_window_abort EXIT
}

seal_window_close() { # reseal verified (fail closed), disarm the trap
    if seal_window_on_slot; then
        echo "  resealing ${OVERLAY_SUBVOL} (rw -> ro; the deploy closes the window)"
        btrfs property set -ts "${OVERLAY_MNT}/${OVERLAY_SUBVOL}" ro true
        seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}" \
            || { echo "error: slot ${OVERLAY_SUBVOL} did not reseal (still writable)" >&2; return 1; }
    fi
    trap - EXIT
}

seal_window_assert_open() { # $1 = hook name: refuse a mid-window reseal loudly
    # The 2026-12-09 hardware EROFS shape: a hook that self-reseals
    # mid-window must not let the next hook die with a raw mkdir failure.
    # The mechanism calls this before every hook; a closed window aborts
    # the deploy with the culprit named, instead of a blind install.
    # Non-subvolume dirs (fixtures) skip the check — there is no seal.
    if seal_window_on_slot \
        && seal_window_is_sealed "${OVERLAY_MNT}/${OVERLAY_SUBVOL}"; then
        echo "error: seal window closed before hook $1 (a previous hook self-resealed mid-window? refusing blind install)" >&2
        return 1
    fi
}

seal_window_abort() { # EXIT trap: never leave the slot unsealed
    if [[ -n "${OVERLAY_MNT:-}" && -n "${OVERLAY_SUBVOL:-}" ]]; then
        if seal_window_on_slot 2>/dev/null; then
            btrfs property set -ts "${OVERLAY_MNT}/${OVERLAY_SUBVOL}" ro true 2>/dev/null || true
        fi
        umount "${OVERLAY_MNT}" 2>/dev/null || true
        rmdir "${OVERLAY_MNT}" 2>/dev/null || true
        OVERLAY_MNT=""
    fi
}
