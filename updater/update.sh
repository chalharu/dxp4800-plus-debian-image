#!/usr/bin/env bash
# DXP4800 Plus updater: deploy a new image tarball into the inactive A/B slot.
#
# Usage:
#   update.sh --slot a|b|auto --image <tarball> [--root-dev /dev/...]
#             [--esp /efi] [--tries N] [--config update.conf] [--dry-run] [--yes]
#
# Flow:
#   1. Resolve target slot (auto = the one NOT currently booted).
#   2. Recreate @slot-<x> (read-write), extract the tarball into it.
#   3. Build a UKI with ukify from the slot's kernel+initrd. The kernel
#      command line pins the slot: root=LABEL=dxp4800-root
#      rootflags=subvol=@slot-<x>,degraded
#      The UKI is installed as /EFI/Linux/dxp4800-slot-<x>+<tries>.efi so
#      systemd-boot automatic boot assessment counts attempts; the previous
#      slot's plain (uncounted) UKI stays as the fallback.
#   4. Point loader.conf `default` at the new slot glob and set the slot
#      read-only.
#
# Rollback: dxp4800-boot-complete.service (inside the image) blesses a healthy
# boot via `systemd-bless-boot good`. If the new slot never reports healthy,
# the bootloader exhausts its tries and falls back to the old slot.
set -euo pipefail

SLOT="auto"; IMAGE=""; ROOT_DEV=""; ESP="/efi"; TRIES=3; CONFIG=""; DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,21p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --slot) SLOT="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        --root-dev) ROOT_DEV="${2:?}"; shift 2 ;;
        --esp) ESP="${2:?}"; shift 2 ;;
        --tries) TRIES="${2:?}"; shift 2 ;;
        --config) CONFIG="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "${IMAGE}" ]] || { echo "error: --image <tarball> is required" >&2; exit 2; }
[[ "${SLOT}" == a || "${SLOT}" == b || "${SLOT}" == auto ]] \
    || { echo "error: --slot must be a, b, or auto" >&2; exit 2; }

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

current_slot() {
    local cmdline
    cmdline="$(tr '\0' ' ' < /proc/cmdline 2>/dev/null || echo "")"
    if [[ "${cmdline}" =~ subvol=@slot-(a|b) ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "unknown"
    fi
}

ACTIVE="$(current_slot)"
if [[ "${SLOT}" == "auto" ]]; then
    case "${ACTIVE}" in
        a) SLOT="b" ;;
        b) SLOT="a" ;;
        *) SLOT="a"; echo "note: active slot undetectable (not booted from A/B?), defaulting target to 'a'" ;;
    esac
fi

# Allow overriding the block device / ESP for testing and rescue.
if [[ -z "${ROOT_DEV}" ]]; then
    ROOT_DEV="$(findmnt -n -o SOURCE / 2>/dev/null || echo "")"
    if [[ -z "${ROOT_DEV}" ]]; then
        ROOT_DEV="/dev/disk/by-label/dxp4800-root"
    fi
fi

# Optional external signing hook (Secure Boot is OFF; keys live outside the
# repo when signing is introduced later). Format: KEY=path lines, e.g.
#   SecureBootPrivateKey=/etc/dxp4800/uki-signing/db.key
#   SecureBootCertificate=/etc/dxp4800/uki-signing/db.crt
SIGN_ARGS=()
if [[ -n "${CONFIG}" ]]; then
    [[ -f "${CONFIG}" ]] || { echo "error: config file not found: ${CONFIG}" >&2; exit 2; }
    # shellcheck disable=SC1090
    source "${CONFIG}"
    [[ -n "${SecureBootPrivateKey:-}" ]] && SIGN_ARGS+=(--secure-boot-private-key="${SecureBootPrivateKey}")
    [[ -n "${SecureBootCertificate:-}" ]] && SIGN_ARGS+=(--secure-boot-certificate="${SecureBootCertificate}")
fi

TARGET_SUBVOL="@slot-${SLOT}"
NEW_UKI="dxp4800-slot-${SLOT}+${TRIES}.efi"
CMDLINE="root=LABEL=dxp4800-root rootflags=subvol=${TARGET_SUBVOL},degraded rw console=ttyS0,115200n8"

echo "=== DXP4800 Plus updater ==="
echo "active slot : ${ACTIVE}"
echo "target slot : ${SLOT} (${TARGET_SUBVOL})"
echo "image       : ${IMAGE}"
echo "root device : ${ROOT_DEV}"
echo "esp         : ${ESP}"
echo "new UKI     : /EFI/Linux/${NEW_UKI}"
echo "cmdline     : ${CMDLINE}"
if (( ${#SIGN_ARGS[@]} > 0 )); then
    echo "uki signing : ${SIGN_ARGS[*]}"
else
    echo "uki signing : none (unsigned UKI; Secure Boot OFF by design)"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- dry-run plan ---"
    echo "  [dry-run] recreate btrfs subvolume ${TARGET_SUBVOL} (rw) on ${ROOT_DEV}"
    echo "  [dry-run] extract ${IMAGE} into ${TARGET_SUBVOL}"
    echo "  [dry-run] ukify build --linux=<slot>/boot/vmlinuz-* --initrd=<slot>/boot/initrd.img-* --cmdline='${CMDLINE}' --output=${ESP}/EFI/Linux/${NEW_UKI}"
    echo "  [dry-run] remove stale dxp4800-slot-${SLOT}+*.efi, set loader default to 'dxp4800-slot-${SLOT}*'"
    echo "  [dry-run] btrfs property set ${TARGET_SUBVOL} ro=true"
    echo "--- end of plan (dry-run: no changes made) ---"
    exit 0
fi

if [[ ! -f "${IMAGE}" ]]; then
    echo "error: image tarball not found: ${IMAGE}" >&2; exit 2
fi

if [[ "${ASSUME_YES}" -ne 1 ]]; then
    read -r -p "Deploy to slot ${SLOT}? Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi

command -v btrfs >/dev/null || { echo "error: btrfs missing" >&2; exit 1; }
command -v ukify >/dev/null || { echo "error: ukify missing (package systemd-ukify)" >&2; exit 1; }

MNT="$(mktemp -d)"
trap 'umount "${MNT}" 2>/dev/null || true; rmdir "${MNT}" 2>/dev/null || true' EXIT
mount -o subvol=/,degraded "${ROOT_DEV}" "${MNT}"

if [[ -e "${MNT}/${TARGET_SUBVOL}" ]]; then
    echo "==> removing previous ${TARGET_SUBVOL}"
    btrfs property set -ts "${MNT}/${TARGET_SUBVOL}" ro false || true
    btrfs subvolume delete "${MNT}/${TARGET_SUBVOL}"
fi
echo "==> creating ${TARGET_SUBVOL}"
btrfs subvolume create "${MNT}/${TARGET_SUBVOL}"

echo "==> extracting image tarball"
tar --numeric-owner -xpf "${IMAGE}" -C "${MNT}/${TARGET_SUBVOL}"

KERNEL="$(ls -1 "${MNT}/${TARGET_SUBVOL}"/boot/vmlinuz-* 2>/dev/null | sort -V | tail -n 1 || true)"
INITRD="$(ls -1 "${MNT}/${TARGET_SUBVOL}"/boot/initrd.img-* 2>/dev/null | sort -V | tail -n 1 || true)"
[[ -n "${KERNEL}" && -n "${INITRD}" ]] \
    || { echo "error: no kernel/initrd found in deployed slot" >&2; exit 1; }
echo "kernel: ${KERNEL##*/}"
echo "initrd: ${INITRD##*/}"

UKI_ARGS=(build --linux="${KERNEL}" --initrd="${INITRD}"
    --cmdline="${CMDLINE}" --output="${ESP}/EFI/Linux/${NEW_UKI}")
# Unsigned by default (Secure Boot OFF). Signing keys, when introduced, come
# from external site configuration only (see --config).
UKI_ARGS+=("${SIGN_ARGS[@]}")

echo "==> building UKI ${NEW_UKI}"
mkdir -p "${ESP}/EFI/Linux"
rm -f "${ESP}"/EFI/Linux/dxp4800-slot-"${SLOT}"+*.efi
ukify "${UKI_ARGS[@]}"

echo "==> pointing default boot entry at slot ${SLOT}"
mkdir -p "${ESP}/loader"
if [[ -f "${ESP}/loader/loader.conf" ]]; then
    grep -v '^default' "${ESP}/loader/loader.conf" > "${ESP}/loader/loader.conf.new" || true
    mv "${ESP}/loader/loader.conf.new" "${ESP}/loader/loader.conf"
else
    printf 'timeout 5\nconsole-mode max\n' > "${ESP}/loader/loader.conf"
fi
printf 'default dxp4800-slot-%s*\n' "${SLOT}" >> "${ESP}/loader/loader.conf"

echo "==> sealing slot read-only"
btrfs property set -ts "${MNT}/${TARGET_SUBVOL}" ro true

echo ""
echo "Slot ${SLOT} deployed. Reboot to try it: with ${TRIES} counted attempts,"
echo "a failed boot falls back to the previous slot automatically once the"
echo "counter is exhausted (blessing happens via dxp4800-boot-complete.service)."
