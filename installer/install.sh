#!/usr/bin/env bash
# DXP4800 Plus initial installer: build the disk layout on 2x OS SSDs.
#
# Usage:
#   install.sh --disk1 /dev/disk/by-id/<id1> --disk2 /dev/disk/by-id/<id2> \
#              [--image out/dxp4800-host_<ver>.tar.gz] [--sha256 <file|hex>] \
#              [--ssh-key key.pub] [--zfs-pools "tank data"] \
#              [--dry-run] [--yes]
#
# Layout per SSD (256 GiB-class NVMe only; anything else is refused):
#   p1  1 GiB   EFI System Partition, mirrored with mdadm RAID1 (metadata 1.0)
#   p2  rest minus trailing 16 GiB  btrfs RAID1 across both disks
#               (label dxp4800-root)
#   p3  16 GiB  reserved for ZFS SLOG (mirrored log vdev); created empty only,
#               never formatted, mounted, or consumed by this installer
#               (log vdev assembly lives in site configuration, not here)
#
# Subvolumes (btrfs qgroup limits): @slot-a 32GiB, @slot-b 32GiB,
# @persist 32GiB, @staging 32GiB, @containers 64GiB.
#
# Safety: only the two explicitly named disks are ever touched. Aliases of a
# single disk, mounted/in-use disks, the internal 128 GiB UGOS SSD and data
# HDDs are all rejected. Nothing destructive runs without an explicit plan
# print plus --yes (or an interactive "YES" confirmation). --dry-run prints
# the plan and exits 0 without touching anything.
set -euo pipefail

# sbin tools live outside the minimal PATH of a `su` (without `-`) shell.
# Normalize first so require() below reports genuinely-missing tools
# instead of PATH gaps (same trap as updater/update.sh).
if [[ ":${PATH}:" != *":/usr/sbin:"* ]]; then
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"
    export PATH
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

DISK1=""; DISK2=""; IMAGE=""; IMAGE_SHA256=""; SSH_KEY=""; ZFS_POOLS=""
DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,25p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --disk1) DISK1="${2:?}"; shift 2 ;;
        --disk2) DISK2="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        --sha256) IMAGE_SHA256="${2:?}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2:?}"; shift 2 ;;
        --zfs-pools) ZFS_POOLS="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "${DISK1}" && -n "${DISK2}" ]] || { echo "error: --disk1 and --disk2 are required (use /dev/disk/by-id/ names)" >&2; exit 2; }

# Stable names only: bare /dev/sdX /dev/nvmeXnY are rejected to prevent
# device-reordering accidents.
for d in "${DISK1}" "${DISK2}"; do
    [[ "${d}" == /dev/disk/by-id/* ]] \
        || { echo "error: disk must be a /dev/disk/by-id/* path, got: ${d}" >&2; exit 2; }
done
[[ "${DISK1}" != "${DISK2}" ]] || { echo "error: --disk1 and --disk2 must differ" >&2; exit 2; }

DEV1="$(readlink -f "${DISK1}" 2>/dev/null || echo "${DISK1}")"
DEV2="$(readlink -f "${DISK2}" 2>/dev/null || echo "${DISK2}")"

# Same physical disk under two aliases: resolve-then-compare catches this even
# when the by-id strings differ. Works in dry-run too (no probing needed).
[[ "${DEV1}" != "${DEV2}" ]] \
    || { echo "error: ${DISK1} and ${DISK2} resolve to the same device (${DEV1}); aliases of one disk are rejected" >&2; exit 2; }

if [[ -n "${IMAGE}" && ! -f "${IMAGE}" ]]; then
    echo "error: image tarball not found: ${IMAGE}" >&2; exit 2
fi
if [[ -n "${IMAGE_SHA256}" && ! -f "${IMAGE_SHA256}" ]]; then
    # Not a file: must look like a hex digest (checked again by the updater).
    [[ "${IMAGE_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] \
        || { echo "error: --sha256 must be a file or a 64-hex digest" >&2; exit 2; }
fi
if [[ -n "${SSH_KEY}" && ! -f "${SSH_KEY}" ]]; then
    echo "error: ssh key file not found: ${SSH_KEY}" >&2; exit 2
fi

# All host commands this installer (and the updater it calls) invokes,
# with the package that provides each on a Debian 13 live host. Checked
# here — before the dry-run plan AND before the YES gate — so a missing
# tool aborts up front naming its package instead of failing mid-layout.
# The dry-run therefore runs the same prerequisite gate as a real install.
# (ukify/objcopy run inside update.sh but are checked here too so one
# pass covers the whole install.)
require() { # <command> <package>
    command -v "$1" >/dev/null 2>&1 \
        || { echo "error: $1 missing (install package '$2' on the Live/rescue host)" >&2; exit 1; }
}
require sgdisk gdisk
require wipefs util-linux
require lsblk util-linux
require blkid util-linux
require blockdev util-linux
require partprobe parted
require udevadm systemd
require mdadm mdadm
require mkfs.vfat dosfstools
require mkfs.btrfs btrfs-progs
require btrfs btrfs-progs
require efibootmgr efibootmgr
require ukify systemd-ukify
require objcopy binutils
require tar tar
require sha256sum coreutils

SLOT_Q="32G"; PERSIST_Q="32G"; STAGING_Q="32G"; CONTAINERS_Q="64G"
MD_ESP="/dev/md/dxp4800-esp"
ROOT_LABEL="dxp4800-root"
ESP_LABEL="ESP_DXP4800"

# 256 GiB-class NVMe acceptance window (bytes). Rejects the internal 128 GiB
# UGOS SSD (~128e9) below and anything above 275 GB (wrong disk class).
MIN_BYTES=240000000000
MAX_BYTES=275000000000

block_base() {
    # Whole-disk sysfs base for a device path (nvme0n1, sda, ...).
    local base; base="$(basename "$1")"
    while [[ ! -e "/sys/block/${base}" && "${base}" == *p[0-9]* ]]; do
        base="${base%p[0-9]*}"
    done
    echo "${base}"
}

describe_disk() {
    local dev="$1"
    local size=0 rot="?" model="?" tran="?" dtype="?" serial="?"
    if [[ -b "${dev}" ]]; then
        size="$(blockdev --getsize64 "${dev}" 2>/dev/null || echo 0)"
        local base; base="$(block_base "${dev}")"
        if [[ -e "/sys/block/${base}/queue/rotational" ]]; then
            rot="$(cat "/sys/block/${base}/queue/rotational")"
        fi
        model="$(cat "/sys/block/${base}/device/model" 2>/dev/null | tr -d ' ' || echo unknown)"
        tran="$(lsblk -dn -o TRAN "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
        dtype="$(lsblk -dn -o TYPE "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
        serial="$(lsblk -dn -o SERIAL "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
    fi
    echo "${size} ${rot} ${model} ${tran} ${dtype} ${serial}"
}

disk_in_use() {
    # Prints reasons a disk is busy; empty output means free.
    local dev="$1" base
    base="$(block_base "${dev}")"
    local mounts holders
    mounts="$(lsblk -rn -o MOUNTPOINTS "${dev}" 2>/dev/null | grep -v '^$' || true)"
    [[ -z "${mounts}" ]] || echo "mounted at: $(tr '\n' ' ' <<< "${mounts}")"
    if [[ -d "/sys/block/${base}/holders" ]]; then
        holders="$(ls -A "/sys/block/${base}/holders" 2>/dev/null || true)"
        [[ -z "${holders}" ]] || echo "held by: $(tr '\n' ' ' <<< "${holders}")"
    fi
}

check_disk() {
    local name="$1" dev="$2" ok=0 reason
    local size rot model tran dtype serial
    read -r size rot model tran dtype serial <<< "$(describe_disk "${dev}")"
    echo "  ${name}: ${dev}  size=${size} rotational=${rot} model=${model} tran=${tran} type=${dtype} serial=${serial}"
    if [[ ! -b "${dev}" ]]; then
        echo "    -> NOT FOUND as block device"; return 1
    fi
    if [[ "${dtype}" != "disk" ]]; then
        echo "    -> REJECTED: not a whole disk (type=${dtype}); partitions must not be passed"
        ok=1
    fi
    if (( size < MIN_BYTES || size > MAX_BYTES )); then
        echo "    -> REJECTED: size outside 256 GiB-class window [${MIN_BYTES}, ${MAX_BYTES}]"
        echo "       (the internal 128 GiB UGOS SSD and data HDDs must never be selected)"
        ok=1
    fi
    if [[ "${rot}" == "1" ]]; then
        echo "    -> REJECTED: rotational device (HDD), OS SSDs must be NVMe/SSD"
        ok=1
    fi
    if reason="$(disk_in_use "${dev}")"; [[ -n "${reason}" ]]; then
        echo "    -> REJECTED: disk is in use (${reason}); unmount/deactivate first"
        ok=1
    fi
    return "${ok}"
}

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

populate_args=()
if [[ -n "${IMAGE}" ]]; then
    populate_args+=(--slot a --image "${IMAGE}")
    [[ -z "${IMAGE_SHA256}" ]] || populate_args+=(--sha256 "${IMAGE_SHA256}")
    [[ -z "${SSH_KEY}" ]] || populate_args+=(--ssh-key "${SSH_KEY}")
fi

echo "=== DXP4800 Plus installer ==="
echo "Target disks:"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  (dry-run: device probing skipped; plan assumes 256 GiB-class NVMe SSDs)"
    echo "  disk1: ${DISK1} (resolves to ${DEV1})"
    echo "  disk2: ${DISK2} (resolves to ${DEV2})"
    echo "  (dry-run: alias/serial/in-use checks run against real devices only)"
else
    FAIL=0
    check_disk "disk1" "${DEV1}" || FAIL=1
    check_disk "disk2" "${DEV2}" || FAIL=1
    S1="$(lsblk -dn -o SERIAL "${DEV1}" 2>/dev/null | tr -d ' ' || true)"
    S2="$(lsblk -dn -o SERIAL "${DEV2}" 2>/dev/null | tr -d ' ' || true)"
    if [[ -n "${S1}" && "${S1}" == "${S2}" ]]; then
        echo "  -> REJECTED: both disks report serial ${S1}; same physical disk twice"
        FAIL=1
    fi
    if [[ "${FAIL}" -ne 0 ]]; then
        echo "error: disk validation failed, aborting (no changes made)" >&2
        exit 1
    fi
    echo "Other disks present on this machine (will NOT be touched):"
    lsblk -dn -o NAME,SIZE,MODEL,TRAN 2>/dev/null | awk -v a="$(block_base "${DEV1}")" -v b="$(block_base "${DEV2}")" '$1 != a && $1 != b' || true
fi

echo ""
echo "--- Layout plan (destructive on the two disks above ONLY) ---"
cat <<PLAN
  ${DEV1} + ${DEV2}:
    p1  1 GiB, type EF00  -> mdadm RAID1 ${MD_ESP} (metadata 1.0, appears as
                           plain FAT32 to firmware), mkfs.vfat -F32 -n ${ESP_LABEL}
                           systemd-boot files copied manually (bootctl cannot
                           drive md devices); UEFI boot entries
                           registered separately for each SSD
    p2  rest minus trailing 16 GiB, type 8300 -> btrfs RAID1 (-d raid1 -m raid1, label ${ROOT_LABEL})
                           degraded mount option so one SSD boots alone
    p3  16 GiB, type 8300 (dxp4800-slog) -> reserved for ZFS SLOG
                           (mirrored log vdev); created empty only, never
                           formatted or mounted here
    subvolumes (qgroup limits): @slot-a ${SLOT_Q}, @slot-b ${SLOT_Q},
                           @persist ${PERSIST_Q}, @staging ${STAGING_Q},
                           @containers ${CONTAINERS_Q}
    boot: UKI per slot in /EFI/Linux (dxp4800-slot-<a|b>[+tries].efi),
          kernel cmdline root=LABEL=${ROOT_LABEL} rootflags=subvol=@slot-<x>,degraded ro
          slots sealed read-only at rest; booted slot mounts read-only, SSH
          host keys live in /persist/ssh (see docs/architecture.md)
PLAN
if [[ -n "${IMAGE}" ]]; then
    echo "  populate: extract ${IMAGE} into @slot-a via updater/update.sh"
    echo "    command: updater/update.sh ${populate_args[*]} --esp <mounted ESP> --root-dev <btrfs member> --yes"
    echo "             (ESP stays mounted for the updater; explicit paths, no guessing)"
    [[ -z "${IMAGE_SHA256}" ]] && echo "    WARNING: no --sha256 given; tarball integrity will NOT be verified"
    [[ -n "${SSH_KEY}" ]] && echo "    ssh-key: ${SSH_KEY} -> slot /etc/dxp4800/authorized_keys.d/admin.pub"
    [[ -n "${ZFS_POOLS}" ]] && echo "    zfs-pools: '${ZFS_POOLS}' -> slot /etc/dxp4800/zfs-pools.conf"
fi
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- end of plan (dry-run: no changes made) ---"
    exit 0
fi

# (The require() gate near the top of this script already ran before the
# dry-run exit, so it is NOT repeated here: one gate covers both paths by
# construction.)

# Re-run safety: any failure below leaves mounts and the freshly created
# array behind, which would block the next run ("in use" rejections).
# This trap undoes exactly what THIS run created (nothing else), so after
# a failure the machine is back to a re-runnable state. Dry-run exits
# before this point, so the trap never fires there.
FAILED=1; CREATED_MD=0; MOUNTED_MNT=""; MOUNTED_ESP=""
cleanup() {
    [[ "${FAILED:-1}" -eq 1 ]] || return 0
    if [[ -n "${MOUNTED_ESP:-}" ]]; then
        echo "cleanup: unmounting ${MOUNTED_ESP}"
        umount "${MOUNTED_ESP}" 2>/dev/null || true
    fi
    if [[ -n "${MOUNTED_MNT:-}" ]]; then
        echo "cleanup: unmounting ${MOUNTED_MNT}"
        umount "${MOUNTED_MNT}" 2>/dev/null || true
    fi
    if [[ "${CREATED_MD:-0}" -eq 1 && -e "${MD_ESP}" ]]; then
        echo "cleanup: stopping ${MD_ESP} created by this run"
        mdadm --stop "${MD_ESP}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo ""
if [[ "${ASSUME_YES}" -eq 1 ]]; then
    echo "Proceeding (--yes given)."
else
    echo "WARNING: the next step DESTROYS all data on ${DEV1} and ${DEV2}."
    read -r -p "Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi


for dev in "${DEV1}" "${DEV2}"; do
    echo "==> partitioning ${dev}"
    run wipefs -a "${dev}"
    run sgdisk --zap-all "${dev}"
    run sgdisk -n 1:0:+1GiB -t 1:EF00 -c 1:ESP_DXP4800 "${dev}"
    run sgdisk -n 2:0:-16GiB -t 2:8300 -c 2:dxp4800-root "${dev}"
    run sgdisk -n 3:0:0      -t 3:8300 -c 3:dxp4800-slog "${dev}"
    # p3 (dxp4800-slog) is intentionally left untouched from here on: no
    # filesystem, no mount, no ZFS membership — reservation only.
done
run partprobe "${DEV1}" "${DEV2}"
run udevadm settle

P1A="${DEV1}p1"; P1B="${DEV2}p1"; P2A="${DEV1}p2"; P2B="${DEV2}p2"
P3A="${DEV1}p3"; P3B="${DEV2}p3"
[[ "${DEV1}" == /dev/nvme* || "${DEV1}" == /dev/mmcblk* ]] || { P1A="${DEV1}1"; P2A="${DEV1}2"; P3A="${DEV1}3"; }
[[ "${DEV2}" == /dev/nvme* || "${DEV2}" == /dev/mmcblk* ]] || { P1B="${DEV2}1"; P2B="${DEV2}2"; P3B="${DEV2}3"; }
# SATA SSDs use plain numeric suffixes as well.
if [[ "${DEV1}" == /dev/sd* || "${DEV1}" == /dev/vd* || "${DEV1}" == /dev/hd* ]]; then
    P1A="${DEV1}1"; P2A="${DEV1}2"; P3A="${DEV1}3"
fi
if [[ "${DEV2}" == /dev/sd* || "${DEV2}" == /dev/vd* || "${DEV2}" == /dev/hd* ]]; then
    P1B="${DEV2}1"; P2B="${DEV2}2"; P3B="${DEV2}3"
fi

# A previous run (or the old OS) may have left md superblocks on these
# partitions; the partprobe above lets udev auto-assemble them, which would
# make mdadm --create fail with "Device or resource busy". Stop any array
# holding OUR partitions, then wipe every stale signature (p3 included: it
# must stay pristine for the future SLOG).
for part in "${P1A}" "${P1B}" "${P2A}" "${P2B}" "${P3A}" "${P3B}"; do
    while IFS= read -r array; do
        [[ -n "${array}" ]] || continue
        # NOTE: no `mdadm --detail | grep -q` pipe here: under
        # `set -o pipefail`, grep -q quitting early on a match kills mdadm
        # with SIGPIPE (exit 141), which would read as "no match" and skip
        # the stop. Capture first, then grep the variable.
        detail="$(mdadm --detail "${array}" 2>/dev/null || true)"
        if grep -qF -- "${part}" <<< "${detail}"; then
            echo "==> stopping stale array ${array} holding ${part}"
            run mdadm --stop "${array}"
        fi
    done < <(mdadm --detail --scan 2>/dev/null | awk '{print $2}' || true)
    echo "==> wiping stale signatures on ${part}"
    run wipefs -a "${part}"
done

echo "==> creating ESP mirror ${MD_ESP} (RAID1, metadata 1.0)"
# --bitmap=none: a bitmap prompt would otherwise stop the script waiting
# for input. Signatures were wiped above, so no second prompt can appear.
run mdadm --create "${MD_ESP}" --metadata=1.0 --bitmap=none --level=1 --raid-devices=2 "${P1A}" "${P1B}"
CREATED_MD=1
run mkfs.vfat -F 32 -n "${ESP_LABEL}" "${MD_ESP}"

echo "==> creating btrfs RAID1 filesystem (label ${ROOT_LABEL})"
run mkfs.btrfs -f -d raid1 -m raid1 -L "${ROOT_LABEL}" "${P2A}" "${P2B}"

MNT="$(mktemp -d)"
run mount -o degraded "${P2A}" "${MNT}"
MOUNTED_MNT="${MNT}"
run btrfs quota enable "${MNT}"
for sv in slot-a slot-b persist staging containers; do
    run btrfs subvolume create "${MNT}/@${sv}"
done
run btrfs qgroup limit "${SLOT_Q}" "${MNT}/@slot-a"
run btrfs qgroup limit "${SLOT_Q}" "${MNT}/@slot-b"
run btrfs qgroup limit "${PERSIST_Q}" "${MNT}/@persist"
run btrfs qgroup limit "${STAGING_Q}" "${MNT}/@staging"
run btrfs qgroup limit "${CONTAINERS_Q}" "${MNT}/@containers"
run mkdir -p "${MNT}/@persist/mdadm" "${MNT}/@persist/ssh"
run mdadm --detail --scan > "${MNT}/@persist/mdadm/mdadm.conf" || true
run umount "${MNT}"
MOUNTED_MNT=""
run rmdir "${MNT}"

echo "==> installing systemd-boot to ESP and registering per-disk UEFI entries"
echo "    (ESP stays mounted until slot population finishes)"
echo "    Manual file layout: bootctl cannot install onto an md device"
echo "    (\"not located on a partitioned block device\"), so install.sh"
echo "    copies the bootloader files itself. loader.conf stays the"
echo "    updater's job (written when the slot UKI is deployed)."
ESP_MNT="$(mktemp -d)"
run mount "${MD_ESP}" "${ESP_MNT}"
MOUNTED_ESP="${ESP_MNT}"
# systemd-bootx64.efi ships in the systemd-boot-efi package at this path
# on the Live/rescue host (Debian trixie and Ubuntu noble alike).
BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }
run mkdir -p "${ESP_MNT}/EFI/systemd" "${ESP_MNT}/EFI/BOOT" "${ESP_MNT}/EFI/Linux" "${ESP_MNT}/loader"
run cp "${BOOTX64_SRC}" "${ESP_MNT}/EFI/systemd/systemd-bootx64.efi"
run cp "${BOOTX64_SRC}" "${ESP_MNT}/EFI/BOOT/BOOTX64.EFI"
for disk in "${DEV1}" "${DEV2}"; do
    run efibootmgr --create --disk "${disk}" --part 1 \
        --label "DXP4800 (${disk##*/})" \
        --loader '\EFI\systemd\systemd-bootx64.efi'
done

if [[ -n "${IMAGE}" ]]; then
    echo "==> populating @slot-a from ${IMAGE}"
    echo "    (explicit --esp/--root-dev handoff to the updater)"
    POOLS_CONF=""
    config_args=()
    if [[ -n "${ZFS_POOLS}" ]]; then
        POOLS_CONF="$(mktemp)"
        printf 'POOLS="%s"\n' "${ZFS_POOLS}" > "${POOLS_CONF}"
        config_args=(--config "${POOLS_CONF}")
    fi
    "${SCRIPT_DIR}/../updater/update.sh" "${populate_args[@]}" \
        "${config_args[@]}" \
        --esp "${ESP_MNT}" --root-dev "${P2A}" --yes
    [[ -z "${POOLS_CONF}" ]] || rm -f "${POOLS_CONF}"
    # Suspenders for update.sh's own fstab-mountpoint guarantee: re-mount
    # the root and prove @slot-a carries every mountpoint its fstab needs
    # (/persist, /efi, ...). A missing /persist here would repeat the
    # hardware incident where the deployed slot booted without it.
    echo "==> verifying slot-a fstab mountpoints"
    VERIFY_MNT="$(mktemp -d)"
    VERIFY_FAIL=0
    run mount -o degraded "${P2A}" "${VERIFY_MNT}"
    while read -r fs mp rest || [[ -n "${fs:-}" ]]; do
        [[ -z "${fs:-}" || "${fs}" == \#* ]] && continue
        [[ "${mp:-}" == /* ]] || continue
        if [[ -d "${VERIFY_MNT}/@slot-a${mp}" ]]; then
            echo "  mountpoint present: @slot-a${mp}"
        else
            echo "error: @slot-a missing fstab mountpoint ${mp}" >&2
            VERIFY_FAIL=1
        fi
    done < "${VERIFY_MNT}/@slot-a/etc/fstab"
    run umount "${VERIFY_MNT}"
    run rmdir "${VERIFY_MNT}"
    [[ "${VERIFY_FAIL}" -eq 0 ]] || { echo "error: slot-a fstab mountpoint verification failed" >&2; exit 1; }
fi

run umount "${ESP_MNT}"
MOUNTED_ESP=""
run rmdir "${ESP_MNT}"

FAILED=0

echo ""
echo "Installer finished. Boot entry selection is handled by"
echo "updater/update.sh (generation-ordered UKI + boot counting). Plan output above is"
echo "also produced with --dry-run for CI verification."
