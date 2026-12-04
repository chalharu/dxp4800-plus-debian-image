#!/usr/bin/env bash
# DXP4800 Plus initial installer: build the disk layout on 2x OS SSDs.
#
# Usage:
#   install.sh --disk1 /dev/disk/by-id/<id1> --disk2 /dev/disk/by-id/<id2> \
#              [--image out/dxp4800-host_<ver>.tar] [--ssh-key key.pub] \
#              [--dry-run] [--yes]
#
# Layout per SSD (256 GiB-class NVMe only; anything else is refused):
#   p1  1 GiB   EFI System Partition, mirrored with mdadm RAID1 (metadata 1.0)
#   p2  rest    btrfs RAID1 across both disks (label dxp4800-root)
#
# Subvolumes (btrfs qgroup limits): @slot-a 32GiB, @slot-b 32GiB,
# @persist 32GiB, @staging 32GiB, @containers 64GiB.
#
# Safety: only the two explicitly named disks are ever touched. The internal
# 128 GiB UGOS SSD and data HDDs are rejected by capacity/rotation checks.
# Nothing destructive runs without an explicit plan print plus --yes (or an
# interactive "YES" confirmation). --dry-run prints the plan and exits 0
# without touching anything.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

DISK1=""; DISK2=""; IMAGE=""; SSH_KEY=""; DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,22p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --disk1) DISK1="${2:?}"; shift 2 ;;
        --disk2) DISK2="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2:?}"; shift 2 ;;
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

if [[ -n "${IMAGE}" && ! -f "${IMAGE}" ]]; then
    echo "error: image tarball not found: ${IMAGE}" >&2; exit 2
fi
if [[ -n "${SSH_KEY}" && ! -f "${SSH_KEY}" ]]; then
    echo "error: ssh key file not found: ${SSH_KEY}" >&2; exit 2
fi

SLOT_Q="32G"; PERSIST_Q="32G"; STAGING_Q="32G"; CONTAINERS_Q="64G"
MD_ESP="/dev/md/dxp4800-esp"
ROOT_LABEL="dxp4800-root"
ESP_LABEL="ESP_DXP4800"

# 256 GiB-class NVMe acceptance window (bytes). Rejects the internal 128 GiB
# UGOS SSD (~128e9) below and anything above 275 GB (wrong disk class).
MIN_BYTES=240000000000
MAX_BYTES=275000000000

describe_disk() {
    local dev="$1"
    local size=0 rot="?" model="?" tran="?"
    if [[ -b "${dev}" ]]; then
        size="$(blockdev --getsize64 "${dev}" 2>/dev/null || echo 0)"
        local base; base="$(basename "${dev}")"
        # Resolve partitions/stacked devices (e.g. nvme0n1p1) to whole disk.
        while [[ ! -e "/sys/block/${base}" && "${base}" == *p[0-9]* ]]; do
            base="${base%p[0-9]*}"
        done
        if [[ -e "/sys/block/${base}/queue/rotational" ]]; then
            rot="$(cat "/sys/block/${base}/queue/rotational")"
        fi
        model="$(cat "/sys/block/${base}/device/model" 2>/dev/null | tr -d ' ' || echo unknown)"
        tran="$(lsblk -dn -o TRAN "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
    fi
    echo "${size} ${rot} ${model} ${tran}"
}

check_disk() {
    local name="$1" dev="$2" ok=0
    read -r size rot model tran <<< "$(describe_disk "${dev}")"
    echo "  ${name}: ${dev}  size=${size} rotational=${rot} model=${model} tran=${tran}"
    if [[ ! -b "${dev}" ]]; then
        echo "    -> NOT FOUND as block device"; return 1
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
    return "${ok}"
}

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

echo "=== DXP4800 Plus installer ==="
echo "Target disks:"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  (dry-run: device probing skipped; plan assumes 256 GiB-class NVMe SSDs)"
    echo "  disk1: ${DISK1} (resolves to ${DEV1})"
    echo "  disk2: ${DISK2} (resolves to ${DEV2})"
else
    FAIL=0
    check_disk "disk1" "${DEV1}" || FAIL=1
    check_disk "disk2" "${DEV2}" || FAIL=1
    if [[ "${FAIL}" -ne 0 ]]; then
        echo "error: disk validation failed, aborting (no changes made)" >&2
        exit 1
    fi
    echo "Other disks present on this machine (will NOT be touched):"
    lsblk -dn -o NAME,SIZE,MODEL,TRAN 2>/dev/null | awk -v a="$(basename "${DEV1}")" -v b="$(basename "${DEV2}")" '$1 != a && $1 != b' || true
fi

echo ""
echo "--- Layout plan (destructive on the two disks above ONLY) ---"
cat <<PLAN
  ${DEV1} + ${DEV2}:
    p1  1 GiB, type EF00  -> mdadm RAID1 ${MD_ESP} (metadata 1.0, appears as
                           plain FAT32 to firmware), mkfs.vfat -F32 -n ${ESP_LABEL}
                           systemd-boot installed once; UEFI boot entries
                           registered separately for each SSD
    p2  rest, type 8300  -> btrfs RAID1 (-d raid1 -m raid1, label ${ROOT_LABEL})
                           degraded mount option so one SSD boots alone
    subvolumes (qgroup limits): @slot-a ${SLOT_Q}, @slot-b ${SLOT_Q},
                           @persist ${PERSIST_Q}, @staging ${STAGING_Q},
                           @containers ${CONTAINERS_Q}
    boot: UKI per slot in /EFI/Linux (dxp4800-slot-<a|b>[+tries].efi),
          kernel cmdline root=LABEL=${ROOT_LABEL} rootflags=subvol=@slot-<x>,degraded
PLAN
if [[ -n "${IMAGE}" ]]; then
    echo "  populate: extract ${IMAGE} into @slot-a via updater/update.sh"
fi
if [[ -n "${SSH_KEY}" ]]; then
    echo "  ssh-key: install ${SSH_KEY} as admin authorized_keys in @slot-a"
fi
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- end of plan (dry-run: no changes made) ---"
    exit 0
fi

echo ""
if [[ "${ASSUME_YES}" -eq 1 ]]; then
    echo "Proceeding (--yes given)."
else
    echo "WARNING: the next step DESTROYS all data on ${DEV1} and ${DEV2}."
    read -r -p "Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi

command -v sgdisk >/dev/null || { echo "error: sgdisk (gdisk) missing" >&2; exit 1; }
command -v mdadm >/dev/null || { echo "error: mdadm missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing" >&2; exit 1; }

for dev in "${DEV1}" "${DEV2}"; do
    echo "==> partitioning ${dev}"
    run wipefs -a "${dev}"
    run sgdisk --zap-all "${dev}"
    run sgdisk -n 1:0:+1GiB -t 1:EF00 -c 1:ESP_DXP4800 "${dev}"
    run sgdisk -n 2:0:0     -t 2:8300 -c 2:dxp4800-root "${dev}"
done
run partprobe "${DEV1}" "${DEV2}"
run udevadm settle

P1A="${DEV1}p1"; P1B="${DEV2}p1"; P2A="${DEV1}p2"; P2B="${DEV2}p2"
[[ "${DEV1}" == /dev/nvme* || "${DEV1}" == /dev/mmcblk* ]] || { P1A="${DEV1}1"; P2A="${DEV1}2"; }
[[ "${DEV2}" == /dev/nvme* || "${DEV2}" == /dev/mmcblk* ]] || { P1B="${DEV2}1"; P2B="${DEV2}2"; }
# SATA SSDs use plain numeric suffixes as well.
if [[ "${DEV1}" == /dev/sd* || "${DEV1}" == /dev/vd* || "${DEV1}" == /dev/hd* ]]; then
    P1A="${DEV1}1"; P2A="${DEV1}2"
fi
if [[ "${DEV2}" == /dev/sd* || "${DEV2}" == /dev/vd* || "${DEV2}" == /dev/hd* ]]; then
    P1B="${DEV2}1"; P2B="${DEV2}2"
fi

echo "==> creating ESP mirror ${MD_ESP} (RAID1, metadata 1.0)"
run mdadm --create "${MD_ESP}" --metadata=1.0 --level=1 --raid-devices=2 "${P1A}" "${P1B}"
run mkfs.vfat -F 32 -n "${ESP_LABEL}" "${MD_ESP}"

echo "==> creating btrfs RAID1 filesystem (label ${ROOT_LABEL})"
run mkfs.btrfs -d raid1 -m raid1 -L "${ROOT_LABEL}" "${P2A}" "${P2B}"

MNT="$(mktemp -d)"
run mount -o degraded "${P2A}" "${MNT}"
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
run rmdir "${MNT}"

echo "==> installing systemd-boot to ESP and registering per-disk UEFI entries"
ESP_MNT="$(mktemp -d)"
run mount "${MD_ESP}" "${ESP_MNT}"
run bootctl --esp-path="${ESP_MNT}" install
for disk in "${DEV1}" "${DEV2}"; do
    run efibootmgr --create --disk "${disk}" --part 1 \
        --label "DXP4800 (${disk##*/})" \
        --loader '\EFI\systemd\systemd-bootx64.efi'
done
run umount "${ESP_MNT}"
run rmdir "${ESP_MNT}"

if [[ -n "${IMAGE}" ]]; then
    echo "==> populating @slot-a from ${IMAGE}"
    "${SCRIPT_DIR}/../updater/update.sh" --slot a --image "${IMAGE}" --yes
fi

if [[ -n "${SSH_KEY}" ]]; then
    echo "==> installing admin SSH key into @slot-a"
    SLOT_MNT="$(mktemp -d)"
    run mount -o "subvol=@slot-a,degraded" "${P2A}" "${SLOT_MNT}"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
        mkdir -p "${SLOT_MNT}/etc/dxp4800/authorized_keys.d"
        cp "${SSH_KEY}" "${SLOT_MNT}/etc/dxp4800/authorized_keys.d/admin.pub"
        chmod 644 "${SLOT_MNT}/etc/dxp4800/authorized_keys.d/admin.pub"
    fi
    run umount "${SLOT_MNT}"
    run rmdir "${SLOT_MNT}"
    echo "    NOTE: map the key to the admin user in site configuration; the"
    echo "    image itself defines no users (see docs/install.md)."
fi

echo ""
echo "Installer finished. Next: boot entry selection is handled by"
echo "updater/update.sh (A/B default + boot counting). Plan output above is"
echo "also produced with --dry-run for CI verification."
