#!/usr/bin/env bash
# QEMU boot test for the mkosi-built disk image.
#
# Usage: qemu-boot-test.sh --image out/dxp4800-host_<ver>.raw [--timeout 300]
#
# Boots the image with OVMF (UEFI), captures the serial console, and passes
# iff the in-image health gate prints DXP4800_BOOT_COMPLETE_OK.
#
# Coverage (see docs/qemu.md): verifies kernel, initrd, systemd boot to
# multi-user, first-boot key generation tolerance, and the health-gate path
# WITHOUT the ZFS gate (no pools configured). It does NOT reproduce the real
# hardware layout: single disk (no mdadm ESP mirror, no btrfs RAID1), no
# efibootmgr entries, no Aquantia/I226-V NICs, no A/B slot switching.
set -euo pipefail

IMAGE=""; TIMEOUT=300

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) IMAGE="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${IMAGE}" && -f "${IMAGE}" ]] || { echo "error: --image <raw disk image> is required" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
SERIAL_LOG="${WORK}/serial.log"

# Locate an OVMF (CODE, VARS template) pair. Debian's ovmf package ships
# versioned pairs (e.g. OVMF_CODE_4M.fd + OVMF_VARS_4M.fd); the VARS template
# must match the CODE build — using a copy of CODE as VARS is wrong and makes
# boots fail or behave erratically.
CODE_VARS_PAIRS=(
    "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd"
    "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"
    "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd:/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"
    "/usr/share/qemu/OVMF.fd:/usr/share/qemu/OVMF_VARS.fd"
)
CODE=""; VARS_TEMPLATE=""
for pair in "${CODE_VARS_PAIRS[@]}"; do
    code="${pair%%:*}"; vars="${pair##*:}"
    if [[ -f "${code}" ]]; then CODE="${code}"; VARS_TEMPLATE="${vars}"; break; fi
done
[[ -n "${CODE}" ]] || { echo "error: no OVMF_CODE firmware found (install package 'ovmf')" >&2; exit 1; }
if [[ -f "${VARS_TEMPLATE}" ]]; then
    cp "${VARS_TEMPLATE}" "${WORK}/OVMF_VARS.fd"
else
    # No template for this CODE build: create a zeroed VARS region the size
    # of CODE. Firmware re-initializes it on first boot; warn so CI logs show
    # the fallback was used.
    echo "warning: no OVMF_VARS template for ${CODE}; using zeroed VARS (fallback)" >&2
    cp --sparse=always /dev/null "${WORK}/OVMF_VARS.fd"
    truncate -s "$(stat -c %s "${CODE}")" "${WORK}/OVMF_VARS.fd"
fi

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
else
    echo "warning: /dev/kvm not usable (missing or permission denied); falling back to TCG (slower)" >&2
fi

echo "booting ${IMAGE} (timeout ${TIMEOUT}s, serial -> ${SERIAL_LOG})"
# shellcheck disable=SC2086
timeout "${TIMEOUT}" qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${IMAGE},format=raw,if=virtio" \
    -net none -nographic -serial "file:${SERIAL_LOG}" \
    -no-reboot || true

echo "--- serial tail ---"
tail -n 40 "${SERIAL_LOG}" || true
echo "-------------------"

if grep -q "DXP4800_BOOT_COMPLETE_OK" "${SERIAL_LOG}"; then
    echo "PASS: boot-complete marker observed"
    exit 0
fi

echo "FAIL: DXP4800_BOOT_COMPLETE_OK not found in serial log" >&2
exit 1
