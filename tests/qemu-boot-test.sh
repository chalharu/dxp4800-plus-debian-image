#!/usr/bin/env bash
# QEMU boot test for the mkosi-built disk image.
#
# Usage: qemu-boot-test.sh --image out/dxp4800-host_<ver>.raw [--timeout 300]
#
# Boots the image with OVMF (UEFI), captures the serial console, and passes
# iff the in-image health gate prints DXP4800_BOOT_COMPLETE_OK.
#
# The serial log is polled while QEMU runs: success is reported the moment the
# marker appears (no waiting out the full --timeout). --timeout is only the
# give-up deadline. If QEMU_ARTIFACT_DIR is set, serial.log is copied there
# for CI failure diagnostics.
#
# Coverage (see docs/qemu.md): verifies kernel, initrd, systemd boot to
# multi-user, first-boot key generation tolerance, and the health-gate path
# WITHOUT the ZFS gate (no pools configured). It does NOT reproduce the real
# hardware layout: single disk (no mdadm ESP mirror, no btrfs RAID1), no
# efibootmgr entries, no Aquantia/I226-V NICs, no A/B slot switching.
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
POLL_INTERVAL=5

IMAGE=""; TIMEOUT=300

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) IMAGE="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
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

save_artifact() {
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" && -f "${SERIAL_LOG}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${SERIAL_LOG}" "${QEMU_ARTIFACT_DIR}/serial.log"
    fi
}

echo "booting ${IMAGE} (deadline ${TIMEOUT}s, polling every ${POLL_INTERVAL}s)"
# -snapshot: guest writes go to a temporary overlay; the image file itself is
# never modified, so the tested bytes stay identical to the published bytes
# (CI re-verifies SHA256SUMS after this test).
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -snapshot \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${IMAGE},format=raw,if=virtio" \
    -net none -nographic -serial "file:${SERIAL_LOG}" \
    -no-reboot &
QEMU_PID=$!
stop_qemu() {
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
}

START="${SECONDS}"
while true; do
    if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        echo "PASS: boot-complete marker observed after $((SECONDS - START))s"
        # Uncounted QEMU boot must take the explicit skip path (never bless,
        # never gate-fail): locks the non-counted branch of boot-complete.
        if grep -qF "no active boot counting" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: uncounted boot took the explicit skip path"
        else
            echo "FAIL: boot-complete marker without the uncounted-skip line" >&2
            save_artifact
            stop_qemu
            exit 1
        fi
        # getty@tty1 must never flap on a missing /bin/login: without the
        # login package the console has no credential prompt (SSH is
        # unaffected, it never execs /bin/login).
        if grep -qF "can't exec /bin/login" "${SERIAL_LOG}" 2>/dev/null; then
            echo "FAIL: getty@tty1 cannot exec /bin/login (login package missing?)" >&2
            save_artifact
            stop_qemu
            exit 1
        fi
        echo "PASS: no getty /bin/login exec failures in serial log"
        save_artifact
        stop_qemu
        exit 0
    fi
    if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
        echo "qemu exited before printing the marker" >&2
        break
    fi
    if (( SECONDS - START >= TIMEOUT )); then
        echo "deadline reached (${TIMEOUT}s) without marker" >&2
        break
    fi
    sleep "${POLL_INTERVAL}"
done

stop_qemu
save_artifact

echo "--- serial tail ---"
tail -n 40 "${SERIAL_LOG}" || true
echo "-------------------"

echo "FAIL: ${MARKER} not found in serial log" >&2
exit 1
