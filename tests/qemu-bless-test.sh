#!/usr/bin/env bash
# QEMU boot-counting test: prove the A/B bless path renames a counted UKI.
#
# Usage: qemu-bless-test.sh --image out/dxp4800-host_<ver>.raw [--timeout 600]
#
# Procedure on a writable COPY of the image (the original is never touched):
#   1. Locate the ESP (GPT type C12A7328-...) via sfdisk, mount it, and move
#      the single UKI under EFI/Linux/ to the counted form <stub>+3.efi
#      (the same single-number form updater/update.sh installs).
#   2. Point loader/loader.conf `default` at the counted file and patch the
#      copy's /etc/fstab so the guest mounts THIS ESP at /efi by kernel
#      device path (/dev/vda1: the script boots a single virtio disk, so
#      the ESP is always the first partition and the node exists without
#      waiting for udev symlinks. Test-copy-only: the shipped fstab
#      targets the hardware mdadm ESP by LABEL and would not match here).
#   3. Boot the copy under OVMF (writable, no -snapshot), wait for
#      DXP4800_BOOT_COMPLETE_OK *and* the "blessed via systemd-bless-boot"
#      console line (a silent skip must NOT pass this test).
#   4. Re-mount the ESP and assert the UKI was renamed back to the plain
#      name (the counted file is gone): that rename IS the bless. The ESP
#      state is dumped even on failure so a red run stays diagnosable.
#
# Fails (non-zero) when: no UKI found, boot marker missing, bless line
# missing (e.g. bless binary absent from the image), or the counted file
# survives the boot. Requires root (loop mounts) — uses sudo when not root.
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
BLESSED="blessed via systemd-bless-boot"
POLL_INTERVAL=5

IMAGE=""; TIMEOUT=600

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
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null || { echo "error: need root for loop mounts (or sudo)" >&2; exit 1; }
    SUDO=(sudo)
fi

WORK="$(mktemp -d)"
cleanup_work() { rm -rf "${WORK}"; }
trap cleanup_work EXIT
COPY="${WORK}/bless-test.raw"
SERIAL_LOG="${WORK}/serial.log"
cp --reflink=auto "${IMAGE}" "${COPY}"

# --- partition map -------------------------------------------------------
SECTOR_SIZE="$(sfdisk -d "${COPY}" | awk -F'[ :]+' '/sector-size/ {print $NF; exit}')"
[[ "${SECTOR_SIZE}" =~ ^[0-9]+$ ]] || SECTOR_SIZE=512
ESP_START=""; ESP_SIZE=""; ROOT_START=""; ROOT_SIZE=0
while IFS= read -r line; do
    [[ "${line}" =~ ^[^:]+[0-9]+[[:space:]]*: ]] || continue
    start="$(sed -n 's/.*start=[[:space:]]*\([0-9]*\).*/\1/p' <<< "${line}")"
    size="$(sed -n 's/.*size=[[:space:]]*\([0-9]*\).*/\1/p' <<< "${line}")"
    type="$(sed -n 's/.*type=\([^,]*\).*/\1/p' <<< "${line}" | tr '[:lower:]' '[:upper:]')"
    if [[ "${type}" == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" ]]; then
        ESP_START="${start}"; ESP_SIZE="${size}"
    elif (( size > ROOT_SIZE )); then
        ROOT_START="${start}"; ROOT_SIZE="${size}"
    fi
done < <(sfdisk -d "${COPY}")
[[ -n "${ESP_START}" && -n "${ROOT_START}" ]] \
    || { echo "error: ESP or root partition not found in ${COPY} (sfdisk -d output unexpected)" >&2; exit 2; }
echo "ESP: start=${ESP_START} size=${ESP_SIZE} (sector=${SECTOR_SIZE})"
echo "root: start=${ROOT_START} size=${ROOT_SIZE}"

ESP_OFF=$((ESP_START * SECTOR_SIZE)); ESP_LIM=$((ESP_SIZE * SECTOR_SIZE))
ROOT_OFF=$((ROOT_START * SECTOR_SIZE)); ROOT_LIM=$((ROOT_SIZE * SECTOR_SIZE))

# --- ESP: move UKI to counted form, pin loader default --------------------
"${SUDO[@]}" mkdir -p "${WORK}/esp"
"${SUDO[@]}" mount -o "loop,offset=${ESP_OFF},sizelimit=${ESP_LIM}" "${COPY}" "${WORK}/esp"
esp_cleanup() { "${SUDO[@]}" umount "${WORK}/esp" 2>/dev/null || true; }
trap 'esp_cleanup; cleanup_work' EXIT
mapfile -t UKIS < <(ls "${WORK}/esp"/EFI/Linux/*.efi 2>/dev/null || true)
if [[ "${#UKIS[@]}" -ne 1 ]]; then
    echo "error: expected exactly one UKI under EFI/Linux, found ${#UKIS[@]}" >&2
    ls -R "${WORK}/esp/EFI" >&2 || true
    exit 1
fi
UKI_BASE="$(basename "${UKIS[0]}")"
STUB="${UKI_BASE%.efi}"
COUNTED="${STUB}+3.efi"
echo "UKI: ${UKI_BASE} -> counted ${COUNTED}"
"${SUDO[@]}" mv "${WORK}/esp/EFI/Linux/${UKI_BASE}" "${WORK}/esp/EFI/Linux/${COUNTED}"
"${SUDO[@]}" mkdir -p "${WORK}/esp/loader"
printf 'timeout 5\nconsole-mode max\ndefault %s\n' "${COUNTED}" | "${SUDO[@]}" tee "${WORK}/esp/loader/loader.conf" >/dev/null
"${SUDO[@]}" umount "${WORK}/esp"
trap cleanup_work EXIT

# --- root: mount THIS ESP at /efi (test-copy-only fstab patch) ------------
"${SUDO[@]}" mkdir -p "${WORK}/root"
"${SUDO[@]}" mount -o "loop,offset=${ROOT_OFF},sizelimit=${ROOT_LIM}" "${COPY}" "${WORK}/root"
root_cleanup() { "${SUDO[@]}" umount "${WORK}/root" 2>/dev/null || true; }
trap 'root_cleanup; cleanup_work' EXIT
FSTAB="${WORK}/root/etc/fstab"
[[ -f "${FSTAB}" ]] || { echo "error: no etc/fstab in guest root" >&2; exit 1; }
# Comment out the hardware /efi line (LABEL=ESP_DXP4800, mdadm mirror) and
# mount this copy's ESP by kernel device path instead (/dev/vda1: this
# script boots exactly one virtio disk, so the ESP is its first partition;
# the devtmpfs node exists long before udev symlinks). Test-copy-only.
"${SUDO[@]}" sed -i -E 's|^([[:space:]]*[^#[:space:]].*[[:space:]]/efi[[:space:]])|# bless-test disabled: \1|' "${FSTAB}"
printf '/dev/vda1  /efi  vfat  defaults,nofail  0  2\n' | "${SUDO[@]}" tee -a "${FSTAB}" >/dev/null
echo "--- guest fstab /efi lines ---"
grep -E '/efi' "${FSTAB}" || true
"${SUDO[@]}" umount "${WORK}/root"
trap cleanup_work EXIT

# --- boot the writable copy (no -snapshot: post-boot ESP inspection) ------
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
    echo "warning: no OVMF_VARS template for ${CODE}; using zeroed VARS (fallback)" >&2
    cp --sparse=always /dev/null "${WORK}/OVMF_VARS.fd"
    truncate -s "$(stat -c %s "${CODE}")" "${WORK}/OVMF_VARS.fd"
fi

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
else
    echo "warning: /dev/kvm not usable; falling back to TCG (slower)" >&2
fi

save_artifact() {
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" && -f "${SERIAL_LOG}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${SERIAL_LOG}" "${QEMU_ARTIFACT_DIR}/bless-serial.log"
    fi
}

echo "booting counted-UKI copy ${COPY} (deadline ${TIMEOUT}s)"
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${COPY},format=raw,if=virtio" \
    -net none -nographic -serial "file:${SERIAL_LOG}" \
    -no-reboot &
QEMU_PID=$!
stop_qemu() {
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
}

BOOTED=0
START="${SECONDS}"
while true; do
    if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        BOOTED=1
        break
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

# --- post-boot ESP state (always dumped, even on failure) ------------------
"${SUDO[@]}" mount -o "loop,offset=${ESP_OFF},sizelimit=${ESP_LIM},ro" "${COPY}" "${WORK}/esp" \
    || { echo "FAIL: cannot re-mount ESP for inspection" >&2; exit 1; }
mapfile -t AFTER < <(ls "${WORK}/esp"/EFI/Linux/ || true)
"${SUDO[@]}" umount "${WORK}/esp"
echo "EFI/Linux after boot: ${AFTER[*]:-<empty>}"

FAILURES=0
if [[ "${BOOTED}" -ne 1 ]]; then
    echo "--- serial tail ---"
    tail -n 40 "${SERIAL_LOG}" || true
    echo "-------------------"
    echo "FAIL: ${MARKER} not found in serial log" >&2
    FAILURES=1
else
    echo "boot-complete marker observed after $((SECONDS - START))s"
fi
if ! grep -qF "${BLESSED}" "${SERIAL_LOG}" 2>/dev/null; then
    echo "FAIL: bless line '${BLESSED}' missing: the counted boot was skipped, not blessed" >&2
    FAILURES=1
else
    echo "bless line observed: counted boot was blessed, not skipped"
fi
# The counted name is gone only when bless renamed it back: the plain
# Debian kernel version itself contains '+' (6.12.113+deb13), so match the
# exact counted file instead of any '+'.
leftover=0
for f in "${AFTER[@]}"; do
    if [[ "${f}" == "${COUNTED}" ]]; then
        echo "FAIL: counted UKI still present after boot: ${f}" >&2
        leftover=1
    fi
done
[[ "${leftover}" -eq 0 ]] || FAILURES=1
found=0
for f in "${AFTER[@]}"; do
    [[ "${f}" == "${UKI_BASE}" ]] && found=1
done
if [[ "${found}" -ne 1 ]]; then
    echo "FAIL: plain UKI ${UKI_BASE} not restored by bless (files: ${AFTER[*]})" >&2
    FAILURES=1
fi

if [[ "${FAILURES}" -ne 0 ]]; then
    exit 1
fi
echo "PASS: counted UKI ${COUNTED} renamed back to ${UKI_BASE} by bless"
