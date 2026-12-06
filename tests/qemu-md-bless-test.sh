#!/usr/bin/env bash
# QEMU boot-counting test with a hardware-like mdadm RAID1 ESP (metadata 1.0).
#
# Usage: qemu-md-bless-test.sh --image out/dxp4800-host_<ver>.raw [--timeout 600]
#
# The alpha.5 bless failed on real hardware with no diagnosis, while the
# plain single-disk QEMU bless test passed. The biggest remaining environment
# delta is the ESP: on hardware it is an mdadm RAID1 mirror (metadata 1.0,
# readable as plain FAT32 by firmware), and systemd-bless-boot resolves the
# ESP through its backing block device — the same family as install.sh's
# bootctl-on-md failure. This test reproduces that layout in QEMU:
#
#   disk1 (booted, GPT): p1 = ESP mirror member A, p2 = root (built image)
#   disk2 (GPT):         p1 = ESP mirror member B
#
# On the host (needs root/sudo for loop + mdadm + mounts): the two members
# are assembled into a metadata-1.0 mirror, formatted vfat, and populated
# with the bootloader, the UKI in counted (+3) form and a loader default —
# exactly what installer/install.sh + updater/update.sh produce. In the
# guest (test-only intrusions in this writable copy): a oneshot unit
# assembles /dev/vda1+/dev/vdb1 into /dev/md0 and mounts it at /efi before
# multi-user.target, so dxp4800-boot-complete sees the same md-backed /efi
# as hardware. The plain single-disk path is covered by qemu-bless-test.sh;
# this script covers the md path, including boot-complete's manual rename
# fallback (which exists precisely because systemd-bless-boot cannot
# resolve an md ESP).
#
# Passes iff the boot completes (DXP4800_BOOT_COMPLETE_OK), the bless line
# appears (either path), and the counted file is renamed back to the plain
# name on the ARRAY (inspected by re-assembling the mirror read-only on the
# host after QEMU exits).
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
BLESSED_RE="blessed via (systemd-bless-boot|manual rename fallback)"
POLL_INTERVAL=5

IMAGE=""; TIMEOUT=600

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) IMAGE="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${IMAGE}" && -f "${IMAGE}" ]] || { echo "error: --image <raw disk image> is required" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mdadm >/dev/null || { echo "error: mdadm missing (package mdadm)" >&2; exit 1; }

# Same PATH normalization as updater/installer (sbin tools under `su` shells).
if [[ ":${PATH}:" != *":/usr/sbin:"* ]]; then
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"
    export PATH
fi

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null || { echo "error: need root for loop/mdadm (or sudo)" >&2; exit 1; }
    SUDO=(sudo)
fi

WORK="$(mktemp -d)"
SERIAL_LOG="${WORK}/serial.log"
COPY="${WORK}/disk1.raw"
DISK2="${WORK}/disk2.raw"
echo "work dir: ${WORK}"

# losetup -P creates partition nodes asynchronously via udev; a use that is
# too quick (notably mdadm on ${LOOP}p1) fails with "No such device".
wait_for_part() { # $1 = partition device node
    local _
    for _ in $(seq 1 30); do
        [[ -b "$1" ]] && return 0
        sleep 1
    done
    echo "error: partition device $1 never appeared" >&2
    return 1
}

LOOP1=""; LOOP2=""; MD=""; ASSEMBLED="no"
cleanup() {
    if [[ "${ASSEMBLED}" == "yes" ]]; then
        "${SUDO[@]}" umount "${WORK}/md" 2>/dev/null || true
        "${SUDO[@]}" mdadm --stop "${MD}" 2>/dev/null || true
    fi
    "${SUDO[@]}" umount "${WORK}/root" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-orig" 2>/dev/null || true
    if [[ -n "${LOOP1}" ]]; then "${SUDO[@]}" losetup -d "${LOOP1}" 2>/dev/null || true; fi
    if [[ -n "${LOOP2}" ]]; then "${SUDO[@]}" losetup -d "${LOOP2}" 2>/dev/null || true; fi
    # The guest-root patch step writes root-owned files under WORK.
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
trap cleanup EXIT

cp --reflink=auto "${IMAGE}" "${COPY}"

# --- partition map of the built image (ESP = member A source) ---------------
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
    || { echo "error: ESP or root partition not found in ${COPY}" >&2; exit 2; }
ESP_OFF=$((ESP_START * SECTOR_SIZE)); ESP_LIM=$((ESP_SIZE * SECTOR_SIZE))
ROOT_OFF=$((ROOT_START * SECTOR_SIZE)); ROOT_LIM=$((ROOT_SIZE * SECTOR_SIZE))
ESP_MIB=$((ESP_LIM / 1024 / 1024))
echo "ESP: start=${ESP_START} size=${ESP_SIZE} (${ESP_MIB} MiB); root: start=${ROOT_START} size=${ROOT_SIZE}"

# --- stage the original ESP contents ----------------------------------------
"${SUDO[@]}" mkdir -p "${WORK}/esp-orig"
"${SUDO[@]}" mount -o "loop,offset=${ESP_OFF},sizelimit=${ESP_LIM},ro" "${COPY}" "${WORK}/esp-orig"
mapfile -t ORIG_UKIS < <(ls "${WORK}/esp-orig"/EFI/Linux/*.efi 2>/dev/null || true)
if [[ "${#ORIG_UKIS[@]}" -ne 1 ]]; then
    echo "error: expected exactly one UKI in built ESP, found ${#ORIG_UKIS[@]}" >&2
    ls -R "${WORK}/esp-orig/EFI" >&2 || true
    exit 1
fi
UKI_BASE="$(basename "${ORIG_UKIS[0]}")"
STUB="${UKI_BASE%.efi}"
COUNTED="${STUB}+3.efi"
echo "UKI: ${UKI_BASE} -> counted ${COUNTED}"
STAGE="${WORK}/esp-stage"
mkdir -p "${STAGE}"
cp -a "${WORK}/esp-orig/." "${STAGE}/"
"${SUDO[@]}" umount "${WORK}/esp-orig"
rm -rf "${STAGE:?}/loader"
mkdir -p "${STAGE}/loader"
mv "${STAGE}/EFI/Linux/${UKI_BASE}" "${STAGE}/EFI/Linux/${COUNTED}"
printf 'timeout 5\nconsole-mode max\ndefault %s\n' "${COUNTED}" > "${STAGE}/loader/loader.conf"

# --- disk2: second ESP member -------------------------------------------------
truncate -s "$((ESP_MIB + 16))M" "${DISK2}"
sfdisk "${DISK2}" >/dev/null <<EOF
label: gpt
size=${ESP_MIB}M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=ESP2
EOF

# --- assemble the metadata-1.0 mirror on the host -----------------------------
"${SUDO[@]}" modprobe raid1 2>/dev/null || true
LOOP1="$("${SUDO[@]}" losetup --show -fP "${COPY}")"
LOOP2="$("${SUDO[@]}" losetup --show -fP "${DISK2}")"
wait_for_part "${LOOP1}p1"
wait_for_part "${LOOP2}p1"
echo "members: ${LOOP1}p1 + ${LOOP2}p1"
# NOTE: no `yes | mdadm` pipe here: under `set -o pipefail`, yes(1) dies of
# SIGPIPE once mdadm has read its answer, failing the pipeline. A finite
# printf answers every prompt with no producer left running.
# --bitmap=none mirrors installer/install.sh exactly (a bitmap on a 512M
# ESP mirror is pointless, and its prompt would hang non-interactive use).
printf 'yes\nyes\nyes\n' | "${SUDO[@]}" mdadm --create /dev/md0 --metadata=1.0 \
    --bitmap=none --level=1 --raid-devices=2 "${LOOP1}p1" "${LOOP2}p1" >/dev/null
MD="/dev/md0"
# Dump the raw v1.0 superblock region for diagnosis (sector math is part of
# the validation: superblock must sit at (sectors-16)&~7 with matching
# recorded offset, sane max_dev, zero pads, correct checksum).
SB_DUMP_SKIP="$((ESP_SIZE - 16))"
echo "--- raw superblock bytes (member A, last 8 sectors) ---"
"${SUDO[@]}" dd if="${LOOP1}p1" bs=512 skip="${SB_DUMP_SKIP}" count=8 2>/dev/null | xxd | head -20 || true
# Wait for the initial sync to finish: stopping mid-resync leaves a
# resyncing-state superblock that a different kernel version may refuse to
# import (observed: written under 6.8, rejected by 6.12). A fully clean
# array has no such skew.
"${SUDO[@]}" mdadm --wait "${MD}" || true
echo "--- member superblocks as mdadm sees them: ---"
"${SUDO[@]}" mdadm --examine "${LOOP1}p1" "${LOOP2}p1" 2>&1 | grep -E '^(mdadm|/dev| +Magic| +Version| +UUID| +Name| +Creation| +Raid Level| +Raid Devices| +Checksum|Update Time|Events|Array Size|Used Dev Size|Superblock|State|Device Role|Internal Bitmap)' || true
"${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${MD}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/md"
"${SUDO[@]}" mount "${MD}" "${WORK}/md"
"${SUDO[@]}" cp -r "${STAGE}/." "${WORK}/md/"  # plain cp: vfat has no ownership to preserve (install.sh does the same)
"${SUDO[@]}" umount "${WORK}/md"
ASSEMBLED="yes"
"${SUDO[@]}" mdadm --stop "${MD}"
ASSEMBLED="no"
# Sanity: the mirror must re-assemble on the creating host before the guest
# ever sees it — a bad superblock fails here in seconds instead of after a
# 10-minute QEMU timeout.
"${SUDO[@]}" mdadm --assemble "${MD}" "${LOOP1}p1" "${LOOP2}p1" \
    || { echo "error: freshly created mirror does not re-assemble on this host" >&2; exit 1; }
"${SUDO[@]}" mdadm --detail "${MD}" | grep -E 'State :' || true
"${SUDO[@]}" mdadm --wait "${MD}" || true
"${SUDO[@]}" mdadm --stop "${MD}"
"${SUDO[@]}" losetup -d "${LOOP1}"; "${SUDO[@]}" losetup -d "${LOOP2}"
LOOP1=""; LOOP2=""
echo "md ESP populated with counted UKI ${COUNTED}"

# --- guest root: test-only md assembly unit + fstab patch ---------------------
"${SUDO[@]}" mkdir -p "${WORK}/root"
"${SUDO[@]}" mount -o "loop,offset=${ROOT_OFF},sizelimit=${ROOT_LIM}" "${COPY}" "${WORK}/root"
FSTAB="${WORK}/root/etc/fstab"
[[ -f "${FSTAB}" ]] || { echo "error: no etc/fstab in guest root" >&2; exit 1; }
# The hardware /efi line (mdadm mirror by LABEL) cannot assemble this early
# here either: the guest unit below does what the real boot does (assemble
# the mirror, then mount), so the fstab entry is replaced by the unit.
"${SUDO[@]}" sed -i -E 's|^([[:space:]]*[^#[:space:]].*[[:space:]]/efi[[:space:]])|# md-test disabled: \1|' "${FSTAB}"
# Without a /boot entry, systemd-gpt-auto-generator mounts the first ESP it
# finds (a mirror member) at /boot — and the kernel then refuses to import
# the busy member into the array ("not a valid v1.0 superblock"). A noauto
# entry suppresses the generator without mounting anything.
printf '/dev/vda1  /boot  vfat  noauto  0  2\n' | "${SUDO[@]}" tee -a "${FSTAB}" >/dev/null
"${SUDO[@]}" tee "${WORK}/root/usr/local/sbin/test-md-efi.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
# Test-only: mount the mdadm RAID1 (metadata 1.0) ESP mirror the way
# installer/install.sh lays it out, at /efi, before multi-user.target so
# dxp4800-boot-complete sees the same md-backed /efi as hardware. Every
# step is echoed to the console so a red run shows where assembly broke
# (service stdout only reaches the volatile journal); command output is
# captured and re-logged instead of piped (no SIGPIPE flakes).
say() { echo "test-md-efi: $*" > /dev/console 2>/dev/null || true; echo "test-md-efi: $*"; }
fail() {
    say "FAILED: $*"
    say "--- /proc/mdstat:"; cat /proc/mdstat > /dev/console 2>/dev/null || true
    say "--- lsblk:"; lsblk > /dev/console 2>/dev/null || true
    say "--- mdadm examine vda1:"; mdadm --examine /dev/vda1 > /dev/console 2>&1 || true
    say "--- mdadm examine vdb1:"; mdadm --examine /dev/vdb1 > /dev/console 2>&1 || true
    exit 1
}
say "members vda1/vdb1 block state:"
lsblk /dev/vda /dev/vdb > /dev/console 2>&1 || fail "vda/vdb not visible"
# Sector geometry the kernel uses to locate the v1.0 superblock
# ((sectors-16)&~7): if this differs from the host view, the kernel reads
# the wrong bytes and rejects a perfectly good superblock.
for d in vda vda1 vdb vdb1; do
    say "${d}: sectors=$(blockdev --getsz /dev/${d} 2>&1) logical-ss=$(blockdev --getss /dev/${d} 2>&1)"
done
# Read exactly what the kernel's super_1_load reads for v1.0
# (sb_start = (sectors-16)&~7, 4K): if this is not a valid superblock
# here, the guest sees different geometry than the host that wrote it.
for d in vda1 vdb1; do
    sz="$(blockdev --getsz /dev/${d} 2>/dev/null || echo 0)"
    off="$(( (sz - 16) & ~7 ))"
    say "${d}: kernel sb_start=${off} (sectors=${sz})"
    dd if="/dev/${d}" bs=512 skip="${off}" count=8 2>/dev/null | xxd | head -n 3 > /dev/console 2>&1 || true
done
# Belt-and-braces: if anything (e.g. gpt-auto) mounted a member, free it —
# the kernel will not import a busy device into the array.
umount /boot 2>/dev/null || true
mddev=""
# Probe first: superblock-free --build tells device-level problems apart
# from superblock-validation ones (the observed 6.12 rejection happens at
# validation). Torn down right after; the real assembly below is what /efi
# ends up on.
if out="$(mdadm --build /dev/md9 --level=1 --raid-devices=2 /dev/vda1 /dev/vdb1 2>&1)"; then
    say "build probe: md9 assembled without superblock: ${out}"
    say "build probe: $(cat /proc/mdstat | tr '\n' ' ')"
    mdadm --stop /dev/md9 2>&1 || true
else
    say "build probe: even superblock-free assembly failed: ${out}"
fi
if grep -qE '^md[0-9]+ : active' /proc/mdstat 2>/dev/null; then
    mddev="/dev/$(grep -oE '^md[0-9]+' /proc/mdstat | head -n 1)"
    say "reusing auto-assembled ${mddev} (initrd/udev incremental assembly)"
fi
if [[ -z "${mddev}" ]]; then
    say "assembling /dev/vda1 + /dev/vdb1 into /dev/md0"
    out="$(mdadm --assemble --verbose /dev/md0 /dev/vda1 /dev/vdb1 2>&1)" \
        || { say "mdadm output: ${out}"; fail "mdadm --assemble failed"; }
    say "mdadm output: ${out}"
    mddev=/dev/md0
fi
say "mounting ${mddev} at /efi"
out="$(mount "${mddev}" /efi 2>&1)" \
    || { say "mount output: ${out}"; fail "mount ${mddev} at /efi failed"; }
say "mounted: $(findmnt -n -o SOURCE,FSTYPE,OPTIONS /efi 2>&1 || echo findmnt-failed)"
SCRIPT
"${SUDO[@]}" chmod +x "${WORK}/root/usr/local/sbin/test-md-efi.sh"
echo "--- injected guest script (first 45 lines) ---"
cat "${WORK}/root/usr/local/sbin/test-md-efi.sh" | head -n 45 || true
echo "--- end of injected guest script ---"
"${SUDO[@]}" tee "${WORK}/root/etc/systemd/system/test-md-efi.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only mdadm ESP assembly for the md-bless QEMU test
Documentation=file:/etc/dxp4800/README
# Runs before multi-user.target so dxp4800-boot-complete (After that target)
# always sees the md-backed /efi, like hardware does.
DefaultDependencies=no
After=local-fs.target
Before=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/test-md-efi.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" mkdir -p "${WORK}/root/etc/systemd/system/multi-user.target.wants"
"${SUDO[@]}" ln -sf ../test-md-efi.service \
    "${WORK}/root/etc/systemd/system/multi-user.target.wants/test-md-efi.service"
echo "--- guest fstab /efi lines ---"
grep -E '/efi' "${FSTAB}" || true
"${SUDO[@]}" umount "${WORK}/root"

# --- boot both disks (writable: post-boot array inspection) -------------------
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
        cp "${SERIAL_LOG}" "${QEMU_ARTIFACT_DIR}/md-bless-serial.log"
    fi
}

echo "booting md-ESP copy (deadline ${TIMEOUT}s)"
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${COPY},format=raw,if=virtio" \
    -drive "file=${DISK2},format=raw,if=virtio" \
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
if grep -qE "${BLESSED_RE}" "${SERIAL_LOG}" 2>/dev/null; then
    echo "bless line observed on md-backed /efi"
else
    echo "FAIL: bless line '${BLESSED_RE}' missing: counted md boot was skipped, not blessed" >&2
    FAILURES=1
fi

# --- post-boot: re-assemble the mirror read-only and check the rename ---------
LOOP1="$("${SUDO[@]}" losetup --show -fP "${COPY}")"
LOOP2="$("${SUDO[@]}" losetup --show -fP "${DISK2}")"
wait_for_part "${LOOP1}p1"
wait_for_part "${LOOP2}p1"
"${SUDO[@]}" mdadm --assemble --readonly /dev/md0 "${LOOP1}p1" "${LOOP2}p1"
MD="/dev/md0"; ASSEMBLED="yes"
"${SUDO[@]}" mount -o ro /dev/md0 "${WORK}/md"
mapfile -t AFTER < <(ls "${WORK}/md"/EFI/Linux/ || true)
"${SUDO[@]}" umount "${WORK}/md"
"${SUDO[@]}" mdadm --stop /dev/md0
ASSEMBLED="no"
"${SUDO[@]}" losetup -d "${LOOP1}"; "${SUDO[@]}" losetup -d "${LOOP2}"
LOOP1=""; LOOP2=""; MD=""
echo "EFI/Linux on md array after boot: ${AFTER[*]:-<empty>}"

leftover=0
for f in "${AFTER[@]+"${AFTER[@]}"}"; do
    if [[ "${f}" == "${COUNTED}" ]]; then
        echo "FAIL: counted UKI still present on md ESP after boot: ${f}" >&2
        leftover=1
    fi
done
[[ "${leftover}" -eq 0 ]] || FAILURES=1
found=0
for f in "${AFTER[@]+"${AFTER[@]}"}"; do
    [[ "${f}" == "${UKI_BASE}" ]] && found=1
done
if [[ "${found}" -ne 1 ]]; then
    echo "FAIL: plain UKI ${UKI_BASE} not restored on md ESP (files: ${AFTER[*]:-})" >&2
    FAILURES=1
fi

if [[ "${FAILURES}" -ne 0 ]]; then
    exit 1
fi
echo "PASS: md-ESP counted UKI ${COUNTED} renamed back to ${UKI_BASE} by bless"
