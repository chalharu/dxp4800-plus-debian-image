#!/usr/bin/env bash
# QEMU single-lung root test (alpha.15 item-1, T2/T3 acceptance harness).
#
# Usage: qemu-degraded-root-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hash>] [--side a|b|both|emergency|debug|debug-timeout]
#        [--timeout 1500] [--ssh-port 2225]
#
# This is the regression test for the 2026-12-13 hardware T2 finding: with
# one OS SSD's GPT deleted, the host stopped in initrd with
#   Timed out waiting for device dev-disk-by\x2dlabel-dxp4800\x2droot.device
# and fell into emergency mode (root locked, no shell, no reboot), so the
# gate log shows no trace — the stop happens at the initrd/root-mount
# stage, before any userspace record can exist. The deployed cmdline was
#   root=LABEL=dxp4800-root rootflags=subvol=@slot-a,degraded ro
#   console=ttyS0,115200n8 rd.emergency=reboot panic=60
# i.e. the production shape INCLUDING the degraded flag — yet the by-label
# device never resolved.
#
# Layout (built on the host, requires root or passwordless sudo for loop
# devices, btrfs and mounts — same privilege level as a real deploy):
#   diskA (GPT): p1 512M ESP + p2 btrfs member 1 of 2
#   diskB (GPT): p1 512M ESP + p2 btrfs member 2 of 2
#   wiped (no GPT): the T2-faithful witness disk for the lung boots
#   tankdisk (no GPT): spare disk for the item-2 dataset proof — the
#     control boot creates a tank pool on it and proves datasets
#     mount and read-write (the lung boots leave it alone)
#   btrfs RAID1 (-d raid1 -m raid1, LABEL=dxp4800-root) across Ap2+Bp2 —
#   the installer/install.sh layout exactly (minus the md ESP mirror and
#   the slog reservation, which are orthogonal to the root-mount stage:
#   the ESP mirror is standard mdadm incremental assembly and rides
#   hardware acceptance; a degraded-root proof must not depend on it).
#   @slot-a is deployed by the real updater (update.sh --root-dev), both
#   ESP members are populated IDENTICALLY (bootloader + UKI + loader),
#   so either disk alone is a complete boot source.
#
# Sides (T2/T3 analogues — each proves the OTHER disk boots alone):
#   a: boot diskA with a zeroed partitionless disk as vdb (the T2 shape:
#      the wiped SSD is still physically present, just GPT-less, so the
#      guest must resolve root from the surviving member while an empty
#      disk is also being probed — the exact condition that wedged hw).
#   b: boot diskB with the same zeroed disk as vdb (mirror case, T3).
#   both: control boot with diskA+diskB (proves the pair is healthy),
#      then every ESP member is re-armed to the pristine staged counted
#      entry (the control bless strips +N on one member and the loader
#      decrements +N on every counted boot — without the re-arm a lung
#      would boot uncounted/decremented/doubled and prove nothing),
#      then side a, then side b, then the emergency side (proves
#      unmanned recovery from an unmountable root), then the debug
#      side (isolates initrd drop-in loading from the device-timeout
#      path — see below) plus a debug-logged timeout-path entry.
#   debug: boot diskA with systemd.unit=emergency.target appended (a
#      gen-99 UKI built from the tarball kernel + repacked initrd):
#      enters initrd emergency immediately on a HEALTHY disk, so the
#      drop-in echo on serial proves the initrd unit loaded the
#      drop-in, and the QEMU exit proves the client-side reboot fired.
#      When the timeout-path emergency hangs, this tells loading apart
#      from timeout-path specifics.
#
# The emergency side (unattended-recovery proof): diskE is diskA with
# the root member's superblocks destroyed. The boot must time out on
# the root device and REBOOT on its own — never hang at the
# root-locked prompt the old rd.emergency left behind (dracut-only,
# proven ignored by the T2 serial; and the tempting
# systemd.emergency_action=reboot does not exist at all — no such
# option in systemd v257, verified against the shipped binary).
# Two layers provide the reboot: (a) the image's emergency.service
# drop-in queues a client-side reboot before sulogin starts (covers
# every emergency shell, including host-side ones); (b) the
# initrd-root-device.target OnFailure=dxp4800-timeout-reboot.service
# fires when the device wait expires — the debug serial proves
# OnFailure triggers on the dependency result, where a FailureAction
# would need a failed state that never comes — and the oneshot
# reboots client-side with no manager job to lose. T2 proved the
# timeout isolation can reach emergency.service without executing
# layer (a) (same initrd bytes echo+reboot under
# systemd.unit=emergency.target yet reach sulogin with neither on the
# timeout path, because that boot pivots to the host before any
# initrd emergency). A device-unit JobTimeoutAction was tried and
# deliberately removed: the by-label device is legitimately absent on
# raw/uncounted boots (nofail mounts), so a device-level action
# reboots healthy machines. Layer (b) preempts the shell entirely,
# so the timeout side asserts the QEMU exit plus the absence of
# sulogin text rather than the echo.
# The debug-timeout UKI adds systemd.log_target=console so the
# manager's own drop-in/job/action lines reach serial (its debug is
# journal-only by default and could never tell "not loaded" from
# "loaded but not fired").
#
# Passes per side iff ALL hold:
#   1. boot-complete marker on serial (unmanned completion, no emergency);
#   2. NO "Timed out waiting for device" and no emergency/sulogin text;
#   3. admin SSH key login works (network reached = device is serving);
#   4. booted slot is @slot-a with root mounted degraded (findmnt OPTIONS);
#   5. btrfs reports the limping mirror (a missing-member row: the
#      shipped btrfs-progs prints `path MISSING` device rows, older
#      releases print the `Some devices missing` banner);
#   6. /persist is mounted and the gate log carries a pass record;
#   7. the gate verdict discriminates by the MIRROR probe's signature
#      ("root mirror limping"): lungs record degraded=true WITH the
#      signature (the bit alone would pass for the wrong reason) and
#      gate-watch --dry-run (isolated cursor: the in-guest service
#      advances the real cursor on every boot) decides to mail the
#      degraded story; control records non-degraded and the probe
#      stays quiet. A staged system-persist generation makes this
#      comparison meaningful: without one early-config exits before
#      the probe, so every boot would read degraded for the
#      no-generation reason instead of the mirror state;
#   8. the unmanned-reboot drop-in is present in the image and
#      emergency.service verifies (parse proof on the booted system);
#   9. the tank pool imports and reads/writes on every boot
#      (control creates it with -m /mnt/tank — the slot root is
#      read-only so the default /tank can never be created — lungs
#      import it) — the OS lung must not break the data pool.
# ESP md-mirror assembly and SLOG ride real-hardware acceptance (no md
# in this harness by design); degraded-root proof must not depend on
# them. QEMU device names (vda/vdb) stand in for the OS SSDs; the udev
# gate lifted here is name-independent (it keys on ID_FS_LABEL).
# QEMU cannot prove SMTP delivery (no credentials) — that stays a
# hardware acceptance item, stated in the PR.
#
# Test-only intrusions (never shipped: they live in this writable copy):
#   - etc/systemd/network/10-qemu-test.network (DHCP for the virtio NIC).
#   - etc/fstab x-systemd.device-timeout 10s -> 90s (TCG discovery race;
#     production 10s is hardware acceptance only, never this harness).
#   - a udev-state probe unit (by-label/by-uuid/blkid dump before
#     boot-complete, so a red run shows whether the symlink never existed
#     or just arrived too late).
# Everything else is exactly what update.sh deployed.
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
BLESSED_RE="blessed via systemd-bless-boot"
FALLBACK_RE="blessed via manual rename fallback"
TIMEOUT_NEEDLE="Timed out waiting for device"
EMERGENCY_NEEDLE="Welcome to emergency mode"
# The emergency-side proof must not depend on sulogin text: the unmanned
# reboot (emergency.service drop-in) can win the race and kill sulogin
# before it prints. The device timeout is the deterministic pre-reboot
# evidence (it is what proves the root was unmountable).
ROOT_TIMEOUT_NEEDLE="Timed out waiting for device"
SULOGIN_NEEDLE="Give root password"
# The drop-in's own console audit line: the only proof the initrd unit
# actually executed the helper (serial shows it even when the reboot
# that follows kills every other channel).
UNMANNED_NEEDLE="dxp4800: emergency emergency on a counted boot: reboot"
POLL_INTERVAL=5

TAR=""; SHA256=""; SIDE="both"; TIMEOUT=600; SSHPORT=2225

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar) TAR="${2:?}"; shift 2 ;;
        --sha256) SHA256="${2:?}"; shift 2 ;;
        --side) SIDE="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --ssh-port) SSHPORT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
[[ "${SIDE}" == a || "${SIDE}" == b || "${SIDE}" == both || "${SIDE}" == emergency || "${SIDE}" == debug || "${SIDE}" == debug-timeout ]] \
    || { echo "error: --side must be a, b, both, or emergency" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing (package btrfs-progs)" >&2; exit 1; }
command -v ssh >/dev/null || { echo "error: ssh missing (package openssh-client)" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "error: ssh-keygen missing (package openssh-client)" >&2; exit 1; }
command -v ukify >/dev/null || { echo "error: ukify missing (package systemd-ukify)" >&2; exit 1; }
command -v objcopy >/dev/null || { echo "error: objcopy missing (package binutils)" >&2; exit 1; }

if [[ ":${PATH}:" != *":/usr/sbin:"* ]]; then
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH}"
    export PATH
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

SUDO=()
if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null || { echo "error: need root for loop devices (or sudo)" >&2; exit 1; }
    SUDO=(sudo)
fi

wait_for_part() { # $1 = partition device node
    local _
    for _ in $(seq 1 30); do
        [[ -b "$1" ]] && return 0
        sleep 1
    done
    echo "error: partition device $1 never appeared" >&2
    return 1
}

WORK="$(mktemp -d)"
DISKA="${WORK}/diskA.raw"
DISKB="${WORK}/diskB.raw"
WIPED="${WORK}/wiped.raw"
TANKDISK="${WORK}/tank.raw"
ESPDIR="${WORK}/esp"
echo "work dir: ${WORK}"

LOOPA=""; LOOPB=""
QEMU_PID=""
cleanup() {
    if [[ -n "${QEMU_PID:-}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    if [[ -n "${LOOPA:-}" ]]; then "${SUDO[@]}" losetup -d "${LOOPA}" 2>/dev/null || true; fi
    if [[ -n "${LOOPB:-}" ]]; then "${SUDO[@]}" losetup -d "${LOOPB}" 2>/dev/null || true; fi
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
trap cleanup EXIT

ssh_guest() { # remote command; prints stdout (never fails the harness)
    ssh -i "${WORK}/admin" -p "${SSHPORT}" \
        -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        "admin@127.0.0.1" "$@" 2>/dev/null || true
}

save_artifact() { # $1 = serial label
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${WORK}/serial-$1.log" "${QEMU_ARTIFACT_DIR}/qemu-degraded-root-$1-serial.log" 2>/dev/null || true
    fi
}

stop_qemu() { # $1 = serial label
    save_artifact "$1"
    if [[ -n "${QEMU_PID:-}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        QEMU_PID=""
    fi
    save_artifact "$1"
}

# --- shared OVMF firmware ----------------------------------------------------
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

# --- keypair for the admin login -------------------------------------------
ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ADMIN_PUB="${WORK}/admin.pub"

# --- 1. partition both disks identically ------------------------------------
for disk in "${DISKA}" "${DISKB}"; do
    truncate -s 6G "${disk}"
    sfdisk "${disk}" >/dev/null <<'EOF'
label: gpt
size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=ESP
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=root
EOF
done
# The T2 faithful witness: a present-but-partitionless disk (GPT deleted,
# as on the wiped Apacer). All zeros == no partition table, exactly what
# the kernel sees after sgdisk --zap-all (partition-area bytes become
# unaddressable without the table).
truncate -s 6G "${WIPED}"
# A spare disk for the item-2 dataset proof (control boot creates a tank
# pool on it and proves datasets mount and read-write; the single-lung
# boots leave it alone).
truncate -s 2G "${TANKDISK}"

LOOPA="$("${SUDO[@]}" losetup --show -fP "${DISKA}")"
LOOPB="$("${SUDO[@]}" losetup --show -fP "${DISKB}")"
echo "loop devices: ${LOOPA} ${LOOPB}"
wait_for_part "${LOOPA}p1"; wait_for_part "${LOOPA}p2"
wait_for_part "${LOOPB}p1"; wait_for_part "${LOOPB}p2"
APA="${LOOPA}p1"; APB="${LOOPA}p2"; BPA="${LOOPB}p1"; BPB="${LOOPB}p2"

# --- 2. btrfs RAID1 across both members (installer parity) -------------------
"${SUDO[@]}" mkfs.btrfs -f -d raid1 -m raid1 -L dxp4800-root "${APB}" "${BPB}" >/dev/null
"${SUDO[@]}" btrfs filesystem show "${APB}" || true
"${SUDO[@]}" mkdir -p "${WORK}/mnt"
"${SUDO[@]}" mount -o degraded "${APB}" "${WORK}/mnt"
"${SUDO[@]}" btrfs subvolume create "${WORK}/mnt/@persist" >/dev/null
# Test generation (alpha.15 item-1): early-config only evaluates the
# limping-mirror probe (and records a verdict) when a system-persist
# generation exists — without one it exits after the no-generation
# record, so the control-vs-lung gate comparison would be vacuous (a
# lung would read degraded for the wrong reason, a control could never
# read clean). Stage the converged-host shape the probe is designed
# for: gen dir + valid generation.json + timezone matching the slot's
# /etc/localtime (update.sh set Asia/Tokyo from the site config, so
# the zone check passes and only the mirror state discriminates).
"${SUDO[@]}" mkdir -p "${WORK}/mnt/@persist/system-persist/gen-qemut2"
"${SUDO[@]}" tee "${WORK}/mnt/@persist/system-persist/gen-qemut2/generation.json" >/dev/null <<'GENEOF'
{"schema": 1, "timezone": "Asia/Tokyo", "note": "qemu-degraded-root test generation (converged host loses a member)"}
GENEOF
"${SUDO[@]}" tee "${WORK}/mnt/@persist/system-persist/gen-qemut2/timezone" >/dev/null <<< "Asia/Tokyo"
"${SUDO[@]}" ln -sfn gen-qemut2 "${WORK}/mnt/@persist/system-persist/current"
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 3. deploy the tarball with the real updater -----------------------------
mkdir -p "${ESPDIR}/EFI"
SHA_ARGS=()
if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
printf 'MOUNTPOINT_DIRS="/mnt/tank"\nTIMEZONE="Asia/Tokyo"\nHOSTNAME="qemu-lung"\n' \
    > "${WORK}/site-update.conf"
"${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot a --image "${TAR}" \
    "${SHA_ARGS[@]}" --root-dev "${APB}" --esp "${ESPDIR}" \
    --ssh-key "${ADMIN_PUB}" --admin-user admin --tries 3 \
    --config "${WORK}/site-update.conf" \
    --yes

# Bootloader binaries on the staging ESP (installer lays these from the
# host systemd-boot-efi package; update.sh only owns EFI/Linux + loader).
BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"

# --- 4. test-only intrusions (writable copy only) ------------------------------
# INTRUSION (review-1 item-5): the deployed fstab's device timeout is
# rewritten from the production 10s to 90s so the TCG guest does not race
# device discovery. This changes the production value under test: the
# submitted 10s is exercised only by the hardware acceptance run, never
# by this QEMU harness. Everything else is the real updater payload.
"${SUDO[@]}" mount -o degraded "${APB}" "${WORK}/mnt"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro false
"${SUDO[@]}" sed -i 's/x-systemd\.device-timeout=10/x-systemd.device-timeout=90/' \
    "${WORK}/mnt/@slot-a/etc/fstab"
printf '%s\n' "[Match]" "Name=en* eth*" "" "[Network]" "DHCP=yes" \
    | "${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/network/10-qemu-test.network" >/dev/null
# Udev-state probe before boot-complete: by-label/by-uuid/blkid on serial,
# so a red run shows whether the symlink never existed (probe/rules) or
# just arrived too late (coldplug timing).
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/usr/local/sbin/test-udev-probe.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
{
echo "test-udev-probe: --- /dev/disk/by-label:"
ls -la /dev/disk/by-label/ 2>&1
echo "test-udev-probe: --- /dev/disk/by-uuid:"
ls -la /dev/disk/by-uuid/ 2>&1 || true
echo "test-udev-probe: --- live blkid:"
blkid 2>&1
echo "test-udev-probe: --- btrfs filesystem show:"
btrfs filesystem show 2>&1 | head -n 20
echo "test-udev-probe: --- user resolution (alpha.15 SSH triage, temporary):"
getent passwd admin 2>&1 || echo "getent admin FAILED ($?)"
id admin 2>&1 || echo "id admin FAILED ($?)"
ls -la /etc/passwd /etc/shadow /etc/nsswitch.conf 2>&1
grep -E '^passwd:' /etc/nsswitch.conf 2>&1 || echo "(no nsswitch passwd line)"
} > /dev/console 2>&1 || true
SCRIPT
"${SUDO[@]}" chmod +x "${WORK}/mnt/@slot-a/usr/local/sbin/test-udev-probe.sh"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-udev-probe.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only udev state probe for the degraded-root QEMU test
DefaultDependencies=no
After=local-fs.target
Before=multi-user.target dxp4800-boot-complete.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/test-udev-probe.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" mkdir -p "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants"
"${SUDO[@]}" ln -sf ../test-udev-probe.service \
    "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants/test-udev-probe.service"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro true
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 5. populate BOTH ESP members identically ----------------------------------
for member in "${APA}" "${BPA}"; do
    "${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${member}" >/dev/null
    "${SUDO[@]}" mkdir -p "${WORK}/esp-mnt"
    "${SUDO[@]}" mount "${member}" "${WORK}/esp-mnt"
    "${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
    "${SUDO[@]}" umount "${WORK}/esp-mnt"
done
"${SUDO[@]}" losetup -d "${LOOPA}"; LOOPA=""
"${SUDO[@]}" losetup -d "${LOOPB}"; LOOPB=""

# Emergency-recovery disk (alpha.15 item-1, unattended-recovery proof):
# a copy of diskA with the root member's superblocks destroyed (first
# 128M of p2: primary at 64K plus the 64M mirror; GPT + ESP p1 are
# untouched so the UKI still loads). Root is unmountable -> the boot
# must time out on the root device and REBOOT on its own (the image's
# emergency.service drop-in under /usr/lib queues a reboot before
# sulogin starts) instead of hanging at a locked-root prompt (the old
# rd.emergency is dracut-only and proven ignored; the tempting
# systemd.emergency_action=reboot does not exist in systemd v257).
# p2 starts at 513M (512M ESP after
# the 1M alignment gap + 2048-sector alignment).
EMERGENCY_DISK="${WORK}/diskE.raw"
cp --reflink=auto "${DISKA}" "${EMERGENCY_DISK}"
dd if=/dev/zero of="${EMERGENCY_DISK}" bs=1M seek=513 count=128 conv=notrunc status=none

FAILURES=0
fail() { echo "FAIL: $*"; FAILURES=$((FAILURES+1)); }
pass() { echo "PASS: $*"; }

boot_side() { # $1 = label (control|lung-a|lung-b); $2 = first disk; $3 = second disk
    local label="$1" disk1="$2" disk2="$3"
    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label}: vda=$(basename "${disk1}") vdb=$(basename "${disk2}") vdc=tankdisk (deadline ${TIMEOUT}s)"
    rm -f "${WORK}/OVMF_VARS-${label}.fd"
    cp "${WORK}/OVMF_VARS.fd" "${WORK}/OVMF_VARS-${label}.fd"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS-${label}.fd" \
        -drive "file=${disk1},format=raw,if=virtio" \
        -drive "file=${disk2},format=raw,if=virtio" \
        -drive "file=${TANKDISK},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -nographic -serial "file:${SERIAL_LOG}" \
        -no-reboot &
    QEMU_PID=$!

    local START="${SECONDS}"
    while true; do
        if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "boot-complete marker observed after $((SECONDS - START))s"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "note: qemu exited before the marker (guest reboot? check serial)"
            break
        fi
        if (( SECONDS - START >= TIMEOUT )); then
            echo "deadline reached without the marker"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done

    # --- serial verdicts ------------------------------------------------------
    if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: boot completed unmanned (no emergency stop)"
    else
        fail "${label}: boot-complete marker missing (see serial)"
    fi
    if grep -qF "${TIMEOUT_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        fail "${label}: root device timeout on serial (T2 signature reproduced)"
    else
        pass "${label}: no root-device timeout on serial"
    fi
    if grep -qF "${EMERGENCY_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null \
        || grep -qF "${SULOGIN_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        fail "${label}: emergency/sulogin text on serial (unmanned boot broken)"
    else
        pass "${label}: no emergency/sulogin text on serial"
    fi
    if grep -qE "${FALLBACK_RE}" "${SERIAL_LOG}" 2>/dev/null; then
        # The manual rename fallback is a designed path (md-ESP case);
        # in this harness it also fires when the LABEL race mounts the
        # other member's ESP as /efi (both members share ESP_DXP4800).
        # Either way the boot was blessed — but log which path fired so
        # a systematic fallback (real bless breakage) stays visible.
        pass "${label}: bless went through the manual fallback (counted boot blessed)"
    elif grep -qE "${BLESSED_RE}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: regular bless path observed"
    else
        fail "${label}: bless line missing (counted boot skipped?)"
    fi
    if ! grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        stop_qemu "${label}"
        return 0
    fi
    # Bless read-back (review-1 item-5): after the gate passes, the ESP
    # must carry the plain (uncounted) slot-a UKI and no counted variant.
    local ESP_LIST
    ESP_LIST="$(ssh_guest "ls /efi/EFI/Linux/ 2>/dev/null" || true)"
    if grep -q 'slot-a' <<< "${ESP_LIST}" \
        && ! grep -q 'slot-a+\|slot-a-.*+' <<< "${ESP_LIST}"; then
        pass "${label}: bless read-back (plain slot-a UKI, no counted variant)"
    else
        fail "${label}: bless read-back failed (ESP list: '${ESP_LIST:-<none>}')"
    fi

    # --- SSH verdicts (network reached = device is serving) --------------------
    local SSH_START="${SECONDS}"
    while true; do
        SSH_OUT="$(ssh_guest "echo SSH_LOGIN_OK")"
        if grep -qx 'SSH_LOGIN_OK' <<< "${SSH_OUT}"; then
            pass "${label}: admin SSH key login works"
            break
        fi
        if (( SECONDS - SSH_START >= 300 )); then
            fail "${label}: admin SSH key login never succeeded"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done

    local SLOT
    SLOT="$(ssh_guest "findmnt -n -o SOURCE /")"
    if [[ "${SLOT}" =~ (@slot-a) ]]; then
        pass "${label}: booted slot is @slot-a (source: ${SLOT})"
    else
        fail "${label}: booted slot is not @slot-a (source: '${SLOT:-<none>}')"
    fi

    # --- alpha.15 item-1 emergency-drop-in proof (image carries it) ---------
    # The main filesystem must ship the unmanned-reboot drop-in (the
    # initrd copy is repacked from this same skeleton file by CI). A
    # missing or unparsable drop-in here means the emergency reboot can
    # never fire anywhere — fail fast instead of debugging serial.
    local DROPIN
    DROPIN="$(ssh_guest "cat /usr/lib/systemd/system/emergency.service.d/10-dxp4800-unmanned-reboot.conf 2>/dev/null" || true)"
    if grep -q 'emergency-reboot emergency' <<< "${DROPIN}"; then
        pass "${label}: unmanned-reboot drop-in present in the image (initrd repack source)"
    else
        fail "${label}: unmanned-reboot drop-in missing or stale in the image"
    fi
    # Parse proof on the booted system (diagnostic, never fatal by
    # itself: verify reports ambient warnings such as the man(1)
    # renderer failing on Documentation= links — those name no unit
    # file and must not fail the run; only a verdict line naming OUR
    # drop-in fails it). The output below is the audit trail either way.
    local VERIFY
    VERIFY="$(ssh_guest "sudo systemd-analyze verify emergency.service 2>&1 || true")"
    echo "--- systemd-analyze verify emergency.service (${label}) ---"
    echo "${VERIFY:-<empty>}"
    if grep -qiE "10-dxp4800-unmanned-reboot\.conf[^:]*:.*(fail|error|invalid|unknown)|Unknown key name.*emergency" <<< "${VERIFY}"; then
        fail "${label}: emergency.service drop-in fails verify (see output above)"
    else
        pass "${label}: emergency.service verifies (drop-in parses)"
    fi
    # --- alpha.15 item-1b target-layer proof (image carries it) ----------
    # Same fail-fast rule for the target-layer reboot: it fires on the
    # failed initrd-root-device.target (OnFailure, which the debug
    # serial proves triggers on the dependency result) with no escaping
    # involved, and the initrd copies are repacked from these same
    # skeleton files. The device-unit layer was deliberately removed:
    # the by-label device is legitimately absent on raw/uncounted boots
    # (nofail mounts), so a device-level action overreaches; a
    # FailureAction was tried second and removed because the dependency
    # result never enters the failed state it requires.
    local TTGT
    TTGT="$(ssh_guest "cat /usr/lib/systemd/system/initrd-root-device.target.d/10-dxp4800-timeout-reboot.conf 2>/dev/null" || true)"
    if grep -q 'OnFailure=dxp4800-timeout-reboot.service' <<< "${TTGT}"; then
        pass "${label}: target-layer timeout reboot present in the image (initrd repack source)"
    else
        fail "${label}: target-layer timeout reboot missing or stale in the image"
    fi
    local TSVC
    TSVC="$(ssh_guest "cat /usr/lib/systemd/system/dxp4800-timeout-reboot.service 2>/dev/null" || true)"
    if grep -q 'emergency-reboot timeout' <<< "${TSVC}"; then
        pass "${label}: timeout-reboot service present in the image (initrd repack source)"
    else
        fail "${label}: timeout-reboot service missing or stale in the image"
    fi

    local OPTS
    OPTS="$(ssh_guest "findmnt -n -o OPTIONS /")"
    if grep -q "degraded" <<< "${OPTS}"; then
        pass "${label}: root mounted with the degraded option"
    else
        fail "${label}: root lacks the degraded option (options: '${OPTS:-<none>}')"
    fi

    local BTRFS_SHOW
    BTRFS_SHOW="$(ssh_guest "sudo btrfs filesystem show / 2>&1")"
    # Either missing-member row format proves the limping mirror: the
    # shipped btrfs-progs prints `path MISSING` device rows (proven on
    # the QEMU lung), older releases print the `Some devices missing`
    # banner. Scoped to the root fs (the probe's subject), never the
    # mount's `degraded` option (always on our cmdline).
    if grep -qE "MISSING|Some devices missing" <<< "${BTRFS_SHOW}"; then
        pass "${label}: btrfs reports the limping mirror (missing member row)"
    else
        if [[ "${label}" == "control" ]]; then
            pass "${label}: control pair fully assembled (no missing devices)"
        else
            fail "${label}: btrfs does not report missing devices (show: $(head -n 4 <<< "${BTRFS_SHOW}"))"
        fi
    fi

    local PERSIST_SRC
    PERSIST_SRC="$(ssh_guest "findmnt -n -o SOURCE /persist")"
    if [[ -n "${PERSIST_SRC}" ]]; then
        pass "${label}: /persist mounted (source: ${PERSIST_SRC})"
    else
        fail "${label}: /persist not mounted"
    fi

    # Review-1 item-5: the verdict must belong to THIS boot. A stale pass
    # from an earlier boot (or the control boot) must never satisfy it.
    local GATE BOOT_ID
    BOOT_ID="$(ssh_guest "cat /proc/sys/kernel/random/boot_id 2>/dev/null" || true)"
    GATE="$(ssh_guest "cat /persist/dxp4800-boot-gate.jsonl 2>/dev/null | tail -n 20")"
    printf '%s\n' "${GATE}" > "${WORK}/gate-tail-${label}.jsonl"
    if [[ -n "${BOOT_ID}" ]] && python3 - "${BOOT_ID}" "${WORK}/gate-tail-${label}.jsonl" <<'PYGATE'
import json, sys
boot, path = sys.argv[1], sys.argv[2]
with open(path) as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("boot_id") == boot and rec.get("result") == "pass":
            raise SystemExit(0)
raise SystemExit(1)
PYGATE
    then
        pass "${label}: gate log carries a pass record for THIS boot (${BOOT_ID})"
    else
        fail "${label}: no per-boot pass record (boot_id '${BOOT_ID:-<none>}')"
    fi

    # --- alpha.15 item-1 degraded-notify proof --------------------------------
    # A lung boot applies the generation fine yet runs on a limping
    # mirror: the gate record must read degraded (early-config probe)
    # and gate-watch must decide to mail the degraded story (--dry-run
    # proves the decision; delivery is hardware acceptance — QEMU has
    # no network or keys). The log holds both the early-config record
    # (carries "degraded") and the boot-complete record (no such key),
    # so the assert greps the window, not just the last line. Every
    # signature grep below is scoped to THIS boot_id (review2 item-6):
    # a stale record from an earlier boot must never satisfy it.
    boot_scoped() { # <needle> — fixed-string match on THIS boot only
        python3 - "${BOOT_ID}" "${WORK}/gate-tail-${label}.jsonl" "$1" <<'PYSCOPED'
import json, sys
boot, path, needle = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as fh:
    for line in fh:
        line = line.strip()
        if not line or needle not in line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("boot_id") == boot:
            raise SystemExit(0)
raise SystemExit(1)
PYSCOPED
    }
    if [[ "${label}" == "control" ]]; then
        if boot_scoped '"degraded": true'; then
            fail "${label}: gate log degraded on the assembled mirror (expected clean with a generation present)"
        else
            pass "${label}: gate log non-degraded on the assembled mirror"
        fi
        if boot_scoped 'root mirror limping'; then
            fail "${label}: mirror probe fired on the assembled mirror (false positive?)"
        else
            pass "${label}: mirror probe quiet on the assembled mirror"
        fi
    else
        if boot_scoped '"degraded": true'; then
            pass "${label}: gate log degraded on the limping mirror (this boot)"
        else
            fail "${label}: gate log not degraded on a single-lung boot (notify would never fire)"
        fi
        # The degraded bit alone is not the proof (any degraded reason
        # sets it): the record must carry the MIRROR probe's signature,
        # or the assert would pass for the wrong reason.
        if boot_scoped 'root mirror limping'; then
            pass "${label}: degraded record names the limping mirror (probe fired, this boot)"
        else
            fail "${label}: degraded record lacks the mirror signature (probe silent?)"
        fi
        local DRYRUN
        # Isolated cursor: the in-guest gate-watch.service runs on every
        # boot and advances the real cursor to end, so a default
        # --dry-run would report "no new gate records" (nothing new
        # since the service ran — correct service behavior, wrong test
        # viewport). A nonexistent cursor path forces evaluation of the
        # whole window without persisting anything.
        DRYRUN="$(ssh_guest "sudo /usr/libexec/dxp4800/gate-watch --dry-run --cursor /tmp/qemut2-dryrun-cursor 2>&1 || true")"
        if grep -q "would send subject=.*degraded boot" <<< "${DRYRUN}"; then
            pass "${label}: gate-watch decides to mail the degraded story"
        else
            fail "${label}: gate-watch dry-run shows no degraded story (out: '${DRYRUN:-<none>}')"
        fi
    fi

    # --- item-2 dataset proof (control boot only) ------------------------------
    # With a pool present, declared-style datasets must mount and
    # read-write: create tank on the spare disk, converge the mountpoint
    # by hand (datasets-apply's contract: mountpoint=/mnt/tank, dataset
    # mounted), write and read back. The slot already carries the
    # /mnt/tank skeleton (MOUNTPOINT_DIRS at deploy). cachefile=none:
    # the slot root is read-only, no import cache may be written.
    if [[ "${label}" == "control" ]]; then
        # Converge the pool mountpoint at creation: the slot root is
        # read-only, so the default /tank mountpoint can never be
        # created (create fails ro; import tolerates it but leaves the
        # pool unmounted). The skeleton /mnt/tank exists in the slot.
        local TANK
        TANK="$(ssh_guest "sudo zpool create -f -m /mnt/tank -o cachefile=none -o ashift=12 tank /dev/vdc 2>&1 && sudo zfs create tank/qemuds && echo TANK_OK" || true)"
        if grep -qx 'TANK_OK' <<< "${TANK}"; then
            pass "${label}: tank pool created, mountpoint converged, dataset created"
        else
            fail "${label}: tank pool/dataset setup failed (out: '${TANK:-<none>}')"
        fi
        local DSMOUNT
        DSMOUNT="$(ssh_guest "findmnt -n -o SOURCE /mnt/tank/qemuds 2>/dev/null || true")"
        if [[ "${DSMOUNT}" == "tank/qemuds" ]]; then
            pass "${label}: dataset tank/qemuds is mounted (source read back)"
        else
            fail "${label}: dataset tank/qemuds is not mounted (source: '${DSMOUNT:-<none>}')"
        fi
        local RW
        RW="$(ssh_guest "echo qemu-dataset-rw-probe | sudo tee /mnt/tank/qemuds/rw-probe >/dev/null && sudo cat /mnt/tank/qemuds/rw-probe 2>/dev/null || true")"
        if grep -qx 'qemu-dataset-rw-probe' <<< "${RW}"; then
            pass "${label}: dataset reads and writes (round-trip verified)"
        else
            fail "${label}: dataset read-write round-trip failed"
        fi
        # Export so the next boot (lung-a/b shares this disk file) can
        # import it: the lung import below proves tank completes on a
        # single-lung boot too (alpha.15 item-1: tank must finish).
        local EXP
        EXP="$(ssh_guest "sudo zpool export tank 2>&1 && echo EXPORT_OK" || true)"
        if grep -qx 'EXPORT_OK' <<< "${EXP}"; then
            pass "${label}: tank exported for the lung boots"
        else
            fail "${label}: tank export failed (out: '${EXP:-<none>}')"
        fi
    else
        # --- alpha.15 item-1 tank-on-lung proof --------------------------------
        # The OS lung must not break the data pool: import the
        # control-created tank (or create it when this side runs
        # standalone), read-write, export for the next boot.
        local IMPORT_LIST
        IMPORT_LIST="$(ssh_guest "sudo zpool list -H -o name tank 2>/dev/null || true")"
        local IMPORT
        if grep -qx 'tank' <<< "${IMPORT_LIST}"; then
            IMPORT="IMPORT_OK"
        else
            # Review-1 item-5: no create fallback here. A lung that cannot
            # import the control's pool is a failure; creating a fresh pool
            # would mask exactly the regression this side exists to catch.
            IMPORT="$(ssh_guest "sudo zpool import -o cachefile=none -f tank 2>/dev/null && echo IMPORT_OK || echo IMPORT_FAIL" || true)"
        fi
        if grep -qx 'IMPORT_OK' <<< "${IMPORT}"; then
            pass "${label}: tank pool available on the lung boot (imported)"
        else
            fail "${label}: tank pool unavailable on the lung boot (out: '${IMPORT:-<none>}')"
        fi
        local LUNG_DS
        # The dataset must arrive with the imported pool; creating it here
        # would hide a pool/import regression (review-1 item-5).
        LUNG_DS="$(ssh_guest "sudo zfs list -H -o name tank/qemuds 2>/dev/null || true" || true)"
        if grep -qx 'tank/qemuds' <<< "${LUNG_DS}"; then
            pass "${label}: lung dataset present after pool import"
        else
            fail "${label}: lung dataset missing after import (out: '${LUNG_DS:-<none>}')"
        fi
        # Effective-state read-back on the lung side (review-1 item-5):
        # the declared source must be what findmnt reports, not merely a
        # successful import.
        local LUNG_SRC
        LUNG_SRC="$(ssh_guest "findmnt -n -o SOURCE /mnt/tank/qemuds 2>/dev/null || true")"
        if [[ "${LUNG_SRC}" == "tank/qemuds" ]]; then
            pass "${label}: lung dataset source read back (tank/qemuds)"
        else
            fail "${label}: lung dataset source mismatch (got '${LUNG_SRC:-<none>}')"
        fi
        local LUNG_RW
        LUNG_RW="$(ssh_guest "echo qemu-lung-rw-probe | sudo tee /mnt/tank/qemuds/lung-rw-probe >/dev/null && sudo cat /mnt/tank/qemuds/lung-rw-probe 2>/dev/null || true")"
        if grep -qx 'qemu-lung-rw-probe' <<< "${LUNG_RW}"; then
            pass "${label}: dataset reads and writes on the lung boot"
        else
            fail "${label}: dataset read-write failed on the lung boot"
        fi
        local LUNG_EXP
        LUNG_EXP="$(ssh_guest "sudo zpool export tank 2>&1 && echo EXPORT_OK" || true)"
        if grep -qx 'EXPORT_OK' <<< "${LUNG_EXP}"; then
            pass "${label}: tank exported for the next boot"
        else
            fail "${label}: tank export failed on the lung boot (out: '${LUNG_EXP:-<none>}')"
        fi
    fi

    stop_qemu "${label}"
}

# --- emergency verdicts (unmountable root must reboot unmanned) ------------
ls_esp() { # $1 = label; $2 = disk file: list EFI/Linux (ground truth for counting)
    local label="$1" disk="$2" loop part
    echo "--- ESP contents on $(basename "${disk}") (${label}) ---"
    loop="$("${SUDO[@]}" losetup --show -fP "${disk}")"
    wait_for_part "${loop}p1"
    part="${loop}p1"
    "${SUDO[@]}" mkdir -p "${WORK}/esp-ls"
    "${SUDO[@]}" mount "${part}" "${WORK}/esp-ls"
    "${SUDO[@]}" ls -la "${WORK}/esp-ls/EFI/Linux/" || true
    "${SUDO[@]}" umount "${WORK}/esp-ls"
    "${SUDO[@]}" losetup -d "${loop}"
}
rearm_counted() { # $@ = disk files; restore the counted slot-a UKI on each ESP p1
    # A successful boot blesses via systemd-bless-boot (or the manual
    # rename fallback), which strips the +N suffix on THAT ESP member —
    # and the LOADER itself decrements +N on every counted boot. A lung
    # booting a member whose entry is already disarmed (plain),
    # decremented (+2-1) or doubled (staged +3 next to a leftover +2-1:
    # the loader's decrement rename then collides and counting silently
    # stops — proven by the c115f2c T2 run) proves nothing about counted
    # degraded boots. Restore every member to the pristine staged state:
    # remove ALL slot-a UKI variants, copy back the staged counted file.
    # That models a fresh deploy that loses a member before its first
    # boot: every scenario starts counted. Which ESP /efi mounts in the
    # guest is a LABEL race (both members share ESP_DXP4800), so the
    # re-arm covers every member instead of guessing.
    local disk counted_file base loop part
    local slot_a_ukis=()
    shopt -s nullglob
    slot_a_ukis=("${ESPDIR}"/EFI/Linux/*slot-a+*.efi)
    shopt -u nullglob
    counted_file="${slot_a_ukis[0]:-}"
    [[ -n "${counted_file}" ]] \
        || { echo "FAIL: re-arm: no counted slot-a UKI in staging ESP" >&2; FAILURES=$((FAILURES + 1)); return 0; }
    base="$(basename "${counted_file}")"
    for disk in "$@"; do
        loop="$("${SUDO[@]}" losetup --show -fP "${disk}")"
        wait_for_part "${loop}p1"
        part="${loop}p1"
        "${SUDO[@]}" mkdir -p "${WORK}/esp-rearm"
        "${SUDO[@]}" mount "${part}" "${WORK}/esp-rearm"
        # Remove every slot-a UKI variant (counted, decremented, done,
        # blessed-plain): the staged copy below is the only entry left,
        # so the loader can neither collide nor boot stale.
        "${SUDO[@]}" rm -f "${WORK}/esp-rearm"/EFI/Linux/dxp4800-*-slot-a*.efi
        "${SUDO[@]}" cp "${counted_file}" "${WORK}/esp-rearm/EFI/Linux/${base}"
        "${SUDO[@]}" umount "${WORK}/esp-rearm"
        "${SUDO[@]}" losetup -d "${loop}"
        echo "re-arm: $(basename "${disk}") ESP carries only counted ${base}"
    done
}
boot_emergency() { # $1 = label; $2 = broken disk; $3 = witness disk
    local label="$1" disk1="$2" disk2="$3"
    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label}: vda=$(basename "${disk1}") vdb=$(basename "${disk2}") vdc=tankdisk (deadline ${TIMEOUT}s)"
    rm -f "${WORK}/OVMF_VARS-${label}.fd"
    cp "${WORK}/OVMF_VARS.fd" "${WORK}/OVMF_VARS-${label}.fd"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS-${label}.fd" \
        -drive "file=${disk1},format=raw,if=virtio" \
        -drive "file=${disk2},format=raw,if=virtio" \
        -drive "file=${TANKDISK},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -nographic -serial "file:${SERIAL_LOG}" \
        -no-reboot &
    QEMU_PID=$!

    local START="${SECONDS}"
    while true; do
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "qemu exited on its own after $((SECONDS - START))s (guest rebooted)"
            break
        fi
        if (( SECONDS - START >= TIMEOUT )); then
            echo "deadline reached with the guest still running (hung prompt?)"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done

    if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        fail "${label}: boot-complete marker present on an unmountable root (impossible?)"
    else
        pass "${label}: no boot-complete marker on the broken root (expected)"
    fi
    if grep -qF "${ROOT_TIMEOUT_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: device timeout recorded (unmountable root detected)"
    else
        fail "${label}: no device timeout on serial (wrong failure mode?)"
    fi
    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        fail "${label}: guest still runs at the deadline (locked prompt hung instead of rebooting)"
    else
        pass "${label}: guest rebooted on its own (unmanned recovery, no locked prompt)"
    fi

    stop_qemu "${label}"
}

# --- emergency terminal: blessed/uncounted permanent corruption -----------
# Review-1 item-1: after the counted emergency test, replace the ESP's
# counted slot-a UKI with its plain (blessed) name. A plain entry is
# uncounted, so the helper must NOT reboot: the old unconditional drop-in
# would loop this disk forever. The guest must stay in emergency with the
# TERMINAL line on serial, at the deadline, on two consecutive boots
# (the second boot proves the terminal condition, not a one-off).
make_uncounted_emergency_disk() { # $1 = disk (modified in place)
    local disk="$1" loop part f base plain count=0
    loop="$("${SUDO[@]}" losetup --show -fP "${disk}")"
    wait_for_part "${loop}p1"
    part="${loop}p1"
    "${SUDO[@]}" mkdir -p "${WORK}/esp-uncounted"
    "${SUDO[@]}" mount "${part}" "${WORK}/esp-uncounted"
    shopt -s nullglob
    for f in "${WORK}/esp-uncounted"/EFI/Linux/dxp4800-*-slot-a+*.efi; do
        base="$(basename "${f}")"
        plain="${WORK}/esp-uncounted/EFI/Linux/${base%%+*}.efi"
        "${SUDO[@]}" mv "${f}" "${plain}"
        count=$((count + 1))
    done
    shopt -u nullglob
    "${SUDO[@]}" umount "${WORK}/esp-uncounted"
    "${SUDO[@]}" losetup -d "${loop}"
    (( count > 0 )) || return 1
    echo "uncounted emergency disk: ${count} counted slot-a UKI(s) renamed to plain (blessed shape)"
}

boot_emergency_uncounted() { # $1 = label; $2 = broken disk; $3 = witness
    local label="$1" disk1="$2" disk2="$3" attempt
    for attempt in 1 2; do
        SERIAL_LOG="${WORK}/serial-${label}-${attempt}.log"
        echo "booting ${label} #${attempt}: vda=$(basename "${disk1}") (deadline 240s; must NOT reboot)"
        rm -f "${WORK}/OVMF_VARS-${label}-${attempt}.fd"
        cp "${WORK}/OVMF_VARS.fd" "${WORK}/OVMF_VARS-${label}-${attempt}.fd"
        # shellcheck disable=SC2086
        qemu-system-x86_64 \
            -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
            -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
            -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS-${label}-${attempt}.fd" \
            -drive "file=${disk1},format=raw,if=virtio" \
            -drive "file=${disk2},format=raw,if=virtio" \
            -drive "file=${TANKDISK},format=raw,if=virtio" \
            -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
            -device virtio-net-pci,netdev=net0 \
            -nographic -serial "file:${SERIAL_LOG}" \
            -no-reboot &
        QEMU_PID=$!
        local START="${SECONDS}" seen=0
        while true; do
            if grep -qF "TERMINAL: uncounted/blessed boot" "${SERIAL_LOG}" 2>/dev/null; then
                seen=1
                break
            fi
            if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
                break
            fi
            if (( SECONDS - START >= 240 )); then
                break
            fi
            sleep "${POLL_INTERVAL}"
        done
        if (( seen == 1 )); then
            pass "${label} #${attempt}: terminal condition printed (no reboot)"
        else
            fail "${label} #${attempt}: no TERMINAL line on serial (rebooted or wedged silently?)"
        fi
        if grep -qF "${ROOT_TIMEOUT_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
            pass "${label} #${attempt}: device timeout recorded"
        else
            fail "${label} #${attempt}: no device timeout on the uncounted path"
        fi
        # Give the helper time to (wrongly) reboot if the guard is broken;
        # then require the guest to still be alive.
        sleep 15
        if kill -0 "${QEMU_PID}" 2>/dev/null; then
            pass "${label} #${attempt}: guest still runs (no reboot loop)"
        else
            fail "${label} #${attempt}: guest rebooted although the boot is uncounted"
        fi
        if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
            fail "${label} #${attempt}: boot-complete marker on a broken root (impossible?)"
        else
            pass "${label} #${attempt}: no boot-complete marker on the broken root"
        fi
        stop_qemu "${label}-${attempt}"
    done
}

# --- debug: forced initrd emergency (drop-in loading isolation) -----------
# Shared extractor for the debug UKIs: stock kernel + the repacked
# loose initrd from the tarball, plus the staged UKI's os-release
# (PE section dump, NUL-strip — ukify-version independent, same
# technique as the rollback scenario B). Idempotent: the tarball is
# read once, later calls reuse the files.
debug_extract() {
    if [[ -s "${WORK}/debug-kernel" && -s "${WORK}/debug-initrd" && -s "${WORK}/debug.osrel" ]]; then
        return 0
    fi
    local TAR_LIST KERNEL_M INITRD_M
    TAR_LIST="$(tar -tzf "${TAR}" 2>/dev/null || true)"
    KERNEL_M="$(grep -E '(^|\./)boot/vmlinuz-' <<< "${TAR_LIST}" | sort -V | tail -n 1 || true)"
    INITRD_M="$(grep -E '(^|\./)boot/initrd\.img-' <<< "${TAR_LIST}" | sort -V | tail -n 1 || true)"
    if [[ -z "${KERNEL_M}" || -z "${INITRD_M}" ]]; then
        echo "debug-extract: no kernel/initrd in ${TAR}" >&2
        return 1
    fi
    if ! tar -xzf "${TAR}" -C "${WORK}" "${KERNEL_M}" "${INITRD_M}" 2>/dev/null; then
        tar -xf "${TAR}" -C "${WORK}" "${KERNEL_M}" "${INITRD_M}" || return 1
    fi
    cp "${WORK}/${KERNEL_M#./}" "${WORK}/debug-kernel"
    cp "${WORK}/${INITRD_M#./}" "${WORK}/debug-initrd"
    local STAGED
    STAGED=""
    local staged_ukis=()
    shopt -s nullglob
    staged_ukis=("${ESPDIR}"/EFI/Linux/*slot-a+*.efi)
    shopt -u nullglob
    STAGED="${staged_ukis[0]:-}"
    [[ -n "${STAGED}" ]] || { echo "debug-extract: no staged counted UKI" >&2; return 1; }
    "${SUDO[@]}" objcopy --dump-section ".osrel=${WORK}/debug.osrel" \
        "${STAGED}" "${WORK}/objcopy.tmp" || return 1
    rm -f "${WORK}/objcopy.tmp"
    "${SUDO[@]}" chmod 644 "${WORK}/debug.osrel"
    tr -d '\0' < "${WORK}/debug.osrel" > "${WORK}/debug.osrel.clean"
    mv "${WORK}/debug.osrel.clean" "${WORK}/debug.osrel"
    [[ -s "${WORK}/debug.osrel" ]] || { echo "debug-extract: empty os-release" >&2; return 1; }
}
# Canonical slot-a cmdline is update.sh slot_cmdline() (single source);
# the debug knobs append to it (a second unit= would conflict, and the
# base carries none).
SLOT_A_BASE="root=LABEL=dxp4800-root rootflags=subvol=@slot-a,degraded ro console=tty0 console=ttyS0,115200n8 panic=60"
build_debug_uki() { # $1 = output efi path; $2 = extra cmdline
    "${SUDO[@]}" ukify build --linux="${WORK}/debug-kernel" --initrd="${WORK}/debug-initrd" \
        --cmdline="${SLOT_A_BASE} $2" \
        --os-release="@${WORK}/debug.osrel" \
        --output="$1" || return 1
    [[ -s "$1" ]] || return 1
}
install_debug_uki() { # $1 = disk file; $2 = built efi; $3 = esp filename
    local loop part
    loop="$("${SUDO[@]}" losetup --show -fP "$1")"
    wait_for_part "${loop}p1"
    part="${loop}p1"
    "${SUDO[@]}" mkdir -p "${WORK}/esp-debug"
    "${SUDO[@]}" mount "${part}" "${WORK}/esp-debug"
    "${SUDO[@]}" cp "$2" "${WORK}/esp-debug/EFI/Linux/$3"
    "${SUDO[@]}" umount "${WORK}/esp-debug"
    "${SUDO[@]}" losetup -d "${loop}"
}
boot_debug_initrd_emergency() { # $1 = healthy disk (root intact)
    # When the timeout-path emergency hangs, this isolates drop-in
    # LOADING from the timeout path: a healthy disk booted with
    # systemd.unit=emergency.target enters initrd emergency immediately
    # (no 90s device wait, no destroyed disk involved). The drop-in
    # echo on serial proves the initrd unit loaded the drop-in; the
    # QEMU exit proves the client-side reboot fired. Either half can
    # fail independently, so each is its own verdict.
    local label="debug-initrd-emergency" disk1="$1"
    echo "=== ${label}: forced initrd emergency on healthy $(basename "${disk1}") ==="
    # Isolates initrd drop-in LOADING from the timeout path: a healthy
    # disk booted with systemd.unit=emergency.target must print the
    # drop-in echo on serial (the initrd unit loaded the drop-in) and
    # reboot (the client-side reboot fired). Either half can fail
    # independently, so each is its own verdict.
    debug_extract \
        || { fail "${label}: debug extraction failed"; return 0; }
    build_debug_uki "${WORK}/debug-initrd-emergency.efi" "systemd.unit=emergency.target" \
        || { fail "${label}: ukify rebuild failed"; return 0; }
    # Gen-99 counted name wins version-sort over the deployed g1 entry
    # on the same ESP; the slot os-release keeps the image version.
    install_debug_uki "${disk1}" "${WORK}/debug-initrd-emergency.efi" "dxp4800-g99-slot-a+3.efi" \
        || { fail "${label}: debug UKI install failed"; return 0; }
    echo "${label}: debug UKI installed as dxp4800-g99-slot-a+3.efi (forced initrd emergency)"

    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label}: vda=$(basename "${disk1}") (deadline 180s)"
    rm -f "${WORK}/OVMF_VARS-${label}.fd"
    cp "${WORK}/OVMF_VARS.fd" "${WORK}/OVMF_VARS-${label}.fd"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS-${label}.fd" \
        -drive "file=${disk1},format=raw,if=virtio" \
        -drive "file=${WIPED},format=raw,if=virtio" \
        -drive "file=${TANKDISK},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -nographic -serial "file:${SERIAL_LOG}" \
        -no-reboot &
    QEMU_PID=$!
    local START="${SECONDS}"
    while true; do
        if grep -qF "${UNMANNED_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "unmanned echo observed after $((SECONDS - START))s"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "qemu exited before the echo (guest rebooted early? check serial)"
            break
        fi
        if (( SECONDS - START >= 180 )); then
            echo "deadline reached without the unmanned echo"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    if grep -qF "${UNMANNED_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: drop-in echo on serial (initrd loaded the drop-in)"
    else
        fail "${label}: no drop-in echo on serial (initrd did not run the drop-in?)"
    fi
    sleep 10
    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        fail "${label}: guest still runs (echo without reboot, or total hang)"
    else
        pass "${label}: guest rebooted from initrd emergency (unmanned recovery)"
    fi
    stop_qemu "${label}"
}

# --- debug: timeout-path recovery with initrd debug logging -------------
boot_debug_timeout_path() { # $1 = broken disk (unmountable root)
    # The timeout path used to hang where the forced path rebooted, with
    # the same initrd bytes: emergency.service started WITHOUT executing
    # the unmanned-reboot drop-in's ExecStartPre (no echo, no reboot, yet
    # sulogin still forked — so the drop-in never took effect on that
    # path; the manager-internal reason is journal-only and unreachable
    # from serial, which is why this scenario no longer greps for
    # The structural fix is the initrd-root-device.target OnFailure
    # (initrd-root-device.target.d): the debug serial proves OnFailure
    # triggers when the device wait expires (result 'dependency'),
    # where a FailureAction would need a failed state that never comes.
    # The OnFailure service reboots client-side with no manager job —
    # before any emergency shell exists. (A device-unit JobTimeoutAction
    # was tried first and deliberately removed: the by-label device is
    # legitimately absent on raw/uncounted boots, so a device-level
    # action reboots healthy machines. A FailureAction was tried second
    # and removed for the dependency-state reason above.)
    # The timeout needle proves the broken-root path was reached; the
    # guest EXIT (not the echo) is the regression pin for the hang, and
    # the absence of sulogin text proves the wedge is gone rather than
    # moved. systemd.log_level=debug is kept so manual artifact reads
    # still carry the manager's journal-independent console lines.
    local label="debug-timeout-path" disk1="$1"
    echo "=== ${label}: broken-root boot with initrd debug logging ==="
    debug_extract \
        || { fail "${label}: debug extraction failed"; return 0; }
    # log_target=console keeps the manager's own lines (drop-in loads,
    # job timeout, target failure, action taken) on serial: with the
    # default journal target the debug above is journal-only and the
    # serial can never tell "not loaded" from "loaded but not fired".
    build_debug_uki "${WORK}/debug-timeout-path.efi" "systemd.log_level=debug systemd.log_target=console" \
        || { fail "${label}: ukify rebuild failed"; return 0; }
    # Gen-98 on the broken disk's ESP (nothing boots after this one, so
    # the name only needs to win version-sort over the g1 entry).
    install_debug_uki "${disk1}" "${WORK}/debug-timeout-path.efi" "dxp4800-g98-slot-a+3.efi" \
        || { fail "${label}: debug UKI install failed"; return 0; }
    echo "${label}: debug UKI installed as dxp4800-g98-slot-a+3.efi (debug-logged timeout path)"

    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label}: vda=$(basename "${disk1}") (deadline 300s)"
    rm -f "${WORK}/OVMF_VARS-${label}.fd"
    cp "${WORK}/OVMF_VARS.fd" "${WORK}/OVMF_VARS-${label}.fd"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS-${label}.fd" \
        -drive "file=${disk1},format=raw,if=virtio" \
        -drive "file=${WIPED},format=raw,if=virtio" \
        -drive "file=${TANKDISK},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -nographic -serial "file:${SERIAL_LOG}" \
        -no-reboot &
    QEMU_PID=$!
    local START="${SECONDS}"
    while true; do
        if grep -qF "${ROOT_TIMEOUT_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "device timeout observed after $((SECONDS - START))s"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "qemu exited before the timeout (check serial)"
            break
        fi
        if (( SECONDS - START >= 300 )); then
            echo "deadline reached without the device timeout"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    if grep -qF "${ROOT_TIMEOUT_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: device timeout recorded on the debug-logged path"
    else
        fail "${label}: no device timeout on the debug path (wrong failure mode?)"
        stop_qemu "${label}"
        return 0
    fi
    # The target-layer action must reboot the guest on its own:
    # wait past the timeout for the QEMU exit (reboot with -no-reboot).
    local RSTART="${SECONDS}"
    while true; do
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "qemu exited after the timeout (guest rebooted, unmanned recovery)"
            break
        fi
        if (( SECONDS - RSTART >= 120 )); then
            echo "guest still runs 120s after the device timeout (timeout action did not fire?)"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    if kill -0 "${QEMU_PID}" 2>/dev/null; then
        fail "${label}: guest still runs after the device timeout (timeout reboot missing — hang root cause?)"
    else
        pass "${label}: guest rebooted after the device timeout (unmanned timeout recovery)"
    fi
    # Mechanism proof: the OnFailure oneshot echoes before it reboots.
    # An exit without this line would mean something else rebooted the
    # guest (or the serial lost it) — the layer is unproven either way.
    if grep -qF "timeout emergency on a counted boot: reboot" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: timeout-reboot service fired (audit trail on serial)"
    else
        fail "${label}: no timeout-reboot audit line on serial (rebooted, but not by the OnFailure service?)"
    fi
    if grep -qF "${EMERGENCY_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null \
        || grep -qF "${SULOGIN_NEEDLE}" "${SERIAL_LOG}" 2>/dev/null; then
        fail "${label}: emergency/sulogin text on the timeout path (locked prompt instead of reboot)"
    else
        pass "${label}: no emergency/sulogin text on the timeout path (wedge gone)"
    fi
    stop_qemu "${label}"
}

case "${SIDE}" in
    both) boot_side control "${DISKA}" "${DISKB}"
          ls_esp control "${DISKA}"; ls_esp control "${DISKB}"
          rearm_counted "${DISKA}" "${DISKB}"
          ls_esp rearmed "${DISKA}"; ls_esp rearmed "${DISKB}"
          boot_side lung-a "${DISKA}" "${WIPED}"
          boot_side lung-b "${DISKB}" "${WIPED}"
          boot_emergency emergency "${EMERGENCY_DISK}" "${WIPED}"
          make_uncounted_emergency_disk "${EMERGENCY_DISK}" \
              || fail "could not build the uncounted emergency disk"
          boot_emergency_uncounted emergency-terminal "${EMERGENCY_DISK}" "${WIPED}"
          boot_debug_initrd_emergency "${DISKA}"
          ls_esp debug "${DISKA}"
          boot_debug_timeout_path "${EMERGENCY_DISK}"
          ls_esp debug "${EMERGENCY_DISK}" ;;
    a) boot_side lung-a "${DISKA}" "${WIPED}" ;;
    b) boot_side lung-b "${DISKB}" "${WIPED}" ;;
    emergency) boot_emergency emergency "${EMERGENCY_DISK}" "${WIPED}" ;;
    debug) boot_debug_initrd_emergency "${DISKA}" ;;
    debug-timeout) boot_debug_timeout_path "${EMERGENCY_DISK}" ;;
esac

if (( FAILURES > 0 )); then
    echo "DEGRADED-ROOT-RESULT: FAIL (${FAILURES} failure(s))"
    exit 1
fi
echo "DEGRADED-ROOT-RESULT: PASS"
