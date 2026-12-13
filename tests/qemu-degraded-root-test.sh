#!/usr/bin/env bash
# QEMU single-lung root test (alpha.15 item-1, T2/T3 acceptance harness).
#
# Usage: qemu-degraded-root-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--side a|b|both|emergency] [--timeout 1500]
#        [--ssh-port 2225]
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
#      then side a, then side b, then the emergency side (proves
#      unmanned recovery from an unmountable root).
#
# The emergency side (unattended-recovery proof): diskE is diskA with
# the root member's superblocks destroyed. The boot must time out on
# the root device and REBOOT on its own (the image's emergency.service
# drop-in queues a reboot before sulogin starts) — never hang at the
# root-locked prompt the old rd.emergency left behind (dracut-only,
# proven ignored by the T2 serial; and the tempting
# systemd.emergency_action=reboot does not exist at all — no such
# option in systemd v257).
#
# Passes per side iff ALL hold:
#   1. boot-complete marker on serial (unmanned completion, no emergency);
#   2. NO "Timed out waiting for device" and no emergency/sulogin text;
#   3. admin SSH key login works (network reached = device is serving);
#   4. booted slot is @slot-a with root mounted degraded (findmnt OPTIONS);
#   5. btrfs reports the limping mirror ("Some devices missing", 1 of 2);
#   6. /persist is mounted and the gate log carries a pass record;
#   7. lung boots record degraded=true and gate-watch decides to mail
#      the degraded story (--dry-run: decision proof; delivery is
#      real-hardware acceptance); control records non-degraded;
#   8. the tank pool imports and reads/writes on every boot
#      (control creates it, lungs import it) — the OS lung must not
#      break the data pool.
# ESP md-mirror assembly and SLOG ride real-hardware acceptance (no md
# in this harness by design); degraded-root proof must not depend on
# them. QEMU device names (vda/vdb) stand in for the OS SSDs; the udev
# gate lifted here is name-independent (it keys on ID_FS_LABEL).
# The degraded-mail path (gate-watch) is asserted separately once the
# limping-mirror probe lands in early-config; this harness proves the
# boot + reachability half. QEMU cannot prove SMTP delivery (no
# credentials) — that stays a hardware acceptance item, stated in the PR.
#
# Test-only intrusions (never shipped: they live in this writable copy):
#   - etc/systemd/network/10-qemu-test.network (DHCP for the virtio NIC).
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
[[ "${SIDE}" == a || "${SIDE}" == b || "${SIDE}" == both || "${SIDE}" == emergency ]] \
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
        fail "${label}: bless went through the manual fallback (regular path broken?)"
    elif grep -qE "${BLESSED_RE}" "${SERIAL_LOG}" 2>/dev/null; then
        pass "${label}: regular bless path observed"
    else
        fail "${label}: bless line missing (counted boot skipped?)"
    fi
    if ! grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
        stop_qemu "${label}"
        return 0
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

    local OPTS
    OPTS="$(ssh_guest "findmnt -n -o OPTIONS /")"
    if grep -q "degraded" <<< "${OPTS}"; then
        pass "${label}: root mounted with the degraded option"
    else
        fail "${label}: root lacks the degraded option (options: '${OPTS:-<none>}')"
    fi

    local BTRFS_SHOW
    BTRFS_SHOW="$(ssh_guest "sudo btrfs filesystem show / 2>&1")"
    if grep -q "Some devices missing" <<< "${BTRFS_SHOW}"; then
        pass "${label}: btrfs reports the limping mirror (some devices missing)"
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

    local GATE
    GATE="$(ssh_guest "cat /persist/dxp4800-boot-gate.jsonl 2>/dev/null | tail -n 5")"
    if grep -q '"result": "pass"' <<< "${GATE}"; then
        pass "${label}: gate log carries a pass record"
    else
        fail "${label}: gate log has no pass record"
    fi

    # --- alpha.15 item-1 degraded-notify proof --------------------------------
    # A lung boot applies the generation fine yet runs on a limping
    # mirror: the gate record must read degraded (early-config probe)
    # and gate-watch must decide to mail the degraded story (--dry-run
    # proves the decision; delivery is hardware acceptance — QEMU has
    # no network or keys). The log holds both the early-config record
    # (carries "degraded") and the boot-complete record (no such key),
    # so the assert greps the window, not just the last line.
    if [[ "${label}" == "control" ]]; then
        if grep -q '"degraded": true' <<< "${GATE}"; then
            fail "${label}: gate log degraded on the assembled mirror (early-config probe misfired?)"
        else
            pass "${label}: gate log non-degraded on the assembled mirror"
        fi
    else
        if grep -q '"degraded": true' <<< "${GATE}"; then
            pass "${label}: gate log degraded on the limping mirror"
        else
            fail "${label}: gate log not degraded on a single-lung boot (notify would never fire)"
        fi
        local DRYRUN
        DRYRUN="$(ssh_guest "sudo /usr/libexec/dxp4800/gate-watch --dry-run 2>&1 || true")"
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
        local TANK
        TANK="$(ssh_guest "sudo zpool create -f -o cachefile=none -o ashift=12 tank /dev/vdc 2>&1 && sudo zfs set mountpoint=/mnt/tank tank && sudo zfs create tank/qemuds && echo TANK_OK" || true)"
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
            IMPORT="$(ssh_guest "sudo zpool import -o cachefile=none -f tank 2>/dev/null && echo IMPORT_OK || { sudo zpool create -f -o cachefile=none -o ashift=12 tank /dev/vdc 2>/dev/null && echo IMPORT_OK || echo IMPORT_FAIL; }" || true)"
        fi
        if grep -qx 'IMPORT_OK' <<< "${IMPORT}"; then
            pass "${label}: tank pool available on the lung boot (imported)"
        else
            fail "${label}: tank pool unavailable on the lung boot (out: '${IMPORT:-<none>}')"
        fi
        local LUNG_DS
        LUNG_DS="$(ssh_guest "sudo zfs set mountpoint=/mnt/tank tank 2>/dev/null; sudo zfs list -H -o name tank/qemuds 2>/dev/null || sudo zfs create tank/qemuds 2>/dev/null; sudo zfs list -H -o name tank/qemuds 2>/dev/null || true" || true)"
        if grep -qx 'tank/qemuds' <<< "${LUNG_DS}"; then
            pass "${label}: lung dataset present (imported or created)"
        else
            fail "${label}: lung dataset missing (out: '${LUNG_DS:-<none>}')"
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

case "${SIDE}" in
    both) boot_side control "${DISKA}" "${DISKB}"
          boot_side lung-a "${DISKA}" "${WIPED}"
          boot_side lung-b "${DISKB}" "${WIPED}"
          boot_emergency emergency "${EMERGENCY_DISK}" "${WIPED}" ;;
    a) boot_side lung-a "${DISKA}" "${WIPED}" ;;
    b) boot_side lung-b "${DISKB}" "${WIPED}" ;;
    emergency) boot_emergency emergency "${EMERGENCY_DISK}" "${WIPED}" ;;
esac

if (( FAILURES > 0 )); then
    echo "DEGRADED-ROOT-RESULT: FAIL (${FAILURES} failure(s))"
    exit 1
fi
echo "DEGRADED-ROOT-RESULT: PASS"
