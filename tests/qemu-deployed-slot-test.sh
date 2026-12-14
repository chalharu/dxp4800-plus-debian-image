#!/usr/bin/env bash
# QEMU end-to-end test for a DEPLOYED slot (alpha.6 acceptance harness).
#
# Usage: qemu-deployed-slot-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--timeout 600] [--ssh-port 2222]
#
# This is the regression test for the alpha.5 hardware findings: it deploys
# the tarball with updater/update.sh (the real deploy path, not the raw
# image), builds a bootable disk around it, boots that disk in QEMU, and
# proves the three acceptance criteria without human hands:
#   1. /persist is mounted (serial marker + findmnt over SSH);
#   2. the admin user logs in over SSH with key auth (real sshd, real key);
#   3. the UKI is blessed (counted file renamed back to the plain name).
# It also proves journal observability: the bless reason is read back over
# SSH with journalctl (a red run stays diagnosable after boot). The site
# identity (alpha.9 network/timezone, alpha.10 hostname) is staged by the
# same deploy and asserted on the deployed bytes and in the guest.
#
# Layout (built on the host, requires root or passwordless sudo for
# loop devices, btrfs and mounts — same privilege level as a real deploy):
#   raw disk (GPT): p1 512M ESP (LABEL=ESP_DXP4800, populated by update.sh
#   via a scratch ESP dir) + p2 btrfs (LABEL=dxp4800-root) holding @slot-a
#   (deployed by update.sh with --admin-user) and @persist (created here,
#   mirroring installer/install.sh). The slot fstab LABELs match, so — unlike
#   the plain bless test — NO fstab patching is needed: this disk looks like
#   hardware single-disk Degraded.
#
# Test-only intrusions (never shipped: they live in this writable copy):
#   - etc/systemd/network/10-qemu-test.network (DHCP for the virtio NIC, so
#     the guest gets the slirp address and the host can SSH in).
# Everything else — sshd config, Match drop-in, key ownership, UKI, loader
# default — is exactly what update.sh deployed.
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
# The regular bless path is systemd-bless-boot (called with --path=/efi):
# the manual rename is a hardware-proven safety net for md ESPs, but on
# this plain-partition disk the fallback must NOT be the one doing the
# work — a fallback here means the regular path regressed, so fail.
BLESSED_RE="blessed via systemd-bless-boot"
FALLBACK_RE="blessed via manual rename fallback"
PERSIST_MARKER="persist mounted:"
POLL_INTERVAL=5

TAR=""; SHA256=""; TIMEOUT=600; SSHPORT=2222

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar) TAR="${2:?}"; shift 2 ;;
        --sha256) SHA256="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --ssh-port) SSHPORT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing (package btrfs-progs)" >&2; exit 1; }
command -v ssh >/dev/null || { echo "error: ssh missing (package openssh-client)" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "error: ssh-keygen missing (package openssh-client)" >&2; exit 1; }

# Same PATH normalization as updater/installer (sbin tools under `su` shells).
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

# losetup -P creates partition nodes asynchronously via udev; a use that is
# too quick fails with "No such device".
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
SERIAL_LOG="${WORK}/serial.log"
RAW="${WORK}/deployed.raw"
ESPDIR="${WORK}/esp"
echo "work dir: ${WORK}"

cleanup() {
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    if [[ -n "${LOOP:-}" ]]; then
        "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
    fi
    # update.sh runs privileged and leaves root-owned files under WORK;
    # remove privileged so the temp dir never leaks.
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
trap cleanup EXIT

# --- keypair for the admin login -----------------------------------------
ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ADMIN_PUB="${WORK}/admin.pub"

# Image default first (alpha.10): an UNSET hostname must keep the image
# default, so prove the tarball itself still carries dxp4800 — the deploy
# below then proves a SET hostname overwrites it.
HN_TAR="$(tar -tf "${TAR}" 2>/dev/null | grep -E '(^|\./)etc/hostname$' | head -n 1 || true)"
if [[ -n "${HN_TAR}" && "$(tar -xOf "${TAR}" "${HN_TAR}" 2>/dev/null | tr -d '\n')" == "dxp4800" ]]; then
    echo "PASS: image default hostname is dxp4800 (unset keeps the default)"
else
    echo "FAIL: tarball etc/hostname is not the image default (entry: '${HN_TAR:-<none>}')" >&2
    exit 1
fi

# --- 1. partition the disk -------------------------------------------------
truncate -s 6G "${RAW}"
sfdisk "${RAW}" >/dev/null <<'EOF'
label: gpt
size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=ESP
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=root
EOF
LOOP="$("${SUDO[@]}" losetup --show -fP "${RAW}")"
echo "loop device: ${LOOP}"
wait_for_part "${LOOP}p1"
wait_for_part "${LOOP}p2"
P1="${LOOP}p1"; P2="${LOOP}p2"

"${SUDO[@]}" mkfs.btrfs -f -L dxp4800-root "${P2}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/mnt"
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
# installer parity: the shared persist subvolume must exist before deploy.
"${SUDO[@]}" btrfs subvolume create "${WORK}/mnt/@persist" >/dev/null
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 2. deploy the tarball with the real updater ---------------------------
mkdir -p "${ESPDIR}/EFI"
SHA_ARGS=()
if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
# Site skeleton for the pool root mountpoint (alpha.8 way 3): the deployed
# slot must carry /mnt/tank in its own bytes, because a sealed slot is
# read-only and the slot fstab does not know the site path. Plus the alpha.9
# site network identity: a .network fixture matching nothing (it must not
# disturb the QEMU DHCP the SSH probes ride on; presence + content are the
# assertions) and TIMEZONE=Asia/Tokyo (localtime symlink assertion). Plus
# the alpha.10 site hostname: HOSTNAME=qemu-nas102 (/etc/hostname assertion
# on the deployed bytes and in the guest).
mkdir -p "${WORK}/site-network"
printf '%s\n' "[Match]" "Name=nonexistent99" "" "[Network]" "DHCP=yes" \
    > "${WORK}/site-network/10-test-site.network"
printf 'MOUNTPOINT_DIRS="/mnt/tank"\nTIMEZONE="Asia/Tokyo"\nNETWORK_DIR="%s"\nHOSTNAME="qemu-nas102"\n' \
    "${WORK}/site-network" > "${WORK}/site-update.conf"
"${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot a --image "${TAR}" \
    "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" \
    --ssh-key "${ADMIN_PUB}" --admin-user admin --tries 3 \
    --config "${WORK}/site-update.conf" \
    --yes

# Bootloader binaries: on hardware installer/install.sh lays these from the
# host systemd-boot-efi package (bootctl cannot drive md); the harness does
# the same so the disk boots without a full installer run. update.sh only
# owns EFI/Linux (UKI) + loader/ (default).
BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"

# Test-only DHCP (virtio NIC) + mountpoint asserts + device timeout --------
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro false
# Every fstab mountpoint must exist in the deployed slot (item 1): the
# updater guarantees it, this asserts the guarantee on the booted bytes.
FSTAB="${WORK}/mnt/@slot-a/etc/fstab"
# x-systemd.device-timeout is 10s in the shipped fstab (right for hardware,
# where coldplug is instant). Under QEMU TCG coldplug alone can take longer
# than that, which would fail mounts that the test is MEANT to verify. The
# timeout is not under test, so the harness copy allows 90s; the
# production value stays untouched.
"${SUDO[@]}" sed -i 's/x-systemd\.device-timeout=10/x-systemd.device-timeout=90/' "${FSTAB}"
while read -r fs mp rest || [[ -n "${fs:-}" ]]; do
    [[ -z "${fs:-}" || "${fs}" == \#* ]] && continue
    [[ "${mp:-}" == /* ]] || continue
    [[ -d "${WORK}/mnt/@slot-a${mp}" ]] \
        || { echo "FAIL: deployed slot missing fstab mountpoint ${mp}" >&2; exit 1; }
    echo "mountpoint present in deployed slot: @slot-a${mp}"
done < "${FSTAB}"
# Skeleton proof on the deployed bytes: the site pool root mountpoint must
# exist in the slot itself (alpha.8 way 3; a sealed slot cannot grow it).
if [[ -d "${WORK}/mnt/@slot-a/mnt/tank" ]]; then
    echo "PASS: skeleton dir present in deployed slot: @slot-a/mnt/tank"
else
    echo "FAIL: skeleton dir @slot-a/mnt/tank missing (MOUNTPOINT_DIRS not honored?)" >&2
    exit 1
fi
# Hostname proof on the deployed bytes (alpha.10): the declared site name
# lands in the slot, and no stale image-default reference survives in
# /etc/hosts.
if [[ "$("${SUDO[@]}" cat "${WORK}/mnt/@slot-a/etc/hostname")" == "qemu-nas102" ]]; then
    echo "PASS: declared hostname staged in deployed slot: @slot-a/etc/hostname"
else
    echo "FAIL: @slot-a/etc/hostname is not the declared site hostname" >&2
    exit 1
fi
if [[ ! -f "${WORK}/mnt/@slot-a/etc/hosts" ]] \
    || ! "${SUDO[@]}" grep -qw "dxp4800" "${WORK}/mnt/@slot-a/etc/hosts"; then
    echo "PASS: no stale image-default hostname reference in slot /etc/hosts"
else
    echo "FAIL: slot /etc/hosts still references the image default hostname" >&2
    exit 1
fi
printf '%s\n' "[Match]" "Name=en* eth*" "" "[Network]" "DHCP=yes" \
    | "${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/network/10-qemu-test.network" >/dev/null
# Test-only udev state probe: dumps what udev knows (database) vs what the
# filesystems actually carry (live blkid) just before boot-complete runs,
# so a red run shows whether by-label symlinks never existed (probe/rules)
# or just arrived too late (coldplug timing).
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/usr/local/sbin/test-udev-probe.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
{
echo "test-udev-probe: --- /dev/disk/by-label:"
ls -la /dev/disk/by-label/ 2>&1
echo "test-udev-probe: --- /dev/disk/by-uuid:"
ls -la /dev/disk/by-uuid/ 2>&1 || true
echo "test-udev-probe: --- udevadm info vda2:"
udevadm info --query=all --name=/dev/vda2 2>&1 | head -n 30
echo "test-udev-probe: --- udevadm info vda1:"
udevadm info --query=all --name=/dev/vda1 2>&1 | head -n 30
echo "test-udev-probe: --- live blkid:"
blkid 2>&1
} > /dev/console 2>&1 || true
SCRIPT
"${SUDO[@]}" chmod +x "${WORK}/mnt/@slot-a/usr/local/sbin/test-udev-probe.sh"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-udev-probe.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only udev state probe for the deployed-slot QEMU test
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
# alpha.11 ordering-cycle regression: a dummy site unit shaped exactly like
# the private overlay's gate-watch (After=boot-complete + WantedBy=multi-user)
# rides this boot. With the old After=multi-user.target on boot-complete this
# closed a cycle and systemd deleted one job; now both must survive in order.
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/usr/local/sbin/test-site-order.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
echo "TEST_SITE_ORDER_OK" > /dev/console 2>&1 || true
SCRIPT
"${SUDO[@]}" chmod +x "${WORK}/mnt/@slot-a/usr/local/sbin/test-site-order.sh"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-site-order.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only site ordering probe (gate-watch shape)
After=dxp4800-boot-complete.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/test-site-order.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" ln -sf ../test-site-order.service \
    "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants/test-site-order.service"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro true
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 4. populate the ESP ----------------------------------------------------
"${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/esp-mnt"
"${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
"${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"  # plain cp: vfat has no ownership to preserve
"${SUDO[@]}" umount "${WORK}/esp-mnt"
"${SUDO[@]}" losetup -d "${LOOP}"
LOOP=""
echo "ESP after populate:"
"${SUDO[@]}" mount -o "loop,offset=$((2048*512)),sizelimit=$((512*1024*1024))" "${RAW}" "${WORK}/esp-mnt" 2>/dev/null \
    && ls "${WORK}/esp-mnt/EFI/Linux/" && "${SUDO[@]}" umount "${WORK}/esp-mnt" || true

# --- 5. boot it --------------------------------------------------------------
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
        cp "${SERIAL_LOG}" "${QEMU_ARTIFACT_DIR}/deployed-serial.log"
    fi
}

echo "booting deployed slot (deadline ${TIMEOUT}s)"
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${RAW},format=raw,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
    -device virtio-net-pci,netdev=net0 \
    -nographic -serial "file:${SERIAL_LOG}" \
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
        if grep -qE "${FALLBACK_RE}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "FAIL: bless went through the manual fallback on a plain ESP (regular systemd-bless-boot --path path broken?)" >&2
            break
        fi
        if grep -qE "${BLESSED_RE}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: regular bless path observed (systemd-bless-boot, not the fallback)"
        else
            echo "FAIL: regular bless line missing: counted boot was skipped or fell back, not blessed via systemd-bless-boot" >&2
            break
        fi
        if grep -qF "${PERSIST_MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: persist-mounted line observed on serial"
        else
            echo "FAIL: '${PERSIST_MARKER}' missing on serial (/persist not mounted?)" >&2
            break
        fi
        # logind must START (alpha.9 problem 2): the pre-fix image fails
        # this unit on every boot (StateDirectory on the read-only root),
        # which is exactly the outage behind the hardware reboot hang.
        # Capture-then-grep (never `grep -q` on the live-serial pipe).
        LOGIND_FAILED="$(grep -c -E 'Failed to start systemd-logind\.service' "${SERIAL_LOG}" 2>/dev/null || true)"
        if [[ "${LOGIND_FAILED}" == "0" ]]; then
            echo "PASS: no systemd-logind start failure on serial"
        else
            echo "FAIL: systemd-logind failed to start ${LOGIND_FAILED}x on serial" >&2
            break
        fi
        # alpha.11 ordering-cycle regression: no unit may be deleted to
        # break a cycle (hardware 2026-12-09 deleted one job every boot).
        # Match "rdering cycle" (not "Found ordering cycle"): systemd 257
        # prints "Ordering cycle found, skipping …" on console.
        if grep -qF "rdering cycle" "${SERIAL_LOG}" 2>/dev/null; then
            echo "FAIL: ordering cycle on serial (boot-complete vs site unit)" >&2
            break
        else
            echo "PASS: no ordering cycle on serial"
        fi
        # The dummy unit runs After=boot-complete, so on slow runners (TCG
        # without KVM) it may not have printed yet when boot-complete is
        # first observed: poll boundedly instead of single-shot.
        DUMMY_START="${SECONDS}"
        while ! grep -qF "TEST_SITE_ORDER_OK" "${SERIAL_LOG}" 2>/dev/null; do
            (( SECONDS - DUMMY_START >= 180 )) && break
            sleep 5
        done
        if grep -qF "TEST_SITE_ORDER_OK" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: dummy site unit ran (gate-watch shape survived)"
        else
            echo "FAIL: dummy site unit never ran (job deleted by a cycle?)" >&2
            break
        fi
        # SSH acceptance: the admin key login must work against the guest.
        # Polled until the deadline (sshd/DHCP can lag multi-user.target);
        # capture-then-grep, never `ssh | grep -q` (grep -q quitting early
        # can SIGPIPE the producer under pipefail and flake the verdict).
        while true; do
            SSH_OUT="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
                -o BatchMode=yes -o StrictHostKeyChecking=no \
                -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
                "admin@127.0.0.1" "echo SSH_LOGIN_OK" 2>/dev/null || true)"
            if grep -qx 'SSH_LOGIN_OK' <<< "${SSH_OUT}"; then
                echo "PASS: admin SSH key login works"
                break
            fi
            if (( SECONDS - START >= TIMEOUT )); then
                echo "FAIL: admin SSH key login never succeeded" >&2
                break 2
            fi
            sleep "${POLL_INTERVAL}"
        done
        # Acceptance probes inside the guest.
        PERSIST_SRC="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "findmnt -n -o SOURCE /persist" 2>/dev/null || true)"
        if [[ -n "${PERSIST_SRC}" ]]; then
            echo "PASS: /persist mounted in guest (source: ${PERSIST_SRC})"
        else
            echo "FAIL: /persist not mounted in guest" >&2
            break
        fi
        # ZFS usability: the slot payload must carry working ZFS kernel
        # modules for the image kernel (built at image-build time; the host
        # itself never compiles). modprobe proves the module loads on the
        # booted kernel; /dev/zfs proves the userspace handshake works.
        ZFS_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "sudo modprobe zfs && test -c /dev/zfs && echo ZFS_MODULE_OK" 2>/dev/null || true)"
        if grep -qx 'ZFS_MODULE_OK' <<< "${ZFS_PROBE}"; then
            echo "PASS: ZFS module loads in guest (/dev/zfs present)"
        else
            echo "FAIL: ZFS module does not load in guest (probe: '${ZFS_PROBE}')" >&2
            break
        fi
        # Image thin-host contract (alpha.15 item-5): the deployed host
        # must carry its storage-daemon tool (zed) but must NOT carry
        # UKI-build tools — deploys install CI-built UKIs verbatim, so a
        # guest objcopy/ukify would be dead weight with no consumer
        # (the updater's objcopy fallback is gone). Alpha.7 proved the
        # gap for tools the host DOES need; this is the dual assert for
        # tools it must NOT ship. The updater path is asserted on the same
        # bytes: the compiled converger/fetcher, JSON helper and gate-watch
        # ARE present where their units exec them. /usr/bin/python3 remains
        # only via Debian zfsutils-linux's hard dependency (review2 item-6
        # residual: removal needs a zfsutils repackage, operator item), so
        # the guest asserts the residual explicitly plus no site .py files.
        # Absolute paths: a non-interactive SSH session carries no
        # /usr/sbin in PATH, so command -v would flake on location, not
        # on presence — and presence/absence in the guest filesystem is
        # exactly what this asserts (the host-side slot-apply
        # structurally cannot make it).
        GUEST_TOOLS="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "test -x /usr/sbin/zed && test -e /usr/bin/python3 && test ! -e /usr/bin/objcopy && test ! -e /usr/bin/ukify && test -x /usr/libexec/dxp4800/site/dxp4800-site-converge && test -x /usr/libexec/dxp4800/site/dxp4800-site-fetch && test -x /usr/libexec/dxp4800/dxp4800-json && test -x /usr/libexec/dxp4800/gate-watch && test -z \"\$(ls /usr/libexec/dxp4800/*.py /usr/libexec/dxp4800/site/*.py 2>/dev/null)\" && echo GUEST_TOOLS_OK" 2>/dev/null || true)"
        if grep -qx 'GUEST_TOOLS_OK' <<< "${GUEST_TOOLS}"; then
            echo "PASS: guest ships zed + compiled converger/json (python3 residual via zfsutils only, no site .py, no objcopy/ukify)"
        else
            echo "FAIL: guest tool contract broken (want +x zed/converger/json/gate-watch, python3 residual present, no site .py, absent objcopy/ukify; probe: '${GUEST_TOOLS}')" >&2
            break
        fi
        # Skeleton proof on the booted system: the pool mountpoint skeleton
        # must survive sealing and boot (it is ordinary slot content).
        SKEL_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "test -d /mnt/tank && echo SKELETON_OK" 2>/dev/null || true)"
        if grep -qx 'SKELETON_OK' <<< "${SKEL_PROBE}"; then
            echo "PASS: /mnt/tank skeleton present in booted slot"
        else
            echo "FAIL: /mnt/tank missing in booted slot (probe: '${SKEL_PROBE}')" >&2
            break
        fi
        # Diagnostics bundle (alpha.9): login1/logind state is printed
        # ALWAYS (not only on failure) so a red run stays diagnosable from
        # the CI log alone — the alpha.5 lesson applied to the logind
        # outage (hardware reboot hang + repeated QEMU start failures).
        echo "--- guest logind/dbus diagnostics (informational) ---"
        ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "systemctl show systemd-logind.service -p ActiveState,SubState --value 2>&1; echo '--'; journalctl -u systemd-logind.service --no-pager -o short-monotonic 2>/dev/null | tail -n 25; echo '--'; busctl --system list 2>/dev/null | grep -i login1 || echo '(no login1 name on the system bus)'; echo '--'; ls -ld /var/lib/systemd/linger 2>&1; od -c /etc/machine-id 2>&1 | head -2" \
            2>/dev/null || true
        echo "--- end diagnostics ---"
        # Login management must ANSWER (alpha.9 problem 2): on hardware,
        # `systemctl reboot` hung 30s-1min on two login1 D-Bus timeouts
        # because logind could never start (StateDirectory on the
        # read-only root). loginctl responding proves the endpoint that
        # timed out is live; ActiveState=active proves the unit (no
        # Restart=always loop). Response presence is asserted, never
        # latency (timing asserts would flake).
        LOGIN1_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "systemctl show systemd-logind.service -p ActiveState --value && loginctl --no-pager list-sessions >/dev/null && echo LOGIN1_OK" 2>/dev/null || true)"
        if grep -qx 'LOGIN1_OK' <<< "${LOGIN1_PROBE}"; then
            echo "PASS: login1 answers in guest (logind active, loginctl responds)"
        else
            echo "FAIL: login1 does not answer in guest (probe: '${LOGIN1_PROBE}')" >&2
            break
        fi
        # Locales must be GENERATED (alpha.9 problem 3): every root shell
        # on hardware warned 'cannot change locale (en_US.UTF8)' because
        # the image carried no generated locales for the LC_ALL the
        # clients send.
        LOCALE_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "test \"\$(locale -a 2>/dev/null | grep -i -c -x -e 'en_US.utf8' -e 'ja_JP.utf8')\" -eq 2 && echo LOCALE_OK" 2>/dev/null || true)"
        if grep -qx 'LOCALE_OK' <<< "${LOCALE_PROBE}"; then
            echo "PASS: en_US.utf8 + ja_JP.utf8 generated in guest"
        else
            echo "FAIL: site locales missing in guest (probe: '${LOCALE_PROBE}')" >&2
            break
        fi
        # Site network identity must arrive via the deploy (alpha.9
        # problem 7): the fixture .network file lands byte-identical in
        # the slot, /etc/localtime is the direct zoneinfo symlink (the
        # fixture declares TIMEZONE so no generation is needed for the
        # initial value), and timedatectl reports the declared zone.
        NET_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "grep -qx 'Name=nonexistent99' /etc/systemd/network/10-test-site.network && cmp -s /etc/localtime /usr/share/zoneinfo/Asia/Tokyo && test \"\$(timedatectl show -p Timezone --value 2>/dev/null)\" = 'Asia/Tokyo' && echo NETIDENT_OK" 2>/dev/null || true)"
        if grep -qx 'NETIDENT_OK' <<< "${NET_PROBE}"; then
            echo "PASS: site network file + Asia/Tokyo effective timezone in guest"
        else
            echo "FAIL: site network identity missing in guest (probe: '${NET_PROBE}')" >&2
            break
        fi
        # Site hostname must arrive via the deploy (alpha.10): the guest
        # answers the declared name from /etc/hostname.
        HN_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "test \"\$(cat /etc/hostname)\" = 'qemu-nas102' && echo HOSTNAME_OK" 2>/dev/null || true)"
        if grep -qx 'HOSTNAME_OK' <<< "${HN_PROBE}"; then
            echo "PASS: declared site hostname live in guest (/etc/hostname)"
        else
            echo "FAIL: site hostname missing in guest (probe: '${HN_PROBE}')" >&2
            break
        fi
        BLESS_JOURNAL="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "sudo journalctl -u dxp4800-boot-complete --no-pager" 2>/dev/null \
            | grep -iE 'bless|BootCountPath' || true)"
        if [[ -n "${BLESS_JOURNAL}" ]]; then
            echo "PASS: bless reason present in guest journal:"
            echo "${BLESS_JOURNAL}" | head -n 5
        else
            echo "FAIL: no bless lines in guest journal (observability broken)" >&2
            break
        fi
        # alpha.11 ordering: both the gate and the dummy site unit must be
        # active, and the site unit must have run after the gate.
        ORDER_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "systemctl is-active dxp4800-boot-complete.service && systemctl is-active test-site-order.service && systemctl show -p After test-site-order.service" 2>/dev/null || true)"
        if grep -qx 'active' <<< "$(head -n 1 <<< "${ORDER_PROBE}")" \
            && grep -qx 'active' <<< "$(sed -n '2p' <<< "${ORDER_PROBE}")" \
            && grep -q 'dxp4800-boot-complete.service' <<< "${ORDER_PROBE}"; then
            echo "PASS: boot-complete + site unit both active in order"
        else
            echo "FAIL: ordering probe failed (probe: '${ORDER_PROBE}')" >&2
            break
        fi
        GUEST_UKIS="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "ls /efi/EFI/Linux/" 2>/dev/null || true)"
        echo "guest /efi/EFI/Linux: ${GUEST_UKIS}"
        if grep -qE '\+[0-9]' <<< "${GUEST_UKIS}"; then
            echo "FAIL: counted UKI still present in guest /efi" >&2
            break
        else
            echo "PASS: no counted UKI left in guest /efi (blessed)"
        fi
        # alpha.11 item 7: the read-only inventory runs in the guest (ESP +
        # efivars) and reports the blessed entry as good.
        ENTRIES_PROBE="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
            -o BatchMode=yes -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
            "admin@127.0.0.1" "sudo /usr/local/bin/dxp4800-boot-entries 2>/dev/null" 2>/dev/null || true)"
        if grep -q 'state=good' <<< "${ENTRIES_PROBE}" \
            && grep -q 'BootCountPath: <absent>' <<< "${ENTRIES_PROBE}"; then
            echo "PASS: boot-entries inventory runs in guest (read-only)"
        else
            echo "FAIL: boot-entries inventory failed in guest (probe: '${ENTRIES_PROBE}')" >&2
            break
        fi
        save_artifact
        stop_qemu
        echo "PASS: deployed slot boots with /persist, SSH and bless"
        save_artifact
        stop_qemu
        trap - EXIT
        cleanup
        exit 0
    fi
    if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
        echo "qemu exited before completing acceptance" >&2
        break
    fi
    if (( SECONDS - START >= TIMEOUT )); then
        echo "deadline reached (${TIMEOUT}s) without acceptance" >&2
        break
    fi
    sleep "${POLL_INTERVAL}"
done

stop_qemu
save_artifact
echo "--- serial tail ---"
tail -n 40 "${SERIAL_LOG}" || true
echo "-------------------"
echo "FAIL: deployed-slot acceptance failed (persist/SSH/bless)" >&2
exit 1
