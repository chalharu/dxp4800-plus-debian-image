#!/usr/bin/env bash
# QEMU A/B host-identity test (alpha.9 problem 1).
#
# Usage: qemu-hostid-ab-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--timeout 600] [--ssh-port 2222]
#
# The ZFS hostid must be machine identity, not image identity: a pool
# records the accessing hostid, and a slot switch with a different hostid
# reads as "pool in use by another system" (import refused without -f —
# the alpha.8 field lesson, where every build baked another random
# /etc/hostid via zfsutils's postinst). The stable value lives in
# @persist/hostid (shared by both slots); /etc/hostid is a symlink to it,
# firstboot mints it once, the updater seeds it from the running slot.
#
# Three phases on one disk (each boots the disk in QEMU):
#   A. fresh @persist (no hostid) -> deploy slot-a -> boot slot-a:
#      firstboot generates; guest /etc/hostid == /persist/hostid (H1),
#      valid nonzero hex.
#   B. deploy slot-b with a VALID but DIFFERENT seed source armed (the
#      updater would plant it if @persist lacked one) -> @persist/hostid
#      must still read H1 afterwards (never overwrite) -> boot slot-b:
#      guest still presents H1 (both slots, one machine).
#   C. negative control: rewrite @persist/hostid to H2 (!= H1) from the
#      host side -> boot slot-b again: guest must present H2. A baked-in
#      hostid regression would keep showing H1 and fail here.
#
# Layout and privileges mirror tests/qemu-deployed-slot-test.sh (loop
# devices, btrfs, sudo; the harness populates the ESP the same way).
set -euo pipefail

TAR=""; SHA256=""; TIMEOUT=600; SSHPORT=2223
POLL_INTERVAL=5

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar) TAR="${2:?}"; shift 2 ;;
        --sha256) SHA256="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --ssh-port) SSHPORT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing (package btrfs-progs)" >&2; exit 1; }
command -v ssh >/dev/null || { echo "error: ssh missing (package openssh-client)" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "error: ssh-keygen missing (package openssh-client)" >&2; exit 1; }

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

# Hostid files are 4-byte BINARY (zgenhostid canonical form): compare hex
# renderings (od), never raw bytes over text channels. Validity is exactly
# 8 lowercase hex chars and nonzero (od -t x1 output shape).
read_hostid_hex() { # $1 = path in the GUEST
    ssh_guest "od -A n -t x1 $1 2>/dev/null | tr -d ' \n'"
}

# Deterministically different hostid: flip the first hex nibble; repair
# the all-zero corner so the result stays valid nonzero.
flip_hostid() { # $1 = 8-char hex hostid
    local first="${1:0:1}" rest="${1:1}" out
    if [[ "${first}" == "0" ]]; then first="1"; else first="0"; fi
    out="${first}${rest}"
    if [[ "${out}" =~ ^0+$ ]]; then out="1${rest}"; fi
    printf '%s' "${out}"
}

valid_hostid() { # $1 = candidate hex
    [[ "$1" =~ ^[0-9a-f]{8}$ && ! "$1" =~ ^0+$ ]]
}

WORK="$(mktemp -d)"
RAW="${WORK}/ab.raw"
ESPDIR="${WORK}/esp"
echo "work dir: ${WORK}"

cleanup() {
    if [[ -n "${QEMU_PID:-}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    if [[ -n "${LOOP:-}" ]]; then
        "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
    fi
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
trap cleanup EXIT

ssh_guest() { # remote command; prints stdout (never fails the harness)
    ssh -i "${WORK}/admin" -p "${SSHPORT}" \
        -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        "admin@127.0.0.1" "$@" 2>/dev/null || true
}

# --- keypair for the admin login -----------------------------------------
ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ADMIN_PUB="${WORK}/admin.pub"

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

# --- 2. deploy helper -------------------------------------------------------
mkdir -p "${ESPDIR}/EFI"
deploy_slot() { # $1 = a|b, $2 = hostid-src for the updater seeding
    local slot="$1" src="$2"
    shift 2
    SHA_ARGS=()
    if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
    # DXP4800_HOSTID_SRC pins the updater's "running hostid" view so the
    # seeding logic is hermetic: /nonexistent forces the skip path, a file
    # with a known value arms the seed path. The test-host's real
    # /etc/hostid never leaks into the verdict. NOTE: the assignment comes
    # AFTER ${SUDO[@]} — a VAR=val prefix before sudo is stripped by
    # env_reset and the override would silently die.
    "${SUDO[@]}" env "DXP4800_HOSTID_SRC=${src}" "${REPO_ROOT}/updater/update.sh" \
        --slot "${slot}" --image "${TAR}" \
        "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" \
        --ssh-key "${ADMIN_PUB}" --admin-user admin --tries 3 \
        --config "${WORK}/site-update.conf" \
        --yes
}

prep_booted_slot() { # $1 = slot just deployed: DHCP intrusion + timeouts
    local slot="$1"
    "${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
    "${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-${slot}" ro false
    "${SUDO[@]}" sed -i 's/x-systemd\.device-timeout=10/x-systemd.device-timeout=90/' \
        "${WORK}/mnt/@slot-${slot}/etc/fstab"
    printf '%s\n' "[Match]" "Name=en* eth*" "" "[Network]" "DHCP=yes" \
        | "${SUDO[@]}" tee "${WORK}/mnt/@slot-${slot}/etc/systemd/network/10-qemu-test.network" >/dev/null
    "${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-${slot}" ro true
    "${SUDO[@]}" umount "${WORK}/mnt"
}

populate_esp() {
    "${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
    "${SUDO[@]}" mkdir -p "${WORK}/esp-mnt"
    "${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
    "${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
    "${SUDO[@]}" umount "${WORK}/esp-mnt"
}

BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }

# --- shared site config: pool skeleton only (identity is the subject) -----
printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-update.conf"

# --- OVMF firmware ----------------------------------------------------------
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

save_artifact() { # $1 = phase label
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${WORK}/serial-$1.log" "${QEMU_ARTIFACT_DIR}/qemu-hostid-$1-serial.log" 2>/dev/null || true
    fi
}

boot_phase() { # $1 = phase label (a|b|c)
    local phase="$1" marker="DXP4800_BOOT_COMPLETE_OK"
    SERIAL_LOG="${WORK}/serial-${phase}.log"
    echo "booting phase ${phase} (deadline ${TIMEOUT}s)"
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
    local start="${SECONDS}"
    while true; do
        if grep -qF "${marker}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: phase ${phase}: boot-complete marker observed after $((SECONDS - start))s"
            while true; do
                SSH_OUT="$(ssh_guest "echo SSH_LOGIN_OK")"
                if grep -qx 'SSH_LOGIN_OK' <<< "${SSH_OUT}"; then
                    echo "PASS: phase ${phase}: admin SSH key login works"
                    # Review-1 item-5: prove the slot actually executed its
                    # own cmdline (phase c redeploys/boots slot-b).
                    local want_slot="${phase}" guest_cmdline guest_root
                    if [[ "${phase}" == "c" ]]; then want_slot="b"; fi
                    guest_cmdline="$(ssh_guest "cat /proc/cmdline" || true)"
                    guest_root="$(ssh_guest "findmnt -n -o SOURCE /" || true)"
                    if grep -q "subvol=@slot-${want_slot}" <<< "${guest_cmdline}" \
                        && grep -q "@slot-${want_slot}" <<< "${guest_root}"; then
                        echo "PASS: phase ${phase}: slot-${want_slot} cmdline executed (root=${guest_root})"
                    else
                        echo "FAIL: phase ${phase}: cmdline/root not slot-${want_slot} (cmdline='${guest_cmdline}' root='${guest_root}')" >&2
                        return 1
                    fi
                    # Durability: the guest may have just minted state
                    # (firstboot hostid/keys in phase A). The harness
                    # SIGTERMs QEMU right after the probes, so flush the
                    # guest now — otherwise btrfs's 30s commit window
                    # loses the mint and a later host-side read sees a
                    # stale disk. Belt and braces beside firstboot's own
                    # post-mint sync (same durability rationale as the
                    # post-bless sync).
                    ssh_guest "sudo sync" >/dev/null 2>&1 || true
                    sleep 5
                    return 0
                fi
                if (( SECONDS - start >= TIMEOUT )); then
                    echo "FAIL: phase ${phase}: admin SSH key login never succeeded" >&2
                    return 1
                fi
                sleep "${POLL_INTERVAL}"
            done
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "FAIL: phase ${phase}: qemu exited before completing acceptance" >&2
            return 1
        fi
        if (( SECONDS - start >= TIMEOUT )); then
            echo "FAIL: phase ${phase}: deadline reached (${TIMEOUT}s) without acceptance" >&2
            return 1
        fi
        sleep "${POLL_INTERVAL}"
    done
}

stop_phase() { # $1 = phase label
    save_artifact "$1"
    if [[ -n "${QEMU_PID:-}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        QEMU_PID=""
    fi
    save_artifact "$1"
}

# --- phase A: fresh @persist, deploy + boot slot-a --------------------------
echo "=== phase A: deploy slot-a with no hostid seed ==="
deploy_slot a /nonexistent-hostid-src
prep_booted_slot a
"${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"
populate_esp
# Pre-boot proof (read from the mounted disk, not the unmounted path):
# nothing seeded, nothing baked (the updater skipped, the tarball carries
# no hostid — postinst replaced it with a symlink).
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
PERSIST_PRE="$("${SUDO[@]}" cat "${WORK}/mnt/@persist/hostid" 2>/dev/null || true)"
"${SUDO[@]}" umount "${WORK}/mnt"
[[ -z "${PERSIST_PRE}" ]] || { echo "FAIL: phase A: @persist/hostid exists pre-boot ('${PERSIST_PRE}'): seeding was not skipped" >&2; exit 1; }
echo "PASS: phase A: @persist/hostid absent pre-boot (firstboot must mint it)"
boot_phase a || { stop_phase a; echo "FAIL: phase A boot/SSH failed" >&2; exit 1; }
H1="$(read_hostid_hex /etc/hostid)"
H1P="$(read_hostid_hex /persist/hostid)"
echo "phase A: guest /etc/hostid hex='${H1}' /persist/hostid hex='${H1P}'"
if valid_hostid "${H1}" && [[ "${H1}" == "${H1P}" ]]; then
    echo "PASS: phase A: slot-a presents the minted @persist identity (${H1})"
else
    echo "FAIL: phase A: slot-a identity mismatch (etc='${H1}' persist='${H1P}')" >&2
    stop_phase a; exit 1
fi
stop_phase a

# --- phase B: deploy slot-b, seed armed but must not overwrite -------------
echo "=== phase B: deploy slot-b (seed armed, preservation required) ==="
B_SRC="$(flip_hostid "${H1}")"
# The armed seed must be plantable (valid 4-byte binary): preservation is
# then proven against a seed that WOULD have planted, not a skipped one.
python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('${B_SRC}'))" \
    > "${WORK}/seed-b-src"
if [[ "${B_SRC}" == "${H1}" ]] || ! valid_hostid "${B_SRC}"; then
    echo "FAIL: phase B: seed derivation broken (H1='${H1}' B_SRC='${B_SRC}')" >&2
    exit 1
fi
deploy_slot b "${WORK}/seed-b-src"
prep_booted_slot b
populate_esp
# Post-deploy proof on the host side (no boot needed): the armed seed must
# not have clobbered the phase-A identity.
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
KEPT="$("${SUDO[@]}" od -A n -t x1 "${WORK}/mnt/@persist/hostid" 2>/dev/null | tr -d ' \n' || true)"
"${SUDO[@]}" umount "${WORK}/mnt"
if [[ "${KEPT}" == "${H1}" ]]; then
    echo "PASS: phase B: updater preserved @persist/hostid (${H1}) despite an armed seed (${B_SRC})"
else
    echo "FAIL: phase B: @persist/hostid is '${KEPT}', expected preserved '${H1}'" >&2
    exit 1
fi
boot_phase b || { stop_phase b; echo "FAIL: phase B boot/SSH failed" >&2; exit 1; }
H1B="$(read_hostid_hex /etc/hostid)"
echo "phase B: guest slot-b /etc/hostid hex='${H1B}'"
if [[ "${H1B}" == "${H1}" ]]; then
    echo "PASS: phase B: slot-b presents the same machine identity (${H1})"
else
    echo "FAIL: phase B: slot-b shows '${H1B}', expected '${H1}' (slots diverged!)" >&2
    stop_phase b; exit 1
fi
stop_phase b

# --- phase C: negative control — change @persist, guest must follow --------
# Rewrite @persist/hostid to binary H2 from the host side (python3
# hex->bytes; the file is binary, never echo text into it), boot slot-b
# again, and require the guest to present H2.
echo "=== phase C: negative control (@persist/hostid rewritten) ==="
H2="$(flip_hostid "${H1}")"
if [[ "${H2}" == "${H1}" ]] || ! valid_hostid "${H2}"; then
    echo "FAIL: phase C: derivation broken (H1='${H1}' H2='${H2}')" >&2
    exit 1
fi
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('${H2}'))" \
    | "${SUDO[@]}" tee "${WORK}/mnt/@persist/hostid" >/dev/null
"${SUDO[@]}" umount "${WORK}/mnt"
echo "phase C: @persist/hostid rewritten ${H1} -> ${H2} from the host side"
boot_phase c || { stop_phase c; echo "FAIL: phase C boot/SSH failed" >&2; exit 1; }
H2G="$(read_hostid_hex /etc/hostid)"
echo "phase C: guest slot-b /etc/hostid hex='${H2G}'"
if [[ "${H2G}" == "${H2}" ]]; then
    echo "PASS: phase C: guest tracks the live @persist value (${H2}; baked-value regression would show ${H1})"
else
    echo "FAIL: phase C: guest shows '${H2G}', expected live value '${H2}'" >&2
    stop_phase c; exit 1
fi
stop_phase c

trap - EXIT
cleanup
echo "PASS: A/B host identity holds (slot-a == slot-b == live @persist/hostid)"
exit 0
