#!/usr/bin/env bash
# QEMU end-to-end test for the PUBLIC deploy mechanism (alpha.12 item 5).
#
# Usage: qemu-mechanism-deploy-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        --sha256 <host-SHA256SUMS-file> --tool-dir <dir with the 3 tool tarballs>
#        [--timeout 1500] [--ssh-port 2226]
#
# This test drives the REAL deploy mechanism (deploy/site-deploy.sh from
# this checkout, --public-tree) with DUMMY site values — not a copy of it:
#   phase 1: mechanism deploys slot-a (healthy dummy site) -> boot ->
#     deployed acceptance (marker, regular bless, /persist, SSH login,
#     hostname, blessings in the journal, slot-a identity).
#   phase 2: mechanism deploys slot-b from the SAME tarball (same-version
#     path) -> boot -> slot-b active and blessed (slot switching works
#     through the mechanism).
#   phase 3: mechanism redeploys slot-a healthy and slot-b with a failing
#     gate (POOLS=dxp4800-no-such-pool, scenario-A shape: only counted
#     entries on the ESP) -> boot -> guest-driven reboots, tries=N
#     failures, fallback to slot-a (rollback through
#     mechanism-deployed slots).
# Mechanism-specific proofs throughout: overlay hook markers land in each
# slot, the real loader (stub podman) receipts three loaded images, and
# every deploy completes with the seal verified (ro=true afterwards).
#
# Layout mirrors tests/qemu-deployed-slot-test.sh (raw disk: p1 ESP +
# p2 btrfs with @slot-a/@slot-b/@persist). The "release" the mechanism
# downloads is assembled here from the given artifacts behind a file://
# base URL (same asset names + combined SHA256SUMS the publish job makes).
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
BLESSED_RE="blessed via systemd-bless-boot"
FALLBACK_RE="blessed via manual rename fallback"
PERSIST_MARKER="persist mounted:"
POLL_INTERVAL=5

TAR=""; SHA256=""; TOOL_DIR=""; TIMEOUT=1500; SSHPORT=2226

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar) TAR="${2:?}"; shift 2 ;;
        --sha256) SHA256="${2:?}"; shift 2 ;;
        --tool-dir) TOOL_DIR="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --ssh-port) SSHPORT="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
[[ -n "${SHA256}" && -f "${SHA256}" ]] || { echo "error: --sha256 <host sums file> is required" >&2; exit 2; }
[[ -n "${TOOL_DIR}" && -d "${TOOL_DIR}" ]] || { echo "error: --tool-dir <dir> is required" >&2; exit 2; }
for tool_job in smart iscsi borg; do
    if ! compgen -G "${TOOL_DIR}/dxp4800-tool-${tool_job}_*.tar.gz" > /dev/null; then
        echo "error: --tool-dir has no dxp4800-tool-${tool_job}_*.tar.gz" >&2; exit 2
    fi
done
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

WORK="$(mktemp -d)"
RAW="${WORK}/mech.raw"
ESPDIR="${WORK}/esp"
RELDIR="${WORK}/release"
echo "work dir: ${WORK}"

LOOP=""; QEMU_PID=""; CUR_SERIAL="x"; SERIAL_LOG="${WORK}/serial-x.log"
cleanup() {
    if [[ -n "${QEMU_PID}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        QEMU_PID=""
    fi
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    if [[ -n "${LOOP}" ]]; then
        "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
    fi
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
trap cleanup EXIT

save_artifact() {
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" && -f "${SERIAL_LOG}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${SERIAL_LOG}" "${QEMU_ARTIFACT_DIR}/mech-serial-${CUR_SERIAL}.log"
    fi
}
stop_qemu() {
    save_artifact
    if [[ -n "${QEMU_PID}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        QEMU_PID=""
    fi
    save_artifact
}

# --- version + file:// release --------------------------------------------
TARBALL_FILE="$(basename "${TAR}")"
VERSION="${TARBALL_FILE#dxp4800-host_}"
VERSION="${VERSION%.tar.gz}"
[[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] \
    || { echo "error: cannot derive version from ${TARBALL_FILE}" >&2; exit 2; }
echo "mechanism test version: ${VERSION}"
mkdir -p "${RELDIR}"
cp "${TAR}" "${RELDIR}/"
cp "${TOOL_DIR}"/dxp4800-tool-smart_*.tar.gz "${TOOL_DIR}"/dxp4800-tool-iscsi_*.tar.gz \
    "${TOOL_DIR}"/dxp4800-tool-borg_*.tar.gz "${RELDIR}/"
grep -E " [ *]?dxp4800-host_.*\.tar\.gz$" "${SHA256}" > "${RELDIR}/SHA256SUMS" \
    || { echo "error: no host tarball entry in ${SHA256}" >&2; exit 1; }
(cd "${RELDIR}" && sha256sum dxp4800-tool-smart_*.tar.gz dxp4800-tool-iscsi_*.tar.gz dxp4800-tool-borg_*.tar.gz >> SHA256SUMS)
HOST_SHA="$(grep -E " [ *]?dxp4800-host_.*\.tar\.gz$" "${RELDIR}/SHA256SUMS" | awk '{print $1}')"
PIN_FILE="${WORK}/image.pin"
printf 'IMAGE_VERSION=%s\nRELEASE_TAG=v%s\nTARBALL_SHA256=%s\n' "${VERSION}" "${VERSION}" "${HOST_SHA}" > "${PIN_FILE}"
echo "file:// release ready: $(find "${RELDIR}" -maxdepth 1 -type f -printf '%f ')"

# --- dummy site values ------------------------------------------------------
ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ADMIN_PUB="${WORK}/admin.pub"
mkdir -p "${WORK}/site-network"
printf '%s\n' "[Match]" "Name=nonexistent99" "" "[Network]" "DHCP=yes" \
    > "${WORK}/site-network/10-test-site.network"
printf 'MOUNTPOINT_DIRS="/mnt/tank"\nTIMEZONE="Asia/Tokyo"\nNETWORK_DIR="%s"\nHOSTNAME="qemu-mech"\n' \
    "${WORK}/site-network" > "${WORK}/site-healthy.conf"
printf 'MOUNTPOINT_DIRS="/mnt/tank"\nTIMEZONE="Asia/Tokyo"\nNETWORK_DIR="%s"\nHOSTNAME="qemu-mech"\nPOOLS="dxp4800-no-such-pool"\n' \
    "${WORK}/site-network" > "${WORK}/site-failing.conf"
printf 'TOOL_SMART_ENABLED="1"\nTOOL_ISCSI_ENABLED="1"\nTOOL_BORG_ENABLED="1"\n' \
    > "${WORK}/tool-apps.conf"
# Dummy overlay hooks (recording): the mechanism must call them in order
# inside the seal window; markers prove it on the deployed bytes.
cat > "${WORK}/hook-a.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == "--slot-root" ]] || { echo "hook-a: want --slot-root" >&2; exit 2; }
echo "hook-a" > "$2/etc/dxp4800-mech-hook-a"
echo "hook-a ran on $2"
EOF
cat > "${WORK}/hook-b.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == "--slot-root" ]] || { echo "hook-b: want --slot-root" >&2; exit 2; }
echo "hook-b" > "$2/etc/dxp4800-mech-hook-b"
echo "hook-b ran on $2"
EOF
chmod +x "${WORK}/hook-a.sh" "${WORK}/hook-b.sh"
# Stub podman for the REAL loader: marker files are the image store.
mkdir -p "${WORK}/stubbin"
cat > "${WORK}/stubbin/podman" <<'EOF'
#!/bin/sh
store="${LOADER_STORE:?}"
case "$1" in
    load)
        base="$(basename "$3")"
        job="$(printf '%s' "${base}" | sed 's/^dxp4800-tool-//; s/_.*//')"
        img="localhost/dxp4800-${job}:1"
        : > "${store}/$(printf '%s' "${img}" | tr '/:' '__')"
        echo "Loaded image: ${img}"
        ;;
    image)
        case "$2" in
            exists) test -f "${store}/$(printf '%s' "$3" | tr '/:' '__')" ;;
            # $2 is "inspect" with loader flags before the image ($3 is
            # --format; the image name is the LAST arg) — resolve it.
            inspect) img=""; for a in "$@"; do img="$a"; done; imgflat="$(printf '%s' "${img}" | tr -c 'a-z0-9' '-')"; printf 'sha256:mech-%s\n' "${imgflat}" ;;
        esac
        ;;
esac
EOF
chmod +x "${WORK}/stubbin/podman"
export LOADER_STORE="${WORK}/mech-store"
mkdir -p "${LOADER_STORE}"
export DXP4800_PODMAN_BIN="${WORK}/stubbin/podman"

# --- 1. partition the disk --------------------------------------------------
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
"${SUDO[@]}" btrfs subvolume create "${WORK}/mnt/@persist" >/dev/null
"${SUDO[@]}" umount "${WORK}/mnt"

mech_deploy() { # $1 = slot, $2 = site conf, $3 = log tag: the REAL mechanism, dummy site
    local slot="$1" conf="$2" tag="$3"
    echo "==> mechanism deploys slot-${slot} ($(basename "${conf}"))"
    "${SUDO[@]}" env "DXP4800_PODMAN_BIN=${DXP4800_PODMAN_BIN}" "LOADER_STORE=${LOADER_STORE}" \
        "${REPO_ROOT}/deploy/site-deploy.sh" \
        --pin "${PIN_FILE}" --public-tree "${REPO_ROOT}" \
        --config "${conf}" --ssh-key "${ADMIN_PUB}" --admin-user admin \
        --slot "${slot}" --workdir "${WORK}/deploy-work" \
        --root-dev "${P2}" --esp "${ESPDIR}" --tries 3 \
        --cmdline-extra "modprobe.blacklist=sr_mod,cdrom" \
        --overlay-hook "${WORK}/hook-a.sh" --overlay-hook "${WORK}/hook-b.sh" \
        --tool-loader "${REPO_ROOT}/deploy/load-tool-images.sh" \
        --tool-apps-conf "${WORK}/tool-apps.conf" \
        --tool-receipt-dir "${WORK}/mech-receipts" \
        --base-url "file://${RELDIR}" --yes > "${WORK}/deploy-${tag}.log" 2>&1
    local rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        echo "FAIL: mechanism deploy ${tag} exited ${rc} (tail of ${WORK}/deploy-${tag}.log):" >&2
        tail -n 60 "${WORK}/deploy-${tag}.log" >&2 || true
        return "${rc}"
    fi
    echo "    mechanism deploy ${tag} done (log: ${WORK}/deploy-${tag}.log)"
}

assert_slot_sealed_and_marked() { # $1 = slot letter: ro=true + hook markers
    local slot="$1"
    "${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
    local ro
    ro="$("${SUDO[@]}" btrfs property get -ts "${WORK}/mnt/@slot-${slot}" ro)"
    if [[ "${ro}" == *"ro=true"* ]]; then
        echo "PASS: slot-${slot} sealed after mechanism deploy (${ro})"
    else
        echo "FAIL: slot-${slot} not sealed after deploy (${ro})" >&2
        return 1
    fi
    for hook in a b; do
        if [[ "$("${SUDO[@]}" cat "${WORK}/mnt/@slot-${slot}/etc/dxp4800-mech-hook-${hook}" 2>/dev/null)" == "hook-${hook}" ]]; then
            echo "PASS: overlay hook ${hook} marker in slot-${slot}"
        else
            echo "FAIL: overlay hook ${hook} marker missing in slot-${slot}" >&2
            return 1
        fi
    done
    "${SUDO[@]}" umount "${WORK}/mnt"
}

assert_loader_receipts() {
    # Receipts are root-owned (the loader runs under sudo via the
    # mechanism), so read them the same privileged way as the slot bytes.
    local rc=0
    for tool_job in smart iscsi borg; do
        if "${SUDO[@]}" grep -q '^status=loaded$' "${WORK}/mech-receipts/${tool_job}.receipt" 2>/dev/null; then
            echo "PASS: tool receipt loaded: ${tool_job}"
        else
            echo "FAIL: tool receipt not loaded: ${tool_job}" >&2
            rc=1
        fi
    done
    return "${rc}"
}

intrude_slot() { # $1 = slot, $2 = gate.conf content (empty to skip)
    local slot="$1" gateconf="$2"
    "${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
    "${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-${slot}" ro false
    "${SUDO[@]}" sed -i 's/x-systemd\.device-timeout=10/x-systemd.device-timeout=90/' \
        "${WORK}/mnt/@slot-${slot}/etc/fstab"
    printf '%s\n' "[Match]" "Name=en* eth*" "" "[Network]" "DHCP=yes" \
        | "${SUDO[@]}" tee "${WORK}/mnt/@slot-${slot}/etc/systemd/network/10-qemu-test.network" >/dev/null
    if [[ -n "${gateconf}" ]]; then
        printf '%s' "${gateconf}" \
            | "${SUDO[@]}" tee "${WORK}/mnt/@slot-${slot}/etc/dxp4800/boot-gate.conf" >/dev/null
        "${SUDO[@]}" chmod 644 "${WORK}/mnt/@slot-${slot}/etc/dxp4800/boot-gate.conf"
    fi
    "${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-${slot}" ro true
    "${SUDO[@]}" umount "${WORK}/mnt"
}

BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }

populate_esp() {
    "${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
    "${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
    "${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
    "${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"
    "${SUDO[@]}" mkdir -p "${WORK}/esp-mnt"
    "${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
    "${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
    "${SUDO[@]}" umount "${WORK}/esp-mnt"
}

sync_espdir_from_esp() {
    # Refresh the staging dir from the live ESP: blesses land on P1, not in
    # ESPDIR. REPLACE (not merge): without the delete, the next
    # populate_esp would resurrect the pre-bless counted files from the
    # stale staging dir (a ghost counted slot that trips the bless audit,
    # not a mechanism bug).
    "${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
    "${SUDO[@]}" rm -f "${ESPDIR}/EFI/Linux/"*.efi
    "${SUDO[@]}" cp -f "${WORK}/esp-mnt/EFI/Linux/"*.efi "${ESPDIR}/EFI/Linux/" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt"
}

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
VARS_TEMPLATE_SAVED="${VARS_TEMPLATE}"

fresh_vars() { # reset firmware state so each boot phase starts identical:
    # VARS (one-shot consumed flags, boot-count leftovers, selected entry)
    # must not leak across phases and mask counting or steering.
    if [[ -f "${VARS_TEMPLATE_SAVED}" ]]; then
        cp "${VARS_TEMPLATE_SAVED}" "${WORK}/OVMF_VARS.fd"
    else
        cp --sparse=always /dev/null "${WORK}/OVMF_VARS.fd"
        truncate -s "$(stat -c %s "${CODE}")" "${WORK}/OVMF_VARS.fd"
    fi
}

KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    KVM_ARGS=(-enable-kvm)
else
    echo "warning: /dev/kvm not usable; falling back to TCG (slower)" >&2
fi

ssh_guest() { # ssh as admin; prints stdout (empty on failure)
    ssh -i "${WORK}/admin" -p "${SSHPORT}" \
        -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
        "admin@127.0.0.1" "$@" 2>/dev/null || true
}

boot_once() { # $1 = serial label; starts qemu with guest-driven reboots allowed
    local label="$1"
    CUR_SERIAL="${label}"
    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label} (deadline ${TIMEOUT}s)"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
        -drive "file=${RAW},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -nographic -serial "file:${SERIAL_LOG}" &
    QEMU_PID=$!
}

serial_count() { # $1 = fixed needle
    grep -c -F -- "$1" "${SERIAL_LOG}" 2>/dev/null || true
}

wait_marker_boot() { # $1 = label, $2 = want-slot (@slot-a|@slot-b): healthy-boot acceptance
    local label="$1" want_slot="$2" start="${SECONDS}" slot=""
    while true; do
        if grep -qF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null; then
            echo "PASS: [${label}] boot-complete marker observed after $((SECONDS - start))s"
            if grep -qE "${FALLBACK_RE}" "${SERIAL_LOG}" 2>/dev/null; then
                echo "FAIL: [${label}] bless went through the manual fallback" >&2
                return 1
            fi
            grep -qE "${BLESSED_RE}" "${SERIAL_LOG}" 2>/dev/null \
                || { echo "FAIL: [${label}] regular bless line missing" >&2; return 1; }
            echo "PASS: [${label}] regular bless path observed"
            grep -qF "${PERSIST_MARKER}" "${SERIAL_LOG}" 2>/dev/null \
                || { echo "FAIL: [${label}] persist not mounted" >&2; return 1; }
            echo "PASS: [${label}] persist-mounted line observed"
            if grep -qF "Found ordering cycle" "${SERIAL_LOG}" 2>/dev/null; then
                echo "FAIL: [${label}] ordering cycle on serial" >&2
                return 1
            fi
            echo "PASS: [${label}] no ordering cycle on serial"
            local login
            login="$(ssh_guest "echo SSH_LOGIN_OK")"
            if [[ "${login}" != "SSH_LOGIN_OK" ]]; then
                echo "FAIL: [${label}] admin SSH login failed" >&2
                return 1
            fi
            echo "PASS: [${label}] admin SSH key login works"
            slot="$(ssh_guest "findmnt -n -o SOURCE /" | grep -o '@slot-[ab]' || true)"
            if [[ "${slot}" == "${want_slot}" ]]; then
                echo "PASS: [${label}] guest runs ${slot}"
            else
                echo "FAIL: [${label}] guest is not on ${want_slot} (slot='${slot}')" >&2
                return 1
            fi
            local hn
            hn="$(ssh_guest "cat /etc/hostname")"
            if [[ "${hn}" == "qemu-mech" ]]; then
                echo "PASS: [${label}] dummy site hostname live in guest"
            else
                echo "FAIL: [${label}] hostname is '${hn}', want qemu-mech" >&2
                return 1
            fi
            local bj
            bj="$(ssh_guest "sudo journalctl -u dxp4800-boot-complete --no-pager" | grep -iE 'bless' || true)"
            if [[ -n "${bj}" ]]; then
                echo "PASS: [${label}] bless reason present in guest journal"
            else
                echo "FAIL: [${label}] no bless lines in guest journal" >&2
                return 1
            fi
            local ukis
            ukis="$(ssh_guest "ls /efi/EFI/Linux/" || true)"
            echo "[${label}] guest /efi/EFI/Linux: $(tr '\n' ' ' <<< "${ukis}")"
            if grep -qE '\+[0-9]' <<< "${ukis}"; then
                echo "FAIL: [${label}] counted UKI still present in guest /efi" >&2
                return 1
            fi
            echo "PASS: [${label}] no counted UKI left in guest /efi (blessed)"
            return 0
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            echo "FAIL: [${label}] qemu exited before acceptance" >&2
            return 1
        fi
        if (( SECONDS - start >= TIMEOUT )); then
            echo "FAIL: [${label}] deadline reached (${TIMEOUT}s)" >&2
            return 1
        fi
        sleep "${POLL_INTERVAL}"
    done
}

# --- phase 1: mechanism deploys slot-a (healthy dummy site) ----------------
mkdir -p "${ESPDIR}/EFI"
mech_deploy a "${WORK}/site-healthy.conf" phase1a
assert_slot_sealed_and_marked a
assert_loader_receipts
GATECONF="$(printf 'AUTO_REBOOT=1\nREBOOT_GRACE=10\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=15\n')"
intrude_slot a ""
populate_esp
fresh_vars
boot_once healthy-a
wait_marker_boot healthy-a "@slot-a" || { stop_qemu; echo "FAIL: phase 1 (mechanism deploy slot-a) failed" >&2; exit 1; }
stop_qemu
sync_espdir_from_esp

# --- phase 2: mechanism deploys slot-b (same tarball, same-version) --------
mech_deploy b "${WORK}/site-healthy.conf" phase2b
assert_slot_sealed_and_marked b
assert_loader_receipts
intrude_slot b ""
populate_esp
fresh_vars
boot_once healthy-b
wait_marker_boot healthy-b "@slot-b" || { stop_qemu; echo "FAIL: phase 2 (mechanism slot switch to b) failed" >&2; exit 1; }
stop_qemu
sync_espdir_from_esp

# --- phase 3: failing redeploy of slot-b -> counted tries -> fallback ----
# Scenario-A shape: BOTH slots freshly deployed (slot-a healthy, slot-b
# with a failing gate), so the ESP holds only counted entries and the
# loader must try the newest counted one first. After its tries exhaust
# unmanned, the fallback boots slot-a (healthy) and blesses it.
mech_deploy a "${WORK}/site-healthy.conf" phase3a
mech_deploy b "${WORK}/site-failing.conf" phase3b
TRIES=3
BAD_COUNTED="$(grep -oE 'dxp4800-g[0-9]+-slot-b\+[0-9]+\.efi' "${WORK}/deploy-phase3b.log" | head -n 1 || true)"
[[ -n "${BAD_COUNTED}" ]] || { echo "FAIL: phase 3: cannot find the new counted UKI in the deploy log" >&2; exit 1; }
BAD_PLAIN="${BAD_COUNTED%+*.efi}.efi"
BAD_SPENT="${BAD_COUNTED%+*.efi}+0-${TRIES}.efi"
echo "phase 3: bad generation ${BAD_COUNTED} (plain would be ${BAD_PLAIN##*/}, spent ${BAD_SPENT##*/})"
assert_slot_sealed_and_marked a
assert_slot_sealed_and_marked b
assert_loader_receipts
intrude_slot a ""
intrude_slot b "${GATECONF}"
populate_esp
fresh_vars
boot_once rollback
start="${SECONDS}"; last_progress="${SECONDS}"; fails=0; slot=""
while true; do
    fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
    if (( fails > TRIES )); then
        echo "FAIL: phase 3: ${fails} gate failures exceed tries=${TRIES} (no convergence)" >&2
        break
    fi
    if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
        echo "FAIL: phase 3: qemu died mid-scenario" >&2
        break
    fi
    if slot="$(ssh_guest "findmnt -n -o SOURCE /" | grep -o '@slot-[ab]' || true)" && [[ -n "${slot}" ]]; then
        last_progress="${SECONDS}"
        if [[ "${slot}" == "@slot-a" ]]; then
            echo "PASS: phase 3: fallback slot-a booted (findmnt ${slot})"
            break
        fi
    fi
    if (( SECONDS - last_progress >= 240 )); then
        echo "FAIL: phase 3: stuck (no slot-a boot within 240s of last progress; fails=${fails})" >&2
        break
    fi
    if (( SECONDS - start >= TIMEOUT )); then
        echo "FAIL: phase 3: deadline reached (${TIMEOUT}s) without fallback" >&2
        break
    fi
    sleep "${POLL_INTERVAL}"
done
PHASE3_OK=1
fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
if (( fails == TRIES )); then
    echo "PASS: phase 3: exactly tries=${TRIES} gate failures on serial (new slot tried first)"
else
    echo "FAIL: phase 3: expected ${TRIES} gate failures, saw ${fails}" >&2
    PHASE3_OK=0
fi
if [[ "$(ssh_guest "findmnt -n -o SOURCE /" | grep -o '@slot-[ab]' || true)" == "@slot-a" ]]; then
    echo "PASS: phase 3: guest runs slot-a after fallback"
else
    echo "FAIL: phase 3: guest is not on slot-a" >&2
    PHASE3_OK=0
fi
ESP_LIST="$(ssh_guest "ls /efi/EFI/Linux/" || true)"
echo "phase 3: guest /efi/EFI/Linux: $(tr '\n' ' ' <<< "${ESP_LIST}")"
if grep -qF -- "${BAD_SPENT##*/}" <<< "${ESP_LIST}"; then
    echo "PASS: phase 3: bad generation counter exhausted on the ESP (${BAD_SPENT##*/})"
else
    echo "FAIL: phase 3: no exhausted bad-generation counter (want ${BAD_SPENT##*/})" >&2
    PHASE3_OK=0
fi
if grep -qF -- "${BAD_PLAIN##*/}" <<< "${ESP_LIST}"; then
    echo "FAIL: phase 3: bad generation was blessed to a plain name (${BAD_PLAIN##*/})" >&2
    PHASE3_OK=0
else
    echo "PASS: phase 3: bad generation never blessed (no ${BAD_PLAIN##*/})"
fi
if [[ -n "$(ssh_guest "findmnt -n -o SOURCE /persist" 2>/dev/null || true)" ]]; then
    echo "PASS: phase 3: /persist mounted in fallback slot"
else
    echo "FAIL: phase 3: /persist not mounted in fallback slot" >&2
    PHASE3_OK=0
fi
BLESS_J="$(ssh_guest "sudo journalctl -u dxp4800-boot-complete --no-pager" 2>/dev/null | grep -iE 'blessed via' || true)"
if [[ -n "${BLESS_J}" ]]; then
    echo "PASS: phase 3: fallback slot blessed (regular path)"
else
    echo "FAIL: phase 3: no bless line in fallback journal" >&2
    PHASE3_OK=0
fi
stop_qemu
if [[ "${PHASE3_OK}" -ne 1 ]]; then
    echo "FAIL: phase 3 (rollback through mechanism-deployed slots) failed" >&2
    exit 1
fi

trap - EXIT
cleanup
echo "PASS: mechanism deploy boots slot-a, switches to slot-b, and rolls back to slot-a"
