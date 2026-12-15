#!/usr/bin/env bash
# QEMU automatic rollback test (rollback V2 acceptance).
#
# Usage: qemu-rollback-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--timeout 900] [--ssh-port 2224]
#        [--scenario a|b|c|both] [--tries 3] [--grace 10]
#        [--negate none|autoreboot-off|no-record|preblessed] [--expect-fail]
#
# Scenario A (gate failure): slot-b is deployed with POOLS set to a pool
# name that cannot exist (dxp4800-no-such-pool — deterministic, hardware
# independent). The gate fails on the counted boot, the guest reboots
# itself after the grace, and after <tries> failures the loader falls back
# to slot-a. The harness boots ONCE per scenario and only observes: every
# reboot in between is guest-driven, which is exactly the proof.
# Scenario B (pre-gate failure): slot-b's UKI is rebuilt with the
# updater-identical shape (real kernel + real slot initrd) but
# rdinit=/does-not-exist, so the kernel panics loudly before userspace
# ("No working init found"); panic= reboots; after <tries> panics the
# loader falls back to slot-a. (An initrd-less rebuild was tried first,
# but the loader skipped that file without attempting it — no boot, no
# serial output — so the harness now keeps the production UKI shape and
# breaks only the handoff to init.)
#
# Asserts per scenario: exact failure-cycle counts on serial, fallback to
# the previous slot proven over SSH (Slot + findmnt + journal OK), the
# @persist event log (scenario A: N fail records + fallback pass record,
# readable from the fallback slot; scenario B: no slot-b records at all),
# and a stuck/infinite-loop guard. Timeouts bound everything.
#
# Negatives (--negate, scenario A only, verified during development via
# manual dispatches and documented in the PR): autoreboot-off (gate fails,
# no reboot, guest stays), no-record (fallback happens but the record
# asserts fail), preblessed (slot-b boots uncounted so no reboot is due).
# --expect-fail inverts the exit status so a correct negative stays green
# in the log: exit 0 iff the rollback did NOT complete.
#
# Scenario C (same-version redeploy, alpha.11): slot-a is deployed healthy
# and blessed (simulating the previously blessed slot), then slot-b is
# deployed from the SAME tarball with a failing gate. The new slot must
# still be tried first (version-sort via <ver>.g<gen> + one-shot steering)
# and, after <tries> failures, fall back unmanned to blessed slot-a.
# Without the fix the blessed side wins the same-version tie and the new
# slot is never tried (hardware T1 2026-12-09).
#
# Layout mirrors tests/qemu-deployed-slot-test.sh (persistent disk, OVMF,
# serial log, SSH probes); no divergent QEMU boot method is introduced.
set -euo pipefail

TAR=""; SHA256=""; TIMEOUT=900; SSHPORT=2224
SCENARIO="both"; TRIES=3; GRACE=10
NEGATE="none"; EXPECT_FAIL=0; STUCK_AFTER=240
POLL_INTERVAL=5

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tar) TAR="${2:?}"; shift 2 ;;
        --sha256) SHA256="${2:?}"; shift 2 ;;
        --timeout) TIMEOUT="${2:?}"; shift 2 ;;
        --ssh-port) SSHPORT="${2:?}"; shift 2 ;;
        --scenario) SCENARIO="${2:?}"; shift 2 ;;
        --tries) TRIES="${2:?}"; shift 2 ;;
        --grace) GRACE="${2:?}"; shift 2 ;;
        --negate) NEGATE="${2:?}"; shift 2 ;;
        --expect-fail) EXPECT_FAIL=1; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
[[ "${SCENARIO}" == a || "${SCENARIO}" == b || "${SCENARIO}" == c || "${SCENARIO}" == both ]] \
    || { echo "error: --scenario must be a, b, c, or both" >&2; exit 2; }
[[ "${NEGATE}" == none || "${NEGATE}" == autoreboot-off || "${NEGATE}" == no-record || "${NEGATE}" == preblessed ]] \
    || { echo "error: --negate must be none, autoreboot-off, no-record, or preblessed" >&2; exit 2; }
if [[ "${NEGATE}" != "none" && "${SCENARIO}" != "a" ]]; then
    echo "error: --negate only applies to scenario a" >&2; exit 2
fi
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing (package btrfs-progs)" >&2; exit 1; }
command -v ssh >/dev/null || { echo "error: ssh missing (package openssh-client)" >&2; exit 1; }
command -v ssh-keygen >/dev/null || { echo "error: ssh-keygen missing (package openssh-client)" >&2; exit 1; }
command -v ukify >/dev/null || { echo "error: ukify missing (package systemd-ukify)" >&2; exit 1; }
command -v objcopy >/dev/null || { echo "error: objcopy missing (package binutils)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "error: python3 missing" >&2; exit 1; }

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
RAW=""; LOOP=""; P1=""; P2=""; ESPDIR=""; QEMU_PID=""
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

ssh_guest_slot() { # prints the booted slot's subvol (e.g. @slot-a), or empty
    local src
    src="$(ssh_guest "findmnt -n -o SOURCE /")"
    if [[ "${src}" =~ (@slot-[ab]) ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
    fi
}

save_artifact() { # $1 = scenario label
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        cp "${WORK}/serial-$1.log" "${QEMU_ARTIFACT_DIR}/qemu-rollback-$1-serial.log" 2>/dev/null || true
    fi
}

stop_qemu() {
    save_artifact "${CUR_SERIAL:-x}"
    if [[ -n "${QEMU_PID:-}" ]]; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        QEMU_PID=""
    fi
    save_artifact "${CUR_SERIAL:-x}"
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
    # TCG boots several times slower; scale the stuck guard so slow runners
    # prove the same functional fallback (the tries/counter asserts still
    # catch real defects). Must stay below TIMEOUT.
    STUCK_AFTER=$((STUCK_AFTER * 3))
    # The outer deadline must cover the scaled guard: TCG needs more than
    # the CI-passed 600s for three failed tries plus the fallback boot.
    TIMEOUT=$((TIMEOUT * 2))
    echo "note: no KVM, STUCK_AFTER scaled to ${STUCK_AFTER}s, TIMEOUT to ${TIMEOUT}s" >&2
fi

# --- disk + deploy -----------------------------------------------------------
BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] \
    || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }

setup_disk() { # builds ${WORK}/rb.raw with ESP + btrfs root + @persist
    RAW="${WORK}/rb.raw"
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
    ESPDIR="${WORK}/esp"
    # Root-owned from the previous scenario (updater + ESP populate run
    # under sudo), so this removal needs sudo too — a bare rm dies here
    # with "Permission denied" and scenario B never runs (set -e).
    "${SUDO[@]}" rm -rf "${ESPDIR}"
    mkdir -p "${ESPDIR}/EFI"
}

ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ADMIN_PUB="${WORK}/admin.pub"

deploy_slot() { # $1 = a|b ; $2 = site-update.conf path
    local slot="$1" conf="$2"
    shift 2
    SHA_ARGS=()
    if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
    "${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot "${slot}" --image "${TAR}" \
        "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" \
        --ssh-key "${ADMIN_PUB}" --admin-user admin --tries "${TRIES}" \
        --config "${conf}" --yes
}

intrude_slot() { # $1 = slot; test-only DHCP + timeouts + boot-gate.conf ($2 = file content or empty to skip)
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

populate_esp() {
    "${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
    "${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
    "${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
    "${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"
    "${SUDO[@]}" mkdir -p "${WORK}/esp-mnt"
    "${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
    "${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
    "${SUDO[@]}" umount "${WORK}/esp-mnt"
    "${SUDO[@]}" losetup -d "${LOOP}"
    LOOP=""
}

boot_once() { # $1 = serial label; starts qemu, returns when caller breaks
    local label="$1"
    CUR_SERIAL="${label}"
    SERIAL_LOG="${WORK}/serial-${label}.log"
    echo "booting ${label} (deadline ${TIMEOUT}s)"
    # NOTE: no -no-reboot here (unlike the single-boot tests): the guest
    # must reboot ITSELF repeatedly inside this one QEMU instance — the
    # harness only observes. -no-reboot would kill QEMU on the first
    # guest-driven reboot and prove nothing.
    # Reset-hang recovery affordance (scenario A TCG flake, seen twice):
    # if the guest issues a reset ("machine restart" on serial) but QEMU
    # never comes back, the harness can still drive a full system reset
    # through this socket (stronger than the guest's ACPI reset) without
    # losing the serial log or the disk state. Additive and inert: nothing
    # uses it unless the reset-hang signature fires.
    rm -f "${WORK}/qemu-monitor-${label}.sock"
    # shellcheck disable=SC2086
    qemu-system-x86_64 \
        -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
        -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
        -drive "file=${RAW},format=raw,if=virtio" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22" \
        -device virtio-net-pci,netdev=net0 \
        -monitor "unix:${WORK}/qemu-monitor-${label}.sock,server=on,wait=off" \
        -nographic -serial "file:${SERIAL_LOG}" &
    QEMU_PID=$!
}

qemu_monitor_reset() { # $1 = serial label; best-effort monitor system_reset
    # Never fails the test itself (returns 0 always): the watch loop
    # decides from serial progress afterwards. python3 stdlib only.
    local sock="${WORK}/qemu-monitor-$1.sock"
    [[ -S "${sock}" ]] || return 0
    python3 - "${sock}" <<'PYEOF' 2>/dev/null || true
import socket, sys
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(sys.argv[1])
    s.recv(65536)
    s.sendall(b"system_reset\n")
    s.recv(65536)
    s.close()
except Exception:
    pass
PYEOF
    return 0
}

serial_count() { # $1 = fixed needle; prints occurrences in the current serial
    grep -c -F -- "$1" "${SERIAL_LOG}" 2>/dev/null || true
}

FAILURES=0
fail() { echo "FAIL: $*"; FAILURES=$((FAILURES+1)); }
pass() { echo "PASS: $*"; }

verdict() { # exit code honoring --expect-fail
    if (( EXPECT_FAIL == 1 )); then
        if (( FAILURES > 0 )); then
            echo "NEGATIVE-OK: rollback did not complete as expected (failures=${FAILURES})"
            return 0
        else
            echo "NEGATIVE-FAIL: rollback completed despite the breakage" >&2
            return 1
        fi
    fi
    if (( FAILURES > 0 )); then
        echo "FAIL: automatic rollback not proven (failures=${FAILURES})" >&2
        return 1
    fi
    echo "PASS: automatic rollback proven"
    return 0
}

# --- scenario A: gate failure -> self-reboot loop -> fallback ----------------
scenario_a() {
    echo "=== scenario A: counted gate failure must roll back to slot-a ==="
    setup_disk
    # slot-a stays healthy (no POOLS: gate skips ZFS, blesses on boot).
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-a.conf"
    deploy_slot a "${WORK}/site-a.conf"
    # slot-b points at a pool that cannot exist: the import branch fails
    # deterministically (same branch as the hostid-mismatch field failure).
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\nPOOLS="dxp4800-no-such-pool"\n' > "${WORK}/site-b.conf"
    deploy_slot b "${WORK}/site-b.conf"
    GATECONF="$(printf 'AUTO_REBOOT=1\nREBOOT_GRACE=%s\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=15\n' "${GRACE}")"
    if [[ "${NEGATE}" == "autoreboot-off" ]]; then
        GATECONF="$(printf 'AUTO_REBOOT=0\nREBOOT_GRACE=%s\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=15\n' "${GRACE}")"
    elif [[ "${NEGATE}" == "no-record" ]]; then
        GATECONF="$(printf 'AUTO_REBOOT=1\nREBOOT_GRACE=%s\nEVENT_LOG=0\nIMPORT_BUDGET_SECS=15\n' "${GRACE}")"
    fi
    intrude_slot a "${GATECONF}"
    intrude_slot b "${GATECONF}"
    if [[ "${NEGATE}" == "preblessed" ]]; then
        # Bless slot-b by hand: it then boots UNCOUNTED, so no reboot is
        # due even though the gate fails (counter-disabling breakage).
        # (ESPDIR files are root-owned: the updater ran under sudo.)
        # Generation-ordered names: resolve the one counted slot-b file and
        # strip only the trailing +<tries> (the generation stays).
        mapfile -t PREBLESS < <(ls "${ESPDIR}"/EFI/Linux/dxp4800-*-slot-b+*.efi 2>/dev/null || true)
        if (( ${#PREBLESS[@]} != 1 )); then
            fail "negate: expected exactly one counted slot-b file, found ${#PREBLESS[@]}"
            return 0
        fi
        "${SUDO[@]}" mv "${PREBLESS[0]}" \
            "${ESPDIR}/EFI/Linux/$(basename "${PREBLESS[0]%%+*}.efi")"
        echo "negate: slot-b pre-blessed (uncounted boot expected)"
    fi
    populate_esp
    boot_once a
    local start="${SECONDS}" last_progress="${SECONDS}" fails=0 slot=""
    # Reset-hang watchdog (2 consecutive TCG stalls observed at exactly
    # this point: guest prints "machine restart", then QEMU yields zero
    # serial bytes until the 720s stuck timeout). A guest-issued reset
    # that produces no firmware output for RESET_HANG_SECS gets ONE
    # monitor system_reset (serial log and disk state continue intact);
    # a second consecutive silent window fails fast instead of burning
    # the full stuck timeout.
    local RESET_HANG_SECS=240 reset_stall_since=0 reset_sent=0 serial_size=0
    local stall_size=0
    while true; do
        fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
        # Runaway guard: more failures than tries means the loop never
        # converges on the fallback (infinite reboot until the deadline).
        if (( fails > TRIES )); then
            fail "scenario A: ${fails} gate failures exceed tries=${TRIES} (no convergence)"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            fail "scenario A: qemu died mid-scenario"
            break
        fi
        # Fallback signal: SSH answers AND the booted slot is slot-a.
        if slot="$(ssh_guest_slot)" && [[ -n "${slot}" ]]; then
            last_progress="${SECONDS}"
            if [[ "${slot}" == "@slot-a" ]]; then
                pass "scenario A: fallback slot-a booted (findmnt ${slot})"
                break
            fi
        fi
        # Reset-hang signature: the guest already issued its reset
        # ("machine restart" is the last word) but no new serial byte
        # arrives. First window: drive a monitor reset and keep waiting
        # (the boot may simply be slow); second consecutive window:
        # fail fast — QEMU is not coming back.
        serial_size="$(stat -c %s "${SERIAL_LOG}" 2>/dev/null || echo 0)"
        # Capture-then-grep (never `tail | grep -q`: grep -q quitting early
        # kills the producer with SIGPIPE under pipefail — see SC2337).
        serial_tail="$(tail -n 20 "${SERIAL_LOG}" 2>/dev/null || true)"
        if grep -q -F "machine restart" <<< "${serial_tail}"; then
            if (( reset_stall_since == 0 )); then
                reset_stall_since="${SECONDS}"
                stall_size="${serial_size}"
            elif [[ "${serial_size}" != "${stall_size}" ]]; then
                # Bytes arrived (slow boot, not a hang): reopen the window.
                reset_stall_since="${SECONDS}"
                stall_size="${serial_size}"
            elif (( SECONDS - reset_stall_since >= RESET_HANG_SECS )); then
                if (( reset_sent == 0 )); then
                    echo "scenario A: no serial progress ${RESET_HANG_SECS}s after guest reset; driving monitor system_reset"
                    qemu_monitor_reset a
                    reset_sent=1
                    reset_stall_since="${SECONDS}"
                else
                    fail "scenario A: reset hang (no serial ${RESET_HANG_SECS}s after monitor reset; QEMU reset path stuck)"
                    break
                fi
            fi
        else
            reset_stall_since=0
        fi
        if (( SECONDS - last_progress >= STUCK_AFTER )); then
            fail "scenario A: stuck (no slot-a boot within ${STUCK_AFTER}s of last progress; fails=${fails})"
            break
        fi
        if (( SECONDS - start >= TIMEOUT )); then
            fail "scenario A: deadline reached (${TIMEOUT}s) without fallback"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    # Serial proofs (exact cycle counts: one failure + one scheduled reboot
    # per consumed try, no more).
    fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
    if (( fails == TRIES )); then
        pass "scenario A: exactly tries=${TRIES} gate failures on serial"
    else
        fail "scenario A: expected ${TRIES} gate failures, saw ${fails}"
    fi
    for needle in "automatic reboot in" "rebooting now"; do
        if (( $(serial_count "${needle}") >= TRIES )); then
            pass "scenario A: '${needle}' present for every failure cycle"
        else
            fail "scenario A: '${needle}' missing (saw $(serial_count "${needle}"), want >= ${TRIES})"
        fi
    done
    # Regression guard: the stock systemd-bless-boot.service is masked in the
    # image, so it must never bless anything. If it ran here it would have
    # cleared the counter on the first failure and no rollback could follow
    # (the exact failure that motivated the mask).
    if grep -q -F "Finished systemd-bless-boot.service" "${SERIAL_LOG}" 2>/dev/null; then
        fail "scenario A: stock systemd-bless-boot.service ran (must stay masked; the gate is the sole blesser)"
    else
        pass "scenario A: stock bless stayed masked (no stock bless in serial)"
    fi
    # Fallback-slot health over SSH.
    if [[ "$(ssh_guest_slot)" == "@slot-a" ]]; then
        pass "scenario A: guest runs slot-a after fallback"
    else
        fail "scenario A: guest is not on slot-a (slot='$(ssh_guest_slot)')"
    fi
    # Counter-chain proof, read from the fallback slot (the ESP stays
    # mounted at /efi there): the loader must have renamed the bad slot's
    # file once per attempt, ending at the exhausted +0-<tries> counter,
    # and the bad slot must never have been blessed back to a plain name.
    ESP_LIST="$(ssh_guest "ls /efi/EFI/Linux/" || true)"
    if [[ -z "${ESP_LIST}" ]]; then
        fail "scenario A: cannot list the ESP from the fallback slot"
    else
        if grep -qE "slot-b\\+0-${TRIES}\\.efi" <<< "${ESP_LIST}"; then
            pass "scenario A: slot-b counter exhausted on the ESP (+0-${TRIES})"
        else
            fail "scenario A: no exhausted slot-b counter on the ESP (files: $(tr '\n' ' ' <<< "${ESP_LIST}"))"
        fi
        if grep -qE "slot-b\\.efi" <<< "${ESP_LIST}"; then
            fail "scenario A: bad slot-b was blessed to a plain name"
        else
            pass "scenario A: bad slot-b never blessed (no plain name)"
        fi
    fi
    if [[ -n "$(ssh_guest "findmnt -n -o SOURCE /persist" 2>/dev/null || true)" ]]; then
        pass "scenario A: /persist mounted in fallback slot"
    else
        fail "scenario A: /persist not mounted in fallback slot" >&2
    fi
    # The bless line lands when boot-complete finishes, which races SSH
    # readiness (sshd and the gate run in parallel; alpha.14 boot-time
    # converge adds seconds before the gate). A single-shot grep would
    # flake on a slow first query — poll boundedly instead.
    BLESS_BY=$((SECONDS + 90)); BLESS_JOURNAL=""
    while true; do
        BLESS_JOURNAL="$(ssh_guest "sudo journalctl -u dxp4800-boot-complete --no-pager" 2>/dev/null | grep -iE 'blessed via|OK$' || true)"
        if grep -q "blessed via" <<< "${BLESS_JOURNAL}"; then break; fi
        if (( SECONDS >= BLESS_BY )); then break; fi
        sleep 5
    done
    if grep -q "blessed via" <<< "${BLESS_JOURNAL}"; then
        pass "scenario A: fallback slot blessed (regular path)"
    else
        fail "scenario A: no bless line in fallback journal"
    fi
    # Event-log proof, read from the fallback slot (@persist is shared):
    # <tries> fail records from slot-b in order, then the slot-a pass.
    EVENT_JSON="$(ssh_guest "cat /persist/dxp4800-boot-gate.jsonl" 2>/dev/null || true)"
    if [[ -z "${EVENT_JSON}" ]]; then
        fail "scenario A: no event log readable from fallback slot"
    else
        EVENT_CHECK="$(python3 -c '
import json, sys
tries = int(sys.argv[1])
recs = [json.loads(l) for l in sys.argv[2].splitlines() if l.strip()]
bs = [r for r in recs if r.get("slot") == "b"]
a = [r for r in recs if r.get("slot") == "a" and r.get("result") == "pass"]
ok = (len(bs) == tries
      and all(r.get("counted") and r.get("result") == "fail"
              and r.get("auto_reboot_scheduled")
              and r.get("pools", {}).get("dxp4800-no-such-pool", {}).get("result") == "import_failed"
              for r in bs)
      and len(a) >= 1)
print("EVENTLOG_OK" if ok else "EVENTLOG_BAD: b=%d a_pass=%d total=%d" % (len(bs), len(a), len(recs)))
' "${TRIES}" "${EVENT_JSON}")"
        if [[ "${EVENT_CHECK}" == "EVENTLOG_OK" ]]; then
            pass "scenario A: event log holds ${TRIES} ordered slot-b failures + slot-a pass"
        else
            fail "scenario A: event log mismatch (${EVENT_CHECK})"
        fi
    fi
    stop_qemu
}

# --- scenario B: pre-gate failure (kernel panic) -> fallback -----------------
scenario_b() {
    echo "=== scenario B: kernel panic must roll back to slot-a ==="
    setup_disk
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-a.conf"
    deploy_slot a "${WORK}/site-a.conf"
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-b.conf"
    # panic=5: the test knob (last cmdline value wins over the image
    # default panic=60). Unmanned emergency recovery comes from the
    # image's emergency.service drop-in, not the cmdline.
    deploy_slot b "${WORK}/site-b.conf"
    GATECONF="$(printf 'AUTO_REBOOT=1\nREBOOT_GRACE=%s\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=15\n' "${GRACE}")"
    intrude_slot a "${GATECONF}"
    intrude_slot b "${GATECONF}"
    # Rebuild slot-b's UKI in the updater-identical shape (real kernel +
    # real slot initrd, which the updater materialized into the slot at
    # deploy time) but with rdinit pointing nowhere: the kernel panics
    # loudly before userspace ("No working init found") — a true
    # pre-userspace failure, no gate, no record, no SSH until fallback.
    # Same UKI filename (resolved generation-aware), so boot counting is
    # preserved. The .osrel comes from the deployed UKI itself (PE section
    # dump via objcopy): the loader sorts Type #2 entries by the embedded
    # version, so rebuilding with the slot's stock Debian os-release
    # (VERSION_ID=13 vs the image's 0.1.0-...) would re-sort the fallback
    # order and the broken entry would never even be attempted.
    # objcopy (binutils) is used instead of `ukify inspect` on purpose:
    # the inspect CLI argument order differs between ukify 255 (CI
    # runners) and 259 (sandbox) — verb-first
    # `ukify inspect --section=... FILE` fails with "unrecognized
    # arguments" on one or the other — while a PE section dump works
    # identically on every version.
    "${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
    "${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-b" ro false
    KERNEL="$(echo "${WORK}/mnt/@slot-b"/boot/vmlinuz-*)"
    [[ -f "${KERNEL}" ]] || { fail "scenario B: no kernel in slot-b"; return 0; }
    INITRD="$(echo "${WORK}/mnt/@slot-b"/boot/initrd.img-*)"
    [[ -f "${INITRD}" ]] || { fail "scenario B: no initrd in slot-b"; return 0; }
    mapfile -t PANIC_TARGET < <(ls "${ESPDIR}"/EFI/Linux/dxp4800-*-slot-b+*.efi 2>/dev/null || true)
    if (( ${#PANIC_TARGET[@]} != 1 )); then
        fail "scenario B: expected exactly one counted slot-b file, found ${#PANIC_TARGET[@]}"
        return 0
    fi
    "${SUDO[@]}" objcopy --dump-section ".osrel=${WORK}/slot-b.osrel" \
        "${PANIC_TARGET[0]}" "${WORK}/slot-b-objcopy.tmp" \
        || { fail "scenario B: cannot read .osrel from the deployed UKI"; return 0; }
    rm -f "${WORK}/slot-b-objcopy.tmp"
    "${SUDO[@]}" chmod 644 "${WORK}/slot-b.osrel"
    # PE sections are NUL-padded to alignment: strip padding so ukify
    # embeds exactly the deployed os-release text on rebuild.
    tr -d '\0' < "${WORK}/slot-b.osrel" > "${WORK}/slot-b.osrel.clean"
    mv "${WORK}/slot-b.osrel.clean" "${WORK}/slot-b.osrel"
    [[ -s "${WORK}/slot-b.osrel" ]] \
        || { fail "scenario B: extracted os-release is empty"; return 0; }
    CMDLINE_B="root=LABEL=dxp4800-root rootflags=subvol=@slot-b,degraded ro console=tty0 console=ttyS0,115200n8 panic=5 rdinit=/does-not-exist"
    "${SUDO[@]}" ukify build --linux="${KERNEL}" --initrd="${INITRD}" --cmdline="${CMDLINE_B}" \
        --os-release="@${WORK}/slot-b.osrel" \
        --output="${WORK}/slot-b-panic.efi" \
        || { fail "scenario B: ukify rebuild failed"; return 0; }
    [[ -s "${WORK}/slot-b-panic.efi" ]] \
        || { fail "scenario B: rebuilt UKI is empty"; return 0; }
    "${SUDO[@]}" cp "${WORK}/slot-b-panic.efi" "${PANIC_TARGET[0]}"
    "${SUDO[@]}" umount "${WORK}/mnt"
    echo "scenario B: slot-b UKI rebuilt with rdinit pointed nowhere (kernel panic expected)"
    populate_esp
    boot_once b
    local start="${SECONDS}" last_progress="${SECONDS}" panics=0 fails=0 slot=""
    while true; do
        panics="$(serial_count "Kernel panic")"
        fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
        if (( fails > 0 )); then
            fail "scenario B: gate evaluated on the broken slot (must never run pre-gate)"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            fail "scenario B: qemu died mid-scenario"
            break
        fi
        if slot="$(ssh_guest_slot)" && [[ -n "${slot}" ]]; then
            last_progress="${SECONDS}"
            if [[ "${slot}" == "@slot-a" ]]; then
                pass "scenario B: fallback slot-a booted"
                break
            fi
            fail "scenario B: unexpected slot '${slot}' reachable"
            break
        fi
        if (( panics >= 1 )); then last_progress="${SECONDS}"; fi
        if (( SECONDS - last_progress >= STUCK_AFTER )); then
            fail "scenario B: stuck (no fallback within ${STUCK_AFTER}s; panics=${panics})"
            break
        fi
        if (( SECONDS - start >= TIMEOUT )); then
            fail "scenario B: deadline reached (${TIMEOUT}s) without fallback"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    panics="$(serial_count "Kernel panic")"
    if (( panics == TRIES )); then
        pass "scenario B: exactly tries=${TRIES} kernel panics on serial"
    else
        fail "scenario B: expected ${TRIES} kernel panics, saw ${panics}"
    fi
    if [[ "$(ssh_guest_slot)" == "@slot-a" ]]; then
        pass "scenario B: guest runs slot-a after fallback"
    else
        fail "scenario B: guest is not on slot-a (slot='$(ssh_guest_slot)')"
    fi
    # Counter-chain proof, read from the fallback slot: the loader must
    # have attempted the broken entry once per try (ending at the exhausted
    # +0-<tries> counter). A skip-without-attempt (unloadable entry) shows
    # the counter unmoved and fails here instead of passing silently.
    ESP_LIST="$(ssh_guest "ls /efi/EFI/Linux/" || true)"
    if [[ -z "${ESP_LIST}" ]]; then
        fail "scenario B: cannot list the ESP from the fallback slot"
    else
        if grep -qE "slot-b\\+0-${TRIES}\\.efi" <<< "${ESP_LIST}"; then
            pass "scenario B: slot-b counter exhausted on the ESP (+0-${TRIES})"
        else
            fail "scenario B: no exhausted slot-b counter on the ESP (files: $(tr '\n' ' ' <<< "${ESP_LIST}"))"
        fi
    fi
    # Same bounded poll as scenario A: the bless line races SSH readiness.
    BLESS_BY=$((SECONDS + 90)); BLESS_JOURNAL=""
    while true; do
        BLESS_JOURNAL="$(ssh_guest "sudo journalctl -u dxp4800-boot-complete --no-pager" 2>/dev/null | grep -iE 'blessed via|OK$' || true)"
        if grep -q "blessed via" <<< "${BLESS_JOURNAL}"; then break; fi
        if (( SECONDS >= BLESS_BY )); then break; fi
        sleep 5
    done
    if grep -q "blessed via" <<< "${BLESS_JOURNAL}"; then
        pass "scenario B: fallback slot blessed (regular path)"
    else
        fail "scenario B: no bless line in fallback journal"
    fi
    # Pre-gate failures write no record: prove the ABSENCE of slot-b
    # records plus the presence of the slot-a pass record.
    EVENT_JSON="$(ssh_guest "cat /persist/dxp4800-boot-gate.jsonl" 2>/dev/null || true)"
    if [[ -z "${EVENT_JSON}" ]]; then
        fail "scenario B: no event log readable from fallback slot"
    else
        EVENT_CHECK="$(python3 -c '
import json, sys
recs = [json.loads(l) for l in sys.argv[1].splitlines() if l.strip()]
bs = [r for r in recs if r.get("slot") == "b"]
a = [r for r in recs if r.get("slot") == "a" and r.get("result") == "pass"]
print("EVENTLOG_OK" if (not bs and len(a) >= 1) else "EVENTLOG_BAD: b=%d a_pass=%d" % (len(bs), len(a)))
' "${EVENT_JSON}")"
        if [[ "${EVENT_CHECK}" == "EVENTLOG_OK" ]]; then
            pass "scenario B: no slot-b records, slot-a pass present"
        else
            fail "scenario B: event log mismatch (${EVENT_CHECK})"
        fi
    fi
    stop_qemu
}

# --- scenario C: same-version redeploy against a blessed slot --------------
scenario_c() {
    echo "=== scenario C: same-version redeploy must try the new slot first, then fall back ==="
    setup_disk
    # Slot-a healthy (no POOLS): will be blessed to simulate the previously
    # blessed slot from hardware T1.
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-a.conf"
    deploy_slot a "${WORK}/site-a.conf"
    # Slot-b SAME tarball (same upstream version) with a failing gate.
    printf 'MOUNTPOINT_DIRS="/mnt/tank"\nPOOLS="dxp4800-no-such-pool"\n' > "${WORK}/site-b.conf"
    deploy_slot b "${WORK}/site-b.conf"
    GATECONF="$(printf 'AUTO_REBOOT=1\nREBOOT_GRACE=%s\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=15\n' "${GRACE}")"
    intrude_slot a "${GATECONF}"
    intrude_slot b "${GATECONF}"
    # Bless slot-a by hand (rename counted -> plain, generation kept): the
    # previously blessed side of the T1 tie. Slot-b stays counted with a
    # higher generation filename but the IDENTICAL UKI version (CI-built
    # bytes installed verbatim — alpha.15 item-5).
    mapfile -t BLESS_A < <(ls "${ESPDIR}"/EFI/Linux/dxp4800-*-slot-a+*.efi 2>/dev/null || true)
    if (( ${#BLESS_A[@]} != 1 )); then
        fail "scenario C: expected exactly one counted slot-a file, found ${#BLESS_A[@]}"
        return 0
    fi
    "${SUDO[@]}" mv "${BLESS_A[0]}" \
        "${ESPDIR}/EFI/Linux/$(basename "${BLESS_A[0]%%+*}.efi")"
    echo "scenario C: slot-a blessed (plain name), slot-b counted same-version redeploy"
    # Same-bytes proof (alpha.15 item-5): the redeploy installs the
    # CI-built UKI verbatim, so both slots carry the IDENTICAL version —
    # the old .g<gen> version suffix is gone by design (CI cannot know
    # the deploy-time gen). Ordering on a version tie comes from the
    # generation-ordered filenames (newest gen sorts first) plus
    # LoaderEntryOneShot steering; the boot below proves the loader
    # actually tries the redeployed slot first and falls back when its
    # gate fails. Extract .osrel VERSION_ID from both UKIs via objcopy
    # (ukify-version independent, same technique as scenario B).
    "${SUDO[@]}" objcopy --dump-section ".osrel=${WORK}/slot-a.osrel" \
        "${ESPDIR}/EFI/Linux/$(basename "${BLESS_A[0]%%+*}.efi")" \
        "${WORK}/slot-a-objcopy.tmp" \
        || { fail "scenario C: cannot read slot-a .osrel"; return 0; }
    rm -f "${WORK}/slot-a-objcopy.tmp"
    mapfile -t COUNT_B < <(ls "${ESPDIR}"/EFI/Linux/dxp4800-*-slot-b+*.efi 2>/dev/null || true)
    if (( ${#COUNT_B[@]} != 1 )); then
        fail "scenario C: expected exactly one counted slot-b file, found ${#COUNT_B[@]}"
        return 0
    fi
    "${SUDO[@]}" objcopy --dump-section ".osrel=${WORK}/slot-b.osrel" \
        "${COUNT_B[0]}" "${WORK}/slot-b-objcopy.tmp" \
        || { fail "scenario C: cannot read slot-b .osrel"; return 0; }
    rm -f "${WORK}/slot-b-objcopy.tmp"
    "${SUDO[@]}" chmod 644 "${WORK}/slot-a.osrel" "${WORK}/slot-b.osrel"
    tr -d '\0' < "${WORK}/slot-a.osrel" > "${WORK}/slot-a.osrel.clean"
    tr -d '\0' < "${WORK}/slot-b.osrel" > "${WORK}/slot-b.osrel.clean"
    VER_A="$(grep -E '^VERSION_ID=' "${WORK}/slot-a.osrel.clean" | cut -d= -f2)"
    VER_B="$(grep -E '^VERSION_ID=' "${WORK}/slot-b.osrel.clean" | cut -d= -f2)"
    if [[ -z "${VER_A}" || -z "${VER_B}" ]]; then
        fail "scenario C: empty VERSION_ID (a='${VER_A}' b='${VER_B}')"
        return 0
    fi
    if [[ "${VER_B}" == "${VER_A}" ]]; then
        pass "scenario C: identical UKI versions (CI-built bytes installed verbatim: '${VER_A}')"
    else
        fail "scenario C: UKI versions differ on a same-tarball redeploy (a='${VER_A}' b='${VER_B}'; expected identical)"
        return 0
    fi
    # Generation-ordered filenames carry the deploy order (the only
    # per-deploy sort key left): slot-b's generation must exceed slot-a's.
    GEN_A="$(basename "${BLESS_A[0]}" | grep -oE 'g[0-9]+' | tr -d 'g')"
    GEN_B="$(basename "${COUNT_B[0]}" | grep -oE 'g[0-9]+' | tr -d 'g')"
    if [[ -n "${GEN_A}" && -n "${GEN_B}" && "${GEN_B}" -gt "${GEN_A}" ]]; then
        pass "scenario C: slot-b filename generation newer (g${GEN_B} > g${GEN_A})"
    else
        fail "scenario C: slot-b filename generation not newer (a='${GEN_A}' b='${GEN_B}')"
        return 0
    fi
    populate_esp
    boot_once c
    local start="${SECONDS}" last_progress="${SECONDS}" fails=0 slot=""
    while true; do
        fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
        if (( fails > TRIES )); then
            fail "scenario C: ${fails} gate failures exceed tries=${TRIES} (no convergence)"
            break
        fi
        if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
            fail "scenario C: qemu died mid-scenario"
            break
        fi
        if slot="$(ssh_guest_slot)" && [[ -n "${slot}" ]]; then
            last_progress="${SECONDS}"
            if [[ "${slot}" == "@slot-a" ]]; then
                pass "scenario C: fallback slot-a booted (findmnt ${slot})"
                break
            fi
        fi
        if (( SECONDS - last_progress >= STUCK_AFTER )); then
            fail "scenario C: stuck (no slot-a boot within ${STUCK_AFTER}s; fails=${fails})"
            break
        fi
        if (( SECONDS - start >= TIMEOUT )); then
            fail "scenario C: deadline reached (${TIMEOUT}s) without fallback"
            break
        fi
        sleep "${POLL_INTERVAL}"
    done
    fails="$(serial_count "DXP4800_BOOT_COMPLETE_FAIL")"
    if (( fails == TRIES )); then
        pass "scenario C: exactly tries=${TRIES} gate failures on serial (new slot was tried first)"
    else
        fail "scenario C: expected ${TRIES} gate failures, saw ${fails} (new slot never tried?)"
    fi
    if [[ "$(ssh_guest_slot)" == "@slot-a" ]]; then
        pass "scenario C: guest runs blessed slot-a after fallback"
    else
        fail "scenario C: guest is not on slot-a (slot='$(ssh_guest_slot)')"
    fi
    ESP_LIST="$(ssh_guest "ls /efi/EFI/Linux/" || true)"
    if grep -qE "slot-b\\+0-${TRIES}\\.efi" <<< "${ESP_LIST}"; then
        pass "scenario C: slot-b counter exhausted on the ESP (+0-${TRIES})"
    else
        fail "scenario C: no exhausted slot-b counter on the ESP (files: $(tr '\n' ' ' <<< "${ESP_LIST}"))"
    fi
    stop_qemu
}

if [[ "${SCENARIO}" == "a" || "${SCENARIO}" == "both" ]]; then
    scenario_a
fi
if [[ "${SCENARIO}" == "b" || "${SCENARIO}" == "both" ]]; then
    scenario_b
fi
if [[ "${SCENARIO}" == "c" || "${SCENARIO}" == "both" ]]; then
    scenario_c
fi

trap - EXIT
cleanup
verdict
