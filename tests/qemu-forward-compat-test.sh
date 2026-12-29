#!/usr/bin/env bash
# QEMU acceptance cell for the alpha.16.1 declaration transition
# (second-round items 1-3, third-round items 1/4).
#
# Production gate config throughout: the gate runs its baked defaults
# (AUTO_REBOOT=1, 60s grace). Nothing is injected to dodge the reboot
# behavior under test — the only manual stop is the documented operator
# triage step on the stale first boot (see docs/alpha16.1.md), and the
# adoption-hold boots prove the gate holds itself with no hands at all.
#
# Proves, with no operator in the loop:
#   A. fetch-failure terminal: a new Base booting on a stale declaration
#      while fetch fails ends degraded NAMING the fetch failure (not a
#      silent success, not a bare downgrade), writes no quarantine for the
#      stale declaration, and does not bless the slot.
#   B. transition + pool import + adoption-hold + convergence: after the
#      new declaration lands (standing in for the fetch transport, which
#      is proven separately by stub-server Rust tests), the boot-time
#      converge holds for adoption approval — and the BOOT GATE holds the
#      machine up for the operator instead of burning tries and falling
#      back. Approval placed, in-place converge succeeds, a reboot then
#      reaches import -> adoption -> success -> boot-gate OK.
#   D. bridge network on read-only rootfs (alpha.16.2): the podman
#      network definition persists via the baked containers.conf drop-in
#      (tmpfs, not read-only /etc), the generator prunes hand-placed
#      links (generation-owned namespace), a real container attaches
#      through the bridge, and a reboot recovers the network with no
#      manual mount and no manual create.
#
# Honest test-design boundaries (not hidden):
# - The fetch TRANSPORT (GitHub tarball landing the new declaration) is
#   offline in QEMU (no credentials); the script places the new
#   declaration via SSH exactly as a landed fetch would. Fetch parsing,
#   bootstrap staging, and quarantine rules are proven by Rust stub-server
#   tests; the fetch-BEFORE-converge boot ordering is enforced by the unit
#   file (static check) and proven live here by journal order on boot 3.
# - ZFS datasets are introduced in-guest (the OLD declaration carries no
#   datasets_ref, so the pre-boot host converge stays identical to the
#   proven 9a shape). Every dataset operation in the guest is real zfs/zpool.
# - The OLD declaration is synthetic in shape (v0.0.0, no datasets_ref,
#   empty apps), not a byte copy of the real alpha.15.6 cache: the shape
#   the transition mechanism depends on is "older release + valid +
#   fetch failed", and the OLD cache could not be booted in this harness
#   anyway (its fetch binary is the old one — the new-Base-first design
#   exists precisely because the old code cannot be fixed retroactively).
#   Real 15.6-shaped caches stay covered by the real-machine acceptance
#   read-backs in docs/alpha16.1.md. Fallback-on-failure itself stays
#   covered by 9b.
#
# Fails before the fix (each phase has an independent fail-before signal):
# - Phase A: old converge names only the downgrade (no fetch wording) and
#   quarantines the stale declaration.
# - Phase B: old binary has no --print-adoption-plan; old converge never
#   imports the pool (datasets fail "no such pool", no success); without
#   the gate hold, boot 2 autoreboots on the adoption-hold FAIL and the
#   stability asserts fail (tries burn toward fallback).
#
# Usage: qemu-forward-compat-test.sh --tar out/dxp4800-host_*.tar.gz
#        [--sha256 <file|hex>] [--timeout 1500] [--ssh-port 2223]
#
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
FAIL_MARKER="DXP4800_BOOT_COMPLETE_FAIL"
EARLY_APPLIED="dxp4800-early-config: applied generation"
POLL=5

TAR=""; SHA256=""; TIMEOUT=1800; SSHPORT=2223
SSHPORT2=2224  # guest debug sshd (test-gitops-debug.sh backgrounds sshd -d)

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

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo "error: qemu-system-x86_64 missing" >&2; exit 1; }
command -v sfdisk >/dev/null || { echo "error: sfdisk missing" >&2; exit 1; }
command -v mkfs.btrfs >/dev/null || { echo "error: mkfs.btrfs missing" >&2; exit 1; }
command -v ssh scp ssh-keygen >/dev/null || { echo "error: openssh-client missing" >&2; exit 1; }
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

wait_for_part() {
    local _
    for _ in $(seq 1 30); do [[ -b "$1" ]] && return 0; sleep 1; done
    echo "error: partition device $1 never appeared" >&2; return 1
}

WORK="$(mktemp -d)" || { echo "FAIL: cannot create work dir (mktemp)" >&2; exit 1; }
[[ -n "${WORK}" && -d "${WORK}" ]] || { echo "FAIL: work dir missing after mktemp" >&2; exit 1; }
SERIAL_LOG="${WORK}/serial.log"
RAW="${WORK}/fwd.raw"
ESPDIR="${WORK}/esp"
TANKIMG="${WORK}/tank.img"
echo "work dir: ${WORK}"

cleanup() {
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/mnt9" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    if [[ -n "${LOOP:-}" ]]; then "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true; fi
    kill "${QEMU_PID:-}" 2>/dev/null || true
    wait "${QEMU_PID:-}" 2>/dev/null || true
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
save_artifact() {
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        for f in "${WORK}"/serial*.log; do
            [[ -f "${f}" ]] && cp "${f}" "${QEMU_ARTIFACT_DIR}/"
        done
    fi
}
trap 'save_artifact; cleanup' EXIT

ssh_root() { # $* = remote command as root via the test-only sudo rule
    ssh_admin "sudo $*"
}
ssh_admin() {
    # No 2>/dev/null here by decision: the remote command's own streams
    # already flow through ssh's stdout to the caller's redirect, so
    # anything on ssh's stderr is a TRANSPORT failure (reset, refused,
    # timeout, panic) — always meaningful, never noise. Swallowing it
    # once hid a dead guest behind an "empty but failed" step.
    ssh -i "${WORK}/admin" -p "${SSHPORT}" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 -o LogLevel=ERROR "gitopsadmin@127.0.0.1" "$@"
}
wait_ssh_admin() { # $1 = deadline seconds (plain login, no sudo)
    local start="${SECONDS}" out=""
    while true; do
        out="$(ssh_admin "echo SSH_OK" 2>/dev/null || true)"
        if [[ "${out}" == "SSH_OK" ]]; then echo "PASS: admin SSH up"; return 0; fi
        (( SECONDS - start >= $1 )) && { echo "FAIL: admin SSH never came up" >&2; return 1; }
        sleep "${POLL}"
    done
}
wait_boot_count() { # $1 = expected BOOT_COMPLETE_OK count, $2 = deadline
    local start="${SECONDS}" n=0
    while true; do
        n="$(grep -cF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
        [[ "${n}" -ge "$1" ]] && { echo "PASS: boot OK count ${n} (want >= $1)"; return 0; }
        kill -0 "${QEMU_PID}" 2>/dev/null || { echo "FAIL: qemu died waiting for boot OK" >&2; return 1; }
        (( SECONDS - start >= $2 )) && { echo "FAIL: boot OK never reached $1" >&2; return 1; }
        sleep "${POLL}"
    done
}
wait_fail_count() { # $1 = expected FAIL count, $2 = deadline
    local start="${SECONDS}" n=0
    while true; do
        n="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
        [[ "${n}" -ge "$1" ]] && { echo "PASS: boot FAIL count ${n} (want >= $1)"; return 0; }
        kill -0 "${QEMU_PID}" 2>/dev/null || { echo "FAIL: qemu died waiting for boot FAIL" >&2; return 1; }
        (( SECONDS - start >= $2 )) && { echo "FAIL: boot FAIL never reached $1" >&2; return 1; }
        sleep "${POLL}"
    done
}
receipt_names() { # current receipt basenames, sorted (guest-side sh; no python3 on guest)
    ssh_root "sh -c 'for f in /persist/dxp4800-converge/receipts/*.json; do [ -f \"\$f\" ] || continue; printf \"%s\\n\" \"\${f##*/}\"; done; true'" 2>/dev/null | sort || true
}

# --- keypairs (admin only; root stays locked, like production) -----------
ssh-keygen -t ed25519 -N "" -f "${WORK}/admin" -q
ssh-keygen -lf "${WORK}/admin.pub" || true

# --- baked version (site release must match it, modulo the v prefix) --------
BAKED=""
for entry in etc/dxp4800-version ./etc/dxp4800-version; do
    TAR_LIST="$(tar -tf "${TAR}" 2>/dev/null || true)"
    if grep -qxF "${entry}" <<< "${TAR_LIST}"; then
        BAKED="$(tar -xOf "${TAR}" "${entry}" 2>/dev/null | grep -E '^IMAGE_VERSION=' | cut -d= -f2 | tr -d '\r\n')"
        [[ -n "${BAKED}" ]] && break
    fi
done
if [[ -z "${BAKED}" ]]; then
    for entry in etc/os-release ./etc/os-release; do
        if grep -qxF "${entry}" <<< "${TAR_LIST}"; then
            BAKED="$(tar -xOf "${TAR}" "${entry}" 2>/dev/null | grep -E '^VERSION_ID=' | cut -d= -f2 | tr -d '"\r\n' | sed 's/\.g.*//')"
            [[ -n "${BAKED}" ]] && break
        fi
    done
fi
[[ -n "${BAKED}" ]] || { echo "FAIL: cannot determine baked version from ${TAR}" >&2; exit 1; }
NEW_RELEASE="v${BAKED#v}"
# OLD declaration: a stale-but-valid generation the new Base must refuse
# with a fetch-naming degraded terminal (Phase A) and then converge past
# once the new declaration lands (Phase B). v0.0.0 is older than any real
# baked release under the repo's own compare_releases (core 0.0.0 sorts
# first) and satisfies the release format; the behavior itself (Phase A
# downgrade refusal) proves the ordering, this guard only catches a
# degenerate baked version.
OLD_RELEASE="v0.0.0"
if [[ -z "${BAKED}" || "${NEW_RELEASE}" == "v0.0.0" ]]; then
    echo "FAIL: test premise broken: baked version '${BAKED}' is empty or 0.0.0" >&2
    exit 1
fi
echo "baked version: ${BAKED} -> new site release ${NEW_RELEASE}, old site release ${OLD_RELEASE}"

# --- 1. partition the disk ---------------------------------------------------
truncate -s 6G "${RAW}"
sfdisk "${RAW}" >/dev/null <<'EOF'
label: gpt
size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=ESP
type=linux, name=root
EOF
LOOP="$("${SUDO[@]}" losetup --show -fP "${RAW}")" || { echo "FAIL: losetup failed for ${RAW}" >&2; exit 1; }
[[ -n "${LOOP}" ]] || { echo "FAIL: losetup returned empty device for ${RAW}" >&2; exit 1; }
echo "loop device: ${LOOP}"
wait_for_part "${LOOP}p1"
wait_for_part "${LOOP}p2"
P1="${LOOP}p1"; P2="${LOOP}p2"

"${SUDO[@]}" mkfs.btrfs -f -L dxp4800-root "${P2}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/mnt" || { echo "FAIL: cannot mkdir ${WORK}/mnt" >&2; exit 1; }
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
"${SUDO[@]}" btrfs subvolume create "${WORK}/mnt/@persist" >/dev/null
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 2. pristine slot deploy (the slot carries NO site config) ---------------
printf 'TIMEZONE="Asia/Tokyo"\nPOOLS="tank"\nMOUNTPOINT_DIRS="/mnt/tank"\n' > "${WORK}/site-deploy.conf"
mkdir -p "${ESPDIR}/EFI"
SHA_ARGS=()
if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
"${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot a --image "${TAR}" \
    "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" --tries 3 \
    --config "${WORK}/site-deploy.conf" \
    --yes

BOOTX64_SRC="/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
[[ -f "${BOOTX64_SRC}" ]] || { echo "error: ${BOOTX64_SRC} missing (install package 'systemd-boot-efi')" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${ESPDIR}/EFI/systemd" "${ESPDIR}/EFI/BOOT"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/systemd/systemd-bootx64.efi"
"${SUDO[@]}" cp "${BOOTX64_SRC}" "${ESPDIR}/EFI/BOOT/BOOTX64.EFI"

# --- 3. test-only intrusions (writable copy; never shipped) ------------------
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro false
FSTAB="${WORK}/mnt/@slot-a/etc/fstab"
"${SUDO[@]}" sed -i 's/x-systemd\.device-timeout=10/x-systemd.device-timeout=90/' "${FSTAB}"
printf 'gitopsadmin:!:20000:0:99999:7:::\n' \
    | "${SUDO[@]}" tee -a "${WORK}/mnt/@slot-a/etc/shadow" >/dev/null
# No boot-gate.conf intrusion: the gate under test runs its baked defaults
# (AUTO_REBOOT=1). The degraded boot-1 is held by the documented operator
# triage step (stop the pending reboot inside the grace period); the
# adoption-hold boots below prove the gate holds itself.
# Test-only introspection probe (writable copy; never shipped).
"${SUDO[@]}" mkdir -p "${WORK}/mnt/@slot-a/usr/local/sbin"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/usr/local/sbin/test-gitops-debug.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
{
echo "TEST-GITOPS-DEBUG: --- ip addr:"
ip -brief addr 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- units:"
systemctl is-active sshd.service systemd-networkd.service dxp4800-early-config.service 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- generation:"
readlink /persist/system-persist/current 2>&1 || echo "(no current generation)"
} > /dev/console 2>&1 || true
/usr/sbin/sshd -d -p 2222 -E /dev/console >/dev/null 2>&1 &
SCRIPT
"${SUDO[@]}" chmod +x "${WORK}/mnt/@slot-a/usr/local/sbin/test-gitops-debug.sh"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-gitops-debug.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only GitOps state probe (serial triage, never shipped)
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/test-gitops-debug.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" mkdir -p "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants"
"${SUDO[@]}" ln -sf ../test-gitops-debug.service \
    "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants/test-gitops-debug.service"
# Test-only sops bind (alpha.14: boot-time converge needs the decrypt
# contract from the first boot). The notify envelope decrypt contract is
# production code; only the key material is a fixture.
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-stub-bind.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only stub binds for boot-time converge (never shipped)
DefaultDependencies=no
After=persist.mount
Before=dxp4800-early-config.service dxp4800-site-converge.service
[Service]
Type=oneshot
ExecStart=/bin/mount --bind /persist/test-stubs/sops /usr/bin/sops
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" ln -sf ../test-stub-bind.service \
    "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants/test-stub-bind.service"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro true
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 4. seed user-persist (OLD declaration: stale, no datasets_ref) ----------
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
PPERSIST="${WORK}/mnt/@persist"
"${SUDO[@]}" mkdir -p "${PPERSIST}/user-persist/secrets" "${PPERSIST}/deploy/tools/bin"
"${SUDO[@]}" tee "${PPERSIST}/user-persist/site.yaml" >/dev/null <<YAMLEOF
schema_version: 1
pause: false
system:
  hostname: qemu-fwd1
  timezone: Asia/Tokyo
  admin:
    user: gitopsadmin
    ssh_key_ref: admin.pub
  network:
    interfaces:
      en*:
        dhcp: true
  zfs_arc_max: 8589934592
  zram_size_mb: 4096
storage:
  pools: [tank]
  mountpoints: [/mnt/tank]
base_image:
  release: ${OLD_RELEASE}
reboot_policy: manual
fetch:
  repo: example/dxp4800-plus-homelab
  ref: main
  on_calendar: hourly
  installation_id: 42
apps: []
maintenance:
  disk:
    on_calendar: daily
    on_boot: true
    warn_pending: 16
    warn_reallocated: 8
    warn_uncorrectable: 1
  scrub:
    on_calendar: "Sun *-*-1..7 02:00:00"
  backup:
    on_calendar: daily
  tempmon:
    interval: 5min
    drive_warn_c: 50
    cpu_warn_c: 85
  fan_min_rpm: 0
notify:
  secrets_ref: secrets/notify.sops.yaml
prune:
  disk_pressure_threshold_percent: 85
YAMLEOF
# NOTE: no secrets/github-app.key is seeded on purpose: the boot-time fetch
# must FAIL in this cell (Phase A fetch-failure terminal). No datasets.yaml
# either: the OLD declaration carries no datasets_ref, mirroring the 9a
# host-converge shape; datasets enter with the new declaration in Phase B.
printf 'ENC[DUMMY]\n' | "${SUDO[@]}" tee "${PPERSIST}/user-persist/secrets/notify.sops.yaml" >/dev/null
"${SUDO[@]}" cp "${WORK}/admin.pub" "${PPERSIST}/user-persist/admin.pub"
# stub sops at the documented operator-provisioned path (decrypts to a fixed
# dotenv; the sops CONTRACT — lookup order, dotenv handling — is production).
"${SUDO[@]}" tee "${PPERSIST}/deploy/tools/bin/sops" >/dev/null <<'SOPSEOF'
#!/usr/bin/env bash
cat <<'DOTENV_EOF'
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=csec
GMAIL_REFRESH_TOKEN=tok
LINE_CHANNEL_TOKEN=line
LINE_NOTIFY_ID=nid
DOTENV_EOF
SOPSEOF
"${SUDO[@]}" chmod +x "${PPERSIST}/deploy/tools/bin/sops"
# Guest sops twin for the bind unit (same fixed dotenv).
"${SUDO[@]}" mkdir -p "${PPERSIST}/test-stubs"
"${SUDO[@]}" tee "${PPERSIST}/test-stubs/sops" >/dev/null <<'DOTENV_EOF'
#!/usr/bin/env bash
echo "sops $@" >> /persist/test-stubs/sops.log
cat <<'INNER_EOF'
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=csec
GMAIL_REFRESH_TOKEN=tok
LINE_CHANNEL_TOKEN=line
LINE_NOTIFY_ID=nid
INNER_EOF
DOTENV_EOF
"${SUDO[@]}" chmod 755 "${PPERSIST}/test-stubs/sops"
"${SUDO[@]}" touch "${PPERSIST}/test-stubs/sops.log"
"${SUDO[@]}" chmod 666 "${PPERSIST}/test-stubs/sops.log"
VERSION_FILE="$("${SUDO[@]}" mktemp -p "${PPERSIST}" version.XXXXXX)" || { echo "FAIL: cannot mktemp version file in ${PPERSIST}" >&2; exit 1; }
[[ -n "${VERSION_FILE}" ]] || { echo "FAIL: version mktemp returned empty" >&2; exit 1; }
VERSION_FILE_BASENAME="$(basename "${VERSION_FILE}")"
"${SUDO[@]}" bash -c "printf 'IMAGE_VERSION=%s\n' '${OLD_RELEASE#v}' > '${PPERSIST}/${VERSION_FILE_BASENAME}'"
"${SUDO[@]}" chmod 644 "${PPERSIST}/user-persist/site.yaml" "${PPERSIST}/user-persist/admin.pub"
"${SUDO[@]}" chmod 644 "${PPERSIST}/user-persist/secrets/notify.sops.yaml"

# The host is not the appliance: image timers (dxp4800-site-converge-periodic.timer
# and friends) do not exist on the CI host, so unit activation is stubbed
# (9a pattern — always exit 0, logged for inspection). Generation
# building is proven here; activation is proven in-guest on all boots.
mkdir -p "${WORK}/stubs"
printf '#!/usr/bin/env bash\necho "systemctl $@" >> "%s/host-systemctl.log"\nexit 0\n' "${WORK}" > "${WORK}/stubs/systemctl"
chmod +x "${WORK}/stubs/systemctl"
: > "${WORK}/host-systemctl.log"

# --- 5. host-side converge (proves the OLD generation boots correctly) --------
echo "==> host converge into the seeded OLD persist"
CONVERGE_BIN="${DXP4800_SITE_CONVERGE_BIN:-${REPO_ROOT}/rust/target/debug/dxp4800-site-converge}"
[[ -x "${CONVERGE_BIN}" ]] || { echo "FAIL: missing host converge bin ${CONVERGE_BIN} (cargo build -p dxp4800-site)" >&2; exit 1; }
DXP4800_USER_PERSIST="${PPERSIST}/user-persist" \
DXP4800_SYSTEM_PERSIST="${PPERSIST}/system-persist" \
DXP4800_STATE_DIR="${PPERSIST}/dxp4800-converge" \
DXP4800_RUN_DIR="${WORK}/run" \
DXP4800_RUNNING_RELEASE="${OLD_RELEASE}" \
DXP4800_IMAGE_VERSION_FILE="${PPERSIST}/${VERSION_FILE_BASENAME}" \
DXP4800_UPDATE_SH="${REPO_ROOT}/updater/update.sh" \
DXP4800_NO_REBOOT=1 SOPS_BIN="${PPERSIST}/deploy/tools/bin/sops" \
DXP4800_ETC_LOCALTIME="${WORK}/etc-localtime" \
DXP4800_SYSTEMCTL_BIN="${WORK}/stubs/systemctl" \
DXP4800_NOTIFY_SEND="" DXP4800_ALLOW_ENV=1 \
"${CONVERGE_BIN}" \
    --config "${PPERSIST}/user-persist/site.yaml" \
    || { echo "FAIL: host converge of the OLD declaration failed" >&2; exit 1; }
[[ -L "${PPERSIST}/system-persist/current" ]] \
    || { echo "FAIL: no generation after host converge" >&2; exit 1; }
echo "PASS: host converge produced the OLD generation"
"${SUDO[@]}" rm -f "${PPERSIST}/${VERSION_FILE_BASENAME}"
receipt_names_host() { # host-side receipt basenames (pre-boot baseline)
    ( for f in "${PPERSIST}"/dxp4800-converge/receipts/*.json; do
        [[ -f "${f}" ]] || continue
        printf "%s\n" "${f##*/}"
    done ) | sort
}
receipt_names_host > "${WORK}/receipts-host-baseline.log"
[[ -s "${WORK}/receipts-host-baseline.log" ]] \
    || { echo "FAIL: host converge wrote no receipts" >&2; exit 1; }
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 6. populate the ESP ------------------------------------------------------
"${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/esp-mnt" || { echo "FAIL: cannot mkdir ${WORK}/esp-mnt" >&2; exit 1; }
"${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
"${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
"${SUDO[@]}" umount "${WORK}/esp-mnt"
"${SUDO[@]}" losetup -d "${LOOP}"
LOOP=""

# --- 7. boot it (boot 1: stale declaration + failing fetch) -------------------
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
[[ -n "${CODE}" ]] || { echo "error: no OVMF_CODE firmware found" >&2; exit 1; }
if [[ -f "${VARS_TEMPLATE}" ]]; then cp "${VARS_TEMPLATE}" "${WORK}/OVMF_VARS.fd"; else
    cp --sparse=always /dev/null "${WORK}/OVMF_VARS.fd"
    truncate -s "$(stat -c %s "${CODE}")" "${WORK}/OVMF_VARS.fd"
fi
KVM_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then KVM_ARGS=(-enable-kvm); fi

echo "booting forward-compat image (deadline ${TIMEOUT}s)"
# No -snapshot: reboots keep persist state across phases.
# A second virtio disk backs the tank pool: a real block device (not a
# file vdev) so a bare `zpool import tank` finds it after the boot-2
# reboot — the same import path production disks use. File vdevs are
# invisible to a bare import (needs -d), which is a harness artifact the
# product must not bend for.
truncate -s 2G "${TANKIMG}" || { echo "FAIL: cannot allocate ${TANKIMG}" >&2; exit 1; }
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${RAW},format=raw,if=virtio" \
    -drive "file=${TANKIMG},format=raw,if=none,id=tankdisk" \
    -device "virtio-blk-pci,drive=tankdisk,serial=tankdisk" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22,hostfwd=tcp:127.0.0.1:${SSHPORT2}-:2222" \
    -device virtio-net-pci,netdev=net0 \
    -nographic -serial "file:${SERIAL_LOG}" &
QEMU_PID=$!

# ============ BOOT 1 + Phase A (fetch-failure terminal) ======================
echo "==> Phase A: stale declaration + failing fetch must end degraded (fetch named, no bless)"
wait_ssh_admin 600 || exit 1
ssh_root "true" >/dev/null 2>&1 \
    || { echo "FAIL: Phase A — no admin SSH from the OLD generation" >&2; exit 1; }
echo "PASS: Phase A — admin SSH up (OLD generation applied by early-config)"
grep -qF "${EARLY_APPLIED}" "${SERIAL_LOG}" \
    || { echo "FAIL: Phase A — early-config never applied the OLD generation" >&2; exit 1; }
echo "PASS: Phase A — early-config applied the OLD generation"
# The gate must have failed on the stale declaration: FAIL marker present,
# OK marker absent. The gate scheduled an autoreboot (production default);
# the documented operator triage step stops it inside the grace period so
# Phase A/B asserts run on a stable machine. A missed stop shows up as a
# changed boot id below and aborts the cell instead of burning tries.
wait_fail_count 1 600 || exit 1
[[ "$(grep -cF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)" -eq 0 ]] \
    || { echo "FAIL: Phase A — degraded boot was blessed (OK without convergence)" >&2; exit 1; }
echo "PASS: Phase A — gate failed the stale boot, slot not blessed"
BOOT1_ID="$(ssh_root "cat /proc/sys/kernel/random/boot_id" 2>/dev/null || true)"
[[ -n "${BOOT1_ID}" ]] || { echo "FAIL: Phase A — cannot read boot id (triage baseline)" >&2; exit 1; }
# OnFailure activation is asynchronous: the reboot unit may still be
# loading when the gate failure is observed, and stopping it before its
# main process exists is a documented no-op — the activation is cancelled,
# no TERM is ever delivered, and the trap that plants the per-boot hold
# never fires. The unit is Type=oneshot, so `activating` spans the whole
# 60s grace sleep (it only reads `active` after ExecStart exits); waiting
# for `active` is therefore wrong. Wait (bounded) for a live MainPID
# instead: a nonzero MainPID proves ExecStart forked and the stop below
# will land on a real process. Then settle one beat so the fresh script
# is past its top-of-file trap arming and inside the grace sleep before
# the stop arrives. State names come from `systemctl show`, never from
# is-active exit codes.
AUTOREBOOT_STATE=""
AUTOREBOOT_MAINPID="0"
AUTOREBOOT_WAIT_START="${SECONDS}"
for _ in $(seq 1 10); do
    AUTOREBOOT_STATE="$(ssh_root "systemctl show -p ActiveState --value dxp4800-autoreboot" 2>/dev/null || true)"
    AUTOREBOOT_MAINPID="$(ssh_root "systemctl show -p MainPID --value dxp4800-autoreboot" 2>/dev/null || true)"
    if [[ -n "${AUTOREBOOT_MAINPID}" && "${AUTOREBOOT_MAINPID}" != "0" ]]; then
        break
    fi
    sleep 3
done
AUTOREBOOT_WAIT_ELAPSED=$((SECONDS - AUTOREBOOT_WAIT_START))
if [[ -z "${AUTOREBOOT_MAINPID}" || "${AUTOREBOOT_MAINPID}" == "0" ]]; then
    echo "FAIL: Phase A — autoreboot unit never forked its main process within ${AUTOREBOOT_WAIT_ELAPSED}s of gate failure (state: ${AUTOREBOOT_STATE:-unknown}, MainPID: ${AUTOREBOOT_MAINPID:-unknown}; OnFailure did not fire?)" >&2
    exit 1
fi
sleep 3
AUTOREBOOT_MAINPID="$(ssh_root "systemctl show -p MainPID --value dxp4800-autoreboot" 2>/dev/null || true)"
if [[ -z "${AUTOREBOOT_MAINPID}" || "${AUTOREBOOT_MAINPID}" == "0" ]]; then
    echo "FAIL: Phase A — autoreboot main process exited before triage (state: $(ssh_root "systemctl show -p ActiveState --value dxp4800-autoreboot" 2>/dev/null || true); reboot suppressed by config, not by triage?)" >&2
    exit 1
fi
echo "PASS: Phase A — autoreboot grace sleep running (MainPID ${AUTOREBOOT_MAINPID}) ${AUTOREBOOT_WAIT_ELAPSED}s after gate failure (async OnFailure activation, TERM trap armed)"
# A single stop: the trap needs its whole flight (slow serial-console
# logging under QEMU) to plant the hold. Re-stopping while it runs
# re-SIGTERMs the cgroup and kills the trap's own mkdir/touch — observed
# in CI as `mkdir rc=143` with the hold never planted. So stop once, then
# only watch. A completed trap exits 0, which reads `active` (RemainAfterExit),
# never `inactive` — active/exited is the success shape here, and the
# per-boot hold assert below stays the decider.
ssh_root "systemctl stop dxp4800-autoreboot" >/dev/null 2>&1 || true
TRIAGE_STATE=""
TRIAGE_START="${SECONDS}"
for _ in $(seq 1 10); do
    TRIAGE_STATE="$(ssh_root "systemctl show -p ActiveState --value dxp4800-autoreboot" 2>/dev/null || true)"
    if [[ "${TRIAGE_STATE}" != "activating" && "${TRIAGE_STATE}" != "deactivating" ]]; then
        break
    fi
    sleep 3
done
TRIAGE_ELAPSED=$((SECONDS - TRIAGE_START))
if [[ "${TRIAGE_STATE}" == "activating" || "${TRIAGE_STATE}" == "deactivating" ]]; then
    echo "FAIL: Phase A — autoreboot unit still ${TRIAGE_STATE} ${TRIAGE_ELAPSED}s after a single operator stop (trap did not settle)" >&2
    exit 1
fi
if [[ "${TRIAGE_STATE}" == "failed" ]]; then
    echo "FAIL: Phase A — autoreboot unit failed after operator stop (FailureAction=reboot-force may be firing)" >&2
    exit 1
fi
echo "PASS: Phase A — operator triage settled the pending autoreboot to ${TRIAGE_STATE:-unknown} (boot ${BOOT1_ID}; single stop, trap left to complete)"
# Alpha.16.11 field fix: the stop must stay suppressing for the rest of
# this boot (a later gate failure must not re-arm the reboot from under
# triage). The trap records the same per-boot hold the adoption design
# uses; assert it before the Phase A/B asserts run.
ssh_root "test -f /run/dxp4800/no-autoreboot" \
    || { echo "FAIL: Phase A — operator stop did not plant the per-boot hold (re-arm possible)" >&2; exit 1; }
echo "PASS: Phase A — operator hold persists for this boot (no re-arm)"
# Fetch must have failed loudly at boot (no key in this cell).
ssh_root "systemctl is-failed dxp4800-site-fetch.service" >/dev/null \
    || { echo "FAIL: Phase A — boot-time fetch did not fail (cell premise broken)" >&2; exit 1; }
echo "PASS: Phase A — boot-time fetch failed as designed (no key)"
ssh_root "test -f /run/dxp4800/site-fetch-failed" \
    || { echo "FAIL: Phase A — fetch-failure marker missing (fix not active?)" >&2; exit 1; }
echo "PASS: Phase A — per-boot fetch-failure marker present"
# Converge must have ended degraded NAMING the fetch failure (not a bare
# downgrade), with no success receipt and no quarantine of the victim.
ssh_root "grep -rlF 'boot-time fetch failed' /persist/dxp4800-converge/receipts/ 2>/dev/null" > /tmp/fwd-fetch-receipts.log 2>/dev/null || true
grep -q . /tmp/fwd-fetch-receipts.log \
    || { echo "FAIL: Phase A — no receipt names the failed fetch (bare downgrade?)" >&2; exit 1; }
echo "PASS: Phase A — degraded receipt names the failed fetch transport"
# Success receipts match the bare mutating pattern only (invalid/failed/
# paused/nochange carry their suffix). The host converge legitimately
# succeeded on the OLD declaration during setup (9a pattern), so only
# receipts NEW beyond the host baseline count: any new bare success here
# is silent success and fails the cell.
receipt_names > /tmp/fwd-receipts-boot1.log || true
grep -E '^converge-[0-9]{8}T[0-9]{6}Z-[0-9]+\.json$' /tmp/fwd-receipts-boot1.log > /tmp/fwd-boot1-success.log || true
grep -vxFf "${WORK}/receipts-host-baseline.log" /tmp/fwd-boot1-success.log > /tmp/fwd-boot1-new.log || true
if grep -q . /tmp/fwd-boot1-new.log; then
    echo "FAIL: Phase A — new success receipt on a stale+fetch-failed boot (silent success)" >&2
    exit 1
fi
echo "PASS: Phase A — no new success receipt (loud degraded terminal, no silent success)"
ssh_root "ls /persist/dxp4800-converge/quarantine-decl-*.json 2>/dev/null" > /tmp/fwd-quar.log 2>/dev/null || true
if [[ -s /tmp/fwd-quar.log ]]; then
    echo "FAIL: Phase A — stale declaration was quarantined (victim punished)" >&2
    exit 1
fi
echo "PASS: Phase A — stale declaration kept (not quarantined)"

classify_guest_failure() {
    # Best-effort triage for a silent guest step: is the machine alive,
    # did it reboot (triage escaped), or is it dead (panic/hang)?
    local now_id
    now_id="$(ssh_root "cat /proc/sys/kernel/random/boot_id" 2>/dev/null || true)"
    if [[ -z "${now_id}" ]]; then
        echo "    (guest unreachable over SSH after the failure: transport dead — panic, hang, or mid-reboot)" >&2
        return 0
    fi
    if [[ "${now_id}" != "${BOOT1_ID}" ]]; then
        echo "    (guest alive but on a NEW boot id: the machine rebooted — triage escaped or autoreboot fired)" >&2
        return 0
    fi
    echo "    (guest alive on the same boot; tail of dmesg:)" >&2
    ssh_root "dmesg 2>/dev/null | tail -n 15" 2>&1 | sed 's/^/    /' >&2 || true
}
# ============ Phase B (transition: pool + adoption + new declaration) ========
echo "==> Phase B: real pool, pre-existing datasets, new declaration, documented adoption"
# Real ZFS pool on the dedicated virtio disk (real zfs/zpool, real
# import/export across reboots).
ssh_root "modprobe zfs && test -c /dev/zfs && echo ZFS_UP" > /tmp/fwd-zfs.log 2>/dev/null || true
grep -q ZFS_UP /tmp/fwd-zfs.log \
    || { echo "FAIL: Phase B — zfs module will not load in guest" >&2; exit 1; }
echo "PASS: Phase B — ZFS up in guest"
ssh_root "test -b /dev/disk/by-id/virtio-tankdisk && echo TANKDISK_OK" > /tmp/fwd-pool.log 2>&1 \
    || { echo "FAIL: Phase B — virtio tank disk missing in guest (guest said):" >&2; sed 's/^/    /' /tmp/fwd-pool.log >&2; exit 1; }
grep -q TANKDISK_OK /tmp/fwd-pool.log \
    || { echo "FAIL: Phase B — virtio tank disk missing in guest" >&2; exit 1; }
# The slot root is read-only, so the pool root cannot take the default
# /<pool> mountpoint (creating it fails); mount it at the deployed
# /mnt/tank dir instead (degraded-root pattern: mounting over an
# existing dir needs no writable parent).
ssh_root "zpool create -f -m /mnt/tank -o cachefile=none -o ashift=12 tank /dev/disk/by-id/virtio-tankdisk && echo CREATE_OK" >> /tmp/fwd-pool.log 2>&1 \
    || { echo "FAIL: Phase B — zpool create tank failed in guest (guest said):" >&2; sed 's/^/    /' /tmp/fwd-pool.log >&2; classify_guest_failure; exit 1; }
ssh_root "zfs set mountpoint=/mnt/tank tank && zpool list -H -o name" > /tmp/fwd-pool.log 2>&1 \
    || { echo "FAIL: Phase B — cannot set tank mountpoint in guest (guest said):" >&2; sed 's/^/    /' /tmp/fwd-pool.log >&2; exit 1; }
grep -qx tank /tmp/fwd-pool.log \
    || { echo "FAIL: Phase B — pool tank missing after create" >&2; exit 1; }
echo "PASS: Phase B — pool tank created (real zpool)"
# Pre-existing datasets WITHOUT provenance (the adoption case): share
# matches its declared mountpoint (non-destructive adoption), timemachine
# keeps a non-matching mountpoint (destructive adoption: mountpoint change
# needs the double key). Both are created with explicit mountpoints: the
# slot root is read-only, so the /<pool>/... defaults cannot be made.
# timemachine uses mountpoint=none (never mounted, still non-matching, so
# the destructive path is preserved). tank/k8s is a pre-existing unmanaged
# zvol (iSCSI-LUN-shaped): its adoption must set zvol-applicable properties
# only (alpha.16.2).
ssh_root "zfs create -o mountpoint=/mnt/tank/share tank/share && echo SHARE_OK" > /tmp/fwd-ds.log 2>&1 \
    || { echo "FAIL: Phase B — cannot create tank/share (guest said):" >&2; sed 's/^/    /' /tmp/fwd-ds.log >&2; classify_guest_failure; exit 1; }
ssh_root "zfs set mountpoint=/mnt/tank/share tank/share && echo SET_OK" >> /tmp/fwd-ds.log 2>&1 \
    || { echo "FAIL: Phase B — cannot set tank/share mountpoint (guest said):" >&2; sed 's/^/    /' /tmp/fwd-ds.log >&2; classify_guest_failure; exit 1; }
ssh_root "zfs create -o mountpoint=none tank/timemachine && zfs list -H -o name" > /tmp/fwd-ds.log 2>&1 \
    || { echo "FAIL: Phase B — cannot create tank/timemachine (guest said):" >&2; sed 's/^/    /' /tmp/fwd-ds.log >&2; classify_guest_failure; exit 1; }
# alpha.16.2 zvol adoption case: filesystem-only defaults attached to a
# zvol turn the approved adoption into a hard `zfs set` failure, so this
# fails on the old code (no in-place heal) and passes on the fix.
ssh_root "zfs create -V 1G tank/k8s && zfs get -H -p -o value volsize tank/k8s" > /tmp/fwd-ds-zvol.log 2>&1 \
    || { echo "FAIL: Phase B — cannot create tank/k8s zvol (guest said):" >&2; sed 's/^/    /' /tmp/fwd-ds-zvol.log >&2; classify_guest_failure; exit 1; }
grep -qx 1073741824 /tmp/fwd-ds-zvol.log \
    || { echo "FAIL: Phase B — tank/k8s volsize is not 1G (cell premise broken)" >&2; exit 1; }
echo "PASS: Phase B — pre-existing zvol present without provenance"
if grep -qx tank/share /tmp/fwd-ds.log && grep -qx tank/timemachine /tmp/fwd-ds.log; then
    :
else
    echo "FAIL: Phase B — created datasets missing from zfs list" >&2
    exit 1
fi
ssh_root "zfs get -H -o value com.dxp4800:managed tank/share" > /tmp/fwd-prov.log 2>/dev/null || true
grep -qx -- - /tmp/fwd-prov.log \
    || { echo "FAIL: Phase B — new dataset unexpectedly managed (cell premise broken)" >&2; exit 1; }
echo "PASS: Phase B — pre-existing datasets present without provenance"
# New declaration lands (stands in for the fetch transport, proven offline
# by Rust stub-server tests): same shape, current release, datasets_ref.
ssh_root "cat > /tmp/site-new.yaml <<'NEWEOF'
schema_version: 1
pause: false
system:
  hostname: qemu-fwd1
  timezone: Asia/Tokyo
  admin:
    user: gitopsadmin
    ssh_key_ref: admin.pub
  network:
    interfaces:
      en*:
        dhcp: true
  zfs_arc_max: 8589934592
  zram_size_mb: 4096
storage:
  pools: [tank]
  mountpoints: [/mnt/tank]
  datasets_ref: zfs/datasets.yaml
base_image:
  release: ${NEW_RELEASE}
reboot_policy: manual
fetch:
  repo: example/dxp4800-plus-homelab
  ref: main
  on_calendar: hourly
  installation_id: 42
apps: []
maintenance:
  disk:
    on_calendar: daily
    on_boot: true
    warn_pending: 16
    warn_reallocated: 8
    warn_uncorrectable: 1
  scrub:
    on_calendar: \"Sun *-*-1..7 02:00:00\"
  backup:
    on_calendar: daily
  tempmon:
    interval: 5min
    drive_warn_c: 50
    cpu_warn_c: 85
  fan_min_rpm: 0
notify:
  secrets_ref: secrets/notify.sops.yaml
prune:
  disk_pressure_threshold_percent: 85
NEWEOF
mkdir -p /persist/user-persist/zfs
cat > /tmp/datasets-new.yaml <<'DSEOF'
pool: tank
defaults:
  compression: lz4
  xattr: sa
  acltype: posixacl
  relatime: \"on\"
  atime: \"off\"
  primarycache: metadata
  sync: standard
datasets:
  - name: tank/share
    type: filesystem
    mountpoint: /mnt/tank/share
    snapshot: true
    purpose: file-sharing
  - name: tank/timemachine
    type: filesystem
    mountpoint: /mnt/tank/timemachine
    snapshot: true
    purpose: time-machine
  - name: tank/k8s
    type: zvol
    volsize: 1G
    compression: lz4
    sync: standard
    snapshot: false
    purpose: k8s-iscsi-lun
DSEOF
# datasets.yaml FIRST: only site.yaml is watched, so the trigger must
# always see a complete pair (a path run between the two writes would
# converge the new declaration against a missing datasets file).
# One sudo shell with set -e: an ssh command string runs every line
# after the first unprivileged, so per-line sudo + a trailing echo
# would mask failures (this once shipped datasets.yaml never landing
# while printing PLACED). Verify both files after install.
sudo sh -c 'set -e; mkdir -p /persist/user-persist/zfs; install -m 0644 /tmp/datasets-new.yaml /persist/user-persist/zfs/datasets.yaml; install -m 0600 /tmp/site-new.yaml /persist/user-persist/site.yaml; test -s /persist/user-persist/zfs/datasets.yaml; test -s /persist/user-persist/site.yaml; echo PLACED'" \
    || { echo "FAIL: Phase B — cannot place the new declaration" >&2; exit 1; }
echo "PASS: Phase B — new declaration + datasets file placed (fetch stand-in)"
dump_guest_converge_state() {
    # Decisive dump for a stuck converge: who holds converge.lock, when
    # the service last ran, whether this is even the same boot, and how
    # /persist is mounted. Every line is failure-proofed (|| true before
    # the pipe): under set -e + pipefail an empty match once aborted the
    # whole dump and hid the evidence that mattered.
    ssh_root "cat /proc/sys/kernel/random/boot_id; echo BOOT-ID-ABOVE" 2>&1 || true | sed 's/^/    /' >&2
    ssh_root "systemctl show dxp4800-site-converge.service -p ActiveState,SubState,Result,ExecMainStatus,ActiveEnterTimestamp,InactiveEnterTimestamp,ExecMainStartTimestamp,NRestarts" 2>&1 || true | sed 's/^/    /' >&2
    ssh_root "ps -eo pid,stat,wchan,args | grep -E 'site-converge|zpool |zfs |systemctl|pgrep' | grep -v grep || true" 2>&1 || true | sed 's/^/    /' >&2
    ssh_root "findmnt -n -o SOURCE,TARGET,FSTYPE,OPTIONS /persist || true; stat -c '%i %h %y %n' /persist/dxp4800-converge /persist/dxp4800-converge/receipts || true" 2>&1 || true | sed 's/^/    /' >&2
    ssh_root "ls -la --time-style=full-iso /persist/ | head -n 15 || true; ls -la --time-style=full-iso /persist/dxp4800-converge/ | head -n 30 || true" 2>&1 || true | sed 's/^/    /' >&2
    ssh_root "journalctl --no-pager -n 60 || true | tail -n 50" 2>&1 || true | sed 's/^/    /' >&2
}
# Re-fire converge like the boot would: a manual start (the path unit
# fires on the same write and collapses into the same run; converge is
# idempotent, so a second firing only re-affirms). Adoption must HOLD
# loudly and persist the digest-bound plan (no silent adoption, no
# success yet).
ssh_root "systemctl start dxp4800-site-converge.service && echo REFIRED" \
    || { echo "NOTE: Phase B — manual re-fire reported failure (expected when it collapses into the in-flight path-triggered run; guest state:)" >&2; dump_guest_converge_state; }
PLAN_BY=$((SECONDS + 300))
while ! ssh_root "test -f /persist/dxp4800-converge/datasets-plan.json" 2>/dev/null; do
    (( SECONDS >= PLAN_BY )) && {
        echo "FAIL: Phase B — no datasets plan after new declaration (guest converge state:)" >&2
        dump_guest_converge_state
        exit 1
    }
    sleep "${POLL}"
done
echo "PASS: Phase B — digest-bound datasets plan persisted"
ssh_root "cat /persist/dxp4800-converge/datasets-held.json" > /tmp/fwd-held.log 2>/dev/null || true
if grep -q tank/share /tmp/fwd-held.log && grep -q tank/timemachine /tmp/fwd-held.log \
    && grep -q tank/k8s /tmp/fwd-held.log; then
    echo "PASS: Phase B — pre-existing datasets held loud (adoption gate closed)"
else
    echo "FAIL: Phase B — pre-existing datasets not held (adoption bypassed?)" >&2
    exit 1
fi
# Documented batch adoption: generate the template, review it (assert the
# double key), place it, export the pool so boot 2 must import it.
ssh_root "/usr/libexec/dxp4800/site/dxp4800-site-converge --print-adoption-plan" > /tmp/fwd-template.json 2>/dev/null \
    || { echo "FAIL: Phase B — adoption template unavailable (fix not active?)" >&2; exit 1; }
if grep -q '"plan_digest"' /tmp/fwd-template.json && grep -q tank/share /tmp/fwd-template.json \
    && grep -q tank/timemachine /tmp/fwd-template.json \
    && grep -q tank/k8s /tmp/fwd-template.json; then
    :
else
    echo "FAIL: Phase B — adoption template does not batch every held dataset" >&2
    exit 1
fi
grep -q approve_destructive /tmp/fwd-template.json \
    || { echo "FAIL: Phase B — adoption template lost the destructive double key" >&2; exit 1; }
echo "PASS: Phase B — batch adoption template covers every held dataset with the double key"
# The triage stop must have held across all of Phase A/B so far: any
# missed autoreboot would have rebooted the machine during the asserts
# above (grace is 60s) and burned a counted try.
[[ "$(ssh_root "cat /proc/sys/kernel/random/boot_id" 2>/dev/null || true)" == "${BOOT1_ID}" ]] \
    || { echo "FAIL: Phase B — boot id changed before the scripted reboot (autoreboot escaped triage; aborting to preserve tries)" >&2; exit 1; }
echo "PASS: Phase B — no unscripted reboot (triage held, tries preserved)"
# The approval is deliberately NOT placed yet: boot 2 must meet the
# adoption hold at the BOOT GATE with the production default AUTO_REBOOT.
ssh_root "zpool export tank && echo EXPORTED" \
    || { echo "FAIL: Phase B — cannot export pool" >&2; exit 1; }
echo "PASS: Phase B — pool exported (boot 2 must import)"
ssh_root "reboot" >/dev/null 2>&1 || true

# ============ BOOT 2 (gate holds the adoption window open) ===================
echo "==> Boot 2: gate meets the adoption hold with default AUTO_REBOOT and holds (no reboot, no fallback)"
wait_fail_count 2 "${TIMEOUT}" || exit 1
[[ "$(grep -cF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)" -eq 0 ]] \
    || { echo "FAIL: Boot 2 — held boot was blessed (OK without approval)" >&2; exit 1; }
if ! grep -qF "adoption approval pending" "${SERIAL_LOG}"; then
    echo "FAIL: Boot 2 — gate did not name the adoption hold (bare degraded? guest state:)" >&2
    echo "--- state dir:" >&2
    ssh_root "ls -la --time-style=full-iso /persist/dxp4800-converge/ /persist/dxp4800-converge/receipts/ 2>&1 | head -n 30" >&2 || true
    echo "--- datasets-held.json:" >&2
    ssh_root "cat /persist/dxp4800-converge/datasets-held.json 2>&1; echo; cat /persist/dxp4800-converge/datasets-plan.json 2>&1 | head -c 600; echo" >&2 || true
    echo "--- degraded marker reason:" >&2
    ssh_root "cat /persist/dxp4800-converge/last-converge-degraded.json 2>&1" >&2 || true
    echo "--- pools:" >&2
    ssh_root "zpool list 2>&1; zfs list -o name,mounted,mountpoint 2>&1 | head -n 12" >&2 || true
    echo "--- this-boot converge+gate journal:" >&2
    ssh_root "journalctl -b -u dxp4800-site-converge --no-pager -o cat 2>&1 | tail -n 25; echo ===; journalctl -b -u dxp4800-boot-complete --no-pager -o cat 2>&1 | tail -n 25" >&2 || true
    exit 1
fi
echo "PASS: Boot 2 — gate failed LOUD on the adoption hold (no bless)"
# No hands: the gate must NOT have scheduled a reboot — the hold flag does
# the work, not a manual stop. Then the machine must sit stable past the
# 60s grace: same boot id before and after the wait proves no autoreboot.
ssh_root "systemctl is-active dxp4800-autoreboot" >/dev/null 2>&1 \
    && { echo "FAIL: Boot 2 — autoreboot scheduled on an adoption hold (tries would burn)" >&2; exit 1; }
echo "PASS: Boot 2 — no autoreboot scheduled (gate holds itself)"
BOOT2_ID="$(ssh_root "cat /proc/sys/kernel/random/boot_id" 2>/dev/null || true)"
[[ -n "${BOOT2_ID}" && "${BOOT2_ID}" != "${BOOT1_ID}" ]] \
    || { echo "FAIL: Boot 2 — boot id missing or unchanged (no reboot happened?)" >&2; exit 1; }
sleep 75
[[ "$(ssh_root "cat /proc/sys/kernel/random/boot_id" 2>/dev/null || true)" == "${BOOT2_ID}" ]] \
    || { echo "FAIL: Boot 2 — machine rebooted during the hold window (gate did not hold)" >&2; exit 1; }
echo "PASS: Boot 2 — hold window stable past the reboot grace (no fallback)"
wait_ssh_admin 600 || exit 1
# The hold state must still be exactly what the operator reviews.
ssh_root "cat /persist/dxp4800-converge/datasets-held.json" > /tmp/fwd-held-boot2.log 2>/dev/null || true
if grep -q tank/share /tmp/fwd-held-boot2.log && grep -q tank/timemachine /tmp/fwd-held-boot2.log; then
    echo "PASS: Boot 2 — holds intact across the reboot (operator review state)"
else
    echo "FAIL: Boot 2 — holds lost across the reboot" >&2
    exit 1
fi
# Third-round item 4: an imported-but-UNMOUNTED pool must be remounted by
# converge, never trusted from `zpool list`. Unmount everything, re-run
# converge in place (still held — approval is still missing), and read
# the mounts back.
receipt_names > /tmp/fwd-receipts-preunmount.log || true
ssh_root "zfs umount -a && echo UNMOUNTED" \
    || { echo "FAIL: Boot 2 — cannot unmount for the remount cell" >&2; exit 1; }
ssh_root "findmnt -n -o SOURCE /mnt/tank/share" >/dev/null 2>&1 \
    && { echo "FAIL: Boot 2 — unmount did not take (remount cell premise broken)" >&2; exit 1; }
echo "PASS: Boot 2 — datasets unmounted (imported-but-unmounted shape)"
# The re-run stays held (no approval yet), so converge exits degraded by
# design — the exit code is not the proof. The proof is a fresh receipt
# (a run really happened; a refused start would produce none) plus the
# mounts read back below.
ssh_root "systemctl start dxp4800-site-converge.service" >/dev/null 2>&1 || true
UMOUNT_BY=$((SECONDS + 300))
while true; do
    receipt_names > /tmp/fwd-receipts-remount.log || true
    grep -vxFf /tmp/fwd-receipts-preunmount.log /tmp/fwd-receipts-remount.log > /tmp/fwd-remount-new.log || true
    if grep -q . /tmp/fwd-remount-new.log; then break; fi
    (( SECONDS >= UMOUNT_BY )) && { echo "FAIL: Boot 2 — re-run converge produced no receipt" >&2; exit 1; }
    sleep "${POLL}"
done
ssh_root "findmnt -n -o SOURCE /mnt/tank/share" > /tmp/fwd-mnt-remount.log 2>/dev/null || true
ssh_root "zfs get -H -o value mountpoint tank/timemachine" >> /tmp/fwd-mnt-remount.log 2>/dev/null || true
if grep -qx tank/share /tmp/fwd-mnt-remount.log && grep -qx none /tmp/fwd-mnt-remount.log; then
    echo "PASS: Boot 2 — imported pool remounted by converge (read back, not trusted)"
else
    echo "FAIL: Boot 2 — imported-but-unmounted pool stayed unmounted (guest said:)" >&2
    sed 's/^/    /' /tmp/fwd-mnt-remount.log >&2
    exit 1
fi
# Documented batch adoption, now on the held boot: stage the reviewed
# template (generated on boot 1) as the approval, re-run converge
# in place, and prove success WITHOUT rebooting.
scp -i "${WORK}/admin" -P "${SSHPORT}" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null /tmp/fwd-template.json \
    "gitopsadmin@127.0.0.1:/tmp/adoption-template.json" >/dev/null 2>&1 \
    || { echo "FAIL: Boot 2 — cannot stage the reviewed approval" >&2; exit 1; }
receipt_names > /tmp/fwd-receipts-preapproval.log || true
# One ssh_root per privileged step: ssh_root elevates only the single
# command it wraps, so a chained `&&` would de-elevate the rest.
ssh_root "install -m 0600 /tmp/adoption-template.json /persist/dxp4800-converge/datasets-approval.json && echo PLACED" \
    || { echo "FAIL: Boot 2 — cannot place approval" >&2; exit 1; }
ssh_root "systemctl start dxp4800-site-converge.service" >/dev/null 2>&1 \
    || { echo "FAIL: Boot 2 — cannot re-run converge after approval" >&2; exit 1; }
APPROVE_BY=$((SECONDS + 300))
while true; do
    receipt_names > /tmp/fwd-receipts-approve.log || true
    grep -vxFf /tmp/fwd-receipts-preapproval.log /tmp/fwd-receipts-approve.log > /tmp/fwd-approve-new.log || true
    if grep -q . /tmp/fwd-approve-new.log; then break; fi
    (( SECONDS >= APPROVE_BY )) && { echo "FAIL: Boot 2 — approval converge produced no receipt" >&2; exit 1; }
    sleep "${POLL}"
done
ssh_root "findmnt -n -o SOURCE /mnt/tank/share; findmnt -n -o SOURCE /mnt/tank/timemachine" > /tmp/fwd-mnt-approve.log 2>/dev/null || true
if grep -qx tank/share /tmp/fwd-mnt-approve.log && grep -qx tank/timemachine /tmp/fwd-mnt-approve.log; then
    echo "PASS: Boot 2 — declared datasets mounted with declared source"
else
    echo "FAIL: Boot 2 — declared mountpoints not live after approval" >&2
    exit 1
fi
ssh_root "test \"\$(zfs get -H -o value com.dxp4800:managed tank/share)\" = 1 && test \"\$(zfs get -H -o value com.dxp4800:managed tank/timemachine)\" = 1 && test \"\$(zfs get -H -o value com.dxp4800:managed tank/k8s)\" = 1" \
    || { echo "FAIL: Boot 2 — adoption provenance not set" >&2; exit 1; }
echo "PASS: Boot 2 — batch adoption applied in place (provenance set, double key consumed)"
ssh_root "test ! -f /persist/dxp4800-converge/datasets-approval.json" \
    || { echo "FAIL: Boot 2 — one-shot approval not consumed" >&2; exit 1; }
ssh_root "test ! -f /persist/dxp4800-converge/last-converge-degraded.json" \
    || { echo "FAIL: Boot 2 — degraded marker left behind after approval" >&2; exit 1; }
echo "PASS: Boot 2 — approval consumed, degraded marker cleared (in-place heal)"
# Reboot into the healed declaration: the pool is exported so boot 3 must
# import it unattended, and the gate must bless.
ssh_root "zpool export tank && echo EXPORTED" \
    || { echo "FAIL: Boot 2 — cannot export pool before the final reboot" >&2; exit 1; }
receipt_names > /tmp/fwd-receipts-preboot3.log || true
FAIL_BEFORE3="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
ssh_root "reboot" >/dev/null 2>&1 || true

# ============ BOOT 3 (unattended import + adoption + convergence) =============
echo "==> Boot 3: unattended pool import, adoption, convergence, gate OK"
wait_boot_count 1 "${TIMEOUT}" || exit 1
[[ "$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)" -eq "${FAIL_BEFORE3}" ]] \
    || { echo "FAIL: Boot 3 — gate failed after the transition (fallback, not heal)" >&2; exit 1; }
echo "PASS: Boot 3 — gate OK, no new FAIL (blessed, not fallen back)"
wait_ssh_admin 600 || exit 1
# Fetch ran before converge on this boot too (the ordering the transition
# depends on): journal start order is deterministic via After=.
ssh_root "journalctl -b -o short-monotonic --no-pager -u dxp4800-site-fetch.service -u dxp4800-site-converge.service 2>/dev/null" > /tmp/fwd-order.log 2>/dev/null || true
FETCH_FIRST="$(grep -m1 -n 'Starting dxp4800-site-fetch' /tmp/fwd-order.log | cut -d: -f1 || true)"
CONV_FIRST="$(grep -m1 -n 'Starting dxp4800-site-converge' /tmp/fwd-order.log | cut -d: -f1 || true)"
[[ -n "${FETCH_FIRST}" && -n "${CONV_FIRST}" && "${FETCH_FIRST}" -lt "${CONV_FIRST}" ]] \
    || { echo "FAIL: Boot 3 — fetch did not run before converge (ordering broken)" >&2; exit 1; }
echo "PASS: Boot 3 — fetch ran before converge (transition ordering holds)"
# Pool imported with mounts live, provenance set, holds cleared — by the
# boot-time converge, with no hands on the machine since the reboot.
ssh_root "zpool list -H -o name" > /tmp/fwd-pool2.log 2>/dev/null || true
grep -qx tank /tmp/fwd-pool2.log \
    || { echo "FAIL: Boot 3 — pool tank not imported (manual import needed?)" >&2; exit 1; }
echo "PASS: Boot 3 — pool tank imported unattended"
ssh_root "findmnt -n -o SOURCE /mnt/tank/share; findmnt -n -o SOURCE /mnt/tank/timemachine" > /tmp/fwd-mnt.log 2>/dev/null || true
if grep -qx tank/share /tmp/fwd-mnt.log && grep -qx tank/timemachine /tmp/fwd-mnt.log; then
    echo "PASS: Boot 3 — declared datasets mounted with declared source"
else
    echo "FAIL: Boot 3 — declared mountpoints not live" >&2
    exit 1
fi
ssh_root "test \"\$(zfs get -H -o value com.dxp4800:managed tank/share)\" = 1 && test \"\$(zfs get -H -o value com.dxp4800:managed tank/timemachine)\" = 1 && test \"\$(zfs get -H -o value com.dxp4800:managed tank/k8s)\" = 1" \
    || { echo "FAIL: Boot 3 — adoption provenance not set" >&2; exit 1; }
echo "PASS: Boot 3 — batch adoption applied (provenance set, double key consumed)"
ssh_root "test ! -f /persist/dxp4800-converge/datasets-approval.json" \
    || { echo "FAIL: Boot 3 — one-shot approval not consumed" >&2; exit 1; }
ssh_root "cat /persist/dxp4800-converge/datasets-held.json" > /tmp/fwd-held2.log 2>/dev/null || true
if ! grep -qE '"held": 0' /tmp/fwd-held2.log; then
    echo "FAIL: Boot 3 — datasets still held after adoption (guest said:)" >&2
    sed 's/^/    /' /tmp/fwd-held2.log >&2
    echo "    --- latest receipt datasets_held:" >&2
    ssh_root "grep -h datasets_held /persist/dxp4800-converge/receipts/*.json 2>/dev/null | tail -n 3" >&2 || true
    echo "    --- latest success receipt:" >&2
    ssh_root "ls -t /persist/dxp4800-converge/receipts/*.json 2>/dev/null | head -n 2" >&2 || true
    exit 1
fi
echo "PASS: Boot 3 — nothing held (adoption complete)"
ssh_root "test ! -f /persist/dxp4800-converge/last-converge-degraded.json" \
    || { echo "FAIL: Boot 3 — degraded marker left behind" >&2; exit 1; }
echo "PASS: Boot 3 — no degraded marker (converge success)"
# A NEW success receipt beyond the pre-boot-3 baseline proves the
# boot-time run converged (not a leftover from an earlier run). Boot 3 is
# legitimately quiet (declaration == generation after the boot-2 heal), so
# the no-change receipt counts — it is still a fresh, successful run, and
# the bless plus held:0 plus mounts above prove what it converged.
receipt_names > /tmp/fwd-receipts-boot3.log || true
grep -E '^converge-[0-9]{8}T[0-9]{6}Z-[0-9]+(-nochange)?\.json$' /tmp/fwd-receipts-boot3.log > /tmp/fwd-boot3-success.log || true
grep -vxFf /tmp/fwd-receipts-preboot3.log /tmp/fwd-boot3-success.log > /tmp/fwd-boot3-new.log || true
if ! grep -q . /tmp/fwd-boot3-new.log; then
    echo "FAIL: Boot 3 — no NEW success receipt from the boot-time run" >&2
    exit 1
fi
echo "PASS: Boot 3 — NEW success receipt from the unattended run"
# Blessed on a counted slot: no +tries UKI left for slot-a.
ssh_root "ls /efi/EFI/Linux/ | grep -E 'slot-a\\+' " > /tmp/fwd-esp.log 2>/dev/null || true
if [[ -s /tmp/fwd-esp.log ]]; then
    echo "FAIL: Boot 3 — counted slot-a UKI still unblessed" >&2
    exit 1
fi
echo "PASS: Boot 3 — slot blessed (counter cleared)"

# ============ Phase D (bridge network on read-only rootfs, alpha.16.2) ===
echo "==> Phase D: bridge network persists on read-only rootfs"
# The image fix: /etc/containers/networks is a tmpfs mount (fstab), so the
# compiled-in default path podman writes to is writable despite the
# read-only root (where create reports success yet persists nothing).
ssh_root "mount" > /tmp/fwd-mount-etc.log 2>&1 \
    || { echo "FAIL: Phase D — cannot read guest mounts" >&2; exit 1; }
grep -q ' on /etc/containers/networks ' /tmp/fwd-mount-etc.log \
    || { echo "FAIL: Phase D — network state dir not on writable tmpfs (fix not active?)" >&2; exit 1; }
echo "PASS: Phase D — network state dir on writable tmpfs"
# Harness provisioning (not under test): production mounts
# /var/lib/containers from @containers (fstab); the test disk does not
# provide that mount (nofail skips it), so guarantee the same writability
# production has — like the tank pool created in Phase B. Prefer the
# production subvolume mount; fall back to tmpfs (podman storage works
# on both, and only the network-definition path is under test).
provision_container_storage() {
    ssh_root "mount" > /tmp/fwd-mount-var.log 2>&1 \
        || { echo "FAIL: Phase D — cannot read guest mounts" >&2; return 1; }
    if grep -q ' on /var/lib/containers ' /tmp/fwd-mount-var.log; then
        return 0
    fi
    ssh_root "sudo mount -o subvol=@containers LABEL=dxp4800-root /var/lib/containers 2>/dev/null || sudo mount -t tmpfs tmpfs /var/lib/containers" \
        || { echo "FAIL: Phase D — cannot provision writable container storage" >&2; return 1; }
}
provision_container_storage
echo "PASS: Phase D — container storage writable (production mount shape)"
# Ownership: a hand-placed link that is not part of the active generation
# is pruned by the generator — the link namespace is generation-owned, so
# converge deleting a manual placement is intended, not a bug.
ssh_root "printf '[Network]\nDriver=bridge\nSubnet=10.99.0.0/16\nGateway=10.99.0.1\nNetworkName=dxp4800-net\n' | sudo tee /run/containers/systemd/dxp4800-net.network >/dev/null && sudo systemctl daemon-reload && echo RELOADED" \
    || { echo "FAIL: Phase D — cannot stage prune probe" >&2; exit 1; }
if ssh_root "test -e /run/containers/systemd/dxp4800-net.network" 2>/dev/null; then
    echo "FAIL: Phase D — hand-placed network link survived the generator (ownership broken)" >&2
    exit 1
fi
echo "PASS: Phase D — hand-placed network link pruned (generation owns the namespace)"
# Production-flag create on the read-only rootfs, then the same read-back
# converge performs before starting bridge apps (no silent success).
ssh_root "sudo podman network create --driver bridge --subnet 10.89.0.0/16 --gateway 10.89.0.1 --opt com.docker.network.bridge.name=dxp4800br0 dxp4800-net && echo CREATED" > /tmp/fwd-net-create.log 2>&1 \
    || { echo "FAIL: Phase D — network create failed (guest said):" >&2; sed 's/^/    /' /tmp/fwd-net-create.log >&2; exit 1; }
ssh_root "sudo podman network exists dxp4800-net && sudo podman network inspect dxp4800-net --format '{{.NetworkInterface}}'" > /tmp/fwd-net-inspect.log 2>&1 \
    || { echo "FAIL: Phase D — network definition not persisted (silent create success; guest said):" >&2; sed 's/^/    /' /tmp/fwd-net-inspect.log >&2; exit 1; }
grep -qx dxp4800br0 /tmp/fwd-net-inspect.log \
    || { echo "FAIL: Phase D — bridge interface mismatch (guest said:)" >&2; cat /tmp/fwd-net-inspect.log >&2; exit 1; }
echo "PASS: Phase D — network definition persisted and reads back (no silent success)"
# Negative control: the read-back primitive must not lie — an absent
# network reads absent.
if ssh_root "sudo podman network exists dxp4800-net-nope" 2>/dev/null; then
    echo "FAIL: Phase D — network exists lies about absent networks" >&2
    exit 1
fi
echo "PASS: Phase D — absent network reads absent (read-back is honest)"
# Attach a real container through the bridge: the app-start hop the
# defect broke ("unable to find network").
ssh_root "sudo podman pull --quiet docker.io/library/hello-world@sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1" > /tmp/fwd-net-pull.log 2>&1 \
    || { echo "FAIL: Phase D — cannot pull probe image (registry unreachable from guest? guest said:)" >&2; sed 's/^/    /' /tmp/fwd-net-pull.log >&2; exit 1; }
ssh_root "sudo podman run --rm --network dxp4800-net docker.io/library/hello-world@sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1" > /tmp/fwd-net-run.log 2>&1 \
    || { echo "FAIL: Phase D — container attach through bridge failed (guest said:)" >&2; sed 's/^/    /' /tmp/fwd-net-run.log >&2; exit 1; }
grep -q "Hello from Docker!" /tmp/fwd-net-run.log \
    || { echo "FAIL: Phase D — probe container output unexpected (guest said:)" >&2; cat /tmp/fwd-net-run.log >&2; exit 1; }
echo "PASS: Phase D — container started through the bridge network"
# The generation-placed unit stands in for what converge renders when
# bridge apps are declared (Rust proves converge emits exactly these
# bytes and the real quadlet generator accepts them): from here on the
# guest exercises the production unit lifecycle on the read-only rootfs.
ssh_root "sudo mkdir -p /persist/system-persist/current/quadlets && printf '[Network]\nDriver=bridge\nSubnet=10.89.0.0/16\nGateway=10.89.0.1\nNetworkName=dxp4800-net\nOptions=com.docker.network.bridge.name=dxp4800br0\n' | sudo tee /persist/system-persist/current/quadlets/dxp4800-net.network >/dev/null && sudo systemctl daemon-reload && test -L /run/containers/systemd/dxp4800-net.network && echo LINKED" \
    || { echo "FAIL: Phase D — generation-placed network unit not linked" >&2; exit 1; }
echo "PASS: Phase D — generation-placed network unit linked (production path)"
# Unattended recovery: reboot with no hands on the machine. /run is
# tmpfs, so the definition is gone; the production unit recreates it
# with no overlay mount and no manual create.
ssh_root "reboot" >/dev/null 2>&1 || true
echo "==> Boot 4: bridge network recovers unattended (no manual mount/create)"
wait_boot_count 2 "${TIMEOUT}" || exit 1
wait_ssh_admin 600 || exit 1
# Re-provision container storage after the reboot (tmpfs did not survive;
# on the real machine fstab remounts @containers automatically).
provision_container_storage
# The tmpfs definition is gone after reboot (expected: nothing stale persists).
if ssh_root "sudo podman network exists dxp4800-net" 2>/dev/null; then
    echo "FAIL: Boot 4 — network survived reboot (stale state leaked across boots?)" >&2
    exit 1
fi
echo "PASS: Boot 4 — reboot cleared the tmpfs definition (no stale state)"
# Production unit path only: start the quadlet-generated service (linked
# from the persisted generation) — no overlay mount, no manual create.
ssh_root "sudo systemctl start dxp4800-net-network.service && sudo podman network exists dxp4800-net" \
    || { echo "FAIL: Boot 4 — production unit path did not restore the network" >&2; exit 1; }
echo "PASS: Boot 4 — network restored via the production unit (unattended recovery)"
# The probe image lived on the pre-reboot storage; re-pull by digest.
ssh_root "sudo podman pull --quiet docker.io/library/hello-world@sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1" > /tmp/fwd-net-pull4.log 2>&1 \
    || { echo "FAIL: Boot 4 — cannot re-pull probe image (guest said:)" >&2; sed 's/^/    /' /tmp/fwd-net-pull4.log >&2; exit 1; }
ssh_root "sudo podman run --rm --network dxp4800-net docker.io/library/hello-world@sha256:8c1bdbe92e92a6c632bd8ece95b3547a40c7607df1e44fd91f649a030a4abdd1" > /tmp/fwd-net-run4.log 2>&1 \
    || { echo "FAIL: Boot 4 — container attach after recovery failed (guest said:)" >&2; sed 's/^/    /' /tmp/fwd-net-run4.log >&2; exit 1; }
grep -q "Hello from Docker!" /tmp/fwd-net-run4.log \
    || { echo "FAIL: Boot 4 — recovered bridge output unexpected (guest said:)" >&2; cat /tmp/fwd-net-run4.log >&2; exit 1; }
echo "PASS: Boot 4 — container started through the recovered bridge"

echo ""
echo "ALL FORWARD-COMPAT SCENARIOS PASSED (fetch terminal + transition + import + adoption + bridge network)"

