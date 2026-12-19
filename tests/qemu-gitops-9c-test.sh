#!/usr/bin/env bash
# QEMU acceptance test for the alpha.14 slot-specific unattended fallback (scenario 9c).
#
# Standalone shard of the GitOps loop (split for CI wall time): builds its OWN
# healthy slot-a + generation + SSH (same setup as qemu-gitops-test.sh boots 1-2),
# then proves the M-2 unattended recovery without any repair surgery:
#   dispatch a real counted trial to slot-b (production file:// path) with the
#   shared generation + declaration intact, rebuild that ONE trial UKI with
#   rdinit=/does-not-exist (rollback-B method: true pre-userspace panic,
#   counting preserved), boot: 3 panics consume tries, the loader falls back
#   to plain slot-a, slot-a boots HEALTHY (gate OK, SSH up, resident app live)
#   with ZERO surgery between the fault and the healthy SSH. Teardown
#   (restore SITE_RELEASE, clean trial UKI, converge) is test hygiene AFTER
#   the unattended proof.
#
# Usage: qemu-gitops-9c-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--timeout 1800] [--ssh-port 2223]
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
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[[ -n "${TAR}" && -f "${TAR}" ]] || { echo "error: --tar <slot tarball> is required" >&2; exit 2; }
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
RAW="${WORK}/gitops.raw"
ESPDIR="${WORK}/esp"
echo "work dir: ${WORK}"

cleanup() {
    "${SUDO[@]}" umount "${WORK}/mnt" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/mnt9c" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp9c" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/esp-mnt" 2>/dev/null || true
    # 9b's ESP_SCAN is dynamic; unmount any leftover under WORK by mountpoint.
    "${SUDO[@]}" umount "${ESP_SCAN:-}" 2>/dev/null || true
    if [[ -n "${LOOP:-}" ]]; then "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true; fi
    kill "${QEMU_PID:-}" 2>/dev/null || true
    wait "${QEMU_PID:-}" 2>/dev/null || true
    "${SUDO[@]}" rm -rf "${WORK}" 2>/dev/null || rm -rf "${WORK}" || true
}
save_artifact() {
    if [[ -n "${QEMU_ARTIFACT_DIR:-}" ]]; then
        mkdir -p "${QEMU_ARTIFACT_DIR}"
        # Serial 1 covers boots 1-4; a second QEMU instance (post-repair)
        # writes serial 2, and the 9b repair boots serial 3. Ship all.
        for f in "${WORK}"/serial*.log; do
            [[ -f "${f}" ]] && cp "${f}" "${QEMU_ARTIFACT_DIR}/"
        done
    fi
}
trap 'save_artifact; cleanup' EXIT

ssh_root() { # $* = remote command as root via the test-only sudo rule
    # (root itself stays locked with no key, like production)
    ssh_admin "sudo $*"
}
ssh_admin() {
    ssh -i "${WORK}/admin" -p "${SSHPORT}" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 "gitopsadmin@127.0.0.1" "$@" 2>/dev/null
}
wait_ssh_admin() { # $1 = deadline seconds (plain login, no sudo)
    local start="${SECONDS}" out=""
    while true; do
        out="$(ssh_admin "echo SSH_OK" || true)"
        if [[ "${out}" == "SSH_OK" ]]; then echo "PASS: admin SSH up"; return 0; fi
        (( SECONDS - start >= $1 )) && { echo "FAIL: admin SSH never came up" >&2; return 1; }
        sleep "${POLL}"
    done
}
# One verbose pass against the guest debug sshd (port 2222, single-shot):
# the client side lands in the job log, the server side on serial.
debug_ssh_once() {
    ssh -i "${WORK}/admin" -p "${SSHPORT2}" -o BatchMode=yes \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=10 -vv "gitopsadmin@127.0.0.1" "echo DEBUG_SSH_OK" 2>&1 | tail -n 30 || true
}
wait_boot_count() { # $1 = expected BOOT_COMPLETE_OK count, $2 = deadline
    local start="${SECONDS}" n=0
    while true; do
        n="$(grep -cF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
        [[ "${n}" -ge "$1" ]] && { echo "PASS: boot #${1} complete"; return 0; }
        kill -0 "${QEMU_PID}" 2>/dev/null || { echo "FAIL: qemu died waiting for boot #${1}" >&2; return 1; }
        (( SECONDS - start >= $2 )) && { echo "FAIL: boot #${1} never completed" >&2; return 1; }
        sleep "${POLL}"
    done
}
receipt_count() {
    ssh_root "ls /persist/dxp4800-converge/receipts/*.json 2>/dev/null | wc -l" || true
}
receipt_names() { # current receipt basenames, sorted (guest-side sh; no python on guest)
    ssh_root "sh -c 'for f in /persist/dxp4800-converge/receipts/*.json; do [ -f \"\$f\" ] || continue; printf \"%s\\n\" \"\${f##*/}\"; done; true'" 2>/dev/null | sort || true
}
capture_receipt_baseline() { # $1 = host baseline file; fails loud when empty
    local got=""
    got="$(receipt_names || true)"
    printf '%s\n' "${got}" > "$1"
    [[ -n "${got}" ]] || { echo "FAIL: receipts baseline empty (capture failed)" >&2; return 1; }
}
new_receipts() { # $1 = host baseline file; prints NEW basenames beyond baseline (sorted)
    local cur=""
    cur="$(receipt_names || true)"
    comm -13 <(sort -u "$1") <(printf '%s\n' "${cur}" | grep -v '^$' | sort -u) || true
}
wait_new_receipt() { # $1 = baseline file, $2 = deadline, $3 = optional ERE on basename
    local start="${SECONDS}" new="" found="" filter="${3:-}"
    while true; do
        new="$(new_receipts "$1")"
        if [[ -n "${filter}" ]]; then
            found="$(grep -E -- "${filter}" <<<"${new}" || true)"
        else
            found="${new}"
        fi
        if [[ -n "${found}" ]]; then
            echo "PASS: new converge receipt(s) beyond baseline: $(tr '\n' ' ' <<<"${found}")"
            return 0
        fi
        (( SECONDS - start >= $2 )) && { echo "FAIL: no new converge receipt beyond baseline${filter:+ matching ${filter}}" >&2; return 1; }
        sleep "${POLL:-5}"
    done
}
wait_mutating_receipt() { # $1 = baseline file, $2 = deadline; mutating success receipt
    wait_new_receipt "$1" "$2" '^converge-[0-9]{8}T[0-9]{6}Z-[0-9]+\.json$'
}

guest_receipts() { # stream converge receipts to the runner ('== path' + JSON); no python3 on the guest path
    ssh_root "sh -c 'for f in /persist/dxp4800-converge/receipts/*.json; do [ -f \"\$f\" ] || continue; printf \"== %s\\n\" \"\$f\"; cat \"\$f\"; done'" 2>/dev/null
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
    # Fallback: slot os-release VERSION_ID (tarball-ver.g<gen> is not known
    # pre-deploy, so derive from the image os-release if present).
    for entry in etc/os-release ./etc/os-release; do
        if grep -qxF "${entry}" <<< "${TAR_LIST}"; then
            BAKED="$(tar -xOf "${TAR}" "${entry}" 2>/dev/null | grep -E '^VERSION_ID=' | cut -d= -f2 | tr -d '"\r\n' | sed 's/\.g.*//')"
            [[ -n "${BAKED}" ]] && break
        fi
    done
fi
[[ -n "${BAKED}" ]] || { echo "FAIL: cannot determine baked version from ${TAR}" >&2; exit 1; }
SITE_RELEASE="v${BAKED#v}"
echo "baked version: ${BAKED} -> site release ${SITE_RELEASE}"

# --- 1. partition the disk ---------------------------------------------------
# 6 GiB like the proven deployed-slot harness (slot-a + slot-b + persist +
# staged test base fit; the `linux` alias keeps old and new sfdisk happy —
# raw GUID strings regress on newer sfdisk for non-first partitions).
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
# TIMEZONE rides along (alpha.14 M-3 revised): the harness declaration
# uses Asia/Tokyo, so the slot bakes the matching direct symlink —
# exactly what a GitOps base deploy does. The canonical zone comes from
# the generation via topmount rewrite every boot/run, so even a seed
# mismatch would heal live with no redeploy; the seed is only the
# initial value for diskless boots.
printf 'TIMEZONE="Asia/Tokyo"\n' > "${WORK}/site-tz.conf"
mkdir -p "${ESPDIR}/EFI"
SHA_ARGS=()
if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
"${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot a --image "${TAR}" \
    "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" --tries 3 \
    --config "${WORK}/site-tz.conf" \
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
# No test-only sudoers here by design: privileged probes ride the PRODUCT
# rule (image-baked /etc/sudoers.d/50-site-admin for UID 1600), so a sudo
# regression fails loudly instead of being masked. Root itself stays
# locked with no key, like production.
# Locked-password shadow entry for the userdb admin (test-only): some PAM
# stacks treat a missing shadow record as unknown. `!` keeps password auth
# impossible (key-only login, unchanged); it only lets account management
# see the user. If sudo works without this, it is redundant but harmless.
printf 'gitopsadmin:!:20000:0:99999:7:::\n' \
    | "${SUDO[@]}" tee -a "${WORK}/mnt/@slot-a/etc/shadow" >/dev/null
# Test-only introspection probe (writable copy; never shipped): dumps the
# GitOps-relevant guest state to the serial console on every boot so a red
# run stays diagnosable without SSH (network/userdb/sshd triage).
"${SUDO[@]}" mkdir -p "${WORK}/mnt/@slot-a/usr/local/sbin"
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/usr/local/sbin/test-gitops-debug.sh" >/dev/null <<'SCRIPT'
#!/usr/bin/env bash
{
echo "TEST-GITOPS-DEBUG: --- ip addr:"
ip -brief addr 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- networkctl:"
networkctl status --no-pager --no-legend 2>&1 | head -n 20 || true
echo "TEST-GITOPS-DEBUG: --- userdb:"
userdbctl user gitopsadmin 2>&1 || echo "(userdbctl failed: $?)"
getent passwd gitopsadmin 2>&1 || echo "(getent failed: $?)"
echo "TEST-GITOPS-DEBUG: --- userdb by uid (mirrors sudo/id getpwuid path):"
getent passwd 1600 2>&1 || echo "(getent uid failed: $?)"
id gitopsadmin 2>&1 || echo "(id by name failed: $?)"
echo "TEST-GITOPS-DEBUG: --- userdb record on disk:"
cat /run/userdb/*.user 2>&1 || echo "(no /run/userdb records: $?)"
echo "TEST-GITOPS-DEBUG: --- userdb sockets/state:"
ls -la /run/userdb/ 2>&1 || true
ls -la /run/systemd/userdb/ 2>&1 || echo "(no /run/systemd/userdb: $?)"
systemctl is-active systemd-userdbd.socket systemd-userdbd.service 2>&1 || true
systemctl is-enabled systemd-userdbd.socket 2>&1 || true
ls -la /usr/lib/systemd/systemd-userdbd /usr/bin/userdbctl 2>&1 || true
systemctl status systemd-userdbd.socket --no-pager --no-legend 2>&1 | head -n 8 || true
grep -E '^passwd:' /etc/nsswitch.conf 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- keys:"
ls -la /run/dxp4800/keys/ 2>&1 || true
ssh-keygen -l -f /run/dxp4800/keys/gitopsadmin 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- sshd auth config:"
sshd -T 2>/dev/null | grep -iE 'authorizedkeysfile|permitrootlogin|pubkeyauth' || true
echo "TEST-GITOPS-DEBUG: --- homes:"
ls -lad /persist/homes/gitopsadmin 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- units:"
systemctl is-active sshd.service systemd-networkd.service dxp4800-early-config.service 2>&1 || true
echo "TEST-GITOPS-DEBUG: --- generation:"
readlink /persist/system-persist/current 2>&1 || echo "(no current generation)"
} > /dev/console 2>&1 || true
# Single-connection debug sshd for one verbose host pass (backgrounded;
# exits after the connection; console carries the server-side verdict).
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
# Test-only stub binds (alpha.14: boot-time converge needs the contract
# stubs from the first boot — a post-boot bind-mount cannot cover a
# converge that runs before anyone can log in). The unit bind-mounts the
# podman + sops contract stubs (fixture digests are not pullable; the
# decrypt/contract behavior is production code) over the image binaries
# before early-config and converge run. Writable copy only; never shipped.
"${SUDO[@]}" tee "${WORK}/mnt/@slot-a/etc/systemd/system/test-stub-bind.service" >/dev/null <<'UNIT'
[Unit]
Description=Test-only stub binds for boot-time converge (never shipped)
DefaultDependencies=no
After=persist.mount
Before=dxp4800-early-config.service dxp4800-site-converge.service
[Service]
Type=oneshot
ExecStart=/bin/mount --bind /persist/test-stubs/podman /usr/bin/podman
ExecStart=/bin/mount --bind /persist/test-stubs/sops /usr/bin/sops
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
"${SUDO[@]}" ln -sf ../test-stub-bind.service \
    "${WORK}/mnt/@slot-a/etc/systemd/system/multi-user.target.wants/test-stub-bind.service"
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt/@slot-a" ro true
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 4. seed user-persist + stubs -------------------------------------------
"${SUDO[@]}" mount "${P2}" "${WORK}/mnt"
PPERSIST="${WORK}/mnt/@persist"
"${SUDO[@]}" mkdir -p "${PPERSIST}/user-persist/secrets" "${PPERSIST}/deploy/tools/bin"
python3 - "${PPERSIST}" "${SITE_RELEASE}" <<'PYEOF'
import sys
persist, release = sys.argv[1], sys.argv[2]
site = f"""schema_version: 1
pause: false
system:
  hostname: qemu-gitops1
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
  pools: []
  mountpoints: [/persist]
base_image:
  release: {release}
healthchecks_url: https://hc-ping.com/00000000-0000-0000-0000-000000000000
reboot_policy: manual
fetch:
  repo: example/dxp4800-plus-homelab
  ref: main
  on_calendar: hourly
  installation_id: 42
apps:
  - name: smart
    image: ghcr.io/chalharu/dxp4800-smart@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    enabled: true
  - name: borg
    image: ghcr.io/chalharu/dxp4800-borg@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    enabled: false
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
"""
with open(f"{persist}/user-persist/site.yaml", "w") as fh:
    fh.write(site)
with open(f"{persist}/user-persist/secrets/notify.sops.yaml", "w") as fh:
    fh.write("ENC[DUMMY]\n")
print("site.yaml seeded")
PYEOF
"${SUDO[@]}" cp "${WORK}/admin.pub" "${PPERSIST}/user-persist/admin.pub"
# Seed the fake newer base for scenario 3 (staged pre-boot; no guest download).
"${SUDO[@]}" mkdir -p "${PPERSIST}/test-base-seed/v9.9.9-test"
"${SUDO[@]}" cp "${TAR}" "${PPERSIST}/test-base-seed/v9.9.9-test/dxp4800-host_9.9.9-test.tar.gz"
"${SUDO[@]}" bash -c "cd '${PPERSIST}/test-base-seed/v9.9.9-test' && sha256sum dxp4800-host_9.9.9-test.tar.gz > SHA256SUMS"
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
# host stubs for the pre-boot converge (guest converge uses the real
# systemd; podman stays stubbed in the guest via bind-mount for phases 2+).
mkdir -p "${WORK}/stubs" || { echo "FAIL: cannot mkdir ${WORK}/stubs" >&2; exit 1; }
printf '#!/usr/bin/env bash\necho "podman $@" >> "%s/host-podman.log"\nexit 0\n' "${WORK}" > "${WORK}/stubs/podman"
# Guest twin with the in-guest log path baked in: the host stub above
# carries ${WORK} (meaningless inside the guest), so scp'ing it would
# silently log nowhere while still exiting 0 (scenario 2's digest grep
# would fail on an always-empty podman.log). `run` pretends the container
# started: it notifies readiness (quadlet units are Type=notify, so real
# systemd marks them active) and sleeps as the main process — the only
# stubbed layer is the container runtime (fixture digests are not
# pullable); enable/restart runs on the guest's real systemd (PB-2).
cat > "${WORK}/stubs/podman-guest" <<'GUEST_EOF'
#!/usr/bin/env bash
# Conditional pull contract (M-1 order proof): a `pull` succeeds ONLY
# after the declared network materialized (phase-0 ran before the pull).
# Old order (pull before network) would fail here — the network files
# and address are absent. The check is the generated network dir plus a
# non-loopback address; failures are loud (nonzero exit fails converge).
echo "podman $@" >> /persist/test-stubs/podman.log
if [[ "${1:-}" == "network" && "${2:-}" == "inspect" ]]; then
    _netf="/run/containers/systemd/dxp4800-net.network"
    [[ -f "${_netf}" ]] || _netf="/persist/system-persist/current/quadlets/dxp4800-net.network"
    _iface="$(sed -n 's/^Options=.*com\.docker\.network\.bridge\.name=//p' "${_netf}" 2>/dev/null | head -n 1 | tr -d '\r\n')"
    [[ -n "${_iface}" ]] || { echo "stub-network-inspect refused: missing bridge name in ${_netf}" >> /persist/test-stubs/podman.log; exit 1; }
    printf '%s\n' "${_iface}"
    exit 0
fi
if [[ "${1:-}" == "pull" ]]; then
    if ! compgen -G "/run/systemd/network/10-site-*.network" > /dev/null; then
        echo "stub-pull refused: no generated network yet (phase-0 order violated)" >> /persist/test-stubs/podman.log
        exit 1
    fi
    _IP_OUT="$(ip -4 addr show scope global 2>/dev/null || true)"
    if ! grep -q 'inet ' <<< "${_IP_OUT}"; then
        echo "stub-pull refused: no global address yet (network not up)" >> /persist/test-stubs/podman.log
        exit 1
    fi
fi
if [[ "${1:-}" == "run" ]]; then systemd-notify --ready 2>/dev/null || true; exec sleep infinity; fi
if [[ "${1:-}" == "create" ]]; then
    shift
    _cid=""; _image=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --pull=*) shift ;;
            --name) _cid="${2:-}"; shift 2 ;;
            -*) shift ;;
            *) _image="$1"; shift ;;
        esac
    done
    _app="${_image##*/dxp4800-}"
    _app="${_app%%@*}"
    _src="/persist/test-stubs/contracts/dxp4800-${_app}.app.yaml"
    if [[ -z "${_cid}" || ! -f "${_src}" ]]; then
        echo "stub-contract-create refused: image ${_image} (${_src})" >> /persist/test-stubs/podman.log
        exit 1
    fi
    mkdir -p "/persist/test-stubs/containers/${_cid}/app-contract"
    cp -f "${_src}" "/persist/test-stubs/containers/${_cid}/app-contract/app.yaml"
    if [[ -f /persist/test-stubs/contracts/shares.conf.tmpl ]]; then
        cp -f /persist/test-stubs/contracts/shares.conf.tmpl "/persist/test-stubs/containers/${_cid}/app-contract/shares.conf.tmpl"
    fi
    exit 0
fi
if [[ "${1:-}" == "cp" ]]; then
    _src="${2:-}"; _dst="${3:-}"; _cid="${_src%%:*}"
    if [[ "${_src}" != "${_cid}:/app-contract/." || ! -d "/persist/test-stubs/containers/${_cid}/app-contract" ]]; then
        echo "stub-contract-cp refused: ${_src} -> ${_dst}" >> /persist/test-stubs/podman.log
        exit 1
    fi
    mkdir -p "${_dst}"
    cp -a "/persist/test-stubs/containers/${_cid}/app-contract/." "${_dst}/"
    exit $?
fi
if [[ "${1:-}" == "rm" ]]; then
    _cid="${2:-}"
    [[ "${_cid}" == "-f" ]] && _cid="${3:-}"
    rm -rf "/persist/test-stubs/containers/${_cid}"
    exit 0
fi
exit 0
GUEST_EOF
# Guest sops twin: same fixed dotenv as the operator-path stub above.
# The image now ships /usr/bin/sops (alpha.14 §2), so the guest decrypt
# contract is proven with this stub bound over the image binary from the
# first boot (test-stub-bind.service); the shipped bytes' executability
# is proven separately by the CI tarball --version step.
cat > "${WORK}/stubs/sops-guest" <<'DOTENV_EOF'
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
printf '#!/usr/bin/env bash\necho "systemctl $@" >> "%s/host-systemctl.log"\nexit 0\n' "${WORK}" > "${WORK}/stubs/systemctl"
chmod +x "${WORK}/stubs"/podman "${WORK}/stubs/systemctl" "${WORK}/stubs/podman-guest" "${WORK}/stubs/sops-guest"
: > "${WORK}/host-podman.log"; : > "${WORK}/host-systemctl.log"
# Guest contract stubs onto persist (pre-boot seeding so the boot-time
# bind unit finds them on the very first boot): podman (pull contract —
# fixture digests are not pullable) and sops (decrypt contract — the
# shipped /usr/bin/sops is shadowed while CI proves the shipped bytes
# execute). Logs are guest-admin-writable (the stubs append as root after
# the bind; pre-boot seeding runs as the harness user via sudo).
"${SUDO[@]}" mkdir -p "${PPERSIST}/test-stubs/contracts"
"${SUDO[@]}" cp "${REPO_ROOT}"/tools/tool-images/dxp4800-*.app.yaml "${PPERSIST}/test-stubs/contracts/"
"${SUDO[@]}" cp "${REPO_ROOT}/tools/tool-images/shares.conf.tmpl" "${PPERSIST}/test-stubs/contracts/"
"${SUDO[@]}" chmod 644 "${PPERSIST}"/test-stubs/contracts/*
"${SUDO[@]}" mkdir -p "${PPERSIST}/test-stubs/containers"
"${SUDO[@]}" mkdir -p "${PPERSIST}/test-stubs"
"${SUDO[@]}" cp "${WORK}/stubs/podman-guest" "${PPERSIST}/test-stubs/podman"
"${SUDO[@]}" cp "${WORK}/stubs/sops-guest" "${PPERSIST}/test-stubs/sops"
"${SUDO[@]}" chmod 755 "${PPERSIST}/test-stubs/podman" "${PPERSIST}/test-stubs/sops"
"${SUDO[@]}" touch "${PPERSIST}/test-stubs/podman.log" "${PPERSIST}/test-stubs/sops.log"
"${SUDO[@]}" chmod 666 "${PPERSIST}/test-stubs/podman.log" "${PPERSIST}/test-stubs/sops.log"
VERSION_FILE="$("${SUDO[@]}" mktemp -p "${PPERSIST}" version.XXXXXX)" || { echo "FAIL: cannot mktemp version file in ${PPERSIST}" >&2; exit 1; }
[[ -n "${VERSION_FILE}" ]] || { echo "FAIL: version mktemp returned empty" >&2; exit 1; }
VERSION_FILE_BASENAME="$(basename "${VERSION_FILE}")"
"${SUDO[@]}" bash -c "printf 'IMAGE_VERSION=%s\n' '${BAKED}' > '${PPERSIST}/${VERSION_FILE_BASENAME}'"
"${SUDO[@]}" chmod 644 "${PPERSIST}/user-persist/site.yaml" "${PPERSIST}/user-persist/admin.pub"
"${SUDO[@]}" chmod 644 "${PPERSIST}/user-persist/secrets/notify.sops.yaml"

# --- 5. host-side converge (proves the generation boots correctly) -----------
echo "==> host converge into the seeded persist"
CONVERGE_BIN="${DXP4800_SITE_CONVERGE_BIN:-${REPO_ROOT}/rust/target/debug/dxp4800-site-converge}"
[[ -x "${CONVERGE_BIN}" ]] || { echo "FAIL: missing host converge bin ${CONVERGE_BIN} (cargo build -p dxp4800-site)" >&2; exit 1; }
DXP4800_USER_PERSIST="${PPERSIST}/user-persist" \
DXP4800_SYSTEM_PERSIST="${PPERSIST}/system-persist" \
DXP4800_STATE_DIR="${PPERSIST}/dxp4800-converge" \
DXP4800_RUN_DIR="${WORK}/run" \
DXP4800_RUNNING_RELEASE="${BAKED}" \
DXP4800_IMAGE_VERSION_FILE="${PPERSIST}/${VERSION_FILE_BASENAME}" \
DXP4800_UPDATE_SH="${REPO_ROOT}/updater/update.sh" \
DXP4800_PODMAN_BIN="${WORK}/stubs/podman" \
DXP4800_SYSTEMCTL_BIN="${WORK}/stubs/systemctl" \
DXP4800_NO_REBOOT=1 SOPS_BIN="${PPERSIST}/deploy/tools/bin/sops" \
DXP4800_ETC_LOCALTIME="${WORK}/etc-localtime" \
DXP4800_NOTIFY_SEND="" DXP4800_ALLOW_ENV=1 \
"${CONVERGE_BIN}" \
    --config "${PPERSIST}/user-persist/site.yaml" \
    || { echo "FAIL: host converge failed" >&2; exit 1; }
[[ -L "${PPERSIST}/system-persist/current" ]] \
    || { echo "FAIL: no generation after host converge" >&2; exit 1; }
grep -q "podman pull ghcr.io/chalharu/dxp4800-smart" "${WORK}/host-podman.log" \
    || { echo "FAIL: host converge never pulled the smart image" >&2; exit 1; }
echo "PASS: host converge produced a generation + pulled via stub"
"${SUDO[@]}" rm -f "${PPERSIST}/${VERSION_FILE_BASENAME}"
"${SUDO[@]}" umount "${WORK}/mnt"

# --- 6. populate the ESP ------------------------------------------------------
"${SUDO[@]}" mkfs.vfat -F 32 -n ESP_DXP4800 "${P1}" >/dev/null
"${SUDO[@]}" mkdir -p "${WORK}/esp-mnt" || { echo "FAIL: cannot mkdir ${WORK}/esp-mnt" >&2; exit 1; }
"${SUDO[@]}" mount "${P1}" "${WORK}/esp-mnt"
"${SUDO[@]}" cp -r "${ESPDIR}/." "${WORK}/esp-mnt/"
"${SUDO[@]}" umount "${WORK}/esp-mnt"
"${SUDO[@]}" losetup -d "${LOOP}"
LOOP=""

# --- 7. boot it ---------------------------------------------------------------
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

echo "booting gitops image (deadline ${TIMEOUT}s)"
# No -snapshot: reboots must keep persist state across phases. No -no-reboot:
# guest `reboot` resets inside QEMU and the serial log continues.
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${RAW},format=raw,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22,hostfwd=tcp:127.0.0.1:${SSHPORT2}-:2222" \
    -device virtio-net-pci,netdev=net0 \
    -nographic -serial "file:${SERIAL_LOG}" &
QEMU_PID=$!

# ============ BOOT 1 + scenario 6 (userdb login) ==============================
wait_boot_count 1 "${TIMEOUT}" || exit 1
grep -qF "${EARLY_APPLIED}" "${SERIAL_LOG}" \
    || { echo "FAIL: early-config did not apply the generation on boot 1" >&2; exit 1; }
echo "PASS: early-config applied the converged generation"
if grep -qF "rdering cycle" "${SERIAL_LOG}"; then
    echo "FAIL: ordering cycle on serial" >&2; exit 1
fi
echo "PASS: no ordering cycle on serial"
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
# Sudo must work for the userdb admin (all privileged steps below ride it).
# Diagnose loudly here: a later silent failure would be undebuggable.
# (Remote stderr is merged into stdout: the helper drops local stderr.)
ssh_admin "id" || true
if ssh_root "true" >/dev/null 2>&1; then
    echo "PASS: sudo works for the userdb admin"
else
    echo "FAIL: sudo broken for the userdb admin (see below)" >&2
    ssh_admin "sudo -n true 2>&1" && echo SUDO_WORKS || echo SUDO_BROKEN
    ssh_admin "sudo -n -l 2>&1" || true
    exit 1
fi
ADMIN_OUT="$(ssh_admin "echo ADMIN_SSH_OK" || true)"
[[ "${ADMIN_OUT}" == "ADMIN_SSH_OK" ]] \
    || { echo "FAIL: scenario 6 — userdb admin SSH login failed" >&2; exit 1; }
echo "PASS: scenario 6 — userdb admin (key) login works"
HN="$(ssh_admin "hostname" || true)"
[[ "${HN}" == "qemu-gitops1" ]] \
    || { echo "FAIL: hostname is '${HN}', want qemu-gitops1" >&2; exit 1; }
echo "PASS: hostname converged (qemu-gitops1)"
ssh_root "getent passwd gitopsadmin" >/dev/null \
    || { echo "FAIL: userdb record invisible to nss (getent)" >&2; exit 1; }
echo "PASS: userdb record visible via nss (getent passwd)"
ssh_root "test -f /run/dxp4800/secrets/notify-gmail.env && test -f /run/dxp4800/secrets/notify-line.env" \
    || { echo "FAIL: converged notify secret missing in guest" >&2; exit 1; }
ssh_root "test \"\$(stat -c %a /run/dxp4800/secrets/notify-gmail.env)\" = 600 && test \"\$(stat -c %a /run/dxp4800/secrets/notify-line.env)\" = 600" \
    || { echo "FAIL: notify secret not 0600 in guest" >&2; exit 1; }
echo "PASS: secrets materialized 0600 from the generation"
ssh_root "systemctl is-active dxp4800-site-converge.path" >/dev/null \
    || { echo "FAIL: converge path unit not active" >&2; exit 1; }
echo "PASS: converge path unit watches the declaration"
ssh_root "systemctl is-active dxp4800-site-fetch.timer" >/dev/null \
    || { echo "FAIL: fetch timer not active" >&2; exit 1; }
echo "PASS: fetch timer active (image default schedule)"
# Timezone from the generation (alpha.14 §2): early boot aims the /run
# indirection at the declared zoneinfo, so timedatectl reports the
# declared zone even on a read-only slot — and maintenance timers
# interpret their schedules in it. Serial-only proof would be invisible
# here; SSH is up, so prove it on the live host.
TZ_NOW="$(ssh_root "timedatectl show -p Timezone --value" || true)"
[[ "${TZ_NOW}" == "Asia/Tokyo" ]] \
    || { echo "FAIL: timedatectl reports '${TZ_NOW}', want Asia/Tokyo" >&2; exit 1; }
echo "PASS: timedatectl reports the declared zone (Asia/Tokyo)"
# Boot-want execution (not just the link): the declaration-enabled
# oneshot must have RUN this boot. The journal is the execution proof
# (a wants symlink alone also passes when nothing ever started).
ssh_root "journalctl -b --no-pager -u dxp4800-smart-collect.service" > /tmp/boot1-smart.log 2>/dev/null || true
grep -q "Starting " /tmp/boot1-smart.log \
    || { echo "FAIL: boot-1 smart-collect never started (boot-want did not fire)" >&2; exit 1; }
echo "PASS: smart boot-want fired on boot 1 (journal execution proof)"

# The contract stubs were bound at boot (test-stub-bind.service, Before
# early-config/converge): podman for the pull CONTRACT (fixture digests
# are not pullable) and sops for the decrypt contract (the shipped
# /usr/bin/sops is shadowed while the shipped bytes' executability is
# proven by CI). Real binaries would fail the fixture values before any
# assertion could run. The stub files were seeded on persist pre-boot;
# prove the binds hold (re-bind deterministically if a boot raced the
# seeding — the asserts below never depend on bind persistence).
for stub in podman sops; do
    if ! ssh_root "mountpoint -q /usr/bin/${stub}" 2>/dev/null; then
        echo "WARN: stub ${stub} not bound at boot; binding now" >&2
        ssh_root "mount --bind /persist/test-stubs/${stub} /usr/bin/${stub}" \
            || { echo "FAIL: cannot bind-mount stub ${stub}" >&2; exit 1; }
    fi
done
echo "PASS: contract stubs bound (guest pulls/decrypts go through the stubs)"


# ============ scenario 9c (M-2 unattended: slot-specific panic -> fallback bless) ==
echo "==> scenario 9c: slot-specific trial panic must fall back with no hand repair"
# Slot-specific degradation (trial UKI panics pre-userspace) with SHARED
# state healthy (generation + declaration intact): counted boots consume
# tries, the loader falls back to plain slot-a, and slot-a blesses
# AUTOMATICALLY — zero repair surgery between the fault and the healthy
# SSH. Shared-broken 9/9b need surgery because no valid data exists to
# heal from (last resort, documented); slot-specific with a healthy
# fallback must never need a hand. Fault injection is stopped-disk
# surgery (test setup); recovery is product-automatic (no SSH surgery,
# no disk surgery after the fallback boot starts).
# Baseline the pre-9c sets (receipts + gate lines + serial markers).
capture_receipt_baseline /tmp/scen9c-receipts-before.log || { echo "FAIL: scenario 9c — cannot capture receipts baseline" >&2; exit 1; }
ssh_root "wc -l < /persist/dxp4800-boot-gate.jsonl 2>/dev/null || echo 0" > /tmp/scen9c-gatelines-before.log 2>/dev/null \
    || { echo "FAIL: scenario 9c — cannot capture gate baseline" >&2; exit 1; }
# NOTE: serial baselines for panics/OK/FAIL are taken AFTER the switch to
# serial4 (new file starts empty) — counts here are absolute, not deltas.
# Dispatch a real trial to slot-b (production path, file:// seed) while
# the shared generation stays HEALTHY (no wipe, no declaration break —
# unlike 9/9b). The path unit is stopped for the dispatch (default-URL
# race), then the fault is injected stopped-disk.
FAKE9C_VER="9.9.7-9c"
FAKE9C_RELEASE="v${FAKE9C_VER}"
ssh_root "systemctl stop dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 9c — cannot stop the path unit for dispatch" >&2; exit 1; }
ssh_root "sh -c 'mkdir -p /persist/test-base9c/v${FAKE9C_VER} && cp /persist/test-base-seed/v9.9.9-test/dxp4800-host_9.9.9-test.tar.gz /persist/test-base9c/v${FAKE9C_VER}/dxp4800-host_${FAKE9C_VER}.tar.gz && cd /persist/test-base9c/v${FAKE9C_VER} && sha256sum dxp4800-host_${FAKE9C_VER}.tar.gz > SHA256SUMS'" \
    || { echo "FAIL: scenario 9c — cannot seed the fake trial base in-guest" >&2; exit 1; }
ssh_root "sed -i 's/release: .*/release: ${FAKE9C_RELEASE}/' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 9c — cannot declare the fake trial release" >&2; exit 1; }
ssh_root "DXP4800_ALLOW_ENV=1 DXP4800_RELEASE_BASE_URL=file:///persist/test-base9c /usr/libexec/dxp4800/site-converge" \
    || { echo "FAIL: scenario 9c — trial base dispatch failed" >&2; exit 1; }
ssh_root "test -f /persist/dxp4800-converge/pending-base.json" \
    || { echo "FAIL: scenario 9c — trial pending-base not recorded" >&2; exit 1; }
ssh_root "ls /efi/EFI/Linux/*slot-b+*.efi >/dev/null 2>&1" \
    || { echo "FAIL: scenario 9c — no counted slot-b trial UKI after dispatch" >&2; exit 1; }
ssh_root "ls /efi/EFI/Linux/ 2>/dev/null | sort" > /tmp/scen9c-esp-dispatch.log 2>/dev/null \
    || { echo "FAIL: scenario 9c — cannot capture ESP baseline after dispatch" >&2; exit 1; }
grep -qE 'slot-b\+' /tmp/scen9c-esp-dispatch.log \
    || { echo "FAIL: scenario 9c — no counted slot-b UKI on ESP after dispatch" >&2; exit 1; }
echo "PASS: scenario 9c — counted trial dispatched to slot-b (shared generation healthy)"
# Flush the freshly deployed trial UKI out of the guest page cache before
# the SIGTERM kill below: a stopped-disk surgery that cannot see the file
# would fail the fault injection itself (not the product). update.sh does
# not fsync the ESP; the settle sleep covers the block layer.
ssh_root "sync" 2>/dev/null || true
sleep 20
# Fault injection: stopped-disk rebuild of the counted trial UKI with
# rdinit nowhere (rollback-B method: true pre-userspace panic, boot
# counting preserved via the same UKI filename + embedded .osrel).
# Shared persist/generation/declaration are untouched — only the trial
# slot's boot chain is broken (slot-specific).
kill "${QEMU_PID}" 2>/dev/null || true
wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
LOOP="$("${SUDO[@]}" losetup --show -fP "${RAW}")" || { echo "FAIL: scenario 9c — losetup re-attach failed" >&2; exit 1; }
[[ -n "${LOOP}" ]] || { echo "FAIL: scenario 9c — losetup returned empty device" >&2; exit 1; }
wait_for_part "${LOOP}p2" \
    || { echo "FAIL: scenario 9c — stopped-disk partition never appeared" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${WORK}/mnt9c" || { echo "FAIL: scenario 9c — cannot mkdir ${WORK}/mnt9c" >&2; exit 1; }
"${SUDO[@]}" mount "${LOOP}p2" "${WORK}/mnt9c" \
    || { echo "FAIL: scenario 9c — cannot mount the stopped disk" >&2; exit 1; }
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt9c/@slot-b" ro false 2>/dev/null || true
_PANIC_KERNEL="$(echo "${WORK}/mnt9c"/@slot-b/boot/vmlinuz-*)"
[[ -f "${_PANIC_KERNEL}" ]] || { echo "FAIL: scenario 9c — no kernel in @slot-b for panic rebuild" >&2; exit 1; }
_PANIC_INITRD="$(echo "${WORK}/mnt9c"/@slot-b/boot/initrd.img-*)"
[[ -f "${_PANIC_INITRD}" ]] || { echo "FAIL: scenario 9c — no initrd in @slot-b for panic rebuild" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${WORK}/esp9c"
"${SUDO[@]}" mount "${LOOP}p1" "${WORK}/esp9c" \
    || { echo "FAIL: scenario 9c — cannot mount ESP for panic rebuild" >&2; exit 1; }
_PANIC_TARGETS=( "${WORK}/esp9c"/EFI/Linux/dxp4800-*-slot-b+*.efi )
[[ -e "${_PANIC_TARGETS[0]}" ]] || { echo "FAIL: scenario 9c — no counted slot-b UKI on ESP for panic rebuild" >&2; exit 1; }
[[ "${#_PANIC_TARGETS[@]}" -eq 1 ]] || { echo "FAIL: scenario 9c — expected exactly one counted slot-b UKI, found ${#_PANIC_TARGETS[@]}" >&2; exit 1; }
command -v objcopy >/dev/null 2>&1 || { echo "FAIL: scenario 9c — objcopy missing for panic rebuild" >&2; exit 1; }
command -v ukify >/dev/null 2>&1 || { echo "FAIL: scenario 9c — ukify missing for panic rebuild" >&2; exit 1; }
"${SUDO[@]}" objcopy --dump-section ".osrel=${WORK}/slot9c.osrel" "${_PANIC_TARGETS[0]}" "${WORK}/slot9c-objcopy.tmp" \
    || { echo "FAIL: scenario 9c — cannot read .osrel from the trial UKI" >&2; exit 1; }
"${SUDO[@]}" chmod 644 "${WORK}/slot9c.osrel" || true
tr -d '\0' < "${WORK}/slot9c.osrel" > "${WORK}/slot9c.osrel.clean"
mv "${WORK}/slot9c.osrel.clean" "${WORK}/slot9c.osrel"
[[ -s "${WORK}/slot9c.osrel" ]] || { echo "FAIL: scenario 9c — extracted os-release is empty" >&2; exit 1; }
_PANIC_CMDLINE="root=LABEL=dxp4800-root rootflags=subvol=@slot-b,degraded ro console=tty0 console=ttyS0,115200n8 panic=5 rdinit=/does-not-exist"
"${SUDO[@]}" ukify build --linux="${_PANIC_KERNEL}" --initrd="${_PANIC_INITRD}" --cmdline="${_PANIC_CMDLINE}" \
    --os-release="@${WORK}/slot9c.osrel" --output="${WORK}/slot9c-panic.efi" \
    || { echo "FAIL: scenario 9c — ukify panic rebuild failed" >&2; exit 1; }
[[ -s "${WORK}/slot9c-panic.efi" ]] || { echo "FAIL: scenario 9c — rebuilt panic UKI is empty" >&2; exit 1; }
"${SUDO[@]}" cp "${WORK}/slot9c-panic.efi" "${_PANIC_TARGETS[0]}" \
    || { echo "FAIL: scenario 9c — cannot overwrite the trial UKI with the panic build" >&2; exit 1; }
echo "PASS: scenario 9c — trial UKI rebuilt with rdinit nowhere (slot-specific panic injected, shared state untouched)"
"${SUDO[@]}" umount "${WORK}/esp9c" 2>/dev/null || { echo "FAIL: scenario 9c — cannot unmount ESP" >&2; exit 1; }
"${SUDO[@]}" rmdir "${WORK}/esp9c" 2>/dev/null || true
"${SUDO[@]}" btrfs property set -ts "${WORK}/mnt9c/@slot-b" ro true 2>/dev/null || true
"${SUDO[@]}" umount "${WORK}/mnt9c" 2>/dev/null \
    || { echo "FAIL: scenario 9c — cannot unmount the fixed disk" >&2; exit 1; }
"${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
LOOP=""
# Boot the panicking trial: NO repair surgery from here — the product
# must fall back and bless by itself. A new serial file keeps markers
# unambiguous.
SERIAL_LOG="${WORK}/serial2.log"
# shellcheck disable=SC2086
qemu-system-x86_64 \
    -machine q35 -m 2048 -cpu max ${KVM_ARGS[@]+"${KVM_ARGS[@]}"} \
    -drive "if=pflash,format=raw,readonly=on,file=${CODE}" \
    -drive "if=pflash,format=raw,file=${WORK}/OVMF_VARS.fd" \
    -drive "file=${RAW},format=raw,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSHPORT}-:22,hostfwd=tcp:127.0.0.1:${SSHPORT2}-:2222" \
    -device virtio-net-pci,netdev=net0 \
    -nographic -serial "file:${SERIAL_LOG}" &
QEMU_PID=$!
# Guest-driven loop: tries=3 panics (panic=5 reboots), then the loader
# exhausts the counter and falls back to plain slot-a — which boots
# HEALTHY (shared generation intact) with no hand. Bounded at 15min.
PANIC9C_BY=$((SECONDS + 900))
while true; do
    _PANICS_NOW="$(grep -c "Kernel panic" "${SERIAL_LOG}" 2>/dev/null || true)"
    _OK_NOW="$(grep -cF "${MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
    _FAIL9C_NOW="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
    if [[ "${_PANICS_NOW}" -ge 3 && "${_OK_NOW}" -ge 1 && "${_FAIL9C_NOW}" -eq 0 ]]; then
        break
    fi
    if (( SECONDS >= PANIC9C_BY )); then
        echo "FAIL: scenario 9c — panic->fallback->healthy loop never completed (panics=${_PANICS_NOW} ok=${_OK_NOW} fail=${_FAIL9C_NOW})" >&2
        exit 1
    fi
    kill -0 "${QEMU_PID}" 2>/dev/null || { echo "FAIL: scenario 9c — qemu died mid-scenario" >&2; exit 1; }
    sleep "${POLL}"
done
echo "PASS: scenario 9c — ${TRIES:-3} slot-specific panics consumed tries, fallback booted healthy (guest-driven, no hand repair)"
# Fallback proof WITHOUT any repair surgery: SSH is up (keys from the
# healthy shared generation), gate OK (not FAIL), and the trial counter
# stands exhausted on the ESP. The pending 9c record must have been
# rejected (gate fallback, no retry) — not left pending forever.
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
echo "PASS: scenario 9c — fallback slot healthy with no repair surgery (SSH up, unattended)"
# Generation-consumption proof for this standalone setup (seed enables
# smart with on_boot; iscsi is a main-loop scenario, not staged here):
# the declaration smart timer must be live from the replayed generation.
ssh_root "systemctl is-active dxp4800-smart-collect.timer >/dev/null" \
    || { echo "FAIL: scenario 9c — smart timer not live on the fallback (shared generation not consumed?)" >&2; exit 1; }
echo "PASS: scenario 9c — declaration timer live on the fallback (shared generation consumed)"
# Item-4 proof strengthening (2026-12-12 review): the serial
# panic->OK loop above proves the fallback happened; these asserts prove
# WHAT the product recorded about it, all baseline-diffed beyond the
# pre-9c capture (never re-counted leftovers).
# (a) ESP: the trial counter stands exhausted (+0-3, default tries=3)
# and the plain slot-a entry is intact (the fallback target) — and the
# counted name MOVED from the dispatch baseline, so tries were consumed
# by this loop, not pre-seeded.
ssh_root "ls /efi/EFI/Linux/ 2>/dev/null | sort" > /tmp/scen9c-esp-after.log 2>/dev/null \
    || { echo "FAIL: scenario 9c — cannot read ESP on the fallback" >&2; exit 1; }
if grep -qE 'slot-b\+0-3\.efi' /tmp/scen9c-esp-after.log; then
    echo "PASS: scenario 9c — trial counter exhausted on the ESP (+0-3, all tries consumed)"
else
    echo "FAIL: scenario 9c — no exhausted slot-b counter on the ESP (files: $(tr '\n' ' ' < /tmp/scen9c-esp-after.log))" >&2
    exit 1
fi
if grep -qE 'slot-a\.efi$' /tmp/scen9c-esp-after.log; then
    echo "PASS: scenario 9c — plain slot-a entry intact (fallback target present)"
else
    echo "FAIL: scenario 9c — plain slot-a entry missing from the ESP" >&2
    exit 1
fi
if diff <(grep -oE 'slot-b[^ ]*\.efi' /tmp/scen9c-esp-dispatch.log | sort) \
        <(grep -oE 'slot-b[^ ]*\.efi' /tmp/scen9c-esp-after.log | sort) >/dev/null 2>&1; then
    echo "FAIL: scenario 9c — slot-b UKI name unchanged since dispatch (tries never consumed?)" >&2
    exit 1
fi
echo "PASS: scenario 9c — slot-b counter moved since dispatch (tries consumed by the loop)"
# (b) Rejected, not pending forever: the fallback boot's automatic
# converge (boot-time service, no hands) must have recorded the consumed
# trial as rejected — and must NOT retry it while the declaration still
# wants it. Bounded wait: the converge may still be running when SSH
# comes up.
REJ9C_BY=$((SECONDS + 300))
while true; do
    if ssh_root "test -f /persist/dxp4800-converge/rejected-base.json" 2>/dev/null; then break; fi
    (( SECONDS >= REJ9C_BY )) && { echo "FAIL: scenario 9c — consumed trial never recorded rejected (pending left forever?)" >&2; exit 1; }
    sleep "${POLL}"
done
REJ9C_REL="$(ssh_root "cat /persist/dxp4800-converge/rejected-base.json" | python3 -c "import sys, json; print(json.load(sys.stdin).get('release',''))")"
[[ "${REJ9C_REL}" == "${FAKE9C_RELEASE}" ]] \
    || { echo "FAIL: scenario 9c — rejected release is '${REJ9C_REL}', want ${FAKE9C_RELEASE}" >&2; exit 1; }
ssh_root "test ! -f /persist/dxp4800-converge/pending-base.json" \
    || { echo "FAIL: scenario 9c — pending-base still present after rejection (would retry forever)" >&2; exit 1; }
echo "PASS: scenario 9c — consumed trial recorded rejected (${REJ9C_REL}), not pending, no retry"
# (c) Gate: the log grew beyond the pre-9c baseline with a slot-a
# uncounted PASS (fallback gate OK — the healthy proof). The three
# panics are pre-userspace (rdinit nowhere): boot-complete never runs
# there, so they leave no gate record by design — the serial Kernel
# panic lines above are their proof, and no FAIL may follow the
# fallback (a gate FAIL on slot-a would mean the fallback is sick).
GATE9C_AFTER="$(ssh_root "wc -l < /persist/dxp4800-boot-gate.jsonl 2>/dev/null || echo 0" || true)"
GATE9C_BEFORE="$(cat /tmp/scen9c-gatelines-before.log 2>/dev/null || echo 0)"
[[ "${GATE9C_BEFORE}" =~ ^[0-9]+$ ]] || { echo "FAIL: scenario 9c — gate baseline unreadable (${GATE9C_BEFORE})" >&2; exit 1; }
[[ "${GATE9C_AFTER}" -gt "${GATE9C_BEFORE}" ]] \
    || { echo "FAIL: scenario 9c — gate log did not grow beyond baseline (${GATE9C_BEFORE} -> ${GATE9C_AFTER})" >&2; exit 1; }
ssh_root "cat /persist/dxp4800-boot-gate.jsonl" | python3 -c "import json, sys
base = ${GATE9C_BEFORE}
lines = sys.stdin.read().splitlines()
new = [json.loads(l) for l in lines[base:] if l.strip()]
passes = [r for r in new if r.get('result') == 'pass']
ok = [r for r in passes if r.get('slot') == 'a' and not r.get('counted')]
fails = [r for r in new if r.get('result') == 'fail']
print('GATE-9C-NEW total:', len(new), 'passes:', len(passes), 'slot-a-uncounted-pass:', len(ok), 'fails:', len(fails))
assert new, 'no gate records beyond baseline'
assert ok, 'no slot-a uncounted pass beyond baseline (fallback gate OK unproven)'
assert not fails, 'gate FAIL after fallback: %s' % (fails,)"
(( PIPESTATUS[0] == 0 && PIPESTATUS[1] == 0 )) \
    || { echo "FAIL: scenario 9c — no slot-a gate-OK pass beyond baseline (fallback health unproven)" >&2; exit 1; }
echo "PASS: scenario 9c — gate log grew with a slot-a uncounted pass beyond baseline (fallback gate OK)"
# Teardown (test hygiene, NOT recovery — recovery already proven above
# by SSH-up with zero surgery): restore SITE_RELEASE, clean the panic
# trial UKI + seed, converge healthy.
# Baseline BEFORE the edit: the path unit can fire immediately when the
# release line is restored, so a post-start baseline races the receipt.
BASE_9C_TEARDOWN="/tmp/scen9c-teardown-receipts-before.log"
capture_receipt_baseline "${BASE_9C_TEARDOWN}" || exit 1
ssh_root "sed -i 's/release: .*/release: ${SITE_RELEASE}/' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 9c — cannot restore SITE_RELEASE" >&2; exit 1; }
ssh_root "rm -rf /persist/test-base9c" 2>/dev/null || true
ssh_root "rm -f /efi/EFI/Linux/*slot-b*.efi" 2>/dev/null || true
ssh_root "systemctl start dxp4800-site-converge.path" 2>/dev/null || true
wait_mutating_receipt "${BASE_9C_TEARDOWN}" 180 || exit 1
echo "PASS: scenario 9c — teardown converged healthy (trial cleaned, SITE_RELEASE restored)"

echo ""
echo "ALL GITOPS-9C SCENARIOS PASSED (slot-specific panic -> fallback bless, no hand repair)"
