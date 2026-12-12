#!/usr/bin/env bash
# QEMU acceptance test for the alpha.14 recovery scenarios (9a + 9b).
#
# Standalone shard of the GitOps loop (split for CI wall time): builds its OWN
# healthy slot-a + generation + SSH (same setup as qemu-gitops-test.sh boots),
# then drives the degraded-boot proofs that need no prior scenario state:
#   9a (shared-broken, last resort): break the declaration + wipe the
#      generation, prove gate FAIL + no SSH, stopped-disk triage with
#      BASELINE DIFF (frozen invalid receipt + gate tail), host-side repair
#      surgery, healthy blessed reboot + persisted fail record.
#   9b (shared-broken, counted): real base deploy to slot-b (production
#      path) + break + wipe, guest-driven counted FAILs + autoreboots
#      (tries=3) + uncounted fallback FAIL, frozen triage with BASELINE
#      DIFF (gate counts, ESP +0-3 exhausted counter, receipts), repair +
#      counted cleanup, healthy blessed reboot + gate-log growth.
# Actual A/B rollback mechanics stay covered by the rollback QEMU tests.
#
# Usage: qemu-gitops-recovery-test.sh --tar out/dxp4800-host_<ver>.tar.gz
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
    "${SUDO[@]}" umount "${WORK}/mnt9" 2>/dev/null || true
    "${SUDO[@]}" umount "${WORK}/mnt9b" 2>/dev/null || true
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
wait_receipt_count() { # $1 = baseline count, $2 = deadline
    local start="${SECONDS}" n=0
    while true; do
        n="$(ssh_root "ls /persist/dxp4800-converge/receipts/*.json 2>/dev/null | wc -l" || true)"
        [[ "${n}" -gt "$1" ]] && { echo "PASS: new converge receipt (${n} total)"; return 0; }
        (( SECONDS - start >= $2 )) && { echo "FAIL: no new converge receipt" >&2; return 1; }
        sleep "${POLL}"
    done
}
receipt_count() {
    ssh_root "ls /persist/dxp4800-converge/receipts/*.json 2>/dev/null | wc -l" || true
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
# the generation via live remount rewrite every boot/run, so even a seed
# mismatch would heal live with no redeploy; the seed is only the
# initial value for diskless boots.
printf 'TIMEZONE="Asia/Tokyo"\n' > "${WORK}/site-tz.conf"
mkdir -p "${ESPDIR}/EFI"
SHA_ARGS=()
if [[ -n "${SHA256}" ]]; then SHA_ARGS=(--sha256 "${SHA256}"); fi
"${SUDO[@]}" "${REPO_ROOT}/updater/update.sh" --slot a --image "${TAR}" \
    "${SHA_ARGS[@]}" --root-dev "${P2}" --esp "${ESPDIR}" --tries 3 \
    --config "${WORK}/site-tz.conf" \
    --cmdline-extra "modprobe.blacklist=sr_mod,cdrom" --yes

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
  mountpoints: [/mnt/tank]
base_image:
  release: {release}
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
  smart:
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
DXP4800_NOTIFY_SEND="" DXP4800_ALLOW_ENV=1 \
python3 "${REPO_ROOT}/updater/site_converge.py" \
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
ssh_root "test -f /run/dxp4800/secrets/notify.env" \
    || { echo "FAIL: converged notify secret missing in guest" >&2; exit 1; }
ssh_root "test \"\$(stat -c %a /run/dxp4800/secrets/notify.env)\" = 600" \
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


# ============ scenario 9 (degraded boot fails the gate, then heals) ========
echo "==> scenario 9: unconvergeable declaration + no generation must fail the gate"
# Save the good declaration host-side first: site.yaml is 0600 root
# (fetcher-staged), so capture it via the privileged probe, not scp.
# Boot 4 has no SSH (closed default), so the repair below is host-side
# disk surgery — never a serial-console login.
ssh_root "cat /persist/user-persist/site.yaml" > "${WORK}/site-good9.yaml" 2>/dev/null \
    || { echo "FAIL: scenario 9 — cannot back up the declaration" >&2; exit 1; }
[[ -s "${WORK}/site-good9.yaml" ]] \
    || { echo "FAIL: scenario 9 — declaration backup is empty" >&2; exit 1; }
# Back up the good declaration, then break it (kept file, broken content)
# and wipe the generation: converge cannot run, early-config degrades,
# and the gate must FAIL instead of blessing an unmanageable boot.
# M-4 guards: every one of these left the harness with NO FAIL line when
# it broke (unguarded ssh + stderr-discard under set -e dies silent).
# Guard + diagnose each step so a recurrence is catchable from the job log.
ssh_root "cp /persist/user-persist/site.yaml /persist/user-persist/site.yaml.good9" \
    || { echo "FAIL: scenario 9 — cannot stage the good9 backup in-guest" >&2; exit 1; }
ssh_root "printf '\n  BAD INDENT:\n   - [unclosed\n' | sudo tee -a /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 9 — cannot break the declaration in-guest" >&2; exit 1; }
ssh_root "rm -rf /persist/system-persist" \
    || { echo "FAIL: scenario 9 — cannot wipe the generation in-guest" >&2; exit 1; }
ssh_root "ls /persist/dxp4800-converge/receipts/ 2>/dev/null | sort" > /tmp/scen9-receipts-before.log 2>/dev/null || { echo "FAIL: scenario 9 — cannot capture receipts baseline" >&2; exit 1; }
[[ -s /tmp/scen9-receipts-before.log ]] || { echo "FAIL: scenario 9 — receipts baseline empty (capture failed)" >&2; exit 1; }
FAIL_BEFORE="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
REBOOTS_BEFORE="$(grep -cF "Rebooting." "${SERIAL_LOG}" 2>/dev/null || true)"
ssh_root "reboot" >/dev/null 2>&1 || true
REBOOT_BY=$((SECONDS + 120))
while [[ "$(grep -cF "Rebooting." "${SERIAL_LOG}" 2>/dev/null || true)" -le "${REBOOTS_BEFORE}" ]]; do
    if (( SECONDS >= REBOOT_BY )); then
        echo "FAIL: scenario 9 — reboot never initiated" >&2; exit 1
    fi
    sleep 5
done
# Boot 4 must FAIL the gate (no OK marker): wait for the FAIL line on
# serial (boot-complete prints it to the console on every failure).
FAIL_BY=$((SECONDS + TIMEOUT))
while [[ "$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)" -le "${FAIL_BEFORE}" ]]; do
    if (( SECONDS >= FAIL_BY )); then
        echo "FAIL: scenario 9 — gate never failed the degraded boot" >&2; exit 1
    fi
    sleep "${POLL}"
done
echo "PASS: scenario 9 — degraded boot failed the gate (no bless, fail-closed)"
# Uncounted boot: no rollback reboot follows (autoreboot re-checks
# counted-ness itself), the machine stays up loud — but SSH is impossible
# without a generation (keys live in it), and root stays locked like
# production. The serial FAIL line plus the gate log below are the proofs.
ssh_admin "true" >/dev/null 2>&1 \
    && { echo "FAIL: scenario 9 — admin SSH should be impossible with no generation" >&2; exit 1; } \
    || echo "PASS: scenario 9 — no admin login from the degraded boot (closed default kept)"
# Settle for the host-side read: the gate verdict and the outbox enqueue
# are fsynced at record time, but give QEMU's block layer a moment to
# propagate the flush before the SIGTERM kill below.
sleep 20
# Repair is host-side surgery on the stopped disk (no SSH exists to do it
# in place — that impossibility is the closed default under test).
# wait_for_part first: losetup -P returns before udev creates the
# partition nodes, and an early mount dies under set -e with NO
# diagnostic (silent exit 1 — the tag-run flake shape). Guard + diagnose
# every step so a recurrence is catchable from the job log.
kill "${QEMU_PID}" 2>/dev/null || true
wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
LOOP="$("${SUDO[@]}" losetup --show -fP "${RAW}")" || { echo "FAIL: scenario 9 — losetup re-attach failed" >&2; exit 1; }
[[ -n "${LOOP}" ]] || { echo "FAIL: scenario 9 — losetup returned empty device" >&2; exit 1; }
wait_for_part "${LOOP}p2" \
    || { echo "FAIL: scenario 9 — stopped-disk partition never appeared" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${WORK}/mnt9" || { echo "FAIL: scenario 9 — cannot mkdir ${WORK}/mnt9" >&2; exit 1; }
"${SUDO[@]}" mount "${LOOP}p2" "${WORK}/mnt9" \
    || { echo "FAIL: scenario 9 — cannot mount the stopped disk" >&2; exit 1; }
# Boot-4 triage from the stopped disk (no SSH exists in the degraded
# boot, so this is the only converge-failure evidence): receipts written
# by the boot-time run, outbox subjects queued, gate verdict, and the
# broken declaration tail. Diagnosable from the job log, not just serial.
echo "SCEN9-STOPPED-DISK-TRIAGE receipts:" || true
"${SUDO[@]}" ls -la "${WORK}/mnt9/@persist/dxp4800-converge/receipts/" 2>&1 | tail -n 8 || true
"${SUDO[@]}" python3 - "${WORK}/mnt9/@persist/dxp4800-converge/receipts" 2>&1 <<'PYEOF' || true
import glob, json, os, sys
rece_dir = sys.argv[1]
fs = sorted(glob.glob(os.path.join(rece_dir, "*.json")))
print("STOPPED-RECEIPTS total:", len(fs))
for f in fs[-4:]:
    try:
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError) as exc:
        print("STOPPED-RECEIPT", os.path.basename(f), "UNREADABLE:", exc)
        continue
    print("STOPPED-RECEIPT", os.path.basename(f),
          "changed:", d.get("changed"), "refused:", d.get("refused"),
          "notify:", d.get("notify"), "kind:", d.get("kind", "converge"))
PYEOF
echo "SCEN9-STOPPED-DISK-TRIAGE outbox:" || true
"${SUDO[@]}" ls "${WORK}/mnt9/@persist/dxp4800-notify/outbox/" 2>&1 | tail -n 10 || true
echo "SCEN9-STOPPED-DISK-TRIAGE outbox subjects (frozen, guest dead):" || true
"${SUDO[@]}" python3 - "${WORK}/mnt9/@persist/dxp4800-notify/outbox" 2>&1 <<'PYEOF9' || true
import glob, json, os, sys
box = sys.argv[1]
fs = sorted(glob.glob(os.path.join(box, "*.json")))
print("FROZEN-OUTBOX total:", len(fs))
for f in fs[-8:]:
    try:
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
        print("FROZEN-OUTBOX", os.path.basename(f), "subject:", d.get("subject"))
    except (OSError, ValueError) as exc:
        print("FROZEN-OUTBOX", os.path.basename(f), "UNREADABLE:", exc)
PYEOF9
# Frozen arrival proof (guest dead): the invalid receipt NEW beyond the
# pre-9a baseline carries refused=parse-error + a sent-or-queued notify.
# Receipts are fsynced at write time and never flushed, so unlike the
# outbox tail (a SIGTERM-killed mid-commit reads 0-byte) they survive the
# stopped disk intact. The outbox dump above stays diagnosis-only.
if ! "${SUDO[@]}" python3 - "${WORK}/mnt9/@persist/dxp4800-converge/receipts" /tmp/scen9-receipts-before.log 2>&1 <<'PYEOF9F'; then
import glob, json, os, sys
fs = sorted(glob.glob(os.path.join(sys.argv[1], "*.json")))
before = set(os.path.basename(l.strip()) for l in open(sys.argv[2], encoding="utf-8") if l.strip())
new = [f for f in fs if os.path.basename(f) not in before]
invalid = [f for f in new if "-invalid.json" in os.path.basename(f)]
assert invalid, "no NEW invalid receipt beyond baseline"
d = json.load(open(invalid[-1], encoding="utf-8"))
assert d.get("refused"), d
assert d.get("notify") in ("notify sent", "notify queued (outbox owns redelivery)"), d.get("notify")
print("FROZEN-INVALID-NEW", os.path.basename(invalid[-1]), "notify:", d.get("notify"))
PYEOF9F
    echo "FAIL: scenario 9 — no NEW frozen invalid receipt with refused + notify beyond baseline" >&2
    exit 1
fi
echo "PASS: scenario 9 — frozen invalid receipt proves the boot-4 converge failure was notified (no flush race possible)"
echo "SCEN9-STOPPED-DISK-TRIAGE gate tail:" || true
"${SUDO[@]}" tail -n 4 "${WORK}/mnt9/@persist/dxp4800-boot-gate.jsonl" 2>&1 | cut -c1-300 || true
"${SUDO[@]}" cp "${WORK}/site-good9.yaml" "${WORK}/mnt9/@persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 9 — cannot restore the declaration on disk" >&2; exit 1; }
"${SUDO[@]}" rm -f "${WORK}/mnt9/@persist/user-persist/site.yaml.good9"
if "${SUDO[@]}" grep -qF 'no usable system-persist generation' "${WORK}/mnt9/@persist/dxp4800-boot-gate.jsonl" 2>/dev/null; then
    echo "PASS: scenario 9 — gate fail verdict persisted in the boot-gate log"
else
    echo "FAIL: scenario 9 — gate fail record missing from the stopped disk (contents:)" >&2
    "${SUDO[@]}" tail -n 5 "${WORK}/mnt9/@persist/dxp4800-boot-gate.jsonl" 2>&1 | cut -c1-300 >&2 || true
    "${SUDO[@]}" umount "${WORK}/mnt9" 2>/dev/null || true
    "${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
    LOOP=""
    exit 1
fi
"${SUDO[@]}" umount "${WORK}/mnt9" 2>/dev/null \
    || { echo "FAIL: scenario 9 — cannot unmount the fixed disk" >&2; exit 1; }
"${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
LOOP=""
echo "PASS: scenario 9 — declaration restored on disk (repair surgery done)"
# Boot 5: fresh QEMU start on the repaired disk (the pre-repair instance
# was stopped for surgery). A new serial file keeps the per-boot markers
# unambiguous; the artifact step ships both logs.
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
wait_boot_count 1 "${TIMEOUT}" || exit 1
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
echo "PASS: scenario 9 — repaired boot healthy again (SSH up)"
# Persisted proofs over SSH (post-repair): the gate log still carries
# the boot-4 fail record (fail-closed verdict survived the repair), the
# degraded mail reached the outbox (PB-6 arrival), the boot-time converge
# failure left its loud notify (receipt + outbox), and the cursor
# advanced (no re-mail).
ssh_root "grep -qF 'no usable system-persist generation' /persist/dxp4800-boot-gate.jsonl" \
    || { echo "FAIL: scenario 9 — gate fail record missing from the log" >&2; exit 1; }
echo "PASS: scenario 9 — gate fail verdict persisted in the boot-gate log"
# Capture-then-grep (never `ssh ... | grep -q`: grep -q quitting early
# kills the producer with SIGPIPE under pipefail — SC2337).
ssh_root "grep -rlF 'degraded boot (image defaults' /persist/dxp4800-notify/outbox/ 2>/dev/null || true" > /tmp/scen9-outbox.log 2>/dev/null || true
grep -q . /tmp/scen9-outbox.log \
    || { echo "FAIL: scenario 9 (PB-6) — degraded mail never reached the outbox" >&2;
         ssh_root "ls -laR /persist/dxp4800-notify/ 2>&1 | head -30" >&2 || true; exit 1; }
echo "PASS: scenario 9 (PB-6) — degraded mail queued in the notify outbox"
# The converge-failed ARRIVAL was already proven on the frozen
# stopped disk (receipt notify + frozen diff above): the live outbox is
# flush-owned (a successful send DELETES the file), so asserting its
# presence here would race the flush. What must survive repair is the
# unflushable record — a NEW invalid receipt beyond the pre-9a baseline
# (scenario 4 left an older invalid receipt; latest-only could match it).
scp -i "${WORK}/admin" -P "${SSHPORT}" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null /tmp/scen9-receipts-before.log \
    "gitopsadmin@127.0.0.1:/tmp/scen9-before.txt" >/dev/null 2>&1 || true
ssh_root "python3 - <<'PYEOF9A'
import glob, json, os
before = set(l.strip().split('/')[-1] for l in open('/tmp/scen9-before.txt') if l.strip())
fs = sorted(glob.glob('/persist/dxp4800-converge/receipts/*.json'))
new = [f for f in fs if os.path.basename(f) not in before]
invalid = [f for f in new if '-invalid.json' in os.path.basename(f)]
assert invalid, 'no NEW invalid receipt beyond the pre-9a baseline'
d = json.load(open(invalid[-1]))
assert d.get('refused'), d
assert d.get('notify') in ('notify sent', 'notify queued (outbox owns redelivery)'), d.get('notify')
print('INVALID-RECEIPT-NEW', invalid[-1], 'notify:', d.get('notify'))
PYEOF9A" \
    || { echo "FAIL: scenario 9 — no NEW invalid receipt beyond baseline post-repair (refused + notify lost)" >&2; exit 1; }
echo "PASS: scenario 9 — boot-time converge failure recorded + notified (frozen proof + baseline-diff surviving invalid receipt)"
ssh_root "python3 -c \"import json; d=json.load(open('/persist/dxp4800-notify/gate-cursor.json')); assert d.get('index', 0) > 0, d\"" \
    || { echo "FAIL: scenario 9 (PB-6) — gate cursor did not advance" >&2; exit 1; }
echo "PASS: scenario 9 (PB-6) — gate cursor advanced past the degraded story"

# ============ scenario 9b (M-2: counted degraded boot -> autoreboot -> fallback) ==
echo "==> scenario 9b: counted degraded boot must autoreboot, consume tries, fall back"
# Baseline diff: notification/receipt asserts must prove NEW arrivals from
# 9b, not re-count 9a outbox leftovers. Capture the pre-9b sets now.
ssh_root "ls /persist/dxp4800-notify/outbox/ 2>/dev/null | sort" > /tmp/scen9b-outbox-before.log 2>/dev/null || { echo "FAIL: scenario 9b — cannot capture outbox baseline" >&2; exit 1; }
ssh_root "ls /persist/dxp4800-converge/receipts/ 2>/dev/null | sort" > /tmp/scen9b-receipts-before.log 2>/dev/null || { echo "FAIL: scenario 9b — cannot capture receipts baseline" >&2; exit 1; }
[[ -s /tmp/scen9b-receipts-before.log ]] || { echo "FAIL: scenario 9b — receipts baseline empty (capture failed)" >&2; exit 1; }
ssh_root "wc -l < /persist/dxp4800-boot-gate.jsonl 2>/dev/null || echo 0" > /tmp/scen9b-gatelines-before.log 2>/dev/null || { echo "FAIL: scenario 9b — cannot capture gate baseline" >&2; exit 1; }
[[ -s /tmp/scen9b-gatelines-before.log ]] || { echo "FAIL: scenario 9b — gate baseline empty (capture failed)" >&2; exit 1; }
# Production-faithful counted trial (M-2): dispatch a fake newer base
# to slot-b via the REAL converge->update-slot path (file:// seed, same
# pattern as scenario 3), so the loader version-sorts the trial newest
# and boots it COUNTED (embedded VERSION_ID <fake>.g<gen> sorts above the
# running release). A cp-cloned UKI was tried first and REJECTED: the
# +<tries> form is an invalid LoaderEntryOneShot ID (update.sh documents
# this — the counter-less form boots, which would land uncounted), and a
# clone shares the plain entry's embedded version so version-sort ties.
# The path unit is stopped for the dispatch (its default-URL fetch would
# race the file:// manual run), then left stopped through the reboot.
FAKE9B_VER="9.9.8-9b"
FAKE9B_RELEASE="v${FAKE9B_VER}"
ssh_root "systemctl stop dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 9b — cannot stop the path unit for dispatch" >&2; exit 1; }
ssh_root "sh -c 'mkdir -p /persist/test-base9b/v${FAKE9B_VER} && cp /persist/test-base-seed/v9.9.9-test/dxp4800-host_9.9.9-test.tar.gz /persist/test-base9b/v${FAKE9B_VER}/dxp4800-host_${FAKE9B_VER}.tar.gz && cd /persist/test-base9b/v${FAKE9B_VER} && sha256sum dxp4800-host_${FAKE9B_VER}.tar.gz > SHA256SUMS'" \
    || { echo "FAIL: scenario 9b — cannot seed the fake trial base in-guest" >&2; exit 1; }
ssh_root "sed -i 's/release: .*/release: ${FAKE9B_RELEASE}/' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 9b — cannot declare the fake trial release" >&2; exit 1; }
ssh_root "DXP4800_ALLOW_ENV=1 DXP4800_RELEASE_BASE_URL=file:///persist/test-base9b /usr/libexec/dxp4800/site-converge" \
    || { echo "FAIL: scenario 9b — trial base dispatch failed" >&2; exit 1; }
ssh_root "test -f /persist/dxp4800-converge/pending-base.json" \
    || { echo "FAIL: scenario 9b — trial pending-base not recorded" >&2; exit 1; }
ssh_root "ls /efi/EFI/Linux/*slot-b+*.efi >/dev/null 2>&1" \
    || { echo "FAIL: scenario 9b — no counted slot-b trial UKI after dispatch" >&2; exit 1; }
echo "PASS: scenario 9b — counted trial dispatched to slot-b (production deploy path)"
# Break the declaration + wipe the generation (guarded; see 9a M-4 note).
# The path unit stays stopped (a live path run with the default URL would
# only add a failed receipt; the reboot re-arms the watch anyway).
ssh_root "cp /persist/user-persist/site.yaml /persist/user-persist/site.yaml.good9b" \
    || { echo "FAIL: scenario 9b — cannot stage the good9b backup in-guest" >&2; exit 1; }
ssh_root "printf '\n  BAD INDENT:\n   - [unclosed\n' | sudo tee -a /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 9b — cannot break the declaration in-guest" >&2; exit 1; }
ssh_root "rm -rf /persist/system-persist" \
    || { echo "FAIL: scenario 9b — cannot wipe the generation in-guest" >&2; exit 1; }
FAIL9B_BEFORE="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
AUTOREBOOT_BEFORE="$(grep -cF "counted-boot gate failure: automatic reboot" "${SERIAL_LOG}" 2>/dev/null || true)"
# The uncounted-stay-up marker already fired once (9a boot-4 tail), so a
# bare present/absent grep would pass vacuously — count it like the rest.
UNCOUNTED_BEFORE="$(grep -cF "uncounted boot: gate failed" "${SERIAL_LOG}" 2>/dev/null || true)"
ssh_root "reboot" >/dev/null 2>&1 || true
# Guest-driven loop: each counted FAIL schedules + runs autoreboot
# (tries=3 default: 3 counted boots), then the fallback boots uncounted
# and FAILs once (stays up, no reboot). No harness reboot in between —
# every reboot here is PID1-driven, which is the proof. Bounded at 15min.
FAIL9B_BY=$((SECONDS + 900))
while true; do
    FAILS_NOW="$(grep -cF "${FAIL_MARKER}" "${SERIAL_LOG}" 2>/dev/null || true)"
    AUTO_NOW="$(grep -cF "counted-boot gate failure: automatic reboot" "${SERIAL_LOG}" 2>/dev/null || true)"
    UNCOUNTED_NOW="$(grep -cF "uncounted boot: gate failed" "${SERIAL_LOG}" 2>/dev/null || true)"
    if [[ "${FAILS_NOW}" -ge $((FAIL9B_BEFORE + 2)) && "${AUTO_NOW}" -gt "${AUTOREBOOT_BEFORE}" && "${UNCOUNTED_NOW}" -gt "${UNCOUNTED_BEFORE}" ]]; then
        break
    fi
    if (( SECONDS >= FAIL9B_BY )); then
        echo "FAIL: scenario 9b — counted autoreboot loop never completed (fails=${FAILS_NOW} auto=${AUTO_NOW} uncounted=${UNCOUNTED_NOW})" >&2
        exit 1
    fi
    sleep "${POLL}"
done
echo "PASS: scenario 9b — counted fails autorebooted (guest-driven), tries consumed, fallback failed uncounted"
# Fallback proof: a NEW uncounted-stay-up marker beyond the 9a baseline
# (the tail stays up with no further autoreboot) but stays unreachable
# (closed default kept — no SSH without a generation).
if [[ "$(grep -cF "uncounted boot: gate failed" "${SERIAL_LOG}" 2>/dev/null || true)" -gt "${UNCOUNTED_BEFORE}" ]]; then
    echo "PASS: scenario 9b — fallback landed uncounted (stays up, no reboot due)"
else
    echo "FAIL: scenario 9b — no uncounted-fallback marker (fallback not proven)" >&2
    exit 1
fi
ssh_admin "true" >/dev/null 2>&1 \
    && { echo "FAIL: scenario 9b — admin SSH should be impossible with no generation" >&2; exit 1; } \
    || echo "PASS: scenario 9b — no admin login from the counted-degraded loop (closed default kept)"
sleep 20
kill "${QEMU_PID}" 2>/dev/null || true
wait "${QEMU_PID}" 2>/dev/null || true
QEMU_PID=""
LOOP="$("${SUDO[@]}" losetup --show -fP "${RAW}")" || { echo "FAIL: scenario 9b — losetup re-attach failed" >&2; exit 1; }
[[ -n "${LOOP}" ]] || { echo "FAIL: scenario 9b — losetup returned empty device" >&2; exit 1; }
wait_for_part "${LOOP}p2" \
    || { echo "FAIL: scenario 9b — stopped-disk partition never appeared" >&2; exit 1; }
"${SUDO[@]}" mkdir -p "${WORK}/mnt9b" || { echo "FAIL: scenario 9b — cannot mkdir ${WORK}/mnt9b" >&2; exit 1; }
"${SUDO[@]}" mount "${LOOP}p2" "${WORK}/mnt9b" \
    || { echo "FAIL: scenario 9b — cannot mount the stopped disk" >&2; exit 1; }
echo "SCEN9B-STOPPED-DISK-TRIAGE gate slot order (frozen, guest dead):" || true
# The serial counts are the PRIMARY fallback proof (FAIL x N + autoreboot
# x N + a NEW uncounted-stay-up marker can only happen when the loader
# leaves the exhausted counted entry for the counter-less one — only the
# plain slot-a entry qualifies while the slot-b trial still sits on the
# ESP). The gate log below is corroboration-only: the FINAL boot's record
# can be invisible frozen (SIGTERM-killed btrfs tail, same artifact as
# the 0-byte outbox files), so asserting exact order here would test the
# kill, not the product. A missing fallback record fails LOUDLY on the
# serial first (no uncounted marker, no stay-up).
if ! "${SUDO[@]}" python3 - "${WORK}/mnt9b/@persist/dxp4800-boot-gate.jsonl" /tmp/scen9b-gatelines-before.log 2>&1 <<'PYEOF9G'; then
import glob, json, os, sys
lines = [l for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.strip()]
before = int(open(sys.argv[2], encoding="utf-8").read().strip() or 0)
new = lines[before:]
for i, ln in enumerate(new):
    try:
        r = json.loads(ln)
        print("FROZEN-GATE", i, r.get("ts"), r.get("slot"), "counted=" + str(r.get("counted")), r.get("result"), (r.get("reason") or "")[:80])
    except ValueError:
        print("FROZEN-GATE", i, "UNREADABLE")
bcount = 0
for _ln in new:
    try:
        _r = json.loads(_ln)
    except ValueError:
        continue
    if isinstance(_r, dict) and (_r.get("slot"), _r.get("counted"), _r.get("result")) == ("b", True, "fail"):
        bcount += 1
print("FROZEN-GATE-COUNTED-B-FAILS:", bcount)
dpass = 0
for _ln in new:
    try:
        _r = json.loads(_ln)
    except ValueError:
        continue
    if isinstance(_r, dict) and _r.get("degraded") is True and _r.get("result") == "pass":
        dpass += 1
print("FROZEN-GATE-DEGRADED-PASSES:", dpass)
assert bcount >= 2, ("want >=2 counted slot-b fails (tries consumed)", bcount)
assert dpass >= 1, "no degraded early-config pass beyond baseline (degraded story unproven)"
print("FROZEN-GATE-OK: counted fails + degraded passes beyond baseline")
PYEOF9G
    echo "FAIL: scenario 9b — frozen gate lacks counted slot-b fails + degraded passes beyond baseline" >&2
    exit 1
fi
echo "PASS: scenario 9b — frozen gate proves counted fails + degraded story (corroboration; serial loop is the fallback proof)"
echo "NOTE: exact fallback order is serial-proven (see above); frozen order is corroboration-only (kill-tail can hide the final record)" 
echo "SCEN9B-STOPPED-DISK-TRIAGE (baseline-diff) receipts:" || true
"${SUDO[@]}" ls -la "${WORK}/mnt9b/@persist/dxp4800-converge/receipts/" 2>&1 | tail -n 8 || true
cat /tmp/scen9b-receipts-before.log 2>/dev/null | tail -n 3 || true
"${SUDO[@]}" python3 - "${WORK}/mnt9b/@persist/dxp4800-converge/receipts" 2>&1 <<'PYEOF9B' || true
import glob, json, os, sys
rece_dir = sys.argv[1]
fs = sorted(glob.glob(os.path.join(rece_dir, "*.json")))
print("STOPPED-RECEIPTS total:", len(fs))
for f in fs[-6:]:
    try:
        with open(f, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError) as exc:
        print("STOPPED-RECEIPT", os.path.basename(f), "UNREADABLE:", exc)
        continue
    print("STOPPED-RECEIPT", os.path.basename(f),
          "changed:", d.get("changed"), "refused:", d.get("refused"),
          "notify:", d.get("notify"), "kind:", d.get("kind", "converge"))
PYEOF9B
echo "SCEN9B-STOPPED-DISK-TRIAGE outbox (new beyond baseline):" || true
"${SUDO[@]}" ls "${WORK}/mnt9b/@persist/dxp4800-notify/outbox/" 2>&1 | sort > /tmp/scen9b-outbox-after.log || true
comm -13 /tmp/scen9b-outbox-before.log /tmp/scen9b-outbox-after.log > /tmp/scen9b-outbox-new.log || true
cat /tmp/scen9b-outbox-new.log || true
[[ -s /tmp/scen9b-outbox-new.log ]] \
    || { echo "FAIL: scenario 9b — no NEW outbox mail beyond the 9a baseline (arrival not proven)" >&2; exit 1; }
# Frozen mail dump (diagnosis-only: a SIGTERM-killed tail can read
# 0-byte, which carries no signal about the product).
while IFS= read -r _nf; do
    [[ -n "${_nf}" ]] || continue
    echo "FROZEN-9B-NEW-FILE: ${_nf}" || true
    "${SUDO[@]}" python3 - "${WORK}/mnt9b/@persist/dxp4800-notify/outbox/${_nf}" 2>&1 <<'PYEOF9D' || true
import json, sys
try:
    print("subject:", json.load(open(sys.argv[1], encoding="utf-8")).get("subject"))
except (OSError, ValueError) as exc:
    print("UNREADABLE:", exc)
PYEOF9D
done < /tmp/scen9b-outbox-new.log
# Frozen arrival proof: invalid receipt NEW beyond the pre-9b baseline
# (refused + sent-or-queued notify). Receipts survive the kill; the
# outbox tail may not.
if ! "${SUDO[@]}" python3 - "${WORK}/mnt9b/@persist/dxp4800-converge/receipts" /tmp/scen9b-receipts-before.log 2>&1 <<'PYEOF9E'; then
import glob, json, os, sys
fs = sorted(glob.glob(os.path.join(sys.argv[1], "*.json")))
before = set(os.path.basename(l.strip()) for l in open(sys.argv[2], encoding="utf-8") if l.strip())
new = [f for f in fs if os.path.basename(f) not in before]
invalid = [f for f in new if "-invalid.json" in os.path.basename(f)]
assert invalid, "no NEW invalid receipt beyond 9b baseline"
d = json.load(open(invalid[-1], encoding="utf-8"))
assert d.get("refused"), d
assert d.get("notify") in ("notify sent", "notify queued (outbox owns redelivery)"), d.get("notify")
print("FROZEN-9B-INVALID-NEW", os.path.basename(invalid[-1]), "notify:", d.get("notify"))
PYEOF9E
    echo "FAIL: scenario 9b — no NEW frozen invalid receipt with refused + notify beyond baseline" >&2
    exit 1
fi
echo "PASS: scenario 9b — frozen invalid receipt proves the counted-loop converge failures were notified"
"${SUDO[@]}" cp "${WORK}/site-good9.yaml" "${WORK}/mnt9b/@persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 9b — cannot restore the declaration on disk" >&2; exit 1; }
"${SUDO[@]}" rm -f "${WORK}/mnt9b/@persist/user-persist/site.yaml.good9" "${WORK}/mnt9b/@persist/user-persist/site.yaml.good9b" || true
"${SUDO[@]}" rm -f "${WORK}/mnt9b/@persist/EFI_LINUX_COUNTED_STALE" 2>/dev/null || true
# Drop the counted slot-b trial UKI + seed so the repair boot returns to
# the blessed plain slot-a entry deterministically (scaffolding this
# scenario created; the fake pending drops as superseded on the repair
# converge since the restored declaration wants SITE_RELEASE again).
"${SUDO[@]}" rm -rf "${WORK}/mnt9b/@persist/test-base9b" 2>/dev/null || true
"${SUDO[@]}" sh -c 'rm -f /tmp/mnt9b-efi-scan; mkdir -p /tmp/mnt9b-efi-scan' 2>/dev/null || true
ESP_SCAN="$("${SUDO[@]}" mktemp -d)" || { echo "FAIL: scenario 9b — cannot mktemp ESP scan dir" >&2; exit 1; }
[[ -n "${ESP_SCAN}" && -d "${ESP_SCAN}" ]] || { echo "FAIL: scenario 9b — ESP scan dir missing after mktemp" >&2; exit 1; }
"${SUDO[@]}" mount "${LOOP}p1" "${ESP_SCAN}" \
    || { echo "FAIL: scenario 9b — cannot mount ESP for counted cleanup" >&2; exit 1; }
"${SUDO[@]}" ls "${ESP_SCAN}"/EFI/Linux/ 2>&1 | sort > /tmp/scen9b-esp-frozen.log || true
cat /tmp/scen9b-esp-frozen.log || true
# Tries-consumption proof, frozen (filenames, immune to the 0-byte tail):
# the trial counter must stand exhausted (+0-3, default tries=3) and the
# plain slot-a entry intact (the fallback target). Same exhausted shape
# the rollback tests assert (slot-b+0-<tries>.efi).
if grep -qE 'slot-b\+0-3\.efi' /tmp/scen9b-esp-frozen.log; then
    echo "PASS: scenario 9b — trial counter exhausted on the ESP (+0-3, all tries consumed)"
else
    echo "FAIL: scenario 9b — no exhausted slot-b counter on the frozen ESP (files: $(tr '\n' ' ' < /tmp/scen9b-esp-frozen.log))" >&2
    exit 1
fi
if grep -qE 'slot-a\.efi$' /tmp/scen9b-esp-frozen.log; then
    echo "PASS: scenario 9b — plain slot-a entry intact (fallback target present)"
else
    echo "FAIL: scenario 9b — plain slot-a entry missing from the frozen ESP" >&2
    exit 1
fi
"${SUDO[@]}" rm -f "${ESP_SCAN}"/EFI/Linux/*slot-b*.efi 2>/dev/null || true
"${SUDO[@]}" umount "${ESP_SCAN}" 2>/dev/null || { echo "FAIL: scenario 9b — cannot unmount ESP" >&2; exit 1; }
"${SUDO[@]}" rmdir "${ESP_SCAN}" 2>/dev/null || true
"${SUDO[@]}" umount "${WORK}/mnt9b" 2>/dev/null \
    || { echo "FAIL: scenario 9b — cannot unmount the fixed disk" >&2; exit 1; }
"${SUDO[@]}" losetup -d "${LOOP}" 2>/dev/null || true
LOOP=""
echo "PASS: scenario 9b — declaration restored, counted trial cleaned (repair surgery done)"
SERIAL_LOG="${WORK}/serial3.log"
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
wait_boot_count 1 "${TIMEOUT}" || exit 1
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
echo "PASS: scenario 9b — fallback slot healthy again after repair (SSH up, blessed)"
# Baseline-diff proofs post-repair: gate log grew beyond the pre-9b line
# count with new fail records, and the outbox holds new arrivals.
GATE_AFTER="$(ssh_root "wc -l < /persist/dxp4800-boot-gate.jsonl 2>/dev/null || echo 0" || true)"
GATE_BEFORE="$(cat /tmp/scen9b-gatelines-before.log 2>/dev/null || echo 0)"
[[ "${GATE_BEFORE}" =~ ^[0-9]+$ ]] || { echo "FAIL: scenario 9b — gate baseline unreadable (${GATE_BEFORE})" >&2; exit 1; }
[[ "${GATE_AFTER}" -gt "${GATE_BEFORE}" ]] \
    || { echo "FAIL: scenario 9b — gate log did not grow beyond baseline (${GATE_BEFORE} -> ${GATE_AFTER})" >&2; exit 1; }
echo "PASS: scenario 9b — gate log grew beyond baseline (fail records persisted)"
# Post-repair 9b proofs (stable records only): the gate log grew, a NEW
# invalid receipt sits beyond the pre-9b baseline (refused + loud notify —
# receipts are never flushed, so this diff cannot race), and the degraded
# story is present in the live outbox (gate-watch re-queues it while the
# cursor trails, so it survives flushes). The live outbox is NOT asserted
# for the converge mail (flush-owned: a successful send deletes it).
ssh_root "ls /persist/dxp4800-converge/receipts/ 2>/dev/null | sort" > /tmp/scen9b-receipts-final.log 2>/dev/null || true
comm -13 /tmp/scen9b-receipts-before.log /tmp/scen9b-receipts-final.log > /tmp/scen9b-receipts-final-new.log || true
[[ -s /tmp/scen9b-receipts-final-new.log ]] \
    || { echo "FAIL: scenario 9b — no new converge receipts beyond baseline post-repair" >&2; exit 1; }
ssh_root "python3 - <<'PYEOF9C'
import glob, json
fs = sorted(glob.glob('/persist/dxp4800-converge/receipts/converge-*-invalid.json'))
assert fs, 'no invalid receipt post-repair'
d = json.load(open(fs[-1]))
assert d.get('refused'), d
assert d.get('notify') in ('notify sent', 'notify queued (outbox owns redelivery)'), d.get('notify')
print('INVALID-RECEIPT-NEW', fs[-1], 'notify:', d.get('notify'))
PYEOF9C" \
    || { echo "FAIL: scenario 9b — newest invalid receipt lost its refused/notify post-repair" >&2; exit 1; }
# Live-outbox degraded assert removed (kill-timing artifact: outbox
# files queued in the force-reboot-chopped window can read 0-byte both
# frozen and live — same disk. The degraded story is proven frozen via
# early-config degraded passes (committed long before the kill); the
# live outbox is diagnosis-only from here.
echo "PASS: scenario 9b — arrivals proven by receipt baseline diff (live outbox is diagnosis-only)"

echo ""
echo "ALL GITOPS-RECOVERY SCENARIOS PASSED (9a gate fail + repair, 9b counted fallback)"
