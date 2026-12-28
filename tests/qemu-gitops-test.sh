#!/usr/bin/env bash
# QEMU acceptance test for the alpha.13 pull-GitOps loop.
#
# Usage: qemu-gitops-test.sh --tar out/dxp4800-host_<ver>.tar.gz
#        [--sha256 <file|hex>] [--timeout 1800] [--ssh-port 2223]
#
# Drives the REAL converge/generate/early-boot code (no stubs in the boot
# path) through scenarios 1..8 (recovery scenarios 9a/9b live in the
# standalone qemu-gitops-recovery-test.sh shard, split for CI wall time):
#   1. config-only change converges with no reboot.
#   2. app digest change pulls the new image and re-renders units.
#   3. base dispatch -> pending; same declaration never retries
#      (undispatched base recorded rejected; ESP UKI count proves
#      no re-deploy; the boot-fallback path itself is covered by the
#      existing rollback QEMU tests).
#   4. broken YAML keeps the old generation and the boot continues.
#   6. userdb admin login (key) over SSH.
#   7. path-unit firing + StartLimit trip recorded.
#   8. no generation + placed declaration heals at boot (boot-time
#      converge creates the generation, network, timers, timezone).
#   9. (moved to the recovery shard: unconvergeable declaration + no
#      generation fails the gate, then heals after repair.)
#
# Layout (host, needs root or passwordless sudo for loop/btrfs/mounts):
#   raw GPT disk: 512M ESP + btrfs root (LABELs match the slot fstab) with
#   @slot-a (pristine deploy: no site args — the slot carries NO config)
#   and @persist. Site truth lives ONLY in @persist/user-persist.
#
# Test-only intrusions (never shipped; this writable copy only):
#   - NOPASSWD sudo for the site admin (privileged probes ride `sudo`;
#     root itself stays locked with no key, like production).
#   - stub podman bind-mounted over /usr/bin/podman in the guest for all
#     in-guest converges (GHCR has no test digests; the pull CONTRACT —
#     args, digest, failure loudness — is what the test proves, same as
#     fixture tests).
#   - stub sops at the documented operator path /persist/deploy/tools/bin/
#     (the converge contract for that path is exactly what ships).
# Everything else — converge, generate, early-config, generator, userdb
# login, timers, receipts — is production code from the booted image.
set -euo pipefail

MARKER="DXP4800_BOOT_COMPLETE_OK"
EARLY_APPLIED="dxp4800-early-config: applied generation"
EARLY_DEGRADED="dxp4800-early-config: no usable system-persist generation"
GATE_MAILED_DEGRADED="dxp4800-gate-watch: mailed degraded boot"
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
# Resolve the active generation's instance-suffixed app unit name on the
# guest (app names are stable but the 8-hex instance suffix changes with
# the app declaration/contract fingerprint).
app_unit() { # $1 = app name
    local stem
    # Expand the glob inside root's shell: /persist/system-persist is 0700
    # root, so the unprivileged login shell cannot expand it before sudo.
    stem="$(ssh_root "sh -c 'for f in /persist/system-persist/current/quadlets/dxp4800-app-$1-*.container; do [ -e \"\$f\" ] || continue; basename \"\$f\" .container; break; done'" 2>/dev/null | head -n 1 | tr -d '\r\n')"
    [[ -n "${stem}" && "${stem}" != *'*'* ]] || { echo "FAIL: no rendered quadlet for app $1" >&2; return 1; }
    printf '%s.service\n' "${stem}"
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
# TIMEZONE rides along (alpha.14 M-3 revised) with a DELIBERATE bake
# mismatch (review 12, item-3): the harness declaration uses
# Asia/Tokyo while the slot bakes Europe/London, so the first boot
# must repair the effective zone through the top-level rewrite — the
# early-config success branch (_rc=0, "dxp4800-early-config: fixed
# effective timezone to Asia/Tokyo via topmount") is proven on a
# real boot with real readlink/cmp (no stubs), not just the degraded
# paths the fixtures cover. The canonical zone always comes from the
# generation; the seed is only the initial value for diskless boots.
printf 'TIMEZONE="Europe/London"\n' > "${WORK}/site-tz.conf"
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
        # NAS-38 A案: bridge containers (qswitch in scenario 2b) require
        # site-declared DNS; dhcp still configures the host uplink while
        # this declaration feeds container resolv.conf + instance ids.
        dns: [203.0.113.1]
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
    # NAS-38 A案: converge reads back the live DNSEnabled flag via
    # `network inspect --format '{{.DNSEnabled}}'`. Emulate production
    # podman from the generated definition (DisableDNS=true means the
    # live network answers false); any other --format keeps the legacy
    # bridge-name answer for the NetworkInterface query.
    if [[ " $* " == *"DNSEnabled"* ]]; then
        [[ -f "${_netf}" ]] || { echo "stub-network-inspect refused: no network file ${_netf}" >> /persist/test-stubs/podman.log; exit 1; }
        if grep -q '^DisableDNS=true' "${_netf}" 2>/dev/null; then printf 'false\n'; else printf 'true\n'; fi
        exit 0
    fi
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
# Test-only bridge entry contract for the generation-switch DNAT readback
# (the shipped service apps require full identity/dataset state or are
# host-network). Only the container runtime is stubbed; converge/lifecycle
# and nft are production code on the booted image.
"${SUDO[@]}" tee "${PPERSIST}/test-stubs/contracts/dxp4800-qswitch.app.yaml" >/dev/null <<'QSWITCH_EOF'
contract_schema: 1
app: qswitch
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-qswitch:0.1.0-p0
containerfile: dxp4800-qswitch.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [bridge], default: bridge}
devices: {patterns: []}
volumes: []
ports: []
params: []
smoke: {run: --version, expect: qswitch}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.99
  ip_octet: 99
  switch: drain
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {proto: tcp, port: 1234, scope: internal}
  probe:
    kind: command
    port: 1234
    command: 'test "{host}" != ""'
QSWITCH_EOF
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
# Review 12, item-3 + review 13, item-3: the bake (Europe/London)
# deliberately mismatches the generation (Asia/Tokyo), so boot 1 must
# take the topmount success branch — proven on serial with real
# readlink/cmp (no stubs), plus the live read-back below. The assert
# names the early-config-specific line (not a bare "via topmount"
# substring: converge's own topmount message could otherwise satisfy
# it over a future journal-forwarding serial). A bake-matching boot
# would ride the already-correct path and prove nothing.
grep -qF "dxp4800-early-config: fixed effective timezone to Asia/Tokyo via topmount" "${SERIAL_LOG}" \
    || { echo "FAIL: early-config topmount success not proven on boot 1 (bake Europe/London -> generation Asia/Tokyo must rewrite via topmount)" >&2; exit 1; }
echo "PASS: early-config topmount success proven on boot 1 (bake mismatch healed via topmount)"
if grep -qF "rdering cycle" "${SERIAL_LOG}"; then
    echo "FAIL: ordering cycle on serial" >&2; exit 1
fi
echo "PASS: no ordering cycle on serial"
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
# SSH PQC hybrid only (addendum v2 §7): the booted image's real sshd -T
# must expose exactly the two hybrid KEX methods; sntrup-only client
# connects (OCI005 9.6 path), non-PQC-only client is rejected (negative).
PQC_KEX="$(ssh_root "sshd -T | awk '/^kexalgorithms /{print \$2}'" || true)"
if [[ "${PQC_KEX}" == "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" ]]; then
    echo "PASS: sshd -T kexalgorithms is PQC-only (${PQC_KEX})"
else
    echo "FAIL: sshd -T kexalgorithms is '${PQC_KEX}' (want mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com)" >&2
    exit 1
fi
SNTRUP_OUT="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
    -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 -o KexAlgorithms=sntrup761x25519-sha512@openssh.com \
    "gitopsadmin@127.0.0.1" "echo SNTRUP_PQC_OK" 2>/dev/null || true)"
[[ "${SNTRUP_OUT}" == "SNTRUP_PQC_OK" ]] \
    || { echo "FAIL: sntrup-only client could not connect (OCI005 compatibility broken)" >&2; exit 1; }
echo "PASS: sntrup761-only client connects"
NONPQC_OUT="$(ssh -i "${WORK}/admin" -p "${SSHPORT}" \
    -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 -o KexAlgorithms=curve25519-sha256 \
    "gitopsadmin@127.0.0.1" "echo NONPQC_MUST_FAIL" 2>&1 || true)"
if grep -q 'NONPQC_MUST_FAIL' <<<"${NONPQC_OUT}"; then
    echo "FAIL: non-PQC-only client connected (PQC-only posture not enforced)" >&2
    exit 1
fi
grep -qiE 'no matching key exchange|no common algorithm' <<<"${NONPQC_OUT}" \
    || { echo "FAIL: non-PQC client refused for the wrong reason: ${NONPQC_OUT}" >&2; exit 1; }
echo "PASS: non-PQC-only client rejected (negative)"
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
# The live link is the generation-canonical absolute chain (topmount
# rewrite), not the bake's relative seed — read live with real
# readlink/cmp, never stubbed.
[[ "$(ssh_root "readlink /etc/localtime" || true)" == "/usr/share/zoneinfo/Asia/Tokyo" ]] \
    || { echo "FAIL: /etc/localtime is not the canonical absolute symlink" >&2; exit 1; }
ssh_root "cmp -s /etc/localtime /usr/share/zoneinfo/Asia/Tokyo" \
    || { echo "FAIL: /etc/localtime bytes are not Asia/Tokyo after the topmount heal" >&2; exit 1; }
echo "PASS: live /etc/localtime is the canonical Asia/Tokyo chain (topmount bytes verified)"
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

# ============ scenario 1 (config-only change, no reboot) ======================
echo "==> scenario 1: threshold edit must converge without reboot"
diag_new_receipts() { # $1 = baseline file; ground truth = NEW receipts beyond baseline
    guest_receipts | BEFORE_FILE="$1" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    d = objs[f]
    print('NEW-RECEIPT', os.path.basename(f))
    print(' refused:', d.get('refused'))
    print(' notes:', d.get('notes'))
    print(' base_action:', d.get('base_action'), 'changed:', d.get('changed'))" || true
}
UPTIME_BEFORE="$(ssh_root "cut -d. -f1 /proc/uptime" || true)"
BASE_SCEN1="/tmp/scen1-threshold-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN1}" || exit 1
ssh_root "sed -i 's/interval: 5min/interval: 10min/' /persist/user-persist/site.yaml"
wait_mutating_receipt "${BASE_SCEN1}" 120 || exit 1
diag_new_receipts "${BASE_SCEN1}"
grep -q "OnUnitActiveSec=10min" <(ssh_root "cat /persist/system-persist/current/timers/dxp4800-tempmon.timer" || true) \
    || { echo "FAIL: scenario 1 — timer not re-rendered" >&2;
         ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 40" >&2 || true;
         exit 1; }
echo "PASS: scenario 1 — declaration change converged live"
UPTIME_AFTER="$(ssh_root "cut -d. -f1 /proc/uptime" || true)"
[[ "${UPTIME_AFTER}" -ge "${UPTIME_BEFORE}" ]] \
    || { echo "FAIL: scenario 1 — machine rebooted on a config change" >&2; exit 1; }
echo "PASS: scenario 1 — no reboot on config-only change"
# PB-1: the declaration timers must exist as live units without a reboot
# (converge syncs /run + reloads; the boot generator alone would have seen
# no generation before /persist was mounted).
ssh_root "systemctl list-timers --no-pager --all" > /tmp/scen1-timers.log 2>/dev/null || true
if ! ssh_root "systemctl status dxp4800-smart-collect.timer --no-pager" >/tmp/scen1-smart-status.log 2>&1; then
    echo "FAIL: scenario 1 (PB-1) — generated smart timer not live after converge" >&2
    echo "--- smart timer file:" >&2
    ssh_root "cat /persist/system-persist/current/timers/dxp4800-smart-collect.timer" >&2 || true
    echo "--- smart timer status:" >&2
    cat /tmp/scen1-smart-status.log >&2 || true
    echo "--- smart service status:" >&2
    ssh_root "systemctl status dxp4800-smart-collect.service --no-pager" >&2 || true
    exit 1
fi
echo "PASS: scenario 1 — generated timers live without reboot (PB-1)"
# PB-1 broadened: EVERY declaration timer must be live (not just smart),
# and the boot-want service must be declaration-enabled. A replay that
# only revived the edited timer would pass the narrow assert and still
# leave the site half-dark.
for unit in dxp4800-site-fetch.timer dxp4800-smart-collect.timer dxp4800-scrub.timer dxp4800-tempmon.timer; do
    ssh_root "systemctl is-active ${unit} >/dev/null" \
        || { echo "FAIL: scenario 1 (PB-1) — ${unit} not live after converge" >&2; exit 1; }
done
echo "PASS: scenario 1 — all declaration timers live (fetch/smart/scrub/tempmon)"
if ssh_root "systemctl is-active dxp4800-borg-backup.timer >/dev/null" 2>/dev/null; then
    echo "FAIL: scenario 1 (PB-1) — disabled borg timer is live" >&2; exit 1
fi
echo "PASS: scenario 1 — disabled borg timer stays down"
[[ "$(ssh_root "systemctl is-enabled dxp4800-smart-collect.service" || true)" == *"enabled"* ]] \
    || { echo "FAIL: scenario 1 (PB-1) — smart boot-want service not declaration-enabled" >&2; exit 1; }
echo "PASS: scenario 1 — smart boot-want service enabled (generator wants)"
# M-3 revised (2026-12-12): declaration-only TZ edit takes effect with no
# base redeploy (generation-canonical symlink via private top-level
# mount — /'s mount table is never touched, so there is no rw window
# to restore and no remount,ro to wedge).
# Round-trip Asia/Tokyo -> Europe/London -> Asia/Tokyo, proving
# timedatectl follows the generation without a reboot or redeploy
# (schema requires Area/Location form, so bare UTC is not a valid
# round-trip target — fail-closed refusal is the correct product
# behavior, proven by the schema negative tests).
BASE_LONDON="/tmp/scen1-tz-london-receipts-before.log"
capture_receipt_baseline "${BASE_LONDON}" || exit 1
ssh_root "sed -i 's/timezone: Asia\/Tokyo/timezone: Europe\/London/' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 1 (M-3) — cannot stage Europe/London timezone" >&2; exit 1; }
wait_mutating_receipt "${BASE_LONDON}" 120 || exit 1
TZ_NOW="$(ssh_root "timedatectl show -p Timezone --value" || true)"
[[ "${TZ_NOW}" == "Europe/London" ]] \
    || { echo "FAIL: scenario 1 (M-3) — timedatectl reports '${TZ_NOW}' after TZ-only edit, want Europe/London (no redeploy)" >&2;
         echo "--- M-3 triage:" >&2;
         ssh_root "readlink /etc/localtime && cmp -s /etc/localtime /usr/share/zoneinfo/Europe/London && echo BYTES-LONDON || echo BYTES-NOT-LONDON" >&2 || true;
         ssh_root "findmnt -n -o OPTIONS /; btrfs property get -ts / ro 2>&1 || echo NO-BTRFS-GET" >&2 || true;
         guest_receipts | BEFORE_FILE="${BASE_LONDON}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
conv = [f for f in fs if 'unit-failed' not in f]
assert conv, 'no NEW converge receipt beyond baseline'
for f in conv:
    d = objs[f]
    print('NEW-CONVERGE-RECEIPT', os.path.basename(f))
    print(' changed:', d.get('changed'))
    print(' refused:', d.get('refused'))
    print(' notes:', d.get('notes'))
    print(' notify:', d.get('notify'))" >&2 || true;
         ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 40" >&2 || true;
         exit 1; }
ssh_root "cmp -s /etc/localtime /usr/share/zoneinfo/Europe/London" \
    || { echo "FAIL: scenario 1 (M-3) — /etc/localtime bytes not Europe/London after TZ-only edit" >&2; exit 1; }
echo "PASS: scenario 1 (M-3) — TZ-only edit to Europe/London effective with no base redeploy (topmount rewrite)"
BASE_TZ_RESTORE="/tmp/scen1-tz-restore-receipts-before.log"
capture_receipt_baseline "${BASE_TZ_RESTORE}" || exit 1
ssh_root "sed -i 's/timezone: Europe\/London/timezone: Asia\/Tokyo/' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 1 (M-3) — cannot restore Asia/Tokyo timezone" >&2; exit 1; }
wait_mutating_receipt "${BASE_TZ_RESTORE}" 120 || exit 1
TZ_NOW="$(ssh_root "timedatectl show -p Timezone --value" || true)"
[[ "${TZ_NOW}" == "Asia/Tokyo" ]] \
    || { echo "FAIL: scenario 1 (M-3) — timedatectl reports '${TZ_NOW}' after restore, want Asia/Tokyo" >&2; exit 1; }
echo "PASS: scenario 1 (M-3) — TZ restored to Asia/Tokyo with no base redeploy"
# Item-1 (2026-12-12 review): the TZ rewrite must leave the slot ro —
# the flag re-asserted (verified by the rewrite itself) and / never
# remounted (the top-level approach touches only a private mount, so
# there is no rw window to close and nothing to wedge). Assert both
# the mount table (ro, i.e. / was never remounted) and the btrfs
# subvol flag (ro=true) on the live host. Capture-then-grep throughout
# (never `ssh ... | grep -q`: SC2337 SIGPIPE ban).
MNT_OPTS="$(ssh_root "findmnt -n -o OPTIONS /" 2>/dev/null || true)"
case ",${MNT_OPTS}," in
    *,ro,*) echo "PASS: scenario 1 (M-3) — slot root remounted ro after TZ round-trip" ;;
    *) echo "FAIL: scenario 1 (M-3) — slot root not remounted ro after TZ round-trip (options: ${MNT_OPTS}; rw window left open)" >&2;
       echo "--- M-3 ro-restore triage (last receipt carries the blocker scan):" >&2;
       guest_receipts | BEFORE_FILE="${BASE_TZ_RESTORE}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    d = objs[f]
    print('NEW-RECEIPT', os.path.basename(f))
    print(' refused:', d.get('refused'))
    print(' notes:', d.get('notes'))" >&2 || true;
       ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 25" >&2 || true;
       exit 1 ;;
esac
BTRFS_RO="$(ssh_root "btrfs property get -ts / ro" 2>/dev/null || true)"
if grep -qi 'ro=false' <<< "${BTRFS_RO}"; then
    echo "FAIL: scenario 1 (M-3) — btrfs ro flag still cleared after TZ round-trip (${BTRFS_RO}; rw window left open)" >&2
    exit 1
fi
[[ "${BTRFS_RO}" == *"true"* ]] \
    || { echo "FAIL: scenario 1 (M-3) — btrfs ro flag unreadable after TZ round-trip (${BTRFS_RO})" >&2; exit 1; }
echo "PASS: scenario 1 (M-3) — slot ro restored + verified after TZ round-trip (mount ro, btrfs ro=true)"
# Rate-limiter hygiene: boot-1 + threshold + London + restore + scen2 +
# 2b would be 6 service starts inside StartLimitBurst=5/300s, and the 2b
# trigger would be refused (dropped path event — the product working as
# designed, proven by scenario 7). Reset the counters now so scenarios
# stay independent (same reset scen7 uses after its trip); the limiter
# itself is unchanged and still proven by scen7.
ssh_root "systemctl reset-failed dxp4800-site-converge.service dxp4800-site-converge.path" || true

# ============ scenario 2 (digest change -> pull + re-render) ==================
echo "==> scenario 2: digest change must pull and re-render"
BASE_SCEN2="/tmp/scen2-digest-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN2}" || exit 1
NEW_DIGEST="cccc$(printf 'd%.0s' {1..60})"
[[ "${#NEW_DIGEST}" == "64" ]] || { echo "FAIL: test digest length" >&2; exit 1; }
ssh_root "sed -i 's/sha256:aaa[^\"]*/sha256:${NEW_DIGEST}/' /persist/user-persist/site.yaml"
wait_mutating_receipt "${BASE_SCEN2}" 120 || exit 1
ssh_root "grep -q 'pull ghcr.io/chalharu/dxp4800-smart@sha256:cccc' /persist/test-stubs/podman.log" \
    || { echo "FAIL: scenario 2 — new digest was not pulled" >&2; exit 1; }
ssh_root "grep -q 'sha256:cccc' /persist/system-persist/current/services/dxp4800-smart-collect.env" \
    || { echo "FAIL: scenario 2 — service env not re-rendered" >&2; exit 1; }
echo "PASS: scenario 2 — digest change pulled + units re-rendered"

# ============ scenario 2b (PB-2: long-running app first converge) ===========
echo "==> scenario 2b: long-running app converges on real systemd"
# First-converge proof with no host-side stubs: wipe apps.json (as if the
# state dir was lost) and enable iscsi. The pull goes through the contract
# stub (fixture digests are not pullable); enable/restart runs on the
# guest's REAL systemd, and the quadlet unit must go active (the stub
# notifies readiness + sleeps as the container process).
ssh_root "printf 'ENC[DUMMY]\n' | sudo tee /persist/user-persist/secrets/iscsi.sops.yaml >/dev/null"
ssh_root "chmod 600 /persist/user-persist/secrets/iscsi.sops.yaml"
# Remove apps.json BEFORE the declaration edit so the triggered converge
# deterministically reads missing state (no rm/startup race): this is the
# first-converge shape (PM-6 discovery finds nothing running yet).
BASE_2B_ENABLE="/tmp/scen2b-enable-receipts-before.log"
capture_receipt_baseline "${BASE_2B_ENABLE}" || exit 1
ssh_root "rm -f /persist/dxp4800-converge/apps.json"
EDITED_YAML="$(ssh_root "cat /persist/user-persist/site.yaml" | python3 -c "import sys, yaml
doc = yaml.safe_load(sys.stdin)
doc['apps'].append({'name': 'iscsi', 'image': 'ghcr.io/chalharu/dxp4800-iscsi@sha256:' + 'e' * 64, 'enabled': True, 'secrets_ref': 'secrets/iscsi.sops.yaml'})
doc['apps'].append({'name': 'qswitch', 'image': 'ghcr.io/chalharu/dxp4800-qswitch@sha256:' + '9' * 64, 'enabled': True})
sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))")" \
    || { echo "FAIL: scenario 2b — cannot enable iscsi" >&2; exit 1; }
printf '%s\n' "${EDITED_YAML}" | ssh_root "tee /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 2b — cannot enable iscsi" >&2; exit 1; }
wait_mutating_receipt "${BASE_2B_ENABLE}" 180 || exit 1
ISCSI_UNIT="$(app_unit iscsi)" || exit 1
ISCSI_QUADLET="/persist/system-persist/current/quadlets/${ISCSI_UNIT%.service}.container"
ssh_root "grep -q 'Network=host' ${ISCSI_QUADLET}" \
    || { echo "FAIL: scenario 2b — iscsi quadlet not rendered (declaration-fixed Network)" >&2;
         echo "--- 2b triage:" >&2;
         ssh_root "ls /persist/system-persist/current/ 2>&1" >&2 || true;
         guest_receipts | BEFORE_FILE="${BASE_2B_ENABLE}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
print('ALL-NEW-RECEIPTS', [os.path.basename(f) for f in fs])
conv = [f for f in fs if 'unit-failed' not in f]
assert conv, 'no NEW converge receipt beyond baseline'
for f in conv:
    d = objs[f]
    print('NEW-CONVERGE-RECEIPT', os.path.basename(f))
    print(' changed:', d.get('changed'))
    print(' refused:', d.get('refused'))
    print(' notes:', d.get('notes'))
    print(' pulled:', d.get('apps_pulled'), 'start:', d.get('apps_start'))" >&2 || true;
         ssh_root "tail -n 4 /persist/test-stubs/sops.log" >&2 || true;
         ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 25" >&2 || true;
         exit 1; }
ssh_root "grep -q 'User=1731' ${ISCSI_QUADLET}" \
    || { echo "FAIL: scenario 2b — iscsi quadlet lacks the declaration user" >&2; exit 1; }
ssh_root "grep -q 'EnvironmentFile=/run/dxp4800/secrets/iscsi.env' ${ISCSI_QUADLET}" \
    || { echo "FAIL: scenario 2b — iscsi quadlet lacks the secrets env file" >&2; exit 1; }
ssh_root "grep -q 'AddCapability=DAC_OVERRIDE' ${ISCSI_QUADLET}" \
    || { echo "FAIL: scenario 2b — iscsi quadlet lacks the declaration capability ceiling" >&2; exit 1; }
# `systemctl is-enabled` reports `generated` for podman-generator units
# (never `systemctl enable`, which refuses generated units); app startup
# enablement is converge lifecycle + early-config quadlet queueing.
[[ "$(ssh_root "systemctl is-enabled ${ISCSI_UNIT}" || true)" == *"generated"* ]] \
    || { echo "FAIL: scenario 2b — iscsi not enabled (generator wants) on real systemd" >&2;
         echo "--- last receipts:" >&2;
         guest_receipts | BEFORE_FILE="${BASE_2B_ENABLE}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    print('==', f); print(json.dumps(objs[f]))" >&2 || true;
         echo "--- is-enabled raw:" >&2;
         ssh_root "systemctl is-enabled ${ISCSI_UNIT}; echo rc=\$?" >&2 || true;
         echo "--- unit show:" >&2;
         ssh_root "systemctl show ${ISCSI_UNIT} -p ActiveState,SubState,Result,ExecMainStatus,UnitFileState,FragmentPath" >&2 || true;
         echo "--- podman stub tail:" >&2;
         ssh_root "tail -n 8 /persist/test-stubs/podman.log" >&2 || true;
         exit 1; }
ssh_root "systemctl is-active ${ISCSI_UNIT} >/dev/null" \
    || { echo "FAIL: scenario 2b — iscsi not active after first converge" >&2;
         ssh_root "systemctl status ${ISCSI_UNIT} --no-pager" >&2 || true; exit 1; }
# Host-network direct/entry probe reality: iscsi listens in the host
# namespace (Network=host), so the probe must never target an unreachable
# 10.89 bridge/VIP address. This QEMU declaration uses DHCP with no static
# LAN address; the lifecycle fallback is host loopback and both the direct
# probe and the post-commit entry probe must execute through it.
if ssh_root "grep -E '^podman exec dxp4800-app-iscsi-[^ ]+ sh -c .*10\\.89\\.' /persist/test-stubs/podman.log" >/dev/null 2>&1; then
    echo "FAIL: scenario 2b — iscsi host-network probe targeted bridge/VIP 10.89 address" >&2
    ssh_root "grep -E '^podman exec dxp4800-app-iscsi-' /persist/test-stubs/podman.log" >&2 || true
    exit 1
fi
ISCSI_LOOPBACK_PROBES="$(ssh_root "grep -Ec '^podman exec dxp4800-app-iscsi-[^ ]+ sh -c .*127\\.0\\.0\\.1/3260' /persist/test-stubs/podman.log || true" 2>/dev/null | tr -d '\r\n')"
[[ "${ISCSI_LOOPBACK_PROBES}" =~ ^[0-9]+$ && "${ISCSI_LOOPBACK_PROBES}" -ge 2 ]] \
    || { echo "FAIL: scenario 2b — iscsi host-network direct+entry probes did not target host loopback (count '${ISCSI_LOOPBACK_PROBES}')" >&2;
         ssh_root "grep -E '^podman exec dxp4800-app-iscsi-' /persist/test-stubs/podman.log" >&2 || true; exit 1; }
echo "PASS: scenario 2b — iscsi enabled + active via real systemd (apps.json absent; host-network direct+entry probe via loopback, count ${ISCSI_LOOPBACK_PROBES})"
QSWITCH_UNIT="$(app_unit qswitch)" || { echo "FAIL: scenario 2b — qswitch unit missing" >&2; exit 1; }
QSWITCH_QUADLET="/persist/system-persist/current/quadlets/${QSWITCH_UNIT%.service}.container"
ssh_root "systemctl is-active --quiet ${QSWITCH_UNIT}" \
    || { echo "FAIL: scenario 2b — qswitch not active after first converge" >&2; exit 1; }
# Blue/green generation switch readback on the booted image (alpha.16
# third-review semantics): first generation's entry DNAT targets its
# container IP, no probe/shadow table exists, and the generation-switch
# receipt records direct-probe -> single commit -> entry-probe ->
# last-good ordering, with the old unit stopped only after the switch.
QSWITCH_IP="$(ssh_root "sed -n 's/^Network=dxp4800-net:ip=//p' ${QSWITCH_QUADLET}" 2>/dev/null | head -n 1 | tr -d '\r\n')"
[[ -n "${QSWITCH_IP}" ]] || { echo "FAIL: scenario 2b-switch — qswitch quadlet has no container IP" >&2; exit 1; }
ssh_root "nft list table inet dxp4800_entry" > /tmp/scen2b-nft1.log 2>/dev/null \
    || { echo "FAIL: scenario 2b-switch — entry nft table unreadable (real nft readback failed)" >&2; exit 1; }
grep -Eq "dnat (ip )?to ${QSWITCH_IP}:" /tmp/scen2b-nft1.log \
    || { echo "FAIL: scenario 2b-switch — entry DNAT table does not target qswitch IP ${QSWITCH_IP}" >&2; cat /tmp/scen2b-nft1.log >&2; exit 1; }
if ssh_root "nft list table inet dxp4800_entry_probe" >/dev/null 2>&1; then
    echo "FAIL: scenario 2b-switch — shadow/probe nft table exists (two-stage semantics violated)" >&2; exit 1
fi
# Ensure the default conntrack reply-tuple detector has a readable table
# on the booted image (module load never masks a missing/unreadable file:
# converge itself still fails loud if /proc/net/nf_conntrack is absent).
ssh_root "modprobe nf_conntrack >/dev/null 2>&1 || true"
BASE_2B_SWITCH="/tmp/scen2b-switch-receipts-before.log"
capture_receipt_baseline "${BASE_2B_SWITCH}" || exit 1
NEW_QSWITCH_DIGEST="8888$(printf '8%.0s' {1..60})"
EDITED_YAML="$(ssh_root "cat /persist/user-persist/site.yaml" | python3 -c "import sys, yaml
doc = yaml.safe_load(sys.stdin)
for a in doc['apps']:
    if a.get('name') == 'qswitch':
        a['image'] = 'ghcr.io/chalharu/dxp4800-qswitch@sha256:${NEW_QSWITCH_DIGEST}'
sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))")" \
    || { echo "FAIL: scenario 2b-switch — cannot change qswitch digest" >&2; exit 1; }
printf '%s\n' "${EDITED_YAML}" | ssh_root "tee /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 2b-switch — cannot write qswitch digest change" >&2; exit 1; }
wait_mutating_receipt "${BASE_2B_SWITCH}" 240 || exit 1
NEW_QSWITCH_UNIT="$(app_unit qswitch)" || exit 1
[[ "${NEW_QSWITCH_UNIT}" != "${QSWITCH_UNIT}" ]] \
    || { echo "FAIL: scenario 2b-switch — digest change reused the old unit ${QSWITCH_UNIT}" >&2; exit 1; }
NEW_QSWITCH_QUADLET="/persist/system-persist/current/quadlets/${NEW_QSWITCH_UNIT%.service}.container"
NEW_QSWITCH_IP="$(ssh_root "sed -n 's/^Network=dxp4800-net:ip=//p' ${NEW_QSWITCH_QUADLET}" 2>/dev/null | head -n 1 | tr -d '\r\n')"
[[ -n "${NEW_QSWITCH_IP}" && "${NEW_QSWITCH_IP}" != "${QSWITCH_IP}" ]] \
    || { echo "FAIL: scenario 2b-switch — new generation IP did not change (${QSWITCH_IP} -> ${NEW_QSWITCH_IP})" >&2; exit 1; }
ssh_root "systemctl is-active --quiet ${NEW_QSWITCH_UNIT}" \
    || { echo "FAIL: scenario 2b-switch — new qswitch unit not active after switch" >&2; exit 1; }
if ssh_root "systemctl is-active --quiet ${QSWITCH_UNIT}" 2>/dev/null; then
    echo "FAIL: scenario 2b-switch — old qswitch unit still active after switch/drain" >&2; exit 1
fi
ssh_root "cat /persist/system-persist/current/apps-manifest.json" > /tmp/scen2b-manifest.json 2>/dev/null \
    || { echo "FAIL: scenario 2b-switch — generation apps-manifest unreadable" >&2; exit 1; }
grep -q "${NEW_QSWITCH_UNIT%.service}.container" /tmp/scen2b-manifest.json \
    || { echo "FAIL: scenario 2b-switch — new qswitch quadlet missing from apps-manifest" >&2; cat /tmp/scen2b-manifest.json >&2; exit 1; }
if grep -q "${QSWITCH_UNIT%.service}.container" /tmp/scen2b-manifest.json; then
    echo "FAIL: scenario 2b-switch — old qswitch quadlet still in apps-manifest" >&2; exit 1
fi
ssh_root "nft list table inet dxp4800_entry" > /tmp/scen2b-nft2.log 2>/dev/null \
    || { echo "FAIL: scenario 2b-switch — entry nft table unreadable after switch" >&2; exit 1; }
grep -Eq "dnat (ip )?to ${NEW_QSWITCH_IP}:" /tmp/scen2b-nft2.log \
    || { echo "FAIL: scenario 2b-switch — committed DNAT does not target new IP ${NEW_QSWITCH_IP}" >&2; cat /tmp/scen2b-nft2.log >&2; exit 1; }
if grep -Eq "dnat (ip )?to ${QSWITCH_IP}:" /tmp/scen2b-nft2.log; then
    echo "FAIL: scenario 2b-switch — committed DNAT still targets old IP ${QSWITCH_IP}" >&2; exit 1
fi
guest_receipts | BEFORE_FILE="${BASE_2B_SWITCH}" python3 -c "import os, sys, json
objs = {}; cur = None
for line in sys.stdin:
    if line.startswith('== '):
        cur = line[3:].strip(); objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(''.join(b)) for p, b in objs.items() if ''.join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
rows = [(os.path.basename(f), d) for f, d in objs.items() if os.path.basename(f) not in before and 'unit-failed' not in f and 'switch_traces' in d]
assert rows, 'no NEW switch receipt with switch_traces beyond baseline'
_, d = sorted(rows)[-1]
ev = [(t.get('app'), t.get('event')) for t in d.get('switch_traces', []) if t.get('event')]
assert ('qswitch', 'StartNew') in ev, ev
assert ('qswitch', 'DirectProbe') in ev, ev
assert any(e == 'CommitDnat' for _, e in ev), ev
assert ('qswitch', 'EntryProbe') in ev, ev
assert any(e == 'LastGoodFlip' for _, e in ev), ev
order = [e for _, e in ev]
def idx(name): return order.index(name)
assert idx('StartNew') < idx('DirectProbe') < idx('CommitDnat') < idx('EntryProbe') < idx('LastGoodFlip'), order
print('switch readback receipt OK:', d.get('changed', [])[:3])" \
    || { echo "FAIL: scenario 2b-switch — switch transition readback receipt missing/wrong order" >&2; exit 1; }
echo "PASS: scenario 2b-switch — two-stage direct probe/commit/entry/last-good readback + old stop on real image"
QSWITCH_UNIT="${NEW_QSWITCH_UNIT}"
QSWITCH_QUADLET="${NEW_QSWITCH_QUADLET}"
# PM-6: state loss must still stop a disabled long-running app. Disable
# iscsi, wipe apps.json again: discovery finds the LIVE unit and stops it.
# (rm before the edit, as above: no rm/startup race.)
BASE_2B_DISABLE="/tmp/scen2b-disable-receipts-before.log"
capture_receipt_baseline "${BASE_2B_DISABLE}" || exit 1
ssh_root "rm -f /persist/dxp4800-converge/apps.json"
EDITED_YAML="$(ssh_root "cat /persist/user-persist/site.yaml" | python3 -c "import sys, yaml
doc = yaml.safe_load(sys.stdin)
for a in doc['apps']:
    if a.get('name') in ('iscsi', 'qswitch'):
        a['enabled'] = False
sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))")" \
    || { echo "FAIL: scenario 2b — cannot disable iscsi" >&2; exit 1; }
printf '%s\n' "${EDITED_YAML}" | ssh_root "tee /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 2b — cannot disable iscsi" >&2; exit 1; }
wait_mutating_receipt "${BASE_2B_DISABLE}" 180 || exit 1
if ssh_root "systemctl is-active --quiet ${ISCSI_UNIT}" 2>/dev/null; then
    echo "FAIL: scenario 2b (PM-6) — disabled iscsi still active after state loss" >&2; exit 1
fi
if ssh_root "systemctl is-active --quiet ${QSWITCH_UNIT}" 2>/dev/null; then
    echo "FAIL: scenario 2b (PM-6) — disabled qswitch still active after state loss" >&2; exit 1
fi
echo "PASS: scenario 2b (PM-6) — state loss still stops the disabled app"

# ============ scenario 3 (pending waits for reboot; no premature reject) ======
echo "==> scenario 3: staged base waits for reboot, never prematurely rejected"
# PB-3: pending carries the staging boot_id. A second converge on the SAME
# boot (reboot still pending under manual policy) must keep pending and must
# NOT record a gate rejection — "not rebooted yet" is distinct from "booted
# and rolled back" (the rollback QEMU tests cover the real gate-failure path
# through an actual reboot + fallback; fixture tests cover the boot_id
# transition matrix hermetically).
# The path unit is stopped for this phase: the release edit fires it with
# the DEFAULT base URL (no network fetch possible for a fake release), and
# that racy failure would clobber the pending record under test.
FAKE_VER="9.9.9-test"
FAKE_RELEASE="v${FAKE_VER}"
ssh_root "systemctl stop dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 3 — cannot stop the path unit" >&2; exit 1; }
UKIS_BEFORE="$(ssh_root "ls /efi/EFI/Linux/*.efi 2>/dev/null | wc -l" || true)"
ssh_root "cp -r /persist/test-base-seed /persist/test-base"
ssh_root "sed -i 's/release: .*/release: ${FAKE_RELEASE}/' /persist/user-persist/site.yaml"
ssh_root "DXP4800_ALLOW_ENV=1 DXP4800_RELEASE_BASE_URL=file:///persist/test-base /usr/libexec/dxp4800/site-converge" \
    || { echo "FAIL: scenario 3 — manual base converge failed" >&2; exit 1; }
ssh_root "test -f /persist/dxp4800-converge/pending-base.json" \
    || { echo "FAIL: scenario 3 — pending-base not recorded" >&2; exit 1; }
echo "PASS: scenario 3 — base dispatched to slot-b, pending recorded"
UKIS_AFTER="$(ssh_root "ls /efi/EFI/Linux/*.efi 2>/dev/null | wc -l" || true)"
[[ "${UKIS_AFTER}" -gt "${UKIS_BEFORE}" ]] \
    || { echo "FAIL: scenario 3 — no new UKI after the base dispatch" >&2; exit 1; }
echo "PASS: scenario 3 — new slot-b UKI deployed"
# Second converge, same boot, same declaration: pending must be KEPT and no
# gate rejection recorded (reboot is still pending under manual policy).
ssh_root "/usr/libexec/dxp4800/site-converge" >/tmp/scen3-second.log 2>&1 || true
ssh_root "test -f /persist/dxp4800-converge/pending-base.json" \
    || { echo "FAIL: scenario 3 — pending dropped without a reboot" >&2; exit 1; }
if ssh_root "test -f /persist/dxp4800-converge/rejected-base.json"; then
    echo "FAIL: scenario 3 — premature rejection without a reboot (PB-3)" >&2
    exit 1
fi
echo "PASS: scenario 3 — same-boot converge waits (pending kept, no rejection)"
# Same declaration must not re-deploy either (dispatch happened once).
ssh_root "/usr/libexec/dxp4800/site-converge" >/dev/null 2>&1 || true
UKIS_FINAL="$(ssh_root "ls /efi/EFI/Linux/*.efi 2>/dev/null | wc -l" || true)"
[[ "${UKIS_AFTER}" == "${UKIS_FINAL}" ]] \
    || { echo "FAIL: scenario 3 — same declaration re-deployed the staged base" >&2; exit 1; }
echo "PASS: scenario 3 — same declaration never re-dispatches before reboot"
ssh_root "systemctl start dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 3 — cannot restart the path unit" >&2; exit 1; }

# ============ scenario 7 (path firing + StartLimit + notify) ================
echo "==> scenario 7: rapid declaration writes must trip StartLimit"
# Flap on a clean declaration: scenario 3 left a staged fake release pending
# (same-boot waiting, never rejected). Restoring the running release drops
# that stale pending as superseded (reset clears both limiters — a tripped
# PATH stops watching until reset+restart — and the restore converge proves
# the success path), then flap comments (each a successful converge). The observable trip signal for a oneshot+path unit
# is the refused start ("repeated too quickly" in the status journal
# tail): refused restarts keep the last run's Result, so "start-limit-hit"
# never appears in the *service* status for this shape (the PATH shows
# unit-start-limit-hit when it trips).
ssh_root "systemctl reset-failed dxp4800-site-converge.service dxp4800-site-converge.path" || true
BASE_SCEN7_RESTORE="/tmp/scen7-restore-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN7_RESTORE}" || exit 1
ssh_root "sed -i 's/release: .*/release: ${SITE_RELEASE}/' /persist/user-persist/site.yaml"
wait_mutating_receipt "${BASE_SCEN7_RESTORE}" 120 || exit 1
echo "PASS: scenario 7 — release restored, success path converges"
ssh_root "grep -E '^  release:' /persist/user-persist/site.yaml" || true
guest_receipts | BEFORE_FILE="${BASE_SCEN7_RESTORE}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    d = objs[f]
    print('NEW-RECEIPT', os.path.basename(f), 'base_action:', d.get('base_action'), 'refused:', d.get('refused'))" || true
BASE_SCEN7_FLAP="/tmp/scen7-flap-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN7_FLAP}" || exit 1
# Flap until the limiter refuses (bounded): each converge takes seconds,
# so triggers coalesce and a fixed write count cannot guarantee Burst+1
# starts. Sustained flapping must still trip StartLimitIntervalSec=300/
# Burst=5 — that boundedness is the property under test.
FLAP_END=$((SECONDS + 150))
i=0
while true; do
    i=$((i + 1))
    ssh_root "printf '# flap %s\n' '${i}' | sudo tee -a /persist/user-persist/site.yaml >/dev/null" || true
    SVC_PROBE="$(ssh_root "systemctl status dxp4800-site-converge.service" 2>/dev/null || true)"
    if grep -q "repeated too quickly" <<< "${SVC_PROBE}"; then break; fi
    if (( SECONDS >= FLAP_END )); then break; fi
    sleep 2
done
sleep 5
SVC_STATUS="$(ssh_root "systemctl status dxp4800-site-converge.service" 2>/dev/null || true)"
echo "scenario 7 flap stats: writes=${i} receipts=$(receipt_count)"
if grep -q "repeated too quickly" <<< "${SVC_STATUS}"; then
    echo "PASS: scenario 7 — StartLimit trip visible (flapping converge bounded)"
else
    echo "FAIL: scenario 7 — limiter never refused after ${i} rapid writes" >&2
    echo "--- converge service status on failure:" >&2
    echo "${SVC_STATUS}" >&2
    exit 1
fi
# Structural trip proof: the PATH unit (not just the journal tail) must
# report the limiter state. A "repeated too quickly" grep alone passes on
# any coincidental status text; Result=start-limit-hit is the limiter field.
PATH_RESULT="$(ssh_root "systemctl show dxp4800-site-converge.path -p Result --value" || true)"
if [[ "${PATH_RESULT}" != *"start-limit-hit"* ]]; then
    echo "FAIL: scenario 7 — path Result is '${PATH_RESULT}', not a start-limit trip" >&2
    exit 1
fi
echo "PASS: scenario 7 — path unit reports start-limit-hit (structural trip proof)"
# PB-6: refused starts leave no per-run receipt (the converger never ran),
# so OnFailure must have recorded a unit-failed receipt + notify instead.
echo "==> scenario 7: waiting for the OnFailure record (up to 90s)"
if ! wait_new_receipt "${BASE_SCEN7_FLAP}" 90 '-unit-failed\.json$'; then
    echo "FAIL: scenario 7 (PB-6) — no NEW unit-failed receipt beyond baseline after the trip" >&2
    ssh_root "systemctl status dxp4800-converge-onfailure.service --no-pager" >&2 || true
    exit 1
fi
guest_receipts | BEFORE_FILE="${BASE_SCEN7_FLAP}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
fs = [f for f in fs if os.path.basename(f).startswith('converge-') and f.endswith('-unit-failed.json')]
assert fs, 'no NEW unit-failed receipt beyond baseline'
for f in fs:
    d = objs[f]
    n = str(d.get('notify', ''))
    assert d.get('kind') == 'unit-failure', d
    assert n in ('notify sent', 'notify queued (outbox owns redelivery)', 'notify queued (durable ack)'), n
    print('ONFAILURE-WIRED:', os.path.basename(f), n)" >&2
(( PIPESTATUS[0] == 0 && PIPESTATUS[1] == 0 )) \
    || { echo "FAIL: scenario 7 (PB-6) — unit-failed receipt lacks the notify arrival record" >&2; exit 1; }
# Arrival, not wiring: the onfailure mail must sit in the notify spool
# (durable ack; legacy exit 1 also queued). A receipt string alone also
# passes when the sender was skipped or died pre-enqueue. Capture-then-grep
# (never `ssh ... | grep -q`: grep -q quitting early kills the producer
# with SIGPIPE under pipefail — see SC2337).
ONFAILURE_OUTBOX="$(ssh_root "grep -rlF 'converge start failed/refused' /persist/dxp4800-notify/spool/ || true")"
grep -q . <<< "${ONFAILURE_OUTBOX}" \
    || { echo "FAIL: scenario 7 (PB-6) — onfailure mail never reached the notify spool" >&2; exit 1; }
echo "PASS: scenario 7 (PB-6) — refused starts recorded + notified via OnFailure"
ssh_root "systemctl reset-failed dxp4800-site-converge.service dxp4800-site-converge.path" || true
ssh_root "systemctl restart dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 7 — path unit would not resume watching" >&2; exit 1; }
BASE_SCEN7_RECOVER="/tmp/scen7-recover-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN7_RECOVER}" || exit 1
ssh_root "printf '# flap recovery probe\n' | sudo tee -a /persist/user-persist/site.yaml >/dev/null" || true
wait_new_receipt "${BASE_SCEN7_RECOVER}" 180 || {
    echo "--- converge service+path status after recovery wait:" >&2
    ssh_root "systemctl status dxp4800-site-converge.service dxp4800-site-converge.path --no-pager" >&2 || true
    echo "--- converge journal tail:" >&2
    ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 30" >&2 || true
    exit 1
}
echo "PASS: scenario 7 — limiter reset, path unit fires again"
# Review-1 item-6: a SUCCESSFUL convergence is silent. The OnFailure mail
# above already proved failure notification arrival; this negative assert
# proves the recovery itself enqueued no success mail. Baseline-diff: only
# NEW receipts beyond the capture are considered (never filename-last).
SUCCESS_STAMPS="$(guest_receipts | BEFORE_FILE="${BASE_SCEN7_RECOVER}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    d = objs[f]
    assert d.get('notify') is None, 'success convergence must not notify: ' + repr(d.get('notify'))
    print(os.path.basename(f))")" || {
    echo "FAIL: scenario 7 (item-6) — success convergence still records a notify" >&2; exit 1; }
while IFS= read -r _rcpt; do
    [[ -n "${_rcpt}" ]] || continue
    SUCCESS_STAMP="${_rcpt%.json}"; SUCCESS_STAMP="${SUCCESS_STAMP#converge-}"
    if ssh_root "grep -rlF 'dxp4800 converge ${SUCCESS_STAMP}' /persist/dxp4800-notify/spool/ 2>/dev/null" >/tmp/scen7-success-outbox.log 2>/dev/null; then
        echo "FAIL: scenario 7 (item-6) — success convergence enqueued a mail (${_rcpt})" >&2
        cat /tmp/scen7-success-outbox.log >&2 || true
        exit 1
    fi
done <<< "${SUCCESS_STAMPS}"
echo "PASS: scenario 7 — success convergence stayed silent (no success mail)"

# ============ scenario 4 (broken YAML keeps old generation + boot) ============
echo "==> scenario 4: broken YAML must keep the old generation"
GEN_BEFORE="$(ssh_root "readlink /persist/system-persist/current" || true)"
ssh_root "printf '\n  BAD INDENT:\n   - [unclosed\n' | sudo tee -a /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 4 — cannot stage broken YAML" >&2; exit 1; }
if ssh_root "/usr/libexec/dxp4800/site-converge"; then
    echo "FAIL: scenario 4 — broken YAML converged (must fail closed)" >&2; exit 1
fi
GEN_AFTER="$(ssh_root "readlink /persist/system-persist/current" || true)"
[[ "${GEN_BEFORE}" == "${GEN_AFTER}" ]] \
    || { echo "FAIL: scenario 4 — generation moved on broken YAML" >&2; exit 1; }
echo "PASS: scenario 4 — broken YAML rejected, old generation kept"
# restore a valid declaration (drop the appended lines + flap comments);
# the path unit reconverges the repair (receipt-count wait, not sleep).
BASE_SCEN4_REPAIR="/tmp/scen4-repair-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN4_REPAIR}" || exit 1
ssh_root "sed -i -e '/^# flap/d' -e '/BAD INDENT/d' -e '/unclosed/d' /persist/user-persist/site.yaml" \
    || { echo "FAIL: scenario 4 — cannot repair the declaration" >&2; exit 1; }
wait_mutating_receipt "${BASE_SCEN4_REPAIR}" 180 || exit 1
GEN_FIXED="$(ssh_root "readlink /persist/system-persist/current" || true)"
[[ "${GEN_FIXED}" != "${GEN_BEFORE}" ]] \
    || { echo "FAIL: scenario 4 — repaired YAML did not converge" >&2; exit 1; }
echo "PASS: scenario 4 — repaired declaration converged again"
# PB-1 resident-app persistence: re-enable iscsi BEFORE the reboot (the
# 2b entry survives with its secrets_ref; only the flag was flipped).
# After the reboot it must be back active from the replayed wants — with
# no mutating converge in between (the post-boot receipt check below
# covers that for the app too).
# Deterministic converge (NOT the path unit): scenario 4's own repair
# converge may still be running when this edit lands, and a path trigger
# that fires while the service is active is swallowed (no second run),
# so a receipt-count wait can be satisfied by the WRONG receipt and the
# re-enable never converges — observed as changed:[] start:[] with the
# unit dead (run 49104325647). Scenario 3 uses this same stop-manual-
# converge-restart shape for the same reason.
BASE_SCEN4_REENABLE="/tmp/scen4-reenable-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN4_REENABLE}" || exit 1
ssh_root "systemctl stop dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 4 — cannot stop the path unit" >&2; exit 1; }
EDITED_YAML="$(ssh_root "cat /persist/user-persist/site.yaml" | python3 -c "import sys, yaml
doc = yaml.safe_load(sys.stdin)
for a in doc['apps']:
    if a.get('name') == 'iscsi':
        a['enabled'] = True
sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))")" \
    || { echo "FAIL: scenario 4 — cannot re-enable iscsi" >&2; exit 1; }
printf '%s\n' "${EDITED_YAML}" | ssh_root "tee /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 4 — cannot re-enable iscsi" >&2; exit 1; }
ssh_root "/usr/libexec/dxp4800/site-converge" \
    || { echo "FAIL: scenario 4 — re-enable converge failed" >&2; exit 1; }
ssh_root "systemctl start dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 4 — cannot restart the path unit" >&2; exit 1; }
wait_mutating_receipt "${BASE_SCEN4_REENABLE}" 180 || exit 1
ssh_root "systemctl is-active ${ISCSI_UNIT} >/dev/null" \
    || { echo "FAIL: scenario 4 — iscsi not active before the reboot (triage:)" >&2;
         guest_receipts | BEFORE_FILE="${BASE_SCEN4_REENABLE}" python3 -c "import os, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
fs = sorted(f for f in objs if os.path.basename(f) not in before)
assert fs, 'no NEW receipt beyond baseline'
for f in fs:
    d = objs[f]
    print('NEW-RECEIPT', os.path.basename(f))
    print(' refused:', d.get('refused'))
    print(' notes:', d.get('notes'))
    print(' base_action:', d.get('base_action'), 'changed:', d.get('changed'), 'pull:', d.get('apps_pulled'), 'start:', d.get('apps_start'))" >&2 || true;
         ssh_root "systemctl status ${ISCSI_UNIT} --no-pager" >&2 || true;
         ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 30" >&2 || true;
         ssh_root "ls -la /persist/system-persist/current/quadlets/ 2>&1" >&2 || true;
         exit 1; }
echo "PASS: scenario 4 — resident app enabled pre-reboot"
# PB-1 (reboot persistence): capture the receipt set before the reboot.
# After the boot, the declaration timers must already be live from the
# early-config replay — with no mutating converge in between.
capture_receipt_baseline /tmp/scen4-receipts-before.log || { echo "FAIL: scenario 4 — cannot capture receipts baseline" >&2; exit 1; }
# The scenario-3 fake base dispatched a stale slot-b UKI (same image
# bytes, fake release label; its pending record was already dropped as
# superseded). A reboot now would land on slot-b — which carries no
# test intrusions (no bind unit, no debug probe) — while every later
# assert needs them. Remove the stale UKI (scaffolding this harness
# created) so the boot returns to slot-a deterministically, and steer
# the one-shot there best-effort (a stale one-shot to the removed entry
# fails soft back to the newest remaining entry by design).
ssh_root "ls /efi/EFI/Linux/*slot-b+*.efi 2>/dev/null || true" > /tmp/scen4-stale.log 2>/dev/null || true
if grep -q . /tmp/scen4-stale.log 2>/dev/null; then
    ssh_root "rm -f /efi/EFI/Linux/*slot-b+*.efi" \
        || { echo "FAIL: scenario 4 — cannot remove stale slot-b UKI" >&2; exit 1; }
    echo "PASS: scenario 4 — stale slot-b UKI removed (boot returns to slot-a)"
fi
SLOT_A_UKI="$(ssh_root "ls /efi/EFI/Linux/*slot-a.efi 2>/dev/null | head -n 1" || true)"
if [[ -n "${SLOT_A_UKI}" ]]; then
    if ssh_root "bootctl set-oneshot $(basename "${SLOT_A_UKI}")" >/dev/null 2>&1; then
        echo "PASS: scenario 4 — one-shot steered to slot-a"
    else
        echo "WARN: scenario 4 — one-shot steer failed (loader falls back by design)"
    fi
fi
ssh_root "reboot" >/dev/null 2>&1 || true
wait_boot_count 2 "${TIMEOUT}" || exit 1
grep -qF "${EARLY_APPLIED}" "${SERIAL_LOG}" \
    || { echo "FAIL: scenario 4 — boot after broken YAML did not apply a generation" >&2; exit 1; }
echo "PASS: scenario 4 — boot continues on the kept generation"

# ============ post-boot-2 PB-1 asserts (reworked alpha.14) ==================
echo "==> post-boot-2: replayed generation live, no mutating converge"
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
# The stub binds survive the reboot (bind-mounts do not — but the bind
# UNIT re-establishes them Before early-config/converge on every boot,
# so the replay-queued starts land on the stubs from the first boot).
# Prove the binds hold instead of repairing them by hand.
for stub in podman sops; do
    ssh_root "mountpoint -q /usr/bin/${stub}" \
        || { echo "FAIL: post-boot-2 — stub ${stub} not bound (bind unit did not run)" >&2; exit 1; }
done
echo "PASS: post-boot-2 — contract stubs bound at boot (bind unit ran)"
# PB-1 (reboot persistence): the boot-2 timers are live from the
# early-config replay — no post-boot converge ran them. Any receipts that
# appeared across the reboot must be quiet ones (no-change), never a
# mutating converge. The quiet kind suffix stays LAST (kind-last naming),
# so endswith keeps matching.
ssh_root "systemctl is-active dxp4800-smart-collect.timer >/dev/null" \
    || { echo "FAIL: scenario 4 (PB-1) — smart timer not live after reboot" >&2; exit 1; }
# PB-1 resident app: the replayed quadlet wants must revive iscsi
# (enabled pre-reboot) with no post-boot converge (the receipt-quiet
# check below proves no converge ran). The queued start lands on the
# boot-bound stub BY ITSELF — poll for it (bounded). A manual start here
# would mask a queued-start regression (alpha.14 §4), so its absence is
# the assert: failure is loud, never repaired by hand.
POLL_BY=$((SECONDS + 180))
while ! ssh_root "systemctl is-active --quiet ${ISCSI_UNIT}" 2>/dev/null; do
    if (( SECONDS >= POLL_BY )); then break; fi
    sleep 5
done
ssh_root "systemctl is-active --quiet ${ISCSI_UNIT}" \
    || { echo "FAIL: scenario 4 (PB-1) — replayed iscsi not active after reboot (queued start regressed?)" >&2;
         ssh_root "systemctl status ${ISCSI_UNIT} --no-pager" >&2 || true;
         ssh_root "journalctl -u dxp4800-early-config.service --no-pager -n 20" >&2 || true;
         exit 1; }
echo "PASS: scenario 4 (PB-1) — resident app live after reboot (queued start, zero hand runs)"
[[ "$(ssh_root "systemctl is-enabled ${ISCSI_UNIT}" || true)" == *"generated"* ]] \
    || { echo "FAIL: scenario 4 (PB-1) — resident iscsi not generator-enabled after reboot" >&2; exit 1; }
# FragmentPath proves the loaded timer comes from the /run replay (the boot
# generator + early-config), not from a stale slot file. Capture-then-grep
# (never `ssh ... | grep -q`: grep -q quitting early kills the producer
# with SIGPIPE under pipefail — SC2337).
ssh_root "systemctl show dxp4800-smart-collect.timer -p FragmentPath" > /tmp/scen4-fragpath.log 2>/dev/null || true
grep -q /run/ /tmp/scen4-fragpath.log \
    || { echo "FAIL: scenario 4 (PB-1) — smart timer not served from /run after reboot" >&2; exit 1; }
scp -i "${WORK}/admin" -P "${SSHPORT}" -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null /tmp/scen4-receipts-before.log \
    "gitopsadmin@127.0.0.1:/tmp/scen4-before.txt" >/dev/null
# Any receipts that appeared across the reboot must be quiet (no-change):
# a mutating converge post-boot would mean the timers were (re)started by
# converge, not replayed by early-config.
BEFORE_SCEN4="$(ssh_root "cat /tmp/scen4-before.txt" || true)"
guest_receipts | BEFORE_SCEN4="${BEFORE_SCEN4}" python3 -c "import os
import sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
fs = sorted(objs)
before = set(l.strip().split('/')[-1] for l in os.environ.get('BEFORE_SCEN4', '').splitlines() if l.strip())
after = set(f.split('/')[-1] for f in fs)
new = sorted(after - before)
bad = [n for n in new if not n.endswith('-nochange.json')]
assert not bad, bad
print('post-boot receipts all quiet:', new)"
(( PIPESTATUS[0] == 0 && PIPESTATUS[1] == 0 )) \
    || { echo "FAIL: scenario 4 (PB-1) — mutating converge ran across the reboot" >&2; exit 1; }
echo "PASS: scenario 4 (PB-1) — timers live after reboot with no mutating converge"
# PB-1 broadened (post-reboot): every declaration timer live from /run.
# Boot-want EXECUTION proof (alpha.14 §4): the journal must show the
# oneshot ran THIS boot — a wants symlink alone also passes when nothing
# ever started. The disabled timer stays down. Together with FragmentPath
# this proves the early-config replay revived the WHOLE generation.
for unit in dxp4800-site-fetch.timer dxp4800-smart-collect.timer dxp4800-scrub.timer dxp4800-tempmon.timer; do
    ssh_root "systemctl is-active ${unit} >/dev/null" \
        || { echo "FAIL: scenario 4 (PB-1) — ${unit} not live after reboot" >&2; exit 1; }
    ssh_root "systemctl show ${unit} -p FragmentPath" > /tmp/scen4-one-frag.log 2>/dev/null || true
    grep -q /run/ /tmp/scen4-one-frag.log \
        || { echo "FAIL: scenario 4 (PB-1) — ${unit} not served from /run after reboot" >&2; exit 1; }
done
ssh_root "journalctl -b --no-pager -u dxp4800-smart-collect.service" > /tmp/scen4-smart.log 2>/dev/null || true
grep -q "Starting " /tmp/scen4-smart.log \
    || { echo "FAIL: scenario 4 (PB-1) — smart-collect never started after reboot (link without execution)" >&2; exit 1; }
if ssh_root "systemctl is-active dxp4800-borg-backup.timer >/dev/null" 2>/dev/null; then
    echo "FAIL: scenario 4 (PB-1) — disabled borg timer live after reboot" >&2; exit 1
fi
TZ_NOW="$(ssh_root "timedatectl show -p Timezone --value" || true)"
[[ "${TZ_NOW}" == "Asia/Tokyo" ]] \
    || { echo "FAIL: scenario 4 — timedatectl reports '${TZ_NOW}' after reboot, want Asia/Tokyo" >&2; exit 1; }
echo "PASS: scenario 4 — full generation live after reboot (timers + boot-want executed, borg down, TZ JST)"
# ============ scenario 8 (boot-time converge heals a missing generation) ==
echo "==> scenario 8: no generation + placed declaration must heal at boot"
# M-1: the heal must prove a NETWORK-REQUIRED pull with phase-0 ORDER —
# not just any pull. The path unit is STOPPED before staging so no
# pre-reboot converge can satisfy the pull (old order would also pass a
# cumulative grep). podman.log is baselined: only a pull NEW beyond the
# baseline counts, and the stub pull itself is conditional (fails unless
# the generated network materialized + an address is assigned — old
# pull-before-network order fails the stub). Base fetch is exercised by
# the hermetic order unit (phase-0 swap+replay+networkd before base/pull);
# the live heal proves the pull half, the unit proves the fetch half.
ssh_root "systemctl stop dxp4800-site-converge.path" \
    || { echo "FAIL: scenario 8 — cannot stop the path unit (pre-reboot pull route open)" >&2; exit 1; }
echo "PASS: scenario 8 — path unit stopped (pre-reboot converge blocked)"
ssh_root "wc -l < /persist/test-stubs/podman.log 2>/dev/null || echo 0" > /tmp/scen8-podman-before.log 2>/dev/null \
    || { echo "FAIL: scenario 8 — cannot baseline podman.log" >&2; exit 1; }
PODMAN_BEFORE="$(cat /tmp/scen8-podman-before.log 2>/dev/null || echo 0)"
[[ "${PODMAN_BEFORE}" =~ ^[0-9]+$ ]] || { echo "FAIL: scenario 8 — podman baseline unreadable (${PODMAN_BEFORE})" >&2; exit 1; }
[[ -s /tmp/scen8-podman-before.log ]] || { echo "FAIL: scenario 8 — podman baseline empty (capture failed)" >&2; exit 1; }
echo "PASS: scenario 8 — podman.log baselined at ${PODMAN_BEFORE} lines"
EDITED_YAML="$(ssh_root "cat /persist/user-persist/site.yaml" | python3 -c "import sys, yaml
doc = yaml.safe_load(sys.stdin)
for a in doc['apps']:
    if a.get('name') == 'smart':
        a['image'] = 'ghcr.io/chalharu/dxp4800-smart@sha256:' + 'd' * 64
sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))")" \
    || { echo "FAIL: scenario 8 — cannot stage the pull-required digest" >&2; exit 1; }
printf '%s\n' "${EDITED_YAML}" | ssh_root "tee /persist/user-persist/site.yaml >/dev/null" \
    || { echo "FAIL: scenario 8 — cannot stage the pull-required digest" >&2; exit 1; }
ssh_root "rm -f /persist/dxp4800-converge/apps.json /persist/dxp4800-converge/declaration.sha" \
    || { echo "FAIL: scenario 8 — cannot wipe converge state (stateless heal proof)" >&2; exit 1; }
ssh_root "rm -rf /persist/system-persist" \
    || { echo "FAIL: scenario 8 — cannot wipe the generation in-guest" >&2; exit 1; }
ssh_root "test ! -e /persist/system-persist" \
    || { echo "FAIL: scenario 8 — system-persist not removed" >&2; exit 1; }
# The stopped path must have blocked the pre-reboot pull: podman.log
# unchanged since baseline (otherwise the heal proof below would match a
# pre-reboot pull, not the boot-time one).
PODMAN_STAGED="$(ssh_root "wc -l < /persist/test-stubs/podman.log 2>/dev/null || echo 0" || true)"
[[ "${PODMAN_STAGED}" == "${PODMAN_BEFORE}" ]] \
    || { echo "FAIL: scenario 8 — podman.log grew pre-reboot (${PODMAN_BEFORE} -> ${PODMAN_STAGED}; path stop failed to block)" >&2; exit 1; }
echo "PASS: scenario 8 — pull-required digest staged, state wiped, system-persist removed (no pre-reboot pull; starting condition)"
BASE_SCEN8="/tmp/scen8-receipts-before.log"
capture_receipt_baseline "${BASE_SCEN8}" || exit 1
DEGRADED_BEFORE="$(grep -cF "${EARLY_DEGRADED}" "${SERIAL_LOG}" 2>/dev/null || true)"
REBOOTS_BEFORE="$(grep -cF "Rebooting." "${SERIAL_LOG}" 2>/dev/null || true)"
ssh_root "reboot" >/dev/null 2>&1 || true
REBOOT_BY=$((SECONDS + 120))
while [[ "$(grep -cF "Rebooting." "${SERIAL_LOG}" 2>/dev/null || true)" -le "${REBOOTS_BEFORE}" ]]; do
    if (( SECONDS >= REBOOT_BY )); then
        echo "FAIL: scenario 8 — reboot never initiated" >&2; exit 1
    fi
    sleep 5
done
wait_boot_count 3 "${TIMEOUT}" || exit 1
[[ "$(grep -cF "${EARLY_DEGRADED}" "${SERIAL_LOG}" 2>/dev/null || true)" -gt "${DEGRADED_BEFORE}" ]] \
    || { echo "FAIL: scenario 8 — boot 3 did not start degraded (no generation to heal from)" >&2; exit 1; }
echo "PASS: scenario 8 — boot 3 started with no generation (early-config degraded)"
# The generation must exist again — created by the BOOT-TIME converge
# (WantedBy multi-user), not by hand. SSH itself is the network proof:
# the pre-boot network was image defaults (unreachable); reachability now
# means the generated network config materialized and networkd restarted.
wait_mutating_receipt "${BASE_SCEN8}" 300 || exit 1
ssh_root "test -L /persist/system-persist/current" \
    || { echo "FAIL: scenario 8 — boot-time converge created no generation" >&2; exit 1; }
echo "PASS: scenario 8 — generation re-created by boot-time converge"
wait_ssh_admin 300 || { debug_ssh_once; exit 1; }
echo "PASS: scenario 8 — network reachable after boot-time converge (SSH up)"
# The converge that healed must be a MUTATING run (proves it converged,
# not fast-pathed): the last receipt carries a non-empty change set.
# On failure, dump the receipt set (names + changed/refused/notify) plus
# the converge service state and journal, so the run is diagnosable
# from the job log, not just the serial.
guest_receipts | BEFORE_FILE="${BASE_SCEN8}" python3 -c "import os, re, sys, json
objs = {}
cur = None
for line in sys.stdin:
    if line.startswith(\"== \"):
        cur = line[3:].strip()
        objs[cur] = []
    elif cur is not None:
        objs[cur].append(line)
objs = {p: json.loads(\"\".join(b)) for p, b in objs.items() if \"\".join(b).strip()}
before = set(l.strip() for l in open(os.environ['BEFORE_FILE'], encoding='utf-8') if l.strip())
new = sorted(f for f in objs if os.path.basename(f) not in before)
for f in new:
    d = objs[f]
    print('NEW-RECEIPT', os.path.basename(f), 'changed:', d.get('changed'), 'refused:', d.get('refused'), 'notify:', d.get('notify'), 'kind:', d.get('kind', 'converge'))
plain = [f for f in new if re.match(r'^converge-[0-9]{8}T[0-9]{6}Z-[0-9]+\.json$', os.path.basename(f))]
healed = [f for f in plain if objs[f].get('changed')]
assert healed, 'no NEW mutating plain converge receipt beyond baseline'
print('HEALED-BY-CONVERGE', os.path.basename(healed[-1]), 'changed:', len(objs[healed[-1]]['changed']))"
(( PIPESTATUS[0] == 0 && PIPESTATUS[1] == 0 )) \
    || { echo "FAIL: scenario 8 — no mutating converge receipt for the heal (guest triage:)" >&2;
         ssh_root "systemctl status dxp4800-site-converge.service --no-pager -n 5" >&2 || true;
         ssh_root "journalctl -u dxp4800-site-converge.service --no-pager -n 30" >&2 || true;
         ssh_root "ls -la /persist/system-persist/ 2>&1 | head" >&2 || true;
         exit 1; }
echo "PASS: scenario 8 — mutating boot-time converge receipt recorded"
# M-1 proof: the heal pulled the staged digest NEW beyond the pre-reboot
# baseline (network-required pull ran on the freshly materialized
# declared network during the boot heal — not pre-reboot, not skipped
# via surviving state). The stub pull itself is conditional (refuses
# unless the generated network + address exist), so an old-order heal
# (pull before phase-0 network) would fail the stub loudly.
ssh_root "tail -n +$((PODMAN_BEFORE + 1)) /persist/test-stubs/podman.log 2>/dev/null || true" > /tmp/scen8-podman-new.log 2>/dev/null \
    || { echo "FAIL: scenario 8 — cannot read podman.log tail beyond baseline" >&2; exit 1; }
[[ -s /tmp/scen8-podman-new.log ]] || { echo "FAIL: scenario 8 (M-1) — no podman activity beyond baseline (heal pulled nothing)" >&2; exit 1; }
grep -q 'pull ghcr.io/chalharu/dxp4800-smart@sha256:dddd' /tmp/scen8-podman-new.log \
    || { echo "FAIL: scenario 8 (M-1) — staged digest not pulled NEW beyond baseline (network-required pull missing)" >&2;
         echo "--- podman tail beyond baseline:" >&2; cat /tmp/scen8-podman-new.log >&2 || true; exit 1; }
if grep -q 'stub-pull refused' /tmp/scen8-podman-new.log; then
    echo "FAIL: scenario 8 (M-1) — stub refused a pull (phase-0 network not materialized first; order violated)" >&2
    cat /tmp/scen8-podman-new.log >&2 || true
    exit 1
fi
echo "PASS: scenario 8 (M-1) — network-required pull ran NEW during the boot heal (baseline diff, order-conditional stub)"
# PB-6 degraded-notify arrival in-band: gate-watch mails the degraded
# story when the sender confirms enqueue — the boot healed itself, but
# the degraded start is still news. Bounded serial wait (never an
# SSH operation: the serial is observation, not operation).
GATE_BY=$((SECONDS + 300))
while ! grep -qF "${GATE_MAILED_DEGRADED}" "${SERIAL_LOG}" 2>/dev/null; do
    if (( SECONDS >= GATE_BY )); then
        echo "FAIL: scenario 8 (PB-6) — gate-watch never mailed the degraded story" >&2
        exit 1
    fi
    sleep 5
done
echo "PASS: scenario 8 (PB-6) — degraded story mailed (gate-watch arrival on serial)"
for unit in dxp4800-site-fetch.timer dxp4800-smart-collect.timer dxp4800-scrub.timer dxp4800-tempmon.timer; do
    ssh_root "systemctl is-active ${unit} >/dev/null" \
        || { echo "FAIL: scenario 8 — ${unit} not live after boot-time heal" >&2; exit 1; }
done
echo "PASS: scenario 8 — declaration timers live after boot-time heal (no second reboot)"
# TZ here proves the SLOT-BAKED direct link (spec: TZ rides the base
# deploy), not generation-driven TZ — the generation carries only the
# audit record. Not counted as a generation-driven proof (M-3).
TZ_NOW="$(ssh_root "timedatectl show -p Timezone --value" || true)"
[[ "${TZ_NOW}" == "Asia/Tokyo" ]] \
    || { echo "FAIL: scenario 8 — timedatectl reports '${TZ_NOW}' after heal, want Asia/Tokyo" >&2; exit 1; }
echo "PASS: scenario 8 — timedatectl reports Asia/Tokyo after boot-time heal (generation symlink, no base redeploy)"
ssh_root "systemctl is-active --quiet ${ISCSI_UNIT}" \
    || { echo "FAIL: scenario 8 — resident iscsi not revived by the heal" >&2; exit 1; }
echo "PASS: scenario 8 — first boot from a placed declaration converges generations, network (phase-0), timers + pull (no serial operation)"

echo ""
echo "ALL GITOPS QEMU SCENARIOS PASSED (1..8 boot-time heal + TZ round-trip + order proofs)"
