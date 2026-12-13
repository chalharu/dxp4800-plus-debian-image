#!/usr/bin/env bash
# DXP4800 Plus updater: deploy a new image tarball into the inactive A/B slot.
#
# Usage:
#   update.sh --slot a|b|auto --image <tarball (.tar.gz or .tar)>
#             [--sha256 <file|hex>] [--ssh-key key.pub] [--admin-user <name>]
#             [--root-dev /dev/...] [--esp /efi] [--tries N] [--config update.conf]
#             [--cmdline-extra "<opts>"] [--dry-run] [--yes]
#
# Flow:
#   1. Resolve target slot (auto = the one NOT currently booted).
#   2. Verify the tarball against --sha256 when given (CI publishes
#      SHA256SUMS next to every image; deploying unverified bytes as root
#      is refused by policy, hence the loud warning when omitted). The
#      payload is a gzip tarball (.tar.gz); plain .tar stays accepted so
#      older payloads keep deploying (no flag day).
#   3. Recreate @slot-<x> (read-write), extract the tarball, ensure every
#      fstab mountpoint exists as a directory (the booted slot is read-only
#      so systemd cannot create them; a missing /persist used to break SSH
#      and firstboot on hardware), seed @persist/hostid from the running
#      slot when missing (never overwrite), install site .network files,
#      the slot timezone and the slot hostname (/etc/hostname; /etc/hosts
#      is aligned only when it references the image default name),
#      install the admin SSH key, provision the
#      admin user when --admin-user is given (key-only account + sshd Match
#      mapping + NOPASSWD sudo, authorized_keys.d owned by that user for
#      sshd StrictModes), and write the ZFS pool gate config when provided.
#   4. Build a UKI with ukify from the slot's kernel+initrd, embedding an
#      os-release that names the slot and image version (so the
#      systemd-boot menu / bootctl list tells slot-a from slot-b).
#      command line pins the slot and mounts it read-only:
#      root=LABEL=dxp4800-root rootflags=subvol=@slot-<x>,degraded ro
#      The UKI is installed as /EFI/Linux/dxp4800-g<gen>-slot-<x>+<tries>.efi
#      so systemd-boot automatic boot assessment counts attempts. <gen> is a
#      per-deploy generation (max generation on the ESP + 1). The generation
#      is ALSO embedded into the UKI version as <image-ver>.g<gen> (alpha.11:
#      filename generation alone does NOT sort — systemd-boot sorts Type #2
#      by .osrel VERSION_ID per the Boot Loader Spec Sorting rules, then by
#      filename version-sort; same upstream versions tie without the suffix,
#      and hardware 2026-12-09 showed the bless side winning the tie).
#      With the suffix every deploy is strictly newer than every previous
#      one, so automatic selection boots the just-deployed slot first and,
#      once its counter is exhausted (bad sorts after all non-bad), falls
#      back to the previous slot. loader.conf carries NO `default` line on
#      purpose: pinning a slot glob would re-select even a counter-exhausted
#      (bad) entry and fallback would never happen. As belt-and-braces the
#      deploy also sets LoaderEntryOneShot to the new entry (counter-less ID,
#      fail-soft when efivars/bootctl are unavailable): the first reboot is
#      then steered even if sorting ever ties again. The failure path
#      (autoreboot) re-arms the one-shot to itself while tries remain.
#      BOTH the old (gen-less) and the new UKI names of the slot are removed
#      first so a stale kernel can never shadow the new deployment.
#   5. Refresh loader.conf for the new slot (no pinned `default`: the
#      newest generation-ordered entry auto-boots, see above) and seal the
#      slot read-only (read-only at rest; the booted slot mounts read-only
#      too — runtime state lives in /persist, /run and tmpfs, see docs).
#
# Rollback: dxp4800-boot-complete.service (inside the image) blesses a healthy
# boot via `systemd-bless-boot good`. If the new slot never reports healthy,
# the bootloader's attempt counter falls back to the previous slot.
set -euo pipefail

# sbin tools (blkid, btrfs, useradd, ...) live outside the minimal PATH of a
# `su` (without `-`) shell. Append the sbin dirs (not prepend) so a caller
# override earlier in PATH — e.g. a test stub for findmnt/blkid — keeps
# precedence: after this, a command -v miss genuinely means "not
# installed", never "not on PATH".
if [[ ":${PATH}:" != *":/usr/sbin:"* ]]; then
    PATH="${PATH}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"
    export PATH
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

SLOT="auto"; IMAGE=""; IMAGE_SHA256=""; SSH_KEY=""; ADMIN_USER=""
ROOT_DEV=""; ESP="/efi"; TRIES=3; CONFIG=""; CMDLINE_EXTRA=""
DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,27p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --slot) SLOT="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        --sha256) IMAGE_SHA256="${2:?}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2:?}"; shift 2 ;;
        --admin-user) ADMIN_USER="${2:?}"; shift 2 ;;
        --root-dev) ROOT_DEV="${2:?}"; shift 2 ;;
        --esp) ESP="${2:?}"; shift 2 ;;
        --tries) TRIES="${2:?}"; shift 2 ;;
        --config) CONFIG="${2:?}"; shift 2 ;;
        --cmdline-extra) CMDLINE_EXTRA="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "${IMAGE}" ]] || { echo "error: --image <tarball> is required" >&2; exit 2; }
if [[ -n "${ADMIN_USER}" ]]; then
    [[ -n "${SSH_KEY}" ]] \
        || { echo "error: --admin-user requires --ssh-key (the key mapped to that user)" >&2; exit 2; }
    [[ "${ADMIN_USER}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] \
        || { echo "error: --admin-user must match ^[a-z_][a-z0-9_-]{0,31}$" >&2; exit 2; }
    # GitOps images stage update.sh WITHOUT provision-admin.sh (the baked
    # uid-based sudoers replaces per-deploy provisioning): fail closed here
    # with the reason instead of dying mid-deploy on a missing helper.
    [[ -x "${SCRIPT_DIR}/provision-admin.sh" ]] \
        || { echo "error: --admin-user needs provision-admin.sh next to update.sh (absent in GitOps images by design; admin identity comes from the site declaration)" >&2; exit 2; }
fi
[[ "${SLOT}" == a || "${SLOT}" == b || "${SLOT}" == auto ]] \
    || { echo "error: --slot must be a, b, or auto" >&2; exit 2; }
[[ "${TRIES}" =~ ^[0-9]+$ && "${TRIES}" -ge 1 ]] \
    || { echo "error: --tries must be a positive integer" >&2; exit 2; }

# All host commands this updater invokes, with the package providing each.
# Checked here — before the dry-run plan AND before anything is verified or
# mounted — so a missing tool aborts up front naming its package. The
# dry-run therefore runs the same prerequisite gate as a real deploy: a
# plan that prints under --dry-run must also be executable.
# (useradd for --admin-user is checked inside provision-admin.sh itself.)
require() { # <command> <package>
    command -v "$1" >/dev/null 2>&1 \
        || { echo "error: $1 missing (install package '$2' on the deploying host)" >&2; exit 1; }
}
require btrfs btrfs-progs
require ukify systemd-ukify
require objcopy binutils
require tar tar
require sha256sum coreutils
require blkid util-linux
require mount util-linux
require umount util-linux

# Tarball format is decided explicitly here, never by GNU tar's implicit
# auto-detect: .tar.gz/.tgz by extension, anything else by a gzip-magic
# (1f 8b) probe when the file exists (dry-run fixtures may not exist yet;
# the extension alone then decides the plan). The listing and extraction
# below pass --gzip explicitly for gzip payloads, plain flags otherwise.
TAR_IS_GZ=0
case "${IMAGE}" in
    *.tar.gz|*.tgz) TAR_IS_GZ=1 ;;
esac
if [[ "${TAR_IS_GZ}" -eq 0 && -f "${IMAGE}" ]]; then
    # NOTE: capture-then-compare, never `head | grep` (SIGPIPE under
    # pipefail reads as "no match", see SC2337).
    if [[ "$(head -c 2 "${IMAGE}" | od -An -tx1 | tr -d ' \n')" == "1f8b" ]]; then
        TAR_IS_GZ=1
    fi
fi
TAR_DECOMPRESS=()
if [[ "${TAR_IS_GZ}" -eq 1 ]]; then
    # gzip unpacks on the deploying host (every Debian host has it; zstd
    # does not exist there, xz is slow to unpack — hence gzip by design).
    require gzip gzip
    TAR_DECOMPRESS=(--gzip)
fi

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

current_slot() {
    local cmdline
    cmdline="$(tr '\0' ' ' < /proc/cmdline 2>/dev/null || echo "")"
    if [[ "${cmdline}" =~ subvol=@slot-(a|b) ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "unknown"
    fi
}

ACTIVE="$(current_slot)"
if [[ "${SLOT}" == "auto" ]]; then
    case "${ACTIVE}" in
        a) SLOT="b" ;;
        b) SLOT="a" ;;
        *) SLOT="a"; echo "note: active slot undetectable (not booted from A/B?), defaulting target to 'a'" ;;
    esac
fi

# Allow overriding the block device / ESP for installers and rescue.
if [[ -z "${ROOT_DEV}" ]]; then
    ROOT_DEV="$(findmnt -n -o SOURCE / 2>/dev/null || echo "")"
    if [[ -z "${ROOT_DEV}" ]]; then
        ROOT_DEV="/dev/disk/by-label/dxp4800-root"
    fi
fi
# A booted btrfs subvolume reports SOURCE with a [/subvol] suffix
# (/dev/nvme0n1p2[/@slot-b], seen on hardware); strip it so blkid and the
# later subvol=/ mount see the plain block device. Explicit --root-dev
# values pass through the same strip, so a copied findmnt value keeps
# working. The by-label fallback carries no suffix and is unchanged.
ROOT_DEV="${ROOT_DEV%%\[*}"

# Fail-closed root check shared by the dry-run and real paths (read-only
# blkid probe, so it is safe to run in a dry-run): the target must be a
# btrfs filesystem, otherwise neither a plan nor a deploy may proceed.
check_root_btrfs() {
    # NOTE: no `blkid | grep -q` pipe here: under `set -o pipefail`,
    # grep -q quitting early kills the producer with SIGPIPE (exit 141),
    # which would read as "no match". Compare the captured value instead.
    [[ "$(blkid -o value -s TYPE "${ROOT_DEV}" 2>/dev/null || true)" == "btrfs" ]] \
        || { echo "error: ${ROOT_DEV} is not a btrfs filesystem (refusing to deploy)" >&2; return 1; }
}

# Optional external site configuration (keys for future Secure Boot signing,
# POOLS for the boot health gate, MOUNTPOINT_DIRS for site-owned mountpoint
# skeleton directories, NETWORK_DIR for site .network files installed into
# the slot, TIMEZONE for the slot clock, HOSTNAME for the slot hostname).
# Lives outside this repo. Review 15, item-4: the deployer honors the
# environment (converge passes TIMEZONE/MOUNTPOINT_DIRS that way) — an
# explicit --config file wins when it sets a value (sourced after, so a
# set value overwrites the environment; an unset value keeps it).
# Addendum16, item-6: HOSTNAME is EXCLUDED from environment honoring —
# bash auto-sets HOSTNAME to the current host name at startup, so an
# inherited value would bake the running host's name (converge host)
# or the rescue machine's name (manual deploy) into the new slot, and
# an uppercase/underscore value would fail the deploy loud for no
# declared reason. Converge passes the declared hostname explicitly
# (deploy_env); manual deploys set HOSTNAME in --config. An ambient
# HOSTNAME is ignored, never baked.
POOLS="${POOLS:-}"
MOUNTPOINT_DIRS="${MOUNTPOINT_DIRS:-}"
NETWORK_DIR="${NETWORK_DIR:-}"
TIMEZONE="${TIMEZONE:-}"
HOSTNAME=""
SIGN_ARGS=()
if [[ -n "${CONFIG}" ]]; then
    [[ -f "${CONFIG}" ]] || { echo "error: config file not found: ${CONFIG}" >&2; exit 2; }
    # shellcheck disable=SC1090
    source "${CONFIG}"
    [[ -z "${SecureBootPrivateKey:-}" ]] || SIGN_ARGS+=(--secure-boot-private-key="${SecureBootPrivateKey}")
    [[ -z "${SecureBootCertificate:-}" ]] || SIGN_ARGS+=(--secure-boot-certificate="${SecureBootCertificate}")
fi

# Skeleton directories for site-owned mountpoints (alpha.8, way 3): the pool
# root dataset mounts at /mnt/tank, but a sealed slot is read-only, so that
# directory must already exist in the deployed bytes. The deploy — the
# slot's only writable moment — creates whatever absolute directories the
# site declares in MOUNTPOINT_DIRS (space-separated). Unset or empty means
# no skeleton (the plain image stays untouched). Validation is fail-closed
# and runs before the dry-run plan prints, so both paths share one gate.
SKELETON_DIRS=()
parse_skeleton_dirs() {
    local d comp
    SKELETON_DIRS=()
    # Word-split the space-separated site list on purpose.
    # shellcheck disable=SC2086
    for d in ${MOUNTPOINT_DIRS}; do
        [[ "${d}" == /* ]] \
            || { echo "error: MOUNTPOINT_DIRS entry '${d}' is not an absolute path" >&2; return 1; }
        [[ "${d}" != "/" ]] \
            || { echo "error: MOUNTPOINT_DIRS must not list '/' itself" >&2; return 1; }
        [[ "${d}" != *"//"* ]] \
            || { echo "error: MOUNTPOINT_DIRS entry '${d}' has an empty path segment ('//')" >&2; return 1; }
        while [[ "${d}" == */ ]]; do d="${d%/}"; done
        local IFS='/'
        local -a PARTS
        read -ra PARTS <<< "${d}"
        for comp in "${PARTS[@]}"; do
            [[ "${comp}" != ".." ]] \
                || { echo "error: MOUNTPOINT_DIRS entry '${d}' contains '..' (must stay inside the slot)" >&2; return 1; }
            [[ "${comp}" != "." ]] \
                || { echo "error: MOUNTPOINT_DIRS entry '${d}' contains '.' (not a canonical path)" >&2; return 1; }
        done
        SKELETON_DIRS+=("${d}")
    done
}
parse_skeleton_dirs || exit 2

# Site network identity (alpha.9): static IP and timezone used to be
# hand-copied into each new slot after deploy (and forgotten until the NAS
# went unreachable / showed UTC after a reboot). The deploy — the slot's
# only writable moment — now stages them like POOLS and the skeleton:
# NETWORK_DIR (a directory of site .network files, installed into the
# slot's /etc/systemd/network/) and TIMEZONE (a zoneinfo name, e.g.
# Asia/Tokyo, baked as the slot's direct /etc/localtime symlink,
# validated here against the slot's zoneinfo). A site file sorts
# before the image default 20-igc.network, so for an interface both match
# the site file wins (networkd applies the lexically first match).
# Timezone shape (alpha.14 §2): always the direct link — never an
# indirection. The slot root is read-only, so no boot-time step can
# rewrite /etc/localtime through / itself; and timedated resolves it
# with a SINGLE readlink (verified against the v257 sources: no
# SYSTEMD_ETC_LOCALTIME override exists there), so an indirection would
# display empty in `timedatectl` on an otherwise correct host.
# Early-config and converge verify the effective zone against the
# declaration every run (loud on mismatch, repaired live through a
# private top-level btrfs mount with flag toggle + read-back verify —
# no / remount); a stale bake is re-aimed from the same declaration by
# that path, and the bake stays only the initial value for diskless
# boots.
# Validation is fail-closed and runs before the dry-run plan prints, so
# both paths share one gate. Test hook: DXP4800_HOSTID_SRC overrides the
# running-host hostid source below (default /etc/hostid) so the seeding
# logic is testable without touching the test host's identity.
NET_FILES=()
parse_site_network() {
    local f base other
    if [[ -n "${TIMEZONE}" ]]; then
        [[ "${TIMEZONE}" =~ ^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)*$ ]] \
            || { echo "error: TIMEZONE '${TIMEZONE}' is not a plain zoneinfo name (no '..', no leading/trailing '/')" >&2; return 1; }
    fi
    if [[ -n "${NETWORK_DIR}" ]]; then
        [[ -d "${NETWORK_DIR}" ]] \
            || { echo "error: NETWORK_DIR '${NETWORK_DIR}' is not a directory" >&2; return 1; }
        for f in "${NETWORK_DIR}"/*.network; do
            [[ -e "${f}" ]] || continue
            [[ -f "${f}" && ! -L "${f}" ]] \
                || { echo "error: NETWORK_DIR entry '${f}' is not a regular file" >&2; return 1; }
            base="$(basename "${f}")"
            [[ "${base}" =~ ^[A-Za-z0-9_@.\-]+\.network$ ]] \
                || { echo "error: NETWORK_DIR entry '${base}' is not a plain <name>.network file" >&2; return 1; }
            NET_FILES+=("${f}")
        done
        if (( ${#NET_FILES[@]} == 0 )); then
            echo "error: NETWORK_DIR '${NETWORK_DIR}' holds no .network files (nothing would be installed; leave NETWORK_DIR unset for no overrides)" >&2
            return 1
        fi
        for other in "${NETWORK_DIR}"/*; do
            [[ -e "${other}" ]] || continue
            [[ "${other}" == *.network ]] && continue
            echo "warning: NETWORK_DIR entry '$(basename "${other}")' is not a .network file; ignoring" >&2
        done
    fi
}
parse_site_network || exit 2

# Site hostname (alpha.10): host.conf HOSTNAME (e.g. nas102) is staged into
# the site config as HOSTNAME for the updater (slot /etc/hostname). Empty
# keeps the image default (dxp4800). Validated fail-closed here, before the
# dry-run plan, like TIMEZONE: lowercase letters, digits and hyphens,
# 1-63 chars, never starting or ending with a hyphen.
if [[ -n "${HOSTNAME}" ]]; then
    [[ "${HOSTNAME}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
        || { echo "error: HOSTNAME '${HOSTNAME}' is not a valid hostname (lowercase alnum + hyphen, 1-63 chars, no leading/trailing hyphen)" >&2; exit 2; }
fi

TARGET_SUBVOL="@slot-${SLOT}"
# Deploy generation (alpha.11): the new slot's UKI embeds a per-deploy
# generation in TWO places so the loader's newest-first automatic selection
# boots the just-deployed slot and falls back once the counter is exhausted
# (a pinned `default` glob would re-select even the exhausted entry):
#   (a) filename dxp4800-g<gen>-slot-<x>+<tries>.efi (max ESP generation + 1;
#       ESP without any generation-ordered UKI starts at 1), and
#   (b) the UKI .osrel VERSION_ID <image-ver>.g<gen> — the sort-effective
#       field. systemd-boot sorts Type #2 by .osrel VERSION_ID (Boot Loader
#       Spec Sorting: bad sorts after all non-bad; then sort-key/machine-id/
#       version, else filename version-sort; Type #2 has no sort-key or
#       machine-id, so VERSION_ID then filename decide). Filename generation
#       alone does NOT break a same-version tie — hardware 2026-12-09
#       (alpha.9 redeployed onto slot-a, bless side slot-b won). The .g<gen>
#       suffix is strictly monotonic per deploy (UAPI Version Format: '+' is
#       a separator and SHOULD NOT be used; '.' separates components, so
#       <ver>.g5 > <ver>.g4 > <ver> numerically), making every deploy newer
#       than every previous one even for identical upstream versions.
# In dry-run the ESP may be absent, so the plan shows symbolic placeholders
# instead of failing the plan.
ESP_MAX_GEN=0
if [[ -d "${ESP}/EFI/Linux" ]]; then
    for uki_path in "${ESP}"/EFI/Linux/*.efi; do
        [[ -e "${uki_path}" ]] || continue
        uki_base="$(basename "${uki_path}")"
        if [[ "${uki_base}" =~ ^dxp4800-g([0-9]+)-slot-[ab] ]]; then
            if (( BASH_REMATCH[1] > ESP_MAX_GEN )); then
                ESP_MAX_GEN="${BASH_REMATCH[1]}"
            fi
        fi
    done
    DEPLOY_GEN="$(( ESP_MAX_GEN + 1 ))"
elif [[ "${DRY_RUN}" -eq 1 ]]; then
    # Symbolic: the ESP is not readable here, the real number follows the
    # same rule at deploy time.
    DEPLOY_GEN=""
else
    DEPLOY_GEN=1
fi
if [[ -n "${DEPLOY_GEN}" ]]; then
    NEW_UKI="dxp4800-g${DEPLOY_GEN}-slot-${SLOT}+${TRIES}.efi"
    NEW_UKI_ONESHOT="dxp4800-g${DEPLOY_GEN}-slot-${SLOT}.efi"
else
    NEW_UKI="dxp4800-g<GEN>-slot-${SLOT}+${TRIES}.efi"
    NEW_UKI_ONESHOT="dxp4800-g<GEN>-slot-${SLOT}.efi"
fi
# Pre-userspace failure coverage (rollback scenario B): the UKI embeds the
# initrd, so a broken slot root (or initrd) fails in initrd emergency or a
# kernel panic — both before boot-complete can run.
# Unmanned recovery from ANY emergency shell (initrd or main system) is
# provided by the image, not the cmdline:
# builder/mkosi.skeleton/usr/lib/systemd/system/emergency.service.d/
# 10-dxp4800-unmanned-reboot.conf queues a reboot before sulogin starts
# (root is locked by design, so a prompt could never be answered — it
# would wedge the boot with nobody to answer it). The cmdline CANNOT do
# this: rd.emergency=reboot is dracut-only (our initrd is mkosi's
# systemd-native initrd, which ignores it — proven by the alpha.15 T2
# QEMU boot, which prompted despite it), and the tempting
# systemd.emergency_action=reboot does not exist (no such option in
# systemd v257 source/docs; the parser symbol only serves
# CtrlAltDelBurstAction=). panic=60 reboots 60s after a panic; either way
# systemd-boot's attempt counter advances and the loader falls back.
# (An oops is deliberately NOT escalated: oops=panic would reboot-loop a
# blessed slot on a flaky driver with no counter to stop it.)
CMDLINE="root=LABEL=dxp4800-root rootflags=subvol=${TARGET_SUBVOL},degraded ro console=tty0 console=ttyS0,115200n8 panic=60"
# Site/test hook for extra kernel parameters (appended verbatim). The image
# default stays untouched; e.g. QEMU harnesses blacklist the virtual
# CD-ROM here (its empty-media probes stall udev coldplug past the device
# timeout, which would hide the real device under test).
if [[ -n "${CMDLINE_EXTRA}" ]]; then
    CMDLINE="${CMDLINE} ${CMDLINE_EXTRA}"
fi

# Display version for the UKI-embedded os-release: the slot and the image
# version must be recognizable in the systemd-boot menu / bootctl list. The
# tarball name carries the version (dxp4800-host_<ver>.tar.gz, plain .tar
# stays accepted); anything else deploys as "unknown" rather than guessing
# wrong. Alpha.11: the sort-effective VERSION_ID carries the deploy
# generation as <image-ver>.g<gen> (see generation block above), so the
# loader's version-sort orders every deploy strictly newer than every
# previous one — including same-version redeploys. PRETTY_NAME keeps the
# same string for the menu.
IMAGE_VERSION="unknown"
TARBALL_BASE="$(basename "${IMAGE}")"
if [[ "${TARBALL_BASE}" =~ ^dxp4800-host_(.+)\.tar(\.gz)?$ ]]; then
    IMAGE_VERSION="${BASH_REMATCH[1]}"
fi
if [[ -n "${DEPLOY_GEN}" ]]; then
    UKI_VERSION="${IMAGE_VERSION}.g${DEPLOY_GEN}"
else
    UKI_VERSION="${IMAGE_VERSION}.g<GEN>"
fi

verify_tarball() {
    # $1 = tarball, $2 = --sha256 value (file or hex). Returns 0 iff matching.
    local tarball="$1" want="$2" expected actual
    if [[ -f "${want}" ]]; then
        expected="$(awk '{print $1}' "${want}" | head -n 1)"
    else
        expected="${want}"
    fi
    [[ "${expected}" =~ ^[0-9a-fA-F]{64}$ ]] \
        || { echo "error: --sha256 is neither a checksum file nor a 64-hex digest" >&2; return 2; }
    actual="$(sha256sum "${tarball}" | awk '{print $1}')"
    if [[ "${actual,,}" != "${expected,,}" ]]; then
        echo "error: checksum mismatch for ${tarball}" >&2
        echo "  expected: ${expected}" >&2
        echo "  actual:   ${actual}" >&2
        return 1
    fi
    echo "checksum OK (${actual})"
}

echo "=== DXP4800 Plus updater ==="
echo "active slot : ${ACTIVE}"
echo "target slot : ${SLOT} (${TARGET_SUBVOL})"
echo "image       : ${IMAGE}"
if [[ "${TAR_IS_GZ}" -eq 1 ]]; then
    echo "image format: gzip-compressed tarball (.tar.gz; unpacked with explicit --gzip)"
else
    echo "image format: plain tarball (.tar; older payloads stay accepted)"
fi
echo "root device : ${ROOT_DEV}"
echo "esp         : ${ESP}"
echo "new UKI     : /EFI/Linux/${NEW_UKI}"
echo "cmdline     : ${CMDLINE}"
if (( ${#SIGN_ARGS[@]} > 0 )); then
    echo "uki signing : ${SIGN_ARGS[*]}"
else
    echo "uki signing : none (unsigned UKI; Secure Boot OFF by design)"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    # The btrfs gate runs in the dry-run too (same function as the real
    # path): a non-btrfs root is a fail-closed refusal before any plan
    # prints, so a dry-run on the running slot already catches a wrong
    # device instead of green-lighting an undeployable plan.
    check_root_btrfs || exit 1
    echo "--- dry-run plan ---"
    echo "  [dry-run] root device ${ROOT_DEV} verified as btrfs (read-only blkid probe)"
    if [[ -n "${IMAGE_SHA256}" ]]; then
        echo "  [dry-run] verify sha256 of ${IMAGE} against ${IMAGE_SHA256}"
    else
        echo "  [dry-run] WARNING: no --sha256 given; integrity would NOT be verified"
    fi
    echo "  [dry-run] recreate btrfs subvolume ${TARGET_SUBVOL} (rw) on ${ROOT_DEV}"
    if [[ "${TAR_IS_GZ}" -eq 1 ]]; then
        echo "  [dry-run] extract ${IMAGE} into ${TARGET_SUBVOL} (gzip --gzip; gzip required)"
    else
        echo "  [dry-run] extract ${IMAGE} into ${TARGET_SUBVOL} (plain .tar compat path)"
    fi
    if [[ -n "${SSH_KEY}" ]]; then
        echo "  [dry-run] install ${SSH_KEY} -> ${TARGET_SUBVOL}/etc/dxp4800/authorized_keys.d/admin.pub"
    fi
    if [[ -n "${ADMIN_USER}" ]]; then
        echo "  [dry-run] provision admin user ${ADMIN_USER} (key-only, sshd Match, NOPASSWD sudo)"
    fi
    if [[ -n "${POOLS}" ]]; then
        # shellcheck disable=SC2086
        echo "  [dry-run] write ${TARGET_SUBVOL}/etc/dxp4800/zfs-pools.conf (POOLS=\"${POOLS}\")"
    else
        echo "  [dry-run] no POOLS configured; slot ships without zfs-pools.conf (ZFS gate skipped)"
    fi
    if (( ${#SKELETON_DIRS[@]} > 0 )); then
        echo "  [dry-run] create skeleton mountpoint dirs in ${TARGET_SUBVOL}: ${SKELETON_DIRS[*]}"
    else
        echo "  [dry-run] no MOUNTPOINT_DIRS declared; no skeleton dirs created"
    fi
    if [[ -n "${TIMEZONE}" ]]; then
        echo "  [dry-run] set ${TARGET_SUBVOL}/etc/localtime -> /usr/share/zoneinfo/${TIMEZONE} (validated against the slot zoneinfo; absolute link, topmount rewrite canonical)"
    else
        echo "  [dry-run] no TIMEZONE declared; slot keeps the image default"
    fi
    if [[ -n "${HOSTNAME}" ]]; then
        echo "  [dry-run] set ${TARGET_SUBVOL}/etc/hostname to '${HOSTNAME}' (validated hostname; slot /etc/hosts aligned only when it references the image default)"
    else
        echo "  [dry-run] no HOSTNAME declared; slot keeps the image default (dxp4800)"
    fi
    if (( ${#NET_FILES[@]} > 0 )); then
        echo "  [dry-run] install site network files into ${TARGET_SUBVOL}/etc/systemd/network/: $(basename -a "${NET_FILES[@]}" | tr '\n' ' ')"
    else
        echo "  [dry-run] no NETWORK_DIR declared; no site network files installed"
    fi
    echo "  [dry-run] seed @persist/hostid from the running slot when missing (never overwrite; first boot generates when unseedable)"
    echo "  [dry-run] stamp ${TARGET_SUBVOL}/etc/dxp4800-version with the tarball version (running-release marker)"
    # Initrd source probe: mirror the deploy-time decision so a tarball
    # without any initrd source fails here, not halfway through a deploy.
    # (Explicit --gzip for gzip payloads; never tar's implicit handling.)
    if TAR_LIST="$(tar "${TAR_DECOMPRESS[@]}" -tf "${IMAGE}" 2>/dev/null)"; then
        if grep -qE '(^|\./)boot/initrd\.img-' <<< "${TAR_LIST}"; then
            echo "  [dry-run] initrd: loose boot/initrd.img-* present in tarball"
        elif grep -qE '(^|\./)boot/EFI/Linux/dxp4800-host-.*\.efi$' <<< "${TAR_LIST}"; then
            echo "  [dry-run] initrd: extract .initrd from bundled UKI via objcopy (no loose initrd in tarball)"
        else
            echo "error: tarball has no initrd source (neither boot/initrd.img-* nor a bundled boot/EFI/Linux/dxp4800-host-*.efi)" >&2
            exit 2
        fi
    else
        echo "  [dry-run] initrd: image not listable here; source decided at deploy time"
    fi
    echo "  [dry-run] ukify build --linux=<slot>/boot/vmlinuz-* --initrd=<slot>/boot/initrd.img-* --cmdline='${CMDLINE}' --os-release=<generated: PRETTY_NAME='DXP4800 slot-${SLOT} (${UKI_VERSION})', VERSION_ID='${UKI_VERSION}'> --output=${ESP}/EFI/Linux/${NEW_UKI}"
    echo "  [dry-run] deploy generation ${DEPLOY_GEN:-<GEN>} (max ESP generation + 1; <GEN> when the ESP is not readable here; VERSION_ID carries <image-ver>.g<gen> so the loader version-sort orders every deploy strictly newer)"
    echo "  [dry-run] remove stale ${ESP}/EFI/Linux/dxp4800-*-slot-${SLOT}.efi (both gen-less and generation-ordered names)"
    echo "  [dry-run] loader.conf carries no pinned default (newest generation-ordered entry auto-boots; exhausted entries sort out)"
    echo "  [dry-run] set LoaderEntryOneShot to ${NEW_UKI_ONESHOT} for the first reboot (fail-soft when efivars/bootctl unavailable; failure path re-arms while tries remain)"
    echo "  [dry-run] btrfs property set ${TARGET_SUBVOL} ro=true"
    echo "--- end of plan (dry-run: no changes made) ---"
    exit 0
fi

# (objcopy/binutils is for the bundled-UKI initrd fallback; useradd for
# --admin-user is checked inside provision-admin.sh itself. The require()
# gate above already ran before the dry-run exit, so it is NOT repeated
# here: one gate covers both paths by construction.)
if [[ ! -f "${IMAGE}" ]]; then
    echo "error: image tarball not found: ${IMAGE}" >&2; exit 2
fi
if [[ -n "${SSH_KEY}" && ! -f "${SSH_KEY}" ]]; then
    echo "error: ssh key file not found: ${SSH_KEY}" >&2; exit 2
fi

if [[ -n "${IMAGE_SHA256}" ]]; then
    verify_tarball "${IMAGE}" "${IMAGE_SHA256}" || exit 1
else
    echo "WARNING: no --sha256 given; deploying ${IMAGE} WITHOUT integrity verification" >&2
fi

if [[ "${ASSUME_YES}" -ne 1 ]]; then
    read -r -p "Deploy to slot ${SLOT}? Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi

# Shared fail-closed gate (also runs in dry-run, see above).
check_root_btrfs || exit 1
if [[ ! -d "${ESP}/EFI" ]]; then
    echo "error: ESP mountpoint ${ESP} has no EFI directory (is the ESP mounted?)" >&2
    exit 1
fi

MNT="$(mktemp -d "${TMPDIR:-/tmp}/update-slot-top-XXXXXX")"
MOUNTED=0
OSREL_TMP=""
# Review 10, item-2: the top-level mount is named (update-slot-top-*)
# so the converge residual scan covers it, and the EXIT trap verifies
# the unmount loudly — retry, then lazy-unmount, then prove the
# residue gone via the mounts table. A residual rw top-level view
# (or an unverifiable unmount) fails the deploy, never rides silently
# into a sealed slot. The dir is removed rmdir-only (never rmtree a
# possibly still-mounted topmount).
verify_top_umount() { # $1 = mountpoint: retry, lazy, prove gone
    local mp="$1" um_err="" ok=0
    local _try listed awk_out awk_rc table_lines has_root
    for _try in 1 2; do
        if um_err="$(umount "${mp}" 2>&1)"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "${ok}" != "1" ]]; then
        umount -l "${mp}" 2>/dev/null || true
    fi
    listed="$(findmnt -n -o TARGET "${mp}" 2>/dev/null || true)"
    awk_out="$(awk -v mp="${mp}" '$2 == mp {hit=$2} END {print hit}' /proc/mounts 2>/dev/null)"
    awk_rc=$?
    table_lines="$(awk 'NF>=4 {count++} END {print count+0}' /proc/mounts 2>/dev/null)"
    has_root="$(awk '$2 == "/" {found=1} END {print found+0}' /proc/mounts 2>/dev/null)"
    if [[ -n "${listed}" || -n "${awk_out}" ]]; then
        echo "error: top-level mount at ${mp} still mounted after umount (slot left writable via ${mp}; last: ${um_err:0:160})" >&2
        return 1
    fi
    if [[ "${awk_rc}" -ne 0 && -z "${listed}" ]]; then
        echo "error: top-level umount at ${mp} UNVERIFIABLE (/proc/mounts unreadable; last: ${um_err:0:160})" >&2
        return 1
    fi
    # Review 11, item-4 + review 12, item-5: the gone-proof needs a
    # readable table WITH entries AND the / root entry — an empty
    # table, or a table with no / (garbage single line, truncated
    # read), proves nothing. Unverifiable fails the deploy, never
    # rides silently into a sealed slot.
    if [[ -z "${listed}" && "${table_lines:-0}" == "0" ]]; then
        echo "error: top-level umount at ${mp} UNVERIFIABLE (/proc/mounts empty — no entries parsed; last: ${um_err:0:160})" >&2
        return 1
    fi
    if [[ -z "${listed}" && "${has_root:-0}" != "1" ]]; then
        echo "error: top-level umount at ${mp} UNVERIFIABLE (/proc/mounts has no / entry — table unparseable; last: ${um_err:0:160})" >&2
        return 1
    fi
    return 0
}
# shellcheck disable=SC2154 # trap_rc is assigned inside the single-quoted EXIT trap below (fresh $? at trap time).
trap 'trap_rc=$?; rm -f "${OSREL_TMP:-}"; if [[ "${MOUNTED}" == "1" ]]; then verify_top_umount "${MNT}" || trap_rc=1; fi; rmdir "${MNT}" 2>/dev/null || true; exit "${trap_rc}"' EXIT
mount -o subvol=/,degraded "${ROOT_DEV}" "${MNT}"
MOUNTED=1

if [[ -e "${MNT}/${TARGET_SUBVOL}" ]]; then
    echo "==> removing previous ${TARGET_SUBVOL}"
    btrfs property set -ts "${MNT}/${TARGET_SUBVOL}" ro false || true
    btrfs subvolume delete "${MNT}/${TARGET_SUBVOL}"
fi
echo "==> creating ${TARGET_SUBVOL}"
btrfs subvolume create "${MNT}/${TARGET_SUBVOL}"

echo "==> extracting image tarball"
tar "${TAR_DECOMPRESS[@]}" --numeric-owner -xpf "${IMAGE}" -C "${MNT}/${TARGET_SUBVOL}"

# The booted slot mounts read-only, so systemd cannot create mountpoints at
# runtime: every mountpoint the slot fstab requires must already exist as a
# directory in the deployed root. The image tarball is supposed to ship them
# (see mkosi.postinst), but an empty directory dropped from a tarball used
# to break /persist on hardware while slot-a (installer-built) worked —
# hence belt-and-braces: read the DEPLOYED fstab (not a hardcoded list, so
# /efi and future entries are covered too) and create + verify each one.
ensure_slot_mountpoints() { # $1 = slot root
    local root="$1" fstab="$1/etc/fstab" fs mp rest missing=0
    [[ -f "${fstab}" ]] || { echo "error: no etc/fstab in deployed slot ${root}" >&2; return 1; }
    while read -r fs mp rest || [[ -n "${fs:-}" ]]; do
        [[ -z "${fs:-}" || "${fs}" == \#* ]] && continue
        [[ "${mp:-}" == /* ]] || continue
        if [[ ! -d "${root}${mp}" ]]; then
            echo "  creating missing fstab mountpoint ${mp}"
            mkdir -p "${root}${mp}"
        fi
    done < "${fstab}"
    while read -r fs mp rest || [[ -n "${fs:-}" ]]; do
        [[ -z "${fs:-}" || "${fs}" == \#* ]] && continue
        [[ "${mp:-}" == /* ]] || continue
        if [[ ! -d "${root}${mp}" ]]; then
            echo "error: fstab mountpoint ${mp} still missing in deployed slot" >&2
            missing=1
        fi
    done < "${fstab}"
    [[ "${missing}" -eq 0 ]]
}
echo "==> ensuring fstab mountpoints exist in slot"
ensure_slot_mountpoints "${MNT}/${TARGET_SUBVOL}"

# Site-owned mountpoint skeleton (alpha.8, way 3): the pool root dataset
# mounts at a site path (e.g. /mnt/tank) that the slot fstab does not know,
# so ensure_slot_mountpoints above cannot see it. Create each declared
# directory now — the slot is writable only during this deploy — and verify
# afterwards, fail-closed like the fstab phase.
ensure_skeleton_dirs() { # $1 = slot root
    local root="$1" d missing=0
    for d in "${SKELETON_DIRS[@]}"; do
        if [[ ! -d "${root}${d}" ]]; then
            echo "  creating skeleton mountpoint dir ${d}"
            mkdir -p "${root}${d}"
        fi
        if [[ ! -d "${root}${d}" ]]; then
            echo "error: skeleton dir ${d} still missing in deployed slot" >&2
            missing=1
        fi
    done
    [[ "${missing}" -eq 0 ]]
}
if (( ${#SKELETON_DIRS[@]} > 0 )); then
    echo "==> ensuring skeleton mountpoint dirs exist in slot (${SKELETON_DIRS[*]})"
    ensure_skeleton_dirs "${MNT}/${TARGET_SUBVOL}"
fi

# hostid seeding (alpha.9): @persist carries the machine's ZFS identity
# (/persist/hostid, effective as /etc/hostid via symlink, shared by both
# slots). A fresh @persist has none, and a hostid-less first boot of the
# new slot would mint a RANDOM id that the existing pool rejects as
# foreign (the alpha.8 field lesson: every build baked another hostid).
# So when the RUNNING slot has an effective hostid and @persist lacks one,
# plant the running value now — the new slot then imports the pool as the
# same machine. Never overwrites: an existing @persist/hostid is some
# pool's identity, and clobbering it would orphan that pool.
#
# The file is 4-byte BINARY (zgenhostid canonical form, proven by running
# it) — copied byte-for-byte with cp, never text-mangled. Usability is a
# size check (>= 4 bytes, the same bar as Debian's postinst), never a
# content parse.
seed_slot_hostid() { # $1 = @persist directory inside the mounted root
    local persist_dir="$1" src="${DXP4800_HOSTID_SRC:-/etc/hostid}" size="0"
    size="$(stat -c %s "${src}" 2>/dev/null || echo 0)"
    if [[ ! "${size}" =~ ^[0-9]+$ || "${size}" -lt 4 ]]; then
        echo "  no usable running hostid in ${src} (size ${size}); skipping seed (first boot will generate into @persist)"
        return 0
    fi
    if [[ ! -d "${persist_dir}" ]]; then
        echo "  @persist absent; skipping hostid seed (first boot will generate)"
        return 0
    fi
    if [[ -f "${persist_dir}/hostid" ]]; then
        echo "  @persist/hostid already present; keeping (never overwritten)"
    else
        cp "${src}" "${persist_dir}/hostid"
        chmod 644 "${persist_dir}/hostid"
        echo "  seeded @persist/hostid from the running slot ($(od -A n -t x1 "${persist_dir}/hostid" 2>/dev/null | tr -d ' \n'))"
    fi
}
echo "==> ensuring @persist carries the machine hostid"
seed_slot_hostid "${MNT}/@persist"

# Site network identity (alpha.9, validated above): install the declared
# .network files and link the timezone while the slot is still writable.
# Always the direct zoneinfo symlink when TIMEZONE is set (works with no
# generation; v257 timedated resolves /etc/localtime with a SINGLE
# readlink and has no SYSTEMD_ETC_LOCALTIME override and no
# content-match fallback — proven 2026-12-11: a byte-identical regular
# file shows `timedatectl \'\'`, so a bind-mounted file can never display.
# Declaration-only TZ edits land LIVE via remount+symlink rewrite in
# early-config/converge (no base redeploy); the bake is the initial value
# for diskless boots. TIMEZONE empty keeps the image default.
if [[ -n "${TIMEZONE}" ]]; then
    echo "==> setting slot timezone to ${TIMEZONE} (direct absolute symlink)"
    ZONEINFO="${MNT}/${TARGET_SUBVOL}/usr/share/zoneinfo/${TIMEZONE}"
    [[ -e "${ZONEINFO}" && ! -d "${ZONEINFO}" ]] \
        || { echo "error: zoneinfo '${TIMEZONE}' missing in the deployed slot (${ZONEINFO} absent)" >&2; exit 1; }
    rm -f "${MNT}/${TARGET_SUBVOL}/etc/localtime"
    # Review 15, minor: the bake is the absolute zoneinfo link (the
    # same canonical form converge verifies: readlink must equal
    # /usr/share/zoneinfo/<zone>), never a relative ../ form.
    ln -s "/usr/share/zoneinfo/${TIMEZONE}" "${MNT}/${TARGET_SUBVOL}/etc/localtime"
    # Review 15, minor: read the bake back — a mis-linked clock must
    # fail the deploy, never ride silently into a sealed slot.
    _baked="$(readlink "${MNT}/${TARGET_SUBVOL}/etc/localtime" 2>/dev/null || true)"
    [[ "${_baked}" == "/usr/share/zoneinfo/${TIMEZONE}" ]] \
        || { echo "error: slot timezone bake read-back mismatch (readlink='${_baked}', want='/usr/share/zoneinfo/${TIMEZONE}')" >&2; exit 1; }
fi
if (( ${#NET_FILES[@]} > 0 )); then
    echo "==> installing site network files (${#NET_FILES[@]} file(s))"
    mkdir -p "${MNT}/${TARGET_SUBVOL}/etc/systemd/network"
    for f in "${NET_FILES[@]}"; do
        base="$(basename "${f}")"
        echo "  installing ${base} (site file wins over the image default for matched interfaces: first lexical match applies)"
        cp "${f}" "${MNT}/${TARGET_SUBVOL}/etc/systemd/network/${base}"
        chmod 644 "${MNT}/${TARGET_SUBVOL}/etc/systemd/network/${base}"
    done
fi

# Site hostname (alpha.10, validated above): write the declared name while
# the slot is still writable. /etc/hosts consistency: the image ships no
# reference to the default name (verified: no /etc/hosts in the skeleton,
# none generated by the builder/installer/updater), but a Debian base may
# carry a 127.0.1.1 line for it — rewrite that reference when present so
# the new name resolves, otherwise leave the file untouched.
if [[ -n "${HOSTNAME}" ]]; then
    echo "==> setting slot hostname to ${HOSTNAME}"
    printf '%s\n' "${HOSTNAME}" > "${MNT}/${TARGET_SUBVOL}/etc/hostname"
    chmod 644 "${MNT}/${TARGET_SUBVOL}/etc/hostname"
    if [[ -f "${MNT}/${TARGET_SUBVOL}/etc/hosts" ]] \
        && grep -qw "dxp4800" "${MNT}/${TARGET_SUBVOL}/etc/hosts"; then
        echo "  aligning image-default reference in slot /etc/hosts with ${HOSTNAME}"
        sed -i "s/\\bdxp4800\\b/${HOSTNAME}/g" "${MNT}/${TARGET_SUBVOL}/etc/hosts"
    fi
fi

if [[ -n "${SSH_KEY}" ]]; then
    echo "==> installing admin SSH key into slot"
    # Ownership/modes are fixed by provision-admin.sh when --admin-user is
    # given (sshd StrictModes: the logging-in user must own this tree —
    # root ownership was observed to refuse key auth on hardware). With
    # --ssh-key alone the staged key stays root-owned and unused.
    mkdir -p "${MNT}/${TARGET_SUBVOL}/etc/dxp4800/authorized_keys.d"
    cp "${SSH_KEY}" "${MNT}/${TARGET_SUBVOL}/etc/dxp4800/authorized_keys.d/admin.pub"
    chmod 644 "${MNT}/${TARGET_SUBVOL}/etc/dxp4800/authorized_keys.d/admin.pub"
fi

if [[ -n "${ADMIN_USER}" ]]; then
    echo "==> provisioning admin user ${ADMIN_USER} into slot"
    "${SCRIPT_DIR}/provision-admin.sh" --root "${MNT}/${TARGET_SUBVOL}" \
        --user "${ADMIN_USER}" --ssh-key "${SSH_KEY}"
fi

if [[ -n "${POOLS}" ]]; then
    echo "==> writing ZFS pool gate config into slot (POOLS=\"${POOLS}\")"
    mkdir -p "${MNT}/${TARGET_SUBVOL}/etc/dxp4800"
    printf '# Generated by updater/update.sh from site configuration.\nPOOLS="%s"\n' "${POOLS}" \
        > "${MNT}/${TARGET_SUBVOL}/etc/dxp4800/zfs-pools.conf"
    chmod 644 "${MNT}/${TARGET_SUBVOL}/etc/dxp4800/zfs-pools.conf"
fi

# Running-release marker (GitOps): the slot's deployed tarball version.
# site_converge running_release() reads this FIRST (a bare IMAGE_VERSION=
# line or a v-prefixed line both parse). Debian's /etc/os-release
# VERSION_ID (e.g. "13") must never be mistaken for the DXP release, so it
# is not consulted anywhere: without this stamp every converge would see a
# foreign "running" version and re-dispatch the base deploy forever.
if [[ "${IMAGE_VERSION}" != "unknown" ]]; then
    echo "==> stamping slot release marker (${IMAGE_VERSION})"
    printf 'IMAGE_VERSION=%s\n' "${IMAGE_VERSION}" \
        > "${MNT}/${TARGET_SUBVOL}/etc/dxp4800-version"
    chmod 644 "${MNT}/${TARGET_SUBVOL}/etc/dxp4800-version"
fi

pick_latest() {
    # Print the version-sorted last of the glob matches, or nothing.
    # (ls output must never be parsed; see shellcheck SC2012.)
    local pattern="$1" match="" m
    while IFS= read -r m; do
        match="${m}"
    done < <(compgen -G "${pattern}" 2>/dev/null | sort -V || true)
    printf '%s' "${match}"
}

KERNEL="$(pick_latest "${MNT}/${TARGET_SUBVOL}/boot/vmlinuz-*")"
INITRD="$(pick_latest "${MNT}/${TARGET_SUBVOL}/boot/initrd.img-*")"
[[ -n "${KERNEL}" ]] \
    || { echo "error: no kernel (boot/vmlinuz-*) found in deployed slot" >&2; exit 1; }
if [[ -z "${INITRD}" ]]; then
    # Current build format: the initrd ships ONLY inside the bundled UKI
    # (boot/EFI/Linux/dxp4800-host-<kver>.efi, .initrd section; its
    # .cmdline is the raw-image console default, never slot boot params —
    # see docs/build.md "/boot contract"). Materialize a loose
    # boot/initrd.img-<kver> from it so ukify below sees its documented
    # input. Pair with the deployed kernel version when possible.
    KVER="${KERNEL##*/vmlinuz-}"
    SLOT_BOOT="${MNT}/${TARGET_SUBVOL}/boot"
    BUNDLED=""
    [[ -f "${SLOT_BOOT}/EFI/Linux/dxp4800-host-${KVER}.efi" ]] \
        && BUNDLED="${SLOT_BOOT}/EFI/Linux/dxp4800-host-${KVER}.efi"
    [[ -z "${BUNDLED}" ]] \
        && BUNDLED="$(pick_latest "${SLOT_BOOT}/EFI/Linux/dxp4800-host-*.efi")"
    [[ -n "${BUNDLED}" ]] \
        || { echo "error: no loose initrd (boot/initrd.img-*) and no bundled UKI (boot/EFI/Linux/dxp4800-host-*.efi) in deployed slot" >&2; exit 1; }
    command -v objcopy >/dev/null \
        || { echo "error: objcopy missing (install package 'binutils'): needed to extract .initrd from ${BUNDLED##*/}" >&2; exit 1; }
    echo "==> extracting initrd from bundled UKI ${BUNDLED##*/}"
    INITRD="${SLOT_BOOT}/initrd.img-${KVER}"
    objcopy -O binary --only-section=.initrd "${BUNDLED}" "${INITRD}" \
        || { echo "error: cannot extract .initrd from ${BUNDLED} (bundled UKI without an .initrd section?)" >&2; exit 1; }
    [[ -s "${INITRD}" ]] \
        || { echo "error: extracted initrd is empty: ${INITRD}" >&2; exit 1; }
fi
echo "kernel: ${KERNEL##*/}"
echo "initrd: ${INITRD##*/}"

UKI_ARGS=(build --linux="${KERNEL}" --initrd="${INITRD}"
    --cmdline="${CMDLINE}" --output="${ESP}/EFI/Linux/${NEW_UKI}")
# Slot-identifying display name: without this every entry reads as
# generic "Debian GNU/Linux" and operators cannot tell slot-a from slot-b
# in the systemd-boot menu. ukify embeds this file as the UKI .osrel
# section; bootctl list / the menu then show "DXP4800 slot-<x> (<ver>)".
# Alpha.11: VERSION_ID carries <image-ver>.g<gen> (see generation block):
# the loader's version-sort then orders every deploy strictly newer than
# every previous one, including same-version redeploys (filename generation
# alone does not sort — proven against the Boot Loader Spec Sorting rules;
# hardware 2026-12-09 showed the tie going to the blessed side).
# (ukify takes the file with @path syntax: a bare path would be embedded
# as literal text, see ukify resolve_at_path/Section.create.)
OSREL_TMP="$(mktemp)"
printf '%s\n' "NAME=DXP4800" "ID=dxp4800" \
    "VERSION=${UKI_VERSION} slot ${SLOT}" "VERSION_ID=${UKI_VERSION}" \
    "PRETTY_NAME=\"DXP4800 slot-${SLOT} (${UKI_VERSION})\"" > "${OSREL_TMP}"
UKI_ARGS+=(--os-release="@${OSREL_TMP}")
# Unsigned by default (Secure Boot OFF). Signing keys, when introduced, come
# from external site configuration only (see --config).
UKI_ARGS+=("${SIGN_ARGS[@]}")

echo "==> building UKI ${NEW_UKI} (generation ${DEPLOY_GEN}, version ${UKI_VERSION})"
mkdir -p "${ESP}/EFI/Linux"
# Remove BOTH the previous blessed (plain-name) and counted UKIs of this
# slot, in BOTH name formats: the current generation-ordered names and the
# pre-generation names from older releases. A stale plain-name file would
# match nothing anymore (no default pin) but would still sort as a good
# entry and could shadow the new deployment; a stale counted file would
# consume attempts meant for the new deployment.
rm -f "${ESP}/EFI/Linux/dxp4800-slot-${SLOT}.efi"
rm -f "${ESP}"/EFI/Linux/dxp4800-slot-"${SLOT}"+*.efi
rm -f "${ESP}"/EFI/Linux/dxp4800-*-slot-"${SLOT}".efi
rm -f "${ESP}"/EFI/Linux/dxp4800-*-slot-"${SLOT}"+*.efi
ukify "${UKI_ARGS[@]}"

# First-boot steering (alpha.11, belt-and-braces beside the version-sort):
# set LoaderEntryOneShot to the new entry so the next reboot tries it even
# if sorting ever ties again. The ID is the counter-less filename
# (dxp4800-g<gen>-slot-<x>.efi — hardware 2026-12-09: the +<tries> form is
# rejected as invalid, the counter-less form boots). Fail-soft: without
# bootctl or writable efivars (rescue/live, CI fixtures) the version-sort
# alone still selects the new slot; a failed one-shot must never fail the
# deploy. Dry-run prints the plan instead (see above).
if command -v bootctl >/dev/null 2>&1; then
    if bootctl set-oneshot "${NEW_UKI_ONESHOT}" >/dev/null 2>&1; then
        echo "==> LoaderEntryOneShot set to ${NEW_UKI_ONESHOT} (first reboot steered)"
    else
        echo "warning: bootctl set-oneshot ${NEW_UKI_ONESHOT} failed (efivars unavailable?); version-sort still selects the new slot" >&2
    fi
else
    echo "warning: bootctl not found; skipping LoaderEntryOneShot (version-sort still selects the new slot)" >&2
fi

echo "==> refreshing loader.conf (no pinned default)"
mkdir -p "${ESP}/loader"
if [[ -f "${ESP}/loader/loader.conf" ]]; then
    grep -v '^default' "${ESP}/loader/loader.conf" > "${ESP}/loader/loader.conf.new" || true
    mv "${ESP}/loader/loader.conf.new" "${ESP}/loader/loader.conf"
else
    printf 'timeout 5\nconsole-mode max\n' > "${ESP}/loader/loader.conf"
fi
# Deliberately NO `default` line: pinning a slot glob re-selects even a
# counter-exhausted (bad) entry, so the loader would loop on the broken
# slot instead of falling back. Generation-ordered UKI names make the
# just-deployed slot sort newest (automatic selection boots it); once its
# counter is exhausted it sorts as bad and the previous slot boots.
printf '# no default: newest generation-ordered entry auto-boots (fallback-safe)\n' >> "${ESP}/loader/loader.conf"

echo "==> sealing slot read-only"
btrfs property set -ts "${MNT}/${TARGET_SUBVOL}" ro true
# Review 15, minor: read the seal back — a flag that did not stick
# must fail the deploy, never ride silently into a "sealed" slot.
_sealed="$(btrfs property get -ts "${MNT}/${TARGET_SUBVOL}" ro 2>/dev/null || true)"
[[ "${_sealed}" == *"ro=true"* ]] \
    || { echo "error: slot seal read-back mismatch (${_sealed:-get failed}; flag did not stick)" >&2; exit 1; }

echo ""
echo "Slot ${SLOT} deployed. Reboot to try it: with ${TRIES} counted attempts,"
echo "a failed boot falls back to the previous slot automatically once the"
echo "counter is exhausted (blessing happens via dxp4800-boot-complete.service)."
