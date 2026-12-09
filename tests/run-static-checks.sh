#!/usr/bin/env bash
# Static verification gate: shellcheck, syntax, YAML lint, installer dry-run
# golden plan, updater dry-run smoke test, SBOM generator self-test.
#
# Usage: run-static-checks.sh   (exit 0 iff everything passes)
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

PASS=0; FAIL=0
ok()   { echo "ok   - $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $*"; FAIL=$((FAIL+1)); }

echo "== shellcheck =="
if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning builder/build.sh builder/mkosi.build \
            builder/mkosi.postinst builder/mkosi.finalize \
            installer/install.sh updater/update.sh updater/provision-admin.sh \
            tools/build-tool-images.sh tools/tool-images/render-trivyignore.sh \
            deploy/site-deploy.sh deploy/load-tool-images.sh \
            deploy/seal-window.sh deploy/pin.sh \
            tests/qemu-boot-test.sh tests/qemu-bless-test.sh tests/qemu-md-bless-test.sh \
            tests/qemu-deployed-slot-test.sh tests/qemu-hostid-ab-test.sh \
            tests/qemu-rollback-test.sh tests/qemu-mechanism-deploy-test.sh \
            tests/run-static-checks.sh \
            tests/provision-admin-test.sh tests/seal-window-fixture.sh \
            builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot \
            builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete \
            builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot \
            builder/mkosi.skeleton/usr/libexec/dxp4800/zram-setup \
            builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries; then
        ok "shellcheck clean"
    else
        bad "shellcheck reported issues"
    fi
else
    bad "shellcheck not installed"
fi

echo "== bash syntax =="
SYNTAX_OK=1
while IFS= read -r f; do
    bash -n "$f" || { SYNTAX_OK=0; echo "syntax error: $f"; }
done < <(git ls-files '*.sh' 2>/dev/null || find . -name '*.sh' -not -path './.git/*')
if [[ "${SYNTAX_OK}" -eq 1 ]]; then
    ok "bash -n clean"
else
    bad "bash syntax errors"
fi
# CI runs every tests/*.sh directly (exit 126 on a missing +x, as the
# mechanism job proved): harnesses and fixtures must be executable,
# sourced-only libraries must not be.
NONEXEC="$(find tests tools -maxdepth 2 -name '*.sh' -not -perm -u+x -print || true)"
if [[ -z "${NONEXEC}" ]]; then
    ok "every tests/tools script is executable"
else
    bad "non-executable script (CI would die with 126): ${NONEXEC}"
fi
if [[ -x deploy/pin.sh || -x deploy/seal-window.sh ]]; then
    bad "sourced-only libraries must not be executable (pin.sh/seal-window.sh)"
else
    ok "sourced-only libraries stay non-executable (pin.sh/seal-window.sh)"
fi

echo "== yamllint =="
if command -v yamllint >/dev/null 2>&1; then
    if yamllint -c .yamllint.yml .github/workflows/ 2>/dev/null; then
        ok "yamllint clean"
    else
        bad "yamllint reported issues"
    fi
else
    echo "skip - yamllint not installed"
fi

echo "== installer dry-run plan =="
PLAN="$(./installer/install.sh \
    --disk1 /dev/disk/by-id/nvme-TEST_SSD_A \
    --disk2 /dev/disk/by-id/nvme-TEST_SSD_B \
    --dry-run)"
for needle in "@slot-a" "@slot-b" "@persist" "@staging" "@containers" \
              "32G" "64G" "mdadm RAID1" "metadata 1.0" "degraded" \
              "dxp4800-root" "dxp4800-slog" "16 GiB" "SLOG" \
              "ESP_DXP4800" "qgroup"; do
    if grep -qF "${needle}" <<< "${PLAN}"; then
        ok "installer plan mentions '${needle}'"
    else
        bad "installer plan missing '${needle}'"
    fi
done
# Dry-run must refuse bare device names.
if ./installer/install.sh --disk1 /dev/sda --disk2 /dev/sdb --dry-run >/dev/null 2>&1; then
    bad "installer accepted bare /dev/sdX names"
else
    ok "installer refuses bare /dev/sdX names"
fi
# Dry-run must refuse identical disks.
if ./installer/install.sh --disk1 /dev/disk/by-id/nvme-X --disk2 /dev/disk/by-id/nvme-X --dry-run >/dev/null 2>&1; then
    bad "installer accepted identical disks"
else
    ok "installer refuses identical disks"
fi

echo "== updater dry-run =="
# The updater validates the root device as btrfs even in dry-run
# (read-only blkid probe): stub findmnt/blkid so the gate sees a healthy
# btrfs root on any CI host. Regression cases below override these stubs
# with subvolume-suffixed / non-btrfs answers.
UPD_STUBBIN="$(mktemp -d)"
printf '#!/bin/sh\necho "/dev/fakeroot"\n' > "${UPD_STUBBIN}/findmnt"
printf '#!/bin/sh\necho "btrfs"\n' > "${UPD_STUBBIN}/blkid"
chmod +x "${UPD_STUBBIN}/findmnt" "${UPD_STUBBIN}/blkid"
UPLAN="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot auto --image out/dxp4800-host_0.1.0.tar.gz --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --dry-run)"
for needle in "target slot" "EFI/Linux/dxp4800-g" "rootflags=subvol=@slot-" "degraded ro" "loader" "ro=true" "zfs-pools.conf" "verify sha256" "verified as btrfs"; do
    if grep -qF -- "${needle}" <<< "${UPLAN}"; then
        ok "updater plan mentions '${needle}'"
    else
        bad "updater plan missing '${needle}'"
    fi
done
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot c --image x.tar --dry-run >/dev/null 2>&1; then
    bad "updater accepted invalid slot"
else
    ok "updater refuses invalid slot"
fi
APLAN="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image out/dxp4800-host_0.1.0.tar.gz --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --ssh-key config/host.conf.example --admin-user admin --dry-run)"
if grep -qF "provision admin user admin" <<< "${APLAN}"; then
    ok "updater dry-run plans the admin bootstrap"
else
    bad "updater dry-run plans the admin bootstrap"
fi
if grep -qF "os-release" <<< "${APLAN}"; then
    ok "updater dry-run plans the slot os-release embedding"
else
    bad "updater dry-run plans the slot os-release embedding"
fi

echo "== sbin-less PATH dry-run (item 4) =="
# `su` without `-` leaves /usr/sbin out of PATH; blkid/useradd/mdadm then
# look "missing". Both scripts normalize PATH up front and run the SAME
# require() gate in dry-run as in a real run, so these must succeed with a
# minimal PATH wherever the named packages are installed.
if PATH=/usr/bin:/bin ./installer/install.sh \
    --disk1 /dev/disk/by-id/nvme-TEST_SSD_A \
    --disk2 /dev/disk/by-id/nvme-TEST_SSD_B \
    --dry-run >/dev/null 2>&1; then
    ok "installer dry-run passes with sbin-less PATH"
else
    bad "installer dry-run passes with sbin-less PATH"
fi
if PATH="${UPD_STUBBIN}:/usr/bin:/bin" ./updater/update.sh --slot a --image out/dxp4800-host_0.1.0.tar.gz --dry-run >/dev/null 2>&1; then
    ok "updater dry-run passes with sbin-less PATH"
else
    bad "updater dry-run passes with sbin-less PATH"
fi

echo "== updater initrd source probe =="
TDIR="$(mktemp -d)"
mkdir -p "${TDIR}/loose/boot" "${TDIR}/bundled/boot/EFI/Linux" "${TDIR}/bare/boot"
echo kernel > "${TDIR}/loose/boot/vmlinuz-6.12.0-test"
echo initrd > "${TDIR}/loose/boot/initrd.img-6.12.0-test"
echo kernel > "${TDIR}/bundled/boot/vmlinuz-6.12.0-test"
echo fakeuki > "${TDIR}/bundled/boot/EFI/Linux/dxp4800-host-6.12.0-test.efi"
echo kernel > "${TDIR}/bare/boot/vmlinuz-6.12.0-test"
tar -cf /tmp/case-loose.tar -C "${TDIR}/loose" boot
tar -cf /tmp/case-bundled.tar -C "${TDIR}/bundled" boot
tar -cf /tmp/case-bare.tar -C "${TDIR}/bare" boot
rm -rf "${TDIR}"
CASE_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-loose.tar --dry-run 2>/dev/null || true)"
if grep -q "initrd: loose" <<< "${CASE_OUT}"; then
    ok "updater dry-run sees the loose initrd"
else
    bad "updater dry-run sees the loose initrd"
fi
CASE_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-bundled.tar --dry-run 2>/dev/null || true)"
if grep -q "extract .initrd from bundled UKI" <<< "${CASE_OUT}"; then
    ok "updater dry-run plans objcopy extraction from the bundled UKI"
else
    bad "updater dry-run plans objcopy extraction from the bundled UKI"
fi
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-bare.tar --dry-run >/dev/null 2>&1; then
    bad "updater dry-run accepted a tarball with no initrd source"
else
    ok "updater dry-run refuses a tarball with no initrd source"
fi
rm -f /tmp/case-loose.tar /tmp/case-bundled.tar /tmp/case-bare.tar

echo "== updater tarball format (gzip + plain compat) =="
FDIR="$(mktemp -d)"
mkdir -p "${FDIR}/root/boot"
echo kernel > "${FDIR}/root/boot/vmlinuz-6.12.0-test"
echo initrd > "${FDIR}/root/boot/initrd.img-6.12.0-test"
tar -cf /tmp/case-plain.tar -C "${FDIR}/root" boot
tar -czf /tmp/case-gz.tar.gz -C "${FDIR}/root" boot
# Same gzip bytes under a .tar name: magic (not the extension) must decide.
cp /tmp/case-gz.tar.gz /tmp/case-magic.tar
rm -rf "${FDIR}"
GZ_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-gz.tar.gz --dry-run 2>/dev/null || true)"
if grep -q "gzip-compressed tarball" <<< "${GZ_OUT}"; then
    ok "updater dry-run detects the gzip tarball format"
else
    bad "updater dry-run detects the gzip tarball format"
fi
if grep -q "initrd: loose" <<< "${GZ_OUT}"; then
    ok "updater lists the initrd through the gzip tarball (explicit --gzip)"
else
    bad "updater lists the initrd through the gzip tarball (explicit --gzip)"
fi
PLAIN_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-plain.tar --dry-run 2>/dev/null || true)"
if grep -q "plain tarball" <<< "${PLAIN_OUT}"; then
    ok "updater dry-run keeps the plain .tar compat path"
else
    bad "updater dry-run keeps the plain .tar compat path"
fi
MAGIC_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-magic.tar --dry-run 2>/dev/null || true)"
if grep -q "gzip-compressed tarball" <<< "${MAGIC_OUT}"; then
    ok "updater detects gzip by magic, not by extension"
else
    bad "updater detects gzip by magic, not by extension"
fi
rm -f /tmp/case-plain.tar /tmp/case-gz.tar.gz /tmp/case-magic.tar

echo "== updater skeleton dirs (alpha.8 way 3) =="
# Site-owned mountpoint skeleton: declared absolute dirs are listed in the
# dry-run plan and created in the real run; anything else fails closed.
# Validation shares one gate for both paths (parsed before the dry-run
# exit), so dry-run fixtures prove the rejections. Real-run creation is
# proven by the CI slot-apply step (--config fixture, no boot) and the QEMU
# deployed-slot test (guest-side SKELETON_OK).
printf 'MOUNTPOINT_DIRS="/mnt/tank"\n' > /tmp/site-skel.conf
SKEL_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-skel.conf --dry-run 2>/dev/null || true)"
if grep -qF "create skeleton mountpoint dirs in @slot-a: /mnt/tank" <<< "${SKEL_OUT}"; then
    ok "updater dry-run lists the declared skeleton dir"
else
    bad "updater dry-run lists the declared skeleton dir"
fi
printf 'MOUNTPOINT_DIRS="/mnt/tank /srv/opsdata"\n' > /tmp/site-skel2.conf
SKEL_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-skel2.conf --dry-run 2>/dev/null || true)"
if grep -qF "create skeleton mountpoint dirs in @slot-a: /mnt/tank /srv/opsdata" <<< "${SKEL_OUT}"; then
    ok "updater dry-run lists every declared skeleton dir"
else
    bad "updater dry-run lists every declared skeleton dir"
fi
SKEL_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "no MOUNTPOINT_DIRS declared; no skeleton dirs created" <<< "${SKEL_OUT}"; then
    ok "updater dry-run reports no skeleton without a declaration"
else
    bad "updater dry-run reports no skeleton without a declaration"
fi
printf 'MOUNTPOINT_DIRS="mnt/tank"\n' > /tmp/site-skel-rel.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-skel-rel.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a relative skeleton dir (must fail closed)"
else
    ok "updater refuses a relative skeleton dir (must fail closed)"
fi
printf 'MOUNTPOINT_DIRS="/mnt/../etc"\n' > /tmp/site-skel-dotdot.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-skel-dotdot.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a skeleton dir containing '..' (must fail closed)"
else
    ok "updater refuses a skeleton dir containing '..' (must fail closed)"
fi
printf 'MOUNTPOINT_DIRS="/"\n' > /tmp/site-skel-root.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-skel-root.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses '/' as a skeleton dir (must fail closed)"
else
    ok "updater refuses '/' as a skeleton dir (must fail closed)"
fi
rm -f /tmp/site-skel.conf /tmp/site-skel2.conf /tmp/site-skel-rel.conf /tmp/site-skel-dotdot.conf /tmp/site-skel-root.conf

echo "== updater site network + timezone (alpha.9 problem 7) =="
# The deploy stages the site static IP and clock while the slot is still
# writable; dry-run fixtures prove the plan lines and the rejections.
mkdir -p /tmp/site-net
printf '%s\n' "[Match]" "Name=nonexistent99" "" "[Network]" "DHCP=yes" \
    > /tmp/site-net/10-test-site.network
printf 'MOUNTPOINT_DIRS="/mnt/tank"\nTIMEZONE="Asia/Tokyo"\nNETWORK_DIR="/tmp/site-net"\n' \
    > /tmp/site-net.conf
NET_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-net.conf --dry-run 2>/dev/null || true)"
if grep -qF "install site network files into @slot-a/etc/systemd/network/: 10-test-site.network" <<< "${NET_OUT}"; then
    ok "updater dry-run lists the site network file"
else
    bad "updater dry-run lists the site network file"
fi
if grep -qF "set @slot-a/etc/localtime -> ../usr/share/zoneinfo/Asia/Tokyo" <<< "${NET_OUT}"; then
    ok "updater dry-run lists the timezone link"
else
    bad "updater dry-run lists the timezone link"
fi
NET_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "no TIMEZONE declared; slot keeps the image default (UTC)" <<< "${NET_OUT}" \
    && grep -qF "no NETWORK_DIR declared; no site network files installed" <<< "${NET_OUT}"; then
    ok "updater dry-run reports no network identity without declarations"
else
    bad "updater dry-run reports no network identity without declarations"
fi
printf 'TIMEZONE="../../etc"\n' > /tmp/site-net-bad.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-net-bad.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a path-traversal TIMEZONE (must fail closed)"
else
    ok "updater refuses a path-traversal TIMEZONE (must fail closed)"
fi
printf 'TIMEZONE="Asia/Tokyo/"\n' > /tmp/site-net-bad2.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-net-bad2.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a trailing-slash TIMEZONE (must fail closed)"
else
    ok "updater refuses a trailing-slash TIMEZONE (must fail closed)"
fi
printf 'NETWORK_DIR="/nonexistent-net-dir"\n' > /tmp/site-net-bad3.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-net-bad3.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a missing NETWORK_DIR (must fail closed)"
else
    ok "updater refuses a missing NETWORK_DIR (must fail closed)"
fi
mkdir -p /tmp/site-net-empty
printf 'NETWORK_DIR="/tmp/site-net-empty"\n' > /tmp/site-net-bad4.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-net-bad4.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses an empty NETWORK_DIR (must fail closed)"
else
    ok "updater refuses an empty NETWORK_DIR (must fail closed)"
fi
rm -rf /tmp/site-net /tmp/site-net-empty
rm -f /tmp/site-net.conf /tmp/site-net-bad.conf /tmp/site-net-bad2.conf /tmp/site-net-bad3.conf /tmp/site-net-bad4.conf

echo "== updater hostname (alpha.10) =="
# host.conf HOSTNAME is staged as the slot's /etc/hostname at deploy time;
# dry-run fixtures prove the plan lines and the fail-closed rejections.
printf 'HOSTNAME="nas102"\n' > /tmp/site-hn.conf
HN_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn.conf --dry-run 2>/dev/null || true)"
if grep -qF "set @slot-a/etc/hostname to 'nas102'" <<< "${HN_OUT}"; then
    ok "updater dry-run lists the hostname write"
else
    bad "updater dry-run lists the hostname write"
fi
HN_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "no HOSTNAME declared; slot keeps the image default (dxp4800)" <<< "${HN_OUT}"; then
    ok "updater dry-run keeps the image hostname without a declaration"
else
    bad "updater dry-run keeps the image hostname without a declaration"
fi
printf 'HOSTNAME="NAS102"\n' > /tmp/site-hn-bad.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn-bad.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses an uppercase HOSTNAME (must fail closed)"
else
    ok "updater refuses an uppercase HOSTNAME (must fail closed)"
fi
printf 'HOSTNAME="-nas102"\n' > /tmp/site-hn-bad2.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn-bad2.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a leading-hyphen HOSTNAME (must fail closed)"
else
    ok "updater refuses a leading-hyphen HOSTNAME (must fail closed)"
fi
printf 'HOSTNAME="nas102-"\n' > /tmp/site-hn-bad3.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn-bad3.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses a trailing-hyphen HOSTNAME (must fail closed)"
else
    ok "updater refuses a trailing-hyphen HOSTNAME (must fail closed)"
fi
printf 'HOSTNAME="%s"\n' "$(python3 -c 'print("n"*64)')" > /tmp/site-hn-bad4.conf
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn-bad4.conf --dry-run >/dev/null 2>&1; then
    bad "updater refuses an overlong HOSTNAME (must fail closed)"
else
    ok "updater refuses an overlong HOSTNAME (must fail closed)"
fi
rm -f /tmp/site-hn.conf /tmp/site-hn-bad.conf /tmp/site-hn-bad2.conf /tmp/site-hn-bad3.conf /tmp/site-hn-bad4.conf

echo "== updater hostid seeding (alpha.9 problem 1) =="
# Deploy-time third of the identity chain: dry-run must name it, and the
# seed function (extracted and run against fixture dirs) must plant /
# preserve / skip exactly. Hostid files are 4-byte BINARY: fixtures are
# minted with python3 bytes and assertions compare bytes with cmp.
SEED_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "seed @persist/hostid from the running slot when missing (never overwrite" <<< "${SEED_OUT}"; then
    ok "updater dry-run names the hostid seeding"
else
    bad "updater dry-run names the hostid seeding"
fi
SEED_FIX="$(mktemp -d)"; mkdir -p "${SEED_FIX}/persist"
python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('b2c3d4e5'))" \
    > "${SEED_FIX}/running-hostid"
sed -n '/^seed_slot_hostid() {/,/^}/p' updater/update.sh > "${SEED_FIX}/func.sh"
# Generated fixture file, not a static script (SC1091 would not follow it).
# shellcheck disable=SC1091
source "${SEED_FIX}/func.sh"
if DXP4800_HOSTID_SRC="${SEED_FIX}/running-hostid" seed_slot_hostid "${SEED_FIX}/persist" >/dev/null 2>&1 \
    && cmp -s "${SEED_FIX}/persist/hostid" "${SEED_FIX}/running-hostid"; then
    ok "seeding plants the running hostid bytes into a hostid-less @persist"
else
    bad "seeding plants the running hostid bytes into a hostid-less @persist"
fi
python3 -c "import sys; sys.stdout.buffer.write(bytes.fromhex('deadbeef'))" \
    > "${SEED_FIX}/armed-hostid"
if DXP4800_HOSTID_SRC="${SEED_FIX}/armed-hostid" seed_slot_hostid "${SEED_FIX}/persist" >/dev/null 2>&1 \
    && cmp -s "${SEED_FIX}/persist/hostid" "${SEED_FIX}/running-hostid"; then
    ok "seeding never overwrites an existing @persist/hostid"
else
    bad "seeding never overwrites an existing @persist/hostid"
fi
rm -f "${SEED_FIX}/persist/hostid"
printf 'xx' > "${SEED_FIX}/short-hostid"
if DXP4800_HOSTID_SRC="${SEED_FIX}/short-hostid" seed_slot_hostid "${SEED_FIX}/persist" >/dev/null 2>&1 \
    && [[ ! -e "${SEED_FIX}/persist/hostid" ]]; then
    ok "seeding skips a short running hostid (plants nothing)"
else
    bad "seeding skips a short running hostid (plants nothing)"
fi
rm -rf "${SEED_FIX}"

echo "== firstboot hostid minting (alpha.9 problem 1) =="
# Generation / keep / short-keep via a stub zgenhostid (writes 4 binary
# bytes, the canonical form) and a scratch persist dir (DXP4800_PERSIST_DIR
# hook): the script must never exit nonzero over an identity failure
# (login provisioning comes first).
FB_STUB="$(mktemp -d)"; FB_DIR="$(mktemp -d)"
# Single quotes are deliberate: this writes a stub script, so the stub's
# $1/$2/OUT must stay literal until the stub itself runs.
# shellcheck disable=SC2016
printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in -o) OUT="$2"; shift 2;; *) shift;; esac; done\nprintf "\\241\\262\\303\\324" > "$OUT"\n' \
    > "${FB_STUB}/zgenhostid"
chmod +x "${FB_STUB}/zgenhostid"
if PATH="${FB_STUB}:${PATH}" DXP4800_PERSIST_DIR="${FB_DIR}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot >/dev/null 2>&1 \
    && [[ "$(stat -c %s "${FB_DIR}/hostid")" == "4" ]]; then
    ok "firstboot mints a 4-byte /persist/hostid when missing"
else
    bad "firstboot mints a 4-byte /persist/hostid when missing"
fi
if PATH="${FB_STUB}:${PATH}" DXP4800_PERSIST_DIR="${FB_DIR}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot >/dev/null 2>&1 \
    && [[ "$(stat -c %s "${FB_DIR}/hostid")" == "4" ]] \
    && grep -q "already present, keeping" "${FB_DIR}/dxp4800-firstboot.log"; then
    ok "firstboot keeps an existing hostid (never regenerates)"
else
    bad "firstboot keeps an existing hostid (never regenerates)"
fi
printf 'zz' > "${FB_DIR}/hostid"
PATH="${FB_STUB}:${PATH}" DXP4800_PERSIST_DIR="${FB_DIR}" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot >/dev/null 2>&1
FB_RC=$?
if [[ "${FB_RC}" -eq 0 ]] && [[ "$(cat "${FB_DIR}/hostid")" == "zz" ]] \
    && grep -q "too short" "${FB_DIR}/dxp4800-firstboot.log"; then
    ok "firstboot keeps a short hostid untouched, records it, still exits 0"
else
    bad "firstboot keeps a short hostid untouched, records it, still exits 0 (rc=${FB_RC})"
fi
rm -rf "${FB_STUB}" "${FB_DIR}"

echo "== updater root-dev btrfs gate (alpha.7 problem 1) =="
# Hardware: findmnt SOURCE on a booted slot is /dev/nvme0n1p2[/@slot-b];
# the updater must strip the [subvol] suffix before blkid/mount see it.
SUB_STUB="$(mktemp -d)"
printf '#!/bin/sh\necho "/dev/nvme0n1p2[/@slot-b]"\n' > "${SUB_STUB}/findmnt"
printf '#!/bin/sh\necho "btrfs"\n' > "${SUB_STUB}/blkid"
chmod +x "${SUB_STUB}/findmnt" "${SUB_STUB}/blkid"
# NOTE: the loose-initrd fixtures were removed above; re-create the one
# the strip test needs (loose initrd present so the btrfs gate is what
# speaks).
RE_FIX="$(mktemp -d)"; mkdir -p "${RE_FIX}/boot"
echo kernel > "${RE_FIX}/boot/vmlinuz-6.12.0-test"
echo initrd > "${RE_FIX}/boot/initrd.img-6.12.0-test"
tar -cf /tmp/case-loose.tar -C "${RE_FIX}" boot; rm -rf "${RE_FIX}"
SUB_OUT="$(PATH="${SUB_STUB}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-loose.tar --dry-run 2>&1 || true)"
if grep -qF "root device : /dev/nvme0n1p2" <<< "${SUB_OUT}"; then
    ok "updater strips the btrfs subvolume suffix from auto-resolved ROOT_DEV"
else
    bad "updater kept the [/subvol] suffix on ROOT_DEV (blkid/mount would fail)"
fi
rm -rf "${SUB_STUB}"
# An explicitly passed subvolume-suffixed --root-dev is stripped too (a
# copied findmnt value keeps working).
EXPL_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-loose.tar --root-dev '/dev/nvme0n1p2[/@slot-b]' --dry-run 2>&1 || true)"
if grep -qF "root device : /dev/nvme0n1p2" <<< "${EXPL_OUT}"; then
    ok "updater strips the subvolume suffix from an explicit --root-dev"
else
    bad "updater did not strip an explicit --root-dev subvolume suffix"
fi
# The btrfs gate runs in dry-run: a non-btrfs root refuses before any plan.
EXT_STUB="$(mktemp -d)"
printf '#!/bin/sh\necho "/dev/fakeroot"\n' > "${EXT_STUB}/findmnt"
printf '#!/bin/sh\necho "ext4"\n' > "${EXT_STUB}/blkid"
chmod +x "${EXT_STUB}/findmnt" "${EXT_STUB}/blkid"
if PATH="${EXT_STUB}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-loose.tar --dry-run >/dev/null 2>&1; then
    bad "updater dry-run accepted a non-btrfs root device"
else
    # Capture-then-grep (never `2>&1 | grep -q`: pipefail + the failing
    # updater would mask grep's verdict — see SC2337).
    EXT_OUT="$(PATH="${EXT_STUB}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-loose.tar --dry-run 2>&1 || true)"
    if grep -q "not a btrfs filesystem" <<< "${EXT_OUT}"; then
        ok "updater dry-run refuses a non-btrfs root device (fail closed)"
    else
        bad "updater dry-run refused non-btrfs root without the btrfs error"
    fi
fi
rm -rf "${EXT_STUB}"
rm -f /tmp/case-loose.tar

echo "== boot-complete bless --path (alpha.7 problem 2) =="
# Stub the bless binary and run boot-complete in counted-boot mode: the
# recorded argv must name the ESP mount via --path (the image mounts it
# at /efi, not the $BOOT default /boot).
BLESS_TDIR="$(mktemp -d)"
BLESS_ARGS="${BLESS_TDIR}/args"
printf '#!/bin/sh\necho "$@" > "%s"\necho "stub bless ok"\nexit 0\n' "${BLESS_ARGS}" > "${BLESS_TDIR}/bless-stub"
chmod +x "${BLESS_TDIR}/bless-stub"
FAKE_EFI="$(mktemp -d)"
FAKE_EFIVAR="$(mktemp)"; FAKE_CMDLINE="$(mktemp)"
printf 'root=LABEL=dxp4800-root rootflags=subvol=@slot-a ro' > "${FAKE_CMDLINE}"
if DXP4800_BLESS_BIN="${BLESS_TDIR}/bless-stub" DXP4800_EFI_MNT="${FAKE_EFI}" \
    DXP4800_CMDLINE="${FAKE_CMDLINE}" DXP4800_EFIVAR="${FAKE_EFIVAR}" \
    DXP4800_PERSIST_MNT=/nonexistent-persist-dir \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
    if grep -qF -- "--path=${FAKE_EFI}" "${BLESS_ARGS}" && grep -qF "good" "${BLESS_ARGS}"; then
        ok "boot-complete calls systemd-bless-boot with --path=<efi-mount>"
    else
        bad "boot-complete bless argv misses --path=<efi-mount> (got: $(cat "${BLESS_ARGS}" 2>/dev/null))"
    fi
else
    bad "boot-complete stubbed-bless run failed (expected success)"
fi
rm -rf "${BLESS_TDIR}" "${FAKE_EFI}" "${FAKE_EFIVAR}" "${FAKE_CMDLINE}"

echo "== boot gate failure record + auto-reboot decision =="
# Fail the gate with stubbed zpool/udevadm/findmnt (short budget) and prove
# the failure record plus the exit code. /etc/dxp4800 is shadowed via sudo
# (same privilege the provision-admin test needs); skipped without sudo.
if [[ "$(id -u)" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    echo "skip - no sudo (gate record test needs an /etc/dxp4800 shadow)"
else
    SUDO_G=()
    if [[ "$(id -u)" -ne 0 ]]; then SUDO_G=(sudo); fi
    GATE_TDIR="$(mktemp -d)"; GATE_PERSIST="$(mktemp -d)"
    gate_shadow_cleanup() { "${SUDO_G[@]}" rm -rf /etc/dxp4800/zfs-pools.conf /etc/dxp4800/boot-gate.conf; }
    trap gate_shadow_cleanup EXIT
    mkdir -p "${GATE_TDIR}/bin"
    printf '#!/bin/sh\nexit 0\n' > "${GATE_TDIR}/bin/findmnt"
    printf '#!/bin/sh\nexit 0\n' > "${GATE_TDIR}/bin/udevadm"
    # Single quotes are deliberate: this writes stub scripts, so the
    # stubs' $1 stays literal until the stubs themselves run.
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nif [ "$1" = \"import\" ]; then echo \"cannot import tank: no such pool\" >&2; exit 1; fi\nexit 1\n' \
        > "${GATE_TDIR}/bin/zpool"
    printf '#!/bin/sh\nexit 0\n' > "${GATE_TDIR}/bin/bless-stub"
    chmod +x "${GATE_TDIR}/bin/"*
    printf 'POOLS="tank"\n' > "${GATE_TDIR}/zfs-pools.conf"
    printf 'AUTO_REBOOT=1\nREBOOT_GRACE=30\nEVENT_LOG=1\nIMPORT_BUDGET_SECS=6\n' \
        > "${GATE_TDIR}/boot-gate.conf"
    printf 'root=LABEL=dxp4800-root rootflags=subvol=@slot-b ro' > "${GATE_TDIR}/cmdline"
    touch "${GATE_TDIR}/efivar"
    "${SUDO_G[@]}" mkdir -p /etc/dxp4800
    "${SUDO_G[@]}" cp "${GATE_TDIR}/zfs-pools.conf" /etc/dxp4800/zfs-pools.conf
    "${SUDO_G[@]}" cp "${GATE_TDIR}/boot-gate.conf" /etc/dxp4800/boot-gate.conf
    if PATH="${GATE_TDIR}/bin:${PATH}" \
        DXP4800_BLESS_BIN="${GATE_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${GATE_TDIR}" \
        DXP4800_CMDLINE="${GATE_TDIR}/cmdline" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        DXP4800_PERSIST_MNT="${GATE_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
        bad "gate run with an unimportable pool succeeded (expected fail, exit 1)"
    else
        ok "gate run with an unimportable pool fails (exit 1)"
    fi
    if [[ -f "${GATE_PERSIST}/dxp4800-boot-gate.jsonl" ]] \
        && python3 -c "import json; r=json.load(open('${GATE_PERSIST}/dxp4800-boot-gate.jsonl')); assert r['result']=='fail' and r['slot']=='b' and r['counted'] and r['auto_reboot_scheduled'] and r['pools']['tank']['result']=='import_failed', r" 2>/dev/null; then
        ok "gate failure record carries slot/count/schedule/pool result"
    else
        bad "gate failure record missing or wrong (want fail/b/counted/scheduled/import_failed)"
    fi
    # Malformed boot-gate.conf falls back to defaults loudly, never breaking
    # the gate: the skip branch (no POOLS survives) still passes.
    printf 'AUTO_REBOOT=maybe\nREBOOT_GRACE=-5\nEVENT_LOG=2\nIMPORT_BUDGET_SECS=1\n' \
        | "${SUDO_G[@]}" tee /etc/dxp4800/boot-gate.conf >/dev/null
    "${SUDO_G[@]}" rm -f /etc/dxp4800/zfs-pools.conf
    GATE_BAD_OUT="$(PATH="${GATE_TDIR}/bin:${PATH}" \
        DXP4800_BLESS_BIN="${GATE_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${GATE_TDIR}" \
        DXP4800_CMDLINE="${GATE_TDIR}/cmdline" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        DXP4800_PERSIST_MNT="${GATE_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
    if grep -q "bad AUTO_REBOOT" <<< "${GATE_BAD_OUT}" \
        && grep -q "bad REBOOT_GRACE" <<< "${GATE_BAD_OUT}" \
        && grep -q "bad EVENT_LOG" <<< "${GATE_BAD_OUT}" \
        && grep -q "bad IMPORT_BUDGET_SECS" <<< "${GATE_BAD_OUT}"; then
        ok "malformed boot-gate.conf falls back to defaults loudly"
    else
        bad "malformed boot-gate.conf is not rejected loudly"
    fi
    # autoreboot decisions: uncounted and disabled stay (exit 0), counted
    # with grace exits 1 fast (the reboot itself is PID1's job, not tested).
    if DXP4800_EFIVAR=/nonexistent-efivar \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        ok "autoreboot stays on an uncounted boot (exit 0)"
    else
        bad "autoreboot stays on an uncounted boot (exit 0)"
    fi
    printf 'AUTO_REBOOT=0\nREBOOT_GRACE=1\n' > "${GATE_TDIR}/off-gate.conf"
    if DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/off-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        ok "autoreboot stays with AUTO_REBOOT=0 (exit 0)"
    else
        bad "autoreboot stays with AUTO_REBOOT=0 (exit 0)"
    fi
    printf 'AUTO_REBOOT=1\nREBOOT_GRACE=1\n' > "${GATE_TDIR}/on-gate.conf"
    if DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/on-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        bad "autoreboot with grace exits 1 (expected: PID1 would reboot)"
    else
        ok "autoreboot with grace exits 1 (PID1 reboots via FailureAction)"
    fi
    "${SUDO_G[@]}" rm -rf /etc/dxp4800/zfs-pools.conf /etc/dxp4800/boot-gate.conf
    trap - EXIT
    rm -rf "${GATE_TDIR}" "${GATE_PERSIST}"
fi

echo "== installer populate handoff =="
touch /tmp/dxp4800-fake.tar.gz
IPLAN="$(./installer/install.sh \
    --disk1 /dev/disk/by-id/nvme-TEST_SSD_A \
    --disk2 /dev/disk/by-id/nvme-TEST_SSD_B \
    --image /tmp/dxp4800-fake.tar.gz \
    --sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --ssh-key config/host.conf.example \
    --zfs-pools "tank data" --dry-run)"
rm -f /tmp/dxp4800-fake.tar.gz
for needle in "--esp" "--root-dev" "--slot a" "--sha256" "zfs-pools" "stays mounted"; do
    if grep -qF -- "${needle}" <<< "${IPLAN}"; then
        ok "installer handoff mentions '${needle}'"
    else
        bad "installer handoff missing '${needle}'"
    fi
done

echo "== admin provisioning test =="
if ./tests/provision-admin-test.sh; then
    ok "provision-admin functional test passed"
else
    bad "provision-admin functional test failed"
fi

echo "== review regression checks =="
check_grep() { # <file> <pattern> <label>
    if grep -qE "$2" "$1"; then
        ok "$3"
    else
        bad "$3"
    fi
}
check_grep installer/install.sh 'DEV1.*!=.*DEV2' "installer compares resolved devices (alias rejection)"
check_grep installer/install.sh 'dxp4800-slog' "installer creates reserved p3 (dxp4800-slog)"
check_grep installer/install.sh 'systemd-bootx64\.efi' "installer stages the bootloader binary path"
check_grep installer/install.sh 'EFI/systemd/systemd-bootx64\.efi' "installer copies the bootloader to EFI/systemd"
check_grep installer/install.sh 'EFI/BOOT/BOOTX64\.EFI' "installer copies the fallback bootloader to EFI/BOOT"
check_grep installer/install.sh 'EFI/Linux.*loader' "installer creates the UKI and loader directories"
check_grep installer/install.sh 'systemd-boot-efi' "installer names the package providing the bootloader"
check_grep installer/install.sh 'efibootmgr --create' "installer still registers per-disk UEFI entries"
check_grep installer/install.sh 'loader\.conf stays the' "installer leaves loader.conf to the updater"
if grep -qE '(^|[[:space:]])run bootctl|bootctl --' installer/install.sh; then
    bad "installer still invokes bootctl (cannot drive md devices)"
else
    ok "installer no longer invokes bootctl"
fi
check_grep installer/install.sh 'require partprobe parted' "installer names the package for partprobe"
check_grep installer/install.sh 'require ukify systemd-ukify' "installer pre-checks the updater's ukify"
check_grep installer/install.sh 'require objcopy binutils' "installer pre-checks the updater's objcopy"
check_grep installer/install.sh 'require sha256sum coreutils' "installer pre-checks tarball tooling"
check_grep installer/install.sh '\-\-bitmap=none' "mdadm create is non-interactive (no bitmap prompt)"
check_grep installer/install.sh 'wiping stale signatures' "installer wipes stale signatures before mdadm create"
check_grep installer/install.sh 'mdadm --stop' "installer stops stale auto-assembled arrays"
check_grep installer/install.sh 'trap cleanup EXIT' "installer cleans up mounts and arrays on failure"
check_grep installer/install.sh 'CREATED_MD=1' "installer tracks the array it created"
check_grep installer/install.sh 'FAILED=0' "installer arms the trap only on failure"
check_grep installer/install.sh 'mkfs\.btrfs -f' "installer re-formats btrfs without prompting"
check_grep updater/update.sh 'require btrfs btrfs-progs' "updater pre-checks btrfs with package hint"
check_grep updater/update.sh 'require objcopy binutils' "updater pre-checks objcopy with package hint"
check_grep updater/update.sh 'MOUNTPOINT_DIRS=""' "updater declares the skeleton key (empty default)"
check_grep updater/update.sh 'is not an absolute path' "updater rejects relative skeleton dirs"
check_grep updater/update.sh "contains '\.\.'" "updater rejects '..' in skeleton dirs"
check_grep updater/update.sh "must not list '/' itself" "updater rejects '/' as a skeleton dir"
check_grep updater/update.sh 'create skeleton mountpoint dirs' "updater dry-run lists skeleton dirs"
check_grep updater/update.sh 'ensure_skeleton_dirs' "updater creates skeleton dirs in the real run"
check_grep config/update.conf.example 'MOUNTPOINT_DIRS=""' "config example documents the skeleton key"
check_grep config/update.conf.example 'NETWORK_DIR=""' "config example documents the site network dir key"
check_grep config/update.conf.example 'TIMEZONE=""' "config example documents the timezone key"
check_grep config/update.conf.example 'lexically first match' "config example explains the site-file precedence over 20-igc"
check_grep updater/update.sh 'NETWORK_DIR=""' "updater declares the network dir key (empty default)"
check_grep updater/update.sh 'TIMEZONE=""' "updater declares the timezone key (empty default)"
check_grep updater/update.sh 'parse_site_network' "updater validates the site network identity fail-closed"
check_grep updater/update.sh 'is not a plain zoneinfo name' "updater refuses a non-plain TIMEZONE"
check_grep updater/update.sh 'holds no .network files' "updater refuses an empty NETWORK_DIR"
check_grep updater/update.sh 'seed_slot_hostid' "updater seeds @persist/hostid from the running slot"
check_grep updater/update.sh 'never overwritten' "updater never overwrites @persist/hostid"
check_grep updater/update.sh 'DXP4800_HOSTID_SRC' "updater seeding is hermetic-testable (test hook)"
check_grep updater/update.sh 'etc/localtime' "updater links the slot localtime"
check_grep updater/update.sh 'etc/systemd/network' "updater installs site network files into the slot"
check_grep updater/update.sh 'HOSTNAME=""' "updater declares the hostname key (empty default)"
check_grep updater/update.sh 'is not a valid hostname' "updater refuses a malformed HOSTNAME"
check_grep updater/update.sh 'etc/hostname' "updater writes the slot hostname"
check_grep updater/update.sh 'aligning image-default reference' "updater aligns /etc/hosts only when it references the image default"
check_grep config/update.conf.example 'HOSTNAME=""' "config example documents the hostname key"
check_grep config/host.conf.example 'written into the deployed slot' "host.conf.example says the updater applies HOSTNAME"
# Code-verified (PR body records the result): nothing that ships image
# bytes references the default name in /etc/hosts, so the updater's hosts
# alignment is a no-op guard unless a Debian base adds a 127.0.1.1 line.
if [[ -f builder/mkosi.skeleton/etc/hosts ]] && grep -qw "dxp4800" builder/mkosi.skeleton/etc/hosts; then
    bad "skeleton /etc/hosts references the image default name (updater must align it)"
else
    ok "image ships no /etc/hosts reference to the image default name"
fi
if grep -rq "etc/hosts" builder/ installer/ 2>/dev/null; then
    bad "builder/installer code touches /etc/hosts (updater must align it)"
else
    ok "no builder/installer code touches /etc/hosts"
fi
check_grep updater/update.sh 'dxp4800-g' "updater names slot UKIs with a deploy generation"
check_grep updater/update.sh 'max ESP generation' "updater derives the generation from the ESP"
check_grep updater/update.sh 'no pinned default' "updater leaves loader.conf without a pinned default"
check_grep updater/update.sh "loader.conf.new" "updater strips stale default pins from loader.conf"
check_grep updater/update.sh 'would re-select even' "updater never re-pins a default (fallback-safe auto-select)"
check_grep updater/update.sh 'dxp4800-\*-slot-' "updater removes stale generation-ordered slot UKIs"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'first number is tries left' "gate parses tries-left (not tries-done) from the counter"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'strips only the trailing' "manual bless keeps the generation (strips only the counter)"
check_grep tests/qemu-rollback-test.sh 'counter exhausted on the ESP' "rollback test proves the counter chain on the ESP"
check_grep tests/qemu-rollback-test.sh 'never blessed \(no plain name\)' "rollback test proves the bad slot was never blessed"
check_grep tests/qemu-mechanism-deploy-test.sh 'REAL deploy mechanism' "mechanism test drives site-deploy.sh (not a copy)"
check_grep tests/qemu-mechanism-deploy-test.sh 'rolls back to slot-a' "mechanism test proves rollback through deployed slots"
check_grep .github/workflows/ci.yml 'qemu-mechanism-deploy-test' "ci runs the deploy-mechanism QEMU test"
check_grep .github/workflows/ci.yml 'needs: \[build, tool-images\]' "mechanism test job gates on build + tool images"
check_grep installer/install.sh 'generation-ordered UKI' "installer describes the generation-ordered boot selection"
# Pipefail trap: `producer | grep -q/-m/-L` reads as failure when grep quits
# early (SIGPIPE 141 on the producer; linter-service flags it as SC2337).
# Live pipes into grep -q are banned in every repo shell script and in the
# workflow run: blocks (capture, then grep the variable/herestring).
# (Full-line comments are excluded: they document the ban itself.)
if grep -v '^[[:space:]]*#' installer/install.sh updater/update.sh updater/provision-admin.sh \
        builder/build.sh builder/mkosi.build builder/mkosi.postinst builder/mkosi.finalize \
        tests/*.sh builder/mkosi.skeleton/usr/libexec/dxp4800/* \
    | grep -E '[^|]\| grep -[qmL]'; then
    bad "live pipe into grep -q/-m/-L (SIGPIPE under pipefail, SC2337)"
else
    ok "no live pipe into grep -q/-m/-L in shell scripts"
fi
if grep -E '^\s*[^#]*\| grep -[qmL]' .github/workflows/ci.yml; then
    bad "live pipe into grep -q/-m/-L in ci.yml run blocks (SC2337)"
else
    ok "no live pipe into grep -q/-m/-L in ci.yml"
fi
check_grep docs/install.md 'systemd-ukify' "install docs list systemd-ukify"
check_grep docs/install.md 'binutils' "install docs list binutils"
check_grep docs/install.md 'parted' "install docs list parted"
check_grep docs/install.md 'git clone' "install docs cover fetching the repo"
check_grep docs/install.md 're-run' "install docs promise re-runnability"
check_grep installer/install.sh '2:0:-16GiB' "installer shrinks p2 to reserve trailing 16 GiB"
check_grep installer/install.sh 'SERIAL' "installer compares disk serials"
check_grep installer/install.sh 'MOUNTPOINTS|holders' "installer refuses mounted/in-use disks"
check_grep installer/install.sh 'o TYPE|!= "disk"' "installer requires whole-disk targets"
check_grep updater/update.sh 'sha256sum' "updater verifies tarball checksum"
check_grep updater/update.sh 'dxp4800-slot-.*\.efi' "updater removes stale plain-name UKI"
check_grep updater/update.sh 'zfs-pools\.conf' "updater writes POOLS gate config into slot"
check_grep updater/update.sh 'blkid.*btrfs' "updater validates btrfs root device"
check_grep updater/update.sh 'ROOT_DEV%%' "updater strips the btrfs subvolume suffix from ROOT_DEV"
check_grep updater/update.sh 'check_root_btrfs' "updater shares one btrfs gate between dry-run and deploy"
check_grep updater/update.sh 'rootflags=subvol=.*degraded ro' "updater bakes read-only root cmdline"
check_grep updater/update.sh '\-\-ssh-key' "updater installs admin SSH key into slot"
# Skeleton enables and masks: explicit symlinks keep the wiring
# deterministic regardless of distro preset behavior.
if [[ -L builder/mkosi.skeleton/etc/systemd/system/sockets.target.wants/dbus.socket ]]; then
    ok "skeleton enables dbus.socket explicitly"
else
    bad "skeleton enables dbus.socket explicitly"
fi
if [[ -L builder/mkosi.skeleton/etc/systemd/system/multi-user.target.wants/systemd-logind.service ]]; then
    ok "skeleton enables systemd-logind explicitly"
else
    bad "skeleton enables systemd-logind explicitly"
fi
for masked in zfs-import-cache.service zfs-import-scan.service; do
    if [[ -L "builder/mkosi.skeleton/etc/systemd/system/${masked}" ]] \
        && [[ "$(readlink "builder/mkosi.skeleton/etc/systemd/system/${masked}")" == "/dev/null" ]]; then
        ok "skeleton masks ${masked} (boot-complete is the sole importer)"
    else
        bad "skeleton masks ${masked} (boot-complete is the sole importer)"
    fi
done
if [[ -L builder/mkosi.skeleton/etc/systemd/system/systemd-bless-boot.service ]] \
    && [[ "$(readlink builder/mkosi.skeleton/etc/systemd/system/systemd-bless-boot.service)" == "/dev/null" ]]; then
    ok "skeleton masks systemd-bless-boot (boot-complete is the sole blesser)"
else
    bad "skeleton masks systemd-bless-boot (boot-complete is the sole blesser)"
fi
check_grep builder/mkosi.skeleton/etc/systemd/system/systemd-logind.service.d/dxp4800-ro-root.conf 'StateDirectory=' "logind drop-in clears the ro-root StateDirectory"
check_grep builder/mkosi.skeleton/etc/systemd/system/systemd-logind.service.d/dxp4800-ro-root.conf 'Restart=always' "logind drop-in documents the restart loop behind the reboot hang"
check_grep tests/qemu-deployed-slot-test.sh 'LOGIN1_OK' "deployed-slot test proves login1 answers in the guest"
check_grep tests/qemu-deployed-slot-test.sh 'LOCALE_OK' "deployed-slot test proves the site locales in the guest"
check_grep tests/qemu-deployed-slot-test.sh 'NETIDENT_OK' "deployed-slot test proves the staged site network identity"
check_grep tests/qemu-deployed-slot-test.sh 'HOSTNAME="qemu-nas102"' "deployed-slot test deploys with a declared site hostname"
check_grep tests/qemu-deployed-slot-test.sh 'declared hostname staged in deployed slot' "deployed-slot test asserts the hostname on the deployed bytes"
check_grep tests/qemu-deployed-slot-test.sh 'image default hostname is dxp4800' "deployed-slot test proves the image default survives when unset"
check_grep tests/qemu-deployed-slot-test.sh 'HOSTNAME_OK' "deployed-slot test proves the site hostname in the guest"
check_grep tests/qemu-deployed-slot-test.sh 'no systemd-logind start failure' "deployed-slot test fails on logind start failures"
check_grep tests/qemu-hostid-ab-test.sh 'phase C: guest tracks the live' "A/B hostid test has the negative control (guest follows @persist)"
check_grep tests/qemu-hostid-ab-test.sh 'never overwrite' "A/B hostid test proves the updater preserves @persist/hostid"
check_grep .github/workflows/ci.yml 'qemu-hostid-ab-test' "ci runs the A/B host identity test"
check_grep .github/workflows/ci.yml 'hostid seeding proof' "ci proves the updater seeding plant/preserve/skip"
check_grep .github/workflows/ci.yml 'locale-archive' "ci proves the locale archive ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/lib/systemd/systemd-logind' "ci proves the logind binary ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/sbin/zgenhostid' "ci proves zgenhostid ships in the tarball"
check_grep .github/workflows/ci.yml 'dxp4800-ro-root.conf' "ci proves the logind drop-in ships in the tarball"
check_grep .github/workflows/ci.yml 'zfs-import-cache.service' "ci proves the zfs-import mask ships in the tarball"
check_grep .github/workflows/ci.yml 'site-network' "ci slot-apply stages the site network fixture"
check_grep .github/workflows/ci.yml 'localtime links' "ci slot-apply proves the timezone link on the deployed bytes"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot 'boot_id' "firstboot trace records the boot id"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot 'persist synced after provisioning' "firstboot syncs after minting (mint survives unclean shutdown)"
check_grep tests/qemu-hostid-ab-test.sh 'sudo sync' "hostid harness flushes the guest before SIGTERM (mint reaches stable storage)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot 'FAILED before completing' "firstboot records failures, not just success"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot 'ssh-keygen -lf' "firstboot trace fingerprints kept keys"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-firstboot.service 'After=local-fs.target persist.mount' "firstboot orders after persist.mount"
check_grep docs/architecture.md 'dxp4800-firstboot\.log' "architecture docs cover the firstboot trace"
check_grep builder/mkosi.postinst 'UID|>= 1000|[$]3 >=' "postinst uses generic UID check"
if grep -q 'RequiresMountsFor' builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-firstboot.service; then
    bad "firstboot must not Require /persist (QEMU fallback would break)"
else
    ok "firstboot keeps the persist-less fallback (no RequiresMountsFor)"
fi
if grep -q 'chalharu' builder/mkosi.postinst; then
    bad "postinst still contains a personal identifier"
else
    ok "postinst contains no personal identifier"
fi
if [[ -f builder/mkosi.skeleton/etc/ssh/sshd_config.d/10-persist-hostkeys.conf ]] \
    && grep -q '/persist/ssh' builder/mkosi.skeleton/etc/ssh/sshd_config.d/10-persist-hostkeys.conf; then
    ok "sshd HostKey points at /persist/ssh"
else
    bad "sshd HostKey points at /persist/ssh"
fi
if grep -q 'ProtectHome\|/etc/ssh.*-A\|cp .*etc/ssh' builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot; then
    bad "firstboot still writes /etc/ssh on the read-only slot"
else
    ok "firstboot is persist-only (never writes slot /etc/ssh)"
fi
check_grep tests/qemu-boot-test.sh 'OVMF_VARS' "qemu test pairs OVMF CODE with VARS template"
if grep -qF "cp \"\${CODE}\" \"\${WORK}/OVMF_VARS.fd\"" tests/qemu-boot-test.sh; then
    bad "qemu test still abuses CODE as VARS"
else
    ok "qemu test no longer abuses CODE as VARS"
fi
check_grep builder/mkosi.conf '^[[:space:]]+systemd-boot,$' "mkosi ships the systemd-boot package (bless binary/service/generator)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete '/usr/lib/systemd/systemd-bless-boot' "boot-complete calls bless by absolute path"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete '\-\-path=.*EFI_MNT.*good' "boot-complete names the ESP mount via --path"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'LoaderBootCountPath' "boot-complete detects counted boots via the loader EFI variable"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'counted boot without' "boot-complete gate-fails a counted boot without bless"
check_grep tests/qemu-bless-test.sh 'blessed via systemd-bless-boot' "bless QEMU test requires the bless line (skip must not pass)"
check_grep tests/qemu-bless-test.sh 'COUNTED.*\+3\.efi' "bless QEMU test boots a counted (+3) UKI copy"
check_grep tests/qemu-boot-test.sh 'no active boot counting' "plain QEMU test locks the uncounted-skip path"
check_grep .github/workflows/ci.yml 'qemu-bless-test' "ci runs the boot-counting QEMU test"
check_grep .github/workflows/ci.yml 'systemd-bless-boot' "ci proves bless files exist in the tarball"
check_grep builder/build.sh 'Snapshot=' "build.sh uses native mkosi Snapshot="
check_grep builder/mkosi.conf '^[[:space:]]+login,$' "mkosi ships the login package (console logins)"
check_grep builder/mkosi.conf '^[[:space:]]+openssl,$' "mkosi ships openssl (GitHub-App helper JWT signing)"
check_grep .github/workflows/ci.yml 'usr/bin/openssl' "ci proves openssl ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/bin/python3' "ci proves python3 ships in the tarball (helper stdlib)"
check_grep .github/workflows/ci.yml 'usr/bin/tar' "ci proves tar ships in the tarball (helper snapshot unpack)"
check_grep .github/workflows/ci.yml 'expect openssl' "ci expects openssl in the image manifest (helper dep)"
check_grep builder/mkosi.conf '^[[:space:]]+hdparm,$' "mkosi ships hdparm (HPA handling on the host)"
check_grep builder/mkosi.conf '^[[:space:]]+gdisk,$' "mkosi ships gdisk (sgdisk for the GPT fix-up)"
check_grep builder/mkosi.conf '^[[:space:]]+parted,$' "mkosi ships parted (partprobe after HPA changes)"
check_grep builder/mkosi.conf '^[[:space:]]+binutils,$' "mkosi ships binutils (updater objcopy on the main deploy path)"
check_grep builder/mkosi.conf '^[[:space:]]+zfs-zed,$' "mkosi ships zfs-zed (host ZED for the site zedlets)"
check_grep builder/mkosi.conf 'Provides: zfs-modules' "mkosi documents the zfs-modules stub (zfs-dkms must not enter)"
check_grep builder/zfs-modules-stub/DEBIAN/control 'Provides: zfs-modules' "stub provides the virtual zfs-modules name"
check_grep builder/build.sh 'dpkg-deb -b' "build.sh assembles the stub with dpkg-deb (host essential)"
check_grep builder/build.sh 'mkosi.packages' "build.sh stages the stub into mkosi.packages (auto-consumed by mkosi)"
check_grep .gitignore 'mkosi.packages' "generated stub package is gitignored (never committed)"
check_grep docs/build.md 'dxp4800-zfs-modules' "build docs explain the stub"
check_grep builder/mkosi.conf 'objcopy on the main deploy' "mkosi documents binutils as a deploy tool, not a leftover"
# Thin-host toolchain ban: the compiler/dkms/headers must live in
# BuildPackages only (for mkosi.build), never in the runtime Packages
# section. binutils is NOT banned (updater objcopy); everything else that
# compiles, builds modules, or packages stays out. Section-aware and
# comment-proof: the explanatory comments between Packages= and
# BuildPackages= name some of these tools, so full-line comments are
# stripped before the package lines are judged.
PKG_SECT="$(awk '/^Packages=/{f=1} /^BuildPackages=/{f=0} f' builder/mkosi.conf)"
PKG_LINES="$(grep -vE '^[[:space:]]*#' <<< "${PKG_SECT}" | grep -vE '^[[:space:]]*$' || true)"
PKG_BAD=0
for ban in gcc 'g\+\+' cpp dkms dpkg-dev make patch 'linux-headers' zfs-dkms; do
    if grep -qE "^[[:space:]]+${ban}(-|,|$)" <<< "${PKG_LINES}"; then
        bad "mkosi runtime Packages still carry '${ban}' (build-time only)"
        PKG_BAD=1
    fi
done
[[ "${PKG_BAD}" -eq 0 ]] && ok "mkosi runtime Packages carry no toolchain (gcc/g++/cpp/dkms/dpkg-dev/make/patch/headers/zfs-dkms)"
if grep -qE '^[[:space:]]+binutils,$' <<< "${PKG_LINES}"; then
    ok "binutils is in runtime Packages (updater objcopy ships)"
else
    bad "binutils is in runtime Packages (updater objcopy ships)"
fi
check_grep builder/mkosi.conf 'WithRecommends=no' "mkosi installs no Recommends (cuts the zfs-dkms/gcc Recommends chain)"
check_grep builder/mkosi.conf '^[[:space:]]+dbus,$' "mkosi names dbus explicitly (logind needs the system bus)"
check_grep builder/mkosi.conf '^[[:space:]]+locales,$' "mkosi ships the locales package (site locales are generated)"
# The ERE pattern must reach grep literally ($ must not expand, and an
# unescaped mid-pattern $ never matches a literal dollar in ERE).
# shellcheck disable=SC2016
check_grep builder/mkosi.postinst 'chroot "\${BUILDROOT}" /usr/sbin/locale-gen' "postinst generates the site locales with the image localedef (plain chroot, no overlay loss)"
check_grep builder/mkosi.postinst 'en_US.UTF-8 UTF-8' "postinst generates en_US.UTF-8"
check_grep builder/mkosi.postinst 'ja_JP.UTF-8 UTF-8' "postinst generates ja_JP.UTF-8"
check_grep builder/mkosi.postinst 'VOLATILE overlay' "postinst documents why build scripts cannot generate locales"
check_grep builder/mkosi.conf 'dkms,$' "mkosi keeps dkms as a build-only input"
check_grep builder/mkosi.conf 'zfs-dkms$' "mkosi keeps zfs-dkms as a build-only input"
check_grep builder/mkosi.conf 'linux-headers-amd64,$' "mkosi keeps image headers as a build-only input"
check_grep builder/mkosi.build 'dkms build -m zfs' "mkosi.build compiles the ZFS modules from the dkms sources"
check_grep builder/mkosi.build 'dkms_dbversion' "mkosi.build wipes the dkms state (prerm-safe, no dead metadata)"
check_grep builder/mkosi.build 'vermagic=.*KVER' "mkosi.build proves staged modules target the image kernel"
check_grep builder/mkosi.finalize 'updates/zfs.ko' "finalize refuses images without a staged zfs.ko"
check_grep .github/workflows/ci.yml 'no toolchain' "ci proves no toolchain packages in the image manifest"
if grep -qF 'cpp|binutils' .github/workflows/ci.yml; then
    bad "ci toolchain ban still names binutils (the updater's objcopy ships now)"
else
    ok "ci toolchain ban no longer names binutils"
fi
check_grep .github/workflows/ci.yml 'no compiler binaries' "ci proves no compiler binaries ship in the tarball"
check_grep .github/workflows/ci.yml 'check-image-prereqs' "ci proves every updater require ships in the image manifest"
check_grep .github/workflows/ci.yml 'usr/bin/objcopy' "ci proves objcopy ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/sbin/zed' "ci proves zed ships in the tarball"
check_grep .github/workflows/ci.yml 'updates/zfs.ko' "ci proves the ZFS modules exist in the tarball"
echo "== updater prerequisite coverage =="
# The checker behind the CI manifest step, exercised here with fixture
# manifests so the negative control runs on every lint: a manifest missing
# one require package must fail, the full set must pass. The package set is
# derived from the live require lines (plus the --expect extras CI uses),
# so a new require without image coverage breaks the gate by construction.
REQ_PKGS="$(grep -hoE '^[[:space:]]*require [^[:space:]]+ [^[:space:]]+' updater/update.sh \
    | awk '{print $3}' | sort -u)"
REQ_JSON="$(printf '%s\n' "${REQ_PKGS}" | python3 -c \
    'import json,sys; print(json.dumps([{"name": l.strip(), "version": "1"} for l in sys.stdin if l.strip()]))')"
FULL_JSON="$(python3 -c \
    'import json,sys; pkgs=json.loads(sys.argv[1]); pkgs.append({"name":"zfs-zed","version":"1"}); pkgs.append({"name":"locales","version":"1"}); pkgs.append({"name":"openssl","version":"1"}); print(json.dumps(pkgs))' \
    "${REQ_JSON}")"
echo "${FULL_JSON}" > /tmp/prereq-full.json
if python3 tools/check-image-prereqs.py --manifest /tmp/prereq-full.json \
        --expect zfs-zed --expect locales --expect openssl updater/update.sh >/dev/null 2>&1; then
    ok "prereq checker passes on the full require set (+ zfs-zed, locales, openssl)"
else
    bad "prereq checker passes on the full require set (+ zfs-zed, locales, openssl)"
fi
python3 -c \
    'import json,sys; pkgs=[p for p in json.load(open(sys.argv[1])) if p["name"] != "binutils"]; print(json.dumps(pkgs))' \
    /tmp/prereq-full.json > /tmp/prereq-nobinutils.json
if python3 tools/check-image-prereqs.py --manifest /tmp/prereq-nobinutils.json \
        --expect zfs-zed updater/update.sh >/dev/null 2>&1; then
    bad "prereq checker fails when binutils is missing from the manifest (alpha.7 negative control)"
else
    ok "prereq checker fails when binutils is missing from the manifest (alpha.7 negative control)"
fi
rm -f /tmp/prereq-full.json /tmp/prereq-nobinutils.json
check_grep tests/qemu-deployed-slot-test.sh 'ZFS_MODULE_OK' "deployed-slot test proves the ZFS module loads in the guest"
check_grep tests/qemu-deployed-slot-test.sh 'modprobe zfs' "deployed-slot test loads ZFS via modprobe"
check_grep tests/qemu-deployed-slot-test.sh 'GUEST_TOOLS_OK' "deployed-slot test proves the guest ships its own objcopy and zed"
check_grep tests/qemu-deployed-slot-test.sh 'MOUNTPOINT_DIRS="/mnt/tank"' "deployed-slot test deploys with a skeleton site config"
check_grep tests/qemu-deployed-slot-test.sh 'skeleton dir present in deployed slot' "deployed-slot test asserts the skeleton on the deployed bytes"
check_grep tests/qemu-deployed-slot-test.sh 'SKELETON_OK' "deployed-slot test proves /mnt/tank in the booted slot"
check_grep .github/workflows/ci.yml 'site-update.conf' "ci slot-apply deploys with a skeleton site config"
check_grep .github/workflows/ci.yml 'skeleton present' "ci slot-apply proves the skeleton on the deployed bytes"
check_grep docs/update-rollback.md 'MOUNTPOINT_DIRS' "rollback docs explain the skeleton key"
check_grep docs/update-rollback.md 'HOSTNAME' "rollback docs explain the hostname key"
check_grep docs/update-rollback.md 'dxp4800-g<gen>-slot' "rollback docs name the generation-ordered UKI"
check_grep docs/update-rollback.md 'WITHOUT a pinned' "rollback docs say loader.conf carries no pinned default"
check_grep docs/update-rollback.md 'broken init handoff' "rollback docs describe scenario B as the init-handoff panic (code-correct)"
check_grep tests/qemu-boot-test.sh "can't exec /bin/login" "plain QEMU test fails on getty login exec failures"
check_grep .github/workflows/ci.yml 'usr/bin/login' "ci proves login files exist in the tarball"
check_grep docs/qemu.md "can't exec /bin/login" "qemu docs cover the getty regression"
check_grep docs/build.md 'etc/pam.d/login' "build docs name the login package contents"
check_grep builder/mkosi.conf 'UnifiedKernelImages=unsigned' "mkosi builds unsigned UKIs (v27 maps yes->signed!)"
check_grep builder/mkosi.conf 'Incremental=yes' "mkosi reuses the cached OS tree between the disk and tar invocations (alpha.11 build time)"
check_grep builder/build.sh 'MKOSI_INCREMENTAL' "build.sh documents the incremental escape hatch (MKOSI_INCREMENTAL=0)"
check_grep docs/build.md 'Incremental=yes' "build docs explain the shared incremental tree (tar reuses disk)"
if grep -qE '^UnifiedKernelImages=yes' builder/mkosi.conf; then
    bad "mkosi.conf still uses UnifiedKernelImages=yes (means signed in v27)"
else
    ok "mkosi.conf avoids UnifiedKernelImages=yes trap"
fi
if grep -rq '^Mirror=' builder/mkosi.conf builder/build.sh; then
    bad "stale Mirror= pinning (use native Snapshot=)"
else
    ok "no stale Mirror= pinning"
fi
check_grep builder/build.sh 'compare_manifests' "build.sh cross-checks disk/tar manifests"
check_grep .github/workflows/ci.yml 'actions/checkout@v[0-9]+\.[0-9]+\.[0-9]+' "ci pins a full-semver checkout tag (Renovate-safe; commit locked in actions.lock)"
check_grep .github/workflows/ci.yml 'actions/upload-artifact@v[0-9]+\.[0-9]+\.[0-9]+' "ci pins a full-semver upload-artifact tag (Renovate-safe)"
if grep -qE 'uses:[^#]*@[0-9a-f]{40}' .github/workflows/ci.yml; then
    bad "workflow pins SHAs directly (lockfile replaces in-workflow SHA pinning)"
else
    ok "workflow uses tags; commits locked in actions.lock"
fi
if [[ -f .github/workflows/actions.lock ]]; then
    ok "actions.lock exists"
else
    bad "actions.lock exists"
fi
check_grep .github/workflows/actions.lock 'actions/checkout@v[0-9]+\.[0-9]+\.[0-9]+' "lockfile covers checkout"
check_grep .github/workflows/actions.lock 'actions/upload-artifact@v[0-9]+\.[0-9]+\.[0-9]+' "lockfile covers upload-artifact"
check_grep .github/workflows/actions.lock 'actions/download-artifact@v[0-9]+\.[0-9]+\.[0-9]+' "lockfile covers download-artifact"
check_grep .github/workflows/actions.lock 'commit: .sha1-[0-9a-f]{40}' "lockfile records full commit SHAs"
# Split handoff: the raw disk goes only to the boot/bless job, the
# tarball release set to the other QEMU jobs; publish pulls both
# halves with a pattern download. Nobody downloads what it never uses.
if [[ "$(grep -c 'name: dxp4800-host-release' .github/workflows/ci.yml)" -eq 7 \
    && "$(grep -c 'name: dxp4800-host-raw' .github/workflows/ci.yml)" -eq 2 ]]; then
    ok "split handoff: raw -> boot job, release set -> 6 QEMU jobs, both -> publish"
else
    bad "artifact handoff must be split (raw -> boot-md, release -> rest)"
fi
check_grep tests/qemu-boot-test.sh 'kill -0' "qemu test polls and exits early on marker"
check_grep tests/qemu-boot-test.sh 'QEMU_ARTIFACT_DIR' "qemu test preserves serial log for CI"
check_grep builder/mkosi.conf '^[[:space:]]+sudo,$' "mkosi ships the sudo package (NOPASSWD for the provisioned admin)"
check_grep updater/update.sh '\-\-admin-user' "updater provisions the admin user into the slot"
check_grep updater/update.sh 'admin-user requires --ssh-key' "updater refuses --admin-user without --ssh-key"
check_grep updater/update.sh 'provision-admin\.sh' "updater delegates login bootstrap to provision-admin.sh"
check_grep updater/provision-admin.sh 'useradd --prefix' "provisioning creates the user without chroot (works in CI)"
check_grep updater/provision-admin.sh 'usermod --prefix.*--lock' "provisioned account is password-locked (key-only)"
check_grep updater/provision-admin.sh '/bin/bash' "provisioned account gets a login shell"
check_grep updater/provision-admin.sh 'Match User' "provisioning maps the key via Match User"
check_grep updater/provision-admin.sh 'AuthorizedKeysFile /etc/dxp4800/authorized_keys.d/admin.pub' "Match points at the staged admin.pub"
check_grep updater/provision-admin.sh 'NOPASSWD' "provisioned admin gets NOPASSWD sudo"
check_grep docs/install.md 'First login' "install docs explain the first login"
check_grep docs/install.md '\-\-admin-user' "install docs cover --admin-user"
check_grep config/host.conf.example 'ADMIN_USER' "host.conf.example documents ADMIN_USER"
check_grep .github/workflows/ci.yml 'openssh-server' "ci installs openssh-server for the sshd -T proof"
check_grep tests/run-static-checks.sh 'provision-admin-test' "static gate runs the provisioning test"
check_grep updater/update.sh 'only-section=.initrd' "updater extracts .initrd from the bundled UKI"
check_grep updater/update.sh 'objcopy missing' "updater pre-checks objcopy with a package hint"
check_grep updater/update.sh 'no loose initrd.*no bundled UKI' "updater fails loudly with no initrd source"
check_grep updater/update.sh 'initrd: extract .initrd from bundled UKI' "updater dry-run reports the extraction plan"
check_grep docs/build.md '/boot contract' "build docs state the /boot contract"
check_grep docs/update-rollback.md 'bundled UKI' "rollback docs mention the initrd fallback"
check_grep .github/workflows/ci.yml 'slot-apply' "ci applies the updater to the current tarball"
check_grep .github/workflows/ci.yml 'sha256sum -c' "ci verifies gitleaks checksum"
# alpha.6 hardware findings (one assertion per fix, so a silent revert fails
# the gate with a named reason).
check_grep updater/update.sh 'usr/sbin' "updater normalizes PATH for sbin tools (su-without-dash shells)"
check_grep installer/install.sh 'usr/sbin' "installer normalizes PATH for sbin tools"
check_grep updater/provision-admin.sh 'usr/sbin' "provision-admin normalizes PATH for sbin tools"
check_grep updater/update.sh 'ensure_slot_mountpoints' "updater ensures fstab mountpoints in the slot"
check_grep updater/update.sh 'no etc/fstab in deployed slot' "updater refuses slots without fstab"
check_grep installer/install.sh 'verifying slot-a fstab mountpoints' "installer re-verifies slot-a mountpoints"
check_grep builder/mkosi.postinst 'fstab mountpoints ensured' "postinst ships fstab mountpoints in the image"
check_grep builder/mkosi.postinst 'BUILDROOT.\$\{mp\}' "postinst derives mountpoints from the image fstab"
check_grep updater/update.sh 'os-release' "updater embeds a slot os-release in the UKI"
check_grep updater/update.sh 'cmdline-extra' "updater accepts extra kernel parameters"
check_grep .github/workflows/ci.yml 'usr/sbin/sgdisk' "ci proves sgdisk in the tarball"
check_grep .github/workflows/ci.yml 'usr/sbin/hdparm' "ci proves hdparm in the tarball"
check_grep .github/workflows/ci.yml 'usr/sbin/partprobe' "ci proves partprobe in the tarball"
check_grep updater/update.sh 'TAR_DECOMPRESS' "updater handles tarball decompression explicitly (never tar's implicit handling)"
check_grep updater/update.sh 'require gzip gzip' "updater requires gzip for compressed payloads"
check_grep updater/update.sh 'plain \.tar' "updater keeps the plain .tar compat path"
check_grep docs/install.md 'tar\.gz' "install docs name the gzip payload"
check_grep docs/update-rollback.md 'tar\.gz' "rollback docs name the gzip payload"
check_grep docs/build.md 'tar\.gz' "build docs describe the gzip payload"
check_grep updater/update.sh 'PRETTY_NAME=\\"DXP4800 slot-' "updater display name carries slot and version"
check_grep updater/update.sh 'UKI_VERSION=.*\.g\$\{DEPLOY_GEN\}' "updater versions the UKI as <image-ver>.g<gen> (same-version redeploys sort strictly newer)"
check_grep updater/update.sh 'VERSION_ID=\$\{UKI_VERSION\}' "updater embeds the generation-suffixed VERSION_ID (the sort-effective field)"
check_grep updater/update.sh 'NEW_UKI_ONESHOT=' "updater derives the counter-less one-shot ID (hardware: +tries form is invalid)"
check_grep updater/update.sh 'bootctl set-oneshot' "updater steers the first reboot via LoaderEntryOneShot (fail-soft)"
check_grep updater/update.sh 'LoaderEntryOneShot to' "updater dry-run plans the one-shot steering"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'one-shot re-armed to' "autoreboot re-arms the one-shot to itself while tries remain"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'counter exhausted' "autoreboot skips the re-arm when the counter is exhausted (fallback due)"
check_grep docs/update-rollback.md 'LoaderEntryOneShot' "rollback docs cover the one-shot steering + re-arm"
check_grep docs/update-rollback.md '\.g<gen>' "rollback docs name the generation-suffixed UKI version"
check_grep .github/workflows/ci.yml 'slot-osrel' "ci proves the slot UKI display name from .osrel"
check_grep updater/provision-admin.sh 'chown -R' "provisioning enforces key-tree ownership (StrictModes)"
check_grep updater/provision-admin.sh 'bad ownership or modes' "provisioning documents the StrictModes lesson"
check_grep updater/update.sh 'StrictModes' "updater documents the ownership rule for staged keys"
check_grep tests/provision-admin-test.sh 'SSH_AUTH_OK' "provision test performs a live ssh login (sshd -T was not enough)"
check_grep tests/provision-admin-test.sh 'mount --bind' "provision test exposes the key tree at the absolute Match path"
check_grep tests/provision-admin-test.sh 'refuses a wrong key' "provision test proves a wrong key is refused"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'journal' "boot-complete logs to the journal, not only the console"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'manual_bless' "boot-complete falls back to a manual rename on md ESPs"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'manual rename fallback' "boot-complete names the fallback path in the log"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'single-file fallback' "boot-complete blesses slot-less images via the guarded single-file fallback"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'persist mounted' "boot-complete reports the /persist state (informational, never a gate)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'systemd-bless-boot exit=' "boot-complete logs the bless exit status and stderr"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'OnFailure=dxp4800-autoreboot' "boot-complete arms the auto-reboot unit on failure (PID1-driven, no logind)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'udevadm settle' "boot-complete settles udev before declaring a pool unimportable"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'previously in use' "boot-complete fails fast on foreign-hostid refusals (no pointless retry)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'record_gate_event' "boot-complete records every evaluation to @persist JSONL"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'IMPORT_BUDGET_SECS' "boot-complete centralizes the import wait budget (U-10 owns the value)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'FailureAction=reboot-force' "autoreboot lets PID1 reboot (logind-free by construction)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'systemctl stop dxp4800-autoreboot' "autoreboot documents the standard cancel path"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-autoreboot.service 'FailureAction=reboot-force' "autoreboot unit reboots via PID1"
# alpha.11 ordering-cycle fix (hardware 2026-12-09): boot-complete must NOT
# carry After=multi-user.target — with the site overlay's
# After=dxp4800-boot-complete.service that closes a cycle and systemd deletes
# one job every boot. WantedBy stays (still pulled in late).
if grep -qE '^After=.*multi-user\.target' builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service; then
    bad "boot-complete must not order After=multi-user.target (ordering cycle with site units)"
else
    ok "boot-complete carries no After=multi-user.target (no ordering cycle)"
fi
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'WantedBy=multi-user\.target' "boot-complete is still pulled in by multi-user.target"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'NO After=multi-user\.target' "boot-complete unit documents the no-After contract"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'After=dxp4800-boot-complete\.service' "boot-complete unit documents the site After= contract"
check_grep docs/update-rollback.md 'Unit ordering contract' "rollback docs carry the unit ordering contract"
check_grep docs/architecture.md 'NO .After=. ordering' "architecture docs carry the no-After ordering fix"
check_grep tests/qemu-deployed-slot-test.sh 'Found ordering cycle' "deployed-slot test fails on ordering cycles"
check_grep tests/qemu-deployed-slot-test.sh 'TEST_SITE_ORDER_OK' "deployed-slot test proves the dummy site unit ran"
check_grep tests/qemu-deployed-slot-test.sh 'boot-complete \+ site unit both active' "deployed-slot test proves gate + site unit active in order"
if grep -q '^\[Install\]' builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-autoreboot.service; then
    bad "autoreboot unit must have no [Install] section (OnFailure activation only)"
else
    ok "autoreboot unit has no [Install] section (OnFailure activation only)"
fi
check_grep updater/update.sh 'rd.emergency=reboot panic=60' "updater bakes the pre-userspace reboot path into slot cmdlines"
check_grep docs/boot-gate-events.md 'auto_reboot_scheduled' "event record documents the scheduled-reboot flag"
check_grep docs/boot-gate-events.md 'tries_remaining' "event record documents remaining tries"
check_grep docs/update-rollback.md 'Which mechanism covers which failure phase' "rollback docs carry the failure-phase coverage table"
check_grep tests/qemu-rollback-test.sh 'dxp4800-no-such-pool' "rollback test injects failure with a nonexistent pool (deterministic)"
check_grep tests/qemu-rollback-test.sh 'EVENTLOG_OK' "rollback test proves the event log from the fallback slot"
check_grep tests/qemu-rollback-test.sh 'scenario C' "rollback test covers the same-version redeploy (blessed vs counted tie)"
check_grep tests/qemu-rollback-test.sh 'strictly newer' "rollback test proves the generation-suffixed UKI version orders newer"
check_grep tests/qemu-rollback-test.sh 'counter exhausted on the ESP' "rollback test proves the counter chain on the ESP (incl. same-version)"
check_grep tests/qemu-rollback-test.sh 'NEGATIVE-OK' "rollback test supports negative controls with inverted verdict"
check_grep tests/qemu-rollback-test.sh 'Kernel panic' "rollback test covers the pre-gate panic path"
check_grep tests/qemu-rollback-test.sh 'rdinit=/does-not-exist' "rollback test forces the panic with rdinit (production UKI shape)"
check_grep tests/qemu-rollback-test.sh 'objcopy --dump-section' "rollback test reuses the deployed os-release via objcopy (ukify-version independent)"
check_grep .github/workflows/ci.yml 'qemu-rollback-test' "ci gates releases on the automatic rollback test"
check_grep .github/workflows/ci.yml 'timeout-minutes: 30' "ci build job has a bounded timeout"
check_grep .github/workflows/ci.yml 'timeout-minutes: 20' "ci rollback job has a bounded timeout"
check_grep .github/workflows/ci.yml 'needs: \[build\]' "QEMU jobs run after the build (artifacts first, guests in parallel)"
check_grep .github/workflows/ci.yml 'qemu-rollback-gate' "ci runs the gate-failure rollback as its own job"
check_grep .github/workflows/ci.yml 'qemu-rollback-panic' "ci runs the panic rollback as its own job"
check_grep .github/workflows/ci.yml 'qemu-rollback-samever' "ci runs the same-version redeploy as its own job (publish needs it too)"
check_grep .github/workflows/ci.yml '  - qemu-rollback-samever' "publish waits for the same-version job"
check_grep .github/workflows/ci.yml 'actions/cache@v' "ci caches apt debs and the mkosi build cache"
check_grep .github/workflows/ci.yml 'merge-multiple' "publish pulls both artifact halves with one pattern download"
check_grep .github/workflows/ci.yml 'qemu-system-x86 ovmf btrfs-progs mdadm' "ci installs the QEMU/ESP/SSH stack in every QEMU job"
check_grep .github/workflows/ci.yml 'rev-parse HEAD:builder' "ci keys the mkosi cache on the builder tree"
check_grep .github/workflows/ci.yml '!startsWith' "ci skips cache restores on tag builds (release safety)"
check_grep .github/workflows/ci.yml 'lookup-only' "ci models the tag rule in the cache input (audit-visible)"
check_grep .github/workflows/ci.yml 'qemu-serial-boot-md' "each QEMU job uploads its own serial log on failure"
check_grep .github/workflows/ci.yml 'qemu-serial-rollback' "rollback job uploads its own serial log on failure"
check_grep .github/workflows/ci.yml 'qemu-serial-rollback-samever' "same-version job uploads its own serial log on failure"
check_grep tests/qemu-md-bless-test.sh 'mdadm --create' "md bless test builds a metadata-1.0 ESP mirror"
check_grep tests/qemu-md-bless-test.sh 'assume-clean' "md bless test creates the mirror in-guest (same stack as hardware)"
check_grep .github/workflows/ci.yml 'qemu-md-bless-test' "ci runs the md-ESP bless test"
check_grep tests/qemu-deployed-slot-test.sh 'SSH_LOGIN_OK' "deployed-slot test logs in over SSH"
check_grep tests/qemu-deployed-slot-test.sh 'journalctl -u dxp4800-boot-complete' "deployed-slot test reads the bless reason from the guest journal"
check_grep tests/qemu-deployed-slot-test.sh 'blessed via systemd-bless-boot' "deployed-slot test requires the regular bless path"
check_grep tests/qemu-deployed-slot-test.sh 'manual rename fallback.*plain ESP|fallback on a plain ESP' "deployed-slot test fails when the fallback does the work"
check_grep tests/qemu-deployed-slot-test.sh 'findmnt -n -o SOURCE /persist' "deployed-slot test proves /persist mounted in the guest"
check_grep .github/workflows/ci.yml 'qemu-deployed-slot-test' "ci runs the deployed-slot acceptance test"
check_grep docs/update-rollback.md 'First boot after deploy' "rollback docs state the automatic first-boot state"
check_grep docs/update-rollback.md 'manual assist' "rollback docs treat manual assists as bugs"
check_grep docs/install.md 'First boot' "install docs state the automatic first-boot state"

echo "== release distribution checks =="
check_grep .github/workflows/ci.yml 'publish-release' "release job exists"
check_grep .github/workflows/ci.yml 'workflow_dispatch' "ci allows manual re-runs (transient infra flakes; publish stays tag-gated)"
check_grep .github/workflows/ci.yml "tags:.*'v\*'" "tag pushes trigger the pipeline"
check_grep .github/workflows/ci.yml 'GITHUB_REF_NAME' "tag name is inspected"
check_grep .github/workflows/ci.yml 'Derive version from tag' "version is derived from the tag"
check_grep .github/workflows/ci.yml 'overriding IMAGE_VERSION' "tag overwrites version.conf IMAGE_VERSION for the build"
check_grep .github/workflows/ci.yml 'vX\.Y\.Z' "tag version format is validated"
check_grep .github/workflows/ci.yml 'sha256sum dxp4800-host_\*\.raw dxp4800-host_\*\.tar\.gz' "checksums cover exactly the release set (raw + tar.gz)"
if grep -qE 'sha256sum dxp4800-host_\* >' .github/workflows/ci.yml; then
    bad "checksums use a catch-all glob (would capture undistributed byproducts)"
else
    ok "checksums avoid catch-all globs"
fi
check_grep tests/qemu-boot-test.sh '\-snapshot' "qemu test leaves the image file untouched (snapshot mode)"
check_grep builder/build.sh 'tar\.zst' "build.sh expands mkosi-compressed tar before packaging"
check_grep builder/build.sh 'gzip -9 -n' "build.sh ships the tarball gzip-compressed (.tar.gz)"
check_grep .github/workflows/ci.yml 'sha256sum -c SHA256SUMS' "handoff re-verified before publish"
check_grep .github/workflows/ci.yml 'gh release create' "release created with gh CLI (no third-party release action)"
check_grep .github/workflows/ci.yml 'gh release upload' "assets uploaded with gh CLI"
check_grep .github/workflows/ci.yml '\-\-clobber' "re-runs clobber assets (idempotent)"
check_grep .github/workflows/ci.yml 'prerelease' "hyphenated tags published as prerelease"
check_grep .github/workflows/ci.yml '\.zst' "raw image distributed zstd-compressed"
check_grep .github/workflows/ci.yml '2147483648' "2 GiB per-asset limit enforced"
check_grep .github/workflows/ci.yml 'sbom-.*\.spdx\.json' "SBOM is a release asset"
check_grep .github/workflows/ci.yml 'manifest-' "mkosi manifest is a release asset"
check_grep .github/workflows/ci.yml 'SHA256SUMS' "SHA256SUMS is a release asset"
check_grep .github/workflows/ci.yml 'dist/dxp4800-host_\$\{VERSION\}\.tar\.gz' "release uploads the gzip tarball (tag-only job never runs in PR CI, so pin the name here)"
if [[ "$(grep -c 'contents: write' .github/workflows/ci.yml)" -eq 1 ]]; then
    ok "write permission granted exactly once (release job only)"
else
    bad "write permission granted exactly once (release job only)"
fi
# ghalint job_secrets: secrets must live in step-level env, never in
# job-level env (job-level values sit at 6-space indent, step-level at 10).
if grep -qE '^      GH_TOKEN:' .github/workflows/ci.yml; then
    bad "secret in job-level env (ghalint job_secrets)"
else
    ok "secrets only in step-level env (ghalint job_secrets)"
fi
if awk 'length > 80 {found=1} END {exit !found}' docs/release.md; then
    bad "docs/release.md has overlong lines (markdownlint MD013)"
else
    ok "docs/release.md respects 80-char lines (markdownlint MD013)"
fi
if [[ -f docs/release.md ]]; then
    ok "docs/release.md exists"
else
    bad "docs/release.md exists"
fi
check_grep docs/release.md 'git tag -a' "release docs cover annotated tagging"
check_grep docs/release.md 'single source of truth is the tag' "release docs declare the tag as version source"
check_grep docs/release.md 'git push origin :refs/tags' "release docs cover tag redo"
check_grep README.md 'docs/release.md' "README links to release procedure"
if [[ -f .github/dependabot.yml ]]; then
    bad "dependabot.yml is redundant (Renovate owns all updates)"
else
    ok "single update bot (Renovate)"
fi
if [[ -f renovate.json ]]; then
    ok "renovate.json exists"
else
    bad "renovate.json exists"
fi
check_grep renovate.json 'gitleaks/gitleaks' "renovate tracks gitleaks"
check_grep renovate.json 'systemd/mkosi' "renovate tracks mkosi"
if grep -q '"enabledManagers"' renovate.json; then
    bad "renovate must not restrict managers (github-actions needed for lockfile)"
else
    ok "renovate manages all defaults incl. github-actions"
fi
if grep -q 'installer/install' .gitleaks.toml || grep -q 'updater/update' .gitleaks.toml; then
    bad "gitleaks still blanket-exempts scripts"
else
    ok "gitleaks scans scripts (no blanket path exemptions)"
fi

echo "== it87 sensor module =="
if [[ -f builder/it87-driver.conf ]]; then
    ok "it87 pin file exists"
else
    bad "it87 pin file exists"
fi
# NOTE: anchored (^...=) patterns: the re-pin instructions inside the pin
# file mention the same variable names, so unanchored matches lie.
check_grep builder/it87-driver.conf '^IT87_UPSTREAM_URL=https://github\.com/IT-Kuny/UGREEN-DXP-FAN-NAS-Driver/archive/refs/tags/v[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz$' "it87 pin: URL is the pinned tag tarball"
check_grep builder/it87-driver.conf '^IT87_TAG=v[0-9]+\.[0-9]+\.[0-9]+$' "it87 pin: TAG is vX.Y.Z"
check_grep builder/it87-driver.conf '^IT87_COMMIT=[0-9a-f]{40}$' "it87 pin: COMMIT is 40-hex"
check_grep builder/it87-driver.conf '^IT87_SHA256=[0-9a-f]{64}$' "it87 pin: SHA256 is 64-hex"
if TAG="$(grep -E '^IT87_TAG=' builder/it87-driver.conf | cut -d= -f2)" \
    && grep -qF "refs/tags/${TAG}.tar.gz" builder/it87-driver.conf; then
    ok "it87 pin: URL embeds the pinned TAG (${TAG})"
else
    bad "it87 pin: URL embeds the pinned TAG"
fi
if [[ -f builder/mkosi.skeleton/etc/modules-load.d/it87.conf ]] \
    && grep -qx 'it87' builder/mkosi.skeleton/etc/modules-load.d/it87.conf; then
    ok "it87 autoload entry exists in skeleton (modules-load.d)"
else
    bad "it87 autoload entry exists in skeleton (modules-load.d)"
fi
if [[ -f builder/mkosi.skeleton/etc/modules-load.d/it87.conf ]] \
    && grep -qx 'it87_wdt' builder/mkosi.skeleton/etc/modules-load.d/it87.conf; then
    ok "it87_wdt autoload entry exists in skeleton (alpha.11 watchdog)"
else
    bad "it87_wdt autoload entry exists in skeleton (alpha.11 watchdog)"
fi
if [[ -f builder/mkosi.skeleton/etc/modules-load.d/it87.conf ]] \
    && grep -qx 'led-ugreen' builder/mkosi.skeleton/etc/modules-load.d/it87.conf; then
    ok "led-ugreen autoload entry exists in skeleton (alpha.11 LEDs base)"
else
    bad "led-ugreen autoload entry exists in skeleton (alpha.11 LEDs base)"
fi
if [[ "$(ls builder/mkosi.skeleton/etc/modules-load.d/)" == "it87.conf" ]]; then
    ok "modules-load.d ships only it87.conf (sensor + watchdog, no smuggled modules)"
else
    bad "modules-load.d ships only it87.conf (sensor + watchdog, no smuggled modules)"
fi
# Alpha.11 hardware watchdog: systemd [Manager] drop-in feeds /dev/watchdog1.
check_grep builder/mkosi.skeleton/etc/systemd/system.conf.d/10-watchdog.conf 'WatchdogDevice=/dev/watchdog1' "watchdog drop-in names /dev/watchdog1 (BIOS-watched, not iTCO watchdog0)"
check_grep builder/mkosi.skeleton/etc/systemd/system.conf.d/10-watchdog.conf 'RuntimeWatchdogSec=30' "watchdog drop-in pings every 30s"
check_grep builder/mkosi.skeleton/etc/systemd/system.conf.d/10-watchdog.conf 'RebootWatchdogSec=120' "watchdog drop-in forces reboot after 120s unwatched"
check_grep docs/install.md 'Hardware watchdog: ENABLED' "install docs tell the operator to enable the BIOS watchdog (alpha.11)"
check_grep docs/install.md 'watchdog1/state.*reads .active.' "install docs give the hardware arming check (wdctl + watchdog1 state)"
check_grep docs/update-rollback.md 'Hardware watchdog' "rollback failure table covers true hangs via the hardware watchdog"
# Alpha.11 LEDs base: out-of-tree led-ugreen module, same pin/build shape as
# it87 (URL/TAG/COMMIT/SHA256 pin, host fetch + in-build re-verify, vermagic
# proof, updates/ staging, finalize depmod gate). Autoloaded at boot; absent
# hardware (QEMU) is a probe-fail-continue, proven by the deployed-slot boot.
check_grep builder/ugreen-leds-driver.conf '^UGREEN_LEDS_UPSTREAM_URL=https://github\.com/miskcoo/ugreen_leds_controller/archive/refs/tags/v[0-9]+\.[0-9]+(\.[0-9]+)?\.tar\.gz$' "leds pin: URL is the pinned tag tarball"
check_grep builder/ugreen-leds-driver.conf '^UGREEN_LEDS_TAG=v[0-9]+\.[0-9]+' "leds pin: TAG is vX.Y"
check_grep builder/ugreen-leds-driver.conf '^UGREEN_LEDS_COMMIT=[0-9a-f]{40}$' "leds pin: COMMIT is 40-hex"
check_grep builder/ugreen-leds-driver.conf '^UGREEN_LEDS_SHA256=[0-9a-f]{64}$' "leds pin: SHA256 is 64-hex"
check_grep builder/build.sh 'ugreen-leds-driver\.conf' "build.sh reads the leds pin file"
check_grep builder/build.sh 'UGREEN_LEDS_STAGED_COMMIT.*UGREEN_LEDS_COMMIT' "build.sh verifies the leds tarball commit"
check_grep builder/mkosi.build 'ugreen-leds-driver\.conf' "mkosi.build re-verifies the leds pin"
check_grep builder/mkosi.build 'led-ugreen\.ko' "mkosi.build stages led-ugreen.ko to updates/"
check_grep builder/mkosi.build 'vermagic=.*KVER' "mkosi.build proves staged modules target the image kernel"
check_grep builder/mkosi.finalize 'updates/led-ugreen\.ko' "finalize refuses images without led-ugreen.ko"
check_grep NOTICE 'led-ugreen' "NOTICE discloses the leds module"
check_grep builder/build.sh 'it87-driver\.conf' "build.sh reads the it87 pin file"
check_grep builder/build.sh 'sha256sum -c' "build.sh verifies the it87 tarball hash"
check_grep builder/build.sh 'IT87_STAGED_COMMIT.*IT87_COMMIT' "build.sh verifies the tarball commit"
check_grep builder/mkosi.build 'it87-driver\.conf' "mkosi.build re-verifies the it87 pin"
check_grep builder/mkosi.build 'updates' "mkosi.build installs it87.ko to updates/"
check_grep builder/mkosi.build 'vermagic' "mkosi.build proves the module targets the image kernel"
check_grep builder/mkosi.build 'mkosi-chroot make' "mkosi.build compiles inside the image (chroot, absolute header paths)"
check_grep builder/mkosi.finalize 'depmod' "finalize regenerates module metadata (depmod)"
check_grep builder/mkosi.finalize 'updates/it87\.ko' "finalize refuses images without it87.ko"
# Read-only monitoring only: no daemon, no fancontrol, no PWM writers in
# the image definition. (Docs may name these to say they are excluded;
# builder/ must not contain them at all.)
if grep -rqE 'fancontrol|fan-control|ugreen-fan|pwmconfig' builder/; then
    bad "image definition references fan control (builder/ must be control-free)"
else
    ok "image definition is control-free (no daemon/fancontrol/pwmconfig)"
fi
check_grep NOTICE 'it87' "NOTICE discloses the it87 module"

echo "== boot entries tool (alpha.11 item 7) =="
# Read-only ESP + efivar inventory (bootctl list fails on the md mirror).
# Fixture: stub ESP tree + stub efivars, assert states/counters/current/one-shot.
if [[ -x builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries ]]; then
    ok "boot-entries tool ships executable in skeleton (/usr/local/bin)"
else
    bad "boot-entries tool ships executable in skeleton (/usr/local/bin)"
fi
check_grep builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries 'BootCountPath' "boot-entries tool decodes the counted-boot efivar"
check_grep builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries 'LoaderEntryOneShot' "boot-entries tool reports the one-shot"
check_grep builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries 'read-only' "boot-entries tool is documented read-only"
check_grep tests/qemu-deployed-slot-test.sh 'dxp4800-boot-entries' "deployed-slot test runs the boot-entries inventory in the guest"
check_grep docs/update-rollback.md 'dxp4800-boot-entries' "rollback docs point at the boot-entries inventory (bootctl list fails on md)"
BE_FIX="$(mktemp -d)"
mkdir -p "${BE_FIX}/esp/EFI/Linux" "${BE_FIX}/efivars"
touch "${BE_FIX}/esp/EFI/Linux/dxp4800-g2-slot-b.efi"
touch "${BE_FIX}/esp/EFI/Linux/dxp4800-g3-slot-a+3.efi"
touch "${BE_FIX}/esp/EFI/Linux/dxp4800-g3-slot-b+0-3.efi"
# Stub efivar: 4-byte attributes + UTF-16LE path (same shape boot-complete parses).
python3 -c "
import sys
payload = '\\\\EFI\\\\Linux\\\\dxp4800-g3-slot-a+3.efi'
open(sys.argv[1], 'wb').write(b'\x07\x00\x00\x00' + payload.encode('utf-16-le'))
open(sys.argv[2], 'wb').write(b'\x07\x00\x00\x00' + 'dxp4800-g3-slot-b.efi'.encode('utf-16-le'))
" "${BE_FIX}/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f" \
  "${BE_FIX}/efivars/LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
BE_OUT="$(builder/mkosi.skeleton/usr/local/bin/dxp4800-boot-entries --esp "${BE_FIX}/esp" --efivar-dir "${BE_FIX}/efivars" 2>/dev/null || true)"
if grep -q 'dxp4800-g2-slot-b.efi.*state=good' <<< "${BE_OUT}" \
    && grep -q 'dxp4800-g3-slot-a+3.efi.*state=counted.*tries-left=3' <<< "${BE_OUT}" \
    && grep -q 'dxp4800-g3-slot-b+0-3.efi.*state=bad' <<< "${BE_OUT}" \
    && grep -q 'BootCountPath: EFI/Linux/dxp4800-g3-slot-a+3.efi' <<< "${BE_OUT}" \
    && grep -q 'LoaderEntryOneShot: dxp4800-g3-slot-b.efi' <<< "${BE_OUT}"; then
    ok "boot-entries fixture reports states/counters/current/one-shot"
else
    bad "boot-entries fixture reports states/counters/current/one-shot"
fi
rm -rf "${BE_FIX}"

echo "== tool images (CI-built, load-proven release assets) =="
# Alpha.12: smart/iscsi/borg Containerfiles live here (public canonical
# source); CI builds, smoke-tests, load-proves (--roundtrip) and publishes
# them as release tarballs. Host-side builds are gone by design (netavark
# needs host nftables the thin image must not carry — 2026-12-09). The
# static gate proves the pin shape, the dry-run plan and the CI wiring;
# the real build+smoke runs in the tool-images CI job.
for tool_job in smart iscsi borg; do
    cf="tools/tool-images/dxp4800-${tool_job}.Containerfile"
    if [[ -f "${cf}" ]] \
        && grep -qE "^FROM [^ ]+@sha256:[0-9a-f]{64}$" "${cf}"; then
        ok "tool image pinned at base: ${cf}"
    else
        bad "tool image without digest-pinned base: ${tool_job}"
    fi
done
# shellcheck disable=SC1091
source tools/tool-images/base.pin
PIN_FROM="$(grep -E '^FROM ' tools/tool-images/dxp4800-smart.Containerfile | head -n 1 | cut -d' ' -f2)"
PIN_ISCSI="$(grep -E '^FROM ' tools/tool-images/dxp4800-iscsi.Containerfile | head -n 1 | cut -d' ' -f2)"
PIN_BORG="$(grep -E '^FROM ' tools/tool-images/dxp4800-borg.Containerfile | head -n 1 | cut -d' ' -f2)"
if [[ -n "${DEBIAN_IMAGE:-}" && "${PIN_FROM}" == "${DEBIAN_IMAGE}" \
    && "${PIN_ISCSI}" == "${DEBIAN_IMAGE}" && "${PIN_BORG}" == "${DEBIAN_IMAGE}" ]]; then
    ok "all tool Containerfiles carry exactly the base.pin digest"
else
    bad "tool FROM lines diverge from base.pin (single digest anchor broken)"
fi
if grep -qE '^ENTRYPOINT \["smartctl"\]' tools/tool-images/dxp4800-smart.Containerfile \
    && grep -qE '^ENTRYPOINT \["borg"\]' tools/tool-images/dxp4800-borg.Containerfile; then
    ok "smart/borg keep their entrypoints (smoke contract)"
else
    bad "smart/borg entrypoints changed (smoke contract broken)"
fi
if grep -q 'targetcli-fb' tools/tool-images/dxp4800-iscsi.Containerfile \
    && grep -q 'python3-rtslib-fb' tools/tool-images/dxp4800-iscsi.Containerfile; then
    ok "iscsi image still carries targetcli-fb + rtslib-fb"
else
    bad "iscsi image lost targetcli-fb/rtslib-fb"
fi
TPLAN="$(./tools/build-tool-images.sh --dry-run)"
for needle in "podman build" "--format docker" "HEALTHCHECK metadata" "smart" "iscsi" "borg" "dxp4800-tool-" "SHA256SUMS.tools"; do
    if grep -qF -- "${needle}" <<< "${TPLAN}"; then
        ok "tool-image plan mentions '${needle}'"
    else
        bad "tool-image plan missing '${needle}'"
    fi
done
check_grep .github/workflows/ci.yml 'tool-images:' "ci runs the tool-images job"
check_grep .github/workflows/ci.yml '\-\-roundtrip' "ci load-proves the tool tarballs (save/drop/load/re-smoke)"
check_grep tools/build-tool-images.sh 'targetcli --version' "iscsi image has a harmless smoke probe"
check_grep .github/workflows/ci.yml 'dxp4800-tool-release' "ci hands the tool tarballs to publish as their own artifact"
check_grep .github/workflows/ci.yml 'sha256sum -c SHA256SUMS.tools' "publish re-verifies the tool handoff checksums"
check_grep .github/workflows/ci.yml 'dxp4800-tool-smart_\$\{VERSION\}\.tar\.gz' "publish stages the smart tool tarball"
check_grep .github/workflows/ci.yml 'dxp4800-tool-iscsi_\$\{VERSION\}\.tar\.gz' "publish stages the iscsi tool tarball"
check_grep .github/workflows/ci.yml 'dxp4800-tool-borg_\$\{VERSION\}\.tar\.gz' "publish stages the borg tool tarball"
check_grep .github/workflows/ci.yml '  - tool-images' "publish waits for the tool-images job"
check_grep .github/workflows/ci.yml 'trivy image' "ci scans the published tool tarballs for CVEs (fail closed)"
check_grep .github/workflows/ci.yml 'ignore-unfixed' "vuln gate blocks fixable HIGH/CRITICAL (unfixed tracked via base.pin)"
check_grep tools/build-tool-images.sh 'netavark' "build script documents the no-host-build rule (netavark/nftables)"

echo "== tool app declarations (canonical waivers, no .trivyignore) =="
# Alpha.12 item 2: each tool image is an app with a declaration
# (tools/tool-images/<job>.app.yaml): identity, runtime user, smoke proof,
# healthcheck, privileges with reasons, scan waivers. Hardened and
# waiver-free (alpha.12 remand): images run non-root with least privilege
# and carry no scanner exemptions — a repo-wide .trivyignore (or
# trivy.yaml/yml) is forbidden, it would narrow the security gate outside
# review (operator decision 2026-12-09), and with zero waivers none is
# needed. This block proves: declarations complete + consistent with the
# build script, base pin and Containerfiles (USER + HEALTHCHECK), the
# renderer deterministic and empty, the full scan green with no waivers,
# and the scanner armed (the negative control MUST fail).
for tool_job in smart iscsi borg; do
    decl="tools/tool-images/dxp4800-${tool_job}.app.yaml"
    if [[ -f "${decl}" ]] \
        && grep -qE "^app: ${tool_job}$" "${decl}" \
        && grep -qE "^image: localhost/dxp4800-${tool_job}:1$" "${decl}" \
        && grep -qE "^containerfile: dxp4800-${tool_job}.Containerfile$" "${decl}" \
        && grep -qE "^base_pin: base.pin$" "${decl}" \
        && grep -qE "^smoke:$" "${decl}" && grep -qE "^  run: .+$" "${decl}" \
        && grep -qE "^  expect: .+$" "${decl}" \
        && grep -qE "^user: .+$" "${decl}" \
        && grep -qE "^healthcheck: .+$" "${decl}" \
        && grep -qE "^privileges:$" "${decl}" && grep -qE "^[[:space:]]*- grant: .+$" "${decl}" \
        && grep -qE "^scan_waivers: \[\]$" "${decl}"; then
        ok "app declaration complete: ${tool_job}"
    else
        bad "app declaration incomplete or malformed: ${tool_job}"
    fi
    # The declared runtime user is a non-root USER in the Containerfile
    # (DS-0002 passes genuinely, not via exemption).
    decl_user="$(grep -E '^user: ' "${decl}" | head -n 1 | sed 's/^user: //')"
    if [[ -n "${decl_user}" && "${decl_user}" != root && "${decl_user}" != 0 ]] \
        && grep -qE "^USER ${decl_user}$" "tools/tool-images/dxp4800-${tool_job}.Containerfile"; then
        ok "image runs as non-root user: ${tool_job} (uid ${decl_user})"
    else
        bad "image lacks a non-root USER matching the declaration: ${tool_job}"
    fi
    # The image creates exactly that uid (no dangling USER).
    if grep -qE "useradd [^\\]* -u ${decl_user}( |$)" "tools/tool-images/dxp4800-${tool_job}.Containerfile"; then
        ok "image creates uid ${decl_user}: ${tool_job}"
    else
        bad "image does not create uid ${decl_user}: ${tool_job}"
    fi
    # Every image carries a HEALTHCHECK instruction (DS-0026 passes with
    # no exemption): genuine probes where long-lived, explicit NONE for
    # run-to-completion oneshots (no listener to probe).
    if grep -qE '^HEALTHCHECK' "tools/tool-images/dxp4800-${tool_job}.Containerfile"; then
        ok "image carries a HEALTHCHECK: ${tool_job}"
    else
        bad "image lacks a HEALTHCHECK: ${tool_job}"
    fi
    # The declared smoke expectation is what the build script probes.
    smoke_expect="$(grep -E '^  expect: ' "${decl}" | head -n 1 | sed 's/^  expect: //')"
    if [[ -n "${smoke_expect}" ]] && grep -qF "*${smoke_expect}*)" tools/build-tool-images.sh; then
        ok "declared smoke is the built probe: ${tool_job} (${smoke_expect})"
    else
        bad "declared smoke not found in build probes: ${tool_job}"
    fi
done
# Declaration <-> Containerfile bijection (no undeclared image, no stray decl).
if [[ "$(compgen -G 'tools/tool-images/dxp4800-*.Containerfile' | wc -l)" -eq 3 \
    && "$(compgen -G 'tools/tool-images/dxp4800-*.app.yaml' | wc -l)" -eq 3 ]]; then
    ok "three Containerfiles, three declarations (bijection)"
else
    bad "Containerfile/declaration count broke the bijection"
fi
# HEALTHCHECK shape matches the declaration: genuine probe where
# long-lived (iscsi exercises the LIO plane), explicit NONE for the
# run-to-completion oneshots (no listener to probe).
check_grep tools/tool-images/dxp4800-iscsi.Containerfile 'targetcli", "/iscsi", "ls"' "iscsi HEALTHCHECK probes the LIO plane"
check_grep tools/tool-images/dxp4800-smart.Containerfile 'HEALTHCHECK NONE' "smart HEALTHCHECK explicitly opts out (oneshot)"
check_grep tools/tool-images/dxp4800-borg.Containerfile 'HEALTHCHECK NONE' "borg HEALTHCHECK explicitly opts out (oneshot)"
# No repo-wide scanner exemption may exist: waivers live in declarations.
if [[ -f .trivyignore ]] || [[ -f trivy.yaml ]] || [[ -f trivy.yml ]] \
    || compgen -G '.trivyignore.*' > /dev/null; then
    bad "repo-wide trivy exemption present (waivers belong in app declarations)"
else
    ok "no repo-wide trivy exemption (declarations are canonical)"
fi
# Zero waivers, proven: the renderer must emit NO rule lines (the images
# pass clean by construction, not by exemption), deterministically.
./tools/tool-images/render-trivyignore.sh > /tmp/dxp4800-render-a.ignore
./tools/tool-images/render-trivyignore.sh > /tmp/dxp4800-render-b.ignore
if cmp -s /tmp/dxp4800-render-a.ignore /tmp/dxp4800-render-b.ignore; then
    ok "waiver renderer deterministic"
else
    bad "waiver renderer nondeterministic"
fi
if grep -qE '^[A-Z]+-[0-9]+ ' /tmp/dxp4800-render-a.ignore; then
    bad "rendered ignore carries waivers (images must pass clean, not exempted)"
else
    ok "zero waivers rendered (images pass clean by construction)"
fi
# Trivy on the tool images with NO waivers: the full scan must pass; the
# negative fixture MUST fail (scanner armed — an always-green scanner
# would prove nothing).
if command -v trivy >/dev/null 2>&1; then
    if trivy config --skip-check-update --skip-version-check --disable-telemetry \
            --quiet --format table --exit-code 1 \
            --ignorefile /tmp/dxp4800-render-a.ignore tools/tool-images/ >/tmp/dxp4800-trivy-apps.txt 2>&1; then
        ok "trivy green on tool images with zero waivers"
    else
        bad "trivy flags tool images (see /tmp/dxp4800-trivy-apps.txt)"
    fi
    if trivy config --skip-check-update --skip-version-check --disable-telemetry \
            --quiet --format table --exit-code 1 \
            tests/fixtures/trivy-negative/ >/tmp/dxp4800-trivy-neg.txt 2>&1; then
        bad "trivy negative control passed (scanner is not armed — gate vacuous)"
    else
        ok "trivy negative control fails as required (scanner armed)"
    fi
elif [[ "${DXP4800_REQUIRE_TRIVY:-0}" == "1" ]]; then
    bad "trivy not installed (DXP4800_REQUIRE_TRIVY=1: CI must run the declaration scan)"
else
    echo "skip - trivy not installed (declaration scan needs trivy; CI sets DXP4800_REQUIRE_TRIVY=1)"
fi
rm -f /tmp/dxp4800-render-a.ignore /tmp/dxp4800-render-b.ignore

echo "== deploy mechanism (public, site-independent) =="
# Alpha.12 item 5: the mechanism lives here (site-deploy.sh + pin.sh +
# seal-window.sh + load-tool-images.sh); the site wrapper only feeds
# values. The gate proves: pin validation shape, no site paths in the
# mechanism, the hook contract, the dry-run plan, a hermetic pin refresh,
# the loader contract (incl. enabled/disabled), and the seal fixture.
echo "--- pin format ---"
PIN_FIX="$(mktemp -d)"
printf 'IMAGE_VERSION=0.0.0-test\nRELEASE_TAG=v0.0.0-test\nTARBALL_SHA256=%s\n' \
    "0000000000000000000000000000000000000000000000000000000000000000" > "${PIN_FIX}/good.pin"
if (source deploy/pin.sh && pin_validate "${PIN_FIX}/good.pin"); then
    ok "pin.sh accepts a well-formed pin"
else
    bad "pin.sh rejects a well-formed pin"
fi
printf 'IMAGE_VERSION=nope\nRELEASE_TAG=v0.0.0-test\nTARBALL_SHA256=%s\n' \
    "0000000000000000000000000000000000000000000000000000000000000000" > "${PIN_FIX}/badver.pin"
if (source deploy/pin.sh && pin_validate "${PIN_FIX}/badver.pin") 2>/dev/null; then
    bad "pin.sh accepts a non-semver version"
else
    ok "pin.sh rejects a non-semver version"
fi
printf 'IMAGE_VERSION=0.0.0-test\nRELEASE_TAG=v9.9.9\nTARBALL_SHA256=%s\n' \
    "0000000000000000000000000000000000000000000000000000000000000000" > "${PIN_FIX}/badtag.pin"
if (source deploy/pin.sh && pin_validate "${PIN_FIX}/badtag.pin") 2>/dev/null; then
    bad "pin.sh accepts a tag/version mismatch"
else
    ok "pin.sh rejects a tag/version mismatch"
fi
printf 'IMAGE_VERSION=0.0.0-test\nRELEASE_TAG=v0.0.0-test\nTARBALL_SHA256=zzz\n' > "${PIN_FIX}/badsha.pin"
if (source deploy/pin.sh && pin_validate "${PIN_FIX}/badsha.pin") 2>/dev/null; then
    bad "pin.sh accepts a non-hex sha"
else
    ok "pin.sh rejects a non-hex sha"
fi
# The mechanism hardcodes no site tree layout: site paths may appear in
# comments (design notes) but never in code. (site-update.conf is the
# mechanism's own input name, not a site path — match host/update.conf.)
if [[ -n "$(grep -nE 'host\.conf|host/update\.conf|services/|secrets/|host/network' deploy/site-deploy.sh deploy/pin.sh deploy/seal-window.sh deploy/load-tool-images.sh \
    | grep -vE '^([^:]+:)?[0-9]+:[[:space:]]*#' || true)" ]]; then
    bad "mechanism hardcodes a site path in code (values arrive via args)"
else
    ok "mechanism carries no site paths in code"
fi
# The fetch list and the loader list must agree (one job set, two places).
MECH_JOBS="$(grep -E '^TOOL_JOBS=' deploy/site-deploy.sh | cut -d'"' -f2)"
LOAD_JOBS="$(grep -E '^JOBS=' deploy/load-tool-images.sh | cut -d'"' -f2)"
if [[ "${MECH_JOBS}" == "${LOAD_JOBS}" && "${MECH_JOBS}" == "smart iscsi borg" ]]; then
    ok "mechanism fetch list matches loader jobs (smart iscsi borg)"
else
    bad "mechanism/loader job lists diverge ('${MECH_JOBS}' vs '${LOAD_JOBS}')"
fi
check_grep deploy/site-deploy.sh 'seal_window_take' "mechanism takes the seal window (single window ownership)"
check_grep deploy/site-deploy.sh 'seal_window_assert_open' "mechanism refuses a mid-window reseal before each hook"
check_grep deploy/site-deploy.sh 'seal_window_close' "mechanism reseals verified after the hooks"
# shellcheck disable=SC2016 # ERE pattern, $ must not expand
check_grep deploy/site-deploy.sh 'source "\${SCRIPT_DIR}/pin\.sh"' "mechanism validates the pin via pin.sh"
# shellcheck disable=SC2016 # ERE pattern, $ must not expand
check_grep deploy/site-deploy.sh 'source "\${SCRIPT_DIR}/seal-window\.sh"' "mechanism owns the window via seal-window.sh"
check_grep deploy/site-deploy.sh '[-]-overlay-hook' "mechanism takes site overlay hooks as inputs"
check_grep deploy/load-tool-images.sh 'status=disabled' "loader receipts DISABLED distinctly from UNLOADED"
check_grep deploy/load-tool-images.sh 'TOOL_.*_ENABLED' "loader reads per-app enabled flags"
echo "--- mechanism dry-run plan ---"
MECH_FIX="$(mktemp -d)"
mkdir -p "${MECH_FIX}/tree/updater"
printf '#!/usr/bin/env bash\necho stub-updater\n' > "${MECH_FIX}/tree/updater/update.sh"
chmod +x "${MECH_FIX}/tree/updater/update.sh"
printf 'POOL=dummy\n' > "${MECH_FIX}/site-update.conf"
ssh-keygen -t ed25519 -N "" -f "${MECH_FIX}/admin" -q
printf '#!/usr/bin/env bash\necho stub-hook "$@"\n' > "${MECH_FIX}/hook-a.sh"
printf '#!/usr/bin/env bash\necho stub-hook "$@"\n' > "${MECH_FIX}/hook-b.sh"
chmod +x "${MECH_FIX}/hook-a.sh" "${MECH_FIX}/hook-b.sh"
printf 'TOOL_SMART_ENABLED="1"\nTOOL_ISCSI_ENABLED="1"\nTOOL_BORG_ENABLED="1"\n' > "${MECH_FIX}/tool-apps.conf"
MPLAN="$(./deploy/site-deploy.sh --dry-run --pin "${PIN_FIX}/good.pin" \
    --public-tree "${MECH_FIX}/tree" --config "${MECH_FIX}/site-update.conf" \
    --ssh-key "${MECH_FIX}/admin.pub" --admin-user admin \
    --overlay-hook "${MECH_FIX}/hook-a.sh" --overlay-hook "${MECH_FIX}/hook-b.sh" \
    --tool-apps-conf "${MECH_FIX}/tool-apps.conf" --slot auto)"
for needle in "dxp4800-tool-{smart,iscsi,borg}" "hook-a.sh" "hook-b.sh" "load-tool-images" "NO reboot" "admin-user admin"; do
    if grep -qF -- "${needle}" <<< "${MPLAN}"; then
        ok "mechanism plan mentions '${needle}'"
    else
        bad "mechanism plan missing '${needle}'"
    fi
done
echo "--- hermetic pin refresh (file:// release) ---"
REL_FIX="$(mktemp -d)"
REF_HEX="1111111111111111111111111111111111111111111111111111111111111111"
printf '%s  dxp4800-host_0.0.0-test.tar.gz\n' "${REF_HEX}" > "${REL_FIX}/SHA256SUMS"
printf 'IMAGE_VERSION=0.0.0-test\nRELEASE_TAG=v0.0.0-test\nTARBALL_SHA256=%s\n' \
    "0000000000000000000000000000000000000000000000000000000000000000" > "${PIN_FIX}/refresh.pin"
if ./deploy/site-deploy.sh --refresh-pin --pin "${PIN_FIX}/refresh.pin" \
        --base-url "file://${REL_FIX}" --workdir "${REL_FIX}/work" >/dev/null 2>&1 \
    && grep -q "^TARBALL_SHA256=${REF_HEX}$" "${PIN_FIX}/refresh.pin"; then
    ok "refresh-pin fills the SHA from the release SHA256SUMS (file:// proof)"
else
    bad "refresh-pin did not fill the SHA from the release SHA256SUMS"
fi
rm -rf "${PIN_FIX}" "${MECH_FIX}" "${REL_FIX}"
echo "== tool image loader (stub podman, receipts, enabled/disabled) =="
# deploy/load-tool-images.sh against a stub podman (LOADER_STORE dir = the
# image store, one marker file per loaded image). Asserts the fail-open
# contract: receipts always describe the observed store state; any
# ENABLED-but-unloaded image exits nonzero while the deploy (guarded
# caller) continues. Disabled apps receipt status=disabled and never fail.
LOADER_FIX="$(mktemp -d)"
mkdir -p "${LOADER_FIX}/bin" "${LOADER_FIX}/tars"
cat > "${LOADER_FIX}/bin/podman" <<'EOF'
#!/bin/sh
# stub podman: marker files under ${LOADER_STORE:?} are the image store.
store="${LOADER_STORE:?}"
case "$1" in
    load)
        base="$(basename "$3")"
        job="$(printf '%s' "${base}" | sed 's/^dxp4800-tool-//; s/_.*//')"
        if [ "${LOADER_FAIL_JOB:-}" = "${job}" ]; then exit 1; fi
        img="localhost/dxp4800-${job}:1"
        : > "${store}/$(printf '%s' "${img}" | tr '/:' '__')"
        echo "Loaded image: ${img}"
        ;;
    image)
        case "$2" in
            exists) test -f "${store}/$(printf '%s' "$3" | tr '/:' '__')" ;;
            # $2 is "inspect" with loader flags before the image ($3 is
            # --format; the image name is the LAST arg) -- resolve it.
            inspect) img=""; for a in "$@"; do img="$a"; done; imgflat="$(printf '%s' "${img}" | tr -c 'a-z0-9' '-')"; printf 'sha256:fixture-%s\n' "${imgflat}" ;;
        esac
        ;;
esac
EOF
chmod +x "${LOADER_FIX}/bin/podman"
: > "${LOADER_FIX}/tars/dxp4800-tool-smart_0.1.0-alpha.12.tar.gz"
: > "${LOADER_FIX}/tars/dxp4800-tool-iscsi_0.1.0-alpha.12.tar.gz"
: > "${LOADER_FIX}/tars/dxp4800-tool-borg_0.1.0-alpha.12.tar.gz"
export LOADER_STORE="${LOADER_FIX}/store"
mkdir -p "${LOADER_STORE}"
# Case A: everything loads — exit 0, three loaded receipts with full shape.
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-a" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -eq 0 ]] \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-a/smart.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-a/iscsi.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-a/borg.receipt" \
    && grep -q '^image=localhost/dxp4800-smart:1$' "${LOADER_FIX}/rcpt-a/smart.receipt" \
    && grep -q '^digest=sha256:fixture-localhost-dxp4800-smart-1$' "${LOADER_FIX}/rcpt-a/smart.receipt" \
    && grep -q '^tarball=.*dxp4800-tool-smart_.*\.tar\.gz$' "${LOADER_FIX}/rcpt-a/smart.receipt" \
    && grep -q '^timestamp=' "${LOADER_FIX}/rcpt-a/smart.receipt"; then
    ok "loader loads all three (exit 0, loaded receipts with image/digest/tarball/timestamp)"
else
    bad "loader loads all three (exit 0, loaded receipts with image/digest/tarball/timestamp)"
fi
# Case B: borg load fails — exit 1, only borg is UNLOADED, others loaded.
rm -rf "${LOADER_STORE}"; mkdir -p "${LOADER_STORE}"
LOADER_RC=0
LOADER_FAIL_JOB="borg" DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" \
    ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-b" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -ne 0 ]] \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-b/smart.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-b/iscsi.receipt" \
    && grep -q '^status=unloaded$' "${LOADER_FIX}/rcpt-b/borg.receipt"; then
    ok "loader fails open per image (borg UNLOADED, exit nonzero, others loaded)"
else
    bad "loader fails open per image (borg UNLOADED, exit nonzero, others loaded)"
fi
# Case C: iscsi tarball missing but pre-loaded — skipped, store state kept.
rm -rf "${LOADER_STORE}"; mkdir -p "${LOADER_STORE}"
: > "${LOADER_STORE}/localhost_dxp4800-iscsi_1"
rm -f "${LOADER_FIX}/tars/dxp4800-tool-iscsi_0.1.0-alpha.12.tar.gz"
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-c" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -eq 0 ]] \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-c/iscsi.receipt" \
    && grep -q '^tarball=none$' "${LOADER_FIX}/rcpt-c/iscsi.receipt"; then
    ok "loader skips a missing tarball and keeps the loaded store state"
else
    bad "loader skips a missing tarball and keeps the loaded store state"
fi
# Case D: borg tarball missing and not in store — UNLOADED, exit nonzero.
rm -f "${LOADER_FIX}/tars/dxp4800-tool-borg_0.1.0-alpha.12.tar.gz"
rm -rf "${LOADER_STORE}"; mkdir -p "${LOADER_STORE}"
: > "${LOADER_STORE}/localhost_dxp4800-smart_1"
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-d" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -ne 0 ]] \
    && grep -q '^status=unloaded$' "${LOADER_FIX}/rcpt-d/borg.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-d/smart.receipt"; then
    ok "loader reports a missing-and-absent image as UNLOADED (exit nonzero)"
else
    bad "loader reports a missing-and-absent image as UNLOADED (exit nonzero)"
fi
# Case E: iscsi disabled in the site declaration — skipped with DISABLED,
# others load, exit 0 (a disabled app is intended state, never a failure).
: > "${LOADER_FIX}/tars/dxp4800-tool-iscsi_0.1.0-alpha.12.tar.gz"
: > "${LOADER_FIX}/tars/dxp4800-tool-borg_0.1.0-alpha.12.tar.gz"
rm -rf "${LOADER_STORE}"; mkdir -p "${LOADER_STORE}"
printf 'TOOL_SMART_ENABLED="1"\nTOOL_ISCSI_ENABLED="0"\nTOOL_BORG_ENABLED="1"\n' \
    > "${LOADER_FIX}/apps-off-iscsi.conf"
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-e" \
    --apps-conf "${LOADER_FIX}/apps-off-iscsi.conf" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -eq 0 ]] \
    && grep -q '^status=disabled$' "${LOADER_FIX}/rcpt-e/iscsi.receipt" \
    && grep -q '^image=localhost/dxp4800-iscsi:1$' "${LOADER_FIX}/rcpt-e/iscsi.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-e/smart.receipt" \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-e/borg.receipt"; then
    ok "loader skips a disabled app (iscsi DISABLED, others loaded, exit 0)"
else
    bad "loader skips a disabled app (iscsi DISABLED, others loaded, exit 0)"
fi
# Case F: re-enabled — the same app loads again (disable is reversible).
rm -rf "${LOADER_STORE}"; mkdir -p "${LOADER_STORE}"
printf 'TOOL_SMART_ENABLED="1"\nTOOL_ISCSI_ENABLED="1"\nTOOL_BORG_ENABLED="1"\n' \
    > "${LOADER_FIX}/apps-all.conf"
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-f" \
    --apps-conf "${LOADER_FIX}/apps-all.conf" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -eq 0 ]] \
    && grep -q '^status=loaded$' "${LOADER_FIX}/rcpt-f/iscsi.receipt" \
    && grep -q '^tarball=.*dxp4800-tool-iscsi_.*\.tar\.gz$' "${LOADER_FIX}/rcpt-f/iscsi.receipt"; then
    ok "loader reloads a re-enabled app (disable is reversible)"
else
    bad "loader reloads a re-enabled app (disable is reversible)"
fi
# Case G: malformed declaration (typo value) fails closed before touching.
printf 'TOOL_SMART_ENABLED="yes"\n' > "${LOADER_FIX}/apps-typo.conf"
LOADER_RC=0
DXP4800_PODMAN_BIN="${LOADER_FIX}/bin/podman" ./deploy/load-tool-images.sh \
    --tar-dir "${LOADER_FIX}/tars" --receipt-dir "${LOADER_FIX}/rcpt-g" \
    --apps-conf "${LOADER_FIX}/apps-typo.conf" >/dev/null 2>&1 || LOADER_RC=$?
if [[ "${LOADER_RC}" -eq 2 ]]; then
    ok "loader fails closed on a malformed enabled value (exit 2)"
else
    bad "loader fails closed on a malformed enabled value (exit 2, got ${LOADER_RC})"
fi
unset LOADER_STORE LOADER_FAIL_JOB
rm -rf "${LOADER_FIX}"
echo "== seal window fixture (real library, dummy hooks) =="
if ./tests/seal-window-fixture.sh > /tmp/seal-out.txt 2>&1; then
    grep -E '^ok' /tmp/seal-out.txt
    ok "seal fixture passed (deploy-owned window; mid-window reseal refused)"
else
    grep -E '^(ok|FAIL)' /tmp/seal-out.txt 2>/dev/null || true
    bad "seal fixture failed (see above)"
fi
rm -f /tmp/seal-out.txt

echo "== sbom generator self-test =="
cat > /tmp/manifest-test.json <<'JSON'
{"packages": [{"name": "systemd", "version": "257.7-1"}, {"name": "podman", "version": "5.0.0-1"}]}
JSON
if python3 tools/sbom-generate.py --manifest /tmp/manifest-test.json \
        --image-version 0.1.0-test --image-checksum deadbeef \
        --output /tmp/sbom-test.spdx.json \
    && grep -q "SPDXRef-Package-systemd" /tmp/sbom-test.spdx.json \
    && python3 -c "import json; json.load(open('/tmp/sbom-test.spdx.json'))"; then
    ok "sbom generator produces valid SPDX JSON"
else
    bad "sbom generator self-test failed"
fi
rm -f /tmp/manifest-test.json /tmp/sbom-test.spdx.json

echo ""
echo "static checks: ${PASS} passed, ${FAIL} failed"
[[ "${FAIL}" -eq 0 ]]
