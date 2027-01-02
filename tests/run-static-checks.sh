#!/usr/bin/env bash
# Static verification gate: shellcheck, syntax, YAML lint, installer dry-run
# golden plan, updater dry-run smoke test, SBOM generator self-test.
#
# Usage: run-static-checks.sh   (exit 0 iff everything passes)
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

# Review 15, item-4: update.sh now honors TIMEZONE/MOUNTPOINT_DIRS/etc
# from the environment — neutralize the runner's own values so the
# "no declaration" dry-run expectations below stay hermetic (the
# env-honoring path is proven explicitly by the dedicated env test).
# Addendum16, item-6: HOSTNAME is deliberately NOT neutralized here —
# bash auto-sets it, and the proof below requires the ambient value
# to be present and IGNORED (never baked without a declaration).
export TIMEZONE="" MOUNTPOINT_DIRS="" NETWORK_DIR="" POOLS=""

PASS=0; FAIL=0
ok()   { echo "ok   - $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $*"; FAIL=$((FAIL+1)); }

echo "== shellcheck =="
if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning builder/build.sh builder/mkosi.build \
            builder/mkosi.postinst builder/mkosi.finalize \
            installer/install.sh updater/update.sh updater/provision-admin.sh \
            tools/build-tool-images.sh tools/tool-images/render-trivyignore.sh tools/tool-images/validate-dispatch.sh tools/verify-ghcr-digests.sh \
            tools/ci/detect-changes.sh tools/ci/check-gate.sh tools/ci/test-ci-gating.sh tools/ci/gate-expects.sh \
            tools/ci/run-with-cancel-kill.sh tools/ci/test-cancel-kill.sh \
            tools/tool-images/test-dxp4800-samba-waits.sh \
            tools/tool-images/test-polling-events.sh \
            tools/tool-images/test-build-retry-classify.sh \
            tools/tool-images/build-retry-classify.sh \
            tools/tool-images/stage-ldap-sync.sh \
            tools/tool-images/dxp4800-ldap.sh tools/tool-images/dxp4800-heimdal.sh \
            tools/pebble/run-e2e.sh \
            tools/tool-images/dxp4800-samba.sh \
            tools/tool-images/samba-converge-switch.sh \
            tests/qemu-boot-test.sh tests/qemu-bless-test.sh tests/qemu-md-bless-test.sh \
            tests/qemu-deployed-slot-test.sh tests/qemu-hostid-ab-test.sh \
            tests/qemu-rollback-test.sh tests/qemu-gitops-test.sh \
            tests/qemu-gitops-9c-test.sh tests/qemu-gitops-9a-test.sh \
            tests/qemu-gitops-9b-test.sh tests/qemu-forward-compat-test.sh \
            tests/qemu-degraded-root-test.sh tests/sni-dataplane-e2e-test.sh \
            tests/sni-pod-startup-test.sh \
            tests/run-static-checks.sh \
            tests/provision-admin-test.sh tests/early-config-fixture.sh \
            tests/ldap-san-coverage-fixture.sh \
            tests/smart-collect-fixture.sh tests/gate-watch-fixture.sh \
            tests/dataset-gate-fixture.sh tests/emergency-reboot-fixture.sh \
            tests/alpha16-review2-fixture.sh \
            builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot \
            builder/mkosi.skeleton/usr/libexec/dxp4800/boot-order-repair \
            builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete \
            builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot \
            builder/mkosi.skeleton/usr/libexec/dxp4800/zram-setup \
            builder/mkosi.skeleton/usr/libexec/dxp4800/early-config \
            builder/mkosi.skeleton/usr/libexec/dxp4800/site-converge \
            builder/mkosi.skeleton/usr/libexec/dxp4800/site-fetch \
            builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator \
            site-services/smart/smart-collect \
            site-services/scrub/scrub-run site-services/snapshot/snapshot \
            site-services/maint/tempmon site-services/led/led-policy \
            site-services/led/led-instantiate \
            site-services/borg/borg-backup site-services/iscsi/iscsi-apply \
            site-services/notify/send-monthly-report \
            site-services/notify/zed-spool-replay \
            site-services/notify/zedlets/*.sh \
            site-services/zfs/pool-create site-services/zfs/datasets-apply \
            site-services/zfs/slog-add \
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
if compgen -G 'deploy/*.sh' > /dev/null; then
    bad "deploy/ must carry no scripts (slot-write mechanism abolished; see deploy/README.md)"
else
    ok "deploy/ carries no scripts (GitOps: updater + image units only)"
fi
# Every service implementation must be executable in the tree (the image
# runs them by path; a missing +x only surfaces at boot).
NONEXEC_SVC="$(find site-services builder/mkosi.skeleton/usr/libexec/dxp4800 builder/mkosi.skeleton/usr/lib/systemd/system-generators -type f -not -name '*.timer' -not -name '*.service' -not -name '*.path' -not -name '*.network' -not -name '*.socket' -not -name '*.defaults' -not -name '*.conf' -not -name '*.tmpl' -not -name '*.example' -not -perm -u+x -print || true)"
if [[ -z "${NONEXEC_SVC}" ]]; then
    ok "every service implementation is executable"
else
    bad "non-executable service file (would fail at boot): ${NONEXEC_SVC}"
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

echo "== rust workspace tests (replaces the former python suites) =="
if command -v cargo >/dev/null 2>&1; then
    if cargo test --locked --manifest-path rust/Cargo.toml >/tmp/cargo-test.log 2>&1; then
        ok "cargo workspace tests pass ($(grep -c 'test result: ok' /tmp/cargo-test.log 2>/dev/null || echo ? ) suites)"
    else
        bad "cargo workspace tests fail (see /tmp/cargo-test.log)"
        grep -a -B2 -A8 "FAILED\|panicked\|error\[|^error" /tmp/cargo-test.log | head -40 || tail -n 15 /tmp/cargo-test.log
    fi
    # Fixture shells below execute the built binaries directly
    # (gate-watch/notify-send/prereqs/sbom/json helper): build every bin
    # so the fixtures never depend on test-harness side effects.
    # Cargo.lock must be COMMITTED (never ignored): --locked is the
    # reproducibility contract, and an untracked lock fails CI loudly.
    if ! git ls-files --error-unmatch rust/Cargo.lock >/dev/null 2>&1; then
        bad "rust/Cargo.lock is not committed (--locked builds need it)"
    elif cargo build --locked --manifest-path rust/Cargo.toml >/tmp/cargo-build.log 2>&1; then
        ok "cargo workspace bins build"
        export PATH="${REPO_ROOT}/rust/target/debug:${PATH}"
        # Shell entrypoints resolve the JSON helper from this path
        # (the image path needs root-owned /usr; fixtures run as a user).
        export DXP4800_JSON_BIN="${REPO_ROOT}/rust/target/debug/dxp4800-json"
    else
        bad "cargo workspace bins fail to build (see /tmp/cargo-build.log)"
        tail -n 15 /tmp/cargo-build.log
    fi
else
    bad "cargo not installed"
fi
if ./tests/early-config-fixture.sh >/tmp/early-config-fixture.log 2>&1; then
    ok "early-config + generator fixtures pass"
else
    bad "early-config + generator fixtures fail (see /tmp/early-config-fixture.log)"
    echo "--- early-config-fixture.log tail (first FAIL context) ---"
    grep -a -B8 "EARLY-CONFIG-FIXTURE FAIL" /tmp/early-config-fixture.log | head -30 || tail -n 15 /tmp/early-config-fixture.log
fi
if ./tests/smart-collect-fixture.sh >/tmp/smart-collect-fixture.log 2>&1; then
    ok "smart-collect fixtures pass (host enum, n1, loud failure, cache kept)"
else
    bad "smart-collect fixtures fail (see /tmp/smart-collect-fixture.log)"
fi
if ./tests/gate-watch-fixture.sh >/tmp/gate-watch-fixture.log 2>&1; then
    ok "gate-watch fixtures pass (degraded rescue + hold + uncounted mount mail)"
else
    bad "gate-watch fixtures fail (see /tmp/gate-watch-fixture.log)"
fi
if ./tools/ci/test-ci-gating.sh >/tmp/ci-gating.log 2>&1; then
    ok "ci gating unit tests pass (detect-changes classification + check-gate verdicts)"
else
    bad "ci gating unit tests fail (see /tmp/ci-gating.log)"
    tail -n 10 /tmp/ci-gating.log || true
fi
if ./tools/ci/test-cancel-kill.sh >/tmp/cancel-kill.log 2>&1; then
    ok "cancel-kill wrapper unit tests pass (exit-code propagation + SIGTERM group SIGKILL)"
else
    bad "cancel-kill wrapper unit tests fail (see /tmp/cancel-kill.log)"
    tail -n 10 /tmp/cancel-kill.log || true
fi
if ./tools/tool-images/test-dxp4800-samba-waits.sh >/tmp/samba-waits.log 2>&1; then
    ok "samba LDAP-wait unit tests pass (bounded people wait + pgid-child retry)"
else
    bad "samba LDAP-wait unit tests fail (see /tmp/samba-waits.log)"
    tail -n 10 /tmp/samba-waits.log || true
fi
if ./tools/tool-images/test-polling-events.sh >/tmp/polling-events.log 2>&1; then
    ok "polling-events tests pass (NAS-89 wait supervision + NAS-90 event wakes)"
else
    bad "polling-events tests fail (see /tmp/polling-events.log)"
    tail -n 10 /tmp/polling-events.log || true
fi
if ./tools/tool-images/test-build-retry-classify.sh >/tmp/build-retry-classify.log 2>&1; then
    ok "builder-error classifier tests pass (NAS-84 transient vs loud fail)"
else
    bad "builder-error classifier tests fail (see /tmp/build-retry-classify.log)"
    tail -n 10 /tmp/build-retry-classify.log || true
fi
if ./tests/dataset-gate-fixture.sh >/tmp/dataset-gate-fixture.log 2>&1; then
    ok "declared-dataset gate fixtures pass (child-only unmounted, source mismatch, no-pool)"
else
    bad "declared-dataset gate fixtures fail (see /tmp/dataset-gate-fixture.log)"
    tail -n 10 /tmp/dataset-gate-fixture.log || true
fi
if ./tests/emergency-reboot-fixture.sh >/tmp/emergency-reboot-fixture.log 2>&1; then
    ok "emergency reboot terminal fixtures pass (uncounted hold, counted cap, stateless)"
else
    bad "emergency reboot terminal fixtures fail (see /tmp/emergency-reboot-fixture.log)"
    tail -n 10 /tmp/emergency-reboot-fixture.log || true
fi
if ./tests/ldap-san-coverage-fixture.sh >/tmp/ldap-san-coverage-fixture.log 2>&1; then
    ok "ldap SAN coverage fixtures pass (exact, superset, wildcard, missing, SAN-less)"
else
    bad "ldap SAN coverage fixtures fail (see /tmp/ldap-san-coverage-fixture.log)"
    tail -n 10 /tmp/ldap-san-coverage-fixture.log || true
fi
if ./tests/alpha16-review2-fixture.sh >/tmp/alpha16-review2-fixture.log 2>&1; then
    ok "alpha.16 review2 shell fixtures pass (BootOrder loud, LED split, channel guard)"
else
    bad "alpha.16 review2 shell fixtures fail (see /tmp/alpha16-review2-fixture.log)"
    tail -n 15 /tmp/alpha16-review2-fixture.log || true
fi
# NOTE: no separate check for the service binaries: the fixture above
# executes the built gate-watch/notify-send, so a broken binary fails
# the fixture. A stray non-executable under site-services/ still trips
# the service-executable gate below.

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

echo "== updater prebuilt slot-UKI probe =="
TDIR="$(mktemp -d)"
mkdir -p "${TDIR}/full/boot/EFI/Linux" "${TDIR}/nouki/boot" "${TDIR}/bare/boot"
echo kernel > "${TDIR}/full/boot/vmlinuz-6.12.0-test"
echo initrd > "${TDIR}/full/boot/initrd.img-6.12.0-test"
echo slotuki > "${TDIR}/full/boot/EFI/Linux/dxp4800-slot-a.efi"
echo kernel > "${TDIR}/nouki/boot/vmlinuz-6.12.0-test"
echo initrd > "${TDIR}/nouki/boot/initrd.img-6.12.0-test"
echo kernel > "${TDIR}/bare/boot/vmlinuz-6.12.0-test"
tar -cf /tmp/case-full.tar -C "${TDIR}/full" boot
tar -cf /tmp/case-nouki.tar -C "${TDIR}/nouki" boot
tar -cf /tmp/case-bare.tar -C "${TDIR}/bare" boot
rm -rf "${TDIR}"
CASE_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-full.tar --dry-run 2>/dev/null || true)"
if grep -q "CI-built slot UKI" <<< "${CASE_OUT}"; then
    ok "updater dry-run sees the CI-built slot UKI"
else
    bad "updater dry-run sees the CI-built slot UKI"
fi
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-nouki.tar --dry-run >/dev/null 2>&1; then
    bad "updater dry-run accepted a tarball with no CI-built slot UKI"
else
    ok "updater dry-run refuses a tarball with no CI-built slot UKI"
fi
if PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image /tmp/case-bare.tar --dry-run >/dev/null 2>&1; then
    bad "updater dry-run accepted a tarball with no loose initrd"
else
    ok "updater dry-run refuses a tarball with no loose initrd"
fi
rm -f /tmp/case-full.tar /tmp/case-nouki.tar /tmp/case-bare.tar

echo "== updater tarball format (gzip + plain compat) =="
FDIR="$(mktemp -d)"
mkdir -p "${FDIR}/root/boot" "${FDIR}/root/boot/EFI/Linux"
echo kernel > "${FDIR}/root/boot/vmlinuz-6.12.0-test"
echo initrd > "${FDIR}/root/boot/initrd.img-6.12.0-test"
echo slotuki > "${FDIR}/root/boot/EFI/Linux/dxp4800-slot-a.efi"
echo slotuki > "${FDIR}/root/boot/EFI/Linux/dxp4800-slot-b.efi"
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
if grep -q "CI-built slot UKI" <<< "${GZ_OUT}"; then
    ok "updater lists the CI-built slot UKI through the gzip tarball (explicit --gzip)"
else
    bad "updater lists the CI-built slot UKI through the gzip tarball (explicit --gzip)"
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
if grep -qF "set @slot-a/etc/localtime -> /usr/share/zoneinfo/Asia/Tokyo" <<< "${NET_OUT}"; then
    ok "updater dry-run lists the direct timezone link"
else
    bad "updater dry-run lists the direct timezone link"
fi
# Review 15, item-4: the same bake/skeleton must happen via environment
# (converge passes TIMEZONE/MOUNTPOINT_DIRS that way) — no --config.
ENV_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" TIMEZONE="Asia/Tokyo" MOUNTPOINT_DIRS="/mnt/tank" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "set @slot-a/etc/localtime -> /usr/share/zoneinfo/Asia/Tokyo" <<< "${ENV_OUT}" \
    && grep -qF "create skeleton mountpoint dirs in @slot-a: /mnt/tank" <<< "${ENV_OUT}"; then
    ok "updater dry-run honors TIMEZONE/MOUNTPOINT_DIRS from the environment (review 15, item-4)"
else
    bad "updater dry-run honors TIMEZONE/MOUNTPOINT_DIRS from the environment (review 15, item-4)"
fi
# An explicit --config wins over the environment when both set it.
printf 'TIMEZONE="Etc/UTC"\n' > /tmp/site-env-override.conf
OVR_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" TIMEZONE="Asia/Tokyo" ./updater/update.sh --slot a --image x.tar --config /tmp/site-env-override.conf --dry-run 2>/dev/null || true)"
if grep -qF "set @slot-a/etc/localtime -> /usr/share/zoneinfo/Etc/UTC" <<< "${OVR_OUT}"; then
    ok "updater --config overrides the environment TIMEZONE (review 15, item-4)"
else
    bad "updater --config overrides the environment TIMEZONE (review 15, item-4)"
fi
rm -f /tmp/site-env-override.conf
NET_OUT="$(PATH="${UPD_STUBBIN}:${PATH}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "no TIMEZONE declared; slot keeps the image default" <<< "${NET_OUT}" \
    && grep -qF "no NETWORK_DIR declared; no site network files installed" <<< "${NET_OUT}"; then
    ok "updater dry-run reports defaults without declarations"
else
    bad "updater dry-run reports defaults without declarations"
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
# Addendum16, item-6 / review-1 item-10: ambient HOSTNAME is still
# ignored, while converge's dedicated DXP4800_SITE_HOSTNAME carries the
# declared name through the same updater. Prove both directions: an
# ambient value alone bakes nothing, and the declared variable wins over
# it (the --config path stays an explicit override too).
HN_AMB="$(PATH="${UPD_STUBBIN}:${PATH}" HOSTNAME="rescue01" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "no HOSTNAME declared; slot keeps the image default (dxp4800)" <<< "${HN_AMB}" \
    && ! grep -qF "rescue01" <<< "${HN_AMB}"; then
    ok "updater ignores an ambient HOSTNAME without a declaration (addendum16 item-6)"
else
    bad "updater ignores an ambient HOSTNAME without a declaration (addendum16 item-6)"
fi
HN_OVR="$(PATH="${UPD_STUBBIN}:${PATH}" HOSTNAME="rescue01" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn.conf --dry-run 2>/dev/null || true)"
if grep -qF "set @slot-a/etc/hostname to 'nas102'" <<< "${HN_OVR}"; then
    ok "updater --config HOSTNAME wins over the ambient HOSTNAME (addendum16 item-6)"
else
    bad "updater --config HOSTNAME wins over the ambient HOSTNAME (addendum16 item-6)"
fi
HN_DECL="$(PATH="${UPD_STUBBIN}:${PATH}" HOSTNAME="rescue01" DXP4800_SITE_HOSTNAME="nas102" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if grep -qF "set @slot-a/etc/hostname to 'nas102'" <<< "${HN_DECL}" \
    && ! grep -qF "rescue01" <<< "${HN_DECL}"; then
    ok "updater adopts converge's declared DXP4800_SITE_HOSTNAME, ignoring ambient HOSTNAME (review-1 item-10)"
else
    bad "updater does not adopt DXP4800_SITE_HOSTNAME (review-1 item-10)"
fi
# Review2 item-6 HOSTNAME binding: the declared hostname travels
# converge -> DXP4800_SITE_HOSTNAME -> update.sh -> slot /etc/hostname
# as one chain (the cargo suite proves converge emits the variable; the
# lines above prove update.sh honors it). Close the loop from the
# declaration file itself: read host.conf, export it the way converge
# does, and prove the slot write names the same host.
DECL_HN="$(grep -oE 'HOSTNAME="[a-z0-9-]+"' config/host.conf.example | head -1 | cut -d'"' -f2)"
HN_CHAIN="$(PATH="${UPD_STUBBIN}:${PATH}" HOSTNAME="rescue01" DXP4800_SITE_HOSTNAME="${DECL_HN}" ./updater/update.sh --slot a --image x.tar --dry-run 2>/dev/null || true)"
if [[ -n "${DECL_HN}" ]] && grep -qF "set @slot-a/etc/hostname to '${DECL_HN}'" <<< "${HN_CHAIN}"; then
    ok "declared HOSTNAME binds end-to-end into the slot hostname (${DECL_HN})"
else
    bad "declared HOSTNAME did not bind into the slot hostname (got: ${DECL_HN:-<none>})"
fi
# Review7 item-1: the slot-byte proof lives in the cargo suite
# (hostname_single_chain_converge_to_slot): declaration -> real converge
# binary -> the WHOLE updater/update.sh in real mode (storage layer
# stubbed) -> slot /etc/hostname read back, with an ambient HOSTNAME
# that must never be baked and a declaration-side mutation. The old
# sed-extracted block execution is gone by rule below (line-number
# coupling to update.sh fails this gate).
# The ERE below cannot match its own bracketed text, so a hit is always
# a real extraction site.
if grep -qE "sed -n '[0-9]+,[0-9]+p' updater/update.sh" tests/run-static-checks.sh; then
    bad "run-static-checks extracts an update.sh line range (review7 item-1: the whole-file chain in the cargo suite replaces it)"
else
    ok "run-static-checks carries no update.sh line-range extraction (whole-file chain only)"
fi
printf 'HOSTNAME="BAD_NAME"
' > /tmp/site-hn-bad5.conf
if PATH="${UPD_STUBBIN}:${PATH}" DXP4800_SITE_HOSTNAME="okname" ./updater/update.sh --slot a --image x.tar --config /tmp/site-hn-bad5.conf --dry-run >/dev/null 2>&1; then
    bad "updater --config invalid HOSTNAME still fails closed despite DXP4800_SITE_HOSTNAME"
else
    ok "updater --config invalid HOSTNAME still fails closed despite DXP4800_SITE_HOSTNAME"
fi
rm -f /tmp/site-hn-bad5.conf
# Running-release marker (GitOps): update.sh stamps the deployed tarball
# version into the slot's /etc/dxp4800-version; the converger reads that
# file first and never Debian's /etc/os-release VERSION_ID (distro "13"
# would re-dispatch the base deploy on every converge).
if grep -q 'etc/dxp4800-version' updater/update.sh; then
    ok "updater stamps the slot release marker for running-release detection"
else
    bad "updater stamps the slot release marker for running-release detection"
fi
if grep -q 'etc/os-release' rust/dxp4800-site/src/converge.rs; then
    bad "converger reads distro os-release (must read only the slot marker /etc/dxp4800-version)"
else
    ok "converger never reads distro os-release (slot marker only)"
fi
rm -f /tmp/site-hn.conf /tmp/site-hn-bad.conf /tmp/site-hn-bad2.conf /tmp/site-hn-bad3.conf /tmp/site-hn-bad4.conf

echo "== HOSTNAME single chain (review7 item-1) =="
# ONE hermetic chain, executed by the cargo suite (hostname_single_chain_
# converge_to_slot): declaration value -> DXP4800_SITE_HOSTNAME (converge's
# dedicated var, ambient ignored) -> the whole updater/update.sh in real
# mode -> real slot bytes read back. A declaration-side mutation (nas207
# vs nas208) must change the slot bytes; the ambient rescue99 must never
# be baked. The hand-offs this replaces (declaration grep, hand-exported
# env + dry-run, line-number-extracted block) are deleted above/by rule.
# The full cargo suite already ran it; this names the chain explicitly in
# the shell gate output (incremental build, seconds).
if cargo test --locked --manifest-path rust/Cargo.toml -p dxp4800-site --test converge -- hostname_single_chain_converge_to_slot >/tmp/hn-chain.log 2>&1; then
    ok "HOSTNAME single chain binds declaration to slot bytes via converge and real update.sh (nas207/nas208, ambient rescue99 never baked)"
else
    bad "HOSTNAME single chain failed (see /tmp/hn-chain.log)"
    tail -n 20 /tmp/hn-chain.log || true
fi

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

echo "== deployer topmount umount verify (review 10, item-2; review 11, item-4) =="
# verify_top_umount retries, lazy-unmounts, then proves the residue
# gone via the mounts table: residual and unverifiable both fail
# loud, a clean unmount passes. Stub umount/findmnt/awk via PATH.
TOP_FIX="$(mktemp -d)"
sed -n '/^verify_top_umount() {/,/^}/p' updater/update.sh > "${TOP_FIX}/func.sh"
# shellcheck disable=SC1091
source "${TOP_FIX}/func.sh"
mkdir -p "${TOP_FIX}/stubbin"
cat > "${TOP_FIX}/stubbin/umount" <<'STUBEOF'
#!/usr/bin/env bash
exit 0
STUBEOF
chmod +x "${TOP_FIX}/stubbin/umount"
PATH_SAVED_STATIC="${PATH}"
export PATH="${TOP_FIX}/stubbin:${PATH}"
if verify_top_umount "${TOP_FIX}/mp-clean" >/dev/null 2>&1; then
    ok "deployer topmount verify passes on a clean unmount"
else
    bad "deployer topmount verify passes on a clean unmount"
fi
cat > "${TOP_FIX}/stubbin/umount" <<'STUBEOF'
#!/usr/bin/env bash
exit 1
STUBEOF
chmod +x "${TOP_FIX}/stubbin/umount"
cat > "${TOP_FIX}/stubbin/findmnt" <<'STUBEOF'
#!/usr/bin/env bash
if [[ "$*" == *"TARGET"* ]]; then echo "/dev/vda2"; exit 0; fi
exit 1
STUBEOF
chmod +x "${TOP_FIX}/stubbin/findmnt"
if verify_top_umount "${TOP_FIX}/mp-residual" >/dev/null 2>&1; then
    bad "deployer topmount verify fails loud on a residual mount"
else
    ok "deployer topmount verify fails loud on a residual mount"
fi
cat > "${TOP_FIX}/stubbin/findmnt" <<'STUBEOF'
#!/usr/bin/env bash
exit 1
STUBEOF
chmod +x "${TOP_FIX}/stubbin/findmnt"
cat > "${TOP_FIX}/stubbin/awk" <<'STUBEOF'
#!/usr/bin/env bash
exit 1
STUBEOF
chmod +x "${TOP_FIX}/stubbin/awk"
if verify_top_umount "${TOP_FIX}/mp-unverifiable" >/dev/null 2>&1; then
    bad "deployer topmount verify fails loud on an unverifiable unmount"
else
    ok "deployer topmount verify fails loud on an unverifiable unmount"
fi
# Review 11, item-4 + review 12, item-5: an empty (but readable)
# mounts table proves nothing — "mp not listed" over zero entries used
# to read as gone. A table with entries but no / root (garbage single
# line) proves nothing either.
cat > "${TOP_FIX}/stubbin/findmnt" <<'STUBEOF'
#!/usr/bin/env bash
exit 1
STUBEOF
chmod +x "${TOP_FIX}/stubbin/findmnt"
cat > "${TOP_FIX}/stubbin/awk" <<'STUBEOF'
#!/usr/bin/env bash
exit 0
STUBEOF
chmod +x "${TOP_FIX}/stubbin/awk"
if verify_top_umount "${TOP_FIX}/mp-empty" >/dev/null 2>&1; then
    bad "deployer topmount verify fails loud on an empty mounts table"
else
    ok "deployer topmount verify fails loud on an empty mounts table"
fi
# Review 12, item-5: entries without a / root entry are unparseable
# residue, never gone. The awk stub answers per-query: one entry for
# the NF>=4 count, zero for the /-root probe.
cat > "${TOP_FIX}/stubbin/awk" <<'STUBEOF'
#!/usr/bin/env bash
for _a in "$@"; do
    case "${_a}" in
        *'NF>=4'*) echo 1; exit 0 ;;
        *'$2 == "/"'*) echo 0; exit 0 ;;
    esac
done
exit 0
STUBEOF
chmod +x "${TOP_FIX}/stubbin/awk"
if verify_top_umount "${TOP_FIX}/mp-noroot" >/dev/null 2>&1; then
    bad "deployer topmount verify fails loud on a root-less mounts table"
else
    ok "deployer topmount verify fails loud on a root-less mounts table"
fi
export PATH="${PATH_SAVED_STATIC}"
rm -rf "${TOP_FIX}"

echo "== timer inventory gate synthetic BUILDROOT (review 12, items 1+2+5) =="
# The finalize gate runs against the real built tree in CI; this
# fixture proves the gate logic itself on synthetic roots (no mkosi,
# no kernel): baseline passes, monotonic OnCalendar (body or drop-in)
# fails, dangling fails, and unclassified wall-clock timers fail even
# when enabled via *.requires, /usr/local/lib, or the systemd
# generator output. The python block is extracted from the real
# builder/mkosi.finalize (same code, never a copy) and run with
# synthetic SRCDIR/BUILDROOT.
GATE_FIX="$(mktemp -d)"
sed -n '/^python3 - <<"PYEOF"$/,/^PYEOF$/p' builder/mkosi.finalize | sed '1d;$d' > "${GATE_FIX}/gate.py"
gate_run() { # $1 = buildroot: SRCDIR is the real builder dir (allow file), BUILDROOT synthetic
    SRCDIR="${REPO_ROOT}/builder" BUILDROOT="$1" python3 "${GATE_FIX}/gate.py" >/dev/null 2>&1
}
gate_make_base() { # $1 = buildroot: classified wall-clock + monotonic wall-clock-free
    local _br="$1" _t
    rm -rf "${_br}"
    mkdir -p "${_br}/etc/systemd/system/timers.target.wants" \
        "${_br}/usr/lib/systemd/system"
    # Every static + fetch-default timer must be enabled (the gate
    # enforces the skeleton set); each carries a wall-clock schedule.
    for _t in dxp4800-notify-deliver.timer dxp4800-site-converge-periodic.timer monthly-report.timer \
            zfs-snapshot-hourly.timer zfs-snapshot-daily.timer \
            zfs-snapshot-weekly.timer zfs-snapshot-monthly.timer \
            dxp4800-site-fetch.timer; do
        printf '[Unit]\nDescription=%s\n[Timer]\nOnCalendar=daily\n' "${_t}" \
            > "${_br}/usr/lib/systemd/system/${_t}"
        touch "${_br}/etc/systemd/system/timers.target.wants/${_t}"
    done
    printf '[Unit]\nDescription=tmpfiles\n[Timer]\nOnBootSec=15min\nOnUnitActiveSec=1d\n' > "${_br}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
}
GATE_BR="$(mktemp -d)"
gate_make_base "${GATE_BR}"
if gate_run "${GATE_BR}"; then
    ok "timer gate passes on a classified synthetic tree"
else
    bad "timer gate passes on a classified synthetic tree"
fi
# Monotonic body gains a schedule -> fail.
printf '[Unit]\nDescription=tmpfiles\n[Timer]\nOnBootSec=15min\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic body with OnCalendar"
else
    ok "timer gate fails a monotonic body with OnCalendar"
fi
gate_make_base "${GATE_BR}"
# Monotonic drop-in adds a schedule -> fail.
mkdir -p "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d"
printf '[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d/override.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic drop-in with OnCalendar"
else
    ok "timer gate fails a monotonic drop-in with OnCalendar"
fi
gate_make_base "${GATE_BR}"
# Dangling enablement (no unit file) -> fail, never a warning pass.
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/ghost-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a dangling enablement"
else
    ok "timer gate fails a dangling enablement"
fi
gate_make_base "${GATE_BR}"
# Unclassified wall-clock via *.requires -> fail (proves the suffix scan).
mkdir -p "${GATE_BR}/etc/systemd/system/sockets.target.requires"
printf '[Unit]\nDescription=req\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/req-wall.timer"
touch "${GATE_BR}/etc/systemd/system/sockets.target.requires/req-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an unclassified wall-clock via *.requires"
else
    ok "timer gate fails an unclassified wall-clock via *.requires"
fi
gate_make_base "${GATE_BR}"
# Unclassified wall-clock via /usr/local/lib -> fail (proves the root scan).
mkdir -p "${GATE_BR}/usr/local/lib/systemd/system/timers.target.wants"
printf '[Unit]\nDescription=local\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/local/lib/systemd/system/local-wall.timer"
touch "${GATE_BR}/usr/local/lib/systemd/system/timers.target.wants/local-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an unclassified wall-clock under /usr/local/lib"
else
    ok "timer gate fails an unclassified wall-clock under /usr/local/lib"
fi
gate_make_base "${GATE_BR}"
# Unclassified wall-clock via the systemd generator output -> fail.
mkdir -p "${GATE_BR}/run/systemd/generator/timers.target.wants"
printf '[Unit]\nDescription=gen\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/gen-wall.timer"
touch "${GATE_BR}/run/systemd/generator/timers.target.wants/gen-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an unclassified wall-clock via generator output"
else
    ok "timer gate fails an unclassified wall-clock via generator output"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-1: unclassified wall-clock via generator.early -> fail
# (proves the early-generator root is scanned).
mkdir -p "${GATE_BR}/run/systemd/generator.early/timers.target.wants"
printf '[Unit]\nDescription=early\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/early-wall.timer"
touch "${GATE_BR}/run/systemd/generator.early/timers.target.wants/early-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an unclassified wall-clock via generator.early"
else
    ok "timer gate fails an unclassified wall-clock via generator.early"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-1: unclassified wall-clock via transient -> fail
# (proves the transient root is scanned).
mkdir -p "${GATE_BR}/run/systemd/transient/timers.target.wants"
printf '[Unit]\nDescription=trans\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/trans-wall.timer"
touch "${GATE_BR}/run/systemd/transient/timers.target.wants/trans-wall.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an unclassified wall-clock via transient"
else
    ok "timer gate fails an unclassified wall-clock via transient"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-2: an ENABLED monotonic timer with a real unit file
# passes (the tmpfiles exclusion is an entity-backed exclusion).
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    ok "timer gate passes an enabled monotonic timer with a unit file"
else
    bad "timer gate passes an enabled monotonic timer with a unit file"
fi
# Review 13, item-2: the same enablement with NO unit file fails
# (dangling monotonic enablement, never a silent pass).
rm "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an enabled monotonic timer with no unit file"
else
    ok "timer gate fails an enabled monotonic timer with no unit file"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-2: a directory shadowing the monotonic unit name fails.
rm "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
mkdir -p "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a directory shadowing a monotonic unit"
else
    ok "timer gate fails a directory shadowing a monotonic unit"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-2: a wants-alias (monotonic name symlinking at
# another unit basename) fails — the target schedule would run under
# the monotonic name with no nudge cover.
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
rm "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
ln -s "/usr/lib/systemd/system/monthly-report.timer" "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a wants-alias monotonic enablement"
else
    ok "timer gate fails a wants-alias monotonic enablement"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-3: a regular-file *.wants path fails loudly
# (never skipped as "not a directory").
touch "${GATE_BR}/etc/systemd/system/evil.target.wants"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a regular-file enablement path"
else
    ok "timer gate fails a regular-file enablement path"
fi
gate_make_base "${GATE_BR}"
# Review 13, item-3: a dangling drop-in symlink fails loudly
# (never skipped as "absent").
mkdir -p "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d"
ln -s "/nonexistent-override.conf" "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d/override.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a dangling drop-in symlink"
else
    ok "timer gate fails a dangling drop-in symlink"
fi
gate_make_base "${GATE_BR}"
# Review 14, item-1: a same-basename wants alias pointing OUTSIDE the
# search path fails even though the basename matches — the outside
# file's wall-clock schedule would otherwise run under the monotonic
# name with no nudge cover.
mkdir -p "${GATE_BR}/opt/evil" "${GATE_BR}/etc/systemd/system/timers.target.wants"
printf '[Unit]\nDescription=evil\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/opt/evil/systemd-tmpfiles-clean.timer"
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
rm "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
ln -s "/opt/evil/systemd-tmpfiles-clean.timer" "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a same-basename outside-search-path monotonic alias"
else
    ok "timer gate fails a same-basename outside-search-path monotonic alias"
fi
gate_make_base "${GATE_BR}"
# Review 14, item-3: a dangling drop-in-DIR symlink fails loudly
# (never skipped as "absent").
rm -rf "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d"
ln -s "/nonexistent-dropin-dir" "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a dangling drop-in-dir symlink"
else
    ok "timer gate fails a dangling drop-in-dir symlink"
fi
gate_make_base "${GATE_BR}"
# Review 14, item-3: a non-UTF-8 monotonic body fails shaped (no traceback).
printf '[Unit]\nDescription=tmpfiles\n[Timer]\nOnBootSec=\xff\xfe\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a non-UTF-8 monotonic body loudly"
else
    ok "timer gate fails a non-UTF-8 monotonic body loudly"
fi
gate_make_base "${GATE_BR}"
# Review 14, item-3: a classified static timer with no unit file is
# dangling, not "classified so safe" — fails loudly.
rm "${GATE_BR}/usr/lib/systemd/system/monthly-report.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a dangling classified static timer"
else
    ok "timer gate fails a dangling classified static timer"
fi
gate_make_base "${GATE_BR}"
# Review 15, item-1: a type-wide timer.d drop-in adding OnCalendar to a
# monotonic timer fails — the schedule would run with no nudge cover.
mkdir -p "${GATE_BR}/usr/lib/systemd/system/timer.d"
printf '[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/timer.d/10-wall.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic timer wall-clock-ified via timer.d"
else
    ok "timer gate fails a monotonic timer wall-clock-ified via timer.d"
fi
gate_make_base "${GATE_BR}"
# Review 15, item-1: a dash-prefix drop-in (dxp4800-.timer.d for
# dxp4800-tempmon.timer) adding OnCalendar fails too.
mkdir -p "${GATE_BR}/usr/lib/systemd/system/systemd-.timer.d"
printf '[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-.timer.d/10-wall.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic timer wall-clock-ified via prefix drop-in"
else
    ok "timer gate fails a monotonic timer wall-clock-ified via prefix drop-in"
fi
gate_make_base "${GATE_BR}"
# Addendum16, item-2: a backslash-continued OnCalendar in the body is
# a live schedule (systemd folds it) — the gate must fail it.
printf '[Unit]\nDescription=tmpfiles\n[Timer]\nOnBootSec=15min\nOnCalendar\\\n=daily\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic body with a continued OnCalendar"
else
    ok "timer gate fails a monotonic body with a continued OnCalendar"
fi
gate_make_base "${GATE_BR}"
# Addendum16, item-2: the same continuation inside a drop-in fails too.
mkdir -p "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d"
printf '[Timer]\nOnCalendar\\\n   =daily\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer.d/override.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a monotonic drop-in with a continued OnCalendar"
else
    ok "timer gate fails a monotonic drop-in with a continued OnCalendar"
fi
gate_make_base "${GATE_BR}"
# Addendum16, minor: the template prefix form (foo-@.timer.d for a
# foo-bar@inst.timer instance) is scanned too — an unclassified
# instance wall-clock-ified through it fails like any other schedule
# (fail-closed on the classification; the expansion itself is proved
# by the runtime template-prefix unit test).
printf '[Unit]\nDescription=inst\n[Timer]\nOnBootSec=5min\n' > "${GATE_BR}/usr/lib/systemd/system/dxp4800-foo@bar.timer"
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/dxp4800-foo@bar.timer"
mkdir -p "${GATE_BR}/usr/lib/systemd/system/dxp4800-@.timer.d"
printf '[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/dxp4800-@.timer.d/10-wall.conf"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails an instance wall-clock-ified via template-prefix drop-in"
else
    ok "timer gate fails an instance wall-clock-ified via template-prefix drop-in"
fi
gate_make_base "${GATE_BR}"
# Addendum16, item-5: a relative symlink mask (resolving to /dev/null)
# fails the same as an absolute one — the check is resolution-based.
# The target is computed (not hardcoded): TMPDIR depth varies.
rm "${GATE_BR}/usr/lib/systemd/system/monthly-report.timer"
_rel="$(realpath --relative-to="${GATE_BR}/usr/lib/systemd/system" /dev/null)"
ln -s "${_rel}" "${GATE_BR}/usr/lib/systemd/system/monthly-report.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a relatively-masked static timer"
else
    ok "timer gate fails a relatively-masked static timer"
fi
gate_make_base "${GATE_BR}"
# Addendum16, item-5: a mask chain (link -> link -> /dev/null) fails too.
rm "${GATE_BR}/etc/systemd/system/timers.target.wants/monthly-report.timer"
ln -s "/dev/null" "${GATE_BR}/etc/systemd/system/mask-target-real"
ln -s "../mask-target-real" "${GATE_BR}/etc/systemd/system/timers.target.wants/monthly-report.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a chain-masked static enablement"
else
    ok "timer gate fails a chain-masked static enablement"
fi
gate_make_base "${GATE_BR}"
# Review 15, item-3: a masked static timer (unit symlink to /dev/null)
# fails — it can never fire, never "classified so safe".
rm "${GATE_BR}/usr/lib/systemd/system/monthly-report.timer"
ln -s "/dev/null" "${GATE_BR}/usr/lib/systemd/system/monthly-report.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a masked static timer"
else
    ok "timer gate fails a masked static timer"
fi
gate_make_base "${GATE_BR}"
# Review 15, item-3: a masked static enablement (wants entry to
# /dev/null) fails too.
rm "${GATE_BR}/etc/systemd/system/timers.target.wants/monthly-report.timer"
ln -s "/dev/null" "${GATE_BR}/etc/systemd/system/timers.target.wants/monthly-report.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a masked static enablement"
else
    ok "timer gate fails a masked static enablement"
fi
gate_make_base "${GATE_BR}"
# Review 15, minor (claim correction): enablement is
# existence-based — a wants entry counts whether symlink or regular
# file (synthetic fixtures use touch). No loud fail here; the alias
# and mask checks stay symlink-only.
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/systemd-tmpfiles-clean.timer"
printf '[Unit]\nDescription=tmpfiles\n[Timer]\nOnBootSec=15min\nOnUnitActiveSec=1d\n' > "${GATE_BR}/usr/lib/systemd/system/systemd-tmpfiles-clean.timer"
if gate_run "${GATE_BR}"; then
    ok "timer gate treats a regular-file monotonic enablement as enabled (existence-based, review 15 minor)"
else
    bad "timer gate treats a regular-file monotonic enablement as enabled (existence-based, review 15 minor)"
fi
gate_make_base "${GATE_BR}"
# Review 15, minor: an ENABLED distro target with no unit file is
# dangling, not "probe-safe" — fails loudly.
printf '[Unit]\nDescription=ghost\n[Timer]\nOnCalendar=daily\n' > "${GATE_BR}/usr/lib/systemd/system/fstrim.timer"
touch "${GATE_BR}/etc/systemd/system/timers.target.wants/fstrim.timer"
rm "${GATE_BR}/usr/lib/systemd/system/fstrim.timer"
if gate_run "${GATE_BR}"; then
    bad "timer gate fails a dangling enabled distro target"
else
    ok "timer gate fails a dangling enabled distro target"
fi
rm -rf "${GATE_FIX}" "${GATE_BR}"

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
if DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${BLESS_TDIR}/bless-stub" DXP4800_EFI_MNT="${FAKE_EFI}" \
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
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${GATE_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${GATE_TDIR}" \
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
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${GATE_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${GATE_TDIR}" \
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
    if DXP4800_ALLOW_ENV=1 DXP4800_EFIVAR=/nonexistent-efivar \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        ok "autoreboot stays on an uncounted boot (exit 0)"
    else
        bad "autoreboot stays on an uncounted boot (exit 0)"
    fi
    printf 'AUTO_REBOOT=0\nREBOOT_GRACE=1\n' > "${GATE_TDIR}/off-gate.conf"
    if DXP4800_ALLOW_ENV=1 DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/off-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        ok "autoreboot stays with AUTO_REBOOT=0 (exit 0)"
    else
        bad "autoreboot stays with AUTO_REBOOT=0 (exit 0)"
    fi
    printf 'AUTO_REBOOT=1\nREBOOT_GRACE=1\n' > "${GATE_TDIR}/on-gate.conf"
    if DXP4800_ALLOW_ENV=1 DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/on-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot >/dev/null 2>&1; then
        bad "autoreboot with grace exits 1 (expected: PID1 would reboot)"
    else
        ok "autoreboot with grace exits 1 (PID1 reboots via FailureAction)"
    fi
    # Operator cancellation persists for the boot (alpha.16.11 field
    # fix, nas102): stopping the grace sleep plants the per-boot hold,
    # and a later start in the same boot exits 0 fast instead of
    # re-arming a fresh grace from under triage.
    printf 'AUTO_REBOOT=1\nREBOOT_GRACE=60\n' > "${GATE_TDIR}/cancel-gate.conf"
    "${SUDO_G[@]}" mkdir -p /run/dxp4800
    "${SUDO_G[@]}" chown "$(id -u)" /run/dxp4800
    rm -f /run/dxp4800/no-autoreboot
    DXP4800_ALLOW_ENV=1 DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/cancel-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot > "${GATE_TDIR}/cancel.log" 2>&1 &
    CANCEL_PID=$!
    sleep 2
    kill -TERM "${CANCEL_PID}" 2>/dev/null || true
    if wait "${CANCEL_PID}"; then
        ok "operator stop cancels the pending autoreboot (exit 0)"
    else
        bad "operator stop did not cancel the pending autoreboot"
    fi
    if [[ -f /run/dxp4800/no-autoreboot ]]; then
        ok "operator stop plants the per-boot hold (no re-arm this boot)"
    else
        bad "operator stop did not plant the per-boot hold (re-arm possible)"
    fi
    if grep -q "cancelled" "${GATE_TDIR}/cancel.log" \
        && grep -q "operator hold recorded" "${GATE_TDIR}/cancel.log"; then
        ok "operator cancellation is loud (cancel + hold recorded)"
    else
        bad "operator cancellation is not loud"
    fi
    # A later gate failure in the same boot must NOT re-arm: the second
    # start exits 0 immediately (bounded well under the 60s grace) with
    # the hold named loudly.
    CANCEL_START="${SECONDS}"
    if CANCEL2_OUT="$(DXP4800_ALLOW_ENV=1 DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/cancel-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 2>&1)"; then
        if (( SECONDS - CANCEL_START < 55 )) && grep -q "explicit hold" <<< "${CANCEL2_OUT}"; then
            ok "cancelled boot stays suppressed on a later gate failure (exit 0, no re-arm)"
        else
            bad "later start in a cancelled boot did not stay suppressed loudly"
        fi
    else
        bad "later start in a cancelled boot re-armed (exit 1)"
    fi
    # A blocked flag plant stays loud WITH its cause (forward-compat
    # first-failure lesson: a bare warning hid the errno). Revoking
    # write on the hold dir makes touch refuse for real — a directory
    # AT the flag path would NOT fail touch (it updates times fine) —
    # so block the directory itself. The warning must name the command
    # and rc, and the stop itself still exits 0. Permissions are
    # restored before asserting so a failure here cannot pollute the
    # adoption-hold cell below.
    rm -rf /run/dxp4800/no-autoreboot
    chmod 555 /run/dxp4800
    DXP4800_ALLOW_ENV=1 DXP4800_BOOT_GATE_CONF="${GATE_TDIR}/cancel-gate.conf" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot > "${GATE_TDIR}/cancel-fail.log" 2>&1 &
    CANCEL_FAIL_PID=$!
    sleep 2
    kill -TERM "${CANCEL_FAIL_PID}" 2>/dev/null || true
    if wait "${CANCEL_FAIL_PID}"; then
        ok "operator stop with a blocked flag path still cancels (exit 0)"
    else
        bad "operator stop with a blocked flag path did not cancel"
    fi
    chmod 755 /run/dxp4800
    if grep -q "touch rc=" "${GATE_TDIR}/cancel-fail.log"; then
        ok "blocked flag plant names its cause (touch rc + diagnostic)"
    else
        bad "blocked flag plant hid its cause"
    fi
    rm -rf /run/dxp4800/no-autoreboot
    # Adoption hold (third-round item 1): a degraded converge whose datasets
    # are held for approval fails the gate WITHOUT scheduling a reboot, and
    # plants the per-boot flag the autoreboot unit's ConditionPathExists
    # honors. /run/dxp4800 is pre-created writable (same privilege as the
    # /etc shadow above); the gate itself runs unprivileged, as in CI.
    HOLD_PERSIST="$(mktemp -d)"
    mkdir -p "${HOLD_PERSIST}/dxp4800-converge"
    printf '{"reason":"adoption holds"}\n' > "${HOLD_PERSIST}/dxp4800-converge/last-converge-degraded.json"
    printf '{"datasets":["tank/share"],"held":1}\n' > "${HOLD_PERSIST}/dxp4800-converge/datasets-held.json"
    "${SUDO_G[@]}" mkdir -p /run/dxp4800
    "${SUDO_G[@]}" chown "$(id -u)" /run/dxp4800
    rm -f /run/dxp4800/no-autoreboot
    if PATH="${GATE_TDIR}/bin:${PATH}" \
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${GATE_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${GATE_TDIR}" \
        DXP4800_CMDLINE="${GATE_TDIR}/cmdline" DXP4800_EFIVAR="${GATE_TDIR}/efivar" \
        DXP4800_PERSIST_MNT="${HOLD_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
        bad "gate run with adoption holds succeeded (expected fail, exit 1)"
    else
        ok "gate run with adoption holds fails (exit 1, no bless)"
    fi
    if [[ -f /run/dxp4800/no-autoreboot ]]; then
        ok "adoption hold plants the per-boot no-autoreboot flag"
    else
        bad "adoption hold did not plant the per-boot no-autoreboot flag"
    fi
    rm -f /run/dxp4800/no-autoreboot
    "${SUDO_G[@]}" rmdir /run/dxp4800 2>/dev/null || true
    if python3 -c "import json; r=[json.loads(l) for l in open('${HOLD_PERSIST}/dxp4800-boot-gate.jsonl')][-1]; assert r['result']=='fail' and not r['auto_reboot_scheduled'], r" 2>/dev/null; then
        ok "adoption-hold failure record schedules no reboot"
    else
        bad "adoption-hold failure record schedules a reboot (tries would burn)"
    fi
    rm -rf "${HOLD_PERSIST}"
    "${SUDO_G[@]}" rm -rf /etc/dxp4800/zfs-pools.conf /etc/dxp4800/boot-gate.conf
    trap - EXIT
    rm -rf "${GATE_TDIR}" "${GATE_PERSIST}"
fi

echo "== boot gate declared-mountpoint verification (alpha.15 item-2) =="
# The gate reads the effective state back: a declared mountpoint that
# is not a mountpoint fails (never a silent success), a mounted one
# passes, and there is NO "no pools" skip — a declared dataset with no
# pool is exactly the alpha.14 incident. /run/dxp4800 is shadowed via
# sudo (same privilege the pool-gate test needs); skipped without sudo.
if [[ "$(id -u)" -ne 0 ]] && ! command -v sudo >/dev/null 2>&1; then
    echo "skip - no sudo (mountpoint gate test needs a /run shadow)"
else
    MP_SUDO=()
    if [[ "$(id -u)" -ne 0 ]]; then MP_SUDO=(sudo); fi
    MP_TDIR="$(mktemp -d)"; MP_PERSIST="$(mktemp -d)"
    mp_shadow_cleanup() { "${MP_SUDO[@]}" rm -f /run/dxp4800/mountpoints; "${MP_SUDO[@]}" rmdir /run/dxp4800 2>/dev/null || true; }
    trap mp_shadow_cleanup EXIT
    mkdir -p "${MP_TDIR}/bin"
    # Single quotes are deliberate: these write stub scripts, so the
    # stubs' $1/$* stay literal until the stubs themselves run.
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nif [ "$1" = "list" ]; then echo "tank"; exit 0; fi\nexit 1\n' > "${MP_TDIR}/bin/zpool"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\ncase "$*" in */mnt/tank*) exit 1;; *) exit 0;; esac\n' > "${MP_TDIR}/bin/findmnt"
    printf '#!/bin/sh\nexit 0\n' > "${MP_TDIR}/bin/bless-stub"
    chmod +x "${MP_TDIR}/bin/"*
    printf 'root=LABEL=dxp4800-root rootflags=subvol=@slot-a ro' > "${MP_TDIR}/cmdline"
    touch "${MP_TDIR}/efivar"
    "${MP_SUDO[@]}" mkdir -p /run/dxp4800
    printf '/mnt/tank\n' | "${MP_SUDO[@]}" tee /run/dxp4800/mountpoints >/dev/null
    if PATH="${MP_TDIR}/bin:${PATH}" \
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${MP_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${MP_TDIR}" \
        DXP4800_CMDLINE="${MP_TDIR}/cmdline" DXP4800_EFIVAR="${MP_TDIR}/efivar" \
        DXP4800_DATASET_GATE_BIN="${PWD}/site-services/zfs/dataset-gate" \
        DXP4800_PERSIST_MNT="${MP_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
        bad "gate with an unmounted declared mountpoint succeeded (expected fail, exit 1)"
    else
        ok "gate with an unmounted declared mountpoint fails (exit 1)"
    fi
    if python3 -c "import json; r=json.load(open('${MP_PERSIST}/dxp4800-boot-gate.jsonl')); assert r['result']=='fail', r" 2>/dev/null; then
        ok "unmounted-mountpoint failure is recorded as a gate fail"
    else
        bad "unmounted-mountpoint failure record missing or wrong"
    fi
    printf '#!/bin/sh\nexit 0\n' > "${MP_TDIR}/bin/findmnt"
    chmod +x "${MP_TDIR}/bin/findmnt"
    rm -rf "${MP_PERSIST}"; MP_PERSIST="$(mktemp -d)"
    if PATH="${MP_TDIR}/bin:${PATH}" \
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${MP_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${MP_TDIR}" \
        DXP4800_CMDLINE="${MP_TDIR}/cmdline" DXP4800_EFIVAR="${MP_TDIR}/efivar" \
        DXP4800_DATASET_GATE_BIN="${PWD}/site-services/zfs/dataset-gate" \
        DXP4800_PERSIST_MNT="${MP_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
        ok "gate with a mounted declared mountpoint passes"
    else
        bad "gate with a mounted declared mountpoint failed (expected pass)"
    fi
    # No ZFS pools at all: a declared mountpoint that is not mounted must
    # still fail (the old "no pools -> skip" was the silent-success hole).
    printf '#!/bin/sh\nexit 1\n' > "${MP_TDIR}/bin/findmnt"
    chmod +x "${MP_TDIR}/bin/findmnt"
    printf '#!/bin/sh\nexit 0\n' > "${MP_TDIR}/bin/zpool"
    chmod +x "${MP_TDIR}/bin/zpool"
    rm -rf "${MP_PERSIST}"; MP_PERSIST="$(mktemp -d)"
    if PATH="${MP_TDIR}/bin:${PATH}" \
        DXP4800_ALLOW_ENV=1 DXP4800_BLESS_BIN="${MP_TDIR}/bin/bless-stub" DXP4800_EFI_MNT="${MP_TDIR}" \
        DXP4800_CMDLINE="${MP_TDIR}/cmdline" DXP4800_EFIVAR="${MP_TDIR}/efivar" \
        DXP4800_DATASET_GATE_BIN="${PWD}/site-services/zfs/dataset-gate" \
        DXP4800_PERSIST_MNT="${MP_PERSIST}" \
        ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete >/dev/null 2>&1; then
        bad "gate with no pools skipped a declared mountpoint (silent-success hole reopened)"
    else
        ok "gate with no pools still fails an unmounted declared mountpoint (no skip)"
    fi
    mp_shadow_cleanup
    trap - EXIT
    rm -rf "${MP_TDIR}" "${MP_PERSIST}"
fi

echo "== LED controller instantiate (alpha.15 item-4, no sudo needed) =="
# Fixture sysfs: the I801 adapter is found by name and the client is
# instantiated; without one the script skips quietly (QEMU); with LEDs
# already present it does nothing. A PRESENT adapter whose bind fails is
# loud (review-1 item-12): exit 1, never a silent stuck display.
LED_TDIR="$(mktemp -d)"
mkdir -p "${LED_TDIR}/sys/bus/i2c/devices/i2c-1" "${LED_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/name"
touch "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"
# The bind is asynchronous in production: simulate the LED class
# appearing after the write (background touch once new_device is fed).
(DXP4800_SYSFS="${LED_TDIR}/sys" ./site-services/led/led-instantiate >/tmp/led-ok.log 2>&1; echo "$?" > "${LED_TDIR}/rc") &
LED_PID=$!
for _ in $(seq 1 20); do
    grep -qx "led-ugreen 0x3a" "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device" 2>/dev/null && break
    sleep 0.2
done
for _led in power disk1 disk2 disk3 disk4; do
    printf 'x\n' > "${LED_TDIR}/sys/class/leds/${_led}"
done
wait "${LED_PID}"
if [[ "$(cat "${LED_TDIR}/rc")" == "0" ]] \
    && grep -qx "led-ugreen 0x3a" "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"; then
    ok "led-instantiate writes the client on the I801 adapter (alpha.15 item-4)"
else
    bad "led-instantiate missed the I801 adapter (got: $(cat "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device" 2>/dev/null))"
fi
# A write that produces no LED class is a silent stuck display unless it
# is loud (review2 item-6): exit non-zero even though the write succeeded.
LED_NODEV_TDIR="$(mktemp -d)"
mkdir -p "${LED_NODEV_TDIR}/sys/bus/i2c/devices/i2c-1" "${LED_NODEV_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_NODEV_TDIR}/sys/bus/i2c/devices/i2c-1/name"
touch "${LED_NODEV_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"
if DXP4800_SYSFS="${LED_NODEV_TDIR}/sys" ./site-services/led/led-instantiate >/tmp/led-nodev.log 2>&1; then
    bad "led-instantiate write-without-LED exited 0 (review2 item-6 requires loud)"
else
    ok "led-instantiate write-without-LED is loud (exit non-zero, review2 item-6)"
fi
rm -rf "${LED_NODEV_TDIR}"
# A present adapter with an unwritable new_device (a directory, so the
# write fails) must exit non-zero: the boot display being stuck is loud.
LED_FAIL_TDIR="$(mktemp -d)"
mkdir -p "${LED_FAIL_TDIR}/sys/bus/i2c/devices/i2c-1/new_device" "${LED_FAIL_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_FAIL_TDIR}/sys/bus/i2c/devices/i2c-1/name"
if DXP4800_SYSFS="${LED_FAIL_TDIR}/sys" ./site-services/led/led-instantiate >/tmp/led-fail.log 2>&1; then
    bad "led-instantiate bind failure exited 0 (review-1 item-12 requires loud)"
else
    ok "led-instantiate bind failure is loud (exit non-zero, review-1 item-12)"
fi
rm -rf "${LED_FAIL_TDIR}"
rm -rf "${LED_TDIR:?}/sys"
mkdir -p "${LED_TDIR}/sys/bus/i2c/devices/i2c-0" "${LED_TDIR}/sys/class/leds"
printf 'Synopsys DesignWare I2C adapter\n' > "${LED_TDIR}/sys/bus/i2c/devices/i2c-0/name"
if DXP4800_SYSFS="${LED_TDIR}/sys" ./site-services/led/led-instantiate >/dev/null 2>&1; then
    ok "led-instantiate skips quietly without an I801 adapter (alpha.15 item-4)"
else
    bad "led-instantiate failed without an adapter (must skip quietly)"
fi
rm -rf "${LED_TDIR:?}/sys"
mkdir -p "${LED_TDIR}/sys/bus/i2c/devices/i2c-1" "${LED_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/name"
for _led in power disk1 disk2 disk3 disk4; do
    printf 'x\n' > "${LED_TDIR}/sys/class/leds/${_led}"
done
if DXP4800_SYSFS="${LED_TDIR}/sys" ./site-services/led/led-instantiate >/dev/null 2>&1 \
    && [[ ! -e "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device" ]]; then
    ok "led-instantiate does nothing when the ugreen set already exists (alpha.15 item-4, NAS-53)"
else
    bad "led-instantiate touched the bus with the ugreen set present (must be a no-op)"
fi
# NAS-53: the real-machine shape (igc/input LEDs only, no ugreen nodes)
# must NOT count as "already present": instantiate proceeds to the
# sysfs write instead of exiting 0 before it.
rm -rf "${LED_TDIR:?}/sys"
mkdir -p "${LED_TDIR}/sys/bus/i2c/devices/i2c-1" "${LED_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/name"
touch "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"
printf 'x\n' > "${LED_TDIR}/sys/class/leds/igc-led"
printf 'x\n' > "${LED_TDIR}/sys/class/leds/input1::capslock"
(DXP4800_SYSFS="${LED_TDIR}/sys" ./site-services/led/led-instantiate >/tmp/led-igc.log 2>&1; echo "$?" > "${LED_TDIR}/rc-igc") &
LED_IGC_PID=$!
for _ in $(seq 1 20); do
    grep -qx "led-ugreen 0x3a" "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device" 2>/dev/null && break
    sleep 0.2
done
for _led in power disk1 disk2 disk3 disk4; do
    printf 'x\n' > "${LED_TDIR}/sys/class/leds/${_led}"
done
wait "${LED_IGC_PID}"
if [[ "$(cat "${LED_TDIR}/rc-igc")" == "0" ]] \
    && grep -qx "led-ugreen 0x3a" "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"; then
    ok "led-instantiate ignores non-ugreen LEDs and writes the client (NAS-53)"
else
    bad "led-instantiate skipped the write with only igc/input LEDs present (NAS-53: must instantiate)"
fi
# NAS-53 negative: a partial ugreen set (power only) is a loud failure,
# never a silent success.
rm -rf "${LED_TDIR:?}/sys"
mkdir -p "${LED_TDIR}/sys/bus/i2c/devices/i2c-1" "${LED_TDIR}/sys/class/leds"
printf 'SMBus I801 adapter at efa0\n' > "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/name"
touch "${LED_TDIR}/sys/bus/i2c/devices/i2c-1/new_device"
printf 'x\n' > "${LED_TDIR}/sys/class/leds/power"
if DXP4800_SYSFS="${LED_TDIR}/sys" ./site-services/led/led-instantiate >/tmp/led-partial.log 2>&1; then
    bad "led-instantiate exited 0 with a partial ugreen set (NAS-53 requires loud failure)"
else
    ok "led-instantiate fails loud on a partial ugreen set (NAS-53)"
fi
rm -rf "${LED_TDIR}"

echo "== LED event-driven display, no polling timer (NAS-87, no sudo needed) =="
# The 5-minute reconcile timer is abolished: no unit, no wants link, no
# allow-list entry. (Before the fix this cell fails: the unit exists.)
if [[ ! -e site-services/units/dxp4800-led.timer ]] \
    && [[ ! -e builder/mkosi.skeleton/etc/systemd/system/timers.target.wants/dxp4800-led.timer ]] \
    && ! grep -q "dxp4800-led.timer" builder/image-timers.allow; then
    ok "dxp4800-led.timer is abolished (unit, wants link, allow entry)"
else
    bad "dxp4800-led.timer still present (NAS-87 abolishes the polling timer)"
fi
# Every zedlet refreshes the display BEFORE the throttle check (an
# ordering property: the refresh must precede the exit-3 path).
_led_order_ok=1
for _z in site-services/notify/zedlets/*-dxp4800-notify.sh; do
    _ref_line="$(grep -n "dxp4800_led_refresh" "${_z}" | head -n 1 | cut -d: -f1)"
    _thr_line="$(grep -n "dxp4800_throttle_check" "${_z}" | head -n 1 | cut -d: -f1)"
    if [[ -z "${_ref_line}" || -z "${_thr_line}" || "${_ref_line}" -ge "${_thr_line}" ]]; then
        _led_order_ok=0
    fi
done
if (( _led_order_ok == 1 )); then
    ok "all zedlets refresh the display before the throttle check (NAS-87)"
else
    bad "a zedlet refreshes after (or never before) the throttle check (NAS-87)"
fi
# A throttled zed event still repaints: pre-mark the throttle so the
# checksum zedlet exits 3, with a stub policy recording the call.
ZED_FIX="$(mktemp -d)"
mkdir -p "${ZED_FIX}/throttle" "${ZED_FIX}/spool"
printf '#!/bin/sh\necho "policy-called" >> "%s/calls"\n' "${ZED_FIX}" > "${ZED_FIX}/led-policy"
chmod +x "${ZED_FIX}/led-policy"
_now="$(date -u +%s)"
printf '%s 4' "${_now}" > "${ZED_FIX}/throttle/tank-checksum"
if ZED_ZEDLET_DIR="site-services/notify/zedlets" \
    ZEVENT_POOL="tank" \
    DXP4800_THROTTLE_DIR="${ZED_FIX}/throttle" \
    DXP4800_SPOOL_DIR="${ZED_FIX}/spool" \
    DXP4800_LED_POLICY="${ZED_FIX}/led-policy" \
    DXP4800_NOTIFY_ENQUEUE="/bin/false" \
    DXP4800_NOTIFY_SOCKET="${ZED_FIX}/no.sock" \
    sh site-services/notify/zedlets/checksum-dxp4800-notify.sh >/dev/null 2>&1; then
    _zed_rc=0
else
    _zed_rc=$?
fi
if [[ "${_zed_rc}" == "3" && -f "${ZED_FIX}/calls" ]]; then
    ok "throttled zed event still refreshes the display (NAS-87)"
else
    bad "throttled zed event skipped the display refresh (rc=${_zed_rc}, NAS-87)"
fi
rm -rf "${ZED_FIX}"
# A SMART cache rewrite repaints the display: smart-collect calls the
# policy AFTER the atomic cache replace (an ordering property).
_mv_line="$(grep -n "mv \"\${TMP}\" \"\${CACHE_FILE}\"" site-services/smart/smart-collect | head -n 1 | cut -d: -f1)"
_hook_line="$(grep -n 'DXP4800_LED_POLICY' site-services/smart/smart-collect | head -n 1 | cut -d: -f1)"
if [[ -n "${_mv_line}" && -n "${_hook_line}" && "${_hook_line}" -gt "${_mv_line}" ]]; then
    ok "smart-collect refreshes the display after the cache rewrite (NAS-87)"
else
    bad "smart-collect has no display refresh after the cache rewrite (NAS-87)"
fi

echo "== boot gate degraded-generation verdict (alpha.14, no sudo needed) =="
# A boot with a declaration but no usable generation (early-config
# degraded: no network, no keys) must fail the gate instead of blessing
# an unmanageable slot. A boot-time converge that healed the generation
# already re-pointed the links (seen here as a valid current dir), so a
# healed boot passes; a fresh-install boot with no declaration yet is not
# a failure. No stubs: POOLS stay empty (no zfs-pools.conf), the boot is
# uncounted (nonexistent efivar), so the bless path never runs.
DEG_TDIR="$(mktemp -d)"
printf 'root=LABEL=dxp4800-root rootflags=subvol=@slot-a ro' > "${DEG_TDIR}/cmdline"
# Case 1: declaration present, system-persist empty -> gate fails.
mkdir -p "${DEG_TDIR}/p1/system-persist" "${DEG_TDIR}/p1/user-persist"
printf 'schema_version: 1\n' > "${DEG_TDIR}/p1/user-persist/site.yaml"
DEG_OUT="$(DXP4800_ALLOW_ENV=1 DXP4800_PERSIST_MNT="${DEG_TDIR}/p1" DXP4800_EFIVAR=/nonexistent-efivar \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "no usable system-persist generation" <<< "${DEG_OUT}"; then
    ok "degraded boot with a declaration fails the gate (no bless)"
else
    bad "degraded boot with a declaration must fail the gate (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
# Case 2: healed (valid current link + generation.json) -> gate passes.
mkdir -p "${DEG_TDIR}/p1/system-persist/gen-x"
printf '{"yaml_sha":"aaa"}\n' > "${DEG_TDIR}/p1/system-persist/gen-x/generation.json"
ln -s gen-x "${DEG_TDIR}/p1/system-persist/current"
DEG_OUT="$(DXP4800_ALLOW_ENV=1 DXP4800_PERSIST_MNT="${DEG_TDIR}/p1" DXP4800_EFIVAR=/nonexistent-efivar \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "^dxp4800-boot-complete: OK" <<< "${DEG_OUT}"; then
    ok "healed boot (valid generation) passes the gate"
else
    bad "healed boot must pass the gate (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
# Case 3: fresh install (no declaration, no generation) -> not a failure.
rm -rf "${DEG_TDIR}/p1/system-persist" "${DEG_TDIR}/p1/user-persist/site.yaml"
mkdir -p "${DEG_TDIR}/p1"
DEG_OUT="$(DXP4800_ALLOW_ENV=1 DXP4800_PERSIST_MNT="${DEG_TDIR}/p1" DXP4800_EFIVAR=/nonexistent-efivar \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "^dxp4800-boot-complete: OK" <<< "${DEG_OUT}"; then
    ok "fresh-install boot without a declaration still passes the gate"
else
    bad "fresh-install boot must not fail the gate (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
# Case 4: @persist-exists refinement (production mount failure vs test
# dir-persist). Stub findmnt (FSTYPE=btrfs for /, unmounted for /persist)
# and btrfs (lists @persist): a COUNTED boot must refuse to bless blind,
# an uncounted boot stays up loud. A stubbed `btrfs list` WITHOUT @persist
# (raw-image shape) must bless either way. No sudo, no mounts: the
# DXP4800_PERSIST_MNT override is deliberately ABSENT here (production
# /persist path) and findmnt/btrfs come from the stub bin.
PERSIST_FIX="${DEG_TDIR}/persist-fix"
mkdir -p "${PERSIST_FIX}/bin"
# shellcheck disable=SC2016 # single quotes deliberate: $a must stay literal in the generated stub
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = "FSTYPE" ] && has_fmt=1; [ "$a" = "/" ] && has_root=1; done\nif [ "$has_fmt" = 1 ] && [ "$has_root" = 1 ]; then echo btrfs; else exit 1; fi\n' > "${PERSIST_FIX}/bin/findmnt"
printf '#!/bin/sh\necho "ID 256 gen 1 top level 5 path @persist"\n' > "${PERSIST_FIX}/bin/btrfs"
chmod +x "${PERSIST_FIX}/bin/"*
printf 'root=LABEL=dxp4800-root rootflags=subvol=@slot-a ro' > "${DEG_TDIR}/cmdline"
touch "${DEG_TDIR}/efivar"
DEG_OUT="$(PATH="${PERSIST_FIX}/bin:${PATH}" DXP4800_ALLOW_ENV=1 \
    DXP4800_BLESS_BIN="${PERSIST_FIX}/bin/bless-stub" DXP4800_EFI_MNT="${PERSIST_FIX}" \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" DXP4800_EFIVAR="${DEG_TDIR}/efivar" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "refusing to bless blind on a counted boot" <<< "${DEG_OUT}"; then
    ok "counted boot with unmounted @persist refuses to bless blind"
else
    bad "counted boot with unmounted @persist must refuse to bless (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
DEG_OUT="$(PATH="${PERSIST_FIX}/bin:${PATH}" DXP4800_ALLOW_ENV=1 \
    DXP4800_BLESS_BIN="${PERSIST_FIX}/bin/bless-stub" DXP4800_EFI_MNT="${PERSIST_FIX}" \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" DXP4800_EFIVAR=/nonexistent-efivar \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "^dxp4800-boot-complete: OK" <<< "${DEG_OUT}"; then
    ok "uncounted boot with unmounted @persist stays up loud (no trial consumed)"
else
    bad "uncounted boot with unmounted @persist must stay up (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
printf '#!/bin/sh\nexit 0\n' > "${PERSIST_FIX}/bin/btrfs"
chmod +x "${PERSIST_FIX}/bin/btrfs"
DEG_OUT="$(PATH="${PERSIST_FIX}/bin:${PATH}" DXP4800_ALLOW_ENV=1 \
    DXP4800_BLESS_BIN="${PERSIST_FIX}/bin/bless-stub" DXP4800_EFI_MNT="${PERSIST_FIX}" \
    DXP4800_CMDLINE="${DEG_TDIR}/cmdline" DXP4800_EFIVAR="${DEG_TDIR}/efivar" \
    ./builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 2>&1 || true)"
if grep -q "dir-persist image; continuing" <<< "${DEG_OUT}"; then
    ok "raw image without @persist keeps dir-persist as the intended layout"
else
    bad "raw image without @persist must continue (got: $(head -n 3 <<< "${DEG_OUT}"))"
fi
rm -rf "${DEG_TDIR}"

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
    if grep -qE -- "$2" "$1"; then
        ok "$3"
    else
        bad "$3"
    fi
}
check_grep rust/dxp4800-site/src/generate/render.rs 'DropCapability=ALL' "quadlets drop the default capability set (review2 item-2)"
check_grep site-services/smart/smart-collect 'cap-drop ALL' "smart-collect drops defaults before adding declared caps (review2 item-2)"
check_grep site-services/borg/borg-backup 'cap-drop ALL' "borg-backup drops defaults (review2 item-2)"
check_grep site-services/smart/smart-collect 'CAPS-SYS_RAWIO SYS_ADMIN' "smart-collect fallback never resurrects an empty declaration (review3 item-5)"
# Review4 item-5: production cap sets are proven, not just declared.
# Cross-check the app declarations against the exact caps the smokes and
# collectors grant (drift fails closed here, not on hardware).
# Review5 item-4: all five apps are pinned (iscsi drop-all added; smart and
# borg collectors are compared to their declarations, not just listed).
if python3 - <<'PYEOF'
import re, sys
def caps(app):
    text = open(f"tools/tool-images/dxp4800-{app}.app.yaml").read()
    m = re.search(r"capabilities_max:\s*\[(.*?)\]", text, re.S)
    return sorted(c.strip() for c in m.group(1).split(",") if c.strip()) if m else None
def has(path, *needles):
    text = open(path).read()
    return all(n in text for n in needles)
problems = []
for app in ["iscsi", "samba", "smart", "borg", "ldap", "heimdal", "lego", "discovery", "versitygw", "notify-gmail", "notify-line"]:
    declared = caps(app)
    if declared is None:
        problems.append(f"{app}: no capabilities_max")
        continue
    if app == "iscsi":
        if not has("tools/build-tool-images.sh", "--cap-drop ALL --cap-add DAC_OVERRIDE --cap-add SYS_ADMIN"):
            problems.append("iscsi smoke caps != declaration (want drop-all + DAC_OVERRIDE SYS_ADMIN)")
        if declared != ["DAC_OVERRIDE", "SYS_ADMIN"]:
            problems.append(f"iscsi declaration drift: {declared}")
    if app == "samba":
        for c in declared:
            if f"--cap-add {c}" not in open("tools/build-tool-images.sh").read():
                problems.append(f"samba pod smoke lacks --cap-add {c}")
        if "--cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN" not in open("tools/build-tool-images.sh").read():
            problems.append("samba smoke lacks the production drop-all set")
    if app in ("ldap", "heimdal", "versitygw"):
        if declared != ["NET_BIND_SERVICE"]:
            problems.append(f"{app} declaration drift (want [NET_BIND_SERVICE], got {declared})")
        if not has("tools/build-tool-images.sh", f"--cap-drop ALL --cap-add NET_BIND_SERVICE"):
            problems.append(f"{app} smoke caps != declaration")
    if app == "versitygw":
        if not has("tools/build-tool-images.sh", '"versitygw"'):
            problems.append("versitygw has no smoke entry in the build script")
    if app == "smart":
        if declared != ["SYS_ADMIN", "SYS_RAWIO"]:
            problems.append(f"smart declaration drift: {declared}")
        if not has("site-services/smart/smart-collect", "cap-drop ALL", "CAPS-SYS_RAWIO SYS_ADMIN"):
            problems.append("smart-collect caps != declaration (want drop-all + SYS_RAWIO SYS_ADMIN fallback)")
    if app == "borg":
        if declared != []:
            problems.append(f"borg declaration drift (want empty, got {declared})")
        if not has("site-services/borg/borg-backup", "cap-drop ALL"):
            problems.append("borg-backup lacks drop-all")
        if "--cap-add" in open("site-services/borg/borg-backup").read():
            problems.append("borg-backup grants caps despite an empty declaration")
    if app == "lego":
        if declared != []:
            problems.append(f"lego declaration drift (want empty, got {declared})")
        if not has("tools/build-tool-images.sh", '"lego"'):
            problems.append("lego has no smoke entry in the build script")
        if "--cap-add" in open("tools/tool-images/dxp4800-lego.Containerfile").read().split("USER 1736")[0]:
            problems.append("lego Containerfile grants caps despite an empty declaration")
    if app in ("notify-gmail", "notify-line"):
        if declared != []:
            problems.append(f"{app} declaration drift (want empty, got {declared})")
        if not has("tools/build-tool-images.sh", app):
            problems.append(f"{app} has no smoke entry in the build script")
        if "--cap-add" in open(f"tools/tool-images/dxp4800-{app}.Containerfile").read():
            problems.append(f"{app} Containerfile grants caps despite an empty declaration")
if problems:
    print("cap drift:", "; ".join(problems))
    sys.exit(1)
print("production caps match declarations (all built apps incl notify channels)")
PYEOF
then
    ok "production cap sets match declarations (review4 item-5)"
else
    bad "production cap sets drift from declarations (review4 item-5)"
fi
echo "== heimdal dedicated uid + capsh isolation (review5 item-4) =="
# The Heimdal KDC runs as the dedicated uid 1735 (non-root) with NET_BIND_SERVICE
# only. Pin the declaration, the image USER, and the exact cap set, then
# execute the capsh isolation: the same privileged bind is denied without
# the cap and allowed with it (never a comment-only claim).
if grep -qE '^user: 1735$' tools/tool-images/dxp4800-heimdal.app.yaml; then
    ok "heimdal declaration runs as the dedicated uid 1735 (non-root)"
else
    bad "heimdal declaration user is not the dedicated 1735"
fi
if grep -qE '^\s*\[NET_BIND_SERVICE\]\s*$|capabilities_max: \[NET_BIND_SERVICE\]' tools/tool-images/dxp4800-heimdal.app.yaml; then
    ok "heimdal declaration grants only NET_BIND_SERVICE"
else
    bad "heimdal declaration capabilities_max drift (want [NET_BIND_SERVICE] only)"
fi
if grep -qE '^USER 1735$' tools/tool-images/dxp4800-heimdal.Containerfile; then
    ok "heimdal image runs as USER 1735 (non-root)"
else
    bad "heimdal Containerfile USER is not 1735"
fi
if grep -qE 'useradd.*-u 1735' tools/tool-images/dxp4800-heimdal.Containerfile; then
    ok "heimdal image creates the dedicated uid 1735"
else
    bad "heimdal Containerfile does not create uid 1735"
fi
if command -v capsh >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    BIND_PY='import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 791)); print("bound"); s.close()'
    if python3 -c "${BIND_PY}" >/dev/null 2>&1; then
        bad "unprivileged bind :88 unexpectedly succeeded (test env already privileged?)"
    else
        _bind_err="$(python3 -c "${BIND_PY}" 2>&1 || true)"
        if grep -qi "permission denied" <<<"${_bind_err}"; then
            ok "non-root without NET_BIND_SERVICE is denied :88 (isolation, need side)"
        else
            bad "bind :88 failed for an unexpected reason (want Permission denied)"
        fi
    fi
    if [[ "$(id -u)" == "0" ]]; then
        if capsh --drop=cap_net_bind_service --keep=0 -- -c "python3 -c '${BIND_PY}'" >/dev/null 2>&1; then
            bad "root without NET_BIND_SERVICE bound :88 (cap is not the gate?)"
        else
            _drop_err="$(capsh --drop=cap_net_bind_service --keep=0 -- -c "python3 -c '${BIND_PY}'" 2>&1 || true)"
            if grep -qi "permission denied" <<<"${_drop_err}"; then
                ok "root without NET_BIND_SERVICE is denied :88 (capsh isolation, cap is the gate)"
            else
                bad "root-without-cap bind failed unexpectedly (want Permission denied)"
            fi
        fi
    elif sudo -n true >/dev/null 2>&1; then
        if sudo capsh --drop=cap_net_bind_service --keep=0 -- -c "python3 -c '${BIND_PY}'" >/dev/null 2>&1; then
            bad "root without NET_BIND_SERVICE bound :88 (cap is not the gate?)"
        else
            _drop_err="$(sudo capsh --drop=cap_net_bind_service --keep=0 -- -c "python3 -c '${BIND_PY}'" 2>&1 || true)"
            if grep -qi "permission denied" <<<"${_drop_err}"; then
                ok "root without NET_BIND_SERVICE is denied :88 (capsh isolation, cap is the gate)"
            else
                bad "root-without-cap bind failed unexpectedly (want Permission denied)"
            fi
        fi
    else
        bad "capsh isolation needs root/sudo for the drop side (no silent skip)"
    fi
    # Sufficiency via file capabilities (no ambient-set semantics to
    # depend on): a private python3 copy carrying only
    # cap_net_bind_service binds :88 as the invoking non-root user.
    if command -v setcap >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
        PYCAP_DIR="$(mktemp -d)"
        cp "$(command -v python3)" "${PYCAP_DIR}/python3-cap"
        if sudo setcap cap_net_bind_service+ep "${PYCAP_DIR}/python3-cap" >/dev/null 2>&1 \
            && sudo -n -u "$(id -un)" "${PYCAP_DIR}/python3-cap" -c "${BIND_PY}" >/dev/null 2>&1; then
            ok "non-root with NET_BIND_SERVICE binds :88 (file-cap isolation, sufficiency side)"
        else
            bad "non-root with NET_BIND_SERVICE could not bind :88"
        fi
        rm -rf "${PYCAP_DIR}"
    else
        bad "setcap/sudo missing (heimdal isolation sufficiency must execute, not skip)"
    fi
else
    bad "capsh or python3 missing (heimdal isolation must execute, not skip)"
fi
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '\\"boot_id\\": ' "early-config gate records carry boot_id for per-boot degraded attribution (review2 item-6)"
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
if grep -qE 'require (ukify|objcopy) ' installer/install.sh; then
    bad "installer still pre-checks ukify/objcopy (item-5: host never rebuilds UKIs)"
else
    ok "installer no longer pre-checks ukify/objcopy (CI-built slot UKIs)"
fi
check_grep installer/install.sh 'require sha256sum coreutils' "installer pre-checks tarball tooling"
check_grep installer/install.sh '\-\-bitmap=none' "mdadm create is non-interactive (no bitmap prompt)"
check_grep installer/install.sh 'wiping stale signatures' "installer wipes stale signatures before mdadm create"
check_grep installer/install.sh 'mdadm --stop' "installer stops stale auto-assembled arrays"
check_grep installer/install.sh 'trap cleanup EXIT' "installer cleans up mounts and arrays on failure"
check_grep installer/install.sh 'CREATED_MD=1' "installer tracks the array it created"
check_grep installer/install.sh 'FAILED=0' "installer arms the trap only on failure"
check_grep installer/install.sh 'mkfs\.btrfs -f' "installer re-formats btrfs without prompting"
check_grep updater/update.sh 'require btrfs btrfs-progs' "updater pre-checks btrfs with package hint"
check_grep updater/update.sh 'require_ci ukify systemd-ukify' "updater gates CI-only ukify behind require_ci (never an image prerequisite)"
check_grep updater/update.sh 'require_ci objcopy binutils' "updater gates CI-only objcopy behind require_ci (never an image prerequisite)"
check_grep rust/dxp4800-tools/src/bin/check_image_prereqs.rs 'require_ci' "prereq checker documents the CI-only require exemption"
check_grep updater/update.sh 'emit-slot-ukis' "updater offers the CI slot-UKI emission mode (alpha.15 item-5)"
check_grep updater/update.sh 'MOUNTPOINT_DIRS:-\}' "updater declares the skeleton key (env-honoring default, review 15 item-4)"
check_grep updater/update.sh 'is not an absolute path' "updater rejects relative skeleton dirs"
check_grep updater/update.sh "contains '\.\.'" "updater rejects '..' in skeleton dirs"
check_grep updater/update.sh "must not list '/' itself" "updater rejects '/' as a skeleton dir"
check_grep updater/update.sh 'create skeleton mountpoint dirs' "updater dry-run lists skeleton dirs"
check_grep updater/update.sh 'ensure_skeleton_dirs' "updater creates skeleton dirs in the real run"
check_grep config/update.conf.example 'MOUNTPOINT_DIRS=""' "config example documents the skeleton key"
check_grep config/update.conf.example 'NETWORK_DIR=""' "config example documents the site network dir key"
check_grep config/update.conf.example 'TIMEZONE=""' "config example documents the timezone key"
check_grep config/update.conf.example 'lexically first match' "config example explains the site-file precedence over 20-igc"
check_grep updater/update.sh 'NETWORK_DIR:-\}' "updater declares the network dir key (env-honoring default, review 15 item-4)"
check_grep updater/update.sh 'TIMEZONE:-\}' "updater declares the timezone key (env-honoring default, review 15 item-4)"
check_grep updater/update.sh 'parse_site_network' "updater validates the site network identity fail-closed"
check_grep updater/update.sh 'is not a plain zoneinfo name' "updater refuses a non-plain TIMEZONE"
check_grep updater/update.sh 'holds no .network files' "updater refuses an empty NETWORK_DIR"
check_grep updater/update.sh 'seed_slot_hostid' "updater seeds @persist/hostid from the running slot"
check_grep updater/update.sh 'never overwritten' "updater never overwrites @persist/hostid"
check_grep updater/update.sh 'DXP4800_HOSTID_SRC' "updater seeding is hermetic-testable (test hook)"
check_grep updater/update.sh 'direct absolute symlink' "updater seeds the slot localtime as a direct symlink (topmount rewrite canonical)"
check_grep rust/dxp4800-site/src/converge.rs 'fails BEFORE the generation swap' "converger validates the zone before swapping the generation (item-4, typo never pollutes current)"
check_grep rust/dxp4800-site/tests/converge.rs 'current must stay on the good generation' "invalid-TZ negative test proves current stays on the good generation (item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'write_back_base_pin_surgery' "pin write-back test proves comment-preserving idempotent surgery (alpha.15 item-7)"
check_grep rust/dxp4800-site/tests/converge.rs 'base_pin_written_back_on_deploy' "deploy test proves the verified pin is written back (alpha.15 item-7)"
check_grep rust/dxp4800-site/tests/converge.rs 'persist_dirs_clamped_invisible' "converge test proves persist roots clamp to 0700 (alpha.15 item-7)"
check_grep rust/dxp4800-queue/tests/queue.rs 'dedup_folded_counts_survive_restart_and_enqueue_retries_same_id' "same-id enqueue retry loop proof present (alpha.15 item-6)"
check_grep tests/early-config-fixture.sh 'persist-perms' "fixture proves persist roots clamp to 0700 on boot (alpha.15 item-7)"
check_grep tests/qemu-gitops-test.sh "timedatectl show -p Timezone" "gitops test proves timedatectl reports the declared zone after boot and heal"
check_grep updater/update.sh 'content-match fallback' "updater documents why no bind/content-match is used (v257 single-readlink proof)"
check_grep tests/qemu-deployed-slot-test.sh "cmp -s /etc/localtime" "deployed-slot test proves the timezone file bytes without a generation"
check_grep tests/qemu-deployed-slot-test.sh "timedatectl show -p Timezone" "deployed-slot test proves timedatectl reports the declared zone"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'FAILED to fix effective timezone' "early-config reports a TZ rewrite failure loudly instead of silently"
check_grep rust/dxp4800-site/src/converge.rs 'effective timezone fixed' "converger rewrites the effective timezone live (topmount on read-only slots)"
check_grep rust/dxp4800-site/src/converge.rs 'tz_rewrite_via_topmount' "converger rewrites TZ through a private top-level mount (no / remount, item-1)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'flag re-asserted' "topmount rewrite re-asserts the flag on failure exits (item-1, finally-equivalent)"
check_grep rust/dxp4800-site/src/converge.rs 'Item-2 loud direct failure' "non-fixture direct rewrite failure is loud (item-2, no silent success)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_ensure_slot_ro' "converger verifies the ro flag on every run even when the zone is correct (item-1)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_btrfs_root' "converger distinguishes btrfs roots from fixture/non-slot roots (review 5, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'not detectable' "undetectable slot on btrfs fails loud before touching anything (review 5, item-1)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_direct_rewrite' "direct rewrite is a shared helper with loud-vs-note decided by hook (review 5)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_nudge_consumers' "quiet TZ repairs nudge timedated/timers exactly like the normal path (review 5)"
check_grep rust/dxp4800-site/src/converge.rs 'to_string_lossy\(\) != want_link' "already-correct requires the symlink chain, never bytes alone (review 5, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'DXP4800_CMDLINE' "cmdline source is a fixture-only hook (production reads /proc/cmdline)"
check_grep rust/dxp4800-site/tests/converge.rs 'undetectable_slot_on_btrfs_fails_loud' "undetectable-slot negative test proves loud fail with host untouched (review 5, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'slot_flag_cleared_heals_on_nochange' "flag-cleared no-change test proves heal-or-loud (review 5, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'direct_rewrite_helper_loud_and_quiet' "direct-helper unit test proves loud-vs-note (review 5)"
check_grep rust/dxp4800-site/tests/converge.rs 'regular_file_with_correct_bytes_still_repairs' "regular-file correct-bytes test proves chain repair (review 5, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'quiet_tz_repair_nudges_timedated' "quiet-repair test proves the timedated nudge (review 5)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'subvolid=5' "top-level rewrite mounts subvolid=5 (flag toggle without touching /)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_slot_subvol' "slot detection parses the UKI rootflags (topmount gate)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'cached zone until restarted' "converger documents the load-bearing timedated restart (nudge is required)"
check_grep rust/dxp4800-site/src/converge.rs 'unknown zone' "unknown timezone fails closed with refuse+notify (item-2, no stale-zone success)"
check_grep rust/dxp4800-site/tests/converge.rs 'unknown_timezone_fails_closed' "invalid-TZ negative test proves fail-closed (item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'toggle healed' "early-config re-asserts the ro flag every boot (power-cut toggle heals, item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'flag re-asserted after failure' "early-config re-asserts the flag on topmount failure exits (item-1, finally-equivalent)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'FAILED to restore slot ro flag' "early-config verifies remount rcs and mount-ro on heal (item-3, no fake restored)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'slot ro flag restore FAILED' "failed heals stay gate-visible as degraded (item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'ALWAYS-ON' "heal runs outside the timezone block on every boot (review 5, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'treating unknown as loud' "unreadable flag leans loud, never a silent skip (review 5, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'verify_rc' "heal verifies the flag read-back rc (review 5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'readlink.*etc_link.*want_link' "early-config already-check requires the symlink chain (review 5, item-3)"
check_grep tests/early-config-fixture.sh 'ro-heal-unknown' "fixture proves unknown flag leans loud (review 5, item-2)"
check_grep tests/early-config-fixture.sh 'mirror-limping' "fixture proves a limping mirror records degraded (alpha.15 item-1)"
check_grep tests/early-config-fixture.sh 'mirror-unreadable' "fixture proves unknown mirror state leans loud (alpha.15 item-1)"
check_grep tests/early-config-fixture.sh 'mirror-healthy' "fixture proves an assembled mirror stays non-degraded (alpha.15 item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'Some devices missing' "early-config probes the limping mirror (alpha.15 item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'MISSING|Some devices missing' "early-config matches the shipped MISSING-row format too (alpha.15 item-1)"
check_grep tests/early-config-fixture.sh 'mirror-limping-row' "fixture proves the MISSING-row format records degraded (alpha.15 item-1)"
check_grep rust/dxp4800-gate/src/lib.rs 'root mirror limping' "gate-watch names the limping-mirror story (alpha.15 item-1)"
check_grep tests/gate-watch-fixture.sh 'mirror-story' "fixture proves the mirror story mails the mirror subject (alpha.15 item-1)"
check_grep tests/early-config-fixture.sh 'ro-heal-nogen' "fixture proves heal runs with no generation (review 5, item-2)"
check_grep tests/early-config-fixture.sh 'ro-heal-regular' "fixture proves regular-file correct-bytes repair (review 5, item-3)"
check_grep tests/early-config-fixture.sh 'rw_rc=1' "fixture proves remount-rc failure is loud (review 5)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_root_fs' "root detection is tri-state, unknown never reads as not-btrfs (review 6, item-2)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'tz_proc_mounts_field' "converger falls back to /proc/mounts when findmnt is blind (review 6, item-2)"
check_grep rust/dxp4800-site/src/converge.rs 'undetectable .findmnt \+ /proc/mounts failed.' "an undetectable root fails loud like an undetectable slot (review 6, item-2)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'PathBuf::from\("/proc/cmdline"\)' "cmdline hook is gated by ALLOW_ENV, production always reads the real cmdline (review 6, item-7)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_umount_tree' "topmount unmount is verified with retry plus lazy plus residue check (review 6, item-6)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'residual rw topmount' "a residual rw topmount fails loud, never a noted warning (review 6, item-6)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'direct rewrite read-back mismatch' "direct rewrite verifies the chain after writing (review 6, item-5)"
check_grep rust/dxp4800-site/src/converge.rs 'refusing a ' "undetectable/unknown root refuses a possibly-writable success receipt (review 6, item-2)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'effective zone read-back' "nudge verifies the effective zone through timedatectl, stale-or-empty is loud (review 6, item-4)"
check_grep rust/dxp4800-site/src/converge.rs 'DXP4800_TIMEDATECTL_BIN' "timedatectl is a test-gated hook like systemctl (review 6, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'root_fs_tristate_findmnt_outage_is_unknown' "unit test proves the tri-state root detector (review 6, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'cmdline_hook_ignored_without_allow_env' "unit test proves the cmdline hook is inert without ALLOW_ENV (review 6, item-7)"
check_grep rust/dxp4800-site/tests/converge.rs 'garbage_flag_answer_heals_never_trusts' "unit test proves garbage flag answers heal, never ride as already-ro (review 6, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'direct_rewrite_directory_fails_loud' "unit test proves a directory never counts as fixed (review 6, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'nudge_rejects_stale_zone_display' "unit test proves a stale timedated display fails loud (review 6, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'nudge_rejects_failed_restart' "unit test proves an unchecked try-restart rc fails loud (review 6, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'umount_residual_is_loud' "unit test proves a residual topmount is loud (review 6, item-6)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '_tz_root_fstype' "early-config detects the root fs dual-source, unknown leans loud (review 6, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'unexpected answer' "early-config treats garbage flag answers as unknown loud (review 6, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '_tz_failed' "early-config TZ failures stay gate-visible, not serial-only (review 6, item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'not the declared symlink chain' "early-config verifies the direct rewrite chain after writing (review 6, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'topmount residual' "early-config fails the rewrite loud on umount residue (review 6, item-6)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'DXP4800_ALLOW_ENV:.*DXP4800_CMDLINE' "early-config gates the cmdline hook by ALLOW_ENV (review 6, item-7)"
check_grep tests/early-config-fixture.sh 'tz-dir' "fixture proves a directory never counts as fixed (review 6, item-5)"
check_grep tests/early-config-fixture.sh 'ro-garbage' "fixture proves garbage flag answers lean loud (review 6, item-2)"
check_grep tests/early-config-fixture.sh 'tz-invalid' "fixture proves invalid TZ stays gate-visible (review 6, item-3)"
check_grep tests/early-config-fixture.sh 'root-unknown' "fixture proves an undetectable root fs leans loud (review 6, item-2)"
check_grep rust/dxp4800-gate/src/lib.rs 'degraded_mailed_to' "gate-watch preserves pre-degraded FAILs with a mailed marker (review 6, item-7)"
check_grep rust/dxp4800-gate/src/lib.rs 'fn rescue_plan' "gate-watch plans the rescue around pre-degraded FAILs (review 6, item-7)"
check_grep tests/gate-watch-fixture.sh 'pre-fail' "gate-watch fixture pins pre-degraded FAIL preservation (review 6, item-7)"
check_grep .github/workflows/ci.yml 'List tarball contents once' "build lists the tarball once for all content proofs (review 6, item-8)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'hook nudge best-effort' "hook-run nudge stays best-effort, the verified bar is real-host only (review 6, item-4)"
check_grep tests/qemu-gitops-test.sh 'DXP4800_ETC_LOCALTIME' "host converge never touches the runner clock (hermetic hook)"
check_grep tests/qemu-gitops-9a-test.sh 'DXP4800_ETC_LOCALTIME' "9a host converge never touches the runner clock (hermetic hook)"
check_grep tests/qemu-gitops-9b-test.sh 'DXP4800_ETC_LOCALTIME' "9b host converge never touches the runner clock (hermetic hook)"
check_grep tests/qemu-gitops-9c-test.sh 'DXP4800_ETC_LOCALTIME' "9c host converge never touches the runner clock (hermetic hook)"
echo "== review 7 (2026-12-12): blocker rmtree, silent cells, per-state bar =="
# Blocker: the private topmount dir is removed rmdir-only after the
# umount proof — recursive removal on a residual mount would descend
# into the still-mounted rw topmount and delete live slot data.
if CLEANUP_BODY="$(sed -n '/pub fn tz_cleanup_mp/,/^}/p' rust/dxp4800-site/src/converge.rs)" \
    && grep -q "remove_dir_all" <<< "${CLEANUP_BODY}"; then
    bad "converger still rmtree()s a private topmount dir (blocker: residual data loss)"
else
    ok "converger never rmtree()s a private topmount dir (rmdir-only blocker fix)"
fi
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_cleanup_mp' "cleanup helper removes the mountpoint only when provably unmounted (review 7 blocker)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'flag clear failed rc=' "flag-clear failure unmounts before returning loud (review 7 blocker)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'live symlink read-back mismatch' "topmount rewrite verifies the live host clock chain, not just the top view (review 7, item-5)"
# Remount axis: the slot TZ path must never invoke `mount -o remount`
# (the / mount table stays untouched — the only "remount" strings in the
# port are receipt/note prose about the lost ro flag, never a mount
# argument, so this is a literal grep for a remount argv).
if grep -q '"remount"' rust/dxp4800-site/src/converge.rs; then
    bad "topmount rewrite touches a remount (the / mount table must stay untouched)"
else
    ok "topmount rewrite never remounts / (remount axis of the failure-mode table)"
fi
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_quiet_display_verify' "link-already-correct runs verify the timedated display too (review 7, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'stale zone display on quiet path' "a stale display on the quiet path fails loud (review 7, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'service probe spawn failed' "a probe that cannot spawn fails loud instead of a no-change success (review 7, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'timer probe spawn failed' "a timer probe that cannot spawn fails loud (review 7, item-3)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'Some\(3\) \| Some\(4\)' "only rc 3/4 timer probes skip, any other rc is loud (review 7, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'DXP4800_PROC_MOUNTS' "mounts fallback is an ALLOW_ENV-gated hook so stub detectors agree (review 7, item-5)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'if primary != fallback' "disagreeing root detectors read as unknown, never a confident other (review 7, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'root_fs_disagreeing_detectors_is_unknown' "unit test proves detector disagreement is unknown (review 7, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'cleanup_mp_never_descends_into_residual' "unit test proves cleanup never descends into a residual mount (review 7 blocker)"
check_grep rust/dxp4800-site/tests/converge.rs 'quiet_display_verify_stale_empty_and_spawn' "unit test proves the quiet display bar: stale/empty/spawn-fail loud, hook skips (review 7, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'nudge_timer_probe_unexpected_rc_is_loud' "unit test proves unexpected timer probe rcs fail loud (review 7, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'topmount_flag_clear_failure_unmounts_and_fails_loud' "unit test proves flag-clear failure unmounts and fails loud with the host clock untouched (review 7 blocker)"
check_grep rust/dxp4800-site/tests/converge.rs 'topmount_mount_failure_fails_loud' "unit test proves a topmount mount failure fails loud with no unmount owed (review 7, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'topmount_link_failure_fails_loud' "unit test proves a topmount link failure heals, unmounts, and fails loud (review 7, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'fast_path_probe_spawn_failure_is_loud' "unit test proves unknown probe state fails loud, never a quiet no-change (review 7, item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'MOUNTS_FILE' "early-config reads the mounts table through the ALLOW_ENV-gated hook (review 7, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'disagreeing' "early-config treats disagreeing detectors as unknown (review 7, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'ETC_OVERRIDE' "early-config gates the clock path by ALLOW_ENV, production always repairs /etc/localtime (review 7, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'btrfs tool missing' "early-config leans loud when the heal tool is missing on btrfs/unknown roots (review 7, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'timezone record missing' "early-config treats a missing generation timezone record as corruption, gate-visible (review 7, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'UNVERIFIABLE' "early-config treats an unreadable mounts table as unverifiable loud, never gone (review 7, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'DXP4800_ALLOW_ENV' "boot-complete gates every test hook by ALLOW_ENV (review 7, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'DXP4800_ALLOW_ENV' "autoreboot gates every test hook by ALLOW_ENV (review 7, item-5)"
check_grep tests/early-config-fixture.sh 'no-btrfs-tool' "fixture proves a missing heal tool leans loud with the tool axis (review 7, item-2)"
check_grep tests/early-config-fixture.sh 'tz-missing' "fixture proves a missing timezone record is gate-visible degraded (review 7, item-2)"
check_grep tests/early-config-fixture.sh 'topmount-residual' "fixture proves an early residual topmount is loud (review 7, item-4)"
check_grep tests/early-config-fixture.sh 'topmount-unverifiable' "fixture proves an unverifiable early umount is loud (review 7, item-2)"
check_grep tests/early-config-fixture.sh 'detector-disagree' "fixture proves disagreeing detectors read as unknown loud (review 7, item-5)"
echo "== review 8 (2026-12-13): normal display, spawn umount, timer state, table truth =="
check_grep rust/dxp4800-site/src/converge/base.rs 'stale zone display on normal path' "normal-path link-ok runs verify the timedated display too (review 8, item-1)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'unmounted after spawn failure' "every post-mount spawn failure unmounts before returning loud (review 8, item-2)"
check_grep rust/dxp4800-site/src/converge.rs 'TZ_REZONE_PENDING_FILE' "a pending timer re-zone marker forces retry on link-ok runs (review 8, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'pending timer re-zone' "link-ok runs retry a pending timer re-zone instead of a quiet success (review 8, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'let lone = if' "a lone non-btrfs detector with the other blind is unknown, never other (review 8, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'normal_path_stale_display_fails_loud_real_run' "real run proves the normal-path stale display fails loud, flag first (review 9, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'topmount_spawn_failure_still_unmounts' "unit test proves a post-mount spawn failure still unmounts (review 8, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'pending_rezone_forces_nudge_on_link_ok' "unit test proves a pending re-zone forces the nudge and clears (review 8, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'single_detector_lie_is_unknown' "unit test proves a single-detector lie is unknown loud (review 8, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'timer_probe_rc4_skips' "unit test pins rc-4 skip directly, not via grep only (review 8, minor)"
check_grep tests/early-config-fixture.sh 'tz-heal-composed' "fixture proves heal+TZ failures compose in one degraded record (review 8, item-4)"
check_grep tests/early-config-fixture.sh 'lone-other' "fixture proves a lone non-btrfs detector is unknown loud (review 8, item-5)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'refusing to nest' "early-config refuses a directory link path before nesting (review 8, item-5)"
echo "== review 9 (2026-12-13): nudge targets, pending failure paths, residual scan, root opts, run-level proofs =="
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_rezone_targets' "re-zone targets are a computed wall-clock set, not a handwritten list (review 9, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'zfs-snapshot-hourly.timer' "static wall-clock timers (snapshot/monthly/led) join the re-zone set (review 9, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'OnBootSec/OnUnitActiveSec only' "monotonic-only timers are excluded from re-zone by decision with reason (review 9, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_rezone_pending' "pending read is existence-based: corrupt/null/unreadable still retries (review 9, item-2)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'pending record unwritable' "an unwritable pending record fails the nudge loud (review 9, item-2)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_residual_topmounts' "success scans for residual private topmounts before the receipt (review 9, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'residual private topmount' "a residual topmount fails the success receipt loud (review 9, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'unmounted after spawn failure' "ensure-ro keeps the umount verdict on post-mount spawn failure (review 9, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_root_mount_ro' "the / mount options are read back, not just the btrfs flag (review 9, item-4)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'root mount / is' "a writable / under ro=true fails loud (EBUSY/lost remount,ro, review 9, item-4)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_live_link_ok' "the live link read-back is a behaviorally pinned helper (review 9, minor-6)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'refusing to create a nested link' "the direct rewrite refuses a directory link path before nesting (review 9, minor-6)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_targets_match_wants_entities' "unit test pins the nudge set to generated + static OnCalendar + skeleton wants entities (review 9, item-1; review 10, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_is_existence_based' "unit test proves corrupt/null/unreadable markers retry (review 9, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_write_failure_is_loud' "unit test proves an unwritable pending record is loud (review 9, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'pending_forces_nudge_quiet_real_run' "real run proves pending forces the quiet nudge incl. static timers (review 9, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'pending_failure_retained_and_retried_real_run' "real run proves nudge failure retains the marker and retry clears it (review 9, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'slot_flag_true_but_root_rw_fails_loud_real_run' "real run proves a writable / under ro=true is loud (review 9, item-4 EBUSY cell)"
check_grep rust/dxp4800-site/tests/converge.rs 'residual_topmount_blocks_success' "test proves a residual topmount blocks both success paths (review 9, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'ensure_ro_spawn_failure_keeps_umount_verdict' "test proves ensure-ro keeps the umount verdict on spawn failure (review 9, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'root_mount_ro_reads_dual_detectors' "unit test proves the /-opts dual-detector bar incl. unknown (review 9, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'live_symlink_mismatch_is_loud_direct' "live read-back is a behavioral negative, not a source pin (review 9, minor-6)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'to read / mount options' "early-config verifies / mount options on the already-ro path too (review 9, item-4)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'remount,ro lost' "early-config names the lost remount,ro on a writable / (review 9, item-4)"
check_grep tests/early-config-fixture.sh 'flagtrue-mountrw' "fixture proves flag-true + mount-rw is FAILED degraded (review 9, item-4)"
check_grep tests/early-config-fixture.sh 'ro-heal-ro-rc' "fixture proves the remount,ro single-failure cell names its rc (review 9, minor-6)"
check_grep tests/early-config-fixture.sh 'nested link' "fixture asserts no nested link pollutes a directory path (review 9, minor-6)"
echo "== review 10 (2026-12-13): wants discovery, deployer residue, dual opts, source agreement, minors =="
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_wants_timer_names' "nudge discovers enabled timers from wants entities across system roots (review 10, item-1; review 11, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'wants_extra' "re-zone targets merge the runtime wants discovery (review 10, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'TZ_DISTRO_WALLCLOCK_KNOWN' "distro timers are inventoried with carrier reasons (review 10, item-1; review 11, item-1)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'base\.starts_with\(p\)' "the residual scan matches our named prefixes anywhere but never flags unrelated top-level mounts (review 10, item-2)"
check_grep rust/dxp4800-site/src/converge.rs 'update-slot-top-' "the deployer topmount joins the residual scan by named prefix (review 10, item-2)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'empty [(]residue unverifiable' "an empty mounts table never reads as clean (review 10, item-5)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'fn tz_norm_dev' "device detectors are normalized before agreement (review 10, item-4)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'dev_find != dev_proc' "converge refuses on disagreeing SOURCE detectors (review 10, item-4)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'symlink_metadata\(&path\)' "the pending marker reads via lstat so a dangling symlink still retries (review 10, item-5)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'marker removal failed' "a pending-marker removal failure is loud (review 10, item-5)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'pending record unwritable' "the pending write fsyncs loudly, data and dir (review 10, item-5)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'self-healed' "a directory marker is self-healed (review 10, item-5)"
check_grep updater/update.sh 'update-slot-top-' "the deployer topmount is named for the residual scan (review 10, item-2)"
check_grep updater/update.sh 'verify_top_umount' "the deployer verifies its topmount umount loudly (review 10, item-2)"
check_grep updater/update.sh 'still mounted after umount' "a residual deployer topmount fails the deploy (review 10, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'mount detectors disagree' "early-config dual-sources / mount options, mismatch is degraded (review 10, item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'root device detectors disagree' "early-config refuses on disagreeing SOURCE detectors (review 10, item-4)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'detectors-disagree' "early-config heal verify treats opts disagreement as unknown (review 10, item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'LAST' "stacked mounts read the last / entry as effective (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'wants_discovery_lists_enabled_timers' "unit test proves wants discovery lists enabled timers, missing dirs read empty (review 10, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'slot_source_mismatch_is_unknown' "unit test proves a SOURCE disagreement is unknown with normalization (review 10, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'proc_mounts_last_match_wins' "unit test proves stacked mounts read last-match (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'residual_scan_generalized' "unit test proves deployer-prefix, unrelated-basename and empty-table scan bars (review 10, items 2+5)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_lstat_dangling' "unit test proves a dangling marker still retries (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_clear_removal_failure_is_loud' "unit test proves marker removal failure is loud (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_clear_dir_self_heal' "unit test proves a directory marker self-heals (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_write_fsync_failure_is_loud' "unit test proves pending-write fsync failure is loud (review 10, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'wants_discovery_merges_into_nudge_real_run' "real run proves wants discovery merges an unlisted timer into the nudge (review 10, item-1)"
check_grep tests/early-config-fixture.sh 'opts-disagree' "fixture proves mount-opts disagreement is FAILED degraded (review 10, item-3)"
check_grep tests/early-config-fixture.sh 'source-disagree' "fixture proves root-device disagreement refuses loudly (review 10, item-4)"
check_grep tests/early-config-fixture.sh 'heal-verify-disagree' "fixture proves heal-verify opts disagreement is FAILED degraded (review 10, item-3)"
check_grep tests/early-config-fixture.sh 'agree-dev' "fixture proves agreeing detectors mount with one device (review 11, item-2)"
check_grep tests/early-config-fixture.sh 'empty-table-umount' "fixture proves an empty mounts table makes umount UNVERIFIABLE (review 11, item-4)"
check_grep tests/early-config-fixture.sh 'noroot-table-umount' "fixture proves a root-less mounts table makes umount UNVERIFIABLE (review 12, item-5)"
check_grep tests/early-config-fixture.sh 'ro_rc=0' "remount,rw failure is a single cell (ro restore succeeds, review 11 minor-5)"
echo "== review 13 (2026-12-13): full unit-path roots, monotonic entity proof, early-specific assert =="
check_grep rust/dxp4800-site/src/converge.rs 'generator.early' "system roots cover generator.early (review 13, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'system.control' "system roots cover system.control (review 13, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'transient' "system roots cover transient (review 13, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'system.attached' "system roots cover attached (review 13, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'generator.late' "system roots cover generator.late (review 13, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'out of scope by design' "code states the unit-directive scope limit (review 13, item-1)"
check_grep builder/mkosi.conf 'out of scope' "mkosi.conf states the unit-directive scope limit (review 13, item-1)"
check_grep builder/mkosi.finalize 'generator.early' "the build gate scans generator.early (review 13, item-1)"
check_grep builder/mkosi.finalize 'system.control' "the build gate scans system.control (review 13, item-1)"
check_grep builder/mkosi.finalize 'generator.late' "the build gate scans generator.late (review 13, item-1)"
check_grep builder/mkosi.finalize 'is not a directory' "the build gate fails a regular-file enablement path loudly (review 13, item-3)"
check_grep builder/mkosi.finalize 'dangling symlink' "the build gate fails dangling drop-in symlinks loudly (review 13, item-3)"
check_grep builder/mkosi.finalize 'is enabled but has no unit file' "the build gate fails an enabled monotonic timer with no unit file (review 13, item-2)"
check_grep builder/mkosi.finalize 'is a directory at' "the build gate fails a directory shadowing a monotonic unit (review 13, item-2)"
check_grep builder/mkosi.finalize 'enabled as an alias' "the build gate fails a wants-alias monotonic enablement (review 13, item-2)"
check_grep tests/qemu-gitops-test.sh 'dxp4800-early-config: fixed effective timezone to Asia/Tokyo via topmount' "gitops boot asserts the early-specific topmount line (review 13, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'generator.late' "unit test pins the full unit-path roots (review 13, item-1)"
echo "== review 14 (2026-12-13): outside-path alias, pending-before-scan, gate hardening =="
check_grep builder/mkosi.finalize 'outside-search-path alias' "the build gate fails a same-basename outside-search-path monotonic alias (review 14, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'BEFORE the enablement scan' "the nudge writes pending before scanning enablement (review 14, item-2)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'scan failure stays' "hook branch is decided before the scan (review 14, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'nudge_wants_unreadable_leaves_pending_for_retry' "unit test proves a failed scan leaves pending for retry (review 14, item-2)"
check_grep builder/mkosi.finalize 'dangling symlink [(]or unreadable[)]' "the build gate fails a dangling drop-in-dir symlink loudly (review 14, item-3)"
check_grep builder/mkosi.finalize 'never a traceback' "the build gate shapes non-UTF-8 failures (review 14, item-3)"
check_grep builder/mkosi.finalize 'dangling enablement' "the build gate fails a dangling classified static timer (review 14, item-3)"
check_grep rust/dxp4800-site/src/converge.rs '"/lib/systemd/system"' "system roots list the /lib compat alias explicitly (review 14, item-3)"
echo "== review 15 (2026-12-13): type-wide/prefix drop-ins, pending-before-rewrite, static supervision, env deploy =="
check_grep builder/mkosi.finalize 'dropin_dirs_for' "the build gate scans type-wide and prefix drop-ins (review 15, item-1)"
check_grep builder/mkosi.finalize 'timer.d' "the build gate covers the type-wide timer.d drop-ins (review 15, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'tz_dropin_dirs_for' "the runtime expands drop-in dirs beyond unit.d (review 15, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'tz_wallclockified_monotonic' "the runtime re-arms wall-clock-ified monotonic timers (review 15, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'wallclockified_monotonic_via_typewide_and_prefix' "unit test proves type-wide and prefix drop-in re-inclusion (review 15, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'recorded before TZ repair' "pending is recorded before the link rewrite (review 15, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'pending_write_failure_from_stale_link_real_run' "real-run test proves pending-before-rewrite from a stale link (addendum16, item-3)"
check_grep rust/dxp4800-site/src/converge.rs 'expected\.extend\(TZ_STATIC_WALLCLOCK_TIMERS' "drift guard probes static timers (review 15, item-3)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'static timer.*not active' "the nudge fails loud on inactive static timers (review 15, item-3)"
check_grep rust/dxp4800-site/src/converge/base.rs 'is masked' "masked timers fail loud instead of riding silently (review 15, item-3)"
check_grep builder/mkosi.finalize 'is masked at' "the build gate fails masked static timers (review 15, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'static_inactive_and_masked_are_loud' "unit test proves inactive/masked static timers fail loud (review 15, item-3)"
check_grep updater/update.sh 'POOLS:-' "the deployer respects environment variables (review 15, item-4)"
check_grep updater/update.sh 'seal read-back mismatch' "the deployer reads the seal back (review 15, minor)"
check_grep updater/update.sh 'bake read-back mismatch' "the deployer reads the timezone bake back (review 15, minor)"
check_grep rust/dxp4800-site/src/converge/base.rs '"TIMEZONE"\.to_string' "converge passes TIMEZONE to the deployer (review 15, item-4)"
check_grep rust/dxp4800-site/src/converge.rs 'no realpath dedupe' "runtime documents the set-merge dedupe (review 15, minor)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'refusing to move through it' "pending dir heal refuses mounts (addendum16, item-3)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'refusing to clear through it' "pending clear refuses mounts (addendum16, minor)"
check_grep rust/dxp4800-site/src/converge/base.rs '"runtime unit sync"' "a failed runtime unit sync fails loud (review 15, minor)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '--generation-dir' "early-config accepts an explicit candidate generation before current flips"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator '--generation-dir' "site generator stages an explicit candidate generation before current flips"
check_grep rust/dxp4800-site/src/converge/base.rs '"--generation-dir"' "converge passes the candidate generation to runtime sync/replay (fourth review)"
check_grep tests/early-config-fixture.sh 'stage-only replay applied candidate hostname' "fixture proves candidate generation staging without flipping current"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'requires --stage-dir' "transition replay never queues app starts before lifecycle probes (fourth review)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator 'site-transition-generation' "generator resolves live transition candidate on systemd daemon-reload"
check_grep rust/dxp4800-site/src/converge/base.rs 'site-transition-generation' "converge publishes boot/pid/start-bound transition marker"
check_grep tests/early-config-fixture.sh 'marker-stale: dead marker must not redirect' "fixture proves live transition marker and stale-marker rejection"
check_grep tests/early-config-fixture.sh 'sni-quadlet-path: .pod never staged' "fixture proves the SNI pod quadlet stages to the manager (alpha.16.16 Unit not found)"
check_grep tests/early-config-fixture.sh 'start order is not pod-first' "fixture proves SNI proxy units start pod-first after daemon-reload readback"
check_grep tests/early-config-fixture.sh 'half-staged pod read as present' "fixture proves a half-staged SNI pod fails loud with no member start"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'quadlets/\*.pod' "boot replay queues the SNI proxy pod unit, not only .container members (alpha.16.17 late persist)"
check_grep rust/dxp4800-site/src/generate.rs 'PodName={pod}' "SNI pod quadlet pins an explicit PodName (alpha.16.18 pod-id missing)"
check_grep rust/dxp4800-site/src/generate.rs 'Requires={pod}-pod.service' "SNI members Require the pod (no start against a failed create)"
if grep -q 'DXP4800_GENERATION_DIR' builder/mkosi.skeleton/usr/libexec/dxp4800/early-config builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator rust/dxp4800-site/src/converge/base.rs tests/early-config-fixture.sh; then
    bad "candidate generation must use an explicit argument, never a production env override"
else
    ok "candidate generation is an explicit argument (no production env override)"
fi
echo "== addendum16 (2026-12-13): no discovery shortcut, continuations, evac heal, static normal path, mask resolution, HOSTNAME =="
check_grep rust/dxp4800-site/src/generate/contracts.rs 'fn declaration_timer_units' "guard and startup share one timer list (addendum16, minor)"
if grep -rnwE 'smart|iscsi|borg|samba|kdc|versitygw|ldap|heimdal|lego|discovery' rust/dxp4800-site/src; then
    bad "site engine still knows an app name (contract separation violated)"
else
    ok "site engine contains no app name (fully contract-driven)"
fi
check_grep rust/dxp4800-site/src/converge/tz.rs 'refusing to delete unknown' "clear path refuses non-empty marker dirs (addendum16, minor)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'unevacuable' "dir heal evacuates before replacing (addendum16, item-3)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'evac restore failed' "a failed replace restores the evacuated dir (addendum16, item-3)"
check_grep rust/dxp4800-site/src/converge/base.rs 'runtime unit sync unavailable' "a missing generator fails loud (addendum16, minor)"
check_grep rust/dxp4800-site/src/converge/base.rs 'skipped in fixture' "the fixture generator skip is visible (addendum16, minor)"
check_grep rust/dxp4800-site/src/converge/base.rs 'DXP4800_SITE_HOSTNAME' "converge passes the declared hostname explicitly (review-1 item-10)"
check_grep updater/update.sh 'HOSTNAME="\$\{DXP4800_SITE_HOSTNAME:-\}"' "the deployer adopts the declared hostname, never ambient HOSTNAME (review-1 item-10)"
echo "== boot gate declared-mountpoint pins (alpha.15 item-2) =="
check_grep site-services/zfs/dataset-gate 'declared dataset/mountpoint failure' "gate fails unmounted declared datasets/mountpoints (review-1 item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'dataset-gate' "boot-complete delegates to the declared-dataset gate (review-1 item-2)"
if grep -q 'no ZFS pools present, skipping' builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete; then
    bad "boot gate still skips declared mountpoints when no pool is present"
else
    ok "no pool-present mountpoint skip remains (alpha.14 hole closed)"
fi
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'GEN_DIR}/mountpoints' "early-config replays declared mountpoints (alpha.15 item-2)"
check_grep tests/qemu-degraded-root-test.sh 'qemu-dataset-rw-probe' "degraded-root test proves datasets mount and read-write (alpha.15 item-2)"
check_grep tests/qemu-degraded-root-test.sh 'boot_emergency' "degraded-root test proves unmanned emergency reboot (alpha.15 item-1)"
check_grep tests/qemu-degraded-root-test.sh 'gate-watch --dry-run' "degraded-root test proves the degraded mail decision on lungs (alpha.15 item-1)"
check_grep tests/qemu-degraded-root-test.sh 'qemut2-dryrun-cursor' "degraded-root dry-run uses an isolated cursor (the in-guest service advances the real one)"
check_grep tests/qemu-degraded-root-test.sh 'zpool import' "degraded-root test proves tank completes on a lung boot (alpha.15 item-1)"
check_grep tests/qemu-degraded-root-test.sh 'zpool create -f -m /mnt/tank' "degraded-root tank create converges the mountpoint (slot root is read-only)"
check_grep tests/qemu-degraded-root-test.sh 'gen-qemut2' "degraded-root test stages a system-persist generation (the mirror probe only runs converged)"
check_grep tests/qemu-degraded-root-test.sh 'root mirror limping' "degraded-root test asserts the mirror probe signature (never a vacuous degraded bit)"
check_grep tests/qemu-degraded-root-test.sh 'rearm_counted' "degraded-root test re-arms both ESP members (bless + loader decrement disarm the shared entries)"
check_grep tests/qemu-degraded-root-test.sh 'ls_esp' "degraded-root test lists ESP contents (counting ground truth per boot)"
check_grep tests/qemu-degraded-root-test.sh 'manual fallback \(counted boot blessed\)' "degraded-root test accepts either bless path (LABEL race mounts either member ESP)"
check_grep tests/qemu-degraded-root-test.sh 'UNMANNED_NEEDLE' "degraded-root test watches the drop-in echo (execution proof, not prompt absence)"
check_grep tests/qemu-degraded-root-test.sh 'systemd-analyze verify emergency.service' "degraded-root test verifies the drop-in parses on the booted system"
check_grep tests/qemu-degraded-root-test.sh 'systemd.unit=emergency.target' "degraded-root debug isolates initrd drop-in loading from the timeout path"
check_grep tests/qemu-degraded-root-test.sh 'debug-timeout-path' "degraded-root timeout path is debug-logged (drop-in skip reason, not just the hang)"
check_grep tests/qemu-degraded-root-test.sh 'systemd.log_level=debug' "degraded-root timeout debug records manager drop-in handling"
check_grep tests/qemu-degraded-root-test.sh 'SLOT_A_BASE' "debug UKIs share one cmdline base (update.sh slot_cmdline stays canonical)"
check_grep builder/mkosi.finalize 'fold_continuations' "the gate folds continued OnCalendar lines (addendum16, item-2)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'tz_fold_continuations' "the runtime folds continued OnCalendar lines (addendum16, item-2)"
check_grep builder/mkosi.finalize 'realpath\(p\) == "/dev/null"' "the gate resolves masks instead of string-matching (addendum16, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'dropin_dirs_template_prefix' "unit test proves template-prefix drop-in coverage (addendum16, minor)"
check_grep rust/dxp4800-site/tests/converge.rs 'changed_path_masked_static_fails_loud_real_run' "real run proves a changed-path masked static fails loud (addendum16, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'fast_path_masked_active_timer_drifts_loud_real_run' "real run proves masked-active trips repair then fails loud (addendum16, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_write_replace_failure_restores_dir' "failure injection proves the evac restore (addendum16, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'base_deploy_passes_declared_env_to_updater' "unit test proves the converge-to-updater env (addendum16, item-6)"
echo "== review 12 (2026-12-13): monotonic schedule proof, enablement roots, topmount success, root-entry bar =="
check_grep rust/dxp4800-site/src/converge.rs 'WANTS_SUFFIXES' "enablement scan covers .wants and .requires (review 12, item-2)"
check_grep rust/dxp4800-site/src/converge.rs '/run/systemd/generator' "system roots cover the systemd generator output (review 12, item-2)"
check_grep rust/dxp4800-site/src/converge.rs '/usr/local/lib/systemd/system' "system roots cover the local vendor path (review 12, item-2)"
check_grep rust/dxp4800-site/src/converge.rs 'generator links into /run/systemd/system' "code describes the site generator path accurately (review 12, item-2)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'has no / entry' "umount and residual proofs require the / root entry (review 12, item-5)"
check_grep builder/mkosi.finalize 'dropin_has_oncalendar' "the build gate verifies monotonic drop-ins carry no schedule (review 12, item-1)"
check_grep builder/mkosi.finalize 'monotonic-classified.*OnCalendar' "the build gate fails monotonic units that gain a wall-clock schedule (review 12, item-1)"
check_grep builder/mkosi.finalize 'run/systemd/generator' "the build gate scans the generator output (review 12, item-2)"
check_grep builder/mkosi.finalize 'usr/local/lib/systemd/system' "the build gate scans the local vendor path (review 12, item-2)"
check_grep builder/mkosi.finalize '".requires"' "the build gate scans .requires enablement (review 12, item-2)"
check_grep builder/mkosi.finalize 'without a unit file in the image' "the build gate fails dangling enablement loudly (review 12, item-5)"
check_grep builder/mkosi.finalize 'monotonic timer[(]s[)] enabled in the image without a' "the build gate fails unclassified monotonic loudly (review 12, item-5)"
check_grep builder/mkosi.conf 'preset-all' "mkosi.conf documents the preset-all + skeleton dual source (review 12, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'umount_tree_garbage_without_root_is_unverifiable' "unit test proves a root-less table is unverifiable (review 12, item-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'sockets.target.requires' "unit test proves .requires discovery (review 12, item-2)"
check_grep rust/dxp4800-site/tests/converge.rs 'body must stay monotonic' "unit test verifies the monotonic body carries no schedule (review 12, item-1)"
check_grep tests/qemu-gitops-test.sh 'via topmount' "gitops boot proves the early topmount success branch on a bake mismatch (review 12, item-3)"
check_grep tests/qemu-gitops-test.sh 'canonical absolute symlink' "gitops boot proves the live link is the canonical chain (review 12, item-3)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'has no / entry' "early umount requires the / root entry (review 12, item-5)"
check_grep updater/update.sh 'has no / entry' "the deployer requires the / root entry (review 12, item-5)"
echo "== review 11 (2026-12-13): nudge inventory, early dev concat, dir-marker write heal, empty-table umount =="
check_grep rust/dxp4800-site/src/converge.rs 'TZ_DISTRO_WALLCLOCK_TARGETS' "distro wall-clock timers are re-zone targets (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'TZ_TIMER_CARRIERS' "every inventoried timer maps to its carrier package (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'TZ_SKELETON_FETCH_DEFAULT' "the skeleton fetch default is classified (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'WANTS_SYSTEM_ROOTS' "wants discovery scans every .wants dir under the system roots (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge.rs 'mdmonitor.service.wants' "the scan covers non-timers targets like mdmonitor.service.wants (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'fn tz_scan_wants_dir' "wants-dir reads fail loud except ENOENT (review 11, minor-5)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'enablement root .* unreadable' "enablement-root reads fail loud except ENOENT (review 11, minor-5)"
check_grep rust/dxp4800-site/src/converge.rs 'preset-all' "preset-all runs at build and the inventory accounts for it (review 11, item-1)"
check_grep rust/dxp4800-site/src/converge/tz.rs 'dir marker unevacuable' "a directory marker self-heals on the pending-write side (review 11, item-3)"
check_grep rust/dxp4800-site/src/converge/tz/mounts.rs 'no entries parsed' "an empty mounts table never reads as clean (review 11, item-4)"
check_grep builder/mkosi.finalize 'image-timers.allow' "the build gate pins the allow file (review 11, item-1)"
check_grep builder/image-timers.allow 'fstrim.timer: distro-target' "the allow file classifies distro targets (review 11, item-1)"
check_grep builder/mkosi.finalize 'unclassified' "the build gate fails on unclassified enabled wall-clock timers (review 11, item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '_dev_find:-' "early topmount picks one detector side, never concatenates (review 11, item-2)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'mounts table empty' "early umount treats an empty mounts table as UNVERIFIABLE (review 11, item-4)"
check_grep updater/update.sh 'no entries parsed' "the deployer treats an empty mounts table as UNVERIFIABLE (review 11, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'wants_discovery_unreadable_is_loud' "unit test proves unreadable wants reads are loud (review 11, minor-5)"
check_grep rust/dxp4800-site/tests/converge.rs 'rezone_pending_write_dir_self_heal' "unit test proves the pending write heals a directory marker (review 11, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'umount_tree_empty_table_is_unverifiable' "unit test proves umount over an empty table is unverifiable (review 11, item-4)"
check_grep rust/dxp4800-site/tests/converge.rs 'dir_marker_self_heals_real_run' "real run proves a planted directory marker heals to nudge success (review 11, item-3)"
check_grep rust/dxp4800-site/tests/converge.rs 'mdcheck_start.timer' "unit test pins the mdadm check timers as nudge targets (review 11, item-1)"
check_grep rust/dxp4800-site/tests/converge.rs 'zfs-scrub-weekly@tank.timer' "unit test proves per-pool template instances ride the discovery (review 11, item-1)"
check_grep rust/dxp4800-gate/src/lib.rs 'rescue_degraded' "gate-watch mails the degraded story without advancing past pending fails (9a PB-6 structural)"
check_grep rust/dxp4800-gate/src/lib.rs 'advance=true moves the cursor to the end' "rescue advances the cursor past degraded records only (rollback mail preserved)"
check_grep tests/gate-watch-fixture.sh 'GATE-WATCH-FIXTURE FAIL' "gate-watch fixture pins rescue + hold + sender-death contract"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'boot slot state' "early-config records the boot mount+flag baseline (TZ mount-state evidence)"
check_grep tests/early-config-fixture.sh 'ro-heal' "early-config fixture proves ro self-heal on the already path (item-1)"
check_grep tests/qemu-gitops-test.sh 'btrfs ro flag still cleared' "gitops TZ round-trip asserts verified ro restore (mount + btrfs flag, item-1)"
check_grep rust/dxp4800-site/src/converge/base.rs 'Boot-completeness replay' "converger replays early-config into /run after swapping the generation (healed boots are reachable)"
check_grep rust/dxp4800-site/src/converge.rs 'DXP4800_EARLY_CONFIG_BIN' "early-config replay target is a test-only hook (production path fixed)"
check_grep rust/dxp4800-site/src/schema/sections.rs 'deprecated' "schema accepts deprecated root refs for the B-1 transition (no merge-order window)"
check_grep rust/dxp4800-site/src/converge.rs '_resolve_data_ref' "converger falls back between zfs/ and root data refs (B-1)"
check_grep site-services/zfs/datasets-apply 'fall back to root' "datasets-apply falls back to root when zfs/ is absent (B-1)"
check_grep site-services/snapshot/snapshot 'fall back' "snapshot falls back to root when zfs/ is absent (B-1)"
check_grep rust/dxp4800-site/src/converge.rs 'phase 0: runtime materialization FIRST' "converge materializes the generation before base/pull (M-1 recovery order)"
check_grep rust/dxp4800-site/src/converge/base.rs 'restart networkd' "converge restarts networkd before any fetch (M-1)"
check_grep tests/qemu-gitops-test.sh 'network-required pull' "gitops scenario 8 proves a network-required pull (M-1, no state shortcut)"
check_grep tests/qemu-gitops-test.sh 'path unit is STOPPED' "gitops scenario 8 stops the path unit before staging (no pre-reboot pull route)"
check_grep tests/qemu-gitops-test.sh 'podman.log baselined' "gitops scenario 8 baselines podman.log (no cumulative-grep false pass)"
check_grep tests/qemu-gitops-test.sh 'stub-pull refused' "gitops stub pull is order-conditional (fails pre-network, M-1 order proof)"
check_grep rust/dxp4800-site/tests/converge.rs 'phase_zero_order_network_before' "converge order unit proves swap+replay+networkd before base/pull (M-1 fetch half)"
check_grep rust/dxp4800-site/tests/converge.rs 'networkd restart must precede base fetch' "converge order unit asserts the fetch position too (fetch-before-phase-0 regresses loud, item-3)"
check_grep tests/qemu-gitops-9c-test.sh 'slot-specific trial panic' "gitops-9c shard proves slot-specific panic falls back with no hand repair (M-2 unattended)"
check_grep tests/qemu-gitops-9c-test.sh 'trial counter exhausted on the ESP' "gitops-9c shard proves the trial counter exhausted on the ESP (item-4)"
check_grep tests/qemu-gitops-9c-test.sh 'rejected-base.json' "gitops-9c shard proves the consumed trial recorded rejected, not pending (item-4)"
check_grep tests/qemu-gitops-9c-test.sh 'GATE-9C-NEW' "gitops-9c shard proves fallback gate-OK beyond the baseline (item-4)"
check_grep rust/dxp4800-site/src/converge/base.rs 'canonical is the generation' "TZ canonical is the generation via topmount rewrite (M-3 revised, no base redeploy)"
check_grep docs/site-yaml.md 'canonical in the generation' "docs state the generation-canonical TZ spec (M-3 revised)"
check_grep docs/site-yaml.md 'UNPROVEN kind' "docs states the semantically-wrong-but-valid kind as unproven (item-5, operator judgment)"
check_grep tests/qemu-gitops-9a-test.sh 'cannot break the declaration in-guest' "9a shard break steps are guarded with FAIL lines (M-4)"
check_grep tests/qemu-gitops-9b-test.sh 'cannot break the declaration in-guest' "9b shard break steps are guarded with FAIL lines (M-4)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'generation.json' "gate proves a real generation via generation.json (not a bare dir)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'no @persist subvolume exists' "gate tells dir-persist images apart from a failed persist mount (@persist existence)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'refusing to bless blind on a counted boot' "gate refuses to bless blind on a counted boot whose @persist mount failed"
check_grep tests/qemu-gitops-9a-test.sh 'FROZEN-OUTBOX' "9a shard dumps frozen outbox subjects (format-visible, no silent grep)"
check_grep tests/qemu-gitops-9a-test.sh 'frozen invalid receipt proves the boot-4 converge failure was notified' "9a shard proves converge-notify arrival on the frozen disk (no flush race)"
check_grep tests/qemu-gitops-9a-test.sh 'INVALID-RECEIPT-NEW' "9a shard proves the invalid receipt is new beyond baseline (unflushable record)"
check_grep tests/qemu-gitops-9b-test.sh 'FROZEN-GATE-OK' "9b shard frozen gate proves counted fails + degraded passes (corroboration)"
check_grep tests/qemu-gitops-9b-test.sh 'slot-b' "9b shard stages the trial on slot-b via a real base deploy"
check_grep tests/qemu-gitops-9b-test.sh 'trial counter exhausted' "9b shard proves tries consumed via the frozen exhausted counter"
check_grep tests/qemu-gitops-9b-test.sh 'INVALID-RECEIPT-NEW' "9b shard proves arrivals by receipt baseline diff (never flushed)"
check_grep tests/qemu-gitops-test.sh 'capture_receipt_baseline' "gitops test captures receipt baselines before actions (baseline-diff selection)"
for _rcpt_test in tests/qemu-gitops-test.sh tests/qemu-gitops-9a-test.sh \
        tests/qemu-gitops-9b-test.sh tests/qemu-gitops-9c-test.sh; do
    if grep -qE 'wait_receipt_count|fs\[-1\]|conv\[-1\]|invalid\[-1\]|RC_BEFORE=.*receipt_count|RC_RESTORE=.*receipt_count|RC_RECOVER=.*receipt_count|RC9C_BEFORE' "${_rcpt_test}"; then
        bad "${_rcpt_test} still selects receipts by filename-last/count wait"
    else
        ok "${_rcpt_test} selects receipts by baseline diff only"
    fi
done
check_grep rust/dxp4800-site/tests/converge.rs 'newest_receipt_path' "Rust fixture receipt selection is mtime-ordered (same-second pid order cannot flake)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'generation.json' "early-config resolves only generations carrying generation.json"
check_grep rust/dxp4800-site/src/converge.rs 'fresh-install idle' "converge idles quietly with no declaration and no generation (fresh-install)"
check_grep rust/dxp4800-site/src/converge/base.rs 'declaration changed during converge' "converge re-checks the declaration SHA at the end (no missed change)"
check_grep rust/dxp4800-site/src/generate/safe_env.rs 'env_remove\("SOPS_AGE_KEY"\)' "sops decryptor never inherits a parent SOPS_AGE_KEY"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'env -u SOPS_AGE_KEY' "degraded decrypt strips the parent SOPS_AGE_KEY (fixed file only)"
check_grep rust/dxp4800-site/src/generate/safe_env.rs 'bundled' "sops lookup prefers the bundled binary (supply chain)"
check_grep rust/dxp4800-site/src/converge/base.rs 'timer started:' "converge starts timers loudly (no silent half-dark site)"
check_grep rust/dxp4800-site/src/converge.rs 'timer drift repair' "no-change converge repairs inactive timers (no quiet drift)"
check_grep rust/dxp4800-site/src/converge/base.rs 'stopping prune' "prune stops when usage is unreadable (never drains everything)"
check_grep docs/app-image-contract.md 'does not fail closed when the target exists' "docs correct the secrets_ref binding rationale (decrypt succeeds cross-envelope)"
check_grep rust/dxp4800-site/tests/converge.rs 'ref_transition_root_to_zfs' "transition test proves root->zfs/ migration in one flow (B-1)"
check_grep updater/update.sh 'etc/systemd/network' "updater installs site network files into the slot"
check_grep updater/update.sh '^HOSTNAME="\$\{DXP4800_SITE_HOSTNAME:-\}"$' "updater adopts only the dedicated declared-hostname variable (review-1 item-10)"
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
check_grep tests/qemu-gitops-test.sh 'REAL converge/generate/early-boot code' "gitops test drives production code paths (no stubs in the boot path)"
check_grep tests/qemu-gitops-test.sh 'ALL GITOPS QEMU SCENARIOS PASSED' "gitops test proves all nine scenarios"
check_grep .github/workflows/ci.yml 'qemu-gitops-test' "ci runs the GitOps QEMU loop test"
check_grep .github/workflows/ci.yml 'needs: \[build, detect\]' "gitops test job gates on the OS build plus detect (NAS-8)"
check_grep .github/workflows/ci.yml 'qemu-degraded-root-test' "ci runs the single-lung root QEMU test (alpha.15 item-1)"
check_grep tests/qemu-degraded-root-test.sh 'Some devices missing' "degraded-root test reads the limping mirror in either row format (MISSING row or banner)"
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
check_grep docs/install.md 'never rebuilding' "install docs explain the CI-built slot UKIs (alpha.15 item-5)"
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
# NAS-20: dpkg-db-backup.timer must never fire on the appliance. The unit
# file is masked (manual starts fail too) and a preset rule drops the
# vendor enablement at preset-all time, so the built tree carries no
# enablement and the timer stays a probe-safe distro-target (finalize
# proves the absence; the classification itself is unchanged).
if [[ -L builder/mkosi.skeleton/etc/systemd/system/dpkg-db-backup.timer ]] \
    && [[ "$(readlink builder/mkosi.skeleton/etc/systemd/system/dpkg-db-backup.timer)" == "/dev/null" ]]; then
    ok "skeleton masks dpkg-db-backup.timer (NAS-20: no dpkg database backup on the appliance)"
else
    bad "skeleton masks dpkg-db-backup.timer (NAS-20: no dpkg database backup on the appliance)"
fi
check_grep builder/mkosi.skeleton/etc/systemd/system-preset/10-dxp4800-timers.preset 'disable dpkg-db-backup.timer' "preset drops the dpkg-db-backup vendor enablement at preset-all (NAS-20)"
check_grep builder/mkosi.postinst 'dpkg-db-backup.timer' "postinst drops the dpkg-db-backup enablement symlink regardless of preset timing (NAS-20)"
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
check_grep .github/workflows/ci.yml 'localtime Asia/Tokyo' "ci slot-apply proves the timezone file on the deployed bytes"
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
check_grep .github/workflows/ci.yml 'usr/libexec/dxp4800/dxp4800-json' "ci asserts the compiled JSON helper ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/libexec/dxp4800/site/dxp4800-site-converge' "ci asserts the compiled converger ships in the tarball"
check_grep .github/workflows/ci.yml 'usr/bin/tar' "ci proves tar ships in the tarball (helper snapshot unpack)"
check_grep .github/workflows/ci.yml 'expect openssl' "ci expects openssl in the image manifest (helper dep)"
check_grep builder/mkosi.conf '^[[:space:]]+hdparm,$' "mkosi ships hdparm (HPA handling on the host)"
check_grep builder/mkosi.conf '^[[:space:]]+gdisk,$' "mkosi ships gdisk (sgdisk for the GPT fix-up)"
check_grep builder/mkosi.conf '^[[:space:]]+parted,$' "mkosi ships parted (partprobe after HPA changes)"
check_grep builder/mkosi.conf '^[[:space:]]+zfs-zed,$' "mkosi ships zfs-zed (host ZED for the site zedlets)"
check_grep builder/mkosi.conf 'Provides: zfs-modules' "mkosi documents the zfs-modules stub (zfs-dkms must not enter)"
check_grep builder/zfs-modules-stub/DEBIAN/control 'Provides: zfs-modules' "stub provides the virtual zfs-modules name"
check_grep builder/build.sh 'dpkg-deb --root-owner-group -b' "build.sh assembles the stubs with dpkg-deb (host essential)"
check_grep builder/build.sh 'mkosi.packages' "build.sh stages the stub into mkosi.packages (auto-consumed by mkosi)"
check_grep .gitignore 'mkosi.packages' "generated stub package is gitignored (never committed)"
check_grep docs/build.md 'dxp4800-zfs-modules' "build docs explain the stub"
check_grep .github/workflows/ci.yml 'thin host verified' "ci asserts ukify/objcopy absent from the image (alpha.15 item-5)"
# Thin-host toolchain ban: the compiler/dkms/headers must live in
# BuildPackages only (for mkosi.build), never in the runtime Packages
# section. ukify/objcopy joined the ban (alpha.15 item-5: the host never
# rebuilds UKIs). Everything else that compiles, builds modules, or
# packages stays out. Section-aware and comment-proof: the explanatory
# comments between Packages= and BuildPackages= name some of these
# tools, so full-line comments are stripped before the package lines
# are judged.
PKG_SECT="$(awk '/^Packages=/{f=1} /^BuildPackages=/{f=0} f' builder/mkosi.conf)"
PKG_LINES="$(grep -vE '^[[:space:]]*#' <<< "${PKG_SECT}" | grep -vE '^[[:space:]]*$' || true)"
PKG_BAD=0
for ban in gcc 'g\+\+' cpp dkms dpkg-dev make patch 'linux-headers' zfs-dkms binutils systemd-ukify; do
    if grep -qE "^[[:space:]]+${ban}(-|,|$)" <<< "${PKG_LINES}"; then
        bad "mkosi runtime Packages still carry '${ban}' (build-time only)"
        PKG_BAD=1
    fi
done
[[ "${PKG_BAD}" -eq 0 ]] && ok "mkosi runtime Packages carry no toolchain (gcc/g++/cpp/dkms/dpkg-dev/make/patch/headers/zfs-dkms/binutils/ukify)"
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
# Pinned sops decryptor (alpha.14 §2): upstream release binary (Debian
# ships no sops package), hash-verified at fetch and at stage, executed
# in CI from the tarball bytes. Same pin-file shape discipline as it87.
check_grep builder/sops-bin.conf '^SOPS_UPSTREAM_URL=https://github\.com/getsops/sops/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/sops-v[0-9]+\.[0-9]+\.[0-9]+\.linux\.amd64$' "sops pin: URL is the pinned release binary"
check_grep builder/sops-bin.conf '^SOPS_TAG=v[0-9]+\.[0-9]+\.[0-9]+$' "sops pin: TAG is vX.Y.Z"
check_grep builder/sops-bin.conf '^SOPS_SHA256=[0-9a-f]{64}$' "sops pin: SHA256 is 64-hex"
if TAG="$(grep -E '^SOPS_TAG=' builder/sops-bin.conf | cut -d= -f2)" \
    && grep -qF "releases/download/${TAG}/sops-${TAG}.linux.amd64" builder/sops-bin.conf; then
    ok "sops pin: URL embeds the pinned TAG (${TAG})"
else
    bad "sops pin: URL embeds the pinned TAG"
fi
check_grep builder/build.sh 'sops-bin\.conf' "build.sh reads the sops pin file"
check_grep builder/build.sh 'SOPS_SHA256.*SOPS_STAGING.*sha256sum -c' "build.sh verifies the sops binary hash"
check_grep builder/build.sh 'SOPS_STAGING.*--version' "build.sh proves the staged sops executes"
check_grep builder/mkosi.build 'sops-bin\.conf' "mkosi.build re-verifies the sops pin"
check_grep builder/mkosi.build 'usr/bin/sops' "mkosi.build stages usr/bin/sops"
check_grep builder/mkosi.finalize 'usr/bin/sops' "finalize refuses images without sops"
check_grep .github/workflows/ci.yml 'usr/bin/sops' "ci proves sops ships in the tarball"
check_grep .github/workflows/ci.yml 'shipped sops executes' "ci executes the shipped sops bytes (--version)"
check_grep rust/dxp4800-site/src/generate/safe_env.rs 'SOPS_AGE_KEY_FILE' "converger passes the fixed age-key path to sops"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'SOPS_AGE_KEY_FILE=.*secrets/age-key.txt' "early-config decrypts the degraded notify env with the fixed age-key path"
check_grep .github/workflows/ci.yml 'check-image-prereqs' "ci proves every updater require ships in the image manifest"
check_grep .github/workflows/ci.yml 'usr/bin/objcopy' "ci proves objcopy stays out of the tarball (thin host, item-5)"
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
if dxp4800-check-image-prereqs --manifest /tmp/prereq-full.json \
        --expect zfs-zed --expect locales --expect openssl updater/update.sh >/dev/null 2>&1; then
    ok "prereq checker passes on the full require set (+ zfs-zed, locales, openssl)"
else
    bad "prereq checker passes on the full require set (+ zfs-zed, locales, openssl)"
fi
python3 -c \
    'import json,sys; pkgs=[p for p in json.load(open(sys.argv[1])) if p["name"] != "tar"]; print(json.dumps(pkgs))' \
    /tmp/prereq-full.json > /tmp/prereq-notar.json
if dxp4800-check-image-prereqs --manifest /tmp/prereq-notar.json \
        --expect zfs-zed updater/update.sh >/dev/null 2>&1; then
    bad "prereq checker fails when tar is missing from the manifest (negative control)"
else
    ok "prereq checker fails when tar is missing from the manifest (negative control)"
fi
rm -f /tmp/prereq-full.json /tmp/prereq-notar.json
check_grep tests/qemu-deployed-slot-test.sh 'ZFS_MODULE_OK' "deployed-slot test proves the ZFS module loads in the guest"
check_grep tests/qemu-deployed-slot-test.sh 'modprobe zfs' "deployed-slot test loads ZFS via modprobe"
check_grep tests/qemu-deployed-slot-test.sh 'GUEST_TOOLS_OK' "deployed-slot test proves the guest ships zed and stays thin (no objcopy/ukify)"
check_grep tests/qemu-deployed-slot-test.sh 'dxp4800-site-converge' "deployed-slot test proves the compiled converger is installed in the guest"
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
# Twelfth-review CI D: every apt cache key hashes a package input file, so
# the file must list exactly the packages the job installs through the
# cache. A drift (inline list edited, file forgotten) would install a new
# set from a stale cache — fail closed by comparing the installed set,
# not by grepping for a name.
check_apt_file_in_sync() { # $1 = package file, $2 = workflow, $3 = job name
    local want got
    want="$(grep -v '^#' "$1" | grep -v '^[[:space:]]*$' | sort | tr '\n' ' ')"
    got="$(awk -v job="$3" '
        /^  [a-zA-Z0-9_.-]+:/ { injob = ($1 == job":") }
        injob && /Dir::Cache/ { pend = 1 }
        pend && /install -y/ {
            line = $0
            sub(/.*install -y/, "", line)
            out = out " " line
            while ($0 ~ /\\$/) { getline; out = out " " $0 }
            pend = 0
        }
        END { print out }
    ' "$2" | tr -d '\134' | tr ' ' '\n' | grep -v '^$' | sort | tr '\n' ' ')"
    if [[ "${got}" == "${want}" ]]; then
        ok "apt key input $1 matches the $3 install set"
    else
        bad "apt key input $1 drifted from the $3 install set (want '${want}', have '${got}')"
    fi
}
check_apt_file_in_sync .github/apt/app-images.txt .github/workflows/app-images.yml verify
# Thirteenth-review finding 6: the gate covers every install line that
# reads an apt cache, not just the per-job equality pairs above. Jobs
# that install a subset through a shared key (loadback-negatives
# installs only podman through the app-images key) assert containment
# instead of equality. Installs that never touch a cache (lint tools,
# conditional host fallbacks) are intentionally outside this gate:
# with no cache read there is no stale-cache risk to sync.
check_apt_file_covers() { # $1 = package file, $2 = workflow, $3 = job name
    local want got missing
    want="$(grep -v '^#' "$1" | grep -v '^[[:space:]]*$' | sort -u)"
    got="$(awk -v job="$3" '
        /^  [a-zA-Z0-9_.-]+:/ { injob = ($1 == job":") }
        injob && /Dir::Cache/ { pend = 1 }
        pend && /install -y/ {
            line = $0
            sub(/.*install -y/, "", line)
            out = out " " line
            while ($0 ~ /\\$/) { getline; out = out " " $0 }
            pend = 0
        }
        END { print out }
    ' "$2" | tr -d '\134' | tr ' ' '\n' | grep -v '^$' | sort -u)"
    missing="$(comm -23 <(printf '%s\n' "${got}") <(printf '%s\n' "${want}"))"
    if [[ -z "${missing}" ]]; then
        ok "apt key input $1 covers the $3 install set"
    else
        bad "apt key input $1 misses packages installed by $3: ${missing}"
    fi
}
check_apt_file_covers .github/apt/app-images.txt .github/workflows/app-images.yml loadback-negatives
check_apt_file_covers .github/apt/app-images.txt .github/workflows/app-images.yml samba-cells
# NAS-8: the publish legs install only podman through the same cache key
# (subset containment, not equality with the full install set).
check_apt_file_covers .github/apt/app-images.txt .github/workflows/app-images.yml publish
check_apt_file_covers .github/apt/app-images.txt .github/workflows/app-images.yml publish-samba
check_apt_file_in_sync .github/apt/ci-build.txt .github/workflows/ci.yml build
check_apt_file_in_sync .github/apt/ci-qemu-boot-md.txt .github/workflows/ci.yml qemu-boot-md
check_apt_file_in_sync .github/apt/ci-qemu-base.txt .github/workflows/ci.yml qemu-deployed
check_apt_file_in_sync .github/apt/ci-qemu-base.txt .github/workflows/ci.yml qemu-hostid
check_apt_file_in_sync .github/apt/ci-qemu-rollback.txt .github/workflows/ci.yml qemu-degraded-root
check_apt_file_in_sync .github/apt/ci-qemu-rollback.txt .github/workflows/ci.yml qemu-rollback-gate
check_apt_file_in_sync .github/apt/ci-qemu-rollback.txt .github/workflows/ci.yml qemu-rollback-panic
check_apt_file_in_sync .github/apt/ci-qemu-rollback.txt .github/workflows/ci.yml qemu-rollback-samever
check_apt_file_in_sync .github/apt/ci-qemu-gitops.txt .github/workflows/ci.yml qemu-gitops
check_apt_file_in_sync .github/apt/ci-qemu-9x.txt .github/workflows/ci.yml qemu-gitops-9a
check_apt_file_in_sync .github/apt/ci-qemu-9x.txt .github/workflows/ci.yml qemu-gitops-9b
check_apt_file_in_sync .github/apt/ci-qemu-9x.txt .github/workflows/ci.yml qemu-gitops-9c
check_apt_file_in_sync .github/apt/ci-qemu-9x.txt .github/workflows/ci.yml qemu-gitops-9c
check_apt_file_in_sync .github/apt/ci-qemu-9x.txt .github/workflows/ci.yml qemu-forward-compat
check_apt_file_in_sync .github/apt/ci-sni-dataplane.txt .github/workflows/ci.yml sni-dataplane-e2e
check_apt_file_in_sync .github/apt/ci-sni-pod-startup.txt .github/workflows/ci.yml sni-pod-startup
# Split handoff: the raw disk goes only to the boot/bless job, the
# tarball release set to the other QEMU jobs plus the verify-artifacts
# job (it runs the tarball-content verifications); publish pulls both
# halves with a pattern download. Nobody downloads what it never uses.
if [[ "$(grep -c 'name: dxp4800-host-release' .github/workflows/ci.yml)" -eq 13 \
    && "$(grep -c 'name: dxp4800-host-raw' .github/workflows/ci.yml)" -eq 2 ]]; then
    ok "split handoff: raw -> boot job, release set -> 11 QEMU jobs + verify, both -> publish"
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
check_grep updater/update.sh 'only-section=.initrd' "updater emit extracts .initrd from the bundled UKI when no loose initrd ships"
check_grep updater/update.sh 'no loose initrd.*in deployed slot' "updater fails loudly with no loose initrd (objcopy fallback is gone)"
check_grep updater/update.sh 'no CI-built slot UKI' "updater fails loudly with no CI-built slot UKI"
check_grep docs/build.md '/boot contract' "build docs state the /boot contract"
check_grep docs/update-rollback.md 'host never rebuilds' "rollback docs state the host installs CI-built bytes verbatim"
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
# Alpha.16.10 field review item 2 (nas102): /mnt was empty on the
# read-only root (no tmpfs overlay, no skeleton dir), so `zfs mount -a`
# could not create the pool mountpoint and every tank dataset stayed
# unmounted while the pool imported healthy. The slot fstab now declares
# a tmpfs on /mnt (writable parent; zfs-mount creates the pool leaf from
# the imported pool), and the boot-time converge orders after the ZFS
# import+mount units (weak After only: absent units are ignored, a failed
# mount still reaches the converge readback which fails loud).
check_grep builder/mkosi.skeleton/etc/fstab 'tmpfs[[:space:]][[:space:]]*/mnt[[:space:]]' "slot fstab declares tmpfs on /mnt (alpha.16.10 field review item 2)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-converge.service 'zfs-import-cache.service zfs-mount.service' "boot converge orders after ZFS import+mount (alpha.16.10 field review item 2)"
check_grep builder/mkosi.skeleton/usr/lib/tmpfiles.d/dxp4800-mnt.conf '^d /mnt/tank ' "tmpfiles declares the /mnt/tank mountpoint (alpha.16.10 field review item 2)"
check_grep updater/update.sh 'os-release' "updater embeds a slot os-release in the UKI"
check_grep rust/dxp4800-tools/src/repack.rs 'TRAILER!!!' "initrd repack preserves the cpio trailer contract (alpha.15 item-1)"
check_grep builder/mkosi.skeleton/usr/lib/modprobe.d/dxp4800-no-sr.conf 'blacklist sr_mod' "image denylists sr_mod for udev coldplug (alpha.15 item-1/item-5)"
check_grep .github/workflows/ci.yml 'emit-slot-ukis' "CI emits per-slot UKIs into the tarball (alpha.15 item-5)"
check_grep .github/workflows/ci.yml 'dxp4800-slot-a.efi' "CI inserts both slot UKIs into the tarball (alpha.15 item-5)"
check_grep .github/workflows/ci.yml 'chown -R root:root /tmp/slot-ukis' "CI repack keeps root ownership (sshd StrictModes breaks otherwise)"
if grep -rq -- "--cmdline-extra \"" tests/qemu-*.sh updater/*.sh installer/*.sh 2>/dev/null; then
    bad "harness still passes --cmdline-extra (frozen CI UKIs take no deploy-time extras)"
else
    ok "no harness passes --cmdline-extra (frozen CI UKIs; blacklist lives in image modprobe.d)"
fi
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
# shellcheck disable=SC2016 # single quotes deliberate: the pattern must stay a literal regex
check_grep updater/update.sh 'VERSION_ID=\${IMAGE_VERSION}' "updater embeds the plain image VERSION_ID (per-deploy gen lives in filenames only)"
check_grep updater/update.sh 'slot_cmdline' "updater builds slot cmdlines from the single slot_cmdline source (CI emit)"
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
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'operator hold recorded' "operator stop plants the per-boot hold (no re-arm this boot)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/autoreboot 'explicit hold for this boot' "a held boot stays suppressed loudly on a later start"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-autoreboot.service 'FailureAction=reboot-force' "autoreboot unit reboots via PID1"
# alpha.11 ordering-cycle fix (hardware 2026-12-09): boot-complete must NOT
# carry After=multi-user.target — with a site unit's
# After=dxp4800-boot-complete.service that closes a cycle and systemd deletes
# one job every boot. WantedBy stays (still pulled in late).
if grep -qE '^After=.*multi-user\.target' builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service; then
    bad "boot-complete must not order After=multi-user.target (ordering cycle with site units)"
else
    ok "boot-complete carries no After=multi-user.target (no ordering cycle)"
fi
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'no usable system-persist generation with a declaration present' "boot-complete fails the gate on a degraded boot with a declaration (never bless unmanageable)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'After=dxp4800-site-converge.service' "boot-complete orders after the converge service (healed boots pass)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'WantedBy=multi-user\.target' "boot-complete is still pulled in by multi-user.target"
if [[ -L builder/mkosi.skeleton/etc/systemd/system/multi-user.target.wants/dxp4800-site-converge.service ]]; then
    ok "skeleton enables the converge service at boot (declaration converges without a change event)"
else
    bad "skeleton enables the converge service at boot (declaration converges without a change event)"
fi
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-converge.service 'WantedBy=multi-user\.target' "converge service carries the multi-user boot drive"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-converge.service 'TimeoutStartSec=15min' "converge survives slow first-boot heals (no 90s kill mid-phase)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/converge-onfailure 'never-empty receipt' "onfailure never leaves an empty receipt (0-byte JSON breaks every consumer)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'NO After=multi-user\.target' "boot-complete unit documents the no-After contract"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-boot-complete.service 'After=dxp4800-boot-complete\.service' "boot-complete unit documents the site After= contract"
check_grep docs/update-rollback.md 'Unit ordering contract' "rollback docs carry the unit ordering contract"
check_grep docs/architecture.md 'NO .After=. ordering' "architecture docs carry the no-After ordering fix"
check_grep tests/qemu-deployed-slot-test.sh 'rdering cycle' "deployed-slot test fails on ordering cycles"
check_grep tests/qemu-deployed-slot-test.sh 'TEST_SITE_ORDER_OK' "deployed-slot test proves the dummy site unit ran"
check_grep tests/qemu-deployed-slot-test.sh 'boot-complete \+ site unit both active' "deployed-slot test proves gate + site unit active in order"
# Site admin sudo (GitOps slots are read-only; the rule is baked into the
# image, uid-based so any configured admin name works without NSS).
check_grep builder/mkosi.skeleton/etc/sudoers.d/50-site-admin '#1600 ALL=\(ALL\) NOPASSWD: ALL' "image bakes uid-based sudoers for the site admin"
check_grep builder/mkosi.postinst 'chmod 440 ".*SUDOERS_ADMIN\}"' "postinst seals the site-admin sudoers 0440"
check_grep builder/mkosi.postinst 'visudo -c -f /etc/sudoers.d/50-site-admin' "postinst syntax-checks the site-admin sudoers"
if grep -q '^\[Install\]' builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-autoreboot.service; then
    bad "autoreboot unit must have no [Install] section (OnFailure activation only)"
else
    ok "autoreboot unit has no [Install] section (OnFailure activation only)"
fi
check_grep updater/update.sh 'panic=60' "updater bakes the pre-userspace reboot path into slot cmdlines (alpha.15 item-1)"
check_grep updater/update.sh 'systemd-native initrd' "updater documents why rd.emergency is not used (alpha.15 item-1)"
check_grep builder/mkosi.skeleton/usr/lib/udev/rules.d/65-dxp4800-btrfs-degraded.rules 'ENV{SYSTEMD_READY}="1"' "the readiness-gate lift ships in the image initrd path (alpha.15 item-1)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/emergency.service.d/10-dxp4800-unmanned-reboot.conf 'emergency-reboot emergency' "the unmanned emergency reboot ships in the image initrd path (alpha.15 item-1, terminal helper)"
check_grep 'builder/mkosi.skeleton/usr/lib/systemd/system/initrd-root-device.target.d/10-dxp4800-timeout-reboot.conf' 'OnFailure=dxp4800-timeout-reboot.service' "the target-layer timeout reboot ships in the image initrd path (alpha.15 item-1b)"
check_grep 'builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-timeout-reboot.service' 'emergency-reboot timeout' "the timeout-reboot service ships in the image initrd path (alpha.15 item-1b)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/emergency-reboot 'reboot --force --force' "the terminal helper is the single client-side rebooter (review-1 item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/emergency-reboot 'uncounted/blessed boot' "the helper refuses to loop an uncounted boot (review-1 item-1)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/emergency-reboot 'emergency reboot cap' "the helper caps counted emergency reboots (review-1 item-1)"
check_grep updater/update.sh 'initrd-root-device.target.d/10-dxp4800-timeout-reboot.conf' "updater injects the target-layer timeout reboot into the booted initrd (alpha.15 item-1b)"
check_grep updater/update.sh 'dxp4800-timeout-reboot.service=' "updater injects the timeout-reboot service into the booted initrd (alpha.15 item-1b)"
check_grep tests/qemu-degraded-root-test.sh 'guest rebooted after the device timeout' "T2 pins the timeout-path reboot instead of the unprovable journal grep (alpha.15 item-1b)"
check_grep tests/qemu-degraded-root-test.sh 'target-layer timeout reboot present' "T2 proves the target-layer drop-in ships in the image (alpha.15 item-1b)"
check_grep tests/qemu-degraded-root-test.sh 'timeout-reboot service present' "T2 proves the timeout-reboot service ships in the image (alpha.15 item-1b)"
check_grep tests/qemu-degraded-root-test.sh 'timeout emergency on a counted boot: reboot' "T2 pins the OnFailure reboot by its serial audit line (review-1 item-1)"
check_grep updater/update.sh 'deterministic full initrd' "updater prefers the UKI-embedded initrd over the nondeterministic loose file (alpha.15 item-5)"
check_grep updater/update.sh '50MB floor' "updater fails fast on a module-less dep-based initrd instead of shipping broken UKIs (alpha.15 item-5)"
check_grep updater/update.sh 'console=tty0 console=ttyS0,115200n8' "slot cmdlines keep serial AND screen consoles (alpha.15 item-1)"
check_grep builder/mkosi.conf 'console=tty0 console=ttyS0,115200n8' "raw image cmdline keeps serial AND screen consoles (alpha.15 item-1)"
check_grep builder/mkosi.conf '^[[:space:]]+fdisk,$' "mkosi ships fdisk for on-host disk exchange (alpha.15 item-3)"
check_grep builder/mkosi.conf 'non-free-firmware' "mkosi enables non-free-firmware for the i915 blobs (alpha.15 item-4)"
check_grep builder/mkosi.conf '^[[:space:]]+firmware-intel-graphics,$' "mkosi ships Intel GPU firmware (alpha.15 item-4)"
check_grep .github/workflows/ci.yml 'adlp.*guc' "ci proves the adlp GuC blob ships (alpha.15 item-4)"
check_grep site-services/led/led-instantiate 'new_device' "led-instantiate binds the controller via new_device (alpha.15 item-4)"
check_grep docs/boot-gate-events.md 'auto_reboot_scheduled' "event record documents the scheduled-reboot flag"
check_grep docs/boot-gate-events.md 'tries_remaining' "event record documents remaining tries"
check_grep docs/update-rollback.md 'Which mechanism covers which failure phase' "rollback docs carry the failure-phase coverage table"
check_grep tests/qemu-rollback-test.sh 'dxp4800-no-such-pool' "rollback test injects failure with a nonexistent pool (deterministic)"
check_grep tests/qemu-rollback-test.sh 'EVENTLOG_OK' "rollback test proves the event log from the fallback slot"
check_grep tests/qemu-rollback-test.sh 'scenario C' "rollback test covers the same-version redeploy (blessed vs counted tie)"
check_grep tests/qemu-rollback-test.sh 'identical UKI versions' "rollback test proves the same-tarball redeploy installs identical UKI versions"
check_grep tests/qemu-rollback-test.sh 'filename generation newer' "rollback test proves the generation-ordered filename carries the deploy order"
check_grep tests/qemu-rollback-test.sh 'counter exhausted on the ESP' "rollback test proves the counter chain on the ESP (incl. same-version)"
check_grep tests/qemu-rollback-test.sh 'NEGATIVE-OK' "rollback test supports negative controls with inverted verdict"
check_grep tests/qemu-rollback-test.sh 'Kernel panic' "rollback test covers the pre-gate panic path"
check_grep tests/qemu-rollback-test.sh 'rdinit=/does-not-exist' "rollback test forces the panic with rdinit (production UKI shape)"
check_grep tests/qemu-rollback-test.sh 'objcopy --dump-section' "rollback test reuses the deployed os-release via objcopy (ukify-version independent)"
check_grep .github/workflows/ci.yml 'qemu-rollback-test' "ci gates releases on the automatic rollback test"
check_grep .github/workflows/ci.yml 'timeout-minutes: 30' "ci build job has a bounded timeout"
check_grep .github/workflows/ci.yml 'timeout-minutes: 20' "ci rollback job has a bounded timeout"
check_grep .github/workflows/ci.yml 'needs: \[build, detect\]' "QEMU jobs run after the build plus detect (artifacts first, guests in parallel, NAS-8)"
check_grep .github/workflows/ci.yml 'qemu-rollback-gate' "ci runs the gate-failure rollback as its own job"
check_grep .github/workflows/ci.yml 'qemu-rollback-panic' "ci runs the panic rollback as its own job"
check_grep .github/workflows/ci.yml 'qemu-rollback-samever' "ci runs the same-version redeploy as its own job (publish needs it too)"
check_grep .github/workflows/ci.yml '  - qemu-rollback-samever' "publish waits for the same-version job"
check_grep .github/workflows/ci.yml 'actions/cache@v' "ci caches apt debs and the mkosi build cache"
check_grep .github/workflows/ci.yml 'merge-multiple' "publish pulls both artifact halves with one pattern download"
check_grep .github/workflows/ci.yml 'qemu-system-x86 ovmf' "ci installs the QEMU/ESP/SSH stack in every QEMU job"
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
check_grep renovate.json 'base-forky' "renovate tracks base.pin/base-forky.pin digests"
check_grep renovate.json 'base-distroless' "renovate tracks base-distroless.pin digests"
check_grep renovate.json 'distroless/static' "renovate tracks the distroless image with the debian group"
check_grep renovate.json 'debian base images' "renovate groups debian base updates in one PR"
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
# Throwaway EC keys for the wrapper parser unit tests are allowlisted by
# exact testdata path (same precedent as p384-sec1): the CI gitleaks step
# enforces it, this pins the intent next to the exemption.
check_grep .gitleaks.toml 'lego-test-other-key' "gitleaks allowlists the lego key-mismatch fixture by exact testdata path"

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

echo "== tool images (GHCR-distributed, digest-pinned pulls) =="
# Alpha.13: smart/iscsi/borg Containerfiles live here (public canonical
# source); the independent app-images workflow builds, smoke-tests,
# vulnerability-scans (--input on the saved bytes, fail closed) and pushes
# them to GHCR at the APP's own version (<upstream>-p<N>). The OS Release
# carries no tool tarballs; the site pins digests and the converger pulls.
# Host-side builds stay gone by design (netavark needs host nftables the
# thin image must not carry — 2026-12-09). The static gate proves the pin
# shape, the dry-run plan (incl. --only/--push) and both CI wirings; the
# real build+smoke+scan runs in the app-images workflow.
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
# shellcheck disable=SC1091
source tools/tool-images/base-forky.pin
# shellcheck disable=SC1091
source tools/tool-images/base-distroless.pin
PIN_FROM="$(grep -E '^FROM ' tools/tool-images/dxp4800-smart.Containerfile | head -n 1 | cut -d' ' -f2)"
PIN_ISCSI="$(grep -E '^FROM ' tools/tool-images/dxp4800-iscsi.Containerfile | head -n 1 | cut -d' ' -f2)"
PIN_BORG="$(grep -E '^FROM ' tools/tool-images/dxp4800-borg.Containerfile | head -n 1 | cut -d' ' -f2)"
if [[ -n "${DEBIAN_IMAGE:-}" && "${PIN_FROM}" == "${DEBIAN_IMAGE}" \
    && "${PIN_ISCSI}" == "${DEBIAN_IMAGE}" && "${PIN_BORG}" == "${DEBIAN_IMAGE}" ]]; then
    ok "all tool Containerfiles carry exactly the base.pin digest"
else
    bad "tool FROM lines diverge from base.pin (single digest anchor broken)"
fi
# Every Containerfile's FINAL-stage FROM must equal its declared base_pin
# file (the same invariant build-tool-images.sh asserts before building):
# trixie jobs track base.pin, forky jobs track base-forky.pin, and the
# distroless lego/versitygw jobs track base-distroless.pin. Every builder
# FROM must still be a known tracked pin (no floating FROM anywhere).
# A FROM-only or pin-only drift fails here, mirroring the loud
# build-time assert.
KNOWN_BASES="$(grep -hE '^(DEBIAN_IMAGE|DEBIAN_FORKY_IMAGE|DISTROLESS_STATIC_IMAGE)=' tools/tool-images/base.pin tools/tool-images/base-forky.pin tools/tool-images/base-distroless.pin | cut -d= -f2)"
for tool_job in smart iscsi borg samba ldap heimdal lego discovery versitygw notify-gmail notify-line; do
    _decl="tools/tool-images/dxp4800-${tool_job}.app.yaml"
    _cf="tools/tool-images/dxp4800-${tool_job}.Containerfile"
    _pinfile="tools/tool-images/$(grep -E '^base_pin: ' "${_decl}" | head -n 1 | sed 's/^base_pin: //')"
    _from="$(grep -E '^FROM ' "${_cf}" | tail -n 1 | cut -d' ' -f2)"
    _want="$(grep -E '^(DEBIAN_IMAGE|DEBIAN_FORKY_IMAGE|DISTROLESS_STATIC_IMAGE)=' "${_pinfile}" | cut -d= -f2)"
    if [[ -n "${_want}" && "${_from}" == "${_want}" ]]; then
        ok "final FROM matches declared base_pin: ${tool_job}"
    else
        bad "final FROM diverges from declared base_pin: ${tool_job}"
    fi
    while IFS= read -r _stage; do
        if grep -qxF -- "${_stage}" <<<"${KNOWN_BASES}"; then
            ok "stage FROM is a tracked pin: ${tool_job} (${_stage})"
        else
            bad "stage FROM is untracked: ${tool_job} (${_stage})"
        fi
    done < <(grep -E '^FROM ' "${_cf}" | cut -d' ' -f2)
done
unset _decl _cf _pinfile _from _want _stage KNOWN_BASES
# Negative control: a pin-only drift must break the same FROM == pin
# comparison the build assert relies on (guards against a tautological
# check that passes whatever the pin says). Uses a TMPDIR copy so the
# repo pins stay untouched.
_negdir="$(mktemp -d)"
cp tools/tool-images/base-forky.pin "${_negdir}/"
sed -i -E 's/@sha256:[0-9a-f]{64}/@sha256:0000000000000000000000000000000000000000000000000000000000000000/' "${_negdir}/base-forky.pin"
_negwant="$(grep -E '^DEBIAN_FORKY_IMAGE=' "${_negdir}/base-forky.pin" | cut -d= -f2)"
_negfrom="$(grep -E '^FROM ' tools/tool-images/dxp4800-samba.Containerfile | head -n 1 | cut -d' ' -f2)"
if [[ "${_negfrom}" == "${_negwant}" ]]; then
    bad "pin-drift negative control passed silently (comparison is tautological)"
else
    ok "pin-only drift breaks the FROM == pin comparison (negative control)"
fi
rm -rf "${_negdir}"
unset _negdir _negwant _negfrom
# Negative control: a distroless FROM-only drift must break the same
# final-FROM == pin comparison (TMPDIR copy; the repo files stay
# untouched).
_negdir2="$(mktemp -d)"
cp tools/tool-images/dxp4800-versitygw.Containerfile "${_negdir2}/"
sed -i -E 's|gcr\.io/distroless/static-debian13@sha256:[0-9a-f]{64}|gcr.io/distroless/static-debian13@sha256:0000000000000000000000000000000000000000000000000000000000000000|' "${_negdir2}/dxp4800-versitygw.Containerfile"
_negwant2="$(grep -E '^DISTROLESS_STATIC_IMAGE=' tools/tool-images/base-distroless.pin | cut -d= -f2)"
_negfrom2="$(grep -E '^FROM ' "${_negdir2}/dxp4800-versitygw.Containerfile" | tail -n 1 | cut -d' ' -f2)"
if [[ "${_negfrom2}" == "${_negwant2}" ]]; then
    bad "distroless FROM-drift negative control passed silently (comparison is tautological)"
else
    ok "distroless FROM-only drift breaks the final-FROM == pin comparison (negative control)"
fi
rm -rf "${_negdir2}"
unset _negdir2 _negwant2 _negfrom2
# The build-time pin assert must compare the FROM image reference, not
# the whole line: multi-stage files name their builders
# (FROM <pin> AS <name>) and a whole-line comparison fails every named
# stage it is meant to pass (caught live: all six multi-stage legs
# failed the assert in seconds). Fixed-string presence check (an ERE
# cannot spell the literal $2); the app-images legs are the behavioral
# proof on every build.
if grep -qF "awk '{print \$2}'" tools/build-tool-images.sh; then
    ok "build-time pin assert compares the FROM reference (named AS stages pass)"
else
    bad "build-time pin assert regressed to whole-line FROM matching (named AS stages fail)"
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
OPLAN="$(./tools/build-tool-images.sh --dry-run --only borg --push)"
for needle in "save 1 tarball" "tag localhost/dxp4800-borg:1 as ghcr.io/chalharu/dxp4800-borg:"; do
    if grep -qF -- "${needle}" <<< "${OPLAN}"; then
        ok "tool-image --only/--push plan mentions '${needle}'"
    else
        bad "tool-image --only/--push plan missing '${needle}'"
    fi
done
check_grep .github/workflows/app-images.yml 'matrix:' "app-images workflow builds each app independently of the OS release"
check_grep .github/workflows/app-images.yml 'packages: write' "app-images workflow can push to GHCR"
check_grep .github/workflows/app-images.yml 'visibility' "app-images workflow keeps the package public (no-auth pulls)"
check_grep .github/workflows/app-images.yml 'trivy image' "app-images workflow scans the published bytes (fail closed)"
check_grep .github/workflows/app-images.yml 'app: \[smart, iscsi, borg, ldap, heimdal, lego, discovery, versitygw, notify-gmail, notify-line, sni-divert\]' "app-images verify/publish builds the eleven non-samba apps incl versitygw and sni-divert"
check_grep .github/workflows/app-images.yml '\-\-only samba,ldap,heimdal' "app-images publish-samba builds samba plus the handoff copies"
# Eighteenth-review item 1: dispatch validation is membership in the
# actually-building set (verify/publish matrices + samba legs), executed
# by tools/tool-images/validate-dispatch.sh — the workflow calls the
# script, and this gate executes (not greps) the identical code.
check_grep .github/workflows/app-images.yml "validate-dispatch.sh" "dispatch validation runs the shared script (executed, not inlined)"
check_grep tools/tool-images/dxp4800-versitygw.app.yaml "containerfile: dxp4800-versitygw.Containerfile" "versitygw names its real Containerfile (no stub)"
echo "== eighteenth-review item 1 dispatch validation real-run =="
_D18D="$(mktemp -d)"
# A containerfile-having but unpublished declaration (the reviewer's repro
# shape): the old file-existence check passed this (rc=0, silent green);
# the script must reject it loud.
printf 'contract_schema: 1\napp: zznew\nversion: 0.0.0-p0\nimage: ghcr.io/chalharu/dxp4800-zznew:0.0.0-p0\ncontainerfile: dxp4800-zznew.Containerfile\n' > "${_D18D}/dxp4800-zznew.app.yaml"
printf 'FROM scratch\n' > "${_D18D}/dxp4800-zznew.Containerfile"
if ./tools/tool-images/validate-dispatch.sh --app zznew --images-dir "${_D18D}" >/dev/null 2>&1; then
    bad "dispatch gate must reject a containerfile-having but unpublished declaration (zznew passed)"
else
    ok "dispatch gate rejects a containerfile-having but unpublished declaration (zznew fails loud)"
fi
# Versitygw against the real tree: it is a published app now, so the
# dispatch gate must accept it (rc=0 naming the app). Capture-then-grep:
# a live `| grep -q` pipe dies with SIGPIPE 141 under pipefail (banned
# by the SC2337 gate below).
_VERS_RC=0
_VERS_OUT="$(./tools/tool-images/validate-dispatch.sh --app versitygw 2>&1)" || _VERS_RC=$?
if [[ "${_VERS_RC}" == "0" ]] && grep -q "dispatch app: versitygw" <<< "${_VERS_OUT}"; then
    ok "dispatch gate accepts the published versitygw app"
else
    bad "dispatch gate must accept the published versitygw app"
fi
# Executable members keep passing (no overreach into the shipping flow).
for _a in all samba smart ldap versitygw; do
    if ./tools/tool-images/validate-dispatch.sh --app "${_a}" >/dev/null 2>&1; then
        ok "dispatch gate passes executable target '${_a}'"
    else
        bad "dispatch gate must pass executable target '${_a}'"
    fi
done
if ./tools/tool-images/validate-dispatch.sh --app bogus00 >/dev/null 2>&1; then
    bad "dispatch gate must reject unknown app bogus00"
else
    ok "dispatch gate rejects unknown app bogus00"
fi
rm -rf "${_D18D}"
check_grep .github/workflows/app-images.yml "needs: \[validate-dispatch, detect" "verify/publish legs gate on validate-dispatch plus detect (invalid input fails before any leg runs)"
if grep -q "needs: \[validate-dispatch, detect, verify-samba\]" .github/workflows/app-images.yml; then
    ok "samba cells gate on validate-dispatch plus detect plus verify-samba"
else
    bad "samba cells must gate on validate-dispatch plus detect plus verify-samba"
fi
# NAS-8: workflows start unconditionally (no trigger paths filters, so
# required checks are never absent), detection is scripted and tested,
# and one gate job aggregates each workflow.
if grep -qE '^[[:space:]]*paths(-ignore)?:' .github/workflows/app-images.yml .github/workflows/ci.yml; then
    bad "workflows must start unconditionally (NAS-8: trigger paths filters forbid required checks)"
else
    ok "workflows start unconditionally (NAS-8: no trigger paths filters)"
fi
check_grep .github/workflows/app-images.yml 'name: detect changed scopes' "app-images classifies changes in a detect job (NAS-8)"
check_grep .github/workflows/ci.yml 'name: detect changed scopes' "ci classifies changes in a detect job (NAS-8)"
check_grep .github/workflows/app-images.yml 'name: app-images gate' "app-images aggregates in one gate job (NAS-8 required check)"
check_grep .github/workflows/ci.yml 'name: ci gate' "ci aggregates in one gate job (NAS-8 required check)"
check_grep .github/workflows/app-images.yml 'check-gate.sh' "app-images gate executes the shared verdict script (NAS-8)"
check_grep .github/workflows/ci.yml 'check-gate.sh' "ci gate executes the shared verdict script (NAS-8)"
check_grep .github/workflows/app-images.yml 'gate-expects.sh' "app-images gate computes expectations from the tested script (NAS-8)"
check_grep .github/workflows/ci.yml 'gate-expects.sh' "ci gate computes expectations from the tested script (NAS-8)"
check_grep .github/workflows/app-images.yml 'needs: \[validate-dispatch, detect, verify\]' "publish legs need the verify leg (NAS-8: never publish unverified bytes)"
check_grep .github/workflows/app-images.yml 'needs: \[validate-dispatch, detect, verify-samba\]' "samba publish needs the verify-samba leg (NAS-8)"
if grep -q 'permissions:' .github/workflows/app-images.yml; then
    # The verify legs must not hold publish permission (a PR run cannot
    # push even if a step condition drifts); only publish legs may.
    _verify_perm="$(awk '/^  verify:/,/^  publish:/' .github/workflows/app-images.yml | grep -c 'packages: write' || true)"
    _verify_samba_perm="$(awk '/^  verify-samba:/,/^  publish-samba:/' .github/workflows/app-images.yml | grep -c 'packages: write' || true)"
    if [[ "${_verify_perm}" == "0" && "${_verify_samba_perm}" == "0" ]]; then
        ok "verify legs hold no publish permission (NAS-8: PRs cannot push by token)"
    else
        bad "verify legs must not hold packages:write (NAS-8 verify/publish split)"
    fi
fi
check_grep tools/tool-images/dxp4800-samba.app.yaml 'base_pin: base-forky.pin' "samba pins the forky base (Samba 4.25.4)"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'samba=2:4\.25\.4\+dfsg-1' "samba Containerfile pins the member suite exactly"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'passwd=1:4\.20\.5-1' "samba pins the fixed shadow passwd (DSA-6714-1) instead of a waiver"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'AS rust-builder' "samba compiles the syncrepl client in-image (rust-builder stage, no host cargo)"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'cargo test --locked -p dxp4800-ldap-sync' "samba image build gates on the sync client unit tests (green here or no image)"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'COPY --from=rust-builder /tmp/fetched-ldap-sync' "samba ships only the in-image-built sync client into the runtime stage"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'default-toolchain "1\.100\.1"' "samba rust-builder pins the toolchain with the wrapper stages"
check_grep tools/build-tool-images.sh 'stage_ldap_sync_sources' "samba build stages the locked sync workspace into the image context"
check_grep tools/tool-images/dxp4800-samba.sh 'supervise_ldap_sync' "samba supervises the single ledger sync pair (Rust client + reconcile pump)"
check_grep tools/tool-images/dxp4800-samba.sh '--scope sub' "ledger subscription uses subtree scope (single search covers people+groups)"
check_grep tools/tool-images/dxp4800-samba.sh 'ldap-sync-ledger.pid' "fence and smoke track the single ledger supervisor pidfile"
check_grep tools/tool-images/dxp4800-samba.sh '\( set -e; sync_cycle \) </dev/null || _rc=' "pump guards the reconcile subshell so a failed sync warns instead of killing the pump (set -e)"
check_grep tools/tool-images/dxp4800-samba.sh '_stop_wait < 60' "supervisor stops the survivor with a bounded drain grace before KILL (restart is an event, not a poll)"
check_grep tools/tool-images/dxp4800-samba.sh 'adopt_existing_group' "creation races are adopted idempotently (a respawn overlap cannot fatal the sync)"
check_grep tools/tool-images/dxp4800-samba.sh 'adopt_existing_user' "useradd races are adopted idempotently (uid:gid match, mismatch stays loud)"
check_grep .github/workflows/app-images.yml "rust/dxp4800-ldap-sync/src/" "samba podman layer cache keys on the sync client sources"
check_grep tools/tool-images/base-forky.pin 'forky-slim@sha256:' "forky base pin is digest-anchored"
check_grep tools/tool-images/base-distroless.pin 'static-debian13@sha256:[0-9a-f]{64}' "distroless base pin is digest-anchored"
check_grep tools/tool-images/dxp4800-samba.sh 'ntlm auth' "entrypoint manages the NTLM policy explicitly"
check_grep tools/tool-images/dxp4800-samba.sh 'security = user' "samba is a standalone member (no AD DC)"
check_grep tools/tool-images/dxp4800-samba.sh 'kerberos method = dedicated keytab' "samba trusts the KDC keytab (dedicated keytab method)"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'expect: "SMOKE-OK"' "samba declares the Kerberos smoke"
# LDAP directory gates (identity台帳 + password source of truth).
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'version: 2.6.16-p1' "ldap pins the forky OpenLDAP suite (2.6.16, multi-stage p1)"
# Shadow-removal contract for the forky-kept apps: builder mints the
# identities, the runtime drops passwd/login and proves it (the CI
# trivy scan then needs no waiver).
for _shadow_job in heimdal ldap discovery; do
    _shadow_cf="tools/tool-images/dxp4800-${_shadow_job}.Containerfile"
    check_grep "${_shadow_cf}" 'AS builder' "${_shadow_job} builds identities in a builder stage"
    check_grep "${_shadow_cf}" 'dpkg --remove' "${_shadow_job} removes passwd/login from the runtime stage"
    check_grep "${_shadow_cf}" 'command -v' "${_shadow_job} proves no shadow binary survives"
done
unset _shadow_job _shadow_cf
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'user: 1734' "ldap runs as the dedicated non-root uid 1734"
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'capabilities_max: \[NET_BIND_SERVICE\]' "ldap grants only NET_BIND_SERVICE"
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'expect: "SMOKE-OK"' "ldap declares the sync/ldaps/backup smoke"
check_grep tools/tool-images/dxp4800-ldap.Containerfile 'slapd=2\.6\.16\+dfsg-1' "ldap Containerfile pins slapd exactly"
check_grep tools/tool-images/dxp4800-ldap.Containerfile 'slapd-contrib=2\.6\.16\+dfsg-1' "ldap Containerfile pins slapd-contrib (smbk5pwd) exactly"
check_grep tools/tool-images/dxp4800-ldap.Containerfile 'USER 1734' "ldap image runs as USER 1734 (non-root)"
check_grep tools/tool-images/dxp4800-ldap.sh 'smbk5pwd-enable krb5' "ldap enables the smbk5pwd krb5 sync (Heimdal-only by construction)"
check_grep tools/tool-images/dxp4800-ldap.sh 'constraint_attribute krb5Key' "ldap refuses password changes loud without the KDC master key (constraint overlay)"
check_grep tools/tool-images/dxp4800-ldap.sh 'mkey-unavailable' "ldap points smbk5pwd at an ENOENT path when the master key is unreadable (startup continues)"
check_grep tools/tool-images/dxp4800-ldap.sh 'smoke_missing_mkey' "ldap smoke proves missing-m-key startup + fail-closed transition"
check_grep tools/tool-images/dxp4800-ldap.sh 'disallow bind_anon' "ldap refuses anonymous binds"
check_grep tools/tool-images/dxp4800-ldap.sh 'slapcat' "ldap keeps slapcat backups (keep N, fail closed on empty)"
check_grep tools/tool-images/dxp4800-ldap.sh 'TLSCACertificateFile' "ldap serves ldaps with a site-generated CA"
# NAS-51: the NOFILE clamp lives app-side (ldap only, never global).
check_grep tools/tool-images/dxp4800-ldap.sh 'clamp_nofile_for_slapd' "ldap clamps RLIMIT_NOFILE app-locally before slapd (NAS-51)"
check_grep tools/tool-images/dxp4800-ldap.sh 'NOFILE soft limit' "ldap smoke reads back the slapd NOFILE limit (NAS-51)"
# NAS-88: supervision is wait-event-driven; the day-cycle backup is
# absolute-time from the Private backup_time declaration (no default =
# no scheduled backup). The startup backup is kept (see run_ldap).
if grep -q 'sleep 86400' tools/tool-images/dxp4800-ldap.sh; then
    bad "ldap still sleeps 86400 in the supervisor (NAS-88 abolishes the relative cycle)"
else
    ok "ldap supervisor has no sleep-86400 cycle (NAS-88)"
fi
check_grep tools/tool-images/dxp4800-ldap.sh 'wait -n "\$\{slapd_pid\}" "\$\{sleeper_pid\}"' "ldap supervisor waits on the slapd death event (NAS-88)"
check_grep tools/tool-images/dxp4800-ldap.sh 'no backup_time declared: scheduled backup disabled' "ldap runs no scheduled backup when backup_time is undeclared (NAS-88)"
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'name: backup_time' "ldap declares backup_time (NAS-88, Private value)"
_bt_block="$(grep -A3 'name: backup_time' tools/tool-images/dxp4800-ldap.app.yaml)"
if grep -q 'default:' <<<"${_bt_block}"; then
    bad "ldap backup_time carries a default (NAS-88: undeclared means no backup)"
else
    ok "ldap backup_time has no default (NAS-88)"
fi
# The entrypoint interprets the normalized RFC 3339 time-of-day only
# (contract validation parses the declaration with the `time` crate):
# bare HH:MM and short-offset declaration spellings die loud here.
# Live drills below use injected time, never a real clock wait.
_NOW_BEFORE="$(date -u -d '2026-01-01 01:00' +%s)"
_WANT_BEFORE="$(date -u -d '2026-01-01 02:30' +%s)"
_GOT_BEFORE="$(TZ=UTC ./tools/tool-images/dxp4800-ldap.sh --test-next-backup 02:30:00Z "${_NOW_BEFORE}")"
_NOW_AFTER="$(date -u -d '2026-01-01 03:00' +%s)"
_WANT_AFTER="$(date -u -d '2026-01-02 02:30' +%s)"
_GOT_AFTER="$(TZ=UTC ./tools/tool-images/dxp4800-ldap.sh --test-next-backup 02:30:00Z "${_NOW_AFTER}")"
if [[ "${_GOT_BEFORE}" == "${_WANT_BEFORE}" && "${_GOT_AFTER}" == "${_WANT_AFTER}" ]]; then
    ok "ldap next-backup math hits the absolute time before/after it (normalized Z)"
else
    bad "ldap next-backup math missed (before ${_GOT_BEFORE}!=${_WANT_BEFORE} or after ${_GOT_AFTER}!=${_WANT_AFTER})"
fi
if ./tools/tool-images/dxp4800-ldap.sh --test-next-backup 25:00 "${_NOW_BEFORE}" >/dev/null 2>&1; then
    bad "ldap accepted backup_time 25:00 (must refuse loud)"
else
    ok "ldap refuses a non-normalized backup_time loud"
fi
# ISO 8601 offset spelling, normalized (container-TZ-independent). The
# container fleet runs UTC while the declaration means JST, so the drill
# pins TZ=UTC and still expects the JST wall time.
_NOW_JST_BEFORE="$(date -u -d '2025-12-31 16:00' +%s)"
_WANT_JST_BEFORE="$(date -u -d '2025-12-31 17:00' +%s)"
_GOT_JST_BEFORE="$(TZ=UTC ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '02:00:00+09:00' "${_NOW_JST_BEFORE}")"
_NOW_JST_AFTER="$(date -u -d '2025-12-31 18:00' +%s)"
_WANT_JST_AFTER="$(date -u -d '2026-01-01 17:00' +%s)"
_GOT_JST_AFTER="$(TZ=UTC ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '02:00:00+09:00' "${_NOW_JST_AFTER}")"
if [[ "${_GOT_JST_BEFORE}" == "${_WANT_JST_BEFORE}" && "${_GOT_JST_AFTER}" == "${_WANT_JST_AFTER}" ]]; then
    ok "ldap next-backup math hits 02:00:00+09:00 under TZ=UTC before/after it (normalized offset)"
else
    bad "ldap offset backup math missed (before ${_GOT_JST_BEFORE}!=${_WANT_JST_BEFORE} or after ${_GOT_JST_AFTER}!=${_WANT_JST_AFTER})"
fi
_GOT_JST_TZ_INDEPENDENT="$(TZ=Pacific/Kiritimati ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '02:00:00+09:00' "${_NOW_JST_BEFORE}")"
if [[ "${_GOT_JST_TZ_INDEPENDENT}" == "${_WANT_JST_BEFORE}" ]]; then
    ok "ldap offset backup math is TZ-independent (normalized offset)"
else
    bad "ldap offset backup math moved with TZ (${_GOT_JST_TZ_INDEPENDENT}!=${_WANT_JST_BEFORE})"
fi
# Fractional seconds in the normalized shape keep the same instant.
_NOW_FRAC="$(date -u -d '2026-01-01 18:00' +%s)"
_WANT_FRAC="$(date -u -d '2026-01-01 18:30:09' +%s)"
_GOT_FRAC="$(TZ=UTC ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '18:30:09.57Z' "${_NOW_FRAC}")"
if [[ "${_GOT_FRAC}" == "${_WANT_FRAC}" ]]; then
    ok "ldap next-backup math keeps the fractional-second instant (normalized)"
else
    bad "ldap fractional backup math missed (${_GOT_FRAC}!=${_WANT_FRAC})"
fi
if ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '02:00:00+25:00' "${_NOW_BEFORE}" >/dev/null 2>&1; then
    bad "ldap accepted backup_time 02:00:00+25:00 (must refuse loud)"
else
    ok "ldap refuses an out-of-range UTC offset loud (normalized)"
fi
if ./tools/tool-images/dxp4800-ldap.sh --test-next-backup '02:00:00+09:60' "${_NOW_BEFORE}" >/dev/null 2>&1; then
    bad "ldap accepted backup_time 02:00:00+09:60 (must refuse loud)"
else
    ok "ldap refuses an out-of-range offset minute loud (normalized)"
fi
# Declaration spellings are refused here: only the normalized shape
# from contract validation is interpreted (the `time` crate parses the
# declaration side; these reach the entrypoint only via manual override).
for _decl in '02:30' '02:00+09:00' '02:00+0900' '183009' '18:30:09,57Z'; do
    if ./tools/tool-images/dxp4800-ldap.sh --test-next-backup "${_decl}" "${_NOW_BEFORE}" >/dev/null 2>&1; then
        bad "ldap interpreted the declaration spelling ${_decl} (normalized shape only)"
    fi
done
ok "ldap refuses declaration spellings (normalized shape only)"
if ./tools/tool-images/dxp4800-ldap.sh --test-supervise-fast >/tmp/nas88-drill.log 2>&1; then
    ok "ldap supervisor fails loud at once on child death (NAS-88 wait-event drill)"
else
    bad "ldap supervisor drill failed (see /tmp/nas88-drill.log)"
fi
# NAS-88: the startup backup is kept (a restorable backup right after
# every restart/image switch), distinct from the scheduled one.
_boot_line="$(grep -n '^    backup_once$' tools/tool-images/dxp4800-ldap.sh | head -n 1 | cut -d: -f1)"
_sup_line="$(grep -n '^    supervise ' tools/tool-images/dxp4800-ldap.sh | head -n 1 | cut -d: -f1)"
if [[ -n "${_boot_line}" && -n "${_sup_line}" && "${_boot_line}" -lt "${_sup_line}" ]]; then
    ok "ldap keeps the startup backup ahead of the supervisor (NAS-88)"
else
    bad "ldap startup backup missing or misplaced (NAS-88 keeps it)"
fi
# NAS-88: a failing scheduled backup is contained in a subshell, so it
# can never take the supervisor (and slapd) down. Live drill with an
# injected failing slapcat and a 1s alarm (no real-time wait).
if ./tools/tool-images/dxp4800-ldap.sh --test-supervise-backup-keeps-serving >/tmp/nas88-backup-drill.log 2>&1; then
    ok "ldap supervision survives repeated backup failures (NAS-88 subshell drill)"
else
    bad "ldap supervision died on backup failure (see /tmp/nas88-backup-drill.log)"
fi
# NAS-51: the clamp sets exactly 16384 in both directions (no keep-low
# branch); the smoke proves the raise path by dropping to 1024 first
# and reads the slapd limit back exactly.
if grep -q 'no clamp needed' tools/tool-images/dxp4800-ldap.sh; then
    bad "ldap keeps a below-target value instead of setting 16384 (NAS-51)"
else
    ok "ldap sets NOFILE to exactly 16384 (NAS-51)"
fi
check_grep tools/tool-images/dxp4800-ldap.sh 'want exactly 16384' "ldap smoke reads back exactly 16384 (NAS-51)"
check_grep tools/tool-images/dxp4800-ldap.sh 'raised from 1024' "ldap smoke proves the raise path from below target (NAS-51)"
# Heimdal KDC gates (hdb-ldap backend; no kadmind/kpasswdd ever).
check_grep tools/tool-images/dxp4800-heimdal.app.yaml 'version: 7.8-p2' "heimdal pins the forky Heimdal suite (7.8, multi-stage p2)"
check_grep tools/tool-images/dxp4800-heimdal.app.yaml 'user: 1735' "heimdal runs as the dedicated non-root uid 1735"
check_grep tools/tool-images/dxp4800-heimdal.app.yaml 'capabilities_max: \[NET_BIND_SERVICE\]' "heimdal grants only NET_BIND_SERVICE"
check_grep tools/tool-images/dxp4800-heimdal.app.yaml 'expect: "SMOKE-OK"' "heimdal declares the realm/sync/keytab smoke"
check_grep tools/tool-images/dxp4800-heimdal.Containerfile 'heimdal-kdc=7\.8\.git20240113\.1b4565a\+dfsg-2' "heimdal Containerfile pins heimdal-kdc exactly"
check_grep tools/tool-images/dxp4800-heimdal.Containerfile 'USER 1735' "heimdal image runs as USER 1735 (non-root)"
check_grep tools/tool-images/dxp4800-heimdal.Containerfile '\-G 1734' "heimdal image carries the LDAP supplementary group (0640 m-key sharing)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'hdb-ldap-url = ldaps://' "heimdal binds the directory over demand-verified ldaps"
check_grep tools/tool-images/dxp4800-heimdal.sh 'aes256-cts-hmac-sha384-192:pw-salt' "heimdal defaults to aes-sha2-384 first (RFC 8009)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'check_krb_missing' "heimdal warns loud about krb-missing LDAP entries (no heal, no silent kinit failure)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'holds legacy' "heimdal refuses legacy ACCOUNT_ material loud (LDAP-canonical, no dual ledger)"
check_grep tools/tool-images/dxp4800-heimdal.sh '749' "heimdal smoke proves kadmind (749) stays closed"
check_grep tools/tool-images/dxp4800-heimdal.sh '464' "heimdal smoke proves kpasswdd (464) stays closed"
# Alpha.15.6: LDAP client trust anchor is published CA + system bundle,
# concatenated to a private temp file at startup (LE chain has no root;
# site-ca root stays published). Chain-only without a matching root
# must still fail loud.
check_grep tools/tool-images/dxp4800-heimdal.sh 'prepare_ldap_trust_bundle' "heimdal builds the LDAP trust bundle at startup (alpha.15.6)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'cat .*CA_FILE.*SYSTEM_CA_BUNDLE' "heimdal concatenates published CA with system ca-certificates bundle"
check_grep tools/tool-images/dxp4800-heimdal.sh 'TLS_CACERT \$\{CA_BUNDLE_FILE\}' "heimdal points TLS_CACERT at the persistent trust bundle (NAS-20)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'untrusted chain-only' "heimdal smoke proves chain-only/root-missing fails loud"
check_grep tools/tool-images/dxp4800-samba.sh 'prepare_ldap_trust_bundle' "samba builds the LDAP trust bundle at startup (alpha.15.6)"
check_grep tools/tool-images/dxp4800-samba.sh 'cat .*CA_FILE.*SYSTEM_CA_BUNDLE' "samba concatenates published CA with system ca-certificates bundle"
check_grep tools/tool-images/dxp4800-samba.sh "printf 'TLS_CACERT %s.*LDAP_TRUST_BUNDLE" "samba points TLS_CACERT at the persistent trust bundle (NAS-20)"
check_grep tools/tool-images/dxp4800-heimdal.sh 'STATE_DIR}/ldap-trust-bundle.pem' "heimdal trust bundle is STATE_DIR-anchored, never mktemp (NAS-20)"
check_grep tools/tool-images/dxp4800-samba.sh 'STATE_DIR}/ldap-trust-bundle.pem' "samba trust bundle is STATE_DIR-anchored, never mktemp (NAS-20)"
check_grep tools/tool-images/dxp4800-samba.sh 'untrusted chain-only' "samba smoke proves chain-only/root-missing fails loud"
# Lego ACME gates (Cloudflare DNS-01, ARI, P-384, offline smoke).
check_grep tools/tool-images/dxp4800-lego.app.yaml 'version: 5\.10\.3-p4' "lego pins the upstream release (5.10.3) with the p4 stale-store reset patch"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'fn svc_home' "lego namespaces accounts+certs per service (no shared cert object)"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'fn inspect_bundle' "lego reuses only verified fresh bundles (rate-limit care)"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'fn verify_staged' "lego publishes only exact-SAN staged bundles"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'fn publish_bundle' "lego keeps the previous generation on publish"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'previous generation kept at' "lego logs the rollback path with every publish"
check_grep tools/tool-images/dxp4800-lego.app.yaml 'base_pin: base-distroless\.pin' "lego tracks the distroless base pin (no forky, no shadow)"
check_grep tools/tool-images/dxp4800-lego.app.yaml 'user: 1736' "lego runs as the dedicated non-root uid 1736"
check_grep tools/tool-images/dxp4800-lego.app.yaml 'capabilities_max: \[\]' "lego grants no capabilities (DNS-01 binds nothing)"
check_grep tools/tool-images/dxp4800-lego.app.yaml 'expect: "SMOKE-OK"' "lego declares the offline SAN/P-384/ARI smoke"
check_grep tools/tool-images/dxp4800-lego.Containerfile 'gcr\.io/distroless/static-debian13@sha256:' "lego final stage is the pinned distroless base"
# hadolint honors an ignore directive only directly above its RUN: an
# explanatory comment slipped between the two breaks the suppression
# (caught live as DL3008 on both rust-builder stages). Every apt RUN in
# the distroless Containerfiles must carry the adjacent directive.
for _dlcf in tools/tool-images/dxp4800-lego.Containerfile tools/tool-images/dxp4800-versitygw.Containerfile; do
    if awk -v cf="${_dlcf}" '/^RUN apt-get update/ { if (prev != "# hadolint ignore=DL3008") { print "gap in " cf; exit 1 } } { prev = $0 }' "${_dlcf}"; then
        ok "hadolint ignore sits directly above every apt RUN: ${_dlcf}"
    else
        bad "hadolint ignore drifted away from an apt RUN (DL3008 will fire): ${_dlcf}"
    fi
done
unset _dlcf
check_grep tools/tool-images/dxp4800-lego.Containerfile '^USER 1736$' "lego final stage runs as numeric uid 1736"
check_grep tools/tool-images/dxp4800-lego.Containerfile '^ENTRYPOINT \["/usr/local/sbin/dxp4800-lego"\]$' "lego final stage keeps the static entrypoint path"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'fn service_sans' "lego renders the per-service SAN triple from the declaration"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'accounts register --accept-tos' "lego registers the account explicitly (v5 run carries no TOS flag)"
# The TOS flag must never ride on a run call (v5.10 rejects it loud):
# exactly one code occurrence in the wrapper, on the register call only.
TOS_CODE_LINE="$(grep -Fn -- '--accept-tos' tools/tool-images/wrappers/dxp4800-lego.rs | grep -vE ':[[:space:]]*//' | cut -d: -f1 | head -n 1)"
TOS_FN_LINE="$(grep -Fn 'fn run_account_register' tools/tool-images/wrappers/dxp4800-lego.rs | cut -d: -f1 | head -n 1)"
if [[ -n "${TOS_CODE_LINE}" && -n "${TOS_FN_LINE}" && "${TOS_CODE_LINE}" -gt "${TOS_FN_LINE}" ]] \
    && [[ "$(grep -F -- '--accept-tos' tools/tool-images/wrappers/dxp4800-lego.rs | grep -vcE '^[[:space:]]*//' || true)" == "1" ]]; then
    ok "lego passes --accept-tos only to accounts register"
else
    bad "lego passes --accept-tos to run or lost it (v5: register carries it, run does not)"
fi
check_grep tools/tool-images/wrappers/dxp4800-lego.rs '\.arg\("run"\)' "lego puts app flags after the run subcommand (v5 takes subcommand-first)"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs '"--key-type"' "lego passes an explicit key-type flag"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs '"ec384"' "lego defaults to P-384 keys (no RSA fallback)"
# The ARI-disable flag must appear nowhere in the wrapper (the runtime
# smoke asserts the same; absence here is the static half).
if grep -qF -- '--ari-disable' tools/tool-images/wrappers/dxp4800-lego.rs; then
    bad "lego wrapper carries an ARI-disable flag (ARI must stay default-on)"
else
    ok "lego wrapper carries no ARI-disable flag (ARI stays default-on)"
fi
check_grep tools/tool-images/dxp4800-ldap.sh 'assert_san_set' "ldap asserts required-SAN coverage (fail loud on uncovered names)"
check_grep tools/tool-images/dxp4800-ldap.sh 'LC_ALL=C sort -u' "ldap dedups SANs byte-wise (no locale-dependent merge)"
check_grep tools/tool-images/dxp4800-ldap.sh 'ldap://127.0.0.1' "ldap keeps plaintext 389 on loopback (ldaps-only LAN)"
# Pebble E2E gates (review-3, CI-only issuance proof).
check_grep tools/pebble/images.pin 'PEBBLE_IMAGE=.*@sha256:[0-9a-f]{64}' "pebble image is digest-pinned"
check_grep tools/pebble/images.pin 'CHALLTESTSRV_IMAGE=.*@sha256:[0-9a-f]{64}' "challtestsrv image is digest-pinned"
check_grep tools/pebble/run-e2e.sh 'E2E-OK pebble-lego' "pebble E2E ends in a success receipt"
check_grep tools/pebble/run-e2e.sh 'PRIMARY_FQDN="nas102\.example\.test"' "pebble E2E uses a reserved .test placeholder FQDN"
check_grep tools/pebble/run-e2e.sh 'DNS_ZONE="example\.test"' "pebble E2E uses a reserved .test placeholder zone"
check_grep tools/pebble/run-e2e.sh 'set-cname' "pebble E2E stages the CNAME-delegation cell"
check_grep tools/pebble/run-e2e.sh 'dns-request-history' "pebble E2E proves validation queried every name"
check_grep tools/pebble/run-e2e.sh 'heimdal admin bind succeeds via chain \+ system root' "pebble E2E proves heimdal admin bind with chain-only CA + system root"
check_grep tools/pebble/run-e2e.sh 'samba reader bind succeeds via chain \+ system root' "pebble E2E proves samba reader bind with chain-only CA + system root"
check_grep tools/pebble/run-e2e.sh 'chain-only \(root missing\) still fails loud' "pebble E2E proves chain-only root-missing still fails loud"
check_grep tools/pebble/run-e2e.sh 'services=ldap versitygw' "pebble E2E covers the shared-state two-service field shape"
check_grep tools/pebble/run-e2e.sh 'differs from declared' "pebble E2E covers SAN-drift reissue with .prev kept"
check_grep tools/pebble/run-e2e.sh '"reused bundle" 120' "pebble E2E covers reuse without ACME traffic"
check_grep tools/pebble/run-e2e.sh 'kept live' "pebble E2E covers failed-renewal preservation"
check_grep tools/pebble/run-e2e.sh 'lacks required SANs' "pebble E2E covers consumer refusal of missing names"
# The exec-DNS provider is a static Rust helper baked into the lego
# image (distroless carries no shell for a script shebang). Same
# challtestsrv contract, same CNAME/corrupt cells, exercised by the
# same E2E assertions below.
check_grep tools/tool-images/wrappers/dxp4800-exec-dns.rs 'set-txt' "exec helper programs challtestsrv TXT (present)"
check_grep tools/tool-images/wrappers/dxp4800-exec-dns.rs 'clear-txt' "exec helper clears challtestsrv TXT (cleanup)"
check_grep tools/tool-images/wrappers/dxp4800-exec-dns.rs 'E2E_CORRUPT_NAMES' "exec helper keeps the per-service poison cell"
check_grep tools/tool-images/wrappers/dxp4800-exec-dns.rs 'E2E_CNAME_FROM' "exec helper keeps the CNAME-delegation cell"
check_grep tools/tool-images/dxp4800-lego.Containerfile 'COPY --from=rust-builder /tmp/fetched-exec-dns /usr/local/bin/dxp4800-exec-dns' "lego image bakes the static exec-DNS helper"
check_grep tools/pebble/run-e2e.sh 'EXEC_PATH=/usr/local/bin/dxp4800-exec-dns' "pebble E2E drives lego exec via the baked helper (no shell in image)"
if [[ -e tools/pebble/exec-dns.sh ]]; then
    bad "retired shell exec provider still present (distroless cannot run it)"
else
    ok "retired shell exec provider is gone (static helper replaced it)"
fi
# NAS-42: the standalone pebble-e2e.yml is gone; the E2E runs as the
# pebble job inside app-images.yml, gated by the detector verdict.
check_grep .github/workflows/app-images.yml 'run-e2e.sh' "pebble E2E runs in CI on lego/pebble paths"
check_grep tools/ci/detect-changes.sh 'dxp4800-samba' "pebble E2E CI triggers on samba image changes (alpha.15.6)"
check_grep .github/workflows/app-images.yml 'run_pebble' "pebble verdict gates the app-images E2E job (NAS-42)"
check_grep .github/workflows/app-images.yml 'pebble) scope="pebble"' "app-images gate maps the pebble job to the pebble scope (NAS-42)"
# The v5 CLI has no `renew` subcommand (`run` obtains or renews) and no
# `--ari-wait` flag (it is `--ari-wait-to-renew-duration`); the old
# broken call shape must never return.
if grep -q '"renew"' tools/tool-images/wrappers/dxp4800-lego.rs; then
    bad "lego entrypoint uses the nonexistent renew subcommand (v5: run obtains or renews)"
else
    ok "lego entrypoint uses run for obtain-or-renew (no dead renew subcommand)"
fi
if grep -qF -- '--ari-wait ' tools/tool-images/wrappers/dxp4800-lego.rs; then
    bad "lego entrypoint uses the nonexistent --ari-wait flag"
else
    ok "lego entrypoint uses no dead --ari-wait flag"
fi
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'DXP4800_LEGO_DNS_SKIP_PROPAGATION' "propagation skip switch is CI-only env-gated, never a declared param"
# Production disables ONLY the recursive-NS propagation pre-check
# (system/site DNS can split-horizon, negative-cache or lag); the
# authoritative-NS pre-check stays on with a 300s Cloudflare window.
# --dns.propagation.disable-ans appears only on the CI mock-DNS branch
# (which carries both flags).
check_grep tools/tool-images/wrappers/dxp4800-lego.rs '"--dns.propagation.disable-rns"' "lego passes the recursive-NS propagation skip flag"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs '"--dns.propagation.disable-ans"' "CI mock-DNS branch passes both propagation skip flags"
# Production disables ONLY the recursive-NS pre-check: the ans push must
# sit alone on the SKIP-gated CI branch, and an `} else {` must separate
# it from the production rns push (two rns pushes total: CI + production).
_ANS_LN="$(grep -nF -- '--dns.propagation.disable-ans' tools/tool-images/wrappers/dxp4800-lego.rs | cut -d: -f1 | head -n 1)"
_RNS_LNS="$(grep -nF -- '--dns.propagation.disable-rns' tools/tool-images/wrappers/dxp4800-lego.rs | cut -d: -f1)"
_RNS_SECOND="$(printf '%s\n' "${_RNS_LNS}" | sed -n '2p')"
_ELSE_BLOCK="$(sed -n "${_ANS_LN},${_RNS_SECOND}p" tools/tool-images/wrappers/dxp4800-lego.rs)"
if [[ "$(printf '%s\n' "${_RNS_LNS}" | grep -c . || true)" == "2" ]] \
    && [[ -n "${_ANS_LN}" && -n "${_RNS_SECOND}" ]] \
    && grep -q '} else {' <<<"${_ELSE_BLOCK}"; then
    ok "production lego call always disables only the recursive-NS propagation pre-check"
else
    bad "production lego call lost the rns-only shape (ans: ${_ANS_LN}, rns: ${_RNS_LNS})"
fi
unset _ANS_LN _RNS_LNS _RNS_SECOND _ELSE_BLOCK
DISABLE_ANS_CODE_HITS="$(grep -En '^[[:space:]]*[^#].*--dns\.propagation\.disable-ans' tools/tool-images/wrappers/dxp4800-lego.rs || true)"
DISABLE_ANS_LINE="$(printf '%s\n' "${DISABLE_ANS_CODE_HITS}" | cut -d: -f1 | head -n 1)"
DISABLE_ANS_WINDOW_START=$((DISABLE_ANS_LINE - 8))
(( DISABLE_ANS_WINDOW_START < 1 )) && DISABLE_ANS_WINDOW_START=1
DISABLE_ANS_CONTEXT=""
if [[ -n "${DISABLE_ANS_LINE}" ]]; then
    DISABLE_ANS_CONTEXT="$(sed -n "${DISABLE_ANS_WINDOW_START},$((DISABLE_ANS_LINE - 1))p" tools/tool-images/wrappers/dxp4800-lego.rs)"
fi
if [[ "$(printf '%s\n' "${DISABLE_ANS_CODE_HITS}" | grep -c . || true)" -eq 1 ]] \
    && [[ -n "${DISABLE_ANS_LINE}" ]] \
    && grep -qF 'DXP4800_LEGO_DNS_SKIP_PROPAGATION' <<<"${DISABLE_ANS_CONTEXT}"; then
    ok "disable-ans is never in the production branch (CI-only mock DNS)"
else
    bad "disable-ans escaped the CI-only propagation branch (${DISABLE_ANS_CODE_HITS})"
fi
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'CLOUDFLARE_PROPAGATION_TIMEOUT", "300"' "Cloudflare ANS propagation window defaults to 300s (exec CI unaffected)"
# VersityGW distroless contract (mirrors the lego half above).
check_grep tools/tool-images/dxp4800-versitygw.app.yaml 'version: 1\.12\.0-p2' "versitygw pins the upstream release (1.12.0) with the p2 EnvironmentFile patch"
check_grep tools/tool-images/dxp4800-versitygw.app.yaml 'environment_file: /run/dxp4800/secrets/versitygw.env' "versitygw delivers the root credential via EnvironmentFile (no secrets volume)"
check_grep tools/tool-images/dxp4800-versitygw.app.yaml 'base_pin: base-distroless\.pin' "versitygw tracks the distroless base pin (no forky, no shadow)"
check_grep tools/tool-images/dxp4800-versitygw.Containerfile 'gcr\.io/distroless/static-debian13@sha256:' "versitygw final stage is the pinned distroless base"
check_grep tools/tool-images/dxp4800-versitygw.Containerfile '^USER 1732$' "versitygw final stage runs as numeric uid 1732"
check_grep tools/tool-images/dxp4800-versitygw.Containerfile '^ENTRYPOINT \["/usr/local/sbin/dxp4800-versitygw"\]$' "versitygw final stage keeps the static entrypoint path"
# The python smoke client is CI host-side now (stdlib only): it stays in
# the tree but must never be baked into the distroless image.
check_grep tools/tool-images/dxp4800-versitygw-smoke.py 'SMOKE-S3-OK' "versitygw host-side smoke client still reports its receipt"
if grep -q 'smoke.py' tools/tool-images/dxp4800-versitygw.Containerfile; then
    bad "versitygw bakes the smoke client into the distroless image (host-side only)"
else
    ok "versitygw keeps the smoke client out of the distroless image"
fi
check_grep tools/build-tool-images.sh 'smoke_versitygw_hostside' "versitygw serving proof runs host-side (TLS + S3 round-trip + negatives)"
check_grep tools/tool-images/wrappers/dxp4800-versitygw.rs 'fn assert_bundle' "versitygw wrapper keeps the loud-fail TLS bundle assertion"
check_grep tools/tool-images/wrappers/dxp4800-versitygw.rs '"--iam-dir"' "versitygw gateway call keeps the IAM dir (no admin port, no webui)"
check_grep tools/tool-images/wrappers/dxp4800-versitygw.rs '"posix"' "versitygw gateway call keeps the posix backend"
echo "== distroless wrapper unit tests (cargo test, same crate the image builder stage compiles) =="
if command -v cargo >/dev/null 2>&1; then
    if CARGO_TARGET_DIR="${TMPDIR:-/tmp}/static-check-wrappers-target" \
        cargo test --offline --locked --manifest-path tools/tool-images/wrappers/Cargo.toml >/tmp/static-check-wrap-test.log 2>&1; then
        ok "wrapper unit tests pass: dxp4800-lego, dxp4800-versitygw, dxp4800-exec-dns"
    else
        bad "wrapper unit tests fail (see /tmp/static-check-wrap-test.log)"
        tail -n 15 /tmp/static-check-wrap-test.log
    fi
else
    bad "cargo not installed (wrapper unit tests cannot run)"
fi
# PEBBLE_VA_ALWAYS_VALID skips validation entirely and is forbidden
# everywhere (the E2E must prove real validation, never skip it).
# The E2E documents the prohibition; no activation may exist.
if grep -qF 'no VA_ALWAYS_VALID' tools/pebble/run-e2e.sh; then
    ok "pebble E2E documents the VA_ALWAYS_VALID prohibition"
else
    bad "pebble E2E must document that validation is never skipped"
fi
VA_HITS="$(grep -rn --exclude=run-static-checks.sh -- 'VA_ALWAYS_VALID=1\|VA_ALWAYS_VALID"' tools/ tests/ builder/ site-services/ 2>/dev/null || true)"
if [[ -n "${VA_HITS}" ]]; then
    bad "PEBBLE_VA_ALWAYS_VALID is activated somewhere (validation must never be skipped)"
else
    ok "VA_ALWAYS_VALID is never activated (validation is always performed)"
fi
# Test-only knobs must not be expressible from site.yaml: the
# declaration carries none of them (generate renders Environment=
# lines only from declared params).
if grep -E 'DXP4800_|EXEC_PATH|LEGO_CA|minica|challtestsrv|pebble|14000|8053|8055' tools/tool-images/dxp4800-lego.app.yaml; then
    bad "lego declaration leaks a CI-only test knob (test path must stay unreachable from site.yaml)"
else
    ok "lego declaration carries no test-only knob (site.yaml cannot enable the test path)"
fi
# minica is CI-only: present as the E2E trust anchor, absent from
# everything shipped (images, services, builders).
if grep -rli 'minica' tools/tool-images site-services builder 2>/dev/null; then
    bad "minica present outside tools/pebble (must stay CI-only)"
else
    ok "minica absent from shipped trees (CI-only trust anchor)"
fi
# The E2E pod publishes no ports (challtestsrv mgmt API is
# unauthenticated: isolation is the only guard).
PUB_HITS="$(grep -En -- '-p[0-9]|--publish' tools/pebble/run-e2e.sh || true)"
if [[ -n "${PUB_HITS}" ]]; then
    bad "pebble E2E publishes pod ports (mgmt API must stay pod-local)"
else
    ok "pebble E2E publishes no ports (isolated pod)"
fi
# Samba three-share gates (final form: Public / Private / TimeMachine).
check_grep site-services/samba/shares.conf.tmpl '\[Public\]' "shares template carries Public"
check_grep site-services/samba/shares.conf.tmpl '\[Private\]' "shares template carries Private"
check_grep site-services/samba/shares.conf.tmpl 'path = @SMB_PRIVATE_PATH@/%U' "Private serves per-user %U dirs"
check_grep site-services/samba/shares.conf.tmpl 'guest ok = no' "shares template denies guests on every share"
check_grep tools/tool-images/dxp4800-samba.sh 'ensure_private_dirs' "samba enforces Private/%U 0700 at every start"
check_grep tools/tool-images/dxp4800-samba.sh 'chmod 700' "samba Private dirs are kernel-enforced 0700"
check_grep tools/tool-images/dxp4800-samba.sh 'PRIVATE_GUEST_PATH' "samba Private dirs target the guest path (PRIVATE_GUEST_PATH)"
check_grep tools/tool-images/dxp4800-samba.sh '\[Private\]' "samba smoke proves the production [Private] %U isolation shape"
if grep -q 'private_host_path' tools/tool-images/dxp4800-samba.sh; then
    bad "samba entrypoint still references private_host_path (container must use private_guest_path only)"
else
    ok "samba entrypoint has no private_host_path reference (volume source only)"
fi
check_grep tools/build-tool-images.sh 'DXP4800_SAMBA_SMOKE_UNUSED_HOST_DIR=/mnt/tank/private' "pod smoke passes the host!=guest Private regression cell"
check_grep tools/tool-images/dxp4800-samba.sh 'SMOKE_PASS2' "samba smoke uses a second user for the isolation proof"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'private_host_path' "samba declares the Private base path"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'public_group' "samba declares the Public LDAP group (canonical ledger, rendered as @group)"
check_grep tools/build-tool-images.sh 'smoke_samba_via_heimdal' "samba pod smoke runs against LDAP+Heimdal (production path)"
check_grep tools/build-tool-images.sh 'smoke_ldap' "ldap has an independent image smoke"
check_grep tools/build-tool-images.sh 'smoke_heimdal_via_ldap' "heimdal has a pod smoke against a throwaway directory"
check_grep tools/build-tool-images.sh '1735:1734:640' "pod smoke proves the production m-key perms"
check_grep tools/build-tool-images.sh 'entrypoint kstash' "host-side kstash bypasses the image entrypoint (args are not entrypoint commands)"
check_grep tools/build-tool-images.sh 'kstash-krb5.conf' "orchestrator kstash runs with an explicit realm config (seal/unseal fail on realm mismatch)"
check_grep tools/build-tool-images.sh 'DXP4800_HEIMDAL_MKEY_FILE' "heimdal smoke consumes the orchestrator master key (never mints a realm-less one)"
check_grep rust/dxp4800-site/src/generate/render.rs "AddHost=" "ldap/heimdal quadlets pin the FQDN to the internal VIP via AddHost"
if grep -q '"Hosts=' rust/dxp4800-site/src/generate/render.rs; then
    bad "generated quadlets must not use the unsupported Hosts= key"
else
    ok "generated quadlets never emit Hosts= (Podman quadlet generator rejects it)"
fi
check_grep rust/dxp4800-site/tests/converge.rs 'podman-system-generator' "CI feeds generated quadlets through the real Podman quadlet generator"
check_grep rust/dxp4800-site/tests/converge.rs 'DXP4800_QUADLET_GENERATOR' "generator test prefers the pinned real quadlet generator"
check_grep .github/workflows/ci.yml 'QUADLET_DEB_SHA256' "CI pins and checksum-verifies the real quadlet generator (podman >= 5.3)"
check_grep tools/tool-images/dxp4800-samba.sh '/etc/samba/keytab/nas.keytab' "samba consumes the production keytab path (KDC /keytab/nas.keytab via shared dir)"
check_grep tools/tool-images/dxp4800-samba.app.yaml '/etc/samba/keytab:ro' "samba mounts the shared keytab dir read-only"
check_grep .github/workflows/app-images.yml 'ignore-unfixed' "app vuln gate blocks fixable HIGH/CRITICAL"
check_grep tools/build-tool-images.sh 'load-back image ID mismatch for' "eleventh-review finding 8 load-back fails loud on a torn/foreign/swapped tarball (save-path negative)"
check_grep tools/build-tool-images.sh 'load-back USER metadata lost for' "eleventh-review finding 8 load-back fails loud on lost USER metadata"
check_grep tools/build-tool-images.sh 'load-back entrypoint/cmd metadata lost for' "eleventh-review finding 8 load-back fails loud on lost entrypoint metadata"
check_grep tools/build-tool-images.sh 'declaration promises' "eleventh-review finding 8 reloaded USER must match the declaration"
check_grep tools/build-tool-images.sh 'DXP4800_SMOKE_MINIMAL' "eleventh-review finding 8 roundtrip re-probe is minimal start (E2E runs once, not re-run)"
check_grep .github/workflows/app-images.yml 'PR and main run the same shape' "eleventh-review finding 8 PR and main run the same load-back shape (roundtrip unconditional)"
check_grep .github/workflows/ci.yml 'qemu-gitops-test' "ci runs the GitOps QEMU loop"
check_grep .github/workflows/ci.yml 'qemu-gitops' "publish waits for the GitOps loop"
if grep -q 'tool-images:' .github/workflows/ci.yml; then
    bad "ci.yml still runs a tool-images job (moved to app-images.yml)"
else
    ok "ci.yml has no tool-images job (GHCR workflow owns it)"
fi
if grep -qE 'dxp4800-tool-(smart|iscsi|borg)_' .github/workflows/ci.yml; then
    bad "publish still stages tool tarballs (OS assets only)"
else
    ok "publish stages OS assets only (no tool tarballs)"
fi
check_grep tools/build-tool-images.sh 'targetcli --version' "iscsi image has a harmless smoke probe"
check_grep tools/build-tool-images.sh 'netavark' "build script documents the no-host-build rule (netavark/nftables)"

echo "== tool app declarations (canonical waivers, GHCR refs) =="
# Alpha.13: each tool image is an app with a declaration
# (tools/tool-images/<job>.app.yaml): identity, APP version, GHCR ref,
# runtime user, smoke proof, healthcheck, privileges with reasons, scan
# waivers. Distribution moved to GHCR at the app's own version, so the
# declaration pins image == ghcr.io/chalharu/dxp4800-<job>:<version> with
# version == <upstream>-p<N>. Hardened and waiver-free (alpha.12 remand):
# images run with least privilege; samba/kdc run as root because their
# upstream processes require it, with path-scoped YAML waivers and explicit
# measured reasons. There is no plain .trivyignore, and trivy.yaml is the
# single operator-visible pointer to .trivyignore.yaml. This block proves:
# declarations complete + consistent with the build script, base pin and
# Containerfiles (USER + HEALTHCHECK), version/ref agreement, the
# renderer deterministic and traced 1:1 to the declarations, the full
# scan green with the rendered ignorefile applied, and the scanner armed (the negative control MUST fail). Contract
# (alpha.13): declarations also carry model/capabilities_max/network/
# devices/volumes/params — the declaration-fixed boundary the site
# cannot override (docs/app-image-contract.md).
BUILT_JOBS="smart iscsi borg samba ldap heimdal lego discovery versitygw notify-gmail notify-line sni-divert"
for tool_job in ${BUILT_JOBS}; do
    decl="tools/tool-images/dxp4800-${tool_job}.app.yaml"
    decl_version="$(grep -E '^version: ' "${decl}" | head -n 1 | sed 's/^version: //')"
    if [[ -f "${decl}" ]] \
        && grep -qE "^app: ${tool_job}$" "${decl}" \
        && grep -qE "^version: [0-9]+(\.[0-9]+)+-p[0-9]+$" "${decl}" \
        && grep -qE "^image: ghcr\\.io/chalharu/dxp4800-${tool_job}:${decl_version}$" "${decl}" \
        && grep -qE "^containerfile: dxp4800-${tool_job}.Containerfile$" "${decl}" \
        && { grep -qE "^base_pin: base.pin$" "${decl}" \
             || grep -qE "^base_pin: base-forky.pin$" "${decl}" \
             || grep -qE "^base_pin: base-distroless.pin$" "${decl}"; } \
        && grep -qE "^smoke:$" "${decl}" && grep -qE "^  run: .+$" "${decl}" \
        && grep -qE "^  expect: .+$" "${decl}" \
        && grep -qE "^user: .+$" "${decl}" \
        && grep -qE "^healthcheck: .+$" "${decl}" \
        && grep -qE "^privileges:$" "${decl}" && grep -qE "^[[:space:]]*- grant: .+$" "${decl}" \
        && grep -qE "^scan_waivers:" "${decl}" \
        && grep -qE "^model: (job|service|plugin)$" "${decl}" \
        && grep -qE "^capabilities_max: \[" "${decl}" \
        && grep -qE "^network:$" "${decl}" \
        && grep -qE "^devices:$" "${decl}" \
        && grep -qE "^volumes:" "${decl}" \
        && grep -qE "^params:" "${decl}"; then
        ok "app declaration complete: ${tool_job} (${decl_version})"
    else
        bad "app declaration incomplete or malformed: ${tool_job}"
    fi
    # The declared runtime user must match the Containerfile USER. Root
    # is allowed only where the declaration states the measured reason
    # (samba smbd user-switching); it carries a path-scoped DS-0002 YAML
    # waiver. Everything else runs non-root (kdc: dedicated uid 1733).
    decl_user="$(grep -E '^user: ' "${decl}" | head -n 1 | sed 's/^user: //')"
    if [[ -n "${decl_user}" ]] \
        && grep -qE "^USER ${decl_user}$" "tools/tool-images/dxp4800-${tool_job}.Containerfile"; then
        ok "image USER matches the declaration: ${tool_job} (uid ${decl_user})"
    else
        bad "image USER does not match the declaration: ${tool_job}"
    fi
    if [[ "${decl_user}" != root && "${decl_user}" != 0 ]]; then
        # The image creates exactly that uid (no dangling USER).
        if grep -qE "useradd [^\\]* -u ${decl_user}( |$)" "tools/tool-images/dxp4800-${tool_job}.Containerfile"; then
            ok "image creates uid ${decl_user}: ${tool_job}"
        else
            bad "image does not create uid ${decl_user}: ${tool_job}"
        fi
    else
        if grep -qiE 'root' "${decl}" \
            && grep -qE '^[[:space:]]*- grant: .*capabilit' "${decl}"; then
            ok "root image states its measured reason and capability set: ${tool_job}"
        else
            bad "root image lacks a measured reason/capability declaration: ${tool_job}"
        fi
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
    smoke_expect="$(grep -E '^  expect: ' "${decl}" | head -n 1 | sed 's/^  expect: //; s/"//g')"
    if [[ -n "${smoke_expect}" ]] && grep -qF -- "${smoke_expect}" tools/build-tool-images.sh; then
        ok "declared smoke is the built probe: ${tool_job} (${smoke_expect})"
    else
        bad "declared smoke not found in build probes: ${tool_job}"
    fi
done
# Declaration <-> Containerfile relation: twelve built images, no
# declared-only stubs (bijection).
if [[ "$(compgen -G 'tools/tool-images/dxp4800-*.Containerfile' | wc -l)" -eq 12 \
    && "$(compgen -G 'tools/tool-images/dxp4800-*.app.yaml' | wc -l)" -eq 12 ]]; then
    ok "twelve Containerfiles, twelve declarations (bijection, no stubs)"
else
    bad "Containerfile/declaration count broke (want 12 Containerfiles + 12 declarations)"
fi
# Samba is a standalone member (not an AD DC): root by upstream's smbd
# model, a measured capability set (SYS_ADMIN removed), an explicit NONE
# probe, exact suite pin, and the destructive Kerberos smoke wired into
# the build script. The KDC is a separate member-safe app.
SAMBA_DECL="tools/tool-images/dxp4800-samba.app.yaml"
SAMBA_CF="tools/tool-images/dxp4800-samba.Containerfile"
if grep -qE '^version: 4\.2[0-9]+\.[0-9]+-p[0-9]+$' "${SAMBA_DECL}" \
    && grep -qE '^containerfile: dxp4800-samba\.Containerfile$' "${SAMBA_DECL}" \
    && grep -qE '^base_pin: base-forky\.pin$' "${SAMBA_DECL}" \
    && grep -qE '^user: 0$' "${SAMBA_DECL}" \
    && grep -qE '^USER 0$' "${SAMBA_CF}" \
    && grep -qE '^HEALTHCHECK NONE$' "${SAMBA_CF}" \
    && grep -qF 'samba=2:4.25.4+dfsg-1' "${SAMBA_CF}" \
    && grep -qF 'capabilities_max: [NET_BIND_SERVICE, SETUID, SETGID, CHOWN, DAC_OVERRIDE]' "${SAMBA_DECL}" \
    && ! grep -qE '^capabilities_max:.*(SYS_ADMIN|NET_ADMIN)' "${SAMBA_DECL}" \
    && grep -qF 'DXP4800_SAMBA_SMOKE=1' tools/build-tool-images.sh \
    && grep -qF '*SMOKE-OK*)' tools/build-tool-images.sh; then
    ok "samba is a standalone member (forky base, measured caps, smoke proven)"
else
    bad "samba declaration/Containerfile/build wiring is incomplete"
fi
# Multi-stage since the syncrepl client compiles in-image: the FINAL
# (runtime) stage must equal the forky pin, and the rust-builder stage
# must share the same base (the client links glibc dynamically, so a
# builder/runtime libc skew would break it at startup).
SAMBA_FORKY_PIN="$(grep -E '^DEBIAN_FORKY_IMAGE=' tools/tool-images/base-forky.pin | cut -d= -f2)"
if [[ "$(grep -E '^FROM ' "${SAMBA_CF}" | tail -n 1 | cut -d' ' -f2)" == "${SAMBA_FORKY_PIN}" ]]; then
    ok "samba Containerfile final FROM equals the forky base pin"
else
    bad "samba Containerfile final FROM does not equal base-forky.pin"
fi
if [[ "$(grep -E '^FROM ' "${SAMBA_CF}" | head -n 1 | cut -d' ' -f2)" == "${SAMBA_FORKY_PIN}" ]]; then
    ok "samba rust-builder shares the forky base (client glibc matches runtime)"
else
    bad "samba rust-builder diverges from base-forky.pin (client/runtime libc skew)"
fi
unset SAMBA_FORKY_PIN
check_grep tools/tool-images/dxp4800-discovery.Containerfile 'sha256sum -c' "discovery image wsdd2 deb is hash-verified before install"
if grep -qE 'avahi|wsdd2' tools/tool-images/dxp4800-samba.Containerfile; then
    bad "samba image still co-locates avahi/wsdd2 (must move to discovery app)"
else
    ok "samba image no longer co-locates avahi/wsdd2"
fi
if grep -qE '^[[:space:]]+python3-samba([=[:space:]]|$)' tools/tool-images/dxp4800-samba.Containerfile; then
    bad "samba image installs python3-samba (member server must stay interpreter-free)"
else
    ok "samba image has no python3-samba (member server uses no samba-tool)"
fi
# Review4 item-4: no python* package at all in the samba install set
# (comments may name python3-samba as deliberately absent; only the RUN
# install lines count). Capture-then-grep, never a live pipe (SC2337).
_run_lines="$(grep -E '^\s*RUN ' tools/tool-images/dxp4800-samba.Containerfile || true)"
if grep -qwE 'python3?(\.[0-9]+)?' <<<"${_run_lines}"; then
    bad "samba image installs a python interpreter package (member must stay interpreter-free)"
else
    ok "samba image installs no python interpreter package"
fi
check_grep builder/build.sh 'zfsutils-linux.*\+dxp4800.1' "build repackages zfsutils without python3 (review3 item-2)"
check_grep builder/build.sh 'arc_summary' "repack inventory covers the python stats helpers (review3 item-2)"
check_grep builder/mkosi.conf 'repackaged deb' "mkosi declares the interpreter-free host (review3 item-2)"
check_grep tools/tool-images/dxp4800-samba.sh 'GROUPS_' "entrypoint parses the GROUPS_ contract (dashed usernames included)"
check_grep rust/dxp4800-outbox/src/lib.rs 'CORRUPT record' "outbox reports corrupt records loudly (minor)"
check_grep rust/dxp4800-site/src/fetch/txn.rs '\.site-sha write failed' "fetch fails loud when the SHA marker cannot be written (minor)"
check_grep updater/update.sh 'UKI read-back hash verified' "updater verifies installed UKI bytes by hash (minor)"
# No declared-only stubs remain: every declaration names a real
# Containerfile present on disk (the bijection count above pins the
# totals; the build script fails closed on a missing Containerfile).
_STUBS="$(grep -rL '^containerfile: dxp4800-.*\.Containerfile$' tools/tool-images/dxp4800-*.app.yaml || true)"
if [[ -z "${_STUBS}" ]]; then
    ok "every declaration names a real Containerfile (no stubs)"
else
    bad "declaration without a real Containerfile: ${_STUBS}"
fi
# Versitygw is a real buildable app now (validation accepts enabling
# it); the samba healthcheck:none carries its reason in the
# declaration, not tribal lore.
if grep -qE "^enableable: true$" tools/tool-images/dxp4800-versitygw.app.yaml \
    && grep -qE "^containerfile: dxp4800-versitygw\.Containerfile$" tools/tool-images/dxp4800-versitygw.app.yaml \
    && ! grep -qE "^version: 0\.0\.0-p0$" tools/tool-images/dxp4800-versitygw.app.yaml; then
    ok "versitygw is enabled-buildable (enableable: true, real image)"
else
    bad "versitygw is not enabled-buildable (want enableable: true + real image)"
fi
if grep -qE "^healthcheck: none$" tools/tool-images/dxp4800-samba.app.yaml \
    && grep -qiE "no-container-probe|no in-container.*probe|deliberate" \
        tools/tool-images/dxp4800-samba.app.yaml; then
    ok "samba healthcheck:none carries its reason"
else
    bad "samba healthcheck:none lacks a reason comment"
fi
# Contract boundary: the site must not smuggle removed keys. The schema
# rejects them; this grep proves no example, doc, or test reintroduces
# them as if they were still site-settable (fixtures asserting the
# rejection itself are the only exception).
REMOVED_LEFT="$(grep -rn --include='site.yaml.example' -E '^      (network|devices|capabilities|config):' config/ || true)"
if [[ -n "${REMOVED_LEFT}" ]]; then
    bad "removed site keys survive in the example (declaration-fixed): ${REMOVED_LEFT}"
else
    ok "example carries no declaration-fixed keys (network/devices/capabilities)"
fi
# The public example stays within declaration bounds (params only,
# in-range, no secrets), ignoring the placeholder digests. Proven by the
# cargo schema suite (example_file_is_shape_valid_with_placeholder_digests_only,
# run by the workspace test step above) — assert the proof still exists
# here so deleting the test cannot silently drop the gate.
check_grep rust/dxp4800-site/tests/schema.rs 'example_file_is_shape_valid_with_placeholder_digests_only' "example params stay within declaration bounds (contract in-range, Rust suite)"
check_grep rust/dxp4800-site/tests/schema.rs 'placeholder digest' "example-in-range test keeps the placeholder-only exemption explicit"
# HEALTHCHECK shape matches the declaration: genuine probe where
# long-lived (iscsi exercises the LIO plane), explicit NONE for the
# run-to-completion oneshots (no listener to probe).
check_grep tools/tool-images/dxp4800-iscsi.Containerfile 'targetcli", "/iscsi", "ls"' "iscsi HEALTHCHECK probes the LIO plane"
check_grep tools/tool-images/dxp4800-smart.Containerfile 'HEALTHCHECK NONE' "smart HEALTHCHECK explicitly opts out (oneshot)"
check_grep tools/tool-images/dxp4800-borg.Containerfile 'HEALTHCHECK NONE' "borg HEALTHCHECK explicitly opts out (oneshot)"
# Scanner waivers are YAML-only (review-1 item-9): a plain /.trivyignore
# is forbidden, and trivy.yaml MUST point at .trivyignore.yaml so the
# shared linter service (which copies trivy.yaml + the YAML ignore into
# its workspace) reads the same rules. Every entry carries id, a
# paths/purls scope, a statement, and an expiry.
if [[ -f .trivyignore ]]; then
    bad "plain .trivyignore present (waivers must be YAML + trivy.yaml)"
else
    ok "no plain .trivyignore (YAML waiver is canonical)"
fi
if [[ -f trivy.yaml ]] \
    && grep -qE '^ignorefile: \.trivyignore\.yaml$' trivy.yaml; then
    ok "trivy.yaml points at the path-scoped .trivyignore.yaml"
else
    bad "trivy.yaml missing or not pointing at .trivyignore.yaml"
fi
if python3 - <<'PYEOF'
import sys
from datetime import datetime, timezone
import yaml
path = ".trivyignore.yaml"
try:
    with open(path) as fh:
        doc = yaml.safe_load(fh) or {}
except FileNotFoundError:
    print(f"missing {path}")
    sys.exit(1)
entries = (doc.get("misconfigurations") or []) + (doc.get("vulnerabilities") or [])
if not entries:
    print(f"{path}: no entries")
    sys.exit(1)
for entry in entries:
    if not entry.get("id") or not entry.get("statement"):
        print(f"{path}: entry without id+statement: {entry}")
        sys.exit(1)
    if not entry.get("paths") and not entry.get("purls"):
        print(f"{path}: entry without a paths/purls scope: {entry}")
        sys.exit(1)
    stamp = entry.get("expired_at")
    if not stamp:
        print(f"{path}: entry without expired_at: {entry}")
        sys.exit(1)
    try:
        expiry = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        print(f"{path}: expired_at is not RFC3339: {stamp!r}")
        sys.exit(1)
    if expiry <= datetime.now(timezone.utc):
        print(f"{path}: waiver expired at {stamp}: {entry.get('id')}")
        sys.exit(1)
print(f"scoped waiver entries: {len(entries)}")
PYEOF
then
    ok "path-scoped YAML waivers carry id+scope+statement+future expiry"
else
    bad ".trivyignore.yaml is missing or has an unscoped/unreasoned/expired entry"
fi
# Waivers usable AND gated: every scan_waivers entry must carry a rule +
# a reason (shape-checked here). `scan_waivers` remains the mechanism for
# image-CVE waivers rendered by the app-images workflow; config
# misconfigurations use the YAML above. The two are not interchangeable
# and the declarations carry one time-boxed image-CVE waiver
# (CVE-2026-150246, removal-tracked) today.
# Waivers usable AND gated: every scan_waivers entry must carry a rule +
# a reason (shape-checked here), the renderer stays deterministic, and
# every rendered rule line traces to a declared waiver (no side-channel
# exemptions). One time-boxed image-CVE waiver exists
# (CVE-2026-150246, removal-tracked); the one config waiver (samba
# DS-0002) is path-scoped in .trivyignore.yaml, so the scan runs
# clean — but the mechanism accepts a reasoned waiver without a gate
# change (previously the gate forced `scan_waivers: []`, which made the
# whole mechanism unusable).
if python3 - <<'PYEOF'
import glob, sys
import yaml
count = 0
for path in sorted(glob.glob("tools/tool-images/dxp4800-*.app.yaml")):
    with open(path) as fh:
        decl = yaml.safe_load(fh)
    waivers = decl.get("scan_waivers")
    if not isinstance(waivers, list):
        print(f"bad shape in {path}: scan_waivers must be a list")
        sys.exit(1)
    for entry in waivers:
        if (
            not isinstance(entry, dict)
            or not entry.get("rule")
            or not str(entry.get("rule")).strip()
            or not entry.get("reason")
            or not str(entry.get("reason")).strip()
        ):
            print(f"reason-less waiver in {path}: {entry!r}")
            sys.exit(1)
        count += 1
print(f"waiver entries: {count}")
PYEOF
then
    ok "scan_waivers entries carry rule + reason (usable mechanism)"
else
    bad "scan_waivers shape broke (each waiver needs rule + reason)"
fi
./tools/tool-images/render-trivyignore.sh > /tmp/dxp4800-render-a.ignore
./tools/tool-images/render-trivyignore.sh > /tmp/dxp4800-render-b.ignore
if cmp -s /tmp/dxp4800-render-a.ignore /tmp/dxp4800-render-b.ignore; then
    ok "waiver renderer deterministic"
else
    bad "waiver renderer nondeterministic"
fi
# Every rendered rule line traces to a declared waiver (count equality:
# the renderer is the ONLY path from declaration to ignore input).
# Rule IDs are CVE/GHSA/DS tokens: match caps/digits/dashes to the space.
RENDERED_RULES="$(grep -cE '^[A-Z0-9-]+ ' /tmp/dxp4800-render-a.ignore || true)"
DECLARED_WAIVERS="$(python3 -c "
import glob
import yaml
n = 0
for p in sorted(glob.glob('tools/tool-images/dxp4800-*.app.yaml')):
    n += len(yaml.safe_load(open(p)).get('scan_waivers') or [])
print(n)
")"
if [[ "${RENDERED_RULES}" == "${DECLARED_WAIVERS}" ]]; then
    ok "rendered ignore traces 1:1 to declared waivers (${RENDERED_RULES} rule(s))"
else
    bad "rendered ignore (${RENDERED_RULES}) != declared waivers (${DECLARED_WAIVERS})"
fi
# Trivy on the tool images with the rendered ignorefile: the full scan
# must pass; the negative fixture MUST fail (scanner armed — an
# always-green scanner would prove nothing).
if command -v trivy >/dev/null 2>&1; then
    if trivy config --skip-check-update --skip-version-check --disable-telemetry \
            --quiet --format table --exit-code 1 \
            tools/tool-images/ >/tmp/dxp4800-trivy-apps.txt 2>&1; then
        ok "trivy green on tool images via trivy.yaml -> .trivyignore.yaml"
    else
        bad "trivy flags tool images (see /tmp/dxp4800-trivy-apps.txt)"
    fi
    # Scope control: from a directory without trivy.yaml the same scan
    # MUST report the waived findings, so the YAML waiver cannot silently
    # widen to a repo-wide exemption.
    if ( cd /tmp && trivy config --skip-check-update --skip-version-check \
            --disable-telemetry --quiet --format table --exit-code 1 \
            "${REPO_ROOT}/tools/tool-images/" >/tmp/dxp4800-trivy-scope.txt 2>&1 ); then
        bad "trivy scope control passed (waiver is not path-scoped)"
    elif grep -q 'DS-0002' /tmp/dxp4800-trivy-scope.txt; then
        ok "trivy scope control still flags DS-0002 without the config (path scope proven)"
    else
        bad "trivy scope control failed for the wrong reason (see /tmp/dxp4800-trivy-scope.txt)"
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

echo "== GitOps loop (converge, generate, early boot, fetch) =="
# Alpha.13: one YAML is the whole site declaration; the converger takes only
# its path, the generator renders system-persist atomically (last-known-good
# kept), early boot consumes the generation from /run, the fetcher pulls a
# data-only snapshot (no git on the host). The gate proves: the QEMU loop
# test exists and CI runs it, the example stays shape-valid, early boot
# parses no YAML, the fetch carries no git, podman calls use declared
# network modes only (no netavark, no /dev passthrough, no --privileged),
# no localhost tool refs survive outside tests, no site values leak into
# public code, and every generated timer has a unit to trigger.
check_grep tests/qemu-gitops-test.sh 'ALL GITOPS QEMU SCENARIOS PASSED' "gitops QEMU test covers all nine scenarios"
check_grep tests/qemu-gitops-test.sh 'stale slot-b UKI removed' "gitops test returns to slot-a before the replay asserts (fake slot-b scaffolding removed)"
check_grep tests/qemu-gitops-9b-test.sh 'counted degraded boot must autoreboot' "9b shard proves counted autoreboot + fallback (M-2 shared-broken, last resort)"
check_grep tests/qemu-gitops-9b-test.sh 'beyond baseline' "9b shard asserts by baseline diff (M-2, not re-counted leftovers)"
check_grep tests/qemu-rollback-test.sh 'races SSH readiness' "rollback tests poll the bless line boundedly (no single-shot journal grep)"
check_grep .github/workflows/ci.yml 'qemu-gitops-test' "ci runs the gitops QEMU test"
check_grep .github/workflows/ci.yml 'Probe acceleration' "ci records the KVM/TCG measurement (timeout rationale)"
if grep -q 'qemu-mechanism' .github/workflows/ci.yml \
    || compgen -G 'tests/qemu-mechanism*' > /dev/null \
    || compgen -G 'deploy/*.sh' > /dev/null; then
    bad "old deploy-mechanism references survive (seal window abolished)"
else
    ok "no deploy-mechanism references (slot-write path abolished)"
fi
if grep -rq --include='*.py' --include='*.sh' -E 'yaml\.safe_load|yaml\.load' builder/mkosi.skeleton/usr/libexec/dxp4800/early-config builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator 2>/dev/null; then
    bad "early boot parses YAML (consumer must only read the generation)"
else
    ok "early boot parses no YAML (pure generation consumer)"
fi
# PM-14 safe_load-only gate: the only blessed YAML entry points are
# yaml.safe_load and the duplicate-rejecting SafeLoader subclass in
# site_schema.load_yaml_no_dup (Loader=_DupLoader). Anything else
# (yaml.load with the default Loader, unsafe_load, full_load, CSafeLoader
# games, or `from yaml import load`) is a deserialization-risk change and
# fails closed here.
if grep -rn --include='*.py' -E 'yaml\.unsafe_load|yaml\.full_load|CSafeLoader|CLoader|from yaml import (load|full_load|unsafe_load)' updater/ site-services/ tools/ 2>/dev/null; then
    bad "unsafe YAML loader in tree (safe_load / _DupLoader only)"
else
    ok "no unsafe YAML loaders (safe_load / _DupLoader only)"
fi
if grep -rn --include='*.py' -E 'yaml\.load\(' updater/ site-services/ tools/ 2>/dev/null | grep -v 'Loader=_DupLoader' | grep -v 'yaml\.load(fh, Loader' ; then
    bad "yaml.load without the audited _DupLoader (use safe_load or load_yaml_no_dup)"
else
    ok "yaml.load appears only with the audited _DupLoader"
fi
# Skeleton Python (early boot) must not parse YAML at all: the boot path
# is a pure generation consumer (PM-14 minor: `from yaml import ...` in
# skeleton Python would dodge the updater/ gate above by directory).
if grep -rn --include='*.py' -E 'import yaml|from yaml' builder/mkosi.skeleton/ 2>/dev/null; then
    bad "skeleton Python imports yaml (early boot must not parse YAML)"
else
    ok "skeleton Python is yaml-free (pure generation consumer)"
fi
# Alpha.13 review gates (additional instruction doc 2, blockers/majors):
# each invariant below is a "real-hardware breaks" class the QEMU/stub
# fixtures used to wave through.
check_grep builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator 'CONTAINERS_DIR' "generator targets podman quadlet dirs (never /run/systemd/system for .container)"
check_grep rust/dxp4800-site/src/converge/base.rs 'transient or generated' "converge never enables generated units (generator owns the wants symlinks)"
check_grep rust/dxp4800-site/src/converge.rs 'boot_id' "pending/rejected reconciles on boot_id (no premature rejected before reboot)"
check_grep rust/dxp4800-site/src/converge.rs 'converge.lock' "converge serializes on a state lock (no concurrent runs)"
check_grep rust/dxp4800-site/src/fetch.rs 'validate_bootstrap' "fetcher validates the bootstrap snapshot before install (last-known-good kept)"
check_grep rust/dxp4800-site/src/fetch.rs 'fetch.conf' "fetch source is bootstrap data outside the declaration (no self-reference)"
check_grep rust/dxp4800-site/src/generate.rs 'require_safe' "generation re-validates timer/env/device values (injection defense in depth)"
check_grep rust/dxp4800-site/src/schema.rs 'load_yaml_no_dup' "duplicate YAML keys are rejected (silent-override guard)"
check_grep rust/dxp4800-site/src/generate/render.rs 'ALL is forbidden' "capabilities ALL is forbidden (least privilege)"
check_grep rust/dxp4800-site/src/fetch.rs 'dest_rel == "site\.yaml"' "fetcher places site.yaml 0600 (not world-readable)"
check_grep builder/mkosi.build 'NOT staged' "provision-admin stays out of the image (baked uid sudoers replaces it)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-converge.path 'admin.pub' "path unit watches the admin key (rotation converges without YAML edit)"
# Updater payload completeness: every updater-internal module imported by
# the staged site binaries must be staged into the image, or the guest
# converger dies at boot (seen in QEMU: missing inputs failed the image
# build loudly — never a silent guest). The declarations ride along in
# app-declarations/ (same versioning).
check_grep builder/mkosi.build 'dxp4800-site-converge' "image stages the site binaries (guest converge runs compiled code)"
if grep -q 'app-declarations' builder/mkosi.build; then
    bad "Base still stages app declarations (contracts belong in app images)"
else
    ok "Base no longer stages app declarations (contract separation)"
fi
check_grep tools/tool-images/dxp4800-ldap.Containerfile 'COPY dxp4800-ldap.app.yaml /app-contract/app.yaml' "ldap contract is baked into the app image"
check_grep tools/tool-images/dxp4800-samba.Containerfile 'COPY shares.conf.tmpl /app-contract/shares.conf.tmpl' "samba template is baked into the app image"
# Payload-list parity: builder/build.sh stages the Rust bins into
# .site-payload while builder/mkosi.build installs them — the site-bin
# loops name the same set on both sides (a bin missing from either
# breaks the image build loudly via the fail-loud gates below, never a
# silent guest gap). The service binaries ride the same payload under
# their unit ExecStart names; the QEMU guest suites prove every unit
# starts.
check_grep builder/build.sh 'for bin in dxp4800-site-converge dxp4800-site-fetch' "build payload stages the site binaries"
check_grep builder/mkosi.build 'for bin in dxp4800-site-converge dxp4800-site-fetch' "image installs the site binaries"
check_grep builder/build.sh 'dxp4800-json' "build payload stages the JSON helper"
check_grep builder/mkosi.build 'dxp4800-json' "image installs the JSON helper"
if grep -qF 'dxp4800-*.app.yaml' builder/build.sh; then
    bad "build payload still carries app declarations"
else
    ok "build payload carries no app declarations (contract separation)"
fi
check_grep builder/build.sh 'missing Rust bin' "build payload fails loud on a missing Rust bin (no silent guest gap)"
check_grep builder/mkosi.build 'mkosi\.build\(site[a-z-]*\): missing' "image staging fails loud on a missing payload input (no silent guest gap)"
if grep -nE 'Command::new\("git"\)|git clone|git fetch' rust/dxp4800-site/src/fetch.rs; then
    bad "fetcher shells out to git (tarball snapshot only, no git on the host)"
else
    ok "fetcher is git-free (tarball + stdlib + openssl)"
fi
# Podman audit (netavark-free thin host): every run uses a declared mode.
# Literal flags are enumerated; variable forms must default to none.
BAD_NET="$(grep -rnE -- '--network(=| )[a-z]+' site-services updater builder/mkosi.skeleton/usr/libexec builder/mkosi.skeleton/usr/lib/systemd 2>/dev/null | grep -vE -- '--network(=| )(none|host|pasta)' || true)"
if [[ -n "${BAD_NET}" ]]; then
    bad "undeclared podman network mode (none|host|pasta only): ${BAD_NET}"
else
    ok "all podman runs use declared network modes (none|host|pasta)"
fi
check_grep site-services/smart/smart-collect 'NETWORK="\$\{NETWORK:-none\}"' "smart oneshot defaults to the declared none network"
check_grep site-services/borg/borg-backup 'NETWORK:-host' "borg oneshot uses the declared host network default"
check_grep rust/dxp4800-site/src/schema.rs 'KNOWN_NETWORKS' "network modes are schema-enumerated (no implicit default)"
PRIV_LEFT="$(grep -rn -- '--privileged' site-services updater builder/mkosi.skeleton/usr/libexec 2>/dev/null | grep -v 'no --privileged' || true)"
if [[ -n "${PRIV_LEFT}" ]]; then
    bad "--privileged present outside a 'no --privileged' note: ${PRIV_LEFT}"
else
    ok "no --privileged (least privilege, caps only)"
fi
if grep -rn -- '-v /dev:' site-services updater builder/mkosi.skeleton/usr/libexec 2>/dev/null; then
    bad "/dev passthrough present (host-enumerated --device only)"
else
    ok "no /dev passthrough (per-disk --device only)"
fi
if grep -rn 'localhost/dxp4800-' site-services updater builder/mkosi.skeleton config docs tools/tool-images/*.app.yaml tools/tool-images/*.Containerfile deploy 2>/dev/null; then
    bad "localhost tool refs survive in production paths (GHCR digests only)"
else
    ok "no localhost tool refs (GHCR digest pins only)"
fi
# No site values in public code: no key material anywhere; no LAN literals
# or operator identifiers in the shipped example (PM-15: the example is
# dummy-shaped — sitehost01/lan0/TEST-NET-3. Hermetic test harnesses
# (tests/test-site-*.py, tests/early-config-fixture.sh, QEMU seeds) use
# nas102-style names as LOCAL dummies only: they run in temp dirs or a
# throwaway VM, never ship in the image, and the example — the only file
# an operator copies as a starting declaration — is what this gate scans).
# tests/fixtures/trivy-negative/ is the scanner's negative control, also
# never shipped.
SECRET_LEFT="$(grep -rnE -- '-----BEGIN .*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|xox[bap]-[0-9A-Za-z-]+' updater site-services builder config docs deploy 2>/dev/null | grep -v '\.example' | grep -v 'example\.invalid' | grep -v 'detector-pattern' || true)"
if [[ -n "${SECRET_LEFT}" ]]; then
    bad "possible secret material in public paths: ${SECRET_LEFT}"
else
    ok "no secret material in public paths"
fi
# The GHCR org (ghcr.io/chalharu) is public by definition — published
# packages are world-readable — so it is not a site secret. The dummy
# rule guards host values (names, LAN addresses, users), not the org.
REAL_IN_EXAMPLE="$(grep -nE 'nas102|chalharu|172\.17\.|enp6s0' config/site.yaml.example | grep -v 'ghcr\.io/chalharu' || true)"
if [[ -n "${REAL_IN_EXAMPLE}" ]]; then
    bad "real site values in the public example (must stay dummy): ${REAL_IN_EXAMPLE}"
else
    ok "public example carries no real site values (dummy shape)"
fi
# Every generated timer must trigger a unit that is actually INSTALLED in
# the image (site-services/units/ staged by mkosi.build, or the skeleton
# for image services like site-fetch). A repo-tree-only .service (the old
# smart-collect location) passes a naive find but leaves the guest timer
# refusing to start ("unit to trigger not loaded").
GEN_TIMERS="$(grep -rhoE 'timers/dx[a-z0-9-]+\.timer' rust/dxp4800-site/src/generate.rs rust/dxp4800-site/src/generate/ 2>/dev/null | sed 's#timers/##; s#\.timer##' | sort -u || true)"
TIMER_OK=1
if [[ -z "${GEN_TIMERS}" ]]; then
    echo "no generated timers found under rust/dxp4800-site/src/generate* (gate must scan the split modules)"
    TIMER_OK=0
fi
for t in ${GEN_TIMERS}; do
    FOUND_UNIT="$(find site-services/units builder/mkosi.skeleton -name "${t}.service" -print -quit 2>/dev/null || true)"
    if [[ -z "${FOUND_UNIT}" ]]; then
        echo "generated timer without an IMAGE-INSTALLED service: ${t}"
        TIMER_OK=0
    fi
done
# Quadlet-backed long-running apps resolve at converge time (no static unit).
if [[ "${TIMER_OK}" -eq 1 ]]; then
    ok "every generated timer has a static service to trigger"
else
    bad "generated timer without a static service (see above)"
fi
# The site.yaml example stays shape-valid (placeholder digests only).
# Proven by the cargo schema suite
# (example_file_is_shape_valid_with_placeholder_digests_only), not
# re-checked here.

echo "== disk geometry: disk-replace matches pool-create (2 GiB margin) =="
# Review6 item-4: extract the handbook arithmetic (START/MARGIN/END/SIZE)
# and EXECUTE the doc's own END/SIZE expressions on a fake TOTAL (never
# recompute them in the test). A hardcoded EXPECT_END would be a
# tautology: it could pass while both files drift together.
DOC_START="$(grep -E '^START=[0-9]+' docs/disk-replace.md | head -n 1 | cut -d= -f2)"
DOC_MARGIN_EXPR="$(grep -oE 'MARGIN_SECTORS=\$\(\(\s*[0-9*]+\s*\)\)' docs/disk-replace.md | head -n 1 | grep -oE '[0-9*]+' | head -n 1)"
DOC_END_EXPR="$(grep -E '^END=\$\(\(' docs/disk-replace.md | head -n 1 | sed -E 's/^END=//')"
DOC_SIZE_EXPR="$(grep -E '^SIZE=\$\(\(' docs/disk-replace.md | head -n 1 | sed -E 's/^SIZE=//')"
POOL_MARGIN_MIB="$(grep -E 'MARGIN_MIB=[0-9]+' site-services/zfs/pool-create | head -n 1 | grep -oE '[0-9]+' | head -n 1)"
POOL_ALIGN="$(grep -E '^ALIGN_SECTORS=[0-9]+' site-services/zfs/pool-create | head -n 1 | cut -d= -f2)"
POOL_START="$(grep -E '^START_SECTOR=[0-9]+' site-services/zfs/pool-create | head -n 1 | cut -d= -f2)"
if [[ -z "${DOC_MARGIN_EXPR}" || -z "${DOC_START}" || -z "${DOC_END_EXPR}" || -z "${DOC_SIZE_EXPR}" || -z "${POOL_MARGIN_MIB}" || -z "${POOL_ALIGN}" || -z "${POOL_START}" ]]; then
    bad "disk-replace/pool-create geometry extraction failed (doc=${DOC_MARGIN_EXPR}/${DOC_START}/${DOC_END_EXPR}/${DOC_SIZE_EXPR} pool=${POOL_MARGIN_MIB}/${POOL_ALIGN}/${POOL_START})"
else
    DOC_MARGIN_SECTORS=$(( DOC_MARGIN_EXPR ))
    POOL_MARGIN_SECTORS=$(( POOL_MARGIN_MIB * 2048 ))
    if [[ "${DOC_MARGIN_SECTORS}" != "${POOL_MARGIN_SECTORS}" ]]; then
        bad "disk-replace margin ${DOC_MARGIN_SECTORS} != pool-create margin ${POOL_MARGIN_SECTORS}"
    elif [[ "${DOC_MARGIN_SECTORS}" != "4194304" ]]; then
        bad "margin is not 2 GiB (want 4194304 sectors, got ${DOC_MARGIN_SECTORS})"
    else
        FAKE_TOTAL=7814037168
        # Execute the doc's own expressions (START/MARGIN from the doc,
        # TOTAL faked hermetically).
        TOTAL="${FAKE_TOTAL}" START="${DOC_START}" MARGIN_SECTORS="${DOC_MARGIN_SECTORS}" eval "DOC_END=${DOC_END_EXPR}"
        TOTAL="${FAKE_TOTAL}" START="${DOC_START}" END="${DOC_END}" eval "DOC_SIZE=${DOC_SIZE_EXPR}"
        POOL_END=$(( FAKE_TOTAL - POOL_MARGIN_SECTORS - POOL_ALIGN ))
        POOL_SIZE=$(( POOL_END - POOL_START + 1 ))
        if [[ "${DOC_END}" == "${POOL_END}" && "${DOC_SIZE}" == "${POOL_SIZE}" && "${DOC_START}" == "${POOL_START}" ]]; then
            ok "disk-replace END/SIZE equal pool-create 2 GiB margin (TOTAL=$FAKE_TOTAL END=$DOC_END SIZE=$DOC_SIZE; doc expressions executed)"
        else
            bad "disk-replace (END=$DOC_END SIZE=$DOC_SIZE START=$DOC_START) != pool-create (END=$POOL_END SIZE=$POOL_SIZE START=$POOL_START)"
        fi
        # Review6 item-4 mutation negative: a modified COPY of the doc
        # with a stale 1 GiB margin must FAIL the same gate (the gate
        # executes the copy's expressions, so a doc regression is caught).
        DOC_MUT="$(mktemp)"
        # shellcheck disable=SC2016 # the \$(( )): the dollars are sed-pattern text (match literal $ in the doc), not shell expansion
        sed -E 's/MARGIN_SECTORS=\$\(\(\s*[0-9*]+\s*\)\)/MARGIN_SECTORS=$(( 2048*1024 ))/' docs/disk-replace.md > "${DOC_MUT}"
        MUT_MARGIN_EXPR="$(grep -oE 'MARGIN_SECTORS=\$\(\(\s*[0-9*]+\s*\)\)' "${DOC_MUT}" | head -n 1 | grep -oE '[0-9*]+' | head -n 1)"
        MUT_END_EXPR="$(grep -E '^END=\$\(\(' "${DOC_MUT}" | head -n 1 | sed -E 's/^END=//')"
        MUT_START="$(grep -E '^START=[0-9]+' "${DOC_MUT}" | head -n 1 | cut -d= -f2)"
        MUT_MARGIN=$(( MUT_MARGIN_EXPR ))
        TOTAL="${FAKE_TOTAL}" START="${MUT_START}" MARGIN_SECTORS="${MUT_MARGIN}" eval "MUT_END=${MUT_END_EXPR}"
        rm -f "${DOC_MUT}"
        if [[ "${MUT_MARGIN}" != "${POOL_MARGIN_SECTORS}" && "${MUT_END}" != "${POOL_END}" ]]; then
            ok "stale 1 GiB doc copy would fail the geometry gate (mutation caught: stale END=$MUT_END != $POOL_END)"
        else
            bad "geometry gate blind to a 1 GiB doc regression (stale END=$MUT_END == $POOL_END)"
        fi
    fi
fi

echo "== review7 proofs (NTLM enabled gate, KDC perms, secrets loud, wrong-service, HOSTNAME chain, InRelease pin) =="
# NTLM: every judgement keys on the app being ENABLED, not just the param.
check_grep rust/dxp4800-site/src/converge/base.rs 'contract_optins\(data\)' "parameter opt-in judgements are contract-declared and require app enabled"
check_grep rust/dxp4800-site/src/converge.rs 'contract_optins\(data\)' "parameter opt-in fast-path resend requires an active contract opt-in"
# NTLM: disabling the app with ntlmv2-only kept sends no enable mail.
check_grep rust/dxp4800-site/tests/converge.rs 'fn ntlm_disable_app_sends_no_enable_mail' "enabled:true->false with ntlmv2-only kept sends no NTLM enable mail"
# KDC secrets: pod smoke uses production 1733:600 (no smoke-only chmod).
check_grep tools/build-tool-images.sh 'chown 1733:1733' "pod smoke stages samba.env owned by 1733 (production)"
check_grep tools/build-tool-images.sh '1733:600' "pod smoke asserts samba.env 1733:600 read-back"
# shellcheck disable=SC2016 # the "${work}" is literal file text being searched, not a shell variable to expand
if grep -q 'chmod 644 "${work}/samba.env"' tools/build-tool-images.sh; then
    bad "smoke-only samba.env chmod still present (production 1733:600 must travel)"
else
    ok "no smoke-only samba.env chmod (production 1733:600 travels)"
fi
# KDC: empty file, directory and zero-account secrets fail loud.
# Samba (LDAP-canonical): reader credential required, legacy refused loud.
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP_READ_PASS.*is missing' "samba load_secrets requires the reader credential (fail loud when absent)"
check_grep tools/tool-images/dxp4800-samba.sh 'holds legacy' "samba load_secrets refuses legacy ACCOUNT_ material loud (no dual ledger)"
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP_ADMIN_PASS.*must never reach Samba' "samba refuses the admin password (least privilege: reader only)"
# KDC generation: the KDC consumes the shared samba.env, never a kdc.env;
# a lone KDC without it fails loud.
# Generation ownership: real-file read-back + loud chown + reuse repair.
check_grep rust/dxp4800-site/src/generate/contracts.rs 'fn secret_ownership_plan' "ownership plan is a pure function of the rendered files"
check_grep rust/dxp4800-site/src/converge/base.rs 'generation staging failed: {e}' "staging chown failure is loud (no swallow)"
check_grep rust/dxp4800-site/src/converge/base.rs 'generation reuse' "same-fingerprint reuse repairs ownership or fails loud"
check_grep rust/dxp4800-site/tests/converge.rs 'fn secret_ownership_correct_or_loud' "real-file owner/mode cell exists (or loud refusal)"
# Fast path includes cleared_hold (loud, never a quiet no-change).
check_grep rust/dxp4800-site/src/converge.rs 'if cleared_hold' "fast path refuses quiet success on cleared_hold (post-reboot missing bake is loud)"
# LDAP-canonical sync: startup is the first reconcile
# (fail-closed), later outages park DOWN loud and keep serving; every
# subscribed change reconciles Unix + passdb from LDAP (no secrets hash
# anymore, no timer).
check_grep tools/tool-images/dxp4800-samba.sh 'sync_cycle' "samba syncs LDAP->Unix/passdb on every subscribed change (startup is the first reconcile)"
# The pump logs per-scope ('... event, scope ledger)'); the smoke (and
# this pin) match the paren-free prefix — the parenthesised full string
# never appears in any log line (a comma follows 'event').
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP sync ok \(subscribed change event' "samba subscribed sync marks each change reconcile and keeps serving on LDAP outage"
check_grep tools/tool-images/dxp4800-samba.sh 'reconcile_passdb_from_ldap' "samba reconciles the passdb from LDAP (random unknown password, Kerberos-only)"
# Review 2026-12-17 blockers/majors: least-privilege reader ACL, loop
# survival, disable reflection, LDAP-derived validation, secrets
# integrity (required keys + cross-app agreement).
check_grep tools/tool-images/dxp4800-ldap.sh 'access to attrs=entry,children,uid,uidNumber,gidNumber,cn,memberUid,objectClass,krb5PrincipalName,sambaAcctFlags,entryUUID,entryCSN' "ldap reader/users read is restricted to posix/group metadata plus sync replication identity (entryUUID/entryCSN, non-secret)"
check_grep tools/tool-images/dxp4800-ldap.sh 'by self =w' "ldap userPassword self access is write-only (hashes unreadable by the user)"
check_grep tools/tool-images/dxp4800-ldap.sh 'general user CAN read' "ldap smoke proves the general user cannot read hashes"
if grep -q 'access to \* by dn\.exact=.*read by users read' tools/tool-images/dxp4800-ldap.sh; then
    bad "old broad read-any ACL still present (reader/users could read hashes)"
else
    ok "no broad read-any ACL on the directory"
fi
check_grep tools/tool-images/dxp4800-samba.sh "trap '_term_pending=1; printf" "pump TERM trap records the stop and self-pokes (never forwards: forwarding would murder the in-flight sync)"
# Fixture proves pump stop semantics end to end with a real
# ldap_sync_pump (extracted from the entrypoint, stubbed world).
# Case A locks graceful completion: TERM during a slow in-flight
# sync defers until the sync finishes (marker present), then the
# pump exits 143 — the trap records the stop without forwarding
# it, so the foreground subshell is never murdered (a forwarding
# trap would abort the wait: marker absent). The pre-existing
# orphan path (supervisor KILL while a sync runs) is closed by the
# bounded drain grace, not by the pump.
_pump_fix="$(mktemp -d)"
trap 'rm -rf "${_pump_fix}"' EXIT
awk '/^drain_notify_fifo\(\)/{f=1} f{print} f&&/^}/{c++; if(c==1){f=0}}' \
    tools/tool-images/dxp4800-samba.sh >"${_pump_fix}/funcs.sh"
awk '/^ldap_sync_pump\(\)/{f=1} f{print} f&&/^}/{if(x++)exit}' \
    tools/tool-images/dxp4800-samba.sh >>"${_pump_fix}/funcs.sh"
mkfifo -m 600 "${_pump_fix}/notify.fifo"
_PUMP_MARK="${_pump_fix}/sync-marker"
_PUMP_STARTED="${_pump_fix}/sync-started"
export _PUMP_MARK _PUMP_STARTED
ldap_notify_fifo() { printf '%s' "${_pump_fix}/notify.fifo"; }
export -f ldap_notify_fifo
sync_cycle() { printf 'started\n' >>"${_PUMP_STARTED}"; sleep 5; printf 'completed\n' >>"${_PUMP_MARK}"; return 0; }
export -f sync_cycle
# Case A: TERM during a slow in-flight reconcile defers until the
# sync completes, then the pump exits 143. The pump never orphans:
# bash only defers TERM for a foreground child, and the supervisor
# (not the pump) owns the KILL escalation with its drain grace.
(
    # Invoked indirectly by the sourced pump below (log per cycle, die
    # on loud failure); static analysis cannot see the call sites.
    # shellcheck disable=SC2329
    log() { printf 'LOG: %s\n' "$*" >&2; }
    # shellcheck disable=SC2329
    die() { printf 'DIE: %s\n' "$*" >&2; exit 1; }
    # shellcheck disable=SC1091
    source "${_pump_fix}/funcs.sh"
    ldap_sync_pump ledger &
    _pp=$!
    sleep 0.5
    printf 'poke\n' >"${_pump_fix}/notify.fifo"
    # Wait for the sync to actually start (deterministic: the kill
    # must land mid-sync, not during pump startup on a loaded box).
    _spin=0
    while [[ ! -e "${_PUMP_STARTED}" ]] && (( _spin < 50 )); do
        sleep 0.2
        _spin=$((_spin + 1))
    done
    kill -TERM "${_pp}"
    _pp_rc=0
    wait "${_pp}" || _pp_rc=$?
    printf '%s' "${_pp_rc}" >"${_pump_fix}/pump-rc-a"
) 2>"${_pump_fix}/pump-a.log" || true
if [[ "$(cat "${_pump_fix}/pump-rc-a" 2>/dev/null || echo '?')" == "143" ]] \
    && [[ -e "${_PUMP_MARK}" ]]; then
    ok "pump TERM during sync defers to completion (marker present) then exits 143"
else
    cat "${_pump_fix}/pump-a.log" >&2 || true
    bad "pump TERM aborted the in-flight sync (rc=$(cat "${_pump_fix}/pump-rc-a" 2>/dev/null || echo '?'), marker=$([[ -e "${_PUMP_MARK}" ]] && echo present || echo absent))"
fi
# Case B: TERM while idle in read stops the pump promptly with the
# default disposition (no trap: a trap would keep a fifo-blocked
# read wedged after firing — measured). The driver runs under
# timeout so a regression fails fast (124) instead of hanging the
# gate; stubs travel via export -f, paths via the environment.
rm -f "${_PUMP_MARK}"
export _pump_fix
# Deferred expansion is the point: the child shell expands these, not us.
# shellcheck disable=SC2016
timeout -k 5 25 bash -c '
    log() { printf "LOG: %s\n" "$*" >&2; }
    die() { printf "DIE: %s\n" "$*" >&2; exit 1; }
    # shellcheck disable=SC1091
    source "${_pump_fix}/funcs.sh"
    ldap_sync_pump ledger &
    _pp=$!
    sleep 0.5
    printf "poke\n" >"${_pump_fix}/notify.fifo"
    # Wait until the triggered sync has completed so the kill lands
    # while idle in read (not mid-sync, which case A covers).
    _spin=0
    while [[ ! -e "${_pump_fix}/sync-marker" ]] && (( _spin < 50 )); do
        sleep 0.2
        _spin=$((_spin + 1))
    done
    sleep 1
    kill -TERM "${_pp}"
    _pp_rc=0
    wait "${_pp}" || _pp_rc=$?
    printf "%s" "${_pp_rc}" >"${_pump_fix}/pump-rc-b"
' 2>"${_pump_fix}/pump-b.log" || _b_to_rc=$?
if [[ "${_b_to_rc:-0}" != "0" ]]; then
    bad "pump TERM while idle hung the driver (timeout rc=${_b_to_rc}, see ${_pump_fix}/pump-b.log)"
elif [[ "$(cat "${_pump_fix}/pump-rc-b" 2>/dev/null || echo '?')" == "143" ]]; then
    ok "pump TERM while idle in read stops the pump promptly (143, default disposition)"
else
    cat "${_pump_fix}/pump-b.log" >&2 || true
    bad "pump TERM while idle ignored the stop (rc=$(cat "${_pump_fix}/pump-rc-b" 2>/dev/null || echo '?'))"
fi
trap - EXIT
rm -rf "${_pump_fix}"
check_grep tools/tool-images/dxp4800-samba.sh 'sambaAcctFlags' "samba reads sambaAcctFlags for disable reflection"
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP_DISABLED' "samba removes passdb entries for disabled LDAP users"
check_grep tools/tool-images/dxp4800-samba.sh 'allocation floor 3000' "samba validates uidNumber/gidNumber allocation floor"
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP duplicate group cn' "samba fails loud on duplicate group cn"
check_grep tools/tool-images/dxp4800-samba.sh 'LDAP group cn .* is not a safe name' "samba validates group cn before use"
check_grep tools/tool-images/dxp4800-samba.sh 'useradd -u .* -g ' "samba uses LDAP gidNumber as primary group"
check_grep tools/tool-images/dxp4800-samba.sh 'chown .*LDAP_USER_GIDS' "samba Private dirs are owned uidNumber:gidNumber"
check_grep tools/tool-images/dxp4800-samba.sh 'DXP4800_SAMBA_SMOKE_CTL_DIR' "samba smoke uses the host-side LDAP operator proxy (admin never in Samba)"
check_grep tools/build-tool-images.sh 'DXP4800_SAMBA_SMOKE_CTL_DIR=/smoke-ctl' "pod smoke wires the LDAP operator proxy"
check_grep rust/dxp4800-site/src/generate/render.rs 'lacks required key' "secrets generation validates required keys after filtering"
check_grep rust/dxp4800-site/src/generate.rs 'shared auth credentials must match' "secrets generation checks cross-app credential agreement"
check_grep rust/dxp4800-site/tests/converge.rs 'fn auth_trio_missing_admin_credential_fails_closed' "missing-admin required-key test exists"
check_grep rust/dxp4800-site/tests/converge.rs 'fn auth_trio_missing_reader_credential_fails_closed' "missing-reader required-key test exists"
check_grep rust/dxp4800-site/tests/converge.rs 'fn auth_trio_mismatched_credentials_fail_closed' "mismatched-credential consistency test exists"
# Wrong-service: server-log evidence patterns exclude the broad
# `|auth|`, `|logon|` and `|session setup|` alternatives
# (keytab/Kerberos-only). Fixed strings: the ERE alternation bar is part
# of the evidence text being searched.
_WS_EVID="$(grep -E "grep -qiE '[^']*spnego" tools/tool-images/dxp4800-samba.sh || true)"
if [[ -n "${_WS_EVID}" ]] && ! grep -qF -e '|auth|' -e '|logon|' -e '|session setup|' <<<"${_WS_EVID}"; then
    ok "wrong-service server evidence is keytab/Kerberos-limited (broad auth words gone)"
else
    bad "wrong-service server evidence still carries broad auth words"
fi
# Wrong-service: effective read-back of what smbd serves, AFTER startup.
check_grep tools/tool-images/dxp4800-samba.sh 'parameter-name.*dedicated keytab file' "wrong-service proves the effective keytab via testparm read-back"
_WS_POLL="$(grep -n 'Bind poll (no fixed sleep)' tools/tool-images/dxp4800-samba.sh | head -n 1 | cut -d: -f1)"
_WS_EFF="$(grep -n 'live bad conf effective' tools/tool-images/dxp4800-samba.sh | head -n 1 | cut -d: -f1)"
if [[ -n "${_WS_POLL}" && -n "${_WS_EFF}" && "${_WS_EFF}" -gt "${_WS_POLL}" ]]; then
    ok "wrong-service effective read-back runs after startup (not pre-start file bytes)"
else
    bad "wrong-service effective read-back is not ordered after startup"
fi
# KDC: unreadable secrets fail loud (never silent empty accounts).
# KDC: production 644 export (no smoke-only chmod in the samba pod path).
# Standalone member, never AD: the old AD-bound wording is gone from the
# shipped docs and declarations (this gate file names the rule, so it is
# excluded from its own search).
if grep -rq 'AD-bound' docs/ tools/tool-images/ updater/ site-services/ installer/ 2>/dev/null; then
    bad "AD-bound wording still present (standalone member is never AD-bound)"
else
    ok "no AD-bound wording (standalone member, kinit only)"
fi
# InRelease is anchored by the repo-internal SHA256 pin, not just the
# self-referential hash match.
check_grep builder/version.conf 'ZFS_INRELEASE_SHA256=' "InRelease SHA256 is pinned in version.conf"
check_grep builder/build.sh 'InRelease SHA256 mismatch' "build verifies InRelease against the repo pin"
# shellcheck disable=SC2016 # the "${shared}" is literal file text being searched, not a shell variable to expand
if grep -q 'chmod 644 "${shared}/nas.keytab"' tools/build-tool-images.sh; then
    bad "smoke-only keytab chmod still present (production perms must travel)"
else
    ok "no smoke-only keytab chmod (production perms travel)"
fi
# KDC: :88 bind proof inside the container.
# Production caps on every probe (smart/borg/iscsi).
check_grep tools/build-tool-images.sh 'SYS_RAWIO --cap-add SYS_ADMIN' "smart probe runs with production caps"
check_grep tools/build-tool-images.sh 'borg. cap_args=' "borg probe runs with production caps"
# samba secret owned by the KDC uid.
check_grep tools/tool-images/dxp4800-samba.app.yaml 'uid: 1733' "samba secret contract declares the KDC uid 1733"
# InRelease signature presence + keyring verification attempt.
check_grep builder/build.sh 'BEGIN PGP SIGNATURE' "deb supply chain checks the InRelease signature block"

echo "== sbom generator self-test =="
cat > /tmp/manifest-test.json <<'JSON'
{"packages": [{"name": "systemd", "version": "257.7-1"}, {"name": "podman", "version": "5.0.0-1"}]}
JSON
if dxp4800-sbom-generate --manifest /tmp/manifest-test.json \
        --image-version 0.1.0-test --image-checksum deadbeef \
        --output /tmp/sbom-test.spdx.json \
    && grep -q "SPDXRef-Package-systemd" /tmp/sbom-test.spdx.json \
    && python3 -c "import json; json.load(open('/tmp/sbom-test.spdx.json'))"; then
    ok "sbom generator produces valid SPDX JSON"
else
    bad "sbom generator self-test failed"
fi
rm -f /tmp/manifest-test.json /tmp/sbom-test.spdx.json

echo "== alpha.16 addendum v2 =="
check_grep builder/mkosi.skeleton/etc/ssh/sshd_config.d/20-kex-pqc.conf '^KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com$' "SSH KEX is PQC hybrid only (mlkem + sntrup, no non-PQC fallback)"
check_grep tests/qemu-gitops-test.sh 'PQC_KEX=.*sshd -T' "QEMU acceptance reads sshd -T effective KEX"
check_grep tests/qemu-gitops-test.sh 'KexAlgorithms=sntrup761x25519-sha512@openssh.com' "QEMU acceptance connects a sntrup-only client"
check_grep tests/qemu-gitops-test.sh 'KexAlgorithms=curve25519-sha256' "QEMU acceptance rejects a non-PQC-only client"
check_grep tests/provision-admin-test.sh 'PQC KEX drop-in' "provision test includes PQC config when supported"
check_grep tools/tool-images/dxp4800-ldap.sh 'moduleload syncprov.so' "LDAP generator provides provider-side syncprov"
check_grep tools/tool-images/dxp4800-ldap.sh 'overlay syncprov' "LDAP generator installs syncprov overlay"
check_grep tools/tool-images/dxp4800-ldap.sh 'converted OLC tree lacks the syncprov overlay' "LDAP readback verifies syncprov conversion"
check_grep tools/tool-images/dxp4800-ldap.sh 'no syncrepl consumer' "LDAP readback ensures no replica consumer configured"
check_grep tools/tool-images/dxp4800-ldap.sh 'local cfg_version=2' "LDAP state-volume upgrade regenerates OLC for syncprov readiness"
check_grep tools/tool-images/dxp4800-heimdal.sh 'assert_iprop_readiness' "Heimdal generated profile has iprop readback"
check_grep tools/tool-images/dxp4800-heimdal.sh 'iprop\.log' "Heimdal readback checks the iprop log file"
check_grep rust/dxp4800-site/src/app_contract.rs 'host_path param' "contract validation rejects host params as guest paths"
check_grep rust/dxp4800-site/src/app_contract.rs 'must not contain control characters' "param validation rejects control characters"
check_grep rust/dxp4800-site/src/generate/generate_regex.rs 'x00.*x1f.*x7f' "quadlet generation independently rejects control characters"
check_grep rust/dxp4800-site/tests/converge.rs 'generated_quadlets_are_accepted_by_the_real_podman_quadlet_generator' "real quadlet generator regression present"
check_grep rust/dxp4800-site/tests/converge.rs '"discovery"' "real quadlet generator regression includes discovery"
check_grep rust/dxp4800-site/tests/converge.rs 'X-Container' "generated unit key set is read back"
check_grep rust/dxp4800-site/tests/converge.rs 'ssh_multiple_keys_regenerate_exactly' "SSH multi-key full regeneration regression present"
check_grep rust/dxp4800-site/tests/converge.rs 'app_sops_decrypt_failure_is_loud' "sops failure loud/empty-secret negative test present"
check_grep tools/build-tool-images.sh 'host!=guest readback OK: ldap' "LDAP smoke proves host!=guest persistent readback"
check_grep tools/build-tool-images.sh 'host!=guest readback OK: heimdal' "Heimdal smoke proves host!=guest persistent readback"
check_grep tools/build-tool-images.sh 'host!=guest readback OK: lego' "Lego smoke proves host!=guest persistent readback"
check_grep tools/tool-images/dxp4800-discovery.app.yaml 'advertise/vip' "discovery probe reads current entry VIP marker"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'ctdb status' "Samba converge probe includes ctdb status readback"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'drain:' "Samba contract declares drain policy"
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'cert_monitor:' "LDAP contract declares certificate expiry monitors"
check_grep rust/dxp4800-site/src/certmon.rs 'classify_failed_thresholds' "certificate expiry severity escalation implementation present"
check_grep rust/dxp4800-site/src/entry.rs 'drain_overrun_steps' "drain abort/force overrun state machine present"
check_grep rust/dxp4800-site/src/entry.rs 'FenceBothGenerations' "CTDB lock loss fences both generations"
check_grep rust/dxp4800-site/src/entry.rs 'ctdb_status_healthy' "CTDB status parser present"
check_grep rust/dxp4800-site/src/entry.rs 'chain forward' "entry table carries forward filter accepts for committed DNAT flows"
check_grep rust/dxp4800-site/src/entry.rs 'masquerade' "entry table masquerades bridge hairpins so no MAC flap hides the DNAT target"
check_grep rust/dxp4800-site/src/entry.rs 'ensure_entry_vips' "entry VIPs are claimed on the bridge for ARP before DNAT commit"
check_grep rust/dxp4800-queue/src/config.rs 'CRITICAL_SEVERITY' "queue critical severity constant present"
check_grep rust/dxp4800-queue/src/config.rs 'critical has no expiry|never expires|never expired' "queue config documents critical no-expiry"
check_grep rust/dxp4800-queue/src/spool.rs 'StorageFull' "spool capacity rejects without ack"
check_grep rust/dxp4800-queue/src/spool.rs 'expired' "expired messages retained and counted"
check_grep rust/dxp4800-queue/src/server.rs 'critical rate limit|critical_per_minute' "critical dedicated rate bucket present"
check_grep rust/dxp4800-queue/src/clock.rs 'CLOCK_MONOTONIC' "queue intervals use monotonic clock"
check_grep site-services/notify/send-monthly-report 'check_ntp' "monthly report monitors NTP synchronization"
check_grep site-services/notify/send-monthly-report 'expired=' "monthly report counts expired queue items"
check_grep rust/dxp4800-site/src/generate/notify.rs 'notify/config.json' "site generates queue policy config"
check_grep builder/mkosi.build 'units/\*\.socket' "mkosi stages socket units (notify core socket activation)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'NOTIFY_DEFAULTS' "early-config seeds default notify queue policy for degraded boot"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/converge-onfailure 'notify-enqueue' "converge OnFailure notifier uses the durable queue"
check_grep tests/early-config-fixture.sh 'notify queue defaults not seeded' "fixture proves degraded boot has notify queue defaults"
check_grep rust/dxp4800-site/src/fetch.rs 'fetched site.yaml generation .* is quarantined' "fetch checks staged declaration quarantine"
check_grep rust/dxp4800-site/src/converge.rs 'quarantine_declaration' "converge quarantines rejected/counted-rollback declaration generations"
check_grep docs/alpha16.md 'P1.*fsync' "premises table documents P1 fallback"
check_grep docs/alpha16.md 'GHCR/CI compromise' "digest pin trust boundary documented"
check_grep docs/alpha16.md 'Lean models referenced by appendices' "Lean model positioning documented"
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'initial issuance/renewal pass failed' "lego initial issuance failures retry loudly with exponential backoff"
# Both loops double the delay with the same cap (initial 300s->24h cap,
# renewal backoff reset + doubling).
if [[ "$(grep -cF -- '(delay * 2).min(max_delay)' tools/tool-images/wrappers/dxp4800-lego.rs || true)" == "2" ]]; then
    ok "lego backs off exponentially (doubling, capped)"
else
    bad "lego lost the doubling backoff in one of its loops"
fi
check_grep tools/tool-images/wrappers/dxp4800-lego.rs 'DXP4800_LEGO_INITIAL_BACKOFF' "CI-only lego negative cell preserves terminal exit contract"

echo "== alpha.16 second review (2026-12-19) =="
check_grep rust/dxp4800-site/src/generate/render.rs 'let container_name = format!\("dxp4800-app-\{name\}-\{instance\}"\)' "unit/container names are instance-suffixed"
check_grep rust/dxp4800-site/src/lifecycle/state.rs 'DirectProbe' "blue/green direct-probe stage present"
if grep -q 'dxp4800_entry_probe' rust/dxp4800-site/src/lifecycle.rs rust/dxp4800-site/src/entry.rs; then
    bad "probe shadow DNAT table still present (two-stage semantics requires direct probe before commit)"
else
    ok "probe shadow DNAT table removed (two-stage probe semantics)"
fi
check_grep rust/dxp4800-site/src/lifecycle.rs 'write_ctdb_peers_file' "CTDB shared two-generation peers file wired"
check_grep rust/dxp4800-site/src/lifecycle/switch/settle.rs 'wait_old_ctdb_settled' "new ctdbd boots only after old CTDB settles (no overlapping recoveries)"
check_grep rust/dxp4800-site/src/lifecycle/switch/watchdog.rs 'reset_wedged_ctdb_transport' "wedged CTDB join heals dead cross-generation transport (ss -K) while the probe polls"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'mark_ctdb_switch_active' "CTDB switch overlap marker suppresses the lock-loss fence mid-join"
check_grep tools/tool-images/dxp4800-samba.sh 'ctdb_switch_overlap' "lock-loss fence honors the switch overlap marker"
check_grep rust/dxp4800-site/src/entry/drain.rs 'ctdb_unhealthy_peer_ips' "CTDB status parser reports wedged remote peers for transport reset"
check_grep rust/dxp4800-site/tests/converge.rs 'ctdb_join_watchdog_resets_wedged_transport_while_probe_polls' "CTDB join watchdog integration test present"
check_grep rust/dxp4800-site/src/lifecycle.rs 'stop_blocked' "active blocked apps are stopped (dependency scoped)"
check_grep rust/dxp4800-site/src/lifecycle/state.rs 'no declared probe and .* is not active after start' "probe-less immediate death fails convergence"
check_grep rust/dxp4800-site/src/lifecycle.rs 'read_bridge_ifname' "live bridge interface readback feeds nftables rules"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/entry-apply 'table inet dxp4800_entry' "boot-time entry apply validates/stages production table"
if [[ -L builder/mkosi.skeleton/etc/systemd/system/multi-user.target.wants/dxp4800-entry.service ]]; then
    ok "boot entry apply unit is enabled"
else
    bad "boot entry apply unit symlink missing"
fi
check_grep tools/tool-images/dxp4800-notify-gmail.app.yaml '^model: plugin$' "notify-gmail is a contract plugin image"
check_grep tools/tool-images/dxp4800-notify-line.app.yaml '^user: 1741$' "notify-line runs as dedicated non-root uid"
check_grep tools/tool-images/dxp4800-notify-gmail.app.yaml '^version: 0\.1\.0-p0$' "notify-gmail has a public version pin placeholder"
check_grep tools/tool-images/dxp4800-notify-channel.sh 'foreign LINE credential' "channel image refuses foreign credentials"
check_grep tools/tool-images/dxp4800-notify-channel.sh 'classify_http' "channel plugin classifies permanent vs transient HTTP status"
# Notification policy, LINE quota: a 429 with a monthly-limit body must
# exit 3 (hold + escalate, never dead-letter) with the response body
# recorded; a plain 429 stays transient (exit 1) with the body recorded.
# Live drill against a stub HTTP endpoint (no outside network).
_TQ="$(mktemp -d)"
_TQ_PORT="18099"
printf 'LINE_CHANNEL_TOKEN=x\nLINE_NOTIFY_ID=y\nLINE_PUSH_URL=http://127.0.0.1:%s/monthly\n' "${_TQ_PORT}" > "${_TQ}/channel-monthly.env"
printf 'LINE_CHANNEL_TOKEN=x\nLINE_NOTIFY_ID=y\nLINE_PUSH_URL=http://127.0.0.1:%s/ratelimit\n' "${_TQ_PORT}" > "${_TQ}/channel-rate.env"
python3 - "${_TQ_PORT}" <<'PYEOF' &
import http.server, sys
port = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        self.rfile.read(length)
        if self.path == '/monthly':
            body = b'{"message":"You have reached your monthly limit of messages"}'
            code = 429
        else:
            body = b'{"message":"Too Many Requests"}'
            code = 429
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
PYEOF
_TQ_PID=$!
sleep 1
if DXP4800_CHANNEL=line ./tools/tool-images/dxp4800-notify-channel.sh --secrets "${_TQ}/channel-monthly.env" --subject "t" --body "b" >"${_TQ}/out-monthly" 2>&1; then
    bad "channel plugin accepted a monthly-quota 429 (must exit 3 hold)"
else
    _TQ_RC=$?
    if [[ "${_TQ_RC}" -eq 3 ]] && grep -qi 'monthly' "${_TQ}/out-monthly"; then
        ok "channel plugin holds on monthly-quota 429 (exit 3, body recorded)"
    else
        bad "channel plugin monthly-quota 429 misclassified (rc=${_TQ_RC}): $(cat "${_TQ}/out-monthly")"
    fi
fi
if DXP4800_CHANNEL=line ./tools/tool-images/dxp4800-notify-channel.sh --secrets "${_TQ}/channel-rate.env" --subject "t" --body "b" >"${_TQ}/out-rate" 2>&1; then
    bad "channel plugin accepted a rate-limit 429 (must exit 1 transient)"
else
    _TQ_RC=$?
    if [[ "${_TQ_RC}" -eq 1 ]] && grep -q 'Too Many Requests' "${_TQ}/out-rate"; then
        ok "channel plugin retries a rate-limit 429 (exit 1, body recorded)"
    else
        bad "channel plugin rate-limit 429 misclassified (rc=${_TQ_RC}): $(cat "${_TQ}/out-rate")"
    fi
fi
kill "${_TQ_PID}" 2>/dev/null || true
wait "${_TQ_PID}" 2>/dev/null || true
rm -rf "${_TQ}"
check_grep rust/dxp4800-notify/src/sender.rs 'permanent_http_status' "Rust sender classifies permanent HTTP failures"
check_grep rust/dxp4800-notify/src/bin/notify_channel.rs 'std::process::exit\(2\)' "notify-channel exits 2 on permanent failure"
if [[ -e rust/dxp4800-notify/src/bin/notify_send.rs || -e site-services/units/notify-flush.service ]]; then
    bad "legacy notify-send route/notify-flush unit still present"
else
    ok "legacy notify-send route and notify-flush removed"
fi
if grep -RInE 'env::var\("NOTIFY_|NOTIFY_SECRETS_FILE|NOTIFY_OUTBOX_DIR|NOTIFY_GMAIL_TOKEN_URL|NOTIFY_LINE_URL' rust/dxp4800-notify/src 2>/dev/null >/dev/null; then
    bad "notify sender still reads ambient NOTIFY_* env override paths"
else
    ok "notify sender has no ambient NOTIFY_* credential/path overrides"
fi
check_grep rust/dxp4800-queue/src/bin/notify_core.rs '--network", network' "channel plugin runs with contract-declared network"
check_grep rust/dxp4800-queue/src/bin/notify_core.rs '--pull=never' "channel plugin runs digest-pinned image with --pull=never"
check_grep rust/dxp4800-queue/src/bin/notify_core.rs 'channels_config' "core loads contract-pinned channel plugin map"
check_grep rust/dxp4800-queue/src/server.rs 'mountinfo_has_persist' "core refuses ingress when /persist is not a real mount"
check_grep rust/dxp4800-queue/src/dedup.rs 'last_delivered_id' "dedup tracks active delivered id (dead history cannot disable dedup)"
check_grep rust/dxp4800-queue/src/dedup.rs 'rebase_boot' "dedup bounds survive reboot without wiping folded history"
check_grep rust/dxp4800-queue/tests/queue.rs 'deliver_plugin_uses_non_root_own_secret' "plugin dispatch + permanent critical dead-letter E2E test present"
check_grep rust/dxp4800-queue/tests/queue.rs 'mountinfo_persist_predicate_requires_real_mount' "persist mount predicate negative test present"
check_grep rust/dxp4800-site/tests/alpha16.rs 'datasets_apply_consumes_approval_only_after_destroy' "approval consumed at apply time + stale held clear E2E test present"
check_grep rust/dxp4800-tools/tests/json_cli.rs 'int_field_reads_pretty_json_and_fails_loud' "JSON held-count helper parse/error test present"
check_grep site-services/notify/send-monthly-report 'int-field' "monthly report parses held count via JSON helper"
if grep -q "sed -n 's/.*\"held\"" site-services/notify/send-monthly-report; then
    bad "monthly report still parses held count with sed"
else
    ok "monthly report no longer parses held count with sed"
fi
check_grep rust/dxp4800-site/src/quadlet_util.rs 'validate_environment_file_path' "environment_file path injection validation present"
check_grep rust/dxp4800-site/src/quadlet_util.rs 'symlink .* targets host root/proc' "volume symlink root/proc lexical guard present"
check_grep rust/dxp4800-site/tests/converge.rs 'blue_green_parallel_start_direct_probe_then_single_dnat_commit_entry_probe_and_old_stop' "blue/green parallel entry-through negative test present"
check_grep rust/dxp4800-site/tests/converge.rs 'blue_green_direct_probe_failure_reconciles_live_to_old_view_without_steering_to_new' "blue/green LAN-unreachable rollback test present"
check_grep rust/dxp4800-site/tests/converge.rs 'blue_green_lifecycle_drain_abort_rolls_back_and_force_cuts_sessions_explicitly' "blue/green drain abort/force integration test present"
check_grep rust/dxp4800-site/tests/converge.rs 'ctdb_two_generation_peers_file_switches_and_prunes' "CTDB two-generation peers integration test present"
check_grep tests/alpha16-review2-fixture.sh 'BootOrder unable-to-assert' "BootOrder unable-to-assert loud fixture present"
check_grep tests/alpha16-review2-fixture.sh 'LED partial controller' "LED absent-vs-partial fixture present"
check_grep proofs/alpha16/QueueSafety.lean 'theorem second_claim_fails' "Lean proof has real claim-exclusivity theorem"
check_grep proofs/alpha16/QueueSafety.lean 'theorem stale_ack_rejected' "Lean proof has stale epoch ack rejection theorem"
if [[ -f lean-toolchain ]]; then
    ok "Lean toolchain pinned in lean-toolchain"
else
    bad "lean-toolchain pin missing"
fi
check_grep .github/workflows/ci.yml 'ELAN_INIT_SHA256' "CI pins elan installer by SHA256"
check_grep rust/dxp4800-site/src/schema.rs 'plaintext dead-man URL is forbidden' "plaintext healthchecks_url is rejected in full validation (sops ref owns the heartbeat)"
check_grep rust/dxp4800-site/src/schema.rs 'HEALTHCHECKS_PLACEHOLDER' "deprecated all-zero placeholder stays bootable during migration"
check_grep rust/dxp4800-site/src/schema.rs 'healthchecks_ref' "healthchecks_ref sops reference is a known top-level key"
check_grep rust/dxp4800-site/src/generate.rs 'HEALTHCHECKS_URL=' "dead-man URL resolves from the sops envelope only"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-site-converge.service 'After=.*dxp4800-site-fetch.service' "boot-time converge runs after fetch (no stale-declaration downgrade window)"
check_grep rust/dxp4800-site/src/datasets.rs 'ensure_pool_imported_and_mounted' "converge imports the declared pool before planning (unattended boot)"
check_grep rust/dxp4800-site/src/bin/site_converge.rs 'print-adoption-plan' "batch adoption template CLI exists (double key preserved)"
check_grep docs/alpha16.1.md 'approve_destructive' "adoption procedure documents the digest-bound double key"
check_grep tools/tool-images/dxp4800-heimdal.sh 'tmp.XXXXXX' "heimdal trust bundle stages via unpredictable mktemp (no predictable tmp symlink target)"
check_grep tools/tool-images/dxp4800-samba.sh 'tmp.XXXXXX' "samba trust bundle stages via unpredictable mktemp (no predictable tmp symlink target)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/site-fetch 'site-fetch-failed' "fetch records its per-boot failure marker (no silent fetch failure)"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete 'no-autoreboot' "gate holds autoreboot while adoption approval is pending (per-boot flag)"
check_grep builder/mkosi.skeleton/usr/lib/systemd/system/dxp4800-autoreboot.service 'ConditionPathExists=!/run/dxp4800/no-autoreboot' "autoreboot unit honors the adoption-hold flag"
check_grep rust/dxp4800-site/src/converge.rs 'stale_base_error' "stale declaration names the failed fetch (downgrade refusal kept)"
check_grep rust/dxp4800-site/src/converge.rs 'not quarantined' "stale declaration is kept, not quarantined, after fetch failure"
echo "== fetch marker-write failure is loud (third-round item 3) =="
# A marker that cannot be recorded must fail the wrapper loudly: converge
# would otherwise misread a failed fetch as clean (classic downgrade
# wording + quarantine). An unwritable RUN_DIR is simulated with a FILE
# (mkdir fails even for root, unlike chmod on a dir). Both arms — fetch
# failed AND fetch succeeded — must exit nonzero with a named error.
FETCH_CELL="$(mktemp -d)"
printf '#!/bin/sh\nexit 3\n' > "${FETCH_CELL}/fetch-fail"
printf '#!/bin/sh\nexit 0\n' > "${FETCH_CELL}/fetch-ok"
chmod +x "${FETCH_CELL}/fetch-fail" "${FETCH_CELL}/fetch-ok"
touch "${FETCH_CELL}/rundir-file"
FETCH_FAIL_OUT="$(DXP4800_RUN_DIR="${FETCH_CELL}/rundir-file" DXP4800_SITE_FETCH_BIN="${FETCH_CELL}/fetch-fail" builder/mkosi.skeleton/usr/libexec/dxp4800/site-fetch 2>&1)" && FETCH_FAIL_RC=0 || FETCH_FAIL_RC=$?
if [[ "${FETCH_FAIL_RC}" -ne 0 ]] && grep -q "cannot record the fetch outcome" <<< "${FETCH_FAIL_OUT}"; then
    ok "fetch wrapper fails loud when the failure marker cannot be written"
else
    bad "fetch wrapper fails loud when the failure marker cannot be written (rc=${FETCH_FAIL_RC})"
fi
FETCH_OK_OUT="$(DXP4800_RUN_DIR="${FETCH_CELL}/rundir-file" DXP4800_SITE_FETCH_BIN="${FETCH_CELL}/fetch-ok" builder/mkosi.skeleton/usr/libexec/dxp4800/site-fetch 2>&1)" && FETCH_OK_RC=0 || FETCH_OK_RC=$?
if [[ "${FETCH_OK_RC}" -ne 0 ]] && grep -q "cannot record the fetch outcome" <<< "${FETCH_OK_OUT}"; then
    ok "fetch wrapper fails loud when the marker dir is not writable on success"
else
    bad "fetch wrapper fails loud when the marker dir is not writable on success (rc=${FETCH_OK_RC})"
fi
rm -rf "${FETCH_CELL}"
check_grep tests/qemu-forward-compat-test.sh 'ALL FORWARD-COMPAT SCENARIOS PASSED' "forward-compat QEMU cell exists (fetch terminal + transition + import + adoption)"
check_grep .github/workflows/ci.yml 'qemu-forward-compat' "forward-compat QEMU cell is a required CI gate"
check_grep docs/alpha16.md 'NOT been measured yet' "docs honestly report CTDB mixed-version unmeasured boundary"


echo "== alpha.16 fourth review (2026-12-19) =="
check_grep tools/tool-images/dxp4800-discovery.app.yaml 'switch: single-writer' "discovery contract is single-writer"
check_grep tools/tool-images/dxp4800-iscsi.app.yaml 'switch: single-writer' "iscsi contract is single-writer"
check_grep tools/tool-images/dxp4800-lego.app.yaml 'switch: single-writer' "lego contract is single-writer"
check_grep tools/tool-images/dxp4800-ldap.app.yaml "ldaps://\{host\}:\{port\}" "LDAP probe binds the direct target host"
check_grep tools/tool-images/dxp4800-ldap.app.yaml 'verify_hostname \{server_fqdn\}' "LDAP direct probe verifies TLS hostname against server_fqdn"
check_grep rust/dxp4800-site/src/lifecycle/state.rs 'dependency_ordered' "dependency-ordered direct probe/commit wiring present"
check_grep rust/dxp4800-site/src/lifecycle.rs 'check_generation_ip_collisions' "old-vs-new generation IP collision check present"
check_grep rust/dxp4800-site/src/lifecycle/switch/mod.rs 'refusing to restart old generation' "new-stop nonzero refuses old restart (no double writer)"
check_grep rust/dxp4800-site/src/lifecycle/switch/mod.rs 'aborting rollback before stopping new' "old DNAT restore failure aborts before new stop"
if grep -qE '"destroy", "-r"' rust/dxp4800-site/src/datasets.rs; then
    bad "datasets still uses recursive zfs destroy -r"
else
    ok "datasets destroy is non-recursive and plan-scoped"
fi
check_grep rust/dxp4800-site/src/datasets.rs 'snapshots? .*explicit approval|snapshot\(s\)' "datasets preflight blocks unapproved snapshot destroy"
check_grep rust/dxp4800-site/src/generate.rs 'safe_staging_dest' "generation staging path/symlink escape validation present"
check_grep rust/dxp4800-site/src/fetch.rs 'recover_interrupted_transaction' "fetch durable crash journal recovery present"
check_grep rust/dxp4800-site/src/fetch.rs 'release downgrade rejected' "fetch rejects release downgrade"
check_grep rust/dxp4800-queue/src/spool.rs 'state_lock' "spool mutex serializes epoch check through ack removal"
check_grep rust/dxp4800-queue/tests/queue.rs 'ack_lock_prevents_reclaim_toctou_discard' "ack lock TOCTOU negative race test present"
check_grep proofs/alpha16/QueueSafety.lean 'theorem no_undelivered_delivered_record' "Lean two-stage general trace invariant proved"
check_grep proofs/alpha16/QueueSafety.lean 'theorem stale_two_stage_ack_rejected' "Lean two-stage stale ack rejection proved"
check_grep site-services/led/led-policy 'current_boot' "LED policy forces sysfs rewrite on a new boot id"
check_grep tools/tool-images/dxp4800-notify-channel.sh '\^3\[0-9\]\[0-9\]\$' "channel plugin classifies 3xx as permanent"
check_grep rust/dxp4800-notify/src/sender.rs '300\.\.=399' "Rust sender classifies 3xx as permanent"
if grep -q 'ack_timeout.max(180)' rust/dxp4800-queue/src/bin/notify_enqueue.rs; then
    bad "notify-enqueue still clamps explicit BootOrder ack timeout to 180s"
else
    ok "notify-enqueue honors explicit bounded ack timeout (BootOrder 10s/15s aligned)"
fi
check_grep tests/qemu-gitops-test.sh 'apps-manifest' "QEMU switch scenario asserts generation apps-manifest readback"
check_grep rust/dxp4800-site/tests/converge.rs 'auth_chain_dependency_ordered_rollout' "auth three-point dependency-ordered switch E2E present"
check_grep rust/dxp4800-site/tests/converge.rs 'blocked_old_generation_stops_old_unit_and_closes_dnat_entry' "blocked old generation closes DNAT test present"
check_grep rust/dxp4800-site/tests/alpha16.rs 'datasets_approved_destroy_never_removes_declared_child_or_snapshot' "datasets approval-scope negative test present"
check_grep rust/dxp4800-site/tests/fetch.rs 'crash_mid_install_recovers_old_snapshot' "fetch crash recovery E2E test present"
check_grep docs/alpha16.md 'Fourth review remediation' "docs record fourth-review remediation and boundaries"
echo "== alpha.16 fifth review (2026-12-19) =="
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'old_inst == &spec.instance_id' "same-app unchanged instance+IP allowed (partial update), cross-instance collisions fatal"
check_grep rust/dxp4800-site/src/lifecycle/switch/mod.rs 'probe_app_in\(podman, &r.container' "rollback old ready probe uses old-generation container name"
check_grep rust/dxp4800-site/src/lifecycle.rs 'conntrack_reply_sessions_for_ports' "drain conntrack counts only declared proto+service port reply tuples"
check_grep rust/dxp4800-site/src/lifecycle/switch/mod.rs 'entry_dirty' "blocked/dirty old DNAT triggers filtered old table restore on early failure"
check_grep rust/dxp4800-site/src/lifecycle.rs 'close_generation_entries' "rollback/early failure rewrites old generation boot replay entry closed"
check_grep rust/dxp4800-site/src/lifecycle.rs '127\.0\.0\.1' "host-network probe falls back to host loopback on DHCP"
check_grep rust/dxp4800-site/src/entry.rs 'pub fn lan_ipv4_ips' "IPv4-only LAN selection for probes/advertisements"
check_grep rust/dxp4800-site/src/advertisements.rs 'lan_ipv4_ips' "advertisements prefer IPv4 LAN addresses (IPv6 never wins lexically)"
check_grep rust/dxp4800-site/src/converge.rs 'recover_interrupted_transaction' "converge recovers interrupted fetch transaction before reading declaration"
check_grep rust/dxp4800-site/src/fetch/txn.rs 'fn fsync_dir' "fetch install fsyncs files and parent directories with propagated errors"
check_grep rust/dxp4800-site/src/converge.rs 'cannot be compared' "converge rejects incomparable release comparison"
check_grep rust/dxp4800-site/src/fetch.rs 'cannot be compared' "fetch rejects incomparable release comparison"
check_grep rust/dxp4800-site/src/generate/template_bounds.rs 'reserved generation namespace' "template destinations reject renderer-owned reserved namespaces"
check_grep rust/dxp4800-site/src/generate/template_bounds.rs 'resolves outside the contract bundle' "template sources confined inside canonical contract bundle"
check_grep rust/dxp4800-site/src/datasets.rs 'destroy preflight could not list' "datasets destroy preflight failures become held items with approval retained"
check_grep rust/dxp4800-site/src/quadlet_util.rs 'fn walk_host_nofollow' "quadlet volume host path walked with O_NOFOLLOW descriptors"
check_grep rust/dxp4800-site/src/quadlet_util.rs 'O_NOFOLLOW' "quadlet volume symlink TOCTOU hardening uses O_NOFOLLOW openat"
check_grep rust/dxp4800-queue/src/spool.rs 'fn bump_counter_locked' "spool counter read-modify-rename serialized under state lock"
check_grep rust/dxp4800-queue/src/spool.rs 'sync_boot_epoch' "spool boot epoch sync locked"
check_grep site-services/led/led-policy 'printf .absent' "LED absent hardware records explicit absent state"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'requires --stage-dir' "transition early-config is stage-only and refuses apply without stage dir"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'materialize-production' "converge promotion materializes production runtime without boot PB-1 replay deadlock"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config 'materialize-network' "converge materializes declared network early and prunes stale site network files"
check_grep builder/mkosi.skeleton/usr/libexec/dxp4800/early-config '10-site-\*.network' "early-config prunes stale 10-site network files on restore/no-generation"
check_grep rust/dxp4800-site/src/converge/base.rs 'CandidateProductionGuard' "pre-promotion failure guard restores production runtime/network and clears candidate root"
check_grep rust/dxp4800-site/src/converge/base.rs 'materialize-network' "phase_zero applies declared network before restart/probes"
check_grep rust/dxp4800-site/src/converge/base.rs 'prepare_transition_candidate' "candidate runtime root staged before probes"
check_grep rust/dxp4800-site/src/converge/base.rs 'restore_production_runtime' "candidate failure restores production runtime/units"
check_grep tests/early-config-fixture.sh 'stage-only replay applied candidate hostname' "fixture proves stage-only early-config never mutates host"
check_grep rust/dxp4800-site/tests/converge.rs 'partial_update_converge_allows_unchanged_same_instance_ip_cell' "partial-update unchanged instance/IP converge E2E test present"
check_grep rust/dxp4800-site/tests/converge.rs 'blocked_early_failure_closes_entry_and_old_generation_boot_replay_cannot_resurrect_dead_ip' "early-failure blocked DNAT close/boot replay E2E test present"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_old_ready_probe_uses_old_generation_container_name_real_podman_path' "old-container rollback probe negative test present"
check_grep rust/dxp4800-site/tests/converge.rs 'iscsi_host_network_direct_probe_falls_back_to_loopback_under_dhcp' "iscsi host-network DHCP probe test present"
check_grep rust/dxp4800-site/tests/converge.rs 'candidate_staging_never_touches_production_runtime_before_probe_and_restores_after_failure' "candidate stage/restore integration test present"
check_grep rust/dxp4800-site/tests/alpha16.rs 'generation_ip_collision_allows_unchanged_same_instance_same_ip' "same-instance same-IP collision allowance test present"
check_grep rust/dxp4800-site/tests/alpha16.rs 'ipv6_lan_never_hijacks_ipv4_probe_or_advertisement_selection' "IPv6 lexical hijack IPv4 selection test present"
check_grep rust/dxp4800-site/tests/alpha16.rs 'conntrack_reply_sessions_for_ports' "conntrack port/proto filter + CTDB peer exclusion test present"
check_grep rust/dxp4800-site/tests/fetch.rs 'fetch_rejects_incomparable_release_comparison_cell' "fetch incomparable release rejection test present"
check_grep rust/dxp4800-queue/tests/queue.rs 'concurrent_counter_updates_are_serialized_under_spool_lock' "spool concurrent counter lock test present"
check_grep tests/alpha16-review2-fixture.sh 'same boot' "LED absent same-boot hardware-appearance fixture present"
check_grep tests/qemu-gitops-test.sh 'ISCSI_LOOPBACK_PROBES' "QEMU iscsi host-network probe target assertion present"
check_grep tools/tool-images/samba-converge-switch.sh 'readback_auth' "real-image auth switch uses real ldaps/kinit/SMB readbacks on the converge path"
check_grep tools/tool-images/dxp4800-samba.sh 'existing-state startup retained' "samba smoke asserts retained-state switch startup"
check_grep docs/alpha16.md 'Fifth review remediation' "docs record fifth-review remediation and honest boundaries"
check_grep docs/alpha16.md 'CTDB mixed-version stop point' "docs preserve explicit CTDB mixed-version decision stop point"

echo "== alpha.16 sixth review (2026-12-19) =="
check_grep rust/dxp4800-site/src/converge/base.rs 'candidate staging failed' "candidate staging failure is loud/non-success"
check_grep rust/dxp4800-site/src/converge/base.rs 'failure-path restore failed' "guard restore spawn/exit failure is loud degraded"
check_grep rust/dxp4800-site/src/converge/base.rs 'recover_incomplete_rollback' "next converge recovers incomplete rollback after confirmed stop"
check_grep rust/dxp4800-site/src/lifecycle.rs 'ROLLBACK_INCOMPLETE_FILE' "incomplete rollback marker retains candidate links"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'rollback old-entry table render failed' "rollback table render failure is loud without full old table fallback"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'close generation entries render failed' "close_generation_entries propagates failures"
check_grep rust/dxp4800-site/src/fetch/txn.rs 'journal durability unconfirmed' "fetch refuses snapshot acceptance when journal fsync fails"
check_grep rust/dxp4800-site/src/fetch/txn.rs 'DXP4800_FETCH_FSYNC_FAIL' "fetch fsync fault injection is allow-env test-only"
check_grep rust/dxp4800-site/src/converge.rs 'dry-run is read-only' "dry-run refuses pending recovery writes"
check_grep rust/dxp4800-site/src/generate/template_bounds.rs "outside this app's own generation namespace" "template destinations confined to own app namespace"
check_grep rust/dxp4800-site/src/generate/render.rs 'duplicate template dest' "template duplicate destinations rejected"
check_grep rust/dxp4800-site/src/lifecycle/drain.rs 'fn drain_port_filter' "drain filter includes old+new generation ports"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'load_old_app_plan' "rollback old ready probe uses persisted old contract"
check_grep rust/dxp4800-site/src/lifecycle.rs 'revalidate_quadlet_volumes_before_start' "quadlet volume paths revalidated immediately before start"
check_grep tools/tool-images/samba-converge-switch.sh 'samba-converge-switch' "samba real-image switch runs through converge path"
check_grep tools/tool-images/samba-converge-switch.sh 'ambiguous generated quadlet' "real-image switch selects exact unit stem and rejects conflicting quadlets"
check_grep tools/tool-images/samba-converge-switch.sh 'dpkg-query -W samba ctdb' "real-image switch reads exact Samba/CTDB package versions on both generations"
check_grep tools/tool-images/samba-converge-switch.sh 'ldaps://\$\{fqdn\}:636/' "real-image switch ldaps readback uses FQDN through internal VIP DNAT"
check_grep tools/tool-images/samba-converge-switch.sh 'ldapwhoami' "real-image switch ldaps bind readback uses real client"
# Pattern intentionally matches a literal $variable in shell source.
# shellcheck disable=SC2016
check_grep tools/tool-images/samba-converge-switch.sh 'smbclient -k --use-krb5-ccache=.*-I "\$lan_ip"' "real-image switch SMB readback uses real LAN DNAT entry"
check_grep tools/tool-images/samba-converge-switch.sh 'list table inet dxp4800_entry' "real-image switch reads back live nftables production table"
check_grep tools/tool-images/samba-converge-switch.sh 'dnat( ip6?)? to' "nft readback matches both dnat spellings (renderer vs live list)"
check_grep tools/tool-images/samba-converge-switch.sh 'gen2-meta.env' "real-image switch predicts collision-free gen2 instance/IP before switch"
check_grep tools/build-tool-images.sh 'samba-converge-switch.sh' "Samba smoke delegates switch proof to converge path"
check_grep tools/tool-images/dxp4800-samba.sh 'AllowMixedVersions=1' "CTDB explicit AllowMixedVersions opt-in"
check_grep tools/tool-images/dxp4800-samba.sh 'allow unsafe cluster upgrade = true' "CTDB explicit unsafe cluster upgrade opt-in"
ctdb_conf_body="$(awk '/cat > *\/etc\/ctdb\/ctdb\.conf/{f=1} f{print} f&&/^EOF$/{exit}' tools/tool-images/dxp4800-samba.sh)"
if grep -q 'unsafe cluster upgrade' <<<"${ctdb_conf_body}"; then
    bad "allow unsafe cluster upgrade is in smb.conf [global], not ctdb.conf"
else
    ok "allow unsafe cluster upgrade is in smb.conf [global], not ctdb.conf"
fi
check_grep tools/tool-images/dxp4800-samba.app.yaml '/etc/samba/smb.conf' "CTDB contract probe reads smb.conf unsafe opt-in"
# Pattern intentionally matches a literal ${variable} in shell source.
# shellcheck disable=SC2016
check_grep tools/tool-images/dxp4800-samba.sh 'CTDB_GEN_DIR="\${CTDB_BASE}/nodes/' "CTDB per-generation TDB/state separation"
check_grep tools/tool-images/dxp4800-samba.sh 'expected_nodes' "CTDB expected node count check"
check_grep tools/tool-images/dxp4800-samba.sh 'kill -TERM -- -' "CTDB fence stops the whole sync process group, not just the loop parent"
check_grep tools/tool-images/dxp4800-samba.sh 'require_ctdb_lock_for_first_sync' "startup passdb sync gated on a responsive cluster lock"
check_grep tools/tool-images/dxp4800-samba.sh 'fence left a sync process-group member alive' "fence stops in-flight sync child E2E fixture present"
check_grep rust/dxp4800-site/src/entry/drain.rs 'strip_prefix\("Recovery mode:"\)' "solo determination requires completed recovery"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'generations {old_ip}/{new_ip}' "overlap marker is bound to the overlapping generations"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'overlap marker NOT set' "overlap marker write failures are loud"
check_grep tools/tool-images/dxp4800-samba.sh 'honored only for the generations named in it' "fence honors the marker only for its bound generations"
check_grep tools/tool-images/dxp4800-samba.sh 'unrelated generations must not suppress' "leftover marker does not suppress an unrelated generation (negative fixture)"
check_grep rust/dxp4800-site/tests/alpha16.rs 'ctdb_status_solo_healthy_requires_completed_recovery' "seventh-review finding 7 solo-recovery negative test present"
check_grep tools/tool-images/dxp4800-samba.sh 'fence_local_samba_writes' "CTDB fence stops passdb sync loop"
check_grep tools/tool-images/dxp4800-samba.sh 'peer node revert failed' "CTDB reload retry reverts the nodes file so a failed reloadnodes is retried (no silent stale list)"
check_grep tools/tool-images/dxp4800-samba.sh 'merge_ctdb_nodes' "CTDB peers merge preserves PNN positions (comment-out, never delete/reorder)"
check_grep tools/tool-images/dxp4800-samba.sh 'expected_nodes.*grep -c' "CTDB expected count ignores removed-peer comments"
check_grep tools/tool-images/samba-converge-switch.sh 'grep -v "\^#" /etc/ctdb/nodes' "solo health gate compares active nodes ignoring removed-peer comments"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'want_nodes.*grep -c' "CTDB contract probe counts active nodes ignoring removed-peer comments"
check_grep tools/tool-images/dxp4800-samba.sh 'smoke_ctdb_contract_checks' "Samba smoke runs CTDB PNN/state/node-count/fence script fixture"
check_grep tools/tool-images/dxp4800-samba.sh 'differ from /etc/ctdb/nodes' "CTDB node-count mismatch fixture exercises loud rejection"
check_grep tools/tool-images/dxp4800-samba.sh 'active nodes.*differ from /etc/ctdb/nodes active lines' "CTDB startup gate verifies the live set against active nodes-file lines"
check_grep tools/tool-images/dxp4800-samba.sh 'including 1 deleted nodes' "CTDB tombstone second-switch startup fixture present"
check_grep rust/dxp4800-site/src/lifecycle/switch/settle.rs 'ctdb_old_settled_output' "CTDB join gate compares the active node count, not a count substring"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'want_nodes' "CTDB contract probe checks expected node count"
check_grep tools/tool-images/dxp4800-samba.app.yaml 'deleted_nodes' "CTDB contract probe subtracts deleted nodes from the status count"
# Pattern intentionally matches a literal ${variable} in shell source.
# shellcheck disable=SC2016
check_grep tools/tool-images/samba-converge-switch.sh 'total - \${deleted' "solo health gate subtracts deleted nodes from the status count"
check_grep rust/dxp4800-site/tests/alpha16.rs 'ctdb_status_solo_healthy_accepts_commented_out_shrink' "solo health accepts comment-out shrink E2E test present"
check_grep rust/dxp4800-site/src/converge/base/transition.rs 'UnitLiveness::Unknown' "ninth-review finding 5 retention is fail-closed on unknown liveness (old active_candidate_units removed)"
check_grep rust/dxp4800-site/src/converge/base/transition.rs 'remove_inactive_candidate_links' "failure-path link removal never deletes running units definitions"
check_grep rust/dxp4800-site/src/converge/base.rs 'recover_orphaned_candidate_units' "marker-less orphan recovery stops running units before link removal"
check_grep rust/dxp4800-site/src/converge/base.rs 'marker unwritten' "marker-write failure defers production restore like the marked path"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_marker_write_failure_retains_running_new_links' "seventh-review finding 2 marker-write-failure negative/E2E test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'replace_entry_file' "blocked close replaces the authoritative nft before the plan (no mixed pair)"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'close_generation_entries_nft_failure_removes_nft_loud' "blocked close removes the nft on replace failure (no replay resurrection)"
check_grep rust/dxp4800-site/src/lifecycle/state.rs 'closing the blocked entry fail-closed' "eighth-review finding 4 unconfirmed old target closes fail-closed into the degraded terminal"
check_grep rust/dxp4800-site/tests/converge.rs 'dep_rebuild_failure_keeps_only_confirmed_running_old_target' "seventh-review finding 4 rebuild-liveness negative/E2E test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/watchdog.rs 'ctdb_status_lists_peer' "watchdog distinguishes absent peer from healthy peer"
check_grep rust/dxp4800-site/src/lifecycle/switch/watchdog.rs 'drops sockets toward the NEWCOMER' "old-side watchdog reset targets the newcomer, not its own IP"
check_grep rust/dxp4800-site/tests/converge.rs 'ctdb_join_watchdog_resets_old_side_toward_newcomer_when_peer_absent' "seventh-review finding 6 absent-peer/old-side-direction negative/E2E test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'merge_ctdb_peers' "peers file merge is append-only with tombstones (PNN never renumbers)"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'ctdb_peers_second_switch_appends_without_renumbering' "two-switch PNN stability unit test present"
check_grep tools/tool-images/dxp4800-samba.sh 'as PNN slots' "newcomer node list keeps tombstones as PNN slots"
check_grep tools/tool-images/samba-converge-switch.sh 'tombstone the stopped generation' "switch asserts tombstone prune, not single-IP prune"
check_grep tools/tool-images/samba-converge-switch.sh 'second consecutive switch E2E' "second consecutive switch (gen2->gen3) E2E present"
check_grep tools/tool-images/samba-converge-switch.sh 'pnn-overlap-gen3.log' "overlap PNN sampler captures the second-switch window"
check_grep tools/tool-images/samba-converge-switch.sh 'PNN agreement OK' "overlap analysis proves survivor/newcomer PNN slot agreement"
check_grep rust/dxp4800-site/tests/converge.rs 'candidate_staging_failure_is_loud_no_success_receipt_and_guard_restore_spawn_is_loud' "sixth-review finding 1 negative/E2E test present"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_dnat_failure_retains_candidate_links_and_next_converge_recovers_after_stop' "sixth-review finding 2 negative/E2E test present"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_table_render_failure_is_loud_no_full_old_fallback_and_close_errors_propagate' "sixth-review finding 3 negative/E2E test present"
check_grep rust/dxp4800-site/tests/fetch.rs 'journal_fsync_failure_refuses_partial_snapshot_acceptance' "sixth-review finding 5 fetch fsync negative test present"
check_grep rust/dxp4800-site/tests/converge.rs 'drain_counts_old_and_new_ports_and_rollback_probe_uses_old_contract' "sixth-review finding 6 drain/probe test present"
check_grep rust/dxp4800-site/tests/converge.rs 'drain_union_counts_old_generation_ports' "sixth-review finding 6 old-port drain negative test present"
check_grep docs/alpha16.md 'Sixth review remediation' "docs record sixth-review remediation and CTDB same-minor proof/boundaries"
check_grep tools/tool-images/dxp4800-samba.sh 'Never sort/reorder' "eighth-review finding 1 desired nodes keep peers order (no tombstone hoisting)"
check_grep tools/tool-images/dxp4800-samba.sh 'keeps its PNN slot' "eighth-review finding 1 rollback-retry order fixture present"
check_grep tools/tool-images/samba-converge-switch.sh 'rollback then retry with a different IP' "eighth-review finding 1 rollback-retry E2E present"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'ctdb_peers_retry_keeps_middle_tombstone_in_place' "eighth-review finding 1 retry-merge order unit test present"
# Thirteenth-review finding 6: the tombstone-skip loudness is proven by the
# real-path unit test lifecycle::tests::rollback_tombstone_skips_are_loud_not_silent
# (drives rollback_switch with a plan-less and an IP-less restart and reads
# the loud errors back), not by grepping the message text here.
check_grep tools/tool-images/dxp4800-samba.sh 'parameter-name "lock directory"' "ninth-review finding 1 lock dir asserted by testparm effective value"
check_grep tools/tool-images/dxp4800-samba.sh 'parameter-name "ncalrpc dir"' "ninth-review finding 1 ncalrpc dir asserted by testparm effective value"
check_grep tools/tool-images/dxp4800-samba.sh 'parameter-name "cache directory"' "ninth-review finding 1 cache dir asserted by testparm effective value"
if grep -qE 'ncalrpc dir = \$\{STATE_DIR\}/ncalrpc' tools/tool-images/dxp4800-samba.sh; then
    bad "ninth-review finding 1 stale shared ncalrpc line must be absent (later wins: it would shadow the per-generation path)"
else
    ok "ninth-review finding 1 stale shared ncalrpc line is absent"
fi
check_grep tools/tool-images/dxp4800-samba.sh 'parameter-name "pid directory"' "ninth-review finding 7 pid dir asserted by testparm effective value"
check_grep tools/tool-images/dxp4800-samba.sh 'pid directory = \$\{CTDB_GEN_DIR\}/pid' "ninth-review finding 7 pid directory is per-generation"
if grep -qE '^[[:space:]]*pid directory = \$\{STATE_DIR\}' tools/tool-images/dxp4800-samba.sh; then
    bad "ninth-review finding 7 stale shared pid directory must be absent (a new generation must not delete the survivor's pid files)"
else
    ok "ninth-review finding 7 stale shared pid directory is absent"
fi
check_grep tools/tool-images/samba-converge-switch.sh 'prove_ctdb_overlap.py' "tenth-review finding 1 bundled clustered-join proof runs in the overlap E2E"
check_grep tools/tool-images/samba-converge-switch.sh 'newcomer \$\{_c\} ctdb status' "tenth-review finding 1 sampler captures newcomer status for same-sample bundling"
check_grep tools/tool-images/samba-converge-switch.sh 'BUNDLE-SPLIT' "eleventh-review finding 4 capture uses one exec per side (survivor-first latency cut)"
echo "== tenth-review finding 1 clustered-join proof fixtures =="
F1D="$(mktemp -d)"
_F1G2="10.89.1.2"; _F1G3="10.89.1.3"
_F1MAP='dbid:0x12345678 name:locking.tdb path:/var/lib/ctdb/locking.tdb.0
dbid:0x9abcdef0 name:brlock.tdb path:/var/lib/ctdb/brlock.tdb.0
dbid:0x11111111 name:registry.tdb path:/var/lib/ctdb/registry.tdb.0'
_F1JOINED="Number of nodes:2
pnn:0 ${_F1G2} OK (THIS NODE)
pnn:1 ${_F1G3} OK
Size:2
Recovery mode:NORMAL
The cluster is healthy"
_F1SINGLE="Number of nodes:1
pnn:0 ${_F1G2} OK (THIS NODE)
Size:1
Recovery mode:NORMAL
The cluster is healthy"
_F1SINGLEMAP='dbid:0x12345678 name:locking.tdb path:/var/lib/ctdb/locking.tdb.0
dbid:0x9abcdef0 name:brlock.tdb path:/var/lib/ctdb/brlock.tdb.0'
_F1SPLIT="Number of nodes:2
pnn:0 ${_F1G2} OK (THIS NODE)
pnn:1 ${_F1G3} DISCONNECTED
Size:1
Recovery mode:RECOVERY
The cluster is unhealthy"
# ctdb retains dead generations in its known-nodes list: after a
# tombstoned switch the survivor status reads nodes=3/size=2 with the
# dead generation DISCONNECTED. The proof must pass this (fail-before:
# the nodes==2 pin failed it) while failing a resurrected third live
# node (three OK lines / Size=3).
_F1G1="10.89.1.1"
_F1TOMB="Number of nodes:3
pnn:0 ${_F1G1} DISCONNECTED
pnn:1 ${_F1G2} OK (THIS NODE)
pnn:2 ${_F1G3} OK
Size:2
Recovery mode:NORMAL
The cluster is healthy"
_F1TRIPLE="Number of nodes:3
pnn:0 ${_F1G1} OK
pnn:1 ${_F1G2} OK (THIS NODE)
pnn:2 ${_F1G3} OK
Size:3
Recovery mode:NORMAL
The cluster is healthy"
_f1mk() { # $1 file, $2 survivor status, $3 newcomer status, $4 map
    printf '=== sample 1 2026-12-22T00:00:00Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- survivor c1 getdbmap:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n' \
        "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "$2" "$4" "${_F1G2}" "${_F1G3}" "$3" "$4" > "$1"
}
_f1mk "${F1D}/unjoined.log" "${_F1SINGLE}" "${_F1SINGLE}" "${_F1MAP}"
_f1mk "${F1D}/split.log" "${_F1SPLIT}" "${_F1SPLIT}" "${_F1MAP}"
_f1mk "${F1D}/joined.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
_f1mk "${F1D}/tombstone.log" "${_F1TOMB}" "${_F1TOMB}" "${_F1MAP}"
_f1mk "${F1D}/triple.log" "${_F1TRIPLE}" "${_F1TRIPLE}" "${_F1MAP}"
_f1mk "${F1D}/disagree.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
printf 'dbid:0xdeadbeef name:other.tdb path:/var/lib/ctdb/other.tdb.0\n' >> "${F1D}/disagree.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/unjoined.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "tenth-review finding 1 proof must fail on agreeing dbids with an unjoined singleton"
else
    ok "tenth-review finding 1 proof fails on agreeing dbids with an unjoined singleton"
fi
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/split.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "tenth-review finding 1 proof must fail on agreeing dbids with a split view"
else
    ok "tenth-review finding 1 proof fails on agreeing dbids with a split view"
fi
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/disagree.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "tenth-review finding 1 proof must fail on disagreeing dbid sets"
else
    ok "tenth-review finding 1 proof fails on disagreeing dbid sets"
fi
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/joined.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    ok "tenth-review finding 1 proof passes on a joined Size=2/NORMAL cluster with agreeing lock dbmaps"
else
    bad "tenth-review finding 1 proof passes on a joined Size=2/NORMAL cluster with agreeing lock dbmaps"
fi
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/tombstone.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    ok "tenth-review finding 1 proof passes with a dead tombstone entry (nodes=3/size=2, only members OK)"
else
    bad "tenth-review finding 1 proof passes with a dead tombstone entry (nodes=3/size=2, only members OK)"
fi
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/triple.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "tenth-review finding 1 proof must fail on a resurrected third live node"
else
    ok "tenth-review finding 1 proof fails on a resurrected third live node"
fi
# Eleventh-review finding 4: status and map sections bundle PER CONTAINER.
# Newcomer cA shows the joined status but serves a non-agreeing
# (singleton) map while newcomer cB shows a singleton status but serves
# the agreeing map: pooling either side across containers would pass,
# bundling must fail. (Fail-before: the pooled proof passed this.)
printf '=== sample 1 2026-12-22T00:00:00Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- survivor c1 getdbmap:\n%s\n--- newcomer cA nodes:\n%s\n%s\n--- newcomer cA ctdb status:\n%s\n--- newcomer cA getdbmap:\n%s\n--- newcomer cB nodes:\n%s\n%s\n--- newcomer cB ctdb status:\n%s\n--- newcomer cB getdbmap:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1MAP}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1SINGLEMAP}" \
    "${_F1G2}" "${_F1G3}" "${_F1SINGLE}" "${_F1MAP}" > "${F1D}/mixed.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/mixed.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "eleventh-review finding 4 proof must fail when joined status and agreeing map come from different containers"
else
    ok "eleventh-review finding 4 proof fails when joined status and agreeing map come from different containers"
fi
# Eleventh-review finding 4: required DB names match exactly on the
# `name:` field — unlocking.tdb must not satisfy locking.tdb.
# Twelfth-review finding 3: the dbids agree here on purpose, so only the
# exact-name check can fail this (the old substring match passed it);
# the survivor side keeps the full map so the failure is attributed to
# the newcomer names, and the mirror cell (survivor swapped, newcomer
# full) is covered by survnames.log below.
# (Fail-before: the substring match passed this.)
_F1SUBMAP='dbid:0x12345678 name:unlocking.tdb path:/var/lib/ctdb/unlocking.tdb.0
dbid:0x9abcdef0 name:brlock.tdb path:/var/lib/ctdb/brlock.tdb.0
dbid:0x11111111 name:registry.tdb path:/var/lib/ctdb/registry.tdb.0'
_f1mkab() { # $1 file, $2 survivor status, $3 newcomer status, $4 survivor map, $5 newcomer map
    printf '=== sample 1 2026-12-22T00:00:00Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- survivor c1 getdbmap:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n' \
        "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "$2" "$4" "${_F1G2}" "${_F1G3}" "$3" "$5" > "$1"
}
_f1mkab "${F1D}/substr.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}" "${_F1SUBMAP}"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/substr.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "eleventh-review finding 4 proof must fail when a required DB name only matches as a substring"
else
    ok "eleventh-review finding 4 proof fails when a required DB name only matches as a substring"
fi
# Twelfth-review finding 3: the survivor map is name-checked too. Same
# agreeing dbids, but the survivor swapped locking.tdb for
# unlocking.tdb while the newcomer serves the full clustered map.
# (Fail-before: the survivor-side names were never checked, so the
# newcomer bundled cleanly and this passed.)
_f1mkab "${F1D}/survnames.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1SUBMAP}" "${_F1MAP}"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/survnames.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "twelfth-review finding 3 proof must fail when only the survivor map lacks a required DB name"
else
    ok "twelfth-review finding 3 proof fails when only the survivor map lacks a required DB name"
fi
# Twelfth-review finding 3: every sampled newcomer must bundle. Newcomer
# c2 is fully joined with the agreeing map, but a third live samba writer
# c3 shows a joined status with a diverging map in the same sample.
# (Fail-before: one proving newcomer carried the sample and c3 was
# never examined, so this passed.)
printf '=== sample 1 2026-12-22T00:00:00Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- survivor c1 getdbmap:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n--- newcomer c3 nodes:\n%s\n%s\n--- newcomer c3 ctdb status:\n%s\n--- newcomer c3 getdbmap:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1MAP}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1MAP}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1SINGLEMAP}" > "${F1D}/thirdwriter.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/thirdwriter.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "twelfth-review finding 3 proof must fail when a third live writer diverges next to a joined newcomer"
else
    ok "twelfth-review finding 3 proof fails when a third live writer diverges next to a joined newcomer"
fi
# Thirteenth-review finding 2: clean + divergent concatenation. Sample 1
# proves via newcomer c2; sample 2 shows the same newcomer c2 with a
# joined-shaped status but a split-view map (extra dbid). Skipping the
# divergent sample while the clean one proves must NOT pass: a joined
# claim served with a diverging map is split-brain evidence (fatal),
# while merely unjoined/transitional samples stay tolerable.
# (Fail-before: the divergent sample was skipped and the clean one
# proved, so this passed.)
_f1mk "${F1D}/concat-a.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
_f1mk "${F1D}/concat-b.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
printf 'dbid:0xdeadbeef name:other.tdb path:/var/lib/ctdb/other.tdb.0\n' >> "${F1D}/concat-b.log"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/concat-b.log" > "${F1D}/concat-b2.log"
cat "${F1D}/concat-a.log" "${F1D}/concat-b2.log" > "${F1D}/concat.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/concat.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "thirteenth-review finding 2 proof must fail on clean + divergent concatenation"
else
    ok "thirteenth-review finding 2 proof fails on clean + divergent concatenation"
fi
# Thirteenth-review finding 2: a third writer presenting a COMPLETE
# bundle. Sample 1 proves via newcomer c2; sample 2 proves via newcomer
# c3 with an identical joined status and agreeing map. The bundle
# capturer writes one newcomer per sample, so two writers never share
# a sample in real logs — per-sample checks alone pass this. Two
# distinct proving newcomers for one pair means two writers (fatal).
# (Fail-before: each sample proved independently, so this passed.)
_f1mk "${F1D}/third-a.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
sed -e 's/^=== sample 1/=== sample 2/' -e 's/newcomer c2/newcomer c3/g' "${F1D}/third-a.log" > "${F1D}/third-b.log"
cat "${F1D}/third-a.log" "${F1D}/third-b.log" > "${F1D}/thirdcomplete.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/thirdcomplete.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "thirteenth-review finding 2 proof must fail when a third writer presents a complete bundle"
else
    ok "thirteenth-review finding 2 proof fails when a third writer presents a complete bundle"
fi
# Thirteenth-review finding 2 guard: transitional tolerance. A clean
# proof plus unjoined (singleton/RECOVERY) samples must still pass —
# the 2s sampler legitimately catches mid-switch states, and the fatal
# rules above must not overreach into them. (Passes both before and
# after; guards the fatal rules.)
_f1mk "${F1D}/trans-a.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
_f1mk "${F1D}/trans-b.log" "${_F1JOINED}" "${_F1SINGLE}" "${_F1MAP}"
_f1mk "${F1D}/trans-c.log" "${_F1JOINED}" "${_F1SPLIT}" "${_F1MAP}"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/trans-b.log" > "${F1D}/trans-b2.log"
sed 's/^=== sample 1/=== sample 3/' "${F1D}/trans-c.log" > "${F1D}/trans-c3.log"
cat "${F1D}/trans-a.log" "${F1D}/trans-b2.log" "${F1D}/trans-c3.log" > "${F1D}/trans.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/trans.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    ok "thirteenth-review finding 2 proof still passes with transitional unjoined samples alongside a clean proof"
else
    bad "thirteenth-review finding 2 proof still passes with transitional unjoined samples alongside a clean proof"
fi
# Fourteenth-review finding 3: the fatal checks must also fire on
# transitional samples. Sample 1 proves clean; sample 2 has a TRANSITIONAL
# survivor (singleton status — the sampler catches mid-switch shapes) but
# the co-sampled newcomer claims a joined cluster while serving a
# diverging dbmap. The survivor gate skips sample 2, so the newcomer-side
# fatal must be evaluated before the skip. (Fail-before: the divergent
# sample was skipped at the survivor gate and the clean one proved, so
# this passed.)
_f1mk "${F1D}/td-a.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
_f1mkab "${F1D}/td-b.log" "${_F1SINGLE}" "${_F1JOINED}" "${_F1MAP}" "${_F1SINGLEMAP}"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/td-b.log" > "${F1D}/td-b2.log"
cat "${F1D}/td-a.log" "${F1D}/td-b2.log" > "${F1D}/transdiv.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/transdiv.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "fourteenth-review finding 3 proof must fail when a transitional sample hides a diverging newcomer map"
else
    ok "fourteenth-review finding 3 proof fails when a transitional sample hides a diverging newcomer map"
fi
# Fourteenth-review finding 3, second shape: no survivor map at all, and
# the co-sampled newcomer shows an unexpected live (third) node. Absence
# of the survivor map is tolerable by itself, but the third OK line is
# split-brain evidence in any sample. (Fail-before: same skip, same pass.)
printf '=== sample 2 2026-12-22T00:00:01Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" \
    "${_F1G2}" "${_F1G3}" "${_F1TRIPLE}" "${_F1MAP}" > "${F1D}/td-c2.log"
cat "${F1D}/td-a.log" "${F1D}/td-c2.log" > "${F1D}/transok.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/transok.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "fourteenth-review finding 3 proof must fail when a map-less transitional sample hides a third live node"
else
    ok "fourteenth-review finding 3 proof fails when a map-less transitional sample hides a third live node"
fi
# Fourteenth-review finding 3 guard: genuine transitional tolerance is
# preserved — a clean proof plus a fully unjoined sample (singleton on
# both sides, agreeing maps, no third node) must still pass.
_f1mkab "${F1D}/td-d.log" "${_F1SINGLE}" "${_F1SINGLE}" "${_F1MAP}" "${_F1MAP}"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/td-d.log" > "${F1D}/td-d2.log"
cat "${F1D}/td-a.log" "${F1D}/td-d2.log" > "${F1D}/transclean.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/transclean.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    ok "fourteenth-review finding 3 proof still passes with fully unjoined transitional samples alongside a clean proof"
else
    bad "fourteenth-review finding 3 proof still passes with fully unjoined transitional samples alongside a clean proof"
fi
# Fifteenth-review item 2: cross-sample judgment for map-less
# transitional samples. Sample 1 proves clean; sample 2 carries NO
# survivor map at all, but its newcomer claims a joined cluster while
# serving a SUBSET map (a required DB missing). Nothing same-sample can
# judge it, yet the clean sample proves what the survivor side serves —
# the subset is a split view and must fail. (Fail-before: the
# map-less sample was skipped at the survivor gate and the clean one
# proved, so this passed with rc=0.)
printf '=== sample 2 2026-12-22T00:00:01Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1SINGLEMAP}" > "${F1D}/td-e2.log"
cat "${F1D}/td-a.log" "${F1D}/td-e2.log" > "${F1D}/transsubset.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/transsubset.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "fifteenth-review item 2 proof must fail when a map-less transitional sample hides a subset newcomer map"
else
    ok "fifteenth-review item 2 proof fails when a map-less transitional sample hides a subset newcomer map"
fi
# Fifteenth-review item 2, empty-map shape: sample 2 carries no survivor
# map AND its joined-claiming newcomer serves no dbmap at all (missing
# section). A joined claim with no dbmap evidence is fatal, not
# tolerable. (Fail-before: same skip, same rc=0 pass.)
printf '=== sample 2 2026-12-22T00:00:01Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" > "${F1D}/td-f2.log"
cat "${F1D}/td-a.log" "${F1D}/td-f2.log" > "${F1D}/transempty.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/transempty.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "fifteenth-review item 2 proof must fail when a map-less transitional sample hides a dbmap-less joined claim"
else
    ok "fifteenth-review item 2 proof fails when a map-less transitional sample hides a dbmap-less joined claim"
fi
# Sixteenth-review item 1 (rationale corrected eighteenth-review item 2):
# a transitional sample whose survivor serves a SUBSET map mid-switch must
# not launder that subset into the baseline.
# Chain: clean (proves the full map) + transitional singleton survivor
# serving the subset with a joined subset newcomer (never proving: the
# survivor status is transitional, so the sample is skipped at the
# joined-status gate — not because the subset fails the required-names
# gate, which a locking+brlock-carrying subset still passes) + map-less
# survivor with a joined subset newcomer (matches ONLY the laundered map).
# The subset matches no proved-only baseline and must fail. (Fail-before:
# the subset registered from the unproven sample, so the chained input
# passed with rc=0.)
_f1mk "${F1D}/td-g2.log" "${_F1SINGLE}" "${_F1JOINED}" "${_F1SINGLEMAP}"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/td-g2.log" > "${F1D}/td-g2b.log"
printf '=== sample 3 2026-12-22T00:00:02Z\n--- shared peers:\n%s\n%s\n--- survivor c1 nodes:\n%s\n%s\n--- survivor c1 ctdb status:\n%s\n--- newcomer c2 nodes:\n%s\n%s\n--- newcomer c2 ctdb status:\n%s\n--- newcomer c2 getdbmap:\n%s\n' \
    "${_F1G2}" "${_F1G3}" "${_F1G2}" "${_F1G3}" "${_F1JOINED}" \
    "${_F1G2}" "${_F1G3}" "${_F1JOINED}" "${_F1SINGLEMAP}" > "${F1D}/td-g3.log"
cat "${F1D}/td-a.log" "${F1D}/td-g2b.log" "${F1D}/td-g3.log" > "${F1D}/translaunder.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/translaunder.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "sixteenth-review item 1 proof must fail when a transitional subset launders a later joined subset claim"
else
    ok "sixteenth-review item 1 proof fails when a transitional subset launders a later joined subset claim"
fi
# Seventeenth-review item 2: monotonicity. Clean (proving full map) plus
# a transitional sample (survivor singleton + subset map, newcomer joined
# + matching subset map) must FAIL: the joined claim diverges from the
# proved baseline even though it agrees same-sample. Map-less was already
# fatal; adding divergent evidence must never flip the verdict to pass.
# (Fail-before: the survivor-map leg skipped pass 2, same-sample agreed,
# so the linked input passed with rc=0.)
_f1mk "${F1D}/mono-a.log" "${_F1JOINED}" "${_F1JOINED}" "${_F1MAP}"
_f1mkab "${F1D}/mono-b.log" "${_F1SINGLE}" "${_F1JOINED}" "${_F1SINGLEMAP}" "${_F1SINGLEMAP}"
sed 's/^=== sample 1/=== sample 2/' "${F1D}/mono-b.log" > "${F1D}/mono-b2.log"
cat "${F1D}/mono-a.log" "${F1D}/mono-b2.log" > "${F1D}/monotonic.log"
if python3 tools/tool-images/prove_ctdb_overlap.py "${F1D}/monotonic.log" "${_F1G2}" "${_F1G3}" >/dev/null 2>&1; then
    bad "seventeenth-review item 2 proof must fail on clean + transitional-subset concatenation (monotonicity)"
else
    ok "seventeenth-review item 2 proof fails on clean + transitional-subset concatenation (monotonicity)"
fi
rm -rf "${F1D}"
# Seventeenth-review item 3: the D3 degraded read must not mask
# non-NotFound errors as empty. Existence is asserted just above, so any
# read failure is loud (no 2>/dev/null || true on the marker cat).
check_grep tools/tool-images/samba-converge-switch.sh 'NotFound-excluded read error' "D3 degraded read fails loud on non-NotFound errors"
# Seventeenth-review 9b/item-3 accuracy: the ~1.5m claim is gone
# (measured 38s), 9b observes 17m42s.
check_grep .github/workflows/ci.yml 'Measured 38s off build' "build split saving is the measured 38s, not ~1.5m"
check_grep .github/workflows/ci.yml '17m42s' "9b timing cites the 17m42s green-head measurement"
if grep -q '~1\.5m earlier' .github/workflows/ci.yml; then
    bad "stale ~1.5m-earlier claim must be gone (measured 38s)"
else
    ok "stale ~1.5m-earlier claim is gone (measured 38s)"
fi
check_grep tools/tool-images/dxp4800-samba.sh 'timeout --foreground' "eighth-review finding 2 writer timeouts keep the loop group (fence reaches children)"
check_grep tools/tool-images/dxp4800-samba.sh 'pkill -KILL -x smbpasswd' "eighth-review finding 2 fence falls back to writer-name pkill"
check_grep tools/tool-images/dxp4800-samba.sh 'fence flag present at startup' "eighth-review finding 2 startup gate refuses on a fence flag"
check_grep tools/tool-images/dxp4800-samba.sh 'smbd exited while ctdbd is gone' "ninth-review finding 2 supervisor fences when smbd suicide beats the poller"
check_grep tools/tool-images/dxp4800-samba.sh 'supervise_smbd_exit' "tenth-review finding 5 supervisor backstop function present"
check_grep tools/tool-images/dxp4800-samba.sh 'refusing success terminal after lock loss' "tenth-review finding 5 fenced exit never reports success"
check_grep tools/tool-images/dxp4800-samba.sh 'cannot write the fence flag' "tenth-review finding 5 unwritable flag fails loud"
# shellcheck disable=SC2016 # single quotes deliberate: \$ must stay literal for grep -E
check_grep tools/tool-images/samba-converge-switch.sh '-f "\${_D1_FLAG}"' "twelfth-review finding 5 D1/D2 fence waits assert the flag file, not mere existence"
# Thirteenth-review finding 6: reify the D1/D2 flag asserts per cell.
# Both fence waits must test the flag FILE (-f), so the pattern occurs
# exactly twice (D1 wait and D2 wait); a regression of either cell to
# mere existence (-e) fails this gate.
# shellcheck disable=SC2016 # single quotes deliberate: ${_D1_FLAG} must stay literal for grep -F
if [[ "$(grep -c -F -- '-f "${_D1_FLAG}"' tools/tool-images/samba-converge-switch.sh)" == 2 ]]; then
    ok "thirteenth-review finding 6 D1 and D2 fence waits each assert the flag file"
else
    bad "thirteenth-review finding 6 D1/D2 fence waits must each assert the flag file (-f)"
fi
check_grep tools/tool-images/dxp4800-samba.sh 'supervisor backstop passed a degraded-cluster smbd death' "tenth-review finding 5 degraded-cell fence smoke present"
check_grep tools/tool-images/dxp4800-samba.sh 'Recovery mode:NORMAL' "tenth-review finding 2 fully-healthy requires merged recovery"
check_grep tools/tool-images/dxp4800-samba.sh 'OK\.\*\\\(THIS NODE\\\)' "tenth-review finding 2 fully-healthy requires self OK"
check_grep tools/tool-images/dxp4800-samba.sh 'startup gate cleared a fence flag during recovery' "tenth-review finding 2 recovery-time fence refusal negative test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'live entry table cleared as fallback' "tenth-review finding 3 live fallback clear on close failure"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'LIVE MISMATCH: live clear also failed' "tenth-review finding 3 live mismatch named explicitly"
check_grep rust/dxp4800-site/src/lifecycle/switch/mod.rs 'tenth-review finding 6' "tenth-review finding 6 early return closes live on pre-commit rollback"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_restore_failure_applies_closed_view_live_pre_commit' "tenth-review finding 6 pre-commit live-close test present"
check_grep rust/dxp4800-site/tests/converge.rs 'close_failure_attempts_live_clear_with_explicit_reason' "tenth-review finding 3 live-close fallback test present"
check_grep rust/dxp4800-site/src/converge/base.rs 'failure-path production restore skipped' "tenth-review finding 7 production restore skipped under retained units"
check_grep tools/tool-images/samba-converge-switch.sh 'phase cellD1-start' "tenth-review finding 4 fenced-old rollback cell present"
check_grep tools/tool-images/samba-converge-switch.sh 'phase cellD2-start' "tenth-review finding 4 same-IP retry plus flag-clear cell present"
check_grep tools/tool-images/samba-converge-switch.sh 'phase cellD3-start' "tenth-review finding 4 drain-failure rollback cell present"
check_grep tools/tool-images/samba-converge-switch.sh 'smbd_kill_after_solo_healthy' "tenth-review finding 4 solo-healthy killer present"
check_grep rust/dxp4800-site/src/lifecycle/state.rs 'enum UnitLiveness' "eighth-review finding 3 three-state unit liveness (fail-closed)"
check_grep rust/dxp4800-site/src/converge/base/transition.rs 'candidate_link_liveness' "eighth-review finding 3 retention consults liveness, not marker presence"
check_grep rust/dxp4800-site/tests/converge.rs 'rollback_marker_write_failure_with_unknown_liveness_retains_links_fail_closed' "eighth-review finding 3 unknown-liveness negative/E2E test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/entries.rs 'nft removed so replay stays closed' "eighth-review finding 4 nft replace failure removes the file (no replay resurrection)"
check_grep rust/dxp4800-site/tests/converge.rs 'dep_rebuild_failure_keeps_only_confirmed_running_old_target' "eighth-review finding 4 dep-fail degraded-terminal negative/E2E test present"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'mark_ctdb_switch_active\(plan.*-> Result' "eighth-review finding 6 marker failure returns Result (degraded terminal)"
check_grep rust/dxp4800-site/src/lifecycle/switch/watchdog.rs 'ss_kill_no_match_is_not_a_success' "eighth-review finding 6 ss no-match is not a success"
check_grep rust/dxp4800-site/src/lifecycle/switch/peers.rs 'ctdb_peers_unreadable_does_not_drop_tombstones' "eighth-review finding 6 peers-read failure keeps tombstones loud"
check_grep rust/dxp4800-site/tests/converge.rs 'ctdb_overlap_marker_write_failure_degrades_and_rolls_back' "eighth-review finding 6 marker-failure degraded-terminal negative/E2E test present"
echo "== probe execution-environment gate (alpha.16.10 field review item 1) =="
# The nas102 field failure: the versitygw command probe needed sh/bash/
# openssl in the container, but the runtime image is distroless (no sh at
# all), so every probe died with `crun: executable file 'sh' not found`
# and the entry switch never passed. The gate below fails closed on that
# shape (distroless + container-located command probe) and verifies every
# other probe's tools against their real providers (host: mkosi.conf +
# Debian required base; container: the image's own apt installs + Debian
# required base). The --self-test proves the gate fires (negative
# fixtures must fail); without it a blanket pass would be tautological.
if python3 tools/tool-images/check-probe-tools.py; then
    ok "probe execution environments match their contracts"
else
    bad "probe tool gate failed (see above)"
fi
if python3 tools/tool-images/check-probe-tools.py --self-test; then
    ok "probe tool gate proves fail-closed on negative fixtures"
else
    bad "probe tool gate self-test failed (gate may be blind)"
fi
echo ""
echo "static checks: ${PASS} passed, ${FAIL} failed"
[[ "${FAIL}" -eq 0 ]]
