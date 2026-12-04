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
    if shellcheck -S warning builder/build.sh builder/mkosi.postinst \
            installer/install.sh updater/update.sh \
            tests/qemu-boot-test.sh tests/run-static-checks.sh \
            builder/mkosi.skeleton/usr/libexec/dxp4800/firstboot \
            builder/mkosi.skeleton/usr/libexec/dxp4800/boot-complete \
            builder/mkosi.skeleton/usr/libexec/dxp4800/zram-setup; then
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
[[ "${SYNTAX_OK}" -eq 1 ]] && ok "bash -n clean" || bad "bash syntax errors"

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
              "dxp4800-root" "ESP_DXP4800" "qgroup"; do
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
UPLAN="$(./updater/update.sh --slot auto --image out/dxp4800-host_0.1.0.tar --dry-run)"
for needle in "target slot" "EFI/Linux/dxp4800-slot-" "rootflags=subvol=@slot-" "degraded" "loader" "ro=true"; do
    if grep -qF "${needle}" <<< "${UPLAN}"; then
        ok "updater plan mentions '${needle}'"
    else
        bad "updater plan missing '${needle}'"
    fi
done
if ./updater/update.sh --slot c --image x.tar --dry-run >/dev/null 2>&1; then
    bad "updater accepted invalid slot"
else
    ok "updater refuses invalid slot"
fi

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
