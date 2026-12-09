#!/usr/bin/env bash
# Fixture test: smart-collect with stub podman + fake disks.
# Asserts §9 behavior: host enumeration, --device (no /dev passthrough),
# declared network only, NVMe n1, loud failure with cache preserved.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COLLECT="${REPO_ROOT}/site-services/smart/smart-collect"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

mkdir -p "${TMP}/dev" "${TMP}/state" "${TMP}/bin"
touch "${TMP}/dev/sda" "${TMP}/dev/nvme0" "${TMP}/dev/nvme0n1"

# Stub podman: records argv; emulates smartctl -H / -A -i output.
cat > "${TMP}/bin/podman" <<'EOF'
#!/usr/bin/env bash
echo "podman $*" >> "${CALLS_LOG}"
if [[ "$1 $2" == "image exists" ]]; then exit 0; fi
# find the device after --device
prev=""
for arg in "$@"; do
    [[ "${prev}" == "--device" ]] && DEV="${arg%%:*}" && break
    prev="${arg}"
done
if [[ " $* " == *" -H "* ]]; then
    echo "SMART overall-health self-assessment test result: PASSED"
    exit 0
fi
case "${DEV}" in
    *nvme*)
        cat <<'DETAIL'
Serial Number:                       NVME123
Data Units Written:                  1,234 [1.20 TB]
Media and Data Integrity Errors:     0
Current Drive Temperature:           34 Celsius
DETAIL
        ;;
    *)
        cat <<'DETAIL'
Serial Number:    WD-ABC123
194 Temperature_Celsius     0x0022   100   100   000    Old_age   Always       -       34
  5 Reallocated_Sector_Ct   0x0033   100   100   005    Pre-fail  Always       -       0
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       16
198 Offline_Uncorrectable   0x0010   100   100   000    Old_age   Offline      -       1
No Errors Logged
241 Total_LBAs_Written      0x0032   100   100   000    Old_age   Always       -       2000000
DETAIL
        ;;
esac
exit 0
EOF
chmod +x "${TMP}/bin/podman"

export DXP4800_PODMAN_BIN="${TMP}/bin/podman"
export DXP4800_ALLOW_NONBLOCK=1
export CALLS_LOG="${TMP}/calls"
export DXP4800_RUN_ENV="${TMP}/collect.env"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/example/dxp4800-smart@sha256:aaaa
NETWORK=none
DEV_GLOBS='${TMP}/dev/sda ${TMP}/dev/nvme0'
CAPS='SYS_RAWIO SYS_ADMIN'
STATE_DIR=${TMP}/state
WARN_PENDING=16
WARN_REALLOCATED=8
WARN_UNCORRECTABLE=1
EOF

fail() { echo "SMART-FIXTURE FAIL: $*" >&2; exit 1; }

# 1. happy path
: > "${CALLS_LOG}"
"${COLLECT}" > "${TMP}/out1" 2>&1 || fail "happy exit"
CACHE="${TMP}/state/smart-summary.txt"
[[ -f "${CACHE}" ]] || fail "happy: no cache"
grep -q "thresholds=pending:16,reallocated:8,uncorrectable:1" "${CACHE}" || fail "happy: thresholds"
grep -q "device ${TMP}/dev/sda: PASSED" "${CACHE}" || fail "happy: sda line"
grep -q "pending 16, reallocated 0, uncorrectable 1" "${CACHE}" || fail "happy: counters"
grep -q "device ${TMP}/dev/nvme0n1: PASSED" "${CACHE}" || fail "happy: nvme n1 line"
grep -q -- "--network=none" "${CALLS_LOG}" || fail "happy: declared network"
grep -q -- "--device ${TMP}/dev/sda" "${CALLS_LOG}" || fail "happy: --device sda"
grep -q -- "--device ${TMP}/dev/nvme0n1" "${CALLS_LOG}" || fail "happy: --device n1"
grep -q -- "-v /dev" "${CALLS_LOG}" && fail "happy: /dev passthrough must be gone"
grep -q -- "--privileged" "${CALLS_LOG}" && fail "happy: privileged must be gone"

# 2. zero devices: exit 3, old cache preserved
cp "${CACHE}" "${TMP}/cache-before"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/example/dxp4800-smart@sha256:aaaa
DEV_GLOBS=${TMP}/dev/does-not-exist-*
STATE_DIR=${TMP}/state
EOF
if "${COLLECT}" > "${TMP}/out2" 2>&1; then fail "zero-devices must fail"; fi
cmp -s "${TMP}/cache-before" "${CACHE}" || fail "zero-devices: cache overwritten"

# 3. podman failure: exit nonzero, cache preserved
cat > "${TMP}/bin/podman" <<'EOF'
#!/usr/bin/env bash
echo "podman $*" >> "${CALLS_LOG}"
[[ "$1 $2" == "image exists" ]] && exit 0
exit 1
EOF
chmod +x "${TMP}/bin/podman"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/example/dxp4800-smart@sha256:aaaa
DEV_GLOBS='${TMP}/dev/sda'
STATE_DIR=${TMP}/state
EOF
if "${COLLECT}" > "${TMP}/out3" 2>&1; then fail "podman failure must fail"; fi
cmp -s "${TMP}/cache-before" "${CACHE}" || fail "podman failure: cache overwritten"

echo "smart-collect fixture: ALL OK"
