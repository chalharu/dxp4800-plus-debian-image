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
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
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
grep -q "devices=sda nvme0n1" "${CACHE}" || fail "happy: kernel-name devices line"
grep -q "device sda: PASSED" "${CACHE}" || fail "happy: sda line"
grep -q "pending 16, reallocated 0, uncorrectable 1" "${CACHE}" || fail "happy: counters"
grep -q "device nvme0n1: PASSED" "${CACHE}" || fail "happy: nvme n1 line"
grep -q -- "--network=none" "${CALLS_LOG}" || fail "happy: declared network"
grep -q -- "--device /dev/sda" "${CALLS_LOG}" || fail "happy: --device sda"
grep -q -- "--device /dev/nvme0n1" "${CALLS_LOG}" || fail "happy: --device n1"
grep -q -- "-v /dev" "${CALLS_LOG}" && fail "happy: /dev passthrough must be gone"
grep -q -- "--privileged" "${CALLS_LOG}" && fail "happy: privileged must be gone"
# Review5 item-4: the happy run must use the production caps (drop-all +
# the declared upper bound), and the display must match the declaration.
grep -q -- "--cap-drop ALL" "${CALLS_LOG}" || fail "happy: missing --cap-drop ALL (production caps)"
grep -q -- "--cap-add SYS_RAWIO" "${CALLS_LOG}" || fail "happy: missing --cap-add SYS_RAWIO (declaration)"
grep -q -- "--cap-add SYS_ADMIN" "${CALLS_LOG}" || fail "happy: missing --cap-add SYS_ADMIN (declaration)"

# 1b. CAPS unset (no env line, no export) falls back to the smart default
# (manual run without the env file); an explicit empty CAPS stays empty
# (never resurrected). Both run the production --cap-drop ALL shape.
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
NETWORK=none
DEV_GLOBS='${TMP}/dev/sda'
STATE_DIR=${TMP}/state
WARN_PENDING=16
WARN_REALLOCATED=8
WARN_UNCORRECTABLE=1
EOF
unset CAPS || true
: > "${CALLS_LOG}"
"${COLLECT}" > "${TMP}/out1b" 2>&1 || fail "unset-CAPS run must exit 0"
grep -q -- "--cap-drop ALL" "${CALLS_LOG}" || fail "unset-CAPS: missing --cap-drop ALL"
grep -q -- "--cap-add SYS_RAWIO" "${CALLS_LOG}" || fail "unset-CAPS: default SYS_RAWIO missing"
grep -q -- "--cap-add SYS_ADMIN" "${CALLS_LOG}" || fail "unset-CAPS: default SYS_ADMIN missing"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
NETWORK=none
DEV_GLOBS='${TMP}/dev/sda'
CAPS=''
STATE_DIR=${TMP}/state
WARN_PENDING=16
WARN_REALLOCATED=8
WARN_UNCORRECTABLE=1
EOF
: > "${CALLS_LOG}"
"${COLLECT}" > "${TMP}/out1c" 2>&1 || fail "empty-CAPS run must exit 0"
grep -q -- "--cap-drop ALL" "${CALLS_LOG}" || fail "empty-CAPS: missing --cap-drop ALL"
grep -q -- "--cap-add" "${CALLS_LOG}" && fail "empty-CAPS: explicit empty must grant no caps (resurrection)"

# 2. zero devices: exit 3, old cache preserved
cp "${CACHE}" "${TMP}/cache-before"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
DEV_GLOBS=${TMP}/dev/does-not-exist-*
STATE_DIR=${TMP}/state
EOF
if "${COLLECT}" > "${TMP}/out2" 2>&1; then fail "zero-devices must fail"; fi
cmp -s "${TMP}/cache-before" "${CACHE}" || fail "zero-devices: cache overwritten"

# 2b. PM-11: failing + unparsable disks land as FAILED / UNKNOWN lines
# (exit 0: the collection completes, the cache names the finding).
touch "${TMP}/dev/sdb" "${TMP}/dev/sdc"
cat > "${TMP}/bin/podman" <<'EOF'
#!/usr/bin/env bash
echo "podman $*" >> "${CALLS_LOG}"
if [[ "$1 $2" == "image exists" ]]; then exit 0; fi
prev=""
for arg in "$@"; do
    [[ "${prev}" == "--device" ]] && DEV="${arg%%:*}" && break
    prev="${arg}"
done
# Every invocation leaves its stderr marker (PM-11: last-error.log must
# keep every device's errors, not just the last device's).
if [[ " $* " == *" -H "* || " $* " == *" -A "* ]]; then
    echo "smartctl-stderr ${DEV}" >&2
fi
if [[ " $* " == *" -H "* ]]; then
    case "${DEV}" in
        *sdb) echo "SMART overall-health self-assessment test result: FAILED"; exit 3 ;;
        *sdc) echo "mystery output with no health line"; exit 0 ;;
        *) echo "SMART overall-health self-assessment test result: PASSED"; exit 0 ;;
    esac
fi
case "${DEV}" in
    *sdb)
        cat <<'DETAIL'
Serial Number:    WD-DYING1
194 Temperature_Celsius     0x0022   100   100   000    Old_age   Always       -       41
5 Reallocated_Sector_Ct   0x0033   100   100   005    Pre-fail  Always       -       0
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0
198 Offline_Uncorrectable   0x0010   100   100   000    Old_age   Offline      -       0
DETAIL
        exit 3
        ;;
    *sdc)
        echo "unparsable detail line"
        exit 0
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
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
NETWORK=none
DEV_GLOBS='${TMP}/dev/sda ${TMP}/dev/sdb ${TMP}/dev/sdc'
CAPS='SYS_RAWIO SYS_ADMIN'
STATE_DIR=${TMP}/state
WARN_PENDING=16
WARN_REALLOCATED=8
WARN_UNCORRECTABLE=1
EOF
: > "${CALLS_LOG}"
"${COLLECT}" > "${TMP}/out2b" 2>&1 || fail "findings run must exit 0"
grep -q "device sda: PASSED" "${CACHE}" || fail "findings: sda still PASSED"
grep -q "device sdb: FAILED" "${CACHE}" || fail "findings: sdb must be FAILED (nonzero + FAILING line)"
grep -q "device sdc: UNKNOWN" "${CACHE}" || fail "findings: sdc must be UNKNOWN (no health line)"
# last-error.log keeps every device's stderr (PM-11: append, not truncate).
for marker in sda sdb sdc; do
    grep -q "smartctl-stderr .*/${marker}" "${TMP}/state/last-error.log" \
        || fail "findings: last-error.log must keep ${marker} errors"
done

# 3. podman failure: exit nonzero, cache preserved
cp "${CACHE}" "${TMP}/cache-before"
cat > "${TMP}/bin/podman" <<'EOF'
#!/usr/bin/env bash
echo "podman $*" >> "${CALLS_LOG}"
[[ "$1 $2" == "image exists" ]] && exit 0
exit 1
EOF
chmod +x "${TMP}/bin/podman"
cat > "${DXP4800_RUN_ENV}" <<EOF
IMAGE=ghcr.io/chalharu/dxp4800-smart@sha256:aaaa
DEV_GLOBS='${TMP}/dev/sda'
STATE_DIR=${TMP}/state
EOF
if "${COLLECT}" > "${TMP}/out3" 2>&1; then fail "podman failure must fail"; fi
cmp -s "${TMP}/cache-before" "${CACHE}" || fail "podman failure: cache overwritten"

echo "smart-collect fixture: ALL OK"
