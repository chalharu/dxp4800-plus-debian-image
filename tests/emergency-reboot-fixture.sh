#!/usr/bin/env bash
# Fixture test: the terminal-conditioned emergency reboot (review-1 item-1).
#
# Proves, without rebooting anything, that:
#   - an uncounted/blessed boot is NOT rebooted (loud terminal message);
#   - a counted boot reboots client-side with --force --force and advances
#     a persistent counter;
#   - the counter is capped (no reboot at the cap, loud terminal message);
#   - a counted boot with no writable persist still reboots (the loader
#     attempt counter bounds fallback).
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HELPER="${REPO_ROOT}/builder/mkosi.skeleton/usr/libexec/dxp4800/emergency-reboot"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "EMERGENCY-REBOOT-FIXTURE FAIL: $*" >&2; exit 1; }

cat >"${TMP}/systemctl" <<STUB
#!/usr/bin/env bash
echo "systemctl \$*" >> "${TMP}/calls"
exit 0
STUB
chmod +x "${TMP}/systemctl"
: >"${TMP}/mountinfo"

run_helper() { # <counted 0|1> [state-dir]
    local counted="$1" dir="${2:-${TMP}/state}"
    : >"${TMP}/calls"
    DXP4800_EMERGENCY_COUNTED="${counted}" \
    DXP4800_EMERGENCY_STATE_DIR="${dir}" \
    DXP4800_EMERGENCY_MOUNTINFO="${TMP}/mountinfo" \
    DXP4800_EMERGENCY_SYSTEMCTL="${TMP}/systemctl" \
    DXP4800_EMERGENCY_CONSOLE="${TMP}/console" \
    DXP4800_EMERGENCY_MAX_REBOOTS=2 \
        "${HELPER}" emergency >"${TMP}/out" 2>&1
}

# 1. uncounted/blessed: no reboot, explicit terminal message.
run_helper 0
[[ ! -s "${TMP}/calls" ]] || fail "uncounted boot rebooted: $(cat "${TMP}/calls")"
grep -q "TERMINAL: uncounted/blessed boot" "${TMP}/out" \
    || fail "uncounted boot did not print the terminal reason"
grep -q "TERMINAL: uncounted/blessed boot" "${TMP}/console" \
    || fail "uncounted terminal reason did not reach the console"

# 2. counted: client-side reboot, counter advanced.
run_helper 1
grep -qx 'systemctl reboot --force --force' "${TMP}/calls" \
    || fail "counted boot did not reboot client-side: $(cat "${TMP}/calls")"
[[ "$(cat "${TMP}/state/emergency-reboot-count")" == "1" ]] \
    || fail "counter did not advance to 1"
grep -q "reboot 1/2" "${TMP}/out" || fail "reboot count missing from the audit line"

# 3. a second counted emergency advances to the cap and reboots.
run_helper 1
[[ "$(cat "${TMP}/state/emergency-reboot-count")" == "2" ]] \
    || fail "counter did not advance to 2"

# 4. at the cap: terminal, no reboot (no infinite loop).
run_helper 1
[[ ! -s "${TMP}/calls" ]] || fail "cap reached but still rebooted"
grep -q "TERMINAL: emergency reboot cap 2 reached" "${TMP}/out" \
    || fail "cap did not produce the terminal message"

# 5. counted with no writable state: still reboots once; the loader counter
# (not our state) bounds fallback, and the log says so.
: >"${TMP}/not-a-dir"
run_helper 1 "${TMP}/not-a-dir/nested"
grep -qx 'systemctl reboot --force --force' "${TMP}/calls" \
    || fail "counted stateless boot did not reboot"
grep -q "cannot persist the reboot counter" "${TMP}/out" \
    || fail "stateless counted boot did not warn about the counter"

echo "EMERGENCY-REBOOT-FIXTURE: ALL OK"
