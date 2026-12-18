#!/usr/bin/env bash
# Alpha.16 second-review fixture cells for shell-level findings:
#  - BootOrder unable-to-assert is loud (console + durable notify enqueue)
#  - LED absent hardware is a quiet no-op; present-but-partial is loud;
#    complete controller writes expected sysfs values
#  - notification channel shell plugin refuses foreign channel credentials
#    and reports the baked channel version
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BOOT_ORDER="${REPO_ROOT}/builder/mkosi.skeleton/usr/libexec/dxp4800/boot-order-repair"
LED_POLICY="${REPO_ROOT}/site-services/led/led-policy"
CHANNEL_SH="${REPO_ROOT}/tools/tool-images/dxp4800-notify-channel.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "ALPHA16-REVIEW2-FIXTURE FAIL: $*" >&2; exit 1; }

# --- BootOrder: empty/partial efibootmgr output cannot assert -> loud ---
cat >"${TMP}/efibootmgr-empty" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"${TMP}/notify-enqueue" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${TMP}/notify.calls"
exit 0
EOF
chmod +x "${TMP}/efibootmgr-empty" "${TMP}/notify-enqueue"
if DXP4800_ALLOW_ENV=1 DXP4800_EFIBOOTMGR="${TMP}/efibootmgr-empty" \
    DXP4800_NOTIFY_ENQUEUE="${TMP}/notify-enqueue" DXP4800_NOTIFY_SOCKET="${TMP}/nope.sock" \
    "${BOOT_ORDER}" >"${TMP}/bo.out" 2>&1; then
    fail "BootOrder unable-to-assert must exit non-zero"
fi
grep -q "BootOrder assertion impossible" "${TMP}/bo.out" \
    || fail "BootOrder unable-to-assert lacks loud reason"
grep -q -- "--severity 4" "${TMP}/notify.calls" \
    || fail "BootOrder unable-to-assert did not enqueue a critical notice"
grep -q "boot:bootorder:repair-failed" "${TMP}/notify.calls" \
    || fail "BootOrder notice lacks stable dedup key"

# --- LED: absent vs partial vs complete ---
cat >"${TMP}/zpool" <<'EOF'
#!/usr/bin/env bash
echo "  pool: tank"
echo " state: ONLINE"
echo "config:"
echo "        NAME        STATE"
echo "        tank        ONLINE"
echo "          mirror-0  ONLINE"
echo "            sda     ONLINE"
echo "            sdb     ONLINE"
echo "            sdc     ONLINE"
echo "            sdd     ONLINE"
echo "errors: No known data errors"
EOF
chmod +x "${TMP}/zpool"
mkdir -p "${TMP}/led-empty" "${TMP}/led-partial/power" "${TMP}/led-full"
for a in brightness color blink_type; do : >"${TMP}/led-partial/power/${a}"; done
for d in power disk1 disk2 disk3 disk4; do
    mkdir -p "${TMP}/led-full/${d}"
    for a in brightness color blink_type; do : >"${TMP}/led-full/${d}/${a}"; done
done
COMMON_ENV=(ZPOOL="${TMP}/zpool" SMART_CACHE="${TMP}/no-smart-cache" STATE_FILE="${TMP}/led-state"
    BY_ID_ROOT="${TMP}/no-by-id" POOLS=tank MART_ENV="${TMP}/no-maint")
run_led() {
    env "${COMMON_ENV[@]}" LED_SYSFS="$1" "${LED_POLICY}" >"${TMP}/led.out" 2>&1
}
# Absent hardware (empty sysfs root): quiet success, state recorded.
if ! run_led "${TMP}/led-empty"; then
    fail "LED absent hardware must be a quiet no-op: $(cat "${TMP}/led.out")"
fi
grep -q "no LED device" "${TMP}/led.out" || fail "LED absent lacks quiet note"
grep -q "pool=present" "${TMP}/led-state" || fail "LED absent did not record map"
# Present but partial controller (power dir only): loud failure.
rm -f "${TMP}/led-state"
if run_led "${TMP}/led-partial"; then
    fail "LED partial controller must fail loud"
fi
grep -q "ERROR" "${TMP}/led.out" || fail "LED partial failure lacks ERROR"
grep -q "partial LED controller" "${TMP}/led.out" || fail "LED partial names missing nodes"
# Complete controller: writes expected sysfs values.
rm -f "${TMP}/led-state"
if ! run_led "${TMP}/led-full"; then
    fail "LED complete controller must succeed: $(cat "${TMP}/led.out")"
fi
[[ "$(cat "${TMP}/led-full/power/brightness")" == 255 ]] || fail "LED power brightness"
[[ "$(cat "${TMP}/led-full/disk1/color")" == "255 255 255" ]] || fail "LED healthy disk color"
[[ "$(cat "${TMP}/led-full/disk1/blink_type")" == none ]] || fail "LED healthy disk steady"

# --- notify channel shell plugin: own-channel guard + version ---
OUT="$(DXP4800_CHANNEL=gmail "${CHANNEL_SH}" --version)" \
    || fail "notify-channel gmail --version failed"
[[ "${OUT}" == *"SMOKE-OK notify-gmail"* ]] || fail "notify-channel gmail version output: ${OUT}"
OUT="$(DXP4800_CHANNEL=line "${CHANNEL_SH}" --version)" \
    || fail "notify-channel line --version failed"
[[ "${OUT}" == *"SMOKE-OK notify-line"* ]] || fail "notify-channel line version output: ${OUT}"
printf 'LINE_CHANNEL_TOKEN=foreign\nLINE_NOTIFY_ID=nid\n' >"${TMP}/gmail-foreign.env"
chmod 600 "${TMP}/gmail-foreign.env"
set +e
DXP4800_CHANNEL=gmail "${CHANNEL_SH}" --secrets "${TMP}/gmail-foreign.env" \
    --subject S --body B >"${TMP}/ch.out" 2>&1
rc=$?
set -e
[[ "${rc}" == 2 ]] || fail "foreign channel credential must exit 2 (got ${rc})"
grep -q "foreign LINE credential" "${TMP}/ch.out" || fail "foreign credential refusal not named"

echo "alpha16-review2 fixture OK"
