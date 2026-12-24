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
# Absent hardware (empty sysfs root): quiet success, explicit absent
# record (never the applied map) so a controller appearing later in the
# same boot is not skipped as "no change".
if ! DXP4800_BOOT_ID=boot-absent run_led "${TMP}/led-empty"; then
    fail "LED absent hardware must be a quiet no-op: $(cat "${TMP}/led.out")"
fi
grep -q "no LED device" "${TMP}/led.out" || fail "LED absent lacks quiet note"
[[ "$(cat "${TMP}/led-state")" == "absent" ]] || fail "LED absent did not record absent state"
# Hardware appears later in the SAME boot: applies sysfs (not skipped).
if ! DXP4800_BOOT_ID=boot-absent run_led "${TMP}/led-full"; then
    fail "LED hardware appearing after absent record must apply: $(cat "${TMP}/led.out")"
fi
grep -q "led: applied" "${TMP}/led.out" || fail "LED absent record masked same-boot hardware appearance"
[[ "$(cat "${TMP}/led-full/power/brightness")" == 255 ]] || fail "LED after-absent brightness"
# Present but partial controller (power dir only): loud failure.
rm -f "${TMP}/led-state"
if run_led "${TMP}/led-partial"; then
    fail "LED partial controller must fail loud"
fi
grep -q "ERROR" "${TMP}/led.out" || fail "LED partial failure lacks ERROR"
grep -q "partial LED controller" "${TMP}/led.out" || fail "LED partial names missing nodes"
# Complete controller: writes expected sysfs values.
rm -f "${TMP}/led-state" "${TMP}/led-state.boot"
if ! DXP4800_BOOT_ID=boot-1 run_led "${TMP}/led-full"; then
    fail "LED complete controller must succeed: $(cat "${TMP}/led.out")"
fi
[[ "$(cat "${TMP}/led-full/power/brightness")" == 255 ]] || fail "LED power brightness"
[[ "$(cat "${TMP}/led-full/disk1/color")" == "255 255 255" ]] || fail "LED healthy disk color"
[[ "$(cat "${TMP}/led-full/disk1/blink_type")" == none ]] || fail "LED healthy disk steady"
# Same boot + same map: change-only skips redundant writes.
printf '0' > "${TMP}/led-full/disk1/brightness"
if ! DXP4800_BOOT_ID=boot-1 run_led "${TMP}/led-full"; then
    fail "LED same-boot reconcile must succeed: $(cat "${TMP}/led.out")"
fi
grep -q "led: no change" "${TMP}/led.out" || fail "LED same-boot unchanged map must skip"
[[ "$(cat "${TMP}/led-full/disk1/brightness")" == 0 ]] || fail "LED same-boot skip rewrote sysfs"
# New boot id (reboot) resets sysfs: same persisted map MUST be rewritten.
printf '0' > "${TMP}/led-full/disk1/brightness"
printf '000 000 000' > "${TMP}/led-full/disk1/color"
if ! DXP4800_BOOT_ID=boot-2 run_led "${TMP}/led-full"; then
    fail "LED reboot rewrite must succeed: $(cat "${TMP}/led.out")"
fi
grep -q "led: applied" "${TMP}/led.out" || fail "LED reboot must re-apply sysfs even with same map"
[[ "$(cat "${TMP}/led-full/disk1/brightness")" == 255 ]] || fail "LED reboot rewrite brightness"
[[ "$(cat "${TMP}/led-full/disk1/color")" == "255 255 255" ]] || fail "LED reboot rewrite color"

# --- BootOrder healthy/non-debian-first success cell (exit 0, no notify) ---
cat >"${TMP}/efibootmgr-ok" <<'EOF'
#!/usr/bin/env bash
cat <<'OUT'
BootCurrent: 0001
BootOrder: 0002,0001
Boot0001* debian	HD(1,GPT,11111111-1111-1111-1111-111111111111,0x800,0x100000)/File(\EFI\debian\shimx64.efi)
Boot0002* ubuntu	HD(1,GPT,11111111-1111-1111-1111-111111111111,0x800,0x100000)/File(\EFI\ubuntu\shimx64.efi)
OUT
EOF
chmod +x "${TMP}/efibootmgr-ok"
: >"${TMP}/notify.calls"
if ! DXP4800_ALLOW_ENV=1 DXP4800_EFIBOOTMGR="${TMP}/efibootmgr-ok" \
    DXP4800_NOTIFY_ENQUEUE="${TMP}/notify-enqueue" DXP4800_NOTIFY_SOCKET="${TMP}/nope.sock" \
    "${BOOT_ORDER}" >"${TMP}/bo-ok.out" 2>&1; then
    fail "BootOrder healthy non-debian-first cell must exit 0: $(cat "${TMP}/bo-ok.out")"
fi
grep -q "not labelled debian; nothing to repair" "${TMP}/bo-ok.out" \
    || fail "BootOrder success cell lacked quiet reason"
if grep -q "BootOrder repair failed" "${TMP}/notify.calls"; then
    fail "BootOrder healthy cell must not notify"
fi

# --- LED real-sysfs symlink layout must be detected (no absent bypass) ---
mkdir -p "${TMP}/led-targets" "${TMP}/led-symlink"
for d in power disk1 disk2 disk3 disk4; do
    mkdir -p "${TMP}/led-targets/${d}"
    for a in brightness color blink_type; do : >"${TMP}/led-targets/${d}/${a}"; done
    ln -s "${TMP}/led-targets/${d}" "${TMP}/led-symlink/${d}"
done
rm -f "${TMP}/led-state"
if ! env "${COMMON_ENV[@]}" LED_SYSFS="${TMP}/led-symlink" "${LED_POLICY}" >"${TMP}/led-symlink.out" 2>&1; then
    fail "LED symlink sysfs layout must succeed: $(cat "${TMP}/led-symlink.out")"
fi
grep -q "led: applied" "${TMP}/led-symlink.out" || fail "LED symlink layout was bypassed as absent"

# --- zedlet throttle: severity escalation and clear pass within the hour ---
cat >"${TMP}/zed-enqueue" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "${TMP}/zed.calls"
exit 0
EOF
chmod +x "${TMP}/zed-enqueue"
: >"${TMP}/zed.calls"
ZED_COMMON=(ZED_ZEDLET_DIR="${REPO_ROOT}/site-services/notify/zedlets"
    DXP4800_NOTIFY_ENQUEUE="${TMP}/zed-enqueue" DXP4800_NOTIFY_SOCKET="${TMP}/zed.sock"
    DXP4800_THROTTLE_DIR="${TMP}/zed-throttle" DXP4800_SPOOL_DIR="${TMP}/zed-spool"
    ZEVENT_POOL=tank)
env "${ZED_COMMON[@]}" ZEVENT_VDEV_STATE_STR=DEGRADED \
    "${REPO_ROOT}/site-services/notify/zedlets/statechange-dxp4800-notify.sh" \
    || fail "zedlet DEGRADED should enqueue"
env "${ZED_COMMON[@]}" ZEVENT_VDEV_STATE_STR=FAULTED \
    "${REPO_ROOT}/site-services/notify/zedlets/statechange-dxp4800-notify.sh" \
    || fail "zedlet severity escalation FAULTED must pass throttle"
set +e
env "${ZED_COMMON[@]}" ZEVENT_VDEV_STATE_STR=FAULTED \
    "${REPO_ROOT}/site-services/notify/zedlets/statechange-dxp4800-notify.sh"
rc=$?
set -e
[[ "${rc}" == 3 ]] || fail "zedlet same-severity within hour must throttle (got ${rc})"
env "${ZED_COMMON[@]}" ZEVENT_VDEV_STATE_STR=ONLINE \
    "${REPO_ROOT}/site-services/notify/zedlets/statechange-dxp4800-notify.sh" \
    || fail "zedlet clear recovery must pass throttle"
[[ "$(grep -c -- '--severity 4' "${TMP}/zed.calls")" == "1" ]] \
    || fail "zedlet severity-4 escalation missing: $(cat "${TMP}/zed.calls")"
grep -q -- '--event-kind clear' "${TMP}/zed.calls" \
    || fail "zedlet recovery clear event missing: $(cat "${TMP}/zed.calls")"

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


# --- notification channel plugin: 3xx permanent vs 5xx transient ---
mkdir -p "${TMP}/curlbin"
cat >"${TMP}/curlbin/curl" <<'EOF'
#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "${out}" ]] && printf '{}' > "${out}"
printf '%s' "${FAKE_CURL_CODE:-000}"
exit "${FAKE_CURL_RC:-0}"
EOF
chmod +x "${TMP}/curlbin/curl"
cat >"${TMP}/gmail-good.env" <<'EOF'
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=sec
GMAIL_REFRESH_TOKEN=tok
EOF
chmod 600 "${TMP}/gmail-good.env"
set +e
PATH="${TMP}/curlbin:${PATH}" DXP4800_CHANNEL=gmail FAKE_CURL_CODE=301 \
    "${CHANNEL_SH}" --secrets "${TMP}/gmail-good.env" --subject S --body B \
    >"${TMP}/ch301.out" 2>&1
rc=$?
set -e
[[ "${rc}" == 2 ]] || fail "HTTP 301 misconfiguration must be permanent exit 2 (got ${rc})"
grep -q "permanent=2" "${TMP}/ch301.out" || fail "HTTP 301 classification not logged"
set +e
PATH="${TMP}/curlbin:${PATH}" DXP4800_CHANNEL=gmail FAKE_CURL_CODE=503 \
    "${CHANNEL_SH}" --secrets "${TMP}/gmail-good.env" --subject S --body B \
    >"${TMP}/ch503.out" 2>&1
rc=$?
set -e
[[ "${rc}" == 1 ]] || fail "HTTP 503 must stay transient exit 1 (got ${rc})"

echo "alpha16-review2 fixture OK"
