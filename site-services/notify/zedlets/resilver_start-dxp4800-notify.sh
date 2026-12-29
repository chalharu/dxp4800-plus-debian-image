#!/bin/sh
# Resilver started (instruction 2: start and finish are both notified).
ZEDLET_DIR="${ZED_ZEDLET_DIR:-/etc/zfs/zed.d}"
# shellcheck disable=SC1091
. "${ZEDLET_DIR}/dxp4800-lib.sh"

[ -n "${ZEVENT_POOL:-}" ] || exit 9
# NAS-87: the display refresh is independent of the notify throttle — a
# throttled (exit 3) event must still repaint the LEDs.
dxp4800_led_refresh
# Check first, mark only AFTER the notice is confirmed enqueued (a
# pre-enqueue death keeps the spool and must not consume the throttle,
# or the retry would be suppressed as a "duplicate").
dxp4800_throttle_check "${ZEVENT_POOL}" "resilver_start" "2" || exit 3

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
if dxp4800_notify "ZFS resilver started: ${ZEVENT_POOL}" \
    "pool: ${ZEVENT_POOL}
event: resilver_start
time: ${TS}" "zed:${ZEVENT_POOL}:resilver_start" "" "" 2 "pool:${ZEVENT_POOL}"; then
    dxp4800_throttle_mark "${ZEVENT_POOL}" "resilver_start" "2"
else
    exit 2
fi
