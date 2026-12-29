#!/bin/sh
# Scrub finished, with or without errors (instruction 2). Error counts ride
# along only when the daemon provides them; the notice itself needs just
# pool + completion + time.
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
dxp4800_throttle_check "${ZEVENT_POOL}" "scrub_finish" "2" || exit 3

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
EXTRA=""
if [ -n "${ZEVENT_SCRUB_ERRORS:-}" ]; then
    EXTRA="errors: ${ZEVENT_SCRUB_ERRORS}
"
fi
if dxp4800_notify "ZFS scrub finished: ${ZEVENT_POOL}" \
    "pool: ${ZEVENT_POOL}
event: scrub_finish
${EXTRA}time: ${TS}" "zed:${ZEVENT_POOL}:scrub_finish" "" "" 2 "pool:${ZEVENT_POOL}"; then
    dxp4800_throttle_mark "${ZEVENT_POOL}" "scrub_finish" "2"
else
    exit 2
fi
