#!/bin/sh
# Checksum ereport: a device is returning bad data (instruction 2:
# pool abnormality). Throttled per pool+class so a dying disk does not
# become a mail storm; each notice carries pool + vdev GUID only.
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
dxp4800_throttle_check "${ZEVENT_POOL}" "checksum" "4" || exit 3

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
if dxp4800_notify "ZFS checksum error: ${ZEVENT_POOL}" \
    "pool: ${ZEVENT_POOL}
event: ereport.fs.zfs.checksum
vdev: ${ZEVENT_VDEV_GUID:-unknown}
time: ${TS}" "zed:${ZEVENT_POOL}:checksum" "" "" 4 "vdev:${ZEVENT_VDEV_GUID:-unknown}"; then
    dxp4800_throttle_mark "${ZEVENT_POOL}" "checksum" "4"
else
    exit 2
fi
