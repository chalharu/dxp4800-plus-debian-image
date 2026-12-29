#!/bin/sh
# I/O ereport: a device is failing reads/writes (instruction 2).
# Same throttle and minimal-body contract as the checksum zedlet.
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
dxp4800_throttle_check "${ZEVENT_POOL}" "io" "4" || exit 3

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
if dxp4800_notify "ZFS I/O error: ${ZEVENT_POOL}" \
    "pool: ${ZEVENT_POOL}
event: ereport.fs.zfs.io
vdev: ${ZEVENT_VDEV_GUID:-unknown}
time: ${TS}" "zed:${ZEVENT_POOL}:io" "" "" 4 "vdev:${ZEVENT_VDEV_GUID:-unknown}"; then
    dxp4800_throttle_mark "${ZEVENT_POOL}" "io" "4"
else
    exit 2
fi
