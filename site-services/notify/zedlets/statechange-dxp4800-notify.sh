#!/bin/sh
# Pool/vdev state change: DEGRADED, FAULTED, REMOVED, UNAVAIL (and back).
# Catches "pool shows an abnormal state" and vdev faults (instruction 2).
# Minimal body only: pool, new state, time. No serials, no zpool output.
ZEDLET_DIR="${ZED_ZEDLET_DIR:-/etc/zfs/zed.d}"
# shellcheck disable=SC1091
. "${ZEDLET_DIR}/dxp4800-lib.sh"

[ -n "${ZEVENT_POOL:-}" ] || exit 9
STATE="${ZEVENT_VDEV_STATE_STR:-${ZEVENT_POOL_STATE_STR:-unknown}}"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
KIND=""
SEVERITY=3
STATE_UC="$(printf '%s' "${STATE}" | tr '[:lower:]' '[:upper:]' 2>/dev/null || printf '%s' "${STATE}")"
case "${STATE_UC}" in
    ONLINE|HEALTHY|AVAIL) KIND="clear"; SEVERITY=2 ;;
    DEGRADED) SEVERITY=2 ;;
    FAULTED|UNAVAIL|REMOVED|SPLIT|SUSPENDED|OFFLINE) SEVERITY=4 ;;
esac
# NAS-87: the display refresh is independent of the notify throttle — a
# throttled (exit 3) event must still repaint the LEDs.
dxp4800_led_refresh
# Check first, mark only AFTER the notice is confirmed enqueued. The
# throttle is severity-aware (a DEGRADED -> FAULTED escalation passes) and
# clear events always pass.
dxp4800_throttle_check "${ZEVENT_POOL}" "statechange" "${SEVERITY}" "${KIND}" || exit 3
if dxp4800_notify "ZFS statechange: ${ZEVENT_POOL} -> ${STATE}" \
    "pool: ${ZEVENT_POOL}
event: statechange
state: ${STATE}
time: ${TS}" "zed:${ZEVENT_POOL}:state" "" "${KIND}" "${SEVERITY}" "state:${STATE_UC}"; then
    dxp4800_throttle_mark "${ZEVENT_POOL}" "statechange" "${SEVERITY}"
else
    exit 2
fi
