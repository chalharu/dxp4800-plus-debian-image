#!/bin/sh
# Shared helpers for the site zedlets (sourced, never executed directly;
# this filename matches no zevent class, so zed never invokes it).
#
# The zed environment is locked down (restricted PATH, no python3
# guarantee): only POSIX shell + coreutils here. Sending itself goes
# through /usr/libexec/dxp4800/notify-send (single sender, outbox-backed).
#
# At-least-once contract (same exit-code split as gate-watch.py; see
# notify-send.py docstring): sender exit 0/1 means the notice reached the
# outbox (queued), so the spool entry may go and the throttle may mark.
# Any other exit (2 = pre-enqueue death: secrets unreadable, keys missing;
# anything else = never ran) means the notice is ONLY in the spool: keep
# the spool file and do NOT mark the throttle, so the next event — or the
# boot/monthly replay — resends it instead of being suppressed.
#
# Spool layout (survives reboot; replayed by zed-spool-replay at boot and
# monthly, then flushed from the outbox):
#   ${DXP4800_SPOOL_DIR:-/persist/dxp4800-notify/zed-spool}/<sanitized-subject>.spool
#   line 1: tag (always "zedlet")
#   line 2: subject (single line)
#   lines 3+: body (may span lines)
# The filename derives from the subject (stable per pool+class+state, no
# timestamp in it), so retries of the SAME notice overwrite one file —
# replay sends it once, never once per attempt.
#
# Test hooks (never set on hardware):
#   DXP4800_NOTIFY_SEND override for the sender path.
#   DXP4800_THROTTLE_DIR override for the throttle marker dir.
#   DXP4800_SPOOL_DIR override for the spool dir.

DXP4800_NOTIFY_ENQUEUE="${DXP4800_NOTIFY_ENQUEUE:-/usr/libexec/dxp4800/notify-enqueue}"
DXP4800_NOTIFY_SOCKET="${DXP4800_NOTIFY_SOCKET:-/run/dxp4800/notify.sock}"
DXP4800_NOTIFY_SEND="${DXP4800_NOTIFY_SEND:-/usr/libexec/dxp4800/notify-send}"
DXP4800_THROTTLE_DIR="${DXP4800_THROTTLE_DIR:-/run/dxp4800-zed-throttle}"
DXP4800_SPOOL_DIR="${DXP4800_SPOOL_DIR:-/persist/dxp4800-notify/zed-spool}"

# dxp4800_throttle_check <pool> <class> : 0 = allowed (no mark written),
# 1 = throttled (an identical notice fired within the last hour).
dxp4800_throttle_check() {
    _pool="$1"; _cls="$2"; _now=0; _last=0
    _now="$(date -u +%s 2>/dev/null || echo 0)"
    _mark="${DXP4800_THROTTLE_DIR}/${_pool}-${_cls}"
    if [ -f "${_mark}" ]; then
        _last="$(cat "${_mark}" 2>/dev/null || echo 0)"
    fi
    case "${_now}" in ''|*[!0-9]*) return 0 ;; esac
    case "${_last}" in ''|*[!0-9]*) _last=0 ;; esac
    if [ "$((_now - _last))" -lt 3600 ]; then
        return 1
    fi
    return 0
}

# dxp4800_throttle_mark <pool> <class> : record this notice (only call
# AFTER the notice is confirmed enqueued — exit 0/1 from the sender).
dxp4800_throttle_mark() {
    _pool="$1"; _cls="$2"; _now=0
    _now="$(date -u +%s 2>/dev/null || echo 0)"
    case "${_now}" in ''|*[!0-9]*) return 0 ;; esac
    mkdir -p "${DXP4800_THROTTLE_DIR}" 2>/dev/null || return 0
    printf '%s' "${_now}" > "${DXP4800_THROTTLE_DIR}/${_pool}-${_cls}" 2>/dev/null || true
    return 0
}

# dxp4800_throttle <pool> <class> : legacy check-and-mark (kept so older
# callers keep working). New zedlets use check/notify/mark separately so a
# pre-enqueue death neither consumes the throttle nor loses the event.
dxp4800_throttle() {
    dxp4800_throttle_check "$1" "$2" || return 1
    dxp4800_throttle_mark "$1" "$2"
    return 0
}

# dxp4800_notify <subject> <body> : spool, then hand to the single sender
# (it queues first, then attempts delivery). Returns 0 iff the notice
# reached the outbox (sender exit 0/1 — spool dropped); nonzero otherwise
# (spool kept for the boot/monthly replay; throttle NOT marked).
# Never logs secret values; sender output is redacted upstream.
#
# LED refresh (alpha.11, fail-soft): the bay LEDs follow pool state, and
# every zedlet funnels through here — so the physical display refreshes on
# each zed event without per-zedlet edits. The policy script is a quiet
# no-op without the LED device and never affects the notify verdict.
# Test hook: DXP4800_LED_POLICY overrides the policy path (fixtures).
DXP4800_LED_POLICY="${DXP4800_LED_POLICY:-/usr/libexec/dxp4800/led-policy}"
dxp4800_led_refresh() {
    if [ -x "${DXP4800_LED_POLICY}" ]; then
        "${DXP4800_LED_POLICY}" >/dev/null 2>&1 || true
    fi
    return 0
}
# dxp4800_notify <subject> <body> [dedup_key] [correlation_group] [event_kind] [severity] [target]
# Primary route is the notification queue (notify-enqueue, durable ack).
# The old notify-send path remains only as a fallback when the queue
# helper is absent (test/upgrade fixtures). Correlation keys are state
# targets, not one coarse group: severity escalation and new targets pass
# through the dedup window; clear events re-arm the state key.
dxp4800_notify() {
    _subject="$1"; _body="$2"; _dedup="${3:-}"; _corr="${4:-}"; _kind="${5:-}"
    _severity="${6:-3}"; _target="${7:-}"
    dxp4800_led_refresh
    _host="$(hostname 2>/dev/null || echo unknown)"
    _full_subject="DXP4800 ${_host}: ${_subject}"
    _spool=""
    mkdir -p "${DXP4800_SPOOL_DIR}" 2>/dev/null || true
    _safe="$(printf '%s' "${_full_subject}" | tr -c 'A-Za-z0-9-_.' '_' 2>/dev/null || echo notice)"
    _spool="${DXP4800_SPOOL_DIR}/${_safe}.spool"
    if [ -z "${_dedup}" ]; then
        _dedup="zed:${_safe}"
    fi
    if {
        printf '%s\n' "zedlet"
        printf '%s\n' "${_full_subject}"
        printf '%s\n' "${_body}"
    } > "${_spool}.tmp" 2>/dev/null; then
        mv "${_spool}.tmp" "${_spool}" 2>/dev/null || _spool=""
    else
        rm -f "${_spool}.tmp" 2>/dev/null
        _spool=""
    fi
    if [ -x "${DXP4800_NOTIFY_ENQUEUE}" ]; then
        set -- --socket "${DXP4800_NOTIFY_SOCKET}" --subject "${_full_subject}" \
            --body "${_body}" --severity "${_severity}" --dedup-key "${_dedup}" --ack-timeout 180
        [ -n "${_corr}" ] && set -- "$@" --correlation-group "${_corr}"
        [ -n "${_kind}" ] && set -- "$@" --event-kind "${_kind}"
        [ -n "${_target}" ] && set -- "$@" --target "${_target}"
        if "${DXP4800_NOTIFY_ENQUEUE}" "$@" >/dev/null 2>&1; then
            _rc=0
        else
            _rc=$?
        fi
        case "${_rc}" in
            0)
                [ -n "${_spool}" ] && rm -f "${_spool}" 2>/dev/null
                return 0
                ;;
            *)
                return "${_rc}"
                ;;
        esac
    fi
    if "${DXP4800_NOTIFY_SEND}" send --subject "${_full_subject}" \
        --body "${_body}" --tag "zedlet"; then
        _rc=0
    else
        _rc=$?
    fi
    case "${_rc}" in
        0|1)
            [ -n "${_spool}" ] && rm -f "${_spool}" 2>/dev/null
            return 0
            ;;
        *)
            return "${_rc}"
            ;;
    esac
}
