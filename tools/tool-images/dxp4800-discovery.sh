#!/usr/bin/env bash
# Host-network discovery-only app (alpha.16): advertises entry VIPs from
# generated avahi service files and wsdd2 config. Never serves SMB/LDAP.
set -euo pipefail
CONF_DIR="${DXP4800_DISCOVERY_DIR:-/run/dxp4800/advertise}"
if [[ "${1:-}" == "--smoke" ]]; then
    echo "SMOKE-OK discovery 0.1.0-p0"
    exit 0
fi
command -v avahi-daemon >/dev/null 2>&1 || { echo "error: avahi-daemon missing" >&2; exit 1; }
mkdir -p /etc/avahi/services /run/avahi-daemon /run/dbus
if [[ -d "${CONF_DIR}/avahi" ]]; then
    cp -f "${CONF_DIR}"/avahi/*.service /etc/avahi/services/ 2>/dev/null || true
fi
if command -v dbus-daemon >/dev/null 2>&1 && [[ ! -S /run/dbus/system_bus_socket ]]; then
    dbus-daemon --system --fork >/dev/null 2>&1 || true
fi
if ! pgrep -x avahi-daemon >/dev/null 2>&1; then
    avahi-daemon --no-chroot --daemonize >/dev/null 2>&1 || {
        echo "error: avahi-daemon failed to start" >&2; exit 1;
    }
fi
if [[ -d "${CONF_DIR}/wsdd" ]] && command -v wsdd2 >/dev/null 2>&1; then
    # wsdd2 advertises the host entry; hostname comes from the generated conf.
    host="$(awk -F= '$1=="hostname"{print $2; exit}' "${CONF_DIR}"/wsdd/*.conf 2>/dev/null | head -n 1 || true)"
    [[ -n "${host}" ]] && hostname "${host}" 2>/dev/null || true
    if ! pgrep -x wsdd2 >/dev/null 2>&1; then
        wsdd2 -d >/dev/null 2>&1 || { echo "error: wsdd2 failed to start" >&2; exit 1; }
    fi
fi
echo "discovery ready (mDNS/WS-Discovery)"
trap 'pkill -x avahi-daemon 2>/dev/null || true; pkill -x wsdd2 2>/dev/null || true' TERM INT
while true; do sleep 3600 & wait $!; done
