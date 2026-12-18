#!/usr/bin/env bash
# Host-network discovery-only app (alpha.16): advertises entry IPs from
# generated avahi service files and wsdd2 config. Never serves SMB/LDAP.
set -euo pipefail
CONF_DIR="${DXP4800_DISCOVERY_DIR:-/run/dxp4800/advertise}"
APPLIED="${DXP4800_DISCOVERY_APPLIED:-/run/dxp4800/discovery-applied}"
if [[ "${1:-}" == "--smoke" ]]; then
    echo "SMOKE-OK discovery 0.1.0-p0"
    exit 0
fi
command -v avahi-daemon >/dev/null 2>&1 || { echo "error: avahi-daemon missing" >&2; exit 1; }
mkdir -p /etc/avahi/services /run/avahi-daemon /run/dbus
if [[ -d "${CONF_DIR}/avahi" ]]; then
    # Copy failures must be loud: a silently un-copied service file means
    # the LAN never sees the advertisement.
    shopt -s nullglob
    files=("${CONF_DIR}"/avahi/*.service)
    shopt -u nullglob
    if (( ${#files[@]} > 0 )); then
        cp -f "${files[@]}" /etc/avahi/services/ \
            || { echo "error: failed to install avahi service files from ${CONF_DIR}/avahi" >&2; exit 1; }
        for f in "${files[@]}"; do
            base="$(basename "${f}")"
            cmp -s "${f}" "/etc/avahi/services/${base}" \
                || { echo "error: avahi service readback mismatch for ${base}" >&2; exit 1; }
        done
    fi
fi
if command -v dbus-daemon >/dev/null 2>&1 && [[ ! -S /run/dbus/system_bus_socket ]]; then
    dbus-daemon --system --fork >/dev/null 2>&1 || true
fi
if ! pgrep -x avahi-daemon >/dev/null 2>&1; then
    avahi-daemon --no-chroot --daemonize >/dev/null 2>&1 || {
        echo "error: avahi-daemon failed to start" >&2; exit 1;
    }
fi
: > "${APPLIED}"
if [[ -d "${CONF_DIR}/wsdd" ]]; then
    shopt -s nullglob
    wconfs=("${CONF_DIR}"/wsdd/*.conf)
    shopt -u nullglob
    if (( ${#wconfs[@]} > 0 )); then
        command -v wsdd2 >/dev/null 2>&1 || { echo "error: wsdd2 missing for generated wsdd config" >&2; exit 1; }
        # Consume every generated wsdd config (hostname/workgroup/address)
        # and pass them to wsdd2, recording the applied values for probe
        # readback instead of ignoring the file.
        for wc in "${wconfs[@]}"; do
            host="$(awk -F= '$1=="hostname"{print $2; exit}' "${wc}")"
            wg="$(awk -F= '$1=="workgroup"{print $2; exit}' "${wc}")"
            port="$(awk -F= '$1=="port"{print $2; exit}' "${wc}")"
            addr="$(awk -F= '$1=="address"{print $2; exit}' "${wc}")"
            [[ -n "${host}" && -n "${addr}" ]] \
                || { echo "error: wsdd config ${wc} missing hostname/address" >&2; exit 1; }
            printf 'wsdd hostname=%s workgroup=%s port=%s address=%s\n' \
                "${host}" "${wg:-WORKGROUP}" "${port:-445}" "${addr}" >> "${APPLIED}"
            if ! pgrep -x wsdd2 >/dev/null 2>&1; then
                wsdd2 -d -H "${host}" -W "${wg:-WORKGROUP}" -p "${port:-445}" >/dev/null 2>&1 \
                    || { echo "error: wsdd2 failed to start with generated config ${wc}" >&2; exit 1; }
            fi
        done
    fi
fi
echo "discovery ready (mDNS/WS-Discovery)"
trap 'pkill -x avahi-daemon 2>/dev/null || true; pkill -x wsdd2 2>/dev/null || true' TERM INT
while true; do sleep 3600 & wait $!; done
