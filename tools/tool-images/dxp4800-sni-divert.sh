#!/bin/bash
# NAS-62 divert sidecar (shares the SNI proxy pod netns).
#
# Pod-netns duties ONLY (this process runs inside the pod netns and must
# never touch host state: no host bridge addresses, no host nft tables,
# no host routing. Host-side state — the proxy VIP claim on the bridge,
# the host dxp4800_sni table and the host fwmark policy route — belongs
# to converge ensure and boot replay, which read it back on the host):
#   1. Install the pod-local TPROXY divert for transparent backend
#      returns (pod nft table plus the fwmark policy route into the
#      local table).
#   2. Read back the installed pod state exactly once.
#   3. Wait (no polling loop: pod state is installed once and held by the
#      running container; a failed install exits loud and the pod
#      restarts. Runtime drift is re-converged by the next switch, which
#      reinstalls from the generation files).
#
# The divert matches backend SOURCE addresses, not the packet mark: the
# host marks backend egress so its own policy route steers it here, but
# by the time a reply reaches this netns the mark is gone (measured in
# the NAS-62 data-plane e2e: host forward sees mark=1 on every reply,
# pod prerouting sees mark=0 on the same packets). Source address plus
# source port is the stable identity — the generation's transparent
# backend IPs, rendered into the quadlet args (never invented). The pod
# IP itself is excluded: health-check replies from the same backends
# carry the pod IP and must reach their check socket, never the
# transparent listener.
#
# All addresses come from the rendered quadlet args (never invented).
# The pod IP is assigned on the pod by converge, so the DNAT target the
# host table points at is the address this netns owns.
set -euo pipefail

# Build/CI smoke (no netns changes): prove arg parsing plus the required
# tools are present, then exit. The image smoke runs this.
if [[ "${1:-}" == "--self-test" ]]; then
    command -v nft >/dev/null || { echo "SMOKE-FAIL sni-divert: nft missing" >&2; exit 1; }
    command -v sleep >/dev/null || { echo "SMOKE-FAIL sni-divert: sleep missing" >&2; exit 1; }
    echo "SMOKE-OK sni-divert"
    exit 0
fi

POD_IP=""
TABLE="dxp4800_sni_pod"
BACKEND_IPS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pod-ip) POD_IP="$2"; shift 2 ;;
    --table) TABLE="$2"; shift 2 ;;
    --backend-ip) BACKEND_IPS="${BACKEND_IPS} $2"; shift 2 ;;
    *) echo "divert: unknown arg $1" >&2; exit 2 ;;
  esac
done
[ -n "$POD_IP" ] || { echo "divert: --pod-ip is required" >&2; exit 2; }
[ -n "$TABLE" ] || { echo "divert: --table is required" >&2; exit 2; }
# shellcheck disable=SC2086
set -- ${BACKEND_IPS}
[ $# -ge 1 ] || { echo "divert: at least one --backend-ip is required" >&2; exit 2; }
if [ $# -eq 1 ]; then
  SADDR_SRC="$1"
else
  # shellcheck disable=SC2086
  SADDR_SRC="{ ${*// /, } }"
fi

log() { echo "dxp4800-sni-divert: $*"; }
die() { echo "dxp4800-sni-divert: FATAL: $*" >&2; exit 1; }

command -v nft >/dev/null || die "nft tool missing"

# nft list output normalizes spacing/keywords, so the install and the
# read-back match on tokens (backend IPs + tproxy + pod IP + port),
# never on one exact rendering. The `tcp sport 443` match is mandatory,
# not just scoping: the kernel rejects TPROXY rules without a transport
# protocol match (`Transparent proxy support requires transport
# protocol match`), and sport 443 is exact here — transparent backends
# only ever answer from 443. `tproxy ip` (not bare `tproxy`): inet
# tables require the family disambiguator, the same lesson as `dnat ip`
# on the host.
#
# NOTE: no `meta mark` match. The host marks backend egress for its own
# policy routing, but the mark does not survive into this netns
# (measured, not assumed), so the divert keys on the only stable
# per-generation identity instead: the transparent backend source
# addresses. `ip daddr != POD_IP` keeps health-check replies (same
# backends, pod IP destination) on their check socket.
#
# nft joins argv with spaces before parsing, so the set literal may
# arrive as one word or several; both parse identically.
# shellcheck disable=SC2206
SADDR_WORDS=( ${SADDR_SRC} )
RULE_PARTS=(ip saddr "${SADDR_WORDS[@]}" tcp sport 443 ip daddr "!=" "${POD_IP}" tproxy ip to "${POD_IP}:443")

install_divert() {
  # Pod-local TPROXY divert (this netns only): transparent backend
  # returns are claimed for HAProxy's transparent listener instead of
  # being forwarded out of the pod. Idempotent: re-running the install
  # is a no-op when the rules already read back.
  if ! nft list table inet "${TABLE}" >/dev/null 2>&1; then
    nft add table inet "${TABLE}" \
      || die "cannot create pod table inet ${TABLE}"
  fi
  if ! nft list chain inet "${TABLE}" mangle_in >/dev/null 2>&1; then
    nft add chain inet "${TABLE}" mangle_in \
      "{ type filter hook prerouting priority mangle; policy accept; }" \
      || die "cannot create pod mangle chain"
  fi
  local rules
  rules="$(nft list chain inet "${TABLE}" mangle_in 2>/dev/null || true)"
  if ! rule_present "${rules}"; then
    nft add rule inet "${TABLE}" mangle_in "${RULE_PARTS[@]}" \
      || die "cannot install pod TPROXY rule (backends ${BACKEND_IPS} tproxy ip to ${POD_IP}:443)"
    log "installed pod TPROXY rule (backends ${BACKEND_IPS} tproxy ip to ${POD_IP}:443)"
  fi
  # No pod policy routing: TPROXY diverts to the local socket inside
  # prerouting, before any routing decision, so marked-or-not the
  # diverted packets never need a fwmark rule or a local table route.
  # (An earlier revision installed both; they turned out to be dead
  # weight — and the mark they keyed on does not survive into the pod.)
}

# Token match for the TPROXY rule (robust against nft list output
# normalization): every backend IP, the tproxy statement, the pod IP
# exclusion and the port must all appear on the chain.
rule_present() {
  local text="$1"
  local ip
  for ip in ${BACKEND_IPS}; do
    grep -qF "${ip}" <<<"${text}" || return 1
  done
  grep -q "tproxy" <<<"${text}" \
    && grep -qF "${POD_IP}" <<<"${text}" \
    && grep -q "daddr !=" <<<"${text}" \
    && grep -q "443" <<<"${text}"
}

read_back() {
  # Read back every installed observable exactly once (loud on any
  # mismatch; the pod restarts and the install runs again).
  local rules
  rules="$(nft list chain inet "${TABLE}" mangle_in 2>/dev/null)" \
    || die "pod mangle chain missing on read-back (table ${TABLE})"
  rule_present "${rules}" \
    || die "pod TPROXY rule missing on read-back (backends ${BACKEND_IPS} tproxy ip to ${POD_IP}:443)"
  log "pod divert read-back OK (saddr-scoped tproxy to ${POD_IP}:443)"
}

log "starting (pod-ip=${POD_IP} backends=${BACKEND_IPS} table=${TABLE})"
install_divert
read_back
log "installed and verified; waiting (no poll loop)"
exec sleep infinity
