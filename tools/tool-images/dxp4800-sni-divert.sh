#!/bin/bash
# NAS-62 divert sidecar (shares the SNI proxy pod netns).
#
# Pod-netns duties ONLY (this process runs inside the pod netns and must
# never touch host state: no host bridge addresses, no host nft tables,
# no host routing. Host-side state — the proxy VIP claim on the bridge
# and the host dxp4800_sni table — belongs to converge ensure and boot
# replay, which read it back on the host):
#   1. Install the pod-local TPROXY divert for marked backend returns
#      (pod nft table plus the fwmark policy route into the local table).
#   2. Read back the installed pod state exactly once.
#   3. Wait (no polling loop: pod state is installed once and held by the
#      running container; a failed install exits loud and the pod
#      restarts. Runtime drift is re-converged by the next switch, which
#      reinstalls from the generation files).
#
# All addresses come from the rendered quadlet args (never invented).
# The pod IP is assigned on the pod by converge, so the DNAT target the
# host table points at is the address this netns owns.
set -euo pipefail

# Build/CI smoke (no netns changes): prove arg parsing plus the required
# tools are present, then exit. The image smoke runs this.
if [[ "${1:-}" == "--self-test" ]]; then
    command -v ip >/dev/null || { echo "SMOKE-FAIL sni-divert: ip missing" >&2; exit 1; }
    command -v nft >/dev/null || { echo "SMOKE-FAIL sni-divert: nft missing" >&2; exit 1; }
    command -v sleep >/dev/null || { echo "SMOKE-FAIL sni-divert: sleep missing" >&2; exit 1; }
    echo "SMOKE-OK sni-divert"
    exit 0
fi

POD_IP=""
MARK="0x1"
TABLE="dxp4800_sni_pod"
while [ $# -gt 0 ]; do
  case "$1" in
    --pod-ip) POD_IP="$2"; shift 2 ;;
    --mark) MARK="$2"; shift 2 ;;
    --table) TABLE="$2"; shift 2 ;;
    *) echo "divert: unknown arg $1" >&2; exit 2 ;;
  esac
done
[ -n "$POD_IP" ] || { echo "divert: --pod-ip is required" >&2; exit 2; }
[ -n "$MARK" ] || { echo "divert: --mark is required" >&2; exit 2; }
[ -n "$TABLE" ] || { echo "divert: --table is required" >&2; exit 2; }

log() { echo "dxp4800-sni-divert: $*"; }
die() { echo "dxp4800-sni-divert: FATAL: $*" >&2; exit 1; }

command -v ip >/dev/null || die "ip tool missing"
command -v nft >/dev/null || die "nft tool missing"

# nft list output normalizes spacing/keywords, so the install and the
# read-back match on tokens (mark + tproxy + pod IP + port), never on
# one exact rendering. The `tcp sport 443` match is mandatory, not just
# scoping: the kernel rejects TPROXY rules without a transport protocol
# match (`Transparent proxy support requires transport protocol match`),
# and sport 443 is exact here — the host only marks backend egress with
# source port 443. `tproxy ip` (not bare `tproxy`): inet tables require
# the family disambiguator, the same lesson as `dnat ip` on the host.
RULE_PARTS=(meta mark "${MARK}" tcp sport 443 tproxy ip to "${POD_IP}:443")

install_divert() {
  # Pod-local TPROXY divert (this netns only): marked backend returns
  # are claimed for HAProxy's transparent listener instead of being
  # forwarded out of the pod. Idempotent: re-running the install is a
  # no-op when the rules already read back.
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
      || die "cannot install pod TPROXY rule (mark ${MARK} tproxy ip to ${POD_IP}:443)"
    log "installed pod TPROXY rule (mark ${MARK} tproxy ip to ${POD_IP}:443)"
  fi
  # fwmark policy route into the local table (this netns only): marked
  # packets must be delivered locally even though their destination is
  # the foreign client. Table 100 is the sidecar-owned policy table.
  if ! ip rule show | grep -qw "fwmark ${MARK}"; then
    ip rule add fwmark "${MARK}" table 100 \
      || die "cannot install pod fwmark policy rule"
    log "installed pod fwmark policy rule"
  fi
  local routes
  routes="$(ip route show table 100 2>/dev/null || true)"
  if ! grep -qw "local" <<<"${routes}"; then
    ip route replace local 0.0.0.0/0 dev lo table 100 \
      || die "cannot install pod local table route"
    log "installed pod local table route"
  fi
}

# Token match for the TPROXY rule (robust against nft list output
# normalization): mark value, the tproxy statement, the pod IP and the
# port must all appear on the chain.
rule_present() {
  local text="$1"
  grep -q "meta mark ${MARK}" <<<"${text}" \
    && grep -q "tproxy" <<<"${text}" \
    && grep -qF "${POD_IP}" <<<"${text}" \
    && grep -q "443" <<<"${text}"
}

read_back() {
  # Read back every installed observable exactly once (loud on any
  # mismatch; the pod restarts and the install runs again).
  local rules
  rules="$(nft list chain inet "${TABLE}" mangle_in 2>/dev/null)" \
    || die "pod mangle chain missing on read-back (table ${TABLE})"
  rule_present "${rules}" \
    || die "pod TPROXY rule missing on read-back (mark ${MARK} tproxy ip to ${POD_IP}:443)"
  ip rule show | grep -qw "fwmark ${MARK}" \
    || die "pod fwmark policy rule missing on read-back"
  ip route show table 100 2>/dev/null | grep -qw "local" \
    || die "pod local table route missing on read-back"
  log "pod divert read-back OK (tproxy + fwmark rule + local route)"
}

log "starting (pod-ip=${POD_IP} mark=${MARK} table=${TABLE})"
install_divert
read_back
log "installed and verified; waiting (no poll loop)"
exec sleep infinity
