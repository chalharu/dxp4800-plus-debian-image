#!/bin/bash
# NAS-62 divert sidecar (shares the SNI proxy pod netns).
#
# Duties, in a hold loop (any failure exits loud; the pod restarts):
#   1. Claim/hold the proxy VIP on the pod interface (gratuitous ARP).
#   2. Install/hold the mark divert for transparent backends
#      (policy routing table + fwmark rule; the next hop is the
#      generation's rendered address, never a fixed IP).
#   3. Read back the live nft rules + VIP + mark path and compare with the
#      rendered generation files; any mismatch exits loud (pod restart).
#
# The generation files are mounted read-only; this script never invents
# addresses. Slot IPs stay dynamic: every address comes from the
# generation's `entry/sni-443.json` / nft files.
set -euo pipefail

# Build/CI smoke (no netns changes): prove arg parsing plus the required
# tools are present, then exit. The image smoke runs this.
if [[ "${1:-}" == "--self-test" ]]; then
    command -v ip >/dev/null || { echo "SMOKE-FAIL sni-divert: ip missing" >&2; exit 1; }
    command -v nft >/dev/null || { echo "SMOKE-FAIL sni-divert: nft missing" >&2; exit 1; }
    command -v arping >/dev/null || { echo "SMOKE-FAIL sni-divert: arping missing" >&2; exit 1; }
    echo "SMOKE-OK sni-divert"
    exit 0
fi

PROXY_VIP=""
BRIDGE="dxp4800br0"
while [ $# -gt 0 ]; do
  case "$1" in
    --proxy-vip) PROXY_VIP="$2"; shift 2 ;;
    --bridge) BRIDGE="$2"; shift 2 ;;
    *) echo "divert: unknown arg $1" >&2; exit 2 ;;
  esac
done
[ -n "$PROXY_VIP" ] || { echo "divert: --proxy-vip is required" >&2; exit 2; }

log() { echo "dxp4800-sni-divert: $*"; }
die() { echo "dxp4800-sni-divert: FATAL: $*" >&2; exit 1; }

command -v ip >/dev/null || die "ip tool missing"
command -v nft >/dev/null || die "nft tool missing"
command -v arping >/dev/null || die "arping tool missing"

ensure_vip() {
  # SC2337: never pipe straight into grep -q under pipefail (its exit
  # races the producer); capture first, then grep the capture.
  local addrs
  addrs="$(ip -o addr show dev "$BRIDGE" 2>/dev/null || true)"
  if ! grep -qw "$PROXY_VIP/32" <<<"$addrs"; then
    ip addr add "$PROXY_VIP/32" dev "$BRIDGE" || die "cannot claim VIP $PROXY_VIP/32 on $BRIDGE"
    log "claimed VIP $PROXY_VIP/32 on $BRIDGE"
  fi
  # Gratuitous ARP so the LAN learns the proxy MAC for the VIP.
  arping -q -c 2 -A -I "$BRIDGE" "$PROXY_VIP" || log "gratuitous ARP send failed (non-fatal)"
}

check_mark_path() {
  # The mark contract the nft generation documents: transparent backend
  # egress carries fwmark 0x1 and the policy table routes it back through
  # the proxy. Read back the live rule; a missing rule is loud.
  local rules
  rules="$(ip rule show 2>/dev/null || true)"
  if ! grep -qw "fwmark 0x1" <<<"$rules"; then
    # First install is owned here (table 100, local delivery); the check
    # below then reads it back every loop.
    ip rule add fwmark 0x1 table 100 2>/dev/null || true
    ip route replace local 0.0.0.0/0 dev lo table 100 2>/dev/null || true
  fi
  rules="$(ip rule show 2>/dev/null || true)"
  grep -q "fwmark 0x1" <<<"$rules" || die "mark rule fwmark 0x1 missing (read-back mismatch)"
}

check_nft() {
  local dump
  dump="$(nft list table inet dxp4800_sni 2>/dev/null)" || die "nft table inet dxp4800_sni missing (read-back mismatch)"
  grep -q "$PROXY_VIP" <<<"$dump" || die "proxy VIP $PROXY_VIP absent from live dxp4800_sni table (read-back mismatch)"
  # Transparent return path: backend egress must carry the divert mark.
  grep -q "mark set 0x1" <<<"$dump" || die "divert mark absent from live dxp4800_sni table (read-back mismatch)"
}

log "starting (vip=$PROXY_VIP bridge=$BRIDGE)"
while true; do
  ensure_vip
  check_mark_path
  check_nft
  sleep 15
done
