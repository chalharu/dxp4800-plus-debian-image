#!/bin/bash
# NAS-62 divert sidecar (shares the SNI proxy pod netns).
#
# Pod-netns duties ONLY (this process runs inside the pod netns and must
# never touch host state: no host bridge addresses, no host nft tables,
# no host routing. Host-side state — the proxy VIP claim on the bridge,
# the host dxp4800_sni table and the host fwmark policy route — belongs
# to converge ensure and boot replay, which read it back on the host):
#   1. Install the pod-local return route for transparent backend
#      replies (source-scoped policy rule into a local table).
#   2. Read back the installed pod state exactly once.
#   3. Wait (no polling loop: pod state is installed once and held by the
#      running container; a failed install exits loud and the pod
#      restarts. Runtime drift is re-converged by the next switch, which
#      reinstalls from the generation files).
#
# The divert keys on backend SOURCE addresses (`ip rule from`), never on
# the packet mark and never via TPROXY, for two measured reasons:
# - The host marks backend egress so its own policy route steers replies
#   here, but by the time a reply reaches this netns the mark is gone
#   (NAS-62 data-plane e2e: host forward sees the generation mark on
#   every reply, pod prerouting sees mark 0 on the same packets).
# - TPROXY diverts to a LISTENING socket (the frontend), but a backend
#   reply belongs to the proxy's already-open backend-leg socket: local
#   delivery hands it to that connected socket directly, while a TPROXY
#   divert would misdeliver it to the frontend as a bogus new session.
# Local delivery is also what keeps health checks working: a check reply
# (same backend source, pod IP destination) is simply a local packet.
#
# All addresses come from the rendered quadlet args (never invented).
set -euo pipefail

# Build/CI smoke (no netns changes): prove arg parsing plus the required
# tools are present, then exit. The image smoke runs this.
if [[ "${1:-}" == "--self-test" ]]; then
    command -v ip >/dev/null || { echo "SMOKE-FAIL sni-divert: ip missing" >&2; exit 1; }
    command -v sleep >/dev/null || { echo "SMOKE-FAIL sni-divert: sleep missing" >&2; exit 1; }
    echo "SMOKE-OK sni-divert"
    exit 0
fi

BACKEND_IPS=""
TABLE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --backend-ip) BACKEND_IPS="${BACKEND_IPS} $2"; shift 2 ;;
    --table) TABLE="$2"; shift 2 ;;
    *) echo "divert: unknown arg $1" >&2; exit 2 ;;
  esac
done
if [ -z "${BACKEND_IPS}" ]; then
  echo "divert: at least one --backend-ip is required" >&2
  exit 2
fi
# Routing-table id owned by this sidecar inside the pod netns: the
# generation's mark value (decimal), passed by the rendered quadlet.
# Pod-local (no clash with the host's table of the same number), and
# per-generation so two draining pods never share a table. Required:
# installing into a fixed table would collide across generations.
if ! [[ "${TABLE}" =~ ^[0-9]+$ ]] || [ "${TABLE}" -eq 0 ]; then
  echo "divert: --table <nonzero decimal table id> is required" >&2
  exit 2
fi

log() { echo "dxp4800-sni-divert: $*"; }
die() { echo "dxp4800-sni-divert: FATAL: $*" >&2; exit 1; }

command -v ip >/dev/null || die "ip tool missing"

# One `from`-scoped policy rule per transparent backend plus a local
# default in the sidecar-owned table: replies FROM a backend are
# delivered locally (to the proxy's already-open backend-leg socket,
# and to check sockets for pod-destined health-check replies) instead
# of following the pod default route back out toward the host.
install_divert() {
  # Idempotent: each rule installs only when its read-back is absent,
  # and the route uses `replace`. A shrunk backend set needs no
  # cleanup here: every generation gets its own pod, so stale rules
  # die with the old pod instead of lingering.
  local ip
  # shellcheck disable=SC2086
  for ip in ${BACKEND_IPS}; do
    # Capture-then-grep (never `ip ... | grep -q`: SIGPIPE under pipefail).
    if ! grep -qw "from ${ip} lookup ${TABLE}" <<<"$(ip rule show 2>/dev/null || true)"; then
      ip rule add from "${ip}" table "${TABLE}" \
        || die "cannot install pod return rule for backend ${ip}"
      log "installed pod return rule (from ${ip} lookup ${TABLE})"
    fi
  done
  if ! grep -qw "local" <<<"$(ip route show table "${TABLE}" 2>/dev/null || true)"; then
    ip route replace local 0.0.0.0/0 dev lo table "${TABLE}" \
      || die "cannot install pod local table route"
    log "installed pod local table route"
  fi
}

# Read-back predicate: every backend IP has its `from`-scoped rule.
rule_present() {
  local text="$1"
  local ip
  # shellcheck disable=SC2086
  for ip in ${BACKEND_IPS}; do
    grep -qw "from ${ip} lookup ${TABLE}" <<<"${text}" || return 1
  done
  return 0
}

read_back() {
  # Read back every installed observable exactly once (loud on any
  # mismatch; the pod restarts and the install runs again).
  local rules
  rules="$(ip rule show 2>/dev/null)" \
    || die "pod ip rules missing on read-back"
  rule_present "${rules}" \
    || die "pod return rule missing on read-back (backends:${BACKEND_IPS} table ${TABLE})"
  grep -qw "local" <<<"$(ip route show table "${TABLE}" 2>/dev/null || true)" \
    || die "pod local table route missing on read-back (table ${TABLE})"
  log "pod divert read-back OK (from-scoped local delivery)"
}

log "starting (backends:${BACKEND_IPS} table=${TABLE})"
install_divert
read_back
log "installed and verified; waiting (no poll loop)"
exec sleep infinity
