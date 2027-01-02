#!/usr/bin/env bash
# SNI proxy pod startup proof through the REAL stack (alpha.16.18).
#
# Proves, with real systemd + the real podman quadlet generator + real
# podman (never a fake systemctl, never dry-run only):
#  1. UP cell: the rendered SNI pod generation (pod + member units the
#     converger stages) daemon-reloads, the pod service creates+starts
#     the pod (pod-id file established before any start reads it), the
#     HAProxy member joins and serves 443 on the generation IP.
#  2. SABOTAGE cell (alpha.16.18 field repro): with the proxy IP squatted
#     by another container, pod create fails (address in use, no pod-id
#     file — the field failure). The members must then stay down on the
#     dependency (Requires) instead of starting against the missing id
#     file and looping `Error: reading pod ID file` / `status=125` /
#     `Start request repeated too quickly` (the field symptom, produced
#     by members that only had BindsTo+After). Recovery (squat removed
#     -> pod + member Up) is proven in the same run.
#
# Runs as root on a systemd host (CI job sni-pod-startup). Everything
# created here is removed on exit (trap), leaving no units behind.
set -euo pipefail

say() { echo "sni-pod-startup: $*"; }
die() { echo "FAIL - $*" >&2; exit 1; }

[[ "$(id -u)" == "0" ]] || die "must run as root (real systemd units)"
[[ -d /run/systemd/system ]] || die "no systemd as PID 1 (proof needs the real manager)"
command -v podman >/dev/null || die "podman missing (CI installs it via apt)"
command -v systemctl >/dev/null || die "systemctl missing"
say "environment: $(podman --version 2>&1) / $(systemctl --version 2>&1 | head -n1)"
say "generator: $(/usr/libexec/podman/quadlet -version 2>&1 || /usr/lib/systemd/system-generators/podman-system-generator -version 2>&1 || echo unknown)"
# Idempotent entry: drop leftovers from a killed previous run under the
# SAME test-owned names only (never touch anything else on the host).
podman rm -f -i systemd-dxp4800-sni-proxy-test-haproxy sni-squat >/dev/null 2>&1 || true
podman pod rm -f dxp4800-sni-proxy-test >/dev/null 2>&1 || true
podman network rm -f systemd-dxp4800-net >/dev/null 2>&1 || true

WORK="$(mktemp -d /tmp/sni-pod-startup.XXXXXX)"
GEN_BIN=""
cleanup() {
    say "cleaning up"
    for u in dxp4800-sni-proxy-test-pod.service dxp4800-sni-proxy-test-haproxy.service \
             dxp4800-net-network.service; do
        systemctl stop "$u" >/dev/null 2>&1 || true
    done
    podman rm -f -i systemd-dxp4800-sni-proxy-test-haproxy sni-squat >/dev/null 2>&1 || true
    podman pod rm -f dxp4800-sni-proxy-test >/dev/null 2>&1 || true
    podman network rm -f systemd-dxp4800-net >/dev/null 2>&1 || true
    rm -f /etc/containers/systemd/dxp4800-sni-proxy-test.pod \
          /etc/containers/systemd/dxp4800-sni-proxy-test-haproxy.container \
          /etc/containers/systemd/dxp4800-net.network
    rm -f /run/dxp4800/sni-proxy/haproxy-test.cfg
    rm -rf /run/dxp4800/sni-proxy/sock-test
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

# ---- render a REAL proxy-mode generation with the repo code ----
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GEN_SRC="${REPO_ROOT}/rust/dxp4800-site/examples/sni_dataplane_gen.rs"
[[ -f "${GEN_SRC}" ]] || die "renderer example missing"
if [[ -x "${REPO_ROOT}/target/debug/examples/sni_dataplane_gen" ]]; then
    GEN_BIN="${REPO_ROOT}/target/debug/examples/sni_dataplane_gen"
else
    say "building renderer"
    (cd "${REPO_ROOT}" && cargo build --locked -p dxp4800-site --example sni_dataplane_gen) \
        || die "renderer build failed"
    GEN_BIN="${REPO_ROOT}/target/debug/examples/sni_dataplane_gen"
fi

# Fixed topology inputs owned by this test (proxy-mode: no sidecar, so
# only the public HAProxy image is needed — no substitution, the digest
# pinned image the renderer declares).
BIP="10.89.60.21"
PIP="10.89.60.22"
"${GEN_BIN}" --out "${WORK}/gen" --backend-ip "${BIP}" --backend-mode proxy \
    --portal-ip "${PIP}" --lan-name lan.test --lan-ip 172.17.16.12 \
    --lan-cidr 172.17.16.0/24 --wan-name wan.test \
    || die "generation render failed"
PODF="$(echo "${WORK}"/gen/quadlets/dxp4800-sni-proxy-*.pod)"
INST="$(basename "${PODF}" .pod)"
INST="${INST#dxp4800-sni-proxy-}"
PROXY_IP="$(grep -o 'ip=[0-9.]*' "${PODF}" | head -n1 | cut -d= -f2)"
[[ -n "${PROXY_IP}" ]] || die "rendered pod carries no IP"
say "instance=${INST} proxy_ip=${PROXY_IP}"

# Rename stems to test-owned names (no clash with any real generation).
TPOD="dxp4800-sni-proxy-test"
sed -e "s/dxp4800-sni-proxy-${INST}/${TPOD}/g" "${PODF}" \
    > "${WORK}/${TPOD}.pod"
sed -e "s/dxp4800-sni-proxy-${INST}/${TPOD}/g" \
    "${WORK}/gen/quadlets/dxp4800-sni-proxy-${INST}-haproxy.container" \
    > "${WORK}/${TPOD}-haproxy.container"
# The renderer pins explicit PodName + member Requires; the test-owned
# copy must preserve both (the properties under proof).
grep -q "PodName=${TPOD}" "${WORK}/${TPOD}.pod" \
    || die "rendered pod lost its explicit PodName"
grep -q "Requires=${TPOD}-pod.service" "${WORK}/${TPOD}-haproxy.container" \
    || die "rendered member lost its Requires on the pod"
# Bridge network unit (same shape converge renders).
printf '[Network]\nSubnet=10.89.0.0/16\nGateway=10.89.0.1\nOptions=com.docker.network.bridge.name=dxp4800br0\n' \
    > "${WORK}/dxp4800-net.network"
# The REAL rendered haproxy config + stats socket dir the member mounts
# (bind mounts must exist; the config is production bytes, so the member
# runs the same listener the field runs — unreachable backends only make
# health checks fail, the :443 frontend still accepts).
mkdir -p /run/dxp4800/sni-proxy/sock-test
cp "${WORK}/gen/haproxy/haproxy-${INST}.cfg" /run/dxp4800/sni-proxy/haproxy-test.cfg
chmod 644 /run/dxp4800/sni-proxy/haproxy-test.cfg

# ---- install into the REAL systemd + REAL quadlet generator path ----
mkdir -p /etc/containers/systemd
cp "${WORK}/${TPOD}.pod" "${WORK}/${TPOD}-haproxy.container" \
   "${WORK}/dxp4800-net.network" /etc/containers/systemd/
systemctl daemon-reload || die "daemon-reload failed"
systemctl cat "${TPOD}-pod.service" >/dev/null \
    || die "pod unit has no loaded definition after daemon-reload"
systemctl cat "${TPOD}-haproxy.service" >/dev/null \
    || die "member unit has no loaded definition after daemon-reload"
# The real generator must carry the gating into the units it
# materializes (BindsTo alone does not gate the member start).
systemctl cat "${TPOD}-haproxy.service" | grep -q "Requires=${TPOD}-pod.service" \
    || die "generated member unit lost Requires on the pod"

# Real images only: the digest-pinned HAProxy image the renderer
# declares (public docker.io, no substitution).
HAPROXY_IMAGE="docker.io/library/haproxy:3.2@sha256:8c2b495613c8d6181021046ed1d4601f1b0639706d83fbe3d90d77cac09ddd6a"
podman pull "${HAPROXY_IMAGE}" || die "haproxy image pull failed"

# ---- UP cell: pod creates, starts, member joins, 443 answers ----
say "UP cell"
systemctl start dxp4800-net-network.service || die "network unit failed to start"
systemctl start "${TPOD}-pod.service" || die "pod unit failed to start"
systemctl is-active --quiet "${TPOD}-pod.service" \
    || die "pod unit not active after start"
podman pod exists "${TPOD}" || die "pod ${TPOD} missing after unit start"
systemctl start "${TPOD}-haproxy.service" || die "member unit failed to start"
systemctl is-active --quiet "${TPOD}-haproxy.service" \
    || die "member unit not active after start"
CTR="$(podman ps --format '{{.Names}}' | grep -x "systemd-${TPOD}-haproxy" || true)"
[[ -n "${CTR}" ]] || die "no member container runs inside pod ${TPOD}"
CTR_POD="$(podman inspect "${CTR}" --format '{{.Pod}}' 2>/dev/null || true)"
POD_ID="$(podman pod inspect "${TPOD}" --format '{{.Id}}' 2>/dev/null || true)"
[[ -n "${CTR_POD}" && "${CTR_POD}" == "${POD_ID}" ]] \
    || die "member container is not attached to pod ${TPOD} (ctr pod ${CTR_POD:-?} vs pod ${POD_ID:-?})"
# The frontend binds *:443; a TCP connect proves the listener is Up
# (no backend route is exercised here — dataplane e2e owns routing).
timeout 20 bash -c "</dev/tcp/${PROXY_IP}/443" \
    || die "443 on ${PROXY_IP} not reachable with pod Up"
say "UP cell OK: pod active, member joined, 443 answers on ${PROXY_IP}"

# ---- SABOTAGE cell: squat the proxy IP (field mechanism repro) ----
say "SABOTAGE cell (squat ${PROXY_IP})"
systemctl stop "${TPOD}-haproxy.service" >/dev/null 2>&1 || true
systemctl stop "${TPOD}-pod.service" >/dev/null 2>&1 || true
podman run -d --name sni-squat --network systemd-dxp4800-net --ip "${PROXY_IP}" \
    --entrypoint sleep "${HAPROXY_IMAGE}" infinity >/dev/null \
    || die "squatter container failed to hold ${PROXY_IP}"
if systemctl start "${TPOD}-pod.service" 2>/dev/null; then
    if systemctl is-active --quiet "${TPOD}-pod.service"; then
        die "pod started despite squatted IP (create should fail)"
    fi
fi
say "pod create refused the squatted IP (field create-failure reproduced)"
# The member must NOT start against the missing id file: Requires gates
# it on the failed pod (pre-fix units with only BindsTo+After started
# anyway and looped `reading pod ID file` / status=125).
if systemctl start "${TPOD}-haproxy.service" 2>/dev/null; then
    sleep 3
    if systemctl is-active --quiet "${TPOD}-haproxy.service"; then
        die "member started while its pod is down (Requires gating broken)"
    fi
fi
if journalctl -u "${TPOD}-haproxy.service" --since "-2 min" --no-pager 2>/dev/null \
    | grep -q "reading pod ID file"; then
    die "member logged the field read-error loop despite Requires gating"
fi
say "SABOTAGE cell OK: member stayed down on the dependency, no read-error loop"

# ---- RECOVERY: squat gone -> pod + member Up again ----
podman rm -f sni-squat >/dev/null
systemctl start "${TPOD}-pod.service" || die "pod did not recover after squat removal"
systemctl start "${TPOD}-haproxy.service" || die "member did not recover after squat removal"
systemctl is-active --quiet "${TPOD}-pod.service" || die "pod not active after recovery"
systemctl is-active --quiet "${TPOD}-haproxy.service" || die "member not active after recovery"
timeout 20 bash -c "</dev/tcp/${PROXY_IP}/443" \
    || die "443 not reachable after recovery"
say "RECOVERY OK"
say "ALL CELLS PASS"
