#!/usr/bin/env bash
# NAS-62 SNI data-plane end-to-end proof (real path, no simulation).
#
# Builds a throwaway netns topology on the host, renders a REAL SNI
# generation with the repo's own generator, applies the REAL rendered
# nft table, runs REAL HAProxy (distro package; the rendered config is
# byte-identical to production) plus a fixture TLS backend, and drives
# traffic through the path a client would take:
#   LAN client -> SNI 443 reachability with transparent real-IP read-back
#   (per-generation host fwmark policy route + pod source-scoped return
#   route, both read back),
#   bucket wildcard routing, WAN->lan-only deny, unknown-SNI deny,
#   no-SNI deny, PROXY-backend direct-connection deny, VIP path from a
#   container, and a proxy/backend generation switch with proxy-side
#   drain counting: merged live marks through the drain, old-pod stop,
#   prune of the old mark lines and host steering, and uninterrupted
#   service on the current generation afterwards.
#
# Requirements: root (netns/nft), ip, nft, haproxy, python3, openssl.
# Everything created here is namespaced (bridge dxp4800br0 is created
# only if absent; netns/veth/nft table are test-owned) and removed by
# the trap. Safe FORWARD defaults are asserted, never rewritten.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "FAIL - sni-dataplane e2e needs root (netns/nft); rerun with sudo" >&2
    exit 1
fi
for tool in ip nft haproxy python3 openssl pkill pgrep ss; do
    command -v "${tool}" >/dev/null 2>&1 || {
        echo "FAIL - missing tool: ${tool}" >&2
        exit 1
    }
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GEN_BIN="${REPO_ROOT}/rust/target/debug/examples/sni_dataplane_gen"
BACKEND_PY="${REPO_ROOT}/tests/fixtures/sni-dataplane-backend.py"
CLIENT_PY="${REPO_ROOT}/tests/fixtures/sni-dataplane-client.py"
[[ -x "${GEN_BIN}" ]] || {
    echo "FAIL - build the generator first: cargo build -p dxp4800-site --example sni_dataplane_gen" >&2
    exit 1
}

BR=dxp4800br0
WORK="$(mktemp -d /tmp/sni-e2e.XXXXXX)"
LAN_IP=192.168.200.1
LAN_CIDR=192.168.200.0/24
LAN_CLIENT=192.168.200.10
WAN_HOST=198.51.100.1
WAN_CLIENT=198.51.100.2
GW1=10.89.1.42
GW2=10.89.1.43
PORTAL=10.89.9.99
VIP=10.89.0.43
SNI_WAN=s3.sni-e2e.test
SNI_LAN=portal.sni-e2e.test
PASS=0
FAIL=0
HAPROXY_PIDS=""
BACKEND_PID=""
HOLD_PID=""
DIVERT_PIDS=""
SNIFF_PID=""

ok() { echo "ok   - $*"; PASS=$((PASS + 1)); }
bad() { echo "FAIL - $*" >&2; FAIL=$((FAIL + 1)); }

cleanup() {
    if [[ "${FWD_INSERTED:-0}" == "1" ]]; then
        for rule in \
            "-s 192.168.200.0/24 -d 10.89.0.0/16" \
            "-s 10.89.0.0/16 -d 192.168.200.0/24" \
            "-s 198.51.100.0/30 -d 10.89.0.0/16" \
            "-s 10.89.0.0/16 -d 198.51.100.0/30" \
            "-s 10.89.0.0/16 -d 10.89.0.0/16"; do
            # shellcheck disable=SC2086
            iptables -D FORWARD ${rule} -j ACCEPT 2>/dev/null || true
        done
    fi
    [[ -n "${HOLD_PID}" ]] && kill "${HOLD_PID}" 2>/dev/null || true
    [[ -n "${SNIFF_PID}" ]] && kill "${SNIFF_PID}" 2>/dev/null || true
    [[ -n "${BACKEND_PID}" ]] && kill "${BACKEND_PID}" 2>/dev/null || true
    for p in ${HAPROXY_PIDS}; do kill "${p}" 2>/dev/null || true; done
    for p in ${DIVERT_PIDS}; do kill "${p}" 2>/dev/null || true; done
    if [[ -n "${MARK1:-}" && -n "${MARK1_HEX:-}" ]]; then
        ip rule del fwmark "${MARK1_HEX}" table "${MARK1}" 2>/dev/null || true
        ip route flush table "${MARK1}" 2>/dev/null || true
    fi
    if [[ -n "${MARK2:-}" && -n "${MARK2_HEX:-}" ]]; then
        ip rule del fwmark "${MARK2_HEX}" table "${MARK2}" 2>/dev/null || true
        ip route flush table "${MARK2}" 2>/dev/null || true
    fi
    sleep 1
    nft delete table ip dxp4800_sni 2>/dev/null || true
    nft delete table ip e2edbg 2>/dev/null || true
    for ns in snilan sniwan sniproxy sniproxy2 snibackend; do
        ip netns del "${ns}" 2>/dev/null || true
    done
    ip link del sniwanh 2>/dev/null || true
    if [[ "${BR_CREATED:-0}" == "1" ]]; then
        ip link del "${BR}" 2>/dev/null || true
    else
        ip addr del "${LAN_IP}/24" dev "${BR}" 2>/dev/null || true
        ip addr del "${VIP}/32" dev "${BR}" 2>/dev/null || true
        ip route del 10.89.0.0/16 dev "${BR}" 2>/dev/null || true
    fi
    rm -rf "${WORK}" /sock 2>/dev/null || true
}
trap cleanup EXIT

# ---- topology -------------------------------------------------------
if ip link show "${BR}" >/dev/null 2>&1; then
    BR_CREATED=0
else
    ip link add "${BR}" type bridge
    ip link set "${BR}" up
    BR_CREATED=1
fi
ip addr add 10.89.0.1/24 dev "${BR}" 2>/dev/null || true
ip addr add "${LAN_IP}/24" dev "${BR}" 2>/dev/null || true
ip addr add "${VIP}/32" dev "${BR}" 2>/dev/null || true
ip link set "${BR}" up
ip route replace 10.89.0.0/16 dev "${BR}" || {
    echo "FAIL - cannot route the proxy/backend range via ${BR}" >&2
    exit 1
}
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.all.rp_filter=2
sysctl -qw net.ipv4.conf."${BR}".rp_filter=2
ip netns add snilan
ip netns add sniwan
ip netns add sniproxy
ip netns add sniproxy2
ip netns add snibackend
ip link add snilan0 type veth peer name br-snilan0
ip link add sniproxy0 type veth peer name br-sniproxy0
ip link add sniproxy20 type veth peer name br-sniproxy20
ip link add snibackend0 type veth peer name br-snibackend0
ip link add sniwan0 type veth peer name sniwanh
for v in br-snilan0 br-sniproxy0 br-sniproxy20 br-snibackend0; do
    ip link set "${v}" master "${BR}"
    ip link set "${v}" up
done
ip link set snilan0 netns snilan
ip link set sniproxy0 netns sniproxy
ip link set sniproxy20 netns sniproxy2
ip link set snibackend0 netns snibackend
ip link set sniwan0 netns sniwan
ip link set sniwanh up
ip addr add "${WAN_HOST}/30" dev sniwanh
ip netns exec snilan ip addr add "${LAN_CLIENT}/24" dev snilan0
ip netns exec snilan ip link set lo up
ip netns exec snilan ip link set snilan0 up
ip netns exec snilan ip route add default via "${LAN_IP}"
ip netns exec sniwan ip addr add "${WAN_CLIENT}/30" dev sniwan0
ip netns exec sniwan ip link set lo up
ip netns exec sniwan ip link set sniwan0 up
ip netns exec sniwan ip route add default via "${WAN_HOST}"
for ns in sniproxy sniproxy2 snibackend; do
    ip netns exec "${ns}" ip link set lo up
done
ip netns exec sniproxy ip link set sniproxy0 up
ip netns exec sniproxy2 ip link set sniproxy20 up
ip netns exec snibackend ip link set snibackend0 up
for ns in snilan sniproxy sniproxy2 snibackend; do
    ip netns exec "${ns}" sysctl -qw net.ipv4.conf.all.rp_filter=2
done
echo "topology up (bridge ${BR}, 5 netns)"
# Forwarding for the test subnets only (scoped ACCEPTs at the head of
# FORWARD, removed on exit): the runner default is ACCEPT, but anything
# stricter (policy DROP, strict host firewall) would otherwise drop test
# traffic outside this table. Bridge-nf also pushes intra-bridge IPv4
# through FORWARD, so the bridge-internal leg is covered too.
for rule in \
    "-s 192.168.200.0/24 -d 10.89.0.0/16" \
    "-s 10.89.0.0/16 -d 192.168.200.0/24" \
    "-s 198.51.100.0/30 -d 10.89.0.0/16" \
    "-s 10.89.0.0/16 -d 198.51.100.0/30" \
    "-s 10.89.0.0/16 -d 10.89.0.0/16"; do
    # shellcheck disable=SC2086
    iptables -I FORWARD 1 ${rule} -j ACCEPT \
        || {
            echo "FAIL - cannot insert scoped FORWARD accept (${rule})" >&2
            exit 1
        }
done
FWD_INSERTED=1

# ---- certificates ----------------------------------------------------
openssl req -x509 -newkey rsa:2048 -keyout "${WORK}/key.pem" \
    -out "${WORK}/cert.pem" -days 1 -nodes -subj "/CN=${SNI_WAN}" \
    -addext "subjectAltName=DNS:${SNI_WAN},DNS:*.s3.sni-e2e.test,DNS:${SNI_LAN}" \
    2>/dev/null || {
    echo "FAIL - certificate generation failed" >&2
    exit 1
}
[[ -s "${WORK}/cert.pem" ]] || {
    echo "FAIL - empty certificate" >&2
    exit 1
}
echo "test certificate issued"

# ---- generation 1 (REAL render path) ----------------------------------
"${GEN_BIN}" --out "${WORK}/gen1" --backend-ip "${GW1}" \
    --backend-mode transparent --portal-ip "${PORTAL}" \
    --lan-name "${SNI_LAN}" --lan-ip "${LAN_IP}" --lan-cidr "${LAN_CIDR}" \
    --wan-name "${SNI_WAN}" --wildcard-suffix s3.sni-e2e.test >/dev/null
PROXY1_IP="$(python3 -c "import json;print(json.load(open('${WORK}/gen1/entry/sni-443.json'))['proxy_ip'])")"
PROXY1_INST="$(python3 -c "import json;print(json.load(open('${WORK}/gen1/entry/sni-443.json'))['proxy_instance'])")"
# This generation's own return mark (mirrors rust proxy_mark: the high
# bit plus the instance's low 24 bits; the DECIMAL value is the host
# routing-table id, the hex form is the nft mark).
MARK1="$(python3 -c "print((0x1000000 | (int('${PROXY1_INST}'[:8], 16) & 0xFFFFFF)))")"
MARK1_HEX="$(printf '0x%x' "${MARK1}")"
# The rendered file must carry exactly this mark on every mark line
# (one generation, one mark; the mark is rendered, never invented).
MARK1_FILE="$(sed -n 's/.*meta mark set \(0x[0-9a-fA-F]*\).*/\1/p' "${WORK}/gen1/nftables/dxp4800-sni.nft" | sort -u || true)"
if [[ "${MARK1_FILE}" != "${MARK1_HEX}" ]]; then
    echo "FAIL - gen1 renders mark '${MARK1_FILE:-<none>}', expected ${MARK1_HEX}" >&2
    exit 1
fi
ok "generation 1 renders its own return mark (${MARK1_HEX}, table ${MARK1})"
CFG1="$(echo "${WORK}"/gen1/haproxy/haproxy-*.cfg)"
haproxy -c -f "${CFG1}" || {
    echo "FAIL - rendered haproxy config does not parse" >&2
    exit 1
}
ok "generation 1 rendered (proxy ${PROXY1_IP}, instance ${PROXY1_INST}) and parses"
# ---- quadlet generation path (alpha.16.16: .pod never reached systemd) --
# Converge does not start netns binaries: it stages the generation's
# quadlets, daemon-reloads, and starts the systemd units the podman
# quadlet generator materializes from them. Prove that path here: the
# generated .pod/.container set must be complete (pod + members), the
# members must join the pod, the pod must carry the generation proxy IP
# from entry/sni-443.json (the DNAT target), and the unit names derived
# from the filenames must be exactly the units converge starts.
POD1="${WORK}/gen1/quadlets/dxp4800-sni-proxy-${PROXY1_INST}.pod"
HAPROXY1="${WORK}/gen1/quadlets/dxp4800-sni-proxy-${PROXY1_INST}-haproxy.container"
DIVERT1="${WORK}/gen1/quadlets/dxp4800-sni-proxy-${PROXY1_INST}-divert.container"
for f in "${POD1}" "${HAPROXY1}" "${DIVERT1}"; do
    [[ -f "${f}" ]] || {
        echo "FAIL - quadlet generation path incomplete: missing ${f} (converge would start Unit not found)" >&2
        exit 1
    }
done
grep -q "Network=dxp4800-net.network:ip=${PROXY1_IP}" "${POD1}" || {
    echo "FAIL - pod quadlet does not carry the generation proxy IP ${PROXY1_IP}" >&2
    exit 1
}
grep -q "PodName=dxp4800-sni-proxy-${PROXY1_INST}" "${POD1}" || {
    echo "FAIL - pod quadlet has no explicit PodName (alpha.16.18 pod-id missing: podman <=5.5 disagrees on the default pod name)" >&2
    exit 1
}
grep -q "Pod=dxp4800-sni-proxy-${PROXY1_INST}.pod" "${HAPROXY1}" || {
    echo "FAIL - haproxy member does not join the pod netns" >&2
    exit 1
}
grep -q "Pod=dxp4800-sni-proxy-${PROXY1_INST}.pod" "${DIVERT1}" || {
    echo "FAIL - divert member does not join the pod netns" >&2
    exit 1
}
# The config Volume must point at the per-instance file this generation
# rendered (stale cross-instance mount = wrong SNI table).
grep -q "haproxy-${PROXY1_INST}.cfg" "${HAPROXY1}" || {
    echo "FAIL - haproxy member does not mount its own generation config" >&2
    exit 1
}
[[ -f "${WORK}/gen1/haproxy/haproxy-${PROXY1_INST}.cfg" ]] || {
    echo "FAIL - mounted haproxy config has no rendered source" >&2
    exit 1
}
ok "quadlet generation path complete: .pod + members join the pod at ${PROXY1_IP} (units converge starts)"
ip netns exec sniproxy ip addr add "${PROXY1_IP}/16" dev sniproxy0
# The proxy pod needs a default route (mirroring production pods whose
# gateway is the host): without it the pod cannot answer cross-netns
# SYNs — in-netns connects succeed while everything else times out.
ip netns exec sniproxy ip route add default via 10.89.0.1
ip netns exec snibackend ip addr add "${GW1}/16" dev snibackend0
ip netns exec snibackend ip addr add "${PORTAL}/16" dev snibackend0
# The backend's own gateway: transparent replies (daddr = foreign
# client) must leave the backend netns toward the bridge, mirroring a
# container backend whose default route points at the host.
ip netns exec snibackend ip route add default via 10.89.0.1 || {
    echo "FAIL - cannot set the backend default route" >&2
    exit 1
}

# ---- apply the REAL nft table + backend + proxy -----------------------
nft -f "${WORK}/gen1/nftables/dxp4800-sni.nft" || {
    echo "FAIL - applying the rendered sni nft table failed" >&2
    exit 1
}
# Capture-then-grep (never `producer | grep -q`: SIGPIPE under pipefail).
SNI_LIVE="$(nft list table ip dxp4800_sni 2>&1 || true)"
if ! grep -q "mark set" <<<"${SNI_LIVE}"; then
    echo "FAIL - applied table lost the transparent return mark rule" >&2
    exit 1
fi
ok "rendered sni nft table applied with the transparent mark rule"
# Host return steering for generation 1 (what converge ensure installs
# beside the table): marked backend egress routes into the proxy pod.
# nft `fwd` cannot do this (netdev-only on the target kernels), so the
# delivery lives here: one fwmark rule plus a default route in the
# generation's OWN table (table id == mark, decimal).
ip rule del fwmark "${MARK1_HEX}" table "${MARK1}" 2>/dev/null || true
ip rule add fwmark "${MARK1_HEX}" table "${MARK1}" || {
    echo "FAIL - cannot install the host fwmark rule" >&2
    exit 1
}
ip route replace default via "${PROXY1_IP}" dev "${BR}" table "${MARK1}" || {
    echo "FAIL - cannot install the host return route" >&2
    exit 1
}
RULES1="$(ip rule show 2>/dev/null || true)"
if ! grep -q "fwmark ${MARK1_HEX}.*lookup ${MARK1}" <<<"${RULES1}"; then
    echo "FAIL - host fwmark rule did not read back" >&2
    exit 1
fi
ROUTES1="$(ip route show table "${MARK1}" 2>/dev/null || true)"
if ! grep -q "default via ${PROXY1_IP} dev ${BR}" <<<"${ROUTES1}"; then
    echo "FAIL - host return route did not read back" >&2
    exit 1
fi
ok "host fwmark rule + return route installed and read back (table ${MARK1})"
# Debug triangulation (throwaway tables, never the artifact): count
# backend replies reaching host prerouting, the host->pod forward leg,
# and marked packets arriving in the pod. The sidecar chain is untouched.
nft add table ip e2edbg
nft add chain ip e2edbg pre '{ type filter hook prerouting priority -152; policy accept; }'
nft add rule ip e2edbg pre ip saddr "${GW1}" tcp sport 443 counter
nft add chain ip e2edbg fw '{ type filter hook forward priority -11; policy accept; }'
nft add rule ip e2edbg fw ip daddr "${PROXY1_IP}" counter
nft add rule ip e2edbg fw ip saddr "${GW1}" tcp sport 443 counter
# The decisive split: do the backend replies reach FORWARD already
# marked (FIB ignored the mark) or unmarked (the sni mark rule never
# set it despite matching the same selector)?
nft add rule ip e2edbg fw meta mark "${MARK1_HEX}" ip saddr "${GW1}" tcp sport 443 counter
nft add rule ip e2edbg fw meta mark 0x0 ip saddr "${GW1}" tcp sport 443 counter
ip netns exec sniproxy nft add table ip e2edbg
ip netns exec sniproxy nft add chain ip e2edbg pre '{ type filter hook prerouting priority -151; policy accept; }'
ip netns exec sniproxy nft add rule ip e2edbg pre meta mark "${MARK1_HEX}" counter
# Total arrivals (any mark): distinguishes "pod gets the replies
# unmarked (mark stripped in transit)" from "pod gets nothing".
ip netns exec sniproxy nft add rule ip e2edbg pre ip saddr "${GW1}" tcp sport 443 counter
# Split pod arrivals by destination: daddr=proxy means L2-direct
# health-check replies; daddr=client means the host-routed return leg
# arrived with its mark stripped.
ip netns exec sniproxy nft add rule ip e2edbg pre ip saddr "${GW1}" tcp sport 443 ip daddr "${PROXY1_IP}" counter
ip netns exec sniproxy nft add rule ip e2edbg pre ip saddr "${GW1}" tcp sport 443 ip daddr "${LAN_CLIENT}" counter
ip netns exec snibackend python3 "${BACKEND_PY}" --cert "${WORK}/cert.pem" \
    --key "${WORK}/key.pem" --transparent-ip "${GW1}" --portal-ip "${PORTAL}" \
    --log "${WORK}/backend.log" >/dev/null 2>&1 &
BACKEND_PID="$!"
mkdir -p "${WORK}/sock-${PROXY1_INST}"
ip netns exec sniproxy unshare -m bash -c \
    "mkdir -p /sock && mount --bind '${WORK}/sock-${PROXY1_INST}' /sock && exec haproxy -db -f '${CFG1}'" \
    >/dev/null 2>&1 &
HAPROXY_PIDS="$!"
sleep 2
# Pod divert via the SHIPPED sidecar script (same artifact production
# runs, executed in the proxy netns): installs the pod return route
# (from-scoped policy rule into a local table, so backend replies are
# delivered to the proxy's open backend-leg socket), reads it back,
# then waits. This is the pod half the host must never touch. No TPROXY
# here by design: TPROXY diverts to a listening socket while a reply
# belongs to an already-open socket.
DIVERT_SH="${REPO_ROOT}/tools/tool-images/dxp4800-sni-divert.sh"
ip netns exec sniproxy bash "${DIVERT_SH}" \
    --table "${MARK1}" --backend-ip "${GW1}" >"${WORK}/divert1.log" 2>&1 &
DIVERT_PIDS="$!"
sleep 2
POD_RULES="$(ip netns exec sniproxy ip rule show 2>/dev/null || true)"
if ! grep -q "from ${GW1}.*lookup ${MARK1}" <<<"${POD_RULES}"; then
    echo "FAIL - pod return rule did not read back" >&2
    echo "--- divert1.log ---" >&2
    cat "${WORK}/divert1.log" >&2 || true
    echo "--- pod rules/routes ---" >&2
    ip netns exec sniproxy ip rule show >&2 || true
    ip netns exec sniproxy ip route show table "${MARK1}" >&2 || true
    exit 1
fi
POD_ROUTES="$(ip netns exec sniproxy ip route show table "${MARK1}" 2>/dev/null || true)"
if ! grep -q "local" <<<"${POD_ROUTES}"; then
    echo "FAIL - pod local table route did not read back" >&2
    exit 1
fi
ok "pod divert installed and read back (shipped sidecar path)"
# A raw AF_PACKET sniffer (no extra packages: stdlib python only) watches
# the backend's wire for 15s during readiness and logs MAC/IP/ports/flags:
# dst MAC decides L2-switched (client/pod MAC, host FIB never consulted)
# vs L3-routed (bridge MAC, mark+policy route steer to the pod).
# Transient debug scaffolding, removed once the return leg is proven.
SNIFF_PY="${WORK}/sniff.py"
cat >"${SNIFF_PY}" <<'PYEOF'
import socket, struct, sys, time
out = open(sys.argv[2], "w")
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((sys.argv[1], 0))
s.settimeout(16)
end = time.time() + 15
while time.time() < end:
    try:
        pkt = s.recvfrom(65535)[0]
    except socket.timeout:
        break
    if len(pkt) < 34:
        continue
    dstmac = ":".join(f"{b:02x}" for b in pkt[0:6])
    srcmac = ":".join(f"{b:02x}" for b in pkt[6:12])
    if pkt[12:14] != b"\x08\x00":
        continue
    ihl = (pkt[14] & 0x0F) * 4
    if pkt[23] != 6 or len(pkt) < 14 + ihl + 4:
        continue
    srcip = socket.inet_ntoa(pkt[26:30])
    dstip = socket.inet_ntoa(pkt[30:34])
    off = 14 + ihl
    sport, dport = struct.unpack("!HH", pkt[off:off + 4])
    flags = pkt[off + 13]
    if "10.89.1.42" not in (srcip, dstip):
        continue
    out.write(f"{dstmac} {srcmac} {srcip}:{sport} -> {dstip}:{dport} flags={flags:#04x}\n")
    out.flush()
out.close()
PYEOF
python3 "${SNIFF_PY}" br-snibackend0 "${WORK}/sniff-br.log" >/dev/null 2>&1 &
SNIFF_PID="$!"
kill -0 "${BACKEND_PID}" 2>/dev/null || {
    echo "FAIL - fixture backend died at startup" >&2
    exit 1
}
# Readiness = the DNAT target itself answers (mirrors ensure's probe).
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    ok "proxy answers 443 via SNI (DNAT target exists)"
else
    echo "FAIL - proxy unreachable through the rendered path" >&2
    echo "---haproxy alive: ${HAPROXY_PIDS} / backend alive: ${BACKEND_PID}---" >&2
    kill -0 ${HAPROXY_PIDS} 2>/dev/null && echo "haproxy process alive" >&2 || echo "haproxy process DEAD" >&2
    kill -0 "${BACKEND_PID}" 2>/dev/null && echo "backend process alive" >&2 || echo "backend process DEAD" >&2
    echo "--- in-netns to proxy IP (is haproxy listening?) ---" >&2
    ip netns exec sniproxy python3 -c \
        "import socket; s=socket.create_connection(('${PROXY1_IP}', 443), timeout=5); print('in-netns connect OK'); s.close()" >&2 \
        && echo "haproxy accepts inside its netns" >&2 || echo "haproxy NOT accepting inside its netns" >&2
    echo "--- pod addrs / host neigh ---" >&2
    ip netns exec sniproxy ip addr show dev sniproxy0 >&2 || true
    ip neigh show dev "${BR}" >&2 || true
    echo "--- ping proxy from host / iptables FORWARD head ---" >&2
    ping -c2 -W2 "${PROXY1_IP}" >&2 || true
    iptables -S FORWARD 2>/dev/null | head -n 12 >&2 || true
    echo "--- conntrack entries for 443 ---" >&2
    grep "dport=443\|sport=443" /proc/net/nf_conntrack 2>/dev/null | head -n 10 >&2 || true
    echo "--- backend log (did the SYN reach the backend?) ---" >&2
    cat "${WORK}/backend.log" >&2 || true
    echo "--- haproxy scur on gw (does the proxy hold sessions?) ---" >&2
    python3 "${CLIENT_PY}" stats --socket "${WORK}/sock-${PROXY1_INST}/admin.sock" --server gw >&2 || true
    echo "--- socket states: client / proxy / backend (where does the handshake stall?) ---" >&2
    for ns in snilan sniproxy snibackend; do
        echo "== ${ns} ==" >&2
        ip netns exec "${ns}" ss -tan >&2 || true
    done
    echo "--- debug counters: host replies seen / host->pod / backend-egress fwd / pod marked arrivals ---" >&2
    nft list table ip e2edbg >&2 || true
    ip netns exec sniproxy nft list table ip e2edbg >&2 || true
    echo "--- nft filter FORWARD (non-sni tables) ---" >&2
    nft list ruleset 2>/dev/null | grep -B2 -A6 "chain FORWARD" | head -n 60 >&2 || true
    echo "--- full sni table at failure time ---" >&2
    nft list table ip dxp4800_sni >&2 || true
    echo "--- host policy routing state at failure time ---" >&2
    ip rule show >&2 || true
    ip route show table "${MARK1}" >&2 || true
    echo "--- who else touches marks (connmark restore would zero ours)? ---" >&2
    nft list ruleset 2>/dev/null | grep -in "connmark\|restore-mark\|mark set" | head -n 30 >&2 || true
    iptables -t mangle -S 2>/dev/null | head -n 20 >&2 || true
    echo "--- does a marked lookup actually use table ${MARK1}? ---" >&2
    ip route get 192.168.200.10 mark "${MARK1_HEX}" >&2 || true
    echo "--- wire truth: dst MAC of backend replies (L2 vs L3)? ---" >&2
    wait "${SNIFF_PID}" 2>/dev/null || true
    SNIFF_PID=""
    sort "${WORK}/sniff-br.log" 2>/dev/null | uniq -c | sort -rn | head -n 15 >&2 || true
    echo "--- backend gateway selection and ARP (L2 vs L3 path?) ---" >&2
    ip netns exec snibackend ip route get 192.168.200.10 >&2 || true
    ip netns exec snibackend ip neigh show >&2 || true
    bridge fdb show br "${BR}" 2>/dev/null | head -n 20 >&2 || true
    sysctl -n net.ipv4.conf."${BR}".proxy_arp >&2 || true
    echo "--- host route to proxy / ruleset head ---" >&2
    ip route get "${PROXY1_IP}" >&2 || true
    nft list table ip dxp4800_sni >&2 | head -n 30 || true
    exit 1
fi

# ---- functional checks ------------------------------------------------
# a. LAN -> SNI: reachable, backend sees the REAL client IP.
if OUT="$(ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem")"; then
    sleep 1
    if grep -q "CONN dst=${GW1} peer=${LAN_CLIENT} proxied=-" "${WORK}/backend.log"; then
        ok "transparent real IP reaches the backend (peer=${LAN_CLIENT})"
    else
        bad "backend did not log the real client IP (got: ${OUT})"
    fi
else
    bad "LAN -> SNI 443 unreachable"
fi
# b. Bucket wildcard routes instead of falling to default deny.
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "bucket9.s3.sni-e2e.test" --ca "${WORK}/cert.pem" >/dev/null; then
    ok "bucket wildcard SNI routes (suffix match)"
else
    bad "bucket wildcard SNI fell to default deny"
fi
# c. LAN -> lan-only portal: allowed, PROXY header carries the client.
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_LAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    sleep 1
    if grep -q "CONN dst=${PORTAL} peer=.* proxied=${LAN_CLIENT}" "${WORK}/backend.log"; then
        ok "lan-only portal reachable from LAN with PROXY client IP"
    else
        bad "portal did not see the PROXY client IP"
    fi
else
    bad "LAN -> lan-only portal unreachable"
fi
# d. WAN -> lan-only portal: denied.
if ip netns exec sniwan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_LAN}" --ca "${WORK}/cert.pem" >/dev/null 2>&1; then
    bad "WAN -> lan-only portal was NOT denied"
else
    ok "WAN -> lan-only portal denied"
fi
# e. WAN -> wan route: allowed, real WAN source preserved.
if ip netns exec sniwan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    sleep 1
    if grep -q "CONN dst=${GW1} peer=${WAN_CLIENT} proxied=-" "${WORK}/backend.log"; then
        ok "WAN transparent source preserved end to end (peer=${WAN_CLIENT})"
    else
        bad "WAN transparent source lost"
    fi
else
    bad "WAN -> wan SNI 443 unreachable"
fi
# f. Unknown SNI: denied.
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "nope.sni-e2e.test" --ca "${WORK}/cert.pem" >/dev/null 2>&1; then
    bad "unknown SNI was NOT denied"
else
    ok "unknown SNI denied"
fi
# g. No SNI (plain TCP): denied.
if ip netns exec snilan python3 "${CLIENT_PY}" raw --ip "${LAN_IP}" >/dev/null 2>&1; then
    ok "no-SNI connection denied"
else
    bad "no-SNI probe behaved unexpectedly"
fi
# h. Direct connection to the PROXY-mode backend is refused (no header).
if ip netns exec snibackend python3 "${CLIENT_PY}" connect --ip "${PORTAL}" \
    --sni "${SNI_LAN}" --ca "${WORK}/cert.pem" >/dev/null 2>&1; then
    bad "direct connection to PROXY backend was NOT refused"
else
    ok "direct connection to PROXY backend refused"
fi
# VIP path from a container (host-originated flows fail fast by design:
# a reply to a host-local source is captured by the FIB local rule
# before any fwmark steering, so no output chain is rendered and the
# host itself never takes this path; containers use the prerouting VIP
# DNAT instead).
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${VIP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    ok "internal VIP 443 reaches the proxy from a container"
else
    bad "VIP 443 unreachable from a container"
fi

# ---- generation switch with proxy-side drain --------------------------
"${GEN_BIN}" --out "${WORK}/gen2" --backend-ip "${GW2}" \
    --backend-mode transparent --portal-ip "${PORTAL}" \
    --lan-name "${SNI_LAN}" --lan-ip "${LAN_IP}" --lan-cidr "${LAN_CIDR}" \
    --wan-name "${SNI_WAN}" --wildcard-suffix s3.sni-e2e.test >/dev/null
PROXY2_IP="$(python3 -c "import json;print(json.load(open('${WORK}/gen2/entry/sni-443.json'))['proxy_ip'])")"
PROXY2_INST="$(python3 -c "import json;print(json.load(open('${WORK}/gen2/entry/sni-443.json'))['proxy_instance'])")"
# Generation 2's own return mark, same derivation and file check as gen1.
MARK2="$(python3 -c "print((0x1000000 | (int('${PROXY2_INST}'[:8], 16) & 0xFFFFFF)))")"
MARK2_HEX="$(printf '0x%x' "${MARK2}")"
MARK2_FILE="$(sed -n 's/.*meta mark set \(0x[0-9a-fA-F]*\).*/\1/p' "${WORK}/gen2/nftables/dxp4800-sni.nft" | sort -u || true)"
if [[ "${MARK2_FILE}" != "${MARK2_HEX}" ]]; then
    echo "FAIL - gen2 renders mark '${MARK2_FILE:-<none>}', expected ${MARK2_HEX}" >&2
    exit 1
fi
if [[ "${MARK2}" == "${MARK1}" ]]; then
    echo "FAIL - generations share a return mark (${MARK1}); drain steering would collide" >&2
    exit 1
fi
ok "generation 2 renders its own return mark (${MARK2_HEX}, table ${MARK2})"
if [[ "${PROXY2_IP}" == "${PROXY1_IP}" ]]; then
    echo "FAIL - generation 2 did not allocate a distinct proxy IP" >&2
    exit 1
fi
CFG2="$(echo "${WORK}"/gen2/haproxy/haproxy-*.cfg)"
haproxy -c -f "${CFG2}" || {
    echo "FAIL - generation 2 haproxy config does not parse" >&2
    exit 1
}
ok "generation 2 rendered (proxy ${PROXY2_IP}, instance ${PROXY2_INST}) and parses"
# Quadlet path for the switched generation too: the new pod must be a
# complete unit set or the flip itself hits Unit not found.
for f in "${WORK}/gen2/quadlets/dxp4800-sni-proxy-${PROXY2_INST}.pod" \
    "${WORK}/gen2/quadlets/dxp4800-sni-proxy-${PROXY2_INST}-haproxy.container" \
    "${WORK}/gen2/quadlets/dxp4800-sni-proxy-${PROXY2_INST}-divert.container"; do
    [[ -f "${f}" ]] || {
        echo "FAIL - gen2 quadlet set incomplete: missing ${f}" >&2
        exit 1
    }
done
grep -q "Network=dxp4800-net.network:ip=${PROXY2_IP}" \
    "${WORK}/gen2/quadlets/dxp4800-sni-proxy-${PROXY2_INST}.pod" || {
    echo "FAIL - gen2 pod quadlet does not carry ${PROXY2_IP}" >&2
    exit 1
}
grep -q "PodName=dxp4800-sni-proxy-${PROXY2_INST}" \
    "${WORK}/gen2/quadlets/dxp4800-sni-proxy-${PROXY2_INST}.pod" || {
    echo "FAIL - gen2 pod quadlet has no explicit PodName (alpha.16.18 pod-id missing)" >&2
    exit 1
}
ok "gen2 quadlet generation path complete (new pod units converge starts)"
ip netns exec sniproxy2 ip addr add "${PROXY2_IP}/16" dev sniproxy20
ip netns exec sniproxy2 ip route add default via 10.89.0.1
ip netns exec snibackend ip addr add "${GW2}/16" dev snibackend0
# Hold one session open through generation 1.
ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" --hold /hold >/dev/null 2>&1 &
HOLD_PID="$!"
sleep 4
S1="$(python3 "${CLIENT_PY}" stats --socket "${WORK}/sock-${PROXY1_INST}/admin.sock" --server gw)"
if [[ "${S1}" -ge 1 ]]; then
    ok "old proxy counts the held session (scur=${S1}, proxy-side)"
else
    bad "old proxy did not count the held session (scur=${S1})"
fi
# Commit generation 2 with the production merge: the plain gen2 file
# takes over DNAT while gen1's still-live mark lines ride along, so the
# held session keeps draining through the old pod. This python splice is
# the file-level mirror of rust merge_sni_marks (unit-tested there);
# the applied artifact is validated before it goes live.
STATDUMP_PY="${WORK}/statdump.py"
cat >"${STATDUMP_PY}" <<'PYEOF'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sys.argv[1])
def read_all():
    d = b""
    s.settimeout(2)
    while True:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        d += c
    return d.decode("latin1", "replace")
s.sendall(b"show stat\n")
for ln in read_all().splitlines():
    cols = ln.split(",")
    if len(cols) > 4 and (cols[1] == "gw" or (cols[0] == "be_gw" and cols[1] == "FRONTEND")):
        print("STAT " + ln)
s.sendall(b"show sess\n")
for ln in read_all().splitlines():
    if "age=" in ln or ln.startswith("0x"):
        print("SESS " + ln[:200])
PYEOF
MERGE_PY="${WORK}/merge.py"
cat >"${MERGE_PY}" <<'PYEOF'
import sys
old_text = open(sys.argv[1]).read()
new_text = open(sys.argv[2]).read()
def backends(text):
    out = set()
    for line in text.splitlines():
        if "meta mark set" in line:
            t = line.split()
            out.add(t[t.index("saddr") + 1])
    return out
new_be = backends(new_text)
extra = [l for l in old_text.splitlines()
         if "meta mark set" in l and l.split()[l.split().index("saddr") + 1] not in new_be]
if not extra:
    raise SystemExit("merge: gen1 left no mark lines to carry; nothing would drain")
lines = new_text.splitlines()
start = next(i for i, l in enumerate(lines) if "chain mangle_in" in l)
end = next(i for i in range(start, len(lines)) if lines[i] == "  }")
lines[end:end] = extra
open(sys.argv[3], "w").write("\n".join(lines) + "\n")
print(f"merged {len(extra)} old mark line(s)")
PYEOF
if ! python3 "${MERGE_PY}" "${WORK}/gen1/nftables/dxp4800-sni.nft" \
    "${WORK}/gen2/nftables/dxp4800-sni.nft" \
    "${WORK}/gen2-merged.nft"; then
    echo "FAIL - building the merged generation 2 table failed" >&2
    exit 1
fi
nft -c -f "${WORK}/gen2-merged.nft" || {
    echo "FAIL - merged generation 2 table does not validate" >&2
    exit 1
}
nft -f "${WORK}/gen2-merged.nft" || {
    echo "FAIL - applying the merged generation 2 sni table failed" >&2
    exit 1
}
# Live truth after the flip: gen2 owns DNAT, both marks steer.
# Marks compare NUMERICALLY per backend (`$((0x..))`): the kernel
# zero-pads `nft list` output (`0x01237b5b` for a rendered `0x1237b5b`),
# so a literal string match would false-fail on padding. Every branch
# dumps the applied file and the live table.
sni_mark_for() {
    grep "saddr $1 " <<<"$2" | sed -n 's/.*meta mark set \(0x[0-9a-fA-F]*\).*/\1/p' | head -n 1 || true
}
LIVE_SNI="$(nft list table ip dxp4800_sni 2>&1 || true)"
if ! grep -q "dnat to ${PROXY2_IP}:443" <<<"${LIVE_SNI}"; then
    echo "FAIL - DNAT did not flip to generation 2" >&2
    echo "--- merged file applied ---" >&2
    cat "${WORK}/gen2-merged.nft" >&2 || true
    echo "--- live table ---" >&2
    echo "${LIVE_SNI}" >&2
    exit 1
fi
GOT_MARK1="$(sni_mark_for "${GW1}" "${LIVE_SNI}")"
if [[ -z "${GOT_MARK1}" ]] || [[ "$(( GOT_MARK1 ))" -ne "${MARK1}" ]]; then
    echo "FAIL - old mark lost at the flip (held session would break; got '${GOT_MARK1:-<none>}')" >&2
    echo "--- merged file applied ---" >&2
    cat "${WORK}/gen2-merged.nft" >&2 || true
    echo "--- live table ---" >&2
    echo "${LIVE_SNI}" >&2
    exit 1
fi
GOT_MARK2="$(sni_mark_for "${GW2}" "${LIVE_SNI}")"
if [[ -z "${GOT_MARK2}" ]] || [[ "$(( GOT_MARK2 ))" -ne "${MARK2}" ]]; then
    echo "FAIL - new mark missing after the flip (got '${GOT_MARK2:-<none>}')" >&2
    echo "--- merged file applied ---" >&2
    cat "${WORK}/gen2-merged.nft" >&2 || true
    echo "--- live table ---" >&2
    echo "${LIVE_SNI}" >&2
    exit 1
fi
ok "live table merged: gen2 DNAT with both generations' marks"
mkdir -p "${WORK}/sock-${PROXY2_INST}"
ip netns exec sniproxy2 unshare -m bash -c \
    "mkdir -p /sock && mount --bind '${WORK}/sock-${PROXY2_INST}' /sock && exec haproxy -db -f '${CFG2}'" \
    >/dev/null 2>&1 &
HAPROXY_PIDS="${HAPROXY_PIDS} $!"
sleep 3
# Generation 2's host steering is ADDED beside generation 1's (what
# converge ensure installs for the new generation): the old rule+route
# must survive the whole drain, so this is strictly additive.
ip rule add fwmark "${MARK2_HEX}" table "${MARK2}" || {
    echo "FAIL - cannot install the generation 2 fwmark rule" >&2
    exit 1
}
ip route replace default via "${PROXY2_IP}" dev "${BR}" table "${MARK2}" || {
    echo "FAIL - cannot install the generation 2 return route" >&2
    exit 1
}
RULES2="$(ip rule show 2>/dev/null || true)"
ROUTES2="$(ip route show table "${MARK2}" 2>/dev/null || true)"
if grep -q "fwmark ${MARK2_HEX}.*lookup ${MARK2}" <<<"${RULES2}" \
    && grep -q "default via ${PROXY2_IP} dev ${BR}" <<<"${ROUTES2}"; then
    ok "generation 2 host steering installed and read back (table ${MARK2})"
else
    echo "FAIL - generation 2 host steering did not read back" >&2
    exit 1
fi
RULES_NOW="$(ip rule show 2>/dev/null || true)"
if grep -q "fwmark ${MARK1_HEX}.*lookup ${MARK1}" <<<"${RULES_NOW}"; then
    ok "old steering survives the flip (both generations steer the drain)"
else
    echo "FAIL - old steering lost at the flip (held session would break)" >&2
    exit 1
fi
ip netns exec sniproxy2 bash "${DIVERT_SH}" \
    --table "${MARK2}" --backend-ip "${GW2}" >/dev/null 2>&1 &
DIVERT_PIDS="${DIVERT_PIDS} $!"
sleep 2
POD2_RULES="$(ip netns exec sniproxy2 ip rule show 2>/dev/null || true)"
if ! grep -q "from ${GW2}.*lookup ${MARK2}" <<<"${POD2_RULES}"; then
    echo "FAIL - generation 2 pod divert did not read back" >&2
    exit 1
fi
POD2_ROUTES="$(ip netns exec sniproxy2 ip route show table "${MARK2}" 2>/dev/null || true)"
if ! grep -q "local" <<<"${POD2_ROUTES}"; then
    echo "FAIL - generation 2 pod local route did not read back" >&2
    exit 1
fi
ok "generation 2 pod divert installed and read back"
# New connections land on generation 2's backend.
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    sleep 1
    if grep -q "CONN dst=${GW2} peer=${LAN_CLIENT} proxied=-" "${WORK}/backend.log"; then
        ok "new connections serve from generation 2 after the flip"
    else
        bad "new connection did not land on generation 2"
    fi
else
    bad "connection failed right after the generation flip"
fi
# Release the held session: the old proxy must drain to zero. One
# zero is not proof (a sampling gap between close and reap also reads
# zero once), so the drain needs TWO consecutive zeros. Kill the actual
# python client: HOLD_PID is the `ip netns exec` wrapper, and killing
# only the wrapper would orphan the client with the session still held,
# so the child goes first by parent PID (no pattern risk), then the
# wrapper, then a pattern sweep as fallback; a survivor gets SIGKILL
# after a grace second.
HOLD_CHILD="$(pgrep -P "${HOLD_PID}" 2>/dev/null | head -n 1 || true)"
if [[ -n "${HOLD_CHILD}" ]]; then
    kill "${HOLD_CHILD}" 2>/dev/null || true
fi
kill "${HOLD_PID}" 2>/dev/null || true
sleep 1
if [[ -n "${HOLD_CHILD:-}" ]] && kill -0 "${HOLD_CHILD}" 2>/dev/null; then
    kill -9 "${HOLD_CHILD}" 2>/dev/null || true
fi
pkill -f "sni-dataplane-client.py.*--hold" 2>/dev/null || true
HOLD_PID=""
HOLD_CHILD=""
DRAINED=0
ZERO_STREAK=0
for _ in $(seq 1 20); do
    S1="$(python3 "${CLIENT_PY}" stats --socket "${WORK}/sock-${PROXY1_INST}/admin.sock" --server gw)"
    if [[ "${S1}" == "0" ]]; then
        ZERO_STREAK=$((ZERO_STREAK + 1))
        if [[ "${ZERO_STREAK}" -ge 2 ]]; then
            DRAINED=1
            break
        fi
    else
        ZERO_STREAK=0
    fi
    sleep 1
done
if [[ "${DRAINED}" == "1" ]]; then
    ok "old proxy drained to zero after session close (two consecutive reads)"
else
    bad "old proxy did not drain (scur=${S1})"
    echo "--- drain forensics: hold-client processes still alive ---" >&2
    pgrep -af "sni-dataplane-client" >&2 || echo "(none)" >&2
    echo "--- drain forensics: be_gw stat rows + session ages ---" >&2
    python3 "${STATDUMP_PY}" "${WORK}/sock-${PROXY1_INST}/admin.sock" >&2 || true
    echo "--- drain forensics: old proxy socket states (ESTABLISHED = client FIN never arrived; CLOSE_WAIT/LAST_ACK = close stuck server-side) ---" >&2
    ip netns exec sniproxy ss -tan >&2 || true
    echo "--- drain forensics: conntrack 443 entries (ESTABLISHED with an old FIN = FIN lost in path; TIME_WAIT = closed cleanly) ---" >&2
    grep -a "dport=443\|sport=443" /proc/net/nf_conntrack 2>/dev/null >&2 || echo "(no conntrack 443 entries)" >&2
fi
# Prune the stopped generation (production: stop_sni_proxy then
# prune_sni_return_to_current): the old pod goes down, its host
# steering is deleted, and the plain gen2 file is re-applied so the
# merged old mark lines leave live with the pod they steered to.
pkill -f "haproxy.*${PROXY1_INST}" 2>/dev/null || true
pkill -f "dxp4800-sni-divert.sh.*${MARK1} " 2>/dev/null || true
sleep 2
SS_OUT="$(ip netns exec sniproxy ss -tln 2>/dev/null || true)"
if grep -q ":443 " <<<"${SS_OUT}"; then
    bad "old proxy pod still listens after stop (prune would strand steering)"
else
    ok "old proxy pod stopped (nothing listens in its netns)"
fi
ip rule del fwmark "${MARK1_HEX}" table "${MARK1}" 2>/dev/null || true
ip route flush table "${MARK1}" 2>/dev/null || true
nft -f "${WORK}/gen2/nftables/dxp4800-sni.nft" || {
    echo "FAIL - plain generation 2 re-apply (prune) failed" >&2
    exit 1
}
LIVE_AFTER="$(nft list table ip dxp4800_sni 2>&1 || true)"
RULES_AFTER="$(ip rule show 2>/dev/null || true)"
if [[ -n "$(sni_mark_for "${GW1}" "${LIVE_AFTER}")" ]]; then
    bad "old mark lines linger after prune (stale steering)"
else
    ok "prune dropped the old mark lines from the live table"
fi
GOT_AFTER="$(sni_mark_for "${GW2}" "${LIVE_AFTER}")"
if [[ -n "${GOT_AFTER}" ]] && [[ "$(( GOT_AFTER ))" -eq "${MARK2}" ]]; then
    ok "current generation steering survives the prune"
else
    bad "prune removed the current generation's marks (got '${GOT_AFTER:-<none>}')"
fi
if grep -q "lookup ${MARK1}" <<<"${RULES_AFTER}"; then
    bad "old fwmark rule lingers after prune"
else
    ok "old host steering deleted (no rule references table ${MARK1})"
fi
# The current generation serves uninterrupted across the prune.
BEFORE="$(grep -c "CONN dst=${GW2}" "${WORK}/backend.log" || true)"
if ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" >/dev/null; then
    sleep 1
    AFTER="$(grep -c "CONN dst=${GW2}" "${WORK}/backend.log" || true)"
    if [[ "${AFTER}" -gt "${BEFORE}" ]]; then
        ok "generation 2 serves after the prune (old pod gone, new path live)"
    else
        bad "post-prune connection did not land on generation 2"
    fi
else
    bad "connection failed right after the prune"
fi

echo "sni-dataplane e2e: PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
