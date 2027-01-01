#!/usr/bin/env bash
# NAS-62 SNI data-plane end-to-end proof (real path, no simulation).
#
# Builds a throwaway netns topology on the host, renders a REAL SNI
# generation with the repo's own generator, applies the REAL rendered
# nft table, runs REAL HAProxy (distro package; the rendered config is
# byte-identical to production) plus a fixture TLS backend, and drives
# traffic through the path a client would take:
#   LAN client -> SNI 443 reachability with transparent real-IP read-back
#   (host fwmark policy route + pod source-scoped return route, both
#   read back),
#   bucket wildcard routing, WAN->lan-only deny, unknown-SNI deny,
#   no-SNI deny, PROXY-backend direct-connection deny, VIP path, and a
#   proxy/backend generation switch with proxy-side drain counting.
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
for tool in ip nft haproxy python3 openssl; do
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
    ip rule del fwmark 0x1 table 100 2>/dev/null || true
    ip route del default table 100 2>/dev/null || true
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
CFG1="$(echo "${WORK}"/gen1/haproxy/haproxy-*.cfg)"
haproxy -c -f "${CFG1}" || {
    echo "FAIL - rendered haproxy config does not parse" >&2
    exit 1
}
ok "generation 1 rendered (proxy ${PROXY1_IP}, instance ${PROXY1_INST}) and parses"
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
nft list table ip dxp4800_sni | grep -q "mark set" || {
    echo "FAIL - applied table lost the transparent return mark rule" >&2
    exit 1
}
ok "rendered sni nft table applied with the transparent mark rule"
# Host return steering (what converge ensure installs beside the table):
# marked backend egress routes into the proxy pod. nft `fwd` cannot do
# this (netdev-only on the target kernels), so the delivery lives here.
ip rule del fwmark 0x1 table 100 2>/dev/null || true
ip rule add fwmark 0x1 table 100 || {
    echo "FAIL - cannot install the host fwmark rule" >&2
    exit 1
}
ip route replace default via "${PROXY1_IP}" dev "${BR}" table 100 || {
    echo "FAIL - cannot install the host return route" >&2
    exit 1
}
ip rule show | grep -q "fwmark 0x1.*lookup 100" || {
    echo "FAIL - host fwmark rule did not read back" >&2
    exit 1
}
ip route show table 100 | grep -q "default via ${PROXY1_IP} dev ${BR}" || {
    echo "FAIL - host return route did not read back" >&2
    exit 1
}
ok "host fwmark rule + return route installed and read back"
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
nft add rule ip e2edbg fw meta mark 0x1 ip saddr "${GW1}" tcp sport 443 counter
nft add rule ip e2edbg fw meta mark 0x0 ip saddr "${GW1}" tcp sport 443 counter
ip netns exec sniproxy nft add table ip e2edbg
ip netns exec sniproxy nft add chain ip e2edbg pre '{ type filter hook prerouting priority -151; policy accept; }'
ip netns exec sniproxy nft add rule ip e2edbg pre meta mark 0x1 counter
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
    --backend-ip "${GW1}" >"${WORK}/divert1.log" 2>&1 &
DIVERT_PIDS="$!"
sleep 2
if ! ip netns exec sniproxy ip rule show 2>/dev/null | grep -q "from ${GW1}.*lookup 100"; then
    echo "FAIL - pod return rule did not read back" >&2
    echo "--- divert1.log ---" >&2
    cat "${WORK}/divert1.log" >&2 || true
    echo "--- pod rules/routes ---" >&2
    ip netns exec sniproxy ip rule show >&2 || true
    ip netns exec sniproxy ip route show table 100 >&2 || true
    exit 1
fi
if ! ip netns exec sniproxy ip route show table 100 2>/dev/null | grep -q "local"; then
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
    ip route show table 100 >&2 || true
    echo "--- who else touches marks (connmark restore would zero ours)? ---" >&2
    nft list ruleset 2>/dev/null | grep -in "connmark\|restore-mark\|mark set" | head -n 30 >&2 || true
    iptables -t mangle -S 2>/dev/null | head -n 20 >&2 || true
    echo "--- does a marked lookup actually use table 100? ---" >&2
    ip route get 192.168.200.10 mark 0x1 >&2 || true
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
# VIP path from the host (output chain).
if python3 "${CLIENT_PY}" connect --ip "${VIP}" --sni "${SNI_WAN}" \
    --ca "${WORK}/cert.pem" >/dev/null; then
    ok "internal VIP 443 reaches the proxy"
else
    bad "VIP 443 unreachable from the host"
fi

# ---- generation switch with proxy-side drain --------------------------
"${GEN_BIN}" --out "${WORK}/gen2" --backend-ip "${GW2}" \
    --backend-mode transparent --portal-ip "${PORTAL}" \
    --lan-name "${SNI_LAN}" --lan-ip "${LAN_IP}" --lan-cidr "${LAN_CIDR}" \
    --wan-name "${SNI_WAN}" --wildcard-suffix s3.sni-e2e.test >/dev/null
PROXY2_IP="$(python3 -c "import json;print(json.load(open('${WORK}/gen2/entry/sni-443.json'))['proxy_ip'])")"
PROXY2_INST="$(python3 -c "import json;print(json.load(open('${WORK}/gen2/entry/sni-443.json'))['proxy_instance'])")"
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
ip netns exec sniproxy2 ip addr add "${PROXY2_IP}/16" dev sniproxy20
ip netns exec sniproxy2 ip route add default via 10.89.0.1
ip netns exec snibackend ip addr add "${GW2}/16" dev snibackend0
# Hold one session open through generation 1.
ip netns exec snilan python3 "${CLIENT_PY}" connect --ip "${LAN_IP}" \
    --sni "${SNI_WAN}" --ca "${WORK}/cert.pem" --hold /hold >/dev/null 2>&1 &
HOLD_PID="$!"
sleep 4
S1="$(python3 "${CLIENT_PY}" stats --socket "${WORK}/sock-${PROXY1_INST}/admin.sock" --server gw)"
if [[ "${S1}" == "1" ]]; then
    ok "old proxy counts the held session (scur=1, proxy-side)"
else
    bad "old proxy did not count the held session (scur=${S1})"
fi
# Commit generation 2: nft flip + new proxy, old proxy keeps running.
nft -f "${WORK}/gen2/nftables/dxp4800-sni.nft" || {
    echo "FAIL - applying the generation 2 sni table failed" >&2
    exit 1
}
mkdir -p "${WORK}/sock-${PROXY2_INST}"
ip netns exec sniproxy2 unshare -m bash -c \
    "mkdir -p /sock && mount --bind '${WORK}/sock-${PROXY2_INST}' /sock && exec haproxy -db -f '${CFG2}'" \
    >/dev/null 2>&1 &
HAPROXY_PIDS="${HAPROXY_PIDS} $!"
sleep 3
# The return route converges to the new generation (what converge
# ensure's `replace` does): stale default-via-old-proxy must be gone.
ip route replace default via "${PROXY2_IP}" dev "${BR}" table 100 || {
    echo "FAIL - cannot converge the return route to generation 2" >&2
    exit 1
}
if ip route show table 100 | grep -q "default via ${PROXY2_IP} dev ${BR}"; then
    ok "return route converged to generation 2 (stale proxy IP gone)"
else
    echo "FAIL - return route still points at the old proxy IP" >&2
    exit 1
fi
ip netns exec sniproxy2 bash "${DIVERT_SH}" \
    --backend-ip "${GW2}" >/dev/null 2>&1 &
DIVERT_PIDS="${DIVERT_PIDS} $!"
sleep 2
ip netns exec sniproxy2 ip rule show 2>/dev/null | grep -q "from ${GW2}.*lookup 100" || {
    echo "FAIL - generation 2 pod divert did not read back" >&2
    exit 1
}
ip netns exec sniproxy2 ip route show table 100 2>/dev/null | grep -q "local" || {
    echo "FAIL - generation 2 pod local route did not read back" >&2
    exit 1
}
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
# Release the held session: the old proxy must drain to zero.
kill "${HOLD_PID}" 2>/dev/null || true
HOLD_PID=""
DRAINED=0
for _ in $(seq 1 15); do
    S1="$(python3 "${CLIENT_PY}" stats --socket "${WORK}/sock-${PROXY1_INST}/admin.sock" --server gw)"
    if [[ "${S1}" == "0" ]]; then
        DRAINED=1
        break
    fi
    sleep 1
done
if [[ "${DRAINED}" == "1" ]]; then
    ok "old proxy drained to zero after session close (no rollback needed)"
else
    bad "old proxy did not drain (scur=${S1})"
fi

echo "sni-dataplane e2e: PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
