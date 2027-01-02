#!/usr/bin/env bash
# Fixture test: early-config + site-generator against fake roots.
#
# Covers: happy-path population, degraded boot (no generation), last-good
# fallback, generator links (timers, boot-want, quadlets). No root, no VM.
# Exit nonzero on the first failure.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
EARLY="${REPO_ROOT}/builder/mkosi.skeleton/usr/libexec/dxp4800/early-config"
GENERATOR="${REPO_ROOT}/builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

SYS_PERSIST="${TMP}/system-persist"
PERSIST="${TMP}/persist"
RUN="${TMP}/run"
GATE_LOG="${PERSIST}/dxp4800-boot-gate.jsonl"
mkdir -p "${PERSIST}" "${RUN}"

export DXP4800_ALLOW_ENV=1
# JSON helper: the image path needs root-owned /usr; point at the built
# binary (cargo build runs before this fixture in the static gate).
DXP4800_JSON_BIN="${DXP4800_JSON_BIN:-${REPO_ROOT}/rust/target/debug/dxp4800-json}"
[[ -x "${DXP4800_JSON_BIN}" ]] \
    || { echo "early-config fixture: missing ${DXP4800_JSON_BIN} (cargo build -p dxp4800-tools)" >&2; exit 1; }
export DXP4800_JSON_BIN
export DXP4800_SYS_PERSIST="${SYS_PERSIST}" DXP4800_PERSIST="${PERSIST}"
export DXP4800_RUN_ROOT="${RUN}" DXP4800_GATE_LOG="${GATE_LOG}"
export DXP4800_HOSTNAME_BIN="${TMP}/fake-hostname"
export DXP4800_NOTIFY_DEFAULTS="${REPO_ROOT}/builder/mkosi.skeleton/usr/share/dxp4800/notify-defaults"
# Effective-zone target (alpha.14 §2): the fixture must NEVER touch the
# test host's /etc/localtime — every run pins a scratch link instead.
export DXP4800_ETC_LOCALTIME="${TMP}/etc-localtime"
printf '#!/usr/bin/env bash\necho "hostname $*" >> "%s/calls"\n' "${TMP}" > "${DXP4800_HOSTNAME_BIN}"
chmod +x "${DXP4800_HOSTNAME_BIN}"

fail() { echo "EARLY-CONFIG-FIXTURE FAIL: $*" >&2; exit 1; }

seed_generation() { # $1 = gen name
    local gen="${SYS_PERSIST}/$1"
    mkdir -p "${gen}"/{network,userdb,keys,gate,defaults,modprobe,timers,services,secrets,quadlets}
    printf '[Match]\nName=enp6s0\n' > "${gen}/network/10-site-enp6s0.network"
    printf 'nas102\n' > "${gen}/hostname"
    printf 'Asia/Tokyo\n' > "${gen}/timezone"
    printf '{"userName":"siteadmin","uid":1600}\n' > "${gen}/userdb/siteadmin.user"
    # UID alias for DropIn by-ID lookup (same content, numeric stem).
    printf '{"userName":"siteadmin","uid":1600}\n' > "${gen}/userdb/1600.user"
    printf 'ssh-ed25519 AAAA test\n' > "${gen}/keys/siteadmin"
    chmod 600 "${gen}/keys/siteadmin"
    printf 'POOLS="tank"\n' > "${gen}/gate/zfs-pools.conf"
    printf 'ZRAM_SIZE_MB=8192\n' > "${gen}/defaults/dxp4800-zram"
    printf 'options zfs zfs_arc_max=1\n' > "${gen}/modprobe/99-site-zfs.conf"
    printf '[Timer]\n' > "${gen}/timers/dxp4800-smart-collect.timer"
    : > "${gen}/services/dxp4800-smart-collect.boot-want"
    printf 'IMAGE=x\n' > "${gen}/services/dxp4800-smart-collect.env"
    printf 'REPORT_EMAIL_FROM=a@example.invalid\n' > "${gen}/secrets/notify-gmail.env"
    printf 'LINE_NOTIFY_ID=nid\n' > "${gen}/secrets/notify-line.env"
    chmod 600 "${gen}/secrets/notify-gmail.env" "${gen}/secrets/notify-line.env"
    printf '[Container]\n' > "${gen}/quadlets/dxp4800-app-iscsi.container"
    printf '{"yaml_sha":"aaa","fingerprint":"bbb"}\n' > "${gen}/generation.json"
    ln -sfn "$1" "${SYS_PERSIST}/current"
}

# 1. happy path
seed_generation gen-aaa
"${EARLY}" > "${TMP}/out1" 2>&1
grep -q "applied generation gen-aaa" "${TMP}/out1" || fail "happy: no applied note"
[[ "$(cat "${RUN}/systemd/network/10-site-enp6s0.network")" == "[Match]"* ]] || fail "happy: network"
grep -q "hostname nas102" "${TMP}/calls" || fail "happy: hostname not set"
# Timezone (alpha.14 §2): the declared zone is logged, and the effective
# /etc/localtime chain is aimed at it (repaired here: the scratch link
# starts missing).
grep -q "timezone Asia/Tokyo" "${TMP}/out1" || fail "happy: no timezone note"
cmp -s "${TMP}/etc-localtime" "/usr/share/zoneinfo/Asia/Tokyo" \
    || fail "happy: effective timezone bytes not Asia/Tokyo"
grep -q "fixed effective timezone to Asia/Tokyo" "${TMP}/out1" \
    || fail "happy: no effective repair note"
[[ -f "${RUN}/userdb/siteadmin.user" ]] || fail "happy: userdb"
[[ -f "${RUN}/userdb/1600.user" ]] || fail "happy: userdb uid alias"
[[ -d "${PERSIST}/homes/siteadmin" ]] || fail "happy: admin home"
[[ ! -e "${PERSIST}/homes/1600" ]] || fail "happy: numeric alias sprouted a stray home"
[[ "$(stat -c %a "${RUN}/dxp4800/keys/siteadmin")" == "600" ]] || fail "happy: keys mode"
grep -q 'POOLS="tank"' "${RUN}/dxp4800/zfs-pools.conf" || fail "happy: gate"
grep -q "ZRAM_SIZE_MB=8192" "${RUN}/dxp4800/dxp4800-zram" || fail "happy: zram"
[[ -f "${RUN}/modprobe.d/99-site-zfs.conf" ]] || fail "happy: modprobe"
grep -q "IMAGE=x" "${RUN}/dxp4800/services/dxp4800-smart-collect.env" || fail "happy: service env"
[[ "$(stat -c %a "${RUN}/dxp4800/secrets/notify-gmail.env")" == "600" ]] || fail "happy: gmail secret env mode"
[[ "$(stat -c %a "${RUN}/dxp4800/secrets/notify-line.env")" == "600" ]] || fail "happy: line secret env mode"
grep -q '"degraded": false' "${GATE_LOG}" || fail "happy: gate log flag"
grep -q '"generation": "gen-aaa"' "${GATE_LOG}" || fail "happy: gate log gen"
# Review2 item-6: the gate record is per-boot attributable (a boot_id-scoped
# consumer must match it to the live boot, never to a stale boot's record).
LIVE_BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
if [[ -n "${LIVE_BOOT_ID}" ]]; then
    grep -q "\"boot_id\": \"${LIVE_BOOT_ID}\"" "${GATE_LOG}" \
        || fail "happy: gate log lacks this boot's boot_id"
else
    grep -q '"boot_id": null' "${GATE_LOG}" || fail "happy: gate log lacks null boot_id"
fi

# 1b. converge promotion mode: materializes production /run from current
# while skipping boot-only PB-1 replay/unit queue (converge owns generator
# and daemon-reload; a synchronous daemon-reload from inside the converge
# service deadlocks boot-time convergence).
rm -rf "${RUN}"
mkdir -p "${RUN}"
: > "${TMP}/calls"
"${EARLY}" --materialize-production > "${TMP}/out1b" 2>&1 \
    || fail "promote-runtime: materialize-production failed"
grep -q "applied generation gen-aaa" "${TMP}/out1b" \
    || fail "promote-runtime: did not materialize production runtime"
grep -q "hostname nas102" "${TMP}/calls" \
    || fail "promote-runtime: did not apply runtime state"
[[ -f "${RUN}/dxp4800/secrets/notify-gmail.env" ]] \
    || fail "promote-runtime: secrets not materialized"
# Mode combinations are refused before any host mutation.
if "${EARLY}" --materialize-production --generation-dir "${SYS_PERSIST}/gen-aaa" > "${TMP}/out1b-bad" 2>&1; then
    fail "promote-runtime: combined mode must be refused"
fi
grep -q "cannot be combined" "${TMP}/out1b-bad" \
    || fail "promote-runtime: combined-mode refusal lacks reason"

# 2. generator links
NORMAL="${TMP}/normal"
export DXP4800_USR_LIB="${TMP}/usr-lib"
export DXP4800_CONTAINERS_DIR="${TMP}/containers"
mkdir -p "${DXP4800_USR_LIB}/systemd/system"
touch "${DXP4800_USR_LIB}/systemd/system/dxp4800-smart-collect.service"
"${GENERATOR}" "${NORMAL}" || fail "generator exit"
[[ -L "${NORMAL}/timers.target.wants/dxp4800-smart-collect.timer" ]] || fail "gen: timer want"
[[ -L "${NORMAL}/multi-user.target.wants/dxp4800-smart-collect.service" ]] || fail "gen: boot-want"
# Alpha.16: converge owns app startup; the generator stages the quadlet
# definition but must NOT auto-enable it via default.target.wants.
[[ ! -e "${NORMAL}/default.target.wants/dxp4800-app-iscsi.service" ]] || fail "gen: quadlet must not auto-start"
[[ -L "${TMP}/containers/dxp4800-app-iscsi.container" ]] || fail "gen: quadlet source"

# 2b. transition-time candidate override: converge replays/stages the new
# generation BEFORE flipping current (current flips only after entry probe
# success), so both scripts must honor the explicit candidate argument while
# current still points at the old generation.
cp -a "${SYS_PERSIST}/gen-aaa" "${SYS_PERSIST}/gen-cand"
printf 'candidate\n' > "${SYS_PERSIST}/gen-cand/hostname"
printf '[Timer]\nOnCalendar=*-*-* 03:15:00\n' > "${SYS_PERSIST}/gen-cand/timers/dxp4800-candidate.timer"
printf 'SENTINEL-PROD\n' > "${RUN}/dxp4800/services/dxp4800-smart-collect.env"
rm -rf "${NORMAL}" "${DXP4800_CONTAINERS_DIR}" "${TMP}/stage-cand"
mkdir -p "${NORMAL}" "${DXP4800_CONTAINERS_DIR}"
ln -sfn gen-aaa "${SYS_PERSIST}/current"
: > "${TMP}/calls"
# Fifth-review stage-only transition: --stage-dir materializes the
# candidate runtime under the candidate root and touches NOTHING on the
# production surface (/run, hostname, timezone, persist, gate).
if "${EARLY}" --generation-dir "${SYS_PERSIST}/gen-cand" > "${TMP}/out2b-fail" 2>&1; then
    fail "override: --generation-dir without --stage-dir must fail stage-only contract"
fi
grep -q "requires --stage-dir" "${TMP}/out2b-fail" \
    || fail "override: missing --stage-dir refusal lacks reason"
if ! "${EARLY}" --generation-dir "${SYS_PERSIST}/gen-cand" --stage-dir "${TMP}/stage-cand" > "${TMP}/out2b" 2>&1; then
    fail "override: stage-only early-config failed: $(cat "${TMP}/out2b")"
fi
grep -q "staged generation gen-cand" "${TMP}/out2b" \
    || fail "override: early-config did not stage the candidate generation"
grep -q "hostname candidate" "${TMP}/calls" \
    && fail "override: stage-only replay applied candidate hostname to the host"
grep -q "SENTINEL-PROD" "${RUN}/dxp4800/services/dxp4800-smart-collect.env" \
    || fail "override: stage-only replay overwrote production /run services env"
[[ ! -e "${RUN}/dxp4800/secrets/notify-gmail.env" || -f "${RUN}/dxp4800/secrets/notify-gmail.env" ]] \
    || fail "override: production /run secrets surface mutated"
[[ -f "${TMP}/stage-cand/systemd/network/10-site-enp6s0.network" ]] \
    || fail "override: candidate runtime network not staged"
grep -q "IMAGE=x" "${TMP}/stage-cand/dxp4800/services/dxp4800-smart-collect.env" \
    || fail "override: candidate runtime service env not staged"
[[ -f "${TMP}/stage-cand/dxp4800/secrets/notify-gmail.env" ]] \
    || fail "override: candidate runtime secret not staged"
[[ "$(readlink "${SYS_PERSIST}/current")" == "gen-aaa" ]] \
    || fail "override: stage-only early-config flipped current prematurely"
# Candidate-root generator pass stages only candidate quadlets: timer
# links keep the old generation's target until probes pass.
rm -rf "${TMP}/cand-root"
mkdir -p "${TMP}/cand-root/quadlets"
cp "${SYS_PERSIST}/gen-cand/quadlets/dxp4800-app-iscsi.container" "${TMP}/cand-root/quadlets/"
cp "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" "${TMP}/cand-root/quadlets/.keep"
ln -sfn "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" "${NORMAL}/dxp4800-smart-collect.timer"
"${GENERATOR}" "${NORMAL}" --generation-dir "${TMP}/cand-root" \
    || fail "override: candidate generator exit"
[[ "$(readlink "${NORMAL}/dxp4800-smart-collect.timer")" == "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" ]] \
    || fail "override: candidate staging overwrote production timer link before probe"
[[ "$(readlink "${SYS_PERSIST}/current")" == "gen-aaa" ]] \
    || fail "override: generator flipped current prematurely"

# 2b-net. network-only early materialization: converge needs the declared
# network live before probes/pulls, but only /run/systemd/network/10-site-*
# may change; hostname/timezone/current/runtime secrets stay untouched.
# Stale site network files are pruned so a failed candidate cannot leave
# an orphan declaration behind.
printf 'PROD-NET\n' > "${RUN}/systemd/network/10-site-prod.network"
printf 'SENTINEL-PROD\n' > "${RUN}/dxp4800/services/dxp4800-smart-collect.env"
: > "${TMP}/calls"
"${EARLY}" --generation-dir "${SYS_PERSIST}/gen-cand" --materialize-network > "${TMP}/out2b-net" 2>&1 \
    || fail "materialize-network: failed: $(cat "${TMP}/out2b-net")"
grep -q "materialized network generation gen-cand" "${TMP}/out2b-net" \
    || fail "materialize-network: missing materialized note"
[[ -f "${RUN}/systemd/network/10-site-enp6s0.network" ]] \
    || fail "materialize-network: declared network not written"
[[ ! -e "${RUN}/systemd/network/10-site-prod.network" ]] \
    || fail "materialize-network: stale site network not pruned"
grep -q "SENTINEL-PROD" "${RUN}/dxp4800/services/dxp4800-smart-collect.env" \
    || fail "materialize-network: production runtime sentinel mutated"
grep -q "hostname candidate" "${TMP}/calls" \
    && fail "materialize-network: candidate hostname applied to host"
[[ "$(readlink "${SYS_PERSIST}/current")" == "gen-aaa" ]] \
    || fail "materialize-network: current flipped prematurely"
if "${EARLY}" --materialize-network > "${TMP}/out2b-net-bad1" 2>&1; then
    fail "materialize-network: missing --generation-dir must be refused"
fi
grep -q "requires --generation-dir" "${TMP}/out2b-net-bad1" \
    || fail "materialize-network: missing-generation refusal lacks reason"
if "${EARLY}" --generation-dir "${SYS_PERSIST}/gen-cand" --stage-dir "${TMP}/stage-cand" \
    --materialize-network > "${TMP}/out2b-net-bad2" 2>&1; then
    fail "materialize-network: combining with --stage-dir must be refused"
fi
if "${EARLY}" --materialize-production --materialize-network > "${TMP}/out2b-net-bad3" 2>&1; then
    fail "materialize-network: combining with --materialize-production must be refused"
fi

# 2c. transition marker (daemon-reload during converge): a live marker
# resolves the candidate root (quadlets only) without overwriting the
# production timer surface and keeps stale old quadlet links staged; a
# stale/dead marker is ignored, resolves current, and prunes.
rm -rf "${NORMAL}" "${DXP4800_CONTAINERS_DIR}"
mkdir -p "${NORMAL}" "${DXP4800_CONTAINERS_DIR}" "${RUN}/dxp4800"
ln -sfn gen-aaa "${SYS_PERSIST}/current"
ln -sfn "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" "${NORMAL}/dxp4800-smart-collect.timer"
_marker="${RUN}/dxp4800/site-transition-generation"
_boot="$(tr -d '\r\n' < /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
_start="$(sed 's/^.*) //' "/proc/$$/stat" 2>/dev/null | awk '{print $20}')"
[[ -n "${_boot}" && -n "${_start}" ]] || fail "marker: proc metadata unavailable"
printf '%s %s %s %s\n' "${_boot}" "$$" "${_start}" "${TMP}/cand-root" > "${_marker}"
ln -sfn "/nonexistent/old.container" "${DXP4800_CONTAINERS_DIR}/dxp4800-app-oldstale.container"
"${GENERATOR}" "${NORMAL}" || fail "marker: generator exit"
[[ "$(readlink "${NORMAL}/dxp4800-smart-collect.timer")" == "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" ]] \
    || fail "marker: dead marker must not redirect generation resolution"
[[ -L "${DXP4800_CONTAINERS_DIR}/dxp4800-app-oldstale.container" ]] \
    || fail "marker: stale container link pruned during transition"
[[ "$(readlink "${SYS_PERSIST}/current")" == "gen-aaa" ]] \
    || fail "marker: transition resolution flipped current"
printf '%s %s %s %s\n' "${_boot}" "999999" "${_start}" "${TMP}/cand-root" > "${_marker}"
rm -rf "${DXP4800_CONTAINERS_DIR}"
mkdir -p "${DXP4800_CONTAINERS_DIR}"
ln -sfn "/nonexistent/old.container" "${DXP4800_CONTAINERS_DIR}/dxp4800-app-oldstale.container"
"${GENERATOR}" "${NORMAL}" || fail "marker-stale: generator exit"
[[ "$(readlink "${NORMAL}/dxp4800-smart-collect.timer")" == "${SYS_PERSIST}/gen-aaa/timers/dxp4800-smart-collect.timer" ]] \
    || fail "marker-stale: dead marker must not redirect generation resolution"
[[ ! -e "${DXP4800_CONTAINERS_DIR}/dxp4800-app-oldstale.container" && ! -L "${DXP4800_CONTAINERS_DIR}/dxp4800-app-oldstale.container" ]] \
    || fail "marker-stale: ignored marker must allow stale quadlet prune"
rm -f "${_marker}"

# 2d. SNI proxy quadlet -> systemd startup path (alpha.16.16: the .pod
# never reached the manager, so `systemctl start
# dxp4800-sni-proxy-*.service` failed with Unit not found while the
# member .containers looked staged). The REAL renderer emits the
# generation quadlets, the REAL generator stages them, and a fake
# systemctl models the post-daemon-reload manager: definition readback
# (`cat`) plus ordered start, pod first. A dropped .pod must fail loud
# at readback with no member start — never a half-started pod.
SNI_GEN_BIN="${REPO_ROOT}/rust/target/debug/examples/sni_dataplane_gen"
if [[ ! -x "${SNI_GEN_BIN}" ]]; then
    command -v cargo >/dev/null 2>&1 \
        || fail "sni-quadlet-path: sni_dataplane_gen missing and no cargo to build it"
    cargo build --locked --manifest-path "${REPO_ROOT}/rust/Cargo.toml" \
        -p dxp4800-site --example sni_dataplane_gen \
        > "${TMP}/cargo-sni-gen.log" 2>&1 \
        || fail "sni-quadlet-path: cannot build sni_dataplane_gen ($(tail -n 3 "${TMP}/cargo-sni-gen.log" 2>/dev/null))"
fi
[[ -x "${SNI_GEN_BIN}" ]] || fail "sni-quadlet-path: sni_dataplane_gen missing after build"
command -v python3 >/dev/null 2>&1 || fail "sni-quadlet-path: python3 missing"
rm -rf "${TMP}/sni-gen"
"${SNI_GEN_BIN}" --out "${TMP}/sni-gen" --backend-ip 10.89.1.42 \
    --backend-mode transparent --portal-ip 10.89.9.99 \
    --lan-name portal.sni-fixture.test --lan-ip 192.168.200.1 --lan-cidr 192.168.200.0/24 \
    --wan-name s3.sni-fixture.test --wildcard-suffix s3.sni-fixture.test \
    > "${TMP}/sni-gen-out.log" 2>&1 \
    || fail "sni-quadlet-path: real renderer failed ($(cat "${TMP}/sni-gen-out.log"))"
SNI_INST="$(python3 -c "import json;print(json.load(open('${TMP}/sni-gen/entry/sni-443.json'))['proxy_instance'])")"
SNI_IP="$(python3 -c "import json;print(json.load(open('${TMP}/sni-gen/entry/sni-443.json'))['proxy_ip'])")"
[[ -n "${SNI_INST}" && -n "${SNI_IP}" ]] || fail "sni-quadlet-path: no proxy identity rendered"
SNI_POD="dxp4800-sni-proxy-${SNI_INST}"
mkdir -p "${SYS_PERSIST}/gen-sni/quadlets"
cp "${TMP}/sni-gen/quadlets/"*.pod "${TMP}/sni-gen/quadlets/"*.container \
    "${SYS_PERSIST}/gen-sni/quadlets/" || fail "sni-quadlet-path: renderer emitted no pod set"
ln -sfn gen-sni "${SYS_PERSIST}/current"
SNI_NORMAL="${TMP}/sni-normal"
SNI_CONTAINERS="${TMP}/sni-containers"
rm -rf "${SNI_NORMAL}" "${SNI_CONTAINERS}"
mkdir -p "${SNI_NORMAL}" "${SNI_CONTAINERS}"
DXP4800_CONTAINERS_DIR="${SNI_CONTAINERS}" "${GENERATOR}" "${SNI_NORMAL}" \
    || fail "sni-quadlet-path: generator exit"
[[ -L "${SNI_CONTAINERS}/${SNI_POD}.pod" ]] \
    || fail "sni-quadlet-path: .pod never staged (alpha.16.16 Unit not found)"
[[ -L "${SNI_CONTAINERS}/${SNI_POD}-haproxy.container" ]] \
    || fail "sni-quadlet-path: haproxy member never staged"
[[ -L "${SNI_CONTAINERS}/${SNI_POD}-divert.container" ]] \
    || fail "sni-quadlet-path: divert member never staged (transparent backend)"
mkdir -p "${TMP}/fakebin"
cat > "${TMP}/fakebin/systemctl" <<STUBEOF
#!/usr/bin/env bash
CT="${SNI_CONTAINERS}"
RELOADED="${TMP}/sni-reloaded"
ORDER="${TMP}/sni-start-order"
case "\$1" in
    daemon-reload) : > "\$RELOADED"; exit 0 ;;
    cat)
        stem="\${2%.service}"
        if [[ -e "\$CT/\$stem.pod" || -e "\$CT/\$stem.container" ]]; then exit 0; fi
        echo "Unit \$2 could not be found." >&2; exit 1 ;;
    start)
        [[ -f "\$RELOADED" ]] || { echo "Unit \$2 not reloaded" >&2; exit 1; }
        stem="\${2%.service}"
        if [[ -e "\$CT/\$stem.pod" || -e "\$CT/\$stem.container" ]]; then echo "\$2" >> "\$ORDER"; exit 0; fi
        echo "Unit \$2 could not be found." >&2; exit 1 ;;
    is-active) grep -qx "\$2" "\$ORDER" 2>/dev/null && exit 0; echo inactive; exit 3 ;;
    *) exit 0 ;;
esac
STUBEOF
chmod +x "${TMP}/fakebin/systemctl"
FAKE_SYSTEMCTL="${TMP}/fakebin/systemctl"
: > "${TMP}/sni-start-order"
"${FAKE_SYSTEMCTL}" daemon-reload || fail "sni-quadlet-path: daemon-reload"
for unit in "${SNI_POD}.service" "${SNI_POD}-haproxy.service" "${SNI_POD}-divert.service"; do
    "${FAKE_SYSTEMCTL}" cat "${unit}" >/dev/null 2>&1 \
        || fail "sni-quadlet-path: ${unit} has no loaded definition after daemon-reload (missing quadlet?)"
    "${FAKE_SYSTEMCTL}" start "${unit}" \
        || fail "sni-quadlet-path: start ${unit} failed"
    "${FAKE_SYSTEMCTL}" is-active "${unit}" >/dev/null 2>&1 \
        || fail "sni-quadlet-path: ${unit} not active after start"
done
[[ "$(cat "${TMP}/sni-start-order")" == "$(printf '%s\n' "${SNI_POD}.service" "${SNI_POD}-haproxy.service" "${SNI_POD}-divert.service")" ]] \
    || fail "sni-quadlet-path: start order is not pod-first ($(paste -sd ' ' "${TMP}/sni-start-order"))"
# Fail-before cell: with the .pod link dropped (alpha.16.16 staging),
# the pod readback must fail loud and no member may start.
rm -f "${SNI_CONTAINERS}/${SNI_POD}.pod"
rm -f "${TMP}/sni-start-order"
if "${FAKE_SYSTEMCTL}" cat "${SNI_POD}.service" >/dev/null 2>&1; then
    fail "sni-quadlet-path: half-staged pod read as present (Unit not found not detected)"
fi
[[ ! -e "${TMP}/sni-start-order" ]] || fail "sni-quadlet-path: half-staged pod started members"
# Restore for the sections below (they reseed from gen-aaa).
ln -sfn gen-aaa "${SYS_PERSIST}/current"
rm -rf "${SYS_PERSIST}/gen-sni"

# 3. last-good fallback when current dangles
rm -f "${SYS_PERSIST}/current"
mkdir -p "${SYS_PERSIST}/gen-bbb"
# cp -a (not cp -r): defined metadata behavior across implementations.
cp -a "${SYS_PERSIST}/gen-aaa/." "${SYS_PERSIST}/gen-bbb/"
ln -sfn gen-bbb "${SYS_PERSIST}/last-good"
printf 'nas103\n' > "${SYS_PERSIST}/gen-bbb/hostname"
rm -rf "${RUN}"
mkdir -p "${RUN}/systemd/network" "${PERSIST}"
printf 'STALE\n' > "${RUN}/systemd/network/10-site-stale.network"
: > "${TMP}/calls"
"${EARLY}" > "${TMP}/out3" 2>&1
grep -q "applied generation gen-bbb" "${TMP}/out3" || fail "last-good: not applied"
grep -q "hostname nas103" "${TMP}/calls" || fail "last-good: hostname"
[[ ! -e "${RUN}/systemd/network/10-site-stale.network" ]] \
    || fail "last-good: stale site network not pruned on production replay"

# 4. degraded: no generation at all
rm -f "${SYS_PERSIST}/current" "${SYS_PERSIST}/last-good"
rm -rf "${SYS_PERSIST}/gen-aaa" "${SYS_PERSIST}/gen-bbb"
rm -rf "${RUN}"
mkdir -p "${RUN}"
: > "${TMP}/calls"
"${EARLY}" > "${TMP}/out4" 2>&1
[[ ! -s "${TMP}/calls" ]] || fail "degraded: hostname must not run"
grep -q '"degraded": true' "${GATE_LOG}" || fail "degraded: gate log flag"
[[ ! -e "${RUN}/systemd/network/10-site-enp6s0.network" ]] || fail "degraded: no network copy"
[[ -f "${RUN}/dxp4800/notify/config.json" && -f "${RUN}/dxp4800/notify/routing.json" && -f "${RUN}/dxp4800/notify/uid-sources.json" ]] \
    || fail "degraded: notify queue defaults not seeded"
grep -q '"default_channels":\["gmail","line"\]' "${RUN}/dxp4800/notify/routing.json" \
    || fail "degraded: notify default routing content"

# 5. degraded notify: no generation, but the notify envelope decrypts so
# gate-watch can still queue the degraded mail (PB-6). Best effort: no
# sops, no envelope, or a failed decrypt leaves no file and the boot
# stays degraded-but-healthy (exit 0 either way).
mkdir -p "${PERSIST}/user-persist/secrets" "${PERSIST}/deploy/tools/bin"
printf 'ENC[DUMMY]\n' > "${PERSIST}/user-persist/secrets/notify.sops.yaml"
# Single quotes are deliberate: this writes a stub script, so the stub's
# $SOPS_AGE_KEY_FILE must stay literal until the stub itself runs.
# shellcheck disable=SC2016
printf '#!/usr/bin/env bash\necho "SOPS_AGE_KEY_FILE=${SOPS_AGE_KEY_FILE:-unset}" >> "%s/calls"\ncat <<DOTENV_EOF\nREPORT_EMAIL_FROM=a@example.invalid\nDOTENV_EOF\n' \
    "${TMP}" > "${PERSIST}/deploy/tools/bin/sops"
chmod +x "${PERSIST}/deploy/tools/bin/sops"
rm -rf "${RUN}"
mkdir -p "${RUN}"
: > "${TMP}/calls"
"${EARLY}" > "${TMP}/out5" 2>&1
[[ -f "${RUN}/dxp4800/secrets/notify-gmail.env" ]] || fail "degraded-notify: gmail env not provisioned"
[[ "$(stat -c %a "${RUN}/dxp4800/secrets/notify-gmail.env")" == "600" ]] || fail "degraded-notify: gmail env not 0600"
grep -q "REPORT_EMAIL_FROM" "${RUN}/dxp4800/secrets/notify-gmail.env" || fail "degraded-notify: gmail env content"
[[ ! -e "${RUN}/dxp4800/secrets/notify.env" ]] || fail "degraded-notify: combined env must not exist"
# The degraded decrypt uses the same fixed operator-placed age key as the
# converger (alpha.14 §2) — not whatever the environment happens to carry.
grep -q "SOPS_AGE_KEY_FILE=${PERSIST}/user-persist/secrets/age-key.txt" "${TMP}/calls" \
    || fail "degraded-notify: fixed age key not passed"
# No decryptor at all: still a healthy degraded boot, just no notify env.
rm -f "${RUN}/dxp4800/secrets/notify-gmail.env" "${RUN}/dxp4800/secrets/notify-line.env" "${PERSIST}/deploy/tools/bin/sops"
PATH_SAVED="${PATH}"
PATH="/usr/bin:/bin"
"${EARLY}" > "${TMP}/out6" 2>&1 || fail "degraded-notify: boot must not fail without sops"
export PATH="${PATH_SAVED}"
[[ ! -e "${RUN}/dxp4800/secrets/notify-gmail.env" ]] || fail "degraded-notify: env must be absent without sops"

# 6. generator with no generation links nothing and exits 0
rm -rf "${NORMAL}"
"${GENERATOR}" "${NORMAL}" || fail "generator-empty exit"
[[ ! -e "${NORMAL}/timers.target.wants/dxp4800-smart-collect.timer" ]] || fail "gen-empty: no links"

# 7. hostile timezone never escapes zoneinfo (traversal refused, boot continues)
seed_generation gen-tz
printf '../../etc/evil\n' > "${SYS_PERSIST}/gen-tz/timezone"
rm -f "${TMP}/etc-localtime"
cp "/usr/share/zoneinfo/Etc/UTC" "${TMP}/etc-localtime"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out7" 2>&1 || fail "timezone-traversal: boot must not fail"
cmp -s "${TMP}/etc-localtime" "/usr/share/zoneinfo/Etc/UTC" \
    || fail "timezone-traversal: hostile bytes escaped"
grep -q "invalid timezone" "${TMP}/out7" || fail "timezone-traversal: no invalid note"

# 8. effective-zone repair (alpha.14 §2): a stale direct bake gets aimed
# at the declared zone when the fs allows; a read-only fs gets a loud
# note instead of a silent skew.
seed_generation gen-eff
rm -f "${TMP}/etc-localtime"
cp "/usr/share/zoneinfo/Etc/UTC" "${TMP}/etc-localtime"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out8" 2>&1 || fail "effective-tz: boot must not fail"
cmp -s "${TMP}/etc-localtime" "/usr/share/zoneinfo/Asia/Tokyo" \
    || fail "effective-tz: stale bytes not repaired"
grep -q "fixed effective timezone to Asia/Tokyo" "${TMP}/out8" \
    || fail "effective-tz: no repair note"
# Read-only parent: the repair fails and the skew is loud, never silent.
# (Unprivileged only: root bypasses directory perms, so the read-only
# shape cannot be simulated as root — production slots are read-only
# mounts, which no uid can write through.)
if [[ "$(id -u)" -ne 0 ]]; then
    mkdir -p "${TMP}/rodir"
    cp "/usr/share/zoneinfo/Etc/UTC" "${TMP}/rodir/localtime"
    chmod 444 "${TMP}/rodir/localtime"
    chmod 555 "${TMP}/rodir"
    export DXP4800_ETC_LOCALTIME="${TMP}/rodir/localtime"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out8b" 2>&1 || fail "effective-tz-ro: boot must not fail"
    cmp -s "${TMP}/rodir/localtime" "/usr/share/zoneinfo/Etc/UTC" \
        || fail "effective-tz-ro: read-only bytes must stay untouched"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out8b" \
        || fail "effective-tz-ro: no loud skew note"
    chmod 755 "${TMP}/rodir"
    chmod 644 "${TMP}/rodir/localtime" || true
    export DXP4800_ETC_LOCALTIME="${TMP}/etc-localtime"
fi

# 9. ro-flag self-heal (item-1, 2026-12-12 review): a cleared btrfs ro
# flag (power cut inside a converge/early-config toggle window) is
# re-asserted on the next boot even when the zone is already correct —
# the already path heals too. Stub btrfs/mount/findmnt shadow any real
# binaries via PATH; the flag state lives in a file the stub serves.
# (findmnt is stubbed because the item-3 mount-ro verification must see
# the healed ro mount, not the fixture host's rw root.)
seed_generation gen-heal
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
mkdir -p "${TMP}/stubbin"
printf 'ro=false\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount" "${TMP}/stubbin/findmnt"
# Independent-detector agreement (review 7, item-5): from here on the
# findmnt stub claims a btrfs root, so the /proc/mounts fallback reads
# a matching stub table (ALLOW_ENV-gated hook) — the way two live
# detectors would agree. A stub-vs-host mismatch must never read as a
# lying detector. The table models a healthy slot (ro /) so the
# already-ro path (review 9, item-4: flag true also needs a ro /)
# stays quiet here; the rw cell has its own case 26 below.
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
PATH_SAVED="${PATH}"
export PATH="${TMP}/stubbin:${PATH}"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out9" 2>&1 || fail "ro-heal: boot must not fail"
grep -q "effective timezone already Asia/Tokyo" "${TMP}/out9" \
    || fail "ro-heal: expected the already-correct path"
grep -q "slot ro flag restored (toggle healed)" "${TMP}/out9" \
    || fail "ro-heal: no heal note on the already path"
grep -q "property set -ts / ro true" "${TMP}/stub-calls" \
    || fail "ro-heal: ro flag never re-asserted"
[[ "$(cat "${TMP}/btrfs-flag")" == "ro=true" ]] \
    || fail "ro-heal: flag still cleared after heal"
# Flag already true: no heal, no rewrite, boot stays quiet.
printf 'ro=true\n' > "${TMP}/btrfs-flag"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out9b" 2>&1 || fail "ro-heal-quiet: boot must not fail"
grep -q "toggle healed" "${TMP}/out9b" \
    && fail "ro-heal-quiet: must not heal when the flag already reads true"
grep -q "property set" "${TMP}/stub-calls" \
    && fail "ro-heal-quiet: must not touch the ro flag when already true"
# 10. heal failure (item-3, 2026-12-12 review): a failed re-assert is a
# FAILED line plus a degraded gate record (gate-visible) — never a fake
# "restored". The set stub fails so the flag stays cleared; the mount
# and findmnt stubs still report success/ro.
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then exit 3; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
printf 'ro=false\n' > "${TMP}/btrfs-flag"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out10" 2>&1 || fail "ro-heal-fail: boot must not fail"
grep -q "FAILED to restore slot ro flag" "${TMP}/out10" \
    || fail "ro-heal-fail: no FAILED note"
grep -q "slot ro flag restored" "${TMP}/out10" \
    && fail "ro-heal-fail: must not print a fake restored note"
[[ "$(cat "${TMP}/btrfs-flag")" == "ro=false" ]] \
    || fail "ro-heal-fail: stub must keep the flag cleared"
# Capture-then-grep (never `tail ... | grep -q`: grep -q quitting early
# kills the producer with SIGPIPE — SC2337).
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "ro-heal-fail: gate log must stay degraded-visible"
grep -q 'restore FAILED' <<< "${_last_gate}" \
    || fail "ro-heal-fail: gate reason must name the restore failure"
grep -q '"generation": "gen-heal"' <<< "${_last_gate}" \
    || fail "ro-heal-fail: degraded record keeps the applied generation"
# 11. remount,rw single failure (review 9, minor-6; review 11,
# minor-5 single-cell): ONLY the rw step fails (rc 1) while the ro
# restore succeeds — the cell names the rw rc alone, never a
# combined rw+ro failure.
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"remount,rw"* ]]; then echo "mount: /: target is busy" >&2; exit 1; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/mount" "${TMP}/stubbin/btrfs"
printf 'ro=false\n' > "${TMP}/btrfs-flag"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out11" 2>&1 || fail "ro-heal-remount: boot must not fail"
grep -q "FAILED to restore slot ro flag" "${TMP}/out11" \
    || fail "ro-heal-remount: no FAILED note"
grep -q "rw_rc=1" "${TMP}/out11" \
    || fail "ro-heal-remount: FAILED must name the remount rc"
grep -q "ro_rc=0" "${TMP}/out11" \
    || fail "ro-heal-remount: single cell must let the ro restore succeed"
grep -q "slot ro flag restored" "${TMP}/out11" \
    && fail "ro-heal-remount: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "ro-heal-remount: gate log must stay degraded-visible"
# 12. unreadable flag is UNKNOWN and leans loud (review 5): the get
# stub fails, so the flag state is unprovable — FAILED serial plus
# degraded gate, never a silent skip.
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then exit 5; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out12" 2>&1 || fail "ro-heal-unknown: boot must not fail"
grep -q "FAILED to read slot ro flag" "${TMP}/out12" \
    || fail "ro-heal-unknown: no FAILED note"
grep -q "slot ro flag restored" "${TMP}/out12" \
    && fail "ro-heal-unknown: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "ro-heal-unknown: gate log must stay degraded-visible"
# 13. regular file with correct bytes still repairs (review 5, item-3):
# the v257 display needs the real chain (symlink + target), so a
# byte-correct regular file is drift, not "already".
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
rm -f "${TMP}/etc-localtime"
cp "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
[[ -L "${TMP}/etc-localtime" ]] && fail "ro-heal-regular: setup must be a regular file"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out13" 2>&1 || fail "ro-heal-regular: boot must not fail"
grep -q "effective timezone already" "${TMP}/out13" \
    && fail "ro-heal-regular: regular file must not count as already-correct"
grep -q "fixed effective timezone to Asia/Tokyo" "${TMP}/out13" \
    || fail "ro-heal-regular: no repair note"
[[ -L "${TMP}/etc-localtime" ]] \
    || fail "ro-heal-regular: hook must be a symlink after repair"
cmp -s "${TMP}/etc-localtime" "/usr/share/zoneinfo/Asia/Tokyo" \
    || fail "ro-heal-regular: repaired bytes must match"
# 14. heal runs with no generation at all (review 5, item-2): the flag
# is independent of generation presence — a cleared flag heals even
# when there is nothing to apply. The degraded boot stays healthy
# (exit 0) and carries the heal note.
rm -f "${SYS_PERSIST}/current" "${SYS_PERSIST}/last-good"
printf 'ro=false\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out14" 2>&1 || fail "ro-heal-nogen: boot must not fail"
grep -q "slot ro flag restored (toggle healed)" "${TMP}/out14" \
    || fail "ro-heal-nogen: heal must run with no generation"
[[ "$(cat "${TMP}/btrfs-flag")" == "ro=true" ]] \
    || fail "ro-heal-nogen: flag still cleared after heal"

# 15. directory at the link path (review 6, item-5): ln -sfn succeeds
# by nesting inside the directory (rc 0) while the effective path
# stays a directory — the read-back must refuse it (FAILED serial +
# degraded gate), never "fixed".
seed_generation gen-dir
rm -f "${TMP}/etc-localtime"
mkdir -p "${TMP}/etc-localtime"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out15" 2>&1 || fail "tz-dir: boot must not fail"
[[ -d "${TMP}/etc-localtime" && ! -L "${TMP}/etc-localtime" ]] \
    || fail "tz-dir: directory form must be untouched"
# Review 9, minor-6: no nested link may pollute the directory (plain
# ln -sfn used to succeed by nesting inside it with rc 0).
[[ ! -e "${TMP}/etc-localtime/Tokyo" ]] \
    || fail "tz-dir: nested link created inside the directory"
grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out15" \
    || fail "tz-dir: no FAILED note"
grep -q "fixed effective timezone to Asia/Tokyo" "${TMP}/out15" \
    && fail "tz-dir: must not print a fake fixed note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "tz-dir: gate log must stay degraded-visible"
grep -q 'FAILED to fix effective timezone' <<< "${_last_gate}" \
    || fail "tz-dir: gate reason must name the repair failure"
rm -rf "${TMP}/etc-localtime"

# 16. garbage flag answer is unknown and leans loud (review 6,
# item-2): only an exact ro=true counts as already-ro. The get stub
# answers garbage with rc 0, so the heal path must not claim quiet —
# FAILED serial plus degraded gate, never a silent skip.
seed_generation gen-garbage
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then echo "ro=maybe"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out16" 2>&1 || fail "ro-garbage: boot must not fail"
grep -q "FAILED to read slot ro flag (unexpected answer" "${TMP}/out16" \
    || fail "ro-garbage: no FAILED note for garbage answer"
grep -q "slot ro flag restored" "${TMP}/out16" \
    && fail "ro-garbage: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "ro-garbage: gate log must stay degraded-visible"

# 17. invalid timezone is gate-visible (review 6, item-3): the serial
# alone used to be the only trace while the final record claimed a
# clean applied generation.
seed_generation gen-badtz
printf '../../etc/evil\n' > "${SYS_PERSIST}/gen-badtz/timezone"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out17" 2>&1 || fail "tz-invalid: boot must not fail"
grep -q "invalid timezone" "${TMP}/out17" \
    || fail "tz-invalid: no invalid note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "tz-invalid: gate log must stay degraded-visible"
grep -q 'invalid timezone' <<< "${_last_gate}" \
    || fail "tz-invalid: gate reason must name the invalid zone"
grep -q '"generation": "gen-badtz"' <<< "${_last_gate}" \
    || fail "tz-invalid: degraded record keeps the applied generation"

# 18. undetectable root filesystem is unknown and leans loud (review 6,
# item-2): both findmnt and the /proc/mounts fallback blind. The
# fixture blinds both via PATH stubs (findmnt fails, awk answers
# empty); the flag state is then unprovable — FAILED serial plus
# degraded gate, never a silent skip.
seed_generation gen-unknown
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
# Blind BOTH detectors: the findmnt stub fails AND the stub mounts
# table carries no / entry (empty file) — flag state unprovable.
printf '' > "${TMP}/proc-mounts-empty"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts-empty"
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
exit 1
STUBEOF
cat > "${TMP}/stubbin/awk" <<STUBEOF
#!/usr/bin/env bash
echo "awk \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt" "${TMP}/stubbin/awk"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out18" 2>&1 || fail "root-unknown: boot must not fail"
grep -q "FAILED to detect root filesystem" "${TMP}/out18" \
    || fail "root-unknown: no FAILED note"
grep -q "slot ro flag restored" "${TMP}/out18" \
    && fail "root-unknown: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "root-unknown: gate log must stay degraded-visible"
rm -f "${TMP}/stubbin/awk"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
# The stub PATH stays up for the remaining cases (19 brings its own
# shadow PATH; 20-22 reuse these stubs).
export PATH="${TMP}/stubbin:${PATH_SAVED}"
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"
export PATH="${PATH_SAVED}"

# 19. btrfs tool missing on a btrfs root is UNKNOWN and leans loud
# (review 7, item-2): without the tool the flag state is unprovable
# — FAILED serial plus degraded gate, never a silent skip. The tool
# axis joins the failure-mode table. Simulated with a shadow PATH
# holding every binary except btrfs (production: tool absent).
seed_generation gen-notool
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
mkdir -p "${TMP}/nobin" "${TMP}/nostub"
for _d in /usr/bin /bin; do
    for _f in "${_d}"/*; do
        _b="$(basename "${_f}")"
        [[ "${_b}" == btrfs* ]] && continue
        [[ -e "${TMP}/nobin/${_b}" ]] && continue
        ln -sfn "${_f}" "${TMP}/nobin/${_b}" 2>/dev/null || true
    done
done
cp "${TMP}/stubbin/findmnt" "${TMP}/nostub/findmnt"
cp "${TMP}/stubbin/mount" "${TMP}/nostub/mount"
chmod +x "${TMP}/nostub/"*
export PATH="${TMP}/nostub:${TMP}/nobin"
command -v btrfs >/dev/null 2>&1 && fail "no-btrfs-tool: simulation leaks a btrfs tool"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out19" 2>&1 || fail "no-btrfs-tool: boot must not fail"
grep -q "btrfs tool missing" "${TMP}/out19" \
    || fail "no-btrfs-tool: no FAILED note for the missing tool"
grep -q "slot ro flag restored" "${TMP}/out19" \
    && fail "no-btrfs-tool: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "no-btrfs-tool: gate log must stay degraded-visible"
grep -q 'btrfs tool missing' <<< "${_last_gate}" \
    || fail "no-btrfs-tool: gate reason must name the missing tool"
# Cases 20-22 reuse the findmnt/btrfs/mount stubs.
export PATH="${TMP}/stubbin:${PATH_SAVED}"

# 20. a missing generation timezone record is corruption, not "nothing
# to do" (review 7, item-2): the converger always writes it, so its
# absence is gate-visible degraded, never a silent non-degraded record
# over a possibly stale effective zone. The link stays untouched.
seed_generation gen-notz
rm -f "${SYS_PERSIST}/gen-notz/timezone"
rm -f "${TMP}/etc-localtime"
cp "/usr/share/zoneinfo/Etc/UTC" "${TMP}/etc-localtime"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out20" 2>&1 || fail "tz-missing: boot must not fail"
cmp -s "${TMP}/etc-localtime" "/usr/share/zoneinfo/Etc/UTC" \
    || fail "tz-missing: link must stay untouched"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "tz-missing: gate log must stay degraded-visible"
grep -q 'timezone record missing' <<< "${_last_gate}" \
    || fail "tz-missing: gate reason must name the missing record"
grep -q '"generation": "gen-notz"' <<< "${_last_gate}" \
    || fail "tz-missing: degraded record keeps the applied generation"

# 21-22. topmount umount residual / unverifiable are loud (review 7,
# items 2+4): a leftover rw topmount keeps the slot writable, and an
# unreadable mounts table proves nothing — both fail loud with a
# degraded gate, never a noted warning or a silent skip. Reached via
# the real /etc/localtime path with stubbed mount/btrfs/findmnt, so
# they run only unprivileged (root would rewrite the host clock
# through the direct path first) and only when the host zone is not
# already the declared one (else there is no drift to repair).
if [[ "$(id -u)" -eq 0 ]]; then
    echo "topmount-umount cases: skipped (needs an unprivileged runner)"
elif [[ "$(readlink /etc/localtime 2>/dev/null || true)" == *Asia/Tokyo* ]]; then
    echo "topmount-umount cases: skipped (host already on the declared zone)"
else
    seed_generation gen-topumount
    printf 'root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n' > "${TMP}/top-cmdline"
    export DXP4800_CMDLINE="${TMP}/top-cmdline"
    export DXP4800_ETC_LOCALTIME="/etc/localtime"
    cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then exit 0; fi
exit 0
STUBEOF
    cat > "${TMP}/stubbin/umount" <<STUBEOF
#!/usr/bin/env bash
echo "umount \$*" >> "${TMP}/stub-calls"
exit 1
STUBEOF
    chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/umount"
    # 21. residual: findmnt still lists the mountpoint after
    # retry + lazy — loud.
    cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"SOURCE"* ]]; then echo "/dev/vda2"; exit 0; fi
if [[ "\$*" == *"TARGET"* ]]; then echo "/dev/vda2"; exit 0; fi
exit 1
STUBEOF
    chmod +x "${TMP}/stubbin/findmnt"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out21" 2>&1 || fail "topmount-residual: boot must not fail"
    grep -q "FAILED tzswap umount (residual" "${TMP}/out21" \
        || fail "topmount-residual: no loud residual note"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out21" \
        || fail "topmount-residual: repair must read FAILED"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "topmount-residual: gate log must stay degraded-visible"
    # 22. unverifiable: findmnt blind AND the mounts table unreadable
    # (a nonexistent path here, so every awk errors the same way) —
    # loud, never "gone". A wherever-it-fails table proves nothing.
    cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"SOURCE"* ]]; then echo "/dev/vda2"; exit 0; fi
exit 1
STUBEOF
    chmod +x "${TMP}/stubbin/findmnt"
    export DXP4800_PROC_MOUNTS="${TMP}/mounts-nonexistent"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out22" 2>&1 || fail "topmount-unverifiable: boot must not fail"
    grep -q "UNVERIFIABLE" "${TMP}/out22" \
        || fail "topmount-unverifiable: no loud unverifiable note"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out22" \
        || fail "topmount-unverifiable: repair must read FAILED"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "topmount-unverifiable: gate log must stay degraded-visible"
    export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
    export DXP4800_ETC_LOCALTIME="${TMP}/etc-localtime"
    unset DXP4800_CMDLINE
fi

# 23. disagreeing detectors are unknown, never a confident answer over
# a lie (review 7, item-5): findmnt claims btrfs while the stub mounts
# table says overlay — the heal block refuses (FAILED + degraded),
# never a quiet skip or a fake restore.
seed_generation gen-disagree
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf '/dev/vda2 / overlay rw,relatime 0 0\n' > "${TMP}/proc-mounts-lie"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts-lie"
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out23" 2>&1 || fail "detector-disagree: boot must not fail"
grep -q "FAILED to detect root filesystem" "${TMP}/out23" \
    || fail "detector-disagree: no FAILED note for the disagreement"
grep -q "slot ro flag restored" "${TMP}/out23" \
    && fail "detector-disagree: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "detector-disagree: gate log must stay degraded-visible"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"

# 24. invalid zone + failed flag heal compose in ONE degraded record
# (review 8, item-4): the flag heal runs first, the TZ reason second —
# the heal never masks the TZ reason. A single record carries both.
seed_generation gen-composed
printf '../../etc/evil\n' > "${SYS_PERSIST}/gen-composed/timezone"
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf 'ro=false\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then exit 3; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out24" 2>&1 || fail "tz-heal-composed: boot must not fail"
grep -q "invalid timezone" "${TMP}/out24" \
    || fail "tz-heal-composed: no invalid note"
grep -q "FAILED to restore slot ro flag" "${TMP}/out24" \
    || fail "tz-heal-composed: no heal FAILED note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "tz-heal-composed: gate log must stay degraded-visible"
grep -q 'invalid timezone' <<< "${_last_gate}" \
    || fail "tz-heal-composed: gate reason must name the invalid zone"
grep -q 'restore FAILED' <<< "${_last_gate}" \
    || fail "tz-heal-composed: gate reason must keep the heal failure (no masking)"
grep -q '"generation": "gen-composed"' <<< "${_last_gate}" \
    || fail "tz-heal-composed: degraded record keeps the applied generation"

# 25. lone non-btrfs detector with the other blind is unknown
# (review 8, item-5): findmnt says ext4 while the mounts table is
# unreadable — an unreadable table proves nothing, so the answer is
# unknown (FAILED + degraded), never a quiet non-btrfs skip over an
# unchecked flag.
seed_generation gen-loneother
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
export DXP4800_PROC_MOUNTS="${TMP}/mounts-nonexistent"
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "ext4"; else echo "rw,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out25" 2>&1 || fail "lone-other: boot must not fail"
grep -q "FAILED to detect root filesystem" "${TMP}/out25" \
    || fail "lone-other: no FAILED note for the lone-other unknown"
grep -q "slot ro flag restored" "${TMP}/out25" \
    && fail "lone-other: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "lone-other: gate log must stay degraded-visible"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
# Restore the btrfs-agreeing findmnt stub for any later runs.
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"

# 26. flag ro=true but / mounted rw (review 9, item-4): a lost
# remount,ro (EBUSY in an earlier heal, or a hand remount) leaves /
# writable under a true flag — FAILED serial + degraded gate, never
# a quiet already-ro. Both detectors report rw here.
seed_generation gen-flagtrue-mountrw
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf 'ro=true\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "rw,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/findmnt"
printf '/dev/vda2 / btrfs rw,relatime 0 0\n' > "${TMP}/proc-mounts"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out26" 2>&1 || fail "flagtrue-mountrw: boot must not fail"
grep -q "FAILED / mounted \[rw,relatime\] under a ro=true flag" "${TMP}/out26" \
    || fail "flagtrue-mountrw: no FAILED note for the writable / mount"
grep -q "slot ro flag restored" "${TMP}/out26" \
    && fail "flagtrue-mountrw: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "flagtrue-mountrw: gate log must stay degraded-visible"
grep -q 'remount,ro lost' <<< "${_last_gate}" \
    || fail "flagtrue-mountrw: gate reason must name the lost remount"

# 27. remount,ro single failure (review 9, minor-6): the heal's
# rw/set steps succeed but the ro restore fails alone (EBUSY rc 32)
# — FAILED names the ro rc plus the still-rw mount, with a degraded
# gate, never "restored". The findmnt stub answers rw for OPTIONS
# (faithful: a failed remount,ro leaves / writable) while still
# reporting a btrfs root.
printf 'ro=false\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"remount,ro"* ]]; then echo "mount: /: target is busy" >&2; exit 32; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out27" 2>&1 || fail "ro-heal-ro-rc: boot must not fail"
grep -q "FAILED to restore slot ro flag" "${TMP}/out27" \
    || fail "ro-heal-ro-rc: no FAILED note"
grep -q "ro_rc=32" "${TMP}/out27" \
    || fail "ro-heal-ro-rc: FAILED must name the remount,ro rc"
grep -q "opts=\[rw,relatime\]" "${TMP}/out27" \
    || fail "ro-heal-ro-rc: FAILED must show the still-writable mount"
grep -q "slot ro flag restored" "${TMP}/out27" \
    && fail "ro-heal-ro-rc: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "ro-heal-ro-rc: gate log must stay degraded-visible"
# Restore the healthy-slot stubs for any later runs.
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/mount" "${TMP}/stubbin/findmnt"
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"

# 28. mount-options detectors disagree on the already path (review
# 10, item-3): findmnt says rw while the mounts table says ro —
# unknown, never a quiet already-ro over a possibly writable /.
# FAILED serial + degraded gate.
seed_generation gen-optsdis
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf 'ro=true\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"OPTIONS"* ]]; then echo "rw,relatime"; exit 0; fi
echo "ro,relatime"
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/findmnt"
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out28" 2>&1 || fail "opts-disagree: boot must not fail"
grep -q "mount detectors disagree" "${TMP}/out28" \
    || fail "opts-disagree: no FAILED note for the disagreeing detectors"
grep -q "slot ro flag restored" "${TMP}/out28" \
    && fail "opts-disagree: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "opts-disagree: gate log must stay degraded-visible"

# 30. heal-verify mount-options disagree (review 10, item-3): the
# rw/set/ro steps all succeed but findmnt says ro while the table
# says rw — the verify is unknown, never a verified ro. FAILED
# names the disagreement, with a degraded gate.
printf 'ro=false\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"OPTIONS"* ]]; then echo "ro,relatime"; exit 0; fi
echo "ro,relatime"
exit 0
STUBEOF
printf '/dev/vda2 / btrfs rw,relatime 0 0\n' > "${TMP}/proc-mounts"
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount" "${TMP}/stubbin/findmnt"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out30" 2>&1 || fail "heal-verify-disagree: boot must not fail"
grep -q "FAILED to restore slot ro flag" "${TMP}/out30" \
    || fail "heal-verify-disagree: no FAILED note"
grep -q "detectors-disagree" "${TMP}/out30" \
    || fail "heal-verify-disagree: FAILED must name the detector disagreement"
grep -q "slot ro flag restored" "${TMP}/out30" \
    && fail "heal-verify-disagree: must not print a fake restored note"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "heal-verify-disagree: gate log must stay degraded-visible"
# Restore the healthy-slot stubs for any later runs.
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/findmnt"
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"

# 29. root-device detectors disagree (review 10, item-4): findmnt
# SOURCE names another btrfs device while the table names this one
# — the wrong disk's same-named slot must never be rewritten.
# Same reachability gate as 21/22 (real /etc/localtime path).
if [[ "$(id -u)" -eq 0 ]]; then
    echo "source-disagree: skipped (needs an unprivileged runner)"
elif [[ "$(readlink /etc/localtime 2>/dev/null || true)" == *Asia/Tokyo* ]]; then
    echo "source-disagree: skipped (host already on the declared zone)"
else
    seed_generation gen-srcdis
    printf 'root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n' > "${TMP}/src-cmdline"
    export DXP4800_CMDLINE="${TMP}/src-cmdline"
    export DXP4800_ETC_LOCALTIME="/etc/localtime"
    cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then exit 0; fi
exit 0
STUBEOF
    cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"SOURCE"* ]]; then echo "/dev/vdb9"; exit 0; fi
if [[ "\$*" == *"TARGET"* ]]; then echo ""; exit 1; fi
echo "ro,relatime"
exit 0
STUBEOF
    cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
    cat > "${TMP}/stubbin/umount" <<STUBEOF
#!/usr/bin/env bash
echo "umount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
    chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/findmnt" "${TMP}/stubbin/mount" "${TMP}/stubbin/umount"
    printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out29" 2>&1 || fail "source-disagree: boot must not fail"
    grep -q "root device detectors disagree" "${TMP}/out29" \
        || fail "source-disagree: no FAILED note for the disagreeing devices"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out29" \
        || fail "source-disagree: repair must read FAILED"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "source-disagree: gate log must stay degraded-visible"
    export DXP4800_ETC_LOCALTIME="${TMP}/etc-localtime"
    unset DXP4800_CMDLINE
fi

# 31. agreeing detectors mount with ONE device (review 11, item-2):
# both detectors naming /dev/vda2 used to concatenate into
# /dev/vda2/dev/vda2 and break every topmount TZ repair. Reached via
# the real /etc/localtime path: the mount stub asserts the single
# device (fails loudly on a doubled dev) and fakes the slot tree so
# the rewrite proceeds to the live-link verify.
# 32. empty mounts table at umount is UNVERIFIABLE (review 11,
# item-4): "mp not listed" proves nothing over an empty table (a
# failed umount over it used to read as "gone").
if [[ "$(id -u)" -eq 0 ]]; then
    echo "agree-dev + empty-table-umount: skipped (needs an unprivileged runner)"
elif [[ "$(readlink /etc/localtime 2>/dev/null || true)" == *Asia/Tokyo* ]]; then
    echo "agree-dev + empty-table-umount: skipped (host already on the declared zone)"
else
    seed_generation gen-agreedev
    printf 'root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n' > "${TMP}/agree-cmdline"
    export DXP4800_CMDLINE="${TMP}/agree-cmdline"
    export DXP4800_ETC_LOCALTIME="/etc/localtime"
    cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then printf 'ro=true\n'; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then exit 0; fi
exit 0
STUBEOF
    cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
if [[ "\$3" != "/dev/vda2" ]]; then echo "agree-dev stub: doubled device [\$3]" >&2; exit 1; fi
mkdir -p "\$4/@slot-a/etc"
exit 0
STUBEOF
    cat > "${TMP}/stubbin/umount" <<STUBEOF
#!/usr/bin/env bash
echo "umount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
    cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; exit 0; fi
if [[ "\$*" == *"SOURCE"* ]]; then echo "/dev/vda2"; exit 0; fi
exit 1
STUBEOF
    chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount" "${TMP}/stubbin/umount" "${TMP}/stubbin/findmnt"
    printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
    export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out31" 2>&1 || fail "agree-dev: boot must not fail"
    grep -q "dev=/dev/vda2 slot=@slot-a" "${TMP}/out31" \
        || fail "agree-dev: no single-device topmount attempt"
    grep -q "topmount failed" "${TMP}/out31" \
        && fail "agree-dev: topmount must not fail on the agree path"
    grep -q "mount -o subvolid=5 /dev/vda2 " "${TMP}/stub-calls" \
        || fail "agree-dev: mount never called with the single device"
    grep -q "vda2/dev" "${TMP}/stub-calls" \
        && fail "agree-dev: device got concatenated again"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out31" \
        || fail "agree-dev: fake-mount repair must still read FAILED (live link untouched)"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "agree-dev: gate log must stay degraded-visible"
    # 32. same reachability, but the mounts table is empty (readable,
    # zero entries): the umount proof is UNVERIFIABLE, never "gone".
    printf '' > "${TMP}/proc-mounts-empty2"
    export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts-empty2"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out32" 2>&1 || fail "empty-table-umount: boot must not fail"
    grep -q "UNVERIFIABLE" "${TMP}/out32" \
        || fail "empty-table-umount: no loud unverifiable note over the empty table"
    grep -q "mounts table empty" "${TMP}/out32" \
        || fail "empty-table-umount: note must name the empty table"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out32" \
        || fail "empty-table-umount: repair must read FAILED"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "empty-table-umount: gate log must stay degraded-visible"
    # 33. same reachability, but the mounts table has entries and no /
    # root (review 12, item-5: garbage single line, truncated read):
    # "mp not listed" proves nothing over it — UNVERIFIABLE loud.
    printf 'garbage line without a root entry here\n' > "${TMP}/proc-mounts-noroot"
    export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts-noroot"
    : > "${TMP}/stub-calls"
    rm -rf "${RUN}"
    mkdir -p "${RUN}"
    "${EARLY}" > "${TMP}/out33" 2>&1 || fail "noroot-table-umount: boot must not fail"
    grep -q "UNVERIFIABLE" "${TMP}/out33" \
        || fail "noroot-table-umount: no loud unverifiable note over the root-less table"
    grep -q "no / entry" "${TMP}/out33" \
        || fail "noroot-table-umount: note must name the missing root entry"
    grep -q "FAILED to fix effective timezone Asia/Tokyo" "${TMP}/out33" \
        || fail "noroot-table-umount: repair must read FAILED"
    _last_gate="$(tail -n 1 "${GATE_LOG}")"
    grep -q '"degraded": true' <<< "${_last_gate}" \
        || fail "noroot-table-umount: gate log must stay degraded-visible"
    export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
    export DXP4800_ETC_LOCALTIME="${TMP}/etc-localtime"
    unset DXP4800_CMDLINE
fi

# 34. limping OS mirror (alpha.15 item-1): a single-lung boot applies
# the generation fine (flag ro, zone correct), yet the root btrfs
# misses a member — the gate record must read degraded (so gate-watch
# mails the degraded story), naming the single-lung mirror, while the
# applied generation is kept. The mount's `degraded` OPTION is not the
# signal (the cmdline always carries it); only the missing line is.
seed_generation gen-limp
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf 'ro=true\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "filesystem show" ]]; then cat "${TMP}/btrfs-show"; exit 0; fi
exit 0
STUBEOF
cat > "${TMP}/stubbin/mount" <<STUBEOF
#!/usr/bin/env bash
echo "mount \$*" >> "${TMP}/stub-calls"
exit 0
STUBEOF
cat > "${TMP}/stubbin/findmnt" <<STUBEOF
#!/usr/bin/env bash
echo "findmnt \$*" >> "${TMP}/stub-calls"
if [[ "\$*" == *"FSTYPE"* ]]; then echo "btrfs"; else echo "ro,relatime"; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs" "${TMP}/stubbin/mount" "${TMP}/stubbin/findmnt"
printf '/dev/vda2 / btrfs ro,relatime 0 0\n' > "${TMP}/proc-mounts"
export DXP4800_PROC_MOUNTS="${TMP}/proc-mounts"
export PATH="${TMP}/stubbin:${PATH}"
cat > "${TMP}/btrfs-show" <<SHOWEOF
Label: 'dxp4800-root'  uuid: 11111111-2222-3333-4444-555555555555
        Total devices 2 FS bytes used 1.00GiB
        devid    1 size 5.00GiB used 2.00GiB path /dev/vda2
        *** Some devices missing
SHOWEOF
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out34" 2>&1 || fail "mirror-limping: boot must not fail"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "mirror-limping: limping mirror must record degraded"
grep -q 'single-lung' <<< "${_last_gate}" \
    || fail "mirror-limping: gate reason must name the single-lung mirror"
grep -q '"generation": "gen-limp"' <<< "${_last_gate}" \
    || fail "mirror-limping: degraded record keeps the applied generation"

# 34b. limping mirror, current btrfs-progs row format (alpha.15 item-1):
# the QEMU single-lung boot prints NO `Some devices missing` banner —
# the lost member is a `path MISSING` device row. The probe must match
# the shipped reality, not just the old banner.
cat > "${TMP}/btrfs-show" <<SHOWEOF
Label: 'dxp4800-root'  uuid: 11111111-2222-3333-4444-555555555555
        Total devices 2 FS bytes used 1.97GiB
        devid    1 size 5.50GiB used 4.26GiB path /dev/vda2
        devid    2 size 0 used 0 path  MISSING
SHOWEOF
seed_generation gen-limprow
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out34b" 2>&1 || fail "mirror-limping-row: boot must not fail"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "mirror-limping-row: MISSING row must record degraded"
grep -q 'single-lung' <<< "${_last_gate}" \
    || fail "mirror-limping-row: gate reason must name the single-lung mirror"
grep -q '"generation": "gen-limprow"' <<< "${_last_gate}" \
    || fail "mirror-limping-row: degraded record keeps the applied generation"

# 35. unreadable mirror state leans loud (alpha.15 item-1): `btrfs
# filesystem show` failing on a btrfs root is UNKNOWN, never a quiet
# non-degraded over an unchecked mirror.
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "filesystem show" ]]; then echo "ERROR: cannot open /dev/vda2" >&2; exit 3; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
seed_generation gen-limpshow
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out35" 2>&1 || fail "mirror-unreadable: boot must not fail"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": true' <<< "${_last_gate}" \
    || fail "mirror-unreadable: unknown mirror state must record degraded"
grep -q 'state unknown' <<< "${_last_gate}" \
    || fail "mirror-unreadable: gate reason must name the unknown state"
grep -q '"generation": "gen-limpshow"' <<< "${_last_gate}" \
    || fail "mirror-unreadable: degraded record keeps the applied generation"

# 36. healthy mirror stays quiet (alpha.15 item-1): both members
# present, no missing line — a fully assembled mirror must NOT record
# degraded (the probe proves the pass, not just the absence of fail).
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "filesystem show" ]]; then cat "${TMP}/btrfs-show"; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
cat > "${TMP}/btrfs-show" <<SHOWEOF
Label: 'dxp4800-root'  uuid: 11111111-2222-3333-4444-555555555555
        Total devices 2 FS bytes used 1.00GiB
        devid    1 size 5.00GiB used 2.00GiB path /dev/vda2
        devid    2 size 5.00GiB used 2.00GiB path /dev/vdb2
SHOWEOF
seed_generation gen-full
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out36" 2>&1 || fail "mirror-healthy: boot must not fail"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": false' <<< "${_last_gate}" \
    || fail "mirror-healthy: assembled mirror must not record degraded"
grep -q '"generation": "gen-full"' <<< "${_last_gate}" \
    || fail "mirror-healthy: record keeps the applied generation"

# 37. persist invisibility (alpha.15 item-7): user-persist and
# system-persist left world-readable are clamped to 0700 on boot —
# the age key and generation secrets must be invisible to general
# users (the admin works through root). A clamp failure would stay
# degraded-visible; here the clamp succeeds so the record stays clean.
seed_generation gen-perms
rm -f "${TMP}/etc-localtime"
ln -sfn "/usr/share/zoneinfo/Asia/Tokyo" "${TMP}/etc-localtime"
printf 'ro=true\n' > "${TMP}/btrfs-flag"
cat > "${TMP}/stubbin/btrfs" <<STUBEOF
#!/usr/bin/env bash
echo "btrfs \$*" >> "${TMP}/stub-calls"
if [[ "\$1 \$2" == "property get" ]]; then cat "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "property set" ]]; then printf 'ro=true\n' > "${TMP}/btrfs-flag"; exit 0; fi
if [[ "\$1 \$2" == "filesystem show" ]]; then cat "${TMP}/btrfs-show"; exit 0; fi
exit 0
STUBEOF
chmod +x "${TMP}/stubbin/btrfs"
cat > "${TMP}/btrfs-show" <<SHOWEOF
Label: 'dxp4800-root'  uuid: 11111111-2222-3333-4444-555555555555
        Total devices 2 FS bytes used 1.00GiB
        devid    1 size 5.00GiB used 2.00GiB path /dev/vda2
        devid    2 size 5.00GiB used 2.00GiB path /dev/vdb2
SHOWEOF
mkdir -p "${PERSIST}/user-persist"
chmod 755 "${SYS_PERSIST}" "${PERSIST}/user-persist"
: > "${TMP}/stub-calls"
rm -rf "${RUN}"
mkdir -p "${RUN}"
"${EARLY}" > "${TMP}/out37" 2>&1 || fail "persist-perms: boot must not fail"
[[ "$(stat -c %a "${SYS_PERSIST}")" == "700" ]] \
    || fail "persist-perms: system-persist not clamped to 0700"
[[ "$(stat -c %a "${PERSIST}/user-persist")" == "700" ]] \
    || fail "persist-perms: user-persist not clamped to 0700"
_last_gate="$(tail -n 1 "${GATE_LOG}")"
grep -q '"degraded": false' <<< "${_last_gate}" \
    || fail "persist-perms: successful clamp must stay non-degraded"

echo "early-config fixture: ALL OK"
