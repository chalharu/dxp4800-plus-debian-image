#!/usr/bin/env bash
# Pebble E2E for the lego ACME issuance flow (review-3, CI-only).
#
# Proves the real issuance path end to end inside a throwaway pod
# (no published ports — the challtestsrv management API is
# unauthenticated, so the pod stays fully isolated):
#   declaration params (dxp4800-lego.app.yaml names, exactly the set
#     generate would render) -> entrypoint (dxp4800-lego, --dns exec
#     plus test-only DXP4800_ overrides) -> Pebble ACME (DNS-01 via
#     challtestsrv) -> per-app bundle -> OpenLDAP restart serving the
#     leaf -> LDAPS presented-certificate read-back match.
# lego itself is never invoked directly here: every issuance goes
# through the image entrypoint (the production code path).
#
# Network note: pod containers share one netns, so pod-localhost
# (127.0.0.1) reaches every service from inside the pod — but NOT
# from the host. All HTTP readiness/API calls therefore go through
# the e2e-tools sidecar (lego image, known to carry curl) via
# `podman exec`, never from the host.
#
# Test-only surface (never reachable from site.yaml — generate renders
# Environment= lines only from declared params; the preflight asserts
# the declaration carries none of these names):
#   DXP4800_LEGO_DNS=exec, DXP4800_LEGO_ACME_SERVER (Pebble /dir),
#   DXP4800_LEGO_CA_CERT (minica bundle, exported as
#   LEGO_CA_CERTIFICATES), DXP4800_LEGO_RESOLVERS (challtestsrv),
#   DXP4800_LEGO_DNS_SKIP_PROPAGATION=1 (mock DNS has no NS/SOA apex,
#   so client pre-checks stay off; CA-side validation is the real
#   gate, proven via dns-request-history),
#   DXP4800_LEGO_FORCE_RENEW (renewal-equivalence trigger),
#   EXEC_PATH (lego exec provider), E2E_* (this script).
#
# Phases (fail loud, never silent):
#   PN wrong TXT -> issuance dies loud, no bundle is distributed.
#   P2  good issuance -> bundle exists (0640 1736), SAN exact triple,
#       P-384, valid; Pebble DNS history proves validation ran.
#   P3  LDAP serves the leaf -> presented fingerprint == issued leaf,
#       chain verifies, minica absent from the image store, restart
#       keeps serving the same leaf.
#   P4  ARI observation (non-forced run + debug log): record whether
#       the renewalInfo endpoint was consulted and what it said.
#   P5  forced renewal -> serial changes, read-backs green, LDAP
#       restart presents the new leaf.
# CNAME cell: _acme-challenge.ldap.<zone> is answered with a CNAME to
# a delegation target and the TXT is placed at the target (mirrors the
# production CNAME-delegation token shape); all three names validate
# in ONE issuance.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
IMG_DIR="${REPO_ROOT}/tools/tool-images"

# shellcheck disable=SC1091
source "${SCRIPT_DIR}/images.pin"

BUILDER="${BUILDER:-podman}"
if ! command -v "${BUILDER}" >/dev/null 2>&1; then
    echo "error: podman is required (CI installs it; host builds are unsupported)" >&2
    exit 1
fi

# Production triple under test (the exact production SAN set).
PRIMARY_FQDN="nas102.chalharu.top"
SHORT_HOST="nas102"
DNS_ZONE="chalharu.top"
SVC="ldap"
ACME_EMAIL="e2e@example.invalid"
REALM="CHALHARU.TOP"
SUFFIX="dc=chalharu,dc=top"
LDAP_PASS="Pebble-E2E-LDAP-9"
CNAME_NAME="_acme-challenge.ldap.chalharu.top"
CNAME_TARGET="txt-delegated.chalharu.top"

PEBBLE_DIR_URL="https://127.0.0.1:14000/dir"
PEBBLE_MGMT_URL="https://127.0.0.1:15000"
CHALL_API="http://127.0.0.1:8055"
RESOLVER="127.0.0.1:8053"

log() { printf 'pebble-e2e: %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

WORK=""
POD=""
cleanup() {
    if [[ -n "${POD}" ]]; then
        "${BUILDER}" pod rm -f "${POD}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${WORK}" && -d "${WORK}" ]]; then
        rm -rf "${WORK}"
    fi
}
trap cleanup EXIT

wait_file() { # $1 = file, $2 = timeout secs
    local f="$1" t="${2:-300}" i=0
    while [[ ! -s "${f}" ]]; do
        if (( i >= t )); then
            return 1
        fi
        i=$((i + 1))
        sleep 1
    done
}

wait_url() { # $1 = url (pod-local), $2 = timeout secs
    # NOTE: the host cannot reach pod-localhost; all HTTP goes through
    # the e2e-tools sidecar (pod netns) via podman exec.
    local u="$1" t="${2:-60}" i=0
    while ! pod_exec curl -sS -k -m 5 -o /dev/null "${u}" >/dev/null 2>&1; do
        if (( i >= t )); then
            return 1
        fi
        i=$((i + 1))
        sleep 1
    done
}

wait_log() { # $1 = container, $2 = needle, $3 = timeout secs
    local c="$1" n="$2" t="${3:-180}" i=0 out=""
    while true; do
        out="$("${BUILDER}" logs "${c}" 2>&1 || true)"
        if grep -qF "${n}" <<<"${out}"; then
            return 0
        fi
        if (( i >= t )); then
            printf '%s\n' "${out}" >&2
            return 1
        fi
        i=$((i + 1))
        sleep 1
    done
}

serial_of() { openssl x509 -in "$1" -noout -serial | cut -d= -f2; }
fp_of() { openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//'; }
pod_exec() { "${BUILDER}" exec e2e-tools "$@"; }
pod_curl() { pod_exec curl -sS -m 10 "$@"; }
leaf_dns() { # $1 = cert -> sorted DNS names, one per line
    openssl x509 -in "$1" -noout -text 2>/dev/null | tr ',' '\n' | grep -o 'DNS:[A-Za-z0-9_.-]*' | sort -u
}

# --- P0: preflight -------------------------------------------------------
log "preflight: pins + declaration linkage"
[[ -n "${PEBBLE_IMAGE:-}" && -n "${CHALLTESTSRV_IMAGE:-}" ]] \
    || die "images.pin did not load (PEBBLE_IMAGE/CHALLTESTSRV_IMAGE)"
# The E2E consumes digest refs only (never :latest tags).
case "${PEBBLE_IMAGE}@${CHALLTESTSRV_IMAGE}" in
    *"@sha256:"*) : ;;
    *) die "pebble images must be digest-pinned (got ${PEBBLE_IMAGE} / ${CHALLTESTSRV_IMAGE})" ;;
esac
# The declaration must carry no test-only knob: what generate renders
# (declared params) can never enable the test path. This is the
# "cannot be injected from site.yaml" gate at E2E level (the converge
# negative cells prove the same at validation level).
DECL="${IMG_DIR}/dxp4800-lego.app.yaml"
for bad in DXP4800_ EXEC_PATH LEGO_CA minica pebble challtestsrv 14000 8053 8055 127.0.0.1; do
    if grep -qF "${bad}" "${DECL}"; then
        die "declaration leaks a test-only knob (${bad}); test path must stay CI-only"
    fi
done
log "preflight: declaration carries no test knob"
# minica must parse (fail closed on a corrupted trust anchor).
openssl x509 -in "${SCRIPT_DIR}/pebble-minica-ca.pem" -noout -subject >/dev/null \
    || die "minica bundle does not parse"
# minica must be absent from everything shipped (images + services).
if grep -rli 'minica' "${IMG_DIR}" "${REPO_ROOT}/site-services" "${REPO_ROOT}/builder" 2>/dev/null; then
    die "minica present outside tools/pebble (must stay CI-only)"
fi
log "preflight: minica parses and is CI-only"
# Declaration linkage: the E2E exports exactly the declared param
# names (what generate would render), nothing test-only.
DECLARED="$(python3 -c "import yaml; print(' '.join(e['name'] for e in yaml.safe_load(open('${DECL}'))['params']))")"
[[ "${DECLARED}" == *"primary_fqdn"* && "${DECLARED}" == *"services"* ]] \
    || die "cannot read declared params from ${DECL}"
log "preflight: declared params: ${DECLARED}"

# --- images ---------------------------------------------------------------
log "building localhost/dxp4800-{lego,ldap,heimdal}:1"
"${BUILDER}" build --format docker -t localhost/dxp4800-lego:1 \
    -f "${IMG_DIR}/dxp4800-lego.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "lego image build failed"
"${BUILDER}" build --format docker -t localhost/dxp4800-ldap:1 \
    -f "${IMG_DIR}/dxp4800-ldap.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "ldap image build failed"
"${BUILDER}" build --format docker -t localhost/dxp4800-heimdal:1 \
    -f "${IMG_DIR}/dxp4800-heimdal.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "heimdal image build failed (kstash only)"
# Declaration linkage: the built image proves the pinned version.
LEGO_VER="$("${BUILDER}" run --rm --entrypoint lego localhost/dxp4800-lego:1 --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
DECL_VER="$(grep -E '^version: ' "${DECL}" | head -n 1 | sed 's/^version: //; s/-p[0-9]*$//')"
[[ "${LEGO_VER}" == "${DECL_VER}" ]] \
    || die "built lego ${LEGO_VER} != declared ${DECL_VER} (declaration -> execution mismatch)"
log "lego image matches its declaration (lego ${LEGO_VER})"

# --- pod -------------------------------------------------------------------
WORK="$(mktemp -d)"
chmod 777 "${WORK}"
mkdir -p "${WORK}/legostate" "${WORK}/nlegostate" "${WORK}/out" "${WORK}/nout" \
    "${WORK}/ldapstate" "${WORK}/castate" "${WORK}/heimdalstate"
chmod 777 "${WORK}/legostate" "${WORK}/nlegostate" "${WORK}/out" "${WORK}/nout" \
    "${WORK}/ldapstate" "${WORK}/castate" "${WORK}/heimdalstate"
printf 'LEGO_EMAIL=%s\n' "${ACME_EMAIL}" >"${WORK}/lego.env"
chown 1736:1736 "${WORK}/lego.env" || die "chown lego.env failed (run with sudo, like the build script)"
chmod 600 "${WORK}/lego.env"
printf 'LDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s-reader\n' "${LDAP_PASS}" "${LDAP_PASS}" >"${WORK}/ldap.env"
chown 1734:1734 "${WORK}/ldap.env" || die "chown ldap.env failed"
chmod 600 "${WORK}/ldap.env"
cp -f "${SCRIPT_DIR}/exec-dns.sh" "${WORK}/exec-dns.sh"
chmod 755 "${WORK}/exec-dns.sh"

POD="$("${BUILDER}" pod create \
    --add-host "${PRIMARY_FQDN}:127.0.0.1" \
    --add-host "ldap.${PRIMARY_FQDN}:127.0.0.1" \
    --add-host "ldap.${DNS_ZONE}:127.0.0.1" 2>&1)" \
    || die "pod create failed (${POD})"
log "pod created: ${POD} (no published ports: isolated)"
# In-pod curl sidecar: the host cannot reach pod-localhost, so every
# HTTP readiness/API call goes through this container (lego image is
# known to carry curl). Started before any service.
"${BUILDER}" run -d --pod "${POD}" --name "e2e-tools" --entrypoint sleep \
    localhost/dxp4800-lego:1 infinity >/dev/null \
    || die "tools sidecar failed to start"
pod_exec true || die "tools sidecar not exec-able"
log "tools sidecar up (in-pod curl)"

"${BUILDER}" run -d --pod "${POD}" --name "e2e-challtestsrv" \
    "${CHALLTESTSRV_IMAGE}" >/dev/null \
    || die "challtestsrv failed to start"
wait_url "${CHALL_API}/" 60 || {
    "${BUILDER}" logs e2e-challtestsrv 2>&1 | tail -30 >&2 || true
    "${BUILDER}" ps --pod 2>&1 | tail -8 >&2 || true
    die "challtestsrv management API did not answer"
}
log "challtestsrv up (DNS :8053, mgmt :8055, pod-local only)"

"${BUILDER}" run -d --pod "${POD}" --name "e2e-pebble" \
    -e PEBBLE_VA_NOSLEEP=1 \
    "${PEBBLE_IMAGE}" \
    -config=test/config/pebble-config.json -strict=false "-dnsserver=${RESOLVER}" >/dev/null \
    || die "pebble failed to start"
wait_url "${PEBBLE_DIR_URL}" 60 || {
    "${BUILDER}" logs e2e-pebble 2>&1 | tail -30 >&2 || true
    "${BUILDER}" ps --pod 2>&1 | tail -8 >&2 || true
    die "pebble ACME directory did not answer (test config path changed?)"
}
log "pebble up (ACME :14000, -strict false, VA_NOSLEEP, no VA_ALWAYS_VALID)"

# CNAME cell: the ldap failover challenge name is delegated.
pod_curl -X POST --data "{\"host\":\"${CNAME_NAME}\", \"target\": \"${CNAME_TARGET}\"}" \
    "${CHALL_API}/set-cname" >/dev/null \
    || die "set-cname failed (CNAME cell cannot be staged)"
log "CNAME staged: ${CNAME_NAME} -> ${CNAME_TARGET}"

LEGO_BASE_ENV=(
    -e "primary_fqdn=${PRIMARY_FQDN}" -e "short_host=${SHORT_HOST}" -e "dns_zone=${DNS_ZONE}"
    -e "services=${SVC}" -e "acme_email=${ACME_EMAIL}"
    -e "acme_server=https://acme-v02.api.letsencrypt.org/directory"
    -e "DXP4800_LEGO_DNS=exec"
    -e "DXP4800_LEGO_ACME_SERVER=${PEBBLE_DIR_URL}"
    -e "DXP4800_LEGO_CA_CERT=/ci-minica/pebble-minica-ca.pem"
    -e "DXP4800_LEGO_RESOLVERS=${RESOLVER}"
    -e "EXEC_PATH=/ci-exec/exec-dns.sh"
    -e "DXP4800_LEGO_DNS_SKIP_PROPAGATION=1"
    -e "E2E_CNAME_FROM=${CNAME_NAME}"
    -e "E2E_CNAME_TARGET=${CNAME_TARGET}"
)

# --- PN: wrong-TXT negative --------------------------------------------------
log "PN: wrong TXT must fail loud with no bundle"
if "${BUILDER}" run --rm --pod "${POD}" \
    --cap-drop ALL \
    -v "${WORK}/nlegostate:/var/lib/lego" \
    -v "${WORK}/nout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "E2E_CORRUPT=1" \
    localhost/dxp4800-lego:1 >/dev/null 2>"${WORK}/neg.log"; then
    die "PN: issuance with a wrong TXT SUCCEEDED (must fail loud)"
fi
[[ ! -s "${WORK}/nout/${SVC}/cert.pem" ]] \
    || die "PN: a bundle was distributed despite validation failure"
log "PN proven: loud failure, no bundle"

# --- P2: good issuance ---------------------------------------------------------
log "P2: issuing via the entrypoint (declaration params + exec)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "lego container failed to start"
if ! wait_file "${WORK}/out/${SVC}/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego 2>&1 | tail -20 >&2 || true
    die "P2: no bundle after 300s (entrypoint log above)"
fi
sleep 3
for f in cert.pem key.pem chain.pem; do
    [[ -s "${WORK}/out/${SVC}/${f}" ]] || die "P2: out/${SVC}/${f} missing"
done
OWNER="$(stat -c '%u:%g:%a' "${WORK}/out/${SVC}/key.pem")"
[[ "${OWNER}" == "1736:1734:640" ]] || die "P2: key.pem is ${OWNER} (want production 1736:1734:640)"
WANT="$(printf 'DNS:ldap.chalharu.top\nDNS:ldap.nas102.chalharu.top\nDNS:nas102.chalharu.top\n')"
GOT="$(leaf_dns "${WORK}/out/${SVC}/cert.pem")"
[[ "${GOT}" == "${WANT}" ]] || die "P2: SAN set differs (got [${GOT}] want [${WANT}])"
PKEY="$(openssl pkey -in "${WORK}/out/${SVC}/key.pem" -noout -text 2>/dev/null || true)"
grep -q "384 bit" <<<"${PKEY}" || die "P2: key is not P-384"
openssl x509 -in "${WORK}/out/${SVC}/cert.pem" -noout -checkend 0 2>/dev/null \
    || die "P2: leaf already expired"
S1="$(serial_of "${WORK}/out/${SVC}/cert.pem")"
log "P2 proven: bundle 1736:1734:640, SAN triple exact, P-384, valid (serial ${S1})"
# Validation actually ran (not skipped): Pebble queried every name.
for n in "_acme-challenge.${PRIMARY_FQDN}" "_acme-challenge.ldap.${PRIMARY_FQDN}" "${CNAME_NAME}"; do
    HITS="$(pod_curl --data "{\"host\":\"${n}\"}" "${CHALL_API}/dns-request-history" 2>/dev/null || true)"
    [[ "${HITS}" != "null" && -n "${HITS}" ]] || die "P2: no DNS query history for ${n} (validation skipped?)"
done
log "P2 proven: Pebble queried all three challenge names (CNAME followed)"
"${BUILDER}" rm -f e2e-lego >/dev/null 2>&1 || true

# --- P3: LDAP serves the leaf + restart ------------------------------------------
log "P3: OpenLDAP serves the issued leaf (tls_source=letsencrypt)"
# Trust anchor for the verify step: Pebble's per-run root via its
# management API (documented for exactly this: "verify the complete
# trust chain ... in end-to-end tests"). Production equivalent: the
# LE root already present in the system bundle. The chain file alone
# carries only intermediates, so chain-only verification would fail
# even for a correct issuance — the bundle models prod correctly.
pod_exec curl -sS -k -m 10 "${PEBBLE_MGMT_URL}/roots/0" >"${WORK}/pebble-root.pem" \
    || die "P3: cannot fetch the Pebble test root (management API changed?)"
openssl x509 -in "${WORK}/pebble-root.pem" -noout -subject >/dev/null \
    || die "P3: Pebble root is not a valid certificate"
cat "${WORK}/out/${SVC}/chain.pem" "${WORK}/pebble-root.pem" >"${WORK}/verify-bundle.pem"
# Master key via the images' kstash (same shape as build-tool-images.sh).
printf '[libdefaults]\n\tdefault_realm = %s\n' "${REALM}" >"${WORK}/heimdalstate/kstash-krb5.conf"
"${BUILDER}" run --rm --entrypoint kstash \
    -v "${WORK}/heimdalstate/kstash-krb5.conf:/tmp/kstash-krb5.conf:ro" \
    -v "${WORK}/heimdalstate:/out" \
    -e KRB5_CONFIG=/tmp/kstash-krb5.conf \
    localhost/dxp4800-heimdal:1 --random-key -k /out/m-key >/dev/null \
    || die "P3: host-side kstash failed"
chown 1735:1734 "${WORK}/heimdalstate/m-key" || die "P3: chown m-key failed"
chmod 640 "${WORK}/heimdalstate/m-key"
start_ldap() { # $1 = container name
    "${BUILDER}" run -d --pod "${POD}" --name "$1" \
        -v "${WORK}/ldapstate:/var/lib/ldap" \
        -v "${WORK}/castate:/ldap-ca" \
        -v "${WORK}/heimdalstate:/heimdal-state:ro" \
        -v "${WORK}/out:/tls-le:ro" \
        -v "${WORK}/verify-bundle.pem:/e2e/verify-chain.pem:ro" \
        -v "${WORK}/ldap.env:/run/secrets/ldap.env:ro" \
        -e "realm=${REALM}" -e "suffix=${SUFFIX}" \
        -e "server_fqdn=${PRIMARY_FQDN}" -e "alt_fqdn=ldap.${DNS_ZONE}" \
        -e "listen=loopback" -e "tls_source=letsencrypt" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        localhost/dxp4800-ldap:1 >/dev/null \
        || die "P3: ldap container failed to start"
}
presented_fp() { # fingerprint of the leaf ldaps currently presents
    "${BUILDER}" exec e2e-ldap openssl s_client -connect 127.0.0.1:636 -showcerts </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
start_ldap e2e-ldap
FP_WANT="$(fp_of "${WORK}/out/${SVC}/cert.pem")"
FP_GOT=""; ok=0
for _ in $(seq 1 60); do
    FP_GOT="$(presented_fp || true)"
    if [[ -n "${FP_GOT}" ]]; then
        ok=1
        break
    fi
    sleep 2
done
if (( ok == 0 )); then
    "${BUILDER}" logs e2e-ldap 2>&1 | tail -30 >&2 || true
    die "P3: ldaps never answered (ldap log above)"
fi
[[ "${FP_GOT}" == "${FP_WANT}" ]] || die "P3: presented [${FP_GOT}] != issued [${FP_WANT}]"
log "P3 proven: presented leaf == issued leaf"
# Demand-verify against chain + test root (production: chain +
# system roots; here the per-run Pebble root stands in for them).
"${BUILDER}" exec e2e-ldap openssl s_client -connect 127.0.0.1:636 \
    -verify_return_error -CAfile /e2e/verify-chain.pem </dev/null >/dev/null 2>&1 \
    || die "P3: presented leaf does not verify against chain + test root"
log "P3 proven: leaf verifies against the published chain"
# minica must not live in the shipped image trust store.
MINICA_HITS="$("${BUILDER}" exec e2e-ldap sh -c 'grep -rli minica /etc/ssl/certs 2>/dev/null' || true)"
[[ -z "${MINICA_HITS}" ]] || die "P3: minica present in the image trust store (must stay CI-only)"
log "P3 proven: minica absent from the image trust store"
# Restart keeps serving the same leaf (15.1 restart-allowed).
"${BUILDER}" rm -f e2e-ldap >/dev/null 2>&1 || true
start_ldap e2e-ldap
FP_GOT2=""
for _ in $(seq 1 60); do
    FP_GOT2="$(presented_fp || true)"
    [[ -n "${FP_GOT2}" ]] && break
    sleep 2
done
if [[ -z "${FP_GOT2}" ]]; then
    "${BUILDER}" logs e2e-ldap 2>&1 | tail -30 >&2 || true
    die "P3: ldaps never answered after restart (ldap log above)"
fi
[[ "${FP_GOT2}" == "${FP_WANT}" ]] || die "P3: post-restart presented [${FP_GOT2}] != issued [${FP_WANT}]"
log "P3 proven: restart keeps serving the issued leaf"

# --- P4: ARI observation (record, never gate) -------------------------------------
log "P4: ARI observation run (non-forced, debug log)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-ari" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "LEGO_LOG_LEVEL=debug" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P4: observation container failed to start"
wait_log e2e-lego-ari "presented leaf OK" 180 || die "P4: observation pass did not complete"
ARI_LINES="$("${BUILDER}" logs e2e-lego-ari 2>&1 | grep -a "RenewalInfo" || true)"
S2="$(serial_of "${WORK}/out/${SVC}/cert.pem")"
{
    printf 'ari_observation_serial=%s (S1=%s)\n' "${S2}" "${S1}"
    if [[ -z "${ARI_LINES}" ]]; then
        printf 'ari_verdict=INCONCLUSIVE (no RenewalInfo lines in debug log)\n'
    else
        printf '%s\n' "${ARI_LINES}"
        if grep -qF "indicates that renewal is not needed" <<<"${ARI_LINES}"; then
            printf 'ari_verdict=VERIFIED (endpoint consulted, renewal not needed)\n'
        elif grep -qF "does not advertise a renewal info endpoint" <<<"${ARI_LINES}"; then
            printf 'ari_verdict=UNAVAILABLE (no ARI endpoint; real-LE scope)\n'
        else
            printf 'ari_verdict=OTHER (see lines above; real-LE scope)\n'
        fi
    fi
} | tee "${WORK}/ari.txt"
"${BUILDER}" rm -f e2e-lego-ari >/dev/null 2>&1 || true

# --- P5: forced renewal replaces the leaf -------------------------------------------
log "P5: forced renewal must replace the leaf"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-force" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "DXP4800_LEGO_FORCE_RENEW=1" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P5: forced container failed to start"
S3=""
for _ in $(seq 1 300); do
    if [[ -s "${WORK}/out/${SVC}/cert.pem" ]]; then
        S3="$(serial_of "${WORK}/out/${SVC}/cert.pem")"
        [[ "${S3}" != "${S2}" ]] && break
    fi
    sleep 1
done
[[ -n "${S3}" && "${S3}" != "${S2}" ]] \
    || die "P5: leaf was NOT replaced by forced renewal (serial still ${S2})"
"${BUILDER}" rm -f e2e-lego-force >/dev/null 2>&1 || true
GOT="$(leaf_dns "${WORK}/out/${SVC}/cert.pem")"
[[ "${GOT}" == "${WANT}" ]] || die "P5: renewed SAN set differs"
PKEY="$(openssl pkey -in "${WORK}/out/${SVC}/key.pem" -noout -text 2>/dev/null || true)"
grep -q "384 bit" <<<"${PKEY}" || die "P5: renewed key is not P-384"
log "P5 proven: leaf replaced (serial ${S2} -> ${S3}), SAN triple + P-384 kept"
"${BUILDER}" rm -f e2e-ldap >/dev/null 2>&1 || true
start_ldap e2e-ldap
FP_WANT3="$(fp_of "${WORK}/out/${SVC}/cert.pem")"
FP_GOT3=""
for _ in $(seq 1 60); do
    FP_GOT3="$(presented_fp || true)"
    [[ -n "${FP_GOT3}" ]] && break
    sleep 2
done
if [[ -z "${FP_GOT3}" ]]; then
    "${BUILDER}" logs e2e-ldap 2>&1 | tail -30 >&2 || true
    die "P5: ldaps never answered after renewal (ldap log above)"
fi
[[ "${FP_GOT3}" == "${FP_WANT3}" ]] || die "P5: post-renewal presented [${FP_GOT3}] != renewed [${FP_WANT3}]"
log "P5 proven: restart after renewal presents the new leaf"

# --- receipt -------------------------------------------------------------------------
{
    printf 'E2E-OK pebble-lego issuance flow\n'
    printf 'sans: %s\n' "$(tr '\n' ',' <<<"${WANT}" | sed 's/,$//')"
    printf 'serials: first=%s observed=%s renewed=%s\n' "${S1}" "${S2}" "${S3}"
    cat "${WORK}/ari.txt"
} | tee /dev/stderr
