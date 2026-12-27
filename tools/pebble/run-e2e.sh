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
# the e2e-tools sidecar (discovery image: forky shell + curl; the
# lego image is distroless now and carries neither) via `podman exec`,
# never from the host.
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
#   P2b versitygw service (same entrypoint, second service): bundle
#       exists (0640 1736), SAN set is triple + s3.<zone> with the S3
#       endpoint name present, P-384, valid, separate key from ldap,
#       DNS history proves validation ran for the versitygw names.
#   P2c per-service isolation: poisoning only the versitygw challenge
#       names fails loud while the honest ldap bundle is still
#       published and no versitygw bundle is distributed.
#   P3b LDAP client trust anchor (tls_source=letsencrypt equivalent):
#       published CA is the intermediate chain only (no root); with
#       the Pebble root standing in for the system ca-certificates
#       bundle, heimdal admin bind and samba reader bind succeed via
#       the startup concatenated temp file. Without the root in either
#       file (chain-only) both still fail loud.
#   P4  ARI observation (non-forced run + debug log): record whether
#       the renewalInfo endpoint was consulted and what it said; B
#       matching marker (server/email) skips registration.
#   P5  forced renewal -> serial changes, read-backs green, LDAP
#       restart presents the new leaf.
#   P6  B mismatch: marker server/email differs -> re-evaluate
#       registration, rewrite marker, keep account key/URI.
#   P7  C: unregistered key state -> real lego accountDoesNotExist
#       output is detected; only that server/email account dir is
#       removed (loud), retried once; decoy account + state sentinel
#       stay untouched, new key/account/cert issued.
#   P8  D: server-registered key with registration:null and no marker
#       resolves the existing key/account URL without recreating it.
#   P9  E: network failure preserves state, fails loud, and a retry
#       still does not enter the C removal path.
# A is proven by P2 (empty state -> registration + marker).
# Production propagation: the entrypoint passes disable-rns only and
# keeps ANS; ANS is NOT exercised here because mock DNS has no NS/SOA
# apex (CI mock-only override disables both pre-checks). Real-machine
# acceptance must prove ANS + CA validation; this E2E does not weaken
# production checks to pass.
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
PRIMARY_FQDN="nas102.example.test"
SHORT_HOST="nas102"
DNS_ZONE="example.test"
SVC="ldap"
ACME_EMAIL="e2e@example.invalid"
REALM="EXAMPLE.TEST"
SUFFIX="dc=example,dc=test"
LDAP_PASS="Pebble-E2E-LDAP-9"
CNAME_NAME="_acme-challenge.ldap.example.test"
CNAME_TARGET="txt-delegated.example.test"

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
log "building localhost/dxp4800-{lego,ldap,heimdal,samba}:1"
"${BUILDER}" build --format docker -t localhost/dxp4800-lego:1 \
    -f "${IMG_DIR}/dxp4800-lego.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "lego image build failed"
"${BUILDER}" build --format docker -t localhost/dxp4800-ldap:1 \
    -f "${IMG_DIR}/dxp4800-ldap.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "ldap image build failed"
"${BUILDER}" build --format docker -t localhost/dxp4800-heimdal:1 \
    -f "${IMG_DIR}/dxp4800-heimdal.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "heimdal image build failed"
"${BUILDER}" build --format docker -t localhost/dxp4800-samba:1 \
    -f "${IMG_DIR}/dxp4800-samba.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "samba image build failed"
# The e2e-tools curl sidecar (sleep + curl; the distroless lego image
# no longer provides either).
"${BUILDER}" build --format docker -t localhost/dxp4800-discovery:1 \
    -f "${IMG_DIR}/dxp4800-discovery.Containerfile" "${IMG_DIR}" >/dev/null \
    || die "discovery image build failed"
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
# HTTP readiness/API call goes through this container (discovery image
# carries curl + sleep; the lego image is distroless and carries
# neither). Started before any service.
"${BUILDER}" run -d --pod "${POD}" --name "e2e-tools" --entrypoint sleep \
    localhost/dxp4800-discovery:1 infinity >/dev/null \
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
    "${LEGO_BASE_ENV[@]}" -e "E2E_CORRUPT=1" -e "DXP4800_LEGO_INITIAL_BACKOFF=0" \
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
WANT="$(printf 'DNS:ldap.example.test\nDNS:ldap.nas102.example.test\nDNS:nas102.example.test\n')"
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
# A: empty state registered and marker records the effective server
# and email.
P2_MARKER="${WORK}/legostate/.account-registered"
[[ -s "${P2_MARKER}" ]] || die "A: account marker missing after registration"
grep -qx "server=${PEBBLE_DIR_URL}" "${P2_MARKER}" \
    || die "A: marker lacks server=${PEBBLE_DIR_URL}"
grep -qx "email=${ACME_EMAIL}" "${P2_MARKER}" \
    || die "A: marker lacks email=${ACME_EMAIL}"
grep -q '^registered_at=' "${P2_MARKER}" || die "A: marker lacks registered_at"
P2_LOG="$("${BUILDER}" logs e2e-lego 2>&1 || true)"
grep -qF "ACME account marker absent; registering/checking" <<<"${P2_LOG}" \
    || die "A: empty state did not take the registration path"
log "A proven: empty state registered and marker records server/email"
"${BUILDER}" rm -f e2e-lego >/dev/null 2>&1 || true

# --- P2b: versitygw service issuance (triple + S3 endpoint name) -----------------
log "P2b: issuing the versitygw bundle via the same entrypoint (second service)"
SVC2="versitygw"
mkdir -p "${WORK}/vgwstate" "${WORK}/vgwout"
chmod 777 "${WORK}/vgwstate" "${WORK}/vgwout"
# A later -e wins over LEGO_BASE_ENV's services=ldap (same container env
# mechanism the generator uses: one services string feeds the loop).
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-vgw" \
    --cap-drop ALL \
    -v "${WORK}/vgwstate:/var/lib/lego" \
    -v "${WORK}/vgwout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "services=${SVC2}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P2b: versitygw container failed to start"
if ! wait_file "${WORK}/vgwout/${SVC2}/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-vgw 2>&1 | tail -20 >&2 || true
    die "P2b: no versitygw bundle after 300s (entrypoint log above)"
fi
sleep 3
for f in cert.pem key.pem chain.pem; do
    [[ -s "${WORK}/vgwout/${SVC2}/${f}" ]] || die "P2b: vgwout/${SVC2}/${f} missing"
done
VGW_OWNER="$(stat -c '%u:%g:%a' "${WORK}/vgwout/${SVC2}/key.pem")"
[[ "${VGW_OWNER}" == "1736:1734:640" ]] || die "P2b: versitygw key.pem is ${VGW_OWNER} (want production 1736:1734:640)"
# Service-to-hostname mapping: the bundle directory is `versitygw` but
# the public S3 endpoint is s3.<dns_zone>, carried as a fourth SAN.
WANT2="$(printf 'DNS:nas102.example.test\nDNS:s3.example.test\nDNS:versitygw.example.test\nDNS:versitygw.nas102.example.test\n')"
GOT2="$(leaf_dns "${WORK}/vgwout/${SVC2}/cert.pem")"
[[ "${GOT2}" == "${WANT2}" ]] || die "P2b: versitygw SAN set differs (got [${GOT2}] want [${WANT2}])"
PKEY2="$(openssl pkey -in "${WORK}/vgwout/${SVC2}/key.pem" -noout -text 2>/dev/null || true)"
grep -q "384 bit" <<<"${PKEY2}" || die "P2b: versitygw key is not P-384"
openssl x509 -in "${WORK}/vgwout/${SVC2}/cert.pem" -noout -checkend 0 2>/dev/null \
    || die "P2b: versitygw leaf already expired"
# The versitygw bundle is a separate key, not the ldap one.
VGW_FP="$(fp_of "${WORK}/vgwout/${SVC2}/cert.pem")"
LDAP_FP="$(fp_of "${WORK}/out/${SVC}/cert.pem")"
[[ "${VGW_FP}" != "${LDAP_FP}" ]] || die "P2b: versitygw leaf is the ldap leaf (keys must be separate)"
log "P2b proven: versitygw bundle 1736:1734:640, SAN triple + S3 name, P-384, separate key"
for n in "_acme-challenge.versitygw.${PRIMARY_FQDN}" "_acme-challenge.versitygw.${DNS_ZONE}" "_acme-challenge.s3.${DNS_ZONE}"; do
    HITS2="$(pod_curl --data "{\"host\":\"${n}\"}" "${CHALL_API}/dns-request-history" 2>/dev/null || true)"
    [[ "${HITS2}" != "null" && -n "${HITS2}" ]] || die "P2b: no DNS query history for ${n} (validation skipped?)"
done
log "P2b proven: Pebble queried every versitygw challenge name"
"${BUILDER}" rm -f e2e-lego-vgw >/dev/null 2>&1 || true

# --- P2c: per-service failure isolation -------------------------------------------
log "P2c: poisoning only versitygw names must keep the ldap bundle and fail loud"
mkdir -p "${WORK}/isostate" "${WORK}/isoout"
chmod 777 "${WORK}/isostate" "${WORK}/isoout"
# The shared primary name stays honest (both services need it); only the
# versitygw-specific challenge names get the wrong TXT.
VGW_POISON="_acme-challenge.versitygw.${PRIMARY_FQDN} _acme-challenge.versitygw.${DNS_ZONE} _acme-challenge.s3.${DNS_ZONE}"
if "${BUILDER}" run --rm --pod "${POD}" \
    --cap-drop ALL \
    -v "${WORK}/isostate:/var/lib/lego" \
    -v "${WORK}/isoout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "services=ldap versitygw" \
    -e "E2E_CORRUPT_NAMES=${VGW_POISON}" -e "DXP4800_LEGO_INITIAL_BACKOFF=0" \
    localhost/dxp4800-lego:1 >/dev/null 2>"${WORK}/iso-neg.log"; then
    die "P2c: multi-service issuance with a poisoned versitygw SUCCEEDED (must fail loud)"
fi
# The honest sibling's bundle is published despite the loud failure.
[[ -s "${WORK}/isoout/ldap/cert.pem" ]] \
    || die "P2c: the honest ldap bundle is missing (failure leaked across services)"
# The poisoned sibling distributes nothing.
[[ ! -s "${WORK}/isoout/versitygw/cert.pem" ]] \
    || die "P2c: a versitygw bundle was distributed despite validation failure"
log "P2c proven: per-service loud failure (ldap published, versitygw refused)"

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

# --- P3b: LDAP client trust anchor (tls_source=letsencrypt shape) ----------------
# Published CA is the issued intermediate chain only (no root). The
# Pebble root stands in for the production system ca-certificates
# bundle (where ISRG Root X1 lives): heimdal/samba concatenate the
# published chain and the system bundle into a private temp file and
# point TLS_CACERT at it. Without the root in either file they must
# still fail loud (chain-only negative).
log "P3b: heimdal/samba LDAPS trust anchor (chain-only + system root)"
mkdir -p "${WORK}/e2e-heimdalstate" "${WORK}/e2e-keytab" \
    "${WORK}/e2e-sambastate" "${WORK}/e2e-privateguest" "${WORK}/e2e-public" \
    "${WORK}/e2e-neg-hstate" "${WORK}/e2e-neg-keytab" "${WORK}/e2e-neg-sstate"
chown 1735:1734 "${WORK}/e2e-heimdalstate" "${WORK}/e2e-keytab" \
    "${WORK}/e2e-neg-hstate" "${WORK}/e2e-neg-keytab" \
    || die "P3b: chown heimdal dirs failed"
chmod 750 "${WORK}/e2e-heimdalstate" "${WORK}/e2e-neg-hstate"
chmod 755 "${WORK}/e2e-keytab" "${WORK}/e2e-neg-keytab" \
    "${WORK}/e2e-sambastate" "${WORK}/e2e-privateguest" "${WORK}/e2e-public" \
    "${WORK}/e2e-neg-sstate"
printf 'LDAP_ADMIN_PASS=%s\n' "${LDAP_PASS}" >"${WORK}/e2e-heimdal.env"
chown 1735:1735 "${WORK}/e2e-heimdal.env" || die "P3b: chown heimdal.env failed"
chmod 600 "${WORK}/e2e-heimdal.env"
printf 'LDAP_READ_PASS=%s-reader\n' "${LDAP_PASS}" >"${WORK}/e2e-samba.env"
chown 1733:1733 "${WORK}/e2e-samba.env" || die "P3b: chown samba.env failed"
chmod 600 "${WORK}/e2e-samba.env"
cat >"${WORK}/e2e-shares.conf" <<'EOF'
[Public]
	path = /mnt/share
	read only = No
	valid users = @share-users
EOF
cmp -s "${WORK}/castate/ca-cert.pem" "${WORK}/out/${SVC}/chain.pem" \
    || die "P3b: published CA is not the issued intermediate chain"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-heimdal" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE \
    -v "${WORK}/e2e-heimdalstate:/var/lib/heimdal" \
    -v "${WORK}/e2e-keytab:/keytab" \
    -v "${WORK}/castate:/etc/ldap-ca:ro" \
    -v "${WORK}/e2e-heimdal.env:/run/secrets/heimdal.env:ro" \
    -v "${WORK}/pebble-root.pem:/etc/ssl/certs/ca-certificates.crt:ro" \
    -e "realm=${REALM}" -e "suffix=${SUFFIX}" -e "server_fqdn=${PRIMARY_FQDN}" \
    localhost/dxp4800-heimdal:1 >/dev/null \
    || die "P3b: heimdal container failed to start"
wait_log e2e-heimdal "kinit liveness proven" 120 \
    || die "P3b: heimdal admin bind did not succeed against chain + system root"
H_BUNDLE_PATH="$("${BUILDER}" exec e2e-heimdal sh -c \
    "awk '\$1 == \"TLS_CACERT\" {print \$2}' /var/lib/heimdal/ldap.conf")"
[[ -n "${H_BUNDLE_PATH}" && "${H_BUNDLE_PATH}" != "/etc/ldap-ca/ca-cert.pem" ]] \
    || die "P3b: heimdal TLS_CACERT is not the persistent trust bundle (${H_BUNDLE_PATH:-empty})"
"${BUILDER}" exec e2e-heimdal cat "${H_BUNDLE_PATH}" >"${WORK}/h-trust.pem" \
    || die "P3b: cannot read heimdal trust bundle"
cmp -s "${WORK}/h-trust.pem" "${WORK}/verify-bundle.pem" \
    || die "P3b: heimdal trust bundle is not chain + system bundle"
log "P3b proven: heimdal admin bind succeeds via chain + system root persistent bundle"
# Seed one person/group (via LDAP loopback admin, operator path) so
# Samba's reader bind and startup LDAP sync have a valid ledger.
"${BUILDER}" exec e2e-ldap sh -c "ldapadd -x -D 'cn=admin,${SUFFIX}' -w '${LDAP_PASS}' -H ldap://127.0.0.1:389/ 2>&1 <<'EOF' || exit 1
dn: uid=e2euser,ou=people,${SUFFIX}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: e2euser
sn: e2euser
uid: e2euser
uidNumber: 3999
gidNumber: 3998
homeDirectory: /home/e2euser
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4999
sambaAcctFlags: [U          ]
krb5PrincipalName: e2euser@${REALM}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
userPassword: temp-Pass-1

dn: cn=share-users,ou=groups,${SUFFIX}
objectClass: top
objectClass: posixGroup
cn: share-users
gidNumber: 3998
memberUid: e2euser
EOF" >/dev/null \
    || die "P3b: e2e person/group seed failed"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-samba" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
    -v "${WORK}/e2e-keytab:/etc/samba/keytab:ro" \
    -v "${WORK}/castate:/etc/ldap-ca:ro" \
    -v "${WORK}/e2e-sambastate:/var/lib/samba" \
    -v "${WORK}/e2e-privateguest:/mnt/private" \
    -v "${WORK}/e2e-public:/mnt/share" \
    -v "${WORK}/e2e-samba.env:/run/secrets/samba.env:ro" \
    -v "${WORK}/e2e-shares.conf:/etc/samba/e2e-shares.conf:ro" \
    -v "${WORK}/pebble-root.pem:/etc/ssl/certs/ca-certificates.crt:ro" \
    -e "realm=${REALM}" -e "domain=EXAMPLE" -e "server_fqdn=${PRIMARY_FQDN}" \
    -e "suffix=${SUFFIX}" -e "public_group=share-users" -e "tm_user=e2euser" \
    -e "ldap_sync_interval=10" -e "private_guest_path=/mnt/private" \
    -e "DXP4800_SAMBA_PORT=10445" \
    -e "DXP4800_SAMBA_INTERFACES=lo" -e "DXP4800_SAMBA_HOST_IP=127.0.0.1" \
    -e "DXP4800_SAMBA_SHARES_CONF=/etc/samba/e2e-shares.conf" \
    localhost/dxp4800-samba:1 >/dev/null \
    || die "P3b: samba container failed to start"
wait_log e2e-samba "periodic LDAP sync ok" 90 \
    || die "P3b: samba reader bind did not succeed against chain + system root"
S_BUNDLE_PATH="$("${BUILDER}" exec e2e-samba sh -c \
    "awk '\$1 == \"TLS_CACERT\" {print \$2}' /var/lib/samba/ldap.conf")"
[[ -n "${S_BUNDLE_PATH}" && "${S_BUNDLE_PATH}" != "/etc/ldap-ca/ca-cert.pem" ]] \
    || die "P3b: samba TLS_CACERT is not the persistent trust bundle (${S_BUNDLE_PATH:-empty})"
"${BUILDER}" exec e2e-samba cat "${S_BUNDLE_PATH}" >"${WORK}/s-trust.pem" \
    || die "P3b: cannot read samba trust bundle"
cmp -s "${WORK}/s-trust.pem" "${WORK}/verify-bundle.pem" \
    || die "P3b: samba trust bundle is not chain + system bundle"
log "P3b proven: samba reader bind succeeds via chain + system root persistent bundle"
"${BUILDER}" rm -f e2e-samba e2e-heimdal >/dev/null 2>&1 || true
# Negative: chain-only with no matching root in either file stays loud.
set +e
timeout 60 "${BUILDER}" run --rm --pod "${POD}" --name "e2e-heimdal-neg" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE \
    -v "${WORK}/e2e-neg-hstate:/var/lib/heimdal" \
    -v "${WORK}/e2e-neg-keytab:/keytab" \
    -v "${WORK}/castate:/etc/ldap-ca:ro" \
    -v "${WORK}/e2e-heimdal.env:/run/secrets/heimdal.env:ro" \
    -e "realm=${REALM}" -e "suffix=${SUFFIX}" -e "server_fqdn=${PRIMARY_FQDN}" \
    localhost/dxp4800-heimdal:1 >"${WORK}/neg-heimdal.log" 2>&1
NEG_H_RC=$?
set -e
[[ "${NEG_H_RC}" -ne 0 && "${NEG_H_RC}" -ne 124 ]] \
    || die "P3b: heimdal chain-only (root missing) did not fail loud (rc=${NEG_H_RC})"
grep -qF "directory did not answer admin bind" "${WORK}/neg-heimdal.log" \
    || die "P3b: heimdal chain-only failure lacked the loud bind diagnostic"
set +e
timeout 60 "${BUILDER}" run --rm --pod "${POD}" --name "e2e-samba-neg" \
    --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
    -v "${WORK}/e2e-keytab:/etc/samba/keytab:ro" \
    -v "${WORK}/castate:/etc/ldap-ca:ro" \
    -v "${WORK}/e2e-neg-sstate:/var/lib/samba" \
    -v "${WORK}/e2e-privateguest:/mnt/private" \
    -v "${WORK}/e2e-public:/mnt/share" \
    -v "${WORK}/e2e-samba.env:/run/secrets/samba.env:ro" \
    -v "${WORK}/e2e-shares.conf:/etc/samba/e2e-shares.conf:ro" \
    -e "realm=${REALM}" -e "domain=EXAMPLE" -e "server_fqdn=${PRIMARY_FQDN}" \
    -e "suffix=${SUFFIX}" -e "public_group=share-users" -e "tm_user=e2euser" \
    -e "ldap_sync_interval=10" -e "private_guest_path=/mnt/private" \
    -e "DXP4800_SAMBA_PORT=10446" \
    -e "DXP4800_SAMBA_INTERFACES=lo" -e "DXP4800_SAMBA_HOST_IP=127.0.0.1" \
    -e "DXP4800_SAMBA_SHARES_CONF=/etc/samba/e2e-shares.conf" \
    localhost/dxp4800-samba:1 >"${WORK}/neg-samba.log" 2>&1
NEG_S_RC=$?
set -e
[[ "${NEG_S_RC}" -ne 0 && "${NEG_S_RC}" -ne 124 ]] \
    || die "P3b: samba chain-only (root missing) did not fail loud (rc=${NEG_S_RC})"
grep -qF "directory did not answer reader bind" "${WORK}/neg-samba.log" \
    || die "P3b: samba chain-only failure lacked the loud bind diagnostic"
log "P3b proven: chain-only (root missing) still fails loud for heimdal and samba"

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
P4_LOG="$("${BUILDER}" logs e2e-lego-ari 2>&1 || true)"
grep -qF "skipping registration" <<<"${P4_LOG}" \
    || die "B: matching marker did not skip account registration"
if grep -qF "registering/checking" <<<"${P4_LOG}"; then
    die "B: matching marker unexpectedly ran account registration"
fi
log "B proven: matching marker (server/email) skips registration"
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

# --- P6: account state B marker mismatch -------------------------------------------
log "P6: marker server/email mismatch must re-evaluate registration and rewrite marker"
mkdir -p "${WORK}/bmstate" "${WORK}/bmout"
chmod 777 "${WORK}/bmstate" "${WORK}/bmout"
cp -a "${WORK}/legostate/." "${WORK}/bmstate/"
BM_MARKER="${WORK}/bmstate/.account-registered"
printf 'server=%s\nemail=wrong@example.invalid\nregistered_at=1970-01-01T00:00:00Z\n' \
    "${PEBBLE_DIR_URL}" >"${BM_MARKER}"
chown 1736:1736 "${BM_MARKER}"
chmod 600 "${BM_MARKER}"
BM_ACCT_JSON="$(find "${WORK}/bmstate/accounts" -name account.json | head -n 1)"
BM_KEY="$(find "${WORK}/bmstate/accounts" -name '*.key' | head -n 1)"
BM_URL_BEFORE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["registration"]["accountURL"])' "${BM_ACCT_JSON}")"
BM_SHA_BEFORE="$(sha256sum "${BM_KEY}" | cut -d' ' -f1)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-bm" \
    --cap-drop ALL \
    -v "${WORK}/bmstate:/var/lib/lego" \
    -v "${WORK}/bmout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P6: mismatch container failed to start"
wait_log e2e-lego-bm "presented leaf OK" 180 || die "P6: mismatch pass did not complete"
BM_LOG="$("${BUILDER}" logs e2e-lego-bm 2>&1 || true)"
grep -qF "ACME account marker mismatched" <<<"${BM_LOG}" \
    || die "B mismatch: marker mismatch path was not taken"
grep -qx "email=${ACME_EMAIL}" "${BM_MARKER}" \
    || die "B mismatch: marker was not rewritten with the current email"
[[ "$(sha256sum "${BM_KEY}" | cut -d' ' -f1)" == "${BM_SHA_BEFORE}" ]] \
    || die "B mismatch: account key changed during re-evaluation"
BM_URL_AFTER="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["registration"]["accountURL"])' "${BM_ACCT_JSON}")"
[[ "${BM_URL_AFTER}" == "${BM_URL_BEFORE}" ]] \
    || die "B mismatch: account URL changed (${BM_URL_BEFORE} -> ${BM_URL_AFTER})"
if grep -qF "removing only unregistered account directory" <<<"${BM_LOG}"; then
    die "B mismatch: removed account state instead of re-evaluating"
fi
log "P6 proven: B mismatch re-evaluated registration and rewrote marker (key/account URL unchanged)"
"${BUILDER}" rm -f e2e-lego-bm >/dev/null 2>&1 || true

# --- P7: account state C unregistered key -> accountDoesNotExist recovery ----------
log "P7: C unregistered key state must recover via real accountDoesNotExist and touch only its account dir"
mkdir -p "${WORK}/cstate" "${WORK}/cout"
chmod 777 "${WORK}/cstate" "${WORK}/cout"
C_HOST="$(printf '%s' "${PEBBLE_DIR_URL#*://}" | cut -d/ -f1 | sed 's/[:/\\]/_/g')"
C_ACCT="${WORK}/cstate/accounts/${C_HOST}/${ACME_EMAIL}"
mkdir -p "${C_ACCT}"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -out "${C_ACCT}/${ACME_EMAIL}.key" 2>/dev/null \
    || die "P7: staging EC key failed"
cat >"${C_ACCT}/account.json" <<EOF
{
  "id": "${ACME_EMAIL}",
  "email": "${ACME_EMAIL}",
  "server": "${PEBBLE_DIR_URL}",
  "keyType": "EC384",
  "registration": null
}
EOF
mkdir -p "${WORK}/cstate/accounts/other.invalid/other@example.invalid"
printf 'decoy-account\n' >"${WORK}/cstate/accounts/other.invalid/other@example.invalid/account.json"
printf 'state-sentinel\n' >"${WORK}/cstate/.state-sentinel"
chown -R 1736:1736 "${WORK}/cstate"
chmod 600 "${WORK}/cstate/.state-sentinel" "${C_ACCT}/${ACME_EMAIL}.key"
C_SHA_BEFORE="$(sha256sum "${C_ACCT}/${ACME_EMAIL}.key" | cut -d' ' -f1)"
C_DECOY_SHA_BEFORE="$(sha256sum "${WORK}/cstate/accounts/other.invalid/other@example.invalid/account.json" | cut -d' ' -f1)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-c" \
    --cap-drop ALL \
    -v "${WORK}/cstate:/var/lib/lego" \
    -v "${WORK}/cout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P7: C recovery container failed to start"
if ! wait_file "${WORK}/cout/${SVC}/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-c 2>&1 | tail -40 >&2 || true
    die "P7: C unregistered key state did not recover"
fi
C_LOG="$("${BUILDER}" logs e2e-lego-c 2>&1 || true)"
grep -qF "accountDoesNotExist" <<<"${C_LOG}" \
    || die "C: real lego v5.10.3 output did not contain accountDoesNotExist"
grep -qF "removing only unregistered account directory" <<<"${C_LOG}" \
    || die "C: removal was not logged loud"
[[ -f "${C_ACCT}/${ACME_EMAIL}.key" ]] || die "C: re-registered account key missing"
[[ "$(sha256sum "${C_ACCT}/${ACME_EMAIL}.key" | cut -d' ' -f1)" != "${C_SHA_BEFORE}" ]] \
    || die "C: unregistered key was not replaced"
C_URL_AFTER="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("registration") or {}).get("accountURL",""))' "${C_ACCT}/account.json")"
[[ -n "${C_URL_AFTER}" ]] || die "C: recovered account lacks accountURL"
[[ "$(sha256sum "${WORK}/cstate/accounts/other.invalid/other@example.invalid/account.json" | cut -d' ' -f1)" == "${C_DECOY_SHA_BEFORE}" ]] \
    || die "C: decoy other-server account was modified"
[[ -s "${WORK}/cstate/.state-sentinel" ]] || die "C: removal wiped unrelated state sentinel"
grep -qx "server=${PEBBLE_DIR_URL}" "${WORK}/cstate/.account-registered" \
    || die "C: marker not written after recovery"
grep -qx "email=${ACME_EMAIL}" "${WORK}/cstate/.account-registered" \
    || die "C: marker lacks current email after recovery"
log "P7 proven: C accountDoesNotExist detected from real lego output, only current account dir replaced, decoy+state kept"
"${BUILDER}" rm -f e2e-lego-c >/dev/null 2>&1 || true

# --- P8: account state D registered key, registration:null, marker absent ----------
log "P8: D registered key with registration:null and no marker must resolve existing account without recreating"
mkdir -p "${WORK}/dstate" "${WORK}/dout"
chmod 777 "${WORK}/dstate" "${WORK}/dout"
cp -a "${WORK}/legostate/accounts" "${WORK}/dstate/accounts"
rm -f "${WORK}/dstate/.account-registered"
D_ACCT_JSON="$(find "${WORK}/dstate/accounts" -name account.json | head -n 1)"
D_KEY="$(find "${WORK}/dstate/accounts" -name '*.key' | head -n 1)"
D_URL_BEFORE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["registration"]["accountURL"])' "${D_ACCT_JSON}")"
D_SHA_BEFORE="$(sha256sum "${D_KEY}" | cut -d' ' -f1)"
python3 - "${D_ACCT_JSON}" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    data = json.load(fh)
data["registration"] = None
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent="\t")
PY
chown -R 1736:1736 "${WORK}/dstate"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-d" \
    --cap-drop ALL \
    -v "${WORK}/dstate:/var/lib/lego" \
    -v "${WORK}/dout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P8: D recovery container failed to start"
if ! wait_file "${WORK}/dout/${SVC}/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-d 2>&1 | tail -40 >&2 || true
    die "P8: D existing registered key recovery failed"
fi
D_LOG="$("${BUILDER}" logs e2e-lego-d 2>&1 || true)"
grep -qF "Trying to resolve the account by key" <<<"${D_LOG}" \
    || die "D: existing key resolution was not attempted"
if grep -qF "removing only unregistered account directory" <<<"${D_LOG}" \
    || grep -qF "accountDoesNotExist" <<<"${D_LOG}"; then
    die "D: registered key was misclassified as unregistered"
fi
[[ "$(sha256sum "${D_KEY}" | cut -d' ' -f1)" == "${D_SHA_BEFORE}" ]] \
    || die "D: existing account key was recreated"
D_URL_AFTER="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("registration") or {}).get("accountURL",""))' "${D_ACCT_JSON}")"
[[ "${D_URL_AFTER}" == "${D_URL_BEFORE}" ]] \
    || die "D: account URL changed (${D_URL_BEFORE} -> ${D_URL_AFTER})"
grep -qx "server=${PEBBLE_DIR_URL}" "${WORK}/dstate/.account-registered" \
    || die "D: marker not written after existing-key resolution"
grep -qx "email=${ACME_EMAIL}" "${WORK}/dstate/.account-registered" \
    || die "D: marker lacks current email after existing-key resolution"
log "P8 proven: D resolved existing registered key (key SHA and account URL unchanged, marker written)"
"${BUILDER}" rm -f e2e-lego-d >/dev/null 2>&1 || true

# --- P9: account state E other failure preserves state ------------------------------
log "P9: E network failure must preserve state, fail loud, and retries must not enter C removal"
mkdir -p "${WORK}/estate" "${WORK}/eout"
chmod 777 "${WORK}/estate" "${WORK}/eout"
E_SERVER="https://127.0.0.1:1/dir"
E_HOST="$(printf '%s' "${E_SERVER#*://}" | cut -d/ -f1 | sed 's/[:/\\]/_/g')"
E_ACCT="${WORK}/estate/accounts/${E_HOST}/${ACME_EMAIL}"
mkdir -p "${E_ACCT}"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -out "${E_ACCT}/${ACME_EMAIL}.key" 2>/dev/null \
    || die "P9: staging E key failed"
cat >"${E_ACCT}/account.json" <<EOF
{
  "id": "${ACME_EMAIL}",
  "email": "${ACME_EMAIL}",
  "server": "${E_SERVER}",
  "keyType": "EC384",
  "registration": null
}
EOF
printf 'state-sentinel\n' >"${WORK}/estate/.state-sentinel"
chown -R 1736:1736 "${WORK}/estate"
chmod 600 "${WORK}/estate/.state-sentinel" "${E_ACCT}/${ACME_EMAIL}.key"
E_SHA_BEFORE="$(sha256sum "${E_ACCT}/${ACME_EMAIL}.key" | cut -d' ' -f1)"
E_ENV=()
E_IDX=0
while (( E_IDX < ${#LEGO_BASE_ENV[@]} )); do
    if [[ "${LEGO_BASE_ENV[$E_IDX]}" == "-e" ]] \
        && (( E_IDX + 1 < ${#LEGO_BASE_ENV[@]} )); then
        E_PAIR="${LEGO_BASE_ENV[$((E_IDX + 1))]}"
        if [[ "${E_PAIR}" != "DXP4800_LEGO_ACME_SERVER=${PEBBLE_DIR_URL}" ]]; then
            E_ENV+=("-e" "${E_PAIR}")
        fi
        E_IDX=$((E_IDX + 2))
    else
        E_ENV+=("${LEGO_BASE_ENV[$E_IDX]}")
        E_IDX=$((E_IDX + 1))
    fi
done
E_ENV+=(-e "DXP4800_LEGO_ACME_SERVER=${E_SERVER}")
# CI-only negative cell: this call is one retry attempt; keep the terminal
# exit-code contract instead of sleeping the 300s production first retry.
E_ENV+=(-e "DXP4800_LEGO_INITIAL_BACKOFF=0")
for attempt in 1 2; do
    set +e
    "${BUILDER}" run --rm --pod "${POD}" --name "e2e-lego-e${attempt}" \
        --cap-drop ALL \
        -v "${WORK}/estate:/var/lib/lego" \
        -v "${WORK}/eout:/lego-out" \
        -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
        -v "${WORK}/exec-dns.sh:/ci-exec/exec-dns.sh:ro" \
        -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
        "${E_ENV[@]}" \
        localhost/dxp4800-lego:1 >"${WORK}/e${attempt}.log" 2>&1
    E_RC=$?
    set -e
    [[ "${E_RC}" -ne 0 ]] || die "E: network failure attempt ${attempt} unexpectedly succeeded"
    if ! grep -qF "state preserved (error was not accountDoesNotExist)" "${WORK}/e${attempt}.log"; then
        cat "${WORK}/e${attempt}.log" >&2 || true
        die "E: attempt ${attempt} did not fail loud with the state-preserved diagnostic"
    fi
    if grep -qF "removing only unregistered account directory" "${WORK}/e${attempt}.log"; then
        die "E: attempt ${attempt} entered the C removal path"
    fi
    [[ -f "${E_ACCT}/account.json" && -f "${E_ACCT}/${ACME_EMAIL}.key" ]] \
        || die "E: attempt ${attempt} deleted staged account state"
    [[ "$(sha256sum "${E_ACCT}/${ACME_EMAIL}.key" | cut -d' ' -f1)" == "${E_SHA_BEFORE}" ]] \
        || die "E: attempt ${attempt} changed the account key"
    [[ -s "${WORK}/estate/.state-sentinel" ]] \
        || die "E: attempt ${attempt} wiped unrelated state"
done
log "P9 proven: E network failure preserved state, failed loud, and retries did not enter C removal"

# --- receipt -------------------------------------------------------------------------
{
    printf 'E2E-OK pebble-lego issuance flow\n'
    printf 'sans: %s\n' "$(tr '\n' ',' <<<"${WANT}" | sed 's/,$//')"
    printf 'serials: first=%s observed=%s renewed=%s\n' "${S1}" "${S2}" "${S3}"
    cat "${WORK}/ari.txt"
} | tee /dev/stderr
