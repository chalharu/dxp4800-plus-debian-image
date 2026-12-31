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
#   P2d shared-state two-service issuance (the nas102 field shape):
#       one run with services="ldap versitygw" and a shared state dir
#       publishes exact per-service SAN sets with separate keys (never
#       a merged union cert, never a shared key) under per-service
#       homes, and no shared certificates/ at the state root.
#   P2e SAN-mismatch recovery: a bundle whose SAN set differs from the
#       declaration is reissued; the old bundle is kept as .prev.
#       The stale per-service store holds the full lego set (16.11
#       field shape: crt/key/issuer.crt/.json) so the cell also proves
#       the reset clears orphaned records instead of failing on them.
#   P2f single-service runs publish only that service (no trace of the
#       other service in output or state).
#   P2g reuse: a fresh bundle is reused with no ACME traffic (serial
#       unchanged, "reused bundle" logged) instead of reissued.
#   P2h failed renewal keeps the old bundle live (fingerprint
#       unchanged, loud failure).
#   P3b LDAP client trust anchor (tls_source=letsencrypt equivalent):
#       published CA is the intermediate chain only (no root); with
#       the Pebble root standing in for the system ca-certificates
#       bundle, heimdal admin bind and samba reader bind succeed via
#       the startup concatenated temp file. Without the root in either
#       file (chain-only) both still fail loud.
#   P3c ldap starts on a superset bundle (required-name coverage):
#       extra SANs no longer refuse startup. (Consumer refusal of
#       SAN-mismatched/expired leaves is also proven at image-build
#       smoke time with tampered fixtures, plus the committed
#       ldap-san-coverage-fixture; P3c/P3d prove both directions live.)
#   P3d ldap refuses a bundle missing a required name (fail-closed).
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
# NAS-84: builder error classification (transient store-race retry vs
# loud fail) shared with tools/build-tool-images.sh.
# shellcheck disable=SC1091
source "${IMG_DIR}/build-retry-classify.sh"
# Rust syncrepl client staging, shared with tools/build-tool-images.sh:
# the samba Containerfile compiles the client in-image from this staged dir.
# shellcheck disable=SC1091
source "${IMG_DIR}/stage-ldap-sync.sh"
# NAS-84: bounded retry budget for transient builder flakes (same as
# the app-images build path). Attempts are logged, never silent.
BUILD_RETRY_MAX_ATTEMPTS="${DXP4800_BUILD_RETRY_MAX_ATTEMPTS:-2}"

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
# Declared SAN sets (pure functions of the constants above, kept literal
# so the read-back matches byte-wise): the ldap triple and the versitygw
# triple + S3 endpoint name. Top-level, because the field group asserts
# against them without running cell_p2 (set -u forbids sourcing them
# from a cell another group owns).
WANT="$(printf 'DNS:ldap.example.test\nDNS:ldap.nas102.example.test\nDNS:nas102.example.test\n')"
WANT2="$(printf 'DNS:nas102.example.test\nDNS:s3.example.test\nDNS:versitygw.example.test\nDNS:versitygw.nas102.example.test\n')"
WANT_VGW="$(printf 'DNS:nas102.example.test\nDNS:s3.example.test\nDNS:versitygw.example.test\nDNS:versitygw.nas102.example.test\n')"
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

log() { printf 'pebble-e2e [%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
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
    # Byte-wise dedup like the ldap consumer: under UTF-8 locales a bare
    # `sort -u` can merge a wildcard entry with a distinct plain name.
    openssl x509 -in "$1" -noout -text 2>/dev/null | tr ',' '\n' | grep -o 'DNS:[A-Za-z0-9_.*-]*' | LC_ALL=C sort -u
}

start_ldap() { # $1 = container name, $2 = tls-le dir (default ${WORK}/out)
    local tls_dir="${2:-${WORK}/out}"
    "${BUILDER}" run -d --pod "${POD}" --name "$1" \
        -v "${WORK}/ldapstate:/var/lib/ldap" \
        -v "${WORK}/castate:/ldap-ca" \
        -v "${WORK}/heimdalstate:/heimdal-state:ro" \
        -v "${tls_dir}:/tls-le:ro" \
        -v "${WORK}/verify-bundle.pem:/e2e/verify-chain.pem:ro" \
        -v "${WORK}/ldap.env:/run/secrets/ldap.env:ro" \
        -e "realm=${REALM}" -e "suffix=${SUFFIX}" \
        -e "server_fqdn=${PRIMARY_FQDN}" -e "alt_fqdn=ldap.${DNS_ZONE}" \
        -e "listen=loopback" -e "tls_source=letsencrypt" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        localhost/dxp4800-ldap:1 >/dev/null \
        || die "P3: ldap container failed to start"
}
presented_fp() { # $1 = container (default e2e-ldap): fingerprint of the presented leaf
    local c="${1:-e2e-ldap}"
    "${BUILDER}" exec "${c}" openssl s_client -connect 127.0.0.1:636 -showcerts </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
# Raw-lego sidecar issuance for consumer-shape bundles (P3c/P3d): the
# wrapper fixes SANs per service, so custom shapes go through lego
# itself with the same exec-DNS test path. $1 = state dir, then -d names.
sidecar_issue() { # $1 = state dir, $@ = -d names
    local st="$1"
    shift
    mkdir -p "${st}"
    chmod 777 "${st}"
    local d
    local d_args=()
    for d in "$@"; do d_args+=(-d "${d}"); done
    "${BUILDER}" run --rm --pod "${POD}" \
        --cap-drop ALL \
        -v "${st}:/var/lib/lego" \
        -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
        -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
        -e "EXEC_PATH=/usr/local/bin/dxp4800-exec-dns" \
        -e "LEGO_CA_CERTIFICATES=/ci-minica/pebble-minica-ca.pem" \
        -e "E2E_CNAME_FROM=${CNAME_NAME}" \
        -e "E2E_CNAME_TARGET=${CNAME_TARGET}" \
        --entrypoint /usr/local/bin/lego \
        localhost/dxp4800-lego:1 accounts register --accept-tos \
            --path /var/lib/lego --server "${PEBBLE_DIR_URL}" \
            --email "${ACME_EMAIL}" --key-type ec384 >/dev/null \
        || return 1
    "${BUILDER}" run --rm --pod "${POD}" \
        --cap-drop ALL \
        -v "${st}:/var/lib/lego" \
        -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
        -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
        -e "EXEC_PATH=/usr/local/bin/dxp4800-exec-dns" \
        -e "LEGO_CA_CERTIFICATES=/ci-minica/pebble-minica-ca.pem" \
        -e "E2E_CNAME_FROM=${CNAME_NAME}" \
        -e "E2E_CNAME_TARGET=${CNAME_TARGET}" \
        --entrypoint /usr/local/bin/lego \
        localhost/dxp4800-lego:1 run --path /var/lib/lego \
            --server "${PEBBLE_DIR_URL}" --email "${ACME_EMAIL}" \
            --dns exec --key-type ec384 \
            --dns.resolvers "${RESOLVER}" \
            --dns.propagation.disable-ans --dns.propagation.disable-rns \
            "${d_args[@]}" >/dev/null \
        || return 1
}
# Publish a sidecar-issued cert as an ldap bundle. $1 = state dir,
# $2 = first -d name (lego storage key), $3 = destination ldap out dir.
sidecar_publish_ldap() {
    local st="$1" first="$2" dest="$3"
    mkdir -p "${dest}/ldap"
    chmod 777 "${dest}" "${dest}/ldap"
    cp "${st}/certificates/${first}.crt" "${dest}/ldap/cert.pem"
    cp "${st}/certificates/${first}.key" "${dest}/ldap/key.pem"
    cp "${st}/certificates/${first}.issuer.crt" "${dest}/ldap/chain.pem"
    chown 1736:1734 "${dest}/ldap/"*.pem
    chmod 640 "${dest}/ldap/"*.pem
}

phase_preflight() {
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
}

e2e_build_image() { # $1 = tag, $2 = containerfile
    # NAS-84: classified retry for the transient builder store race
    # (e.g. `layer not known`, which failed this E2E's heimdal build on
    # a clean rerun-green shape); persistent errors fail loud with the
    # full log, never silently retried.
    local _tag="$1" _cf="$2" _log
    _log="$(mktemp)"
    if ! run_with_classified_retry "${_log}" "${BUILD_RETRY_MAX_ATTEMPTS}" -- \
        "${BUILDER}" build --format docker -t "${_tag}" -f "${_cf}" "${IMG_DIR}"; then
        log "--- failed build log (${_tag}) ---"
        cat "${_log}" >&2 || true
        rm -f "${_log}" || true
        die "${_tag} image build failed (see log above)"
    fi
    rm -f "${_log}" || true
}

phase_images() {
# --- images ---------------------------------------------------------------
log "building localhost/dxp4800-{lego,ldap,heimdal,samba}:1"
e2e_build_image localhost/dxp4800-lego:1 "${IMG_DIR}/dxp4800-lego.Containerfile"
e2e_build_image localhost/dxp4800-ldap:1 "${IMG_DIR}/dxp4800-ldap.Containerfile"
e2e_build_image localhost/dxp4800-heimdal:1 "${IMG_DIR}/dxp4800-heimdal.Containerfile"
stage_ldap_sync_sources || die "LDAP sync source staging failed (samba build needs rust-ldap-sync/)"
e2e_build_image localhost/dxp4800-samba:1 "${IMG_DIR}/dxp4800-samba.Containerfile"
# The e2e-tools curl sidecar (sleep + curl; the distroless lego image
# no longer provides either).
e2e_build_image localhost/dxp4800-discovery:1 "${IMG_DIR}/dxp4800-discovery.Containerfile"
# Declaration linkage: the built image proves the pinned version.
LEGO_VER="$("${BUILDER}" run --rm --entrypoint lego localhost/dxp4800-lego:1 --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
DECL_VER="$(grep -E '^version: ' "${DECL}" | head -n 1 | sed 's/^version: //; s/-p[0-9]*$//')"
[[ "${LEGO_VER}" == "${DECL_VER}" ]] \
    || die "built lego ${LEGO_VER} != declared ${DECL_VER} (declaration -> execution mismatch)"
log "lego image matches its declaration (lego ${LEGO_VER})"
}

phase_stack() {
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
# The exec-DNS provider is the static helper baked into the lego image
# (distroless carries no shell for a script shebang); nothing is staged
# here anymore. EXEC_PATH below points at the baked helper.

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
    -e "EXEC_PATH=/usr/local/bin/dxp4800-exec-dns"
    -e "DXP4800_LEGO_DNS_SKIP_PROPAGATION=1"
    -e "E2E_CNAME_FROM=${CNAME_NAME}"
    -e "E2E_CNAME_TARGET=${CNAME_TARGET}"
)
}

cell_pn() {
# --- PN: wrong-TXT negative --------------------------------------------------
log "PN: wrong TXT must fail loud with no bundle"
if "${BUILDER}" run --rm --pod "${POD}" \
    --cap-drop ALL \
    -v "${WORK}/nlegostate:/var/lib/lego" \
    -v "${WORK}/nout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "E2E_CORRUPT=1" -e "DXP4800_LEGO_INITIAL_BACKOFF=0" \
    localhost/dxp4800-lego:1 >/dev/null 2>"${WORK}/neg.log"; then
    die "PN: issuance with a wrong TXT SUCCEEDED (must fail loud)"
fi
[[ ! -s "${WORK}/nout/${SVC}/cert.pem" ]] \
    || die "PN: a bundle was distributed despite validation failure"
log "PN proven: loud failure, no bundle"
}

cell_p2() {
# --- P2: good issuance ---------------------------------------------------------
log "P2: issuing via the entrypoint (declaration params + exec)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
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
P2_MARKER="${WORK}/legostate/ldap/.account-registered"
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
}

cell_p2b() {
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
}

cell_p2c() {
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
}

cell_p2d() {
# --- P2d: shared-state two-service issuance stays per-service -------------------
# The nas102 field shape: ONE run with services="ldap versitygw" on a
# shared state dir. The pre-fix layout shared one lego --path, so both
# bundles copied the same cert object and key (one 6-SAN union cert).
# Per-service homes must publish exact per-service SAN sets with
# separate keys and no shared store at the state root.
log "P2d: shared state must still publish separate keys + exact SANs"
mkdir -p "${WORK}/sistate" "${WORK}/siout"
chmod 777 "${WORK}/sistate" "${WORK}/siout"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-shared" \
    --cap-drop ALL \
    -v "${WORK}/sistate:/var/lib/lego" \
    -v "${WORK}/siout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "services=ldap versitygw" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P2d: shared-state container failed to start"
if ! wait_file "${WORK}/siout/ldap/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-shared 2>&1 | tail -20 >&2 || true
    die "P2d: no ldap bundle after 300s (entrypoint log above)"
fi
if ! wait_file "${WORK}/siout/versitygw/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-shared 2>&1 | tail -20 >&2 || true
    die "P2d: no versitygw bundle after 300s (entrypoint log above)"
fi
sleep 3
for f in cert.pem key.pem chain.pem; do
    [[ -s "${WORK}/siout/ldap/${f}" ]] || die "P2d: siout/ldap/${f} missing"
    [[ -s "${WORK}/siout/versitygw/${f}" ]] || die "P2d: siout/versitygw/${f} missing"
done
GOT_LDAP="$(leaf_dns "${WORK}/siout/ldap/cert.pem")"
[[ "${GOT_LDAP}" == "${WANT}" ]] || die "P2d: ldap SAN set differs (got [${GOT_LDAP}] want [${WANT}])"
GOT_VGW="$(leaf_dns "${WORK}/siout/versitygw/cert.pem")"
[[ "${GOT_VGW}" == "${WANT_VGW}" ]] || die "P2d: versitygw SAN set differs (got [${GOT_VGW}] want [${WANT_VGW}])"
[[ "$(fp_of "${WORK}/siout/ldap/cert.pem")" != "$(fp_of "${WORK}/siout/versitygw/cert.pem")" ]] \
    || die "P2d: ldap and versitygw share one key (the field defect)"
[[ -n "$(find "${WORK}/sistate/ldap/certificates" -name '*.crt' | head -n 1)" ]] \
    || die "P2d: no per-service ldap certificate store"
[[ -n "$(find "${WORK}/sistate/versitygw/certificates" -name '*.crt' | head -n 1)" ]] \
    || die "P2d: no per-service versitygw certificate store"
[[ ! -e "${WORK}/sistate/certificates" ]] \
    || die "P2d: shared certificate store at the state root (union risk)"
[[ -d "${WORK}/sistate/ldap/accounts" && -d "${WORK}/sistate/versitygw/accounts" ]] \
    || die "P2d: per-service accounts missing"
[[ ! -e "${WORK}/siout/ldap.prev" && ! -e "${WORK}/siout/versitygw.prev" ]] \
    || die "P2d: fresh publish must not create a previous generation"
S_SI_LDAP="$(serial_of "${WORK}/siout/ldap/cert.pem")"
S_SI_VGW="$(serial_of "${WORK}/siout/versitygw/cert.pem")"
log "P2d proven: separate keys, exact SANs, per-service homes (ldap ${S_SI_LDAP}, versitygw ${S_SI_VGW})"
"${BUILDER}" rm -f e2e-lego-shared >/dev/null 2>&1 || true
}

cell_p2e() {
# --- P2e: SAN-mismatched bundle is reissued, old kept as .prev ------------------
log "P2e: a bundle whose SANs differ from the declaration is reissued"
mkdir -p "${WORK}/mestate" "${WORK}/meout/ldap"
chmod 777 "${WORK}/mestate" "${WORK}/meout" "${WORK}/meout/ldap"
# Seed a validly-formed but wrong-SAN bundle (the field's leftover shape:
# a shared 6-SAN cert squatting on the ldap bundle).
openssl req -x509 -newkey rsa:2048 \
    -keyout "${WORK}/meout/ldap/key.pem" -out "${WORK}/meout/ldap/cert.pem" \
    -days 30 -nodes -subj "/CN=bogus.example.test" \
    -addext "subjectAltName=DNS:bogus.example.test,DNS:ldap.example.test" \
    2>/dev/null || die "P2e: cannot mint the seed bundle"
cp "${WORK}/meout/ldap/cert.pem" "${WORK}/meout/ldap/chain.pem"
# World-readable seed: the issuer runs as uid 1736 and must be able to
# read the squatting bundle to diagnose the SAN drift (the reissued
# bundle still gets production 1736:1734:640 via the publish path).
chmod 644 "${WORK}/meout/ldap/"*.pem
# Alpha.16.11 field shape (nas102): the stale per-service store ALSO
# holds the union-SAN leaf's full lego artifact set (crt/key/issuer.crt
# plus the .json resource record the renewal path reads). Resetting only
# the PEM trio orphans the .json and the next `lego run` dies on
# `certificates/${PRIMARY_FQDN}.crt: no such file` instead of issuing
# fresh — the exact 16.11 backoff-retry loop. Seed the whole set so the
# cell proves the reset clears it.
mkdir -p "${WORK}/mestate/ldap/certificates"
chmod 777 "${WORK}/mestate" "${WORK}/mestate/ldap" "${WORK}/mestate/ldap/certificates"
cp "${WORK}/meout/ldap/cert.pem" "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.crt"
cp "${WORK}/meout/ldap/key.pem" "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.key"
cp "${WORK}/meout/ldap/cert.pem" "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.issuer.crt"
python3 - "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}" "${WORK}/meout/ldap/cert.pem" "${WORK}/meout/ldap/key.pem" <<'PY'
import base64, json, sys
prefix, cert_pem, key_pem = sys.argv[1], open(sys.argv[2], 'rb').read(), open(sys.argv[3], 'rb').read()
json.dump({"domain": prefix.rsplit('/', 1)[-1],
           "certURL": "https://127.0.0.1:14000/my-order/seed",
           "certStableURL": "https://127.0.0.1:14000/my-order/seed",
           "privateKey": base64.b64encode(key_pem).decode(),
           "certificate": base64.b64encode(cert_pem).decode(),
           "issuerCertificate": base64.b64encode(cert_pem).decode(),
           "csr": base64.b64encode(b"seed").decode()},
          open(prefix + ".json", "w"))
PY
chmod 644 "${WORK}/mestate/ldap/certificates/"*
S_ME_SEED="$(serial_of "${WORK}/meout/ldap/cert.pem")"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-mismatch" \
    --cap-drop ALL \
    -v "${WORK}/mestate:/var/lib/lego" \
    -v "${WORK}/meout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P2e: container failed to start"
if ! wait_log e2e-lego-mismatch "differs from declared" 300; then
    "${BUILDER}" logs e2e-lego-mismatch 2>&1 | tail -20 >&2 || true
    die "P2e: SAN drift was not detected (entrypoint log above)"
fi
if ! wait_file "${WORK}/meout/ldap.prev/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-mismatch 2>&1 | tail -20 >&2 || true
    die "P2e: reissued bundle did not publish (entrypoint log above)"
fi
sleep 3
GOT_ME="$(leaf_dns "${WORK}/meout/ldap/cert.pem")"
[[ "${GOT_ME}" == "${WANT}" ]] || die "P2e: reissued SAN set differs (got [${GOT_ME}] want [${WANT}])"
[[ "$(serial_of "${WORK}/meout/ldap/cert.pem")" != "${S_ME_SEED}" ]] \
    || die "P2e: the mismatched seed bundle was not replaced"
GOT_PREV="$(leaf_dns "${WORK}/meout/ldap.prev/cert.pem")"
[[ "${GOT_PREV}" == "$(printf 'DNS:bogus.example.test\nDNS:ldap.example.test\n')" ]] \
    || die "P2e: the old generation was not kept as .prev (got [${GOT_PREV}])"
OWNER_ME="$(stat -c '%u:%g:%a' "${WORK}/meout/ldap/key.pem")"
[[ "${OWNER_ME}" == "1736:1734:640" ]] || die "P2e: reissued key.pem is ${OWNER_ME} (want production 1736:1734:640)"
# Alpha.16.11: the stale stored set (including the .json record) must be
# gone — replaced by the fresh issuance, not orphaned beside it. A
# leftover would carry the seed serial; the live store must match the
# published bundle instead.
S_ME_STORED="$(serial_of "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.crt")"
[[ "${S_ME_STORED}" == "$(serial_of "${WORK}/meout/ldap/cert.pem")" ]] \
    || die "P2e: stored cert does not match the published reissue (stale set survived the reset)"
[[ "${S_ME_STORED}" != "${S_ME_SEED}" ]] \
    || die "P2e: stale stored cert survived the reset (seed serial still live)"
# The seeded stale store held a .json resource record too: whatever .json
# is live now must be the fresh issuance record (valid JSON), never the
# orphaned seed the old reset left behind.
if [[ -e "${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.json" ]]; then
    python3 -c "import json; json.load(open('${WORK}/mestate/ldap/certificates/${PRIMARY_FQDN}.json'))" \
        || die "P2e: live .json record is not the fresh issuance (stale set survived the reset)"
fi
log "P2e proven: drift reissued, old generation kept as .prev"
"${BUILDER}" rm -f e2e-lego-mismatch >/dev/null 2>&1 || true
}

cell_p2f() {
# --- P2f: single-service runs leave no trace of other services -----------------
log "P2f: services=ldap alone must publish only ldap"
mkdir -p "${WORK}/s1state" "${WORK}/s1out"
chmod 777 "${WORK}/s1state" "${WORK}/s1out"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-single" \
    --cap-drop ALL \
    -v "${WORK}/s1state:/var/lib/lego" \
    -v "${WORK}/s1out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P2f: container failed to start"
if ! wait_file "${WORK}/s1out/ldap/cert.pem" 300; then
    "${BUILDER}" logs e2e-lego-single 2>&1 | tail -20 >&2 || true
    die "P2f: no ldap bundle after 300s (entrypoint log above)"
fi
sleep 3
GOT_S1="$(leaf_dns "${WORK}/s1out/ldap/cert.pem")"
[[ "${GOT_S1}" == "${WANT}" ]] || die "P2f: SAN set differs (got [${GOT_S1}] want [${WANT}])"
[[ ! -e "${WORK}/s1out/versitygw" ]] || die "P2f: unexpected versitygw bundle"
[[ ! -e "${WORK}/s1state/versitygw" ]] || die "P2f: unexpected versitygw state"
log "P2f proven: single-service run is unchanged"
"${BUILDER}" rm -f e2e-lego-single >/dev/null 2>&1 || true
}

cell_p2g() {
# --- P2g: reuse avoids reissue storms -------------------------------------------
log "P2g: a fresh bundle is reused with no ACME traffic"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-reuse" \
    --cap-drop ALL \
    -v "${WORK}/sistate:/var/lib/lego" \
    -v "${WORK}/siout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "services=ldap versitygw" \
    localhost/dxp4800-lego:1 >/dev/null \
    || die "P2g: container failed to start"
if ! wait_log e2e-lego-reuse "reused bundle" 120; then
    "${BUILDER}" logs e2e-lego-reuse 2>&1 | tail -20 >&2 || true
    die "P2g: fresh bundles were not reused (entrypoint log above)"
fi
sleep 3
[[ "$(serial_of "${WORK}/siout/ldap/cert.pem")" == "${S_SI_LDAP}" ]] \
    || die "P2g: ldap was reissued despite a fresh bundle"
[[ "$(serial_of "${WORK}/siout/versitygw/cert.pem")" == "${S_SI_VGW}" ]] \
    || die "P2g: versitygw was reissued despite a fresh bundle"
[[ ! -e "${WORK}/siout/ldap.prev" && ! -e "${WORK}/siout/versitygw.prev" ]] \
    || die "P2g: reuse must not rotate generations"
log "P2g proven: fresh bundles reused, serials unchanged"
"${BUILDER}" rm -f e2e-lego-reuse >/dev/null 2>&1 || true
}

cell_p2h() {
# --- P2h: failed renewal keeps the old bundle live ------------------------------
log "P2h: a failed renewal keeps the old bundle (fingerprint unchanged)"
mkdir -p "${WORK}/fbstate" "${WORK}/fbout"
chmod 777 "${WORK}/fbstate" "${WORK}/fbout"
cp -a "${WORK}/sistate/." "${WORK}/fbstate/"
cp -a "${WORK}/siout/." "${WORK}/fbout/"
FP_FB_BEFORE="$(fp_of "${WORK}/fbout/ldap/cert.pem")"
if "${BUILDER}" run --rm --pod "${POD}" --name "e2e-lego-failrenew" \
    --cap-drop ALL \
    -v "${WORK}/fbstate:/var/lib/lego" \
    -v "${WORK}/fbout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
    -v "${SCRIPT_DIR}/pebble-minica-ca.pem:/ci-minica/pebble-minica-ca.pem:ro" \
    "${LEGO_BASE_ENV[@]}" -e "E2E_CORRUPT=1" -e "DXP4800_LEGO_FORCE_RENEW=1" \
    -e "DXP4800_LEGO_INITIAL_BACKOFF=0" \
    localhost/dxp4800-lego:1 >/dev/null 2>"${WORK}/fbrenew-neg.log"; then
    die "P2h: renewal with poisoned challenges SUCCEEDED (must fail loud)"
fi
[[ "$(fp_of "${WORK}/fbout/ldap/cert.pem")" == "${FP_FB_BEFORE}" ]] \
    || die "P2h: the old bundle was modified by a failed renewal"
grep -qF "kept live" "${WORK}/fbrenew-neg.log" \
    || die "P2h: failure did not say the old bundle was kept live"
log "P2h proven: failed renewal is loud, old bundle untouched"
}

setup_consumer() {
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
}
cell_p3() {
# --- P3: LDAP serves the leaf + restart ------------------------------------------
log "P3: OpenLDAP serves the issued leaf (tls_source=letsencrypt)"
# Trust anchor for the verify step: Pebble's per-run root via its
# management API (documented for exactly this: "verify the complete
# trust chain ... in end-to-end tests"). Production equivalent: the
# LE root already present in the system bundle. The chain file alone
# carries only intermediates, so chain-only verification would fail
# even for a correct issuance — the bundle models prod correctly.
setup_consumer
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
"${BUILDER}" rm -f e2e-ldap >/dev/null 2>&1 || true
}

cell_p3c() {
# --- P3c: ldap starts on a superset bundle (coverage, not equality) --------------
# The field's leftover shape (6 SANs incl. the ldap triple) must start:
# extra names are allowed as long as every required name is covered.
log "P3c: ldap starts on a superset bundle"
sidecar_issue "${WORK}/c6state" \
    "${PRIMARY_FQDN}" "ldap.${DNS_ZONE}" "ldap.${PRIMARY_FQDN}" \
    "extra.${DNS_ZONE}" "s3.${DNS_ZONE}" "versitygw.${DNS_ZONE}" \
    || die "P3c: sidecar issuance failed"
sidecar_publish_ldap "${WORK}/c6state" "${PRIMARY_FQDN}" "${WORK}/c6out"
GOT_C6="$(leaf_dns "${WORK}/c6out/ldap/cert.pem")"
[[ "${GOT_C6}" == "$(printf 'DNS:extra.example.test\nDNS:ldap.example.test\nDNS:ldap.nas102.example.test\nDNS:nas102.example.test\nDNS:s3.example.test\nDNS:versitygw.example.test\n')" ]] \
    || die "P3c: sidecar SAN set is not the 6-name superset (got [${GOT_C6}])"
start_ldap e2e-ldap-super "${WORK}/c6out"
FP_C6_WANT="$(fp_of "${WORK}/c6out/ldap/cert.pem")"
FP_C6_GOT=""; ok=0
for _ in $(seq 1 60); do
    FP_C6_GOT="$(presented_fp e2e-ldap-super || true)"
    if [[ -n "${FP_C6_GOT}" ]]; then
        ok=1
        break
    fi
    sleep 2
done
if (( ok == 0 )); then
    "${BUILDER}" logs e2e-ldap-super 2>&1 | tail -30 >&2 || true
    die "P3c: ldaps never answered on the superset bundle (ldap log above)"
fi
[[ "${FP_C6_GOT}" == "${FP_C6_WANT}" ]] || die "P3c: presented [${FP_C6_GOT}] != superset [${FP_C6_WANT}]"
grep -qF "lacks required SANs" <<<"$("${BUILDER}" logs e2e-ldap-super 2>&1)" \
    && die "P3c: superset bundle was SAN-complained about"
log "P3c proven: superset bundle starts (coverage, not equality)"
"${BUILDER}" rm -f e2e-ldap-super >/dev/null 2>&1 || true
}

cell_p3d() {
# --- P3d: ldap refuses a bundle missing a required name (fail-closed) ------------
log "P3d: ldap refuses a bundle missing a required name"
sidecar_issue "${WORK}/m9state" "${PRIMARY_FQDN}" \
    || die "P3d: sidecar issuance failed"
sidecar_publish_ldap "${WORK}/m9state" "${PRIMARY_FQDN}" "${WORK}/m9out"
GOT_M9="$(leaf_dns "${WORK}/m9out/ldap/cert.pem")"
[[ "${GOT_M9}" == "DNS:${PRIMARY_FQDN}" ]] \
    || die "P3d: sidecar SAN set is not the single name (got [${GOT_M9}])"
start_ldap e2e-ldap-missing "${WORK}/m9out"
REFUSED=0
for _ in $(seq 1 60); do
    if grep -qF "lacks required SANs" <<<"$("${BUILDER}" logs e2e-ldap-missing 2>&1)"; then
        REFUSED=1
        break
    fi
    sleep 2
done
if (( REFUSED != 1 )); then
    die "P3d: missing-name bundle did not fail loud (no SAN complaint)"
fi
sleep 3
[[ "$("${BUILDER}" inspect e2e-ldap-missing --format '{{.State.Running}}' 2>/dev/null)" != "true" ]] \
    || die "P3d: ldap is still running on a bundle missing required names"
log "P3d proven: missing required name refuses loud, container stays down"
"${BUILDER}" rm -f e2e-ldap-missing >/dev/null 2>&1 || true
}

cell_p3b() {
# P3b below binds through e2e-ldap again (provisioned entries live in
# WORK/out), so put the standard bundle back on line.
start_ldap e2e-ldap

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
wait_log e2e-samba "LDAP sync ok (subscribed change event)" 90 \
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
}

cell_p4() {
# --- P4: ARI observation (record, never gate) -------------------------------------
log "P4: ARI observation run (non-forced, debug log)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-ari" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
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
}

cell_p5() {
# --- P5: forced renewal replaces the leaf -------------------------------------------
log "P5: forced renewal must replace the leaf"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-force" \
    --cap-drop ALL \
    -v "${WORK}/legostate:/var/lib/lego" \
    -v "${WORK}/out:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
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
}

cell_p6() {
# --- P6: account state B marker mismatch -------------------------------------------
log "P6: marker server/email mismatch must re-evaluate registration and rewrite marker"
mkdir -p "${WORK}/bmstate" "${WORK}/bmout"
chmod 777 "${WORK}/bmstate" "${WORK}/bmout"
cp -a "${WORK}/legostate/." "${WORK}/bmstate/"
BM_MARKER="${WORK}/bmstate/ldap/.account-registered"
printf 'server=%s\nemail=wrong@example.invalid\nregistered_at=1970-01-01T00:00:00Z\n' \
    "${PEBBLE_DIR_URL}" >"${BM_MARKER}"
chown 1736:1736 "${BM_MARKER}"
chmod 600 "${BM_MARKER}"
BM_ACCT_JSON="$(find "${WORK}/bmstate/ldap/accounts" -name account.json | head -n 1)"
BM_KEY="$(find "${WORK}/bmstate/ldap/accounts" -name '*.key' | head -n 1)"
BM_URL_BEFORE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["registration"]["accountURL"])' "${BM_ACCT_JSON}")"
BM_SHA_BEFORE="$(sha256sum "${BM_KEY}" | cut -d' ' -f1)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-bm" \
    --cap-drop ALL \
    -v "${WORK}/bmstate:/var/lib/lego" \
    -v "${WORK}/bmout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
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
}

cell_p7() {
# --- P7: account state C unregistered key -> accountDoesNotExist recovery ----------
log "P7: C unregistered key state must recover via real accountDoesNotExist and touch only its account dir"
mkdir -p "${WORK}/cstate" "${WORK}/cout"
chmod 777 "${WORK}/cstate" "${WORK}/cout"
C_HOST="$(printf '%s' "${PEBBLE_DIR_URL#*://}" | cut -d/ -f1 | sed 's/[:/\\]/_/g')"
C_ACCT="${WORK}/cstate/ldap/accounts/${C_HOST}/${ACME_EMAIL}"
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
mkdir -p "${WORK}/cstate/ldap/accounts/other.invalid/other@example.invalid"
printf 'decoy-account\n' >"${WORK}/cstate/ldap/accounts/other.invalid/other@example.invalid/account.json"
printf 'state-sentinel\n' >"${WORK}/cstate/.state-sentinel"
chown -R 1736:1736 "${WORK}/cstate"
chmod 600 "${WORK}/cstate/.state-sentinel" "${C_ACCT}/${ACME_EMAIL}.key"
C_SHA_BEFORE="$(sha256sum "${C_ACCT}/${ACME_EMAIL}.key" | cut -d' ' -f1)"
C_DECOY_SHA_BEFORE="$(sha256sum "${WORK}/cstate/ldap/accounts/other.invalid/other@example.invalid/account.json" | cut -d' ' -f1)"
"${BUILDER}" run -d --pod "${POD}" --name "e2e-lego-c" \
    --cap-drop ALL \
    -v "${WORK}/cstate:/var/lib/lego" \
    -v "${WORK}/cout:/lego-out" \
    -v "${WORK}/lego.env:/run/secrets/lego.env:ro" \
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
[[ "$(sha256sum "${WORK}/cstate/ldap/accounts/other.invalid/other@example.invalid/account.json" | cut -d' ' -f1)" == "${C_DECOY_SHA_BEFORE}" ]] \
    || die "C: decoy other-server account was modified"
[[ -s "${WORK}/cstate/.state-sentinel" ]] || die "C: removal wiped unrelated state sentinel"
grep -qx "server=${PEBBLE_DIR_URL}" "${WORK}/cstate/ldap/.account-registered" \
    || die "C: marker not written after recovery"
grep -qx "email=${ACME_EMAIL}" "${WORK}/cstate/ldap/.account-registered" \
    || die "C: marker lacks current email after recovery"
log "P7 proven: C accountDoesNotExist detected from real lego output, only current account dir replaced, decoy+state kept"
"${BUILDER}" rm -f e2e-lego-c >/dev/null 2>&1 || true
}

cell_p8() {
# --- P8: account state D registered key, registration:null, marker absent ----------
log "P8: D registered key with registration:null and no marker must resolve existing account without recreating"
mkdir -p "${WORK}/dstate" "${WORK}/dout"
chmod 777 "${WORK}/dstate" "${WORK}/dout"
cp -a "${WORK}/legostate/ldap" "${WORK}/dstate/ldap"
rm -f "${WORK}/dstate/ldap/.account-registered"
D_ACCT_JSON="$(find "${WORK}/dstate/ldap/accounts" -name account.json | head -n 1)"
D_KEY="$(find "${WORK}/dstate/ldap/accounts" -name '*.key' | head -n 1)"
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
grep -qx "server=${PEBBLE_DIR_URL}" "${WORK}/dstate/ldap/.account-registered" \
    || die "D: marker not written after existing-key resolution"
grep -qx "email=${ACME_EMAIL}" "${WORK}/dstate/ldap/.account-registered" \
    || die "D: marker lacks current email after existing-key resolution"
log "P8 proven: D resolved existing registered key (key SHA and account URL unchanged, marker written)"
"${BUILDER}" rm -f e2e-lego-d >/dev/null 2>&1 || true
}

cell_p9() {
# --- P9: account state E other failure preserves state ------------------------------
log "P9: E network failure must preserve state, fail loud, and retries must not enter C removal"
mkdir -p "${WORK}/estate" "${WORK}/eout"
chmod 777 "${WORK}/estate" "${WORK}/eout"
E_SERVER="https://127.0.0.1:1/dir"
E_HOST="$(printf '%s' "${E_SERVER#*://}" | cut -d/ -f1 | sed 's/[:/\\]/_/g')"
E_ACCT="${WORK}/estate/ldap/accounts/${E_HOST}/${ACME_EMAIL}"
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
}


# --- group dispatch ------------------------------------------------------------
# CI matrix (app-images.yml): each group owns a job with its own
# pebble/challtestsrv/pod (script-level parallelism would share challtestsrv
# DNS history and poison state, so groups split at the job level).
# Every group reruns the cheap prologue (preflight, images, stack). A group
# needing another cell's state re-runs that cell as setup (linkage, update
# and accounts re-issue via cell_p2; the update group also runs
# setup_consumer; P2g/P2h reuse P2d's dirs inside the field group).
# No scenario, negative cell or read-back is dropped: `all` runs the exact
# historical serial order for local runs.
#
# Groups (scenario -> primary group; setup re-runs noted):
#   issuance: PN, P2(+A), P2b, P2c
#   field:    P2d, P2e, P2f, P2g(+P2d state), P2h(+P2d state)
#   linkage:  P2(setup), P3, P3c, P3d, P3b
#   update:   P2(setup), setup_consumer, P4(+B), P5
#   accounts: P2(setup), P6, P7, P8, P9
GROUP="all"
if [[ "${1:-}" == "--group" ]]; then
    GROUP="${2:?usage: run-e2e.sh [--group all|issuance|field|linkage|update|accounts]}"
elif [[ -n "${1:-}" ]]; then
    die "usage: run-e2e.sh [--group all|issuance|field|linkage|update|accounts]"
fi

receipt() {
    {
        printf 'E2E-OK pebble-lego group=%s\n' "${GROUP}"
        case "${GROUP}" in
            issuance) printf 'serials: ldap=%s\n' "${S1}" ;;
            field) printf 'serials: shared-ldap=%s shared-vgw=%s\n' "${S_SI_LDAP}" "${S_SI_VGW}" ;;
            linkage) printf 'serials: ldap=%s\n' "${S1}" ;;
            update)
                printf 'serials: first=%s observed=%s renewed=%s\n' "${S1}" "${S2}" "${S3}"
                cat "${WORK}/ari.txt" ;;
            accounts) printf 'serials: ldap=%s\n' "${S1}" ;;
            all)
                printf 'sans: %s\n' "$(tr '\n' ',' <<<"${WANT}" | sed 's/,$//')"
                printf 'serials: first=%s observed=%s renewed=%s\n' "${S1}" "${S2}" "${S3}"
                cat "${WORK}/ari.txt" ;;
        esac
    } | tee /dev/stderr
}

group_issuance() { phase_preflight; phase_images; phase_stack; cell_pn; cell_p2; cell_p2b; cell_p2c; receipt; }
group_field() { phase_preflight; phase_images; phase_stack; cell_p2d; cell_p2e; cell_p2f; cell_p2g; cell_p2h; receipt; }
group_linkage() { phase_preflight; phase_images; phase_stack; cell_p2; cell_p3; cell_p3c; cell_p3d; cell_p3b; receipt; }
group_update() { phase_preflight; phase_images; phase_stack; cell_p2; setup_consumer; cell_p4; cell_p5; receipt; }
group_accounts() { phase_preflight; phase_images; phase_stack; cell_p2; cell_p6; cell_p7; cell_p8; cell_p9; receipt; }
group_all() { phase_preflight; phase_images; phase_stack; cell_pn; cell_p2; cell_p2b; cell_p2c; cell_p2d; cell_p2e; cell_p2f; cell_p2g; cell_p2h; cell_p3; cell_p3c; cell_p3d; cell_p3b; cell_p4; cell_p5; cell_p6; cell_p7; cell_p8; cell_p9; receipt; }

case "${GROUP}" in
    issuance) group_issuance ;;
    field) group_field ;;
    linkage) group_linkage ;;
    update) group_update ;;
    accounts) group_accounts ;;
    all) group_all ;;
    *) die "unknown group '${GROUP}' (want all|issuance|field|linkage|update|accounts)" ;;
esac
