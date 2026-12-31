#!/usr/bin/env bash
# Build, smoke-test and save the tool images (smart/iscsi/borg/samba/ldap/heimdal/lego/discovery/versitygw).
#
# Usage:
#   tools/build-tool-images.sh [--version X.Y.Z[-suffix]] [--output-dir DIR]
#                              [--builder podman|docker] [--roundtrip] [--dry-run]
#                              [--only app[,app...]] [--push] [--cell NAME]
#   --cell base|A|C|B1|B2|D1|D23 runs one samba converge-switch E2E cell
#   (CELL passthrough) after the samba build and exits before save/
#   roundtrip/push: the app-images samba-cells matrix runs one cell per
#   runner. If DXP4800_CELL_TARBALL_DIR points at saved tarballs, the
#   cell loads them instead of rebuilding (artifact handoff: the matrix
#   downloads the publish-built tarballs, so cells never rebuild).
#   (--only takes one app or a comma-separated subset; the negatives use
#   two tiny apps so a tarball swap is possible in one invocation)
#
# The Containerfiles live next to this script (tools/tool-images/); the
# shared base pin (base.pin) is the digest anchor, except samba, which
# tracks Samba 4.25.4 from Debian forky and therefore pins base-forky.pin. Tags stay the
# consumer contract (localhost/dxp4800-<job>:1). Each image is smoke-tested
# by running a harmless probe INSIDE the image (smartctl/borg --version,
# targetcli --version, samba's provisioned-domain self-test — never a
# network peer beyond the image's own loopback), then saved
# with `podman save` + deterministic gzip to
#   <output-dir>/dxp4800-tool-<job>_<version>.tar.gz
# plus a SHA256SUMS.tools covering exactly those tarballs. Images
# build in docker format (podman drops HEALTHCHECK silently for OCI,
# which would void the genuine iscsi probe); healthcheck_kept proves the
# metadata survived, and the smoke runs as the image USER (a probe that
# only passes as root fails here by design).
#
# GHCR publish (alpha.13): --only <job> restricts the build to one app and
# --push additionally tags the proven image with the app's canonical GHCR
# ref (the `image:` line of its *.app.yaml, e.g.
# ghcr.io/chalharu/dxp4800-smart:7.4-p0) and pushes it. Local use only: the
# app-images workflow builds once with --roundtrip, trivy-scans the saved
# tarball, then loads THAT tarball and pushes it (single-build, PM-13), so
# the scanned bytes are the published bytes with no rebuild in between.
# Versions live in the app declarations, never in this script.
#
# The acceptance bar is "built" PLUS "the artifact loads and runs": with
# --roundtrip (CI sets it) the script removes the built images, reloads
# them from the just-written tarballs with `podman load`, and smokes the
# RELOADED images — so what is published is byte-for-byte what was proven.
# Without --roundtrip (local default) the built images stay loaded and the
# smoke runs on them; the tarballs are still the distribution payload.
#
# Host builds are NOT supported: plain `podman build` needs netavark, and
# netavark needs the host nftables the thin image deliberately lacks (the
# 2026-12-09 hardware failure). Build here (CI/dev machine) and publish
# via GHCR; the site pulls the pinned digest. No tool tarballs ship in
# the OS Release and the deploy path loads none.
#
# Fifteenth-review item 4: DXP4800_HANDOFF_ONLY_JOBS (space-separated job
# subset, default empty) marks handoff copies: they are built and saved
# for the samba-cells artifact handoff but neither smoked nor roundtripped
# here. Their canonical legs run the full smoke + roundtrip, and the cells
# run the full E2E on these exact handed-off bytes (a corrupt tarball
# fails the cell load loudly, and the E2E proves function) — no proof is
# removed, only the duplication with the canonical legs.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
IMG_DIR="${SCRIPT_DIR}/tool-images"
# NAS-84: builder error classification (transient store-race retry vs
# loud fail). Sourced for classify_builder_error/run_with_classified_retry.
# shellcheck disable=SC1091
source "${IMG_DIR}/build-retry-classify.sh"
# NAS-84: bounded retry budget for transient builder flakes. Attempts are
# logged per-try (never silent); persistent/unclassified errors fail fast.
BUILD_RETRY_MAX_ATTEMPTS="${DXP4800_BUILD_RETRY_MAX_ATTEMPTS:-2}"

VERSION=""
OUTPUT_DIR="${REPO_ROOT}/out"
BUILDER=""
ROUNDTRIP=0
DRY_RUN=0
ONLY=""
PUSH=0
CELL_MODE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="${2:?}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
        --builder) BUILDER="${2:?}"; shift 2 ;;
        --roundtrip) ROUNDTRIP=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --only) ONLY="${2:?}"; shift 2 ;;
        --push) PUSH=1; shift ;;
        --cell) CELL_MODE="${2:?}"; shift 2 ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/builder/version.conf"
    : "${IMAGE_VERSION:?IMAGE_VERSION missing in builder/version.conf}"
    VERSION="${IMAGE_VERSION}"
fi
[[ "${VERSION}" =~ ^[0-9]+(\.[0-9]+)+(-[A-Za-z0-9.]+)?$ ]] \
    || { echo "error: --version is not numeric dotted with optional suffix: ${VERSION}" >&2; exit 2; }

if [[ -z "${BUILDER}" ]]; then
    if command -v podman >/dev/null 2>&1; then
        BUILDER="podman"
    elif command -v docker >/dev/null 2>&1; then
        BUILDER="docker"
    else
        echo "error: neither podman nor docker found (one must build the images)" >&2
        exit 1
    fi
fi
case "${BUILDER}" in
    podman|docker) ;;
    *) echo "error: --builder must be podman or docker" >&2; exit 2 ;;
esac

# Production ceiling mirror (NAS-51): every ldap container runs with the
# deployed ceiling (~1M inherited) so the entrypoint can set NOFILE to
# exactly 16384. Without this the clamp would die loud on the runtime's
# small default hard limit, and the smoke's raise-path proof (1024 up
# to 16384) could never run.
LDAP_NOFILE_ARGS=(--ulimit nofile=1048576:1048576)

JOBS="smart iscsi borg samba ldap heimdal lego discovery versitygw notify-gmail notify-line"
if [[ -n "${ONLY}" ]]; then
    # Comma-separated subset for the load-back tamper negatives (two tiny
    # apps so a tarball swap is possible in one invocation). Every element
    # is validated against the known list — an unknown name fails here,
    # never as a silent skip of an app.
    JOBS=""
    IFS=',' read -r -a ONLY_APPS <<< "${ONLY}"
    for only_app in "${ONLY_APPS[@]}"; do
        case "${only_app}" in
            smart|iscsi|borg|samba|ldap|heimdal|lego|discovery|versitygw|notify-gmail|notify-line) JOBS="${JOBS} ${only_app}" ;;
            *) echo "error: --only must be a comma-separated subset of: smart, iscsi, borg, samba, ldap, heimdal, lego, discovery, versitygw, notify-gmail, notify-line (got '${ONLY}')" >&2; exit 2 ;;
        esac
    done
    JOBS="${JOBS# }"
    [[ -n "${JOBS}" ]] || { echo "error: --only selected no apps (got '${ONLY}')" >&2; exit 2; }
fi

case "${CELL_MODE:-}" in
    "") ;;
    base|A|C|B1|B2|D1|D23)
        [[ -z "${ONLY}" || "${ONLY}" == "samba" ]] \
            || { echo "error: --cell requires --only samba (got '${ONLY}')" >&2; exit 2; }
        [[ "${PUSH}" -eq 0 && "${ROUNDTRIP}" -eq 0 ]] \
            || { echo "error: --cell cannot be combined with --push/--roundtrip" >&2; exit 2; }
        JOBS="samba"
        export CELL="${CELL_MODE}"
        ;;
    *) echo "error: --cell must be one of base A C B1 B2 D1 D23 (got '${CELL_MODE}')" >&2; exit 2 ;;
esac

# ghcr_ref <job>: the canonical GHCR ref from the app declaration.
ghcr_ref() {
    grep -E '^image: ' "${IMG_DIR}/dxp4800-$1.app.yaml" | awk '{print $2}'
}

# smoke_probe <job> <image>: harmless in-image probe; fails loudly otherwise.
# Runs as the image USER (non-root by construction) — a probe that only
# passes as root would fail here, which is exactly what this proves.
# The iscsi probe runs with the two production caps (the Quadlet grants
# the same): targetcli takes its lockfile under /var/run, which needs
# DAC_OVERRIDE for a non-root uid.
# kstash_mkey <heimdal-state-dir> <realm>: throwaway master key with
# the images' kstash (no host packages). kstash embeds the default realm
# of its KRB5_CONFIG into the m-key file, and seal/unseal fail when it
# does not match the operation realm — so the config is explicit here,
# never the image's empty default. Production shape 1735:1734 0640.
kstash_mkey() {
    local _statedir="$1" _realm="$2"
    printf '[libdefaults]\n\tdefault_realm = %s\n' "${_realm}" >"${_statedir}/kstash-krb5.conf"
    "${BUILDER}" run --rm --entrypoint kstash \
        -v "${_statedir}/kstash-krb5.conf:/tmp/kstash-krb5.conf:ro" \
        -v "${_statedir}:/out" \
        -e KRB5_CONFIG=/tmp/kstash-krb5.conf \
        "${heimdal_img}" --random-key -k /out/m-key >/dev/null \
        || { echo "error: host-side kstash failed" >&2; return 1; }
    [[ -s "${_statedir}/m-key" ]] || { echo "error: kstash produced no m-key" >&2; return 1; }
    chown 1735:1734 "${_statedir}/m-key" \
        || { echo "error: chown 1735:1734 m-key failed" >&2; return 1; }
    chmod 640 "${_statedir}/m-key" \
        || { echo "error: chmod 640 m-key failed" >&2; return 1; }
    local _owner
    _owner="$(stat -c '%u:%g:%a' "${_statedir}/m-key" 2>/dev/null || echo '?')"
    [[ "${_owner}" == "1735:1734:640" ]] \
        || { echo "error: m-key is ${_owner} (want production 1735:1734:640)" >&2; return 1; }
    local _mkey_strings
    _mkey_strings="$(strings "${_statedir}/m-key" 2>/dev/null || true)"
    if ! grep -qF "${_realm}" <<<"${_mkey_strings}"; then
        echo "error: m-key does not embed realm ${_realm} (kstash ran without realm config?)" >&2
        return 1
    fi
    echo "m-key OK: 1735:1734:640, realm ${_realm} embedded (production)"
}

# smoke_ldap <ldap-img>: single-container directory proof.# smoke_ldap <ldap-img>: single-container directory proof. The master
# key is generated on the host with the Heimdal image's kstash (images
# carry no other app's binaries) and mounted in; the smoke then proves
# provision + ldappasswd sync + negatives + ldaps + backup round-trip,
# plus the missing-m-key startup/bind and fail-closed transition
# (constraint violation -> restart enables sync/reset).
smoke_ldap() {
    local ldap_img="$1" heimdal_img="localhost/dxp4800-heimdal:1"
    local out="" rc=0
    if ! "${BUILDER}" image exists "${heimdal_img}" >/dev/null 2>&1; then
        echo "==> building on-demand ${heimdal_img} for the ldap smoke (kstash only)"
        "${BUILDER}" build --format docker -t "${heimdal_img}" \
            -f "${IMG_DIR}/dxp4800-heimdal.Containerfile" "${IMG_DIR}"
    fi
    local work
    work="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'" RETURN
    mkdir -p "${work}/heimdal-state" "${work}/ldapstate" "${work}/ldap-ca"
    chmod 777 "${work}/heimdal-state" "${work}/ldapstate" "${work}/ldap-ca"
    # Smoke identity (must match the entrypoint's throwaway smoke values).
    local realm="SMOKE.TEST" suffix="dc=smoke,dc=test" fqdn="ldap.smoke.test"
    kstash_mkey "${work}/heimdal-state" "${realm}" || return 1
    out="$("${BUILDER}" run --rm \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        "${LDAP_NOFILE_ARGS[@]}" \
        --add-host "ldap.smoke.test:127.0.0.1" \
        -v "${work}/heimdal-state:/heimdal-state:ro" \
        -v "${work}/heimdal-state/m-key:/mkey:ro" \
        -v "${work}/ldapstate:/var/lib/ldap" \
        -v "${work}/ldap-ca:/ldap-ca" \
        -e DXP4800_LDAP_SMOKE=1 \
        -e DXP4800_LDAP_MKEY_FILE=/mkey \
        -e DXP4800_LDAP_SMOKE_HOST_MOUNTS=1 \
        -e state_host_path=/mnt/tank/appdata/ldap \
        -e ca_host_dir=/mnt/tank/appdata/ldap-ca \
        "${ldap_img}" --smoke 2>&1)" || rc=$?
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "error: ldap smoke container exited ${rc} (output above)" >&2
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    case "${out}" in
        *SMOKE-OK*) : ;;
        *) echo "error: ldap smoke failed (unexpected output above)" >&2
            rm -rf "${work}"
            trap - RETURN
            return 1 ;;
    esac
    # Host!=guest persistent readback: artifacts created at the guest
    # mount paths must be visible on the host mount sources.
    if [[ ! -f "${work}/ldapstate/slapd.d/cn=config.ldif" \
        || ! -s "${work}/ldap-ca/ca-cert.pem" \
        || ! -d "${work}/ldapstate/backup" ]]; then
        echo "error: ldap host!=guest readback failed (guest artifacts not visible on host mounts)" >&2
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    echo "host!=guest readback OK: ldap state + CA created at guest paths persisted on host mounts"
    rm -rf "${work}"
    trap - RETURN
    echo "smoke OK: ${ldap_img} (sync + negatives + ldaps + backup)"
}

# smoke_heimdal_via_ldap <heimdal-img>: directory + KDC proof. A
# throwaway LDAP container serves the empty DIT; the heimdal container
# proves realm init + identity sync + rotation + drift + keytab export
# against it, with closed admin ports.
smoke_heimdal_via_ldap() {
    local heimdal_img="$1" ldap_img="localhost/dxp4800-ldap:1"
    local out="" rc=0
    if ! "${BUILDER}" image exists "${ldap_img}" >/dev/null 2>&1; then
        echo "==> building on-demand ${ldap_img} for the heimdal pod smoke"
        "${BUILDER}" build --format docker -t "${ldap_img}" \
            -f "${IMG_DIR}/dxp4800-ldap.Containerfile" "${IMG_DIR}"
    fi
    local work pod ldap_name
    work="$(mktemp -d)"
    mkdir -p "${work}/ldapstate" "${work}/heimdalstate" "${work}/castate"
    chmod 777 "${work}/ldapstate" "${work}/heimdalstate" "${work}/castate"
    local realm="SMOKE.TEST" suffix="dc=smoke,dc=test" fqdn="kdc.smoke.test" pass="Smoke-Pod-Pass-9" reader_pass="Smoke-Reader-Pass-9"
    printf 'LDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s\n' "${pass}" "${reader_pass}" >"${work}/ldap.env"
    chown 1734:1734 "${work}/ldap.env" || { echo "error: chown ldap.env failed" >&2; rm -rf "${work}"; return 1; }
    chmod 600 "${work}/ldap.env" || { echo "error: chmod ldap.env failed" >&2; rm -rf "${work}"; return 1; }
    printf 'LDAP_ADMIN_PASS=%s\n' \
        "${pass}" >"${work}/heimdal.env"
    chown 1735:1735 "${work}/heimdal.env" || { echo "error: chown heimdal.env failed" >&2; rm -rf "${work}"; return 1; }
    chmod 600 "${work}/heimdal.env" || { echo "error: chmod heimdal.env failed" >&2; rm -rf "${work}"; return 1; }
    pod="$("${BUILDER}" pod create --add-host "${fqdn}:127.0.0.1" 2>&1)" || { echo "error: pod create failed (${pod})" >&2; rm -rf "${work}"; return 1; }
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'; '${BUILDER}' pod rm -f '${pod}' >/dev/null 2>&1 || true" RETURN
    # Master key on the host with the images' kstash (no host packages):
    # throwaway m-key, production shape 1735:1734 0640. The LDAP side
    # needs it at provision (smbk5pwd krb5 enable seals with it).
    kstash_mkey "${work}/heimdalstate" "${realm}" || return 1
    ldap_name="ldap-${$}"
    "${BUILDER}" run -d --pod "${pod}" --name "${ldap_name}" \
        -v "${work}/ldapstate:/var/lib/ldap" \
        -v "${work}/castate:/ldap-ca" \
        -v "${work}/heimdalstate:/heimdal-state:ro" \
        -v "${work}/ldap.env:/run/secrets/ldap.env:ro" \
        -e realm="${realm}" -e suffix="${suffix}" -e server_fqdn="${fqdn}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        "${LDAP_NOFILE_ARGS[@]}" \
        "${ldap_img}" >/dev/null \
        || { echo "error: ldap container failed to start" >&2; return 1; }
    for _ in $(seq 1 30); do
        if [[ -s "${work}/castate/ca-cert.pem" ]]; then break; fi
        sleep 1
    done
    [[ -s "${work}/castate/ca-cert.pem" ]] \
        || { echo "error: LDAP did not publish the CA" >&2; "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -10 >&2; return 1; }
    echo "LDAP up + CA published (pod)"
    # Readiness is the seeded tree, not just the CA: the Heimdal init
    # writes into ou=people (create-base) and fails closed when it is
    # missing. Poll the directory itself (admin bind from the pod).
    _ldap_ready=0
    for _ in $(seq 1 30); do
        if "${BUILDER}" exec "${ldap_name}" ldapsearch -x \
                -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ \
                -b "ou=people,${suffix}" -s base dn >/dev/null 2>&1; then
            _ldap_ready=1
            break
        fi
        sleep 1
    done
    (( _ldap_ready == 1 )) \
        || { echo "error: LDAP did not seed ou=people" >&2; "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -10 >&2; return 1; }
    echo "LDAP seeded (ou=people present)"
    mkdir -p "${work}/shared" && chmod 777 "${work}/shared"
    out="$("${BUILDER}" run --rm --pod "${pod}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        -v "${work}/heimdalstate:/var/lib/heimdal" \
        -v "${work}/shared:/keytab" \
        -v "${work}/heimdalstate/m-key:/mkey:ro" \
        -v "${work}/castate:/etc/ldap-ca:ro" \
        -v "${work}/heimdal.env:/run/secrets/heimdal.env:ro" \
        -e DXP4800_HEIMDAL_SMOKE=1 \
        -e DXP4800_HEIMDAL_SMOKE_HOST_MOUNTS=1 \
        -e DXP4800_HEIMDAL_MKEY_FILE=/mkey \
        -e state_host_path=/mnt/tank/appdata/heimdal \
        -e keytab_host_dir=/mnt/tank/appdata/krb5 \
        -e realm="${realm}" -e suffix="${suffix}" -e server_fqdn="${fqdn}" \
        -e DXP4800_HEIMDAL_CA_FILE=/etc/ldap-ca/ca-cert.pem \
        -e DXP4800_HEIMDAL_ADMIN_PASS="${pass}" \
        "${heimdal_img}" --smoke 2>&1)" || rc=$?
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "error: heimdal smoke container exited ${rc} (output above)" >&2
        echo "--- ldap container log tail ---" >&2
        "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -20 >&2 || true
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    case "${out}" in
        *SMOKE-OK*) : ;;
        *) echo "error: heimdal smoke failed (unexpected output above)" >&2
            "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
            rm -rf "${work}"
            trap - RETURN
            return 1 ;;
    esac
    if [[ ! -s "${work}/shared/nas.keytab" \
        || ! -f "${work}/heimdalstate/dxp4800-heimdal.env" ]]; then
        echo "error: heimdal host!=guest readback failed (guest artifacts not visible on host mounts)" >&2
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    echo "host!=guest readback OK: heimdal state + keytab created at guest paths persisted on host mounts"
    "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
    rm -rf "${work}"
    trap - RETURN
    echo "smoke OK: ${heimdal_img} (realm + sync + rotation + drift + keytab via throwaway LDAP)"
}

# smoke_samba_via_heimdal <samba-img>: production distribution path
# proof. LDAP + Heimdal containers provision the directory, sync the
# test principals and export <shared>/nas.keytab (+ a wrong-service
# nas.bad); the samba container consumes it via the :ro mount at
# /etc/samba/keytab and starts through run_member-equivalent steps,
# proving Kerberos success. No KDC binaries in the samba image.
smoke_samba_via_heimdal() {
    local samba_img="$1" ldap_img="localhost/dxp4800-ldap:1" heimdal_img="localhost/dxp4800-heimdal:1"
    local out="" rc=0
    # The matrix builds samba alone; build ldap + heimdal on demand for
    # the pod (same base pin, same builder flags as the normal path).
    for _img in "${ldap_img}" "${heimdal_img}"; do
        if ! "${BUILDER}" image exists "${_img}" >/dev/null 2>&1; then
            local _app="${_img##*/dxp4800-}"
            _app="${_app%%:*}"
            echo "==> building on-demand ${_img} for the samba pod smoke"
            "${BUILDER}" build --format docker -t "${_img}" \
                -f "${IMG_DIR}/dxp4800-${_app}.Containerfile" "${IMG_DIR}"
        fi
    done
    local work shared ldapstate heimdalstate castate sambastate privateguest pod ldap_name heimdal_name op_pid=""
    work="$(mktemp -d)"
    shared="${work}/shared"
    ldapstate="${work}/ldapstate"
    heimdalstate="${work}/heimdalstate"
    castate="${work}/castate"
    # Empty production-shaped state volume: hides the image layer's
    # package-created /var/lib/samba/private so the smoke reproduces the
    # nas102 fresh-volume path (write_smb_conf must init private/passdb
    # before reconcile calls smbpasswd).
    sambastate="${work}/sambastate"
    # Production-shaped Private volume: private_host_path (/mnt/tank/private)
    # is only the volume source name and must never be created in the
    # container; private_guest_path (/mnt/private) is the mounted target
    # where the entrypoint creates per-user 0700 dirs.
    privateguest="${work}/privateguest"
    mkdir -p "${shared}" "${ldapstate}" "${heimdalstate}" "${castate}" "${sambastate}" "${privateguest}" "${work}/ctl"
    chmod 700 "${sambastate}"
    chmod 755 "${privateguest}"
    # Throwaway pod dirs are world-writable (production uses chown
    # 1734:1734 / 1735:1734 0750 datasets instead). ctl is the request/
    # response directory between the samba smoke and the host-side LDAP
    # operator proxy (the smoke itself never gets the admin password).
    chmod 777 "${shared}" "${ldapstate}" "${heimdalstate}" "${castate}" "${work}/ctl"
    local realm="SMOKE.TEST" suffix="dc=smoke,dc=test" fqdn="nas.smoke.test" pass="Smoke-Test-Pass-9" pass2="Smoke-Test-Pass-10" reader_pass="Smoke-Reader-Pass-9"
    # LDAP-canonical secrets: admin + reader in one envelope; generation
    # renders filtered copies (ldap=both, heimdal=admin, samba=reader).
    # Natural persons are added with ldapadd after LDAP is up (below),
    # never from ACCOUNT_ material.
    printf 'LDAP_READ_PASS=%s\n' "${reader_pass}" >"${work}/samba.env"
    printf 'LDAP_ADMIN_PASS=%s\nLDAP_READ_PASS=%s\n' "${pass}" "${reader_pass}" >"${work}/ldap.env"
    printf 'LDAP_ADMIN_PASS=%s\n' "${pass}" >"${work}/heimdal.env"
    # Production ownership/perms (service uid:0600), never a smoke-only
    # chmod. The script runs under sudo in CI, so the chowns must
    # succeed: a failure is loud. Each service reads its own file.
    chown 1733:1733 "${work}/samba.env" \
        || { echo "error: chown 1733:1733 samba.env failed" >&2; return 1; }
    chmod 600 "${work}/samba.env" \
        || { echo "error: chmod 600 samba.env failed" >&2; return 1; }
    chown 1734:1734 "${work}/ldap.env" \
        || { echo "error: chown 1734:1734 ldap.env failed" >&2; return 1; }
    chmod 600 "${work}/ldap.env" \
        || { echo "error: chmod 600 ldap.env failed" >&2; return 1; }
    chown 1735:1735 "${work}/heimdal.env" \
        || { echo "error: chown 1735:1735 heimdal.env failed" >&2; return 1; }
    chmod 600 "${work}/heimdal.env" \
        || { echo "error: chmod 600 heimdal.env failed" >&2; return 1; }
    for _f in "samba.env:1733:600" "ldap.env:1734:600" "heimdal.env:1735:600"; do
        _name="${_f%%:*}"; _rest="${_f#*:}"; _want_u="${_rest%%:*}"; _want_m="${_rest##*:}"
        _got="$(stat -c '%u:%a' "${work}/${_name}" 2>/dev/null || echo '?')"
        [[ "${_got}" == "${_want_u}:${_want_m}" ]] \
            || { echo "error: ${_name} is ${_got} (want production ${_want_u}:${_want_m})" >&2; return 1; }
    done
    echo "secrets ownership/perms OK: samba 1733:600, ldap 1734:600, heimdal 1735:600 (production)"
    cat >"${work}/krb5.conf" <<EOF
[libdefaults]
	default_realm = ${realm}
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	forwardable = true
[realms]
	${realm} = {
		kdc = 127.0.0.1:88
	}
EOF
    cat >"${work}/shares.conf" <<EOF
[smoke]
	path = /srv/smoke-share
	read only = No
	valid users = @smoke
	vfs objects = fruit streams_xattr
[Private]
	path = /mnt/private/%U
	read only = No
	valid users = %U
	guest ok = no
	vfs objects = fruit streams_xattr
EOF
    pod="$("${BUILDER}" pod create --add-host "${fqdn}:127.0.0.1" 2>&1)" || { echo "error: pod create failed (${pod})" >&2; rm -rf "${work}"; return 1; }
    # shellcheck disable=SC2064
    trap "touch '${work}/ctl/stop' 2>/dev/null || true; if [[ -n \"\${op_pid:-}\" ]]; then kill \"\${op_pid}\" 2>/dev/null || true; wait \"\${op_pid}\" 2>/dev/null || true; fi; rm -rf '${work}'; '${BUILDER}' pod rm -f '${pod}' >/dev/null 2>&1 || true" RETURN
    ldap_name="ldap-${$}"
    heimdal_name="heimdal-${$}"
    # Master key via the helper (realm-embedded, production-shaped).
    kstash_mkey "${heimdalstate}" "${realm}" || return 1
    # Directory first: provisions schema + TLS, publishes the CA.
    "${BUILDER}" run -d --pod "${pod}" --name "${ldap_name}" \
        -v "${ldapstate}:/var/lib/ldap" \
        -v "${castate}:/ldap-ca" \
        -v "${heimdalstate}:/heimdal-state:ro" \
        -v "${work}/ldap.env:/run/secrets/ldap.env:ro" \
        -e realm="${realm}" -e suffix="${suffix}" -e server_fqdn="${fqdn}" \
        -e alt_fqdn=ldap.smoke.test \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        "${LDAP_NOFILE_ARGS[@]}" \
        "${ldap_img}" >/dev/null \
        || { echo "error: ldap container failed to start" >&2; return 1; }
    for _ in $(seq 1 30); do
        if [[ -s "${castate}/ca-cert.pem" ]]; then break; fi
        sleep 1
    done
    [[ -s "${castate}/ca-cert.pem" ]] \
        || { echo "error: LDAP did not publish the CA" >&2; "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -10 >&2; return 1; }
    echo "LDAP up + CA published (pod)"
    # Readiness is the seeded tree, not just the CA: the Heimdal init
    # writes into ou=people (create-base) and fails closed when it is
    # missing. Poll the directory itself (admin bind from the pod).
    _ldap_ready=0
    for _ in $(seq 1 30); do
        if "${BUILDER}" exec "${ldap_name}" ldapsearch -x \
                -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ \
                -b "ou=people,${suffix}" -s base dn >/dev/null 2>&1; then
            _ldap_ready=1
            break
        fi
        sleep 1
    done
    (( _ldap_ready == 1 )) \
        || { echo "error: LDAP did not seed ou=people" >&2; "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -10 >&2; return 1; }
    echo "LDAP seeded (ou=people present)"
    # LDAP-canonical persons + group (operator path via ldapadd, never
    # ACCOUNT_): the two smoke users, the smoke group and tm-user.
    # Passwords come from ldappasswd below (smbk5pwd seals the keys).
    for _u in "smokeuser:3999:3999:${pass}" "smokeuser2:3997:3990:${pass2}"; do
        _name="${_u%%:*}"; _rest="${_u#*:}"
        _num="${_rest%%:*}"; _rest="${_rest#*:}"
        _gidnum="${_rest%%:*}"; _pw="${_rest#*:}"
        # smokeuser2 has gidNumber != uidNumber to prove the primary group
        # follows LDAP gidNumber (never useradd's implicit uid=id default).
        _sid=$((1000 + _num))
        # Heredoc runs INSIDE the container via sh (podman exec without
        # -i does not forward host stdin — the existing wrong-identity
        # seed uses this same sh -c pattern).
        "${BUILDER}" exec "${ldap_name}" sh -c "ldapadd -x -D 'cn=admin,${suffix}' -w '${pass}' -H ldap://127.0.0.1:389/ <<'SMOKEEOF' 2>&1 || exit 1
dn: uid=${_name},ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: ${_name}
sn: ${_name}
uid: ${_name}
uidNumber: ${_num}
gidNumber: ${_gidnum}
homeDirectory: /home/${_name}
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-${_sid}
sambaAcctFlags: [U          ]
krb5PrincipalName: ${_name}@${realm}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
userPassword: temp-Pass-1
SMOKEEOF" 2>&1 \
            || { echo "error: operator-style ldapadd ${_name} failed (output above)" >&2; return 1; }
        _pw_out=""
        _pw_rc=0
        _pw_out="$("${BUILDER}" exec "${ldap_name}" ldappasswd -x \
            -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ \
            -s "${_pw}" "uid=${_name},ou=people,${suffix}" 2>&1)" || _pw_rc=$?
        if (( _pw_rc != 0 )); then
            printf '%s\n' "${_pw_out}" >&2
            echo "error: ldappasswd ${_name} failed (rc=${_pw_rc}, output above)" >&2
            return 1
        fi
    done
    "${BUILDER}" exec "${ldap_name}" sh -c "ldapadd -x -D 'cn=admin,${suffix}' -w '${pass}' -H ldap://127.0.0.1:389/ <<'SMOKEGROUPEOF' 2>&1 || exit 1
dn: cn=smoke,ou=groups,${suffix}
objectClass: top
objectClass: posixGroup
cn: smoke
gidNumber: 3998
memberUid: smokeuser
memberUid: smokeuser2
SMOKEGROUPEOF" 2>&1 \
        || { echo "error: smoke group ldapadd failed (output above)" >&2; return 1; }
    echo "LDAP persons + group added (operator path, ldapadd + ldappasswd)"
    # Heimdal next: realm init + service identities + keytab export,
    # then serve on :88 inside the pod network. Natural persons are
    # already in LDAP above (canonical ledger, never synced from secrets).
    "${BUILDER}" run -d --pod "${pod}" --name "${heimdal_name}" \
        -v "${heimdalstate}:/var/lib/heimdal" \
        -v "${shared}:/keytab" \
        -v "${castate}:/etc/ldap-ca:ro" \
        -v "${work}/heimdal.env:/run/secrets/heimdal.env:ro" \
        -e realm="${realm}" -e suffix="${suffix}" -e server_fqdn="${fqdn}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        "${heimdal_img}" >/dev/null \
        || { echo "error: heimdal container failed to start" >&2; return 1; }
    for _ in $(seq 1 60); do
        if [[ -s "${shared}/nas.keytab" ]]; then break; fi
        sleep 1
    done
    [[ -s "${shared}/nas.keytab" ]] \
        || { echo "error: Heimdal did not export ${shared}/nas.keytab" >&2; "${BUILDER}" logs "${heimdal_name}" 2>&1 | tail -20 >&2; return 1; }
    # Wrong-service keytab for the negative cell: a throwaway identity
    # (posix + krb, like the real service identities) whose keytab the
    # good keytab lacks — exported by the Heimdal side (the samba image
    # has no kadmin to make one itself).
    local wrong_out="" wrong_rc=0
    wrong_out="$("${BUILDER}" exec -e LDAPCONF=/var/lib/heimdal/ldap.conf "${heimdal_name}" sh -c "ldapadd -x -D 'cn=admin,${suffix}' -w '${pass}' -H 'ldaps://${fqdn}:636/' <<'WRONGEOF' 2>&1 || exit 1
dn: uid=wrong,ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: wrong
sn: wrong
uid: wrong
uidNumber: 3996
gidNumber: 3996
homeDirectory: /nonexistent
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4996
krb5PrincipalName: cifs/wrong.smoke.test@${realm}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
WRONGEOF" 2>&1)" || wrong_rc=$?
    if (( wrong_rc != 0 )); then
        printf '%s\n' "${wrong_out}" >&2
        echo "error: wrong-identity seed failed (rc=${wrong_rc})" >&2
        return 1
    fi
    "${BUILDER}" exec -e LDAPCONF=/var/lib/heimdal/ldap.conf -e KRB5_CONFIG=/etc/krb5.conf "${heimdal_name}" kadmin.heimdal -l passwd --random-key "cifs/wrong.smoke.test@${realm}" >/dev/null 2>&1 \
        || { echo "error: Heimdal failed to key the wrong-service identity" >&2; return 1; }
    "${BUILDER}" exec -e LDAPCONF=/var/lib/heimdal/ldap.conf -e KRB5_CONFIG=/etc/krb5.conf "${heimdal_name}" kadmin.heimdal -l ext --keytab=/keytab/nas.bad "cifs/wrong.smoke.test@${realm}" >/dev/null 2>&1 \
        || { echo "error: Heimdal failed to export the wrong-service keytab" >&2; return 1; }
    [[ -s "${shared}/nas.bad" ]] || { echo "error: wrong-service keytab missing" >&2; return 1; }
    # Principal proof (LDAP-canonical path): the ldapadd users above
    # must exist as principals before Samba starts (smbk5pwd sealed them;
    # explicit get per principal — bare list output is not contractual).
    for _princ in "smokeuser@${realm}" "smokeuser2@${realm}"; do
        if ! "${BUILDER}" exec -e LDAPCONF=/var/lib/heimdal/ldap.conf -e KRB5_CONFIG=/etc/krb5.conf "${heimdal_name}" kadmin.heimdal -l get "${_princ}" >/dev/null 2>&1; then
            echo "error: Heimdal did not sync principal ${_princ}" >&2
            "${BUILDER}" logs "${heimdal_name}" 2>&1 | tail -20 >&2 || true
            return 1
        fi
    done
    echo "Heimdal principal sync OK: smokeuser/smokeuser2@${realm} present"
    # Fail-fast distribution proof (Heimdal side): the exported keytab
    # must carry the service principal BEFORE the samba container
    # starts, so a provisioning regression points at Heimdal, not the
    # mount. Capture-then-grep, never `producer | grep -q` (SC2337).
    _kdc_klist="$("${BUILDER}" exec "${heimdal_name}" ktutil.heimdal -k /keytab/nas.keytab list 2>&1 || true)"
    if ! grep -q "cifs/${fqdn}@${realm}" <<<"${_kdc_klist}"; then
        echo "error: Heimdal-side export lacks cifs/${fqdn} (provisioning regression)" >&2
        "${BUILDER}" logs "${heimdal_name}" 2>&1 | tail -20 >&2 || true
        return 1
    fi
    echo "Heimdal-side export OK: cifs/${fqdn}@${realm} present"
    # Production perms travel with the files (Heimdal exports 0644 owned
    # by uid 1735; the throwaway dirs are 777 in CI, 0750 chown
    # 1735:1734 in production). No smoke-only chmod: the consumer proves
    # the mount with the production bytes.
    # Production ownership proof (Heimdal uid 1735 owns the exports).
    _owner="$(stat -c '%u' "${shared}/nas.keytab" 2>/dev/null || echo '?')"
    [[ "${_owner}" == "1735" ]] \
        || { echo "error: nas.keytab owner is ${_owner} (want 1735)" >&2; return 1; }
    _mode="$(stat -c '%a' "${shared}/nas.keytab" 2>/dev/null || echo '?')"
    [[ "${_mode}" == "644" ]] \
        || { echo "error: nas.keytab mode is ${_mode} (want production 644)" >&2; return 1; }
    echo "keytab ownership/perms OK: 1735:644 (production)"
    # Host-side LDAP operator proxy for the periodic-sync change proofs:
    # it holds the throwaway admin password and applies admin add/
    # modify/delete in the LDAP container. Samba never receives the
    # admin credential. Requests/responses are atomic files under
    # ${work}/ctl (mounted at /smoke-ctl in the smoke container).
    (
        set +e
        while [[ ! -e "${work}/ctl/stop" ]]; do
            for _req in "${work}"/ctl/req-*; do
                [[ -f "${_req}" ]] || continue
                _base="${_req##*/}"
                _rest="${_base#req-}"
                _op="${_rest%%-*}"
                _resp="${work}/ctl/resp-${_rest}"
                _rc=0
                _out=""
                case "${_op}" in
                    add)
                        _out="$(timeout -k 5 30 "${BUILDER}" exec -i "${ldap_name}" ldapadd -x -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ <"${_req}" 2>&1)" || _rc=$?
                        ;;
                    modify)
                        _out="$(timeout -k 5 30 "${BUILDER}" exec -i "${ldap_name}" ldapmodify -x -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ <"${_req}" 2>&1)" || _rc=$?
                        ;;
                    delete)
                        _dn="$(head -n 1 "${_req}" 2>/dev/null || true)"
                        _out="$(timeout -k 5 30 "${BUILDER}" exec "${ldap_name}" ldapdelete -x -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ "${_dn}" 2>&1)" || _rc=$?
                        ;;
                    stop)
                        _out="$(timeout -k 5 30 "${BUILDER}" stop -t 2 "${ldap_name}" 2>&1)" || _rc=$?
                        ;;
                    start)
                        _out="$(timeout -k 5 40 "${BUILDER}" start "${ldap_name}" 2>&1)" || _rc=$?
                        if (( _rc == 0 )); then
                            _ready=0
                            for _i in $(seq 1 30); do
                                if timeout -k 5 10 "${BUILDER}" exec "${ldap_name}" ldapsearch -x \
                                    -D "cn=admin,${suffix}" -w "${pass}" \
                                    -H ldap://127.0.0.1:389/ \
                                    -b "ou=people,${suffix}" -s base dn >/dev/null 2>&1; then
                                    _ready=1
                                    break
                                fi
                                sleep 1
                            done
                            if (( _ready != 1 )); then
                                _rc=1
                                _out="LDAP did not become ready after start"
                            fi
                        fi
                        ;;
                    *)
                        _rc=1
                        _out="unknown operator request ${_op}"
                        ;;
                esac
                printf 'rc=%s\n%s\n' "${_rc}" "${_out}" >"${_resp}.tmp"
                mv -f "${_resp}.tmp" "${_resp}"
                rm -f "${_req}"
            done
            sleep 0.1
        done
    ) >"${work}/ldap-operator.log" 2>&1 &
    op_pid=$!
    # Samba side: consume via the :ro production mount, KDC via KRB5_CONFIG.
    # The entrypoint runs through run_member正経路 (backgrounded; execs
    # smbd) — no duplicated inline startup.
    local smoke_log="${work}/samba-smoke.out"
    run_samba_smoke() { # $1 = reuse_state 0|1, $2 = log file
        local _reuse="$1" _log="$2"
        local _extra=()
        if [[ "${_reuse}" == "1" ]]; then
            _extra=(-e DXP4800_SAMBA_SMOKE_REUSE_STATE=1)
        fi
        timeout -k 10 300 "${BUILDER}" run --rm --pod "${pod}" \
            --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
            -v "${shared}:/etc/samba/keytab:ro" \
            -v "${castate}:/etc/ldap-ca:ro" \
            -v "${sambastate}:/var/lib/samba" \
            -v "${privateguest}:/mnt/private" \
            -v "${work}/krb5.conf:/tmp/samba-krb5.conf:ro" \
            -v "${work}/samba.env:/run/secrets/samba.env:ro" \
            -v "${work}/shares.conf:/etc/samba/smoke-shares.conf:ro" \
            -v "${work}/ctl:/smoke-ctl" \
            -e DXP4800_SAMBA_SMOKE=1 \
            -e DXP4800_SAMBA_SMOKE_CTL_DIR=/smoke-ctl \
            -e KRB5_CONFIG=/tmp/samba-krb5.conf \
            -e realm="${realm}" -e domain=SMOKE -e server_fqdn="${fqdn}" \
            -e suffix="${suffix}" -e ca_host_dir=/mnt/tank/appdata/ldap-ca \
            -e DXP4800_SAMBA_CA_FILE=/etc/ldap-ca/ca-cert.pem \
            -e public_group=smoke -e tm_user=smokeuser -e ldap_sync_interval=10 \
            -e ntlm_auth=disabled -e SMOKE_PASS="${pass}" -e SMOKE_PASS2="${pass2}" \
            -e private_host_path=/mnt/tank/private \
            -e private_guest_path=/mnt/private \
            -e DXP4800_SAMBA_PRIVATE_BASE=/mnt/private \
            -e DXP4800_SAMBA_SMOKE_UNUSED_HOST_DIR=/mnt/tank/private \
            -e DXP4800_SAMBA_CONF=/etc/samba/smb.conf \
            -e DXP4800_SAMBA_KEYTAB=/etc/samba/keytab/nas.keytab \
            -e DXP4800_SAMBA_SHARES_CONF=/etc/samba/smoke-shares.conf \
            -e DXP4800_SAMBA_SECRETS_FILE=/run/secrets/samba.env \
            -e DXP4800_SAMBA_PORT=10445 \
            -e DXP4800_SAMBA_INTERFACES=lo -e DXP4800_SAMBA_HOST_IP=127.0.0.1 \
            -e DXP4800_SAMBA_BAD_KEYTAB=/etc/samba/keytab/nas.bad \
            ${_extra[@]+"${_extra[@]}"} \
            "${samba_img}" --smoke 2>&1 | tee "${_log}"
    }
    rc=0
    run_samba_smoke 0 "${smoke_log}" || rc=$?
    out="$(cat "${smoke_log}")"
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "error: samba pod smoke container exited ${rc} (output above)" >&2
        echo "--- heimdal container log tail (distribution diagnosis) ---" >&2
        "${BUILDER}" logs "${heimdal_name}" 2>&1 | tail -20 >&2 || true
        echo "--- ldap container log tail (timeout/restart diagnosis) ---" >&2
        "${BUILDER}" logs "${ldap_name}" 2>&1 | tail -20 >&2 || true
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        return 1
    fi
    case "${out}" in
        *SMOKE-OK*) : ;;
        *) echo "error: samba pod smoke failed (unexpected output above)" >&2
            "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
            rm -rf "${work}"
            return 1 ;;
    esac
    # Empty-state regression read-back on the host mount: the container
    # must have initialized private/passdb.tdb inside the empty state
    # volume (not the image layer's pre-created /var/lib/samba).
    passdb_host="$(find "${sambastate}" -type f -name 'passdb.tdb*' -size +0c -print -quit 2>/dev/null || true)"
    if [[ -z "${passdb_host}" ]]; then
        echo "error: samba smoke did not create a non-empty passdb.tdb in the empty state volume" >&2
        ls -laR "${sambastate}" >&2 || true
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        return 1
    fi
    echo "empty-state regression OK: samba pod smoke initialized private/passdb.tdb in an empty state volume"
    # Host!=guest Private regression read-back on the mounted guest volume:
    # the entrypoint must create per-user 0700 dirs in private_guest_path
    # (mounted from privateguest) with LDAP uid:gidNumber ownership, and
    # must not touch the volume-source-only host path name in-container.
    for _priv_pair in "smokeuser:3999:3999" "smokeuser2:3997:3990"; do
        _u="${_priv_pair%%:*}"; _rest="${_priv_pair#*:}"
        _uid="${_rest%%:*}"; _gid="${_rest##*:}"
        if [[ ! -d "${privateguest}/${_u}" ]]; then
            echo "error: host!=guest Private regression: ${privateguest}/${_u} missing on the mounted guest volume" >&2
            ls -laR "${privateguest}" >&2 || true
            "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
            rm -rf "${work}"
            return 1
        fi
        _mode="$(stat -c '%a' "${privateguest}/${_u}")"
        _owner="$(stat -c '%u:%g' "${privateguest}/${_u}")"
        if [[ "${_mode}" != "700" || "${_owner}" != "${_uid}:${_gid}" ]]; then
            echo "error: host!=guest Private regression: ${privateguest}/${_u} is ${_mode} ${_owner} (want 700 ${_uid}:${_gid})" >&2
            "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
            rm -rf "${work}"
            return 1
        fi
    done
    echo "host!=guest Private regression OK: guest volume initialized per-user 0700 LDAP-owned dirs; host path stayed unused"
    # Negative: the :ro assertion is effective (directory-unit search).
    # The same smoke with the keytab on a writable (non-:ro) mount must
    # FAIL loud instead of silently passing.
    local neg_out="" neg_rc=0
    neg_out="$(timeout -k 5 60 "${BUILDER}" run --rm --pod "${pod}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
        -v "${shared}:/tmp/keytab-rw" \
        -v "${castate}:/etc/ldap-ca:ro" \
        -v "${work}/krb5.conf:/tmp/samba-krb5.conf:ro" \
        -v "${work}/samba.env:/run/secrets/samba.env:ro" \
        -v "${work}/shares.conf:/etc/samba/smoke-shares.conf:ro" \
        -e DXP4800_SAMBA_SMOKE=1 \
        -e KRB5_CONFIG=/tmp/samba-krb5.conf \
        -e realm="${realm}" -e domain=SMOKE -e server_fqdn="${fqdn}" \
        -e suffix="${suffix}" -e ca_host_dir=/mnt/tank/appdata/ldap-ca \
        -e DXP4800_SAMBA_CA_FILE=/etc/ldap-ca/ca-cert.pem \
        -e public_group=smoke -e tm_user=smokeuser -e ldap_sync_interval=10 \
        -e ntlm_auth=disabled -e SMOKE_PASS="${pass}" -e SMOKE_PASS2="${pass2}" \
        -e private_host_path=/mnt/tank/private \
        -e private_guest_path=/mnt/private \
        -e DXP4800_SAMBA_PRIVATE_BASE=/mnt/private \
        -e DXP4800_SAMBA_SMOKE_UNUSED_HOST_DIR=/mnt/tank/private \
        -e DXP4800_SAMBA_CONF=/etc/samba/smb.conf \
        -e DXP4800_SAMBA_KEYTAB=/tmp/keytab-rw/nas.keytab \
        -e DXP4800_SAMBA_SHARES_CONF=/etc/samba/smoke-shares.conf \
        -e DXP4800_SAMBA_SECRETS_FILE=/run/secrets/samba.env \
        -e DXP4800_SAMBA_PORT=10445 \
        -e DXP4800_SAMBA_INTERFACES=lo -e DXP4800_SAMBA_HOST_IP=127.0.0.1 \
        -e DXP4800_SAMBA_BAD_KEYTAB=/tmp/keytab-rw/nas.bad \
        "${samba_img}" --smoke 2>&1)" || neg_rc=$?
    if [[ "${neg_rc}" -eq 0 ]]; then
        printf '%s\n' "${neg_out}" >&2
        echo "error: :ro assertion ineffective (writable keytab mount passed the smoke)" >&2
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        return 1
    fi
    if ! grep -q "not a read-only mount" <<<"${neg_out}"; then
        printf '%s\n' "${neg_out}" >&2
        echo "error: writable-mount negative failed for the wrong reason (want the :ro assertion)" >&2
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        return 1
    fi
    echo "negative OK: writable keytab mount refused by the :ro assertion"
    # Review4 item-4: the samba image carries no Python interpreter
    # (member needs no samba-tool). Prove it on the proven bytes.
    # shellcheck disable=SC2016 # the $(...) must expand in the container's sh, not here
    if ! "${BUILDER}" run --rm --entrypoint sh "${samba_img}" -c 'test ! -e /usr/bin/python3 && test ! -e /usr/bin/python3.11 && test -z "$(ls /usr/bin/python* 2>/dev/null)"'; then
        echo "error: python interpreter present in ${samba_img} (member must stay interpreter-free)" >&2
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        return 1
    fi
    echo "python OK: no interpreter in ${samba_img}"
    # Real-image auth three-point switch through the production
    # converge/lifecycle path: the converger owns dependency order
    # (single-writer LDAP/Heimdal, CTDB Samba), direct probe -> DNAT commit
    # -> entry probe -> last-good -> drain/stop, and the switch updates all
    # three apps simultaneously on the retained production-shaped state.
    # Only the host/converge boundaries (systemctl->container mapping,
    # early-config, sops) are stubbed; probes and auth readbacks are real
    # podman execs against real built images on the dxp4800-net bridge with
    # real nftables DNAT.
    if [[ "${DXP4800_SMOKE_MINIMAL:-0}" == "1" ]]; then
        # Load-back minimal start (eleventh-review finding 8, shape A):
        # the pod three-point above already proved the reloaded image
        # boots and serves; the converge-switch E2E ran once on the
        # built image and is NOT re-run here — re-running it would
        # double the samba leg past its timeout for zero new proof.
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        echo "smoke OK (minimal): ${samba_img} (pod three-point re-proven on the reloaded image; converge-switch E2E not re-run)"
        return 0
    fi
    echo "==> real-image auth three-point switch via converge/lifecycle/DNAT"
    # Re-seed the departing smokeuser2 person/group membership for the
    # switch auth readbacks (the first smoke intentionally deleted it).
    _switch_seed_out="$("${BUILDER}" exec "${ldap_name}" sh -c "ldapadd -x -D 'cn=admin,${suffix}' -w '${pass}' -H ldap://127.0.0.1:389/ <<'SWITCHSEEDEOF' 2>&1 || exit 1
dn: uid=smokeuser2,ou=people,${suffix}
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
objectClass: sambaSamAccount
objectClass: krb5Principal
objectClass: krb5KDCEntry
cn: smokeuser2
sn: smokeuser2
uid: smokeuser2
uidNumber: 3997
gidNumber: 3990
homeDirectory: /home/smokeuser2
loginShell: /usr/sbin/nologin
sambaSID: S-1-5-21-1000-1000-1000-4997
sambaAcctFlags: [U          ]
krb5PrincipalName: smokeuser2@${realm}
krb5KeyVersionNumber: 0
krb5KDCFlags: 126
krb5MaxLife: 86400
krb5MaxRenew: 604800
userPassword: temp-Pass-1
SWITCHSEEDEOF" 2>&1)" \
        || { printf '%s\n' "${_switch_seed_out}" >&2; echo "error: switch re-seed smokeuser2 failed" >&2;
             "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true; rm -rf "${work}"; return 1; }
    _switch_pw_out="$("${BUILDER}" exec "${ldap_name}" ldappasswd -x \
        -D "cn=admin,${suffix}" -w "${pass}" -H ldap://127.0.0.1:389/ \
        -s "${pass2}" "uid=smokeuser2,ou=people,${suffix}" 2>&1)" \
        || { printf '%s\n' "${_switch_pw_out}" >&2; echo "error: switch reset smokeuser2 password failed" >&2;
             "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true; rm -rf "${work}"; return 1; }
    _switch_grp_out="$("${BUILDER}" exec "${ldap_name}" sh -c "ldapmodify -x -D 'cn=admin,${suffix}' -w '${pass}' -H ldap://127.0.0.1:389/ <<'SWITCHGRPEOF' 2>&1 || exit 1
dn: cn=smoke,ou=groups,${suffix}
changetype: modify
add: memberUid
memberUid: smokeuser2
SWITCHGRPEOF" 2>&1)" \
        || { printf '%s\n' "${_switch_grp_out}" >&2; echo "error: switch restore group membership failed" >&2;
             "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true; rm -rf "${work}"; return 1; }
    "${BUILDER}" stop -t 5 "${ldap_name}" "${heimdal_name}" >/dev/null 2>&1 \
        || { echo "error: failed to stop old-generation LDAP/Heimdal before converge switch" >&2;
             "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true; rm -rf "${work}"; return 1; }
    "${BUILDER}" rm -f "${ldap_name}" "${heimdal_name}" >/dev/null 2>&1 \
        || { echo "error: failed to remove old-generation LDAP/Heimdal before converge switch" >&2;
             "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true; rm -rf "${work}"; return 1; }
    # The converge switch copies these state volumes; all smoke containers
    # (including the pod and any samba smoke process) must be gone first.
    if ! "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1; then
        echo "error: failed to remove smoke pod before converge switch (state volume must be quiescent)" >&2
        rm -rf "${work}"
        return 1
    fi
    local converge_bin="${DXP4800_SITE_CONVERGE_BIN:-${REPO_ROOT}/rust/target/debug/dxp4800-site-converge}"
    if [[ ! -x "${converge_bin}" ]]; then
        if command -v cargo >/dev/null 2>&1; then
            echo "==> building dxp4800-site-converge for the real-image converge switch proof"
            ( cd "${REPO_ROOT}" && cargo build --locked --manifest-path rust/Cargo.toml -p dxp4800-site ) >&2 \
                || { echo "error: cargo build failed for dxp4800-site-converge" >&2; rm -rf "${work}"; return 1; }
            converge_bin="${REPO_ROOT}/rust/target/debug/dxp4800-site-converge"
        fi
    fi
    if [[ ! -x "${converge_bin}" ]]; then
        echo "error: dxp4800-site-converge binary missing (${converge_bin}); build rust/dxp4800-site before the Samba converge switch smoke" >&2
        rm -rf "${work}"
        return 1
    fi
    local switch_out="" switch_rc=0
    switch_out="$(bash "${IMG_DIR}/samba-converge-switch.sh" \
        "${BUILDER}" "${samba_img}" "${ldap_img}" "${heimdal_img}" \
        "${work}" "${ldapstate}" "${heimdalstate}" "${castate}" "${shared}" \
        "${sambastate}" "${privateguest}" "${realm}" "${suffix}" "${fqdn}" \
        "${pass}" "${pass2}" "${converge_bin}" "${reader_pass}" 2>&1)" || switch_rc=$?
    printf '%s\n' "${switch_out}"
    if [[ "${switch_rc}" -ne 0 ]]; then
        echo "error: real-image converge switch smoke failed (rc=${switch_rc})" >&2
        rm -rf "${work}"
        return 1
    fi
    "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
    rm -rf "${work}"
    echo "auth three-point E2E OK (ldaps bind + kinit + SMB login/write/read) on real images: ${ldap_img}, ${heimdal_img}, ${samba_img}"
    echo "smoke OK: ${samba_img} (production mount path via ldap+heimdal pod + :ro negative + converge-path three-point switch)"
}

# smoke_lego <lego-img>: offline proof plus host!=guest mount readback.
smoke_lego() {
    local lego_img="$1" out="" rc=0
    local work
    work="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'" RETURN
    mkdir -p "${work}/state" "${work}/out"
    chmod 777 "${work}/state" "${work}/out"
    out="$("${BUILDER}" run --rm --cap-drop ALL \
        -v "${work}/state:/var/lib/lego" \
        -v "${work}/out:/lego-out" \
        -e DXP4800_LEGO_SMOKE=1 \
        -e DXP4800_LEGO_SMOKE_HOST_MOUNTS=1 \
        -e state_host_path=/mnt/tank/appdata/lego \
        -e output_host_dir=/mnt/tank/appdata/tls-le \
        "${lego_img}" --smoke 2>&1)" || rc=$?
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 || "${out}" != *SMOKE-OK* ]]; then
        echo "error: lego smoke failed (rc=${rc}, output above)" >&2
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    if [[ "$(cat "${work}/state/.smoke-write-proof" 2>/dev/null || true)" != "state-write-proof" \
        || "$(cat "${work}/out/.smoke-write-proof" 2>/dev/null || true)" != "output-write-proof" ]]; then
        echo "error: lego host!=guest readback failed (guest proof not visible on host mounts)" >&2
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    echo "host!=guest readback OK: lego state + output artifacts persisted on host mounts"
    rm -rf "${work}"
    trap - RETURN
    echo "smoke OK: ${lego_img}"
}

# smoke_distroless_shell_absence <job> <img>: the distroless runtime
# must carry no shell (the old entrypoints were shell scripts; the new
# ones are static binaries). A /bin/sh exec must fail loud — if it ever
# succeeds, the attack surface is back.
smoke_distroless_shell_absence() {
    local job="$1" img="$2" out="" rc=0
    out="$("${BUILDER}" run --rm --entrypoint /bin/sh "${img}" -c 'echo SHELL-PRESENT' 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        echo "error: ${job} runs /bin/sh (distroless must carry no shell; output above)" >&2
        printf '%s\n' "${out}" >&2
        return 1
    fi
    echo "shell absence OK: ${job} (/bin/sh refuses to execute)"
}

# smoke_versitygw_hostside <vgw-img>: the serving half of the
# versitygw proof. The image --smoke covers the offline half (version
# pin + bundle SAN/expiry/key-match asserts + missing-bundle refusal +
# chain assembly); this function covers the serving half from the host
# (the container has no shell/openssl/python anymore):
#   1. offline --smoke on the image with a staged throwaway bundle,
#   2. serve the same bundle on a loopback high port (production serve
#      path, same env contract as :443),
#   3. hostname-verified TLS handshake, plaintext refusal, full S3
#      round-trip (PUT/GET/LIST/DELETE + NoSuchKey/NoSuchBucket) via
#      the stdlib SigV4 client, IAM persistence read-back,
#   4. the loud-failure negatives on the serve path: missing bundle,
#      SAN mismatch, expired leaf, key mismatch (never a plaintext
#      fallback, never an old bundle).
smoke_versitygw_hostside() {
    local img="$1" out="" rc=0
    local work
    work="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'" RETURN
    mkdir -p "${work}/tls" "${work}/data" "${work}/state"
    # The gateway runs as uid 1732 (an unmapped host uid under rootless
    # runtimes), so the throwaway mounts stay world-writable; the trap
    # removes the whole tree, and no real secret ever lands here (the
    # root credential travels via env only).
    chmod 777 "${work}/tls" "${work}/data" "${work}/state"
    local s_fqdn="smoke-s3.smoke.test" sport="18443"
    # Throwaway CA + server cert (P-384 like production, SAN = smoke
    # name). The CA carries basicConstraints/keyUsage: modern TLS stacks
    # (Python 3.14) refuse to verify against an extension-less CA.
    printf '[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign,digitalSignature\n' \
        >"${work}/tls/ca.cnf"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${work}/tls/ca-key.pem" -out "${work}/tls/ca-req.pem" -nodes \
        -subj "/CN=smoke-ca" 2>/dev/null \
        || { echo "error: smoke CA key generation failed" >&2; rm -rf "${work}"; trap - RETURN; return 1; }
    openssl x509 -req -in "${work}/tls/ca-req.pem" \
        -signkey "${work}/tls/ca-key.pem" \
        -days 2 -extensions v3_ca -extfile "${work}/tls/ca.cnf" \
        -out "${work}/tls/ca.pem" 2>/dev/null \
        || { echo "error: smoke CA self-signing failed" >&2; rm -rf "${work}"; trap - RETURN; return 1; }
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${work}/tls/key.pem" -out "${work}/tls/req.pem" -nodes \
        -subj "/CN=${s_fqdn}" 2>/dev/null \
        || { echo "error: smoke server key generation failed" >&2; rm -rf "${work}"; trap - RETURN; return 1; }
    # The serving proof runs host-side, so the smoke name never needs
    # to resolve: the loopback IP rides as a second SAN and the S3
    # client targets https://127.0.0.1 (hostname verification still
    # checks the DNS name on the TLS handshake below).
    printf '[v3_req]\nsubjectAltName=DNS:%s,IP:127.0.0.1\n' "${s_fqdn}" >"${work}/tls/san.cnf"
    openssl x509 -req -in "${work}/tls/req.pem" \
        -CA "${work}/tls/ca.pem" -CAkey "${work}/tls/ca-key.pem" -CAcreateserial \
        -days 2 -extensions v3_req -extfile "${work}/tls/san.cnf" \
        -out "${work}/tls/cert.pem" 2>/dev/null \
        || { echo "error: smoke server certificate signing failed" >&2; rm -rf "${work}"; trap - RETURN; return 1; }
    cp "${work}/tls/ca.pem" "${work}/tls/chain.pem"
    # Throwaway fixture only (never a real secret): openssl writes
    # private keys 0600 root-owned, but the smoke container reads the
    # bundle as uid 1732. World-readable here keeps the loud-fail
    # semantics under test; production bundles stay 0640 group 1734.
    chmod 644 "${work}/tls/key.pem"
    # 1. Offline half in the image (version + bundle asserts).
    out="$("${BUILDER}" run --rm --cap-drop ALL --cap-add NET_BIND_SERVICE \
        -v "${work}/tls:/tls-le/versitygw:ro" \
        -v "${work}/state:/var/lib/versitygw" \
        -e "s3_fqdn=${s_fqdn}" -e "region=us-east-1" \
        -e DXP4800_VGW_SMOKE=1 \
        "${img}" --smoke 2>&1)" || rc=$?
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 || "${out}" != *"SMOKE-OK"* ]]; then
        echo "error: versitygw offline --smoke failed (rc=${rc}, output above)" >&2
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    echo "smoke OK: ${img} (offline version + bundle asserts)"
    # 2. Serve the bundle on a loopback high port (production serve
    # path; only the port differs from :443 production).
    local secret
    secret="$(openssl rand -hex 16)"
    local gw_name="dxp4800-vgw-smoke-$$"
    "${BUILDER}" run -d --name "${gw_name}" --cap-drop ALL --cap-add NET_BIND_SERVICE \
        -v "${work}/tls:/tls-le/versitygw:ro" \
        -v "${work}/data:/data" \
        -v "${work}/state:/var/lib/versitygw" \
        -e "s3_fqdn=${s_fqdn}" -e "region=us-east-1" \
        -e "DXP4800_VGW_PORT=${sport}" \
        -e "ROOT_ACCESS_KEY_ID=smoke-root-access" \
        -e "ROOT_SECRET_ACCESS_KEY=${secret}" \
        -p "127.0.0.1:${sport}:${sport}" \
        "${img}" >/dev/null \
        || { echo "error: versitygw smoke server failed to start" >&2; rm -rf "${work}"; trap - RETURN; return 1; }
    # shellcheck disable=SC2064
    trap "'${BUILDER}' rm -f '${gw_name}' >/dev/null 2>&1; rm -rf '${work}'" RETURN
    local i=0
    while ! timeout 2 openssl s_client -connect "127.0.0.1:${sport}" \
            -servername "${s_fqdn}" -verify_hostname "${s_fqdn}" \
            -CAfile "${work}/tls/ca.pem" </dev/null >/dev/null 2>&1; do
        i=$((i + 1))
        if (( i > 60 )); then
            echo "error: smoke: gateway did not answer TLS in 60s" >&2
            "${BUILDER}" logs "${gw_name}" 2>&1 | tail -n 20 >&2 || true
            return 1
        fi
        sleep 1
    done
    echo "smoke: TLS handshake with hostname verification OK"
    # 3a. No plaintext S3: the TLS socket answers plain HTTP with a 400
    # TLS-only refusal ("Client sent an HTTP request to an HTTPS
    # server"), never S3.
    local plain=""
    plain="$(curl -sS --max-time 5 "http://127.0.0.1:${sport}/" 2>&1 || true)"
    if ! grep -q "HTTPS server" <<<"${plain}"; then
        echo "error: smoke: plaintext did not get the TLS-only refusal" >&2
        return 1
    fi
    if grep -q "<Code>" <<<"${plain}"; then
        echo "error: smoke: plaintext HTTP answered S3 (must be TLS-only)" >&2
        return 1
    fi
    echo "smoke: plaintext refused (TLS-only)"
    # 3b. Full S3 round-trip with hostname-verified TLS (host python3,
    # stdlib only — no dependency enters the image for this).
    local py_out="" py_rc=0
    py_out="$(python3 "${IMG_DIR}/dxp4800-versitygw-smoke.py" --endpoint "https://127.0.0.1:${sport}" \
        --ca "${work}/tls/ca.pem" \
        --access "smoke-root-access" --secret "${secret}" \
        --region "us-east-1" 2>&1)" || py_rc=$?
    secret=""
    printf '%s\n' "${py_out}"
    if [[ "${py_rc}" -ne 0 ]]; then
        echo "error: smoke: S3 round-trip failed (rc=${py_rc})" >&2
        return 1
    fi
    if ! grep -q "SMOKE-S3-OK" <<<"${py_out}"; then
        echo "error: smoke: S3 round-trip did not report success" >&2
        return 1
    fi
    # Host!=guest mount readback: the serve path received the IAM
    # database in the state dir (persistence works).
    if [[ -z "$(ls -A "${work}/state/iam" 2>/dev/null || true)" ]]; then
        echo "error: smoke: IAM dir is empty (persistence broken?)" >&2
        return 1
    fi
    echo "smoke: IAM persisted in state dir"
    "${BUILDER}" rm -f "${gw_name}" >/dev/null 2>&1 || true
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'" RETURN
    # 4. Loud-failure negatives on the serve path (each must die loud,
    # never serve plaintext or an old bundle).
    neg_case() { # $1 = name, $2 = tls content dir, $3 = expected log needle
        local name="$1" tdir="$2" needle="$3" nout="" nrc=0
        nout="$("${BUILDER}" run --rm --cap-drop ALL --cap-add NET_BIND_SERVICE \
            -v "${tdir}:/tls-le/versitygw:ro" \
            -v "${work}/data:/data" \
            -v "${work}/state:/var/lib/versitygw" \
            -e "s3_fqdn=${s_fqdn}" -e "region=us-east-1" \
            -e "DXP4800_VGW_PORT=${sport}" \
            -e "ROOT_ACCESS_KEY_ID=smoke-root-access" \
            -e "ROOT_SECRET_ACCESS_KEY=smoke-secret-neg" \
            "${img}" 2>&1)" || nrc=$?
        if [[ "${nrc}" -eq 0 ]]; then
            echo "error: smoke negative ${name} SUCCEEDED (must fail loud)" >&2
            printf '%s\n' "${nout}" >&2
            return 1
        fi
        if ! grep -qF "${needle}" <<<"${nout}"; then
            echo "error: smoke negative ${name} lacked the loud diagnostic (${needle})" >&2
            printf '%s\n' "${nout}" >&2
            return 1
        fi
        echo "smoke: negative ${name} refused loud"
    }
    mkdir -p "${work}/empty"
    neg_case "missing-bundle" "${work}/empty" "is missing (lego has not published versitygw yet?)" || return 1
    # SAN mismatch: a valid bundle for another name.
    mkdir -p "${work}/wrongname"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${work}/wrongname/key.pem" -out "${work}/wrongname/req.pem" -nodes \
        -subj "/CN=wrong.smoke.test" 2>/dev/null || return 1
    printf '[v3_req]\nsubjectAltName=DNS:wrong.smoke.test\n' >"${work}/wrongname/san.cnf"
    openssl x509 -req -in "${work}/wrongname/req.pem" \
        -CA "${work}/tls/ca.pem" -CAkey "${work}/tls/ca-key.pem" -CAcreateserial \
        -days 2 -extensions v3_req -extfile "${work}/wrongname/san.cnf" \
        -out "${work}/wrongname/cert.pem" 2>/dev/null || return 1
    cp "${work}/tls/ca.pem" "${work}/wrongname/chain.pem"
    chmod 644 "${work}/wrongname/key.pem" # throwaway fixture (see above)
    neg_case "san-mismatch" "${work}/wrongname" "leaf lacks SAN" || return 1
    # Expired leaf: zero-day validity is already past at first use.
    mkdir -p "${work}/expired"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
        -keyout "${work}/expired/key.pem" -out "${work}/expired/req.pem" -nodes \
        -subj "/CN=${s_fqdn}" 2>/dev/null || return 1
    openssl x509 -req -in "${work}/expired/req.pem" \
        -CA "${work}/tls/ca.pem" -CAkey "${work}/tls/ca-key.pem" -CAcreateserial \
        -days 0 -extensions v3_req -extfile "${work}/tls/san.cnf" \
        -out "${work}/expired/cert.pem" 2>/dev/null || return 1
    cp "${work}/tls/ca.pem" "${work}/expired/chain.pem"
    chmod 644 "${work}/expired/key.pem" # throwaway fixture (see above)
    neg_case "expired-leaf" "${work}/expired" "leaf is expired (renew first)" || return 1
    # Key mismatch: the leaf's key replaced with another keypair's.
    mkdir -p "${work}/mismatch"
    cp "${work}/tls/cert.pem" "${work}/mismatch/cert.pem"
    cp "${work}/wrongname/key.pem" "${work}/mismatch/key.pem"
    cp "${work}/tls/ca.pem" "${work}/mismatch/chain.pem"
    neg_case "key-mismatch" "${work}/mismatch" "key does not match the leaf" || return 1
    echo "versitygw offline proof complete (version + TLS + S3 round-trip + negatives)"
    printf 'SMOKE-OK versitygw %s\n' "$("${BUILDER}" run --rm --entrypoint versitygw "${img}" --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)"
    rm -rf "${work}"
    trap - RETURN
    echo "smoke OK: ${img} (TLS + S3 round-trip + negatives)"
}

smoke_probe() {
    local job="$1" img="$2" out="" rc=0
    local -a cap_args=()
    # Review6 item-4: every probe runs with the production set
    # (DropCapability=ALL + declared adds only). smart needs the two
    # ioctls caps, borg needs none (empty adds), iscsi needs its two.
    case "${job}" in
        smart) cap_args=(--cap-drop ALL --cap-add SYS_RAWIO --cap-add SYS_ADMIN) ;;
        borg) cap_args=(--cap-drop ALL) ;;
        iscsi) cap_args=(--cap-drop ALL --cap-add DAC_OVERRIDE --cap-add SYS_ADMIN) ;;
    esac
    # samba's smoke runs with the production capability set: wsdd2 needs
    # NET_ADMIN for its multicast socket and Samba's sysvol NT ACLs need
    # SYS_ADMIN for security.NTACL xattrs, exactly as the Quadlet grants
    # them. The state dir is a tmpfs so the run does not depend on the
    # image layer's xattr support (production mounts a real volume there).
    # samba (review-1 item-9): prove the measured minimal set, not the
    # host's default capability bundle. SYS_ADMIN is deliberately gone.
    [[ "${job}" == "samba" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN)
    # ldap/heimdal: only loopback 389/636 / port 88 are privileged.
    [[ "${job}" == "ldap" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE)
    [[ "${job}" == "heimdal" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE)
    # lego: DNS-01 binds nothing (outbound HTTPS only).
    [[ "${job}" == "lego" ]] && cap_args=(--cap-drop ALL)
    [[ "${job}" == "discovery" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add NET_ADMIN)
    # versitygw: the only privileged port is :443 (same proof shape as ldap).
    [[ "${job}" == "versitygw" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE)
    case "${job}" in notify-gmail|notify-line) cap_args=(--cap-drop ALL --network none --read-only --tmpfs /tmp) ;; esac
    case "${job}" in
        smart) out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --version 2>&1)" || rc=$? ;;
        borg)  out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --version 2>&1)" || rc=$? ;;
        iscsi) out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" targetcli --version 2>&1)" || rc=$? ;;
        samba)
            # Production distribution path via the LDAP + Heimdal pod
            # (review3 item-3): directory + KDC export -> shared dir ->
            # :ro mount -> run_member startup with Kerberos success; no
            # in-image keytab provisioning.
            smoke_samba_via_heimdal "${img}"
            return $?
            ;;
        ldap)
            smoke_ldap "${img}"
            return $?
            ;;
        heimdal)
            smoke_heimdal_via_ldap "${img}"
            return $?
            ;;
        lego)
            # Offline proof only (no network issuance in CI): version +
            # SAN render + P-384 + ARI + token-shape refusal + host!=guest
            # persistent mount readback.
            smoke_lego "${img}"
            return $?
            ;;
        versitygw)
            # Offline half in the image (--smoke) plus the serving half
            # host-side (throwaway CA/bundle, loopback high port):
            # version pin + bundle asserts + TLS + S3 round-trip +
            # negatives. See smoke_versitygw_hostside.
            smoke_versitygw_hostside "${img}"
            return $?
            ;;
        discovery)
            out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --smoke 2>&1)" || rc=$?
            ;;
        notify-gmail|notify-line)
            out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --version 2>&1)" || rc=$?
            ;;
    esac
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "error: smoke probe container exited ${rc} for ${img} (output above)" >&2
        return 1
    fi
        case "${job}:${out}" in
        smart:*smartctl*) : ;;
        borg:*borg*) : ;;
        iscsi:*targetcli*) : ;;
        samba:*SMOKE-OK*) : ;;
        ldap:*SMOKE-OK*) : ;;
        heimdal:*SMOKE-OK*) : ;;
        lego:*SMOKE-OK*) : ;;
        discovery:*SMOKE-OK*) : ;;
        versitygw:*SMOKE-OK*) : ;;
        notify-gmail:*"SMOKE-OK notify-gmail"*) : ;;
        notify-line:*"SMOKE-OK notify-line"*) : ;;
        *) echo "error: smoke probe failed for ${img} (unexpected output above)" >&2; return 1 ;;
    esac
    echo "smoke OK: ${img}"
}

# tamper_tarball_for_test <outdir> <mode> <jobs...>: test-only tarball
# sabotage for the load-back negatives (CI A-cell). Runs AFTER the honest
# build+save, BEFORE the rmi/load-back verification below, which is
# unchanged: corrupt (flip a byte mid-file so gunzip starts then fails its
# CRC), truncate (cut to 5% so the stream ends early), or swap (exchange
# two tarballs' contents, keeping names — the load SUCCEEDS but the image
# ID differs from the built one). The verification must fail loudly on all
# three; a mode that ever passed would be a silent load-back hole. Never
# set DXP4800_TEST_TAMPER_TARBALL in production: the name is TEST-prefixed
# and no production caller sets it.
tamper_tarball_for_test() {
    local dir="$1" mode="$2"
    shift 2
    case "${mode}" in
        corrupt)
            for job in "$@"; do
                local tb="${dir}/dxp4800-tool-${job}_${VERSION}.tar.gz"
                [[ -s "${tb}" ]] || { echo "error: TEST tamper corrupt: missing ${tb}" >&2; exit 1; }
                printf '\xAA' | dd of="${tb}" bs=1 seek=100 conv=notrunc status=none
            done
            echo "TEST tamper: corrupted $* (mid-file byte flip)" ;;
        truncate)
            for job in "$@"; do
                local tb="${dir}/dxp4800-tool-${job}_${VERSION}.tar.gz"
                [[ -s "${tb}" ]] || { echo "error: TEST tamper truncate: missing ${tb}" >&2; exit 1; }
                local cut=$(( $(stat -c %s "${tb}") / 20 ))
                [[ "${cut}" -ge 64 ]] || cut=64
                dd if="${tb}" of="${tb}.cut" bs=1 count="${cut}" status=none
                mv "${tb}.cut" "${tb}"
            done
            echo "TEST tamper: truncated $* (to 5%)" ;;
        swap)
            [[ "$#" -ge 2 ]] || { echo "error: TEST tamper swap needs two jobs (got $*)" >&2; exit 1; }
            local ta="${dir}/dxp4800-tool-$1_${VERSION}.tar.gz"
            local tmpb="${dir}/dxp4800-tool-$1_${VERSION}.tar.gz.swaptmp"
            local tb2="${dir}/dxp4800-tool-$2_${VERSION}.tar.gz"
            [[ -s "${ta}" && -s "${tb2}" ]] || { echo "error: TEST tamper swap: missing tarball" >&2; exit 1; }
            mv "${ta}" "${tmpb}"
            mv "${tb2}" "${ta}"
            mv "${tmpb}" "${tb2}"
            echo "TEST tamper: swapped $1 <-> $2 contents (names kept)" ;;
        *) echo "error: unknown TEST tamper mode '${mode}' (want corrupt|truncate|swap)" >&2; exit 1 ;;
    esac
}

# healthcheck_kept <job> <image>: the HEALTHCHECK metadata must survive
# the build for images with a REAL probe — podman drops HEALTHCHECK
# silently for OCI-format images ("will be ignored, must use docker
# format"), which would void the genuine iscsi probe without failing the
# build. Fail closed here. (HEALTHCHECK NONE leaves no metadata by design;
# the oneshot opt-out lives in the Containerfile, where trivy reads it.)
healthcheck_kept() {
    local job="$1" img="$2" inspect=""
    inspect="$("${BUILDER}" image inspect "${img}" 2>/dev/null || echo "")"
    case "${job}" in
        smart|borg|samba|ldap|heimdal|lego|discovery|versitygw|notify-gmail|notify-line)
            # explicit NONE: nothing to preserve
            echo "healthcheck: ${img} -> NONE by design (oneshot)"
            ;;
        iscsi)
            # the genuine probe must survive the build (fail closed).
            # (inspect JSON is pretty-printed: strip whitespace first.
            # capture-then-grep, never `producer | grep -q` — SC2337.)
            flat_inspect="$(tr -d ' \n' <<< "${inspect}")"
            if grep -q '"Test":\["CMD","targetcli","/iscsi","ls"\]' <<< "${flat_inspect}"; then
                echo "healthcheck probe kept: ${img}"
            else
                echo "error: HEALTHCHECK probe missing from image config for ${img}" >&2
                grep -i -A8 'healthcheck' <<< "${inspect}" || echo "(no healthcheck block in inspect output)"
                return 1
            fi
            ;;
    esac
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- dry-run plan (no builds, no images touched) ---"
    for job in ${JOBS}; do
        echo "  [dry-run] ${BUILDER} build --format docker -t localhost/dxp4800-${job}:1 -f ${IMG_DIR}/dxp4800-${job}.Containerfile ${IMG_DIR}"
        echo "  [dry-run] assert HEALTHCHECK metadata survived the build (docker format keeps it; OCI drops it)"
    done
    for job in ${JOBS}; do
        # Fifteenth-review item 4: handoff copies skip the smoke.
        if [[ " ${DXP4800_HANDOFF_ONLY_JOBS:-} " == *" ${job} "* ]]; then
            echo "  [dry-run] ${job}: build + save only (handoff copy for the cells; canonical leg + cells prove it)"
            continue
        fi
        case "${job}" in
            smart) echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect smartctl)" ;;
            borg)  echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect borg)" ;;
            iscsi) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add SYS_ADMIN localhost/dxp4800-${job}:1 targetcli --version (expect targetcli; production caps for the lockfile)" ;;
            samba) echo "  [dry-run] pod smoke: ldap + heimdal containers provision the directory and export the keytab, samba consumes via :ro mount + KDC 127.0.0.1:88 (production distribution path; expect SMOKE-OK)" ;;
            ldap) echo "  [dry-run] host kstash + single-container ldap smoke via on-demand heimdal image (sync + negatives + ldaps + backup; expect SMOKE-OK)" ;;
            heimdal) echo "  [dry-run] pod smoke: throwaway ldap container, heimdal --smoke provisions + rotates + drifts + keytab (expect SMOKE-OK)" ;;
            lego) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL -e DXP4800_LEGO_SMOKE=1 localhost/dxp4800-${job}:1 --smoke (offline version + SAN + P-384 + ARI + token shape; expect SMOKE-OK)" ;;
            discovery) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add NET_ADMIN localhost/dxp4800-${job}:1 --smoke (offline contract smoke; expect SMOKE-OK)" ;;
            versitygw) echo "  [dry-run] host-side TLS + S3 round-trip for localhost/dxp4800-${job}:1 (offline --smoke in-image, serving proof + negatives from host; expect SMOKE-OK)" ;;
            notify-gmail|notify-line) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL --network none --read-only --tmpfs /tmp localhost/dxp4800-${job}:1 --version (expect SMOKE-OK ${job})" ;;
        esac
    done
    if [[ "${PUSH}" -eq 1 ]]; then
        for job in ${JOBS}; do
            echo "  [dry-run] tag localhost/dxp4800-${job}:1 as $(grep -E '^image: ' "${IMG_DIR}/dxp4800-${job}.app.yaml" | awk '{print $2}') + push"
        done
    fi
    N_TARBALLS="$(echo "${JOBS}" | wc -w)"
    if [[ "${ROUNDTRIP}" -eq 1 ]]; then
        echo "  [dry-run] save ${N_TARBALLS} tarball(s), remove images, podman load + re-smoke the reloaded images"
    else
        echo "  [dry-run] save ${N_TARBALLS} tarball(s) (images stay loaded; pass --roundtrip for the load-back proof)"
    fi
    for job in ${JOBS}; do
        echo "  [dry-run] save ${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz + SHA256SUMS.tools"
    done
    echo "--- end of plan ---"
    exit 0
fi

# The FROM pins must agree with the shared base pins before anything
# builds (one digest per pin file; every Containerfile's FINAL stage
# carries exactly its declared base_pin, and every builder stage must
# still be a known pin — no floating FROM anywhere).
# shellcheck disable=SC1091
source "${IMG_DIR}/base.pin"
# shellcheck disable=SC1091
source "${IMG_DIR}/base-forky.pin"
# shellcheck disable=SC1091
source "${IMG_DIR}/base-distroless.pin"
: "${DEBIAN_IMAGE:?DEBIAN_IMAGE missing in tools/tool-images/base.pin}"
: "${DEBIAN_FORKY_IMAGE:?DEBIAN_FORKY_IMAGE missing in tools/tool-images/base-forky.pin}"
: "${DISTROLESS_STATIC_IMAGE:?DISTROLESS_STATIC_IMAGE missing in tools/tool-images/base-distroless.pin}"
expected_base() {
    case "$1" in
        lego|versitygw) printf '%s' "${DISTROLESS_STATIC_IMAGE}" ;;
        samba|ldap|heimdal|discovery) printf '%s' "${DEBIAN_FORKY_IMAGE}" ;;
        *) printf '%s' "${DEBIAN_IMAGE}" ;;
    esac
}
for job in ${JOBS}; do
    cf="${IMG_DIR}/dxp4800-${job}.Containerfile"
    [[ -f "${cf}" ]] || { echo "error: missing Containerfile: ${cf}" >&2; exit 1; }
    # Multi-stage files name their builder stages (FROM <pin> AS <name>):
    # compare the image reference (field 2) only, never the whole line,
    # or every named stage fails the comparison it is meant to pass.
    final_from="$(grep -E '^FROM ' "${cf}" | tail -n 1 | awk '{print $2}')"
    want="$(expected_base "${job}")"
    [[ "${final_from}" == "${want}" ]] \
        || { echo "error: ${cf} final FROM does not match the ${job} base pin (${want})" >&2; exit 1; }
    while IFS= read -r from_line; do
        from_ref="$(awk '{print $2}' <<<"${from_line}")"
        [[ "${from_ref}" == "${DEBIAN_IMAGE}" \
            || "${from_ref}" == "${DEBIAN_FORKY_IMAGE}" \
            || "${from_ref}" == "${DISTROLESS_STATIC_IMAGE}" ]] \
            || { echo "error: ${cf} has a FROM outside the pinned bases: ${from_line}" >&2; exit 1; }
    done < <(grep -E '^FROM ' "${cf}")
    echo "base pin OK: ${job} (final ${final_from})"
done

mkdir -p "${OUTPUT_DIR}"

if [[ -n "${CELL_MODE:-}" && -n "${DXP4800_CELL_TARBALL_DIR:-}" ]]; then
    # Artifact-handoff seam: load the publish-built tarballs instead of
    # rebuilding (same tags the save step records, so the E2E below and
    # the on-demand ldap/heimdal builds resolve identically).
    for _tapp in samba ldap heimdal; do
        _tball="${DXP4800_CELL_TARBALL_DIR}/dxp4800-tool-${_tapp}_${VERSION}.tar.gz"
        [[ -s "${_tball}" ]] || { echo "error: cell tarball missing: ${_tball}" >&2; exit 1; }
        "${BUILDER}" load -i "${_tball}" \
            || { echo "error: cell load-back failed: ${_tball}" >&2; exit 1; }
    done
fi

# Rust syncrepl subscription client for the samba image: the crate sources
# are staged from the locked rust/ workspace into the build context
# (tools/tool-images/rust-ldap-sync/) and compiled in-image by the
# Containerfile's rust-builder stage with the pinned rustup/toolchain
# pair — the same provenance pattern as the lego/versitygw wrappers.
# No host cargo is needed, and a missing stage dir fails loud instead
# of shipping a samba image without its subscription client.
stage_ldap_sync_sources() {
    local dest="${IMG_DIR}/rust-ldap-sync"
    rm -rf "${dest}"
    mkdir -p "${dest}"
    cp "${REPO_ROOT}/rust/Cargo.toml" "${REPO_ROOT}/rust/Cargo.lock" "${dest}/" \
        || { echo "error: cannot stage the LDAP sync workspace manifests" >&2; return 1; }
    # The workspace manifest names every member crate, so cargo refuses
    # a partial checkout: stage every member manifest for workspace
    # resolution plus the full LDAP sync sources (the only member the
    # image builds — unrelated crates stay manifest-only so their
    # changes never bust the builder layer cache).
    for member in "${REPO_ROOT}"/rust/dx*; do
        [[ -f "${member}/Cargo.toml" ]] || continue
        [[ "$(basename "${member}")" == "dxp4800-ldap-sync" ]] && continue
        mkdir -p "${dest}/$(basename "${member}")/src"
        cp "${member}/Cargo.toml" "${dest}/$(basename "${member}")/" \
            || { echo "error: cannot stage LDAP sync manifest ${member}" >&2; return 1; }
        # Workspace-resolution ballast: cargo rejects a member with no
        # targets, but these members are never built in-image (the only
        # build target is -p dxp4800-ldap-sync, which has no path deps).
        printf '// Workspace-resolution stub: never built in this image.\n' \
            > "${dest}/$(basename "${member}")/src/lib.rs"
    done
    rm -rf "${dest}/dxp4800-ldap-sync"
    cp -r "${REPO_ROOT}/rust/dxp4800-ldap-sync" "${dest}/" \
        || { echo "error: cannot stage LDAP sync crate sources" >&2; return 1; }
    test -f "${dest}/dxp4800-ldap-sync/Cargo.toml" \
        || { echo "error: LDAP sync crate missing from ${dest}" >&2; return 1; }
    echo "==> staged LDAP sync sources in ${dest}"
}

for job in ${JOBS}; do
    img="localhost/dxp4800-${job}:1"
    # docker format: OCI silently drops HEALTHCHECK ("will be ignored"),
    # which would void the genuine iscsi probe — healthcheck_kept below
    # proves the metadata survived.
    if [[ "${job}" == "samba" ]]; then
        stage_ldap_sync_sources || exit 1
    fi
    if [[ -n "${CELL_MODE:-}" && -n "${DXP4800_CELL_TARBALL_DIR:-}" ]] \
        && "${BUILDER}" image exists "${img}" >/dev/null 2>&1; then
        echo "==> using preloaded ${img} (cell tarball dir, no rebuild)"
    else
        echo "==> building ${img}"
        # NAS-84: classified retry — transient store races (e.g. `layer
        # not known`) retry loudly up to BUILD_RETRY_MAX_ATTEMPTS;
        # persistent/unclassified errors fail loud with no retry.
        _build_log="$(mktemp)"
        if ! run_with_classified_retry "${_build_log}" "${BUILD_RETRY_MAX_ATTEMPTS}" -- \
            "${BUILDER}" build --format docker -t "${img}" -f "${IMG_DIR}/dxp4800-${job}.Containerfile" "${IMG_DIR}"; then
            echo "--- failed build log (${img}) ---" >&2
            cat "${_build_log}" >&2 || true
            rm -f "${_build_log}" || true
            exit 1
        fi
        cat "${_build_log}" || true
        rm -f "${_build_log}" || true
    fi
    healthcheck_kept "${job}" "${img}"
    # Fifteenth-review item 4: handoff copies skip the smoke — their
    # canonical legs prove them and the cells E2E these exact bytes.
    if [[ " ${DXP4800_HANDOFF_ONLY_JOBS:-} " == *" ${job} "* ]]; then
        echo "==> ${job} is handoff-only: built and saved for the cells, no smoke here (canonical leg proves it)"
    else
        smoke_probe "${job}" "${img}"
    fi
    if [[ -n "${CELL_MODE:-}" ]]; then
        echo "cell ${CELL_MODE} E2E done: no save/roundtrip/push in cell mode"
        exit 0
    fi
    if [[ "${PUSH}" -eq 1 ]]; then
        ref="$(ghcr_ref "${job}")"
        [[ "${ref}" =~ ^ghcr\.io/[^/]+/[^:]+:[A-Za-z0-9._-]+$ ]] \
            || { echo "error: bad GHCR ref in dxp4800-${job}.app.yaml: '${ref}'" >&2; exit 1; }
        echo "==> tagging + pushing ${ref}"
        "${BUILDER}" tag "${img}" "${ref}"
        "${BUILDER}" push "${ref}"
    fi
    tarball="${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz"
    echo "==> saving ${tarball}"
    # Deterministic gzip (-n: no timestamp/name) so rebuilds hash stable.
    # Level -6 (not -9): same determinism, ~3x faster wall time for a
    # slightly larger tarball. Keep -n pinned: level changes alter bytes,
    # so document here if the level ever changes again.
    "${BUILDER}" save "${img}" | gzip -6 -n > "${tarball}"
    [[ -s "${tarball}" ]] || { echo "error: save produced no output for ${img}" >&2; exit 1; }
done

if [[ "${ROUNDTRIP}" -eq 1 ]]; then
    # Load-back proof: the PR and main run the same shape — the full
    # smoke/E2E ran on the built images above, then the images are
    # deleted and reloaded from the tarballs exactly as the site loader
    # does. The reloaded image must be the same image (ID equality —
    # a corrupt, truncated, or swapped tarball changes it), must keep
    # its metadata (USER and entrypoint equal pre-rmi values — lost
    # metadata breaks the contract silently), and must pass the minimal
    # start probe. Any defect fails loudly here, never in production.
    echo "==> roundtrip: delete built images, reload every tarball, re-prove identity + metadata + minimal start"
    if [[ -n "${DXP4800_TEST_TAMPER_TARBALL:-}" ]]; then
        # shellcheck disable=SC2086
        tamper_tarball_for_test "${OUTPUT_DIR}" "${DXP4800_TEST_TAMPER_TARBALL}" ${JOBS}
    fi
    for job in ${JOBS}; do
        # Fifteenth-review item 4: handoff copies are not roundtripped
        # here — nothing is pushed from these copies, their canonical
        # legs roundtrip them, and the cells load + E2E these exact
        # bytes (save already proved non-empty above).
        if [[ " ${DXP4800_HANDOFF_ONLY_JOBS:-} " == *" ${job} "* ]]; then
            echo "==> ${job} is handoff-only: skipping roundtrip re-prove (canonical leg + cells prove it)"
            continue
        fi
        img="localhost/dxp4800-${job}:1"
        id_var="BUILT_ID_${job//-/_}"
        user_var="BUILT_USER_${job//-/_}"
        entry_var="BUILT_ENTRY_${job//-/_}"
        # shellcheck disable=SC2034
        printf -v "${id_var}" '%s' "$("${BUILDER}" image inspect "${img}" --format '{{.Id}}')"
        # shellcheck disable=SC2034
        printf -v "${user_var}" '%s' "$("${BUILDER}" image inspect "${img}" --format '{{.Config.User}}')"
        # shellcheck disable=SC2034
        printf -v "${entry_var}" '%s' "$("${BUILDER}" image inspect "${img}" --format '{{.Config.Entrypoint}}|{{.Config.Cmd}}')"
        "${BUILDER}" rmi "${img}" >/dev/null
    done
    for job in ${JOBS}; do
        # Fifteenth-review item 4: handoff copies are not re-proven here
        # (see the rmi loop above); the cells load + E2E these bytes.
        if [[ " ${DXP4800_HANDOFF_ONLY_JOBS:-} " == *" ${job} "* ]]; then
            continue
        fi
        img="localhost/dxp4800-${job}:1"
        id_var="BUILT_ID_${job//-/_}"
        user_var="BUILT_USER_${job//-/_}"
        entry_var="BUILT_ENTRY_${job//-/_}"
        tarball="${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz"
        [[ -s "${tarball}" ]] || { echo "error: load-back tarball missing or empty: ${tarball} (broken save path)" >&2; exit 1; }
        "${BUILDER}" load -i "${tarball}" \
            || { echo "error: load-back failed for ${tarball} (corrupt or truncated tarball)" >&2; exit 1; }
        # A swapped tarball loads SUCCESSFULLY but under the other job's
        # tag, so the expected tag is absent here. Inspect must not die
        # with podman's generic message under set -e: an empty got_id
        # falls into the identity assertion below, which names the swap.
        got_id="$("${BUILDER}" image inspect "${img}" --format '{{.Id}}' 2>/dev/null || true)"
        [[ -n "${!id_var}" && -n "${got_id}" && "${got_id}" == "${!id_var}" ]] \
            || { echo "error: load-back image ID mismatch for ${job} (want ${!id_var}, got ${got_id}): tarball is torn, foreign, or swapped" >&2; exit 1; }
        got_user="$("${BUILDER}" image inspect "${img}" --format '{{.Config.User}}')"
        [[ -n "${!user_var}" && "${got_user}" == "${!user_var}" ]] \
            || { echo "error: load-back USER metadata lost for ${job} (want '${!user_var}', got '${got_user}')" >&2; exit 1; }
        decl_user="$(grep -E '^user: ' "${IMG_DIR}/dxp4800-${job}.app.yaml" | awk '{print $2}')"
        [[ -n "${decl_user}" && "${got_user}" == "${decl_user}" ]] \
            || { echo "error: reloaded ${job} runs as '${got_user}', declaration promises '${decl_user}'" >&2; exit 1; }
        got_entry="$("${BUILDER}" image inspect "${img}" --format '{{.Config.Entrypoint}}|{{.Config.Cmd}}')"
        [[ -n "${!entry_var}" && "${got_entry}" == "${!entry_var}" ]] \
            || { echo "error: load-back entrypoint/cmd metadata lost for ${job} (want '${!entry_var}', got '${got_entry}')" >&2; exit 1; }
        echo "load-back identity OK: ${job} (${got_id}, USER ${got_user})"
        # Minimal start only: the full smoke (samba: pod three-point +
        # converge-switch E2E) already ran on the built image; re-running
        # the E2E here would double the samba leg past its timeout.
        DXP4800_SMOKE_MINIMAL=1 smoke_probe "${job}" "${img}"
    done
fi

SUM_FILES=()
# shellcheck disable=SC2086
for job in ${JOBS}; do SUM_FILES+=("dxp4800-tool-${job}_${VERSION}.tar.gz"); done
(cd "${OUTPUT_DIR}" && sha256sum "${SUM_FILES[@]}" > SHA256SUMS.tools)
cat "${OUTPUT_DIR}/SHA256SUMS.tools"
echo "tool images ready in ${OUTPUT_DIR}"
