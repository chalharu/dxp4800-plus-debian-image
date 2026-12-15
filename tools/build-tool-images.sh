#!/usr/bin/env bash
# Build, smoke-test and save the tool images (smart/iscsi/borg/samba/kdc).
#
# Usage:
#   tools/build-tool-images.sh [--version X.Y.Z[-suffix]] [--output-dir DIR]
#                              [--builder podman|docker] [--roundtrip] [--dry-run]
#                              [--only smart|iscsi|borg|samba|kdc] [--push]
#
# The Containerfiles live next to this script (tools/tool-images/); the
# shared base pin (base.pin) is the digest anchor, except samba, which
# tracks Samba 4.25.3 from Debian forky and therefore pins base-forky.pin. Tags stay the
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
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
IMG_DIR="${SCRIPT_DIR}/tool-images"

VERSION=""
OUTPUT_DIR="${REPO_ROOT}/out"
BUILDER=""
ROUNDTRIP=0
DRY_RUN=0
ONLY=""
PUSH=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="${2:?}"; shift 2 ;;
        --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
        --builder) BUILDER="${2:?}"; shift 2 ;;
        --roundtrip) ROUNDTRIP=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --only) ONLY="${2:?}"; shift 2 ;;
        --push) PUSH=1; shift ;;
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

JOBS="smart iscsi borg samba kdc"
if [[ -n "${ONLY}" ]]; then
    case "${ONLY}" in
        smart|iscsi|borg|samba|kdc) JOBS="${ONLY}" ;;
        *) echo "error: --only must be smart, iscsi, borg, samba or kdc" >&2; exit 2 ;;
    esac
fi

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
# smoke_samba_via_kdc <samba-img>: production distribution path proof.
# KDC container exports <shared>/nas.keytab (+ a wrong-service nas.bad),
# samba container consumes it via the :ro mount at /etc/samba/keytab and
# starts through run_member-equivalent steps, proving Kerberos success.
# No ktadd/cp ever runs inside the samba image (it has no KDC binaries).
smoke_samba_via_kdc() {
    local samba_img="$1" kdc_img="localhost/dxp4800-kdc:1"
    local out="" rc=0
    # The matrix builds samba alone; build the kdc image on demand for the
    # pod (same base pin, same builder flags as the normal path).
    if ! "${BUILDER}" image exists "${kdc_img}" >/dev/null 2>&1; then
        echo "==> building on-demand ${kdc_img} for the samba pod smoke"
        "${BUILDER}" build --format docker -t "${kdc_img}" \
            -f "${IMG_DIR}/dxp4800-kdc.Containerfile" "${IMG_DIR}"
    fi
    local work shared kdcstate pod kdc_name
    work="$(mktemp -d)"
    shared="${work}/shared"
    kdcstate="${work}/kdcstate"
    mkdir -p "${shared}" "${kdcstate}"
    # Throwaway smoke dirs: the KDC container runs as uid 1733, so the
    # host-owned tmp dirs must be writable by it (production uses
    # chown 1733:1733 0700 datasets instead).
    chmod 777 "${shared}" "${kdcstate}"
    local realm="SMOKE.TEST" fqdn="nas.smoke.test" pass="Smoke-Test-Pass-9"
    printf 'ACCOUNT_smokeuser=%s\nUID_smokeuser=3999\nGROUP_smoke=3998\nGROUPS_smokeuser=smoke\n' \
        "${pass}" >"${work}/samba.env"
    # Review7 item-3: production ownership/perms (1733:0600), never a
    # smoke-only chmod 644. The script runs under sudo in CI (and the
    # operator runs it privileged), so the chown must succeed: a failure
    # is loud. KDC (uid 1733) reads it as owner; samba (root) reads it
    # regardless of mode.
    chown 1733:1733 "${work}/samba.env" \
        || { echo "error: chown 1733:1733 ${work}/samba.env failed" >&2; return 1; }
    chmod 600 "${work}/samba.env" \
        || { echo "error: chmod 600 ${work}/samba.env failed" >&2; return 1; }
    _senv_owner="$(stat -c '%u:%a' "${work}/samba.env" 2>/dev/null || echo '?')"
    [[ "${_senv_owner}" == "1733:600" ]] \
        || { echo "error: samba.env is ${_senv_owner} (want production 1733:600)" >&2; return 1; }
    echo "samba.env ownership/perms OK: 1733:600 (production)"
    cat >"${work}/krb5.conf" <<EOF
[libdefaults]
	default_realm = ${realm}
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false
	forwardable = true
[realms]
	${realm} = {
		kdc = 127.0.0.1:10088
	}
EOF
    cat >"${work}/shares.conf" <<EOF
[smoke]
	path = /srv/smoke-share
	read only = No
	valid users = @smoke
	vfs objects = fruit streams_xattr
EOF
    pod="$("${BUILDER}" pod create 2>&1)" || { echo "error: pod create failed (${pod})" >&2; rm -rf "${work}"; return 1; }
    # shellcheck disable=SC2064
    trap "rm -rf '${work}'; '${BUILDER}' pod rm -f '${pod}' >/dev/null 2>&1 || true" RETURN
    kdc_name="kdc-${$}"
    # KDC side of the production route: provision + export to the shared
    # dir, then serve on the test port inside the pod network.
    "${BUILDER}" run -d --pod "${pod}" --name "${kdc_name}" \
        -v "${shared}:/keytab" -v "${kdcstate}:/var/lib/krb5kdc" \
        -v "${work}/samba.env:/run/secrets/samba.env:ro" \
        -e realm="${realm}" -e server_fqdn="${fqdn}" \
        -e DXP4800_KDC_PORT=10088 \
        --cap-drop ALL --cap-add NET_BIND_SERVICE \
        "${kdc_img}" >/dev/null \
        || { echo "error: kdc container failed to start" >&2; return 1; }
    for _ in $(seq 1 30); do
        if [[ -s "${shared}/nas.keytab" ]]; then break; fi
        sleep 1
    done
    [[ -s "${shared}/nas.keytab" ]] \
        || { echo "error: KDC did not export ${shared}/nas.keytab" >&2; "${BUILDER}" logs "${kdc_name}" 2>&1 | tail -20 >&2; return 1; }
    # Wrong-service keytab for the negative cell, exported by the KDC side
    # (the samba image has no ktadd to make one itself).
    "${BUILDER}" exec "${kdc_name}" kadmin.local -q "addprinc -randkey cifs/wrong.smoke.test" >/dev/null 2>&1 || true
    "${BUILDER}" exec "${kdc_name}" kadmin.local -q "ktadd -k /keytab/nas.bad -norandkey cifs/wrong.smoke.test" >/dev/null 2>&1 \
        || { echo "error: KDC failed to export the wrong-service keytab" >&2; return 1; }
    [[ -s "${shared}/nas.bad" ]] || { echo "error: wrong-service keytab missing" >&2; return 1; }
    # No permission relaxation: ktadd created nas.bad mode 600, and the
    # samba container runs as root, so it reads the file regardless of
    # owner/mode. (The old `chmod 644 ... || true` swallow is gone.)
    # Principal-sync proof (production path): the ACCOUNT_smokeuser from
    # samba.env must exist as a principal before Samba starts.
    _princs="$("${BUILDER}" exec "${kdc_name}" kadmin.local -q "listprincs" 2>&1 || true)"
    if ! grep -q "smokeuser@${realm}" <<<"${_princs}"; then
        echo "error: KDC did not sync principal smokeuser@${realm} (secrets unreadable?)" >&2
        "${BUILDER}" logs "${kdc_name}" 2>&1 | tail -20 >&2 || true
        return 1
    fi
    echo "KDC principal sync OK: smokeuser@${realm} present"
    # Fail-fast distribution proof (KDC side): the exported keytab must
    # carry the service principal BEFORE the samba container starts, so a
    # provisioning regression points at the KDC, not the mount.
    # Capture-then-grep, never `producer | grep -q` (SC2337).
    _kdc_klist="$("${BUILDER}" exec "${kdc_name}" klist -k /keytab/nas.keytab 2>&1 || true)"
    if ! grep -q "cifs/${fqdn}@${realm}" <<<"${_kdc_klist}"; then
        echo "error: KDC-side export lacks cifs/${fqdn} (provisioning regression)" >&2
        "${BUILDER}" logs "${kdc_name}" 2>&1 | tail -20 >&2 || true
        return 1
    fi
    echo "KDC-side export OK: cifs/${fqdn}@${realm} present"
    # Production perms travel with the files (KDC exports 0644 owned by
    # uid 1733; the throwaway dirs are 777 in CI, 0700 chown 1733:1733
    # in production). No smoke-only chmod: the consumer proves the
    # mount with the production bytes.
    # Production ownership proof (KDC uid 1733 owns the exports).
    _owner="$(stat -c '%u' "${shared}/nas.keytab" 2>/dev/null || echo '?')"
    [[ "${_owner}" == "1733" ]] \
        || { echo "error: nas.keytab owner is ${_owner} (want 1733)" >&2; return 1; }
    _mode="$(stat -c '%a' "${shared}/nas.keytab" 2>/dev/null || echo '?')"
    [[ "${_mode}" == "644" ]] \
        || { echo "error: nas.keytab mode is ${_mode} (want production 644)" >&2; return 1; }
    echo "keytab ownership/perms OK: 1733:644 (production)"
    # Samba side: consume via the :ro production mount, KDC via KRB5_CONFIG.
    # The entrypoint runs through run_member正経路 (backgrounded; execs
    # smbd) — no duplicated inline startup.
    out="$("${BUILDER}" run --rm --pod "${pod}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
        -v "${shared}:/etc/samba/keytab:ro" \
        -v "${work}/krb5.conf:/tmp/samba-krb5.conf:ro" \
        -v "${work}/samba.env:/run/secrets/samba.env:ro" \
        -v "${work}/shares.conf:/etc/samba/smoke-shares.conf:ro" \
        -e DXP4800_SAMBA_SMOKE=1 \
        -e KRB5_CONFIG=/tmp/samba-krb5.conf \
        -e realm="${realm}" -e domain=SMOKE -e server_fqdn="${fqdn}" \
        -e ntlm_auth=disabled -e SMOKE_PASS="${pass}" \
        -e DXP4800_SAMBA_CONF=/etc/samba/smb.conf \
        -e DXP4800_SAMBA_KEYTAB=/etc/samba/keytab/nas.keytab \
        -e DXP4800_SAMBA_SHARES_CONF=/etc/samba/smoke-shares.conf \
        -e DXP4800_SAMBA_SECRETS_FILE=/run/secrets/samba.env \
        -e DXP4800_SAMBA_PORT=10445 \
        -e DXP4800_SAMBA_INTERFACES=lo -e DXP4800_SAMBA_HOST_IP=127.0.0.1 \
        -e DXP4800_SAMBA_BAD_KEYTAB=/etc/samba/keytab/nas.bad \
        "${samba_img}" --smoke 2>&1)" || rc=$?
    printf '%s\n' "${out}"
    if [[ "${rc}" -ne 0 ]]; then
        echo "error: samba pod smoke container exited ${rc} (output above)" >&2
        echo "--- kdc container log tail (distribution diagnosis) ---" >&2
        "${BUILDER}" logs "${kdc_name}" 2>&1 | tail -20 >&2 || true
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        trap - RETURN
        return 1
    fi
    case "${out}" in
        *SMOKE-OK*) : ;;
        *) echo "error: samba pod smoke failed (unexpected output above)" >&2
            "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
            rm -rf "${work}"
            trap - RETURN
            return 1 ;;
    esac
    # Negative: the :ro assertion is effective (directory-unit search).
    # The same smoke with the keytab on a writable (non-:ro) mount must
    # FAIL loud instead of silently passing.
    local neg_out="" neg_rc=0
    neg_out="$("${BUILDER}" run --rm --pod "${pod}" \
        --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add NET_ADMIN \
        -v "${shared}:/tmp/keytab-rw" \
        -v "${work}/krb5.conf:/tmp/samba-krb5.conf:ro" \
        -v "${work}/samba.env:/run/secrets/samba.env:ro" \
        -v "${work}/shares.conf:/etc/samba/smoke-shares.conf:ro" \
        -e DXP4800_SAMBA_SMOKE=1 \
        -e KRB5_CONFIG=/tmp/samba-krb5.conf \
        -e realm="${realm}" -e domain=SMOKE -e server_fqdn="${fqdn}" \
        -e ntlm_auth=disabled -e SMOKE_PASS="${pass}" \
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
        trap - RETURN
        return 1
    fi
    if ! grep -q "not a read-only mount" <<<"${neg_out}"; then
        printf '%s\n' "${neg_out}" >&2
        echo "error: writable-mount negative failed for the wrong reason (want the :ro assertion)" >&2
        "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
        rm -rf "${work}"
        trap - RETURN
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
        trap - RETURN
        return 1
    fi
    echo "python OK: no interpreter in ${samba_img}"
    "${BUILDER}" pod rm -f "${pod}" >/dev/null 2>&1 || true
    rm -rf "${work}"
    trap - RETURN
    echo "smoke OK: ${samba_img} (production mount path via kdc pod + :ro negative)"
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
    # kdc: only port 88 is privileged.
    [[ "${job}" == "kdc" ]] && cap_args=(--cap-drop ALL --cap-add NET_BIND_SERVICE)
    case "${job}" in
        smart) out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --version 2>&1)" || rc=$? ;;
        borg)  out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" --version 2>&1)" || rc=$? ;;
        iscsi) out="$("${BUILDER}" run --rm "${cap_args[@]}" "${img}" targetcli --version 2>&1)" || rc=$? ;;
        samba)
            # Production distribution path via the KDC pod (review3
            # item-3): KDC export -> shared dir -> :ro mount -> run_member
            # startup with Kerberos success; no in-image ktadd/cp.
            smoke_samba_via_kdc "${img}"
            return $?
            ;;
        kdc)
            # Throwaway realm + kinit + TGT + service keytab read-back.
            out="$("${BUILDER}" run --rm "${cap_args[@]}" -e DXP4800_KDC_SMOKE=1 "${img}" --smoke 2>&1)" || rc=$?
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
        kdc:*SMOKE-OK*) : ;;
        *) echo "error: smoke probe failed for ${img} (unexpected output above)" >&2; return 1 ;;
    esac
    echo "smoke OK: ${img}"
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
        smart|borg|samba|kdc)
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
        case "${job}" in
            smart) echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect smartctl)" ;;
            borg)  echo "  [dry-run] ${BUILDER} run --rm localhost/dxp4800-${job}:1 --version (expect borg)" ;;
            iscsi) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add SYS_ADMIN localhost/dxp4800-${job}:1 targetcli --version (expect targetcli; production caps for the lockfile)" ;;
            samba) echo "  [dry-run] pod smoke: kdc container exports to shared dir, samba container consumes via :ro mount + KDC at 127.0.0.1:10088 (production distribution path; expect SMOKE-OK)" ;;
            kdc) echo "  [dry-run] ${BUILDER} run --rm --cap-drop ALL --cap-add NET_BIND_SERVICE -e DXP4800_KDC_SMOKE=1 localhost/dxp4800-${job}:1 --smoke (throwaway realm + kinit + keytab; expect SMOKE-OK)" ;;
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

# The FROM pins must agree with the shared base pin before anything builds
# (one digest in base.pin, every Containerfile carries exactly it).
# shellcheck disable=SC1091
source "${IMG_DIR}/base.pin"
# shellcheck disable=SC1091
source "${IMG_DIR}/base-forky.pin"
: "${DEBIAN_IMAGE:?DEBIAN_IMAGE missing in tools/tool-images/base.pin}"
: "${DEBIAN_FORKY_IMAGE:?DEBIAN_FORKY_IMAGE missing in tools/tool-images/base-forky.pin}"
expected_base() {
    case "$1" in
        samba|kdc) printf '%s' "${DEBIAN_FORKY_IMAGE}" ;;
        *) printf '%s' "${DEBIAN_IMAGE}" ;;
    esac
}
for job in ${JOBS}; do
    cf="${IMG_DIR}/dxp4800-${job}.Containerfile"
    [[ -f "${cf}" ]] || { echo "error: missing Containerfile: ${cf}" >&2; exit 1; }
    from_line="$(grep -E '^FROM ' "${cf}" | head -n 1)"
    want="$(expected_base "${job}")"
    [[ "${from_line}" == "FROM ${want}" ]] \
        || { echo "error: ${cf} FROM does not match the ${job} base pin (${want})" >&2; exit 1; }
    echo "base pin OK: ${job} (${from_line#FROM })"
done

mkdir -p "${OUTPUT_DIR}"

for job in ${JOBS}; do
    img="localhost/dxp4800-${job}:1"
    echo "==> building ${img}"
    # docker format: OCI silently drops HEALTHCHECK ("will be ignored"),
    # which would void the genuine iscsi probe — healthcheck_kept below
    # proves the metadata survived.
    "${BUILDER}" build --format docker -t "${img}" -f "${IMG_DIR}/dxp4800-${job}.Containerfile" "${IMG_DIR}"
    healthcheck_kept "${job}" "${img}"
    smoke_probe "${job}" "${img}"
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
    "${BUILDER}" save "${img}" | gzip -9 -n > "${tarball}"
    [[ -s "${tarball}" ]] || { echo "error: save produced no output for ${img}" >&2; exit 1; }
done

if [[ "${ROUNDTRIP}" -eq 1 ]]; then
    # Prove the published artifact: drop the built images, reload from the
    # tarballs exactly as the site loader does, smoke the reloaded images.
    echo "==> roundtrip: reload every tarball and re-smoke"
    for job in ${JOBS}; do
        "${BUILDER}" rmi "localhost/dxp4800-${job}:1" >/dev/null
    done
    for job in ${JOBS}; do
        tarball="${OUTPUT_DIR}/dxp4800-tool-${job}_${VERSION}.tar.gz"
        "${BUILDER}" load -i "${tarball}"
        smoke_probe "${job}" "localhost/dxp4800-${job}:1"
    done
fi

SUM_FILES=()
# shellcheck disable=SC2086
for job in ${JOBS}; do SUM_FILES+=("dxp4800-tool-${job}_${VERSION}.tar.gz"); done
(cd "${OUTPUT_DIR}" && sha256sum "${SUM_FILES[@]}" > SHA256SUMS.tools)
cat "${OUTPUT_DIR}/SHA256SUMS.tools"
echo "tool images ready in ${OUTPUT_DIR}"
