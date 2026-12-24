#!/usr/bin/env bash
# Alpha.16 writeback gate: verify EVERY app image pinned in a site.yaml
# against GHCR's Docker-Content-Digest and prove the manifest is pullable
# (HTTP 200 with OCI/Docker Accept headers). Never trust a publish summary.
#
# Usage: tools/verify-ghcr-digests.sh <path/to/site.yaml>
# Exit 0 only when every pinned app image matches GHCR's readback value.
set -euo pipefail

SITE="${1:?usage: verify-ghcr-digests.sh <site.yaml>}"
[[ -f "${SITE}" ]] || { echo "error: site file not found: ${SITE}" >&2; exit 2; }
ACCEPT="application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

fail=0
checked=0
while IFS=$'\t' read -r name image; do
    [[ -n "${name}" && -n "${image}" ]] || continue
    repo="${image%@*}"
    pinned="${image##*@}"
    host="${repo%%/*}"
    path="${repo#*/}"
    if [[ "${host}" != "ghcr.io" || "${pinned}" != sha256:* ]]; then
        echo "FAIL ${name}: not a ghcr.io digest pin: ${image}" >&2
        fail=1
        continue
    fi
    tok=""
    for _attempt in 1 2 3 4 5; do
        tok="$(curl -fsS --max-time 30 \
            "https://ghcr.io/token?scope=repository:${path}:pull" 2>/dev/null \
            | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')" || tok=""
        [[ -n "${tok}" ]] && break
        sleep 3
    done
    [[ -n "${tok}" ]] || { echo "FAIL ${name}: cannot obtain GHCR pull token" >&2; fail=1; continue; }
    # Pullability + readback: HEAD the exact manifest by tagless digest.
    hdr="$(mktemp)"
    code="$(curl -sS --max-time 30 -o /dev/null -D "${hdr}" -w '%{http_code}' \
        -I -H "Authorization: Bearer ${tok}" -H "Accept: ${ACCEPT}" \
        "https://ghcr.io/v2/${path}/manifests/${pinned}" || echo 000)"
    digest="$(tr -d '\r' < "${hdr}" | awk 'tolower($1)=="docker-content-digest:"{print $2}' | tail -n1)"
    rm -f "${hdr}"
    checked=$((checked + 1))
    if [[ "${code}" != "200" ]]; then
        echo "FAIL ${name}: manifest HEAD ${pinned} -> HTTP ${code}" >&2
        fail=1
    elif [[ "${digest}" != "${pinned}" ]]; then
        echo "FAIL ${name}: Docker-Content-Digest ${digest:-<missing>} != pinned ${pinned}" >&2
        fail=1
    else
        # Body hash agreement (same manifest bytes the header advertises).
        body="$(mktemp)"
        if curl -fsS --max-time 30 -o "${body}" \
            -H "Authorization: Bearer ${tok}" -H "Accept: ${ACCEPT}" \
            "https://ghcr.io/v2/${path}/manifests/${pinned}"; then
            body_dig="sha256:$(sha256sum "${body}" | awk '{print $1}')"
            if [[ "${body_dig}" != "${pinned}" ]]; then
                echo "FAIL ${name}: GET body ${body_dig} != pinned ${pinned}" >&2
                fail=1
            else
                echo "ok   ${name} ${pinned} (HEAD 200, digest+body match)"
            fi
        else
            echo "FAIL ${name}: manifest GET failed (not pullable)" >&2
            fail=1
        fi
        rm -f "${body}"
    fi
done < <(awk '
    /^[[:space:]]*- name:[[:space:]]*/ { sub(/^[^:]*:[[:space:]]*/, ""); name=$0 }
    /^[[:space:]]*image:[[:space:]]*/ { sub(/^[^:]*:[[:space:]]*/, ""); image=$0; if (name != "") { print name "\t" image; name="" } }
' "${SITE}")

if (( checked == 0 )); then
    echo "error: no app image pins found in ${SITE}" >&2
    exit 2
fi
(( fail == 0 )) || exit 1
echo "GHCR digest writeback verified for ${checked} app image(s)"
