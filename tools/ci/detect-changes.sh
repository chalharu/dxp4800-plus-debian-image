#!/usr/bin/env bash
# detect-changes.sh -- classify changed files into CI execution scopes.
#
# NAS-8 gate方式: workflows start unconditionally (no paths/paths-ignore
# filters) and each heavy job consults this script's verdict through its
# job-side `if`. The classification lives here -- not inside GitHub
# expressions -- so it is unit-testable locally.
#
# Usage:
#   detect-changes.sh [--base REF] [--head REF] [FILE ...]
#   detect-changes.sh --files-from FILE
#   git diff --name-only BASE...HEAD | detect-changes.sh
#
# With explicit FILE operands (or stdin) the classification runs on that
# list. With --base/--head (or neither, defaulting to HEAD~1..HEAD) the
# list comes from git diff. Outputs `name=value` lines for $GITHUB_OUTPUT:
#   run_app_verify  (0/1) build+smoke+scan the tool images, no push
#   run_app_publish (0/1) push verified images to GHCR (needs verify)
#   run_os          (0/1) OS image build + verify + QEMU cells
#   run_pebble      (0/1) Pebble ACME E2E (lego issuance + LDAPS trust)
#   reason          short human-readable cause, pebble basis included
#                   (single line)
#
# Rules (first match wins per file):
#   docs    docs/**, *.md, LICENSE, NOTICE, deploy/README.md -> nothing
#   static  linter-service/, .gitleaks.toml, actions.lock        -> nothing
#           (lint/static always runs; no heavy job needed)
#   app     tools/tool-images/, tools/build-tool-images.sh,
#           tools/pebble/, tools/verify-ghcr-digests.sh          -> verify+publish
#   site    rust/dxp4800-site/, rust/Cargo.toml, rust/Cargo.lock  -> verify+os
#   common  any other rust/                                      -> verify+os
#   os      builder/, installer/, updater/, config/, deploy/,
#           site-services/, proofs/, lean-toolchain, tests/      -> os
#   wf      .github/, tools/ci/                                  -> everything
#   unknown anything else (renovate.json, trivy.yaml, ...)       -> everything
#
# Consequences:
#   docs-only          -> 0/0/0 (static lint + gate report success)
#   app-only           -> verify=1 publish=1 os=0 (no QEMU cells)
#   site/Cargo-only    -> verify=1 publish=0 os=1 (no GHCR push)
#   os-only            -> verify=0 publish=0 os=1 (no app rebuild)
#   common-rust        -> verify=1 publish=0 os=1
#   wf/unknown         -> 1/1/1 (fail open: never silently skip)
# Detection errors (git failure, unreadable input) also yield 1/1/1 with
# a loud reason and exit 0, so the pipeline runs everything instead of
# skipping on a broken detector. Usage errors exit 2.
#
# run_pebble is orthogonal to the three verdicts above (their meaning and
# values never change): 1 when a changed file is a Pebble E2E input --
# the five proven images (lego/ldap/heimdal/samba/discovery sources),
# wrappers/, the image builder, tools/pebble/, the LDAP schema, the
# samba shares template, or a base-image pin -- or when the change is
# wf/unknown/fail-open (never silently skip the E2E). docs/static-only,
# non-pebble apps (smart/versitygw/...), site/common/os-only yield 0.
set -euo pipefail

BASE=""
HEAD_REF=""
FILES_FROM=""
declare -a FILES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --base) BASE="${2:?--base needs a value}"; shift 2 ;;
        --head) HEAD_REF="${2:?--head needs a value}"; shift 2 ;;
        --event) echo "error: unknown option '--event' (classification is event-independent)" >&2; exit 2 ;;        --files-from) FILES_FROM="${2:?--files-from needs a value}"; shift 2 ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        --*) echo "error: unknown option '$1'" >&2; exit 2 ;;
        *) FILES+=("$1"); shift ;;
    esac
done

declare -a CHANGED=()
DETECT_ERROR=""

if [[ -n "${FILES_FROM}" ]]; then
    [[ -e "${FILES_FROM}" || "${FILES_FROM}" == /dev/null ]] || { echo "error: --files-from not found: ${FILES_FROM}" >&2; exit 2; }
    while IFS= read -r line || [[ -n "${line}" ]]; do
        # Skip blanks; keep every other line verbatim (a weird name is
        # unknown, never silently dropped).
        [[ -z "${line}" ]] && continue
        CHANGED+=("${line}")
    done <"${FILES_FROM}"
elif [[ "${#FILES[@]}" -gt 0 ]]; then
    CHANGED=("${FILES[@]}")
elif [[ ! -t 0 ]]; then
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ -z "${line}" ]] && continue
        CHANGED+=("${line}")
    done
else
    # No explicit list and no pipe: derive from git. PR runs pass the
    # merge-base explicitly; the default covers a direct push (HEAD~1).
    if [[ -z "${BASE}" ]]; then
        BASE="HEAD~1"
    fi
    if [[ -z "${HEAD_REF}" ]]; then
        HEAD_REF="HEAD"
    fi
    if ! _diff="$(git diff --name-only "${BASE}...${HEAD_REF}" 2>/tmp/detect-git-err.log)"; then
        DETECT_ERROR="git diff ${BASE}...${HEAD_REF} failed: $(head -n 1 /tmp/detect-git-err.log 2>/dev/null || echo unknown)"
    else
        while IFS= read -r line || [[ -n "${line}" ]]; do
            [[ -z "${line}" ]] && continue
            CHANGED+=("${line}")
        done <<<"${_diff}"
    fi
fi

# class_of <path>: exactly one of docs|static|app|site|common|os|wf|unknown.
class_of() {
    local f="$1" base
    base="$(basename "${f}")"
    case "${f}" in
        docs/*|deploy/README.md) printf 'docs'; return ;;
    esac
    case "${base}" in
        *.md|LICENSE|NOTICE) printf 'docs'; return ;;
    esac
    case "${f}" in
        linter-service/*|.gitleaks.toml|actions.lock|.github/workflows/actions.lock)
            printf 'static'; return ;;
        tools/tool-images/*|tools/build-tool-images.sh|tools/pebble/*|tools/verify-ghcr-digests.sh)
            printf 'app'; return ;;
        rust/dxp4800-site/*|rust/Cargo.toml|rust/Cargo.lock)
            printf 'site'; return ;;
        rust/*) printf 'common'; return ;;
        builder/*|installer/*|updater/*|config/*|deploy/*|site-services/*|proofs/*|lean-toolchain|tests/*)
            printf 'os'; return ;;
        .github/*|tools/ci/*) printf 'wf'; return ;;
        *) printf 'unknown'; return ;;
    esac
}

# is_pebble_path <path>: the Pebble E2E proves these bytes (it builds the
# lego/ldap/heimdal/samba/discovery images from the tree and issues
# through them), so a change here must run it. Base pins are inputs:
# the build asserts FROM == pin, and the LDAP schema plus the samba
# shares template are COPY'd into the proven images.
is_pebble_path() {
    case "$1" in
        tools/tool-images/dxp4800-lego.*|tools/tool-images/dxp4800-ldap.*|tools/tool-images/dxp4800-heimdal.*|tools/tool-images/dxp4800-samba.*|tools/tool-images/dxp4800-discovery.*) return 0 ;;
        tools/tool-images/wrappers/*) return 0 ;;
        tools/build-tool-images.sh) return 0 ;;
        tools/pebble/*) return 0 ;;
        */ldap-schema/*) return 0 ;;
        tools/tool-images/shares.conf.tmpl) return 0 ;;
        tools/tool-images/base.pin|tools/tool-images/base-forky.pin|tools/tool-images/base-distroless.pin) return 0 ;;
        *) return 1 ;;
    esac
}

VERIFY=0; PUBLISH=0; OS=0; PEBBLE=0
SEEN_WF=""; SEEN_UNKNOWN=""; SEEN_PEBBLE=""
declare -a SEEN_CLASSES=()

if [[ -n "${DETECT_ERROR}" ]]; then
    VERIFY=1; PUBLISH=1; OS=1; PEBBLE=1
elif [[ "${#CHANGED[@]}" -gt 0 ]]; then
    for f in "${CHANGED[@]}"; do
        cls="$(class_of "${f}")"
        case "${cls}" in
            docs|static) ;;
            app) VERIFY=1; PUBLISH=1 ;;
            site|common) VERIFY=1; OS=1 ;;
            os) OS=1 ;;
            wf) VERIFY=1; PUBLISH=1; OS=1; PEBBLE=1; SEEN_WF="${SEEN_WF} ${f}" ;;
            unknown) VERIFY=1; PUBLISH=1; OS=1; PEBBLE=1; SEEN_UNKNOWN="${SEEN_UNKNOWN} ${f}" ;;
        esac
        if is_pebble_path "${f}"; then
            PEBBLE=1; SEEN_PEBBLE="${SEEN_PEBBLE} ${f}"
        fi
        case " ${SEEN_CLASSES[*]:-} " in
            *" ${cls} "*) ;;
            *) SEEN_CLASSES+=("${cls}") ;;
        esac
    done
fi

if [[ -n "${DETECT_ERROR}" ]]; then
    REASON="detect-error: ${DETECT_ERROR} (fail open: running everything; pebble=1)"
elif [[ "${#CHANGED[@]}" -eq 0 ]]; then
    REASON="no changes detected (static+gate only; pebble=0)"
elif [[ "${VERIFY}" == "0" && "${OS}" == "0" ]]; then
    REASON="docs/static-only (${#CHANGED[@]} files; heavy jobs skip; pebble=0)"
elif [[ -n "${SEEN_UNKNOWN}" ]]; then
    REASON="unknown paths:${SEEN_UNKNOWN} (fail open: running everything; pebble=1)"
elif [[ -n "${SEEN_WF}" ]]; then
    REASON="workflow/ci paths:${SEEN_WF} (fail open: running everything; pebble=1)"
elif [[ "${PEBBLE}" == "1" ]]; then
    REASON="classes: ${SEEN_CLASSES[*]} (${#CHANGED[@]} files; pebble=1 via:${SEEN_PEBBLE})"
else
    REASON="classes: ${SEEN_CLASSES[*]} (${#CHANGED[@]} files; pebble=0: no pebble paths)"
fi

# Single-line reason (filenames could contain anything; flatten).
REASON="$(printf '%s' "${REASON}" | tr '\n' ' ' | head -c 500)"

printf 'run_app_verify=%s\n' "${VERIFY}"
printf 'run_app_publish=%s\n' "${PUBLISH}"
printf 'run_os=%s\n' "${OS}"
printf 'run_pebble=%s\n' "${PEBBLE}"
printf 'reason=%s\n' "${REASON}"
