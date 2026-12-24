#!/usr/bin/env bash
# validate-dispatch.sh — fail loud unless the dispatch target is executable.
#
# Usage: validate-dispatch.sh --app NAME [--workflow FILE] [--images-dir DIR]
#
# Eighteenth-review item 1: the gate is membership in the actually-building
# set, not declaration/containerfile existence. A declaration-only stub
# (versitygw) or any containerfile-having but unpublished declaration must
# fail loud — otherwise no leg builds it and the run goes green with
# nothing published.
#
# The executable set is derived from the workflow itself (no hardcoded list
# to drift): the `publish` matrix app list plus every app named in an
# `inputs.app == '<name>'` dispatch condition (today: samba via
# publish-samba; any future publish leg must add its own condition to run
# on dispatch, which automatically admits it here).
set -euo pipefail

APP=""
WORKFLOW=""
IMAGES_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --app) APP="${2:?--app needs a value}"; shift 2 ;;
        --workflow) WORKFLOW="${2:?--workflow needs a value}"; shift 2 ;;
        --images-dir) IMAGES_DIR="${2:?--images-dir needs a value}"; shift 2 ;;
        *) echo "error: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
: "${WORKFLOW:=${REPO_ROOT}/.github/workflows/app-images.yml}"
: "${IMAGES_DIR:=${REPO_ROOT}/tools/tool-images}"

[[ -n "${APP}" ]] || { echo "error: --app is required" >&2; exit 2; }
[[ -f "${WORKFLOW}" ]] || { echo "error: workflow not found: ${WORKFLOW}" >&2; exit 2; }

if [[ "${APP}" == "all" ]]; then
    echo "dispatch app: all (every executable app builds)"
    exit 0
fi

# Publish matrix: the single `app: [...]` line (cell/tamper matrices use
# different keys, so this anchor is unique).
MATRIX_LINE="$(grep -E '^[[:space:]]*app: \[' "${WORKFLOW}" | head -n 1 || true)"
[[ -n "${MATRIX_LINE}" ]] || { echo "error: no publish matrix app list in ${WORKFLOW}" >&2; exit 1; }
MATRIX_APPS="$(printf '%s' "${MATRIX_LINE}" | sed -e 's/.*\[//' -e 's/\].*//' | tr ',' '\n' | tr -d ' ' | grep -v '^$' || true)"
# Dispatch conditions name the non-matrix publish legs (samba today).
COND_APPS="$(grep -oE "inputs\.app == '[^']+'" "${WORKFLOW}" | sed -E "s/.*'([^']+)'/\1/" | grep -vx 'all' || true)"
EXEC_SET="$(printf '%s\n%s' "${MATRIX_APPS}" "${COND_APPS}" | grep -v '^$' | sort -u)"
[[ -n "${EXEC_SET}" ]] || { echo "error: empty executable set derived from ${WORKFLOW}" >&2; exit 1; }

if ! grep -qxF "${APP}" <<< "${EXEC_SET}"; then
    echo "error: dispatch app '${APP}' is not publishable (no publish leg builds it)" >&2
    # shellcheck disable=SC2086 # word-splitting the newline list is intended
    echo "error: want 'all' or one of: ${EXEC_SET//$'\n'/ }" >&2
    exit 1
fi
DECL="${IMAGES_DIR}/dxp4800-${APP}.app.yaml"
[[ -f "${DECL}" ]] || { echo "error: dispatch app '${APP}' is publishable but its declaration is missing: ${DECL}" >&2; exit 1; }
echo "dispatch app: ${APP} (only this app builds)"
