#!/usr/bin/env bash
# Render a trivy ignore file from the app declarations (stdout).
#
# Usage: tools/tool-images/render-trivyignore.sh > /tmp/dxp4800.trivyignore
#
# The app declarations (tools/tool-images/*.app.yaml) are the canonical
# source of scan waivers; this renderer is the ONLY path from a waiver to
# a scanner input ("CI の trivy は宣言に書かれた免除だけを入力とする").
# The output is a build artifact: CI writes it to a TEMP file and passes
# it to trivy with --ignore-file. It is never committed — a repo-wide
# .trivyignore would narrow the security gate outside review (operator
# decision 2026-12-09), while here every waiver stays visible as an
# app-scoped, reasoned entry in the declaration diff.
#
# Format per waiver: "<RULE> # <app>: <reason>  (one line, grep-stable)".
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

printf '# GENERATED from tools/tool-images/*.app.yaml — do not edit.\n'
printf '# Canonical waivers live in the app declarations; review the diff there.\n'
for decl in "${SCRIPT_DIR}"/dxp4800-*.app.yaml; do
    app="$(basename "${decl}" .app.yaml)"
    app="${app#dxp4800-}"
    in_waivers=0
    rule=""; reason=""
    flush() {
        if [[ -n "${rule}" ]]; then
            [[ -n "${reason}" ]] \
                || { echo "error: ${decl}: waiver ${rule} has no reason" >&2; exit 1; }
            printf '%s # %s: %s\n' "${rule}" "${app}" "${reason}"
            rule=""; reason=""
        fi
    }
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in
            scan_waivers:) in_waivers=1 ;;
            priv*|smoke:|app:|image:|containerfile:|base_pin:*)
                in_waivers=0; flush ;;
            *)
                if [[ "${in_waivers}" -eq 1 ]]; then
                    case "${line}" in
                        *"- rule:"*)
                            flush
                            rule="$(printf '%s' "${line}" | sed 's/.*- rule: *//')"
                            ;;
                        *"reason:"*)
                            reason="$(printf '%s' "${line}" | sed 's/.*reason: *//')"
                            ;;
                    esac
                fi
                ;;
        esac
    done < "${decl}"
    flush
done
