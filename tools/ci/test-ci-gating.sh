#!/usr/bin/env bash
# test-ci-gating.sh -- unit + negative tests for the NAS-8 gating scripts.
#
# Runs detect-changes.sh (classification) and check-gate.sh (verdict) over
# fixed file lists and fixed job results. No network, no git writes, no
# GitHub API: every case is hermetic and runs in milliseconds. Called by
# tests/run-static-checks.sh, so a classification or verdict regression
# fails the lint gate (the required static check), not a later E2E cell.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
DETECT="${SCRIPT_DIR}/detect-changes.sh"
GATE="${SCRIPT_DIR}/check-gate.sh"

PASS=0; FAIL=0
ok() { echo "ok   - $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL - $*"; FAIL=$((FAIL+1)); }

# detect_case <name> <want_verify> <want_publish> <want_os> <want_pebble> [files...]
# Special file token: __EMPTY__ means "no files at all".
detect_case() {
    local name="$1" want_v="$2" want_p="$3" want_o="$4" want_b="$5"; shift 5
    local out got_v="" got_p="" got_o="" got_b="" reason=""
    if [[ "${1:-}" == "__EMPTY__" ]]; then
        out="$("${DETECT}" --files-from /dev/null)" || {
            bad "${name}: detector exited nonzero on empty input"; return; }
    else
        out="$(printf '%s\n' "$@" | "${DETECT}")" || {
            bad "${name}: detector exited nonzero"; return; }
    fi
    got_v="$(grep -E '^run_app_verify=' <<<"${out}" | cut -d= -f2 || true)"
    got_p="$(grep -E '^run_app_publish=' <<<"${out}" | cut -d= -f2 || true)"
    got_o="$(grep -E '^run_os=' <<<"${out}" | cut -d= -f2 || true)"
    got_b="$(grep -E '^run_pebble=' <<<"${out}" | cut -d= -f2 || true)"
    reason="$(grep -E '^reason=' <<<"${out}" | cut -d= -f2- || true)"
    if [[ "${got_v}" == "${want_v}" && "${got_p}" == "${want_p}" && "${got_o}" == "${want_o}" && "${got_b}" == "${want_b}" ]]; then
        ok "${name} -> ${got_v}/${got_p}/${got_o}/${got_b}"
    else
        bad "${name}: want ${want_v}/${want_p}/${want_o}/${want_b}, got ${got_v}/${got_p}/${got_o}/${got_b} (reason: ${reason})"
    fi
    if [[ "${reason}" == *$'\n'* ]]; then
        bad "${name}: reason is not a single line"
    fi
    if [[ "${reason}" != *"pebble=${got_b}"* ]]; then
        bad "${name}: reason carries no pebble basis (reason: ${reason})"
    fi
}

# gate_case <name> <want_rc:0|1> [gate args...]
gate_case() {
    local name="$1" want_rc="$2"; shift 2
    local rc=0
    "${GATE}" "$@" >/tmp/ci-gate-case.log 2>&1 || rc=$?
    if [[ "${rc}" == "${want_rc}" ]]; then
        ok "${name} (rc=${rc})"
    else
        bad "${name}: want rc=${want_rc}, got rc=${rc} ($(cat /tmp/ci-gate-case.log))"
    fi
}

echo "== detect-changes: classification =="
detect_case "docs-only" 0 0 0 0 docs/index.md README.md LICENSE NOTICE AGENTS.md deploy/README.md
detect_case "static-only" 0 0 0 0 linter-service/check.sh .gitleaks.toml actions.lock
detect_case "empty" 0 0 0 0 __EMPTY__
detect_case "app-only" 1 1 0 1 tools/tool-images/dxp4800-ldap.sh tools/build-tool-images.sh
detect_case "pebble-is-app" 1 1 0 1 tools/pebble/run-e2e.sh
detect_case "site-only" 1 0 1 0 rust/dxp4800-site/src/entry.rs rust/Cargo.toml rust/Cargo.lock
detect_case "common-rust" 1 0 1 0 rust/dxp4800-outbox/src/lib.rs rust/dxp4800-notify/src/lib.rs
detect_case "os-only" 0 0 1 0 builder/build.sh installer/install.sh updater/update.sh config/host.conf.example site-services/borg/borg-backup proofs/alpha16/foo.lean tests/qemu-boot-test.sh lean-toolchain
detect_case "workflow" 1 1 1 1 .github/workflows/ci.yml tools/ci/detect-changes.sh
detect_case "unknown" 1 1 1 1 renovate.json trivy.yaml brand-new-dir/file.txt
detect_case "app-plus-os" 1 1 1 1 tools/tool-images/dxp4800-ldap.sh builder/build.sh
detect_case "site-plus-app" 1 1 1 1 rust/dxp4800-site/src/entry.rs tools/tool-images/dxp4800-lego.sh
detect_case "site-plus-os-no-publish" 1 0 1 0 rust/dxp4800-site/src/entry.rs builder/build.sh
detect_case "docs-plus-app" 1 1 0 1 docs/guide.md tools/tool-images/dxp4800-samba.sh
echo "== detect-changes: pebble scoping (negative cells) =="
detect_case "pebble-lego-only" 1 1 0 1 tools/tool-images/dxp4800-lego.Containerfile
detect_case "pebble-ldap-only" 1 1 0 1 tools/tool-images/dxp4800-ldap.app.yaml
detect_case "pebble-heimdal-only" 1 1 0 1 tools/tool-images/dxp4800-heimdal.sh
detect_case "pebble-samba-only" 1 1 0 1 tools/tool-images/dxp4800-samba.Containerfile
detect_case "pebble-discovery-only" 1 1 0 1 tools/tool-images/dxp4800-discovery.sh
detect_case "pebble-wrappers" 1 1 0 1 tools/tool-images/wrappers/dxp4800-lego-exec-dns
detect_case "pebble-builder" 1 1 0 1 tools/build-tool-images.sh
detect_case "pebble-tool" 1 1 0 1 tools/pebble/images.pin
detect_case "pebble-ldap-schema" 1 1 0 1 tools/tool-images/ldap-schema/samba.schema
detect_case "pebble-shares-tmpl" 1 1 0 1 tools/tool-images/shares.conf.tmpl
detect_case "pebble-base-pin" 1 1 0 1 tools/tool-images/base.pin
detect_case "pebble-base-forky-pin" 1 1 0 1 tools/tool-images/base-forky.pin
detect_case "pebble-base-distroless-pin" 1 1 0 1 tools/tool-images/base-distroless.pin
detect_case "non-pebble-app-smart" 1 1 0 0 tools/tool-images/dxp4800-smart.Containerfile
detect_case "non-pebble-app-versitygw" 1 1 0 0 tools/tool-images/dxp4800-versitygw.app.yaml
detect_case "non-pebble-app-iscsi" 1 1 0 0 tools/tool-images/dxp4800-iscsi.sh
detect_case "non-pebble-app-borg" 1 1 0 0 tools/tool-images/dxp4800-borg.Containerfile
detect_case "non-pebble-app-notify" 1 1 0 0 tools/tool-images/dxp4800-notify-gmail.sh
detect_case "site-plus-pebble" 1 1 1 1 rust/dxp4800-site/src/entry.rs tools/tool-images/dxp4800-lego.sh
detect_case "os-plus-pebble" 1 1 1 1 builder/build.sh tools/tool-images/dxp4800-samba.sh
detect_case "workflow-app-images" 1 1 1 1 .github/workflows/app-images.yml
detect_case "workflow-tools-ci" 1 1 1 1 tools/ci/check-gate.sh
detect_case "deleted-pebble-workflow" 1 1 1 1 .github/workflows/pebble-e2e.yml
detect_case "docs-plus-non-pebble-app" 1 1 0 0 docs/guide.md tools/tool-images/dxp4800-smart.sh

echo "== detect-changes: input modes =="
# Capture-then-grep (never producer | grep -q: pipefail races).
_stdin_out="$(printf 'builder/build.sh\n' | "${DETECT}")"
if grep -q '^run_os=1$' <<<"${_stdin_out}"; then
    ok "stdin mode classifies"
else
    bad "stdin mode misclassifies"
fi
_tmpf="$(mktemp)"
printf 'rust/dxp4800-site/src/entry.rs\n' >"${_tmpf}"
_files_out="$("${DETECT}" --files-from "${_tmpf}")"
if grep -q '^run_app_publish=0$' <<<"${_files_out}"; then
    ok "--files-from mode classifies (site: no publish)"
else
    bad "--files-from mode misclassifies"
fi
rm -f "${_tmpf}"
if "${DETECT}" --files-from /nonexistent-ci-gating 2>/dev/null; then
    bad "--files-from missing file should exit 2"
elif [[ "$?" == "2" ]]; then
    ok "--files-from missing file exits 2"
else
    bad "--files-from missing file wrong rc"
fi

echo "== check-gate: verdict =="
gate_case "all-expected-success" 0 \
    --expect static=1 --expect verify=1 --expect publish=1 --expect os=1 \
    --result static:lint=success \
    --result verify:publish-lego=success \
    --result publish:push-lego=success \
    --result os:build=success --result os:qemu-boot-md=success
gate_case "failure-fails" 1 \
    --expect verify=1 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result verify:publish-lego=failure
gate_case "unjustified-skip-fails" 1 \
    --expect verify=1 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result verify:publish-lego=skipped
gate_case "legitimate-skip-passes" 0 \
    --expect static=1 --expect verify=0 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result verify:publish-lego=skipped \
    --result publish:push-lego=skipped \
    --result os:build=skipped
gate_case "pebble-expected-success-passes" 0 \
    --expect static=1 --expect pebble=1 \
    --result static:lint=success \
    --result pebble:pebble=success
gate_case "pebble-legitimate-skip-passes" 0 \
    --expect static=1 --expect pebble=0 \
    --result static:lint=success \
    --result pebble:pebble=skipped
gate_case "pebble-unjustified-skip-fails" 1 \
    --expect static=1 --expect pebble=1 \
    --result static:lint=success \
    --result pebble:pebble=skipped
gate_case "pebble-out-of-scope-failure-fails" 1 \
    --expect static=1 --expect pebble=0 \
    --result static:lint=success \
    --result pebble:pebble=failure
gate_case "pebble-expected-cancelled-fails" 1 \
    --expect static=1 --expect pebble=1 \
    --result static:lint=success \
    --result pebble:pebble=cancelled
gate_case "cancelled-fails" 1 \
    --expect verify=0 --expect publish=0 --expect os=1 \
    --result static:lint=success \
    --result os:build=cancelled
gate_case "out-of-scope-failure-fails" 1 \
    --expect verify=0 --expect publish=0 --expect os=1 \
    --result static:lint=success \
    --result verify:publish-lego=failure \
    --result os:build=success
gate_case "over-run-success-passes" 0 \
    --expect static=1 --expect verify=0 --expect publish=0 --expect os=1 \
    --result static:lint=success \
    --result verify:publish-lego=success \
    --result os:build=success
gate_case "unknown-conclusion-fails" 1 \
    --expect verify=1 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result verify:publish-lego=weird
gate_case "no-results-fails" 1 \
    --expect verify=0 --expect publish=0 --expect os=0
gate_case "malformed-result-fails" 1 \
    --expect verify=0 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result 'nocolon-equals'
gate_case "unknown-scope-fails" 1 \
    --expect verify=0 --expect publish=0 --expect os=0 \
    --result static:lint=success \
    --result bogus:job=success
gate_case "result-scope-without-expect-fails" 1 \
    --expect static=1 \
    --result static:lint=success \
    --result mverify:verify=success
gate_case "no-expect-at-all-fails" 1 \
    --result static:lint=success
# Unused scopes need no --expect (dynamic scopes): omitting publish
# while nothing references it is valid.
if "${GATE}" --expect static=1 --expect verify=1 \
    --result static:lint=success \
    --result verify:publish-lego=success >/dev/null 2>&1; then
    ok "unused scope needs no expect"
else
    bad "unused scope should need no expect"
fi

echo "== gate-expects: event shaping =="
EXPECTS="${SCRIPT_DIR}/gate-expects.sh"
# expect_case <name> <script args...> -- <want lines...>
expect_case() {
    local name="$1"; shift
    local args=() want=()
    while [[ "$1" != "--" ]]; do args+=("$1"); shift; done
    shift
    want=("$@")
    local got
    got="$("${EXPECTS}" "${args[@]}")" || { bad "${name}: gate-expects exited nonzero"; return; }
    local w
    for w in "${want[@]}"; do
        if ! grep -qF "${w}" <<<"${got}"; then
            bad "${name}: want '${w}' in [${got}]"
            return
        fi
    done
    if [[ "$(grep -c '=' <<<"${got}")" -ne "${#want[@]}" ]]; then
        bad "${name}: extra scopes in [${got}]"
        return
    fi
    ok "${name}"
}
expect_case "app PR with app changes" \
    --workflow app-images --event pull_request \
    --detect-verify 1 --detect-publish 1 --detect-pebble 1 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=0 sverify=1 spublish=0 pebble=1
expect_case "app PR with app changes but no pebble" \
    --workflow app-images --event pull_request \
    --detect-verify 1 --detect-publish 1 --detect-pebble 0 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=0 sverify=1 spublish=0 pebble=0
expect_case "app push to main with app changes" \
    --workflow app-images --event push \
    --detect-verify 1 --detect-publish 1 --detect-pebble 1 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=1 sverify=1 spublish=1 pebble=1
expect_case "app push to main with no pebble changes" \
    --workflow app-images --event push \
    --detect-verify 1 --detect-publish 1 --detect-pebble 0 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=1 sverify=1 spublish=1 pebble=0
expect_case "app docs-only PR" \
    --workflow app-images --event pull_request \
    --detect-verify 0 --detect-publish 0 --detect-pebble 0 --detect-failed 0 \
    -- static=1 mverify=0 mpublish=0 sverify=0 spublish=0 pebble=0
expect_case "app dispatch named matrix app" \
    --workflow app-images --event workflow_dispatch --dispatch-app ldap \
    --detect-verify 1 --detect-publish 1 --detect-pebble 1 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=1 sverify=0 spublish=0 pebble=1
expect_case "app dispatch samba" \
    --workflow app-images --event workflow_dispatch --dispatch-app samba \
    --detect-verify 1 --detect-publish 1 --detect-pebble 1 --detect-failed 0 \
    -- static=1 mverify=0 mpublish=0 sverify=1 spublish=1 pebble=1
expect_case "app dispatch all" \
    --workflow app-images --event workflow_dispatch --dispatch-app all \
    --detect-verify 1 --detect-publish 1 --detect-pebble 1 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=1 sverify=1 spublish=1 pebble=1
expect_case "app dispatch non-pebble app skips pebble" \
    --workflow app-images --event workflow_dispatch --dispatch-app smart \
    --detect-verify 1 --detect-publish 1 --detect-pebble 0 --detect-failed 0 \
    -- static=1 mverify=1 mpublish=1 sverify=0 spublish=0 pebble=0
expect_case "app detector failed fails open" \
    --workflow app-images --event pull_request \
    --detect-verify 0 --detect-publish 0 --detect-pebble 0 --detect-failed 1 \
    -- static=1 mverify=1 mpublish=1 sverify=1 spublish=1 pebble=1
expect_case "ci tag with OS changes" \
    --workflow ci --event push --ref refs/tags/v1.2.3 \
    --detect-os 1 --detect-failed 0 \
    -- static=1 os=1 publish=1
expect_case "ci PR docs-only" \
    --workflow ci --event pull_request --ref refs/pull/54/merge \
    --detect-os 0 --detect-failed 0 \
    -- static=1 os=0 publish=0
expect_case "ci non-tag push with OS changes" \
    --workflow ci --event push --ref refs/heads/main \
    --detect-os 1 --detect-failed 0 \
    -- static=1 os=1 publish=0
expect_case "ci detector failed fails open" \
    --workflow ci --event pull_request --ref refs/pull/54/merge \
    --detect-os 0 --detect-failed 1 \
    -- static=1 os=1 publish=1
if "${EXPECTS}" --workflow bogus --event push 2>/dev/null; then
    bad "bad workflow should exit 2"
elif [[ "$?" == "2" ]]; then
    ok "bad workflow exits 2"
else
    bad "bad workflow wrong rc"
fi
if "${EXPECTS}" --workflow app-images --event pull_request \
    --detect-verify 1 --detect-publish 1 --detect-failed 0 2>/dev/null; then
    bad "missing detect-pebble should exit 2"
elif [[ "$?" == "2" ]]; then
    ok "missing detect-pebble exits 2 (fail closed, never silent 0)"
else
    bad "missing detect-pebble wrong rc"
fi

echo "== gate-expects: matrix sync =="
# The dispatch admission list must equal the workflow verify matrix
# (duplication is pinned, not trusted).
_matrix="$(grep -oE 'app: \[[^]]+\]' "${REPO_ROOT}/.github/workflows/app-images.yml" | head -n 1)"
_sync_list="$(grep -E '^MATRIX_APPS=' "${EXPECTS}" | cut -d'"' -f2)"
if [[ "app: [${_sync_list// /, }]" == "${_matrix}" ]]; then
    ok "gate-expects MATRIX_APPS matches the workflow matrix"
else
    bad "gate-expects MATRIX_APPS desynced from workflow matrix ([${_sync_list}] vs ${_matrix})"
fi

echo "PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
