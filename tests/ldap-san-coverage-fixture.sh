#!/usr/bin/env bash
# Committed fixture test: ldap assert_san_set is required-name coverage,
# not exact-set equality (alpha.16.10 field review item 3).
#
# Cases: exact triple passes; a superset bundle (the field's 6-SAN shape)
# passes; single-label wildcards cover; a missing required name fails;
# a SAN-less leaf fails. The wildcard case also pins the LC_ALL=C
# byte-wise dedup: under UTF-8 locales `*` collates ignorable and a
# bare `sort -u` would merge `DNS:*.nas102.example.test` into
# `DNS:nas102.example.test`, silently dropping coverage input.
#
# Usage: tests/ldap-san-coverage-fixture.sh (exit 0 iff all cases behave).
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

command -v openssl >/dev/null 2>&1 \
    || { echo "FAIL - openssl missing (SAN coverage fixture needs it)"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

# Extract exactly the two functions under test (range between two
# stable function definitions, never line numbers).
awk '/^expected_sans\(\) \{/,/^prepare_trust_bundle\(\) \{/' \
    tools/tool-images/dxp4800-ldap.sh | head -n -1 >"${WORK}/funcs.sh"
grep -q '^assert_san_set() {' "${WORK}/funcs.sh" \
    || { echo "FAIL - assert_san_set not extracted (ldap.sh shape changed?)"; exit 1; }

mkcert() { # <out> <san-list...>: self-signed leaf with the given SANs
    local out="$1"
    shift
    local san="DNS:$1"
    shift
    for n in "$@"; do san="${san},DNS:${n}"; done
    openssl req -x509 -newkey rsa:2048 -keyout "${WORK}/k.pem" -out "${out}" \
        -days 30 -nodes -subj "/CN=nas102.example.test" \
        -addext "subjectAltName=${san}" 2>/dev/null
}

mkcert "${WORK}/exact.pem" nas102.example.test ldap.example.test ldap.nas102.example.test
mkcert "${WORK}/super.pem" nas102.example.test ldap.example.test ldap.nas102.example.test \
    extra.example.test s3.example.test versitygw.example.test
mkcert "${WORK}/wild.pem" nas102.example.test '*.example.test' '*.nas102.example.test'
mkcert "${WORK}/miss.pem" nas102.example.test ldap.example.test
openssl req -x509 -newkey rsa:2048 -keyout "${WORK}/k0.pem" -out "${WORK}/nosan.pem" \
    -days 30 -nodes -subj "/CN=nas102.example.test" 2>/dev/null

# A UTF-8 locale makes the LC_ALL=C pin load-bearing: without it the
# wildcard case collapses under en_US.UTF-8 collation (C.utf8 does not
# exhibit the quirk, so it must not shadow a real UTF-8 locale here).
UTF8_LOCALE="$(locale -a 2>/dev/null | grep -iE 'en_US|ja_JP' | grep -iE 'utf-?8' | head -n 1 || true)"
if [[ -z "${UTF8_LOCALE}" ]]; then
    UTF8_LOCALE="$(locale -a 2>/dev/null | grep -iE 'utf-?8' | head -n 1 || true)"
fi

run_matrix() { # [<locale>]: 0 iff the whole matrix behaves
    local loc="${1:-}"
    local pass=0 fail=0
    t() { # <name> <cert> <want_rc>
        local rc=0
        if [[ -n "${loc}" ]]; then
            LC_ALL="${loc}" bash -c "
                source '${WORK}/funcs.sh'
                die() { echo \"DIE: \$*\" >&2; exit 1; }
                server_fqdn='nas102.example.test'
                alt_fqdn='ldap.example.test'
                assert_san_set '$2' >/dev/null 2>&1
            " || rc=1
        else
            (
                # shellcheck disable=SC1091
                source "${WORK}/funcs.sh"
                # Invoked indirectly by the sourced assert_san_set on
                # failure (not visible to static analysis).
                # shellcheck disable=SC2329
                die() { echo "DIE: $*" >&2; exit 1; }
                # Inputs to the sourced expected_sans (indirect use).
                export server_fqdn="nas102.example.test"
                export alt_fqdn="ldap.example.test"
                assert_san_set "$2" >/dev/null 2>&1
            ) || rc=1
        fi
        if [[ "${rc}" == "$3" ]]; then
            echo "ok   - [$loc] $1"
            pass=$((pass + 1))
        else
            echo "FAIL - [$loc] $1 (rc=${rc} want $3)"
            fail=$((fail + 1))
        fi
    }
    t "exact triple passes" "${WORK}/exact.pem" 0
    t "superset passes (coverage)" "${WORK}/super.pem" 0
    t "wildcards cover" "${WORK}/wild.pem" 0
    t "missing name fails" "${WORK}/miss.pem" 1
    t "no SANs fails" "${WORK}/nosan.pem" 1
    echo "matrix [$loc]: pass=${pass} fail=${fail}"
    [[ "${fail}" == 0 ]]
}

rc=0
run_matrix "C" || rc=1
if [[ -n "${UTF8_LOCALE}" ]]; then
    run_matrix "${UTF8_LOCALE}" || rc=1
else
    echo "note: no UTF-8 locale on this machine; C-locale matrix only"
fi
exit "${rc}"
