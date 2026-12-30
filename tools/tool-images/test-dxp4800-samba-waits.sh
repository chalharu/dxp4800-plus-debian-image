#!/usr/bin/env bash
# NAS-83 unit tests: the samba LDAP readiness wait and the pgid-child
# topology retry. Sources dxp4800-samba.sh (source-guarded: no member
# starts) with a stubbed ldap_search and injects (a) an LDAP directory
# that is down for the first probes then answers, and (b) an LDAP
# directory that never answers.
#
# die is the REAL one: each loud path runs in a subshell (real exit),
# and the test asserts on the exit code plus the captured stderr.
# require_site/load_secrets/load_mapping are site-env setup, not under
# test, and stay stubbed; PEOPLE/GROUPS_OU are set directly.
#
# Fail-before (old code): no ldap_wait_for_people exists — the startup
# sequence was `ldap_wait` (base-DN probe only) plus ONE fetch_ldap_ledger
# attempt, so a directory that is briefly unreachable at probe time
# fails the member with "LDAP people search returned no entries".
# Pass-after: the bounded wait rides out the transient and still fails
# loud (never serving empty shares) when the directory stays down.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/dxp4800-samba.sh"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "ok   - $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }

T="$(mktemp -d)"
trap 'rm -rf "${T}"' EXIT

# --- Test doubles -------------------------------------------------------
# Exported: read by the sourced library (ldap_people_ready /
# fetch_ldap_ledger) and inherited by the subshells each loud path
# runs in.
export PEOPLE="ou=people,dc=smoke,dc=invalid"
export GROUPS_OU="ou=groups,dc=smoke,dc=invalid"
# require_site normally sets these from the site contract; the stub person
# and group below satisfy the tm_user/public_group ledger gates.
export WANT_TM_USER="smokeuser"
export WANT_PUBLIC_GROUP="smbusers"
require_site() { return 0; }
load_secrets() { return 0; }
load_mapping() { return 0; }
# ldap_search double: fails until the counter file reaches LDAP_UP_AFTER
# (empty = never up), then answers with one person + one group entry.
LDAP_UP_AFTER=""
ldap_search() {
    local n
    n="$(cat "${T}/search-n" 2>/dev/null || echo 0)"
    echo "$((n + 1))" >"${T}/search-n"
    if [[ -n "${LDAP_UP_AFTER}" && "${n}" -ge "${LDAP_UP_AFTER}" ]]; then
        if [[ "$*" == *"ou=groups"* ]]; then
            printf 'dn: cn=smbusers,ou=groups,dc=smoke,dc=invalid\ncn: smbusers\ngidNumber: 3001\nmemberUid: smokeuser\n\n'
        else
            printf 'dn: uid=smokeuser,ou=people,dc=smoke,dc=invalid\nuid: smokeuser\nuidNumber: 3001\ngidNumber: 3001\nobjectClass: posixAccount\n\n'
        fi
        return 0
    fi
    echo "ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)" >&2
    return 1
}
reset_probes() { echo 0 >"${T}/search-n"; }

# --- 1. delayed LDAP: the wait rides out the transient -------------------
# Exported once (read by the sourced ldap_wait_for_people); later plain
# assignments update the same exported binding per case.
LDAP_UP_AFTER=3
export LDAP_PEOPLE_WAIT_ATTEMPTS=10
reset_probes
if ( ldap_wait_for_people ) 2>"${T}/wait-err"; then
    ok "delayed LDAP: bounded wait succeeds (rc=0)"
else
    bad "delayed LDAP: bounded wait failed: $(cat "${T}/wait-err")"
fi
if [[ "$(cat "${T}/search-n")" == "4" ]]; then
    ok "delayed LDAP: exactly 3 failed probes then success"
else
    bad "delayed LDAP: want 4 probes, got $(cat "${T}/search-n")"
fi

# --- 2. fail-before: a single fetch attempt dies on the same transient --
# This is the old startup behavior (one sync attempt, no wait): the same
# stubbed directory that the wait rides out kills the single attempt.
LDAP_UP_AFTER=3
reset_probes
if ( fetch_ldap_ledger ) >/dev/null 2>"${T}/fetch-err"; then
    bad "single attempt unexpectedly survived the transient"
else
    ok "single attempt fails on the transient (old startup behavior)"
fi
if grep -q "LDAP people search returned no entries" "${T}/fetch-err"; then
    ok "single attempt dies with the reported production error"
else
    bad "single attempt died differently: $(cat "${T}/fetch-err")"
fi

# --- 3. down LDAP: loud failure at the bound, never empty shares ---------
LDAP_UP_AFTER=""
LDAP_PEOPLE_WAIT_ATTEMPTS=5
reset_probes
if ( ldap_wait_for_people ) 2>"${T}/down-err"; then
    bad "down LDAP: wait must not succeed"
else
    ok "down LDAP: wait fails loud (rc!=0)"
fi
if grep -q "LDAP people search returned no entries after 5s (refusing to serve empty shares)" "${T}/down-err"; then
    ok "down LDAP: loud message names the bound and fail-closed"
else
    bad "down LDAP: wrong message: $(cat "${T}/down-err")"
fi
if [[ "$(cat "${T}/search-n")" == "5" ]]; then
    ok "down LDAP: exactly 5 bounded probes (no infinite wait)"
else
    bad "down LDAP: want 5 probes, got $(cat "${T}/search-n")"
fi

# --- 4. fetch after the wait succeeds on the recovered directory ---------
LDAP_UP_AFTER=3
LDAP_PEOPLE_WAIT_ATTEMPTS=10
reset_probes
( ldap_wait_for_people ) >/dev/null 2>&1
if ( fetch_ldap_ledger ) >/dev/null 2>&1; then
    ok "recovered LDAP: post-wait sync succeeds"
else
    bad "recovered LDAP: post-wait sync failed"
fi

# --- 5. wait_for_pgid_child: immediate child ------------------------------
# Mirrors the smoke topology: a loop (own pgid) with exactly one writer
# child. The helper returns the child, never the loop itself.
( sleep 30 & wait ) &
PARENT=$!
START="${SECONDS}"
GOT="$(wait_for_pgid_child "${PARENT}" || true)"
ELAPSED=$((SECONDS - START))
if [[ -n "${GOT}" && "${GOT}" != "${PARENT}" ]] && kill -0 "${GOT}" 2>/dev/null; then
    ok "pgid child: immediate fork resolves to the live child (${GOT})"
else
    bad "pgid child: want live child of ${PARENT}, got '${GOT}'"
fi
if [[ "${ELAPSED}" -lt 4 ]]; then
    ok "pgid child: immediate fork resolves fast (${ELAPSED}s, not the deadline)"
else
    bad "pgid child: immediate fork took ${ELAPSED}s"
fi
kill "${PARENT}" "${GOT}" 2>/dev/null || true
wait "${PARENT}" 2>/dev/null || true

# --- 6. wait_for_pgid_child: slow-appearing child (the flake) -------------
# The subshell spins on builtins (no fork, ~1-2s of SECONDS ticks) before
# spawning, so the first polls see no child — the old single-shot pgrep
# reported empty here and died with "produced no writer child".
( end=$((SECONDS + 2)); while (( SECONDS < end )); do :; done; sleep 30 & wait ) &
PARENT=$!
START="${SECONDS}"
GOT="$(wait_for_pgid_child "${PARENT}" || true)"
ELAPSED=$((SECONDS - START))
if [[ -n "${GOT}" && "${GOT}" != "${PARENT}" ]] && kill -0 "${GOT}" 2>/dev/null; then
    ok "pgid child: slow fork resolves via retry (child ${GOT})"
else
    bad "pgid child: slow fork unresolved (got '${GOT}')"
fi
if [[ "${ELAPSED}" -ge 1 && "${ELAPSED}" -lt 6 ]]; then
    ok "pgid child: slow fork resolves after the delay (${ELAPSED}s)"
else
    bad "pgid child: slow fork timing off (${ELAPSED}s)"
fi
kill "${PARENT}" "${GOT}" 2>/dev/null || true
wait "${PARENT}" 2>/dev/null || true

# --- 7. wait_for_pgid_child: truly missing child fails loud ---------------
sleep 0.05 &
GONE=$!
wait "${GONE}" 2>/dev/null || true
if wait_for_pgid_child "${GONE}" >/dev/null 2>&1; then
    bad "pgid child: reaped pid must not resolve"
else
    ok "pgid child: missing child fails loud at the deadline"
fi

echo "PASS=${PASS} FAIL=${FAIL}"
[[ "${FAIL}" -eq 0 ]]
