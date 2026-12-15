#!/usr/bin/env bash
# Fixture test: the declared-dataset boot gate (alpha.15 review-1 item-2).
#
# Synthetic cells (no ZFS, no root): a stub findmnt answers from a map file
# in the exact shape boot-complete reads (/run/dxp4800/datasets and
# /run/dxp4800/mountpoints). Proves the gate checks EVERY declared dataset
# by findmnt SOURCE, not only the top mountpoint, and that a declared
# dataset with no pool is a failure rather than a skip.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
GATE="${REPO_ROOT}/site-services/zfs/dataset-gate"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
fail() { echo "DATASET-GATE-FIXTURE FAIL: $*" >&2; exit 1; }

# Stub findmnt. MAP lines are "<mountpoint>\t<source>". `-o SOURCE <mp>`
# prints the source for a mounted point; `-n <mp>` succeeds iff mounted.
cat >"${TMP}/findmnt" <<STUB
#!/usr/bin/env bash
mp="\${!#}"
source=""
while IFS=\$'\\t' read -r point src; do
    [[ "\${point}" == "\${mp}" ]] && source="\${src}"
done <"\${FINDMNT_MAP}"
if [[ "\${1:-}" == "-n" && "\${2:-}" == "-o" && "\${3:-}" == "SOURCE" ]]; then
    [[ -n "\${source}" ]] || exit 1
    printf '%s\\n' "\${source}"
    exit 0
fi
[[ -n "\${source}" ]]
STUB
chmod +x "${TMP}/findmnt"

run_gate() { # <datasets-file-or-empty> <mountpoints-file-or-empty> <map>
    local datasets="$1" points="$2" map="$3"
    rm -f "${TMP}/datasets" "${TMP}/mountpoints"
    [[ -z "${datasets}" ]] || printf '%s\n' "${datasets}" >"${TMP}/datasets"
    [[ -z "${points}" ]] || printf '%s\n' "${points}" >"${TMP}/mountpoints"
    printf '%s\n' "${map}" >"${TMP}/map"
    DXP4800_DATASETS_FILE="${TMP}/datasets" \
    DXP4800_MOUNTPOINTS_FILE="${TMP}/mountpoints" \
    DXP4800_FINDMNT_BIN="${TMP}/findmnt" \
    FINDMNT_MAP="${TMP}/map" \
        "${GATE}" >"${TMP}/out" 2>&1
}

# 1. every declared source mounted at its declared point -> pass.
if run_gate $'tank\t/mnt/tank\ntank/share\t/mnt/tank/share' "" \
    $'/mnt/tank\ttank\n/mnt/tank/share\ttank/share'; then
    grep -q "all declared datasets mounted" "${TMP}/out" \
        || fail "pass cell did not report success"
else
    fail "all-mounted cell failed: $(cat "${TMP}/out")"
fi

# 2. child dataset only unmounted: root mounted, child bare -> fail and
# name the child (the top-mount-only check would have passed this).
if run_gate $'tank\t/mnt/tank\ntank/share\t/mnt/tank/share' "" \
    $'/mnt/tank\ttank'; then
    fail "child-only-unmounted cell passed (top-mount-only regression)"
fi
grep -q "dataset tank/share at /mnt/tank/share" "${TMP}/out" \
    || fail "child-only-unmounted cell did not name the child: $(cat "${TMP}/out")"

# 3. wrong effective SOURCE at the declared point -> fail even though the
# point is a mount.
if run_gate $'tank\t/mnt/tank' "" $'/mnt/tank\ttank/other'; then
    fail "source-mismatch cell passed"
fi
grep -q "effective source: tank/other" "${TMP}/out" \
    || fail "source-mismatch cell did not report the effective source"

# 4. declared dataset but NO pool at all: not a skip.
if run_gate $'tank\t/mnt/tank' "" ''; then
    fail "no-pool declared-dataset cell passed (must not skip)"
fi
grep -q "effective source: not mounted" "${TMP}/out" \
    || fail "no-pool cell did not report 'not mounted'"

# 5. legacy mountpoint not covered by the dataset map, bare dir -> fail.
if run_gate "" $'/mnt/tank' ''; then
    fail "legacy bare-mountpoint cell passed"
fi
grep -q "mountpoint /mnt/tank is not a mount" "${TMP}/out" \
    || fail "legacy cell did not report the bare mountpoint"

# 6. no declarations at all -> explicit skip (legitimate: nothing declared).
if run_gate "" "" ""; then
    grep -q "no dataset declarations" "${TMP}/out" \
        || fail "no-declaration cell did not log the skip"
else
    fail "no-declaration cell failed: $(cat "${TMP}/out")"
fi

echo "DATASET-GATE-FIXTURE: ALL OK"
