#!/usr/bin/env bash
# Attach a mirrored ZFS SLOG (log vdev) built from the OS SSDs' reserved p3.
#
# Usage:
#   slog-add.sh --slog1 /dev/disk/by-id/<os-ssd-A-part3> \
#               --slog2 /dev/disk/by-id/<os-ssd-B-part3> \
#               [--pool tank] [--dry-run] [--yes]
#
# Design (see docs/zfs-design.md):
#   - Post-hoc only: the pool must already exist (created by
#     zfs/pool-create.sh). A log vdev can be added (and removed) at any
#     time, so this is deliberately NOT part of the pool-creation flow.
#   - Members are the 16 GiB p3 partitions that the host-image installer
#     (sibling image repository) reserves on each OS SSD (GPT name
#     dxp4800-slog; created empty, never formatted). This script only runs
#     `zpool add <pool> log mirror <p3-A> <p3-B>` and verifies.
#   - Safety (same bar as pool-create.sh): only /dev/disk/by-id/ names,
#     alias + serial + in-use rejection, explicit plan + YES confirmation,
#     --dry-run changes nothing. Extra guards for the SLOG case: members
#     must be partitions (not whole disks) named dxp4800-slog, 16 GiB
#     class, and the pool must not already have a log vdev (use
#     `zpool replace` for member swaps instead).
#   - Destroyed-pool orphans (T5 2026-12-09): a `zfs_member` blkid hit is
#     not an automatic refuse. The label's pool is classified — an
#     imported or importable (exported) pool's member stays refused, but a
#     DESTROYED pool's orphan label (same pool NOT imported anywhere) may
#     proceed after an explicit `zpool labelclear` of that partition.
#     The labelclear is a named plan step inside the single YES scope
#     (no second prompt); active/exported members are the negative
#     controls and stay refused.
set -euo pipefail

SLOGS=(); POOL="tank"; DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,20p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --slog1|--slog2)
            [[ $# -ge 2 ]] || { echo "error: $1 needs a value" >&2; exit 2; }
            SLOGS+=("${2:?}"); shift 2 ;;
        --pool) POOL="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "${#SLOGS[@]}" -eq 2 ]] || { echo "error: exactly 2 SLOG partitions are required (--slog1/--slog2, /dev/disk/by-id/* names)" >&2; exit 2; }

for d in "${SLOGS[@]}"; do
    [[ "${d}" == /dev/disk/by-id/* ]] \
        || { echo "error: SLOG member must be a /dev/disk/by-id/* path, got: ${d}" >&2; exit 2; }
done
[[ "${SLOGS[0]}" != "${SLOGS[1]}" ]] \
    || { echo "error: --slog1 and --slog2 must differ" >&2; exit 2; }

RESOLVED=()
for d in "${SLOGS[@]}"; do
    RESOLVED+=("$(readlink -f "${d}" 2>/dev/null || echo "${d}")")
done
[[ "${RESOLVED[0]}" != "${RESOLVED[1]}" ]] \
    || { echo "error: ${SLOGS[0]} and ${SLOGS[1]} resolve to the same device (${RESOLVED[0]}); aliases of one partition are rejected" >&2; exit 2; }

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

# 16 GiB-class acceptance window (bytes). p3 is a fixed 16 GiB reservation;
# anything outside [16 GB, 18 GB] is the wrong partition (e.g. p2 or p1).
MIN_BYTES=16000000000
MAX_BYTES=18000000000
PART_LABEL="dxp4800-slog"

echo "=== DXP4800 Plus ZFS SLOG attach (mirrored log vdev) ==="
echo "pool      : ${POOL} (must already exist; log vdev is post-hoc)"
echo "members   :"
for i in 0 1; do
    echo "  slog$((i+1)): ${SLOGS[$i]} (resolves to ${RESOLVED[$i]})"
done
echo "expect    : 16 GiB partitions labelled ${PART_LABEL} (image installer p3)"
echo ""
echo "--- Plan (destructive to the two partitions above ONLY) ---"
cat <<PLAN
  1. validate: stable /dev/disk/by-id/ names only; resolved-device alias
     rejection; parent-disk serial comparison (same physical SSD twice
     rejected); mounted/in-use members refused (MOUNTPOINTS/holders check)
  2. validate: each member is a partition (TYPE=part, never a whole disk),
     GPT partition name ${PART_LABEL}, size inside the 16 GiB window
     [${MIN_BYTES}, ${MAX_BYTES}]; a zfs_member blkid hit is classified,
     not auto-refused (see 2b); any appearance in a pool (zpool status)
     still refuses
  2b. orphan labels only: when the label's pool is destroyed (zdb label
     name + \`zpool import -D\` shows it destroyed, and the same name is
     NOT imported or importable), the partition is cleared with
     \`zpool labelclear\` as an explicit step below — inside this plan's
     single YES confirmation. Labels of imported (active) or importable
     (exported) pools refuse instead (fail closed, negative controls)
  3. validate: pool ${POOL} exists and has no log vdev yet (member swaps
     go through \`zpool replace\`, not a second add)
  4. attach: zpool add ${POOL} log mirror <slog1> <slog2>
  5. verify: zpool status ${POOL} (logs: mirror-2 ONLINE), zpool get
     autoexpand ${POOL} (= off, unchanged)
  6. SSD replacement later swaps log members with
     \`zpool replace ${POOL} <old-p3> <new-p3>\` (see docs/disk-replace.md)
PLAN
echo "--- end of plan ---"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- (dry-run: no changes made; a real run requires explicit YES confirmation) ---"
    echo "--- (serial/in-use/pool checks run against real devices only) ---"
    exit 0
fi

echo ""
if [[ "${ASSUME_YES}" -eq 1 ]]; then
    echo "Proceeding (--yes given)."
else
    echo "WARNING: the next step writes ZFS log labels to the two partitions above."
    echo "  (this includes 'zpool labelclear' of destroyed-pool orphan labels,"
    echo "   if step 2b detects any — active/exported members abort instead)"
    read -r -p "Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi

command -v zpool >/dev/null || { echo "error: zpool missing (openzfs-zfsutils)" >&2; exit 1; }
command -v zdb >/dev/null || { echo "error: zdb missing (openzfs-zfsutils): needed to classify zfs_member labels" >&2; exit 1; }

parent_disk() {
    # Parent whole-disk kernel name for a partition device (nvme0n1p3 ->
    # nvme0n1, sda3 -> sda) via lsblk, so serials compare physical SSDs.
    lsblk -dn -o PKNAME "$1" 2>/dev/null | tr -d ' ' || true
}

pool_names_of() { # $1 = import output; prints pool names from "pool: NAME" lines
    grep -oE '^ +pool: [^ ]+' <<< "$1" | awk '{print $2}' || true
}
label_pool_is_imported() { # $1 = label pool name; true iff currently imported (active member)
    local names
    names="$(zpool list -H -o name 2>/dev/null || true)"
    grep -qxF -- "$1" <<< "${names}"
}
label_pool_is_importable() { # $1 = label pool name; true iff plain import lists it (exported, NOT destroyed)
    local names
    names="$(pool_names_of "$(zpool import 2>/dev/null || true)")"
    grep -qxF -- "$1" <<< "${names}"
}
label_pool_is_destroyed() { # $1 = label pool name; true iff import -D shows it DESTROYED
    local names="" block_name="" block_destroyed=0 line lower
    # Parse per-pool blocks in pure bash: a block names its pool on the
    # "pool: NAME" line and carries a state line mentioning DESTROYED iff
    # that pool is destroyed. A new pool line flushes the previous block.
    while IFS= read -r line || [[ -n "${line}" ]]; do
        lower="${line,,}"
        case "${lower}" in
            *"pool: "*)
                if [[ -n "${block_name}" && "${block_destroyed}" == "1" ]]; then
                    names="${names}${block_name}
"
                fi
                block_name="${lower##*pool: }"
                block_name="${block_name%% *}"
                block_destroyed=0
                ;;
            *"state:"*destroyed*)
                block_destroyed=1
                ;;
        esac
    done <<< "$(zpool import -D 2>/dev/null || true)"
    if [[ -n "${block_name}" && "${block_destroyed}" == "1" ]]; then
        names="${names}${block_name}
"
    fi
    grep -qxF -- "$1" <<< "${names}"
}

echo "==> live member validation"
SERIALS=()
ORPHANS=()
for i in 0 1; do
    dev="${RESOLVED[$i]}"
    [[ -b "${dev}" ]] || { echo "error: not a block device: ${dev} (${SLOGS[$i]})" >&2; exit 1; }
    dtype="$(lsblk -dn -o TYPE "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
    [[ "${dtype}" == "part" ]] || { echo "error: not a partition (type=${dtype}): ${dev} (whole disks are rejected; pass the p3 partitions)" >&2; exit 1; }
    plabel="$(lsblk -dn -o PARTLABEL "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
    [[ "${plabel}" == "${PART_LABEL}" ]] || { echo "error: partition name is '${plabel}', want '${PART_LABEL}': ${dev} (refusing: wrong partition)" >&2; exit 1; }
    size="$(blockdev --getsize64 "${dev}" 2>/dev/null || echo 0)"
    if (( size < MIN_BYTES || size > MAX_BYTES )); then
        echo "error: size ${size} outside 16 GiB window [${MIN_BYTES}, ${MAX_BYTES}]: ${dev}" >&2
        exit 1
    fi
    mounts="$(lsblk -rn -o MOUNTPOINTS "${dev}" 2>/dev/null | grep -v '^$' || true)"
    [[ -z "${mounts}" ]] || { echo "error: partition is mounted (${mounts}): ${dev}" >&2; exit 1; }
    base="$(basename "${dev}")"
    holders="$(ls -A "/sys/block/${base}/holders" 2>/dev/null || ls -A "/sys/class/block/${base}/holders" 2>/dev/null || true)"
    [[ -z "${holders}" ]] || { echo "error: partition is held by ${holders}: ${dev}" >&2; exit 1; }
    fstype="$(blkid -o value -s TYPE "${dev}" 2>/dev/null || true)"
    if [[ "${fstype}" == "zfs_member" ]]; then
        # T5 2026-12-09: blkid alone cannot tell an active member from a
        # destroyed pool's orphan label (destroy leaves zfs_member bits
        # behind). Classify the label's pool instead of refusing blindly.
        label_pool="$(zdb -l "${dev}" 2>/dev/null | grep -oE "name: '[^']+'" | head -n 1 | cut -d"'" -f2 || true)"
        if [[ -z "${label_pool}" ]]; then
            echo "error: ${dev} reads as zfs_member but its label pool is unreadable; refusing (fail closed)" >&2
            exit 1
        fi
        if label_pool_is_imported "${label_pool}"; then
            echo "error: ${dev} belongs to imported pool '${label_pool}' (active member); refusing double-use" >&2
            exit 1
        elif label_pool_is_importable "${label_pool}"; then
            echo "error: ${dev} belongs to exportable pool '${label_pool}' (exported, not destroyed); re-import it instead of stealing members" >&2
            exit 1
        elif label_pool_is_destroyed "${label_pool}"; then
            echo "    ${dev}: orphan label of destroyed pool '${label_pool}' — will labelclear below (explicit step)"
            ORPHANS+=("${dev}")
        else
            echo "error: ${dev} belongs to unknown pool '${label_pool}' (neither imported, importable, nor destroyed); refusing (fail closed)" >&2
            exit 1
        fi
    fi
    # Capture-then-grep, never `zpool status | grep -q` (grep -q quitting
    # early kills the producer with SIGPIPE under pipefail — see SC2337).
    ZPOOL_ALL="$(zpool status 2>/dev/null || true)"
    if grep -qF -- "${base}" <<< "${ZPOOL_ALL}"; then
        echo "error: ${dev} (${base}) already appears in a pool; refusing" >&2
        exit 1
    fi
    parent="$(parent_disk "${dev}")"
    [[ -n "${parent}" ]] || { echo "error: cannot determine parent disk of ${dev}" >&2; exit 1; }
    s="$(lsblk -dn -o SERIAL "/dev/${parent}" 2>/dev/null | tr -d ' ' || true)"
    echo "    ${SLOGS[$i]}: parent=${parent} serial=${s:-unknown} size=${size}"
    SERIALS+=("${s}")
done
[[ -n "${SERIALS[0]}" && "${SERIALS[0]}" == "${SERIALS[1]}" ]] \
    && { echo "error: both members sit on parent disk serial ${SERIALS[0]}; mirrored SLOG needs two physical SSDs" >&2; exit 1; }

if ! zpool status "${POOL}" >/dev/null 2>&1; then
    echo "error: pool ${POOL} does not exist; create it first (zfs/pool-create.sh), then attach the SLOG" >&2
    exit 1
fi
# Capture-then-grep, never `zpool status | grep -q` (grep -q quitting early
# kills the producer with SIGPIPE under pipefail — see SC2337).
POOL_STATUS="$(zpool status "${POOL}" 2>/dev/null || true)"
if grep -qE '^[[:space:]]*logs([[:space:]]|$)' <<< "${POOL_STATUS}"; then
    echo "error: pool ${POOL} already has a log vdev; swap members with 'zpool replace ${POOL} <old> <new>' instead" >&2
    exit 1
fi

if (( ${#ORPHANS[@]} > 0 )); then
    echo "==> clearing destroyed-pool orphan labels (explicit step, inside the confirmed YES scope)"
    for orphan in "${ORPHANS[@]}"; do
        echo "    zpool labelclear ${orphan}"
        run zpool labelclear "${orphan}" || { echo "error: labelclear failed for ${orphan}; aborting before attach" >&2; exit 1; }
    done
fi

echo "==> attaching mirrored log vdev"
run zpool add "${POOL}" log mirror "${RESOLVED[@]}"

echo "==> verifying"
run zpool status "${POOL}"
run zpool get autoexpand "${POOL}"

echo ""
echo "Mirrored SLOG attached to pool ${POOL}."
echo "Next: monthly SMART summaries now include SSD wear (written bytes vs 170 TB TBW)."
