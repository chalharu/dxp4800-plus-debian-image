#!/usr/bin/env bash
# Site ZFS pool creation: RAIDZ2 over 4 HDDs with a partition size margin.
#
# Usage:
#   pool-create.sh --disk1 /dev/disk/by-id/<id> --disk2 ... --disk3 ... --disk4 ...
#                  [--pool tank] [--margin-mib 2048] [--dry-run] [--yes]
#
# Design (see docs/zfs-design.md):
#   - RAIDZ2 (dual parity) across 4 data HDDs (4 TB class; the 4th member may
#     provisionally be the 3 TB disk with bad sectors, later replaced with a
#     regular 4 TB member via `zpool replace`).
#   - Size margin via uniform GPT partitions: every disk gets a fresh GPT
#     with ONE partition holding (own capacity minus the margin), and the
#     -part1 paths become the pool members. Same-nominal-size disks vary in
#     real sector counts, so a same-size replacement always fits with room
#     to spare. `autoexpand=off` is fixed so growth never happens
#     implicitly; controlled expansion stays a deliberate per-disk
#     `zpool online -e` operation (see zfs/zedlet-memo.md; no custom zedlet
#     is shipped here). The margin lives in the layout itself, so every
#     member disk stays self-describing and uniform.
#   - Mountpoint discipline (T5 2026-12-09): the image host's root is
#     read-only, so `zpool create` must never attempt a mount — the default
#     mountpoint /<pool> fails with "failed to create mountpoint:
#     Read-only file system" and the verify step never runs. Create with
#     `-m none` (pool stays unmounted; status/zdb/autoexpand verify fine
#     unmounted) and leave the real mount to datasets-apply.sh, which
#     converges mountpoint=/mnt/tank + canmount=on and proves the mount.
#     The pool's mountpoint therefore has exactly one source of truth
#     (datasets-apply), never the create-time default.
#   - Safety (same bar as the public installer): only /dev/disk/by-id/ names,
#     alias + serial + in-use rejection, explicit plan + YES confirmation,
#     --dry-run changes nothing.
set -euo pipefail

DISKS=(); POOL="tank"; MARGIN_MIB=2048; DRY_RUN=0; ASSUME_YES=0

usage() { sed -n '2,21p' "$0"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --disk1|--disk2|--disk3|--disk4)
            [[ $# -ge 2 ]] || { echo "error: $1 needs a value" >&2; exit 2; }
            DISKS+=("${2:?}"); shift 2 ;;
        --pool) POOL="${2:?}"; shift 2 ;;
        --margin-mib) MARGIN_MIB="${2:?}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ "${#DISKS[@]}" -eq 4 ]] || { echo "error: exactly 4 disks are required (--disk1..--disk4, /dev/disk/by-id/* names)" >&2; exit 2; }
[[ "${MARGIN_MIB}" =~ ^[0-9]+$ && "${MARGIN_MIB}" -ge 1 ]] \
    || { echo "error: --margin-mib must be a positive integer (MiB)" >&2; exit 2; }

for d in "${DISKS[@]}"; do
    [[ "${d}" == /dev/disk/by-id/* ]] \
        || { echo "error: disk must be a /dev/disk/by-id/* path, got: ${d}" >&2; exit 2; }
done
for i in 0 1 2 3; do
    for j in 0 1 2 3; do
        [[ "${i}" -ge "${j}" ]] || [[ "${DISKS[$i]}" != "${DISKS[$j]}" ]] \
            || { echo "error: --disk$((i+1)) and --disk$((j+1)) must differ" >&2; exit 2; }
    done
done

RESOLVED=()
for d in "${DISKS[@]}"; do
    RESOLVED+=("$(readlink -f "${d}" 2>/dev/null || echo "${d}")")
done
for i in 0 1 2 3; do
    for j in 0 1 2 3; do
        [[ "${i}" -ge "${j}" ]] || [[ "${RESOLVED[$i]}" != "${RESOLVED[$j]}" ]] \
            || { echo "error: ${DISKS[$i]} and ${DISKS[$j]} resolve to the same device (${RESOLVED[$i]}); aliases of one disk are rejected" >&2; exit 2; }
    done
done

run() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "  [dry-run] $*"
    else
        "$@"
    fi
}

# Partition geometry (512-byte sectors, the unit blockdev --getsz reports):
# one partition per disk from sector 2048 (1 MiB alignment) to
# (total - margin - 2048), leaving a trailing 1 MiB so the GPT backup
# header sits clear. Type BF01 is the ZFS partition type.
ALIGN_SECTORS=2048
START_SECTOR=2048
PART_NAME="dxp4800-tank"

PARTS=()
for d in "${DISKS[@]}"; do
    PARTS+=("${d}-part1")
done

echo "=== DXP4800 Plus ZFS pool creation ==="
echo "pool      : ${POOL} (raidz2, autoexpand=off)"
echo "members   :"
for i in 0 1 2 3; do
    echo "  disk$((i+1)): ${DISKS[$i]} (resolves to ${RESOLVED[$i]}) -> member ${PARTS[$i]}"
done
echo "part margin: -${MARGIN_MIB} MiB on EVERY member disk (uniform layout; pool members are the -part1 paths)"
echo ""
echo "--- Plan (destructive on the four disks above ONLY) ---"
cat <<PLAN
  1. validate: stable /dev/disk/by-id/ names only; resolved-device alias
     rejection; disk serial comparison (same physical disk twice rejected);
     mounted/in-use disks refused (MOUNTPOINTS/holders check); whole-disk
     type required; pool ${POOL} must not already exist
  2. partition: fresh GPT on each disk, ONE partition from sector 2048
     (1 MiB) to (total - margin - 2048), type BF01 (ZFS), named
     ${PART_NAME}; sgdisk -v verifies the table, partprobe re-reads it,
     then the <by-id>-part1 node must appear; the partition size is
     verified against the sector math before anything is created
  3. settle: udevadm settle, then every -part1 node is proven present
     again (a create racing udev fails with "cannot resolve path");
      create: zpool create -f -m none -o ashift=12 -o autoexpand=off
     -O compression=lz4 -O xattr=sa -O acltype=posixacl -O relatime=on
     ${POOL} raidz2 <disk1-part1> <disk2-part1> <disk3-part1> <disk4-part1>
      (-f: mixed-size members are refused without it; the uniform margin
      layout is the sizing guarantee; -m none: the read-only image root
      cannot grow /<pool>, so create never mounts — no "failed to create
      mountpoint: Read-only file system", and verify still runs to
      completion. The live mountpoint is converged afterwards by
      datasets-apply.sh, mountpoint=/mnt/tank)
  4. verify: zpool status ${POOL} shows every -part1 member ONLINE;
     zpool get autoexpand ${POOL} is off; zdb -e -P min leaf asize is at
     or below (smallest-disk bytes - margin)
  5. future growth stays manual: autoexpand=off is fixed; a replacement
     disk is partitioned the same way and swapped in with zpool replace
     (see docs/disk-replace.md); expansion only via deliberate per-disk
     zpool online -e after every member grew
PLAN
echo "--- end of plan ---"

# Per-disk numbers: live sector counts when the devices are readable
# (hardware dry-run), otherwise the formula CI asserts on.
MARGIN_SECTORS=$(( MARGIN_MIB * 2048 ))
for i in 0 1 2 3; do
    LIVE_TOTAL="$(blockdev --getsz "${RESOLVED[$i]}" 2>/dev/null || true)"
    if [[ "${LIVE_TOTAL}" =~ ^[0-9]+$ ]]; then
        LIVE_END=$(( LIVE_TOTAL - MARGIN_SECTORS - ALIGN_SECTORS ))
        LIVE_SIZE=$(( LIVE_END - START_SECTOR + 1 ))
        echo "  disk$((i+1)): total=${LIVE_TOTAL} sectors; part1: start=${START_SECTOR} end=${LIVE_END} size=${LIVE_SIZE} sectors ($(( LIVE_SIZE * 512 )) bytes)"
    else
        echo "  disk$((i+1)): total sectors read at deploy time (blockdev --getsz); part1: start=2048 end=(total - ${MARGIN_SECTORS} - 2048) size=(total - ${MARGIN_SECTORS} - 4096) sectors, type BF01"
    fi
done
echo "  create: zpool create -f -m none -o ashift=12 -o autoexpand=off -O compression=lz4 -O xattr=sa -O acltype=posixacl -O relatime=on ${POOL} raidz2 ${PARTS[*]}"
echo "  verify: zpool status ${POOL} (every -part1 member ONLINE) + autoexpand off + zdb min leaf asize <= smallest-disk bytes minus ${MARGIN_MIB} MiB"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "--- (dry-run: no changes made; a real run requires explicit YES confirmation) ---"
    echo "--- (serial/in-use checks run against real devices only) ---"
    exit 0
fi

echo ""
if [[ "${ASSUME_YES}" -eq 1 ]]; then
    echo "Proceeding (--yes given)."
else
    echo "WARNING: the next step DESTROYS all data on the four disks above."
    read -r -p "Type YES in capitals to continue: " confirm
    [[ "${confirm}" == "YES" ]] || { echo "aborted (no changes made)"; exit 1; }
fi

command -v zpool >/dev/null || { echo "error: zpool missing (openzfs-zfsutils)" >&2; exit 1; }
command -v sgdisk >/dev/null || { echo "error: sgdisk (gdisk) missing" >&2; exit 1; }
command -v partprobe >/dev/null || { echo "error: partprobe missing (parted)" >&2; exit 1; }
command -v blockdev >/dev/null || { echo "error: blockdev missing (util-linux)" >&2; exit 1; }
command -v zdb >/dev/null || { echo "error: zdb missing (openzfs-zfsutils)" >&2; exit 1; }
command -v udevadm >/dev/null || { echo "error: udevadm missing (systemd)" >&2; exit 1; }

echo "==> live disk validation (serials, in-use)"
SERIALS=()
for i in 0 1 2 3; do
    dev="${RESOLVED[$i]}"
    [[ -b "${dev}" ]] || { echo "error: not a block device: ${dev} (${DISKS[$i]})" >&2; exit 1; }
    dtype="$(lsblk -dn -o TYPE "${dev}" 2>/dev/null | tr -d ' ' || echo unknown)"
    [[ "${dtype}" == "disk" ]] || { echo "error: not a whole disk (type=${dtype}): ${dev}" >&2; exit 1; }
    mounts="$(lsblk -rn -o MOUNTPOINTS "${dev}" 2>/dev/null | grep -v '^$' || true)"
    [[ -z "${mounts}" ]] || { echo "error: disk is mounted (${mounts}): ${dev}" >&2; exit 1; }
    base="$(basename "${dev}")"
    holders="$(ls -A "/sys/block/${base}/holders" 2>/dev/null || true)"
    [[ -z "${holders}" ]] || { echo "error: disk is held by ${holders}: ${dev}" >&2; exit 1; }
    s="$(lsblk -dn -o SERIAL "${dev}" 2>/dev/null | tr -d ' ' || true)"
    echo "    ${DISKS[$i]}: serial=${s:-unknown}"
    SERIALS+=("${s}")
done
for i in 0 1 2 3; do
    for j in 0 1 2 3; do
        [[ "${i}" -ge "${j}" ]] && continue
        [[ -z "${SERIALS[$i]}" ]] || [[ "${SERIALS[$i]}" != "${SERIALS[$j]}" ]] \
            || { echo "error: disks $((i+1)) and $((j+1)) report serial ${SERIALS[$i]}; same physical disk twice" >&2; exit 1; }
    done
done
if zpool status "${POOL}" >/dev/null 2>&1; then
    echo "error: pool ${POOL} already exists; refusing to recreate (import or destroy it explicitly first)" >&2
    exit 1
fi

# Partition every member disk identically: (own total - margin). The bound
# for the later asize check is smallest-disk bytes minus the margin.
MIN_TOTAL_BYTES=""
declare -a PART_BYTES=()
for i in 0 1 2 3; do
    dev="${RESOLVED[$i]}"
    part="${PARTS[$i]}"
    echo "==> partitioning ${DISKS[$i]} (member ${part})"
    TOTAL="$(blockdev --getsz "${dev}")"
    [[ "${TOTAL}" =~ ^[0-9]+$ && "${TOTAL}" -gt $(( MARGIN_SECTORS + 2 * ALIGN_SECTORS )) ]] \
        || { echo "error: disk ${dev} too small for a ${MARGIN_MIB} MiB margin (total sectors: ${TOTAL:-unreadable})" >&2; exit 1; }
    END=$(( TOTAL - MARGIN_SECTORS - ALIGN_SECTORS ))
    SIZE=$(( END - START_SECTOR + 1 ))
    run sgdisk --zap-all "${dev}"
    run sgdisk "--new=1:${START_SECTOR}:${END}" --typecode=1:BF01 "--change-name=1:${PART_NAME}" "${dev}"
    run sgdisk -v "${dev}"
    run partprobe "${dev}"
    # The kernel creates the -part1 node asynchronously via udev; a use
    # that is too quick fails with "No such device".
    for _ in $(seq 1 30); do
        [[ -b "${part}" ]] && break
        sleep 1
    done
    [[ -b "${part}" ]] || { echo "error: partition node ${part} never appeared after partprobe" >&2; exit 1; }
    GOT="$(blockdev --getsz "${part}")"
    [[ "${GOT}" == "${SIZE}" ]] \
        || { echo "error: partition size mismatch on ${part}: got ${GOT} sectors, expected ${SIZE}; aborting before pool creation" >&2; exit 1; }
    echo "    part1 verified: ${SIZE} sectors ($(( SIZE * 512 )) bytes)"
    TOTAL_BYTES=$(( TOTAL * 512 ))
    PART_BYTES+=($(( SIZE * 512 )))
    if [[ -z "${MIN_TOTAL_BYTES}" || "${TOTAL_BYTES}" -lt "${MIN_TOTAL_BYTES}" ]]; then
        MIN_TOTAL_BYTES="${TOTAL_BYTES}"
    fi
done

echo "==> settling udev and re-verifying member nodes before creating the pool"
# The partition loop above waits for each -part1 node after partprobe, but
# a create that runs into a still-settling udev fails with
# "cannot resolve path" (observed on hardware: one failed create, success
# after udevadm settle). Settle, then prove every member node exists again
# immediately before the create — a node that vanished aborts here, never
# inside zpool create.
run udevadm settle
for part in "${PARTS[@]}"; do
    [[ -b "${part}" ]] \
        || { echo "error: member node ${part} missing just before pool creation (udev race?); aborting" >&2; exit 1; }
done
echo "    all -part1 member nodes present after udev settle"

echo "==> creating pool ${POOL} (raidz2, autoexpand=off)"
# -f: mixed-size members (the provisional 3 TB disk alongside 4 TB) are
# refused without it; the margin layout (not replication symmetry) is the
# sizing guarantee here, so force is the documented path, not a shortcut.
# -m none (T5 2026-12-09): never mount at create time. The default
# mountpoint /<pool> cannot be created on the read-only image root
# ("failed to create mountpoint: Read-only file system"), which used to
# abort the run before verify. The pool stays unmounted; status, zdb and
# autoexpand verify fine unmounted, and datasets-apply.sh converges the
# real mount (mountpoint=/mnt/tank, canmount=on) next.
run zpool create -f -m none -o ashift=12 -o autoexpand=off \
    -O compression=lz4 -O xattr=sa -O acltype=posixacl -O relatime=on \
    "${POOL}" raidz2 "${PARTS[@]}"

echo "==> verifying pool ${POOL}"
STATUS="$(zpool status "${POOL}")"
echo "${STATUS}"
for part in "${PARTS[@]}"; do
    # Capture-then-grep, never `zpool status | grep -q` (grep -q quitting
    # early kills the producer with SIGPIPE under pipefail — see SC2337).
    grep -qF -- "${part}" <<< "${STATUS}" \
        || { echo "error: member ${part} missing from zpool status; aborting" >&2; exit 1; }
done
grep -q "state: ONLINE" <<< "${STATUS}" \
    || { echo "error: pool ${POOL} is not ONLINE; aborting" >&2; exit 1; }
if grep -qE "DEGRADED|FAULTED|UNAVAIL" <<< "${STATUS}"; then
    echo "error: pool ${POOL} shows a non-healthy member; aborting" >&2
    exit 1
fi
echo "    all -part1 members present and pool ONLINE"
AUTOEXPAND="$(zpool get -H -o value autoexpand "${POOL}" 2>/dev/null || echo unknown)"
[[ "${AUTOEXPAND}" == "off" ]] \
    || { echo "error: autoexpand is ${AUTOEXPAND}, expected off; aborting" >&2; exit 1; }
echo "    autoexpand is off"
# The recorded leaf size must reflect the margin: no leaf may exceed
# (smallest-disk bytes - margin). zdb prints exact bytes with -P; an
# unparseable dump fails closed instead of declaring success.
BOUND=$(( MIN_TOTAL_BYTES - MARGIN_MIB * 1024 * 1024 ))
ZDB_OUT="$(zdb -e -P "${POOL}" 2>/dev/null || true)"
[[ -n "${ZDB_OUT}" ]] \
    || { echo "error: zdb cannot read pool ${POOL}; refusing to declare success" >&2; exit 1; }
ASIZE_LIST="$(grep -oE 'asize: [0-9]+' <<< "${ZDB_OUT}" | awk '{print $2}' || true)"
[[ -n "${ASIZE_LIST}" ]] \
    || { echo "error: no leaf asize found in zdb output; refusing to declare success" >&2; exit 1; }
ASIZE_COUNT=0; MIN_ASIZE=""
while IFS= read -r a; do
    [[ "${a}" =~ ^[0-9]+$ ]] || continue
    ASIZE_COUNT=$(( ASIZE_COUNT + 1 ))
    if [[ -z "${MIN_ASIZE}" || "${a}" -lt "${MIN_ASIZE}" ]]; then
        MIN_ASIZE="${a}"
    fi
done <<< "${ASIZE_LIST}"
[[ "${ASIZE_COUNT}" -ge 4 ]] \
    || { echo "error: only ${ASIZE_COUNT} asize values in zdb output (expected >= 4 leaves); refusing" >&2; exit 1; }
[[ "${MIN_ASIZE}" -le "${BOUND}" ]] \
    || { echo "error: min leaf asize ${MIN_ASIZE} exceeds bound ${BOUND} (smallest-disk bytes - ${MARGIN_MIB} MiB margin); margin missing?" >&2; exit 1; }
[[ "${MIN_ASIZE}" -ge $(( BOUND - 64 * 1024 * 1024 )) ]] \
    || { echo "error: min leaf asize ${MIN_ASIZE} is far below bound ${BOUND}; wrong member?" >&2; exit 1; }
echo "    min leaf asize ${MIN_ASIZE} within margin bound ${BOUND}"

echo ""
echo "Pool ${POOL} created with autoexpand=off and a uniform partition margin."
echo "Next: zfs/datasets-apply.sh --dry-run, then apply (see zfs/README.md)."
