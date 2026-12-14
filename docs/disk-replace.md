# Replacing a ZFS pool member

This procedure replaces one RAIDZ2 member and is entirely host-side: it
uses the OS image's `sgdisk`, `partprobe`, `zpool` and `zdb`. It never
runs inside an app container. Tool images start with a **read-only root**
by design (the Quadlet/app contract), so `zpool`/`zfs` commands executed
there fail with `Read-only file system` and must not be attempted; the
same applies to any container that only bind-mounts the pool.

The pool was created by `site-services/zfs/pool-create` with a uniform
safety margin: every member is a single GPT partition from sector 2048
to `(disk sectors - 2048 MiB - 2048)`, type `BF01`, named
`dxp4800-tank`, and `autoexpand=off`. A replacement must use the same
geometry, otherwise the pool either rejects the member for being too
small or grows unevenly.

## 0. Identify the member and its bay

```sh
zpool status -v tank
ls -l /dev/disk/by-id/ | grep -- '-part1'
```

`zpool status` names the vdev by its `/dev/disk/by-id/...-part1` path.
Use only `/dev/disk/by-id/` names in every command (kernel names such as
`sda` are not stable). The bay number is the leaf vdev's position in
`zpool status` order; the LED policy uses the same mapping (bay 1 is the
first member). Verify the physical disk by serial before touching it:

```sh
lsblk -o NAME,SERIAL,SIZE,MODEL /dev/sdX
```

Never use a partition path for the replacement's *whole-disk* steps.

## 1. Partition the replacement disk (capacity − 2 GiB)

The replacement is a whole disk; wipe stale signatures first. The
partition ends 2 GiB before the disk's end, exactly like the original
layout (the margin absorbs same-nominal-size sector differences):

```sh
DISK=/dev/disk/by-id/ata-...        # whole disk, not -part1
TOTAL=$(blockdev --getsz "$DISK")   # 512-byte sectors
START=2048
MARGIN_SECTORS=$(( 2048*2048 ))     # 2048 MiB margin, pool-create MARGIN_MIB*2048
END=$(( TOTAL - MARGIN_SECTORS - 2048 )) # margin + 1 MiB GPT tail
SIZE=$(( END - START + 1 ))

sgdisk --zap-all "$DISK"
sgdisk --new=1:${START}:${END} --typecode=1:BF01 \
       --change-name=1:dxp4800-tank "$DISK"
sgdisk -v "$DISK"
partprobe "$DISK"
udevadm settle
```

Verify the partition exists and its size matches the arithmetic before
the pool sees it (a short partition is rejected or silently reduces the
pool's usable width):

```sh
PART="${DISK}-part1"
[[ -b "$PART" ]] || { echo "missing $PART"; exit 1; }
GOT=$(blockdev --getsz "$PART")
[[ "$GOT" -eq "$SIZE" ]] || { echo "size $GOT != $SIZE"; exit 1; }
```

## 2. Replace the member

If the old disk is still present and readable, replace in place; if it
has failed and is gone, the pool may show it as `UNAVAIL`. Use the exact
vdev path from `zpool status`:

```sh
OLD=/dev/disk/by-id/ata-...-part1
NEW="${DISK}-part1"
zpool replace -f tank "$OLD" "$NEW"
```

`-f` is required only when the replacement is not flagged as a
replacement target; the geometry above already guarantees it fits. If
ZFS refuses the old path because the device is gone, offline it first:

```sh
zpool offline tank "$OLD" 2>/dev/null || true
zpool replace -f tank "$OLD" "$NEW"
```

Watch the resilver to completion (do not expand during it):

```sh
while ! zpool status tank | grep -q 'resilvered'; do
    zpool status tank
    sleep 60
done
zpool status -v tank
```

Require the new member `ONLINE` and `resilvered … with 0 errors` before
continuing. A degraded pool must never be expanded.

## 3. Expand the pool (deliberate, per member)

`autoexpand=off` is fixed by design. Expansion is a separate, explicit
step after **every** member has grown; `online -e` lets the pool use the
new partition's extra sectors:

```sh
zpool online -e tank "$NEW"
zpool get autoexpand tank      # stays off
zpool list -o name,size,alloc,free tank
zdb -e -P tank | head
```

Repeat steps 1–2 for the remaining members. Only after all members are
replaced do the `online -e` calls add usable width; the pool's capacity
does not silently change mid-procedure.

## Rollback / failure handling

- **Resilver errors or checksum failures**: stop. Do not expand. The
  original member may still hold good data; put it back (or keep it
  offline) and investigate before replacing another member.
- **New partition too small**: `zpool replace` refuses it. Re-partition
  with the exact arithmetic above; never shrink `--margin-mib` for one
  disk.
- **Pool not imported**: `zpool import tank` first (the OS image's boot
  gate also imports declared pools); use `-f` only for a proven foreign
  hostid, never to bypass a missing member.
- **Read-only errors from a container**: stop using that container. The
  tool/app image root is read-only; run this procedure from the host
  shell (or rescue) with the host tools.

Hardware acceptance for this procedure (a real disk swap and a
controlled expansion) is recorded with the alpha.15 hardware checklist;
CI cannot attach disks to the QEMU harness.
