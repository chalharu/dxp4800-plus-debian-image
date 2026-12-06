# Install

Target: UGREEN DXP4800 Plus with 2x 256 GiB-class NVMe OS SSDs.

## Layout (per OS SSD; OS design doc 4th edition)

- p1: 1 GiB, type EF00 — ESP, mirrored with mdadm RAID1 (metadata 1.0).
- p2: rest minus trailing 16 GiB, type 8300 — btrfs RAID1 across both
  disks (label `dxp4800-root`; subvolumes `@slot-a`/`@slot-b`/`@persist`/
  `@staging`/`@containers` with quotas).
- p3: 16 GiB, type 8300 (`dxp4800-slog`) — reserved for the ZFS SLOG
  (mirrored log vdev). The installer creates it empty only: no
  filesystem, no mount, no ZFS membership. Assembling the log vdev is
  site configuration's job (sister homelab repository), never this
  image's.

## BIOS prerequisites (checklist — set these by hand, no code does this)

- [ ] Internal 128 GiB SSD (factory UGOS drive): DISABLED in BIOS (kept
      intact as a fallback; the installer refuses 128 GiB-class disks anyway).
- [ ] Hardware watchdog: DISABLED (the OS never pets it; enabled watchdog =
      surprise resets). OS-side watchdog is not configured either.
- [ ] Fan control: BIOS SmartFan (e.g. Full/Auto as preferred). The OS does
      not do fan control. (The OS only *reads* sensors, including the
      bundled `it87` module — see docs/architecture.md.)
- [ ] Boot mode: UEFI, Secure Boot OFF (UKIs are unsigned by design).
- [ ] Boot order: allow UEFI entries created by the installer
      (`DXP4800 (<disk-id>)` per SSD); keep a USB boot option for rescue.

## Procedure

1. Boot a Debian 13 live USB with these packages installed (every
   command `install.sh` / `update.sh` invokes; a missing tool aborts
   up front naming its package):

   - `mdadm` — ESP mirror create/stop.
   - `btrfs-progs` — root filesystem, subvolumes, quotas.
   - `dosfstools` — ESP `mkfs.vfat`.
   - `efibootmgr` — per-SSD UEFI entries.
   - `gdisk` — `sgdisk` partitioning.
   - `parted` — `partprobe` partition re-read.
   - `systemd-boot-efi` — bootloader binary copied to the ESP
     (`bootctl` itself is never used: it cannot drive md devices, so
     the installer lays out the ESP by hand).
   - `systemd-ukify` — slot UKI build.
   - `binutils` — `objcopy` initrd extraction from the bundled UKI.
   - `git` — cloning this repository.

   ```sh
   sudo apt-get update
   sudo apt-get install -y mdadm btrfs-progs dosfstools efibootmgr \
     gdisk parted systemd-boot-efi systemd-ukify binutils git
   git clone <this-repository-url>
   ```

2. Identify the two OS SSDs by STABLE name: `ls -l /dev/disk/by-id/`.
   Confirm the internal 128 GiB drive and data HDDs are NOT among them.
3. Dry-run first (no changes, prints the full plan; also enforced in CI):

   ```sh
   ./installer/install.sh \
     --disk1 /dev/disk/by-id/nvme-<SSD-A> \
     --disk2 /dev/disk/by-id/nvme-<SSD-B> \
     --dry-run
   ```

4. Real run (prints plan, then requires typing `YES`, or `--yes`):

   ```sh
   sudo ./installer/install.sh \
     --disk1 /dev/disk/by-id/nvme-<SSD-A> \
     --disk2 /dev/disk/by-id/nvme-<SSD-B> \
     --image out/dxp4800-host_<ver>.tar \
     --sha256 out/SHA256SUMS \
     --ssh-key /path/to/admin.pub \
     --zfs-pools "tank data"
   ```

   `--image` populates `@slot-a` via the updater (with the ESP still
   mounted and explicit `--esp`/`--root-dev` handed over — no guessing);
   `--sha256` verifies the tarball before extraction (file or 64-hex
   digest); `--ssh-key` stages the admin public key in the slot;
   `--zfs-pools` writes the boot health-gate config into the slot.

## Safety rules (enforced by the script)

- Only `/dev/disk/by-id/*` names are accepted; bare `/dev/sdX` is refused.
- Both names must resolve (after `readlink -f`) to different devices, and
  the reported disk serials must differ — aliases of one disk are rejected.
- Targets must be whole disks (`lsblk` TYPE `disk`, not partitions),
  240–275 GB and non-rotational → the 128 GiB UGOS SSD and HDDs are rejected.
- Neither target may be mounted or otherwise in use (mounts, md holders).
- Plan is always printed; destructive steps need `--yes` or interactive YES.
- `mdadm --create` runs fully non-interactive (`--bitmap=none`, stale
  signatures wiped, auto-assembled stale arrays stopped first): no
  prompts, ever, besides the installer's own YES gate.
- On any failure the installer unmounts what it mounted and stops the
  array it created, then exits — just fix the cause and re-run.
- ESP mirror uses mdadm metadata 1.0 so each member still looks like a plain
  FAT32 ESP to firmware; UEFI entries are registered per SSD so either disk
  boots alone (`degraded` rootflags).
