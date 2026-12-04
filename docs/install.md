# Install

Target: UGREEN DXP4800 Plus with 2x 256 GiB-class NVMe OS SSDs.

## BIOS prerequisites (checklist — set these by hand, no code does this)

- [ ] Internal 128 GiB SSD (factory UGOS drive): DISABLED in BIOS (kept
      intact as a fallback; the installer refuses 128 GiB-class disks anyway).
- [ ] Hardware watchdog: DISABLED (the OS never pets it; enabled watchdog =
      surprise resets). OS-side watchdog is not configured either.
- [ ] Fan control: BIOS SmartFan (e.g. Full/Auto as preferred). The OS does
      not do fan control.
- [ ] Boot mode: UEFI, Secure Boot OFF (UKIs are unsigned by design).
- [ ] Boot order: allow UEFI entries created by the installer
      ("DXP4800 (<disk>)" per SSD); keep a USB boot option for rescue.

## Procedure

1. Boot a Debian 13 live USB (needs `mdadm`, `btrfs-progs`, `dosfstools`,
   `efibootmgr`, `sgdisk`).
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
     --ssh-key /path/to/admin.pub
   ```
   `--image` populates `@slot-a` via the updater; `--ssh-key` stages the
   admin public key under `/etc/dxp4800/authorized_keys.d/` in the slot
   (user mapping is site configuration, not this repo).

## Safety rules (enforced by the script)

- Only `/dev/disk/by-id/*` names are accepted; bare `/dev/sdX` is refused.
- Disks must be 240–275 GB and non-rotational → the 128 GiB UGOS SSD and
  HDDs are rejected and abort the run before anything is written.
- The two disks must differ; every other disk is listed as "NOT touched".
- Plan is always printed; destructive steps need `--yes` or interactive YES.
- ESP mirror uses mdadm metadata 1.0 so each member still looks like a plain
  FAT32 ESP to firmware; UEFI entries are registered per SSD so either disk
  boots alone (`degraded` rootflags).
