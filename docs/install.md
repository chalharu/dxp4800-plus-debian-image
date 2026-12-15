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
- [ ] Hardware watchdog: ENABLED (alpha.11: the OS now pets it — systemd
      feeds `/dev/watchdog1` via `it87_wdt` every 30s and forces a reboot
      after 120s unwatched; a disabled watchdog leaves true hangs
      uncovered. Verify after first boot: `sudo wdctl` shows the timeout
      armed and `/sys/class/watchdog/watchdog1/state` reads `active`).
      Pre-alpha.11 guidance was DISABLED (the OS never petted it); that
      guidance is superseded from alpha.11 on.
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
   - `git` — cloning this repository.
   (Alpha.15 item-5: `systemd-ukify`/`binutils` are gone from this
   list — the slot UKIs arrive CI-built in the tarball and the host
   verifies + copies them, never rebuilding. The CI runner keeps its
   own ukify/objcopy for the emission step.)

   ```sh
   sudo apt-get update
   sudo apt-get install -y mdadm btrfs-progs dosfstools efibootmgr \
     gdisk parted systemd-boot-efi git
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
     --image out/dxp4800-host_<ver>.tar.gz \
     --sha256 out/SHA256SUMS \
     --ssh-key /path/to/admin.pub \
     --zfs-pools "tank data"
   ```

   `--image` populates `@slot-a` via the updater (with the ESP still
   mounted and explicit `--esp`/`--root-dev` handed over — no guessing);
   `--sha256` verifies the tarball before extraction (file or 64-hex
   digest); `--ssh-key` stages the admin public key in the slot;
   `--zfs-pools` writes the boot health-gate config into the slot.

## First login (the image defines no users)

The image ships with no user, no password and no authorized_keys by
design (enforced at build time). The machine becomes reachable exactly
one way:

- Deploy with **both** `--ssh-key` and `--admin-user`: the updater
  stages the key at `/etc/dxp4800/authorized_keys.d/admin.pub` in the
  slot, creates the key-only account (`--admin-user`, locked password,
  `/bin/bash`, home directory), maps the key to it via
  `/etc/ssh/sshd_config.d/50-site-admin.conf`
  (`Match User <name>` → `AuthorizedKeysFile .../admin.pub`), and grants
  it NOPASSWD sudo (`/etc/sudoers.d/50-site-admin`, safe because the
  password is locked and SSH is the only credential).
- SSH posture never changes: `PasswordAuthentication no`,
  `PermitRootLogin no` (see `docs/architecture.md`).

```sh
ssh <admin-user>@<host>   # key from --ssh-key, e.g. host/ssh/admin.pub
sudo -i                   # NOPASSWD for the provisioned admin user
```

Without `--admin-user` the key is staged but mapped to nobody and the
slot has no login — re-run the updater (or deploy.sh) with both flags.
Console login (`login` package) exists for rescue, but there is no
console credential either: first access is always the SSH key above.

## First boot after deploy (automatic — no hands on the machine)

The first reboot into a freshly deployed slot must reach this state with
no manual assistance:

- `/persist` is mounted (shared subvolume; SSH host keys are generated
  there by `dxp4800-firstboot.service`, outcome traced in
  `/persist/dxp4800-firstboot.log`).
- The admin user logs in over SSH with the `--ssh-key` key (sshd reads
  its host keys from `/persist/ssh`; the key file is owned by the admin
  user because sshd StrictModes refuses root-owned key trees).
- The UKI is blessed: the counted `dxp4800-slot-<x>+<tries>.efi` is
  renamed back to the plain name by `dxp4800-boot-complete.service`
  (systemd-bless-boot, or its verified manual rename fallback when the
  ESP sits on the md mirror). The reason is always visible afterwards via
  `journalctl -u dxp4800-boot-complete`.
- The systemd-boot menu shows the slot and image version
  (`DXP4800 slot-<x> (<version>)`) instead of a generic Debian entry.

If any of the above needed a manual assist on hardware (creating
`/persist` by hand, re-chowning keys, renaming the UKI, fixing the
boot entry), that is a **bug**, not a procedure: report it with the
journal and serial log instead of working around it.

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
