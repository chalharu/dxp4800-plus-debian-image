# QEMU boot test: what it proves and what it does not

Run: `./tests/qemu-boot-test.sh --image out/dxp4800-host_<ver>.raw`
(CI runs this automatically after every build.)

The test boots the mkosi disk image under QEMU/KVM (or TCG fallback), captures
the serial console, and polls it while QEMU runs: success is reported the
moment `DXP4800_BOOT_COMPLETE_OK` appears — the full `--timeout` is only the
give-up deadline, not a fixed wait. On failure the serial tail is printed and
(`QEMU_ARTIFACT_DIR` set in CI) the full log is uploaded as an artifact.

The test boots the mkosi disk image under QEMU/KVM (or TCG fallback) with
OVMF UEFI firmware, no network, and passes iff the serial log contains
`DXP4800_BOOT_COMPLETE_OK` — i.e. the kernel booted, systemd reached
`multi-user.target`, first-boot key provisioning tolerated the environment,
and the health gate (minus ZFS) succeeded.

## Reproduced in QEMU

- UEFI boot via systemd-boot + UKI (same UKI mechanism as hardware).
- Kernel + initrd + systemd startup to multi-user.
- Console getty health: `getty@tty1` must never log `can't exec /bin/login`
  (the `login` package ships `/usr/bin/login` + `/etc/pam.d/login`;
  without it getty respawns forever and no console credential prompt
  exists). The plain boot test fails the run if that line appears.
- First-boot unit behavior without `/persist` (image-local key generation).
- Health-gate code path with no `POOLS` configured (ZFS gate skipped),
  including the explicit uncounted-boot skip (`no active boot counting`):
  the plain QEMU boot asserts that skip line, so a regression toward
  silent behavior fails the test.
- Boot counting itself (`tests/qemu-bless-test.sh`, CI-only): boots a
  writable copy of the image with the UKI renamed to the counted form,
  asserts the `blessed via systemd-bless-boot` line (a skip must not
  pass), then asserts the UKI was renamed back to its plain name.

## NOT reproduced (hardware-only, see README provisional items)

- Dual-SSD layout: QEMU boots a single disk. The mdadm ESP mirror
  (metadata 1.0), btrfs RAID1 across two devices, reserved 16 GiB SLOG
  p3 per SSD, per-disk UEFI entries, and
  single-SSD `degraded` boot are created only by `installer/install.sh` and
  require real hardware (or a two-disk QEMU setup with the installer — not
  yet automated in CI).
- A/B switching and boot-count fallback: the QEMU image has one rootfs, not
  slots; `+tries` counting and `systemd-bless-boot` fallback need the real
  ESP layout.
- Read-only slot operation: the QEMU image boots read-write (mkosi single
  disk, no labels). QEMU therefore exercises the persist-less fallback paths
  (image-local host keys, skipped ZFS gate) rather than the read-only slot
  semantics; those are verified by inspection + installer/updater dry-runs.
- Hardware specifics: Intel I226-V vs Aquantia AQC113 behavior, NVMe
  quirks, fan/watchdog BIOS interaction, ZFS pool import against
  real pools.
- `zfs-dkms` module load: the module is compiled at build time, but a real
  `zpool import` only happens on hardware with pools configured.

## QEMU limitations specific to the it87 sensor module

QEMU has no ITE Super-I/O, so the `it87` probe fails there and
`systemd-modules-load` logs an error (visible in the serial log). This
is expected noise: the failure does not block the boot, and the
boot-complete marker is unaffected (the health gate never inspects
service states). On the real machine the same unit loads the module
before any monitoring reads it.
