# Architecture

Three separated parts. The image builder never touches disks; the installer
never builds packages; the updater never formats anything.

```text
builder/      mkosi config + skeleton + build.sh
   |  produces: out/dxp4800-host_<ver>.raw   (QEMU test, single disk)
   |            out/dxp4800-host_<ver>.tar.gz   (deploy payload)
   v
installer/    install.sh --disk1 --disk2 [--image] [--ssh-key]
   |  creates: ESP mdadm RAID1 (metadata 1.0) + btrfs RAID1 layout
   |           @slot-a @slot-b @persist @staging @containers (+ quotas)
   |           + 16 GiB reserved p3 per SSD (ZFS SLOG; created empty only,
   |           never formatted/mounted/assembled here)
   |           systemd-boot (manual file layout: bootctl cannot drive md
|           devices — installer copies EFI/systemd, EFI/BOOT, EFI/Linux,
|           loader itself) + per-disk UEFI entries
   |  optionally calls updater/ to populate @slot-a
   v
updater/      update.sh --slot auto --image <tar>
              deploys tarball into inactive slot, installs the CI-built
              slot UKI, switches loader default, seals slot read-only
```

## A/B slots and rollback

- Slot identity is a kernel command line: `rootflags=subvol=@slot-<a|b>,degraded`.
- The new slot's UKI carries a per-deploy generation plus a boot-attempt
  counter in its filename
  (`dxp4800-g<gen>-slot-<x>+<tries>.efi`, consumed by systemd-boot automatic
  boot assessment; `<gen>` is max ESP generation + 1). Generation order
  makes the just-deployed slot sort newest, so the loader's automatic
  selection (no pinned `default` line in `loader.conf`, on purpose) boots
  it first; the exhausted slot sorts as bad and the previous slot boots.
  The old slot's plain UKI stays as the fallback.
- `dxp4800-boot-complete.service` (inside the image) is pulled in by
  `multi-user.target` (`WantedBy=`) on every boot, with NO `After=` ordering
  against `multi-user.target` (alpha.11: the site overlay's gate-watch uses
  `After=dxp4800-boot-complete.service`, so an `After=` here closed a
  cycle through multi-user.target that deleted one job every boot on
  hardware 2026-12-09). It orders `After=dxp4800-site-converge.service`
  (alpha.14: the boot-time converge heals a missing generation before the
  gate judges it — cycle-safe, converge never orders back). It checks base
  health plus the optional
  ZFS pool gate (`/etc/dxp4800/zfs-pools.conf`, absent = skipped), plus the
  generation gate (alpha.14 §1: a declaration present with no usable
  system-persist generation fails the gate instead of blessing an
  unmanageable slot; fresh-install boots with no declaration yet pass).
  Early boot and converge also verify the effective `/etc/localtime`
  chain against the declared timezone every run: "already correct"
  means a symlink whose readlink target is the declared zoneinfo with
  matching bytes (a byte-correct regular file still shows empty in
  v257 timedated, so it repairs — never rides along quietly). Repair
  goes live through the private top-level btrfs mount (`subvolid=5`,
  always rw) with flag toggle + read-back verify (`ro=true` + link
  bytes, rc-checked) + `timedated` restart, fail-closed and loud
  otherwise — `/`'s mount table is never touched, so there is no rw
  window to restore. No indirection is used: v257 timedated
  single-readlinks the direct link, so any indirection would display
  empty. The ro-flag heal runs on every boot independent of TZ and
  generation state; a failed heal is a FAILED serial line plus a
  degraded gate record (gate-visible) but never fails this unit — and
  it never blocks the bless below either: the gate judges base health
  plus generation validity, never the slot flag, so even a counted
  boot with a cleared flag still blesses. That is by design (early
  boot must never wedge the boot): the cleared flag is re-asserted on
  the next boot, and the next converge's every-run flag check fails
  loud with notify while the root is still writable. The gate then runs
  `/usr/lib/systemd/systemd-bless-boot --path=/efi good` (absolute path;
  shipped by the `systemd-boot` package). The stock
  `systemd-bless-boot.service` is masked, so this gate is the sole blesser —
  otherwise the stock unit would bless counted boots unconditionally and a
  failed slot would never roll back. A counted boot is detected via the
  `LoaderBootCountPath` EFI variable: there, a missing/failing bless is a
  gate failure (no OK marker, exit 1), never a silent skip. Outside counting
  (plain UKI names, e.g. QEMU) the skip is expected. A failed slot is never
  blessed, so after its tries are exhausted the bootloader falls back to the
  previous slot.
- `degraded` in rootflags: either SSD alone still boots ("limping boot").

## Read-only slots, writable where it matters

- Every UKI carries `ro` on the kernel command line: the booted slot mounts
  read-only and is sealed `ro=true` at rest by the updater. Nothing on the
  host is patched in place, ever.
- What still works on a read-only root:
  - SSH host keys: generated once per machine into `/persist/ssh` by
    `dxp4800-firstboot.service` (never overwritten, never written to
    `/etc/ssh` when `/persist` exists); sshd reads them via
    `etc/ssh/sshd_config.d/10-persist-hostkeys.conf`, with `/etc/ssh`
    fallbacks for persist-less environments (QEMU).
  - First-boot ordering is weak (`After=persist.mount`, never Requires:
    persist-less boots must still reach the fallback) and every run
    appends its outcome to `/persist/dxp4800-firstboot.log` (boot id,
    mount state, key fingerprints) so a future empty-`/persist`
    incident stays diagnosable after the volatile journal is gone.
  - DHCPv4 identity stays stable via `ClientIdentifier=mac` (machine-id is
    transient on a read-only root).
  - Login management works on a read-only root (alpha.9): upstream
    `systemd-logind.service` carries `StateDirectory=systemd/linger`,
    whose `mkdir /var/lib/systemd/linger` fails on the sealed slot; with
    upstream `Restart=always` the unit then loops forever and every login1
    D-Bus call waits out the 25s timeout (`systemctl reboot` hung
    30s-1min on hardware). The image drops only that directory
    (`etc/systemd/system/systemd-logind.service.d/dxp4800-ro-root.conf`,
    empty `StateDirectory=` reset; no lingering users exist on this host)
    and enables logind plus the `dbus.socket` system bus explicitly, so
    `login1` answers and reboot returns immediately. All other sandboxing
    stays exactly as shipped.
  - Site locales are generated at build time (`en_US.UTF-8`, `ja_JP.UTF-8`;
    see `builder/mkosi.build`), so client-sent `LC_ALL` values resolve
    instead of warning on every shell.
  - `/var/lib/containers` (Podman graph) and `/staging` are real mounts of
    `@containers` / `@staging`; `/var/tmp` is tmpfs; the journal stays
    volatile without `/var/log/journal`.
- The ZFS pool gate config (`/etc/dxp4800/zfs-pools.conf`) is written into
  each slot by the updater from site configuration — it is not baked into
  the image, so the plain image stays testable without pools.

## Who can log in (bootstrap)

The image defines no users, passwords or keys. The updater's
`--ssh-key` + `--admin-user` pair is the only login bootstrap: key-only
account (locked password), `Match User` key mapping, NOPASSWD sudo —
with SSH posture (`PasswordAuthentication no`, `PermitRootLogin no`)
unchanged. Details in [docs/install.md](install.md) ("First login").

## Shared, slot-independent state

- `@persist`: SSH host keys (`/persist/ssh`, generated on first boot),
  mdadm.conf copy, site configuration overlays. Mounted at `/persist`.
- `@persist/hostid`: the machine's ZFS host identity (alpha.9). ZFS records
  the accessing hostid in every pool, and a slot switch with a different
  hostid reads as "pool in use by another system" (import refused without
  `-f`). Every image build used to mint another random `/etc/hostid`
  (zfsutils's postinst generates one when missing), so slot switches kept
  breaking pool imports. The image now ships `/etc/hostid` as a symlink to
  the shared `/persist/hostid`: firstboot mints it once with `zgenhostid`
  (never regenerates, never overwrites — even a short file is kept and
  recorded loudly instead), and the updater seeds a hostid-less `@persist`
  from the running slot at deploy time. Both slots therefore present one
  machine to the pool. The file is 4-byte BINARY (native-endian uint32,
  the `zgenhostid` canonical form — proven by running it): copied
  byte-for-byte everywhere, never text-mangled.
- Pool import has exactly one path: the boot health gate
  (`dxp4800-boot-complete.service` imports `POOLS` on demand after
  `multi-user.target`, long after `/persist` is mounted and the hostid is
  effective). The zfsutils early-import units (`zfs-import-cache.service`,
  `zfs-import-scan.service`) are masked: they would race the `/persist`
  mount, and with no `zpool.cache` in the image they never did real work
  anyway. `zfs-mount.service` stays enabled — it only mounts already
  imported datasets (`zfs mount -a` is a no-op with no pools). The hostid
  is therefore always materialized before any import can happen, so the
  gate is the sole importer and fail-closed import refusals keep meaning
  "foreign pool", never "wrong slot".
- `@staging`: download area for the next image tarball.
- `@containers`: container storage, mounted at `/var/lib/containers` (the
  image only provides the runtime; site configuration may relocate it).
- `/efi`: the mirrored ESP (systemd-boot + UKIs + loader.conf).

## What runs where

| Piece | Runs on | Needs root | Touches |
| --- | --- | --- | --- |
| builder/build.sh | CI / admin workstation | yes (mkosi) | `out/` only |
| installer/install.sh | live USB / rescue | yes | 2 named disks only |
| updater/update.sh | live host slot | yes | inactive slot + ESP |
| firstboot / boot-complete | on target host | yes (units) | host keys, bless |

## Hardware monitoring (read-only)

What the OS can see, and who owns control:

- Standard mainline drivers (no configuration needed): `coretemp`
  (CPU), `spd5118` (DDR5 temperature), `nvme` (SSDs), `acpitz`
  (ACPI thermal zone). `atlantic` (AQC113 PHY/MAC temperature)
  exists upstream, but this image blacklists it
  (`builder/mkosi.skeleton/etc/modprobe.d/disable-aqc113.conf`), so
  that sensor stays unavailable unless site configuration re-enables
  the NIC.
- Bundled `it87` module (ITE IT8613E Super-I/O, ISA 0xa30): `fan2` /
  `fan3` speeds, `temp1` (Intel PECI) / `temp2` (thermal diode),
  voltages (`in0`–`in5`, `3VSB`, `Vbat`, `+3.3V`). The in-kernel
  `it87` does not cover this chip, so the image compiles the pinned
  out-of-tree fork at build time (`builder/it87-driver.conf`,
  `builder/mkosi.build`) and loads it via
  `etc/modules-load.d/it87.conf`. Provenance (never a floating ref):
  upstream URL + tag + commit + tarball SHA256, verified on download
  and again inside the build; see [docs/build.md](build.md).
- Control stays out of scope: fan control is BIOS SmartFan
  (see [docs/install.md](install.md)). The OS never writes `pwm*` —
  no daemon, no fancontrol, no PWM-writing unit exists in the image
  (enforced by static checks). Sensor labels and thresholds belong to
  site configuration, not to this image.
- Bundled `led-ugreen` module (alpha.11, miskcoo/ugreen_leds_controller
  v0.3, I2C 0x3a): exposes the DXP4800 Plus power + bay LEDs as LED-class
  devices. Same pin/build shape as `it87` (`builder/ugreen-leds-driver.conf`,
  `builder/mkosi.build`, autoloaded via `etc/modules-load.d/it87.conf`
  alongside the sensor). The image only ships the device — blink/color
  policy (pool health → bay LEDs) lives in the private site overlay and
  is a no-op where the device is absent (QEMU). A present I801 adapter
  whose bind fails is loud (led-instantiate exits non-zero), never a
  silently stuck display (review-1 item-12). See [docs/build.md](build.md).
- IEEE i915 is present only as firmware/basic display support (GuC/DMC/
  HuC firmware). **QSV/VA-API is NOT supported**: no
  intel-media-driver/libva userland is shipped. Using QSV would require
  adding that userland and a hardware acceptance item; until then the
  feature is explicitly unsupported.
