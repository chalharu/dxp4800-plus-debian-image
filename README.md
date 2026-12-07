# dxp4800-plus-debian-image

Unofficial, reproducible Debian 13 (trixie) host-image builder for the UGREEN
DXP4800 Plus: A/B slots with systemd-boot/UKI and a btrfs RAID1 root,
boot-tested in QEMU on GitHub Actions. Personal project, not affiliated with
UGREEN; contains no machine-specific configuration.

> **Disclaimer.** This is a personal, unofficial project. It is not
> affiliated with, sponsored, or endorsed by UGREEN. "UGREEN" and
> "DXP4800 Plus" are trademarks of their respective owner (see NOTICE).
> The MIT license in this repository covers only the original works here
> (scripts, configs, docs); Debian packages inside built images keep their
> own licenses — see NOTICE and the per-build SBOM.

## Operating model

Image-complete host: the host is **never** updated in place (no `apt
upgrade`, no `unattended-upgrades`). Every host change is a CI image rebuild
→ QEMU pre-verification → deployment into the inactive A/B slot → reboot →
automatic fallback to the old slot on failure.

## Layout

- `builder/` — mkosi-based image builder (Debian 13 minimal host rootfs).
  See [docs/build.md](docs/build.md); tool rationale in
  [docs/tool-selection.md](docs/tool-selection.md).
- `installer/` — `install.sh`: one-time disk layout on 2× 256 GiB NVMe
  (ESP mdadm RAID1 + btrfs RAID1 with `@slot-a/b`, `@persist`, `@staging`,
  `@containers`, quotas, + reserved 16 GiB p3 per SSD for ZFS SLOG
  created empty only, systemd-boot + per-disk UEFI entries).
  See [docs/install.md](docs/install.md).
- `updater/` — `update.sh`: deploy tarball to the inactive slot, build UKI
  with ukify, switch boot default with boot counting, seal slot read-only.
  See [docs/update-rollback.md](docs/update-rollback.md).
- `config/` — `*.example` templates with DUMMY values only.
- `tests/` — QEMU boot test + static-check gate. Coverage limits in
  [docs/qemu.md](docs/qemu.md).
- `tools/` — SPDX SBOM generator.
- `docs/` — architecture, procedures, BIOS checklist.

Architecture overview: [docs/architecture.md](docs/architecture.md).

## Quick start

```sh
./tests/run-static-checks.sh            # lint + installer dry-run + SBOM self-test
./builder/build.sh --format all         # needs mkosi; produces out/*.raw + out/*.tar.gz
./tests/qemu-boot-test.sh --image out/dxp4800-host_*.raw
```

Install (from a live USB, dry-run first): see [docs/install.md](docs/install.md).
Update (on the host): `sudo ./updater/update.sh --slot auto --image <tar>`.

## Distribution

Host images are distributed as [GitHub Releases](docs/release.md):
versioned, permanent, and fetchable without authentication. CI debug
artifacts are not a distribution channel. To cut a release, see
[docs/release.md](docs/release.md).

## BIOS prerequisites (summary)

Internal 128 GiB UGOS SSD disabled, hardware watchdog disabled, fan on BIOS
SmartFan, UEFI with Secure Boot OFF. Full checklist: [docs/install.md](docs/install.md).

## Non-goals (belong in site-specific private configuration, never here)

Hostnames, IP addresses, usernames, emails, serials, MACs; any secrets
(plaintext OR encrypted); personal SSH keys; concrete service definitions
(Samba shares, gateways, notification targets, ...). This repo provides a thin
host that can run Podman — nothing more. `config/*.example` files use dummy
values only, and CI fails on secret patterns (gitleaks).

## Known provisional items (honest list)

Validated in CI (2026-12-04, run green): static checks, reproducible
snapshot-pinned image build (disk + tar from one tree, manifest
cross-checked), QEMU/OVMF boot to `multi-user` + health-gate marker
(`DXP4800_BOOT_COMPLETE_OK` under TCG), installer dry-run plan,
updater dry-run, checksum plumbing, SBOM self-test + SPDX release artifact,
gitleaks `no leaks found` with tightened config.
**Not yet validated, assumed from documentation or deferred to hardware:**

1. `zfs-dkms` compiles inside the mkosi build (done in alpha.6:
   `mkosi.build` builds the ZFS modules from the `zfs-dkms` BuildPackage
   sources in the chroot, stages only the `.ko` files, and the
   deployed-slot QEMU test proves `modprobe zfs` loads them in-guest).
2. systemd-boot `+<tries>` UKI filename counting + `systemd-bless-boot good`
   rename semantics on this firmware — verify on hardware (the updater at
   least removes stale plain-name and counted UKIs so no old kernel can
   shadow a new deployment).
3. mdadm metadata-1.0 ESP mirror readability by this specific firmware, and
   per-disk `efibootmgr` entries surviving BIOS boot-order management.
4. `atlantic` blacklist fully suppressing the AQC113 (driver name per
   mainline; confirm the PCI ID on hardware).
5. Real dual-disk `degraded` boot, read-only slot operation end to end, and
   real `zpool import` gating — QEMU covers none of these (see
   [docs/qemu.md](docs/qemu.md)); the QEMU image boots read-write and
   exercises only the persist-less fallback paths.
6. `it87` sensor readout on real hardware from the image-bundled module:
   the module build, `updates/` install, depmod indexing and autoload
   entry are verified in CI, and the same driver version was proven via
   DKMS on 2026-12-05 (fan2/fan3 RPM, SIO temperatures, voltages) — but
   readout from the image-bundled module on hardware is still pending.
