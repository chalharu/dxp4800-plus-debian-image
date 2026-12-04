# Build (local)

Prerequisites: Linux x86-64, `mkosi` at the pinned git commit (see
`MKOSI_SHA` in `.github/workflows/ci.yml`; mkosi publishes no PyPI
releases — install via `pipx install git+https://github.com/systemd/mkosi.git@<sha>`),
root or user-namespace support, `zstd`, ~10 GiB free space.

```sh
./builder/build.sh --format all
ls out/
# dxp4800-host_0.1.0.raw   bootable disk image (QEMU; also the rescue image)
# dxp4800-host_0.1.0.tar   rootfs payload (updater)
# manifest-disk.json, manifest-tar.json   per-format package manifests
# SHA256SUMS, sbom-<version>.spdx.json   added by CI after the build
```

mkosi v27 emits extras alongside these: a zstd-compressed tar
(`.tar.zst`, expanded to the plain `.tar` above by `build.sh` because
the updater consumes plain tarballs) and split UKI artifacts
(`.efi`, `.initrd`, `.vmlinuz`) plus an unversioned convenience
symlink — build byproducts that are neither checksummed nor
distributed.

Options: `--format disk|tar|all` (default `all`), `--output-dir DIR`
(default `out/`), `MKOSI_BIN` env to point at a specific mkosi binary.

## Reproducibility

Single source of truth: `builder/version.conf`.

- `SNAPSHOT_DATE` (+ `SNAPSHOT_TIME`) selects the exact archive timestamp
  (`YYYYMMDDTHHMMSSZ`, must exist verbatim — see `version.conf`).
  build.sh generates `builder/mkosi.conf.d/99-snapshot.conf` (gitignored)
  with mkosi's native `Snapshot=` setting, which resolves against
  `snapshot.debian.org`.
- `SOURCE_DATE_EPOCH` is derived (midnight UTC of the snapshot day) and
  exported; mkosi clamps file mtimes to it.
- `Seed=` in `builder/mkosi.conf` fixes repart UUID generation.

Same `version.conf` + same mkosi version ⇒ same bytes (modulo documented
toolchain caveats such as the zfs-dkms module build; see "Known provisional
items" in README).

## One tree, two artifacts

`build.sh --format all` runs mkosi twice (mkosi emits one format per
invocation) from identical inputs — same snapshot mirror, seed, and
`SOURCE_DATE_EPOCH`, back to back. After both builds it cross-checks the
per-format package manifests (`manifest-disk.json` vs `manifest-tar.json`)
and fails the build if the package sets differ, so a boot-tested disk image
and a deployed tarball can never silently diverge. If a manifest is missing
(e.g. older mkosi naming), the check warns and the same-tree argument rests
on identical inputs alone — recorded in the build log either way.

To cut a new host release: update `SNAPSHOT_DATE` in `version.conf` if you
want newer packages, verify locally (`build.sh`, QEMU test), then commit
and push an annotated tag `v<version>` — the tag sets the image version,
overriding `version.conf`'s `IMAGE_VERSION` during the CI build. Full
procedure in [docs/release.md](release.md).

## Image contents (thin host)

Kernel (`linux-image-amd64`), systemd + networkd/resolved, systemd-boot
tooling, `ukify`, `mdadm`, `btrfs-progs`, OpenZFS (`zfsutils-linux`,
`zfs-dkms` built with `linux-headers-amd64` + build-time gcc/make),
`podman` (+ `passt`), `openssh-server`, `efibootmgr`, `dosfstools`,
`iproute2`, `ca-certificates`. First-boot units generate host keys and drive
the boot health gate; zram swap replaces a swap partition.

Deliberately excluded: `rtslib-fb`, `smartmontools` (application/tooling
layer belongs in containers or site config, not the host), any default user,
password, key, or site-specific value (enforced by `mkosi.postinst`).
