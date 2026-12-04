# Update and rollback

Model: the host is never patched in place. Every host change is a fresh
image build (CI) → pre-verification (QEMU) → deployment into the inactive
slot → reboot → automatic fallback on failure. No `apt upgrade`, no
`unattended-upgrades` on the host.

## Deploy

On the running host (or from rescue with `--root-dev`):

```sh
sudo ./updater/update.sh --slot auto --image /persist/staging/dxp4800-host_<ver>.tar \
  --sha256 /persist/staging/SHA256SUMS
sudo reboot
```

`--slot auto` picks the non-booted slot. `--sha256` (checksum file or
64-hex digest) verifies the tarball before anything is extracted as root;
without it the updater prints a loud warning and proceeds only on explicit
confirmation. `--dry-run` prints every step without changing anything.
`--config update.conf` (from site configuration) adds UKI signing keys, the
`POOLS` list, and is written into the slot as
`/etc/dxp4800/zfs-pools.conf` for the boot health gate. `--ssh-key`
installs the admin public key into the slot.

What it does: verifies the checksum, recreates `@slot-<x>` read-write,
extracts the tarball, installs key/gate config, picks the newest
`vmlinuz`+`initrd` in the slot, removes BOTH the previous blessed
(plain-name) and counted UKIs of that slot (a stale plain-name file would
match the loader default glob and boot an old kernel — or bypass boot
counting), builds `/EFI/Linux/dxp4800-slot-<x>+<tries>.efi` with ukify
(`... rootflags=subvol=@slot-<x>,degraded ro`), sets `loader.conf` default
to the new slot, seals the slot read-only.

## Rollback (automatic)

1. Bootloader boots the `+<tries>` UKI, decrementing the counter each attempt.
2. On a healthy boot, `dxp4800-boot-complete.service` (health gate: base
   system + optional ZFS pool import from `/etc/dxp4800/zfs-pools.conf`)
   runs `systemd-bless-boot good`, clearing the counter.
3. If the slot never reports healthy (failed health gate, crash loop, bad
   kernel), the counter hits zero and systemd-boot falls back to the previous
   slot's uncounted UKI. The old slot is never modified during an update, so
   fallback is always to a known-good root.

Manual rollback: at the systemd-boot menu pick the previous slot's UKI, or
set `default` in `/EFI/Linux/../loader/loader.conf` back and reboot.

## Hosting updates end-to-end (CI)

`.github/workflows/ci.yml`: lint (shellcheck, yamllint, gitleaks secret
scan), `build.sh` (disk + tar, manifest cross-check, SHA256SUMS) → QEMU boot
test (serial marker `DXP4800_BOOT_COMPLETE_OK`) → SPDX SBOM + release
artifacts. Third-party Actions are exactly three, each pinned by full commit
SHA with the reviewed tag in a comment (plus Dependabot to keep them fresh
and a CI step rejecting mutable refs); gitleaks runs as a checksum-verified
pinned binary download, mkosi from its pinned git commit (`MKOSI_SHA`;
mkosi ships no PyPI releases), QEMU/OVMF via apt.
