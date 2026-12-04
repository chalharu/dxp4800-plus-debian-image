# Update and rollback

Model: the host is never patched in place. Every host change is a fresh
image build (CI) → pre-verification (QEMU) → deployment into the inactive
slot → reboot → automatic fallback on failure. No `apt upgrade`, no
`unattended-upgrades` on the host.

## Deploy

On the running host (or from rescue with `--root-dev`):

```sh
sudo ./updater/update.sh --slot auto --image /persist/staging/dxp4800-host_<ver>.tar
sudo reboot
```

`--slot auto` picks the non-booted slot. `--dry-run` prints every step
without changing anything. `--config update.conf` (from site configuration)
adds UKI signing keys when Secure Boot is introduced later.

What it does: recreates `@slot-<x>` read-write, extracts the tarball, picks
the newest `vmlinuz`+`initrd` in the slot, builds
`/EFI/Linux/dxp4800-slot-<x>+<tries>.efi` with ukify (default 3 tries),
sets `loader.conf` default to the new slot, seals the slot read-only.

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
scan) → `build.sh` (disk + tar, SHA256SUMS) → QEMU boot test (serial marker
`DXP4800_BOOT_COMPLETE_OK`) → SPDX SBOM + release artifacts. Third-party
Actions are limited to `actions/checkout`, `actions/upload-artifact`,
`actions/download-artifact` (pinned tags); gitleaks runs as a pinned binary
download, mkosi via pip (`MKOSI_VERSION`), QEMU/OVMF via apt.
