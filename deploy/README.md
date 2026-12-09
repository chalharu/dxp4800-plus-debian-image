# Deploy mechanism (public, site-independent)

`deploy/site-deploy.sh` is the deploy mechanism: it deploys a pinned
Release to the inactive slot. It carries NO site values and hardcodes NO
site tree layout — every site input arrives as an explicit argument.
The thin site wrapper (private repo: resolves `host.conf`,
`host/update.conf`, the overlay hook list and the tool-apps declaration,
bootstraps the pinned public tree, then execs this script) is the only
site-side glue. The split is "mechanism is Public, values are Private"
(operator decision 2026-12-09): CI/QEMU prove the REAL deploy path with
dummy site values instead of testing a copy of it.

## Files

- `site-deploy.sh` — the mechanism (slot expansion via the updater, UKI
  placement, one-shot steering, seal-window ownership, overlay hooks,
  tool-image fetch/verify/load, reboot).
- `pin.sh` — the pin FORMAT and its validation (`pin_validate <file>`);
  the site keeps the pin FILE (its value), this library owns the shape.
- `seal-window.sh` — the single seal-window ownership
  (`seal_window_take` / `seal_window_close` + EXIT-trap abort); sourced
  by the mechanism AND by fixtures (the real code, never a copy).
- `load-tool-images.sh` — the tool-image loader (podman load + observed
  receipts, enabled/disabled per the site apps declaration).

## Inputs (all explicit; no site defaults)

- `--pin <image.pin>` — `IMAGE_VERSION` / `RELEASE_TAG` / `TARBALL_SHA256`
  (validated by `pin.sh`; see below).
- `--public-tree <dir>` — the pinned public tree (contains
  `updater/update.sh`); the site wrapper bootstraps it from the tag's
  source archive before execing the mechanism.
- `--config <site-update.conf>` — pre-generated updater config (POOLS,
  MOUNTPOINT_DIRS, TIMEZONE, NETWORK_DIR, HOSTNAME); generated
  site-side, consumed as-is.
- `--ssh-key <admin.pub>`, `--admin-user <name>` (optional).
- `--slot auto|a|b`, `--workdir <dir>`.
- `--root-dev <dev>` — overrides the target-disk detection for BOTH the
  updater and the overlay mount (tests: the disk under test is not the
  booted disk). `--esp <dir>`, `--tries N`, `--cmdline-extra "<opts>"`
  pass through to the updater.
- `--overlay-hook <script>` (repeatable) — see the hook contract below.
- `--tool-loader <script>` (default: the sibling `load-tool-images.sh`),
  `--tool-apps-conf <file>` (optional), `--tool-receipt-dir <dir>`.
- `--repo-url <git-url>` (provenance + `--base-url` derivation),
  `--base-url <url>` (Release asset base; tests serve `file://` URLs).
- `--refresh-pin` (pin maintenance; needs no tree), `--dry-run`,
  `--yes`, `--reboot`.

## Overlay hook contract

Each `--overlay-hook` runs INSIDE the deploy-owned seal window as
`<hook> --slot-root <dir>`, in argument order, against the writable
slot. The mechanism knows no app internals. A hook MUST:

- take the no-dance path on a writable slot (install, NO self-reseal —
  a mid-window reseal would close the window on the later hooks; this
  is the 2026-12-09 hardware EROFS shape, now refused loudly instead
  of dying mid-write);
- self-seal when run standalone on a sealed slot (unchanged behavior).

## Pin format

```text
IMAGE_VERSION=0.1.0-alpha.12
RELEASE_TAG=v0.1.0-alpha.12
TARBALL_SHA256=<64-hex, the Release SHA256SUMS entry for the host tarball>
```

`RELEASE_TAG` must equal `v<IMAGE_VERSION>`; the SHA must equal BOTH
the SHA256SUMS entry AND the pin (double match, fail closed). The tool
tarballs need no pin entry: they are verified against the same
SHA256SUMS at deploy time. `--refresh-pin` fills the SHA from the
published SHA256SUMS (never invented); commit the result before merging.

## Trust model

TLS (curl/python3) + the double pin (SHA256SUMS legitimacy + pin match)
authenticate the payloads; the tool tarballs ride the same SHA256SUMS.
Tool LOAD is fail-open (guarded call, loud WARNING + UNLOADED receipt):
tools are unrelated to boot success. Overlay hooks run as the deploy
user (root); the window trap re-seals on any failure path.
