# Update and rollback

Model: the host is never patched in place. Every host change is a fresh
image build (CI) → pre-verification (QEMU) → deployment into the inactive
slot → reboot → automatic fallback on failure. No `apt upgrade`, no
`unattended-upgrades` on the host.

## Deploy

On the running host (or from rescue with `--root-dev`):

```sh
IMG=/persist/staging/dxp4800-host_0.1.0.tar.gz
sudo ./updater/update.sh --slot auto --image "${IMG}" \
  --sha256 /persist/staging/SHA256SUMS
sudo reboot
```

`--slot auto` picks the non-booted slot. `--sha256` (checksum file or
64-hex digest) verifies the tarball before anything is extracted as root;
without it the updater prints a loud warning and proceeds only on explicit
confirmation.

One-time staging for the first deploy FROM alpha.7: alpha.7 has no
`objcopy`, so the updater's prerequisite gate stops before doing anything.
Stage the image's own snapshot `binutils` (plus its library dependencies)
under `/persist` and prepend it to `PATH`/`LD_LIBRARY_PATH` for that one
run — the same-snapshot debs unpacked, never installed. Once alpha.8
runs, the host carries `objcopy` itself and later deploys need no
staging. (Alpha.15 item-5 removes the objcopy/ukify need entirely:
deploys install CI-built bytes, so post-item-5 hosts drop both tools.)
`--dry-run` prints every step without changing anything.
The root device auto-resolves from the running system (a booted btrfs
subvolume reports `/dev/xxx[/@slot-y]`; the suffix is stripped, so a
copied `findmnt` value also works as an explicit `--root-dev`) and is
verified as btrfs even in a dry-run — a wrong device refuses before any
plan prints.
`--config update.conf` (from site configuration) feeds the deploy: UKI
signing keys (build-time only, never written into the slot), the `POOLS`
list (written into the slot as `/etc/dxp4800/zfs-pools.conf` for the boot
health gate), `MOUNTPOINT_DIRS` (skeleton directories created in the slot),
`NETWORK_DIR` (site `.network` files installed into the slot's
`/etc/systemd/network/`), `TIMEZONE` (a zoneinfo name, e.g.
`Asia/Tokyo`, validated against the slot's zoneinfo; the deploy bakes
the direct `/etc/localtime` link, unset keeps the image default —
and early boot plus converge keep the effective zone aimed at the
declaration, alpha.14 §2), and
`HOSTNAME` (written into the slot's
`/etc/hostname`; the slot's `/etc/hosts` is aligned only when it
references the image default name — the stock image carries no such
reference). `--ssh-key`
installs the admin public key into the slot; with `--admin-user <name>`
the updater additionally provisions that key-only login (user +
`Match User` sshd mapping + NOPASSWD sudo, posture unchanged —
see [docs/install.md](install.md)).
`MOUNTPOINT_DIRS` (same site file, space-separated absolute paths, e.g.
`"/mnt/tank"`) stages skeleton directories for site-owned mountpoints
inside the slot: the pool root dataset mounts at `/mnt/tank`, which the
slot fstab does not know and a sealed slot cannot grow at runtime, so the
deploy — the slot's only writable moment — creates it. Unset or empty
creates nothing; a relative path, `/` itself, or `..` aborts the deploy
before anything changes (fail closed, dry-run included).
`NETWORK_DIR` (same site file, a directory of `<name>.network` files)
installs the site network configuration into the slot's
`/etc/systemd/network/`, and `TIMEZONE` (a zoneinfo name, e.g.
`Asia/Tokyo`) bakes the slot's direct `/etc/localtime` link — same
writable moment, same fail-closed validation (a set-but-empty
`NETWORK_DIR`, a non-plain `TIMEZONE`, or zoneinfo missing from the
deployed slot aborts the deploy). A stale bake (bootstrap without the
declaration TZ) is detected loudly by early-config/converge and
repaired live through the private top-level btrfs mount (`subvolid=5`
with flag toggle plus read-back verify and `timedated` restart, no /
remount) from the same declaration; the bake stays only the initial
value for diskless boots.
A site `.network` file sorts before the image default `20-igc.network`,
so for an interface both match the site file wins (networkd applies the
lexically first match); unmatched interfaces still use the image default.
The static IP and clock therefore survive every slot switch with no
hand-copy afterwards — the hand-copy era (forgotten until the NAS went
unreachable / showed UTC after a reboot) is over.

What it does: verifies the checksum, recreates `@slot-<x>` read-write,
extracts the tarball, ensures every fstab mountpoint plus every declared
`MOUNTPOINT_DIRS` skeleton directory exists in the slot, stages the site
identity (network files, timezone link, hostname; `/etc/hosts` is aligned
only when it references the image default), installs
key/gate config, picks the newest
`vmlinuz` plus its loose `initrd.img-*` (both required — see the
`/boot` contract in [docs/build.md](build.md)), installs the CI-built
per-slot UKI (`boot/EFI/Linux/dxp4800-slot-<x>.efi` from the tarball,
verified by the tarball checksum — the host never rebuilds it) as
`/EFI/Linux/dxp4800-g<gen>-slot-<x>+<tries>.efi`, removing BOTH the
previous blessed (plain-name) and counted UKIs of that slot — both the
pre-generation plain names and the generation-ordered names — so a stale
file can neither match the loader glob nor sort as a good entry (a stale
plain-name file would match the loader default glob and boot an old
kernel — or bypass boot counting). `<gen>` is the per-deploy
generation (max generation on the ESP + 1) carried by the filename;
the embedded `.osrel` `VERSION_ID` is the plain image version (CI
cannot know the deploy-time gen, and the host must not rebuild), so
same-version ties fall through to the generation-ordered filenames
(proven by QEMU scenario C) with `LoaderEntryOneShot` steering the
first reboot best-effort (counter-less ID, fail-soft). Refreshes
`loader.conf` WITHOUT a pinned `default` line (pinning a
slot glob would re-select even a counter-exhausted entry and the loader
would loop on the broken slot instead of falling back — see Rollback
below), seals the slot read-only.

## Rollback (automatic)

1. The updater installs the new slot as
   `/EFI/Linux/dxp4800-g<gen>-slot-<x>+<tries>.efi` (CI-built bytes,
   generation-ordered filename) and refreshes
   `loader.conf` WITHOUT a pinned `default` line (deliberately: pinning a
   slot glob would re-select even a counter-exhausted entry and the loader
   would loop on the broken slot instead of falling back). `<gen>` is a
   per-deploy generation (max generation on the ESP + 1) carried by the
   filename; the embedded `.osrel` `VERSION_ID` is the plain image
   version, so same-version ties fall through to the filename ordering
   (newest deploy sorts first — proven by QEMU scenario C, which
   redeploys identical bytes). The deploy additionally sets
   `LoaderEntryOneShot` to the new entry (counter-less ID, fail-soft)
   so the first reboot is steered best-effort, and the failure path
   re-arms the one-shot to itself while tries remain (a one-shot steers
   only one boot). (Pre-item-5, the gen also lived in the UKI version
   as `<image-ver>.g<gen>`; CI cannot know the deploy-time gen, so the
   filename carries it alone now.)
2. On a healthy boot, `dxp4800-boot-complete.service` (health gate: base
   system + optional ZFS pool import from `/etc/dxp4800/zfs-pools.conf`,
   pulled in by `multi-user.target` with no `After=` on it — alpha.11
   cycle fix, see below) runs
   `/usr/lib/systemd/systemd-bless-boot --path=/efi good`, clearing
   the counter (the counted UKI file is renamed back to its plain,
   generation-keeping name).
   `--path` names the image's ESP mount (`/efi`, not the `$BOOT` default
   `/boot`). When the ESP sits on the mdadm mirror and systemd-bless-boot
   cannot resolve it, the
   service renames the counted file itself (generation kept, only the
   trailing `+<tries>[-<done>]` stripped) and only reports success after
   verifying the rename — fail-closed either way.
   The stock `systemd-bless-boot.service` is masked in this image, so this
   gate is the sole blesser: unmasked, the stock unit would bless every
   counted boot unconditionally (it succeeds on a plain ESP), clearing the
   counter even for a boot whose gate then fails — and a bad slot would
   never roll back.
3. Each failed attempt renames the entry (`+3` -> `+2-1` -> `+1-2` ->
   `+0-3`); at zero the entry sorts as bad and automatic selection skips
   it. If the slot never reports healthy, the counter exhausts after
   `<tries>` attempts and the loader falls back to the previous slot's
   UKI. The old slot is never modified during an update, so fallback is
   always to a known-good root.

### Unit ordering contract (alpha.11)

`dxp4800-boot-complete.service` carries `WantedBy=multi-user.target` and
NO `After=multi-user.target`. Site units (e.g. the private overlay's
`gate-watch.service`) MAY safely use
`After=dxp4800-boot-complete.service` with
`WantedBy=multi-user.target`. The reverse direction (an `After=` on this
unit toward `multi-user.target`) is forbidden: together with the site
`After=` it closes a `multi-user -> site -> boot-complete -> multi-user`
ordering cycle, and systemd then deletes one of the two jobs every boot
to break it (hardware 2026-12-09: alpha.10 lost `boot-complete`,
alpha.9 lost `gate-watch`). The static gate fails a unit file that
reintroduces the `After=`.

Alpha.14 adds one ordering edge: `boot-complete` carries
`After=dxp4800-site-converge.service` (the degraded-generation verdict
must see the boot-time converge's result, or a heal landing after the
check would fail a boot that fixed itself). This is cycle-safe by
construction: the converge service orders only against
`local-fs`/`persist.mount`/`network-online` — never against
`multi-user.target` or `boot-complete` — so the chain stays a DAG.
Any future `After=` on `boot-complete` toward `multi-user.target`
(or toward a unit that orders after it) reintroduces the alpha.11
cycle and stays forbidden.

## Which mechanism covers which failure phase

| Failure phase | What drives the return | Notes |
| --- | --- | --- |
| Bootloader cannot load the UKI (corrupt file) | systemd-boot itself (tries the next entry) | No counter is consumed for an unloadable entry; the fallback is immediate. |
| Kernel panic before userspace (e.g. broken init handoff — no working init; the scenario-B harness rebuilds the slot UKI with rdinit pointing nowhere) | `panic=60` kernel cmdline (deployed slots) → reboot 60s after the panic → attempt consumed → fallback after tries | Panic-timeout reboot, not orderly shutdown. An oops is deliberately NOT escalated (`oops=panic` would reboot-loop a blessed slot with no counter to stop it). An unmountable root instead lands in initrd emergency, which the image's `emergency.service` drop-in runs through `usr/libexec/dxp4800/emergency-reboot` (client-side `reboot --force --force` before sulogin starts — the manager-mediated `systemctl reboot` was proven losable in initrd emergency — otherwise it prompts forever on a console nobody can use: root is locked by design). The helper only reboots a **counted** boot and at most five times (counter on `/persist` or `/efi`, cleared by a healthy boot); an uncounted/blessed boot or the cap prints a `TERMINAL` line on the console and stays in emergency, so a permanently broken blessed slot and a both-slots-broken machine cannot loop. It syncs before rebooting. |
| initrd emergency (root cannot mount) | `initrd-root-device.target` `OnFailure=dxp4800-timeout-reboot.service` (`usr/lib/systemd/system/initrd-root-device.target.d/10-dxp4800-timeout-reboot.conf` + `usr/lib/systemd/system/dxp4800-timeout-reboot.service`, both calling `usr/libexec/dxp4800/emergency-reboot` — client-side `reboot --force --force` with console echo, no manager job) plus the image drop-in `usr/lib/systemd/system/emergency.service.d/10-dxp4800-unmanned-reboot.conf` → reboot instead of any emergency prompt, **only** on a counted boot and under the five-reboot cap (otherwise a loud `TERMINAL` hold) | Two layers because T2 proved the timeout isolation can reach emergency.service WITHOUT executing the shell drop-in — and the debug serial shows why a target `FailureAction` cannot cover it either: the target fails with result `dependency` (which triggers `OnFailure` but never enters the failed STATE `FailureAction` requires), so the layer keys on `OnFailure`, the one mechanism proven to fire on exactly this path. A device-unit `JobTimeoutAction` was tried first and deliberately removed: the by-label device is legitimately absent on raw/uncounted boots (nofail mounts with `x-systemd.device-timeout=10`), so a device-level action reboots healthy machines — proven by the boot-md serial (device timeouts, then an unmanned reboot before any marker). The forced-emergency debug boot (`systemd.unit=emergency.target`) pivots to the host before any initrd emergency (switch-root completes, then the host emergency runs), so it proves the HOST shell drop-in — the initrd timeout path is covered by the target layer. Without these, the boot would hang at the emergency shell with nobody to answer. `rd.emergency=reboot` does NOT work here (dracut-only; our initrd is mkosi's systemd-native initrd — proven by the alpha.15 T2 QEMU boot, which prompted despite it), and `systemd.emergency_action=reboot` does not exist at all (no such option in systemd v257 source or docs — verified against the shipped `config_parse_emergency_action` symbol, which only serves `CtrlAltDelBurstAction=`). The terminal condition is proven by the QEMU harness: the counted emergency side reboots once (loader fallback advances), then the same broken disk is re-armed to the plain/blessed name and booted twice — both boots print `TERMINAL: uncounted/blessed boot`, stay alive, and never bless. A broken blessed slot therefore cannot loop, and the both-slots-broken state ends in the same hold after each counted slot's attempts are exhausted. Single-lung root additionally needs the btrfs readiness-gate lift (`builder/mkosi.skeleton/usr/lib/udev/rules.d/65-dxp4800-btrfs-degraded.rules`): without it the surviving member stays `SYSTEMD_READY=0` and even a degraded-flagged root times out. All drop-ins MUST live under `/usr/lib`, not `/etc`: mkosi's initrd carries `/usr/lib/{systemd,udev}` from the image but no `/etc` customizations (proven by extracting the shipped UKI's initrd). |
| Hang with no panic and no emergency (wedged driver, deadlock) | Hardware watchdog (`it87_wdt` → `/dev/watchdog1`, systemd `RuntimeWatchdogSec=30` / `RebootWatchdogSec=120`, alpha.11; BIOS watchdog must be ENABLED, see docs/install.md) → hardware reset | Separate system from the gate-failure reboot path (that path never runs when PID1 is wedged). QEMU cannot emulate IT87 WDT, so CI only proves the boot completes with the device absent (systemd warns and continues); real arming is a hardware acceptance item (`wdctl`, `watchdog1/state = active`). |
| Gate failure on a counted boot (pool import, health, bless, generation) | `dxp4800-boot-complete` fails → `OnFailure=` → `dxp4800-autoreboot` sleeps the grace (cancellable with `systemctl stop`) → `FailureAction=reboot-force` (PID1, no logind/D-Bus) → attempt consumed → fallback after tries | Grace default 60s (`REBOOT_GRACE` in `/etc/dxp4800/boot-gate.conf`); `AUTO_REBOOT=0` disables. Since alpha.14 a declaration with no usable generation also fails here. |
| Gate failure on an uncounted (blessed) boot | Nobody reboots: the machine stays up with a loud gate failure | A blessed-boot failure is storage trouble, not a bad update; reboot-looping it would be wrong. |

Every gate evaluation appends one JSON record to
`@persist/dxp4800-boot-gate.jsonl` (see [docs/boot-gate-events.md](boot-gate-events.md)).
Pre-userspace failures write no record; their evidence is the ESP counter
state (a still-counted UKI with remaining tries).

## First boot after deploy (automatic — no hands on the machine)

The first reboot into a freshly deployed slot must reach this state with
no manual assistance:

- `/persist` is mounted (the updater guarantees every fstab mountpoint
  exists in the deployed slot; the booted slot is read-only so systemd
  cannot create them at runtime).
- The admin user logs in over SSH with the deployed key (the key tree is
  owned by that user; sshd StrictModes refuses anything else).
- The UKI is blessed (see above) and the systemd-boot menu entry names
  the slot and image version (`DXP4800 slot-<x> (<version>)`).
- The pool imports without manual `-f` (the slot presents the shared
  `@persist/hostid`: firstboot mints it when missing, the updater seeds it
  from the running slot when possible — same machine on both slots).

If any of the above needed a manual assist on hardware, that is a **bug**,
not a procedure: record `journalctl -u dxp4800-boot-complete`,
`journalctl -u dxp4800-firstboot` and the serial/console log, then report
it. Every item is covered by an automated QEMU regression test (see
below); a passing CI with a failing machine means the harness is missing
a delta — extend the harness, not the runbook.

Manual rollback: at the systemd-boot menu pick the previous slot's UKI
(the loader sorts the counter-exhausted entry out of the way, so the
previous slot is the offered fallback) and reboot. On the machine,
`sudo dxp4800-boot-entries` shows entries with remaining tries, the
current entry and `LoaderEntryOneShot` without changing anything
(`bootctl list` cannot drive the md mirror, so this read-only tool is the
supported inventory).

## Hosting updates end-to-end (CI)

`.github/workflows/ci.yml`: lint (shellcheck, yamllint, gitleaks secret
scan, lockfile freshness) → `build` (snapshot-pinned `build.sh`, manifest
cross-check, SHA256SUMS, SPDX SBOM, hermetic updater proofs, CI
debug-artifact upload) → five QEMU guest-proof jobs in parallel (boot and
bless, deployed slot, host identity, gate-failure rollback, panic
rollback).
On `v*` tag pushes only, `publish-release` downloads these exact artifacts
(same workflow run), re-verifies `SHA256SUMS`, and publishes the GitHub
Release with the `gh` CLI (idempotent via `--clobber`); see
[docs/release.md](release.md). Tested bytes are distributed bytes.

Supply chain: the only third-party Actions (`checkout`, `upload-artifact`,
`download-artifact` for the tag-only Release handoff)
are referenced by tag in the workflow with exact commits locked in
`.github/workflows/actions.lock` (generated by `gh actions-lock`; the
official mechanism, which supersedes in-workflow SHA pinning). Renovate
keeps everything fresh: workflow tags plus lockfile regeneration for
actions, and regex-tracked tool versions (gitleaks binary, mkosi git
revision) it manages directly. gitleaks runs
as a checksum-verified pinned binary download, mkosi from its pinned git
commit, QEMU/OVMF via apt.
