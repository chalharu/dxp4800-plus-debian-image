# Build (local)

Prerequisites: Linux x86-64, `mkosi` at the pinned git commit (see
`MKOSI_SHA` in `.github/workflows/ci.yml`; mkosi publishes no PyPI
releases — install it from the pinned git tag),
root or user-namespace support, `zstd`, `gcc` + `make` (the it87 sensor
module is compiled on the build host against the image kernel headers),
Rust (`cargo`) with the workspace built once so
`rust/target/release/dxp4800-*` exists — the image ships the compiled
converger/fetcher/notify tools and runs no Python services and no Python
interpreter (review3 item-2: zfsutils-linux is repackaged locally without
the `python3` Depends and without the four stats helpers; core ZFS tools
need no python)
(`cargo build --release --locked`; see CI's "Build Rust updater/tool
binaries"), ~10 GiB free space.

```sh
cargo build --release --locked --manifest-path rust/Cargo.toml
./builder/build.sh --format all
./tools/build-tool-images.sh --dry-run   # plan first
sudo ./tools/build-tool-images.sh
# rootful podman; images stay loaded, tarballs saved to out/
ls out/
# dxp4800-host_0.1.0.raw   bootable disk image (QEMU; also the rescue image)
# dxp4800-host_0.1.0.tar.gz   gzip rootfs payload (updater)
# (tool images ship via GHCR, not as tarballs — see tools/tool-images/)
# manifest-disk.json, manifest-tar.json   per-format package manifests
# SHA256SUMS, sbom-<version>.spdx.json
# (added by CI after the build)
```

mkosi v27 emits extras alongside these: a zstd-compressed tar
(`.tar.zst`, expanded to `.tar` and then gzip-compressed to the `.tar.gz`
above by `build.sh` because the running host unpacks with gzip — it has
no zstd, and xz unpacks slowly) and split UKI artifacts
(`.efi`, `.initrd`, `.vmlinuz`) plus an unversioned convenience
symlink — build byproducts that are neither checksummed nor
distributed.

Options: `--format disk|tar|all` (default `all`), `--output-dir DIR`
(default `out/`), `MKOSI_BIN` env to point at a specific mkosi binary.

## Reproducibility

Single sources of truth: `builder/version.conf` (Debian snapshot +
image version) and `builder/it87-driver.conf` (sensor module source).

- `SNAPSHOT_DATE` (+ `SNAPSHOT_TIME`) selects the exact archive timestamp
  (`YYYYMMDDTHHMMSSZ`, must exist verbatim — see `version.conf`).
  build.sh generates `builder/mkosi.conf.d/99-snapshot.conf` (gitignored)
  with mkosi's native `Snapshot=` setting, which resolves against
  `snapshot.debian.org`.
- `IT87_UPSTREAM_URL` / `IT87_TAG` / `IT87_COMMIT` / `IT87_SHA256` pin
  the it87 driver tarball byte-for-byte. `build.sh` downloads exactly
  that URL onto the host (build scripts run without network), refuses
  any SHA256 mismatch, and cross-checks the commit SHA embedded in the
  tarball's pax headers against `IT87_COMMIT`; `builder/mkosi.build`
  repeats both proofs inside the image build before compiling. Tags at
  the upstream repository are immutable once published; to adopt a new
  driver release, follow the re-pin procedure in `it87-driver.conf`
  (never point the pin at a branch).
- `SOURCE_DATE_EPOCH` is derived (midnight UTC of the snapshot day) and
  exported; mkosi clamps file mtimes to it.
- `SOPS_UPSTREAM_URL` / `SOPS_TAG` / `SOPS_SHA256` pin the sops decryptor
  binary byte-for-byte (alpha.14 §2: Debian ships no sops package, so
  the image stages the upstream release binary into `/usr/bin/sops`).
  `build.sh` downloads exactly that URL, refuses any SHA256 mismatch,
  and proves the staged bytes execute (`sops --version` reports the
  pinned tag); `builder/mkosi.build` repeats the hash proof inside the
  image build before staging, and `mkosi.finalize` refuses an image
  without an executable `/usr/bin/sops`. The age CLI is deliberately
  NOT bundled: sops decrypts age envelopes natively (no external age
  binary on the decrypt path); `age-keygen` runs off-host once when the
  operator mints `/persist/user-persist/secrets/age-key.txt`.
- `Seed=` in `builder/mkosi.conf` fixes repart UUID generation.

Same `version.conf` + same mkosi version ⇒ same bytes (modulo documented
toolchain caveats such as the zfs-dkms module build; see "Known provisional
items" in README).

## One tree, two artifacts

`build.sh --format all` runs mkosi twice (mkosi emits one format per
invocation) from identical inputs — same snapshot mirror, seed, and
`SOURCE_DATE_EPOCH`, back to back — and since alpha.11 from the same
incremental tree (`[Build] Incremental=yes` in `builder/mkosi.conf`: the
cache key carries no format component, so the tar invocation reuses the
disk invocation's cached OS tree and skips the package installation;
only `mkosi.build`, finalize and the format stage re-run). After both
builds it cross-checks the per-format package manifests
(`manifest-disk.json` vs `manifest-tar.json`) and fails the build if the
package sets differ, so a boot-tested disk image and a deployed tarball
can never silently diverge. If a manifest is missing (e.g. older mkosi
naming), the check warns and the same-tree argument rests on identical
inputs alone — recorded in the build log either way. Full local rebuild:
`mkosi -f clean` (or `MKOSI_INCREMENTAL=0` for one build without wiping
the cache).

To cut a new host release: update `SNAPSHOT_DATE` in `version.conf` if you
want newer packages, verify locally (`build.sh`, QEMU test), then commit
and push an annotated tag `v<version>` — the tag sets the image version,
overriding `version.conf`'s `IMAGE_VERSION` during the CI build. Full
procedure in [docs/release.md](release.md).

## Tool images (CI-built release assets)

`tools/tool-images/` carries the seven tool Containerfiles (smartmontools,
LIO targetcli, borg, the standalone Samba member, the MIT KDC legacy,
OpenLDAP, and the Heimdal KDC) plus the shared base pin (`base.pin`,
the digest anchor every `FROM` line must equal). Samba, the MIT KDC,
LDAP and Heimdal are the exceptions: they track Samba 4.25.3 /
MIT krb5 1.22.3 / OpenLDAP 2.6.14 / Heimdal 7.8, which Debian trixie does
not carry, so they pin `base-forky.pin` (Debian forky) and exact apt
versions instead — the OS image stays on trixie.
`tools/build-tool-images.sh` builds them with podman, smoke-tests each
image with an in-image probe (`smartctl --version`, `borg --version`,
`targetcli --version`; samba's destructive `--smoke` runs against a
throwaway LDAP + Heimdal pod and proves kinit + Kerberos-only SMB +
NTLM refusal + guest refusal + Private/%U isolation + fruit read/write;
the MIT kdc's `--smoke` proves realm provisioning + kinit + keytab
read-back; ldap's `--smoke` proves ldappasswd sync + negatives + ldaps
+ slapcat; heimdal's `--smoke` proves rotation + drift + keytab — no
network peer beyond loopback), and saves deterministic
(`gzip -9 -n`) `podman load`-ready tarballs
`dxp4800-tool-<job>_<version>.tar.gz` with a `SHA256SUMS.tools` covering
exactly those images.

The bar is "the published tarball loads and runs": CI passes `--roundtrip`
(save, drop the images, `podman load`, re-smoke the reloaded images), so
the published bytes are what was proven. The publish job moves the
verified tarballs into the Release and folds their checksums into the
same `SHA256SUMS` as the host payload — the site deploy verifies the
tool tarballs against those entries.

Hardened with measured capabilities (review-1 item-9, review5 item-4):
the jobs run as non-root; the Samba member runs as root because smbd
switches to each share user's uid (non-root exits 1 even with
SETUID/SETGID, measured), while the KDC runs as the dedicated uid 1733
(non-root): its realm DB/stash and exported keytab are owned by that uid
and port 88 is bound via NET_BIND_SERVICE (capsh isolation proven in CI).
The member declares only
NET_BIND_SERVICE + SETUID + SETGID + CHOWN + DAC_OVERRIDE + NET_ADMIN;
SYS_ADMIN (the AD sysvol NTACL requirement) is GONE — Kerberos login and
fruit/streams_xattr read/write pass with `capsh --drop` of
SYS_ADMIN/NET_RAW/FOWNER. CHOWN is required by
groupadd/useradd (/etc/gshadow), DAC_OVERRIDE by the 0600 KDC-owned
samba.env (review-7: root with a dropped DAC_OVERRIDE cannot read
it — proven by the pod smoke failing loud), and NET_ADMIN only
by wsdd2. The KDC declares only
NET_BIND_SERVICE. Both carry `HEALTHCHECK NONE` with the authenticated-
only reason and the build-time smoke as proof.
The only scanner exemption is one path-scoped YAML entry
(`/.trivyignore.yaml`) for DS-0002 for the root Samba image; `trivy.yaml`
sets `ignorefile: .trivyignore.yaml` so the shared linter service reads
the same rules (no plain `/.trivyignore`). Each entry carries id,
paths, statement and expiry. hadolint's DL3002 exception stays inline.
Otherwise the trivy posture scan passes clean by construction, and the
same CI job additionally scans the
published tarballs for fixable HIGH/CRITICAL CVEs
(`trivy image --input`, fail closed — bump `base.pin` or the apt pins
and rebuild on red).

Host-side builds are not a fallback: plain `podman build` needs netavark
and netavark needs host nftables, which the thin image deliberately lacks
(every `RUN` step died on the 2026-12-09 hardware attempt). Build here,
ship the tarballs, load them on the site.

Each tool image is an app with a declaration
(`tools/tool-images/dxp4800-<job>.app.yaml`): identity, smoke proof,
privileges and scan waivers with reasons. Waivers live ONLY there —
this repo carries no `.trivyignore` on purpose (a repo-wide scanner
exemption would narrow the gate outside review); CI renders the trivy
ignore input from the declarations
(`tools/tool-images/render-trivyignore.sh`) and the static gate proves
the scanner is armed (`tests/fixtures/trivy-negative/`). Details in
[tools/tool-images/README.md](../tools/tool-images/README.md).

## /boot contract (build ↔ updater)

The tarball guarantees under `boot/`:

- `vmlinuz-<kver>` (exactly one kernel; the build fails otherwise),
- the loose initrd `boot/initrd.img-<kver>` (always present since
  alpha.15 item-5; CI inserts it alongside the slot UKIs below),
- the per-slot CI-built UKIs `boot/EFI/Linux/dxp4800-slot-a.efi` and
  `dxp4800-slot-b.efi`, built by CI (`update.sh --emit-slot-ukis`)
  from the same kernel+initrd with the slot command line
  (`root=LABEL=dxp4800-root rootflags=subvol=@slot-<x>,degraded ro
  console=tty0 console=ttyS0,115200n8 panic=60`) and the slot
  os-release — plus the initrd-only files the mkosi default-initrd
  cannot inherit (btrfs gate lift, unmanned emergency reboot, sr
  blacklist), injected by the emit step and verified by re-listing.
  The repack source is the bundled host UKI's `.initrd` section
  (deterministic full initrd), never the loose file: the loose
  `boot/initrd.img-*` is produced by the distro kernel-install path
  and varies run to run (observed 129MB full vs 25MB module-less
  dep-based, which boots systemd yet detects no disks), while the
  UKI section is the exact bytes the verified host UKI boots. A
  50MB size floor fails the emit fast on a dep-based stub instead
  of shipping broken slot UKIs.
  The bundled `boot/EFI/Linux/dxp4800-host-<kver>.efi` remains as the
  raw-image console UKI (its `.cmdline` is the console default, never
  slot boot params).

The updater verifies the tarball by checksum, extracts the prebuilt
slot UKI for the target slot plus the loose kernel+initrd into the
slot's `/boot`, copies the UKI onto the ESP with the per-deploy
generation filename — and never runs ukify/objcopy (the host image
carries neither; the CI runner keeps its own for emission). QEMU
deploys from this exact tarball, so the verified bytes are the booted
bytes.

### Why root stays by-label (alpha.15 item-1 decision)

The T2 failure looked like a label-resolution problem but was not:
the udev readiness gate (`64-btrfs.rules`: `ID_BTRFS_READY==0` →
`SYSTEMD_READY=0`) kills the device unit for ANY name form — by-label,
by-uuid, or raw `/dev/vdXn` — because the gate keys on the btrfs
filesystem (same FSID either way), never on the name. Switching to
`root=UUID=` would move the same timeout to
`dev-disk-by\x2duuid-....device` and fix nothing. The lift (our
`65-dxp4800-btrfs-degraded.rules` forcing `SYSTEMD_READY=1` for our
label only) must live where the ROOT MOUNT happens: the mkosi
default-initrd, which is a separate sub-image that does NOT inherit
the main skeleton trees (scope=local — proven by extracting the
shipped UKI: image carries the rule, initrd lacks it). CI injects it
there (see the /boot contract above), so QEMU T2/T3 (both lungs) is
the proof.

## Image contents (thin host)

Kernel (`linux-image-amd64`), systemd + networkd/resolved, systemd-boot
(incl. `systemd-bless-boot` for A/B boot assessment), `mdadm`,
`btrfs-progs`, OpenZFS userspace (`zfsutils-linux`) with kernel modules
built at image-build time (from `zfs-dkms` sources + headers as
build-only inputs, like the `it87` module below — no compiler, dkms, or
headers ship in the image; `WithRecommends=no` keeps the toolchain
Recommends chain out — and since alpha.15 item-5 no `ukify`/`binutils`
either: the host installs CI-built slot UKIs verbatim, never
rebuilding), `zfs-zed` (the host
ZED; its zedlets ship in this image under site-services/notify/zedlets —
the private site repo is data-only and holds no executable zedlets — plus an
empty local `dxp4800-zfs-modules` stub providing the virtual
`zfs-modules` name — without it `zfs-zed`'s `zfs-modules | zfs-dkms`
alternative would pull the whole dkms toolchain into the image, while the
real modules are built from sources in `mkosi.build`),
`podman` (+ `passt`), `openssh-server`, `sudo`
(NOPASSWD for the updater-provisioned admin user only), `efibootmgr`,
`dosfstools`, `iproute2`, `ca-certificates`, `kmod` (`modprobe` for the
out-of-tree modules). First-boot units generate host keys and drive
the boot health gate; zram swap replaces a swap partition.

Out-of-tree sensor module: `it87` (ITE IT8613E Super-I/O — fan speeds,
SIO temperatures, voltages; see
[docs/architecture.md](architecture.md)). It is NOT a dpkg package:
`builder/mkosi.build` compiles the pinned driver sources against the
image kernel headers (compilation itself runs inside the image via
`mkosi-chroot`, because the header tree uses absolute in-image paths),
installs `it87.ko` under `usr/lib/modules/<kver>/updates/`, and
`builder/mkosi.finalize` runs `depmod` so `modprobe it87` (and its
`hwmon-vid` dependency) resolves.
The module ships in both the disk and the tar artifacts (same tree,
same build). The SPDX SBOM covers dpkg packages only — the module's
provenance is `builder/it87-driver.conf` (URL/tag/commit/SHA256) plus
the build log, which records the verified pin for every build.

Deliberately excluded: `rtslib-fb`, `smartmontools` (application/tooling
layer belongs in containers or site config, not the host), any default user,
password, key, or site-specific value (enforced by `mkosi.postinst`) —
and any fan control: no daemon, no fancontrol, no PWM writes (enforced by
static checks; BIOS SmartFan owns the fans).

Console logins use the `login` package (`/usr/bin/login`,
`/etc/pam.d/login` from the util-linux source): without it
`getty@tty1` respawns forever (`can't exec /bin/login`) and no console
credential prompt exists. SSH never uses `/bin/login` (openssh-server
carries its own PAM stack), which is why only the console broke.
