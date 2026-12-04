# Tool selection: why mkosi

Requirement: build a minimal Debian 13 host rootfs (+ bootable test image)
reproducibly, with systemd-native boot (systemd-boot + UKI).

| Criterion | mkosi (chosen) | debos | mmdebstrap |
| --- | --- | --- | --- |
| Native UKI/systemd-boot output | First-class | Custom actions | Manual setup |
| Reproducible inputs | Native (snapshot/epoch/seed) | Partial | Extra wrapper |
| Declarative config | mkosi.conf + drop-ins | YAML recipe | CLI wrapper |
| Debian 13 support | Yes (ships mkosi 25.3-7) | Yes | Yes |
| Upstream alignment | Same project | Independent | Independent |
| QEMU-testable image, same tree | Yes (disk + tar) | Yes | Manual |

Alternatives considered and rejected:

- **debos**: powerful, but its action-based model means UKI/systemd-boot wiring
  would be hand-rolled shell anyway; no reproducibility advantage over mkosi.
- **mmdebstrap**: excellent minimal rootfs creation, but only the rootfs —
  partitioning, bootloader, UKI, and test-image assembly would all be custom
  code in this repo. More code to maintain, more room for drift between the
  QEMU-tested artifact and the deployed payload.

Decision: **mkosi**, pinned via `MKOSI_VERSION` in `.github/workflows/ci.yml`
(currently 27.1) and invoked only through `builder/build.sh`, with APT pinned
to `snapshot.debian.org` by date (`builder/version.conf`).

No独断 (arbitrary choice): if mkosi becomes unusable (e.g. snapshot layout
change, trixie support regression), re-evaluate against the table above and
record the reason here before switching.
