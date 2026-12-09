# Tool images (apps of the NAS OS)

Each tool image (smart/iscsi/borg) is an **app** with a declaration:
`dxp4800-<job>.app.yaml` next to its Containerfile. The declaration is
the canonical source for everything about the app — identity, smoke
proof, privileges, and scan waivers:

- `app` / `image` / `containerfile` / `base_pin` — identity (the image
  tag `localhost/dxp4800-<job>:1` is the consumer contract; the shared
  `base.pin` digest anchor pins every `FROM` line).
- `smoke.run` / `smoke.expect` — the harmless in-image probe
  (`podman run --rm <image> <run>`, output must contain `<expect>`,
  e.g. `smartctl`); `tools/build-tool-images.sh` runs it on the built
  image AND (`--roundtrip`, set by CI) on the re-loaded published
  tarball, so what is published is byte-for-byte what was proven.
- `privileges` — each grant with its reason (e.g. smart: host `/dev`
  passthrough for smartctl; iscsi: configfs for the kernel LIO target).
- `scan_waivers` — per-rule, per-app exemptions with reasons (e.g.
  DS-0002/DS-0026: privileged oneshots by design, no daemon, no
  listener — liveness is the systemd unit state on the consuming site).

## Waiver review rule

**There is no `.trivyignore` in this repo, on purpose.** A repo-wide
scanner exemption would narrow the security gate outside review
(operator decision 2026-12-09). Waivers live ONLY in the app
declarations; `render-trivyignore.sh` renders them to a TEMP file that
CI passes to trivy with `--ignorefile`. Review waiver diffs HERE.

The shared linter-service skips these Containerfiles for its generic
trivy (see `.github/linter-service.yaml`): they are covered by the
stricter declaration gate instead (`tests/run-static-checks.sh` +
the `lint` CI job, which also proves the scanner is armed via
`tests/fixtures/trivy-negative/`).

## Notes

- **Host builds are NOT supported**: plain `podman build` needs
  netavark, and netavark needs host nftables the thin image must not
  carry (2026-12-09 hardware failure). Build here (CI/dev machine),
  publish the tarballs as Release assets, let the site load them.
- **iscsi has no live consumer yet**: acceptance is the CI load+smoke
  only; no hardware proof is claimed (also noted in `docs/release.md`).
