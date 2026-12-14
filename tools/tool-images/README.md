# Tool images (apps of the NAS OS)

Each tool image (smart/iscsi/borg/samba) is an **app** with a declaration:
`dxp4800-<job>.app.yaml` next to its Containerfile. The declaration is
the canonical source for everything about the app — identity, smoke
proof, privileges, and scan waivers:

- `app` / `version` / `image` / `containerfile` / `base_pin` — identity
  (the GHCR ref `ghcr.io/chalharu/dxp4800-<job>:<version>` at the app's
  own version `<upstream>-p<patch>`; the shared `base.pin` digest anchor
  pins every `FROM` line — except samba, which pins `base-forky.pin`
  because its newest stable Samba (4.25.3) is packaged in Debian forky,
  not trixie). The site pins the published digest in
  site.yaml; the converger pulls it (no auth needed, public package).
- `smoke.run` / `smoke.expect` — the in-image probe
  (`podman run --rm <image> <run>`, output must contain `<expect>`,
  e.g. `smartctl`; samba's `--smoke` provisions a throwaway AD domain
  inside the build container and proves Kerberos-only SMB); the build
  image AND (`--roundtrip`, set by CI) on the re-loaded published
  tarball, so what is published is byte-for-byte what was proven.
- `privileges` — each grant with its reason (e.g. smart: host `/dev`
  passthrough for smartctl; iscsi: configfs for the kernel LIO target).
- `scan_waivers` — per-rule, per-app exemptions with reasons (e.g.
  DS-0002/DS-0026: privileged oneshots by design, no daemon, no
  listener — liveness is the systemd unit state on the consuming site).

## Waiver review rule

**There is no unscoped ignore file in this repo, and exactly one finding
is waived, path-scoped:** samba's `AVD-DS-0002` (last USER is root), in
`/.trivyignore.yaml` limited to `dxp4800-samba.Containerfile`. A Samba
AD DC is root-only upstream (the Debian `samba-ad-dc` unit has no
`User=`; the DC owns the KDC keys, binds the AD ports and writes sysvol
NT ACLs), so no non-root image exists for this workload. The static
gate passes the YAML ignore file explicitly (Trivy does not auto-load
YAML ignores); a plain `/.trivyignore` carries the same rule to the
shared linter service, which copies it but cannot pass the YAML form.
The static gate requires every rule in the plain file to be path-scoped
and reasoned in the YAML, so it cannot widen the waiver. hadolint's own
DL3002 exception is inline at the `USER 0` line. Everything else
passes by construction — least-privilege capabilities, HEALTHCHECK on
every image (genuine probes where long-lived, explicit `NONE` for
run-to-completion oneshots and for the authenticated-only DC) — instead
of by exemption. `scan_waivers` in the declarations stays for image CVE
waivers rendered by the app-images workflow. A repo-wide scanner
exemption would narrow the security gate outside review (operator
decision 2026-12-09). If a waiver ever becomes necessary, it lives ONLY
in the app declaration (rule + reason, reviewed as a diff);
`render-trivyignore.sh` renders the scanner input from the declarations
(repo-owned gate in `tests/run-static-checks.sh` + the `lint` CI job,
which also proves the scanner is armed via
`tests/fixtures/trivy-negative/`). Review waiver diffs HERE, never in a
scanner-side file. The shared linter-service trivy keeps scanning these
Containerfiles with no exemptions on our side — its findings are
addressed in the declarations or the images, never silenced.

## Vulnerability scanning (the images themselves)

Dockerfile lint never finds CVEs, so the PUBLISHED bytes are scanned
directly: the `app-images` workflow runs `trivy image --input` on the
saved tarballs and fails closed on fixable HIGH/CRITICAL CVEs before
pushing to GHCR. A red scan means: bump `base.pin` (Debian base
digest) or the apt pins
in the Containerfiles and rebuild — the monthly refresh (see
`docs/build.md`) tracks upstream fixes. Not-yet-fixed upstream CVEs do
not block (nothing actionable to do).

## Notes

- **Host builds are NOT supported**: plain `podman build` needs
  netavark, and netavark needs host nftables the thin image must not
  carry (2026-12-09 hardware failure). Build here (CI/dev machine),
  publish the tarballs as Release assets, let the site load them.
- **iscsi has no live consumer yet**: acceptance is the CI load+smoke
  only; no hardware proof is claimed (also noted in `docs/release.md`).
