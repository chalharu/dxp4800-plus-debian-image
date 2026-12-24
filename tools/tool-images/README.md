# Tool images (apps of the NAS OS)

Each tool image (smart/iscsi/borg/samba/ldap/heimdal/lego/discovery) is an
**app** with a declaration:
`dxp4800-<job>.app.yaml` next to its Containerfile. The declaration is
the canonical source for everything about the app — identity, smoke
proof, privileges, and scan waivers:

- `app` / `version` / `image` / `containerfile` / `base_pin` — identity
  (the GHCR ref `ghcr.io/chalharu/dxp4800-<job>:<version>` at the app's
  own version `<upstream>-p<patch>`; the shared `base.pin` digest anchor
  pins every `FROM` line — except samba, ldap, heimdal, lego and discovery,
  which pin
  `base-forky.pin` because Samba 4.25.4 and MIT krb5 1.22.3 are packaged
  in Debian forky, not trixie). The site pins the published digest in
  site.yaml; the converger pulls it (no auth needed, public package).
- `smoke.run` / `smoke.expect` — the in-image probe
  (`podman run --rm <image> <run>`, output must contain `<expect>`,
  e.g. `smartctl`; samba's `--smoke` provisions a throwaway MIT KDC +
  keytab inside the build container and proves Kerberos-only SMB;
  `--smoke` proves realm provisioning + kinit + keytab read-back); the build
  image AND (`--roundtrip`, set by CI) on the re-loaded published
  tarball, so what is published is byte-for-byte what was proven.
- `privileges` — each grant with its reason (e.g. smart: host `/dev`
  passthrough for smartctl; iscsi: configfs for the kernel LIO target).
- `scan_waivers` — per-rule, per-app exemptions with reasons (e.g.
  DS-0002/DS-0026: privileged oneshots by design, no daemon, no
  listener — liveness is the systemd unit state on the consuming site).

## Waiver review rule

**There is no unscoped ignore file in this repo.** Config waivers are
path-scoped in `/.trivyignore.yaml`, and `trivy.yaml` points at it
(`ignorefile: .trivyignore.yaml`) so the static gate and the shared
linter service read the same rules. Every entry carries `id`, a
`paths`/`purls` scope, a `statement`, and `expired_at`. One finding is
waived, root USER (DS-0002): the standalone Samba member
(`dxp4800-samba.Containerfile`) because smbd exits 1 as non-root even
with SETUID/SETGID (measured). The KDC runs as the dedicated uid 1733
(non-root) with NET_BIND_SERVICE for :88 (capsh isolation proven in CI),
so it carries no waiver. Everything else passes by construction —
measured least-privilege capabilities, HEALTHCHECK on every image
(genuine probes where long-lived, explicit `NONE` for run-to-completion
oneshots and for authenticated-only services) — instead of by
exemption. `scan_waivers` in the declarations stays for image CVE
waivers rendered by the app-images workflow; it is not a second place
for config waivers.

A repo-wide scanner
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
