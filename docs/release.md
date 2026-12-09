# Release procedure

GitHub Releases are the supported distribution channel for host images.
CI debug artifacts (`upload-artifact`, 90-day retention) are not a
distribution channel: they expire, require API authentication, and have no
stable version identity.

## Versioning

- The single source of truth is the tag name. Pushing `v<version>`
  (e.g. `v0.1.0`, `v0.1.0-rc1`) builds and publishes image version
  `<version>`: CI overwrites `IMAGE_VERSION` in the workspace with the
  tag version before building, so no `version.conf` / tag mismatch can
  occur.
- `IMAGE_VERSION` in `builder/version.conf` is only the default for
  local builds. Bumping it alongside the release is recommended so a
  plain local build matches the latest release, but it is not required
  for publishing.
- The Debian snapshot (`SNAPSHOT_DATE`/`SNAPSHOT_TIME`) always comes
  from `version.conf` at the tagged commit. To ship newer packages,
  update the snapshot, commit, then tag.
- Tags containing a hyphen (e.g. `v0.1.0-rc1`) are published as
  **prereleases**.
- To reproduce a release locally: check out the tag, set
  `IMAGE_VERSION` in `builder/version.conf` to the tag version, then
  build as usual.

## Cutting a release

1. If you want newer packages, update `SNAPSHOT_DATE`/`SNAPSHOT_TIME`
   in `builder/version.conf` and commit to `main`.
2. Verify locally first: `./builder/build.sh --format all`, then
   `./tests/qemu-boot-test.sh --image out/dxp4800-host_*.raw`.
3. Tag the release commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m "dxp4800-host 0.1.0"
   git push origin v0.1.0
   ```

4. The `ci` workflow runs `lint` → `build` (build, manifest
   cross-check, SHA256SUMS, SPDX SBOM) → four QEMU guest-proof jobs in
   parallel (boot+bless, deployed slot, host identity, rollback) →
   `publish-release`.
   On success the tag page carries the Release with these assets:
   - `dxp4800-host_<version>.tar.gz` — slot deployment payload
     (updater input; plain `.tar` stays accepted)
   - `dxp4800-tool-smart_<version>.tar.gz`,
     `dxp4800-tool-iscsi_<version>.tar.gz`,
     `dxp4800-tool-borg_<version>.tar.gz` — `podman load`-ready tool
     images (smartmontools / LIO targetcli / borg), hardened
     (non-root users, least-privilege runtime, HEALTHCHECK; zero
     scanner waivers — see `tools/tool-images/`); the site deploy
     loads them from this Release and verifies them against SHA256SUMS
     (the iscsi image has no live consumer yet — CI load+smoke plus
     unit start/healthcheck validation on hardware, no initiator
     traffic proof is claimed)
   - `dxp4800-host_<version>.raw.zst` — zstd-compressed disk image
     (QEMU / rescue use; skipped with a loud warning if it exceeds the
     2 GiB per-asset limit, everything else still publishes)
   - `SHA256SUMS` — checksums of every published asset
   - `sbom-<version>.spdx.json` — SPDX SBOM of the image package set
   - `manifest-<version>.json` — mkosi package manifest the SBOM came from
    (mkosi's split UKI artifacts — `.efi`, `.initrd`, `.vmlinuz` — are
    build byproducts and are not published)
5. The published files are byte-for-byte the files the `build` job in
   the same workflow run built and the QEMU jobs guest-tested: the
   publisher re-verifies `SHA256SUMS` after the artifact handoff and
   aborts on any mismatch.

## Deploying from a Release

Fetch `dxp4800-host_<version>.tar.gz` and `SHA256SUMS` from the Release, then:

```sh
sudo ./updater/update.sh --slot auto \
  --image dxp4800-host_<version>.tar.gz --sha256 SHA256SUMS
sudo reboot
```

## Retrying a failed release

Re-running the workflow on the same tag is safe: if the Release already
exists, CI refreshes its notes and overwrites (`--clobber`) same-name
assets instead of failing.

- **Build or boot test failed:** fix the cause, then either re-run the
  failed jobs from the Actions UI (same tag) or move on to a new version.
- **Invalid tag name (not vX.Y.Z):** validation fails before anything
  builds. Delete the tag locally and remotely, then tag again:

  ```sh
  git tag -d v0.1.0
  git push origin :refs/tags/v0.1.0
  git tag -a v0.1.0 -m "dxp4800-host 0.1.0"
  git push origin v0.1.0
  ```

- **Publish step failed after tests passed:** fix the workflow, push the
  fix to `main`, then re-run the failed `publish-release` job from the
  Actions UI, or delete and re-push the tag as above.
