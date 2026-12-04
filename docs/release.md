# Release procedure

GitHub Releases are the supported distribution channel for host images.
CI debug artifacts (`upload-artifact`, 90-day retention) are not a
distribution channel: they expire, require API authentication, and have no
stable version identity.

## Versioning

- The single source of truth is `IMAGE_VERSION` in `builder/version.conf`.
- A release is cut by pushing an annotated tag `v<IMAGE_VERSION>`
  (e.g. `IMAGE_VERSION=0.1.0` ⇔ tag `v0.1.0`). CI refuses to publish when
  the tag and `IMAGE_VERSION` disagree, so a tag-only or a
  `version.conf`-only update fails loudly instead of shipping the wrong
  version.
- Tags containing a hyphen (e.g. `v0.1.0-rc1`) are published as
  **prereleases**.

## Cutting a release

1. Bump `IMAGE_VERSION` (and `SNAPSHOT_DATE`/`SNAPSHOT_TIME`) in
   `builder/version.conf` and commit to `main`.
2. Verify locally first: `./builder/build.sh --format all`, then
   `./tests/qemu-boot-test.sh --image out/dxp4800-host_*.raw`.
3. Tag the release commit and push the tag:

   ```sh
   git tag -a v0.1.0 -m "dxp4800-host 0.1.0"
   git push origin v0.1.0
   ```

4. The `ci` workflow runs `lint` → `build-test` (build, manifest
   cross-check, SHA256SUMS, QEMU boot test, SPDX SBOM) → `publish-release`.
   On success the tag page carries the Release with these assets:
   - `dxp4800-host_<version>.tar` — slot deployment payload (updater input)
   - `dxp4800-host_<version>.raw.zst` — zstd-compressed disk image
     (QEMU / rescue use; skipped with a loud warning if it exceeds the
     2 GiB per-asset limit, everything else still publishes)
   - `SHA256SUMS` — checksums of every published asset
   - `sbom-<version>.spdx.json` — SPDX SBOM of the image package set
   - `manifest-<version>.json` — mkosi package manifest the SBOM came from
5. The published files are byte-for-byte the files the `build-test` job in
   the same workflow run built and boot-tested: the publisher re-verifies
   `SHA256SUMS` after the artifact handoff and aborts on any mismatch.

## Deploying from a Release

Fetch `dxp4800-host_<version>.tar` and `SHA256SUMS` from the Release, then:

```sh
sudo ./updater/update.sh --slot auto \
  --image dxp4800-host_<version>.tar --sha256 SHA256SUMS
sudo reboot
```

## Retrying a failed release

Re-running the workflow on the same tag is safe: if the Release already
exists, CI refreshes its notes and overwrites (`--clobber`) same-name
assets instead of failing.

- **Build or boot test failed:** fix the cause, then either re-run the
  failed jobs from the Actions UI (same tag) or move on to a new version.
- **Tag/version mismatch (wrong tag name):** delete the tag locally and
  remotely, then tag again — never reuse a wrong tag for a different
  version:

  ```sh
  git tag -d v0.1.0
  git push origin :refs/tags/v0.1.0
  git tag -a v0.1.0 -m "dxp4800-host 0.1.0"
  git push origin v0.1.0
  ```

- **Publish step failed after tests passed:** fix the workflow, push the
  fix to `main`, then re-run the failed `publish-release` job from the
  Actions UI, or delete and re-push the tag as above.
