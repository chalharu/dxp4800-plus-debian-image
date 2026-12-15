# Deploy (alpha.13 GitOps model)

The slot-deploy **mechanism** is `updater/update.sh` (plus
`updater/provision-admin.sh` for the alpha.12-path bootstrap only).
There is no wrapper, no seal window, no overlay hooks, no tool-tarball
loading in this tree — all abolished in alpha.13:

- Site values live in **one YAML** (`site.yaml`, private repo root,
  converged from `/persist/user-persist/site.yaml`). The old per-file
  declarations (`host.conf`, `update.conf`, `maintenance.conf`,
  `tool-apps.conf`, `image.pin`, `host/network/*.network`) are absorbed
  by the schema (`rust/dxp4800-site/src/schema.rs`, `config/site.yaml.example`,
  `docs/site-yaml.md` migration table).
- The slot carries **no site config**. Settings live in
  `@persist/user-persist` (declaration) and `@persist/system-persist`
  (converged generation); early boot consumes the generation from `/run`.
- Tool images come from **GHCR** (digest-pinned in site.yaml, pulled by
  the converger). OS Releases carry OS assets only.
- The steady state needs no deploys: the fetch job pulls the site
  snapshot, the path unit converges on declaration changes.

## The one bootstrap (alpha.13 only)

alpha.13 itself is deployed ONCE via the alpha.12 path, because the new
updater only exists inside the alpha.13 image. Use the alpha.12 checkout
of both repos (tagged `v0.1.0-alpha.12`):

1. On the host, port values into `/persist/user-persist/site.yaml`
   (+ `admin.pub`; secrets already in place). Real values never transit
   chat or PRs; shape reference is `config/site.yaml.example`.
2. Fetch the alpha.13 host tarball + `SHA256SUMS` from the Release,
   verify the tarball against it, and run the alpha.12 tree's updater
   directly (no `site-deploy.sh`: the alpha.13 Release carries no tool
   tarballs and the alpha.12 mechanism fail-closes on their absence;
   the shared `@containers` store already holds the tool images):

   ```sh
   sudo ./updater/update.sh --slot auto \
     --image dxp4800-host_0.1.0-alpha.13.tar.gz --sha256 SHA256SUMS \
     --ssh-key host/ssh/admin.pub --admin-user "$ADMIN_USER" \
     --config host/update.conf --yes
   sudo reboot
   ```

3. After booting alpha.13, run the new updater once by hand and confirm
   a no-change converge:

   ```sh
   /usr/libexec/dxp4800/site-converge   # --config defaults to user-persist
   ```

4. Prove the loop with a small YAML edit (e.g. a threshold): the path
   unit converges automatically with no reboot.

Every later release flows through the pull-GitOps loop (fetch job +
`dxp4800-site-converge.path`); this directory stays as the record.
