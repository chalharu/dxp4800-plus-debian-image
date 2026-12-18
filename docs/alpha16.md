# Alpha.16 implementation notes

This release is delivered in the order fixed by the alpha.16 instruction.
The appendices remain the design source of truth; this note maps the
implemented surfaces and the acceptance/rollout boundaries.

## Layer 2-1 — contract separation

- App contracts (`tools/tool-images/dxp4800-*.app.yaml`) carry
  `contract_schema: 1` and are baked into each app image at
  `/app-contract/app.yaml` (Samba also carries its template at
  `/app-contract/shares.conf.tmpl`). Base no longer stages
  `app-declarations/`.
- `dxp4800-site` reads contracts from the digest-pinned image, without
  running the app (`podman create --pull=never` + `podman cp` + `rm`).
  Repo-tree resolution is limited to development/test checkouts.
- Contract fields own secrets filtering/ownership, job timers/job env,
  templates, `requires_match`, `conflicts`, `notify_on_param`,
  `host_paths`, `required_datasets`, `data_dependencies`, `entry` and
  `advertise` declarations. The site engine contains no app-name
  literal (CI static assertion).
- Unknown contract schema versions fail loud. A per-app contract/image
  failure is loud for that app while other apps converge; the run ends
  degraded and never reports a silent success.
- MIT `kdc` contract, image, scripts and workflow entries are removed.
  `versitygw` remains a contract-separated stub (`enableable: false`).
- The new `discovery` app is the host-network mDNS/WS-Discovery owner;
  Samba no longer ships avahi/wsdd2 or requests `NET_ADMIN`.

## Layer 2-2 — blue/green entry

- Service contracts use the `dxp4800-net` bridge; container addresses
  are derived from the pinned image digest + contract octet, so old/new
  generations have distinct addresses.
- Stable per-app VIPs are pinned by `AddHost=` (TLS SAN and Kerberos SPN
  remain unchanged). `gen_entry` renders `entry/plan.json`, the nftables
  DNAT rules (LAN scopes from host LAN IPs, internal/loopback scopes
  from the VIP), and the bridge network definition.
- Switch state machines make probe-before-DNAT and rollback explicit
  (Appendix G G4); switching is serialized by the converge lock.
- LDAP `listen=lan` transition is removed from the contract/site; the
  container listens on its bridge interface and host DNAT controls
  exposure (636 LAN, 389 internal VIP only).

## Layer 2-3 — notification queue

- New `dxp4800-queue` crate: Maildir-shaped spool (`tmp/new/cur/dead`),
  immutable JSON, tmp+fsync+rename+dir-fsync, fsynced ack only after
  spool/dedup persistence, oldest-only claim per channel, lease expiry,
  success-record-before-claim-release (G2), dead-lettering with
  backoff, metrics, routing from generated site declaration, and
  SO_PEERCRED source attribution.
- Dedup is state-key/correlation-group based: first report delivers,
  severity increase or target expansion passes even inside the window,
  folded counts are carried in the summary, clear re-arms, and the
  time window is the fallback.
- Socket-activated core (`dxp4800-notify-core.socket`/`.service`),
  periodic delivery (`dxp4800-notify-deliver.timer`), stateless
  single-channel plugin (`notify-channel`), and a common retrying
  producer helper (`notify-enqueue`, stable id across retries, ack
  timeout longer than core startup).
- Lean 4 proofs: `proofs/alpha16/QueueSafety.lean` (acked message never
  lost; claim exclusivity; clear re-arm; lease/G2 guard) and the
  Appendix G models in `ModelGaps.lean`/`ModelGaps2.lean`.

## Layer 1-1 — unattended recovery

- Generated app quadlets no longer auto-start (`WantedBy` removed) and
  use `Restart=no`; converge owns start/restart.
- `lifecycle` verifies required datasets by `findmnt` SOURCE (never
  path existence), checks contract `host_paths` ownership/mode, orders
  startups by `data_dependencies`, and gates dependencies on real
  probe commands rather than `is-active`.
- `dxp4800-site-converge-periodic.timer` re-triggers convergence; the
  optional `healthchecks_url` site value pings an external dead-man on
  each trigger (success/fail).

## Layer 1-2 — fetch forward compatibility

- Fetch validates only the bootstrap subset (`schema_version`,
  `base_image`, `fetch`), preserves unknown keys verbatim and raises a
  loud notification. Full validation happens on the new Base/converge.
- Rejected declaration generations are quarantined in state and fetch
  refuses to re-stage the same generation.

## Layer 1-3 — datasets-apply integration

- `datasets` module computes a plan from declaration + current ZFS
  state. Creation/expansion and safe allowlisted properties are
  automatic; destructive changes (sync/readonly/canmount/mountpoint/
  quota/volsize/removal) are held unless a one-shot local approval
  matches the exact plan digest (items + target GUID + declaration sha).
- Provenance (`com.dxp4800:managed`) mismatch is held (no implicit
  adoption). Pre-apply guards re-check pool health, encryption key
  status, zvol in-use shrink, and quota-vs-usage TOCTOU. Held items
  produce a degraded terminal result and are reported.

## Layer 3 — small items

- Explicit serde-saphyr budget with 33-consecutive-comment regression.
- Idempotent `loader.conf` rewrite.
- Six `systemd-pcrlock-*` units masked (TPM AES-128-CFB compatibility).
- Lego: account-directory prefix validation, explicit `acme_server_url`
  argument flow, exponential backoff retries.
- LDAP ldaps readback uses published CA/chain + system trust bundle.
- GHCR digest writeback gate: `tools/verify-ghcr-digests.sh` (manifest
  HEAD 200 + Docker-Content-Digest + GET body hash).
- BootOrder assert/repair helper with strict label + device-path match,
  loud notification when repair is ineffective.
- SSH multiple keys supported by authorizing every key line in
  `admin.pub`.

## Operator boundaries

- Merging, tagging, app-image republish (to bake contracts into GHCR
  images and write back new digests), deployment, real-machine Gate 4
  acceptance, metrics measurements (RSS / SMB 2.5GbE / KDC UDP
  conntrack), and rollback remain operator actions.
