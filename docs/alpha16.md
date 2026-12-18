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
  Repo-tree resolution is gated behind `DXP4800_ALLOW_ENV=1` (or the
  cargo test-harness binary under `target/.../{deps,build}`); production
  never searches cwd for contracts.
- App images are pulled before contract resolution (`pre-pull`), so a new
  digest is not deadlocked by `--pull=never`. A per-app contract failure
  stays loud for that app, keeps the old generation running, lets other
  apps converge, and ends degraded (never writes the done marker).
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
  remain unchanged). Contract `quadlet.add_hosts` maps a dependency FQDN
  to the dependency app's entry VIP (heimdal/samba ldaps point at ldap's
  internal VIP); `gen_entry` renders `entry/plan.json`, the nftables
  DNAT rules (IPv4 + IPv6 LAN scopes from host LAN IPs, internal scope
  from inside `dxp4800-net` and host output; an empty LAN address list
  with LAN-scoped ports fails closed), and the bridge network definition.
- Converge applies the generated nftables file with `nft -f` after the
  generation probe and re-probes through the entry (LAN); a failed entry
  probe rolls DNAT back (or clears on first deploy) and ends degraded.
  Switch state machines make probe-before-DNAT and rollback explicit
  (Appendix G G4); switching is serialized by the converge lock. True
  parallel old/new container orchestration is not implemented yet; the
  restart-then-probe-then-DNAT path is used and documented honestly.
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
  timeout longer than core startup). The image ships default
  notify queue policy/routing/uid files under
  `/usr/share/dxp4800/notify-defaults`; `early-config` seeds them into
  `/run/dxp4800/notify` before a generation exists (degraded boot) so
  degraded-boot/converge-failure notices still spool durably, and
  generation `notify/*.json` overwrites them on a healthy boot.
- Lean 4 proofs: `proofs/alpha16/QueueSafety.lean` (acked message never
  lost; claim exclusivity; clear re-arm; lease/G2 guard) and the
  Appendix G models in `ModelGaps.lean`/`ModelGaps2.lean`.

## Layer 1-1 — unattended recovery

- Generated app quadlets no longer auto-start (`WantedBy` removed) and
  use `Restart=no`; converge owns start/restart.
- `lifecycle` verifies required datasets by `findmnt` SOURCE (never
  path existence), checks contract `host_paths` ownership/mode, orders
  startups by `data_dependencies`, and gates dependencies on real
  probe commands rather than `is-active`. Mount/ownership/held-dataset
  failures block only the affected app and its dependents; unrelated
  apps still start. Entry-bound apps probe the LAN entry address.
- `dxp4800-site-converge-periodic.timer` re-triggers convergence; the
  optional `healthchecks_url` site value pings an external dead-man on
  each trigger (success/fail). The fast path re-runs mount/ownership/
  held readback, real ready probes, and certificate monitoring every
  cycle; degraded runs write a marker and never become a quiet no-change
  success (done markers are written only after full convergence).

## Layer 1-2 — fetch forward compatibility

- Fetch validates only the bootstrap subset (`schema_version`,
  `base_image`, `fetch`), preserves unknown keys verbatim and raises a
  loud notification. Old Base stages a newer Base when unknown
  top-level keys are present (warning, not applied/quarantined); full
  validation happens on the new Base/converge.
- Rejected declaration generations are quarantined in state and fetch
  refuses to re-stage the same generation. Full validation/degraded
  failures write a boot-gate-visible degraded marker so boot-complete
  refuses to bless and a counted boot rolls back; done markers are
  written only for fully validated/converged generations. Convergence
  validation still is not a concurrent multi-generation transaction;
  partial app work during a failed converge is left to the next run's
  convergence.

## Layer 1-3 — datasets-apply integration

- `datasets` module computes a plan from declaration + current ZFS
  state. Creation/expansion and safe allowlisted properties are
  automatic; destructive changes (sync/readonly/canmount/mountpoint/
  quota/volsize/removal) are held unless a one-shot local approval
  matches the exact plan digest (items + target GUID + declaration sha).
- Provenance (`com.dxp4800:managed`) is accepted only when locally set
  (inherited values do not adopt). Adoption requires an explicit
  `adopt: [dataset]` field in the digest-bound approval. Pre-apply
  guards re-read GUID identity, pool/key, real zvol in-use (proc mount/
  fd scan), and quota-vs-usage TOCTOU immediately before apply. Held
  items write `datasets-held.json`, produce a degraded terminal result,
  and are reported in the monthly report.

## Layer 3 — small items

- Explicit serde-saphyr budget with 33-consecutive-comment regression.
- Idempotent `loader.conf` rewrite.
- Six `systemd-pcrlock-*` units masked (TPM AES-128-CFB compatibility).
- Lego: account-directory prefix validation, explicit `acme_server_url`
  argument flow; initial issuance fails loud/terminal (converge/systemd
  retries) and post-startup renewal failures use exponential backoff
  starting from the 24h renewal interval.
- LDAP ldaps readback uses published CA/chain + system trust bundle.
- GHCR digest writeback gate: `tools/verify-ghcr-digests.sh` (manifest
  HEAD 200 + Docker-Content-Digest + GET body hash).
- BootOrder assert/repair helper with strict label + device-path match,
  loud notification when repair is ineffective; non-debian first entry,
  read failures, and unprovable readbacks are explicitly logged/loud.
- LED policy distinguishes absent hardware (quiet QEMU no-op) from
  present-but-partial/broken LED sysfs and propagates write failures
  loudly; BootOrder/enqueue failures surface at console.
- Declared certificate monitors with missing files are loud; monitors
  with a `when_param`/`equals` condition skip only when the condition
  does not hold (e.g. LE cert under site-ca).
- `healthchecks_url` remains optional (dead-man ping skipped when
  absent); no deadman failure is silent.
- SSH multiple keys supported by authorizing every key line in
  `admin.pub`.

## Operator boundaries

- Merging, tagging, app-image republish (to bake contracts into GHCR
  images and write back new digests), deployment, real-machine Gate 4
  acceptance, metrics measurements (RSS / SMB 2.5GbE / KDC UDP
  conntrack), and rollback remain operator actions.

## Addendum v2 (2026-12-18)

### Authentication replica readiness (no replica deployment)

- LDAP generates provider-side replication support: `moduleload syncprov.so`
  and `overlay syncprov` on the mdb database. The conversion read-back
  asserts the OLC tree contains the syncprov overlay and no `syncrepl`
  consumer directive. No replica is configured or enabled.
- Heimdal generates the per-realm `log_file = <state>/iprop.log` in the
  `[kdc] database` stanza and asserts that read-back (`assert_iprop_readiness`),
  refusing config that removes the iprop log or disables propagation.
- The replica placement itself remains out of scope (network/service layer).

### Generated artifact verification and path separation

- Every service contract quadlet (including `discovery`) is rendered and
  fed to the pinned real Podman quadlet generator in CI. The test reads
  back the generated `[X-Container]` key set and values (Image,
  ContainerName, User, Network, DropCapability/AddCapability, AddHost,
  volumes/exec) rather than asserting a string form alone.
- Quadlet generation rejects newline/control characters in values on its
  own, independently of schema validation.
- Contract declarations separate `*_host_*` parameters from container
  paths: a host parameter used as a volume guest path, template var, or
  non-host `host_paths` entry is rejected at contract load.
- Host!=guest smoke read-back is present for the applicable apps:
  Samba (Private/state/guest), LDAP (state + CA), Heimdal (state + keytab),
  and Lego (state + output). Each writes at the guest path and the host
  harness verifies the artifact on the persistent mount; a container-local
  creation of the host path fails the smoke.

### Notification queue policy

- Severity expiry: critical (severity >= 4) has no expiry and keeps its
  no-expiry invariant even if a producer sends `expires_at`. Non-critical
  defaults are 24h (0), 72h (1), 7d (2), 30d (3), chosen to survive a
  weekend/holiday network outage without unbounded spool growth; sites
  can override via `notify.expiry_hours` (severity 0..3 only; critical
  keys are rejected).
- Expired items move to `expired/` (the record is kept), increment the
  expired counter, are included in queue metrics, and are reported by
  the monthly report. They are not a delivery failure dead-letter.
- Spool capacity: defaults 5000 messages / 64 MiB, site-tunable via
  `notify.spool_max_messages` / `notify.spool_max_bytes`. Full spool
  rejects at ingress with `ack:false` (never ack an unsaved notice) and
  increments rejected metrics.
- Unroutable severity/source ingress (no channels) is rejected loudly at
  ingress, not parked forever.
- Rate limits split non-critical global, per-severity, and per-source
  buckets; critical has its own reserved bucket and is never refused by
  non-critical flood. Defaults: 120 global/min, 60 per severity/min, 30
  per source/min, 10 critical/min; all configurable in site.yaml.
- Lease, backoff, dedup window, and spool age use `CLOCK_MONOTONIC`;
  interval state resets on a new boot id. Wall clock is used only for
  `expires_at` and human timestamps. The monthly report includes NTP
  synchronization status.

### Blue/green switching, CTDB and discovery

- Per-app drain policy lives in the contract (`entry.drain`: grace_secs,
  max_grace_secs, overrun, overrun_allowed). Default overrun is `abort`
  (roll DNAT back, keep old, degraded loud). `force` is allowed only when
  the contract explicitly declares it; site `apps[].drain` overrides are
  validated within the contract range. Grace exceedance state machines
  produce distinct abort and force steps.
- CTDB materialization: Samba generates `/etc/ctdb/nodes` from the
  contract `ctdb_nodes` string-list (default single-node loopback) and
  `/etc/ctdb/ctdb.conf`, enables `clustering = yes` +
  `ctdbd socket` in smb.conf, starts `ctdbd`, and the probe requires
  nodes/socket/`ctdb status` healthy plus a Kerberos SMB login through
  the entry. A monitor fences local smbd/ctdbd loudly on lock loss or
  unhealthy status (both running generations observe the shared
  cluster). Mixed-version AllowMixedVersions/CFL QEMU measurement is
  NOT yet executed and remains an operator acceptance item.
- Discovery advertisements use the LAN entry IP (not bridge VIP; empty
  LAN interfaces fails loud), the entrypoint copies avahi files with
  readback/loud failure and consumes every wsdd config via wsdd2 args
  with an applied readback; the probe checks processes, copied avahi
  files, applied wsdd values, and wsdd2 cmdline. Its contract entry is
  included in the generated entry plan.

### Converge, certificates and rollback

- sops decrypt failures and empty decrypted/filtered secrets fail loud;
  no empty secret file is rendered and the app is not started.
- SSH multi-key `authorized_keys` is regenerated wholesale from
  `admin.pub` on every converge; removed keys disappear (tested).
- Certificate expiry monitoring uses contract `cert_monitor` entries:
  severity rises at 30d/14d/7d/24h/expired and is enqueued with a stable
  dedup key so queue dedup permits severity escalation. LDAP's ready
  probe does a TLS-verified bind plus openssl expiry check; an expired
  certificate fails the new generation probe and keeps the old generation
  serving, loudly.
- Counted boot rollback/rejected base: convergence writes quarantine
  records for the declaration generation (YAML sha and fetched source sha),
  fetch refuses to re-stage a quarantined generation, and the run ends
  degraded with a failed receipt rather than silent success.

### SSH PQC key exchange

- Explicit `KexAlgorithms
  mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`
  in `20-kex-pqc.conf` removes the non-PQC fallback. The image's OpenSSH
  version read-back from the pinned Debian trixie snapshot is
  `OpenSSH_10.0p1` (package `1:10.0p1-7+deb13u4`), which supports both
  methods; `sshd -T` effective `kexalgorithms` must equal that exact
  two-item list. QEMU acceptance asserts `sshd -T`, connects a
  sntrup-only client (OCI005 9.6 compatibility), and rejects a
  non-PQC-only client. Host/user key types are read back only (currently
  ssh-ed25519 / ssh-rsa host keys and ssh-ed25519 admin key); no ML-DSA
  change is made pending maturity.

### Premises and acceptance boundaries

| # | Premise | Detection | Fallback |
| --- | --- | --- | --- |
| P1 | fsync effectiveness | post-power-loss read-back (acceptance, not yet run) | external dead-man + missing monthly report |
| P2 | rename atomicity | startup scan for partial files | partial file -> dead + loud |
| P3 | monotonic clock | implementation tests | leases/windows use monotonic only |
| P4 | NTP sync | monthly report item | critical has no expiry |
| P5 | CTDB cluster consistency | ctdb status read-back in probe (real behavior = acceptance test) | fence both + loud |
| P6 | quadlet parser interpretation | real generator regression + key-set read-back | mismatch fails converge loud |
| P7 | CI/review authenticity | digest read-back | mismatch not staged; GHCR/CI compromise accepted boundary documented |
| P8 | firmware BootOrder regeneration | converge read-back assert | auto-repair + loud |
| P9 | ZFS mount read-back | findmnt SOURCE check in converge | mismatch refuses app start loudly |
| P10 | external dead-man | healthchecks.io ping absence | absence is the notice (self-reference limit documented) |
| P11 | certificate issuance path | expiry severity escalation | expired probe fails new generation + old kept loud |
| P12 | approval authenticity | plan digest binding + one-shot consumption | mismatch held + loud |

Hidden premises: power (Power On restore configured), network reachability
(unestablished cells held in spool), disk capacity (spool cap), and operator
review of the monthly report (the human fallback for P10; if review stops,
the dead-man fallback disappears). Weak fallbacks are P1 (post-power-loss
measurement not yet executed), P5 (real CTDB behavior not yet measured),
and P7 (acceptance bounds documented only); P1/P5 remain operator
real-machine acceptance items and P7 requires the documented boundary.

### Digest pins, appendices and Lean model positioning

- Digest pins guarantee "the intended image bytes", not contract
  authenticity: authenticity relies on CI and review of the Public repo;
  GHCR/CI compromise is treated as premise collapse (P7) and is an
  accepted documented boundary. Cosign/signature verification remains a
  future decision.
- Where appendices A/B/D use old "design draft"/"pending operator
  confirmation" wording, the body's confirmed decisions take precedence.
  Digest pins continue.
- The Lean models referenced by appendices C-F are not shipped in the
  instruction; proof obligations are judged by the requirement text and
  acceptance is by read-back, negative tests, and real-machine
  measurements, not by Lean alone. ModelGaps3/4 and Premises Lean files
  (if added later) enumerate requirements/cells, not empirical proof;
  acceptance read-back and negative tests remain authoritative.
