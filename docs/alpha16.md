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

- App declarations/contracts derive a deterministic per-generation
  `instance_id` (sha256 of app+contract) and a distinct container IP
  (sha256 of image+instance plus the contract octet). Unit, container and
  quadlet names are `dxp4800-app-<name>-<instance>` so old and new
  generations run in parallel with distinct addresses and no name/port
  collision. The bridge network unit sets `NetworkName=dxp4800-net` and
  `Options=com.docker.network.bridge.name=dxp4800br0`, and the runtime
  rule renderer reads the live `NetworkInterface` back from
  `podman network inspect dxp4800-net` (env/fixture fallback only
  under `DXP4800_ALLOW_ENV=1`), refusing an empty/invalid name.
- Stable per-app VIPs are pinned by `AddHost=` (TLS SAN and Kerberos SPN
  remain unchanged). Contract `quadlet.add_hosts` maps dependency FQDNs
  to dependency entry VIPs: Samba pins `server_fqdn` and `kdc_fqdn` to
  the LDAP/Heimdal internal VIPs; Heimdal/ldap pin their own FQDN.
  `gen_entry` renders `entry/plan.json`, the production nftables table
  `dxp4800_entry` (priority -100; IPv4 + IPv6 LAN scopes from host LAN
  IPs, internal-scope 389/636 and Heimdal 88 via the stable VIP from
  inside the bridge and host output; LAN 636; empty LAN address list
  with LAN-scoped ports fails closed), and the bridge network definition.
- Converge starts the new generation while the old generation remains
  active, applies a shadow nftables probe table `dxp4800_entry_probe`
  (priority -150, shadows production without touching it), then runs
  the contract's real entry probes through the entry (LDAP ldaps bind +
  TLS/expiry read-back, Heimdal `kinit` via its VIP, Samba `kinit` +
  Kerberos `smbclient -L` via LAN and CTDB/KDC read-back, versitygw HTTP
  HEAD, iscsi LIO probe; services without a declared probe must remain
  active after start or convergence fails). Only after every probe passes
  does it commit the candidate production DNAT table and remove the
  shadow table; only then does it drain old-generation sessions per
  contract policy (`abort` default rolls DNAT back and keeps old,
  `force` is explicit contract opt-in and records the session cut loud)
  and stop old units. Any probe/commit/start failure rolls production
  DNAT back to the old generation, deletes the shadow table, stops the
  started new units, restores the old `current` link and ends degraded
  loud. Switch state machines also model abort/force steps explicitly
  (Appendix G G4) and switching is serialized by the converge lock.
- Boot-time entry replay: `early-config` copies the current generation's
  production rules to `/run/dxp4800/entry.nft`; the enabled oneshot
  `dxp4800-entry.service` (`usr/libexec/dxp4800/entry-apply`) validates
  the table marker and applies them with `nft -f` before boot completes,
  failing loud if the rules cannot be applied.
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
  folded counts survive restarts/boots and are carried in the summary,
  clear re-arms, and the time window is the fallback. Persisted folded
  counts reboot-rebase without clearing history; only the active dedup
  entry's last delivered report being in `dead` reopens the key, so a
  historical dead record never disables dedup forever. Producers use
  state-target keys (`target`/`correlation-group`) instead of one coarse
  group, and clear events stay broad.
- Delivery channels are contract-pinned plugin images
  (`notify-gmail`, `notify-line`; `model: plugin`, non-root uids 1740/
  1741, read-only rootfs, cap-drop ALL, `--network host` for outbound
  HTTPS only). Each plugin mounts ONLY its own 0600 read-only secret
  file (`notify-gmail.env` or `notify-line.env`, generated split from
  the sops envelope; no combined `notify.env`); ambient `NOTIFY_*` and
  endpoint/credential environment overrides are deliberately ignored
  (endpoints are file keys only for local test stubs). The plugin exits
  0 sent, 1 transient (retry), 2 permanent/config (critical poison
  dead-letters loudly instead of retrying forever). Legacy
  `--channel-cmd` remains fixture-only.
- Socket-activated core (`dxp4800-notify-core.socket`/`.service`),
  periodic delivery (`dxp4800-notify-deliver.timer`), and a common
  retrying producer helper (`notify-enqueue`, stable id across retries,
  180s default/min ack timeout exceeding cold start). The core requires
  the real `/persist` mount (`ConditionPathIsMountPoint=/persist` plus
  runtime mountinfo refusal with `ack:false`), reloads generated config/routing/
  uid-sources on generation change (invalid replacement refuses ingress
  loudly), propagates claim/ack/fail errors instead of claiming success,
  and is `WantedBy=multi-user.target` after `early-config`. The image
  ships default notify queue policy/routing/uid files under
  `/usr/share/dxp4800/notify-defaults`; `early-config` seeds them into
  `/run/dxp4800/notify` before a generation exists (degraded boot) so
  degraded-boot/converge-failure notices still spool durably, and
  generation `notify/*.json` overwrites them on a healthy boot.
- Lean 4 proofs: `proofs/alpha16/QueueSafety.lean` is a real transition
  system (enqueue, claim, ack with owner+claim epoch, worker crash,
  lease expiry/reclaim, retry, dead-letter, restart, multi-worker
  actions) proving `acked_never_lost`, immediate/trace claim
  exclusivity (`second_claim_fails`), claim owner/epoch increment, and
  stale-worker ack rejection after lease expiry/reclaim
  (`stale_ack_rejected`). CI pins the elan installer release + SHA256
  and the Lean toolchain via `lean-toolchain` (`v4.37.1`); no proof
  claims encode definitions as empirical evidence.

## Layer 1-1 — unattended recovery

- Generated app quadlets no longer auto-start (`WantedBy` removed) and
  use `Restart=no`; converge owns start/restart.
- `lifecycle` verifies required datasets by `findmnt` SOURCE (never
  path existence), checks contract `host_paths` ownership/mode, orders
  startups by `data_dependencies`, and gates dependencies on real
  probe commands rather than `is-active`. Mount/ownership/held-dataset
  failures block only the affected app and its dependents; unrelated
  apps still start. Entry-bound apps probe the LAN entry address.
- `dxp4800-site-converge-periodic.timer` re-triggers convergence;
  `healthchecks_url` is a REQUIRED site value (the external dead-man is
  mandatory and is pinged on each trigger success/fail). The fast path
  re-runs mount/ownership/held readback, real ready probes, and
  certificate monitoring every cycle; degraded runs write a marker and
  never become a quiet no-change success (done markers are written only
  after full convergence).

## Layer 1-2 — fetch forward compatibility

- Fetch validates only the bootstrap subset (`base_image`, `fetch`, and
  an integer `schema_version >= current`), preserves unknown keys
  verbatim, and raises a loud notification. Old Base handles forward
  schema evolution strictly: when a newer Base is declared and every
  local validation failure is only an unknown key/param/contract
  expression/future `schema_version`, it stages ONLY the declared newer
  Base (no generation swap, no apps/datasets/nft/certificate work, no
  done marker, no partial apply), preserves the declaration bytes
  verbatim and warns loudly with the offending keys/version. Type,
  range and other semantic errors still fail closed immediately.
- The new Base performs full validation; a full-validation failure there
  rolls back the slot, writes the boot-gate-visible degraded marker and
  quarantines the declaration generation (fetch refuses to re-stage the
  same generation). Done markers are written only for fully
  validated/converged generations. Convergence validation still is not
  a concurrent multi-generation transaction; partial app work during a
  failed converge is left to the next run's convergence.

## Layer 1-3 — datasets-apply integration

- `datasets` module computes a plan from declaration + current ZFS
  state. Creation/expansion and safe allowlisted properties are
  automatic; destructive changes (sync/readonly/canmount/mountpoint/
  quota/volsize/removal) are held unless a one-shot local approval
  matches the exact plan digest (items + target GUID + declaration sha).
- Provenance (`com.dxp4800:managed`) is accepted only when locally set
  (inherited values do not adopt). Adoption requires an explicit
  `adopt: [dataset]` field in the digest-bound approval; destructive
  adoption additionally requires `approve_destructive: [dataset]`
  (double key). A declared managed dataset that disappeared requires
  digest-bound approval and actually executes `zfs destroy`. Approvals
  are validated at plan time WITHOUT consuming them; they are consumed
  only after the approved action applies successfully (removal failure
  is loud), so a failed apply keeps the one-shot approval. Pre-apply
  guards re-read GUID identity, pool/key, real zvol in-use (proc mount/
  fd scan), and quota-vs-usage TOCTOU immediately before apply. Held
  items write `datasets-held.json` loudly (write failure removes stale
  state and fails loud; no-declaration clears stale held state), produce
  a degraded terminal result, and are reported via JSON (`int-field`)
  in the monthly report (no sed parsing).

## Layer 3 — small items

- Explicit serde-saphyr budget with 33-consecutive-comment regression.
- Idempotent `loader.conf` rewrite.
- Six `systemd-pcrlock-*` units masked (TPM AES-128-CFB compatibility).
- Lego: account-directory prefix validation, explicit `acme_server_url`
  argument flow; initial issuance failures stay loud and retry with
  exponential backoff (300s doubling to 86400s cap; CI-only negative
  cells `DXP4800_LEGO_INITIAL_BACKOFF=0` in PN/P9 preserve the terminal
  exit contract), and post-startup renewal failures use exponential backoff
  starting from the 24h renewal interval.
- LDAP ldaps readback uses published CA/chain + system trust bundle.
- GHCR digest writeback gate: `tools/verify-ghcr-digests.sh` (manifest
  HEAD 200 + Docker-Content-Digest + GET body hash).
- BootOrder assert/repair helper with strict label + device-path match,
  loud notification when repair is ineffective; non-debian first entry,
  read failures, and unprovable readbacks are explicitly logged/loud.
- LED policy distinguishes absent hardware (quiet QEMU no-op) from
  present-but-partial/broken LED sysfs and propagates write failures
  loudly; BootOrder/enqueue failures surface at console and the enqueue
  is bounded (15s wrapper) so an unavailable queue core never stalls the
  boot gate on its 180s ack timeout.
- Declared certificate monitors with missing files are loud; monitors
  with a `when_param`/`equals` condition skip only when the condition
  does not hold (e.g. LE cert under site-ca).
- `healthchecks_url` is mandatory in full validation and generation
  (the external dead-man ping is never silently skipped); bootstrap
  warns when a forward-compatible fetch omits it before the new Base's
  full validator rejects it.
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
- CTDB materialization: the Samba contract injects per-generation
  `DXP4800_CTDB_SELF_IP` (from the generation container IP) and optional
  configured `ctdb_nodes`; lifecycle writes a shared
  `state_host_path/ctdb/peers` file containing the old+new generation
  IPs before starting the new ctdbd and prunes it after the old unit
  stops. The entrypoint writes `/etc/ctdb/nodes` from self + configured
  peers + shared peers, writes `AllowMixedVersions=1` into
  `/etc/ctdb/ctdb.tunables`, generates `/etc/ctdb/ctdb.conf`, starts
  `ctdbd`, reads back `ctdb getvar AllowMixedVersions` == 1 and
  `ctdb status`, and watches the shared peers file to `ctdb reloadnodes`
  so both generations see the two-node cluster. The probe requires
  nodes/socket/tunable/`ctdb status` healthy (all abnormal states
  INCLUDING `INACTIVE`, `BANNED`, `STOPPED` fail) plus `kinit` and a
  Kerberos SMB login through the entry. A monitor fences local
  smbd/ctdbd loudly on lock loss or unhealthy status (both generations
  observe the shared cluster).
- CTDB mixed-version `AllowMixedVersions`/CFL behavior in real QEMU with
  two different Samba/CTDB image versions has NOT been measured yet; the
  implementation/readbacks and unit state-machine tests are present, but
  the real two-generation cluster measurement remains an operator
  acceptance item (reported honestly as unverified; no measurement is
  claimed).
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
- The Lean models referenced by appendices C-F remain requirement/cell
  enumerations, not empirical proof. The Lean queue proof is a real
  transition-system model of the queue safety obligations
  (acked-never-lost and single-owner claim/epoch guards across
  enqueue/ack/crash/restart/lease reclaim/multi-worker actions), built
  with a pinned Lean toolchain in CI. It is not a
  definition-encoding substitute for empirical acceptance: read-back,
  negative tests and real-machine measurements remain authoritative.
  Other proof files/appendices that enumerate requirements/cells do not
  claim empirical proof.

## Second review remediation (2026-12-19)

The findings 1–12 are implemented in code with entry-through/negative
tests and readback checks; the PR body carries the item-by-item mapping.
Key boundaries kept honest:

- Blue/green old/new unit orchestration, shadow-table probes, DNAT
  rollback and boot-time `entry-apply` are implemented and covered by
  fixture tests; real-image SMB login / kinit / ldaps bind / S3 HEAD
  probes through a real built-image entry have not been executed on a
  real host in this environment (operator/Gate 4 item).
- CTDB per-generation peers and `AllowMixedVersions` readback exist;
  mixed-version two-generation CTDB behavior was not measured in QEMU
  here (drain-classification/acceptance evidence not claimed).
- Notification channel images (`notify-gmail`/`notify-line`) run
  non-root with their own secret file and no env overrides; GHCR
  republish/digest writeback for the new channel images remains an
  operator action (no public digest pin was fabricated).
- `sshd -T` effective KEX and the non-PQC-only refusal remain proven by
  the existing QEMU acceptance cells (unchanged by this remediation).
