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
  `versitygw` is a built, contract-separated app (`enableable: true`):
  VersityGW v1.12.0 posix gateway serving S3 on :443 with the
  lego-published per-service bundle.
- The new `discovery` app is the host-network mDNS/WS-Discovery owner;
  Samba no longer ships avahi/wsdd2 or requests `NET_ADMIN`.

## Layer 2-2 — blue/green entry (two-stage probe semantics)

- App declarations/contracts derive a deterministic per-generation
  `instance_id` (sha256 of app+contract) and a distinct container IP
  (sha256 of image+instance plus the contract octet). Unit, container and
  quadlet names are `dxp4800-app-<name>-<instance>` so old and new
  generations have distinct addresses/no name collision. `gen_entry`
  rejects duplicate container IPs loudly. Generation IP hash collisions
  are checked at resolve time (duplicate-IP error) and old/new specs are
  compared during switching.
- The bridge network unit sets `NetworkName=dxp4800-net` and
  `Options=com.docker.network.bridge.name=dxp4800br0`; runtime reads the
  live `NetworkInterface` back from `podman network inspect dxp4800-net`
  (env/fixture fallback only under `DXP4800_ALLOW_ENV=1`) and refuses a
  value that differs from the pinned bridge name, so probe/direct,
  production and boot-time tables all name the same bridge.
- Stable per-app VIPs are pinned by `AddHost=` (TLS SAN and Kerberos SPN
  remain unchanged). Contract `quadlet.add_hosts` maps dependency FQDNs
  to dependency entry VIPs: Samba pins `server_fqdn` and `kdc_fqdn` to
  the LDAP/Heimdal internal VIPs; Heimdal/ldap pin their own FQDN.
  `gen_entry` renders `entry/plan.json`, the production nftables table
  `dxp4800_entry` (inet priority -100: IPv4 LAN scopes from host LAN IP
  addresses plus internal-scope ports via the stable VIP from inside the
  bridge and host output), and the bridge network definition. An IPv6 LAN
  address with an IPv4 container target is an address-family mismatch and
  fails closed (never a broken ip6 DNAT rule); an empty LAN address list
  with LAN-scoped ports also fails closed.
- Switch order (operator decision 2026-12-19, matching the proven Lean
  transition model) is strict and dependency-aware: apps are started and
  direct-probed in topological dependency order. For each switching app:
  old stays active (parallel) or single-writer stops old -> new starts ->
  direct probe to the new container IP (never through DNAT; production
  table untouched for that app yet). A dependency app's new target is
  committed in one production-DNAT `nft` transaction before any dependent
  starts/probes, so LDAP's VIP already points at the new provider while
  Heimdal starts/probes and Heimdal's VIP points at the new KDC while
  Samba starts/probes. After all direct probes, the remaining healthy
  apps commit in one final production-DNAT transaction; then real entry
  probes run through the committed entry, and only after they succeed are
  `current` and `last-good` flipped, followed by drain/stop of old units.
  There is NO shadow/probe nft table: production traffic reaches a new
  generation only after its direct probe and production commit.
  Single-writer contracts (`entry.switch: single-writer`, including
  discovery/iscsi/lego plus ldap/heimdal) execute old-stop -> new-start
  serially (old stop non-zero is never treated as success; the new unit is
  never started) so at most one writer exists; drain/CTDB contracts keep
  old and new in parallel for the probe/commit window. Services without a
  declared probe must remain active after start (immediate death fails
  convergence). LDAP's probe binds `ldaps://{host}` to the direct target
  (new container IP for direct probe, LAN entry IP for entry probe) with
  an explicit `openssl s_client -connect {host} -servername {server_fqdn}
  -verify_hostname {server_fqdn}` check, never the URL pinned to a
  dependency VIP.
- Probe commands are contract-owned real checks: LDAP ldaps bind to
  `{host}` (direct new container IP or LAN entry IP) with openssl
  hostname/chain verification + TLS/expiry read-back, Heimdal `kinit`
  with `kdc = {host}:{port}` (direct target), Samba `kinit` +
  Kerberos `smbclient -L` via LAN plus CTDB/KDC read-back, iscsi
  LIO probe, and the versitygw TLS-verified S3 read-back (leaf checked
  against `s3_fqdn`, then an unsigned request must answer S3 401/403,
  never 200). Host-network apps (iscsi) direct-probe and
  entry-probe the host listener target (declared IPv4 LAN address, or
  host loopback `127.0.0.1` when a DHCP declaration has no static LAN
  address), never an unreachable `10.89` bridge/VIP address. Template
  substitution only replaces real `{placeholder}` tokens (never shell
  `${param}` forms, fixing the `$kdc.home.arpa` mangling) and the Heimdal
  probe emits single-brace `krb5.conf`; Samba's probe is POSIX-sh
  compatible (no bash here-strings) so steady-state convergence with
  Samba enabled succeeds. The full auth three-point E2E (LDAP ldaps bind,
  Heimdal kinit, Kerberos SMB login/read-write) runs on real built images
  in the app-images Samba smoke (`tools/build-tool-images.sh` +
  `tools/tool-images/samba-converge-switch.sh`). The switch leg runs the
  real converge/lifecycle path: the converger drives dependency order
  (single-writer LDAP/Heimdal old-stop -> new-start -> direct probe, then
  CTDB Samba), commits DNAT through the real nftables table, runs entry
  probes, flips current/last-good, drains/stops old units, and switches
  all three apps to new container IDs on the production-shaped state
  volumes before repeating real ldaps-bind/kinit/SMB readbacks. The old
  wiring stopped old LDAP and Heimdal simultaneously outside converge;
  that bypass is gone. Same-minor/patch Samba/CTDB versions are read back
  on both generations (version-different measurement remains deferred;
  see the CTDB decision below).
- Rollback is atomic: direct-probe failure touches no DNAT at all (old
  production table untouched for that app; already-committed dependency
  entries are restored). On commit/entry-probe/drain failure the old
  production DNAT is restored FIRST; if that restore fails, rollback
  aborts without stopping new units or restarting old ones (never strands
  traffic or double-writes). Next every started new unit is stopped
  loudly; if ANY nonzero stop fails, old units are NOT restarted (no
  double writer). Otherwise stopped old units restart in dependency order
  and each is confirmed by a real ready probe to its old container IP via
  that old generation's container name (or active readback for
  probe-less services). `current` and `last-good`
  are restored to their pre-switch targets and the degraded run ends
  loudly; a rollback never leaves the old generation stopped without
  reachable old traffic. A partially drained switch with two old apps
  restarts the already-stopped old app on rollback. The committed plan
  excludes blocked/failed apps entirely (entry explicitly closed, no DNAT
  retained to a dead old IP) and the generation's `entry/plan.json`/
  `nftables/dxp4800-entry.nft` are rewritten to the effective plan so
  boot-time replay cannot resurrect a blocked/dead target. Old-generation
  preserved artifacts keep their old entry spec only for still-running
  contract-failed apps; blocked apps whose old unit was stopped have their
  entry removed. Generation IP hash collisions are checked between old
  and new specs/units, not only within one generation; an unchanged app
  keeping the same non-empty instance id and same IP across generations
  is allowed for partial updates, while cross-app or changed-instance IP
  reuse is fatal. `current` and
  `last-good` flip only AFTER all entry probes succeed and BEFORE old
  units are drained/stopped, so a failure cannot end in
  committed+old-stopped+last-good-unflipped state.
- Drain detection defaults to the conntrack reply tuple filtered to the
  app's declared entry ports: production protocol plus the reply service
  port (`sport=`), with reply `src=` equal to the old container IP
  (second `src=` on the line; original `dst` is never used). CTDB peer
  chatter (tcp/udp 4379) or other-port noise therefore never keeps a
  drained app alive. Contracts may override with `entry.drain.detect:
  app-layer` + `app_session_command` (integer session count). Grace,
  abort default/force explicit contract opt-in are enforced in the
  execution path; overrun force records the session cut loudly. The
  conntrack parser/filter is proven with synthetic conntrack lines and
  QEMU only checks table readability; real-machine conntrack reply-tuple
  session measurement remains an operator acceptance boundary.
- Boot-time entry replay: `early-config` copies the current generation's
  production rules to `/run/dxp4800/entry.nft`; the enabled oneshot
  `dxp4800-entry.service` (`usr/libexec/dxp4800/entry-apply`) validates
  the table marker and applies them with `nft -f` before boot completes,
  failing loud if the rules cannot be applied.
- Real-host preconditions/assumptions documented for Gate 4:
  `dxp4800-net` uses no published container ports; netavark's bridge
  filter/NAT tables and the host's `inet dxp4800_entry` DNAT table are
  separate and our rules match only LAN host addresses / internal VIP
  with the live bridge `iifname`, so LAN clients reach the host IP and
  container-to-container VIP traffic (hairpin via the bridge prerouting
  hook) is translated to the generation IP. Entry commit claims each
  VIP/32 on the bridge (otherwise nothing answers ARP for the DNAT-only
  address and the hairpin dies at L2) and the table carries a forward
  chain (`priority filter - 10`, ahead of the runtime default drop)
  accepting exactly the committed flows plus their established replies;
  everything else falls through to the runtime firewall unchanged. A
  postrouting chain masquerades bridge-to-bridge hairpins of committed
  flows: DNAT rewrites only the destination, so without SNAT the bridge
  relearns the container MAC on its local port and reflects the frame
  (MAC flap) instead of delivering it. The VIP is only reachable via
  host output or from inside the bridge (not exposed to LAN). The
  manifest/static assertions pin the single bridge
  name across the network unit, generated table and boot apply path,
  and assert no probe table exists. Known gap: boot replay
  (`entry-apply`) replays the nft table but does not yet reclaim VIPs,
  so post-reboot VIP traffic waits for the next converge commit; the
  reboot-ordered VIP claim is Gate 4 follow-up work.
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
  1741, read-only rootfs, cap-drop ALL). Contracts declare their network
  (`network.default: host`, allow host) and the core starts each plugin
  with exactly that declared network, `--pull=never` (digest-pinned image
  only), `--security-opt no-new-privileges`, `--read-only`, `--tmpfs /tmp`,
  and only the channel's own 0600 read-only secret file
  (`notify-gmail.env` or `notify-line.env`, generated split from the sops
  envelope; no combined `notify.env`); ambient `NOTIFY_*` and
  endpoint/credential environment overrides are deliberately ignored
  (endpoints are file keys only for local test stubs). `channels.json`
  generation validates image digest pin, non-root user, own secret path,
  unique secret ownership and network declaration; core re-validates the
  map and fails loud retaining the queue on any invalid entry. A plugin
  contract failure preserves the old `channels.json` (and its manifest
  entry) across generations. The plugin exits 0 sent, 1 transient
  (retry), 2 permanent/config (critical poison dead-letters loudly
  instead of retrying forever). Legacy `--channel-cmd` remains
  fixture-only; the old `notify-send` sender route and broken
  `notify-flush` boot unit are removed.
- Socket-activated core (`dxp4800-notify-core.socket`/`.service`),
  periodic delivery (`dxp4800-notify-deliver.timer`), and a common
  retrying producer helper (`notify-enqueue`, stable id across retries,
  bounded per-attempt ack read so a connected-but-silent core cannot
  consume the whole retry budget, 180s default/min ack timeout exceeding
  cold start; BootOrder uses `--ack-timeout 10` inside an outer
  `timeout 15` so the inner timeout is aligned below the outer bound).
  Dedup state corruption/malformed JSON is loaded fail-closed loudly
  (never silently reset); same-id resend after that id dead-lettered is
  rejected loudly (never a silent ack); zedlet throttles are severity-
  aware so a higher severity passes within the hour and clear events
  always pass; certificate monitors enqueue a `clear` event with state
  marker removal when a previously alerted cert recovers; tempmon/state
  producers carry clear events. The core requires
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
  (`stale_ack_rejected`). A second two-stage ack model adds the checked
  in-flight state + spool mutex: `ackCheck` acquires the lock and
  records the epoch/owner check, `ackCommit` writes the durable delivered
  record and clears the lock, crash/abort inside checked releases without
  writing a record; arbitrary-trace theorems prove
  `no_undelivered_delivered_record` (a delivered record never exists for
  an undelivered message), checked blocks lease-expiry/reclaim
  (`checked_blocks_reclaim`), crash-in-checked stays undelivered, commit
  sets delivered, and `stale_two_stage_ack_rejected`. The Rust spool
  serializes enqueue/claim/reclaim/ack/fail under a cross-process spool
  lock (`state/spool.lock`) so epoch verification through claim removal is
  atomic (tested with a widened-window race test). CI pins the elan
  installer release + SHA256 and the Lean toolchain via `lean-toolchain`
  (`v4.37.1`); no proof claims encode definitions as empirical evidence.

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
  verbatim, allows future key-deletion (`fetch` omission warning) without
  deadlock, and raises a loud notification. `schema_version` and
  `base_image` are ALWAYS validated even when unknown keys are present,
  and a fetched `base_image.release` older than the live declaration is
  rejected as a downgrade. Snapshot install is crash-safe transactional:
  backups are fsynced copies under `.fetch-txn/` and a durable journal is
  written before the first live path changes; any in-process failure
  restores immediately and an abrupt crash/power loss is recovered at the
  start of the next fetch (`recover_interrupted_transaction`, idempotent),
  restoring the complete old snapshot/manifest/`.site-sha` or completing
  to the new snapshot — never a partial mix. Old Base
  classifies forward schema evolution with structured `DiagKind`
  diagnostics (never error-string substring matching): it probes with a
  local-only resolver BEFORE any pre-pull or live generation swap, and
  when a newer Base is declared and every probe diagnostic is a forward
  compatible structural class (unknown key/param, missing key under a
  future schema, future `schema_version`, unreached local contract
  expression) it stages ONLY the declared newer Base (no generation
  swap, no apps/datasets/nft/certificate work, no done marker, no
  partial apply), preserving the declaration bytes verbatim and warning
  loudly. Structural unknown-key diagnostics do NOT skip full validation
  of present schema/base_image/apps/contracts; corrupt/unsupported
  contracts and release/schema downgrades are Fatal
  (never swallowed); after the forward decision the normal path
  pre-pulls changed images BEFORE real contract resolution/render, and
  any remaining diagnostic (including forward-looking ones) fails
  normally without partial done. Done markers are written only for
  fully validated/converged generations.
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
  digest-bound approval and is destroyed NON-recursively deepest-first
  among approved plan targets only: preflight refuses a target that has
  any live descendant not itself an allowed approved target or any
  snapshot (snapshots/declared children are never wiped by
  `zfs destroy -r`), holds the item loudly and keeps the approval. ZFS
  spawn failure is always an error (never treated as success) and the
  approval is not consumed. Approvals are validated at plan time WITHOUT
  consuming them; they are consumed only after the ENTIRE plan applies
  successfully with no remaining held items, so a failed/partial/spawn-
  failed apply keeps the one-shot approval. Pre-apply guards re-read
  GUID identity, pool/key, real zvol in-use (proc mount/fd scan), and
  quota-vs-usage TOCTOU immediately before apply. Held items write
  `datasets-held.json` loudly (write failure removes stale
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
- LED policy counts real sysfs LED entries including symlinks (no
  silent absent-hardware bypass), distinguishes absent hardware (quiet
  QEMU no-op) from present-but-partial/broken LED sysfs and propagates
  write failures loudly; it records the boot id so the same persisted
  map is forcibly re-written to sysfs after every reboot (sysfs LED
  state resets on boot) while unchanged maps still skip redundant writes
  within one boot. BootOrder/enqueue failures surface at console and the
  enqueue honors explicit `--ack-timeout 10` inside the outer 15s timeout
  in production too (no hidden 180s clamp), so an unavailable queue core
  never stalls the boot gate.
- Declared certificate monitors with missing files are loud; monitors
  with a `when_param`/`equals` condition skip only when the condition
  does not hold (e.g. LE cert under site-ca).
- `healthchecks_url` is mandatory in full validation and generation
  (the external dead-man ping is never silently skipped) and validated
  as a strict `https://host[:port][/path]` URL (host labels, port
  1..65535, no query/fragment/credentials/shell-hostile chars/empty
  segments/traversal); bootstrap warns when a forward-compatible fetch
  omits it before the new Base's full validator rejects it. Generated
  paths (template dest, secrets file, renderer keys) reject absolute
  paths, traversal, empty/control segments and symlink components outside
  staging (`safe_staging_dest` re-checks after mkdir). Quadlet
  `environment_file` is restricted to `/run/dxp4800/secrets/<name>.env`;
  template destinations reject renderer-owned reserved namespaces
  (`quadlets/`, `secrets/`, `entry/`, `nftables/`, etc.) and template
  sources are canonicalized and confined inside the contract bundle.
  Volume host roots are allowlisted (`/mnt`, `/run/dxp4800`,
  `/usr/libexec/dxp4800`, `/dev/zvol`, `/sys/kernel/config`) and every
  component is walked through `openat(O_PATH|O_NOFOLLOW)+fstat` so any
  symlink component is refused before path re-resolution (TOCTOU
  hardening); single-pass substitution/injection tests remain.
  Dependency-blocked active apps are stopped (non-zero stop loud);
  delivery HTTP 3xx and 4xx (except 408/429) are permanent, 000/408/429/
  5xx/network transient, critical permanent failures dead-letter loudly,
  and argv passing is covered by plugin E2E tests. IPv6 LAN addresses on
  an entry-bound deployment fail closed for every DNAT rule set (never a
  silent IPv4-only bypass or broken ip6 rule).
- SSH multiple keys supported by authorizing every key line in
  `admin.pub`.

## Operator boundaries

- Merging, tagging, app-image republish (to bake contracts into GHCR
  images and write back new digests), deployment, real-machine Gate 4
  acceptance, metrics measurements (RSS / SMB 2.5GbE / KDC UDP
  conntrack), real-machine conntrack reply-tuple drain measurement,
  mixed-version CTDB cluster measurement, and rollback remain operator
  actions.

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
  `DXP4800_CTDB_SELF_IP`, `DXP4800_CTDB_GEN_ID` (container IP) and
  optional configured `ctdb_nodes`; lifecycle writes a shared
  `state_host_path/ctdb/peers` file **in order** (old generation first,
  new appended; never re-sorted) before starting the new ctdbd and
  prunes it after the old unit stops. The entrypoint preserves that order
  in `/etc/ctdb/nodes` so both generations agree on stable PNN indexes
  (line order) across the overlap window, and creates per-generation
  writable CTDB dirs (`ctdb/nodes/<gen>/{private,persistent,state,
  volatile}`, log and cluster lock) so simultaneous daemons never share
  TDB files; only the peers file is shared coordination input. It writes
  both explicit opt-ins (`AllowMixedVersions=1` in
  `/etc/ctdb/ctdb.tunables` and `allow unsafe cluster upgrade = true` in
  the generated `smb.conf` `[global]` section), starts `ctdbd`, reads
  back both and `ctdb getvar AllowMixedVersions` == 1, verifies the
  `ctdb status` slot total (leading `Number of nodes` count, which
  counts `#`-tombstones as deleted slots: `N (including M deleted
  nodes)`) equals every `/etc/ctdb/nodes` line and the live set
  (`Size:`) equals the active (non-comment) lines — shrink keeps
  removed peers as `#`-comments because `reloadnodes` forbids
  deleting lines — and watches the shared peers file to `ctdb
  reloadnodes`. The probe requires nodes/socket/tunables/config/`ctdb
  status` healthy with the expected node count (all abnormal states
  INCLUDING `INACTIVE`, `BANNED`, `STOPPED` fail) plus `kinit` and a
  Kerberos SMB login through the entry. Fencing stops both local `smbd`
  and the periodic passdb/Unix sync loop (plus a fence flag the loop
  checks) so a lost CTDB lock cannot keep writing passdb entries.
- CTDB operator decision (2026-12-19): keep `entry.switch: ctdb` because
  Samba 4.26 is not available (Samba/CTDB stay pinned 4.25.4-p2). The
  same-minor/patch-version switch (old+new generations on the real
  converge/lifecycle/DNAT path, per-generation TDB dirs, stable PNN
  order, expected node count, fence stopping passdb sync) is the
  current acceptance proof. Version-different (minor upgrade) CTDB
  behavior has NOT been measured yet and is deferred to the next-release
  re-check when 4.26 is available: a minor upgrade explicitly sets both
  `AllowMixedVersions=1` (in `/etc/ctdb/ctdb.tunables`) and
  `allow unsafe cluster upgrade = true` (in `smb.conf` `[global]`; smbd's
  startup version check reads this, not ctdb.conf) before any daemon
  starts (never silently attempts a parallel switch and lets the older
  loser shut down). Predicted scope for that future minor upgrade:
  `AllowMixedVersions=1` disables ctdbd's cross-version shutdown check and
  `allow unsafe cluster upgrade = true` disables smbd's startup version
  check, so the overlap is predicted to follow the measured same-minor
  path (stable PNN order, per-generation TDB dirs, expected node count,
  fence, drain/rollback); cross-version TDB compatibility, recovery
  behavior and rollback are NOT yet verified. Documented fallback when a
  parallel mixed-version switch fails (or is not accepted): an explicit
  full-cluster-stop switch — stop every Samba generation/ctdbd, stop the
  whole CTDB cluster, switch the image digests, then start the new
  cluster — never a silent parallel retry or loser shutdown.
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
- Quarantine records are scoped to the running base that recorded them
  (`base` field; alpha.16.5): a newer base — or a record written before
  base scoping — lifts the quarantine for exactly one loud retry
  (`quarantine lifted ... one loud retry` in the log/receipt) instead of
  freezing fetch forever after the underlying bug was fixed. A declaration
  that still fails is re-quarantined under the current base and stays
  quarantined. Operator note: no manual deletion is needed; if a lift
  loops (retry quarantined again every base change), the declaration
  itself is invalid — fix the declaration, not the marker files.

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

## Third review remediation (2026-12-19)

- Two-stage dependency-ordered probe semantics (direct probe new IP ->
  dependency-ordered production DNAT commits (final one transaction for
  remaining apps) -> entry probe -> current+last-good flip -> drain/stop
  old -> done), removal of the shadow
  probe table, single-writer serialization, blocked-app exclusion from
  the committed plan, rollback restoration of old DNAT + old units, POSIX
  Samba probe / template substitution fixes, conntrack reply-tuple drain
  with contract app-layer override, real-image auth pod smoke, structured
  forward diagnostics with no pre-pull before forward, atomic fetch
  transaction, channel contract validation/old channels preservation,
  legacy notify-send/notify-flush removal, queue retry/epoch/dead-id/
  dedup-corrupt/throttle/clear fixes, datasets spawn/destroy/whole-plan
  approval fixes, multi-generation contract-failure preservation, strict
  dead-man URL, quadlet path/root allowlists and LED symlink detection.
- QEMU evidence: existing CI QEMU shards exercise the real booted image,
  PQC `sshd -T` positive/non-PQC refusal, GitOps generation swap/render/
  rollback, and notification spool path; unit/integration fixtures prove
  the two-stage switch readback order (no production nft call before
  direct probe; dependency-ordered commits plus final commit; no probe
  table; current/last-good only after entry probe; rollback keeps old).
  Real built-image auth three-point E2E runs
  in the app-images Samba pod smoke (LDAP ldaps bind + Heimdal kinit +
  Kerberos SMB login/write/read). Explicit unverified boundaries remain:
  real-machine conntrack reply-tuple session measurement, real CTDB mixed-
  version QEMU measurement, real-host Gate 4/entry probes/performance.

## Second review remediation (2026-12-19)

The findings 1–12 are implemented in code with entry-through/negative
tests and readback checks; the PR body carries the item-by-item mapping.
Key boundaries kept honest:

- Blue/green old/new unit orchestration (two-stage direct probe ->
  dependency-ordered production DNAT commits/final commit -> entry probe
  -> current+last-good flip -> drain old; no shadow table),
  DNAT rollback, single-writer serialization, and boot-time `entry-apply`
  are implemented and covered by fixture tests and QEMU generation-switch
  assertions; real-image SMB login / kinit / ldaps bind run in the
  app-images Samba pod smoke on built images (real-host entry probe/Gate
  4 remains operator).
- CTDB per-generation peers and `AllowMixedVersions` readback exist;
  same-minor two-generation CTDB behavior is proven by the real-image
  switch E2E (identical package version bundles read back on both
  generations, PNN agreement across two consecutive switches); the
  version-different (Samba 4.26) behavior is accepted as prediction
  (4.26 unavailable; operator decision 2026-12-15/19, explicit opt-ins
  plus full-cluster-stop fallback).
- Notification channel images (`notify-gmail`/`notify-line`) run
  non-root with their own secret file and no env overrides; GHCR
  republish/digest writeback for the new channel images remains an
  operator action (no public digest pin was fabricated).
- `sshd -T` effective KEX and the non-PQC-only refusal remain proven by
  the existing QEMU acceptance cells (unchanged by this remediation).

## Fourth review remediation (2026-12-19)

- Direct probe target/dependency ordering: LDAP probe uses `{host}`
  (direct new container IP in direct probe, LAN entry IP in entry probe)
  with explicit openssl hostname verification; lifecycle starts/direct-
  probes in dependency order and commits each dependency VIP before its
  dependents start/probe (three-point LDAP/Heimdal/Samba switch test),
  then final production commit, entry probes, current+last-good flip
  before drain/stop. Discovery/iscsi/lego contracts are single-writer;
  old-stop nonzero refuses the new start.
- Blocked/dead DNAT and preservation: blocked/failed apps are omitted from
  committed plan/nft (entry closed) and blocked preserved old entry specs
  are removed; rollback restores a filtered old table; generation IP
  collisions are compared old-vs-new.
- Rollback atomicity: old DNAT restore failure aborts before stopping new;
  new stop nonzero refuses old restart; old restart requires a real ready
  probe; current never flips before entry-probe success; degraded old
  generation rollback restores current/last-good; no intermediate
  committed+old-stopped+last-good-unflipped terminal. Runtime unit sync
  and early-config replay take the explicit candidate generation
  (`--generation-dir`) so
  they stage the new generation before `current` flips; boot-time calls
  resolve the links normally. A transient `/run` transition marker
  (boot id + PID + proc starttime bound; dead/stale markers ignored)
  lets a systemd `daemon-reload` generator pass resolve and keep the
  candidate staged without flipping `current` early, and is removed on
  success/rollback/error. Transition-time early-config replay only
  materializes `/run` from the candidate and never replays unit links or
  queues app starts (phase_three/lifecycle owns staging and startup).
- Datasets: approved destroy targets are destroyed non-recursively
  deepest-first after preflight; declared children/unapproved descendants
  and snapshots block and hold loudly (approval retained, no `destroy -r`).
- Paths/fetch/queue: generation template/secrets destinations reject
  absolute/traversal/control/symlink staging escape; fetch validates
  schema/base even with unknown keys, rejects release downgrades, and uses
  a durable `.fetch-txn` journal with startup crash recovery; spool lock
  makes epoch-check -> delivered-record -> claim-removal atomic, with a
  two-stage Lean model (`checked` state + lock) proving general trace
  invariants; 3xx is permanent delivery failure and dead-letters loudly.
- BootOrder production notify honors explicit 10s ack timeout inside 15s
  outer timeout; LED policy re-writes sysfs once per boot id after reboot.
- QEMU scenario 2b-switch additionally asserts the new generation
  `apps-manifest.json` replaces the old qswitch quadlet. Real CTDB
  same-minor measurement is proven (see the sixth/seventh review
  sections); version-different (4.26) measurement stays prediction-
  accepted per the operator decision above; real-machine conntrack
  reply-tuple measurement, Gate 4, and Private CI/base sha writeback
  remain explicit unverified operator boundaries.

## Fifth review remediation (2026-12-19)

- Partial updates/collisions: `check_generation_ip_collisions` allows an
  unchanged app with the same non-empty instance id and IPv4 while still
  rejecting cross-app or changed-instance old-IP reuse; converge E2E
  updates one app beside an unchanged app and verifies its instance/IP
  survives.
- Rollback readiness: stopped old containers carry the old container
  name; rollback probes through that old container (`probe_app_in`) and
  never through the new/stopped container. Host-network rollback probes
  use the host listener target. Covered by stubbed podman rejecting any
  name other than the old container.
- Early failures and boot replay: blocked/stopped old entries mark the
  old DNAT table dirty before any production commit; rollback applies
  the filtered old table (closing blocked old IPs, keeping healthy old
  targets) and rewrites old-generation `entry/plan.json` /
  `nftables/dxp4800-entry.nft` closed so boot replay cannot resurrect a
  dead target. Covered by an ownership-blocked + direct-probe-failure
  converge test.
- Conntrack drain: filter by protocol + reply service port against the
  declared entry ports (CTDB 4379 peer connections excluded); contract
  `app-layer` override retained. Synthetic conntrack lines test both
  filtering and CTDB exclusion. Real-machine conntrack evidence is still
  an explicit unverified operator boundary, not claimed.
- CTDB mixed-version stop point (explicit, superseded by the 2026-12-19
  operator decision): the Samba contract stays `switch: ctdb`. The
  earlier stop point asked for either a two-version QEMU measurement or
  reclassifying to `drain`; the operator decided to keep CTDB, require
  the same-minor/patch switch proof now plus both explicit mixed-version
  opt-ins with a documented full-cluster-stop fallback, and defer the
  version-different measurement to the next release. Fifth-review code
  lacked per-generation TDB separation, PNN order stability, expected
  node-count checks and passdb-sync fencing; those are added in the sixth
  review remediation below.
- Fetch/converge durability: converge recovers an interrupted
  `.fetch-txn` before reading `site.yaml`; fetch rejects incomparable
  release comparisons as well as downgrades; install fsyncs each staged
  file before rename, fsyncs affected parent directories after rename/
  prune, and fsyncs `.site-sha` and transaction cleanup. Unit/E2E tests
  cover incomparable rejection and converge recovery-before-read; fsync
  ordering is checked statically/code-reviewed (power-loss premise P1
  remains acceptance, not measured).
- Template bounds: `dest` rejects reserved renderer-owned generation
  namespaces and absolute/traversal forms; `source` canonicalizes inside
  the contract bundle and rejects traversal/absolute/symlink escapes.
- Candidate staging/restore (finding 9): transition-time early-config is
  stage-only (`--generation-dir` requires `--stage-dir`) and materializes
  runtime files under `/run/dxp4800/candidate/<gen>`; converge stages
  remapped candidate quadlets there, leaves production `/run/dxp4800`
  runtime files and systemd unit links untouched until probes/drain
  succeed, then promotes via early-config `--materialize-production`
  (materializes production `/run` from `current` but skips boot-only PB-1
  replay/unit queue; converge owns the generator + daemon-reload so a
  synchronous daemon-reload inside the converge service cannot deadlock
  boot-time self-heal). The declared host network
  (`/run/systemd/network/10-site-*.network`) is the one probe prerequisite
  materialized early via `--materialize-network` (needed for networkd and
  boot-time/first-deploy heal before pulls/probes; it prunes stale site
  network files and never touches hostname/timezone/gate/runtime
  secrets/userdb/unit links). A failure guard/rollback drops the marker,
  removes candidate links/root, restores production runtime/network/units
  from `current` (or image defaults when no current exists), and restarts
  networkd when network changed. Fixture and converge tests prove the
  production sentinels, network materialization/restore and cleanup
  behavior.
- Auth/iscsi real-image evidence: iscsi host-network direct/entry probes
  target LAN IPv4 or loopback under DHCP, and QEMU scenario 2b asserts
  both direct+entry probes log loopback rather than a 10.89 address.
  Loopback proves the host listener/LIO plane, NOT LAN-side DNAT
  reachability; LAN-side iscsi readback remains an operator boundary
  (the probe uses the declared LAN IPv4 on static deployments). The
  app-images Samba smoke runs the three-point switch through the
  converge/lifecycle/DNAT path (see above), with same-minor Samba/CTDB/
  LDAP/Heimdal package-version readback and real ldaps/kinit/SMB
  readbacks; that CI run is the acceptance evidence for the same-minor
  path. It does not claim a version-different (minor-upgrade) CTDB
  measurement.
- Hardening: datasets destroy-preflight spawn/read failures hold targets
  and retain approval; spool boot-epoch and counter updates serialize
  under the state lock with fsync; LED absent hardware records `absent`
  so same-boot hardware appearance still applies; IPv6 LAN addresses
  never displace IPv4 for probes/advertisements; quadlet volume host
  paths use the descriptor `O_NOFOLLOW` walk.

## Sixth review remediation (2026-12-19)

- Finding 1 (candidate staging / guard restore): early-config replay
  staging failure is fatal/loud (degraded marker + failed receipt +
  notify; no success receipt/done marker; fixture missing-binary skip is
  explicit only under DXP4800_ALLOW_ENV). The failure-path
  `CandidateProductionGuard` treats restore spawn/exit failures and
  networkd restart failures as loud degraded/non-success instead of
  silently noting them. Test:
  `candidate_staging_failure_is_loud_no_success_receipt_and_guard_restore_spawn_is_loud`.
- Finding 2 (rollback DNAT restore failure vs candidate links): when old
  DNAT restore fails (or new stop fails) rollback writes
  `.rollback-incomplete.json` with the running new units and stopped old
  units, retains candidate links/root, and defers daemon-reload; the
  failure-path guard does not remove retained links. The next converge
  detects the marker, stops the retained new units FIRST (a stop failure
  keeps marker/links and ends loud), then removes candidate links,
  restores production runtime via early-config/generator/daemon-reload,
  restarts old units, and clears the marker. Test:
  `rollback_dnat_failure_retains_candidate_links_and_next_converge_recovers_after_stop`.
- Finding 3 (rollback table / close entries): `build_rollback_old_nft`
  never falls back to the full old table (which can target a stopped
  old IP); a render/write error aborts loudly before any stop/switch and
  `close_generation_entries` propagates render/mkdir/write/remove errors
  into the converge failure. Test:
  `rollback_table_render_failure_is_loud_no_full_old_fallback_and_close_errors_propagate`.
- Finding 4 (real-image auth switch): `build-tool-images.sh` no longer
  manually stops/starts LDAP/Heimdal/Samba containers; the Samba smoke
  invokes `samba-converge-switch.sh`, which runs the real built
  `dxp4800-site-converge` on a real bridge/nftables DNAT/real containers
  (only systemctl->container mapping, early-config and sops are test
  stubs), switches LDAP+Heimdal+Samba together through direct probe ->
  dependency DNAT commit -> entry probe -> last-good -> drain, and runs
  real ldaps bind, kinit and SMB login/write/read readbacks before and
  after. The harness selects each start unit by exact generated unit
  stem across generation dirs (conflicting duplicate quadlets fail
  loud), derives collision-free gen2 digests/instance ids/IPs from the
  persisted contracts and proves that model against the live gen1
  unit/IP before editing site.yaml, verifies the actual new unit/IP/image
  matches the prediction and declared digest, reads exact package
  versions via `dpkg-query -W` plus `smbd --version` for Samba/CTDB/LDAP/
  Heimdal on both generations, does the ldaps bind from the Samba
  container to `ldaps://<fqdn>:636` through the LDAP internal-VIP DNAT
  with published CA + demand/hostname verification, does kinit against
  the KDC VIP and SMB login/write/read through the LAN entry DNAT, and
  reads back the real nftables production table (new IPs present, old
  IPs absent), waits for the surviving CTDB generation to converge to a
  healthy single-node cluster after the old unit stops, and checks both
  per-generation CTDB state dirs/logs, the new runtime ctdb.conf
  per-generation paths, and peer-file pruning. The pod smoke pod is removed
  loudly before state copy so the volumes are quiescent. The old wording
  that implied dependency order on the stop side is corrected: stop side
  is single-writer serialized per app (old stop before new start); the
  old manual smoke had stopped LDAP/Heimdal simultaneously. Test
  evidence: app-images Samba job (CI real-image acceptance) plus converge
  fixture ordering tests.
- Finding 5 (fetch durability/templates/dry-run): `fsync_dir_best` was
  replaced by propagating `fsync_dir`/`fsync_file` (staging, backups,
  journal, install/prune parents, manifest, `.site-sha`, recovery and
  commit cleanup); journal-directory fsync failure returns an error and
  refuses snapshot acceptance (live snapshot unchanged). Test-only
  `DXP4800_FETCH_FSYNC_FAIL` injection is honored only under
  `DXP4800_ALLOW_ENV=1`;
  `journal_fsync_failure_refuses_partial_snapshot_acceptance` proves the
  failure path. Dry-run is read-only: it refuses loudly when a fetch
  transaction or incomplete rollback requires recovery and performs no
  recovery writes (`dry_run_is_read_only_and_refuses_pending_fetch_recovery_writes`).
  Template destinations must live under the app's own `<app>/` namespace
  (reserved namespaces plus cross-app/duplicate destinations rejected;
  `template_bounds` unit test).
- Finding 6 (drain/probe/iscsi/network/volume): drain filter is the union
  of old-generation entry ports (from old entry specs) and new contract
  ports (`drain_counts_old_and_new_ports_and_rollback_probe_uses_old_contract`,
  `drain_union_counts_old_generation_ports`). Rollback ready probes
  render from the old generation's persisted contract+params
  (`contracts/<app>.json`) instead of the new contract. iscsi loopback
  probes are documented as host-listener/LIO-plane proof, not LAN-side
  DNAT reachability. Early declared-network apply remains ordered before
  base fetch/pulls/probes because probes/pulls need the network; it
  restarts networkd and can interrupt old-generation sessions while
  probing (documented in `docs/site-yaml.md`; failure restores old
  network). Quadlet `Volume=` host paths are revalidated immediately
  before every start (and old rollback restart) with the symlink-safe
  descriptor walk
  (`lifecycle::tests::pre_start_volume_revalidation_rejects_post_generation_change`).
- CTDB same-minor implementation/acceptance: PNN order preserved (peers
  file old-first, no sort), per-generation CTDB TDB/state/log/lock dirs
  keyed by `DXP4800_CTDB_GEN_ID`, node count in start and contract probe
  (status count must equal `/etc/ctdb/nodes`), both `AllowMixedVersions=1`
  (`/etc/ctdb/ctdb.tunables`) and `allow unsafe cluster upgrade = true`
  (`smb.conf` `[global]`) written and read back, fence kills/logs the
  passdb sync loop and sets a fence flag. The Samba image smoke
  additionally exercises the script fixture: PNN order (non-sorted peers
  preserved), both-generation config/state dir separation, expected
  node-count mismatch loud rejection vs match, and fence terminating the
  sync loop + writing the flag. The app-images
  Samba job runs the real same-minor LDAP+Heimdal+Samba converge switch
  with real containers and real DNAT; CI app-images run is the acceptance
  evidence. Version-different (minor upgrade) CTDB remains deferred to
  the next-release re-check (Samba 4.26 absent), with the explicit
  opt-ins and full-cluster-stop fallback documented above; no
  version-different measurement claim is made.

## Seventh review remediation (2026-12-20)

- Finding 1 (PNN mismatch on the second switch): the CTDB peers file
  is append-only with `# ip` tombstones (never delete/reorder), the
  newcomer derives PNNs from comment slots, and the switch E2E runs a
  second consecutive switch (gen2->gen3) with an overlap sampler
  proving survivor/newcomer PNN-slot agreement plus the tombstone chain
  and SMB readbacks. Measured 2026-12-20: a fresh `ctdbd` counts the
  `# ip` line as a deleted slot (`Number of nodes:3 (including 1
  deleted nodes)`, self at PNN2), so the startup gate compares slots
  (leading count vs every nodes-file line) and the live set (`Size:`
  vs active lines), and the Rust join gate compares the active count
  (total minus deleted) instead of a count substring. Tests:
  `merge_ctdb_peers*`,
  `ctdb_two_generation_peers_file_switches_and_prunes`,
  `join_gate_accepts_tombstone_suffixed_count` (+4 join-gate vectors),
  samba smoke 3/3b/3c, `samba-converge-switch.sh` gen3 phase.
- Finding 2 (rollback retention depended on the marker alone): link/root
  removal, the guard disarm, and the post-lifecycle production restore
  now consult candidate-unit liveness (`is-active`), never marker
  presence alone; a failed marker write ends loud+degraded, and the
  next converge recovers marker-less orphans (stop, remove, restore).
  Test: `rollback_marker_write_failure_retains_running_new_links_and_next_converge_recovers`.
- Finding 3 (PR body/docs lag): this section plus the PR body carry
  the sixth/seventh-round tables at the current head; the stale
  "unmeasured/stopped" CTDB wording above is replaced by the
  same-minor proof plus the prediction-accepted scope.
- Finding 4 (blocked DNAT close not atomic): `close_generation_entries`
  replaces the boot-authoritative nft before the plan (temp+fsync+
  rename; nft-first removal on empty), so a failed write leaves the old
  consistent pair; a failed rollback-table rebuild keeps the previous
  table only when the old unit is confirmed running, otherwise aborts
  loud for a next-converge retry. Tests:
  `close_generation_entries_nft_failure_leaves_old_pair_intact`,
  `close_generation_entries_writes_closed_pair`,
  `dep_rebuild_failure_keeps_only_confirmed_running_old_target`.
- Finding 5 (fence left the running sync child writing): the sync loop
  runs in its own process group and the fence stops the group (parent
  plus in-flight child); the startup sync now requires a responsive
  `ctdb status` before the first write. Fixture: samba smoke 4b/4c.
- Finding 6 (watchdog reset the wrong side): the old generation resets
  toward the newcomer IP, and an unlisted peer counts as implicated
  (not healthy). Tests: `ctdb_status_lists_peer*`,
  `ctdb_join_watchdog_resets_old_side_toward_newcomer_when_peer_absent`.
- Finding 7 (solo/overlap marker): solo health requires
  `Recovery mode:NORMAL`, the overlap marker is bound to the
  overlapping generation IPs and honored only for them, and marker
  write/clear failures are loud. Tests:
  `ctdb_status_solo_healthy_requires_completed_recovery`, samba smoke
  overlap case 5 (bound/unbound/stale/garbage).
- CTDB scope (restated): same-minor proven (identical version bundles
  on both generations, PNN agreement across two consecutive real
  switches); version-different behavior stays prediction-accepted
  (Samba 4.26 absent; operator decision 2026-12-15/19).
- CI speed summary (head e6fae8b, measured 2026-12-20): critical path
  build 10.5m (mkosi image 5.5m, UKIs 2m, verify 1.5m; caches restore
  in seconds, cargo incremental) then QEMU 9b 16.8m, total ~28.5m;
  lint runs parallel (4.6m), 11 QEMU jobs and the app-images matrix run
  parallel, KVM is enforced fail-fast. No test was removed or skipped
  for speed; the remaining cost is inherent test execution, so no
  pipeline change was made. The second-switch E2E grows the samba
  app-images job (~10m to ~20m), still off the critical path.
- Local reproduction: `cargo test -p dxp4800-site` (lib, converge,
  alpha16 suites), `bash -n` + `shellcheck -x` on the harness/scripts,
  `bash tests/run-static-checks.sh` (the provision-admin mount cell
  needs privileges and is CI-only), and the samba switch E2E via
  `tools/build-tool-images.sh` (needs root/podman; CI app-images Samba
  job is the acceptance run).
- Unverified (unchanged operator boundaries): Private CI, base sha256
  writeback, real-machine CTDB switch/performance, netavark
  interaction, version-different CTDB behavior.

## Eighth review remediation (2026-12-21)

- Finding 1 (PNN mismatch on rollback-then-retry with another IP):
  `desired_ctdb_nodes` keeps the shared peers-file order and places
  the tombstone where the failed entry stood (never hoists `# ip`
  first); the Rust peers merge and the shell merge are all
  order-preserving end to end. Tests: samba smoke fixture 1b
  (middle tombstone keeps its PNN slot),
  `ctdb_peers_retry_keeps_middle_tombstone_in_place`, and a new
  samba-only retry phase in `samba-converge-switch.sh`: gen4
  squat-fail, then gen5 retry proves exact-order PNN agreement on
  both sides plus SMB readbacks. The gen2->gen3 two-switch E2E is
  retained (order preservation keeps it green).
- Retry E2E fallout (fixed): the shared `/var/lib/samba` lock dir
  let the survivor and the newcomer smbd contend on the per-PID
  messaging lockfile (`fcntl: Resource temporarily unavailable`,
  exit 1, no die line), flaking the gen5 boot. Lock, ncalrpc and
  cache dirs are now container-private (`/run/samba/...`) with
  smb.conf readbacks; shared TDB/state paths are unchanged. Upstream
  messaging uses `msg.sock`/`msg.lock` subdirs of the lock dir (not
  a `messaging path` knob, which smbd 4.25 ignores), so the lock
  dir move is what isolates the mutex.
- Finding 2 (fence missed children under timeout): writer timeouts
  run with GNU `timeout --foreground` so writers stay in the sync
  loop's process group and the group kill reaches them; a
  writer-name pkill fallback (smbpasswd/pdbedit) covers future
  non-foreground writers; the startup gate dies on a fence flag.
  Fixtures: samba smoke 4b (timeout topology, not a bare sleep),
  4d (flag refusal). Local `timeout` is uutils 0.8.0 without the
  flag, so the pgid-topology proof rests on CI (GNU runner/image);
  the 8th-review negative test reproduces the real timeout path.
- Finding 3 (liveness fail-open): `UnitLiveness::{Active,Inactive,
  Unknown}` via a verbose `is-active` probe (`unit_is_active`
  stays quiet); retention/removal paths are fail-closed — Unknown
  retains links, stays loud+degraded, and defers the restore;
  only confirmed Inactive removes. Double-fault injection test:
  `rollback_marker_write_failure_with_unknown_liveness_retains_links_fail_closed`
- Finding 4 (abort path left blocked entries): the dep-fail path
  joins the degraded terminal (liveness-gated keep, no early
  return); an nft-replace failure best-effort removes the nft
  (absent reads as closed at replay) and still returns loud for
  next-converge retry. Tests: updated dep-fail converge test and
  close unit test (both fail-before proven against old code).
- Finding 5 (CI speedup): measured on head 4ed533f, run
  50637099417 (green, wall 30m33s; recomputable from check runs):
  lint 4m51s (parallel); build 11m45s; QEMU 9b 18m41s (critical
  path, ends the run); other QEMU jobs 2m-12m; pebble-e2e 12m10s
  (parallel); app-images samba 13m23s (parallel, incl. gen3 E2E);
  other apps 0.5m-1.6m each (SKIP fast path, parallel). Queue
  wait is ~0 (every job starts within seconds of run creation).
  QEMU dependency wait ~= build time (`needs: [build]`), inherent:
  guests download the exact byte-identical artifacts the build
  verified. Caches (cargo via Cargo.lock hash, apt static v1,
  mkosi via builder-input hash) restore in seconds. Guest
  artifact transfer is ~1.3GB per QEMU job. Conclusions:
  changed-app-only builds are effectively already in place
  (non-samba apps finish in ~1m via the SKIP fast path, parallel
  and off the critical path); QEMU-after-build serial order is
  inherent; KVM stays enforced fail-fast. No pipeline change was
  made; no test was removed or skipped for speed. Wall growth vs
  the 7th baseline 28.5m (+~2m) comes from build +1.2m and QEMU
  9b +1.9m run variance; the samba growth (gen3 E2E) stays off
  the critical path.
- Finding 6 (watchdog/marker silent success): `ss_kill_toward`
  counts first (no match is not a success); the join verdict is
  `Option<bool>` (an unverified wedge is a loud note and never
  flips a probed switch); `mark_ctdb_switch_active` returns
  `Result` and the caller degrades with rollback on failure;
  peers-read failure is loud and keeps tombstones (only a
  missing namespace file stays ok). Tests:
  `ss_kill_no_match_is_not_a_success`,
  `ctdb_peers_unreadable_does_not_drop_tombstones`, and
  `ctdb_overlap_marker_write_failure_degrades_and_rolls_back`.
- CTDB scope (restated): same-minor proven (identical version
  bundles on both generations, PNN agreement across consecutive
  real switches incl. the rollback-retry cell once the 8th CI run
  proves it); version-different behavior stays
  prediction-accepted (Samba 4.26 absent; operator decision
  2026-12-15/19).
- Local reproduction (CI-identical commands): static checks
  incl. the trivy declaration scan — install the pinned trivy
  exactly as the lint job does (checksum-verified), then run
  `DXP4800_REQUIRE_TRIVY=1 ./tests/run-static-checks.sh`; Lean —
  install `lean-toolchain` via elan, then run the loop
  `for f in proofs/alpha16/*.lean; do lean "$f"; done`; Rust —
  `cargo test --locked --manifest-path rust/Cargo.toml` (lib,
  converge, alpha16 suites); image scan — render the ignore file
  with `tools/tool-images/render-trivyignore.sh`, then run
  `trivy image` with the app-images workflow flags (`--exit-code
  1 --severity HIGH,CRITICAL --ignore-unfixed --input` on the
  built tarball); samba switch E2E incl. the gen5 retry phase —
  `sudo ./tools/build-tool-images.sh` with the declared version
  plus `--only samba --output-dir out-samba --roundtrip` (needs
  root/podman; the CI app-images Samba job is the acceptance run).
- Unverified (operator boundaries plus 8th-review deltas):
  Private CI, base sha256 writeback, real-machine CTDB
  switch/performance, netavark interaction, version-different
  CTDB behavior; the gen5 rollback-retry E2E phase is proven only
  by the 8th CI run (harness added, syntax/compile-checked).

## Ninth review remediation (2026-12-21)

- Finding 1 (ncalrpc/pid effective value): the stale shared
  `${STATE_DIR}/ncalrpc` line is deleted, and `lock`, `cache`,
  `ncalrpc` plus the per-generation `pid` dir are all read back
  with `testparm --parameter-name` (effective values, never file
  presence). The static gate pins the same assertions, so a
  later-wins shadowing can never regress silently.
- Finding 2 (fence-flag clear path): a fence flag has a
  documented way back. When the cluster reads fully healthy
  (`ctdb_cluster_fully_healthy`: ctdbd answering, node count
  present, none of the degraded/partition flags), the startup
  gate retires the flag loudly (audit copy kept beside it) and
  proceeds to the normal lock check plus LDAP re-sync; anything
  less than full health still refuses loudly, and clearing is
  never unconditional. E2E cell B1 (fence the current generation
  by killing ctdbd, restart the same IP) proves the clear with
  SMB readbacks; cell B2 pins the unhealthy refusal with a real
  ctdbd (unroutable peer, really DISCONNECTED status) driving
  the verbatim shipped gate function, plus a healthy
  single-node positive control in the same harness. The startup
  monitor arming bar is deliberately weaker than the flag-clear
  bar: arming only needs ctdbd answering with a readable node
  count and none of the degraded/partition flags, so the monitor
  arms while a join is still merging (a joining peer legitimately
  reads UNHEALTHY/RECOVERY) and fences on lock loss or a degraded
  answer afterwards. Clearing a fence flag additionally requires
  `Recovery mode:NORMAL`, `Size` equal to the live node count, and
  this node itself OK, because retiring the flag mid-merge would
  re-arm passdb writes before the cluster finished merging.
- Finding 3 (blocked DNAT live/file agreement): rollback now
  re-applies the live table only when the converge touched it
  (`dnat_committed || entry_dirty`); pre-commit rollbacks stay
  files-only, preserving the no-nft-before-probe property.
  Render failure no longer leaves the old pair warm: the nft is
  removed (absent reads as closed at replay) and the failure
  stays loud for next-converge retry; an nft-removal failure is
  equally loud. The blocked entry therefore ends closed, or
  loud plus degraded with the next converge retrying the
  closure — never a replay-resurrectable warm pair. When the new
  generation cannot be stopped, the rollback closes the old pair
  files-only and names the live mismatch loudly instead of
  re-applying the closed view live: with some new units still
  running, the re-apply would steer live traffic onto the dead
  old generation, so the restored view stays live and the next
  converge reconciles it.
- Finding 5 (CI speedup, updated): measured on the last green
  run 50714908532 (head 7c3cea, wall 30m31s; recomputable via
  `gh run view 50714908532 --json jobs`): lint 4m36s
  (parallel); build 11m35s; QEMU jobs wait ~11m37s on build
  (`needs: [build]`, inherent — guests download the exact
  verified artifacts), then run 3m-19m with 9b longest at
  18m51s (critical path, ends the run); pebble-e2e 12m09s
  (parallel); app-images 16m03s, of which samba alone is
  16m00s (build plus the full converge-switch E2E) while the
  other nine apps finish in ~1m each. Queue wait is ~0 (every
  job starts within seconds of run creation). Correction to the
  8th note: `SKIP_APP` applies only to `workflow_dispatch`
  with a named app; on PRs all ten matrix jobs build
  (`paths:` only decides whether the workflow runs). The
  honest conclusion stands — per-PR app filtering would save
  parallel capacity but zero wall time (samba dominates), so
  no pipeline change was made. Caches (cargo via Cargo.lock
  hash, apt static, mkosi via builder-input hash) restore in
  seconds. No test was removed or skipped for speed. The F6
  E2E adds four switches plus fence cells to the samba job
  (job `timeout-minutes: 30` is the watch item; the measured
  post-F6 samba duration is recorded in the PR body once the
  run lands).
- Finding 6 (joined-failure rollback and retries): gen4 failed
  before joining, so cells A/C fail a JOINED newcomer by killing
  its smbd after it joins (run_member supervises smbd without
  restart, so the container exits and the next probe fails).
  A drain-abort variant is not executable in this harness: the
  E2E points the converge at a static empty conntrack fixture
  (`DXP4800_CONNTRACK_FILE`), so the drain cannot observe live
  sessions — recorded here as a harness limitation, not a product
  gap (the abort path itself stays covered by the F4a replay
  guard plus the existing replay test). The killer watcher
  captures both sides' status and nodes files at join time as
  the deterministic PNN agreement readback, and each cell
  proves the degraded marker, the in-place tombstone, and
  post-rollback SMB readbacks. Cell A retries a different IP;
  cell C retries the same IP, which needs the self-tombstone
  revival in `desired_ctdb_nodes` (a retry newcomer emits its
  own slot active, position unchanged, so PNN order is
  preserved; fail-before proven by function extraction and
  re-proven on the real path, where unfixed code dies at the
  nodes self-check).
- Finding 4, tenth review (fenced-old rollback, same-IP retry +
  flag-clear compound, drain-failure rollback — cells D1/D2/D3):
  D1 fences the serving gen8 (killed ctdbd, flag, container
  exit), fails a gen9 newcomer with the solo-healthy killer, and
  proves rollback restarts the FENCED old (flag cleared loudly
  with a new audit copy, gen8 serves, SMB readback). D2 fences
  gen8 again and retries the SAME IP with a new instance: the
  newcomer observes the flag in the per-IP generation dir and
  clears it mid-switch via a healthy-cluster readback (new
  audit copy, same IP serving, SMB readback). D3 plants
  ESTABLISHED sessions for the old IP in the conntrack fixture
  the drain reads — the file is static so the sessions never
  drain — and proves the drain waits out the FULL production
  grace (the abort names "grace 300s exceeded", and the cell
  asserts the converge took at least 300s, so a skipped wait
  cannot pass), then overrun=abort rolls back to gen10 with SMB
  readback. The sessions are fixture input; the
  wait-then-abort-then-rollback path, the peers tombstones, and
  the SMB logins are all real. The ninth-review note that "a
  drain-abort variant is not executable" is superseded by D3
  (it meant live sessions, which the static fixture cannot
  observe; planted fixture sessions exercise the same abort).
  On self-tombstone revival intent: the revival does NOT
  distinguish a deliberate retry from a stray restart — any
  newcomer emitting its own slot active revives that slot. The
  accepted scope is: generation units are per-instance with
  Restart=no and the production link surface follows `current`
  (a retired generation is stopped and unlinked, so revival
  needs a deliberate re-link plus an explicit start — nothing
  restarts on its own), the peers file is append-only (a
  revival never renumbers another node's PNN), and the flag
  gate still refuses until the cluster reads healthy. A stray
  same-IP start cannot co-run while the current holder lives
  (the bridge IP is already taken, so the second container
  fails to start) and cannot serve before health is proven.
  Residual: a deliberately re-linked retired generation on a
  freed IP revives its slot by design (the retry path) and
  rejoins once it passes the same health gate — bounded by
  per-instance units, the append-only peers file, and the
  health gate, with no silent co-service.
- Finding 7 (clustered-DB proof and pid isolation), corrected by
  the tenth review (finding 1): the gen2->gen3 switch phase
  proves clustered-join establishment in E2E — the overlap
  sampler captures survivor and newcomer `ctdb status` plus
  `ctdb getdbmap` output, and the proof
  (`tools/tool-images/prove_ctdb_overlap.py`) requires, in the
  SAME sample on BOTH sides, a joined cluster (Size:2,
  Recovery mode:NORMAL, both node IPs OK, no degradation
  flags) bundled PER CONTAINER with agreeing dbid sets that
  carry the clustered lock databases (`locking.tdb`,
  `brlock.tdb`, matched exactly on the `name:` field on both
  the survivor and the newcomer maps). Every sampled newcomer
  container must bundle — the sampler only iterates running
  containers, so each newcomer section set is a live writer,
  and one proving newcomer no longer carries a sample while
  a co-sampled writer diverges. Presence is fatal and absence
  is tolerable: a merely unjoined sample (singleton Size,
  RECOVERY in progress, missing captures) only skips its
  sample, but an unexpected live node (an OK `pnn:` line for
  an IP outside the pair, on any sampled status) or a
  joined-shaped status (`Size:2` plus `Recovery mode:NORMAL`)
  served with a diverging dbmap fails the whole run, as do
  two distinct newcomer containers proving complete bundles
  anywhere in the log (the bundle capturer writes one
  newcomer per sample, so the writers never share a sample).
  Number
  of nodes is not pinned to 2: ctdb retains dead generations
  in its known-nodes list, so a tombstoned switch reads
  nodes:3 with Size:2 — the extra line must carry no OK
  (observed as a DISCONNECTED-flagged `pnn:` line in the
  tombstone cell; whatever its flag text, an OK on it means
  a resurrected generation is live and fails the proof) and
  stay out of the live set. Dbid agreement alone was never
  sufficient —
  identical smb.conf serves identical dbids unjoined — so
  unjoined/singleton and split samples fail the proof even
  when their dbids agree, as do cross-container bundles (a
  joined status from newcomer A with an agreeing map from
  newcomer B) and substring-only DB names (`unlocking.tdb`
  does not satisfy `locking.tdb`); a sample whose survivor
  produced no parseable dbmap at all — e.g. already stopped
  post-overlap — is skipped as non-comparable, while proof
  still requires at least one fully-bundled overlap sample,
  so a systematic breakage stays loud. The pid directory is
  per generation (a new
  generation can never delete the survivor's pid files; stale
  same-generation pid files are removed loudly at startup;
  the pod-smoke readback derives the expected gen dir with the
  same commands as production because `run_member` boots in a
  subshell).
- Finding 8 (peers/marker loudness): `restore_ctdb_old_peers`
  and `clear_ctdb_switch_active` return `Result`; the restore
  runs first and the marker is cleared only after the restore
  succeeds (never the reverse order); both failures end
  loud plus degraded. Peers-read failure is loud and keeps
  tombstones.
- Finding 9 (watchdog verdict rationale): the verdict stays a
  readback, not a success gate, by design — the join is proven
  by the settled-status probe and the solo-health gate, which
  remain the loud gates; the verdict only records whether a
  reset was observed to help. What the verdict must never do
  is record success without evidence: `ss_kill_toward`
  recounts after `ss -K` and records success only on a real
  decrease (no-match and flat counts are loud
  non-successes). Converge tests pin the flat-count cell on
  the real path (fail-before proven against pre-fix sources).
- Finding 11 (final commit keeps old on unstarted new): when
  a rebuild failure leaves the new generation unstarted with
  the old unit confirmed running, the app joins `keep_old`
  and the final commit keeps the old DNAT target instead of
  pointing production at an unstarted IP.
- Finding 10 (this note plus the PR body): the PR body is
  rewritten to the current head with the 9th correspondence
  table, transition evidence, CTDB same-minor scope and
  prediction range, CI measurements and speedup conclusions,
  local-reproduction commands, and the unverified list.
- Local reproduction (extends the 8th list): shell —
  `shellcheck -S warning` on the touched scripts plus
  `bash -n`; YAML — `yamllint` with the repo config;
  Markdown — `npx markdownlint-cli2 "docs/*.md"`; Lean —
  install `lean-toolchain` via elan, then `for f in
  proofs/alpha16/*.lean; do lean "$f"; done`; Rust —
  `cargo test --locked --manifest-path rust/Cargo.toml`
  (lib, converge, alpha16 suites) plus `cargo clippy
  --all-targets -- -D warnings` and `cargo fmt --check`;
  trivy — install the pinned trivy exactly as the lint job
  does (checksum-verified), render the ignore file with
  `tools/tool-images/render-trivyignore.sh`, then run
  `trivy image` with the app-images workflow flags; samba
  switch E2E incl. the F6 cells — needs root/podman with
  nftables, `sudo ./tools/build-tool-images.sh` with the
  declared version plus `--only samba` (the CI app-images
  Samba job is the acceptance run; the E2E harness itself
  documents its stub boundary in its header).
- Unverified (operator boundaries plus 9th-review deltas):
  Private CI, base sha256 writeback, real-machine CTDB
  switch/performance, netavark interaction, version-different
  CTDB behavior; the F6 E2E wall impact stays open until the
  post-F6 samba job duration is measured (job timeout 30m is
  the watch item); a switch-form same-IP retry of a fenced
  newcomer cannot reach the fence gate by design (the CTDB
  join gate refuses a dead old generation first, and a fence
  fires only outside a switch overlap), so the specified
  unhealthy refusal for that form is a design statement, not
  an E2E cell — recovery of a fenced generation is restart
  (cell B1) or a fresh switch to another IP.

## Bridge DNS design (NAS-38 A案, 2026-12-28)

- The shared bridge (`dxp4800-net`) provides no container name
  resolution: the image ships no aardvark-dns backend (netavark
  Recommends are off in the build), so the network unit carries
  `DisableDNS=true` and every bridge container resolves outbound names
  through the site-declared `system.network.interfaces.*.dns` servers,
  rendered as quadlet `DNS=` lines. Enabling aardvark-dns, moving lego
  to host networking, or pointing at public DNS directly were all
  rejected by operator decision (A案); this note records the outcome,
  not a new option.
- Mutual references between bridge apps stay closed without a resolver:
  `AddHost` pins plus the entry VIPs (`docs/site-yaml.md` bridge DNS
  section). Nothing in the design depends on aardvark behavior, so its
  absence is not a gap to revisit per upgrade.
- A legacy `dns_enabled=true` bridge (pre-A案 install) migrates once,
  inside converge: stop the old generation's bridge units, remove the
  network, recreate it through the quadlet-generated
  `dxp4800-net-network.service`, read back `DNSEnabled=false`, and
  record the migration in the receipt. Any failure degrades loudly and
  restores the old generation's serving state; steady-state converges
  never touch the network.
- First application rotates every bridge app's unit/container/IP (the
  derived DNS is part of the instance id); host/none/pasta apps are
  unaffected.
