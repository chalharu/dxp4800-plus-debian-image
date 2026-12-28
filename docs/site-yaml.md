# Site YAML: declarative site truth (alpha.13)

One YAML file is the whole site declaration. The updater converges the host
toward it; nothing else feeds site values.

- Schema: `rust/dxp4800-site/src/schema.rs` (`validate()`; fail-closed,
  unknown keys rejected). Shape example: `config/site.yaml.example`
  (dummy values only).
- Entry: `updater --config <path>` (only the config location; `--dry-run`
  shows the diff without changes). Manual runs use the same entry as the
  path-unit trigger.
- Drive: systemd `dxp4800-site-converge.path` (PathModified on
  `/persist/user-persist/site.yaml`) for steady state, plus
  `dxp4800-site-converge.service` `WantedBy=multi-user.target` for boot:
  a first boot with a pre-placed declaration but no generation converges
  at boot instead of waiting for a change event that never comes. A
  boot-time run that finds declaration == generation fast-paths to a
  quiet no-change receipt; a boot-time failure is loud (receipt +
  notify + failed unit, the boot itself continues). A periodic timer
  (`dxp4800-site-converge-periodic.timer`) re-triggers convergence for
  quiescent readback/probe/certificate checks, in addition to the path
  trigger and boot run.
  Start frequency is bounded by StartLimitIntervalSec/Burst; hitting the
  limit refuses starts, and each refusal is recorded + notified through
  `OnFailure=dxp4800-converge-onfailure.service` (unit-failed receipt).
- Degraded boot: no usable generation with a declaration present means
  early-config fell back to image defaults (no network, no keys). The
  boot gate fails instead of blessing (counted boots fall back to the
  previous slot; uncounted boots stay up loud). A boot-time converge
  that healed the generation passes (the gate orders after converge);
  fresh-install boots with no declaration yet are not failures.
- Pause: `pause: true` in YAML, or host-local
  `/run/dxp4800-converge.pause`. Both record a `paused` receipt and change
  nothing.
- No-retry: a base release that fails the gate is recorded with the exact
  declaration that produced it; the same declaration is never retried.
- Receipts: every run records what changed and what was refused under
  `/persist/dxp4800-converge/` (readable from the monthly report).

## Migration table (old key -> YAML path)

| Old file | Old key | YAML path |
| --- | --- | --- |
| host.conf | HOSTNAME | system.hostname |
| host.conf | TZ | system.timezone |
| host.conf | ADMIN_USER | system.admin.user |
| host/ssh/admin.pub | (file) | system.admin.ssh_key_ref |
| host.conf | ZFS_ARC_MAX | system.zfs_arc_max |
| host.conf | ZRAM_SIZE_MB | system.zram_size_mb |
| host.conf | GITHUB_REPO | fetch.repo |
| host.conf | GITHUB_REF | fetch.ref |
| host.conf | GITHUB_CLIENT_ID | fetch.client_id |
| host.conf | GITHUB_APP_ID | fetch.app_id |
| host.conf | GITHUB_APP_INSTALLATION_ID | fetch.installation_id |
| update.conf | POOLS | storage.pools |
| update.conf | MOUNTPOINT_DIRS | storage.mountpoints |
| image.pin | IMAGE_VERSION / RELEASE_TAG | base_image.release |
| image.pin | TARBALL_SHA256 | base_image.sha256 (optional independent pin; Release SHA256SUMS always applies) |
| maintenance.conf | SMART_* | maintenance.disk.* |
| maintenance.conf | SCRUB_ONCALENDAR | maintenance.scrub.on_calendar |
| (borg timer, fixed daily) | — | maintenance.backup.on_calendar |
| maintenance.conf | TEMP_* | maintenance.tempmon.* |
| maintenance.conf | FAN_MIN_RPM | maintenance.fan_min_rpm |
| tool-apps.conf | TOOL_*_ENABLED | apps[name=...].enabled |
| host/network/*.network | Match/.../DNS | system.network.interfaces |
| host/modprobe/*.conf | zfs_arc_max | system.zfs_arc_max |
| host/zram example | ZRAM_SIZE_MB | system.zram_size_mb |

Notes: hostname validation (lower alnum-hyphen, 1–63) and the
threshold renames (TEMP_ONCALENDAR is now a poll interval) are
unchanged in meaning; the key file stays a data file under
user-persist; `TARBALL_SHA256` stays Release-asset transport
verification, and `base_image.sha256` is an optional independent pin
checked in addition (see "Base image pin").

## App contract (Quadlet / oneshot rendering)

Canonical: `docs/app-image-contract.md` + `tools/tool-images/dxp4800-<name>.app.yaml`.
The site holds ONLY `name`/`image`/`enabled`/`params` (+`secrets_ref` where
the declaration needs secrets, and optional per-app `drain` within the
contract's declared range/policy). Network, devices, capabilities, user,
volumes, ports and exec are declaration-fixed — the schema rejects any
site-side `network`/`devices`/`capabilities`/`config` key with a
migration hint, plus unknown params, out-of-range values and anything
that looks like a plaintext secret (fail-closed: nothing changes).

| app | model | site params (only these) |
| --- | --- | --- |
| smart | job | none (devices/network/caps fixed; thresholds under `maintenance.disk`) |
| iscsi | service | none (zvol path, user, exec, network fixed; IQN/ACL/CHAP via `secrets_ref`) |
| borg | job | `source_dirs` (string-list under `/mnt/`) |
| samba | service | `realm`, `domain`, `server_fqdn`, `suffix`, `ca_host_dir`, `ntlm_auth`, `state_host_path`, `keytab_host_dir`, `public_host_path`, `public_guest_path`, `public_group`, `private_host_path`, `private_guest_path`, `tm_host_path`, `tm_guest_path`, `tm_user`, `tm_max_size`, `ldap_sync_interval` |
| ldap | service | `realm`, `suffix`, `server_fqdn`, `alt_fqdn`, `tls_source` (site-ca\|letsencrypt), `state_host_path`, `ca_host_dir`, `heimdal_state_host_path`, `le_host_dir` |
| heimdal | service | `realm`, `suffix`, `server_fqdn`, `state_host_path`, `keytab_host_dir`, `ca_host_dir` |
| lego | service | `primary_fqdn`, `short_host`, `dns_zone`, `services` (e.g. [ldap]), `acme_email`, `acme_server`, `state_host_path`, `output_host_dir` (LE issuer: Cloudflare DNS-01, ARI, P-384; production disables only the recursive-NS propagation pre-check, keeps authoritative-NS with a 300s Cloudflare window, and recovers key-only accounts on accountDoesNotExist; token via secrets_ref lego.sops.yaml only) |

Real host paths enter as param VALUES (e.g. `public_host_path:
/mnt/tank/share`), never as raw `Volume=` strings — the generator
renders `Volume=` from the declaration template + the validated path.
Guest paths, the SMB/discovery listen surface (host network: 139/445,
mDNS 5353, WSD 3702/5355), the user and the share template are fixed in
the declaration. The KDC owns port 88 in its own declaration.

App-specific rendering (fail-closed when the app is enabled):

- samba renders `samba/dxp4800-shares.conf` from
  `site-services/samba/shares.conf.tmpl` with the validated share
  params; any leftover `@SMB_*@` aborts. The member `smb.conf` itself
  is written inside the state volume by the entrypoint (it includes the
  rendered shares file), so YAML never carries authentication
  internals. `public_group` (e.g. `share-users`) renders as
  `@<group>` for `valid users` — LDAP groups are the single ledger,
  never a YAML user list. Identity comes from LDAP at runtime (read-only
  `samba-reader` bind with `LDAP_READ_PASS` only); the decrypted
  `samba.env` holds just that one key and is mounted read-only
  because usernames such as `tm-user` contain a dash that systemd's
  `EnvironmentFile` cannot export.

### LDAP + Heimdal KDC + standalone Samba — operational prerequisites

`samba` is a standalone file server, not an AD DC. OpenLDAP is the
identity台帳 and password source of truth; the independent `heimdal`
app is the realm authority (hdb-ldap backend — principals live in the
directory, not in a separate database). There is no AD DNS zone, SYSVOL
use `heimdal`; enabling both fails closed; removal is alpha.16.)

- LDAP runs on the bridge entry model (the old host-network `listen=lan`
  transition is removed): the container listens on its bridge interface
  and host nftables DNAT exposes 636 to the LAN and 389 only on the
  internal VIP. The directory serves ldaps under `server_fqdn` (e.g.
  nas102.example.test), the failover `alt_fqdn` (e.g.
  ldap.example.test) and `ldap.<server_fqdn>` (e.g.
  ldap.nas102.example.test); all three ride the leaf SAN (exact-set
  assert) and the AddHost= pin.
- Certificates: server certificates are Let's Encrypt by principle
  (the `lego` app: per-app key, ECDSA P-384, SAN triple, Cloudflare
  DNS-01 with least-privilege CNAME token, ARI + dynamic-clock
  renewal, restart-on-renewal with presented-leaf read-back). The
  site-generated CA (`tls_source: site-ca`) is the migration fallback;
  `tls_source: letsencrypt` consumes `/tls-le/<service>/` and fails
  loud when the bundle is missing/invalid (never silent fallback).
  LDAP publishes only the configured CA/chain (under letsencrypt the
  LE intermediate chain, without the root). Heimdal and Samba build
  their LDAP client trust anchor at startup by concatenating that
  published file with the system `ca-certificates` bundle into a
  private temp file and pointing `TLS_CACERT` at it: site-ca trusts
  the published site root, letsencrypt roots come from the system
  bundle, and a chain whose root is in neither still fails loud.
  Production lego always disables the recursive-NS propagation
  pre-check (`--dns.propagation.disable-rns`): system/site DNS can
  split-horizon, negative-cache the pre-insert CNAME lookup, or lag the
  CA's view and stop a valid issuance, while the authoritative-NS
  pre-check (ANS) and CA validation remain the gates. The Cloudflare
  provider's ANS wait window is 300s (default 120s). The account marker
  records the ACME server/email; a key-only account state is removed
  and re-registered once only for that server/email on
  `accountDoesNotExist`, and other failures preserve state. Test-only
  knobs (Pebble endpoint, test trust bundle, exec provider, test
  resolvers, propagation skip, forced renewal) exist only as `DXP4800_`
  container env in the CI Pebble E2E — never as declared params, so
  site.yaml cannot enable the test path (converge negative cells + E2E
  preflight prove it).

- `realm` / `suffix` / `server_fqdn` must match across `ldap`,
  `heimdal` and `samba`. The directory and the KDC record them at
  one-time provisioning and refuse a mismatch; `domain` is the Samba
  workgroup.
- Start/enable in order: LDAP, then Heimdal (exports `nas.keytab` into
  `keytab_host_dir`), then Samba (mounts that directory read-only and
  refuses to start while the keytab is missing).
- Passwords flow exclusively through LDAP: the operator (or the person
  themselves via LDAP Password Modify) changes them with `ldappasswd`,
  smbk5pwd seals the Kerberos keys, and `kinit` proves the loop. There
  is no secrets-driven rotation anymore (`ACCOUNT_` material is refused
  loud); the directory is the canonical ledger. Entries missing the krb
  classes skip the sync (no `krb5Key`) and `kinit` fails — add the
  required classes per the operator procedure instead of healing them
  from automation. If the Heimdal master key is not readable, LDAP
  still starts and binds but password modifies fail closed (constraint
  violation, no partial sync); the key appearing later requires an LDAP
  restart, and entries added with only temporary `userPassword` values
  must have their password reset with `ldappasswd` after that restart
  before `kinit`/SMB can succeed.
- Kerberos is the only SMB authentication by default
  (`ntlm_auth: disabled`). Clients need the realm in `/etc/krb5.conf`
  and a TGT (`kinit`); macOS joins no domain in this design
  (`kinit` only). iOS Files.app
  and non-joined Windows need `ntlm_auth: ntlmv2-only` explicitly.
  NTLMv1 is never accepted.
- Shares are exactly three: `Public` (all natural persons read-write,
  guests never), `Private` (per-user `%U` dirs, 0700 enforced by the
  entrypoint), `TimeMachine` (single Mac target, fruit VFS).
- Back up the `ldap` state (directory + TLS + slapcat backups), the
  `heimdal` state (master key + profiles — plus an OFFLINE copy of the
  master key), the Samba passdb state, and `keytab_host_dir`. Losing the
  directory loses every identity; losing the master key loses every
  Kerberos key; losing the keytab breaks SMB until Heimdal exports it
  again. Restore order: directory (slapcat) first, then Heimdal, then
  Samba.
- avahi (Finder) and wsdd2 (Windows) advertise the share automatically.
- iscsi mounts the in-image `/usr/libexec/dxp4800/iscsi-apply` as
  `/apply.sh` (entrypoint versions with the OS release, not the tool
  image); LIO secrets come from the decrypted `iscsi.env`.

`*.app.yaml` stays the source of the app's nature (smoke proof,
privileges, scan waivers); site YAML holds use/version/enablement.
Disabled apps converge to **stop** (units stopped+disabled); image
unloading is capacity GC only (`prune` threshold).

## @persist layout (two regions + runtime state)

```text
@persist (/persist)
├── user-persist/     # managed; ONLY backup target
│   ├── site.yaml     # the declaration
│   ├── admin.pub     # admin key (data)
│   ├── zfs/          # datasets.yaml + snapshot-policy.yaml (refs, data)
│   └── secrets/      # age-key, app key, *.sops.yaml
├── system-persist/   # GENERATED (re-creatable)
│   ├── <gen>/        # network, userdb, gate, ...
│   ├── current -> <gen>   # flipped after entry probes succeed
│   └── last-good -> <gen> # fallback (flipped with current)
├── dxp4800-converge/ # receipts, rejected-base
├── dxp4800-smart/    # cache (off the ro root)
├── dxp4800-notify/   # outbox, cursor, spool
├── dxp4800-boot-gate.jsonl
└── deploy/tools/bin/sops  # legacy operator binary (alpha.13 bootstrap;
    # the image ships /usr/bin/sops since alpha.14, looked up first)
```

system-persist is a pure derivative: if lost, the boot-time converge
regenerates it from user-persist (scenario 8). Generation failures keep
the old generation (last-known-good); a boot with a declaration but no
usable generation runs on image defaults, records the degradation in
the gate log + notify, and FAILS the gate instead of blessing
(scenario 9); fresh-install boots with no declaration yet are not
failures.

## Identity rule (userdb, no /etc/passwd writes)

The site admin is a systemd-userdb identity, never an `/etc/passwd` entry
(slots stay read-only; the admin home lives on persist). Each generation
carries `userdb/<user>.user` plus the companion `userdb/<user>.group`
(primary gid == uid, so `getgrgid`/group membership resolves too).
Upstream DropIn design resolves by NAME via the `<name>` spelling but by
ID (`getpwuid`/`getgrgid`: `id`, `sudo`, `ls -l`) only via a numeric
`<uid>.user`/`<gid>.group` spelling — it opens that filename and never
scans file contents. The converger therefore ships both spellings with
identical content; the numeric aliases carry no separate identity
(early boot skips numeric stems when provisioning homes). Name lookups
are served from those drop-ins directly, but uid/gid lookups
(`getpwuid`/`getgrgid`: `id`, `sudo`, `ls -l`) require the userdbd
daemon, socket-activated via `systemd-userdbd.socket` (enabled in the
image skeleton under `sockets.target.wants`). SSH keys stay out of
userdb: sshd reads
user-owned `/run/dxp4800/keys/%u` after setuid. Sudo follows the same
read-only-slot logic: no boot-time step could write `/etc/sudoers.d`, so
the image bakes `/etc/sudoers.d/50-site-admin` granting `#1600`
(`SITE_ADMIN_UID`) `NOPASSWD: ALL` — uid-based, hence valid for any
configured admin name and resolvable without NSS. Alpha.12 wrote a
name-based line there per deploy via `provision-admin.sh`; the baked
uid-based rule replaces it for GitOps slots, and `provision-admin.sh`
itself stays repo-only for the one-time bootstrap (never staged in
the image).

## Secrets rule

Plaintext credentials never appear in YAML. `*_ref` fields point at files
under user-persist; `*.sops.yaml` references additionally require the
suffix (validator rejects anything else). Decryption uses the
image-shipped `sops` binary first (`/usr/bin/sops`), then `$SOPS_BIN`
test hook, then `sops` on PATH, then the legacy
`/persist/deploy/tools/bin/sops`, with the fixed operator-placed age key
`<user-persist>/secrets/age-key.txt` (`SOPS_AGE_KEY_FILE`, never an
environment hook); when referenced secrets cannot be decrypted,
generation fails closed on the old generation and the failure is loud
(receipt + notify), never a silent skip.

## Bootstrap (alpha.13 one-time)

alpha.13 itself is deployed ONCE via the alpha.12 path, because the new
updater only exists inside the alpha.13 image:

1. Operator ports values: host.conf/update.conf/maintenance.conf/
   tool-apps.conf/network/admin.pub -> `/persist/user-persist/site.yaml`
   (+ `admin.pub`, secrets already in place). Real values never transit
   chat or PRs; dummy shape is `config/site.yaml.example`.
2. Fetch the alpha.13 host tarball + SHA256SUMS from the Release, verify
   against the pin, and run the alpha.12 tree's `updater/update.sh`
   directly (no site-deploy.sh: the alpha.13 Release carries no tool
   tarballs and the alpha.12 mechanism fail-closes on their absence;
   the shared @containers store already holds the `:1` tool images).
3. Reboot into alpha.13; run the new updater once by hand
   (`updater --config /persist/user-persist/site.yaml`) and confirm a
   no-change converge; then small YAML edits prove path-unit convergence.
4. Later releases flow through the new pull-GitOps loop.

Deletions in alpha.13 (no return path by design): private `deploy.sh`
wrapper, slot-writing apply groups, the seal window, `place-notify-env`,
tool-tarball bundling in the OS Release. The alpha.12 checkout remains the
documented recovery deploy path for this one bootstrap.

## Fetch source (bootstrap wins)

The fetch job is driven by bootstrap data, never by the declaration
it is about to replace: a broken `site.yaml` must never strand the
fetcher. `<user-persist>/fetch.conf` (operator-placed, outside the
snapshot) wins when present; otherwise the `fetch` section of the live
`site.yaml` applies; otherwise the image defaults apply and an empty
repo means "not configured yet" (first boot idles safely). Only data
files cross the channel (`site.yaml`, `admin.pub`, `zfs/datasets.yaml`,
`zfs/snapshot-policy.yaml`, `secrets/*.sops.yaml`); a fetched declaration
is validated before it replaces the live one, and the install is
atomic. Staged `site.yaml` lands `0600`.

## Base image pin

`base_image.release` selects the Release tag. `base_image.sha256` is
an optional independent pin: when set, the downloaded host tarball
must match it in addition to the Release `SHA256SUMS` entry (either
mismatch aborts the deploy).

## Reboot policy

`manual` stages the slot and records a pending-reboot receipt plus a
notify; `immediate` reboots after a successful slot deploy.
`maintenance-window` currently behaves as `manual`: no window reboot
mechanism ships, so the pending reboot is recorded (receipt + notify)
and the operator reboots inside the window by hand.

## Storage and key refs

`storage.mountpoints` are created by the converger (`mkdir -p`) and
guaranteed in fresh slots by the updater. The data refs are fixed
names because the fetch allowlist carries exactly those files:

- `storage.datasets_ref` must be `zfs/datasets.yaml` when set (the
  deprecated `datasets.yaml` root spelling is still accepted for the
  alpha.13 -> alpha.14 transition), consumed
  by `site-services/zfs/datasets-apply` on the host (zfs/ preferred,
  root fallback while either spelling is on disk).
- `storage.snapshot_policy_ref` must be `zfs/snapshot-policy.yaml` when
  set (deprecated `snapshot-policy.yaml` still accepted), consumed by
  `site-services/snapshot/snapshot` (same fallback).
- An empty `storage.pools: []` disables the pool gate (the gate passes
  with no pools): correct for the single-disk QEMU image, never for
  hardware — production always names its pools.
- A referenced file missing on the host fails the converge closed
  (the old generation is kept).
- `system.admin.ssh_key_ref` must be `admin.pub`: the admin key stays
  a data file under user-persist, never inline in YAML.

## Timezone

`system.timezone` is canonical in the generation (spec, revised
2026-12-12: the operator rejected image-update-only TZ — a
declaration-only edit must take effect with no base redeploy). The slot
file stays the direct zoneinfo symlink: v257 `timedated` resolves
`/etc/localtime` with a SINGLE readlink and has no content-match
fallback (proven 2026-12-11: a byte-identical regular file shows
`timedatectl ''`, so a bind-mounted file can never display). Every
boot (early-config) and every converge rewrites the symlink to the
declared zoneinfo through a private top-level btrfs mount
(`subvolid=5`, update.sh's proven pattern): the slot's ro flag is
toggled through that rw view, so `/`'s own mount table is never
touched — there is no rw window on `/` to restore and no
`remount,ro` that the running system can refuse (a remount-based
design was proven unworkable in-guest 2026-12-12: persistent EBUSY
with no attributable holder). The rewrite verifies the flag reads
back `ro=true` plus the link bytes, fail-closed (refused + notify) on
any mismatch; a declared zone with no zoneinfo on the host fails
closed the same way instead of converging green over a stale zone.
Converge then restarts `systemd-timedated` (load-bearing, not
a courtesy: the daemon serves a cached zone until restarted — proven
2026-12-12, when correct link bytes still showed the old zone) and
restarts the declaration timers to re-evaluate their schedules. The base bake (direct
link while the slot is writable) is only the initial value for
diskless boots. QEMU `timedatectl` + `cmp -s /etc/localtime` asserts
prove the generation-driven zone (readlink display + bytes), and the
generation carries the `timezone` record as the source of truth.

## Declared-item consumption matrix

What consumes each declared item (converge renders the generation,
early boot populates `/run` from it, services read `/run` only):

| Declared item | Consumed by |
| --- | --- |
| `system.hostname` | transient hostname at early boot |
| `system.timezone` | generation-canonical symlink (early-config + converge topmount rewrite + flag verify + timedated restart; v257 readlink display, timers re-evaluated) |
| `system.admin` | userdb drop-ins, `/run/dxp4800/keys` for sshd |
| `system.network` | host network files (`/run/systemd/network` via early boot, dhcp `dns` ignored there) + bridge container DNS (see below) |
| `system.zfs_arc_max` | modprobe default |
| `system.zram_size_mb` | zram default |
| `storage.pools` | boot-gate `zfs-pools.conf` |
| `storage.mountpoints` | converger `mkdir -p` + slot skeleton |
| `storage.*_ref` | host appliers, fail-closed when missing |
| `base_image` | slot deploy on release change |
| `healthchecks_ref` | OPTIONAL sops-envelope dead-man heartbeat (`HEALTHCHECKS_URL=` inside `secrets/*.sops.yaml`; pinged on each converge trigger; omit both keys to disable) |
| `reboot_policy` | pending-reboot receipt + notify |
| `fetch` | fetch timer schedule + snapshot source |
| `apps` | quadlets (service, from declaration + validated params), env files (job), image pulls |
| `maintenance` | timers + `site-maintenance.env` readers |
| `notify` | per-channel `notify-gmail.env` / `notify-line.env` + queue config + plugin channel map (each channel holds only its own secrets; no `notify.env`). Enable the `notify-gmail` / `notify-line` plugin apps with pinned digests to deliver; without an enabled plugin the core retains the queue loudly rather than using an env/legacy sender. |
| `prune` | image GC under disk pressure, oldest-unused-first (one-by-one `rmi`, loud on failure) |

> Early declared-network apply (alpha.16): when network files changed,
> converge materializes the declared network and restarts networkd before
> base fetch, pulls and probes because those steps require the declared
> address. This can interrupt existing sessions during a network change;
> schedule such changes deliberately. The failure-path guard restores the
> previous production network from `current` when a later step fails.

### Bridge container DNS (NAS-38 A案)

`system.network.interfaces.*.dns` is the single source of truth for both
the host and the bridge containers. Every bridge-attached (`network:
bridge`) app quadlet renders one `DNS=<ip>` line per declared server, in
interface-name order with duplicates removed — including `dhcp: true`
interfaces that declare `dns` (host-side network files still ignore
`dns` under dhcp). Values are re-validated as IP literals at render
time, so a quadlet `DNS=` line can never carry an injection.

While any bridge app is enabled the declaration is mandatory: a missing
or empty DNS set fails loud (render error or degraded converge naming
the missing declaration) instead of rendering a gateway-pointing
resolv.conf. Changing only the DNS declaration rotates the bridge
apps' unit/container/IP (the derived DNS is folded into the instance
id), so the new generation never collides with the running old one;
host/none/pasta apps are unaffected by DNS changes.

Rollback: generations are content-named, so rolling the declaration back
reuses the older directory by fingerprint — `current`/`last-good` are
re-pointed only after the switch's entry probes succeed (a reused directory
without the relink would silently keep the newer generation); a failed
rollback restores the pre-switch `current`/`last-good` targets. On a
degraded blocked/failed run `last-good` is not advanced. After a base
bless, even a quiet no-change converge advances `last-good` to the
blessed generation, so a later fallback lands on the blessed build, not
its predecessor.

Degradation kinds (2026-12-12 review mapping — what heals unmanned,
what stays loud, what is unproven):

- Declaration broken + generation healthy: converge refuses fail-closed
  (invalid receipt + notify, the swap never happens), so the running
  host keeps serving the healthy generation and the boot gate is
  unaffected (its `generation.json` is valid). The next good
  declaration converges normally. Proven by the unit fail-closed tests
  (schema-invalid declarations leave no generation behind and change
  nothing); no repair surgery is ever needed for this kind.
- `current` broken + `last-good` healthy: early-config and the boot
  gate both resolve `current` then `last-good`, so the boot applies and
  passes on the last-good generation. Proven by the early-config
  fixture (last-good fallback case). A wiped `current` with a broken
  declaration too (shared-broken) has no valid data to heal from and
  stays loud instead (QEMU scenarios 9/9b: fail-closed gate, frozen
  triage, repair surgery).
- UNPROVEN kind (operator judgment required, stated here instead of
  silently scoped out): a schema-valid but semantically wrong
  declaration (e.g. a wrong static network that still parses). It
  converges green, so `last-good` advances onto the polluted generation
  and no automatic path can tell it apart from a good one. Recovery is
  a manual declaration restore (same surgery shape as 9/9b repair).
  This kind has no QEMU proof and is not claimed as unattended.
- Fetch failed + declaration stale (older than running): the boot-time
  fetch could not land the new declaration, so converge ends degraded
  NAMING the fetch failure (fix transport/key and reboot) instead of
  reading as a downgrade attack; the refusal itself stands, and the
  stale declaration is kept, not quarantined. A counted boot that cannot
  heal falls back; retry is the hourly fetch timer plus the next
  converge trigger. Proven by the forward-compat QEMU cell (Phase A)
  and Rust `stale_declaration_after_fetch_failure_*`.

## Devices

Device access is declaration-fixed (contract §2): smart declares the
whole-disk `/dev/disk/by-id/` globs (`ata-*`, `nvme-*`), and the host
collector enumerates them at run time with explicit `--device`
(no `/dev` bulk mount, no site-side device list). At collection time the
SMART collector resolves a bare NVMe controller node (`nvme0`) to its
first namespace (`nvme0n1`) and skips partition aliases (`-partN`,
`pN`), so an `ata-*` glob matching `-partN` aliases never collects
partitions. Zero matched devices is a loud failure (the old cache is
kept, never overwritten empty).

## Key rotation

The path unit watches `admin.pub` as well as `site.yaml`, so replacing
the key file re-renders userdb/keys with no YAML edit; converge then
refreshes the live `/run/dxp4800/keys` copy, so the rotation takes
effect without a reboot. App and notify secret rotation rides on
touching `site.yaml` (the declaration is the only other trigger).

## Run semantics

- `--dry-run` changes nothing: no receipts, no state, no reboot. It
  prints the diff (generated files, base deploy, pulls, stops/starts).
- Converge serializes on `converge.lock` in the state dir; a second
  trigger (path unit, fetch timer, hand run) waits up to 180s, then
  fails loud (never a fake success). The fetcher shares the same lock
  for its install, so converge never reads a half-installed snapshot.
  A run may take up to 15min (`TimeoutStartSec`: first boots legitimately
  fetch + deploy + pull on slow links — the default 90s would kill a
  healthy heal mid-phase); a truly wedged run fails loud through
  `OnFailure` like any other failure.
- Receipts are unique per run (pid-suffixed): same-second runs never
  overwrite each other. Every run leaves one under
  `/persist/dxp4800-converge/receipts/` — including invalid declarations,
  missing/unreadable configs, lock timeouts and prunes that failed.
  The monthly report counts them (ok/failed/invalid/quiet).
- Notify intent (PB-6): every converge that CHANGES something notifies
  (success receipt included — the operator sees what moved); no-change,
  paused and dry-run converges stay silent (nothing to say). The receipt
  `notify` field records arrival, not just wiring: `notify queued
  (durable ack)` (the notification queue accepted and fsynced the notice
  into its spool; `dxp4800-notify-deliver.timer` owns delivery) or
  `notify FAILED ...` (enqueue died before durable acceptance / helper
  missing; there is no legacy notify-send fallback). A bare "notify ..."
  prefix proves nothing — arrival asserts check the value and the notify
  spool.
  A refused start (notably a StartLimit trip, which never runs the
  converger) notifies through `OnFailure=dxp4800-converge-onfailure.service`
  (unit-failed receipt + notify), so refused runs are recorded too.
  A degraded boot (no usable generation: image defaults) is mailed by
  gate-watch as a "degraded boot" story; the monthly report's gate
  summary also counts degraded boots.
- `site.yaml` is placed `0600` by the fetcher; rendered secrets are
  `0600`, other data `0644`.

## Quadlet placement and boot replay

Quadlet `.container` files live in `/run/containers/systemd` (never
`/run/systemd/system`, where systemd would load the `.container` as
a native unit); the podman generator turns them into instance-suffixed
`dxp4800-app-<name>-<instance>.service` units (deterministic 8-hex
instance id from app+contract; the container name is
`dxp4800-app-<name>-<instance>`). The site generator stages the active
generation's quadlets and prunes stale instance links; app enablement is
owned by converge's lifecycle (start/probe/drain) rather than a
`default.target.wants` symlink, and never by `systemctl enable` (which
refuses generated units with "transient or generated"). The systemd
generator runs before `/persist` is mounted and so sees no generation
on a real boot; `early-config` replays the same linking after
`persist.mount` and runs `daemon-reload` (change-gated: reload only
when links changed). Linking alone never starts anything late: after
the reload, early-config explicitly starts every declaration timer and
every boot-want service (`services/*.boot-want`, e.g. smart-collect
with `on_boot`) — otherwise a late-mounted persist would leave the boot
dark. The converger materializes the generation directory without flipping
`current`, replays the unit sync live, starts/probes apps in dependency
order (direct probe to each new container IP before its own DNAT change;
dependency VIPs are committed before dependents start/probe, remaining
apps in one final production DNAT transaction), runs the entry probe
through the committed entry, flips `current`+`last-good` only after entry
probes succeed, then drains old sessions by contract policy and stops old
units (pruning stale links after commit), so a first-converged quadlet
works without a reboot and a crash/probe failure can never boot-replay an
unprobed generation.
