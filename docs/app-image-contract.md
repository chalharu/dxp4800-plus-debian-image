# App image contract (alpha.13, canonical)

This document is the canonical boundary between **app images** (built in
`tools/tool-images/`, published to GHCR) and the **site declaration**
(`site.yaml` `apps[]`). The特権 and changeable-item boundary is frozen
here in alpha.13; alpha.14 may only add new apps (e.g. notification
channels) and wider structured output — never widen privilege or
site-mutable surface without a contract revision.

## 1. Execution models

Three models, declared per app in `dxp4800-<name>.app.yaml` (`model:`):

- `job` — run-to-completion oneshot. No listener, no ports.
  Triggered by a systemd timer + static oneshot service in the image,
  parameterized by a generated `.env` (never by Quadlet).
  Examples: `smart` (SMART collection), `borg` (backup client).
  `healthcheck: none` is explicit (liveness = timer/service state).
- `service` — long-running daemon holding a Quadlet unit.
  Declares its listen surface (`ports:`) and probe (`healthcheck:`).
  Examples: `iscsi` (kernel LIO, host network, no published ports),
  `samba` (standalone SMB member, host network for SMB + discovery; no
  `PublishPort=`) (MIT Kerberos KDC, host network for port 88 —
  LEGACY, deprecated), `ldap` (directory, host network for 389/636;
  loopback by default, LAN when declared), `heimdal` (KDC, host
  network for port 88), `lego` (ACME issuer, host network outbound
  only, no listener).

- `plugin` — short-lived notification channel sender invoked by the
  queue core (not a timer/quadlet), e.g. `notify-gmail`/`notify-line`.
  Declares `plugin.channel`, its own secret file/uid, non-root runtime
  and `capabilities_max: []`; the core runs the pinned image read-only,
  cap-drop ALL, with only that channel's secret file mounted read-only
  and no credential environment overrides. The image smoke is
  `--version` (`SMOKE-OK notify-<channel>`), HEALTHCHECK NONE.

A `job` MUST NOT gain ports or a listener; a `service` MUST declare
every listen port and a genuine probe (or `none` with a reason when the
kernel, not the process, is the data plane — iscsi documents this —
or when every observable is authenticated (Kerberos/SMB/LDAP) or
file-based (lego issuance state) so a TCP/pid probe would assert
nothing — samba, ldap, heimdal, lego and discovery document this, and prove
the stack with build-time `--smoke` runs (throwaway realm + kinit + a
Kerberos-only SMB session / keytab read-back; lego proves version +
SAN + P-384 + ARI + token shape offline).

## 2. Declaration (`*.app.yaml`) — what the app side owns

Each `tools/tool-images/dxp4800-<name>.app.yaml` declares:

| Key | Meaning |
| --- | --- |
| `app` / `version` / `image` / `containerfile` / `base_pin` | identity (GHCR ref `<upstream>-p<patch>`) |
| `model` | `job`, `service`, or `plugin` |
| `user` | numeric uid the image runs as (`USER <uid>` in the Containerfile, verified by CI; non-root except where the app’s own model requires root inside the container — the Samba member’s smbd switches users and exits 1 as non-root even with SETUID/SETGID) |
| `capabilities_max` | closed upper bound; the runtime grants a subset, never more; `ALL` forbidden |
| `network` | `{ allow: [...], default: ... }` — fixed set (e.g. smart `[none]`, borg `[host]`, ldap/heimdal/samba `[host, bridge]` default `bridge`, iscsi `[host]`; discovery host network); the site does NOT choose |
| `devices` | `{ patterns: [...] }` — fixed host-enumerated globs (smart by-id); the site does NOT list devices |
| `volumes` | fixed mount templates with `{{param}}` holes (paths come from site params, never raw volume strings) |
| `ports` | (service only) fixed `PublishPort=` lines; empty for host-network services (samba/ldap/heimdal: documented in `privileges`). An entry port may carry an `sni` map (`hostnames_param`, `client_ip`, optional `wildcard`) for NAS-62 L4 passthrough; `scope` admits `wan` for SNI reach |
| `params` | changeable parameters (see §3) — the ONLY site-overridable surface |
| `healthcheck` | `none` (job) or exec probe (service) |
| `containers` | (SNI proxy contract only) pod member enumeration `[{name, image}]` (HAProxy official image + netns-shared divert sidecar; sidecar generated only with a transparent backend) |
| `smoke` | `{ run, expect }` harmless in-image probe + optional `smoke_caps`; CI executes it on build AND on the reloaded tarball |
| `privileges` / `scan_waivers` | grants with reasons; `scan_waivers` covers image CVEs rendered by the app-images workflow. Config misconfigurations use the path-scoped `/.trivyignore.yaml` (referenced by `trivy.yaml`), never a repo-wide plain ignore. |

Fixed means fixed: network, devices, capabilities, user, volumes,
ports and exec entrypoints version with the app (declaration + image),
not with the site. A site that needs a different network mode or an
extra capability needs a new app revision — not a YAML override.

## 3. Changeable parameters (`params`)

Each entry:

```yaml
params:
  - name: share_path
    type: string
    default: /mnt/share
    pattern: "^/mnt/[A-Za-z0-9_.-]+$"
    description: "guest-visible share root (host path comes from public_host_path)"
```

Fields: `name` (snake_case), `type` (`string`|`integer`|`boolean`|
`string-list`), `default`, plus ONE bound: `enum:` (allowed values),
`pattern:` (anchored regex), or `min:`/`max:` (integers). `secret: true`
marks a param that MUST arrive via `secrets_ref`, never as plaintext.

The site overrides ONLY declared params, within bounds. Anything else
— unknown key, out-of-range value, a `..` path component
(`/mnt/../etc` passes the `^/mnt/` pattern, so it is refused
structurally for EVERY string param), plaintext that looks like a secret
(private-key header, `ghp_`/`github_pat_`, long high-entropy token,
`password=`-style) — fails closed at validation (nothing changes,
receipt + notify).

## 4. Site YAML side (`apps[]`)

```yaml
apps:
  - name: smart
    image: ghcr.io/chalharu/dxp4800-smart@sha256:<64hex>
    enabled: true
    params: {}            # only declared params, within bounds
    secrets_ref: secrets/smart.sops.yaml   # only when the declaration needs secrets
```

The image REPO is declaration-fixed: `apps[].image` must be
`<declaration image ref minus tag>@sha256:<digest>` (today
`ghcr.io/chalharu/dxp4800-<name>` for all apps). The site changes
ONLY the digest; a swapped repo — even another dxp4800 image — is
rejected, so an arbitrary image can never ride the declaration-fixed
caps/devices. A declaration may additionally pin `enableable: false`
(the validator refuses `enabled: true` for it); no such stub remains —
every declaration names a built image.

The digest pin guarantees only "these are the intended image bytes".
Contract authenticity (that the image was built from the reviewed Public
contract and workflow) relies on CI and code review; a compromise of GHCR
or CI is a premise collapse (P7 in `docs/alpha16.md`) and is documented as
an accepted boundary. Signature verification (e.g. cosign) is a future
decision, not an alpha.16 claim.

Forbidden in `apps[]` (rejected with a migration hint):
`network`, `devices`, `capabilities` (now declaration-fixed) and the
old `config` structural keys (`volume`, `exec`, `user`, `publish`,
`container_name`, `requires_mounts_for`). Real host paths enter as
param VALUES (e.g. `public_host_path: /mnt/tank/share`), never as raw
`Volume=` strings — the generator renders `Volume=` from the
declaration template + the validated path.

`secrets_ref` binding (alpha.14 decision — NOT restricted per app):
any app may reference any `secrets/*.sops.yaml`; the validator enforces
only shape (`secrets/` top level, `.sops.yaml` suffix, no `..`) and the
fetch allowlist delivers only those files. Rationale: the envelope
content is opaque to validation either way (sops-encrypted), so a
per-app filename binding would stop only operator typos, not a hostile
snapshot — while a shared envelope (one file referenced by two apps)
stays expressible. The boundary is the fetch allowlist + shape, NOT a decrypt failure:
pointing at a different existing envelope decrypts successfully (same
age key) and injects THAT envelope's plaintext into this app's env
file — a wrong reference does not fail closed when the target exists.
Typo resistance therefore comes from the `<app>.sops.yaml` naming
convention (review-visible) plus treating cross-app references as
operator error in review, not from the decryptor.

Per-app params (alpha.13):

- `smart` (job): NO site params (devices, network, caps are fixed;
  thresholds live under `maintenance.disk`, not in `apps[]`).
- `iscsi` (service): NO site params (zvol path, user, exec, network
  are fixed by contract; IQN/ACL/CHAP arrive via `secrets_ref`).
- `borg` (job): `source_dirs` (string-list, each `^/mnt/[A-Za-z0-9_./-]+$`,
  default `[/mnt/tank/backup-src /mnt/tank/containers-data]`).
- `samba` (service): `realm` / `domain` / `server_fqdn` (must match
  the KDC), `suffix` (LDAP base, must match ldap/heimdal), `ca_host_dir`
  (read-only published LDAP CA/chain; concatenated at startup with the
  system ca-certificates bundle for the ldaps reader bind), `ntlm_auth`
  (`disabled`|`ntlmv2-only`), `state_host_path` (passdb/tdbsam state),
  `keytab_host_dir` (shared with the KDC app), `public_host_path` /
  `public_guest_path` / `public_group` (the Public share; the LDAP
  posixGroup named here, rendered as `@<group>`), `private_host_path` /
  `private_guest_path`: `private_host_path` is only the volume host
  source (never used as a container path), while `private_guest_path` is
  the in-container Private base where the entrypoint creates per-user
  `%U` dirs (enforced 0700), `tm_host_path` + `tm_guest_path` + `tm_user`
  (must exist in LDAP ou=people) and `tm_max_size` (pattern
  `^[0-9]+[GMKT]$`, the TimeMachine share), `ldap_sync_interval`
  (integer 10..3600s, LDAP->Unix/passdb period; startup sync is the
  first iteration and fails closed; a failed periodic iteration is
  isolated in a subshell — warn loud, keep serving, retry next period).
  Guest paths, the SMB listen surface, the user and the share template
  are fixed. Identity arrives from LDAP at runtime via the read-only
  `samba-reader` bind (`LDAP_READ_PASS` only in the filtered
  `samba.env`, never the admin password); the decrypted file is mounted
  read-only (dashed usernames cannot be exported by `EnvironmentFile`).
  Samba validates LDAP names/ids before use: `uid`/group `cn` are safe
  names, `uidNumber`/`gidNumber` are numeric at least 3000, duplicate
  uid/cn/gid fail loud; the person's `gidNumber` is the Unix primary
  group and `Private/%U` is owned `uidNumber:gidNumber`. A person whose
  `sambaAcctFlags` contains `D` is disabled (Unix login and passdb
  entry removed, SMB denied, Private data kept); re-enabling restores
  them. Deletion sweeps Unix+passdb and also keeps Private data.
  Startup writes the generated `smb.conf` and state subdirectories
  (`private`/`lock`/`cache`/`ncalrpc`) before the first LDAP/passdb
  reconciliation, so an empty `state_host_path` initializes
  `private/passdb.tdb` + `secrets.tdb`; `smbpasswd`/`pdbedit` failures
  fail closed and log the tool's stderr (never swallowed).
  `state_host_path` (realm DB + master-key stash), `keytab_host_dir`
  (shared with Samba). The same account secrets file feeds principals;
  keytab export is local. New deployments use `heimdal`.
- `ldap` (service): `realm`, `suffix` (the directory root, must match
  `heimdal`/`samba`), `server_fqdn` (TLS identity + ldaps bind name),
  `state_host_path` (DB + generated config + TLS + slapcat backups),
  `ca_host_dir` (published CA/chain; site root or LE intermediate
  chain), `heimdal_state_host_path`
  (read-only; the KDC master key seals the smbk5pwd keys; if it is
  missing/unreadable LDAP still starts and binds but password changes
  fail closed with a constraint violation until the key is readable and
  LDAP restarts). Runs as the
  dedicated uid 1734 with only `NET_BIND_SERVICE`. `LDAP_ADMIN_PASS`
  (rootdn) + `LDAP_READ_PASS` (read-only samba-reader seed) arrive via
  `secrets_ref` (filtered `ldap.env` gets both); identity entries
  themselves are operator data added with ldapadd (never from secrets).
  The reader (`cn=samba-reader,ou=services`) reads posix/group metadata
  attrs only (uid, uidNumber, gidNumber, cn, memberUid, objectClass,
  krb5PrincipalName, sambaAcctFlags); `krb5Key`/`sambaNTPassword`/
  `userPassword` are admin-only (general users cannot read them either;
  userPassword is auth-only with self write-only for Password Modify,
  smoke-proven).
- `heimdal` (service): `realm`, `suffix` (must match `ldap`),
  `server_fqdn` (cifs/host SPNs + ldaps bind name), `state_host_path`
  (master key + generated profiles + bind secret + logs),
  `keytab_host_dir` (writes `nas.keytab` for Samba), `ca_host_dir`
  (read-only published CA/chain; concatenated at startup with the
  system ca-certificates bundle for the ldaps bind). Runs as the
  dedicated uid 1735 with only
  `NET_BIND_SERVICE` (supplementary group 1734 for the 0640 master
  key). kadmind (749) and kpasswdd (464) are never started. Passwords
  flow exclusively through LDAP (`ldappasswd` by operator/person +
  smbk5pwd + kinit proof); this app never writes user passwords and
  never creates persons/groups — it ensures only the cifs/host service
  principals, warns loud about krb-missing LDAP entries (no heal), and
  re-keys the service principals for keytab export. `LDAP_ADMIN_PASS`
  only arrives via `secrets_ref` (filtered `heimdal.env`). Generation
  validates the required keys after filtering per app (ldap = ADMIN +
  READ, heimdal = ADMIN, samba = READ; failure loud) and checks that any
  shared credential rendered for multiple apps agrees (mismatched
  envelopes fail loud).

## 5. Generation (Quadlet / oneshot env)

The converger renders ONLY from declaration + validated site params:

- service: `quadlets/dxp4800-app-<name>-<instance>.container` — the
  instance id is sha256(app+contract) so old/new generations have
  distinct unit/container names and container IPs; `ContainerName=`
  `dxp4800-app-<name>-<instance>`, `Network=` from declaration default
  (distinct IP per image+instance for bridge apps), `AddCapability=` =
  declaration max subset, `User=` = declaration user name, `AddDevice=`
  = declaration patterns (jobs enumerate at run time; services use
  none), `Volume=` single-pass from template + params (host root/symlink
  /proc escapes rejected), `PublishPort=` from declaration, `Exec=`
  from declaration, `EnvironmentFile=` only from a contract-declared
  absolute normal path when `secrets_ref` is set (newline/traversal
  rejected), `Environment=` = validated string params only.
- plugin: no quadlet/timer; `notify/channels.json` maps the channel to
  its digest-pinned image, non-root uid and own secrets file, and each
  enabled plugin contributes its own `secret-owners.json` entry. The
  generated `secrets/notify-gmail.env` / `notify-line.env` are split so
  no file carries both channels' credentials.
- job: `services/<svc>.env` — `IMAGE`, `NETWORK`/`DEV_GLOBS`/`CAPS`
  from the declaration, thresholds from `maintenance.*`, `STATE_DIR`
  fixed, plus validated params.
- samba additionally renders `samba/dxp4800-shares.conf` from the
  template with the validated share params (leftover placeholder =
  fail-closed); the member `smb.conf` is written by the image
  entrypoint and includes that file. The KDC app has no rendered
  shares; it exports `nas.keytab` into the declared keytab directory.

## 6. CI enforcement

- Declaration↔image consistency: the app-images workflow asserts the
  built image `USER` equals the declaration `user`, the smoke probe
  passes (with `smoke_caps` when declared), and the healthcheck
  metadata survived the build (docker format). samba’s smoke is the
  destructive `--smoke` against a throwaway LDAP + Heimdal pod: provision
  the directory and realm, prove kinit, a Kerberos-only SMB session,
  NTLM refusal, guest refusal, Private/%U isolation and a fruit
  keytab read-back; ldap’s smoke proves ldappasswd sync + negatives +
  ldaps + slapcat; heimdal’s smoke proves rotation + drift + keytab.
  Trivy scans the saved tarball before it is pushed, with the
  declarations’ image-CVE waivers; config waivers are the path-scoped
  YAML file, not `scan_waivers`.
- Example in-range: the static gate validates
  `config/site.yaml.example` `apps[].params` against the declarations
  (unknown key / out-of-range / secret-like = FAIL).
- Negative tests (`rust/dxp4800-site/tests/app_contract.rs`): `volume: /:/host:rw`
  equivalent (raw `Volume=` string), capabilities over max, devices
  glob bypass (`"*"` alone, `/dev/../etc/passwd`), unknown param key,
  plaintext secret, `..` path traversal (borg `source_dirs`, samba
  host/guest paths), image repo swap (foreign repo under a fixed
  declaration), stub enablement (a declaration pinning
  `enableable: false` refuses `enabled: true`) — each MUST be rejected.

## 7. Naming, distribution, logs, metadata

- Naming: the image repo is `ghcr.io/chalharu/dxp4800-<app>` for every
  app (built or stub); tags are `<upstream>-p<patch>` for
  built images (`smart 7.4-p0`, `iscsi 2.1.53-p0`, `borg 1.4.0-p0`,
  `samba 4.25.4-p2`, `ldap 2.6.16-p0`,
  `heimdal 7.8-p1`, `lego 5.10.3-p1`, `versitygw 1.12.0-p0`;
  each tracks its upstream release). A rename needs a declaration
  change (which the schema gate pins), never a site edit.
- Distribution: built images publish to public GHCR via the
  app-images workflow (tag + digest; the site pins the digest). samba
  is a normal built image (Debian forky base, `base-forky.pin`); there
  are no mirrored images anymore, so the old mirror job is gone.
- Logs: every converge decision lands in
  `/persist/dxp4800-converge/receipts/` (ok / failed / invalid /
  paused / quiet no-change / unit-failed). The monthly report
  aggregates them; the boot-gate log (`dxp4800-boot-gate.jsonl`)
  records applied/degraded boots for gate-watch.
- Metadata: `generation.json` carries `yaml_sha`, `fingerprint`
  (content hash — generations are NOT Git SHAs, so hand-placed and
  bootstrap declarations compare equal by content) and `source_sha`
  (the fetch commit SHA when the declaration arrived via pull-GitOps).
  Rollbacks reuse the old generation directory by fingerprint, with
  `current`/`last-good` ALWAYS re-pointed (a reused directory without
  the relink would silently keep the newer generation).

## 8. NAS-62 SNI passthrough (443)

`entry.ports[]` may carry `sni: {hostnames_param, client_ip[, wildcard]}`
on tcp/443 with `scope: lan|wan`. Hostnames and reach values resolve from
site params (`hostnames_param` names a declared string or string-list
param; `wildcard: true` also serves `*.<fqdn>`); `client_ip`
(`transparent|proxy`) is contract self-declaration and the site cannot
override it (`client_ip`/`sni_client_ip` params are refused). Convergence
aggregates effective apps into per-instance `haproxy/haproxy-<inst>.cfg`
(inspect-delay, exact `-m str` plus wildcard `-m end` SNI ACLs OR'd per
route with a `from_lan` conjunction for `lan` routes, per-generation-IP
backends, `send-proxy-v2` only for `proxy` backends, `usesrc clientip`
plus `check-source` for `transparent` backends, default deny for
unknown/missing SNI and WAN->lan-only), host mark rules + ingress DNAT
(`nftables/dxp4800-sni.nft`), the proxy VIP (`10.89.0.43`) and the 443
coexistence table (`entry/sni-443.json` with `proxy_instance`/`proxy_ip`,
notified on change; `wan` reach is an explicit notice). Duplicates,
transparent without proxy, empty proxy tables and range exhaustion fail
loud. The proxy is a blue/green pod per generation (HAProxy official
image digest-pinned + netns-shared divert sidecar built as
`dxp4800-sni-divert`; sidecar only with a transparent backend) with
per-instance IPs resolved like app slots; the sni DNAT flips to the new
proxy at commit while the old pod drains. Drain counts via the old
proxy's host stats socket (`drain.detect: haproxy-stats`, per-server
rows, never the backend container); no loopback 443 bypass exists. If
the proxy cannot start (images unpublished), the switch rolls back with
the old tables live and 443 keeps serving: proxy activation is
fail-closed, never a dark cutover.
