# Site YAML: declarative site truth (alpha.13)

One YAML file is the whole site declaration. The updater converges the host
toward it; nothing else feeds site values.

- Schema: `updater/site_schema.py` (`validate()`; fail-closed, unknown keys
  rejected). Shape example: `config/site.yaml.example` (dummy values only).
- Entry: `updater --config <path>` (only the config location; `--dry-run`
  shows the diff without changes). Manual runs use the same entry as the
  path-unit trigger.
- Drive: systemd `dxp4800-site-converge.path` (PathModified on
  `/persist/user-persist/site.yaml`). No time-based reconverge.
  Start frequency is bounded by StartLimitIntervalSec/Burst; hitting the
  limit is itself reported as "converge flapping".
- Pause: `pause: true` in YAML, or host-local
  `/run/dxp4800-converge.pause`. Both record a `paused` receipt and change
  nothing.
- No-retry: a base release that fails the gate is recorded with the exact
  declaration that produced it; the same declaration is never retried.
- Receipts: every run records what changed and what was refused under
  `/persist/dxp4800-converge/` (readable from the monthly report).

## Migration table (old key -> YAML path)

| Old file | Old key | YAML path | Notes |
| --- | --- | --- | --- |
| host.conf | HOSTNAME | system.hostname | same validation (lower alnum-hyphen, 1–63) |
| host.conf | TZ | system.timezone | Area/Location |
| host.conf | ADMIN_USER | system.admin.user | |
| host/ssh/admin.pub | (file) | system.admin.ssh_key_ref | key file stays a data file under user-persist |
| host.conf | ZFS_ARC_MAX | system.zfs_arc_max | bytes; renders modprobe drop-in |
| host.conf | ZRAM_SIZE_MB | system.zram_size_mb | MiB |
| host.conf | GITHUB_REPO | fetch.repo | |
| host.conf | GITHUB_REF | fetch.ref | |
| host.conf | GITHUB_CLIENT_ID | fetch.client_id | preferred iss |
| host.conf | GITHUB_APP_ID | fetch.app_id | fallback iss |
| host.conf | GITHUB_APP_INSTALLATION_ID | fetch.installation_id | numeric, unchanged |
| update.conf | POOLS | storage.pools | gate config now generated from YAML |
| update.conf | MOUNTPOINT_DIRS | storage.mountpoints | |
| image.pin | IMAGE_VERSION / RELEASE_TAG | base_image.release | digest/SHA stays Release-asset verification, no YAML field |
| image.pin | TARBALL_SHA256 | (mechanism) | fetched SHA256SUMS at deploy time, as before |
| maintenance.conf | SMART_ON_BOOT | maintenance.smart.on_boot | |
| maintenance.conf | SMART_ONCALENDAR | maintenance.smart.on_calendar | |
| maintenance.conf | SMART_WARN_PENDING | maintenance.smart.warn_pending | |
| maintenance.conf | SMART_WARN_REALLOCATED | maintenance.smart.warn_reallocated | |
| maintenance.conf | SMART_WARN_UNCORRECTABLE | maintenance.smart.warn_uncorrectable | |
| maintenance.conf | SCRUB_ONCALENDAR | maintenance.scrub.on_calendar | |
| (borg timer, was fixed daily) | — | maintenance.backup.on_calendar | new declaration (was hardcoded) |
| maintenance.conf | TEMP_ONCALENDAR | maintenance.tempmon.interval | renamed: it is a poll interval, not a calendar |
| maintenance.conf | TEMP_DRIVE_WARN_C | maintenance.tempmon.drive_warn_c | |
| maintenance.conf | TEMP_CPU_WARN_C | maintenance.tempmon.cpu_warn_c | |
| maintenance.conf | FAN_MIN_RPM | maintenance.fan_min_rpm | |
| tool-apps.conf | TOOL_SMART_ENABLED | apps[name=smart].enabled | |
| tool-apps.conf | TOOL_ISCSI_ENABLED | apps[name=iscsi].enabled | |
| tool-apps.conf | TOOL_BORG_ENABLED | apps[name=borg].enabled | |
| host/network/*.network | Match/Address/Gateway/DNS | system.network.interfaces | generated .network; image default stays fallback |
| host/modprobe/99-site-zfs.conf | options zfs zfs_arc_max | system.zfs_arc_max | generated drop-in; file deleted |
| host/zram example | ZRAM_SIZE_MB | system.zram_size_mb | |

## App config contract (Quadlet rendering)

`apps[].config` is a flat string map. Structural keys render into the
generated Quadlet; every other key becomes an `Environment=` line:

| config key | renders as | example |
| --- | --- | --- |
| `publish` (space-separated) | `PublishPort=` lines | `445:445 139:139` |
| `volume` (space-separated) | `Volume=` lines | `/mnt/tank/share:/mnt/share:z` |
| `requires_mounts_for` | `RequiresMountsFor=` | `/mnt/tank/share` |
| `container_name` | `ContainerName=` (default: app name) | `samba` |
| `user` | `User=` (omitted when empty) | `iscsi` |
| `exec` | `Exec=` (default per app) | `/posix ...` |
| other | `Environment=KEY=value` | site flags |

App-specific required keys (fail-closed when the app is enabled):

- samba: `smb_workgroup smb_server_string smb_share_path smb_share_users
  smb_tm_path smb_tm_user smb_tm_max_size` (render `samba/smb.conf` from
  `site-services/samba/smb.conf.tmpl`; leftover `@SMB_*@` aborts).
- iscsi/samba auto-mounts are appended when absent: iscsi
  `/usr/libexec/dxp4800/iscsi-apply:/apply.sh:ro`, samba
  `/run/dxp4800/samba/smb.conf:/etc/samba/smb.conf:ro`.

`*.app.yaml` (Public, canonical) stays the source of the app's nature
(smoke proof, privileges, scan waivers); site YAML holds use/version/
enablement. Disabled apps converge to **stop** (units stopped+disabled);
image unloading is capacity GC only (`prune` threshold).

## @persist layout (two regions + runtime state)

```text
@persist (/persist)
├── user-persist/               # operator + GitOps managed; ONLY backup target
│   ├── site.yaml               # the declaration (this schema)
│   ├── admin.pub               # admin public key (data file)
│   ├── datasets.yaml           # optional (storage.datasets_ref)
│   ├── snapshot-policy.yaml    # optional (storage.snapshot_policy_ref)
│   └── secrets/
│       ├── github-app.key      # GitHub App private key, 0600 (operator-placed)
│       ├── age-key.txt         # sops age identity, 0600 (operator-placed)
│       └── *.sops.yaml        # encrypted secrets (git-tracked in private repo)
├── system-persist/             # GENERATED from YAML (derivative; re-creatable)
│   ├── <gen>/                  # network/, hostname, userdb/, gate/, ...
│   ├── current -> <gen>        # atomically switched on successful generate
│   └── last-good -> <gen>      # previous good generation (fallback)
├── dxp4800-converge/           # receipts, rejected-base.json, declaration-sha
├── dxp4800-smart/              # SMART cache/state (moved off the ro root; §9)
├── dxp4800-notify/             # outbox, gate cursor, zed spool (unchanged paths)
├── dxp4800-boot-gate.jsonl    # boot gate log (unchanged)
└── deploy/tools/bin/sops      # operator-provisioned sops binary (unchanged contract)
```

system-persist is a pure derivative: if lost, the converger regenerates it
from user-persist. Generation failures keep the old generation
(last-known-good); boots without a usable generation run on image defaults
and record the degradation in the gate log + notify.

## Secrets rule

Plaintext credentials never appear in YAML. `*_ref` fields point at files
under user-persist; `*.sops.yaml` references additionally require the
suffix (validator rejects anything else). Decryption uses the
operator-provisioned `sops` binary (`command -v sops`, else
`/persist/deploy/tools/bin/sops`, else `$SOPS_BIN` test hook); when
referenced secrets cannot be decrypted, generation fails closed on the old
generation and the failure is loud (receipt + notify), never a silent skip.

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
