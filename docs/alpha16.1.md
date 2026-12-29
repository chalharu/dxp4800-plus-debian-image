# Alpha.16.1 — field-acceptance fixes (2026-12-24, third round)

Scope: the four field failures from the 2026-12-24 real-machine acceptance
(alpha.16 + private PR #49, fallback to alpha.15.6), the second/third-round
transition/QEMU/fetch-terminal items, and NAS-20 (operator-approved as a
pure bugfix: dpkg timer mask + persistent LDAPS trust bundles). Downgrade
rejection is kept; each item gains an explicit transition path. Out of scope
for this PR: NAS-19, NAS-8, the 9b split, and dispatch narrowing (next
release).

## 1. Declaration forward compatibility (HIGH)

Problem: the old 15.6 fetch rejects a new declaration on an unknown key
(`healthchecks_url`, confirmed on the real machine), and a new Base booting
on the old declaration hits the release-downgrade refusal. A simultaneous
merge never transitions — and the old Base cannot be fixed retroactively.

Fix (design, not a waiver): the transition is new-Base-first, not
old-slot-first. The old slot is never asked to understand the new
declaration.

1. On the running old slot, deploy the new 16.1 tarball to the inactive
   slot (`update.sh --slot auto`, tarball + SHA256SUMS only — the deploy
   needs no new declaration). Do NOT fetch on the old slot: its fetch
   predates the bootstrap rule and rejects the new declaration.
2. Reboot. The new Base boots on the OLD cached declaration. Its
   boot-time fetch (16.1 code, runs BEFORE converge via `After=`/`Wants=`
   on `dxp4800-site-converge.service`) stages the new declaration: fetch
   keeps the bootstrap-subset rule (`schema_version`/`base_image`/`fetch`)
   and preserves unknown keys verbatim; a real plaintext
   `healthchecks_url` is a bootstrap error, the placeholder warns, and
   `healthchecks_ref` stages forward.
3. Boot 1 ends degraded at the gate (stale declaration + fetch failed, or
   stale + fetch ok): the slot is NOT blessed, and the gate schedules the
   production autoreboot (60s grace, counted tries burn, then fallback to
   the old slot). Two operator options, both closed:
   - Triage (keeps the new slot): SSH in within the grace period with the
     OLD generation's credentials (early-config applied it — the new
     declaration never converged), `systemctl stop dxp4800-autoreboot`,
     fix the fetch transport/key, re-run fetch + converge live, then
     reboot into the healed declaration. The stop is sticky for the
     rest of this boot (alpha.16.11 field fix): the TERM trap records
     `/run/dxp4800/no-autoreboot`, so a later gate failure in the same
     boot cannot re-arm the reboot from under triage — the same
     per-boot flag the adoption hold uses. To suppress before the unit
     ever starts (stopping an inactive unit is a no-op), create the
     flag directly: `mkdir -p /run/dxp4800 && touch
     /run/dxp4800/no-autoreboot`.
   - Let it fall back, then reselect the new slot after fixing fetch
     off-box (`bootctl set-...` / loader menu on next maintenance).
   Either way the window is explicit — the old text implied a reboot was
   enough, which burned tries and fell back.
4. Adoption case: once the new declaration is live and datasets are held,
   the gate FAILS (no bless) but HOLDS the machine up instead of
   rebooting: `/run/dxp4800/no-autoreboot` suppresses the autoreboot for
   this boot only (unit `ConditionPathExists`), the FAIL marker and the
   gate event record `auto_reboot_scheduled=false`. Review the persisted
   `datasets-plan.json`, generate the template
   (`dxp4800-site-converge --print-adoption-plan`), review it, place the
   approval, re-run converge in place, then reboot once more — the gate
   passes and blesses. The plan digest is bound to the new code, so it can
   only be produced on the new Base. Adoption holds never self-heal by
   rebooting (every reboot just burns a try and destroys the review
   window); every other failure kind keeps the fallback.
5. Boot N (healed): fetch runs, converge succeeds (pool import, adoption,
   mounts), the gate blesses and the counter clears.

Fallback safety: if the boot-time fetch FAILS (network/key/repo), converge
still runs on the stale declaration and ends degraded NAMING the fetch
failure (item 6) instead of reading as a downgrade attack; a counted boot
that cannot heal falls back instead of retry-looping inside the boot.

Acceptance: the `qemu-forward-compat` cell (three boots, production gate
defaults) proves the stale-degraded terminal, the adoption-hold window
with zero scheduled reboots, and the unattended heal-to-bless. See the
proof-scope matrix below for what is proven where.

## 2. Boot-time pool import (HIGH)

Problem: alpha.16 booted with `tank` unimported; `datasets-apply` failed
with `no such pool` while a manual `zpool import` showed ONLINE. The
follow-up shape (imported but unmounted) passed the old `zpool list` check
and left bare mountpoints to the gate.

Fix: `converge_datasets` ensures the declared pool (`pool:` in
`zfs/datasets.yaml`) is imported AND mounted before any plan/read via
`ensure_pool_imported_and_mounted`: import when missing
(`zpool import -o cachefile=none <pool>`), then ALWAYS `zfs mount -a`
(never trusted from the `zpool list` hit alone). Import or mount failure
ends loud degraded (named pool, manual `zpool import <pool>` pointer),
never silent success. The boot gate keeps its independent
dataset/mountpoint verification.

Acceptance: the `qemu-forward-compat` cell boots with the pool exported
and reaches imported-mounted-converged unattended (boots 2 and 3), plus an
in-place imported-but-unmounted → remounted read-back; a broken pool ends
degraded with the pool named (Rust:
`unimported_pool_is_imported_and_mounted`,
`imported_pool_is_still_mounted_not_trusted`,
`mount_failure_is_loud_even_when_imported`,
`import_failure_is_loud_and_names_the_pool`).

## 3. Existing-dataset adoption (HIGH)

Problem: pre-existing datasets were held and apps refused to start, with no
closed operator path to approve the adoption — and the old procedure text
("place the approval, reboot") raced the boot gate: the held boot
rebooted after 60s, burned counted tries, and fell back before any
approval could land.

Fix (procedure + mechanism + batch path, double key kept):

1. Run converge once; it persists `datasets-plan.json` (digest-bound) and
   holds adoption items loudly. Holds are visible in
   `datasets-held.json` and the receipts.
2. Generate the batch template (reviews every held adoption at once):
   `dxp4800-site-converge --print-adoption-plan` (reads the last persisted
   plan, emits `declaration_sha`, `plan_digest`, `adopt=[...]`,
   `approve_destructive=[...]` for destructive adoptions).
3. Review the template (each dataset, its target changes, GUID). The gate
   holds the machine up while holds are pending (no reboot, no bless, no
   fallback — item 1 step 4), so the review window is real: it does not
   depend on beating a 60s grace period and it survives counted boots.
4. Place the template at the approval path
   (`<state-dir>/datasets-approval.json`), run converge again (in place —
   no reboot needed for the apply itself). The approval is one-shot and
   digest-bound: any declaration or plan change invalidates it, and
   destructive adoptions require BOTH `adopt` and `approve_destructive`
   entries.
5. Reboot once more so the boot gate sees the healed converge and blesses.

Acceptance: provenance-less datasets converge to success after the
documented steps with no per-dataset hand edits (Rust:
`adoption_template_batches_all_held_adoptions_with_double_key`; QEMU cell
boots 2–3 prove the hold window, the in-place heal, and the bless with
real zfs/zpool).

## 4. Healthchecks via sops (MEDIUM)

Problem: `healthchecks_url` was a mandatory plaintext key (transitional
all-zero placeholder); the ping URL is key-equivalent and must not be
plaintext (2026-12-10 decision).

Fix:

- New optional top-level `healthchecks_ref: secrets/*.sops.yaml`. The
  envelope carries `HEALTHCHECKS_URL=<url>`; generation writes
  `deadman/healthchecks-url` mode 0600. Omission (or the deprecated
  all-zero placeholder) disables the heartbeat with no file; the converge
  wrapper already skips the ping when the file is absent.
- Plaintext is abolished: any other `healthchecks_url` value fails loudly
  in full validation, bootstrap, and generation, pointing at
  `healthchecks_ref`. The URL value is never logged (errors name only the
  host shape, never the path carrying the ping UUID).

Acceptance: the heartbeat resolves from the sops reference, and re-adding a
plaintext key fails loudly (Rust: `plaintext_healthchecks_url_is_rejected_loudly`,
`healthchecks_ref_is_accepted_and_validated`,
`deadman_resolves_from_sops_ref_and_rejects_plaintext`).

Operator migration: create `secrets/healthchecks.sops.yaml` with
`HEALTHCHECKS_URL=<real-url>`, set `healthchecks_ref`, delete the
`healthchecks_url` line (or keep the placeholder only until the envelope
lands), converge, verify the ping.

## 5. NAS-20: timer mask + persistent trust bundles

Operator-approved as a pure bugfix: `dpkg-db-backup.timer` never fires,
and the LDAPS client bundles are `STATE_DIR`-anchored.

- `dpkg-db-backup.timer` never fires on the appliance: the unit file is
  masked (`etc/systemd/system/dpkg-db-backup.timer -> /dev/null`, so even
  manual starts fail) and `etc/systemd/system-preset/10-dxp4800-timers.preset`
  carries `disable dpkg-db-backup.timer`, dropping the vendor enablement at
  `preset-all` time, and `postinst` deletes the vendor enablement
  symlink(s) outright so phase ordering cannot matter. The built tree
  therefore carries no enablement and the timer stays a probe-safe
  `distro-target` (the finalize gate proves the absence; classification
  and converge tables are unchanged).
- Heimdal (KDC bind) and Samba (reader bind) verify LDAPS against a
  `STATE_DIR`-anchored `ldap-trust-bundle.pem` installed atomically
  (unpredictable O_EXCL `mktemp` staging + chmod + rename), instead of a
  predictable `.tmp.$$` name a pre-planted symlink could interpose or a
  per-start mktemp file that leaks one file per restart. Same bytes
  (published CA + system bundle), same `TLS_REQCERT demand`, stable path,
  no `/tmp` accumulation across restarts. No fsync before rename, by
  decision: the bundle regenerates from the CA sources on every start, so
  a power cut between write and rename at worst leaves the previous good
  bundle in place (still valid unless the CA itself rotated, which the
  next start rebuilds) — only the atomicity of the switch is required,
  which rename(2) gives. Smoke assertions pin the stable path, the
  symlink-plant rejection, and the no-leftover staging; the negative
  chain-only tests regenerate the good bundle afterwards instead of
  deleting it.

## 6. Fetch-failure terminal (second round, MEDIUM)

Design (closed, no silent success):

- The `site-fetch` entry records its per-boot outcome at
  `/run/dxp4800/site-fetch-failed` (removed on success; `/run` is tmpfs so
  the signal never survives a reboot). The marker writes are LOUD: an
  unwritable marker directory fails the unit with a named error on BOTH
  outcomes (a missing marker would otherwise misread a failed fetch as
  clean — classic downgrade wording plus quarantine of the victim).
- Converge on a stale (older-than-running) declaration after a failed fetch
  ends degraded naming the transport (`boot-time fetch failed … fix fetch
  transport/key and reboot — release downgrade still refused`) and does NOT
  quarantine the victim declaration (it is stale, not invalid). The skip
  is structurally scoped: a downgrade short-circuits full validation, so
  the stale refusal is always the whole story when this branch is
  reached — any other invalidity fails through the normal path and
  quarantines as usual (the `stale_only` predicate pins the invariant).
- Converge on a stale declaration after a SUCCESSFUL fetch keeps the
  classic downgrade refusal (the operator has not published the new
  declaration yet) and quarantines as before.
- Retry is the fetch timer (hourly) plus the next converge trigger; a
  counted boot that cannot heal falls back instead of retry-looping inside
  the boot.

Acceptance: Rust `stale_declaration_after_fetch_failure_names_fetch_and_skips_quarantine`
(structural scoping pinned by
`stale_skip_covers_only_the_stale_refusal_not_other_invalidity`) plus the
static-gate fetch-wrapper cells (marker write/clear failures end loud)
plus QEMU cell boot 1 (failed fetch + stale declaration → degraded receipt
naming fetch, no success receipt, no quarantine, gate FAIL, no bless).

## 7. Proof scope — what is proven where (third round, item 2b)

The QEMU cell proves the transition MECHANISM, not the production fetch
bytes or the production cache bytes. Overclaiming either would be
dishonest; the table below is the whole claim.

| Claim | Proven by | Not covered (read back on the real machine) |
| --- | --- | --- |
| Stale declaration + failed fetch ends degraded naming fetch, no quarantine, no bless | QEMU boot 1 + Rust stub tests + static gate | Real 15.6 fetch binary behavior (by construction: old code cannot be fixed) |
| Fetch runs before converge at boot | Unit file (static) + journal order on QEMU boot 3 | — |
| Boot-time pool import + always-mount | QEMU boots 2–3 + Rust fake-binary tests | Real disk/vdev timing (udev settle stays in the gate) |
| Adoption hold keeps the machine up with default AUTO_REBOOT (no reboot, no fallback) | QEMU boot 2 (75s past-grace stability) + static-gate fixture | Real-machine grace timing (same 60s default) |
| Batch adoption: template → review → approval → in-place success → bless | QEMU boots 2–3 + Rust template tests | Operator review quality (human step) |
| Marker-write failure ends loud | Static-gate wrapper cells | — |
| Quarantine skip covers fetch-caused stale only | Rust structural test + code invariant | — |
| Imported-but-unmounted pool is remounted | QEMU boot 2 remount cell + Rust test | — |
| Trust-bundle tmp resists symlink plants | App-image smoke cells + static pins | — |
| New declaration bytes land via real GitHub transport | Rust stub-server tests (parse/stage/quarantine) | REAL-MACHINE READ-BACK (below): fetched SHA vs expected |
| Real 15.6 cache shape (apps, datasets, placeholder) transitions | — (synthetic old declaration: older release + valid) | REAL-MACHINE READ-BACK (below) |

## 8. Real-machine acceptance read-backs (third round, item 2b)

Run on the real machine after deploying the 16.1 slot (unproven in QEMU —
these close the transport and cache-shape gaps above):

1. Deploy (`update.sh --slot auto`), reboot. If boot 1 degrades: triage
   (`systemctl stop dxp4800-autoreboot` inside the 60s grace) or let it
   fall back and reselect — per item 1 step 3.
2. When the fetch lands: `cat /persist/user-persist/.site-sha` — the
   fetched source SHA MUST equal the expected commit. A mismatch is a
   transport failure, not a converge failure.
3. After converge: a `converge-*.json` success receipt exists for the new
   declaration SHA; `last-converge-degraded.json` is absent; gate journal
   shows `DXP4800_BOOT_COMPLETE_OK`; `bootctl` shows the counter cleared.
4. Pool: `zpool list tank` shows ONLINE; every declared mountpoint in
   `/run/dxp4800/datasets` is a live mount with the declared ZFS source
   (`findmnt` read-back, same as the gate check).
5. Adoption (if held): `datasets-held.json` names every pre-existing
   dataset; the template digests match the persisted plan; after approval
   and reboot, `datasets-approval.json` is consumed (absent) and
   `datasets-held.json` reads `held: 0`.
6. Rollback drill (optional but recommended): with a held boot, confirm
   `systemctl is-active dxp4800-autoreboot` is inactive and the machine
   stays up past the grace — the approval window from item 1 step 4.
