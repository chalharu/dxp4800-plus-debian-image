# Alpha.16.1 — field-acceptance fixes (2026-12-24, second round)

Scope: the four field failures from the 2026-12-24 real-machine acceptance
(alpha.16 + private PR #49, fallback to alpha.15.6), the second-round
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
old-slot-first.

1. On the running old slot, deploy the new 16.1 tarball to the inactive
   slot (`update.sh --slot auto`, tarball + SHA256SUMS only — the deploy
   needs no new declaration). Do NOT fetch on the old slot: its fetch
   predates the bootstrap rule and rejects the new declaration. The old
   procedure text describing an old-slot fetch has been removed.
2. Reboot. The new Base boots on the OLD cached declaration.
3. The new Base's boot-time fetch (16.1 code, runs BEFORE converge via
   `After=`/`Wants=` on `dxp4800-site-converge.service`) stages the new
   declaration: fetch keeps the bootstrap-subset rule
   (`schema_version`/`base_image`/`fetch`) and preserves unknown keys
   verbatim; a real plaintext `healthchecks_url` is a bootstrap error,
   the placeholder warns, and `healthchecks_ref` stages forward.
4. The boot-time converge then validates the NEW declaration (release
   matches running) and converges: pool import, adoption (loud hold with
   a digest-bound plan when approval is missing), success. The gate blesses.
5. Adoption case: if datasets are held, generate the template
   (`dxp4800-site-converge --print-adoption-plan`), review it, place the
   approval, reboot once more — the plan digest is bound to the new code,
   so it can only be produced on the new Base (two reboots total, both
   unattended apart from the review).

Fallback safety: if the boot-time fetch FAILS (network/key/repo), converge
still runs on the stale declaration and ends degraded NAMING the fetch
failure (item 3) instead of reading as a downgrade attack; the gate refuses
to bless a counted boot, which falls back to the old slot. No manual window
is needed — fix fetch (or pick the old slot) and reboot.

Acceptance: the `qemu-forward-compat` cell (old cache + new Base, two
boots) reaches the new declaration with no manual step. The fetch transport
itself (tarball landing bytes) is covered by Rust stub-server tests; the
fetch-before-converge ordering is enforced by the unit file (static check)
and proven live by journal order on boot 2 of the cell.

## 2. Boot-time pool import (HIGH)

Problem: alpha.16 booted with `tank` unimported; `datasets-apply` failed
with `no such pool` while a manual `zpool import` showed ONLINE.

Fix: `converge_datasets` imports the declared pool (`pool:` in
`zfs/datasets.yaml`) before any plan/read via `zpool import -o
cachefile=none <pool>`, then runs `zfs mount -a` so declared mountpoints are
live. Import or mount failure ends loud degraded (named pool, manual
`zpool import <pool>` pointer), never silent success. The boot gate keeps
its independent dataset/mountpoint verification.

Acceptance: the `qemu-forward-compat` cell boots with the pool exported and
reaches imported-mounted-converged unattended; a broken pool ends degraded
with the pool named (Rust: `unimported_pool_is_imported_and_mounted`,
`import_failure_is_loud_and_names_the_pool`).

## 3. Existing-dataset adoption (HIGH)

Problem: pre-existing datasets were held and apps refused to start, with no
closed operator path to approve the adoption.

Fix (procedure + batch path, double key kept):

1. Run converge once; it persists `datasets-plan.json` (digest-bound) and
   holds adoption items loudly.
2. Generate the batch template (reviews every held adoption at once):
   `dxp4800-site-converge --print-adoption-plan` (reads the last persisted
   plan, emits `declaration_sha`, `plan_digest`, `adopt=[...]`,
   `approve_destructive=[...]` for destructive adoptions).
3. Review the template (each dataset, its target changes, GUID), place it at
   the approval path (`<state-dir>/datasets-approval.json`), run converge
   again. The approval is one-shot and digest-bound: any declaration or plan
   change invalidates it, and destructive adoptions require BOTH `adopt` and
   `approve_destructive` entries.

Acceptance: provenance-less datasets converge to success after the
documented steps with no per-dataset hand edits (Rust:
`adoption_template_batches_all_held_adoptions_with_double_key`; QEMU cell
Phase B proves the full loop with real zfs/zpool).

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
  `STATE_DIR`-anchored `ldap-trust-bundle.pem` written atomically
  (tmp + chmod + rename), instead of a per-start mktemp file. Same bytes
  (published CA + system bundle), same `TLS_REQCERT demand`, stable path,
  no `/tmp` accumulation across restarts. This unifies all three LDAPS
  verification paths on the pattern LDAP's own self-check already used.
  Smoke assertions now pin the persistent path; the negative chain-only
  tests regenerate the good bundle afterwards instead of deleting it.

## 6. Fetch-failure terminal (second round, MEDIUM)

Design (closed, no silent success):

- The `site-fetch` entry records its per-boot outcome at
  `/run/dxp4800/site-fetch-failed` (removed on success; `/run` is tmpfs so
  the signal never survives a reboot).
- Converge on a stale (older-than-running) declaration after a failed fetch
  ends degraded naming the transport (`boot-time fetch failed … fix fetch
  transport/key and reboot — release downgrade still refused`) and does NOT
  quarantine the victim declaration (it is stale, not invalid).
- Converge on a stale declaration after a SUCCESSFUL fetch keeps the
  classic downgrade refusal (the operator has not published the new
  declaration yet) and quarantines as before.
- Retry is the fetch timer (hourly) plus the next converge trigger; a
  counted boot that cannot heal falls back instead of retry-looping inside
  the boot.

Acceptance: Rust `stale_declaration_after_fetch_failure_names_fetch_and_skips_quarantine`
plus QEMU cell Phase A (failed fetch + stale declaration → degraded receipt
naming fetch, no success receipt, no quarantine, gate FAIL, no bless).
