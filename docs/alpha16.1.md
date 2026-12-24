# Alpha.16.1 — field-acceptance fixes (2026-12-24)

Scope: the four field failures from the 2026-12-24 real-machine acceptance
(alpha.16 + private PR #49, fallback to alpha.15.6). Downgrade rejection is
kept; each item gains an explicit transition path. Out-of-scope follow-ups
(NAS-19/20/8, 9b split, dispatch narrowing) are deferred to the next release
unless the operator decides otherwise before merge.

## 1. Declaration forward compatibility (HIGH)

Problem: the old fetch rejected a new declaration on an unknown key
(`healthchecks_url`), and a new Base booting on the old declaration hit the
release-downgrade refusal. A simultaneous merge never transitioned.

Fix (design, not a waiver):

- Fetch keeps the bootstrap subset rule (`schema_version`/`base_image`/`fetch`)
  and preserves unknown keys verbatim; a real plaintext `healthchecks_url`
  is now a bootstrap error, the placeholder warns, and `healthchecks_ref`
  stages forward (see §4).
- Converge keeps the release-downgrade refusal, but the boot-time ordering
  is now explicit: `dxp4800-site-converge.service` runs
  `After=dxp4800-site-fetch.service` (and `Wants=` it), so a new Base first
  observes the fetched new declaration instead of racing the stale cache.
  The steady-state path unit still re-fires on later writes.
- One-time 15.6 -> 16.1 jump stays manual (the 15.6 units lack the ordering
  and the bootstrap rule): on the old slot run `site-fetch`, then
  `site-converge` (forward-base-only stages the new Base), deploy the new
  slot, reboot. Afterwards transitions are unattended.

Acceptance: old-declaration cache + new-Base boot reaches the new
declaration with no manual step (QEMU cell below; Rust:
`bootstrap_stages_healthchecks_ref_and_rejects_plaintext`).

QEMU cell: place the old `site.yaml` in user-persist, boot the new image,
let the boot-time fetch update the declaration, assert converge receipt
`success` on the new declaration with no operator login.

## 2. Boot-time pool import (HIGH)

Problem: alpha.16 booted with `tank` unimported; `datasets-apply` failed
with `no such pool` while a manual `zpool import` showed ONLINE.

Fix: `converge_datasets` imports the declared pool (`pool:` in
`zfs/datasets.yaml`) before any plan/read via `zpool import -o
cachefile=none <pool>`, then runs `zfs mount -a` so declared mountpoints are
live. Import or mount failure ends loud degraded (named pool, manual
`zpool import <pool>` pointer), never silent success. The boot gate keeps
its independent dataset/mountpoint verification.

Acceptance: boot cell starting with the pool exported reaches
import -> mount -> convergence unattended; a broken pool ends degraded with
the pool named (Rust: `unimported_pool_is_imported_and_mounted`,
`import_failure_is_loud_and_names_the_pool`).

## 3. Existing-dataset adoption (HIGH)

Problem: pre-existing datasets were held and apps refused to start, with no
closed operator path to approve the adoption.

Fix (procedure + batch path, double key kept):

1. Run converge once; it persists `datasets-plan.json` (digest-bound) and
   holds adoption items loudly.
2. Generate the batch template (reviews every held adoption at once):
   `dxp4800-site-converge --print-adoption-plan` (reads the last plan,
   emits `declaration_sha`, `plan_digest`, `adopt=[...]`,
   `approve_destructive=[...]` for destructive adoptions).
3. Review the template (each dataset, its target changes, GUID), place it at
   the approval path (`<state-dir>/datasets-approval.json`), run converge
   again. The approval is one-shot and digest-bound: any declaration or plan
   change invalidates it, and destructive adoptions require BOTH `adopt` and
   `approve_destructive` entries.

Acceptance: provenance-less datasets converge to success after the
documented steps with no per-dataset hand edits (Rust:
`adoption_template_batches_all_held_adoptions_with_double_key`).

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
