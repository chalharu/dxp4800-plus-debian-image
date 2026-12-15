#!/usr/bin/env bash
# Fixture test: gate-watch degraded rescue (9a PB-6 structural fix).
#
# A degraded boot shares its cursor window with its own gate FAIL by
# construction (gate-watch runs After boot-complete), so the old
# hold-everything logic let the degraded story die with the cursor
# advance on the later rollback mail. The rescue mails the degraded
# story WITHOUT advancing past the pending fails. Hermetic: temp log,
# cursor, and stub sender. Exit nonzero on the first failure.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# Rust binaries (the image runs no python3 services): debug build is enough for
# fixtures (same CLI/behavior; release ships in the image).
WATCH="${DXP4800_GATE_WATCH_BIN:-${REPO_ROOT}/rust/target/debug/gate-watch}"
[[ -x "${WATCH}" ]] || { echo "GATE-WATCH-FIXTURE FAIL: missing ${WATCH} (cargo build -p dxp4800-gate)" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

fail() { echo "GATE-WATCH-FIXTURE FAIL: $*" >&2; exit 1; }

LOG="${TMP}/gate.jsonl"
CURSOR="${TMP}/cursor.json"
CALLS="${TMP}/sender-calls"

# Stub sender: records the subject, exits $STUB_RC (0 delivered, 1 queued,
# 2 pre-enqueue death).
cat > "${TMP}/sender" <<STUBEOF
#!/usr/bin/env bash
echo "sender \$*" >> "${CALLS}"
cat >> "${CALLS}"
echo "---" >> "${CALLS}"
exit "\${STUB_RC:-0}"
STUBEOF
chmod +x "${TMP}/sender"

rec() { # $1=result $2=reason $3=degraded(true/false) $4=source
    printf '{"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "%s", "reason": "%s", "source": "%s", "degraded": %s, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}\n' \
        "$1" "$2" "$4" "$3" >> "${LOG}"
}

run_watch() {
    STUB_RC="${STUB_RC:-0}" "${WATCH}" --log "${LOG}" --cursor "${CURSOR}" --sender "${TMP}/sender" > "${TMP}/out" 2>&1
}

cursor_index() { python3 -c "import json; print(json.load(open('${CURSOR}'))['index'])"; }

# 1. mixed window [applied, degraded, FAIL] with cursor past applied:
# the degraded story is mailed, the cursor stops before the FAIL.
# (Counted FAIL: the rollback matcher owns it.)
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
rec pass "early-config: applied generation gen-1" false early-config
rec pass "early-config: no usable system-persist generation" true early-config
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "no usable system-persist generation with a declaration present", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 1, "pending": false}' > "${CURSOR}"
run_watch
grep -q "degraded boot (image defaults" "${CALLS}" \
    || fail "rescue: degraded story not mailed from mixed window"
[[ "$(cursor_index)" == "2" ]] \
    || fail "rescue: cursor must stop before the pending FAIL (got $(cursor_index))"
grep -q "sender delivered (cursor advanced)" "${TMP}/out" \
    || fail "rescue: no delivered line in output"

# 2. the pending FAIL still mails its rollback after a later PASS.
rec pass "blessed via systemd-bless-boot" false boot-complete
run_watch
grep -q "recovered on slot a" "${CALLS}" \
    || fail "rescue: pending FAIL lost its rollback mail"
[[ "$(cursor_index)" == "4" ]] \
    || fail "rescue: cursor must reach end after rollback (got $(cursor_index))"

# 3. degraded alone still mails (pre-existing behavior preserved).
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
rec pass "early-config: no usable system-persist generation" true early-config
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "degraded boot (image defaults" "${CALLS}" \
    || fail "degraded-alone: story not mailed"
[[ "$(cursor_index)" == "1" ]] \
    || fail "degraded-alone: cursor must advance (got $(cursor_index))"

# 4. counted fails alone still hold with no mail (the rollback matcher
# owns them; uncounted boots have no reboot to wait for and mail below).
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "cannot import ZFS pool '"'"'tank'"'"'", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
[[ ! -s "${CALLS}" ]] || fail "fail-only: must not mail while holding"
[[ "$(cursor_index)" == "0" ]] \
    || fail "fail-only: cursor must hold (got $(cursor_index))"

# 4a. Review3 item-5: uncounted helper-missing and pool-import failures
# mail immediately (no reboot to wait for), with the fail reason in the
# body and the normal send/tag contract.
for _reason in "dxp4800-boot-complete: helper dxp4800-dataset-gate missing (not executable)" "cannot import ZFS pool 'tank' (I/O error)"; do
  : > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
  python3 - "${_reason}" >> "${LOG}" <<'PYEOF'
import json, sys
print(json.dumps({"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": False, "tries_remaining": None, "result": "fail", "reason": sys.argv[1], "source": "boot-complete", "degraded": False, "generation": None, "pools": {}, "auto_reboot_scheduled": False, "grace_secs": 60}))
PYEOF
  printf '{"index": 0, "pending": false}' > "${CURSOR}"
  run_watch
  grep -q "uncounted boot failure (no reboot to wait for)" "${CALLS}" \
      || fail "uncounted-other: story not mailed for ${_reason}"
  grep -qF "${_reason}" "${CALLS}" \
      || fail "uncounted-other: mail body lacks the fail reason"
  grep -q "send --subject" "${CALLS}" || fail "uncounted-other: no send verb (enqueue reality)"
  grep -q -- "--tag gate-watch" "${CALLS}" || fail "uncounted-other: missing gate-watch tag"
  [[ "$(cursor_index)" == "1" ]] \
      || fail "uncounted-other: cursor must advance (got $(cursor_index))"
done

# 4a2. Counted + uncounted SAME dataset-gate failure: mail the uncounted
# story now, hold for the counted rollback (exactly-once). The mailed
# marker records the window END so an appended window re-mails with the
# new reasons instead of suppressing them.
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:01Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:02Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "storage mount failure (uncounted boot" "${CALLS}" \
    || fail "same-failure: uncounted story not mailed"
[[ "$(cursor_index)" == "0" ]] \
    || fail "same-failure: cursor must hold (got $(cursor_index))"
python3 -c "import json; assert json.load(open('${CURSOR}')).get('mount_mailed_to') == 2" \
    || fail "same-failure: mailed marker must record the window end"
run_watch
[[ "$(grep -c -- "--subject DXP4800 gate: storage mount failure" "${CALLS}")" == "1" ]] \
    || fail "same-failure: mount story mailed twice"
# Growth: a novel uncounted reason appended to the held window must still
# reach the operator (no suppression), with the marker advancing.
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:03Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "cannot import ZFS pool '"'"'tank'"'"' (I/O error)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
run_watch
grep -q "cannot import ZFS pool" "${CALLS}" \
    || fail "same-failure-growth: novel reason suppressed on a held cursor"
[[ "$(grep -c -- "--subject DXP4800 gate: storage mount failure" "${CALLS}")" == "2" ]] \
    || fail "same-failure-growth: grown window must re-mail once (got $(grep -c -- "--subject DXP4800 gate: storage mount failure" "${CALLS}"))"
[[ "$(cursor_index)" == "0" ]] \
    || fail "same-failure-growth: cursor must still hold for the counted rollback (got $(cursor_index))"

# 4b. Review-1 item-3 / review2 item-4: an UNCOUNTED dataset-gate
# failure is mailed immediately (no reboot will ever produce the pass
# the matcher waits for), and the body carries the fail reason. The
# reason is the verbatim production format of site-services/zfs/
# dataset-gate (declared dataset ... (effective source: ...)).
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:01Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "storage mount failure (uncounted boot" "${CALLS}" \
    || fail "uncounted-mount: story not mailed"
grep -q "reason: dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share" "${CALLS}" \
    || fail "uncounted-mount: mail body lacks the fail reason"
grep -q "send --subject" "${CALLS}" || fail "uncounted-mount: sender not invoked with send verb"
grep -q -- "--tag gate-watch" "${CALLS}" || fail "uncounted-mount: sender missing gate-watch tag"
[[ "$(cursor_index)" == "1" ]] \
    || fail "uncounted-mount: cursor must advance after the mail (got $(cursor_index))"

# 4b2. Wrong-SOURCE (not just not-mounted) is the same producer prefix
# and must also mail: the old substring matcher held this forever.
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:01Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: tank/other)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "storage mount failure (uncounted boot" "${CALLS}" \
    || fail "wrong-source: story not mailed (prefix check missing?)"
grep -q "effective source: tank/other" "${CALLS}" \
    || fail "wrong-source: mail body lacks the SOURCE mismatch"

# 4c. The same failure on a COUNTED boot still holds (the rollback path
# owns it; two mails for one story would double-notify).
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:02Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
[[ ! -s "${CALLS}" ]] || fail "counted-mount: must hold for the rollback matcher"
[[ "$(cursor_index)" == "0" ]] \
    || fail "counted-mount: cursor must hold (got $(cursor_index))"

# 4d. Review5 item-2 pass-less stagnation cell: an all-uncounted mixed
# window (mount + ordinary gate fail) mails BOTH reasons at once and
# ADVANCES the cursor with no pass ever coming. No hold, no marker, no
# suppression: a second run mails nothing new, an appended novel reason
# mails again and advances.
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:03Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: tank/other)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:04Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "bless failed during an uncounted boot", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "storage mount failure (uncounted boot" "${CALLS}" \
    || fail "mixed-mount: mount story not mailed (operator never notified)"
# Review4 item-2: every reason in the shared window must reach the mail
# (the non-mount story must not be swallowed).
grep -q "effective source: tank/other" "${CALLS}" \
    || fail "mixed-mount: mount reason missing from the mail"
grep -q "bless failed during an uncounted boot" "${CALLS}" \
    || fail "mixed-mount: non-mount reason missing from the mail (swallowed story)"
[[ "$(cursor_index)" == "2" ]] \
    || fail "mixed-mount: cursor must advance with no pass to wait for (got $(cursor_index))"
run_watch
[[ "$(grep -c -- "--subject DXP4800 gate: storage mount failure" "${CALLS}")" == "1" ]] \
    || fail "mixed-mount: identical window mailed twice"
# Growth without a pass: a novel fail reason must still arrive.
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:05Z", "slot": "a", "counted": false, "tries_remaining": null, "result": "fail", "reason": "cannot import ZFS pool '"'"'tank'"'"' (I/O error)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": false, "grace_secs": 60}' >> "${LOG}"
run_watch
grep -q "cannot import ZFS pool" "${CALLS}" \
    || fail "mixed-mount-growth: novel reason suppressed (cursor stalled)"
[[ "$(cursor_index)" == "3" ]] \
    || fail "mixed-mount-growth: cursor must advance past the novel fail (got $(cursor_index))"

# 4d2. Review5 item-2 rollback cell: a counted fail run followed by a pass
# mails the rollback with EVERY fail reason joined, not just the first.
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:06Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:07Z", "slot": "a", "counted": true, "tries_remaining": 1, "result": "fail", "reason": "cannot import ZFS pool '"'"'tank'"'"' (I/O error)", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
[[ ! -s "${CALLS}" ]] || fail "rollback-reasons: counted fails must hold for the pass"
rec pass "blessed via systemd-bless-boot" false boot-complete
run_watch
grep -q "recovered on slot a" "${CALLS}" \
    || fail "rollback-reasons: pending fails lost their rollback mail"
grep -q "effective source: not mounted" "${CALLS}" \
    || fail "rollback-reasons: first fail reason missing from the rollback mail"
grep -q "cannot import ZFS pool" "${CALLS}" \
    || fail "rollback-reasons: second fail reason missing from the rollback mail (first-only rollback)"
[[ "$(cursor_index)" == "3" ]] \
    || fail "rollback-reasons: cursor must reach end after rollback (got $(cursor_index))"

# 5. sender death before enqueue holds everything (contract preserved,
# including the rescue path).
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
rec pass "early-config: no usable system-persist generation" true early-config
rec fail "no usable system-persist generation with a declaration present" false boot-complete
printf '{"index": 0, "pending": false}' > "${CURSOR}"
STUB_RC=2 run_watch
[[ -s "${CALLS}" ]] || fail "sender-death: stub must record the attempt"
[[ "$(cursor_index)" == "0" ]] \
    || fail "sender-death: cursor must not advance (got $(cursor_index))"
grep -q "cursor held\|died before enqueue\|cursor held for retry" "${TMP}/out" \
    || fail "sender-death: no hold diagnosis"

# 6. a FAIL before the degraded record is NOT consumed (review 6,
# item-7): the cursor stays (mailed marker), the degraded story goes
# out exactly once, and the later rollback counts every FAIL.
# (Counted boots: the rollback matcher owns them.)
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "cannot import ZFS pool '"'"'tank'"'"'", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
rec pass "early-config: no usable system-persist generation" true early-config
printf '%s\n' '{"schema": 1, "ts": "2026-12-12T00:00:00Z", "slot": "a", "counted": true, "tries_remaining": 2, "result": "fail", "reason": "no usable system-persist generation with a declaration present", "source": "boot-complete", "degraded": false, "generation": null, "pools": {}, "auto_reboot_scheduled": true, "grace_secs": 60}' >> "${LOG}"
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "degraded boot (image defaults" "${CALLS}" \
    || fail "pre-fail: degraded story not mailed from mixed window"
[[ "$(cursor_index)" == "0" ]] \
    || fail "pre-fail: cursor must hold for the pending fails (got $(cursor_index))"
python3 -c "import json; assert json.load(open('${CURSOR}')).get('degraded_mailed_to') == 1" \
    || fail "pre-fail: mailed marker must record the degraded position"
# A second run with no new records must not re-mail the degraded story
# (one --subject line per mail; the body echoes its own event line).
run_watch
[[ "$(grep -c -- "--subject DXP4800 gate: degraded" "${CALLS}")" == "1" ]] \
    || fail "pre-fail: degraded story mailed twice"
[[ "$(cursor_index)" == "0" ]] \
    || fail "pre-fail: cursor must still hold (got $(cursor_index))"
# The later pass recovers with BOTH fails counted.
rec pass "blessed via systemd-bless-boot" false boot-complete
run_watch
grep -q "recovered on slot a" "${CALLS}" \
    || fail "pre-fail: pending fails lost their rollback mail"
grep -q "failed boots: 2" "${CALLS}" \
    || fail "pre-fail: rollback must count both fails"
[[ "$(cursor_index)" == "4" ]] \
    || fail "pre-fail: cursor must reach end after rollback (got $(cursor_index))"

# 7. same-second same-tag enqueues never collide (alpha.15 item-6):
# five rapid queue-only enqueues must leave five records. The old
# {time}-{pid}-{tag} id shape let the second os.replace silently
# overwrite the first — an at-least-once hole in both implementations
# (the Rust outbox crate carries the same per-process sequence).
NOTIFY="${DXP4800_NOTIFY_SEND_BIN:-${REPO_ROOT}/rust/target/debug/notify-send}"
[[ -x "${NOTIFY}" ]] || { echo "GATE-WATCH-FIXTURE FAIL: missing ${NOTIFY} (cargo build -p dxp4800-notify)" >&2; exit 1; }
OUTBOX="${TMP}/outbox"
: > "${TMP}/empty-notify.env"
for _ in 1 2 3 4 5; do
    NOTIFY_SECRETS_FILE="${TMP}/empty-notify.env" \
        "${NOTIFY}" --outbox "${OUTBOX}" queue --subject "collision probe" --tag t >/dev/null \
        || fail "enqueue-collision: queue command failed"
done
mapfile -t _outbox_json < <(find "${OUTBOX}" -maxdepth 1 -name '*.json' -print 2>/dev/null)
mapfile -t _outbox_all < <(find "${OUTBOX}" -maxdepth 1 -mindepth 1 -print 2>/dev/null)
[[ "${#_outbox_json[@]}" == "5" ]] \
    || fail "enqueue-collision: rapid enqueues collapsed (want 5 records, got ${#_outbox_all[@]})"

# 8. limping-mirror degraded record mails the mirror subject
# (alpha.15 item-1): on a converged host the degraded story is the
# lost member, not image defaults — the subject must say so.
: > "${LOG}"; rm -f "${CURSOR}"; : > "${CALLS}"
rec pass "early-config: applied generation gen-42 (root mirror limping: root btrfs mirror missing member(s) (single-lung boot))" true early-config
rec pass "blessed via systemd-bless-boot" false boot-complete
printf '{"index": 0, "pending": false}' > "${CURSOR}"
run_watch
grep -q "degraded boot (root mirror limping" "${CALLS}" \
    || fail "mirror-story: limping mirror must mail the mirror subject"
[[ "$(cursor_index)" == "2" ]] \
    || fail "mirror-story: cursor must advance (got $(cursor_index))"

echo "gate-watch fixture: ALL OK"
