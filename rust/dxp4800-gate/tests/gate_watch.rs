//! Fixture tests for the gate watcher, ported from
//! `tests/gate-watch-fixture.sh`.
//!
//! Hermetic: temp log, cursor, and stub sender; the binary under test is
//! the built `gate-watch`. Exit nonzero on the first failure (cargo
//! harnesses report it the same way).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gate-watch"))
}

struct Harness {
    dir: PathBuf,
    log: PathBuf,
    cursor: PathBuf,
    calls: PathBuf,
}

impl Harness {
    fn fresh(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("gate-watch-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sender = dir.join("sender");
        fs::write(
            &sender,
            "#!/usr/bin/env bash\necho \"sender $*\" >> \"$CALLS\"\nexit \"${STUB_RC:-0}\"\n"
                .replace("$CALLS", &dir.join("calls").to_string_lossy()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sender, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self {
            log: dir.join("gate.jsonl"),
            cursor: dir.join("cursor.json"),
            calls: dir.join("calls"),
            dir,
        }
    }

    fn rec(&self, result: &str, reason: &str, degraded: bool, source: &str) {
        self.rec_counted(result, reason, degraded, source, false);
    }

    fn rec_counted(&self, result: &str, reason: &str, degraded: bool, source: &str, counted: bool) {
        use std::fmt::Write as _;
        let mut line = String::new();
        writeln!(
            line,
            "{{\"schema\": 1, \"ts\": \"2026-12-12T00:00:00Z\", \"slot\": \"a\", \"counted\": {counted}, \"tries_remaining\": null, \"result\": \"{result}\", \"reason\": \"{reason}\", \"source\": \"{source}\", \"degraded\": {degraded}, \"generation\": null, \"pools\": {{}}, \"auto_reboot_scheduled\": false, \"grace_secs\": 60}}"
        )
        .unwrap();
        let mut fh = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .unwrap();
        use std::io::Write as _;
        fh.write_all(line.as_bytes()).unwrap();
    }

    fn set_cursor(&self, index: u64, pending: bool) {
        fs::write(
            &self.cursor,
            format!("{{\"index\": {index}, \"pending\": {pending}}}\n"),
        )
        .unwrap();
    }

    fn run(&self, stub_rc: Option<&str>) -> (i32, String) {
        let mut cmd = Command::new(bin());
        cmd.arg("--log")
            .arg(&self.log)
            .arg("--cursor")
            .arg(&self.cursor)
            .arg("--sender")
            .arg(self.dir.join("sender"));
        if let Some(rc) = stub_rc {
            cmd.env("STUB_RC", rc);
        }
        let out = cmd.output().unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(99), text)
    }

    fn calls(&self) -> String {
        fs::read_to_string(&self.calls).unwrap_or_default()
    }

    fn cursor_index(&self) -> u64 {
        let text = fs::read_to_string(&self.cursor).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v["index"].as_u64().unwrap()
    }
}

fn clear(h: &Harness) {
    let _ = fs::remove_file(&h.log);
    let _ = fs::remove_file(&h.cursor);
    let _ = fs::remove_file(&h.calls);
}

#[test]
fn mixed_window_mails_degraded_and_holds_fail() {
    let h = Harness::fresh("mixed");
    clear(&h);
    h.rec(
        "pass",
        "early-config: applied generation gen-1",
        false,
        "early-config",
    );
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    h.rec_counted(
        "fail",
        "no usable system-persist generation with a declaration present",
        false,
        "boot-complete",
        true,
    );
    h.set_cursor(1, false);
    let (rc, _out) = h.run(None);
    assert_eq!(rc, 0);
    assert!(
        h.calls().contains("degraded boot (image defaults"),
        "degraded story not mailed from mixed window: {}",
        h.calls()
    );
    assert_eq!(
        h.cursor_index(),
        2,
        "cursor must stop before the pending FAIL"
    );
}

#[test]
fn pending_fail_recovers_on_later_pass() {
    let h = Harness::fresh("recover");
    clear(&h);
    h.rec(
        "pass",
        "early-config: applied generation gen-1",
        false,
        "early-config",
    );
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    h.rec_counted(
        "fail",
        "no usable system-persist generation with a declaration present",
        false,
        "boot-complete",
        true,
    );
    h.set_cursor(1, false);
    h.run(None);
    h.rec(
        "pass",
        "blessed via systemd-bless-boot",
        false,
        "boot-complete",
    );
    let (rc, _out) = h.run(None);
    assert_eq!(rc, 0);
    assert!(
        h.calls().contains("recovered on slot a"),
        "pending FAIL lost its rollback mail"
    );
    assert_eq!(h.cursor_index(), 4);
}

#[test]
fn degraded_alone_mails() {
    let h = Harness::fresh("alone");
    clear(&h);
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    h.set_cursor(0, false);
    h.run(None);
    assert!(
        h.calls().contains("degraded boot (image defaults"),
        "degraded-alone: story not mailed"
    );
    assert_eq!(h.cursor_index(), 1);
}

#[test]
fn fail_only_holds_quietly() {
    // Counted-only fails hold for the rollback matcher (no reboot yet).
    let h = Harness::fresh("failonly");
    clear(&h);
    h.rec_counted(
        "fail",
        "cannot import ZFS pool 'tank'",
        false,
        "boot-complete",
        true,
    );
    h.set_cursor(0, false);
    h.run(None);
    assert!(
        h.calls().is_empty(),
        "fail-only: must not mail while holding"
    );
    assert_eq!(h.cursor_index(), 0);
}

#[test]
fn uncounted_helper_and_pool_failures_mail_immediately() {
    // Review3 item-5: the prefix check must not hide helper-missing and
    // pool-import failures on uncounted boots (no reboot will ever
    // produce the pass the matcher waits for).
    for (name, reason) in [
        (
            "helper",
            "dxp4800-boot-complete: helper dxp4800-dataset-gate missing (not executable)",
        ),
        ("pool", "cannot import ZFS pool 'tank' (I/O error)"),
    ] {
        let h = Harness::fresh(&format!("uncounted-{name}"));
        clear(&h);
        h.rec("fail", reason, false, "boot-complete");
        h.set_cursor(0, false);
        let (rc, _out) = h.run(None);
        assert_eq!(rc, 0);
        let calls = h.calls();
        assert!(
            calls.contains("uncounted boot failure (no reboot to wait for)"),
            "{name}: uncounted story not mailed: {calls}"
        );
        assert!(
            calls.contains(reason),
            "{name}: mail body lacks the fail reason: {calls}"
        );
        assert!(
            calls.contains("--subject"),
            "{name}: no send verb (enqueue reality not proven): {calls}"
        );
        assert!(
            calls.contains("--dedup-key")
                && calls.contains("--ack-timeout")
                && calls.contains("--socket"),
            "{name}: sender missing gate-watch tag: {calls}"
        );
        assert_eq!(h.cursor_index(), 1);
    }
}

#[test]
fn counted_and_uncounted_same_failure_mails_uncounted_and_holds() {
    // Review3 item-5: the same dataset-gate failure on a counted boot
    // (rollback path) and an uncounted boot (no reboot) in one window:
    // mail the uncounted story now, hold the cursor for the counted
    // rollback (exactly-once via mount_mailed_to).
    let h = Harness::fresh("same-failure-both");
    clear(&h);
    h.rec_counted("fail", MOUNT_NOT, false, "boot-complete", true);
    h.rec("fail", MOUNT_NOT, false, "boot-complete");
    h.set_cursor(0, false);
    h.run(None);
    let calls = h.calls();
    assert!(
        calls.contains("storage mount failure (uncounted boot"),
        "same-failure: uncounted story not mailed: {calls}"
    );
    assert!(
        calls.contains(MOUNT_NOT),
        "same-failure: mail body lacks the fail reason: {calls}"
    );
    assert_eq!(h.cursor_index(), 0, "same-failure: cursor must hold");
    h.run(None);
    assert_eq!(
        h.calls()
            .matches("--subject DXP4800 gate: storage mount failure")
            .count(),
        1,
        "same-failure: re-mailed"
    );
}

#[test]
fn sender_death_holds_everything() {
    let h = Harness::fresh("senderdeath");
    clear(&h);
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    h.rec(
        "fail",
        "no usable system-persist generation with a declaration present",
        false,
        "boot-complete",
    );
    h.set_cursor(0, false);
    let (rc, out) = h.run(Some("2"));
    assert_eq!(rc, 0);
    assert!(
        !h.calls().is_empty(),
        "sender-death: stub must record the attempt"
    );
    assert_eq!(h.cursor_index(), 0);
    assert!(
        out.contains("cursor held") || out.contains("died before enqueue"),
        "sender-death: no hold diagnosis: {out}"
    );
}

#[test]
fn pre_fail_degraded_mails_once_and_counts_both() {
    let h = Harness::fresh("prefail");
    clear(&h);
    h.rec_counted(
        "fail",
        "cannot import ZFS pool 'tank'",
        false,
        "boot-complete",
        true,
    );
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    h.rec_counted(
        "fail",
        "no usable system-persist generation with a declaration present",
        false,
        "boot-complete",
        true,
    );
    h.set_cursor(0, false);
    h.run(None);
    assert!(
        h.calls().contains("degraded boot (image defaults"),
        "pre-fail: degraded story not mailed from mixed window"
    );
    assert_eq!(
        h.cursor_index(),
        0,
        "pre-fail: cursor must hold for the pending fails"
    );
    // Second run with no new records must not re-mail.
    h.run(None);
    let subjects = h
        .calls()
        .matches("--subject DXP4800 gate: degraded")
        .count();
    assert_eq!(subjects, 1, "pre-fail: degraded story mailed twice");
    assert_eq!(h.cursor_index(), 0);
    // The later pass recovers with BOTH fails counted.
    h.rec(
        "pass",
        "blessed via systemd-bless-boot",
        false,
        "boot-complete",
    );
    h.run(None);
    assert!(
        h.calls().contains("recovered on slot a"),
        "pre-fail: pending fails lost their rollback mail"
    );
    assert!(
        h.calls().contains("failed boots: 2"),
        "pre-fail: rollback must count both fails"
    );
    assert_eq!(h.cursor_index(), 4);
}

#[test]
fn limping_mirror_mails_mirror_subject() {
    let h = Harness::fresh("mirror");
    clear(&h);
    h.rec(
        "pass",
        "early-config: applied generation gen-42 (root mirror limping: root btrfs mirror missing member(s) (single-lung boot))",
        true,
        "early-config",
    );
    h.rec(
        "pass",
        "blessed via systemd-bless-boot",
        false,
        "boot-complete",
    );
    h.set_cursor(0, false);
    let (rc, _out) = h.run(None);
    assert_eq!(rc, 0);
    assert!(
        h.calls().contains("degraded boot (root mirror limping"),
        "mirror-story: limping mirror must mail the mirror subject: {}",
        h.calls()
    );
    assert_eq!(h.cursor_index(), 2);
}

#[test]
fn dry_run_evaluates_without_persisting() {
    let h = Harness::fresh("dryrun");
    clear(&h);
    h.rec(
        "pass",
        "early-config: no usable system-persist generation",
        true,
        "early-config",
    );
    let out = Command::new(bin())
        .arg("--log")
        .arg(&h.log)
        .arg("--cursor")
        .arg(h.dir.join("no-such-cursor.json"))
        .arg("--sender")
        .arg(h.dir.join("sender"))
        .arg("--dry-run")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains("no cursor yet (dry-run: evaluating without persisting)"),
        "{text}"
    );
    assert!(
        text.contains("would send subject=") && text.contains("degraded boot"),
        "{text}"
    );
    assert!(
        !h.dir.join("no-such-cursor.json").exists(),
        "dry-run must not persist a cursor"
    );
}

const GATE_PREFIX: &str = "dxp4800-dataset-gate: declared dataset/mountpoint failure: ";
const MOUNT_NOT: &str = "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: not mounted)";
const MOUNT_WRONG: &str = "dxp4800-dataset-gate: declared dataset/mountpoint failure: dataset tank/share at /mnt/tank/share (effective source: tank/other)";

#[test]
fn uncounted_mount_mails_with_production_format() {
    for (name, reason) in [("notmounted", MOUNT_NOT), ("wrongsource", MOUNT_WRONG)] {
        let h = Harness::fresh(&format!("uncounted-{name}"));
        clear(&h);
        h.rec("fail", reason, false, "boot-complete");
        h.set_cursor(0, false);
        let (rc, _out) = h.run(None);
        assert_eq!(rc, 0);
        let calls = h.calls();
        assert!(
            calls.contains("storage mount failure (uncounted boot"),
            "{name}: mount story not mailed: {calls}"
        );
        assert!(
            calls.contains(reason),
            "{name}: mail body lacks the fail reason: {calls}"
        );
        assert!(calls.contains("--subject"), "{name}: no send verb: {calls}");
        assert!(
            calls.contains("--dedup-key")
                && calls.contains("--ack-timeout")
                && calls.contains("--socket"),
            "{name}: no tag: {calls}"
        );
        assert_eq!(h.cursor_index(), 1);
    }
}

#[test]
fn counted_mount_holds_for_rollback() {
    let h = Harness::fresh("counted-mount");
    clear(&h);
    h.rec_counted("fail", MOUNT_NOT, false, "boot-complete", true);
    h.set_cursor(0, false);
    h.run(None);
    assert!(h.calls().is_empty(), "counted mount must hold");
    assert_eq!(h.cursor_index(), 0);
}

#[test]
fn mixed_mount_mails_but_holds_rollback() {
    // Review5 item-2: an all-uncounted mixed window (mount + ordinary
    // fail) mails BOTH reasons at once and ADVANCES with no pass ever
    // coming. No hold, no marker, no suppression: an identical re-run
    // mails nothing new, an appended novel reason mails again.
    let h = Harness::fresh("mixed-mount");
    clear(&h);
    h.rec("fail", MOUNT_WRONG, false, "boot-complete");
    h.rec(
        "fail",
        "bless failed during an uncounted boot",
        false,
        "boot-complete",
    );
    h.set_cursor(0, false);
    h.run(None);
    let calls = h.calls();
    assert!(
        calls.contains("storage mount failure (uncounted boot"),
        "mixed: mount story not mailed: {calls}"
    );
    assert!(
        calls.contains(MOUNT_WRONG),
        "mixed: mount reason missing: {calls}"
    );
    assert!(
        calls.contains("bless failed during an uncounted boot"),
        "mixed: non-mount reason swallowed (must reach the same mail): {calls}"
    );
    assert_eq!(
        h.cursor_index(),
        2,
        "mixed: all-uncounted must advance (no pass to wait for)"
    );
    // No re-mail on re-run (identical window mails once).
    h.run(None);
    assert_eq!(
        h.calls()
            .matches("--subject DXP4800 gate: storage mount failure")
            .count(),
        1,
        "mixed: re-mailed"
    );
    // Growth without a pass: a novel reason must still arrive.
    h.rec(
        "fail",
        "cannot import ZFS pool 'tank' (I/O error)",
        false,
        "boot-complete",
    );
    h.run(None);
    assert!(
        h.calls().contains("cannot import ZFS pool"),
        "mixed growth: novel reason suppressed"
    );
    assert_eq!(h.cursor_index(), 3);
}

#[test]
fn rollback_body_carries_fail_reason() {
    let h = Harness::fresh("rollback-reason");
    clear(&h);
    h.rec_counted("fail", MOUNT_NOT, false, "boot-complete", true);
    h.set_cursor(0, false);
    h.run(None);
    h.rec(
        "pass",
        "blessed via systemd-bless-boot",
        false,
        "boot-complete",
    );
    h.run(None);
    let calls = h.calls();
    assert!(calls.contains("recovered on slot a"), "{calls}");
    assert!(
        calls.contains(GATE_PREFIX),
        "rollback body must carry the FAIL reason, not the pass reason: {calls}"
    );
}

#[test]
fn rollback_joins_all_fail_reasons() {
    // Review5 item-2: a counted fail run followed by a pass mails the
    // rollback with EVERY fail reason joined, not just the first.
    let h = Harness::fresh("rollback-join");
    clear(&h);
    h.rec_counted("fail", MOUNT_NOT, false, "boot-complete", true);
    h.rec_counted(
        "fail",
        "cannot import ZFS pool 'tank' (I/O error)",
        false,
        "boot-complete",
        true,
    );
    h.set_cursor(0, false);
    h.run(None);
    assert!(h.calls().is_empty(), "counted fails must hold for the pass");
    h.rec(
        "pass",
        "blessed via systemd-bless-boot",
        false,
        "boot-complete",
    );
    h.run(None);
    let calls = h.calls();
    assert!(calls.contains("recovered on slot a"), "{calls}");
    assert!(
        calls.contains(MOUNT_NOT),
        "rollback must carry the first fail reason: {calls}"
    );
    assert!(
        calls.contains("cannot import ZFS pool"),
        "rollback must carry the second fail reason (first-only rollback): {calls}"
    );
    assert_eq!(h.cursor_index(), 3);
}
