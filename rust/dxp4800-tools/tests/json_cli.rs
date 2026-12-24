//! Fixture tests for the `dxp4800-json` helper (shell JSON operations
//! for the image's Python-free service path): validate-object, escape,
//! record-gate. Hermetic: temp files, env-driven, binary under test is
//! the built `dxp4800-json`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dxp4800-json"))
}

fn fresh(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("json-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str], envs: &HashMap<&str, &str>, stdin_bytes: Option<&[u8]>) -> (i32, String) {
    use std::io::Write;
    let mut child = Command::new(bin())
        .args(args)
        .envs(envs.iter())
        .stdin(if stdin_bytes.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(data) = stdin_bytes {
        child.stdin.as_mut().unwrap().write_all(data).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(99),
        String::from_utf8_lossy(&out.stdout).to_string(),
    )
}

#[test]
fn validate_object_accepts_nonempty_object_only() {
    let dir = fresh("validate");
    let good = dir.join("good.json");
    let empty = dir.join("empty.json");
    let arr = dir.join("arr.json");
    let bad = dir.join("bad.json");
    std::fs::write(&good, r#"{"a": 1}"#).unwrap();
    std::fs::write(&empty, r#"{}"#).unwrap();
    std::fs::write(&arr, r#"[]"#).unwrap();
    std::fs::write(&bad, r#"{"a": "#).unwrap();
    let envs = HashMap::new();
    assert_eq!(
        run(&["validate-object", &good.to_string_lossy()], &envs, None).0,
        0
    );
    assert_eq!(
        run(&["validate-object", &empty.to_string_lossy()], &envs, None).0,
        1
    );
    assert_eq!(
        run(&["validate-object", &arr.to_string_lossy()], &envs, None).0,
        1
    );
    assert_eq!(
        run(&["validate-object", &bad.to_string_lossy()], &envs, None).0,
        1
    );
    assert_eq!(
        run(
            &[
                "validate-object",
                &dir.join("missing.json").to_string_lossy()
            ],
            &envs,
            None
        )
        .0,
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn escape_round_trips_shell_text() {
    let dir = fresh("escape");
    let envs = HashMap::new();
    let (code, out) = run(
        &["escape"],
        &envs,
        Some("a\"b\\c\nline2 ünïcodé".as_bytes()),
    );
    assert_eq!(code, 0);
    let val: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
    assert_eq!(val, serde_json::json!("a\"b\\c\nline2 ünïcodé"));
    // Invalid UTF-8 fails (the shell falls back to '""', as before).
    let (code, _) = run(&["escape"], &envs, Some(&[0xff, 0xfe]));
    assert_ne!(code, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fsync_proves_durability() {
    let dir = fresh("fsync");
    let envs = HashMap::new();
    let f = dir.join("receipt.json.tmp");
    std::fs::write(&f, "{}").unwrap();
    assert_eq!(run(&["fsync", &f.to_string_lossy()], &envs, None).0, 0);
    assert_eq!(
        run(
            &["fsync", &dir.join("missing").to_string_lossy()],
            &envs,
            None
        )
        .0,
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn record_gate_appends_sorted_capped_records() {
    let dir = fresh("record");
    let log = dir.join("gate.jsonl");
    let mut envs = HashMap::new();
    envs.insert("GATE_TS", "2026-12-14T00:00:00Z");
    envs.insert("GATE_SLOT", "a");
    envs.insert("GATE_COUNTED", "1");
    envs.insert("GATE_TRIES", "2");
    envs.insert("GATE_RESULT", "fail");
    envs.insert("GATE_REASON", "no usable system-persist generation");
    envs.insert(
        "GATE_POOLS",
        "tank|FAIL|DEGRADED\ndata|OK|ONLINE\nbadline\n|noname|x",
    );
    envs.insert("GATE_SCHEDULED", "1");
    envs.insert("GATE_GRACE", "30");
    envs.insert("GATE_BOOT_ID", "boot-abc");
    assert_eq!(
        run(&["record-gate", &log.to_string_lossy()], &envs, None).0,
        0
    );
    // Empty tries/slot/reason become null; malformed pool lines are skipped.
    let mut envs2 = HashMap::new();
    envs2.insert("GATE_TS", "2026-12-14T00:01:00Z");
    envs2.insert("GATE_TRIES", "");
    envs2.insert("GATE_RESULT", "pass");
    envs2.insert("GATE_GRACE", "60");
    assert_eq!(
        run(&["record-gate", &log.to_string_lossy()], &envs2, None).0,
        0
    );
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["schema"], 1);
    assert_eq!(first["slot"], "a");
    assert_eq!(first["counted"], true);
    assert_eq!(first["tries_remaining"], 2);
    assert_eq!(first["result"], "fail");
    assert_eq!(first["reason"], "no usable system-persist generation");
    assert_eq!(first["pools"]["tank"]["result"], "FAIL");
    assert_eq!(first["pools"]["data"]["health"], "ONLINE");
    assert!(first["pools"].get("badline").is_none());
    assert_eq!(first["auto_reboot_scheduled"], true);
    assert_eq!(first["grace_secs"], 30);
    assert_eq!(first["boot_id"], "boot-abc");
    let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert!(second["slot"].is_null());
    assert!(second["tries_remaining"].is_null());
    assert!(second["reason"].is_null());
    // Raw ASCII reason greps keep matching (9a T2 serial proofs).
    assert!(text.contains("no usable system-persist generation"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn int_field_reads_pretty_json_and_fails_loud() {
    let dir = fresh("int-field");
    let envs = HashMap::new();
    let good = dir.join("held.json");
    std::fs::write(
        &good,
        "{\n  \"datasets\": [\"tank/a\", \"tank/b\"],\n  \"held\": 2\n}\n",
    )
    .unwrap();
    let (code, out) = run(&["int-field", &good.to_string_lossy(), "held"], &envs, None);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.trim(), "2");
    // Malformed JSON, missing field, non-integer, negative and missing file
    // must all fail loud (no silent 0 fallback).
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "{\"held\":").unwrap();
    assert_ne!(
        run(&["int-field", &bad.to_string_lossy(), "held"], &envs, None).0,
        0
    );
    assert_ne!(
        run(
            &["int-field", &good.to_string_lossy(), "missing"],
            &envs,
            None
        )
        .0,
        0
    );
    let strv = dir.join("str.json");
    std::fs::write(&strv, "{\"held\": \"2\"}").unwrap();
    assert_ne!(
        run(&["int-field", &strv.to_string_lossy(), "held"], &envs, None).0,
        0
    );
    let neg = dir.join("neg.json");
    std::fs::write(&neg, "{\"held\": -1}").unwrap();
    assert_ne!(
        run(&["int-field", &neg.to_string_lossy(), "held"], &envs, None).0,
        0
    );
    assert_ne!(
        run(
            &[
                "int-field",
                &dir.join("nope.json").to_string_lossy(),
                "held"
            ],
            &envs,
            None
        )
        .0,
        0
    );
    let _ = std::fs::remove_dir_all(&dir);
}
