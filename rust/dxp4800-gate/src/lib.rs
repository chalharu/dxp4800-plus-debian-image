//! Gate-event watcher (Rust port of `site-services/notify/gate-watch`).
//!
//! Reads `@persist/dxp4800-boot-gate.jsonl`, advances a cursor in
//! `@persist`, and sends AT MOST one mail per determined story via the
//! notify sender subprocess (never imported):
//! - fail(s) followed by a pass → one rollback/recovered mail, advance;
//! - a pass with degraded=true → one degraded-boot mail (image
//!   defaults, or a limping mirror on a converged host — alpha.15
//!   item-1), advance (with the degraded rescue holding pending fails);
//! - only healthy passes → advance silently; only fails → hold.
//!
//! Exit-code contract with the sender mirrors the Python tool
//! (0/1 advance, anything else holds). First run initializes the
//! cursor at the end (no backlog spam).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use dxp4800_core::{fsync_write, json_sorted_string, py_repr, read_json_file};
use serde_json::Value;

pub const DEFAULT_LOG: &str = "/persist/dxp4800-boot-gate.jsonl";
pub const DEFAULT_CURSOR: &str = "/persist/dxp4800-notify/gate-cursor.json";
pub const DEFAULT_SENDER: &str = "/usr/libexec/dxp4800/notify-enqueue";

/// Non-empty stripped lines of the gate log (missing file reads as empty).
pub fn load_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Cursor object (missing/unparseable reads as empty, like the Python tool).
pub fn load_cursor(path: &Path) -> BTreeMap<String, Value> {
    match read_json_file(path) {
        Some(Value::Object(map)) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

/// Atomic cursor write (tmp + rename + fsync + dir fsync, best effort —
/// a failure prints a loud line, mirroring the Python tool).
pub fn save_cursor(path: &Path, cursor: &BTreeMap<String, Value>) {
    let obj = Value::Object(cursor.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
    let text = json_sorted_string(&obj);
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        println!("gate-watch: cannot write cursor {}: {e}", path.display());
        return;
    }
    if let Err(e) = fsync_write(path, text.as_bytes(), 0o644) {
        println!("gate-watch: cannot write cursor {}: {e}", path.display());
    }
}

/// Only boot-complete records are gate verdicts: early-config writes a
/// pass record on every boot (degraded or applied) which must not
/// satisfy the fail→pass recovery matcher.
pub fn is_gate_verdict(record: &Value) -> bool {
    record
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("boot-complete")
        == "boot-complete"
}

pub fn parse_records(lines: &[String]) -> Vec<Value> {
    let mut recs = Vec::new();
    for line in lines {
        if let Ok(Value::Object(_)) = serde_json::from_str::<Value>(line) {
            let rec: Value = serde_json::from_str(line).unwrap();
            if rec.get("schema").and_then(Value::as_u64) == Some(1) {
                recs.push(rec);
            }
        }
    }
    recs
}

#[derive(Debug, Clone)]
pub struct Story {
    pub kind: String,
    pub pool: String,
    pub first_ts: String,
    pub pass_ts: String,
    pub fail_count: usize,
    pub from_slot: Option<String>,
    pub to_slot: Option<String>,
    pub auto_reboot: String,
    /// Gate reason carried into the mail body (review-1 item-3: an
    /// uncounted mount failure must say what failed, not only that it did).
    pub reason: String,
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string()
}

fn opt_str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

pub fn mail_text(story: &Story) -> String {
    let host = hostname();
    format!(
        "host: {host}\nevent: {}\npool: {}\nfirst failure: {}\nrecovered: {}\nfailed boots: {}\nauto reboot: {}\nfrom slot: {} -> slot: {}\nreason: {}\n",
        story.kind,
        story.pool,
        story.first_ts,
        story.pass_ts,
        story.fail_count,
        story.auto_reboot,
        story.from_slot.as_deref().unwrap_or("?"),
        story.to_slot.as_deref().unwrap_or("?"),
        if story.reason.is_empty() {
            "-"
        } else {
            story.reason.as_str()
        },
    )
}

fn hostname() -> String {
    // os.uname().nodename: the kernel's live hostname.
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Decide the story for a window of NEW records.
/// Returns (story, advance): advance=true moves the cursor to the end;
/// advance=false holds it for pending fails.
pub fn decide(records: &[Value]) -> (Option<Story>, bool) {
    let verdicts: Vec<&Value> = records.iter().filter(|r| is_gate_verdict(r)).collect();
    let fails: Vec<&Value> = verdicts
        .iter()
        .filter(|r| r.get("result").and_then(Value::as_str) == Some("fail"))
        .copied()
        .collect();
    let passes: Vec<&Value> = verdicts
        .iter()
        .filter(|r| r.get("result").and_then(Value::as_str) == Some("pass"))
        .copied()
        .collect();
    if !passes.is_empty() && !fails.is_empty() {
        let first_fail = fails[0];
        let last_pass = passes[passes.len() - 1];
        let mut pools: Vec<String> = fails
            .iter()
            .flat_map(|r| match r.get("pools") {
                Some(Value::Object(map)) => map.keys().cloned().collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();
        pools.sort();
        pools.dedup();
        let scheduled = fails
            .iter()
            .all(|r| r.get("auto_reboot_scheduled").is_some());
        let last_slot = opt_str_field(last_pass, "slot");
        let first_slot = opt_str_field(first_fail, "slot");
        let kind = if last_slot != first_slot {
            format!("rollback to slot {}", last_slot.as_deref().unwrap_or("?"))
        } else {
            format!("recovered on slot {}", last_slot.as_deref().unwrap_or("?"))
        };
        // Review5 item-2: the rollback mail must carry every fail reason
        // in the window, not just the first line (an uncounted mount plus
        // a helper-missing fail previously reported only the first).
        let mut seen: Vec<String> = Vec::new();
        for r in fails.iter() {
            let s = str_field(r, "reason");
            if !seen.contains(&s) {
                seen.push(s);
            }
        }
        let joined = seen.join(" // ");
        return (
            Some(Story {
                kind,
                pool: if pools.is_empty() {
                    "-".to_string()
                } else {
                    pools.join(",")
                },
                first_ts: str_field(first_fail, "ts"),
                pass_ts: str_field(last_pass, "ts"),
                fail_count: fails.len(),
                from_slot: first_slot,
                to_slot: last_slot,
                auto_reboot: if scheduled {
                    "scheduled".to_string()
                } else {
                    "not scheduled".to_string()
                },
                reason: joined,
            }),
            true,
        );
    }
    if !fails.is_empty() {
        // Review2 item-4: the mount-failure signal is the producer-stable
        // prefix `dxp4800-dataset-gate:` owned by site-services/zfs/
        // dataset-gate, not an English substring. It covers both the
        // not-mounted and the wrong-SOURCE cases
        // (`dataset <src> at <point> (effective source: <actual>)`) plus
        // the legacy mountpoint shape. Substring matching missed the
        // wrong-SOURCE case and held the cursor forever on uncounted boots.
        // Review3 item-5: an uncounted boot has no reboot to wait for, so
        // ANY uncounted fail must reach the operator, not just the mount
        // prefix (helper missing, pool import failures, ...). Mount keeps
        // its specific kind; other uncounted failures mail a generic
        // uncounted story. Mixed counted+uncounted windows mail the
        // uncounted story but HOLD for the counted rollback.
        let uncounted: Vec<&Value> = fails
            .iter()
            .filter(|r| r.get("counted") == Some(&Value::Bool(false)))
            .copied()
            .collect();
        let uncounted_mount: Vec<&Value> = uncounted
            .iter()
            .filter(|r| {
                r.get("reason")
                    .and_then(Value::as_str)
                    .map(|reason| reason.starts_with("dxp4800-dataset-gate:"))
                    .unwrap_or(false)
            })
            .copied()
            .collect();
        let mk_story = |records: &[&Value], kind: &str| -> Story {
            let last = records[records.len() - 1];
            let mut pools: Vec<String> = records
                .iter()
                .flat_map(|r| match r.get("pools") {
                    Some(Value::Object(map)) => map.keys().cloned().collect::<Vec<_>>(),
                    _ => Vec::new(),
                })
                .collect();
            pools.sort();
            pools.dedup();
            // Review4 item-2: every fail reason in the mailed window must
            // reach the operator in one mail (mount + non-mount sharing a
            // window previously lost the non-mount story). Join the
            // distinct reasons across ALL fails in the window, not just
            // the mailed subset's last line.
            let mut seen: Vec<String> = Vec::new();
            for r in fails.iter() {
                let s = str_field(r, "reason");
                if !seen.contains(&s) {
                    seen.push(s);
                }
            }
            let joined = if seen.is_empty() {
                str_field(last, "reason")
            } else {
                seen.join(" // ")
            };
            Story {
                kind: kind.to_string(),
                pool: if pools.is_empty() {
                    "-".to_string()
                } else {
                    pools.join(",")
                },
                first_ts: str_field(records[0], "ts"),
                pass_ts: str_field(last, "ts"),
                fail_count: records.len(),
                from_slot: opt_str_field(records[0], "slot"),
                to_slot: opt_str_field(last, "slot"),
                auto_reboot: "not scheduled (uncounted)".to_string(),
                reason: joined,
            }
        };
        if !uncounted.is_empty() && uncounted.len() == fails.len() {
            // Review5 item-2: every all-uncounted window mails and advances.
            // Holding a mount+non-mount mix forever suppresses the new
            // fail reason and stalls the cursor with no pass ever coming.
            // The joined reason already carries all window fails; the kind
            // stays mount-specific when any mount fail is present.
            if !uncounted_mount.is_empty() {
                return (
                    Some(mk_story(
                        &uncounted_mount,
                        "storage mount failure (uncounted boot; no reboot to wait for)",
                    )),
                    true,
                );
            }
            return (
                Some(mk_story(
                    &uncounted,
                    "uncounted boot failure (no reboot to wait for)",
                )),
                true,
            );
        }
        // Mixed window: an uncounted failure shares the window with a
        // counted fail. Mail the uncounted story now but HOLD the cursor
        // (mail+hold, like the degraded rescue): the counted fail keeps
        // its rollback story. Exactly-once via mount_mailed_to.
        if !uncounted.is_empty() {
            if !uncounted_mount.is_empty() {
                return (
                    Some(mk_story(
                        &uncounted_mount,
                        "storage mount failure (uncounted boot; no reboot to wait for)",
                    )),
                    false,
                );
            }
            return (
                Some(mk_story(
                    &uncounted,
                    "uncounted boot failure (no reboot to wait for)",
                )),
                false,
            );
        }
        return (None, false);
    }
    let degraded: Vec<&Value> = records
        .iter()
        .filter(|r| {
            r.get("result").and_then(Value::as_str) == Some("pass")
                && r.get("degraded") == Some(&Value::Bool(true))
        })
        .collect();
    if let Some(last) = degraded.last() {
        return (Some(degraded_story(last)), true);
    }
    (None, true)
}

pub fn degraded_story(last: &Value) -> Story {
    let reason = last.get("reason").and_then(Value::as_str).unwrap_or("");
    let kind = if reason.contains("root mirror limping") {
        "degraded boot (root mirror limping, single-lung boot)".to_string()
    } else {
        "degraded boot (image defaults, no usable generation)".to_string()
    };
    Story {
        kind,
        pool: "-".to_string(),
        first_ts: str_field(last, "ts"),
        pass_ts: str_field(last, "ts"),
        fail_count: 0,
        from_slot: opt_str_field(last, "slot"),
        to_slot: opt_str_field(last, "slot"),
        auto_reboot: "not scheduled".to_string(),
        reason: reason.to_string(),
    }
}

/// Rescue plan for a held window: the last degraded-pass record, its raw
/// position, and the count of gate FAILs before it.
pub fn rescue_plan(new_lines: &[String]) -> (Option<Value>, Option<usize>, usize) {
    let mut found: Option<Value> = None;
    let mut pos: Option<usize> = None;
    for (i, raw) in new_lines.iter().enumerate() {
        let Ok(Value::Object(_)) = serde_json::from_str::<Value>(raw) else {
            continue;
        };
        let rec: Value = serde_json::from_str(raw).unwrap();
        if rec.get("result").and_then(Value::as_str) == Some("pass")
            && rec.get("degraded") == Some(&Value::Bool(true))
        {
            found = Some(rec);
            pos = Some(i);
        }
    }
    let Some(p) = pos else {
        return (None, None, 0);
    };
    let mut pre = 0;
    for raw in &new_lines[..p] {
        if let Ok(rec) = serde_json::from_str::<Value>(raw)
            && is_gate_verdict(&rec)
            && rec.get("result").and_then(Value::as_str) == Some("fail")
        {
            pre += 1;
        }
    }
    (found, pos, pre)
}

pub fn rescue_degraded(new_lines: &[String]) -> (Option<Value>, Option<usize>) {
    let (found, pos, _) = rescue_plan(new_lines);
    (found, pos)
}

/// Monthly digest lines (read-only).
pub fn cmd_summary(log_path: &Path) -> i32 {
    let lines = load_lines(log_path);
    let recs = parse_records(&lines);
    let verdicts: Vec<&Value> = recs.iter().filter(|r| is_gate_verdict(r)).collect();
    let passes = verdicts
        .iter()
        .filter(|r| r.get("result").and_then(Value::as_str) == Some("pass"))
        .count();
    let fails: Vec<&Value> = verdicts
        .iter()
        .filter(|r| r.get("result").and_then(Value::as_str) == Some("fail"))
        .copied()
        .collect();
    let mut rollbacks = 0;
    let mut last: Option<&Value> = None;
    for rec in &verdicts {
        if rec.get("result").and_then(Value::as_str) == Some("fail") {
            last = Some(rec);
        } else if rec.get("result").and_then(Value::as_str) == Some("pass") && last.is_some() {
            rollbacks += 1;
            last = None;
        }
    }
    println!("boot/gate events: {passes} pass, {} fail", fails.len());
    println!("rollbacks (fail run followed by a pass): {rollbacks}");
    if verdicts.is_empty() {
        println!("last gate event: none recorded");
    } else {
        let v = verdicts[verdicts.len() - 1];
        println!(
            "last gate event: slot={} result={}",
            v.get("slot").and_then(Value::as_str).unwrap_or("?"),
            v.get("result").and_then(Value::as_str).unwrap_or("?")
        );
    }
    let mut fail_pools: Vec<String> = fails
        .iter()
        .flat_map(|r| match r.get("pools") {
            Some(Value::Object(map)) => map.keys().cloned().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();
    fail_pools.sort();
    fail_pools.dedup();
    if !fail_pools.is_empty() {
        println!("pools seen failing: {}", fail_pools.join(","));
    }
    let degraded_boots = recs
        .iter()
        .filter(|r| r.get("degraded") == Some(&Value::Bool(true)))
        .count();
    if degraded_boots > 0 {
        println!("degraded boots (image defaults): {degraded_boots}");
    }
    0
}

fn console_echo(line: &str) {
    if let Ok(mut fh) = std::fs::OpenOptions::new().write(true).open("/dev/console") {
        use std::io::Write;
        let _ = writeln!(fh, "{line}");
    }
}

pub struct WatchArgs {
    pub log: PathBuf,
    pub cursor: PathBuf,
    pub sender: String,
    pub dry_run: bool,
}

/// Watch one cycle. Returns the process exit code.
pub fn cmd_watch(args: &WatchArgs) -> i32 {
    let lines = load_lines(&args.log);
    let mut cursor = load_cursor(&args.cursor);
    let mut transient = false;
    if cursor.is_empty() {
        if args.dry_run {
            println!("gate-watch: no cursor yet (dry-run: evaluating without persisting)");
            cursor.insert("index".to_string(), Value::from(0));
            cursor.insert("pending".to_string(), Value::Bool(false));
            transient = true;
        } else {
            let mut fresh = BTreeMap::new();
            fresh.insert("index".to_string(), Value::from(lines.len() as u64));
            fresh.insert("pending".to_string(), Value::Bool(false));
            save_cursor(&args.cursor, &fresh);
            println!(
                "gate-watch: cursor initialized at end ({} records, no backlog mail)",
                lines.len()
            );
            return 0;
        }
    }
    let mut index = cursor
        .get("index")
        .and_then(Value::as_u64)
        .unwrap_or(lines.len() as u64) as usize;
    if index > lines.len() {
        println!(
            "gate-watch: WARNING log shrank/rotated under the cursor; resuming at end (unexamined tail is mailed as new)"
        );
        let pending = cursor
            .get("pending")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        index = if pending { 0 } else { lines.len() };
        cursor.remove("degraded_mailed_to");
        cursor.remove("mount_mailed_to");
    }
    let new_lines: Vec<String> = lines.get(index..).unwrap_or(&[]).to_vec();
    if new_lines.is_empty() {
        println!("gate-watch: no new gate records");
        return 0;
    }
    let parsed = parse_records(&new_lines);
    let (mut story, advance_end) = decide(&parsed);
    // Absolute advance target (Python: `advance` is True→end or an int
    // cursor index; False means hold).
    let mut advance_to: Option<usize> = if advance_end { Some(lines.len()) } else { None };
    let mut rescue_marker: Option<usize> = None;
    let mut mount_marker: Option<usize> = None;
    // Review2 item-4 mixed window: decide returns a mount story with
    // advance=false (mail the mount failure now, hold the window for the
    // ordinary fail's rollback). Suppress re-mail with a mailed marker,
    // mirroring the degraded rescue exactly-once guard.
    // Review5 item-2: the marker records the mailed window END
    // (lines.len()), not the start. An identical window suppresses;
    // an appended window re-mails with the new reasons joined, so a
    // stalled cursor never suppresses a novel failure.
    if story.is_some() && !advance_end {
        if cursor
            .get("mount_mailed_to")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            == Some(lines.len())
        {
            story = None;
            advance_to = None;
        } else {
            advance_to = Some(index);
            mount_marker = Some(lines.len());
        }
    }
    if story.is_none() && advance_to.is_none() && !args.dry_run {
        let (rescued, rescued_pos, pre_fails) = rescue_plan(&new_lines);
        if let (Some(rec), Some(rpos)) = (rescued, rescued_pos) {
            if pre_fails == 0 {
                story = Some(degraded_story(&rec));
                advance_to = Some(index + rpos + 1);
            } else if cursor
                .get("degraded_mailed_to")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                != Some(index + rpos)
            {
                story = Some(degraded_story(&rec));
                advance_to = Some(index);
                rescue_marker = Some(index + rpos);
            }
        }
    }
    if story.is_none() {
        if advance_to.is_none() {
            if !transient {
                cursor.insert("pending".to_string(), Value::Bool(true));
                save_cursor(&args.cursor, &cursor);
            }
            let fails = new_lines.iter().filter(|l| l.contains("\"fail\"")).count();
            println!(
                "gate-watch: {fails} new fail record(s), no pass yet; holding cursor (no mail until determined)"
            );
        } else {
            if !transient {
                cursor.insert("index".to_string(), Value::from(lines.len() as u64));
                cursor.insert("pending".to_string(), Value::Bool(false));
                cursor.remove("degraded_mailed_to");
                cursor.remove("mount_mailed_to");
                save_cursor(&args.cursor, &cursor);
            }
            println!("gate-watch: only passes, nothing to report");
        }
        return 0;
    }
    let story = story.unwrap();
    let subject = format!("DXP4800 gate: {} ({})", story.kind, story.pool);
    let body = mail_text(&story);
    if args.dry_run {
        println!(
            "[dry-run] would send subject={} via {}; cursor unchanged",
            py_repr(&Value::String(subject.clone())),
            args.sender
        );
        println!("--- body ---");
        print!("{body}");
        println!("--- end ---");
        return 0;
    }
    println!("gate-watch: determined {}; sending one mail", story.kind);
    console_echo(&format!("dxp4800-gate-watch: determined {}", story.kind));
    let queue_sender = Path::new(&args.sender)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "notify-enqueue")
        .unwrap_or(false);
    let proc = if queue_sender {
        Command::new(&args.sender)
            .args([
                "--socket",
                "/run/dxp4800/notify.sock",
                "--subject",
                &subject,
                "--body",
                &body,
                "--severity",
                "3",
                "--dedup-key",
                &format!("gate:{}:{}", story.kind, story.pool),
                "--correlation-group",
                &format!("gate:{}:{}", story.kind, story.pool),
                "--ack-timeout",
                "180",
            ])
            .output()
    } else {
        Command::new(&args.sender)
            .args([
                "send",
                "--subject",
                &subject,
                "--body",
                &body,
                "--tag",
                "gate-watch",
            ])
            .output()
    };
    let out = match proc {
        Err(e) => {
            println!("gate-watch: sender did not run ({e:?}); cursor held for retry");
            return 0;
        }
        Ok(o) => o,
    };
    print!("{}", String::from_utf8_lossy(&out.stdout));
    print!("{}", String::from_utf8_lossy(&out.stderr));

    let mailed = if out.status.code() == Some(0) {
        if !transient {
            cursor.insert(
                "index".to_string(),
                Value::from(advance_to.unwrap_or(lines.len()) as u64),
            );
            cursor.insert("pending".to_string(), Value::Bool(false));
            cursor.remove("degraded_mailed_to");
            cursor.remove("mount_mailed_to");
            if let Some(marker) = rescue_marker {
                cursor.insert("pending".to_string(), Value::Bool(true));
                cursor.insert("degraded_mailed_to".to_string(), Value::from(marker as u64));
            }
            if let Some(marker) = mount_marker {
                cursor.insert("pending".to_string(), Value::Bool(true));
                cursor.insert("mount_mailed_to".to_string(), Value::from(marker as u64));
            }
            save_cursor(&args.cursor, &cursor);
        }
        println!("gate-watch: sender delivered (cursor advanced)");
        true
    } else if out.status.code() == Some(1) {
        if !transient {
            cursor.insert(
                "index".to_string(),
                Value::from(advance_to.unwrap_or(lines.len()) as u64),
            );
            cursor.insert("pending".to_string(), Value::Bool(false));
            cursor.remove("degraded_mailed_to");
            cursor.remove("mount_mailed_to");
            if let Some(marker) = rescue_marker {
                cursor.insert("pending".to_string(), Value::Bool(true));
                cursor.insert("degraded_mailed_to".to_string(), Value::from(marker as u64));
            }
            if let Some(marker) = mount_marker {
                cursor.insert("pending".to_string(), Value::Bool(true));
                cursor.insert("mount_mailed_to".to_string(), Value::from(marker as u64));
            }
            save_cursor(&args.cursor, &cursor);
        }
        println!("gate-watch: sender queued (flush incomplete, outbox owns it; cursor advanced)");
        true
    } else {
        println!(
            "gate-watch: sender died before enqueue (exit {}); cursor held — fix credentials and the same story resends",
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        );
        false
    };
    if mailed {
        console_echo(&format!("dxp4800-gate-watch: mailed {}", story.kind));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let tails: Vec<&str> = combined
            .lines()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        for tail in tails {
            console_echo(&format!("dxp4800-gate-watch-sender: {tail}"));
        }
    }
    0
}
