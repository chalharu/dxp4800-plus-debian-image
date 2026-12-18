//! `dxp4800-json`: tiny JSON/file operations for shell scripts.
//!
//! The OS image runs no Python services, but several shell
//! entrypoints need exact JSON handling the shell cannot do faithfully
//! by hand (quoting/backslash/control-char escaping, strict object
//! validation, atomic JSONL appends):
//! - `validate-object FILE`: exit 0 iff FILE parses as a non-empty JSON
//!   object (generation.json checks in early-config and boot-complete,
//!   receipt-tmp check in converge-onfailure).
//! - `escape`: read stdin bytes, print the JSON string literal (+newline).
//!   Invalid UTF-8 fails (the shell falls back to `""`, same as the old
//!   Python `json.dumps(sys.stdin.read())` which raised on decode).
//! - `fsync FILE`: fsync the file (receipt durability before rename).
//! - `record-gate LOGFILE`: append one schema-1 boot-gate record built
//!   from the `GATE_*` environment (faithful port of the record block
//!   once embedded in boot-complete): pools from `GATE_POOLS` lines,
//!   `tries_remaining` only for all-digit input, empty slot/reason as
//!   null, last-200-lines cap, atomic tmp+rename write. Any I/O failure
//!   exits nonzero (the caller treats it as best-effort, as before).
//!
//! Encoding note: strings are emitted as UTF-8 (serde_json default),
//! not `\uXXXX`-escaped ASCII (Python `ensure_ascii`). Both are valid
//! JSON for every consumer (gate-watch, receipts readers); raw greps on
//! ASCII reason strings match byte-identically.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::json;

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-json (validate-object FILE | escape | fsync FILE | record-gate LOGFILE | int-field FILE KEY)"
    );
    std::process::exit(2);
}

fn cmd_validate_object(file: &PathBuf) -> i32 {
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", file.display());
            return 1;
        }
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {} is not UTF-8: {e}", file.display());
            return 1;
        }
    };
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(map)) if !map.is_empty() => 0,
        Ok(_) => {
            eprintln!("error: {} is not a non-empty JSON object", file.display());
            1
        }
        Err(e) => {
            eprintln!("error: {} does not parse: {e}", file.display());
            1
        }
    }
}

fn cmd_escape() -> i32 {
    use std::io::Read;
    let mut bytes = Vec::new();
    if std::io::stdin().read_to_end(&mut bytes).is_err() {
        eprintln!("error: cannot read stdin");
        return 1;
    }
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            eprintln!("error: stdin is not valid UTF-8");
            return 1;
        }
    };
    match serde_json::to_string(&text) {
        Ok(lit) => {
            println!("{lit}");
            0
        }
        Err(e) => {
            eprintln!("error: cannot encode JSON string: {e}");
            1
        }
    }
}

fn cmd_int_field(file: &PathBuf, key: &str) -> i32 {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", file.display());
            return 1;
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {} does not parse as JSON: {e}", file.display());
            return 1;
        }
    };
    let Some(obj) = value.as_object() else {
        eprintln!("error: {} is not a JSON object", file.display());
        return 1;
    };
    let Some(v) = obj.get(key) else {
        eprintln!("error: {} has no field {key:?}", file.display());
        return 1;
    };
    if let Some(n) = v.as_u64() {
        println!("{n}");
        return 0;
    }
    eprintln!(
        "error: {} field {key:?} is not a non-negative integer",
        file.display()
    );
    1
}

fn cmd_fsync(file: &PathBuf) -> i32 {
    match std::fs::File::open(file) {
        Ok(f) => match f.sync_all() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: fsync {} failed: {e}", file.display());
                1
            }
        },
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", file.display());
            1
        }
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn cmd_record_gate(log: &PathBuf) -> i32 {
    let mut pools: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for line in env("GATE_POOLS").lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() == 3 && !parts[0].is_empty() {
            pools.insert(
                parts[0].to_string(),
                BTreeMap::from([
                    ("result".to_string(), parts[1].to_string()),
                    ("health".to_string(), parts[2].to_string()),
                ]),
            );
        }
    }
    let tries_raw = env("GATE_TRIES");
    let tries: Option<i64> =
        if tries_raw.bytes().all(|b| b.is_ascii_digit()) && !tries_raw.is_empty() {
            tries_raw.parse().ok()
        } else {
            None
        };
    let slot = env("GATE_SLOT");
    let reason = env("GATE_REASON");
    let grace: i64 = match std::env::var("GATE_GRACE") {
        // Mirror the old Python default exactly: unset means 60, while
        // an explicitly empty/non-numeric value fails (as int("") did).
        Err(_) => 60,
        Ok(raw) => match raw.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("error: GATE_GRACE is not an integer");
                return 1;
            }
        },
    };
    let mut rec = BTreeMap::new();
    rec.insert("schema".to_string(), json!(1));
    rec.insert("ts".to_string(), json!(env("GATE_TS")));
    rec.insert(
        "slot".to_string(),
        if slot.is_empty() {
            serde_json::Value::Null
        } else {
            json!(slot)
        },
    );
    rec.insert("counted".to_string(), json!(env("GATE_COUNTED") == "1"));
    rec.insert(
        "tries_remaining".to_string(),
        tries.map_or(serde_json::Value::Null, |t| json!(t)),
    );
    rec.insert("result".to_string(), json!(env("GATE_RESULT")));
    rec.insert(
        "reason".to_string(),
        if reason.is_empty() {
            serde_json::Value::Null
        } else {
            json!(reason)
        },
    );
    rec.insert("pools".to_string(), json!(pools));
    rec.insert(
        "auto_reboot_scheduled".to_string(),
        json!(env("GATE_SCHEDULED") == "1"),
    );
    rec.insert("grace_secs".to_string(), json!(grace));
    // Review-1 item-5: scope a verdict to the boot that wrote it, so a
    // harness can never accept a stale pass record from an earlier boot.
    let boot_id = env("GATE_BOOT_ID");
    rec.insert(
        "boot_id".to_string(),
        if boot_id.is_empty() {
            serde_json::Value::Null
        } else {
            json!(boot_id)
        },
    );
    let line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());

    // Mirror Python splitlines() for \n-terminated logs: drop only
    // the single trailing empty from the final newline (blank lines
    // mid-log, which our writers never emit, are preserved as-is).
    let mut lines: Vec<String> = match std::fs::read(log) {
        Ok(bytes) => {
            let mut v: Vec<String> = String::from_utf8_lossy(&bytes)
                .split('\n')
                .map(str::to_string)
                .collect();
            if v.last().is_some_and(|l| l.is_empty()) {
                v.pop();
            }
            v
        }
        Err(_) => Vec::new(),
    };
    lines.push(line);
    if lines.len() > 200 {
        lines = lines[lines.len() - 200..].to_vec();
    }
    let tmp = log.with_extension("tmp");
    // fsync the data before rename: a hard kill must never leave a
    // 0-byte gate log (the notify side reads it after reboot).
    let write_ok = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut fh = std::fs::File::create(&tmp)?;
        fh.write_all(lines.join("\n").as_bytes())?;
        fh.write_all(b"\n")?;
        fh.sync_all()?;
        Ok(())
    })()
    .is_ok();
    if !write_ok {
        eprintln!("error: cannot write {}", tmp.display());
        return 1;
    }
    if std::fs::rename(&tmp, log).is_err() {
        eprintln!("error: cannot replace {}", log.display());
        return 1;
    }
    if let Some(dir) = log.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    0
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let Some(command) = argv.next() else { usage() };
    let code = match command.as_str() {
        "validate-object" => match argv.next() {
            Some(f) => cmd_validate_object(&PathBuf::from(f)),
            None => usage(),
        },
        "escape" => cmd_escape(),
        "fsync" => match argv.next() {
            Some(f) => cmd_fsync(&PathBuf::from(f)),
            None => usage(),
        },
        "record-gate" => match argv.next() {
            Some(f) => cmd_record_gate(&PathBuf::from(f)),
            None => usage(),
        },
        "int-field" => match (argv.next(), argv.next()) {
            (Some(f), Some(key)) => cmd_int_field(&PathBuf::from(f), &key),
            _ => usage(),
        },
        _ => usage(),
    };
    std::process::exit(code);
}
