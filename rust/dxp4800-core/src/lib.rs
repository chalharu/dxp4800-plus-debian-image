//! Shared primitives for the DXP4800 Rust updater.
//!
//! Byte-level behavior mirrors the Python implementation these crates
//! replace, so receipts, generations and gate records stay identical:
//! - tmp-file + rename + fsync + directory fsync on every write;
//! - JSON with sorted keys and 2-space indent (Python `json.dump`
//!   `sort_keys=True, indent=2` byte shape, including `ensure_ascii`
//!   escaping);
//! - Python `repr()` emulation for values embedded in error strings;
//! - `re.match` (start-anchored) semantics.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

/// Atomically write `bytes` to `path` (tmp + rename), best-effort fsync
/// of the file and its directory, then chmod. Mirrors the Python outbox
/// / receipt / state discipline: a power loss between write and commit
/// must never leave a torn file, and fsync failures on exotic
/// filesystems are tolerated while rename failures propagate.
pub fn fsync_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string()),
        std::process::id()
    ));
    {
        let mut fh = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        fh.write_all(bytes)?;
        fh.flush()?;
        let _ = fh.sync_all();
    }
    fs::rename(&tmp, path)?;
    if let Ok(dirfh) = File::open(dir) {
        let _ = dirfh.sync_all();
    }
    Ok(())
}

/// Read a JSON file; missing/unparseable/non-object reads as None
/// (callers decide loud vs quiet, mirroring the Python readers).
pub fn read_json_file(path: &Path) -> Option<Value> {
    let data = fs::read(path).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Serialize `value` exactly like Python
/// `json.dump(value, sort_keys=True, indent=2)` + trailing newline:
/// sorted keys, 2-space indent, `", "`/`": "` separators and
/// `ensure_ascii` escaping.
pub fn json_sorted_string(value: &Value) -> String {
    let mut out = String::new();
    write_json_pretty(value, &mut out, 0);
    out.push('\n');
    out
}

/// Non-pretty variant (`json.dumps(value, sort_keys=True)`).
pub fn json_sorted_compact(value: &Value) -> String {
    let mut out = String::new();
    write_json_compact(value, &mut out);
    out
}

/// Write the pretty JSON file (sorted keys, indent 2, trailing newline).
pub fn write_json_sorted(path: &Path, value: &Value, mode: u32) -> std::io::Result<()> {
    fsync_write(path, json_sorted_string(value).as_bytes(), mode)
}

fn write_json_pretty(value: &Value, out: &mut String, level: usize) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat((level + 1) * 2));
                write_json_pretty(item, out, level + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(level * 2));
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat((level + 1) * 2));
                write_json_string(k, out);
                out.push_str(": ");
                write_json_pretty(v, out, level + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(level * 2));
            out.push('}');
        }
    }
}

fn write_json_compact(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_compact(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_string(k, out);
                out.push_str(": ");
                write_json_compact(v, out);
            }
            out.push('}');
        }
    }
}

/// Python `ensure_ascii=True` string escaping.
fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let n = c as u32;
                if n > 0xffff {
                    let v = n - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                } else {
                    out.push_str(&format!("\\u{n:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Python `repr()` emulation for values embedded in error strings.
/// Container order is insertion order (Python dict order, not sorted).
pub fn py_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => py_repr_str(s),
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(py_repr).collect();
            format!("[{}]", inner.join(", "))
        }
        Value::Object(map) => {
            let inner: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

fn py_repr_str(s: &str) -> String {
    let needs_double = s.contains('\'') && !s.contains('"');
    let quote = if needs_double { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Python `re.match` semantics: anchored at the start of the value
/// (not a full match). Returns the invalid-pattern error instead of
/// panicking, so declaration-supplied patterns fail loud at the call
/// site like the Python `re.error`.
pub fn py_match(pattern: &str, value: &str) -> Result<bool, String> {
    let anchored = format!("(?:{pattern})");
    let rx = Regex::new(&format!("^(?:{anchored})"))
        .map_err(|e| format!("bad pattern {pattern}: {e}"))?;
    Ok(rx.is_match(value))
}

/// Run a command; on failure return the Python `run_cmd` shaped error:
/// `{what} failed (exit {rc}): {stderr-or-stdout, trimmed, 500 chars}`.
pub fn run(argv: &[&str], what: &str) -> Result<std::process::Output, String> {
    let (prog, args) = argv.split_first().expect("run needs argv[0]");
    let proc = std::process::Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{what} spawn failed: {e}"))?;
    if proc.status.success() {
        return Ok(proc);
    }
    let rc = proc
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".to_string());
    let text = if proc.stderr.is_empty() {
        String::from_utf8_lossy(&proc.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&proc.stderr).into_owned()
    };
    let mut tail: String = text.trim().chars().take(500).collect();
    if tail.is_empty() {
        tail = "(no output)".to_string();
    }
    Err(format!("{what} failed (exit {rc}): {tail}"))
}

/// SHA-256 hex of a file's bytes (None on read failure).
pub fn sha256_hex_file(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    Some(sha256_hex_bytes(&data))
}

/// SHA-256 hex of bytes (pure-Rust SHA-256, no external crates).
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, c) in block.as_chunks::<4>().0.iter().enumerate().take(16) {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|w| format!("{w:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_sorted_matches_python_dump() {
        let v = json!({"b": [2, 1], "a": {"z": null, "m": "x"}});
        let s = json_sorted_string(&v);
        assert_eq!(
            s,
            "{\n  \"a\": {\n    \"m\": \"x\",\n    \"z\": null\n  },\n  \"b\": [\n    2,\n    1\n  ]\n}\n"
        );
        let c = json_sorted_compact(&v);
        assert_eq!(c, "{\"a\": {\"m\": \"x\", \"z\": null}, \"b\": [2, 1]}");
    }

    #[test]
    fn json_escapes_non_ascii_like_ensure_ascii() {
        let v = json!("héllo→");
        assert_eq!(json_sorted_compact(&v), "\"h\\u00e9llo\\u2192\"");
    }

    #[test]
    fn py_repr_shapes() {
        assert_eq!(py_repr(&json!("a'b")), "\"a'b\"");
        assert_eq!(py_repr(&json!("ab")), "'ab'");
        assert_eq!(py_repr(&json!(true)), "True");
        assert_eq!(py_repr(&Value::Null), "None");
        assert_eq!(py_repr(&json!([1, "x"])), "[1, 'x']");
    }

    #[test]
    fn match_is_start_anchored_not_full() {
        assert!(py_match(r"^[0-9a-f]{64}$", &"ab".repeat(32)).unwrap());
        assert!(py_match("abc", "abcdef").unwrap());
        assert!(!py_match("abc", "xabc").unwrap());
        assert!(py_match("abc", "abcx").unwrap());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
