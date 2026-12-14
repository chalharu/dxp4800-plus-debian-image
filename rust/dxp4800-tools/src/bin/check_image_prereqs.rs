//! `dxp4800-check-image-prereqs`: prove the image ships every package
//! the updater requires.
//!
//! Rust port of `tools/check-image-prereqs.py`. Parses
//! `require <command> <package>` lines from shell scripts and asserts
//! each package is in the mkosi manifest (`--expect` adds host daemons
//! nothing invokes at deploy time). `require_ci` lines are deliberately
//! NOT parsed. Same stdout/stderr shapes, same exit codes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use regex::Regex;
use serde_json::Value;

fn usage() -> ! {
    eprintln!("usage: dxp4800-check-image-prereqs --manifest FILE [--expect PKG]... scripts...");
    std::process::exit(2);
}

fn required_packages(scripts: &[PathBuf]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let re = Regex::new(r"^[ \t]*require[ \t]+(\S+)[ \t]+(\S+)")
        .map_err(|e| format!("bad require pattern: {e}"))?;
    let mut required: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in scripts {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        for line in text.lines() {
            if let Some(caps) = re.captures(line) {
                required
                    .entry(caps[2].to_string())
                    .or_default()
                    .push(format!("{}:{}", path.display(), &caps[1]));
            }
        }
    }
    Ok(required)
}

fn manifest_packages(path: &PathBuf) -> Result<BTreeSet<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
    let manifest: Value =
        serde_json::from_str(&text).map_err(|e| format!("bad manifest JSON: {e}"))?;
    let items: &[Value] = match &manifest {
        Value::Object(map) => map
            .get("packages")
            .or_else(|| map.get("Packages"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
        Value::Array(items) => items,
        _ => {
            return Err("unrecognized manifest shape".to_string());
        }
    };
    let mut names = BTreeSet::new();
    for entry in items {
        match entry {
            Value::Object(map) => {
                names.insert(
                    map.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                        .to_string(),
                );
            }
            Value::String(s) => {
                names.insert(s.clone());
            }
            other => {
                names.insert(other.to_string());
            }
        }
    }
    Ok(names)
}

fn main() {
    let mut manifest: Option<PathBuf> = None;
    let mut expects: Vec<String> = Vec::new();
    let mut scripts: Vec<PathBuf> = Vec::new();
    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => {
                manifest = args.next().map(PathBuf::from);
            }
            "--expect" => {
                if let Some(pkg) = args.next() {
                    expects.push(pkg);
                } else {
                    usage();
                }
            }
            _ => scripts.push(PathBuf::from(arg)),
        }
    }
    let Some(manifest) = manifest else { usage() };
    if scripts.is_empty() {
        usage();
    }
    let mut required = required_packages(&scripts).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    for extra in expects {
        required
            .entry(extra)
            .or_default()
            .push("--expect".to_string());
    }
    if required.is_empty() {
        eprintln!("error: no require lines found in the given scripts");
        std::process::exit(2);
    }
    let shipped = manifest_packages(&manifest).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    println!(
        "required packages: {}; manifest packages: {}",
        required.len(),
        shipped.len()
    );
    let missing: Vec<&String> = required.keys().filter(|k| !shipped.contains(*k)).collect();
    if !missing.is_empty() {
        for name in &missing {
            let users = required[*name].join(", ");
            eprintln!("error: manifest lacks '{name}' (required by {users})");
        }
        std::process::exit(1);
    }
    let mut names: Vec<&String> = required.keys().collect();
    names.sort();
    let joined = names
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    println!("all required packages ship in the image: {joined}");
}
