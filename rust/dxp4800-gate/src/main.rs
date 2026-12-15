//! `gate-watch`: watch the boot-gate event log and mail on determined stories.
//!
//! Rust port of `site-services/notify/gate-watch`. Same CLI
//! (`--log/--cursor/--sender/--dry-run/--summary` plus
//! `NOTIFY_GATE_LOG/NOTIFY_GATE_CURSOR/NOTIFY_SENDER` overrides), same
//! stdout shapes, same exit codes.

use std::path::PathBuf;

use dxp4800_gate::{
    DEFAULT_CURSOR, DEFAULT_LOG, DEFAULT_SENDER, WatchArgs, cmd_summary, cmd_watch,
};

fn usage() -> ! {
    eprintln!(
        "usage: gate-watch [--log FILE] [--cursor FILE] [--sender CMD] [--dry-run] [--summary]"
    );
    std::process::exit(2);
}

fn main() {
    let mut log: Option<PathBuf> = None;
    let mut cursor: Option<PathBuf> = None;
    let mut sender: Option<String> = None;
    let mut dry_run = false;
    let mut summary = false;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--log" => log = args.next().map(PathBuf::from),
            "--cursor" => cursor = args.next().map(PathBuf::from),
            "--sender" => sender = args.next(),
            "--dry-run" => dry_run = true,
            "--summary" => summary = true,
            "-h" | "--help" => {
                println!("Watch the boot-gate event log and notify on determined rollbacks.");
                return;
            }
            _ => usage(),
        }
    }
    let nonempty = |v: Option<PathBuf>| v.filter(|p| !p.as_os_str().is_empty());
    let log = nonempty(log).unwrap_or_else(|| {
        PathBuf::from(
            std::env::var("NOTIFY_GATE_LOG")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| DEFAULT_LOG.to_string()),
        )
    });
    let cursor = nonempty(cursor).unwrap_or_else(|| {
        PathBuf::from(
            std::env::var("NOTIFY_GATE_CURSOR")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| DEFAULT_CURSOR.to_string()),
        )
    });
    let sender = sender.filter(|s| !s.is_empty()).unwrap_or_else(|| {
        std::env::var("NOTIFY_SENDER")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_SENDER.to_string())
    });
    // argparse `default=None` + `args.log or env or DEFAULT`: an explicit
    // empty --log falls back the same way (matches `or` semantics).
    let code = if summary {
        cmd_summary(&log)
    } else {
        cmd_watch(&WatchArgs {
            log,
            cursor,
            sender,
            dry_run,
        })
    };
    std::process::exit(code);
}
