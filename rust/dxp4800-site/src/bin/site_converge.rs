//! `dxp4800-site-converge`: converge the host toward the site YAML declaration.
//!
//! Rust port of `updater/site_converge.py`. Same CLI
//! (`--config PATH [--dry-run]`), same receipts, same exit codes.

use std::path::PathBuf;

fn usage() -> ! {
    eprintln!("usage: dxp4800-site-converge --config <site.yaml> [--dry-run]");
    std::process::exit(2);
}

fn main() {
    let mut config: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config = args.next().map(PathBuf::from),
            "--dry-run" => dry_run = true,
            _ => usage(),
        }
    }
    let Some(config) = config else { usage() };
    std::process::exit(dxp4800_site::converge::run(&config, dry_run));
}
