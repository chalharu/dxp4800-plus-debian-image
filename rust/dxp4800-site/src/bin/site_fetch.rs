//! `dxp4800-site-fetch`: pull the site snapshot (GitOps fetch job).
//!
//! Rust port of `updater/site_fetch.py`. Same CLI
//! (`--site-yaml/--user-persist/--defaults/--state-dir`), same exit codes.

use std::path::PathBuf;

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-site-fetch [--site-yaml PATH] [--user-persist DIR] [--defaults PATH] [--state-dir DIR]"
    );
    std::process::exit(2);
}

fn main() {
    let mut site_yaml = PathBuf::from("/persist/user-persist/site.yaml");
    let mut user_persist = PathBuf::from("/persist/user-persist");
    let mut defaults = PathBuf::from("/etc/dxp4800/site-fetch.defaults");
    let mut state_dir: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--site-yaml" => site_yaml = args.next().map(PathBuf::from).unwrap_or_else(|| usage()),
            "--user-persist" => {
                user_persist = args.next().map(PathBuf::from).unwrap_or_else(|| usage())
            }
            "--defaults" => defaults = args.next().map(PathBuf::from).unwrap_or_else(|| usage()),
            "--state-dir" => state_dir = args.next().map(PathBuf::from),
            _ => usage(),
        }
    }
    let state_dir = state_dir.unwrap_or_else(|| {
        if dxp4800_site::converge::allow_env() {
            std::env::var("DXP4800_STATE_DIR")
                .ok()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/persist/dxp4800-converge"))
        } else {
            PathBuf::from("/persist/dxp4800-converge")
        }
    });
    std::process::exit(dxp4800_site::fetch::fetch_lock::run(
        &site_yaml,
        &user_persist,
        &defaults,
        &state_dir,
    ));
}
