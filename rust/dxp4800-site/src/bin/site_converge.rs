//! `dxp4800-site-converge`: converge the host toward the site YAML declaration.
//!
//! Rust port of `updater/site_converge.py`. Same CLI
//! (`--config PATH [--dry-run]`), same receipts, same exit codes.

use std::path::PathBuf;

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-site-converge --config <site.yaml> [--dry-run] [--print-adoption-plan]"
    );
    std::process::exit(2);
}

fn main() {
    let mut config: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut print_adoption = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config = args.next().map(PathBuf::from),
            "--dry-run" => dry_run = true,
            "--print-adoption-plan" => print_adoption = true,
            _ => usage(),
        }
    }
    if print_adoption {
        std::process::exit(print_adoption_plan());
    }
    let Some(config) = config else { usage() };
    std::process::exit(dxp4800_site::converge::run(&config, dry_run));
}

/// Alpha.16.1 item 3 (batch adoption): print the one-shot approval template
/// covering every held adoption item in the last persisted datasets plan.
/// The operator reviews this JSON and places it at the approval path; the
/// double key (adopt + approve_destructive) is preserved.
fn print_adoption_plan() -> i32 {
    let state_dir = std::env::var("DXP4800_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/persist/dxp4800-converge"));
    let plan_path = state_dir.join("datasets-plan.json");
    let text = match std::fs::read_to_string(&plan_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "no datasets plan at {} ({e}); run converge once first",
                plan_path.display()
            );
            return 2;
        }
    };
    let plan: dxp4800_site::datasets::Plan = match serde_json::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("datasets plan unreadable: {e}");
            return 2;
        }
    };
    let template = dxp4800_site::datasets::adoption_approval_template(&plan);
    match serde_json::to_string_pretty(&template) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("cannot render adoption template: {e}");
            2
        }
    }
}
