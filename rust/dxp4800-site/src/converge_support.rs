//! Run paths and receipt logging shared by the converger and its phases.
//!
//! Leaf module by design: [`converge`](crate::converge) (orchestration)
//! and [`datasets`](crate::datasets) (a phase) both need these, and a
//! phase must never depend on its orchestrator. Keeping them here instead
//! of in `converge` avoids a `converge <-> datasets` circular dependency
//! (enforced by the cargo-coupling quality gate).

use std::path::PathBuf;

use serde_json::{Map, Value};

/// Host/tool paths, resolved once (ALLOW_ENV-gated exactly like Python).
#[derive(Debug, Clone)]
pub struct Paths {
    pub user_persist: PathBuf,
    pub system_persist: PathBuf,
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    pub version_file: PathBuf,
    pub update_sh: String,
    pub podman: String,
    pub systemctl: String,
    pub timedatectl: String,
    pub early_config: String,
    pub release_base: String,
    pub running_override: Option<String>,
    pub notify_override: Option<String>,
    pub no_reboot: bool,
    pub notify_send: String,
}

/// Loud stderr line (converge failures are never silent).
pub fn err(msg: &str) {
    eprintln!("site-converge: error: {msg}");
}

/// Append a note to the run receipt when the notes array exists.
pub(crate) fn note(receipt: &mut Map<String, Value>, text: &str) {
    if let Some(Value::Array(notes)) = receipt.get_mut("notes") {
        notes.push(Value::String(text.to_string()));
    }
}
