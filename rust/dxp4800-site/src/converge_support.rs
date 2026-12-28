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
    pub site_generator: String,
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

/// Quarantine records whose verdict belongs to an older running base (or to
/// no recorded base at all, i.e. written before base scoping) no longer
/// apply: the failure may have been the converger's, not the declaration's
/// (alpha.16.4: a counted-rollback quarantine froze fetch forever after the
/// skew underneath was fixed). Lift them with a loud note so the
/// declaration gets exactly one retry per base; a declaration that still
/// fails is re-quarantined under the current base and stays quarantined.
/// Kept here (leaf shared by the converger and the fetcher) so neither
/// side grows a dependency on the other.
pub fn lift_stale_quarantines(state_dir: &std::path::Path, running: Option<&str>) -> Vec<String> {
    let Some(running) = running.filter(|r| !r.is_empty()) else {
        return Vec::new();
    };
    let mut lifted = Vec::new();
    let Ok(entries) = std::fs::read_dir(state_dir) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("quarantine-decl-") || !name.ends_with(".json") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        let recorded_base = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("base").and_then(Value::as_str).map(str::to_string));
        if recorded_base.as_deref() == Some(running) {
            continue;
        }
        if std::fs::remove_file(entry.path()).is_ok() {
            lifted.push(format!(
                "quarantine lifted for declaration {} (recorded under base {}, now running {running}; one loud retry)",
                &name["quarantine-decl-".len()..name.len() - ".json".len()],
                recorded_base.as_deref().unwrap_or("unknown"),
            ));
        }
    }
    lifted.sort();
    lifted
}
