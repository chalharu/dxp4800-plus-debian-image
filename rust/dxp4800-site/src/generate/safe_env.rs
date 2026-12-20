//! Sandbox-safe env/timer guards and sops helpers (split from generate).

use super::*;

pub(crate) fn require_safe_timer(value: &str, field: &str) -> Result<String, String> {
    if unsafe_quadlet_re().is_match(value) || !safe_timer_re().is_match(value) {
        return Err(format!("{field}: unsafe systemd schedule {value:?}"));
    }
    Ok(value.to_string())
}

pub(crate) fn require_safe_duration(value: &str, field: &str) -> Result<String, String> {
    if unsafe_quadlet_re().is_match(value) || !safe_duration_re().is_match(value.trim()) {
        return Err(format!("{field}: unsafe duration {value:?}"));
    }
    Ok(value.to_string())
}

pub(crate) fn require_safe_env(key: &str, value: &str, field: &str) -> Result<(), String> {
    if !safe_env_key_re().is_match(key) {
        return Err(format!("{field}: bad env key {key:?}"));
    }
    if unsafe_quadlet_re().is_match(value) {
        return Err(format!("{field}: env value has newline {key:?}"));
    }
    Ok(())
}

pub fn sops_binary() -> Option<String> {
    let bundled = "/usr/bin/sops";
    if Path::new(bundled).is_file() && is_executable(bundled) {
        return Some(bundled.to_string());
    }
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
        && let Ok(ov) = std::env::var("SOPS_BIN")
        && !ov.is_empty()
    {
        return Some(ov);
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("sops");
            if candidate.is_file() && is_executable(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    if Path::new(SOPS_FALLBACK).is_file() && is_executable(Path::new(SOPS_FALLBACK)) {
        return Some(SOPS_FALLBACK.to_string());
    }
    None
}

#[cfg(unix)]
fn is_executable(path: impl AsRef<Path>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path.as_ref())
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: impl AsRef<Path>) -> bool {
    true
}

pub fn sops_decrypt_to_dotenv(sops_path: &Path, user_persist: &str) -> Result<String, String> {
    let binary = sops_binary().ok_or_else(|| {
        format!(
            "sops binary not found (PATH or {SOPS_FALLBACK}); cannot render {}",
            sops_path.display()
        )
    })?;
    let mut cmd = std::process::Command::new(&binary);
    cmd.args([
        "--output-type",
        "dotenv",
        "-d",
        &sops_path.to_string_lossy(),
    ]);
    cmd.env_remove("SOPS_AGE_KEY");
    if !user_persist.is_empty() {
        cmd.env(
            "SOPS_AGE_KEY_FILE",
            format!("{user_persist}/secrets/age-key.txt"),
        );
    }
    let out = cmd
        .output()
        .map_err(|e| format!("sops decrypt failed for {}: {e}", sops_path.display()))?;
    if !out.status.success() {
        return Err(format!("sops decrypt failed for {}", sops_path.display()));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("sops output not UTF-8: {e}"))
}
