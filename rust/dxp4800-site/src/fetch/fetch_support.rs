//! Support helpers for the site snapshot fetcher: transactional backup /
//! restore primitives, staging directory creation, and durable queue
//! notification enqueue.

use std::path::{Path, PathBuf};

use super::err;

pub(super) fn backup_path(backup_root: &Path, rel: &str) -> PathBuf {
    backup_root.join(rel)
}

pub(super) fn move_existing_to_backup(
    dest_root: &Path,
    backup_root: &Path,
    rel: &str,
) -> Result<bool, String> {
    let dest = dest_root.join(rel);
    if std::fs::symlink_metadata(&dest).is_err() {
        return Ok(false);
    }
    let backup = backup_path(backup_root, rel);
    if let Some(parent) = backup.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("backup dir for {rel} failed: {e}"))?;
    }
    std::fs::rename(&dest, &backup).map_err(|e| format!("backup of {rel} failed: {e}"))?;
    Ok(true)
}

pub(super) fn restore_from_backup(
    dest_root: &Path,
    backup_root: &Path,
    rel: &str,
) -> Result<(), String> {
    let backup = backup_path(backup_root, rel);
    let dest = dest_root.join(rel);
    if std::fs::symlink_metadata(&backup).is_err() {
        // No prior file: remove whatever the failed transaction put there.
        if std::fs::symlink_metadata(&dest).is_ok() {
            let _ = std::fs::remove_file(&dest);
        }
        return Ok(());
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("restore dir for {rel} failed: {e}"))?;
    }
    if std::fs::symlink_metadata(&dest).is_ok() {
        let _ = std::fs::remove_file(&dest);
    }
    std::fs::rename(&backup, &dest).map_err(|e| format!("restore of {rel} failed: {e}"))?;
    Ok(())
}

pub(super) fn tempfile_dir(parent: &Path) -> Option<PathBuf> {
    let dir = parent.join(format!("site-fetch-{}.tmp", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

pub(super) fn fetch_notify(subject: &str, body: &str, event_key: &str, severity: u8) {
    // Primary: notification queue (durable ack, dedup/correlation). The
    // old notify-send sender is only a fallback for pre-queue upgrades.
    let enqueue = if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_NOTIFY_ENQUEUE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/usr/libexec/dxp4800/notify-enqueue".to_string())
    } else {
        "/usr/libexec/dxp4800/notify-enqueue".to_string()
    };
    if Path::new(&enqueue).is_file() {
        let out = std::process::Command::new(&enqueue)
            .args([
                "--socket",
                "/run/dxp4800/notify.sock",
                "--subject",
                subject,
                "--body",
                body,
                "--severity",
                &severity.to_string(),
                "--dedup-key",
                &format!("fetch:{event_key}"),
                "--target",
                event_key,
                "--ack-timeout",
                "180",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => return,
            Ok(o) => {
                err(&format!(
                    "fetch notify enqueue failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
                return;
            }
            Err(e) => {
                err(&format!("fetch notify enqueue spawn failed: {e}"));
                return;
            }
        }
    }
    err(
        "notify-enqueue helper missing; notification queue unavailable (no legacy notify-send fallback)",
    );
}
