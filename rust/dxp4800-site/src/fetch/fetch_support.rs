//! Support helpers for the site snapshot fetcher: staging directory
//! creation and durable queue notification enqueue.

use std::path::{Path, PathBuf};

use super::err;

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
