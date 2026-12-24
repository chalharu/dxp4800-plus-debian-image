//! Certificate expiry monitoring (alpha.16 addendum v2 §8).
//!
//! Contract-declared `cert_monitor` entries are checked during converge.
//! Severity rises as expiry approaches so the queue's state-key dedup
//! cannot silence the warning: a higher severity passes dedup even inside
//! the same window. Expired certificates are critical (never expire in the
//! queue) and TLS-verified ready probes reject an expired new generation.

use crate::app_contract::ContractStore;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMonitor {
    pub id: String,
    pub app: String,
    /// Optional site-param condition: only monitor when app.params/param
    /// equals `equals` (e.g. LE cert only when tls_source=letsencrypt).
    pub when_param: Option<String>,
    pub equals: Option<String>,
    pub path: PathBuf,
}

/// Severity scale: 1 = 30d, 2 = 14d, 3 = 7d, 4 = 24h/expired.
pub fn classify_remaining_secs(remaining_secs: i64) -> Option<u8> {
    if remaining_secs <= 86_400 {
        Some(4)
    } else if remaining_secs <= 7 * 86_400 {
        Some(3)
    } else if remaining_secs <= 14 * 86_400 {
        Some(2)
    } else if remaining_secs <= 30 * 86_400 {
        Some(1)
    } else {
        None
    }
}

/// Map the first failed `openssl x509 -checkend <threshold>` to severity.
/// `failed_thresholds` are the thresholds (seconds) that failed, smallest
/// first. An empty list means valid beyond 30 days.
pub fn classify_failed_thresholds(failed_thresholds: &[u64]) -> Option<u8> {
    let first = *failed_thresholds.first()?;
    // The checkends are queried in ascending order: 0, 1d, 7d, 14d, 30d.
    if first == 0 || first <= 86_400 {
        Some(4)
    } else if first <= 7 * 86_400 {
        Some(3)
    } else if first <= 14 * 86_400 {
        Some(2)
    } else {
        Some(1)
    }
}

pub fn resolve_monitors(data: &Value, store: &ContractStore) -> Vec<CertMonitor> {
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let Ok(contract) = store.resolve(name, image) else {
            continue;
        };
        let Some(list) = contract.decl.get("cert_monitor").and_then(Value::as_array) else {
            continue;
        };
        let defaults = crate::app_contract::site_defaults_from_contract(&contract.decl);
        for entry in list {
            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(param) = entry.get("param").and_then(Value::as_str) else {
                continue;
            };
            let Some(rel) = entry.get("rel").and_then(Value::as_str) else {
                continue;
            };
            if rel.split('/').any(|p| p == "..") || rel.starts_with('/') {
                continue;
            }
            let base = app
                .get("params")
                .and_then(Value::as_object)
                .and_then(|m| m.get(param))
                .cloned()
                .or_else(|| defaults.get(param).cloned());
            let Some(Value::String(base_str)) = base else {
                continue;
            };
            if !base_str.starts_with('/') || base_str.split('/').any(|p| p == "..") {
                continue;
            }
            let when_param = entry
                .get("when_param")
                .and_then(Value::as_str)
                .map(str::to_string);
            let equals = entry
                .get("equals")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(wp) = &when_param {
                let actual = app
                    .get("params")
                    .and_then(Value::as_object)
                    .and_then(|m| m.get(wp))
                    .cloned()
                    .or_else(|| defaults.get(wp).cloned());
                let actual_s = actual.as_ref().and_then(Value::as_str).unwrap_or("");
                if equals.as_deref() != Some(actual_s) {
                    continue;
                }
            }
            out.push(CertMonitor {
                id: id.to_string(),
                app: name.to_string(),
                when_param,
                equals,
                path: Path::new(&base_str).join(rel),
            });
        }
    }
    out.sort_by(|a, b| (a.app.as_str(), a.id.as_str()).cmp(&(b.app.as_str(), b.id.as_str())));
    out
}

fn checkend_ok(openssl: &str, path: &Path, secs: u64) -> Result<bool, String> {
    let out = std::process::Command::new(openssl)
        .args([
            "x509",
            "-in",
            &path.to_string_lossy(),
            "-noout",
            "-checkend",
            &secs.to_string(),
        ])
        .output()
        .map_err(|e| format!("cert monitor: cannot run {openssl}: {e}"))?;
    Ok(out.status.success())
}

fn classify_file(openssl: &str, path: &Path) -> Result<Option<(u8, bool)>, String> {
    let thresholds = [0u64, 86_400, 7 * 86_400, 14 * 86_400, 30 * 86_400];
    let mut failed = Vec::new();
    for t in thresholds {
        if !checkend_ok(openssl, path, t)? {
            failed.push(t);
        }
    }
    let expired = failed.first() == Some(&0);
    let sev = classify_failed_thresholds(&failed);
    Ok(sev.map(|s| (s, expired)))
}

/// Run all contract-declared certificate monitors. Near-expiry notices are
/// enqueued through the queue helper with stable dedup keys; severity rises
/// by expiry window, so queue dedup permits escalation deliveries. Returns
/// loud errors (degraded convergence) if an enqueue fails.
pub fn run_monitors(
    data: &Value,
    store: &ContractStore,
    notify_enqueue: &str,
    openssl: &str,
    state_dir: &Path,
    receipt: &mut Map<String, Value>,
) -> Result<Vec<String>, String> {
    let mut errors = Vec::new();
    let mut notes: Vec<Value> = Vec::new();
    for monitor in resolve_monitors(data, store) {
        if !monitor.path.is_file() {
            // A declared certificate monitor whose file is absent is loud
            // (never a silent skip); conditional monitors are already
            // filtered by when_param above.
            errors.push(format!(
                "cert monitor {} ({}): declared certificate path missing: {}",
                monitor.id,
                monitor.app,
                monitor.path.display()
            ));
            continue;
        }
        let safe_id: String = monitor
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let alert_marker = state_dir.join("certmon").join(format!("{safe_id}.alert"));
        let Some((severity, expired)) = classify_file(openssl, &monitor.path)? else {
            // State recovery: a monitor that previously alerted (marker
            // exists) must enqueue a clear event so the state-based dedup
            // key re-arms instead of staying suppressed forever.
            if alert_marker.is_file() {
                let dedup_key = format!("cert:{}", monitor.id);
                let subject = format!("dxp4800 certificate OK: {} ({})", monitor.id, monitor.app);
                let body = format!(
                    "app: {}\ncert: {}\npath: {}\nstatus: valid beyond 30d\n",
                    monitor.app,
                    monitor.id,
                    monitor.path.display()
                );
                if !Path::new(notify_enqueue).is_file() {
                    errors.push(format!(
                        "cert monitor {}: clear event needs notify-enqueue at {}",
                        monitor.id, notify_enqueue
                    ));
                    continue;
                }
                let out = std::process::Command::new(notify_enqueue)
                    .args([
                        "--socket",
                        "/run/dxp4800/notify.sock",
                        "--subject",
                        &subject,
                        "--body",
                        &body,
                        "--severity",
                        "2",
                        "--dedup-key",
                        &dedup_key,
                        "--event-kind",
                        "clear",
                        "--ack-timeout",
                        "180",
                    ])
                    .output()
                    .map_err(|e| {
                        format!(
                            "cert monitor {}: cannot run notify-enqueue clear: {e}",
                            monitor.id
                        )
                    })?;
                if !out.status.success() {
                    let detail = String::from_utf8_lossy(&out.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect::<String>();
                    errors.push(format!(
                        "cert monitor {}: notify-enqueue clear failed: {detail}",
                        monitor.id
                    ));
                    continue;
                }
                if let Err(e) = std::fs::remove_file(&alert_marker) {
                    errors.push(format!(
                        "cert monitor {}: clear enqueued but state marker {} removal failed: {e}",
                        monitor.id,
                        alert_marker.display()
                    ));
                }
                let note = format!(
                    "cert monitor {}: recovery clear enqueued (marker cleared)",
                    monitor.id
                );
                if let Some(Value::Array(n)) = receipt.get_mut("notes") {
                    n.push(Value::String(note));
                }
            }
            continue;
        };
        let subject = if expired {
            format!(
                "dxp4800 certificate EXPIRED: {} ({})",
                monitor.id, monitor.app
            )
        } else {
            format!(
                "dxp4800 certificate expiry warning: {} ({})",
                monitor.id, monitor.app
            )
        };
        let body = format!(
            "app: {}\ncert: {}\npath: {}\nseverity: {}\nexpired: {}\n",
            monitor.app,
            monitor.id,
            monitor.path.display(),
            severity,
            expired
        );
        let dedup_key = format!("cert:{}", monitor.id);
        if !Path::new(notify_enqueue).is_file() {
            errors.push(format!(
                "cert monitor {}: near-expiry/expired certificate but notify-enqueue missing at {}",
                monitor.id, notify_enqueue
            ));
            continue;
        }
        let out = std::process::Command::new(notify_enqueue)
            .args([
                "--socket",
                "/run/dxp4800/notify.sock",
                "--subject",
                &subject,
                "--body",
                &body,
                "--severity",
                &severity.to_string(),
                "--dedup-key",
                &dedup_key,
                "--ack-timeout",
                "180",
            ])
            .output()
            .map_err(|e| {
                format!(
                    "cert monitor {}: cannot run notify-enqueue: {e}",
                    monitor.id
                )
            })?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            errors.push(format!(
                "cert monitor {}: notify-enqueue failed (severity {severity}): {detail}",
                monitor.id
            ));
            continue;
        }
        if let Some(parent) = alert_marker.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            errors.push(format!(
                "cert monitor {}: cannot create state dir {}: {e}",
                monitor.id,
                parent.display()
            ));
            continue;
        }
        if let Err(e) = dxp4800_core::fsync_write(
            &alert_marker,
            format!("severity={severity}\nexpired={expired}\n").as_bytes(),
            0o644,
        ) {
            errors.push(format!(
                "cert monitor {}: cannot persist alert state marker {}: {e}",
                monitor.id,
                alert_marker.display()
            ));
            continue;
        }
        let note = format!(
            "cert monitor {}: severity {} ({}) enqueued",
            monitor.id,
            severity,
            monitor.path.display()
        );
        if let Some(Value::Array(n)) = receipt.get_mut("notes") {
            n.push(Value::String(note.clone()));
        }
        notes.push(Value::String(note));
    }
    if !notes.is_empty() {
        receipt.insert("cert_warnings".to_string(), Value::Array(notes));
    }
    Ok(errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_declared_certificate_is_loud_and_conditional_monitor_skips() {
        let dir = std::env::temp_dir().join(format!(
            "dxp4800-certmon-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("dxp4800-demo.app.yaml"),
            r#"contract_schema: 1
app: demo
model: service
user: 1000
network: {allow: [bridge], default: bridge}
params:
  - {name: state_host_path, type: string, default: /mnt/tank/state}
  - {name: tls_source, type: string, default: site-ca, enum: [site-ca, letsencrypt]}
cert_monitor:
  - {id: state-cert, param: state_host_path, rel: cert.pem}
  - {id: le-cert, param: state_host_path, rel: le.pem, when_param: tls_source, equals: letsencrypt}
"#,
        )
        .unwrap();
        let store = ContractStore::local(&dir);
        let data = serde_json::json!({
            "apps": [{
                "name": "demo",
                "image": format!("ghcr.io/chalharu/dxp4800-demo@sha256:{}", "a".repeat(64)),
                "enabled": true
            }]
        });
        let mut receipt = Map::new();
        let errs = run_monitors(
            &data,
            &store,
            "/nonexistent/notify-enqueue",
            "openssl",
            &dir.join("state"),
            &mut receipt,
        )
        .unwrap();
        assert_eq!(
            errs.len(),
            1,
            "required missing cert must be loud: {errs:?}"
        );
        assert!(
            errs[0].contains("state-cert") && errs[0].contains("missing"),
            "{errs:?}"
        );
        assert!(
            !errs.iter().any(|e| e.contains("le-cert")),
            "conditional monitor skipped: {errs:?}"
        );
        let data2 = serde_json::json!({
            "apps": [{
                "name": "demo",
                "image": format!("ghcr.io/chalharu/dxp4800-demo@sha256:{}", "a".repeat(64)),
                "enabled": true,
                "params": {"tls_source": "letsencrypt"}
            }]
        });
        let errs2 = run_monitors(
            &data2,
            &store,
            "/nonexistent/notify-enqueue",
            "openssl",
            &dir.join("state"),
            &mut receipt,
        )
        .unwrap();
        assert_eq!(
            errs2.len(),
            2,
            "enabled condition makes LE cert required/loud: {errs2:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn severity_rises_as_expiry_approaches() {
        assert_eq!(classify_remaining_secs(40 * 86_400), None);
        assert_eq!(classify_remaining_secs(20 * 86_400), Some(1));
        assert_eq!(classify_remaining_secs(10 * 86_400), Some(2));
        assert_eq!(classify_remaining_secs(3 * 86_400), Some(3));
        assert_eq!(classify_remaining_secs(3600), Some(4));
        assert_eq!(classify_remaining_secs(-1), Some(4));
        assert_eq!(classify_failed_thresholds(&[]), None);
        assert_eq!(classify_failed_thresholds(&[0, 86_400]), Some(4));
        assert_eq!(classify_failed_thresholds(&[7 * 86_400]), Some(3));
        assert_eq!(classify_failed_thresholds(&[14 * 86_400]), Some(2));
        assert_eq!(classify_failed_thresholds(&[30 * 86_400]), Some(1));
    }

    #[test]
    fn certmon_clear_is_enqueued_after_recovery_and_marker_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "dxp4800-certmon-clear-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("certs")).unwrap();
        std::fs::write(
            root.join("dxp4800-demo.app.yaml"),
            r#"contract_schema: 1
app: demo
model: service
user: 1000
network: {allow: [bridge], default: bridge}
params:
  - {name: state_host_path, type: string, default: /mnt/tank/state}
cert_monitor:
  - {id: state-cert, param: state_host_path, rel: cert.pem}
"#,
        )
        .unwrap();
        std::fs::write(root.join("certs/cert.pem"), "dummy").unwrap();
        let calls = root.join("calls.log");
        let enqueue = root.join("notify-enqueue");
        std::fs::write(
            &enqueue,
            format!(
                "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&enqueue, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mode_file = root.join("openssl-ok");
        let openssl = root.join("openssl-stub");
        std::fs::write(
            &openssl,
            format!(
                "#!/usr/bin/env bash\n[[ -f \"{}\" ]] && exit 0\nexit 1\n",
                mode_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&openssl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = ContractStore::local(&root);
        let data = serde_json::json!({
            "apps": [{
                "name": "demo",
                "image": format!("ghcr.io/chalharu/dxp4800-demo@sha256:{}", "a".repeat(64)),
                "enabled": true,
                "params": {"state_host_path": root.join("certs").to_string_lossy()}
            }]
        });
        let mut receipt = Map::new();
        let errs = run_monitors(
            &data,
            &store,
            enqueue.to_string_lossy().as_ref(),
            openssl.to_string_lossy().as_ref(),
            &root.join("state"),
            &mut receipt,
        )
        .unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        let alert_calls = std::fs::read_to_string(&calls).unwrap();
        assert!(
            alert_calls.contains("--subject dxp4800 certificate EXPIRED"),
            "{alert_calls}"
        );
        assert!(root.join("state/certmon/state-cert.alert").is_file());
        // Recover: openssl succeeds; marker triggers a clear event.
        std::fs::write(&mode_file, "ok").unwrap();
        std::fs::write(&calls, "").unwrap();
        let errs2 = run_monitors(
            &data,
            &store,
            enqueue.to_string_lossy().as_ref(),
            openssl.to_string_lossy().as_ref(),
            &root.join("state"),
            &mut receipt,
        )
        .unwrap();
        assert!(errs2.is_empty(), "{errs2:?}");
        let clear_calls = std::fs::read_to_string(&calls).unwrap();
        assert!(clear_calls.contains("--event-kind clear"), "{clear_calls}");
        assert!(
            clear_calls.contains("--dedup-key cert:state-cert"),
            "{clear_calls}"
        );
        assert!(
            !root.join("state/certmon/state-cert.alert").exists(),
            "clear must remove alert marker"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
