//! Notification classification, dedup keys, freshness and summarization.
//!
//! Basis: the 2026-12-30滞留精査 (132 queued notices, ~71 duplicates,
//! ~0 actionable, ~160k body characters) exhausted the monthly LINE
//! quota of 200. This module is the single authority mapping each
//! converge/fetch event to a delivery class:
//!
//! * Immediate (mail + LINE, severity 3): deploy staged (latest
//!   generation only), gate recovered / rollback, temp/fan warning,
//!   datasets held, base rejected.
//! * Mail only (severity 2): converge failed (schema / generation /
//!   datasets) first report, fetch staged forward-compatible.
//! * Aggregated (severity 2, state-key dedup, first + recovery only):
//!   converge failed (services). restore failed is attached to the
//!   main notice, never sent alone. temp/fan recovered pairs with its
//!   warning via the same correlation group (`clear` re-arms).
//! * Suppressed (no enqueue at all, counted into the aggregate):
//!   fetch skipped quarantined declaration (fires every fetch while
//!   quarantined; no test demands its arrival). Converge start
//!   failures (missing/unreadable/duplicate declaration) stay
//!   mail-only: the frozen-receipt proof (QEMU scenarios 7/9) requires
//!   their arrival, so only their repeats fold via the stable key.
//!
//! LINE carries the immediate class only: the generated routing table
//! maps severity >= 3 to gmail+line and severity <= 2 to gmail (see
//! `generate::gen_notify_with_plugins`). Bodies are summaries plus a
//! receipt reference, never the raw receipt JSON; the LINE text stays
//! short.
//!
//! Freshness: an event older than its TTL is not enqueued; it is
//! counted into a state-file aggregate that flushes as ONE summary
//! notice, so recovery never replays a flood.

use std::path::Path;

use serde_json::Value;

/// Severity for the immediate (mail + LINE) class.
pub const IMMEDIATE_SEVERITY: u8 = 3;
/// Severity for the mail-only and aggregated classes (LINE never
/// carries these; the generated routing table enforces it).
pub const MAIL_ONLY_SEVERITY: u8 = 2;
/// LINE text budget: the short human-readable half of a summary.
pub const LINE_BODY_LIMIT: usize = 200;
/// Mail text budget: summary plus receipt reference, never raw JSON.
pub const MAIL_BODY_LIMIT: usize = 4000;
/// Freshness window: events older than this are stale (discarded into
/// the aggregate instead of enqueued).
pub const FRESHNESS_TTL_SECS: u64 = 24 * 3600;
/// State file holding the stale-discard aggregate counter.
pub const STALE_AGGREGATE_FILE: &str = "stale-notify-aggregate.json";

/// One classifiable converge/fetch event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyKind {
    /// A generation staged for deploy; `generation` scopes the dedup
    /// key so only the latest generation notifies (older generations
    /// never re-fire once superseded).
    DeployStaged {
        generation: String,
    },
    GateRecoveredOrRollback {
        generation: String,
    },
    TempFanWarning {
        sensor: String,
    },
    TempFanRecovered {
        sensor: String,
    },
    DatasetsHeld {
        pool: String,
    },
    BaseRejected {
        release: String,
    },
    ConvergeFailedSchema {
        key: String,
    },
    ConvergeFailedGeneration {
        key: String,
    },
    ConvergeFailedDatasets {
        key: String,
    },
    ConvergeFailedServices {
        state_key: String,
    },
    /// Never enqueued alone: the caller appends this text to the main
    /// notice body.
    RestoreFailed {
        detail: String,
    },
    FetchStagedForwardCompatible {
        sha12: String,
    },
    /// The converger ran but could not start on the declaration
    /// (missing/unreadable/duplicate). Mail-only: arrival is required
    /// (frozen-receipt proof), repeats fold on the stable key.
    ConvergeStartFailed {
        key: String,
    },
    FetchSkippedQuarantined,
}

/// Routing-relevant outcome of classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    /// Queue severity (3 = immediate/gmail+line, 2 = mail-only).
    pub severity: u8,
    /// Stable dedup key: repeats fold, recovery re-arms via
    /// `event_kind == "clear"` on the same key/group.
    pub dedup_key: String,
    /// `Some("clear")` for recovery notices that re-arm the key.
    pub event_kind: Option<String>,
    /// Correlation group shared by a warning/recovery pair.
    pub correlation_group: Option<String>,
    /// True: do not enqueue at all (log locally only).
    pub suppress: bool,
    /// True: do not enqueue separately; attach to the main notice.
    pub attach_only: bool,
}

/// Classify one event into its delivery class.
pub fn classify(kind: &NotifyKind) -> Classified {
    let immediate = |dedup_key: String| Classified {
        severity: IMMEDIATE_SEVERITY,
        dedup_key,
        event_kind: None,
        correlation_group: None,
        suppress: false,
        attach_only: false,
    };
    let mail_only = |dedup_key: String| Classified {
        severity: MAIL_ONLY_SEVERITY,
        dedup_key,
        event_kind: None,
        correlation_group: None,
        suppress: false,
        attach_only: false,
    };
    match kind {
        NotifyKind::DeployStaged { generation } => immediate(format!("deploy-staged:{generation}")),
        NotifyKind::GateRecoveredOrRollback { generation } => Classified {
            severity: IMMEDIATE_SEVERITY,
            dedup_key: format!("gate-recovered:{generation}"),
            event_kind: Some("clear".to_string()),
            correlation_group: Some("gate".to_string()),
            suppress: false,
            attach_only: false,
        },
        NotifyKind::TempFanWarning { sensor } => Classified {
            severity: IMMEDIATE_SEVERITY,
            dedup_key: format!("tempfan-warn:{sensor}"),
            event_kind: None,
            correlation_group: Some(format!("tempfan:{sensor}")),
            suppress: false,
            attach_only: false,
        },
        NotifyKind::TempFanRecovered { sensor } => Classified {
            // Paired aggregate: same group as the warning, `clear`
            // re-arms the key and carries the folded count. Mail only.
            severity: MAIL_ONLY_SEVERITY,
            dedup_key: format!("tempfan-warn:{sensor}"),
            event_kind: Some("clear".to_string()),
            correlation_group: Some(format!("tempfan:{sensor}")),
            suppress: false,
            attach_only: false,
        },
        NotifyKind::DatasetsHeld { pool } => immediate(format!("datasets-held:{pool}")),
        NotifyKind::BaseRejected { release } => immediate(format!("base-rejected:{release}")),
        NotifyKind::ConvergeFailedSchema { key } => {
            mail_only(format!("converge-failed-schema:{key}"))
        }
        NotifyKind::ConvergeFailedGeneration { key } => {
            mail_only(format!("converge-failed-generation:{key}"))
        }
        NotifyKind::ConvergeFailedDatasets { key } => {
            mail_only(format!("converge-failed-datasets:{key}"))
        }
        NotifyKind::ConvergeFailedServices { state_key } => Classified {
            // State-key dedup: first report plus recovery only.
            severity: MAIL_ONLY_SEVERITY,
            dedup_key: format!("converge-services:{state_key}"),
            event_kind: None,
            correlation_group: Some(format!("converge-services:{state_key}")),
            suppress: false,
            attach_only: false,
        },
        NotifyKind::RestoreFailed { .. } => Classified {
            severity: MAIL_ONLY_SEVERITY,
            dedup_key: String::new(),
            event_kind: None,
            correlation_group: None,
            suppress: false,
            attach_only: true,
        },
        NotifyKind::FetchStagedForwardCompatible { sha12 } => {
            mail_only(format!("fetch-forward:{sha12}"))
        }
        NotifyKind::ConvergeStartFailed { key } => mail_only(format!("converge-start:{key}")),
        NotifyKind::FetchSkippedQuarantined => Classified {
            severity: MAIL_ONLY_SEVERITY,
            dedup_key: String::new(),
            event_kind: None,
            correlation_group: None,
            suppress: true,
            attach_only: false,
        },
    }
}

/// Freshness gate: an event that occurred `ttl_secs` (default
/// `FRESHNESS_TTL_SECS`) before `now_wall` is stale. Stale events are
/// never enqueued; the caller counts them into the aggregate.
pub fn is_fresh(occurred_wall: u64, now_wall: u64, ttl_secs: u64) -> bool {
    now_wall.saturating_sub(occurred_wall) <= ttl_secs
}

/// Summarize a notice: the mail body carries short human lines plus a
/// receipt reference (never the raw receipt JSON); the LINE text is
/// the subject plus the first line, truncated short.
pub fn summarize(subject: &str, details: &[String], receipt_ref: &str) -> (String, String) {
    let mut mail = String::from(subject);
    for d in details.iter().take(12) {
        let line: String = d.chars().take(200).collect();
        mail.push('\n');
        mail.push_str(&line);
    }
    if details.len() > 12 {
        mail.push_str(&format!(
            "\n... ({} more lines, see receipt)",
            details.len() - 12
        ));
    }
    mail.push_str(&format!("\nreceipt: {receipt_ref}"));
    if mail.len() > MAIL_BODY_LIMIT {
        mail.truncate(MAIL_BODY_LIMIT);
    }
    let mut line_text = String::from(subject);
    if let Some(first) = details.first() {
        line_text.push('\n');
        line_text.push_str(&first.chars().take(120).collect::<String>());
    }
    if line_text.len() > LINE_BODY_LIMIT {
        line_text.truncate(LINE_BODY_LIMIT);
    }
    (mail, line_text)
}

/// File-backed stale-discard aggregate: `record` counts one discarded
/// stale event by kind; `flush` takes the counts and renders the single
/// aggregate notice (or `None` when empty).
pub struct StaleAggregate;

fn aggregate_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join(STALE_AGGREGATE_FILE)
}

fn load_counts(state_dir: &Path) -> std::collections::BTreeMap<String, u64> {
    std::fs::read_to_string(aggregate_path(state_dir))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("discarded").cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

impl StaleAggregate {
    pub fn record(state_dir: &Path, kind: &str) {
        let mut counts = load_counts(state_dir);
        *counts.entry(kind.to_string()).or_insert(0) += 1;
        let value = serde_json::json!({ "discarded": counts });
        let _ = std::fs::create_dir_all(state_dir);
        let tmp = state_dir.join(format!(".{STALE_AGGREGATE_FILE}.{}", std::process::id()));
        if std::fs::write(&tmp, dxp4800_core::json_sorted_string(&value)).is_ok() {
            let _ = std::fs::rename(&tmp, aggregate_path(state_dir));
        }
    }

    /// Take the pending aggregate as ONE summary notice (mail only).
    /// Returns the notice subject and body, clearing the counter.
    pub fn flush(state_dir: &Path) -> Option<(String, String)> {
        let counts = load_counts(state_dir);
        if counts.values().sum::<u64>() == 0 {
            return None;
        }
        let _ = std::fs::remove_file(aggregate_path(state_dir));
        let total: u64 = counts.values().sum();
        let parts: Vec<String> = counts.iter().map(|(k, n)| format!("{k}: {n}")).collect();
        Some((
            format!("dxp4800 stale notifications discarded ({total})"),
            format!(
                "{total} expired stale notice(s) discarded without delivery ({}); recovery sends no replay.",
                parts.join(", ")
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediate_classes_use_severity_3_and_stable_keys() {
        for (kind, prefix) in [
            (
                NotifyKind::DeployStaged {
                    generation: "abc123".into(),
                },
                "deploy-staged:abc123",
            ),
            (
                NotifyKind::GateRecoveredOrRollback {
                    generation: "abc123".into(),
                },
                "gate-recovered:abc123",
            ),
            (
                NotifyKind::TempFanWarning {
                    sensor: "nvme0".into(),
                },
                "tempfan-warn:nvme0",
            ),
            (
                NotifyKind::DatasetsHeld {
                    pool: "tank".into(),
                },
                "datasets-held:tank",
            ),
            (
                NotifyKind::BaseRejected {
                    release: "v99".into(),
                },
                "base-rejected:v99",
            ),
        ] {
            let c = classify(&kind);
            assert_eq!(c.severity, IMMEDIATE_SEVERITY, "{kind:?}");
            assert_eq!(c.dedup_key, prefix, "{kind:?}");
            assert!(!c.suppress && !c.attach_only, "{kind:?}");
        }
    }

    #[test]
    fn mail_only_classes_use_severity_2() {
        for kind in [
            NotifyKind::ConvergeFailedSchema { key: "k".into() },
            NotifyKind::ConvergeFailedGeneration { key: "k".into() },
            NotifyKind::ConvergeFailedDatasets { key: "k".into() },
            NotifyKind::ConvergeFailedServices {
                state_key: "svc".into(),
            },
            NotifyKind::FetchStagedForwardCompatible {
                sha12: "abc".into(),
            },
            NotifyKind::ConvergeStartFailed {
                key: "start".into(),
            },
            NotifyKind::TempFanRecovered {
                sensor: "nvme0".into(),
            },
        ] {
            let c = classify(&kind);
            assert_eq!(c.severity, MAIL_ONLY_SEVERITY, "{kind:?}");
            assert!(!c.suppress && !c.attach_only, "{kind:?}");
        }
        // Recovery pairs with its warning: same key and group, clear.
        let rec = classify(&NotifyKind::TempFanRecovered {
            sensor: "nvme0".into(),
        });
        let warn = classify(&NotifyKind::TempFanWarning {
            sensor: "nvme0".into(),
        });
        assert_eq!(rec.dedup_key, warn.dedup_key);
        assert_eq!(rec.correlation_group, warn.correlation_group);
        assert_eq!(rec.event_kind.as_deref(), Some("clear"));
    }

    #[test]
    fn suppressed_and_attached_classes_send_nothing_alone() {
        // Suppressed: fetch skipped quarantined sends nothing alone
        // (counted into the aggregate instead). Converge start failures
        // stay mail-only: arrival is required by the frozen-receipt
        // proof, so only their repeats fold on the stable key.
        let c = classify(&NotifyKind::FetchSkippedQuarantined);
        assert!(c.suppress, "{c:?}");
        let c = classify(&NotifyKind::ConvergeStartFailed {
            key: "start".into(),
        });
        assert_eq!(c.severity, MAIL_ONLY_SEVERITY, "{c:?}");
        assert_eq!(c.dedup_key, "converge-start:start", "{c:?}");
        assert!(!c.suppress && !c.attach_only, "{c:?}");
        let c = classify(&NotifyKind::RestoreFailed { detail: "x".into() });
        assert!(c.attach_only);
    }

    #[test]
    fn deploy_dedup_key_is_generation_scoped() {
        // Only the latest generation notifies: each generation has its
        // own key, so a superseded generation never re-fires under the
        // new key, and repeats of the same generation fold.
        let a = classify(&NotifyKind::DeployStaged {
            generation: "gen-a".into(),
        });
        let b = classify(&NotifyKind::DeployStaged {
            generation: "gen-b".into(),
        });
        assert_ne!(a.dedup_key, b.dedup_key);
    }

    #[test]
    fn freshness_gate_with_ttl() {
        assert!(is_fresh(
            1000,
            1000 + FRESHNESS_TTL_SECS,
            FRESHNESS_TTL_SECS
        ));
        assert!(!is_fresh(
            1000,
            1000 + FRESHNESS_TTL_SECS + 1,
            FRESHNESS_TTL_SECS
        ));
        assert!(is_fresh(0, 0, FRESHNESS_TTL_SECS));
    }

    #[test]
    fn stale_aggregate_counts_then_flushes_once() {
        let dir = std::env::temp_dir().join(format!("dxp4800-stale-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(StaleAggregate::flush(&dir).is_none());
        StaleAggregate::record(&dir, "converge-services");
        StaleAggregate::record(&dir, "converge-services");
        StaleAggregate::record(&dir, "fetch-forward");
        let (subject, body) = StaleAggregate::flush(&dir).expect("aggregate");
        assert!(subject.contains('3'), "{subject}");
        assert!(body.contains("converge-services: 2"), "{body}");
        assert!(body.contains("fetch-forward: 1"), "{body}");
        // Flushed exactly once: the counter is cleared.
        assert!(StaleAggregate::flush(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summary_never_carries_raw_json_and_line_stays_short() {
        let big = serde_json::json!({"a": vec![1; 500]}).to_string();
        let (mail, line) = summarize(
            "dxp4800 converge failed (schema)",
            std::slice::from_ref(&big),
            "converge-XYZ-invalid.json",
        );
        assert!(mail.contains("receipt: converge-XYZ-invalid.json"));
        assert!(!mail.contains(&big), "raw receipt JSON must not ship");
        assert!(line.len() <= LINE_BODY_LIMIT, "LINE text stays short");
        assert!(mail.len() <= MAIL_BODY_LIMIT);
    }
}
