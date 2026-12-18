//! State-key dedup with correlation groups, clear re-arm, time-window
//! fallback, severity/target expansion pass-through, and no silent loss
//! of folded counts (Appendix G G1/H1). Windows are measured on the
//! monotonic clock and reset on a new boot id.

use crate::clock::boot_id;
use crate::spool::Message;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_WINDOW_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Entry {
    suppressed_until: u64,
    max_severity: u8,
    folded: u64,
    targets: Vec<String>,
    first_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DedupEngine {
    #[serde(default)]
    window_secs: Option<u64>,
    #[serde(default)]
    boot_id: Option<String>,
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupDecision {
    Deliver { folded_previous: u64, key: String },
    Fold { folded: u64, key: String },
}

impl DedupEngine {
    pub fn load(path: &Path) -> Self {
        let mut engine: Self = fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        // Dedup suppression windows are monotonic intervals; on a new boot
        // the old monotonic values are meaningless, so re-arm everything.
        let current = boot_id();
        if engine.boot_id.as_deref() != Some(current.as_str()) {
            engine.entries.clear();
            engine.boot_id = Some(current);
        }
        engine
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let mut copy = self.clone();
        copy.boot_id = Some(boot_id());
        let value = serde_json::to_value(&copy).map_err(std::io::Error::other)?;
        let body = dxp4800_core::json_sorted_string(&value);
        let tmp = path.with_extension("tmp");
        dxp4800_core::fsync_write(&tmp, body.as_bytes(), 0o600)?;
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent()
            && let Ok(fh) = fs::File::open(dir)
        {
            let _ = fh.sync_all();
        }
        Ok(())
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs.unwrap_or(DEFAULT_WINDOW_SECS)
    }

    fn key_for(msg: &Message) -> String {
        if let Some(g) = msg.correlation_group.as_ref().filter(|g| !g.is_empty()) {
            format!("group:{g}")
        } else if !msg.dedup_key.is_empty() {
            msg.dedup_key.clone()
        } else {
            msg.id.clone()
        }
    }

    pub fn process(&mut self, msg: &Message, now: u64) -> DedupDecision {
        let key = Self::key_for(msg);
        // clear re-arms by state recovery (primary), not by time window.
        if msg.event_kind.as_deref() == Some("clear") {
            self.entries.remove(&msg.dedup_key);
            self.entries.remove(&key);
            return DedupDecision::Deliver {
                folded_previous: 0,
                key,
            };
        }
        let window = self.window_secs();
        match self.entries.get_mut(&key) {
            None => {
                self.entries.insert(
                    key.clone(),
                    Entry {
                        suppressed_until: now.saturating_add(window),
                        max_severity: msg.severity,
                        folded: 0,
                        targets: msg.targets.clone(),
                        first_seen: now,
                    },
                );
                DedupDecision::Deliver {
                    folded_previous: 0,
                    key,
                }
            }
            Some(entry) => {
                let expired = now >= entry.suppressed_until;
                let severity_up = msg.severity > entry.max_severity;
                let target_expanded = msg.targets.iter().any(|t| !entry.targets.contains(t));
                if expired || severity_up || target_expanded {
                    let folded_previous = entry.folded;
                    entry.folded = 0;
                    entry.suppressed_until = now.saturating_add(window);
                    if severity_up {
                        entry.max_severity = msg.severity;
                    }
                    for t in &msg.targets {
                        if !entry.targets.contains(t) {
                            entry.targets.push(t.clone());
                        }
                    }
                    DedupDecision::Deliver {
                        folded_previous,
                        key,
                    }
                } else {
                    entry.folded = entry.folded.saturating_add(1);
                    DedupDecision::Fold {
                        folded: entry.folded,
                        key,
                    }
                }
            }
        }
    }
}
