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
    #[serde(default)]
    last_delivered_id: Option<String>,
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
    /// Loud loader: a missing file is a fresh engine, but an unreadable or
    /// corrupt persisted dedup file fails closed (silently resetting it
    /// would forget folded counts/windows and re-deliver or suppress).
    pub fn load_checked(path: &Path) -> Result<Self, String> {
        let mut engine: Self = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| {
                format!(
                    "dedup state {} is corrupt: {e} (refusing silent reset; repair or remove explicitly)",
                    path.display()
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                return Err(format!(
                    "dedup state {} unreadable: {e} (refusing silent reset)",
                    path.display()
                ));
            }
        };
        // Dedup suppression windows are monotonic intervals; on a new boot
        // the old monotonic values are meaningless, so re-arm everything.
        let current = boot_id();
        if engine.boot_id.as_deref() != Some(current.as_str()) {
            // Persisted folded counts / target sets survive a reboot. The
            // monotonic suppression horizon does not: re-arm it so the
            // next report delivers (carrying the preserved folded count)
            // instead of silently losing the accumulated history.
            for entry in engine.entries.values_mut() {
                entry.suppressed_until = 0;
            }
            engine.boot_id = Some(current);
        }
        Ok(engine)
    }

    pub fn load(path: &Path) -> Self {
        Self::load_checked(path).unwrap_or_else(|e| panic!("{e}"))
    }

    /// Re-arm monotonic windows while preserving folded counters/targets
    /// (called by the serving core when the boot id changes underneath it).
    pub fn rebase_boot(&mut self) {
        for entry in self.entries.values_mut() {
            entry.suppressed_until = 0;
        }
        self.boot_id = Some(boot_id());
    }

    /// The message id of the active dedup entry's most recent delivered
    /// report, if any. Used to distinguish "first report died" from a
    /// stale dead-letter record that must not disable dedup forever.
    pub fn active_delivered_id(&self, msg: &Message) -> Option<String> {
        let key = Self::key_for(msg);
        self.entries
            .get(&key)
            .and_then(|e| e.last_delivered_id.clone())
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

    /// Honour a window declared in the generated routing file instead of
    /// silently ignoring it.
    pub fn set_window_secs(&mut self, secs: Option<u64>) -> Result<(), String> {
        if let Some(w) = secs {
            if w == 0 {
                return Err("dedup window_secs must be positive".to_string());
            }
            self.window_secs = Some(w);
        }
        Ok(())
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

    /// Re-open a dedup key whose earlier delivery landed in dead: the
    /// next report is delivered again (carrying the folded count), never
    /// folded forever against a dead first report.
    pub fn reopen(&mut self, msg: &Message, now: u64) -> u64 {
        let key = Self::key_for(msg);
        let folded = self.entries.remove(&key).map(|e| e.folded).unwrap_or(0);
        self.entries.insert(
            key,
            Entry {
                suppressed_until: now.saturating_add(self.window_secs()),
                max_severity: msg.severity,
                folded: 0,
                targets: msg.targets.clone(),
                first_seen: now,
                last_delivered_id: Some(msg.id.clone()),
            },
        );
        folded
    }

    pub fn process(&mut self, msg: &Message, now: u64) -> DedupDecision {
        let key = Self::key_for(msg);
        // clear re-arms by state recovery (primary), not by time window.
        // The folded count accumulated before the clear is carried into
        // the clear delivery summary — never lost.
        if msg.event_kind.as_deref() == Some("clear") {
            let folded_previous = self.entries.remove(&key).map(|e| e.folded).unwrap_or(0)
                + if key != msg.dedup_key {
                    self.entries
                        .remove(&msg.dedup_key)
                        .map(|e| e.folded)
                        .unwrap_or(0)
                } else {
                    0
                };
            return DedupDecision::Deliver {
                folded_previous,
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
                        last_delivered_id: Some(msg.id.clone()),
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
                    entry.last_delivered_id = Some(msg.id.clone());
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
