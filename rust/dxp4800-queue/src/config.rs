//! Queue policy loaded from the generated `notify/config.json`.
//!
//! Severity scale: 0 lowest .. 4 critical (critical_severity). Critical
//! notifications never expire; non-critical defaults keep a notice
//! deliverable across a weekend/holiday outage while bounding disk use.
//! Sites can override non-critical TTLs and the capacity/rate limits.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const CRITICAL_SEVERITY: u8 = 4;
pub const DEFAULT_SPOOL_MAX_MESSAGES: usize = 5000;
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitConfig {
    #[serde(default = "default_global_rate")]
    pub global_per_minute: u64,
    #[serde(default = "default_source_rate")]
    pub per_source_per_minute: u64,
    #[serde(default = "default_severity_rate")]
    pub per_severity_per_minute: u64,
    #[serde(default = "default_critical_rate")]
    pub critical_per_minute: u64,
}

fn default_global_rate() -> u64 {
    120
}
fn default_source_rate() -> u64 {
    30
}
fn default_severity_rate() -> u64 {
    60
}
fn default_critical_rate() -> u64 {
    10
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            global_per_minute: default_global_rate(),
            per_source_per_minute: default_source_rate(),
            per_severity_per_minute: default_severity_rate(),
            critical_per_minute: default_critical_rate(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueueConfig {
    #[serde(default = "default_critical_severity")]
    pub critical_severity: u8,
    /// Non-critical severity -> TTL seconds. Critical has no entry and is
    /// never expired even if a producer supplies `expires_at`.
    #[serde(default = "default_expiry_secs")]
    pub expiry_secs: BTreeMap<String, u64>,
    #[serde(default = "default_spool_max_messages")]
    pub spool_max_messages: usize,
    #[serde(default = "default_spool_max_bytes")]
    pub spool_max_bytes: u64,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
}

fn default_critical_severity() -> u8 {
    CRITICAL_SEVERITY
}
fn default_expiry_secs() -> BTreeMap<String, u64> {
    // 24h / 72h / 7d / 30d for severities 0..3.
    BTreeMap::from([
        ("0".to_string(), 86_400),
        ("1".to_string(), 259_200),
        ("2".to_string(), 604_800),
        ("3".to_string(), 2_592_000),
    ])
}
fn default_spool_max_messages() -> usize {
    DEFAULT_SPOOL_MAX_MESSAGES
}
fn default_spool_max_bytes() -> u64 {
    DEFAULT_SPOOL_MAX_BYTES
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            critical_severity: default_critical_severity(),
            expiry_secs: default_expiry_secs(),
            spool_max_messages: default_spool_max_messages(),
            spool_max_bytes: default_spool_max_bytes(),
            rate_limit: RateLimitConfig::default(),
        }
    }
}

impl QueueConfig {
    /// Load generated queue policy. A present but unreadable/malformed
    /// file fails LOUD (never silently falls back to defaults: that would
    /// fail open on expiry/capacity/rate limits).
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("notify config unreadable {}: {e}", path.display()))?;
        let cfg: QueueConfig = serde_json::from_str(&text)
            .map_err(|e| format!("notify config invalid {}: {e}", path.display()))?;
        if cfg.spool_max_messages == 0 || cfg.spool_max_bytes == 0 {
            return Err(format!(
                "notify config {}: spool limits must be positive",
                path.display()
            ));
        }
        Ok(cfg)
    }

    pub fn is_critical(&self, severity: u8) -> bool {
        severity >= self.critical_severity
    }

    /// Wall-clock expiry for a message: critical is always None. An explicit
    /// non-critical expires_at is preserved (producer/tests), otherwise the
    /// configured severity TTL is applied.
    pub fn effective_expires_at(
        &self,
        severity: u8,
        explicit: Option<u64>,
        wall_now: u64,
    ) -> Option<u64> {
        if self.is_critical(severity) {
            return None;
        }
        if let Some(exp) = explicit {
            return Some(exp);
        }
        let key = severity.to_string();
        let ttl = self
            .expiry_secs
            .get(&key)
            .copied()
            .or_else(|| self.expiry_secs.get("2").copied())
            .unwrap_or(604_800);
        Some(wall_now.saturating_add(ttl))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_never_expires_even_with_explicit_value() {
        let c = QueueConfig::default();
        assert_eq!(c.effective_expires_at(4, Some(123), 1000), None);
        assert_eq!(c.effective_expires_at(2, None, 1000), Some(1000 + 604_800));
    }
}
