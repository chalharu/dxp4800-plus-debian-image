//! Site.yaml-declared routing (severity/source -> channels). The core
//! never trusts a producer-supplied channel.

use crate::spool::Message;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub severity_min: u8,
    #[serde(default)]
    pub severity_max: Option<u8>,
    #[serde(default)]
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Routing {
    #[serde(default)]
    pub default_channels: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub window_secs: Option<u64>,
}

impl Default for Routing {
    fn default() -> Self {
        Self {
            default_channels: vec!["gmail".to_string(), "line".to_string()],
            rules: Vec::new(),
            window_secs: None,
        }
    }
}

impl Routing {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }
}

use std::fs;

pub fn route_channels(routing: &Routing, msg: &Message) -> Vec<String> {
    for rule in &routing.rules {
        if let Some(src) = rule.source.as_deref()
            && src != msg.source
        {
            continue;
        }
        if msg.severity < rule.severity_min {
            continue;
        }
        if let Some(max) = rule.severity_max
            && msg.severity > max
        {
            continue;
        }
        if !rule.channels.is_empty() {
            return rule.channels.clone();
        }
    }
    // No fallback channel is invented here: an empty routing result is
    // rejected loudly by the core at ingress instead of parking notices
    // forever in the spool.
    routing.default_channels.clone()
}
