//! YAML loading with duplicate-key rejection (Rust port of
//! `site_schema.load_yaml_no_dup`).
//!
//! serde-saphyr parses natively; duplicates fail closed with the same
//! `duplicate key: 'k'` shape the Python loader produced.

use serde_json::Value;

/// Load YAML with duplicate-key rejection (fail-closed on dup keys).
pub fn load_yaml_no_dup(text: &str) -> Result<Value, String> {
    let mut opts = serde_saphyr::Options::default();
    opts.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    // Explicit parser budget (alpha.16): do not inherit an implicit
    // library default. 33+ consecutive comment lines are valid input and
    // covered by a regression test; generous event/input caps stay enforced.
    let mut budget = serde_saphyr::Budget::default();
    budget.max_buffered_comment_events = 1024;
    budget.max_events = 2_000_000;
    budget.max_aliases = 1_000;
    budget.max_anchors = 1_000;
    opts.budget = Some(budget);
    match serde_saphyr::from_str_with_options::<Value>(text, opts) {
        Ok(v) => Ok(v),
        Err(e) => match find_dup_key(&e) {
            // Match the Python loader's `duplicate key: {key!r}` shape.
            Some(key) => Err(format!("duplicate key: {}", py_quoted(&key))),
            None => Err(format!("{e}")),
        },
    }
}

/// Unwrap snippet/alias wrappers to reach the duplicate key, if any.
fn find_dup_key(mut e: &serde_saphyr::Error) -> Option<String> {
    loop {
        match e {
            serde_saphyr::Error::DuplicateMappingKey { key, .. } => {
                return Some(key.clone().unwrap_or_default());
            }
            serde_saphyr::Error::WithSnippet { error, .. } => e = error,
            serde_saphyr::Error::AliasError { error, .. } => e = error,
            _ => return None,
        }
    }
}

fn py_quoted(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\'', "\\'"))
    }
}
