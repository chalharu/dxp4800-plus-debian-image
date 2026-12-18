//! Quadlet/template value validation helpers shared by generate.

use regex::Regex;
use std::collections::BTreeMap;

fn unsafe_quadlet_re() -> Regex {
    Regex::new(r"[\x00-\x1f\x7f]").unwrap()
}

pub(crate) fn require_single_line(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty() || unsafe_quadlet_re().is_match(value) {
        return Err(format!(
            "{what}: control/newline or empty value is forbidden"
        ));
    }
    Ok(())
}

/// Validate a rendered Volume= host side. Rejects host root (`/`, `//`,
/// `/./`, `/../`, trailing slash-equivalent forms) and traversal so a
/// contract cannot smuggle a root bind through lexical tricks.
pub(crate) fn validate_volume_host(app: &str, rendered: &str) -> Result<(), String> {
    let host = rendered.split(':').next().unwrap_or("");
    if host.is_empty() || !host.starts_with('/') {
        return Err(format!(
            "apps[{app}]: volume {rendered:?} host path must be absolute"
        ));
    }
    if host.contains('\\') {
        return Err(format!(
            "apps[{app}]: volume {rendered:?} host path contains backslash"
        ));
    }
    let mut parts = host.split('/');
    let _leading = parts.next();
    for part in parts {
        if part.is_empty() {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host root/empty path segment is forbidden"
            ));
        }
        if part == "." || part == ".." {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host path traversal is forbidden"
            ));
        }
    }
    if host == "/" {
        return Err(format!(
            "apps[{app}]: host root mount is forbidden in contract"
        ));
    }
    Ok(())
}

/// Single-pass placeholder substitution. Sequential String::replace lets a
/// site param value containing `{volume_lines}` expand into another field;
/// one pass over the template closes that injection.
pub(crate) fn substitute_once(template: &str, values: &BTreeMap<&str, String>) -> String {
    let re = Regex::new(r"\{([a-z_]+)\}").unwrap();
    let mut out = String::with_capacity(template.len());
    let mut last = 0;
    for cap in re.captures_iter(template) {
        let whole = cap.get(0).unwrap();
        out.push_str(&template[last..whole.start()]);
        let key = &cap[1];
        if let Some(v) = values.get(key) {
            out.push_str(v);
        } else {
            out.push_str(whole.as_str());
        }
        last = whole.end();
    }
    out.push_str(&template[last..]);
    out
}
