//! App-image contract loader and site-params validator (Rust port of
//! `updater/app_contract.py`).
//!
//! Canonical declarations: `tools/tool-images/dxp4800-<name>.app.yaml`
//! (contract正本 `docs/app-image-contract.md`). Only std + YAML here.

use regex::Regex;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn contract_candidates() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/usr/libexec/dxp4800/site/app-declarations")];
    if let Ok(exe) = std::env::current_exe() {
        // Repo-tree layout: walk up to the filesystem root (test binaries
        // live several levels under target/, depth varies).
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..16 {
            let Some(d) = dir else { break };
            let cand = d.join("tools").join("tool-images");
            if cand.is_dir() {
                out.push(cand);
                break;
            }
            dir = d.parent().map(Path::to_path_buf);
        }
    }
    out.push(PathBuf::from("tools/tool-images"));
    out
}

pub fn contract_dir() -> PathBuf {
    for cand in contract_candidates() {
        if cand.is_dir() {
            return cand;
        }
    }
    contract_candidates()[0].clone()
}

pub fn declaration_path(app: &str) -> PathBuf {
    contract_dir().join(format!("dxp4800-{app}.app.yaml"))
}

fn secret_patterns() -> Vec<Regex> {
    vec![
        // Detector pattern, not key material (matches the Python source
        // marker so the secret scanner keeps ignoring this file).
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(), // detector-pattern
        Regex::new(r"gh[op]_[A-Za-z0-9]{20,}").unwrap(),
        Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"xox[bap]-").unwrap(),
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
    ]
}

fn secret_key_hint() -> Regex {
    Regex::new(r"(?i)(password|passwd|secret|token|private_key|repokey)").unwrap()
}

fn snake_re() -> Regex {
    Regex::new(r"^[a-z_][a-z0-9_]*$").unwrap()
}

/// Load and minimally check one app declaration. Errors mirror Python.
pub fn load_declaration(app: &str) -> Result<Value, String> {
    let path = declaration_path(app);
    if !path.is_file() {
        return Err(format!("app {app:?}: no declaration at {}", path.display()));
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("app {app:?}: cannot read declaration: {e}"))?;
    let decl: Value =
        parse_yaml_map(&text).map_err(|e| format!("app {app:?}: bad declaration YAML: {e}"))?;
    let map = decl
        .as_object()
        .ok_or_else(|| format!("app {app:?}: declaration is not a map"))?;
    for key in ["app", "model", "user", "network", "params"] {
        if !map.contains_key(key) {
            return Err(format!("app {app:?}: declaration missing {key:?}"));
        }
    }
    if map.get("app").and_then(Value::as_str) != Some(app) {
        return Err(format!(
            "app {app:?}: declaration app mismatch {}",
            dxp4800_core::py_repr(map.get("app").unwrap_or(&Value::Null))
        ));
    }
    match map.get("model").and_then(Value::as_str) {
        Some("job") | Some("service") => {}
        _ => {
            return Err(format!(
                "app {app:?}: bad model {}",
                dxp4800_core::py_repr(map.get("model").unwrap_or(&Value::Null))
            ));
        }
    }
    Ok(decl)
}

/// Parse YAML into an untyped value (duplicate keys rejected).
pub fn parse_yaml_map(text: &str) -> Result<Value, String> {
    super::yaml::load_yaml_no_dup(text)
}

pub fn declared_param<'a>(decl: &'a Value, name: &str) -> Option<&'a Value> {
    decl.get("params")?.as_array()?.iter().find(|e| {
        e.as_object()
            .is_some_and(|m| m.get("name").and_then(Value::as_str) == Some(name))
    })
}

fn looks_like_secret(name: &str, value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    for pat in secret_patterns() {
        if pat.is_match(value) {
            return Some(format!(
                "param {name:?}: looks like committed key material (refuse plaintext)"
            ));
        }
    }
    if secret_key_hint().is_match(name) && value.len() >= 12 {
        return Some(format!(
            "param {name:?}: secret-sounding name must arrive via secrets_ref, not plaintext"
        ));
    }
    if value.len() >= 40
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
    {
        return Some(format!(
            "param {name:?}: looks like a committed token (refuse plaintext)"
        ));
    }
    None
}

fn has_dotdot(value: &str) -> bool {
    value.split('/').any(|p| p == "..")
}

/// The only GHCR repo the site may pin for this app (declaration-fixed).
pub fn expected_image_repo(app: &str) -> Result<String, String> {
    let decl = load_declaration(app)?;
    let reference = decl.get("image").and_then(Value::as_str).unwrap_or("");
    if !reference.contains('/') {
        return Err(format!("app {app:?}: declaration has no image ref"));
    }
    Ok(reference.split(':').next().unwrap_or("").to_string())
}

/// Validate one site param value against its declaration. None = OK.
pub fn validate_param_value(decl_name: &str, entry: &Value, value: &Value) -> Option<String> {
    let entry_map = entry.as_object()?;
    let ename = entry_map.get("name").and_then(Value::as_str).unwrap_or("?");
    let ptype = entry_map
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("string");
    match ptype {
        "string" => {
            if !value.is_string() {
                return Some(format!("param {ename:?}: must be a string"));
            }
        }
        "integer" => {
            let n = match value {
                Value::Number(n) if n.is_i64() || n.is_u64() => {
                    n.as_i64().or_else(|| n.as_u64().map(|v| v as i64))
                }
                _ => None,
            };
            let Some(n) = n else {
                return Some(format!("param {ename:?}: must be an integer"));
            };
            if let Some(Value::Number(min)) = entry_map.get("min") {
                if let Some(m) = min.as_i64().or(min.as_u64().map(|v| v as i64)) {
                    if n < m {
                        return Some(format!("param {ename:?}: below minimum {m}"));
                    }
                }
            }
            if let Some(Value::Number(max)) = entry_map.get("max") {
                if let Some(m) = max.as_i64().or(max.as_u64().map(|v| v as i64)) {
                    if n > m {
                        return Some(format!("param {ename:?}: above maximum {m}"));
                    }
                }
            }
        }
        "boolean" => {
            if !matches!(value, Value::Bool(_)) {
                return Some(format!("param {ename:?}: must be a boolean"));
            }
        }
        "string-list" => {
            let list = match value {
                Value::Array(l) if l.iter().all(|v| v.is_string()) => l,
                _ => return Some(format!("param {ename:?}: must be a list of strings")),
            };
            if let Some(Value::String(pat)) = entry_map.get("item_pattern") {
                let rx = match Regex::new(&format!("(?:{pat})")) {
                    Ok(r) => r,
                    Err(e) => return Some(format!("param {ename:?}: bad item_pattern: {e}")),
                };
                for item in list {
                    let s = item.as_str().unwrap_or("");
                    if rx.find_at(s, 0).map(|m| m.start() != 0).unwrap_or(true) {
                        return Some(format!("param {ename:?}: entry {s:?} outside {pat}"));
                    }
                }
            }
        }
        _ => {
            return Some(format!(
                "param {ename:?}: unknown declaration type {ptype:?}"
            ));
        }
    }
    if ptype == "string" {
        if let (Some(Value::Array(enums)), Value::String(s)) = (entry_map.get("enum"), value) {
            if !enums.iter().any(|e| e.as_str() == Some(s)) {
                return Some(format!("param {ename:?}: must be one of {enums:?}"));
            }
        }
        if let (Some(Value::String(pat)), Value::String(s)) = (entry_map.get("pattern"), value) {
            let anchored = format!("(?:{pat})");
            match Regex::new(&anchored) {
                Ok(rx) => {
                    if rx.find_at(s, 0).map(|m| m.start() != 0).unwrap_or(true) {
                        return Some(format!("param {ename:?}: outside {pat}"));
                    }
                }
                Err(e) => return Some(format!("param {ename:?}: bad pattern: {e}")),
            }
        }
    }
    if ptype == "string-list" {
        if let (Some(Value::Array(enums)), Value::Array(list)) = (entry_map.get("enum"), value) {
            let bad: Vec<&Value> = list
                .iter()
                .filter(|v| !enums.iter().any(|e| e == *v))
                .collect();
            if !bad.is_empty() {
                return Some(format!("param {ename:?}: {bad:?} not in {enums:?}"));
            }
        }
    }
    if let Value::String(s) = value {
        if let Some(hit) = looks_like_secret(ename, s) {
            return Some(hit);
        }
    }
    if let Value::Array(list) = value {
        for item in list {
            if let Value::String(s) = item {
                if let Some(hit) = looks_like_secret(ename, s) {
                    return Some(hit);
                }
            }
        }
    }
    let needles: Vec<&str> = match value {
        Value::String(s) => vec![s.as_str()],
        Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    for needle in needles {
        if needle.contains('\n') || needle.contains('\r') {
            return Some(format!("param {ename:?}: must not contain newlines"));
        }
        if has_dotdot(needle) {
            return Some(format!("param {ename:?}: must not contain '..'"));
        }
    }
    let _ = decl_name;
    None
}

/// Validate a site apps[].params map against the declaration.
pub fn validate_site_params(app_name: &str, params: &Value) -> Vec<String> {
    let decl = match load_declaration(app_name) {
        Ok(d) => d,
        Err(e) => return vec![e],
    };
    let params = match params {
        Value::Null => &Value::Object(Default::default()),
        v => v,
    };
    let map = match params.as_object() {
        Some(m) => m,
        None => return vec![format!("apps[{app_name}].params: must be a map")],
    };
    // Stable order for deterministic messages: sorted keys (Python dict
    // order is insertion order, but declarations enumerate names; tests
    // assert needles, never order).
    let mut errors = Vec::new();
    for key in map.keys() {
        if !snake_re().is_match(key) {
            errors.push(format!(
                "apps[{app_name}].params: bad key {key:?} (snake_case)"
            ));
        }
    }
    let decl_names: Vec<String> = decl
        .get("params")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for (key, value) in map {
        let entry = declared_param(&decl, key);
        let Some(entry) = entry else {
            errors.push(format!(
                "apps[{app_name}].params: unknown param {key:?} (declaration allows {decl_names:?})"
            ));
            continue;
        };
        if let Some(problem) = validate_param_value(app_name, entry, value) {
            errors.push(format!("apps[{app_name}].{problem}"));
        }
    }
    errors
}

/// Declared defaults for params the site omits.
pub fn site_defaults(app_name: &str) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    let Ok(decl) = load_declaration(app_name) else {
        return out;
    };
    if let Some(list) = decl.get("params").and_then(Value::as_array) {
        for entry in list {
            if let (Some(name), Some(def)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("default"),
            ) {
                out.insert(name.to_string(), def.clone());
            }
        }
    }
    out
}
