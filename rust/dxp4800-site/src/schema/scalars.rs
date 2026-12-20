//! Scalar-field regexes and primitive validators (split from schema).

use super::*;

pub(crate) fn hostname_re() -> Regex {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap()
}

pub(crate) fn app_name_re() -> Regex {
    Regex::new(r"^[a-z][a-z0-9_-]{0,31}$").unwrap()
}

pub(crate) fn user_re() -> Regex {
    Regex::new(r"^[a-z_][a-z0-9_-]{0,31}$").unwrap()
}

pub(crate) fn ifname_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]{1,15}\*?$").unwrap()
}

pub(crate) fn pool_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]+$").unwrap()
}

pub(crate) fn release_re() -> Regex {
    Regex::new(r"^v\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$").unwrap()
}

pub(crate) fn repo_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$").unwrap()
}

pub(crate) fn ref_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_./\-]+$").unwrap()
}

pub(crate) fn digest_re() -> Regex {
    Regex::new(r"^ghcr\.io/[a-z0-9_.\-]+/[a-z0-9_.\-]+@sha256:[0-9a-f]{64}$").unwrap()
}

pub(crate) fn tz_re() -> Regex {
    // Exactly the Python shape: Area/Location with an optional third
    // component; a bare zone without a slash is rejected.
    Regex::new(r"^[A-Za-z0-9_+\-]+/[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)?$").unwrap()
}

fn schedule_safe_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9 _\-:/.,*~]+$").unwrap()
}

fn duration_re() -> Regex {
    Regex::new(r"^[0-9]+(s|min|h|d|w)?$").unwrap()
}

pub(crate) fn hex64_re() -> Regex {
    Regex::new(r"^[0-9a-f]{64}$").unwrap()
}

pub(crate) fn is_falsy(value: &Value) -> bool {
    // Python truthiness for the `or {}` shape.
    match value {
        Value::Null => true,
        Value::Bool(false) => true,
        Value::Number(n) => {
            n.as_i64() == Some(0) || n.as_u64() == Some(0) || n.as_f64() == Some(0.0)
        }
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Bool(true) => false,
    }
}

pub(crate) fn is_positive_int(value: &Value) -> bool {
    // Python `type(value) is int` (excludes bool) plus the bound.
    match value {
        Value::Number(n) if n.is_i64() => n.as_i64().is_some_and(|v| v > 0),
        Value::Number(n) if n.is_u64() => n.as_u64().is_some_and(|v| v > 0),
        _ => false,
    }
}

pub(crate) fn is_nonnegative_int(value: &Value) -> bool {
    match value {
        Value::Number(n) if n.is_i64() => n.as_i64().is_some_and(|v| v >= 0),
        Value::Number(n) if n.is_u64() => true,
        _ => false,
    }
}

pub(crate) fn rel_path(value: &Value, field: &str, errors: &mut Errors) {
    match value {
        Value::String(s)
            if !s.is_empty() && !s.starts_with(['/', '~']) && !s.split('/').any(|p| p == "..") =>
        {
            let _ = (s, field);
        }
        _ => errors.push(format!("{field}: must be a non-empty relative path")),
    }
}

pub(crate) fn is_bool(value: &Value) -> bool {
    matches!(value, Value::Bool(_))
}

pub(crate) fn check_schedule(value: &Value, field: &str, errors: &mut Errors) {
    let s = match value {
        Value::String(s) if !s.trim().is_empty() => s,
        _ => {
            errors.push(format!("{field}: non-empty schedule"));
            return;
        }
    };
    if s.contains('\n') || s.contains('\r') {
        errors.push(format!("{field}: must not contain newlines"));
        return;
    }
    if !schedule_safe_re().is_match(s) {
        errors.push(format!(
            "{field}: unsafe characters for systemd timer: {s:?}"
        ));
    }
}

pub(crate) fn check_duration(value: &Value, field: &str, errors: &mut Errors) {
    let s = match value {
        Value::String(s) if !s.trim().is_empty() => s,
        _ => {
            errors.push(format!("{field}: non-empty duration"));
            return;
        }
    };
    if s.contains('\n') || s.contains('\r') {
        errors.push(format!("{field}: must not contain newlines"));
        return;
    }
    if !duration_re().is_match(s.trim()) {
        errors.push(format!("{field}: must look like 5min/10s/1h: {s:?}"));
    }
}
