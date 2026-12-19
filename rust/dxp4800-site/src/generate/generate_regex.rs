//! Precompiled validation regexes shared by the site renderer.

use regex::Regex;

pub(super) fn if_escape_re() -> Regex {
    Regex::new(r"[^A-Za-z0-9_.\-]").unwrap()
}
pub(super) fn unsafe_quadlet_re() -> Regex {
    Regex::new(r"[\x00-\x1f\x7f]").unwrap()
}
pub(super) fn dev_path_re() -> Regex {
    Regex::new(r"^/dev/[A-Za-z0-9_.\-/]+$").unwrap()
}
pub(super) fn host_label_re() -> Regex {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap()
}
pub(super) fn safe_timer_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9 _\-:/.,*~]+$").unwrap()
}
pub(super) fn safe_duration_re() -> Regex {
    Regex::new(r"^[0-9]+(s|min|h|d|w)?$").unwrap()
}
pub(super) fn safe_env_key_re() -> Regex {
    Regex::new(r"(?i)^[a-z_][a-z0-9_]*$").unwrap()
}
