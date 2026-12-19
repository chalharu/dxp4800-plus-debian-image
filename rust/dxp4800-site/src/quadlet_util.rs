//! Quadlet/template value validation helpers shared by generate.

use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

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

/// Validate a contract-declared `environment_file` path. It is emitted on
/// its own quadlet line: newline/control injection, relative paths and
/// traversal components must all fail closed (the contract is not site
/// input, but a malicious contract must never smuggle a second directive).
pub(crate) fn validate_environment_file_path(app: &str, path: &str) -> Result<(), String> {
    require_single_line(path, &format!("apps[{app}].environment_file"))?;
    let env_path_re = Regex::new(r"^/run/dxp4800/secrets/[A-Za-z0-9_.-]+\.env$").unwrap();
    if !env_path_re.is_match(path)
        || path.split('/').any(|p| p == ".." || p == ".")
        || Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.contains(".."))
            .unwrap_or(true)
    {
        return Err(format!(
            "apps[{app}].environment_file: unsafe path {path:?} (only /run/dxp4800/secrets/<name>.env is permitted; no arbitrary absolute path/traversal/newline)"
        ));
    }
    Ok(())
}

/// Validate a rendered Volume= host side. Rejects host root (`/`, `//`,
/// `/./`, `/../`, trailing slash-equivalent forms) and traversal so a
/// contract cannot smuggle a root bind through lexical tricks.
pub(crate) fn validate_volume_host(app: &str, rendered: &str) -> Result<(), String> {
    validate_volume_host_inner(app, rendered, true)
}

fn validate_volume_host_inner(
    app: &str,
    rendered: &str,
    enforce_roots: bool,
) -> Result<(), String> {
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
    if host == "/" {
        return Err(format!(
            "apps[{app}]: host root mount is forbidden in contract"
        ));
    }
    if host.contains("//") || host.contains("/./") || host.ends_with("/.") || host.ends_with("/..")
    {
        return Err(format!(
            "apps[{app}]: volume {rendered:?} host root/empty/traversal segment is forbidden"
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
    // Only explicit contract volume roots are allowed: an arbitrary
    // absolute host path (e.g. /etc, /usr, /tmp) must never reach a
    // generated quadlet even if a malicious contract requests it.
    if enforce_roots {
        let allowed = host.starts_with("/mnt/")
            || host.starts_with("/run/dxp4800/")
            || host.starts_with("/usr/libexec/dxp4800/")
            || host == "/dev/zvol"
            || host.starts_with("/dev/zvol/")
            || host == "/sys/kernel/config"
            || host.starts_with("/sys/kernel/config/");
        if !allowed {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host path is outside the allowed contract roots (/mnt, /run/dxp4800, /usr/libexec/dxp4800, /dev/zvol, /sys/kernel/config)"
            ));
        }
    }
    // Inspect symlink targets lexically first: canonicalize can fail on
    // permission-denied `/proc/1/root` even though the symlink itself is
    // readable, and a symlink into /proc must fail closed either way.
    let path = std::path::Path::new(host);
    let mut walk = std::path::PathBuf::from("/");
    for comp in path.components().skip(1) {
        walk.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&walk)
            && meta.file_type().is_symlink()
            && enforce_roots
            && (host.starts_with("/mnt/")
                || host.starts_with("/run/dxp4800/")
                || host.starts_with("/usr/libexec/dxp4800/"))
        {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} traverses symlink {} in a restricted contract root (TOCTOU escape forbidden)",
                walk.display()
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&walk)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&walk)
        {
            let target_s = target.to_string_lossy();
            let norm = if target.is_absolute() {
                target_s.to_string()
            } else {
                walk.parent()
                    .unwrap_or(std::path::Path::new("/"))
                    .join(&target)
                    .to_string_lossy()
                    .to_string()
            };
            if norm == "/"
                || norm == "/proc/1/root"
                || norm == "/proc"
                || norm.starts_with("/proc/")
            {
                return Err(format!(
                    "apps[{app}]: volume {rendered:?} symlink {} targets host root/proc ({norm}; forbidden)",
                    walk.display()
                ));
            }
            if host.starts_with("/mnt/") && !norm.starts_with("/mnt/") && norm != "/mnt" {
                return Err(format!(
                    "apps[{app}]: volume {rendered:?} symlink {} escapes /mnt ({norm}; forbidden)",
                    walk.display()
                ));
            }
        }
    }
    // Resolve the longest existing prefix (or the full path when present)
    // and refuse symlink escapes: a `/mnt/...` volume whose symlink points
    // at `/`, `/proc`, or `/proc/1/root` must fail closed. This catches
    // the classic `/mnt/tank/link -> /proc/1/root` bind bypass even when
    // the leaf itself does not exist yet.
    let mut probe = path.to_path_buf();
    let mut resolved: Option<std::path::PathBuf> = None;
    loop {
        if let Ok(real) = std::fs::canonicalize(&probe) {
            resolved = Some(real);
            break;
        }
        match probe.parent() {
            Some(parent) if parent != probe => probe = parent.to_path_buf(),
            _ => break,
        }
    }
    if let Some(real) = resolved {
        let real_s = real.to_string_lossy();
        if real == std::path::Path::new("/") {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host path resolves to host root via symlink (forbidden)"
            ));
        }
        if real_s == "/proc" || real_s.starts_with("/proc/") || real_s == "/proc/1/root" {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host symlink resolves into /proc (host-root bypass forbidden)"
            ));
        }
        let root_prefix = if host.starts_with("/mnt/") {
            Some("/mnt")
        } else if host.starts_with("/run/dxp4800/") {
            Some("/run/dxp4800")
        } else if host.starts_with("/usr/libexec/dxp4800/") {
            Some("/usr/libexec/dxp4800")
        } else if host.starts_with("/dev/zvol") {
            Some("/dev/zvol")
        } else if host.starts_with("/sys/kernel/config") {
            Some("/sys/kernel/config")
        } else {
            None
        };
        if let Some(root) = root_prefix {
            // When the leaf does not exist yet, canonicalize resolves the
            // longest existing ancestor (e.g. /mnt or /usr/libexec), which
            // is an ancestor of the allowed root and safe. Anything outside
            // the root (or a resolved symlink escaping it) is refused.
            let within_root = real_s == root || real_s.starts_with(&format!("{root}/"));
            let ancestor_of_root =
                root.starts_with(&format!("{real_s}/")) || real_s == "/" && false;
            if !within_root && !ancestor_of_root {
                return Err(format!(
                    "apps[{app}]: volume {rendered:?} host symlink escapes {root} (resolved to {real_s}; forbidden)"
                ));
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_file_rejects_newline_relative_and_traversal() {
        assert!(validate_environment_file_path("a", "/run/dxp4800/secrets/a.env").is_ok());
        for bad in [
            "",
            "relative.env",
            "/run/dxp4800/secrets/a.env\nUser=0",
            "/etc/shadow",
            "/proc/1/root/etc/passwd",
            "/run/dxp4800/secrets/../a.env",
            "/run/./dxp4800/a.env",
            "/run/dxp4800/secrets/a.env\r\nExec=/bin/sh",
        ] {
            assert!(
                validate_environment_file_path("a", bad).is_err(),
                "unsafe environment_file path accepted: {bad:?}"
            );
        }
    }

    #[test]
    fn volume_host_rejects_symlink_root_and_proc_bypasses() {
        let dir = std::env::temp_dir().join(format!(
            "dxp4800-quadlet-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(validate_volume_host_inner("a", &format!("{}:/x", dir.display()), false).is_ok());
        let to_root = dir.join("to-root");
        std::os::unix::fs::symlink("/", &to_root).unwrap();
        assert!(
            validate_volume_host_inner("a", &format!("{}:/x", to_root.display()), false).is_err()
        );
        let to_proc = dir.join("to-proc");
        std::os::unix::fs::symlink("/proc/1/root", &to_proc).unwrap();
        assert!(
            validate_volume_host_inner("a", &format!("{}:/x", to_proc.display()), false).is_err()
        );
        // Canonical root is rejected even without a symlink.
        assert!(validate_volume_host("a", "/:/x").is_err());
        // Arbitrary absolute host paths are refused; allowed contract roots pass.
        assert!(validate_volume_host("a", "/etc:/x").is_err());
        assert!(validate_volume_host("a", "/tmp:/x").is_err());
        assert!(validate_volume_host("a", "/mnt/tank/share:/mnt/share").is_ok());
        assert!(
            validate_volume_host("a", "/run/dxp4800/secrets/a.env:/run/secrets/a.env:ro").is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
