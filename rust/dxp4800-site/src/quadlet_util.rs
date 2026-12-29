//! Quadlet/template value validation helpers shared by generate.

use regex::Regex;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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

/// Escape a value rendered into a quadlet unit directive so systemd specifier
/// expansion cannot rewrite it: a literal `%` must reach the unit as
/// `%%`, otherwise `%n`/`%i`/`%N` sequences in a declared value expand
/// silently (NAS-45: an env value carrying `%` changed without a word).
pub(crate) fn escape_systemd_specifiers(value: &str) -> String {
    value.replace('%', "%%")
}

/// Render one quadlet `Environment=` assignment. systemd splits the value
/// list on unquoted whitespace, so a bare
/// `Environment=services=one two` reads as `services=one` plus a bare
/// word the podman generator drops: the second service is silently lost
/// (alpha.16.9 field: the missing service never issued). Values outside
/// the bare-safe charset are double-quoted as a whole `KEY=value`
/// assignment with `\` and `"` escaped, which the generator maps to a
/// single `--env` carrying the full value. `%` is escaped to `%%` in both
/// branches so specifier expansion can never rewrite a declared value.
/// Control/newline values never reach here: `require_safe_env` rejects
/// them loud at render time.
pub(crate) fn env_assignment_line(key: &str, value: &str) -> String {
    let bare_safe = !value.is_empty()
        && value.bytes().all(|b| {
            matches!(
                b,
                b'A'..=b'Z'
                    | b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'_'
                    | b'-'
                    | b'.'
                    | b'/'
                    | b':'
                    | b'+'
                    | b','
                    | b'@'
                    | b'='
            )
        });
    // `%` never reaches the unit bare: specifier expansion would rewrite
    // `%n`-style sequences before the generator ever sees the value.
    let spec = escape_systemd_specifiers(value);
    if bare_safe {
        format!("Environment={key}={spec}\n")
    } else {
        let escaped = spec.replace('\\', "\\\\").replace('"', "\\\"");
        format!("Environment=\"{key}={escaped}\"\n")
    }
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

/// Walk every host-path component with `openat(..., O_PATH|O_NOFOLLOW)`
/// and `fstat` the opened descriptor, rejecting symlinks before they can be
/// swapped in between a path check and a later canonicalize/mount. A
/// missing suffix is allowed (contracts may point at state created later),
/// but every existing prefix component must be a real directory (or the
/// final non-directory leaf) under the allowlisted root.
fn walk_host_nofollow(app: &str, rendered: &str, host: &str) -> Result<(), String> {
    let root = CString::new("/").unwrap();
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "apps[{app}]: volume {rendered:?} host root unreadable for symlink-safe walk: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut cur = unsafe { OwnedFd::from_raw_fd(fd) };
    let comps: Vec<&str> = host.split('/').skip(1).collect();
    let total = comps.len();
    for (idx, comp) in comps.into_iter().enumerate() {
        if comp.is_empty() {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host root/empty path segment is forbidden"
            ));
        }
        let c = CString::new(comp)
            .map_err(|_| format!("apps[{app}]: volume {rendered:?} host path contains NUL"))?;
        let next = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::ENOTDIR) => Ok(()),
                _ => Err(format!(
                    "apps[{app}]: volume {rendered:?} host path {host:?} could not be walked without following symlinks: {err}"
                )),
            };
        }
        let next = unsafe { OwnedFd::from_raw_fd(next) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next.as_raw_fd(), &mut st) } != 0 {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host path {host:?} fstat failed during symlink-safe walk: {}",
                std::io::Error::last_os_error()
            ));
        }
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} traverses symlink component {comp:?} in a restricted contract root (TOCTOU escape forbidden)"
            ));
        }
        if idx + 1 < total && kind != libc::S_IFDIR {
            return Err(format!(
                "apps[{app}]: volume {rendered:?} host path component {comp:?} is not a directory"
            ));
        }
        cur = next;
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
    // TOCTOU-hardened descriptor walk: reject symlinks at every component
    // opened with O_NOFOLLOW (no path re-resolution race inside validation).
    walk_host_nofollow(app, rendered, host)?;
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
        let err = validate_volume_host_inner("a", &format!("{}:/x", to_proc.display()), false)
            .expect_err("symlink component must be refused by descriptor walk");
        assert!(
            err.contains("TOCTOU escape forbidden") || err.contains("symlink"),
            "{err}"
        );
        // Every symlink component is refused, not only root/proc targets.
        let real = dir.join("real-dir");
        std::fs::create_dir_all(&real).unwrap();
        let benign = dir.join("benign-link");
        std::os::unix::fs::symlink(&real, &benign).unwrap();
        assert!(
            validate_volume_host_inner("a", &format!("{}:/x", benign.display()), false).is_err()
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

    /// systemd-faithful `Environment=` field splitter for tests: splits
    /// the value list on unquoted whitespace (double quotes with `\`
    /// escapes), then splits each assignment at the first `=`. Bare words
    /// without `=` are dropped, emulating the podman generator readback
    /// that lost the second service in the field.
    fn parse_env_assignments(line: &str) -> Vec<(String, String)> {
        let body = line
            .trim()
            .strip_prefix("Environment=")
            .expect("test line must start with Environment=")
            .trim();
        let mut fields: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut chars = body.chars().peekable();
        let mut in_quotes = false;
        while let Some(c) = chars.next() {
            if in_quotes {
                if c == '\\'
                    && let Some(n) = chars.next()
                {
                    cur.push(n);
                } else if c == '"' {
                    in_quotes = false;
                } else {
                    cur.push(c);
                }
            } else if c == '"' {
                in_quotes = true;
            } else if c.is_whitespace() {
                if !cur.is_empty() {
                    fields.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            fields.push(cur);
        }
        fields
            .into_iter()
            .filter_map(|f| {
                f.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect()
    }

    #[test]
    fn env_assignment_quotes_whitespace_values_for_generator_readback() {
        // The alpha.16.9 nas102 shape: a string-list rendered as one
        // space-joined value must survive as ONE assignment.
        for (key, value) in [
            ("services", "one two"),
            ("greeting", "hello world"),
            ("tabbed", "a\tb"),
            ("quoted", "say \"hi\""),
            ("backslashed", "c:\\temp\\x"),
            ("empty", ""),
            ("mixed", "a b\"c\\d"),
            ("unicode", "café au lait"),
            ("eq", "a=b c"),
        ] {
            let line = env_assignment_line(key, value);
            assert!(
                line.ends_with('\n') && !line[..line.len() - 1].contains('\n'),
                "{line:?}"
            );
            let parsed = parse_env_assignments(&line);
            assert_eq!(
                parsed,
                vec![(key.to_string(), value.to_string())],
                "generator readback of {line:?} must carry the full value"
            );
        }
        // Bare-safe values stay unquoted (existing snapshots unchanged).
        for (key, value) in [
            ("primary_fqdn", "nas.home.arpa"),
            ("ip", "10.89.0.43"),
            ("flag", "true"),
            ("port", "636"),
            ("csv", "a,b,c"),
            ("url", "https://acme-v02.api.letsencrypt.org/directory"),
        ] {
            assert_eq!(
                env_assignment_line(key, value),
                format!("Environment={key}={value}\n")
            );
        }
        // The pre-fix rendering demonstrably loses the second word: the
        // parser the generator behaves like keeps only `services=one`.
        let old = format!("Environment=services={}\n", "one two");
        assert_eq!(
            parse_env_assignments(&old),
            vec![("services".to_string(), "one".to_string())],
            "old unquoted rendering must show the loss this fix closes"
        );
    }

    /// Emulate the manager side of specifier expansion for tests: `%%`
    /// collapses to a literal `%`; any other `%` sequence would have been
    /// expanded (the NAS-45 silent rewrite), so its survival fails loud.
    fn systemd_expand_escaped(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('%') => out.push('%'),
                Some(other) => panic!(
                    "unescaped specifier %{other} in rendered line {line:?} (would expand silently)"
                ),
                None => panic!("trailing bare % in rendered line {line:?}"),
            }
        }
        out
    }

    #[test]
    fn env_assignment_escapes_percent_for_specifier_expansion() {
        // NAS-45: values carrying `%` (notably `%n`/`%i`/`%N`) must reach
        // the unit doubled, so the manager collapses them back to the
        // declared literal instead of expanding a specifier.
        for (key, value) in [
            ("usage", "100%"),
            ("unit", "%n"),
            ("combo", "%i-%N"),
            ("double", "50%%off"),
            ("mixed", "a%b %i"),
            ("sentence", "100% coverage"),
            ("trailing", "ends%"),
            ("quoted", "say \"%n\" 100%"),
        ] {
            let line = env_assignment_line(key, value);
            assert!(
                line.ends_with('\n') && !line[..line.len() - 1].contains('\n'),
                "{line:?}"
            );
            // The raw line must carry no lone `%`: every percent is doubled.
            assert!(
                !line.contains("%n") || line.contains("%%n"),
                "specifier-like sequence must be escaped in {line:?}"
            );
            let expanded = systemd_expand_escaped(&line);
            let parsed = parse_env_assignments(&expanded);
            assert_eq!(
                parsed,
                vec![(key.to_string(), value.to_string())],
                "manager-side expansion of {line:?} must read back the declared value"
            );
        }
        // The pre-fix rendering demonstrably rewrites the value: a naive
        // specifier expansion of the unescaped line no longer matches.
        let old_line = format!("Environment=usage={}\n", "100%n");
        let expanded_old = old_line.replace("%n", "<unit-name>");
        assert_ne!(
            parse_env_assignments(&expanded_old),
            vec![("usage".to_string(), "100%n".to_string())],
            "old unescaped rendering must show the silent rewrite this fix closes"
        );
        // Bare-safe values are unchanged (no `%` can be bare-safe).
        assert_eq!(
            escape_systemd_specifiers("abcXYZ012-./:+@="),
            "abcXYZ012-./:+@="
        );
        assert_eq!(escape_systemd_specifiers("%n"), "%%n");
    }
}
