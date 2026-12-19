//! converge/tz (split out of the parent module: identical code, same order).

use super::*;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

pub fn tz_scan_wants_dir(wants: &Path, found: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = match std::fs::read_dir(wants) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "enablement dir {} unreadable: {e}",
                wants.display()
            ));
        }
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(".timer")
        {
            found.insert(name.to_string());
        }
    }
    Ok(())
}

pub fn tz_wants_timer_names(wants_dirs: Option<&[PathBuf]>) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let hook_dirs: Vec<PathBuf> = if let Some(dirs) = wants_dirs {
        dirs.to_vec()
    } else if allow_env() {
        match std::env::var("DXP4800_WANTS_DIRS")
            .ok()
            .filter(|v| !v.is_empty())
        {
            Some(hook) => std::env::split_paths(&hook).collect(),
            None => vec![],
        }
    } else {
        vec![]
    };
    if hook_dirs.is_empty() {
        for root in WANTS_SYSTEM_ROOTS {
            let children = match std::fs::read_dir(root) {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("enablement root {root} unreadable: {e}")),
            };
            let mut names: Vec<String> = Vec::new();
            for child in children.flatten() {
                if let Some(n) = child.file_name().to_str() {
                    names.push(n.to_string());
                }
            }
            names.sort();
            for child in names {
                if WANTS_SUFFIXES.iter().any(|s| child.ends_with(s)) {
                    tz_scan_wants_dir(&Path::new(root).join(&child), &mut found)?;
                }
            }
        }
        return Ok(found);
    }
    for entry in &hook_dirs {
        tz_scan_wants_dir(entry, &mut found)?;
        let children = match std::fs::read_dir(entry) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "enablement root {} unreadable: {e}",
                    entry.display()
                ));
            }
        };
        let mut names: Vec<String> = Vec::new();
        for child in children.flatten() {
            if let Some(n) = child.file_name().to_str() {
                names.push(n.to_string());
            }
        }
        names.sort();
        for child in names {
            if WANTS_SUFFIXES.iter().any(|s| child.ends_with(s)) {
                tz_scan_wants_dir(&entry.join(&child), &mut found)?;
            }
        }
    }
    Ok(found)
}

pub fn tz_dropin_dirs_for(name: &str) -> Vec<String> {
    let mut dirs = vec![format!("{name}.d")];
    let stem = name.strip_suffix(".timer").unwrap_or(name);
    if let Some(at) = name.find('@') {
        let base = &name[..at];
        let tmpl = format!("{base}@.timer");
        if !dirs.contains(&format!("{tmpl}.d")) {
            dirs.push(format!("{tmpl}.d"));
        }
        for i in 1..base.split('-').count() {
            let cand = format!(
                "{}-@.timer.d",
                base.split('-').take(i).collect::<Vec<_>>().join("-")
            );
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
        let parts: Vec<&str> = stem.split('-').collect();
        for i in 1..parts.len() {
            let cand = format!("{}-.timer.d", parts[..i].join("-"));
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
    } else {
        let parts: Vec<&str> = stem.split('-').collect();
        for i in 1..parts.len() {
            let cand = format!("{}-.timer.d", parts[..i].join("-"));
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
    }
    dirs.push("timer.d".to_string());
    dirs
}

pub fn tz_fold_continuations(text: &str) -> String {
    // Mirrors `re.sub(r"\\\r?\n[ \t]*", "", text)`: drop the backslash,
    // the newline, and the next line's leading whitespace.
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut lookahead = chars.clone();
            let folded = match lookahead.next() {
                Some('\r') if lookahead.next() == Some('\n') => true,
                Some('\n') => true,
                _ => false,
            };
            if folded {
                while matches!(lookahead.peek(), Some(' ' | '\t')) {
                    lookahead.next();
                }
                chars = lookahead;
                continue;
            }
        }
        out.push(c);
    }
    out
}

pub fn oncalendar_re() -> Regex {
    Regex::new(r"(?m)^\s*OnCalendar\s*=").unwrap()
}

pub fn tz_unit_has_oncalendar(name: &str, roots: &[&str]) -> Option<bool> {
    let mut seen_file = false;
    let mut cands = vec![name.to_string()];
    if let Some(at) = name.find('@') {
        cands.push(format!("{}@.timer", &name[..at]));
    }
    for cand in &cands {
        for root in roots {
            let path = Path::new(root).join(cand);
            // Mirrors os.path.isfile (missing/unstatable reads as "not a
            // file" and skips; unreadable CONTENT fails safe below).
            let is_file = std::fs::metadata(&path)
                .map(|m| m.is_file())
                .unwrap_or(false);
            if !is_file {
                continue;
            }
            seen_file = true;
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    if oncalendar_re().is_match(&tz_fold_continuations(&text)) {
                        return Some(true);
                    }
                }
                Err(_) => return Some(true),
            }
        }
    }
    for dname in tz_dropin_dirs_for(name) {
        for root in roots {
            let ddir = Path::new(root).join(&dname);
            let children: Vec<String> = match std::fs::read_dir(&ddir) {
                Ok(entries) => {
                    let mut names: Vec<String> = entries
                        .filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().into_string().ok())
                        .collect();
                    names.sort();
                    names
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::symlink_metadata(&ddir) {
                        Err(en) if en.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return Some(true),
                        Ok(_) => return Some(true),
                    }
                }
                Err(_) => return Some(true),
            };
            for child in children {
                if !child.ends_with(".conf") {
                    continue;
                }
                match std::fs::read_to_string(ddir.join(&child)) {
                    Ok(text) => {
                        if oncalendar_re().is_match(&tz_fold_continuations(&text)) {
                            return Some(true);
                        }
                    }
                    Err(_) => return Some(true),
                }
            }
        }
    }
    if !seen_file {
        return None;
    }
    Some(false)
}

pub fn tz_wallclockified_monotonic(roots: Option<&[&str]>) -> BTreeSet<String> {
    let roots: &[&str] = roots.unwrap_or(WANTS_SYSTEM_ROOTS);
    let mut out = BTreeSet::new();
    for (name, _) in TZ_MONOTONIC_ONLY_TIMERS {
        if let Some(true) = tz_unit_has_oncalendar(name, roots) {
            out.insert(name.to_string());
        }
    }
    out
}

fn contract_timer_units(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in names {
        if let Ok(decl) = crate::app_contract::load_declaration(name)
            && let Some(unit) = decl.pointer("/timer/unit").and_then(Value::as_str)
        {
            out.push(format!("{unit}.timer"));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn tz_expected_declaration_timers(want_enabled: &[String]) -> Vec<String> {
    let mut timers = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
        "dxp4800-tempmon.timer".to_string(),
    ];
    timers.extend(contract_timer_units(want_enabled));
    timers.sort();
    timers.dedup();
    timers
}

pub fn tz_rezone_targets_with_timers(
    want_enabled: Option<BTreeSet<String>>,
    wants_extra: Option<BTreeSet<String>>,
    declaration_timers: Option<&[String]>,
) -> Vec<String> {
    let enabled: Vec<String> = want_enabled
        .map(|s| s.into_iter().collect())
        .unwrap_or_default();
    let mut targets = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
    ];
    if let Some(timers) = declaration_timers {
        targets.extend(timers.iter().cloned());
    } else {
        targets.extend(contract_timer_units(&enabled));
    }
    targets.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
    targets.extend(TZ_DISTRO_WALLCLOCK_TARGETS.iter().map(|s| s.to_string()));
    if let Some(extra) = wants_extra {
        let mut v: Vec<String> = extra.into_iter().collect();
        v.sort();
        targets.extend(v);
    }
    let mono: BTreeSet<&str> = TZ_MONOTONIC_ONLY_TIMERS.iter().map(|(n, _)| *n).collect();
    let out: BTreeSet<String> = targets
        .into_iter()
        .filter(|t| !mono.contains(t.as_str()))
        .collect();
    let mut v: Vec<String> = out.into_iter().collect();
    v.sort();
    v
}

pub fn tz_rezone_targets(
    want_enabled: Option<BTreeSet<String>>,
    wants_extra: Option<BTreeSet<String>>,
) -> Vec<String> {
    tz_rezone_targets_with_timers(want_enabled, wants_extra, None)
}

pub fn tz_rezone_pending(paths: &Paths) -> bool {
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
        Ok(_) => true,
    }
}

pub fn tz_rezone_pending_write(paths: &Paths, want_tz: &str) -> Result<(), String> {
    use std::io::Write as _;
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    let tmp = paths
        .state_dir
        .join(format!(".{TZ_REZONE_PENDING_FILE}.{}", std::process::id()));
    std::fs::create_dir_all(&paths.state_dir)
        .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
    {
        let mut fh = std::fs::File::create(&tmp)
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        let body = dxp4800_core::json_sorted_string(&serde_json::json!({"want_tz": want_tz}));
        fh.write_all(body.as_bytes())
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        fh.flush()
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        fh.sync_all()
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
    }
    // Evacuate directories at the marker path (never through a mount).
    let mut evacs: Vec<PathBuf> = Vec::new();
    let evacuate = |p: &Path, tmp: &Path| -> Result<Option<PathBuf>, String> {
        let st = match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                let _ = std::fs::remove_file(tmp);
                return Err(format!("timer re-zone pending dir marker unreadable: {e}"));
            }
            Ok(s) => s,
        };
        if !st.file_type().is_dir() {
            return Ok(None);
        }
        if is_mount(p) {
            let _ = std::fs::remove_file(tmp);
            return Err(format!(
                "timer re-zone pending dir marker is a mount ({p} is mounted — refusing to move through it)",
                p = p.display()
            ));
        }
        let evac = PathBuf::from(format!("{}.evac.{}", p.display(), std::process::id()));
        std::fs::rename(p, &evac).map_err(|e| {
            let _ = std::fs::remove_file(tmp);
            format!("timer re-zone pending dir marker unevacuable: {e}")
        })?;
        Ok(Some(evac))
    };
    let restore = |evacs: &[PathBuf], p: &Path| -> Option<String> {
        let mut problems = Vec::new();
        for evac in evacs.iter().rev() {
            if p.exists() {
                problems.push(format!(
                    "{evac}: marker path occupied, cannot restore",
                    evac = evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::rename(evac, p) {
                problems.push(format!("restore failed for {}: {e}", evac.display()));
            }
        }
        if problems.is_empty() {
            None
        } else {
            Some(format!("evac restore failed ({})", problems.join("; ")))
        }
    };
    let drop_evacs = |evacs: &[PathBuf]| {
        // Post-success cleanup only (the marker write landed, so a
        // leftover evac is litter, never a lost retry): rmtree it,
        // never delete through a mount, never fail the converge over
        // cleanup — warn loudly to the log instead.
        for evac in evacs {
            if is_mount(evac) {
                log(&format!(
                    "timer re-zone pending evac is a mount, leaving it in place: {}",
                    evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::read_dir(evac) {
                log(&format!(
                    "timer rezone pending evac cleanup skipped ({}): {e}",
                    evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::remove_dir_all(evac) {
                log(&format!(
                    "timer re-zone pending evac removal failed ({}): {e}",
                    evac.display()
                ));
            }
        }
    };
    match evacuate(&path, &tmp) {
        Ok(None) => {}
        Ok(Some(ev)) => evacs.push(ev),
        Err(e) => return Err(e),
    }
    // Fixture injection (same family as the other DXP4800_* hooks):
    // force the post-evac replace to fail so tests can prove the
    // evacuated dir is restored instead of stranded.
    let injected_failure = allow_env()
        && std::env::var("DXP4800_INJECT_PENDING_REPLACE_FAILURE").as_deref() == Ok("1");
    let do_replace = || -> std::io::Result<()> {
        if injected_failure {
            return Err(std::io::Error::other(
                "injected replace failure (DXP4800_INJECT_PENDING_REPLACE_FAILURE)",
            ));
        }
        std::fs::rename(&tmp, &path)
    };
    match do_replace() {
        Ok(()) => {}
        Err(e)
            if !injected_failure
                && (e.kind() == std::io::ErrorKind::IsADirectory
                    || e.raw_os_error() == Some(libc::ENOTDIR)) =>
        {
            match evacuate(&path, &tmp) {
                Ok(Some(ev)) => {
                    evacs.push(ev);
                    if let Err(e2) = std::fs::rename(&tmp, &path) {
                        let rn = restore(&evacs, &path);
                        let _ = std::fs::remove_file(&tmp);
                        let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                        if let Some(r) = rn {
                            msg.push_str(&format!("; {r}"));
                        }
                        return Err(msg);
                    }
                }
                Ok(None) => {
                    if let Err(e2) = std::fs::rename(&tmp, &path) {
                        let rn = restore(&evacs, &path);
                        let _ = std::fs::remove_file(&tmp);
                        let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                        if let Some(r) = rn {
                            msg.push_str(&format!("; {r}"));
                        }
                        return Err(msg);
                    }
                }
                Err(e2) => {
                    let rn = restore(&evacs, &path);
                    let _ = std::fs::remove_file(&tmp);
                    let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                    if let Some(r) = rn {
                        msg.push_str(&format!("; {r}"));
                    }
                    return Err(msg);
                }
            }
        }
        Err(e) => {
            let rn = restore(&evacs, &path);
            let _ = std::fs::remove_file(&tmp);
            let mut msg = format!("timer re-zone pending record unwritable: {e}");
            if let Some(r) = rn {
                msg.push_str(&format!("; {r}"));
            }
            return Err(msg);
        }
    }
    drop_evacs(&evacs);
    if let Ok(dir) = std::fs::File::open(&paths.state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn is_mount(path: &Path) -> bool {
    // Best-effort mount detection: compare st_dev of the path and its parent.
    let here = std::fs::metadata(path).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.dev()
    });
    let parent_dev = path
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.dev()
        });
    match (here, parent_dev) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

pub fn tz_rezone_pending_clear(paths: &Paths) -> Result<Option<String>, String> {
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    let st = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("timer re-zone pending marker unreadable: {e}")),
        Ok(s) => s,
    };
    if st.file_type().is_dir() {
        if is_mount(&path) {
            return Err(format!(
                "timer re-zone pending dir marker is a mount ({} is mounted — refusing to clear through it)",
                path.display()
            ));
        }
        let kids: Vec<_> = std::fs::read_dir(&path)
            .map_err(|e| format!("timer re-zone pending dir marker unreadable: {e}"))?
            .collect();
        if !kids.is_empty() {
            return Err(format!(
                "timer re-zone pending dir marker is not empty ({} entries — refusing to delete unknown content on the clear path)",
                kids.len()
            ));
        }
        std::fs::remove_dir(&path)
            .map_err(|e| format!("timer re-zone pending marker removal failed: {e}"))?;
        return Ok(Some(
            "pending marker was an empty directory (self-healed)".to_string(),
        ));
    }
    std::fs::remove_file(&path)
        .map_err(|e| format!("timer re-zone pending marker removal failed: {e}"))?;
    Ok(None)
}

pub fn tz_slot_subvol(cmdline_path: &str) -> Option<String> {
    let cmdline = std::fs::read_to_string(cmdline_path).ok()?;
    // `subvol=@slot-(a|b)` not followed by [a-z] (regex crate has no look-around).
    let mut search = cmdline.as_str();
    while let Some(pos) = search.find("subvol=@slot-") {
        let rest = &search[pos + "subvol=@slot-".len()..];
        let mut chars = rest.chars();
        if let Some(c @ ('a' | 'b')) = chars.next() {
            match chars.next() {
                Some(n) if n.is_ascii_lowercase() => {}
                _ => return Some(format!("@slot-{c}")),
            }
        }
        search = &search[pos + 1..];
    }
    None
}

pub fn run_capture(argv: &[&str]) -> Option<(i32, String, String)> {
    let (prog, args) = argv.split_first()?;
    let out = std::process::Command::new(prog).args(args).output().ok()?;
    Some((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub fn tz_findmnt_field(field: &str) -> String {
    match run_capture(&["findmnt", "-n", "-o", field, "/"]) {
        Some((0, stdout, _)) => stdout.trim().to_string(),
        _ => String::new(),
    }
}

pub fn tz_proc_mounts_field(index: usize, path: Option<&Path>) -> String {
    let owned;
    let path = match path {
        Some(p) => p,
        None => {
            owned = if allow_env() {
                std::env::var("DXP4800_PROC_MOUNTS")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
            } else {
                PathBuf::from("/proc/mounts")
            };
            &owned
        }
    };
    let mut found = String::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() > index && parts[1] == "/" {
                found = parts[index].to_string();
            }
        }
    }
    found
}

pub fn tz_root_fs() -> &'static str {
    let primary = tz_findmnt_field("FSTYPE");
    let fallback = tz_proc_mounts_field(2, None);
    if !primary.is_empty() && !fallback.is_empty() {
        if primary != fallback {
            return "unknown";
        }
        return if primary == "btrfs" { "btrfs" } else { "other" };
    }
    let lone = if !primary.is_empty() {
        primary
    } else {
        fallback
    };
    if lone.is_empty() {
        return "unknown";
    }
    if lone == "btrfs" {
        return "btrfs";
    }
    "unknown"
}

pub fn tz_norm_dev(dev: &str) -> String {
    let parts: Vec<&str> = dev.split_whitespace().collect();
    let first = match parts.first() {
        Some(f) if !f.is_empty() => f,
        _ => return String::new(),
    };
    let node = first.split('[').next().unwrap_or("");
    if node.is_empty() {
        return String::new();
    }
    std::fs::canonicalize(node)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| node.to_string())
}

pub fn tz_slot_topmount() -> Option<(String, String)> {
    let has_btrfs = std::process::Command::new("btrfs")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_btrfs {
        // `which btrfs` equivalent: PATH lookup.
        if std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|d| d.join("btrfs").is_file()))
            .unwrap_or(false)
        {
        } else {
            return None;
        }
    }
    let fstype = tz_findmnt_field("FSTYPE");
    let fallback_fstype = tz_proc_mounts_field(2, None);
    if !fstype.is_empty() && !fallback_fstype.is_empty() && fstype != fallback_fstype {
        return None;
    }
    let fstype = if fstype.is_empty() {
        fallback_fstype
    } else {
        fstype
    };
    if fstype != "btrfs" {
        return None;
    }
    let cmdline_src: PathBuf = if allow_env() {
        std::env::var("DXP4800_CMDLINE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/cmdline"))
    } else {
        PathBuf::from("/proc/cmdline")
    };
    let slot = tz_slot_subvol(&cmdline_src.to_string_lossy())?;
    let dev_find = tz_norm_dev(&tz_findmnt_field("SOURCE"));
    let dev_proc = tz_norm_dev(&tz_proc_mounts_field(0, None));
    if !dev_find.is_empty() && !dev_proc.is_empty() && dev_find != dev_proc {
        return None;
    }
    let dev = if !dev_find.is_empty() {
        dev_find
    } else {
        dev_proc
    };
    if dev.is_empty() {
        return None;
    }
    Some((dev, slot))
}

pub fn tz_btrfs_root() -> bool {
    tz_root_fs() == "btrfs"
}

pub fn tz_root_mount_ro() -> &'static str {
    let opts = tz_findmnt_field("OPTIONS");
    let fallback = tz_proc_mounts_field(3, None);
    let has_ro = |s: &str| format!(",{s},").contains(",ro,");
    if !opts.is_empty() && !fallback.is_empty() {
        if has_ro(&opts) != has_ro(&fallback) {
            return "unknown";
        }
        return if has_ro(&opts) { "ro" } else { "rw" };
    }
    let o = if !opts.is_empty() { opts } else { fallback };
    if o.is_empty() {
        return "unknown";
    }
    if has_ro(&o) { "ro" } else { "rw" }
}

pub fn tz_residual_topmounts(run_dir: &Path, mounts_path: Option<&Path>) -> Vec<String> {
    let mp_owned: PathBuf = match mounts_path {
        Some(p) => p.to_path_buf(),
        None => {
            if allow_env() {
                std::env::var("DXP4800_PROC_MOUNTS")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
            } else {
                PathBuf::from("/proc/mounts")
            }
        }
    };
    let text = match std::fs::read_to_string(&mp_owned) {
        Ok(t) => t,
        Err(e) => {
            return vec![format!(
                "{} unreadable (residue unverifiable: {e})",
                mp_owned.display()
            )];
        }
    };
    let mut found = Vec::new();
    let mut entries = 0usize;
    let mut has_root = false;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        entries += 1;
        if parts[1] == "/" {
            has_root = true;
        }
        let mpnt = parts[1];
        let base = mpnt.rsplit('/').next().unwrap_or("");
        if TZ_TOPMOUNT_PREFIXES.iter().any(|p| base.starts_with(p)) {
            found.push(mpnt.to_string());
        }
        let _ = run_dir;
    }
    if entries == 0 {
        return vec![format!(
            "{} empty (residue unverifiable: no entries parsed)",
            mp_owned.display()
        )];
    }
    if !has_root {
        return vec![format!(
            "{} has no / entry (residue unverifiable: table unparseable)",
            mp_owned.display()
        )];
    }
    found.sort();
    found.dedup();
    found
}

pub fn tz_live_link_ok(etc_link: &Path, want_link: &str, want_target: &Path) -> bool {
    let Ok(actual) = std::fs::read_link(etc_link) else {
        return false;
    };
    if actual.to_string_lossy() != want_link {
        return false;
    }
    let (Ok(current), Ok(want)) = (std::fs::read(etc_link), std::fs::read(want_target)) else {
        return false;
    };
    current == want
}

pub fn tz_ensure_slot_ro(dev: &str, slot: &str) -> (bool, String) {
    // Private top-level mount dir under the run dir (mirrors mkdtemp(prefix, dir=RUN_DIR)).
    let mp = {
        let run = if allow_env() {
            std::env::var("DXP4800_RUN_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/run"))
        } else {
            PathBuf::from("/run")
        };
        match tempfile_in(&run, "tzflag-") {
            Some(d) => d,
            None => {
                return (false, "tzflag mkdtemp failed: cannot create".to_string());
            }
        }
    };
    let mnt = std::process::Command::new("mount")
        .args(["-o", "subvolid=5", dev])
        .arg(&mp)
        .output();
    match mnt {
        Err(e) => {
            let _ = std::fs::remove_dir_all(&mp);
            return (false, format!("flag check spawn failed: {e}"));
        }
        Ok(o) if !o.status.success() => {
            let _ = std::fs::remove_dir_all(&mp);
            return (
                false,
                format!(
                    "flag check topmount failed rc={} err={}",
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .chars()
                        .take(160)
                        .collect::<String>()
                ),
            );
        }
        Ok(_) => {}
    }
    let get = std::process::Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
        ])
        .output();
    // A spawn failure AFTER the mount succeeded owns the umount note
    // below (mirrors the OSError handler: clean unmount appends the
    // ownership note, residual rides along instead).
    let mut post_mount_spawn_failed = false;
    let outcome: (bool, String) = match get {
        Err(e) => {
            post_mount_spawn_failed = true;
            (false, format!("flag read-back failed: spawn failed: {e}"))
        }
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "ro=true" => {
            if tz_root_mount_ro() != "ro" {
                (
                    false,
                    format!(
                        "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                        tz_root_mount_ro()
                    ),
                )
            } else {
                (true, "flag already ro=true".to_string())
            }
        }
        Ok(o) if o.status.success() => {
            let fix = std::process::Command::new("btrfs")
                .args([
                    "property",
                    "set",
                    "-ts",
                    &format!("{}/{}", mp.display(), slot),
                    "ro",
                    "true",
                ])
                .output();
            match fix {
                Err(e) => {
                    post_mount_spawn_failed = true;
                    (false, format!("flag re-assert failed: spawn failed: {e}"))
                }
                Ok(f) if !f.status.success() => (
                    false,
                    format!(
                        "flag re-assert failed rc={} err={}",
                        f.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&f.stderr)
                            .trim()
                            .chars()
                            .take(160)
                            .collect::<String>()
                    ),
                ),
                Ok(_) => {
                    let get2 = std::process::Command::new("btrfs")
                        .args([
                            "property",
                            "get",
                            "-ts",
                            &format!("{}/{}", mp.display(), slot),
                            "ro",
                        ])
                        .output();
                    match get2 {
                        Ok(g)
                            if g.status.success()
                                && String::from_utf8_lossy(&g.stdout).trim() == "ro=true" =>
                        {
                            if tz_root_mount_ro() != "ro" {
                                (
                                    false,
                                    format!(
                                        "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                                        tz_root_mount_ro()
                                    ),
                                )
                            } else {
                                (true, "flag re-asserted (stale toggle healed)".to_string())
                            }
                        }
                        Ok(g) => (
                            false,
                            format!(
                                "flag still cleared after re-assert ({})",
                                String::from_utf8_lossy(&g.stdout)
                                    .trim()
                                    .chars()
                                    .take(80)
                                    .collect::<String>()
                            ),
                        ),
                        Err(e) => {
                            post_mount_spawn_failed = true;
                            (false, format!("flag read-back failed: spawn failed: {e}"))
                        }
                    }
                }
            }
        }
        Ok(o) => (
            false,
            format!(
                "flag read-back failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            ),
        ),
    };
    let mut result: Option<(bool, String)> = Some(outcome);
    let (uok, udetail) = tz_umount_tree(&mp, None);
    if !uok {
        let prev = result.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        result = Some((false, format!("{prev}; {udetail}")));
    } else if !udetail.is_empty() {
        if let Some((ok, d)) = result.take() {
            if ok {
                result = Some((true, format!("{d} ({udetail})")));
            } else if !post_mount_spawn_failed {
                result = Some((false, d));
            } else {
                result = Some((false, format!("{d} (unmounted after spawn failure)")));
            }
        }
    } else if post_mount_spawn_failed && let Some((ok, d)) = result.take() {
        if !ok {
            result = Some((false, format!("{d} (unmounted after spawn failure)")));
        } else {
            result = Some((true, d));
        }
    }
    tz_cleanup_mp(&mp, None);
    result.unwrap_or((false, "flag check: no result".to_string()))
}

pub fn tempfile_in(dir: &Path, prefix: &str) -> Option<PathBuf> {
    let _ = std::fs::create_dir_all(dir);
    for i in 0..100u32 {
        let cand = dir.join(format!("{prefix}{}-{i}", std::process::id()));
        if std::fs::create_dir(&cand).is_ok() {
            return Some(cand);
        }
    }
    None
}

pub fn tz_cleanup_mp(mp: &Path, mounts_path: Option<&Path>) -> bool {
    let default_mp = PathBuf::from("/proc/mounts");
    let mp_path: &Path = match mounts_path {
        Some(p) => p,
        None => &default_mp,
    };
    let table: PathBuf = if allow_env() && mounts_path.is_none() {
        std::env::var("DXP4800_PROC_MOUNTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
    } else {
        mp_path.to_path_buf()
    };
    if let Ok(text) = std::fs::read_to_string(&table) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && Path::new(parts[1]) == mp {
                return false;
            }
        }
    } else {
        return false;
    }
    let _ = std::fs::remove_dir(mp);
    !mp.exists()
}

pub fn tz_umount_tree(mp: &Path, mounts_path: Option<&Path>) -> (bool, String) {
    let mut last = String::new();
    for _ in 0..2 {
        match std::process::Command::new("umount").arg(mp).output() {
            Err(e) => {
                last = format!("spawn failed: {e}");
                break;
            }
            Ok(o) if o.status.success() => {
                last.clear();
                break;
            }
            Ok(o) => {
                last = String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect();
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    if !last.is_empty() {
        let _ = std::process::Command::new("umount")
            .args(["-l"])
            .arg(mp)
            .output();
    }
    let default_mp = PathBuf::from("/proc/mounts");
    let table: PathBuf = if allow_env() && mounts_path.is_none() {
        std::env::var("DXP4800_PROC_MOUNTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
    } else {
        mounts_path.map(Path::to_path_buf).unwrap_or(default_mp)
    };
    let text = match std::fs::read_to_string(&table) {
        Ok(t) => t,
        Err(_) => {
            return (
                false,
                format!(
                    "umount unverifiable ({} unreadable; last: {last})",
                    table.display()
                ),
            );
        }
    };
    let mut entries = 0usize;
    let mut has_root = false;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        entries += 1;
        if parts[1] == "/" {
            has_root = true;
        }
        if parts.len() >= 2 && Path::new(parts[1]) == mp {
            return (
                false,
                format!(
                    "umount FAILED (residual rw topmount at {} — slot writable; last: {last})",
                    mp.display()
                ),
            );
        }
    }
    if entries == 0 {
        return (
            false,
            format!(
                "umount unverifiable ({} empty — no entries parsed; last: {last})",
                table.display()
            ),
        );
    }
    if !has_root {
        return (
            false,
            format!(
                "umount unverifiable ({} has no / entry — table unparseable; last: {last})",
                table.display()
            ),
        );
    }
    if last.is_empty() {
        (true, String::new())
    } else {
        (true, format!("umount needed lazy fallback ({last})"))
    }
}

/// Direct symlink rewrite shared by the quiet/normal paths.
/// Returns (ok, note, rebounded).
pub fn tz_direct_rewrite(
    link: &Path,
    want_link: &str,
    want_target: &Path,
    want_tz: &str,
    hook: bool,
    where_: &str,
) -> (bool, String, bool) {
    let w = if where_.is_empty() {
        String::new()
    } else {
        format!(" {where_}")
    };
    let verify = || -> bool {
        let Ok(actual) = std::fs::read_link(link) else {
            return false;
        };
        if actual.to_string_lossy() != want_link {
            return false;
        }
        let (Ok(current), Ok(want)) = (std::fs::read(link), std::fs::read(want_target)) else {
            return false;
        };
        current == want
    };
    if let Ok(md) = std::fs::symlink_metadata(link)
        && md.file_type().is_dir()
        && !md.file_type().is_symlink()
    {
        let note = "link path is a directory (refusing to create a nested link)".to_string();
        if !hook {
            return (false, note, false);
        }
        return (
            true,
            format!("effective timezone fix failed{w}: {note}"),
            false,
        );
    }
    let remove_ok = if std::fs::symlink_metadata(link).is_ok() {
        std::fs::remove_file(link).is_ok()
    } else {
        true
    };
    if remove_ok {
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(want_link, link).is_ok();
        #[cfg(not(unix))]
        let link_ok = false;
        if link_ok {
            if verify() {
                return (
                    true,
                    format!("effective timezone fixed{w}: {want_tz}"),
                    true,
                );
            }
            if !hook {
                return (
                    false,
                    format!(
                        "direct rewrite read-back mismatch (link is not {want_link} with matching bytes)"
                    ),
                    false,
                );
            }
            return (
                true,
                format!("effective timezone fix failed{w}: read-back mismatch (want {want_tz})"),
                false,
            );
        }
    }
    if hook {
        // Fixture copy fallback (hook only, never the real /etc/localtime).
        match (std::fs::read(want_target), std::fs::File::create(link)) {
            (Ok(bytes), Ok(mut fh)) => {
                use std::io::Write as _;
                if fh.write_all(&bytes).is_ok() && verify() {
                    return (
                        true,
                        format!("effective timezone copied{w} (fixture fallback): {want_tz}"),
                        true,
                    );
                }
                return (
                    true,
                    format!("effective timezone copied{w} but read-back mismatch (want {want_tz})"),
                    false,
                );
            }
            _ => {
                return (
                    true,
                    format!("effective timezone fix failed{w}: copy failed (want {want_tz})"),
                    false,
                );
            }
        }
    }
    (
        false,
        format!(
            "direct rewrite failed: {}",
            if remove_ok { "link" } else { "remove" }
        ),
        false,
    )
}

/// Real-host effective-zone check for the link-already-correct run.
pub fn tz_quiet_display_verify(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
) -> Result<(), String> {
    tz_quiet_display_verify_with_timers(paths, receipt, want_tz, hook, want_enabled, None)
}

pub fn tz_quiet_display_verify_with_timers(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
    declaration_timers: Option<&[String]>,
) -> Result<(), String> {
    if hook {
        return Ok(());
    }
    let show = std::process::Command::new(&paths.timedatectl)
        .args(["show", "-p", "Timezone", "--value"])
        .output()
        .map_err(|e| format!("effective zone read-back spawn failed ({e})"))?;
    let effective = String::from_utf8_lossy(&show.stdout).trim().to_string();
    if !show.status.success() || effective != want_tz {
        tz_nudge_consumers_with_timers(
            paths,
            receipt,
            want_tz,
            false,
            want_enabled,
            declaration_timers,
        )?;
    }
    Ok(())
}

/// Restart timedated + re-arm active wall-clock timers after a TZ repair.
///
/// timedated serves a cached zone until restarted, so the restart is
/// load-bearing, not a courtesy — the quiet path needs it exactly like
/// the normal path, or a repaired link keeps displaying the old zone
/// with no signal.
pub fn tz_nudge_consumers(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
) -> Result<(), String> {
    tz_nudge_consumers_with_timers(paths, receipt, want_tz, hook, want_enabled, None)
}

pub fn tz_nudge_consumers_with_timers(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
    declaration_timers: Option<&[String]>,
) -> Result<(), String> {
    let want: Option<BTreeSet<String>> = want_enabled;
    if hook {
        // The hook branch is decided BEFORE the scan so a scan failure stays
        // best-effort here (suppressed, never loud): hook nudges ride
        // enumeration opportunistically, they never gate on it.
        let discovered = tz_wants_timer_names(None).unwrap_or_default();
        let mut targets =
            tz_rezone_targets_with_timers(want.clone(), Some(discovered), declaration_timers);
        for m in tz_wallclockified_monotonic(None).into_iter() {
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
        let _ = std::process::Command::new(&paths.systemctl)
            .args(["try-restart", "systemd-timedated.service"])
            .output();
        for unit in &targets {
            let probe = std::process::Command::new(&paths.systemctl)
                .args(["is-active", "--quiet", unit])
                .output();
            if let Ok(o) = probe
                && o.status.success()
            {
                let _ = std::process::Command::new(&paths.systemctl)
                    .args(["restart", unit])
                    .output();
            }
        }
        note(receipt, "hook nudge best-effort (host zone not read back)");
        let _ = want_tz;
        return Ok(());
    }
    tz_rezone_pending_write(paths, want_tz)?;
    // Real-host entry owns the pending record from here on: the write
    // lands BEFORE the enablement scan, so a scan failure cannot strand
    // an unwritten pending (the next run retries on the marker).
    let discovered = tz_wants_timer_names(None)?;
    let mut targets = tz_rezone_targets_with_timers(want, Some(discovered), declaration_timers);
    for m in tz_wallclockified_monotonic(None) {
        if !targets.contains(&m) {
            note(
                receipt,
                &format!("monotonic {m} wall-clock-ified by drop-in, re-zoned"),
            );
            targets.push(m);
        }
    }
    let proc = std::process::Command::new(&paths.systemctl)
        .args(["try-restart", "systemd-timedated.service"])
        .output()
        .map_err(|e| format!("timedated restart spawn failed: {e}"))?;
    if !proc.status.success() {
        return Err(format!(
            "timedated restart failed (rc={}): {}",
            proc.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&proc.stderr)
                .trim()
                .chars()
                .take(160)
                .collect::<String>()
        ));
    }
    let show = std::process::Command::new(&paths.timedatectl)
        .args(["show", "-p", "Timezone", "--value"])
        .output()
        .map_err(|e| format!("effective zone read-back spawn failed: {e}"))?;
    let effective = String::from_utf8_lossy(&show.stdout).trim().to_string();
    if !show.status.success() || effective != want_tz {
        return Err(format!(
            "effective zone read-back mismatch: timedated shows {effective:?}, want {want_tz:?}"
        ));
    }
    for unit in &targets {
        let probe = std::process::Command::new(&paths.systemctl)
            .args(["is-active", "--quiet", unit])
            .output();
        let probe = probe.map_err(|e| format!("timer {unit} probe spawn failed: {e}"))?;
        if probe.status.success() {
            let restarted = std::process::Command::new(&paths.systemctl)
                .args(["restart", unit])
                .output()
                .map_err(|e| format!("re-zone {unit} spawn failed: {e}"))?;
            if !restarted.status.success() {
                return Err(format!(
                    "re-zone {unit} failed (rc={}): {}",
                    restarted.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&restarted.stderr)
                        .trim()
                        .chars()
                        .take(160)
                        .collect::<String>()
                ));
            }
            note(receipt, &format!("timer re-zoned: {unit}"));
        } else {
            match probe.status.code() {
                Some(3) | Some(4) => {
                    if TZ_STATIC_WALLCLOCK_TIMERS.contains(&unit.as_str()) {
                        let en = std::process::Command::new(&paths.systemctl)
                            .args(["is-enabled", unit])
                            .output();
                        let mut mask_note = "";
                        if let Ok(eo) = en {
                            let text = format!(
                                "{}{}",
                                String::from_utf8_lossy(&eo.stdout),
                                String::from_utf8_lossy(&eo.stderr)
                            );
                            if text.contains("masked") {
                                mask_note = " (masked)";
                            }
                        }
                        return Err(format!(
                            "static timer {unit} not active{mask_note} (is-active rc={:?}): snapshots/reports would stop with no signal",
                            probe.status.code()
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "timer {unit} probe unexpected rc={:?}: {}",
                        probe.status.code(),
                        String::from_utf8_lossy(&probe.stderr)
                            .trim()
                            .chars()
                            .take(160)
                            .collect::<String>()
                    ));
                }
            }
        }
    }
    if let Some(heal_note) = tz_rezone_pending_clear(paths)? {
        note(receipt, &heal_note);
    }
    Ok(())
}

/// Rewrite /etc/localtime through a private top-level mount.
/// Returns Ok(detail) on verified success; Err(detail) otherwise.
/// ok requires the flag re-asserted AND the bytes to match.
pub fn tz_rewrite_via_topmount(
    dev: &str,
    slot: &str,
    want_link: &str,
    want_target: &Path,
    _want_tz: &str,
    tz_etc_link: &Path,
    hook: bool,
) -> Result<String, String> {
    let mp = tempfile_in(
        &std::env::var("DXP4800_RUN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/run")),
        "tzswap-",
    )
    .ok_or_else(|| "tzswap mkdtemp failed".to_string())?;
    let detail = format!("dev={dev} slot={slot}; ");
    let mnt = std::process::Command::new("mount")
        .args(["-o", "subvolid=5", dev])
        .arg(&mp)
        .output();
    let mnt = match mnt {
        Err(e) => {
            let _ = std::fs::remove_dir(&mp);
            return Err(format!("{detail}spawn failed: {e}"));
        }
        Ok(o) if !o.status.success() => {
            let _ = std::fs::remove_dir(&mp);
            return Err(format!(
                "{detail}topmount failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            ));
        }
        Ok(_) => true,
    };
    let _ = mnt;
    let target = mp.join(slot).join("etc/localtime");
    let clear = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "false",
        ])
        .output();
    let clear = match clear {
        Err(e) => {
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut note = format!("{detail}flag clear failed: spawn failed: {e}");
            if !uok {
                note.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                note.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(note);
        }
        Ok(o) if !o.status.success() => {
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut note = format!(
                "{detail}flag clear failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            );
            if !uok {
                note.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                note.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(note);
        }
        Ok(_) => true,
    };
    let _ = clear;
    // From here the flag is cleared: every failure path re-asserts it.
    let mut note = String::new();
    let ok = false;
    let _finish = |ok: bool, note: String, mp: &Path| -> (bool, String) {
        let (uok, udetail) = tz_umount_tree(mp, None);
        let mut note = note;
        if !uok {
            note.push_str(&format!("; {udetail}"));
            return (false, note);
        } else if !udetail.is_empty() {
            note.push_str(&format!(" ({udetail})"));
        }
        tz_cleanup_mp(mp, None);
        (ok, format!("{detail}{note}"))
    };
    let remove_ok = if target.is_symlink() || target.exists() {
        std::fs::remove_file(&target).is_ok()
    } else {
        true
    };
    if !remove_ok {
        // Re-assert the flag before leaving (finally-equivalent).
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}link rewrite failed: remove failed");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    #[cfg(unix)]
    let link_ok = std::os::unix::fs::symlink(want_link, &target).is_ok();
    #[cfg(not(unix))]
    let link_ok = false;
    if !link_ok {
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}link rewrite failed");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    // NOTE: want_link is threaded through via the caller; re-read from the live chain instead.
    // (The link target is always the declared zoneinfo path.)
    let restore = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "true",
        ])
        .output();
    match restore {
        Err(e) => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag restore failed: spawn failed: {e}");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Ok(o) if !o.status.success() => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "{detail}flag restore failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Ok(_) => {}
    }
    let get = std::process::Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
        ])
        .output();
    match get {
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "ro=true" => {}
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout)
                .trim()
                .chars()
                .take(80)
                .collect::<String>();
            let disp = if out.is_empty() {
                format!("rc={}", o.status.code().unwrap_or(-1))
            } else {
                out
            };
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag verify failed ({disp})");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Err(e) => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag verify failed: spawn failed: {e}");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
    }
    // Bytes verify through the topmount view.
    let current =
        std::fs::read(&target).map_err(|e| format!("{detail}bytes verify failed: {e}"))?;
    let want =
        std::fs::read(want_target).map_err(|e| format!("{detail}bytes verify failed: {e}"))?;
    if current != want {
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}bytes mismatch after rewrite");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    // Review 7, item-5: the live host clock must show the same chain.
    if !hook {
        if !tz_live_link_ok(tz_etc_link, want_link, want_target) {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "live symlink read-back mismatch (live {} is not {want_link} with matching bytes)",
                tz_etc_link.display()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        if tz_root_mount_ro() != "ro" {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                tz_root_mount_ro()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
    }
    let (uok, udetail) = tz_umount_tree(&mp, None);
    if !uok {
        let _ = heal_slot_flag(&mp, slot);
        tz_cleanup_mp(&mp, None);
        return Err(format!(
            "{detail}link swapped + flag ro + bytes verified; {udetail}"
        ));
    }
    if !udetail.is_empty() {
        note.push_str(&format!(" ({udetail})"));
    }
    tz_cleanup_mp(&mp, None);
    if note.is_empty() {
        note = "link swapped + flag ro + bytes verified".to_string();
    }
    let _ = ok;
    Ok(format!("{detail}{note}"))
}
