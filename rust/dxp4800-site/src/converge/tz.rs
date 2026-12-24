//! converge/tz (split out of the parent module: identical code, same order).

use super::*;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

mod mounts;
pub use mounts::{
    is_mount, run_capture, tempfile_in, tz_btrfs_root, tz_cleanup_mp, tz_direct_rewrite,
    tz_ensure_slot_ro, tz_findmnt_field, tz_live_link_ok, tz_norm_dev, tz_proc_mounts_field,
    tz_residual_topmounts, tz_rewrite_via_topmount, tz_root_fs, tz_root_mount_ro, tz_slot_subvol,
    tz_slot_topmount, tz_umount_tree,
};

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
