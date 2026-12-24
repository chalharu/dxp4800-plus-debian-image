//! Slot mount/topology inspection and rewrite helpers (split from converge::tz).

use super::*;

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
