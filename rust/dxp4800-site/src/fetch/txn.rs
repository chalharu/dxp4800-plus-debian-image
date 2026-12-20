//! Interrupted-transaction journal, fsync-safe install and file recovery (split from fetch).

use super::*;

fn txn_dir(user_persist: &Path) -> PathBuf {
    user_persist.join(".fetch-txn")
}

fn txn_journal_path(user_persist: &Path) -> PathBuf {
    txn_dir(user_persist).join("journal.json")
}

/// Whether a pending fetch transaction/journal needs recovery or cleanup.
pub fn transaction_recovery_pending(user_persist: &Path) -> bool {
    txn_dir(user_persist).exists()
}

/// Test-only fsync fault injection (honored only with DXP4800_ALLOW_ENV=1).
/// DXP4800_FETCH_FSYNC_FAIL=<substring> (optional dir:/file: prefix) and
/// DXP4800_FETCH_FSYNC_FAIL_SKIP=<n> skip the first n matching calls.
fn fsync_fault(path: &Path, kind: &str) -> Result<(), String> {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() != Ok("1") {
        return Ok(());
    }
    let Ok(spec) = std::env::var("DXP4800_FETCH_FSYNC_FAIL") else {
        return Ok(());
    };
    if spec.is_empty() {
        return Ok(());
    }
    let (want_kind, rest) = if let Some(rest) = spec.strip_prefix("dir:") {
        ("dir", rest)
    } else if let Some(rest) = spec.strip_prefix("file:") {
        ("file", rest)
    } else {
        ("", spec.as_str())
    };
    if !want_kind.is_empty() && want_kind != kind {
        return Ok(());
    }
    let (exact, needle) = if let Some(rest) = rest.strip_prefix("exact:") {
        (true, rest)
    } else {
        (false, rest)
    };
    let path_s = path.to_string_lossy();
    let matched = if exact {
        path_s == needle
    } else {
        path_s.contains(needle)
    };
    if !matched {
        return Ok(());
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    static MATCHES: AtomicUsize = AtomicUsize::new(0);
    let skip = std::env::var("DXP4800_FETCH_FSYNC_FAIL_SKIP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let n = MATCHES.fetch_add(1, Ordering::SeqCst);
    if n < skip {
        return Ok(());
    }
    Err(format!(
        "injected fsync failure ({kind}) for {}",
        path.display()
    ))
}

pub(crate) fn fsync_dir(dir: &Path) -> Result<(), String> {
    let fh = std::fs::File::open(dir)
        .map_err(|e| format!("fsync dir open {} failed: {e}", dir.display()))?;
    fsync_fault(dir, "dir")?;
    fh.sync_all()
        .map_err(|e| format!("fsync dir {} failed: {e}", dir.display()))
}

pub(crate) fn fsync_file(path: &Path) -> Result<(), String> {
    fsync_fault(path, "file")?;
    let fh = std::fs::File::open(path)
        .map_err(|e| format!("fsync open {} failed: {e}", path.display()))?;
    fh.sync_all()
        .map_err(|e| format!("fsync {} failed: {e}", path.display()))
}

fn copy_file_fsync(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("txn backup dir {} failed: {e}", parent.display()))?;
    }
    let tmp = dst.with_file_name(format!(
        ".{}.tmp.{}",
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp)
        .map_err(|e| format!("txn backup copy {} failed: {e}", src.display()))?;
    fsync_file(&tmp)?;
    std::fs::rename(&tmp, dst)
        .map_err(|e| format!("txn backup rename {} failed: {e}", dst.display()))?;
    if let Some(parent) = dst.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn backup_rel(user_persist: &Path, rel: &str) -> Result<(), String> {
    let src = user_persist.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&src) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || meta.is_dir() {
        return Err(format!(
            "refusing to replace non-regular live snapshot path {rel} (symlink/dir)"
        ));
    }
    let dst = txn_dir(user_persist).join("backup").join(rel);
    copy_file_fsync(&src, &dst)
}

fn restore_rel(user_persist: &Path, rel: &str) -> Result<(), String> {
    let backup = txn_dir(user_persist).join("backup").join(rel);
    let dest = user_persist.join(rel);
    if backup.is_file() {
        let tmp = dest.with_file_name(format!(
            ".{}.restore.{}",
            dest.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
            std::process::id()
        ));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("txn restore dir for {rel} failed: {e}"))?;
        }
        let _ = std::fs::remove_file(&tmp);
        std::fs::copy(&backup, &tmp).map_err(|e| format!("txn restore copy {rel} failed: {e}"))?;
        fsync_file(&tmp)?;
        std::fs::rename(&tmp, &dest)
            .map_err(|e| format!("txn restore rename {rel} failed: {e}"))?;
    } else {
        match std::fs::symlink_metadata(&dest) {
            Ok(meta) if meta.is_dir() => {
                return Err(format!(
                    "txn restore found directory at {rel} where a file was expected"
                ));
            }
            Ok(_) => {
                std::fs::remove_file(&dest)
                    .map_err(|e| format!("txn restore remove {rel} failed: {e}"))?;
            }
            Err(_) => {}
        }
    }
    if let Some(parent) = dest.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn read_txn_files(user_persist: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(txn_journal_path(user_persist))
        .map_err(|e| format!("txn journal unreadable: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("txn journal corrupt: {e}"))?;
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "txn journal has no files list".to_string())?;
    let mut out = Vec::new();
    for f in files {
        let rel = f
            .as_str()
            .ok_or_else(|| "txn journal path is not a string".to_string())?;
        join_staging(user_persist, rel)
            .ok_or_else(|| format!("txn journal unsafe path {rel:?}"))?;
        out.push(rel.to_string());
    }
    Ok(out)
}

/// Recover a fetch snapshot transaction interrupted by a crash/power loss.
/// The durable journal exists before the first live-file mutation, and
/// backups are copies (not renames), so recovery is idempotent: every path
/// in the journal is restored to its pre-transaction bytes (or removed if it
/// did not exist). No partial old/new snapshot is ever accepted.
pub fn recover_interrupted_transaction(user_persist: &Path) -> Result<(), String> {
    let txn = txn_dir(user_persist);
    if !txn.exists() {
        return Ok(());
    }
    let journal = txn_journal_path(user_persist);
    if !journal.is_file() {
        // Crash happened before the journal committed: live files untouched.
        if let Err(e) = std::fs::remove_dir_all(&txn)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("recovery cleanup of {} failed: {e}", txn.display()));
        }
        fsync_dir(user_persist)?;
        return Ok(());
    }
    let rels = read_txn_files(user_persist)?;
    log(&format!(
        "recovering interrupted snapshot transaction ({} path(s)); restoring pre-transaction snapshot",
        rels.len()
    ));
    for rel in &rels {
        restore_rel(user_persist, rel)?;
    }
    fsync_dir(user_persist)?;
    match std::fs::remove_file(&journal) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("recovery journal remove failed: {e}")),
    }
    fsync_dir(&txn)?;
    if let Err(e) = std::fs::remove_dir_all(&txn)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!(
            "recovery txn cleanup of {} failed: {e}",
            txn.display()
        ));
    }
    fsync_dir(user_persist)?;
    log("recovered interrupted snapshot transaction (old snapshot restored completely)");
    Ok(())
}

/// Install a staged snapshot transactionally with a crash-safe durable
/// journal: backups of every replaced/pruned user-persist file plus manifest
/// and `.site-sha` are copied under `.fetch-txn/` and fsynced BEFORE the
/// journal is written and before any live path changes. ANY in-process
/// failure rolls back immediately; an abrupt crash is rolled back at the
/// start of the next fetch (recover_interrupted_transaction), so a partial
/// old/new snapshot is never accepted. Manifest and `.site-sha` advance only
/// after every file moved and fsynced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn install_snapshot_transaction(
    staging: &Path,
    user_persist: &Path,
    ordered: &[String],
    manifest_file: &Path,
    placed_set: &std::collections::BTreeSet<String>,
    _backup_root: &Path,
    sha: &str,
    sha_file: &Path,
) -> Result<(), String> {
    let txn = txn_dir(user_persist);
    let _ = std::fs::remove_dir_all(&txn);
    std::fs::create_dir_all(txn.join("backup"))
        .map_err(|e| format!("txn dir create failed: {e}"))?;
    let old_manifest_files = read_manifest(manifest_file);
    let manifest_rel = manifest_file
        .strip_prefix(user_persist)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or(".site-files")
        .to_string();
    let sha_rel = sha_file
        .strip_prefix(user_persist)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or(".site-sha")
        .to_string();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    for rel in ordered {
        touched.insert(rel.clone());
    }
    for rel in old_manifest_files.keys() {
        if placed_set.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() || rel == "site.yaml" {
            continue;
        }
        touched.insert(rel.clone());
    }
    touched.insert(manifest_rel);
    touched.insert(sha_rel);
    let touched_vec: Vec<String> = touched.iter().cloned().collect();
    // 1. Copy every potentially touched live file into the durable txn dir.
    for rel in &touched_vec {
        backup_rel(user_persist, rel)?;
    }
    fsync_dir(&txn.join("backup"))?;
    // 2. Write the durable journal; this is the commit-to-rollback point.
    let journal = txn.join("journal.json");
    let journal_body = dxp4800_core::json_sorted_string(&serde_json::json!({
        "version": 1,
        "files": touched_vec,
        "target_sha": sha,
    }));
    let jtmp = txn.join("journal.json.tmp");
    {
        use std::io::Write as _;
        let mut fh =
            std::fs::File::create(&jtmp).map_err(|e| format!("txn journal create failed: {e}"))?;
        fh.write_all(journal_body.as_bytes())
            .map_err(|e| format!("txn journal write failed: {e}"))?;
        fh.sync_all()
            .map_err(|e| format!("txn journal fsync failed: {e}"))?;
    }
    std::fs::rename(&jtmp, &journal).map_err(|e| format!("txn journal rename failed: {e}"))?;
    // Journal durability is the rollback guarantee: if this fsync fails the
    // journal may be lost across power loss while live files are mutated,
    // accepting a partial snapshot. Refuse acceptance loudly.
    if let Err(e) = fsync_dir(&txn) {
        let _ = std::fs::remove_file(&journal);
        let _ = std::fs::remove_dir_all(&txn);
        return Err(format!(
            "txn journal durability unconfirmed ({e}); refusing snapshot acceptance (live snapshot unchanged)"
        ));
    }
    let rollback_all = |user_persist: &Path| -> Result<(), String> {
        let mut errs = Vec::new();
        for rel in &touched_vec {
            if let Err(e) = restore_rel(user_persist, rel) {
                errs.push(e);
            }
        }
        if let Err(e) = fsync_dir(user_persist) {
            errs.push(e);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    };
    let fail = |msg: String, user_persist: &Path| -> Result<(), String> {
        match rollback_all(user_persist) {
            Ok(()) => {
                if let Err(e) = std::fs::remove_file(&journal)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("{msg}; rollback journal cleanup failed: {e}"));
                }
                if let Err(e) = std::fs::remove_dir_all(&txn)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("{msg}; rollback txn cleanup failed: {e}"));
                }
                if let Err(e) = fsync_dir(user_persist) {
                    return Err(format!("{msg}; rollback cleanup durability failed: {e}"));
                }
                Err(msg)
            }
            Err(e) => Err(format!("{msg}; rollback also failed: {e}")),
        }
    };
    // 3. Install every staged file (rename replaces atomically).
    let crash_after = if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_FETCH_CRASH_AFTER_FILE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
    } else {
        None
    };
    let mut moved = 0usize;
    for rel in ordered {
        let dest = user_persist.join(rel);
        let src = staging.join(rel);
        if let Some(dir) = dest.parent()
            && let Err(e) = std::fs::create_dir_all(dir)
        {
            return fail(
                format!("install parent for {rel} failed: {e}"),
                user_persist,
            );
        }
        // Durability order: fsync staged file bytes -> rename into place ->
        // fsync parent directory (and again after each entry) before the
        // manifest/.site-sha commit can reference the new bytes.
        if let Err(e) = fsync_file(&src) {
            return fail(format!("install fsync for {rel} failed: {e}"), user_persist);
        }
        if let Err(e) = std::fs::rename(&src, &dest) {
            return fail(format!("install failed for {rel}: {e}"), user_persist);
        }
        if let Some(dir) = dest.parent()
            && let Err(e) = fsync_dir(dir)
        {
            return fail(
                format!("install parent fsync for {rel} failed: {e}"),
                user_persist,
            );
        }
        moved += 1;
        if crash_after == Some(moved) {
            // Simulated abrupt crash (test-only): no in-process rollback.
            std::process::exit(99);
        }
    }
    // 4. Prune repo-deleted allowlisted files from the old manifest.
    for rel in old_manifest_files.keys() {
        if placed_set.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() || rel == "site.yaml" {
            continue;
        }
        let dest = user_persist.join(rel);
        if std::fs::symlink_metadata(&dest).is_err() {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&dest) {
            return fail(
                format!("prune of repo-deleted {rel} failed: {e}"),
                user_persist,
            );
        }
        if let Some(dir) = dest.parent()
            && let Err(e) = fsync_dir(dir)
        {
            return fail(
                format!("prune parent fsync for {rel} failed: {e}"),
                user_persist,
            );
        }
        log(&format!("removed repo-deleted file: {rel}"));
    }
    let placed_vec: Vec<String> = placed_set.iter().cloned().collect();
    if let Err(e) = write_manifest(manifest_file, &placed_vec, user_persist) {
        return fail(e, user_persist);
    }
    if let Err(e) = fsync_dir(user_persist) {
        return fail(format!("manifest parent fsync failed: {e}"), user_persist);
    }
    let tmp_sha = user_persist.join(".site-sha.tmp");
    let sha_res = (|| -> Result<(), String> {
        std::fs::write(&tmp_sha, format!("{sha}\n"))
            .map_err(|e| format!(".site-sha write failed: {e}"))?;
        fsync_file(&tmp_sha)?;
        std::fs::rename(&tmp_sha, sha_file).map_err(|e| format!(".site-sha rename failed: {e}"))?;
        if let Some(dir) = sha_file.parent() {
            fsync_dir(dir)?;
        }
        Ok(())
    })();
    if let Err(e) = sha_res {
        let _ = std::fs::remove_file(&tmp_sha);
        return fail(e, user_persist);
    }
    if let Err(e) = fsync_dir(user_persist) {
        return fail(format!(".site-sha parent fsync failed: {e}"), user_persist);
    }
    // 5. Commit point: remove journal first, then backup directory.
    match std::fs::remove_file(&journal) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("commit journal remove failed: {e}")),
    }
    fsync_dir(&txn)?;
    if let Err(e) = std::fs::remove_dir_all(&txn)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!("commit txn cleanup failed: {e}"));
    }
    fsync_dir(user_persist)?;
    Ok(())
}

/// Acquire the shared converge lock (fail fast after 30s, like the
/// Python fetcher: a converge reading mid-install must never mix
/// half-old/half-new snapshot files).
pub(crate) fn acquire_converge_lock(state_dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let _ = std::fs::create_dir_all(state_dir);
    // Lock file: never written, so truncation is irrelevant; state it
    // explicitly instead of leaving the mode implicit.
    let fh = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_dir.join("converge.lock"))
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let rc = unsafe { libc::flock(fh.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Some(fh);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
