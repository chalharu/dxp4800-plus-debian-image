//! converge/base (split out of the parent module: identical code, same order).

use super::*;

mod transition;
pub(crate) use transition::{
    candidate_link_liveness, candidate_runtime_root, cleanup_candidate_links,
    gen_script_executable, prepare_transition_candidate, proc_starttime,
    promote_production_runtime, remove_inactive_candidate_links, restore_production_runtime,
    run_restore_early_config, stopped_units_for_names,
};

pub fn running_release(paths: &Paths) -> Option<String> {
    if let Some(o) = paths.running_override.clone() {
        return norm_release(Some(&o));
    }
    let text = std::fs::read_to_string(&paths.version_file).ok()?;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("IMAGE_VERSION=") {
            return norm_release(Some(rest.trim().trim_matches(|c| c == '\'' || c == '"')));
        }
        if line.starts_with('v') {
            return norm_release(Some(line));
        }
    }
    None
}

pub fn current_generation(paths: &Paths) -> Option<PathBuf> {
    let link = paths.system_persist.join("current");
    let target = std::fs::read_link(&link).ok()?;
    let full = if target.is_absolute() {
        target
    } else {
        paths.system_persist.join(target)
    };
    if full.is_dir() { Some(full) } else { None }
}

pub fn snapshot_generation(gen_dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut snap = BTreeMap::new();
    let mut stack = vec![gen_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let full = entry.path();
                if full.is_dir() {
                    stack.push(full);
                } else if let Ok(rel) = full.strip_prefix(gen_dir) {
                    if rel.to_string_lossy() == "generation.json" {
                        continue;
                    }
                    if let Ok(bytes) = std::fs::read(&full) {
                        snap.insert(rel.to_string_lossy().into_owned(), bytes);
                    }
                }
            }
        }
    }
    snap
}

/// Contract-declared parameter opt-ins (generic; no app name literals).
fn optin_posture(data: &Value) -> Vec<crate::generate::ParamOptIn> {
    crate::generate::contract_optins(data)
}

/// Review7 item-3: stage (or repair) one secrets file for its service uid.
/// Production runs as root, so the chown must succeed; a failure is a loud
/// error naming the file, the wanted uid and the observed owner — never a
/// silent wrong-owned secret. The mode (0600, set by the stager before the
/// chown) and the owner are both read back from the real file.
#[cfg(unix)]
fn ensure_secret_ownership(dest: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, chown};
    chown(dest, Some(uid), Some(uid)).map_err(|e| {
        let cur = std::fs::metadata(dest)
            .map(|m| format!("owner={} mode={:o}", m.uid(), m.mode() & 0o777))
            .unwrap_or_else(|_| "unstatable".to_string());
        format!(
            "chown {} to {}:{} failed ({e}); current {cur} (secrets must be owned by the service uid)",
            dest.display(),
            uid,
            uid
        )
    })?;
    let m = std::fs::metadata(dest).map_err(|e| format!("stat {} failed ({e})", dest.display()))?;
    if m.uid() != uid || m.mode() & 0o777 != 0o600 {
        return Err(format!(
            "secrets ownership read-back mismatch for {}: owner={} mode={:o} (want {} 0600)",
            dest.display(),
            m.uid(),
            m.mode() & 0o777,
            uid
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_secret_ownership(dest: &Path, _uid: u32) -> Result<(), String> {
    Err(format!(
        "secrets ownership unsupported on non-unix ({})",
        dest.display()
    ))
}

pub fn write_generation(
    paths: &Paths,
    files: &crate::generate::GenFiles,
    meta: &Map<String, Value>,
    repairs: &mut Vec<String>,
) -> Result<PathBuf, String> {
    // Alpha.16.9 owners/render invariant: every secret-owners.json entry
    // must have staged bytes in this render. A skew here (owner without a
    // secret — baked e.g. by preserving a blocked app whose fresh secret
    // was stripped while the old generation could not restore it either)
    // used to be written to disk silently and wedge only the NEXT
    // same-fingerprint converge at the reuse gate ("expected secrets file
    // ... missing"), one run after the real cause and past any chance to
    // name it. Fail loud BEFORE any generation bytes are written instead;
    // the old generation stays serving.
    for (rel, _) in crate::generate::secret_ownership_plan(files) {
        if !files.contains_key(&rel) {
            return Err(format!(
                "generation staging failed: secret owner without staged secret {rel} (render/preserve skew: {rel} is owned but has no bytes in this generation; refusing to write a corrupt generation — see the receipt app_errors/blocked/preserved notes for which app lost it)"
            ));
        }
    }
    let fingerprint = meta
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| crate::generate::generation_fingerprint(files));
    let yaml_sha = meta
        .get("yaml_sha")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let gen_name = format!(
        "gen-{}-{}",
        &yaml_sha[..yaml_sha.len().min(12)],
        &fingerprint[..fingerprint.len().min(12)]
    );
    let staging = paths
        .system_persist
        .join(format!(".staging-{}", std::process::id()));
    if staging.exists() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    std::fs::create_dir_all(&staging).map_err(|e| format!("generation staging failed: {e}"))?;
    let result: Result<(), String> = (|| {
        for (rel, (content, mode)) in files {
            let dest = crate::generate::safe_staging_dest(&staging, rel)?;
            if let Some(dir) = dest.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("generation staging failed: {e}"))?;
            }
            // Re-check after mkdir so a pre-existing symlink component can
            // never redirect the write outside staging.
            let dest = crate::generate::safe_staging_dest(&staging, rel)?;
            std::fs::write(&dest, content)
                .map_err(|e| format!("generation staging failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(*mode));
            }
            for (secret_rel, uid) in crate::generate::secret_ownership_plan(files) {
                if rel == &secret_rel {
                    ensure_secret_ownership(&dest, uid)
                        .map_err(|e| format!("generation staging failed: {e}"))?;
                }
            }
            if rel.starts_with("keys/") {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt as _;
                    let path_c = std::ffi::CString::new(dest.as_os_str().as_bytes()).unwrap();
                    let uid = crate::generate::SITE_ADMIN_UID;
                    unsafe { libc::chown(path_c.as_ptr(), uid, uid) };
                }
            }
        }
        let mut meta_obj = Map::new();
        for (k, v) in meta {
            meta_obj.insert(k.clone(), v.clone());
        }
        let meta_blob = dxp4800_core::json_sorted_string(&Value::Object(meta_obj));
        std::fs::write(staging.join("generation.json"), meta_blob.as_bytes())
            .map_err(|e| format!("generation staging failed: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        return result.map(|_| PathBuf::new());
    }

    result.and_then(|_| {
        let final_dir = paths.system_persist.join(&gen_name);
        if final_dir.is_dir() {
            let same = std::fs::read_to_string(final_dir.join("generation.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|m| {
                    m.get("fingerprint")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                == meta
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            if !same {
                let backup = paths
                    .system_persist
                    .join(format!(".old-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&backup);
                if std::fs::rename(&final_dir, &backup).is_ok() {
                    let _ = std::fs::rename(&staging, &final_dir);
                    let _ = std::fs::remove_dir_all(&backup);
                }
            } else {
                // Same-fingerprint reuse must not resurrect a stale
                // candidate plan: a previous FAILED switch may have
                // overwritten the entry files via its final commit
                // (keep_old records old specs in the candidate plan)
                // while the directory never became current, and the next
                // same-config converge would then read specs its own
                // quadlets disagree with and wedge at the IP-collision
                // gate. The current generation's plan is authoritative
                // post-commit (it records keep_old/closed outcomes the
                // next converge reads as old specs), so refresh
                // render-derived entry files only for non-current
                // generations; a same-config retry then re-renders the
                // retry from declarations instead of replaying residue.
                if current_generation(paths).as_deref() != Some(final_dir.as_path()) {
                    for rel in [
                        "entry/plan.json",
                        "nftables/dxp4800-entry.nft",
                    ] {
                        if let Some((content, mode)) = files.get(rel) {
                            let dest = final_dir.join(rel);
                            let same = std::fs::read(&dest).is_ok_and(|b| b == *content);
                            if !same {
                                eprintln!(
                                    "dxp4800-converge: refreshing stale {rel} in reused generation {} (failed-switch residue; render is authoritative for non-current generations)",
                                    final_dir
                                        .file_name()
                                        .unwrap_or_default()
                                        .to_string_lossy()
                                );
                                std::fs::write(&dest, content).map_err(|e| {
                                    let _ = std::fs::remove_dir_all(&staging);
                                    format!(
                                        "generation reuse {}: entry refresh failed ({e})",
                                        final_dir
                                            .file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy()
                                    )
                                })?;
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt as _;
                                    let _ = std::fs::set_permissions(
                                        &dest,
                                        std::fs::Permissions::from_mode(*mode),
                                    );
                                }
                            }
                        }
                    }
                }
                // Review7 item-3: same-fingerprint reuse must not ride on
                // wrong-owned (or vanished) secrets. Repair the owner/mode
                // in place; anything unrepairable fails loud, and the
                // throwaway staging tree is removed on every loud path.
                //
                // Alpha.16.8: a vanished secrets file is re-staged from
                // this run's freshly rendered bytes (decrypted from the
                // sops envelope just now; the equal fingerprint proves
                // they are the addressed content) instead of refusing the
                // swap forever — a degraded first converge must not wedge
                // every later converge. Only a secret missing from the
                // fresh render as well (envelope itself unavailable) still
                // fails loud, with the old generation untouched.
                for (rel, uid) in crate::generate::secret_ownership_plan(files) {
                    let dest = final_dir.join(&rel);
                    if !dest.is_file() {
                        if let Some((content, mode)) = files.get(&rel) {
                            if let Some(dir) = dest.parent() {
                                std::fs::create_dir_all(dir).map_err(|e| {
                                    let _ = std::fs::remove_dir_all(&staging);
                                    format!("generation reuse {gen_name}: cannot re-stage missing secrets file {rel} ({e})")
                                })?;
                            }
                            std::fs::write(&dest, content).map_err(|e| {
                                let _ = std::fs::remove_dir_all(&staging);
                                format!("generation reuse {gen_name}: cannot re-stage missing secrets file {rel} ({e})")
                            })?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt as _;
                                let _ = std::fs::set_permissions(
                                    &dest,
                                    std::fs::Permissions::from_mode(*mode),
                                );
                            }
                            ensure_secret_ownership(&dest, uid).map_err(|e| {
                                let _ = std::fs::remove_dir_all(&staging);
                                format!("generation reuse {gen_name}: {e}")
                            })?;
                            let msg = format!(
                                "generation reuse {gen_name}: re-staged missing secrets file {rel} from the fresh render (sops envelope)"
                            );
                            eprintln!("dxp4800-converge: {msg}");
                            repairs.push(msg);
                            continue;
                        }
                        let _ = std::fs::remove_dir_all(&staging);
                        return Err(format!(
                            "generation reuse {gen_name}: expected secrets file {rel} missing (refusing success over a corrupt generation)"
                        ));
                    }
                    ensure_secret_ownership(&dest, uid).map_err(|e| {
                        let _ = std::fs::remove_dir_all(&staging);
                        format!("generation reuse {gen_name}: {e}")
                    })?;
                }
            }
        } else {
            let _ = std::fs::rename(&staging, &final_dir);
        }
        let _ = std::fs::remove_dir_all(&staging);
        // Materialize the generation directory only. `current` and
        // `last-good` are flipped AFTER the switch's entry probe succeeds
        // (lifecycle) or after the full convergence completes (phase_three
        // fallback when the lifecycle gate is disabled in fixtures). A
        // crash before probes can never boot-replay an unprobed generation.
        prune_generations(paths, 5);
        Ok(final_dir)
    })
}

pub fn prune_generations(paths: &Paths, keep: usize) {
    let entries: Vec<String> = std::fs::read_dir(&paths.system_persist)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_string_lossy().starts_with("gen-") && e.path().is_dir()
                })
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    if entries.len() <= keep {
        return;
    }
    let mut pinned = std::collections::HashSet::new();
    for link in ["current", "last-good"] {
        if let Ok(target) = std::fs::read_link(paths.system_persist.join(link))
            && let Some(name) = target.file_name().and_then(|n| n.to_str())
        {
            pinned.insert(name.to_string());
        }
    }
    let mut with_mtime: Vec<(std::time::SystemTime, String)> = entries
        .into_iter()
        .map(|n| {
            let mtime = std::fs::metadata(paths.system_persist.join(&n))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, n)
        })
        .collect();
    with_mtime.sort();
    let drop_count = with_mtime.len().saturating_sub(keep);
    for (_, name) in with_mtime.into_iter().take(drop_count) {
        if pinned.contains(&name) {
            continue;
        }
        let _ = std::fs::remove_dir_all(paths.system_persist.join(name));
    }
}

/// Run a command; on failure return the Python `run_cmd` shaped error.
pub fn run_cmd(
    argv: &[&str],
    what: &str,
    env: Option<&BTreeMap<String, String>>,
) -> Result<std::process::Output, String> {
    let (prog, args) = argv.split_first().expect("run_cmd needs argv[0]");
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    if let Some(extra) = env {
        for (k, v) in extra {
            cmd.env(k, v);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("{what} spawn failed: {e}"))?;
    if out.status.success() {
        return Ok(out);
    }
    let rc = out
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".to_string());
    let text = if out.stderr.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let tail: String = text.trim().chars().take(500).collect();
    Err(format!("{what} failed (exit {rc}): {tail}"))
}

pub fn fetch_url(_paths: &Paths, url: &str, dest: &Path) -> Result<(), String> {
    // urllib (Python) serves file:// natively; the fixture release
    // base is a file:// tree, so mirror that here with a plain copy.
    if let Some(local) = url.strip_prefix("file://") {
        std::fs::copy(local, dest).map_err(|e| format!("fetch failed for {url}: {e}"))?;
        return Ok(());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder().build().into();
    let resp = agent
        .get(url)
        .header("User-Agent", "dxp4800-converge/1.0")
        .call()
        .map_err(|e| format!("fetch failed for {url}: {e:?}"))?;
    let mut fh = std::fs::File::create(dest).map_err(|e| format!("fetch failed for {url}: {e}"))?;
    let mut buf = [0u8; 65536];
    use std::io::Read as _;
    let mut reader = resp.into_body().into_reader();
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("fetch failed for {url}: {e:?}"))?;
        if n == 0 {
            break;
        }
        use std::io::Write as _;
        fh.write_all(&buf[..n])
            .map_err(|e| format!("fetch failed for {url}: {e}"))?;
    }
    Ok(())
}

pub fn fetch_base_release(
    paths: &Paths,
    release: &str,
    workdir: &Path,
    pin_sha256: Option<&str>,
) -> Result<(PathBuf, String), String> {
    if allow_env()
        && let Ok(flog) = std::env::var("DXP4800_FETCH_LOG")
        && !flog.is_empty()
        && let Ok(mut fh) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&flog)
    {
        use std::io::Write as _;
        let _ = writeln!(fh, "fetch {release}");
    }
    let version = release.strip_prefix('v').unwrap_or(release);
    let tarball = format!("dxp4800-host_{version}.tar.gz");
    let tarball_path = workdir.join(&tarball);
    let sums_path = workdir.join("SHA256SUMS");
    let base = &paths.release_base;
    fetch_url(paths, &format!("{base}/{release}/{tarball}"), &tarball_path)?;
    fetch_url(paths, &format!("{base}/{release}/SHA256SUMS"), &sums_path)?;
    let sums =
        std::fs::read_to_string(&sums_path).map_err(|e| format!("SHA256SUMS unreadable: {e}"))?;
    let mut expected: Option<String> = None;
    for line in sums.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[1].trim_start_matches('*') == tarball {
            expected = Some(parts[0].to_string());
            break;
        }
    }
    let Some(expected) = expected else {
        return Err(format!("SHA256SUMS has no entry for {tarball}"));
    };
    let actual = dxp4800_core::sha256_hex_file(&tarball_path).unwrap_or_default();
    if actual.to_lowercase() != expected.to_lowercase() {
        return Err(format!("base tarball checksum mismatch for {tarball}"));
    }
    if let Some(pin) = pin_sha256
        && actual.to_lowercase() != pin.to_lowercase()
    {
        return Err(format!(
            "base tarball does not match base_image.sha256 pin for {tarball}"
        ));
    }
    Ok((tarball_path, actual))
}

pub fn write_back_base_pin(
    config_path: &Path,
    release: &str,
    hexsum: &str,
) -> Result<Option<String>, String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("cannot read declaration for pin write-back: {e}"))?;
    let mut out: Vec<String> = Vec::new();
    let mut in_base = false;
    let mut base_indent: Option<usize> = None;
    let mut release_idx: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            out.push(line.to_string());
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 && line.contains(':') {
            in_base = line.split(':').next().unwrap_or("").trim() == "base_image";
            base_indent = None;
            out.push(line.to_string());
            continue;
        }
        if in_base {
            if base_indent.is_none() {
                base_indent = Some(indent);
            }
            if indent < base_indent.unwrap() {
                in_base = false;
                out.push(line.to_string());
                continue;
            }
            let key = stripped.split(':').next().unwrap_or("").trim();
            if key == "release" {
                let mut val = stripped
                    .split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                val = val.split('#').next().unwrap_or("").trim().to_string();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                if val != release {
                    return Err(format!(
                        "declaration release moved during fetch (want {release}, file says {val}); refusing pin write-back"
                    ));
                }
                release_idx = Some(out.len());
            } else if key == "sha256" {
                let mut val = stripped
                    .split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                val = val.split('#').next().unwrap_or("").trim().to_string();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                if val.to_lowercase() == hexsum.to_lowercase() {
                    return Ok(None);
                }
                return Err("base_image.sha256 present but differs from the fetched tarball; refusing pin write-back".to_string());
            }
        }
        out.push(line.to_string());
    }
    let Some(ridx) = release_idx else {
        return Err("no base_image.release line for pin write-back".to_string());
    };
    let pad = " ".repeat(base_indent.unwrap_or(2));
    out.insert(ridx + 1, format!("{pad}sha256: {hexsum}\n"));
    std::fs::write(config_path, out.concat())
        .map_err(|e| format!("cannot write declaration for pin write-back: {e}"))?;
    Ok(Some(format!(
        "base_image.sha256 pinned to {hexsum} (verified fetch)"
    )))
}

pub fn restrict_persist_dirs(paths: &Paths) -> Vec<String> {
    let mut failures = Vec::new();
    for dir in [&paths.user_persist, &paths.system_persist] {
        if !dir.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
                failures.push(format!("cannot restrict {} to 0700 ({e})", dir.display()));
            }
        }
    }
    failures
}

pub fn store_usage_percent(path: &str) -> Option<u64> {
    // Mirrors shutil.disk_usage(path): 100*used/total, None when unreadable.
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    let c = CString::new(path).ok()?;
    let mut buf = MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(c.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { buf.assume_init() };
    // f_blocks/f_bavail in fragments of f_frsize; guard zero total.
    let total = (st.f_blocks as u128).checked_mul(st.f_frsize as u128)?;
    if total == 0 {
        return None;
    }
    let avail = (st.f_bavail as u128).checked_mul(st.f_frsize as u128)?;
    let used = total.saturating_sub(avail);
    u64::try_from(used * 100 / total).ok()
}

/// Runner that executes a podman argv and returns stdout.
pub(super) type Runner<'a> = &'a dyn Fn(&[&str], &str) -> Result<String, String>;
/// Probe returning the pool usage percentage, when measurable.
pub(super) type UsageProbe<'a> = &'a dyn Fn() -> Option<u64>;

pub fn prune_oldest_first(
    run: Runner<'_>,
    usage_pct: UsageProbe<'_>,
    threshold: u64,
    receipt_notes: &mut Vec<String>,
) -> Option<String> {
    let listed = match run(
        &[
            "images",
            "--filter",
            "dangling=true",
            "--format",
            "{{.ID}} {{.CreatedAt}}",
        ],
        "list dangling",
    ) {
        Ok(s) => s,
        Err(e) => return Some(format!("prune: cannot list dangling images ({e})")),
    };
    let mut rows: Vec<Vec<String>> = listed
        .lines()
        .filter_map(|l| {
            let parts: Vec<String> = l.split_whitespace().map(str::to_string).collect();
            if parts.is_empty() { None } else { Some(parts) }
        })
        .collect();
    rows.sort_by(|a, b| {
        a.get(1)
            .unwrap_or(&String::new())
            .cmp(b.get(1).unwrap_or(&String::new()))
    });
    receipt_notes.push(format!(
        "dangling images (oldest first): {}",
        rows.iter()
            .map(|p| p.join(" "))
            .collect::<Vec<_>>()
            .join("; ")
    ));
    for parts in &rows {
        let image_id = &parts[0];
        if let Err(e) = run(&["rmi", image_id], &format!("prune {image_id}")) {
            return Some(format!("prune: image prune failed ({e})"));
        }
        receipt_notes.push(format!("pruned oldest-unused: {image_id}"));
        match usage_pct() {
            None => {
                receipt_notes.push("store usage unreadable during prune; stopping".to_string());
                break;
            }
            Some(pct) if pct < threshold => {
                receipt_notes.push(format!(
                    "store recovered to {pct}% < {threshold}%; stopping prune"
                ));
                break;
            }
            _ => {}
        }
    }
    None
}

/// Restores production runtime/network and clears candidate staging if a
/// converge fails before the switch is finalized. The production runtime
/// and unit links stay untouched during candidate staging/probing; only
/// the declared network is applied early (it is needed for probes/pulls)
/// and is restored from `current` (or image defaults when none exists) on
/// any failure.
struct CandidateProductionGuard<'a> {
    paths: &'a Paths,
    candidate_root: PathBuf,
    network_changed: bool,
    active: bool,
}

impl<'a> CandidateProductionGuard<'a> {
    fn new(paths: &'a Paths, candidate_root: PathBuf, network_changed: bool) -> Self {
        Self {
            paths,
            candidate_root,
            network_changed,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for CandidateProductionGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let report_guard_failure = |paths: &Paths, msg: String| {
            err(&msg);
            write_state(
                paths,
                crate::converge::DEGRADED_MARKER_FILE,
                &json_obj_owned(&[
                    (
                        "reason".to_string(),
                        Value::String("failure-path restore failed (degraded)".to_string()),
                    ),
                    ("error".to_string(), Value::String(msg.clone())),
                ]),
            );
            let outcome = notify_summary(paths, "dxp4800 converge restore failed", &msg);
            err(&format!("failure-path restore notification: {outcome}"));
        };
        // Never delete the definition of a still-running unit: when the
        // rollback-incomplete marker write itself failed (or a crash left
        // orphans), marker absence must not read as "safe to clean". Keep
        // active units' links AND the candidate root for next-converge
        // recovery, and end loud + degraded instead of silently cleaning.
        let removal = remove_inactive_candidate_links(self.paths, &self.candidate_root);
        // Fail-closed: anything unproven (still-running links, unknown
        // liveness, or an unreadable link directory) retains links AND the
        // candidate root for next-converge recovery, ending loud +
        // degraded. Only a fully enumerated, all-inactive set cleans up.
        let links_retained =
            !removal.retained.is_empty() || !removal.unknown.is_empty() || !removal.dir_readable;
        if links_retained {
            let mut held = removal.retained.clone();
            held.extend(removal.unknown.iter().cloned());
            held.sort();
            let why = if removal.dir_readable {
                format!(
                    "candidate links/root retained for unproven unit(s) {} (refusing to delete definitions without confirmed-inactive liveness; degraded, next converge recovers)",
                    held.join(", ")
                )
            } else {
                "candidate links/root retained: link directory unreadable, nothing proven stopped (refusing blind cleanup; degraded, next converge recovers)".to_string()
            };
            report_guard_failure(self.paths, why);
            // Tenth-review finding 7: candidate units may still be running
            // (marker-write failure with an active new generation).
            // Restoring production links/network underneath running units
            // is unverified, so the failure-path restore is skipped
            // here: production stays as-is, the run stays loud +
            // degraded, and the next converge — which stops retained
            // units first — owns the restore. Only a fully enumerated,
            // all-inactive set (nothing retained above) reaches the
            // restore below.
            err(
                "failure-path production restore skipped: candidate units may still be running (marker-write failure with active new generation); leaving production untouched, degraded, next converge recovers after stopping retained units",
            );
            return;
        }
        match std::process::Command::new(&self.paths.early_config)
            .arg("--materialize-production")
            .env("DXP4800_GATE_LOG", "/dev/null")
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => report_guard_failure(
                self.paths,
                format!(
                    "early-config failure-path restore exited {} (non-success; degraded): {}",
                    o.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string()),
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect::<String>()
                ),
            ),
            Err(e) => report_guard_failure(
                self.paths,
                format!(
                    "early-config failure-path restore failed to spawn (non-success; degraded): {e}"
                ),
            ),
        }
        if self.network_changed {
            match std::process::Command::new(&self.paths.systemctl)
                .args(["restart", "systemd-networkd.service"])
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(o) => report_guard_failure(
                    self.paths,
                    format!(
                        "networkd restart on failure restore exited {} (non-success; degraded)",
                        o.status
                            .code()
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "signal".to_string())
                    ),
                ),
                Err(e) => report_guard_failure(
                    self.paths,
                    format!(
                        "networkd restart on failure restore failed to spawn: {e} (non-success; degraded)"
                    ),
                ),
            }
        }
        if !links_retained {
            let _ = std::fs::remove_dir_all(&self.candidate_root);
        }
    }
}

/// Owner of an `app <name>: ...` degraded error (mirrors
/// `lifecycle::app_error_owner`, which stays private to that module).
fn heal_error_owner(e: &str) -> Option<String> {
    let rest = e.strip_prefix("app ")?;
    let (name, _) = rest.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Adopted render state after a healing re-render.
struct HealedAdopt {
    failed: BTreeSet<String>,
    blocked: BTreeSet<String>,
}

/// Replace the candidate with a healed re-render (same-render quadlets /
/// entry / contracts / manifest), re-preserve only the still-failing and
/// still-blocked apps, rewrite the generation (new fingerprint directory
/// when content changed), re-stage the candidate runtime, and refresh
/// receipt/changed accounting. Returns the new failed/blocked sets on
/// success; on error returns (stderr message, receipt title) for the
/// caller to `fail!` with — the pre-heal candidate is left untouched.
#[allow(clippy::too_many_arguments)]
fn adopt_healed_render(
    paths: &Paths,
    data: &Value,
    receipt: &mut Map<String, Value>,
    meta: &mut Map<String, Value>,
    files: &mut crate::generate::GenFiles,
    new_files: crate::generate::GenFiles,
    report_errors: &[String],
    new_failed: BTreeSet<String>,
    new_blocked: BTreeSet<String>,
    healed_contract: &BTreeSet<String>,
    healed_list: Vec<String>,
    context: &str,
    fingerprint: &mut String,
    changed: &mut Vec<String>,
    gen_dir: &mut PathBuf,
    old_gen_dir: Option<&Path>,
    degraded_errors: &mut Vec<String>,
    prev_candidate_root: Option<PathBuf>,
    fail_candidate_root: &mut Option<PathBuf>,
    production_guard: &mut Option<CandidateProductionGuard>,
) -> Result<HealedAdopt, (String, String)> {
    *files = new_files;
    let mut new_preserve: BTreeSet<String> = new_failed.clone();
    new_preserve.extend(new_blocked.iter().cloned());
    if !new_preserve.is_empty() {
        match super::preserve_failed_app_artifacts(paths, &new_preserve, &new_blocked, files, data)
        {
            Ok(preserve_notes) => {
                // NAS-44: the heal path must propagate per-secret preserve
                // notes exactly like the normal path (converge.rs): a
                // secret that ends up with no staged bytes here must say
                // so with its reason, never drop silently.
                for n in preserve_notes {
                    note(receipt, &n);
                }
            }
            Err(e) => {
                return Err((
                    format!(
                        "{context} re-render preserve failed ({e}); refusing to switch on a half-preserved candidate"
                    ),
                    "dxp4800 converge failed (preserve)".to_string(),
                ));
            }
        }
    }
    degraded_errors.retain(|e| {
        heal_error_owner(e)
            .map(|n| !healed_contract.contains(&n))
            .unwrap_or(true)
    });
    for e in report_errors {
        if !degraded_errors.contains(e) {
            degraded_errors.push(e.clone());
        }
    }
    let new_fp = crate::generate::generation_fingerprint(files);
    *fingerprint = new_fp.clone();
    receipt.insert(
        "generation_fingerprint".to_string(),
        Value::String(new_fp.clone()),
    );
    receipt.insert(
        "apps_contract_failed".to_string(),
        Value::Array(new_failed.iter().cloned().map(Value::String).collect()),
    );
    if new_preserve.is_empty() {
        receipt.remove("apps_preserved_old");
    } else {
        receipt.insert(
            "apps_preserved_old".to_string(),
            Value::Array(new_preserve.iter().cloned().map(Value::String).collect()),
        );
    }
    if new_blocked.is_empty() {
        receipt.remove("apps_blocked");
    } else {
        receipt.insert(
            "apps_blocked".to_string(),
            Value::Array(new_blocked.iter().cloned().map(Value::String).collect()),
        );
    }
    meta.insert("fingerprint".to_string(), Value::String(new_fp.clone()));
    if let Some(old) = old_gen_dir {
        let snap = snapshot_generation(old);
        let mut keys = BTreeSet::new();
        for k in snap.keys() {
            keys.insert(k.clone());
        }
        for k in files.keys() {
            keys.insert(k.clone());
        }
        *changed = keys
            .into_iter()
            .filter(|p| {
                let old_b = snap.get(p).map(Vec::as_slice);
                let new_b = files.get(p).map(|(c, _)| c.as_slice());
                old_b != new_b
            })
            .collect();
        changed.sort();
        receipt.insert(
            "changed".to_string(),
            Value::Array(changed.iter().cloned().map(Value::String).collect()),
        );
    } else {
        // No baseline generation (first boot): every adopted file is a change.
        *changed = files.keys().cloned().collect();
        changed.sort();
        receipt.insert(
            "changed".to_string(),
            Value::Array(changed.iter().cloned().map(Value::String).collect()),
        );
    }
    match write_generation(paths, files, meta, &mut Vec::new()) {
        Ok(d) => {
            *gen_dir = d;
        }
        Err(e) => {
            return Err((
                format!("{context} re-render generation swap failed ({e}); old generation kept"),
                "dxp4800 converge failed (generation)".to_string(),
            ));
        }
    }
    // The staged candidate runtime (early-config replay into the old
    // candidate root) is stale now: drop it and re-stage from the healed
    // generation. The network render is data-deterministic and already
    // applied, so only the runtime stage is repeated here.
    if let Some(old_cand) = prev_candidate_root.as_ref() {
        let _ = std::fs::remove_dir_all(old_cand);
    }
    let new_cand = candidate_runtime_root(paths, gen_dir);
    let _ = std::fs::remove_dir_all(&new_cand);
    let mut replay = std::process::Command::new(&paths.early_config);
    replay
        .env("DXP4800_GATE_LOG", "/dev/null")
        .arg("--generation-dir")
        .arg(&*gen_dir)
        .arg("--stage-dir")
        .arg(&new_cand);
    match replay.output() {
        Ok(o) if o.status.success() => {
            note(
                receipt,
                &format!(
                    "{context} re-render healed {} (candidate rewritten, fingerprint {}); early-config replay re-staged",
                    healed_list.join(", "),
                    &new_fp[..new_fp.len().min(12)]
                ),
            );
        }
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            return Err((
                format!(
                    "{context} re-render candidate staging failed: early-config replay exited {} ({detail}); affected apps cannot be staged (no success receipt)",
                    o.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string())
                ),
                "dxp4800 converge degraded (candidate staging)".to_string(),
            ));
        }
        Err(e) if allow_env() && e.kind() == std::io::ErrorKind::NotFound => {
            note(
                receipt,
                &format!(
                    "{context} re-render healed {} (candidate rewritten, fingerprint {}); early-config replay skipped in fixture (binary absent: {e})",
                    healed_list.join(", "),
                    &new_fp[..new_fp.len().min(12)]
                ),
            );
        }
        Err(e) => {
            return Err((
                format!(
                    "{context} re-render candidate staging failed: early-config replay failed to spawn ({e}); affected apps cannot be staged (no success receipt)"
                ),
                "dxp4800 converge degraded (candidate staging)".to_string(),
            ));
        }
    }
    *fail_candidate_root = Some(new_cand.clone());
    if let Some(g) = production_guard.as_mut() {
        g.candidate_root = new_cand;
    }
    Ok(HealedAdopt {
        failed: new_failed,
        blocked: new_blocked,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn phase_zero(
    paths: &Paths,
    config: &Path,
    data: &Value,
    receipt: &mut Map<String, Value>,
    stamp: &str,
    yaml_sha: &str,
    want_release: &str,
    pin_sha256: Option<&str>,
    base_action: &str,
    stopped: &[String],
    apps_start_long: &[String],
    pull_set: &[String],
    changed: &mut Vec<String>,
    want_enabled: &[String],
    want_images: &BTreeMap<String, String>,
    _running: &Option<String>,
    pending_cleared: bool,
    mountpoints_hold: bool,
    this_boot: &str,
    files: &mut crate::generate::GenFiles,
    fingerprint: &mut String,
    app_errors: &[String],
    base_rejected_msg: Option<&str>,
    pre_pulled: &[String],
    forward_base_only: bool,
    render_blocked: &BTreeSet<String>,
) -> i32 {
    macro_rules! fail {
        ($note:expr, $subject:expr) => {{
            err($note);
            if let Some(Value::Array(r)) = receipt.get_mut("refused") {
                r.push(Value::String($note.to_string()));
            }
            write_state(
                paths,
                crate::converge::DEGRADED_MARKER_FILE,
                &json_obj_owned(&[("reason".to_string(), Value::String($note.to_string()))]),
            );
            let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(paths, $subject, &body)),
            );
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }};
    }
    let want_tz = data
        .pointer("/system/timezone")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let want_link = format!("/usr/share/zoneinfo/{want_tz}");
    let want_target = want_link.clone();
    let tz_etc_link: PathBuf = if allow_env() {
        std::env::var("DXP4800_ETC_LOCALTIME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/localtime"))
    } else {
        PathBuf::from("/etc/localtime")
    };
    let hook = allow_env() && tz_etc_link != Path::new("/etc/localtime");
    let mut degraded_errors: Vec<String> = app_errors.to_vec();

    // --- phase 0: runtime materialization FIRST ---
    // (files/fingerprint already rendered by the caller; the generation
    // swap below is what materializes them.)
    let mut meta = Map::new();
    meta.insert("yaml_sha".to_string(), Value::String(yaml_sha.to_string()));
    meta.insert(
        "source".to_string(),
        Value::String(config.to_string_lossy().into_owned()),
    );
    let sha_file = paths.user_persist.join(".site-sha");
    let source_sha = std::fs::read_to_string(&sha_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_lowercase());
    meta.insert(
        "source_sha".to_string(),
        source_sha.map(Value::String).unwrap_or(Value::Null),
    );
    meta.insert(
        "fingerprint".to_string(),
        Value::String(fingerprint.to_string()),
    );
    // Our own pin write-back re-hashes (mirrors Python): the end-of-run
    // re-check must not misread it as an external change.
    let mut effective_sha = yaml_sha.to_string();
    let mark_last_good = base_action == "none" || pending_cleared;
    meta.insert("mark_last_good".to_string(), Value::Bool(mark_last_good));
    let old_gen_dir: Option<PathBuf> = current_generation(paths);
    let old_entry_nft: Option<Vec<u8>> = old_gen_dir
        .as_ref()
        .map(|g| g.join("nftables/dxp4800-entry.nft"))
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::read(&p).ok());
    let gen_dir_opt: Option<PathBuf> = if forward_base_only {
        None
    } else {
        let mut swap_repairs: Vec<String> = Vec::new();
        let swapped = match write_generation(paths, files, &meta, &mut swap_repairs) {
            Ok(d) => d,
            Err(e) => {
                fail!(
                    &format!("generation swap failed ({e})"),
                    "dxp4800 converge failed (generation)"
                );
            }
        };
        for r in swap_repairs {
            note(receipt, &r);
        }
        Some(swapped)
    };
    let candidate_root_for_fail = gen_dir_opt
        .as_deref()
        .map(|g| candidate_runtime_root(paths, g));
    // Boot-completeness replay: early-config into /run (gate recording
    // suppressed). The replay targets the candidate generation explicitly:
    // `current` stays on the old generation until entry probes succeed, so
    // resolving the link here would replay stale files/runtime secrets.
    if !forward_base_only && !changed.is_empty() {
        let mut replay = std::process::Command::new(&paths.early_config);
        replay.env("DXP4800_GATE_LOG", "/dev/null");
        if let Some(cand) = candidate_root_for_fail.as_ref() {
            let _ = std::fs::remove_dir_all(cand);
            replay
                .arg("--generation-dir")
                .arg(gen_dir_opt.as_deref().unwrap_or(Path::new("")))
                .arg("--stage-dir")
                .arg(cand);
        }
        let out = replay.output();
        match out {
            Ok(o) if o.status.success() => {
                let tail = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .last()
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect::<String>();
                if tail.is_empty() {
                    note(receipt, "early-config replay staged into candidate runtime");
                } else {
                    note(
                        receipt,
                        &format!("early-config replay staged into candidate runtime: {tail}"),
                    );
                }
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>();
                fail!(
                    &format!(
                        "candidate staging failed: early-config replay exited {} ({detail}); affected apps cannot be staged (no success receipt)",
                        o.status
                            .code()
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "signal".to_string())
                    ),
                    "dxp4800 converge degraded (candidate staging)"
                );
            }
            Err(e) if allow_env() && e.kind() == std::io::ErrorKind::NotFound => {
                note(
                    receipt,
                    &format!("early-config replay skipped in fixture (binary absent): {e}"),
                );
            }
            Err(e) => {
                fail!(
                    &format!(
                        "candidate staging failed: early-config replay failed to spawn ({e}); affected apps cannot be staged (no success receipt)"
                    ),
                    "dxp4800 converge degraded (candidate staging)"
                );
            }
        }
    }
    let network_changed = !forward_base_only && changed.iter().any(|p| p.starts_with("network/"));
    // The guard takes ownership of the candidate root; keep a clone for the
    // failure-path liveness check (retention must not depend on the marker
    // alone when its write failed).
    let mut fail_candidate_root = candidate_root_for_fail.clone();
    let mut production_guard = candidate_root_for_fail
        .clone()
        .map(|cand| CandidateProductionGuard::new(paths, cand, network_changed));
    // Early network: apply the declared network to production /run/systemd/
    // network (probes and pulls require it) without touching runtime
    // secrets/userdb/unit links, then restart networkd and wait. On any
    // failure/rollback the guard restores current's network from `current`.
    if network_changed {
        if let Some(gdir) = gen_dir_opt.as_deref() {
            let mut net = std::process::Command::new(&paths.early_config);
            net.arg("--generation-dir")
                .arg(gdir)
                .arg("--materialize-network")
                .env("DXP4800_GATE_LOG", "/dev/null");
            match net.output() {
                Ok(o) if o.status.success() => {
                    note(receipt, "declared network materialized for probes");
                }
                Ok(o) => {
                    fail!(
                        &format!(
                            "network materialization failed: exit {} {}",
                            o.status
                                .code()
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "signal".to_string()),
                            String::from_utf8_lossy(&o.stderr)
                                .trim()
                                .chars()
                                .take(200)
                                .collect::<String>()
                        ),
                        "dxp4800 converge failed (network)"
                    );
                }
                Err(e) if allow_env() => {
                    note(
                        receipt,
                        &format!("early-config network materialization skipped in fixture: {e}"),
                    );
                }
                Err(e) => {
                    fail!(
                        &format!("network materialization failed to spawn: {e}"),
                        "dxp4800 converge failed (network)"
                    );
                }
            }
        }
        if let Err(e) = run_cmd(
            &[&paths.systemctl, "restart", "systemd-networkd.service"],
            "restart networkd",
            None,
        ) {
            fail!(
                &format!("service: {e} (generation swapped; service state needs attention)"),
                "dxp4800 converge failed (services)"
            );
        }
        if let Err(e) = wait_for_network_ready(60) {
            fail!(
                &format!("service: {e} (generation swapped; service state needs attention)"),
                "dxp4800 converge failed (services)"
            );
        }
        note(receipt, "declared network ready (global address assigned)");
    }
    // --- phase 1: base image ---
    let mut reboot_pending = false;
    let mut skeleton_verified_this_run = false;
    if base_action == "deploy" {
        let workdir = match tempfile_in(&paths.state_dir, "site-converge-base-") {
            Some(d) => d,
            None => {
                fail!(
                    "base staging dir creation failed",
                    "dxp4800 converge failed (base fetch)"
                );
            }
        };
        let fetched: Result<(PathBuf, String), String> =
            fetch_base_release(paths, want_release, &workdir, pin_sha256);
        let (tarball_path, tarball_hex) = match fetched {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&workdir);
                fail!(
                    &format!("base {want_release}: fetch failed ({e})"),
                    "dxp4800 converge failed (base fetch)"
                );
            }
        };
        if paths.update_sh.is_empty() || !Path::new(&paths.update_sh).is_file() {
            let _ = std::fs::remove_dir_all(&workdir);
            fail!(
                &format!("base: updater missing ({})", paths.update_sh),
                "dxp4800 converge failed (base deploy)"
            );
        }
        let mut deploy_env = BTreeMap::new();
        deploy_env.insert(
            "TIMEZONE".to_string(),
            data.pointer("/system/timezone")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        deploy_env.insert(
            "MOUNTPOINT_DIRS".to_string(),
            data.pointer("/storage/mountpoints")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default(),
        );
        deploy_env.insert(
            // Ambient HOSTNAME is ignored by update.sh (bash sets it to the
            // running host's name); the declared value travels under this
            // dedicated name. Review-1 item-10.
            "DXP4800_SITE_HOSTNAME".to_string(),
            data.pointer("/system/hostname")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        let deploy_args = [
            paths.update_sh.as_str(),
            "--slot",
            "auto",
            "--image",
            &tarball_path.to_string_lossy(),
            "--sha256",
            &tarball_hex,
            "--yes",
        ];
        let deploy_out = match run_cmd(&deploy_args, "slot deploy", Some(&deploy_env)) {
            Ok(o) => o,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&workdir);
                fail!(
                    &format!("base {want_release}: slot failed ({e})"),
                    "dxp4800 converge failed (base deploy)"
                );
            }
        };
        let deploy_stdout = String::from_utf8_lossy(&deploy_out.stdout).into_owned();
        let verify_mountpoints =
            !allow_env() || std::env::var("DXP4800_VERIFY_MOUNTPOINTS").as_deref() == Ok("1");
        let want_mps: Vec<String> = data
            .pointer("/storage/mountpoints")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut skeleton_verified: Vec<String> = deploy_stdout
            .lines()
            .find_map(|line| line.strip_prefix("DXP4800_SKELETON_VERIFIED="))
            .map(|rest| {
                rest.split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        skeleton_verified.sort();
        if verify_mountpoints && !want_mps.is_empty() {
            let mut sorted = want_mps.clone();
            sorted.sort();
            if skeleton_verified != sorted {
                let _ = std::fs::remove_dir_all(&workdir);
                fail!(
                    &format!(
                        "base {want_release}: updater did not report a verified slot skeleton for {want_mps:?} (got {skeleton_verified:?}); refusing a success receipt over an unbaked mountpoint"
                    ),
                    "dxp4800 converge failed (skeleton)"
                );
            }
            note(
                receipt,
                &format!("slot skeleton verified by the updater: {want_mps:?}"),
            );
        }
        receipt.insert(
            "skeleton_verified".to_string(),
            Value::Array(
                skeleton_verified
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        // The deploy staged the slot; the directories are verified in the
        // target subvolume now and become visible after the reboot.
        skeleton_verified_this_run = verify_mountpoints && !want_mps.is_empty();
        let mut pending = Map::new();
        pending.insert(
            "release".to_string(),
            Value::String(want_release.to_string()),
        );
        pending.insert(
            "declaration_sha".to_string(),
            Value::String(yaml_sha.to_string()),
        );
        pending.insert("boot_id".to_string(), Value::String(this_boot.to_string()));
        pending.insert(
            "timezone".to_string(),
            Value::String(
                data.pointer("/system/timezone")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        let mut mps: Vec<Value> = data
            .pointer("/storage/mountpoints")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(|s| Value::String(s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        mps.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        pending.insert("mountpoints".to_string(), Value::Array(mps));
        write_state(paths, PENDING_BASE_FILE, &Value::Object(pending.clone()));
        if pin_sha256.is_none() {
            match write_back_base_pin(config, want_release, &tarball_hex) {
                Err(e) => {
                    let n =
                        format!("base_image.sha256 pin write-back failed ({e}); pin stays unset");
                    log(&n);
                    note(receipt, &n);
                }
                Ok(None) => {
                    note(receipt, "base_image.sha256 already pinned (unchanged)");
                }
                Ok(Some(note_text)) => {
                    match std::fs::read(config) {
                        Ok(raw2) => {
                            effective_sha = dxp4800_core::sha256_hex_bytes(&raw2);
                            receipt.insert(
                                "declaration_sha".to_string(),
                                Value::String(effective_sha.clone()),
                            );
                            // Alpha.16.8: the pin write-back mutates the
                            // declaration AFTER the pending record captured
                            // its sha. Every future converge hashes the
                            // post-write-back bytes, so without refreshing
                            // the record the counted-boot rejection
                            // (release + declaration_sha comparison) would
                            // never match and the fallen-back release
                            // would be re-deployed on every converge
                            // (alpha.16.7 field churn: the record kept the
                            // pre-pin sha while the declaration carried
                            // the new pin). The pending record must
                            // describe the declaration the next boot will
                            // actually see.
                            pending.insert(
                                "declaration_sha".to_string(),
                                Value::String(effective_sha.clone()),
                            );
                            write_state(paths, PENDING_BASE_FILE, &Value::Object(pending.clone()));
                        }
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&workdir);
                            fail!(
                                &format!("declaration re-read failed after pin write-back ({e})"),
                                "dxp4800 converge failed (pin write-back)"
                            );
                        }
                    }
                    log(&note_text);
                    note(receipt, &note_text);
                }
            }
        }
        let policy = data
            .get("reboot_policy")
            .and_then(Value::as_str)
            .unwrap_or("");
        let optins = optin_posture(data);
        for o in &optins {
            receipt.insert(o.receipt_key.clone(), Value::String(o.value.clone()));
            if o.active {
                log(&o.note);
                note(receipt, &o.note);
            }
        }
        let posture_lines: Vec<String> = optins
            .iter()
            .map(|o| {
                format!(
                    "{}: {}{}",
                    o.receipt_key,
                    o.value,
                    if o.active {
                        format!(" ({})", o.note)
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
        let stage_subject = if policy == "immediate" && !paths.no_reboot {
            format!("dxp4800 deploy staged: {want_release} (rebooting now)")
        } else {
            format!("dxp4800 deploy staged: {want_release} (reboot pending)")
        };
        let stage_body = format!(
            "host: {host}\nevent: base deploy stage complete\nrelease: {from} -> {to}\ndeclaration_sha: {sha}\ntimezone: {tz}\nhostname: {hn}\nmountpoints: {mps}\n{posture}\nboot_id: {boot}\npolicy: {policy}\n",
            host = std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string()),
            from = _running.as_deref().unwrap_or("unknown"),
            to = want_release,
            sha = yaml_sha,
            tz = data
                .pointer("/system/timezone")
                .and_then(Value::as_str)
                .unwrap_or(""),
            hn = data
                .pointer("/system/hostname")
                .and_then(Value::as_str)
                .unwrap_or(""),
            mps = data
                .pointer("/storage/mountpoints")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default(),
            posture = posture_lines.join("\n"),
            boot = this_boot,
            policy = policy,
        );
        // Review-1 item-6: success convergence is silent, but a completed
        // deploy stage (reboot pending / about to reboot) is its own
        // notification and carries what changed. One mail, recorded.
        let stage_notify = notify_summary(paths, &stage_subject, &stage_body);
        receipt.insert(
            "deploy_notify".to_string(),
            Value::String(stage_notify.clone()),
        );
        if policy == "immediate" && !paths.no_reboot {
            log(&format!("rebooting into {want_release} (policy immediate)"));
            let status = std::process::Command::new(&paths.systemctl)
                .arg("reboot")
                .status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    fail!(
                        &format!(
                            "immediate reboot failed (exit {}); slot {want_release} is staged but the host will not switch",
                            s.code()
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "signal".to_string())
                        ),
                        "dxp4800 converge failed (immediate reboot)"
                    );
                }
                Err(e) => {
                    fail!(
                        &format!(
                            "immediate reboot could not run ({e}); slot {want_release} is staged but the host will not switch"
                        ),
                        "dxp4800 converge failed (immediate reboot)"
                    );
                }
            }
        } else {
            reboot_pending = true;
            let n = format!("base {want_release} staged; reboot pending (policy {policy})");
            log(&n);
            note(receipt, &n);
        }
        let _ = std::fs::remove_dir_all(&workdir);
    }
    if forward_base_only {
        // Old Base applied nothing from the forward declaration: no
        // generation swap, no apps/datasets/nft/cert touches, no done
        // marker. The new Base validates and converges the full
        // declaration after reboot; full validation failure there rolls
        // back and quarantines.
        if let Some(msg) = base_rejected_msg {
            err(msg);
            if let Some(Value::Array(refused)) = receipt.get_mut("refused") {
                refused.push(Value::String(msg.to_string()));
            }
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }
        if base_action != "deploy" {
            fail!(
                "forward-compatible declaration required a newer Base but no Base deploy action was taken (refusing to report success without staging)",
                "dxp4800 converge failed (forward base)"
            );
        }
        let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                &format!("dxp4800 forward-compatible declaration: staged base {want_release} only"),
                &body,
            )),
        );
        let path = write_receipt(paths, &format!("converge-{stamp}.json"), receipt);
        log(&format!(
            "forward-compatible declaration staged base {want_release} only (old Base applied no app/generation changes; done marker waits for full validation on the new Base; receipt {})",
            path.display()
        ));
        return 0;
    }
    let mut gen_dir = gen_dir_opt.expect("non-forward converge must have a generation dir");
    receipt.insert("reboot_pending".to_string(), Value::Bool(reboot_pending));
    // --- phase 2: apps pull ---
    // Images already pulled in the pre-contract phase are not pulled twice;
    // pulled list still records all successfully pulled apps.
    let mut pulled: Vec<String> = pre_pulled.to_vec();
    for name in pull_set {
        if pre_pulled.iter().any(|n| n == name) {
            continue;
        }
        let image = want_images.get(name).cloned().unwrap_or_default();
        match run_cmd(
            &[&paths.podman, "pull", &image],
            &format!("pull {name}"),
            None,
        ) {
            Ok(_) => pulled.push(name.clone()),
            Err(e) => {
                let msg = format!("app {name}: pull failed ({e})");
                err(&msg);
                note(receipt, &msg);
                degraded_errors.push(msg);
            }
        }
    }
    receipt.insert(
        "apps_pulled".to_string(),
        Value::Array(pulled.iter().cloned().map(Value::String).collect()),
    );
    // Alpha.16.4: the render above ran BEFORE this pull with `--pull=never`
    // resolution, so a not-yet-pulled image rendered as a loud per-app
    // error while its OLD artifacts were preserved into the candidate
    // (old instance quadlet names, old entry IPs). Lifecycle plans below
    // resolve POST-pull contracts (new instance names), so a stale
    // candidate would fail pre-start checks against a missing new
    // quadlet. When this pull healed resolution, re-render and adopt the
    // healed files in the SAME run: the candidate is rewritten (a new
    // fingerprint directory when content changed) and the candidate
    // runtime is re-staged, instead of degrading on a candidate the next
    // converge would have to fix. Apps that still fail keep their
    // preserved old artifacts; healed apps move to their same-render
    // quadlets/entry/contracts/manifest. A re-render that heals nothing
    // (or fails) keeps the pre-pull candidate untouched.
    //
    // Alpha.16.5: the same skew arises when preserve is pinned by a STALE
    // datasets-held file (lifecycle-blocked, not contract failure): the
    // render-time preserve strips new artifacts while the datasets phase
    // below clears the hold, so lifecycle plans (unblocked) miss their
    // candidate quadlets. Track the render-time failed/blocked sets and
    // re-heal after the datasets phase when the blocked set shrinks.
    let mut cur_failed: BTreeSet<String> = app_errors
        .iter()
        .filter_map(|e| heal_error_owner(e))
        .collect();
    let mut cur_blocked: BTreeSet<String> = render_blocked.clone();
    if !pulled.is_empty() && !app_errors.is_empty() {
        match crate::generate::render_all_with_report(data, &paths.user_persist.to_string_lossy()) {
            Ok(report2) if report2.app_errors.len() < app_errors.len() => {
                let after: BTreeSet<String> = report2
                    .app_errors
                    .iter()
                    .filter_map(|e| heal_error_owner(e))
                    .collect();
                let healed: BTreeSet<String> = cur_failed.difference(&after).cloned().collect();
                if !healed.is_empty() {
                    let mut healed_list: Vec<String> = healed.iter().cloned().collect();
                    healed_list.sort();
                    // A3: invalid DNS fails the heal loud (never healed
                    // onto silently replanned units).
                    let reblocked = match crate::lifecycle::blocked_app_names(
                        data,
                        &paths.user_persist,
                        &paths.state_dir,
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            fail!(
                                &format!(
                                    "post-pull blocked refresh failed ({e}); refusing heal on unverified DNS"
                                ),
                                "dxp4800 converge failed (heal)"
                            );
                        }
                    };
                    match adopt_healed_render(
                        paths,
                        data,
                        receipt,
                        &mut meta,
                        files,
                        report2.files,
                        &report2.app_errors,
                        after,
                        reblocked,
                        &healed,
                        healed_list,
                        "post-pull",
                        fingerprint,
                        changed,
                        &mut gen_dir,
                        old_gen_dir.as_deref(),
                        &mut degraded_errors,
                        candidate_root_for_fail.clone(),
                        &mut fail_candidate_root,
                        &mut production_guard,
                    ) {
                        Ok(adopted) => {
                            cur_failed = adopted.failed;
                            cur_blocked = adopted.blocked;
                        }
                        Err((msg, title)) => {
                            fail!(&msg, &title);
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                note(
                    receipt,
                    &format!("post-pull re-render failed ({e}); keeping pre-pull candidate"),
                );
            }
        }
    }
    // --- phase 3: datasets-apply -> mounts -> apps -> probes ---
    match crate::datasets::converge_datasets(paths, &paths.user_persist, yaml_sha, receipt) {
        Ok(held) => {
            for h in held {
                degraded_errors.push(h);
            }
        }
        Err(e) => {
            let _ = &degraded_errors;
            fail!(
                &format!("datasets-apply failed: {e}"),
                "dxp4800 converge failed (datasets)"
            );
        }
    }
    // Alpha.16.5 (see above): the datasets phase just rewrote
    // datasets-held.json authoritatively. When it cleared holds the
    // render-time preserve was built on, the candidate still carries the
    // stale skew (old instance quadlets, withheld entry specs) while the
    // lifecycle plans below are unblocked. Re-render without the stale
    // preserve and adopt when the blocked set strictly shrinks and no new
    // contract failure appears, so the candidate self-recovers in the
    // same run instead of failing the pre-start gate on every boot.
    {
        // A3: invalid DNS fails the heal loud (never healed onto
        // silently replanned units).
        let post_blocked = match crate::lifecycle::blocked_app_names(
            data,
            &paths.user_persist,
            &paths.state_dir,
        ) {
            Ok(r) => r,
            Err(e) => {
                fail!(
                    &format!(
                        "post-datasets blocked refresh failed ({e}); refusing heal on unverified DNS"
                    ),
                    "dxp4800 converge failed (heal)"
                );
            }
        };
        if post_blocked.len() < cur_blocked.len()
            && post_blocked.iter().all(|n| cur_blocked.contains(n))
        {
            match crate::generate::render_all_with_report(
                data,
                &paths.user_persist.to_string_lossy(),
            ) {
                Ok(report3) => {
                    let new_failed: BTreeSet<String> = report3
                        .app_errors
                        .iter()
                        .filter_map(|e| heal_error_owner(e))
                        .collect();
                    if new_failed.iter().all(|n| cur_failed.contains(n)) {
                        let mut healed_list: Vec<String> = cur_failed
                            .difference(&new_failed)
                            .chain(cur_blocked.difference(&post_blocked))
                            .cloned()
                            .collect();
                        healed_list.sort();
                        healed_list.dedup();
                        if !healed_list.is_empty() {
                            let healed_contract: BTreeSet<String> =
                                cur_failed.difference(&new_failed).cloned().collect();
                            match adopt_healed_render(
                                paths,
                                data,
                                receipt,
                                &mut meta,
                                files,
                                report3.files,
                                &report3.app_errors,
                                new_failed,
                                post_blocked,
                                &healed_contract,
                                healed_list,
                                "post-datasets (blocked resolved)",
                                fingerprint,
                                changed,
                                &mut gen_dir,
                                old_gen_dir.as_deref(),
                                &mut degraded_errors,
                                candidate_root_for_fail.clone(),
                                &mut fail_candidate_root,
                                &mut production_guard,
                            ) {
                                Ok(_) => {}
                                Err((msg, title)) => {
                                    fail!(&msg, &title);
                                }
                            }
                        }
                    } else {
                        note(
                            receipt,
                            "post-datasets re-render introduced new contract failures; keeping candidate",
                        );
                    }
                }
                Err(e) => {
                    note(
                        receipt,
                        &format!("post-datasets re-render failed ({e}); keeping candidate"),
                    );
                }
            }
        }
    }
    // Production always applies nft. Fixture runs (DXP4800_ALLOW_ENV=1)
    // apply only when an explicit nft stub hook is supplied so hermetic
    // tests never touch host netfilter rules.
    let apply_entry = !allow_env()
        || (allow_env()
            && std::env::var("DXP4800_NFT_BIN")
                .ok()
                .is_some_and(|v| !v.is_empty()));
    let _ = old_entry_nft;
    match phase_three(
        paths,
        receipt,
        data,
        changed,
        want_enabled,
        stopped,
        apps_start_long,
        &want_tz,
        &want_link,
        &want_target,
        &tz_etc_link,
        hook,
        old_gen_dir.as_deref(),
        &gen_dir,
        apply_entry,
    ) {
        Ok(()) => {
            if let Some(g) = production_guard.as_mut() {
                g.disarm();
            }
        }
        Err(e) => {
            // Retention must not depend on the marker alone: the marker
            // write itself may have failed while new-generation units are
            // still running. Liveness of candidate-defined units retains
            // the links even when the marker is absent.
            let retain_links = crate::lifecycle::rollback_incomplete_present(&paths.system_persist);
            // Ninth-review finding 5: liveness fail-closed. A failed probe
            // is NOT "inactive": name the unproven units loud in the
            // degraded reason. Retention itself stays with the
            // failure-path guard below (remove_inactive_candidate_links
            // removes only confirmed-inactive links and retains unproven
            // ones), so the guard is deliberately NOT disarmed here: the
            // marker is absent, and the guard's restore + loud "unproven
            // unit(s)" degraded report is the next-converge recovery path.
            let mut liveness_note = String::new();
            if !retain_links && let Some(cand) = fail_candidate_root.as_ref() {
                let live = candidate_link_liveness(&paths.systemctl, &paths.run_dir, cand);
                if !live.dir_readable {
                    liveness_note =
                        "; candidate link directory unreadable, nothing proven stopped (unproven links retained fail-closed)"
                            .to_string();
                } else if !live.unknown.is_empty() {
                    liveness_note = format!(
                        "; liveness unknown for {} (probe failed, refusing to read as stopped; unproven links retained fail-closed)",
                        live.unknown.join(", ")
                    );
                }
            }
            if retain_links {
                // New-generation units may still be running and candidate
                // links define them: keep candidate links/root for the next
                // converge recovery (never remove definitions of running units).
                if let Some(g) = production_guard.as_mut() {
                    g.disarm();
                }
            }
            fail!(
                &format!(
                    "{}{} (no silent success: lifecycle/entry switch rolled back or degraded)",
                    e, liveness_note
                ),
                "dxp4800 converge failed (services)"
            );
        }
    }
    // Certificate expiry monitoring (severity escalates near expiry; queue
    // dedup permits severity increases; unenqueueable warnings degrade loud).
    {
        let notify_enqueue = if allow_env() {
            std::env::var("DXP4800_NOTIFY_ENQUEUE")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/usr/libexec/dxp4800/notify-enqueue".to_string())
        } else {
            "/usr/libexec/dxp4800/notify-enqueue".to_string()
        };
        let openssl = if allow_env() {
            std::env::var("DXP4800_OPENSSL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "openssl".to_string())
        } else {
            "openssl".to_string()
        };
        let store = crate::app_contract::ContractStore::default();
        match crate::certmon::run_monitors(
            data,
            &store,
            &notify_enqueue,
            &openssl,
            &paths.state_dir,
            receipt,
        ) {
            Ok(errs) => degraded_errors.extend(errs),
            Err(e) => fail!(&e, "dxp4800 converge failed (certificate monitor)"),
        }
    }
    // --- prune under disk pressure ---
    {
        let threshold = data
            .pointer("/prune/disk_pressure_threshold_percent")
            .and_then(Value::as_u64)
            .unwrap_or(85);
        let pct = store_usage_percent("/var/lib/containers");
        let mut do_prune = false;
        match pct {
            None => {
                note(receipt, "prune skipped (store unreadable)");
            }
            Some(p) if p >= threshold => {
                let n = format!("container store at {p}% >= {threshold}%; pruning oldest first");
                log(&n);
                note(receipt, &n);
                do_prune = true;
            }
            _ => {}
        }
        if do_prune {
            let run = |argv: &[&str], what: &str| -> Result<String, String> {
                let mut full = vec![paths.podman.as_str()];
                full.extend_from_slice(argv);
                Ok(String::from_utf8_lossy(&run_cmd(&full, what, None)?.stdout).into_owned())
            };
            let mut prune_notes: Vec<String> = Vec::new();
            let problem = prune_oldest_first(
                &run,
                &|| store_usage_percent("/var/lib/containers"),
                threshold,
                &mut prune_notes,
            );
            for n in prune_notes {
                note(receipt, &n);
            }
            if let Some(p) = problem {
                fail!(&p, "dxp4800 converge failed (image prune)");
            }
        }
    }
    // Review-1 item-4: a success receipt requires the skeleton to be
    // present. After a redeploy this run, the updater's verified marker is
    // the read-back; otherwise the directories must exist NOW (a sealed
    // slot that lost them must fail, never note-and-succeed).
    let verify_mountpoints =
        !allow_env() || std::env::var("DXP4800_VERIFY_MOUNTPOINTS").as_deref() == Ok("1");
    let mountpoints: Vec<String> = data
        .pointer("/storage/mountpoints")
        .and_then(Value::as_array)
        .map(|l| {
            let mut v: Vec<String> = l
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            v.sort();
            v
        })
        .unwrap_or_default();
    if verify_mountpoints && !mountpoints.is_empty() && !skeleton_verified_this_run {
        let missing: Vec<&String> = mountpoints
            .iter()
            .filter(|p| !Path::new(p.as_str()).is_dir())
            .collect();
        if !missing.is_empty() {
            if mountpoints_hold {
                // Review3 item-1: the same release is already staged with
                // the same verified mountpoints; the running fs cannot have
                // them before the reboot. Hold, do not fail, do not redeploy.
                note(
                    receipt,
                    &format!(
                        "declared mountpoints {mountpoints:?} not yet effective on the running slot (staged bake pending reboot; holding)"
                    ),
                );
            } else {
                fail!(
                    &format!(
                        "declared mountpoint(s) absent from the running slot: {missing:?}; a sealed slot cannot create them (skeleton bake required)"
                    ),
                    "dxp4800 converge failed (mountpoint skeleton)"
                );
            }
        } else {
            note(
                receipt,
                "declared mountpoints exist in the running slot (skeleton read-back)",
            );
        }
    }
    {
        let mut state = Map::new();
        state.insert(
            "mountpoints".to_string(),
            Value::Array(mountpoints.iter().cloned().map(Value::String).collect()),
        );
        write_state(paths, MOUNTPOINTS_APPLIED_FILE, &Value::Object(state));
    }
    // Declaration re-check.
    let live_raw = match std::fs::read(config) {
        Ok(b) => b,
        Err(e) => {
            fail!(
                &format!("declaration re-read failed after converge ({e})"),
                "dxp4800 converge failed (declaration changed)"
            );
        }
    };
    let live_sha = dxp4800_core::sha256_hex_bytes(&live_raw);
    if live_sha != effective_sha {
        let n = "declaration changed during converge; not marking converged (re-run converges the latest)";
        log(n);
        note(receipt, n);
        if let Some(Value::Array(r)) = receipt.get_mut("refused") {
            r.push(Value::String(n.to_string()));
        }
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge needs re-run (declaration changed)",
                &dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone())),
            )),
        );
        write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
        return 1;
    }
    let resid_final = tz_residual_topmounts(&paths.run_dir, None);
    if !resid_final.is_empty() {
        fail!(
            &format!(
                "residual private topmount(s) still mounted: {resid_final:?} (refusing success over a writable view)"
            ),
            "dxp4800 converge failed (stale mount)"
        );
    }
    // Contract-declared parameter opt-ins: explicit in every receipt and
    // announced once through the normal notify route when active.
    let optins_final = optin_posture(data);
    for o in &optins_final {
        receipt.insert(o.receipt_key.clone(), Value::String(o.value.clone()));
    }
    let optin_failed_pending = read_state(paths, crate::converge::NTLM_NOTIFY_FAILED_FILE)
        .and_then(|v| v.get("failed").and_then(Value::as_bool))
        .unwrap_or(false);
    let any_active = optins_final.iter().any(|o| o.active);
    for o in optins_final.iter().filter(|o| o.active) {
        let already_noted = receipt
            .get("notes")
            .and_then(Value::as_array)
            .map(|l| l.iter().any(|n| n.as_str().unwrap_or("") == o.note))
            .unwrap_or(false);
        if !already_noted {
            note(receipt, &o.note);
        }
        let optin_changed = changed.iter().any(|p| p.contains(&o.app));
        if o.enabled
            && base_action == "none"
            && receipt.get("deploy_notify").is_none()
            && (optin_changed || optin_failed_pending)
        {
            let body = format!(
                "host: {host}\nevent: {event}\n{key}: {value} ({note})\nbase_action: none (app-param-only switch; no slot redeploy)\n",
                host = std::fs::read_to_string("/proc/sys/kernel/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".to_string()),
                event = o.event,
                key = o.receipt_key,
                value = o.value,
                note = o.note,
            );
            let outcome = notify_summary(paths, &o.subject, &body);
            receipt.insert("optin_notify".to_string(), Value::String(outcome.clone()));
            receipt.insert("ntlm_notify".to_string(), Value::String(outcome.clone()));
            if outcome.starts_with("notify sent")
                || outcome.starts_with("notify queued")
                || outcome.starts_with("notify skipped")
            {
                note(receipt, &format!("opt-in notification ({outcome})"));
                let _ = std::fs::remove_file(
                    paths
                        .state_dir
                        .join(crate::converge::NTLM_NOTIFY_FAILED_FILE),
                );
            } else {
                note(
                    receipt,
                    &format!(
                        "opt-in notification FAILED to send ({outcome}); posture stays explicit in the receipt"
                    ),
                );
                write_state(
                    paths,
                    crate::converge::NTLM_NOTIFY_FAILED_FILE,
                    &Value::Object({
                        let mut m = Map::new();
                        m.insert("failed".to_string(), Value::Bool(true));
                        m
                    }),
                );
            }
        }
    }
    if !any_active {
        let _ = std::fs::remove_file(
            paths
                .state_dir
                .join(crate::converge::NTLM_NOTIFY_FAILED_FILE),
        );
    }
    if !degraded_errors.is_empty() {
        write_state(
            paths,
            crate::converge::DEGRADED_MARKER_FILE,
            &json_obj_owned(&[
                (
                    "reason".to_string(),
                    Value::String("converge ended degraded".to_string()),
                ),
                (
                    "errors".to_string(),
                    Value::Array(
                        degraded_errors
                            .iter()
                            .map(|e| Value::String(e.clone()))
                            .collect(),
                    ),
                ),
            ]),
        );
        for e in &degraded_errors {
            err(e);
        }
        let joined = degraded_errors.join("; ");
        fail!(
            &format!(
                "converge degraded: {} app(s) failed; other apps converged (no silent success): {joined}",
                degraded_errors.len()
            ),
            "dxp4800 converge degraded (apps)"
        );
    }
    if let Some(msg) = base_rejected_msg {
        // A rejected trial base is refused loudly (fetch must not retry it)
        // while the healthy fallback slot still converges its apps/timers
        // and blesses: this is a slot-specific trial rollback, not a
        // full-validation failure of the running generation, so no
        // degraded-gate marker is written here.
        err(msg);
        if let Some(Value::Array(refused)) = receipt.get_mut("refused") {
            refused.push(Value::String(msg.to_string()));
        }
        let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge degraded (base rejected)",
                &body,
            )),
        );
        write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
        return 1;
    }
    // Done marker is written only after full convergence of every enabled
    // app in the current generation (degraded runs never mark done and
    // therefore cannot be taken as a fast-path success next cycle).
    write_state(
        paths,
        DECLARATION_FILE,
        &json_obj_owned(&[("sha".to_string(), Value::String(yaml_sha.to_string()))]),
    );
    {
        let mut apps_state = Map::new();
        apps_state.insert(
            "enabled".to_string(),
            Value::Array(
                want_enabled
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        let mut images = Map::new();
        for (k, v) in want_images {
            images.insert(k.clone(), Value::String(v.clone()));
        }
        apps_state.insert("images".to_string(), Value::Object(images));
        write_state(paths, APPS_FILE, &Value::Object(apps_state));
    }
    // Recovery for the services aggregate (see the no-change fast path):
    // a previously degraded converge turned fully green, so one `clear`
    // re-arms the state key. A clean history stays silent.
    if paths
        .state_dir
        .join(crate::converge::DEGRADED_MARKER_FILE)
        .is_file()
    {
        let outcome = crate::converge::notify_services_recovered(paths);
        receipt.insert("notify_recovered".to_string(), Value::String(outcome));
    }
    let _ = std::fs::remove_file(paths.state_dir.join(crate::converge::DEGRADED_MARKER_FILE));
    // Review-1 item-6: a successful convergence is silent. Only failures,
    // degraded results, the deploy-stage completion above, and the NTLM
    // opt-in exception just above notify.
    let path = write_receipt(paths, &format!("converge-{stamp}.json"), receipt);
    log(&format!("converged (receipt {})", path.display()));
    0
}

pub(super) fn wait_for_network_ready(timeout_secs: u64) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        let probe = std::process::Command::new("ip")
            .args(["-4", "addr", "show", "scope", "global"])
            .output();
        if let Ok(o) = probe
            && String::from_utf8_lossy(&o.stdout).contains("inet ")
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "declared network not ready: no global IPv4 address within {timeout_secs}s after networkd restart"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub(super) fn json_obj(pairs: &[(&str, &str)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), Value::String(v.to_string()));
    }
    Value::Object(m)
}

pub(super) fn json_obj_owned(pairs: &[(String, Value)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.clone(), v.clone());
    }
    Value::Object(m)
}

const TRANSITION_MARKER_REL: &str = "dxp4800/site-transition-generation";

/// Live transition marker consumed by `dxp4800-site-generator`: a
/// systemd `daemon-reload` during convergence re-runs generators with
/// the old `current` link, so the generator needs the candidate path
/// without flipping `current` early. The marker lives in volatile /run,
/// is bound to this boot_id + PID + proc starttime (dead/stale markers
/// are ignored), and is removed on every success/failure path.
struct TransitionMarker {
    path: PathBuf,
}

impl TransitionMarker {
    fn install(paths: &Paths, gen_dir: &Path) -> Result<Self, String> {
        let path = paths.run_dir.join(TRANSITION_MARKER_REL);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("transition marker dir failed: {e}"))?;
        }
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let pid = std::process::id();
        let start = proc_starttime(pid);
        let tmp = path.with_extension(format!("tmp-{pid}"));
        let line = format!("{boot_id} {pid} {start} {}\n", gen_dir.display());
        std::fs::write(&tmp, line).map_err(|e| format!("transition marker write failed: {e}"))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("transition marker publish failed: {e}"))?;
        Ok(Self { path })
    }
}

impl Drop for TransitionMarker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Next-converge recovery for an incomplete rollback: stop any still-running
/// new-generation units FIRST (candidate links/root are retained until this
/// stop is confirmed), then remove candidate links/root, restore production
/// runtime/unit links from `current`, and restart the stopped old units.
/// Returns loud errors without clearing the marker on any step failure.
pub(super) fn recover_incomplete_rollback(paths: &Paths) -> Result<(), String> {
    if !crate::lifecycle::rollback_incomplete_present(&paths.system_persist) {
        // Marker-absent recovery: a failed marker write (or a crash) can
        // leave candidate links behind whose units are still running. There
        // is no marker plan to follow, so stop the running orphans first,
        // then remove the links and restore production runtime exactly like
        // the marker path. Inactive leftovers are harmless copies and are
        // removed with the same cleanup.
        return recover_orphaned_candidate_units(paths);
    }
    let marker = crate::lifecycle::read_rollback_incomplete(&paths.system_persist)?;
    err(&format!(
        "recovering incomplete rollback ({}): stopping {} retained new unit(s) before removing candidate links",
        marker.reason,
        marker.running_new_units.len()
    ));
    for (app, unit) in &marker.running_new_units {
        if let Err(e) = run_cmd(
            &[&paths.systemctl, "stop", unit],
            &format!("rollback recovery: stop new {app} ({unit})"),
            None,
        ) {
            return Err(format!(
                "incomplete rollback recovery failed: cannot stop retained new unit {unit} for {app} ({e}); candidate links retained, marker kept for next converge"
            ));
        }
    }
    // New stop confirmed: now remove candidate-only links, restore
    // production runtime from current, and daemon-reload consistently.
    let cand_prefix = paths.run_dir.join("dxp4800").join("candidate");
    let sysdir = paths.run_dir.join("containers/systemd");
    if let Ok(rd) = std::fs::read_dir(&sysdir) {
        for ent in rd.flatten() {
            let path = ent.path();
            if let Ok(target) = std::fs::read_link(&path)
                && target.starts_with(&cand_prefix)
                && let Err(e) = std::fs::remove_file(&path)
            {
                return Err(format!(
                    "incomplete rollback recovery: remove candidate link {} failed: {e}",
                    path.display()
                ));
            }
        }
    }
    let mut receipt = Map::new();
    run_restore_early_config(paths, &mut receipt)?;
    let gen_script = paths.site_generator.as_str();
    if gen_script_executable(gen_script) {
        run_cmd(
            &[gen_script, "/run/systemd/system"],
            "rollback recovery runtime unit restore",
            None,
        )?;
    } else if !allow_env() {
        return Err(format!(
            "incomplete rollback recovery: runtime unit restore unavailable ({gen_script} missing or not executable)"
        ));
    }
    run_cmd(
        &[&paths.systemctl, "daemon-reload"],
        "rollback recovery daemon-reload",
        None,
    )?;
    if let Ok(rd) = std::fs::read_dir(&cand_prefix) {
        for ent in rd.flatten() {
            let p = ent.path();
            if let Err(e) = std::fs::remove_dir_all(&p) {
                return Err(format!(
                    "incomplete rollback recovery: remove candidate root {} failed: {e}",
                    p.display()
                ));
            }
        }
    }
    for (app, unit) in &marker.old_restarts {
        if let Err(e) = run_cmd(
            &[&paths.systemctl, "start", unit],
            &format!("rollback recovery: restart old {app} ({unit})"),
            None,
        ) {
            return Err(format!(
                "incomplete rollback recovery: restart old unit {unit} for {app} failed ({e}); marker kept"
            ));
        }
    }
    crate::lifecycle::clear_rollback_incomplete(&paths.system_persist)?;
    err(&format!(
        "recovered incomplete rollback ({}): new units stopped, candidate links removed, old units restarted",
        marker.reason
    ));
    Ok(())
}

/// Marker-less orphan recovery for next converge: stop still-running units
/// defined by leftover candidate links (the marker write failed or the
/// process died before marking), then remove the links, restore production
/// runtime, and continue the converge from a clean surface. Loud on every
/// step; a failed stop keeps the links and fails the converge so the next
/// run retries instead of silently cleaning.
fn recover_orphaned_candidate_units(paths: &Paths) -> Result<(), String> {
    let cand_prefix = paths.run_dir.join("dxp4800").join("candidate");
    // Ninth-review finding 5: liveness fail-closed. An unproven unit is
    // NOT "no orphan": unknown liveness (or an unreadable link directory)
    // fails the recovery loud + degraded with links retained, never a
    // silent success that leaves a running new generation behind.
    let live = candidate_link_liveness(&paths.systemctl, &paths.run_dir, &cand_prefix);
    if !live.dir_readable {
        return Err(
            "orphan candidate recovery failed: candidate link directory unreadable, nothing proven stopped; candidate links retained for next converge"
                .to_string(),
        );
    }
    if !live.unknown.is_empty() {
        return Err(format!(
            "orphan candidate recovery failed: liveness unknown for {} (probe failed, refusing to read as stopped); candidate links retained for next converge",
            live.unknown.join(", ")
        ));
    }
    let active = live.active;
    if active.is_empty() {
        return Ok(());
    }
    err(&format!(
        "recovering marker-less orphaned candidate units (rollback marker missing, {} still running): stopping before removing candidate links",
        active.join(", ")
    ));
    for unit in &active {
        if let Err(e) = run_cmd(
            &[&paths.systemctl, "stop", unit],
            &format!("orphan recovery: stop {unit}"),
            None,
        ) {
            return Err(format!(
                "orphan candidate recovery failed: cannot stop still-running unit {unit} ({e}); candidate links retained for next converge"
            ));
        }
    }
    // Stops confirmed: remove every leftover candidate link generation-wide,
    // restore production runtime from `current`, and drop staged roots.
    cleanup_candidate_links(paths, &cand_prefix);
    let mut receipt = Map::new();
    run_restore_early_config(paths, &mut receipt)?;
    // Marker-path parity (alpha.16.9 field: the same converge then failed
    // to start a unit with "unit not found"): regenerate the production
    // runtime units from `current` before the reload re-reads them. The
    // reload alone re-reads a surface with the candidate links gone and
    // nothing re-linked yet, so a start in the same converge misses.
    let gen_script = paths.site_generator.as_str();
    if gen_script_executable(gen_script) {
        run_cmd(
            &[gen_script, "/run/systemd/system"],
            "orphan recovery runtime unit restore",
            None,
        )?;
    } else if !allow_env() {
        return Err(format!(
            "orphan candidate recovery failed: runtime unit restore unavailable ({gen_script} missing or not executable)"
        ));
    }
    run_cmd(
        &[&paths.systemctl, "daemon-reload"],
        "orphan recovery daemon-reload",
        None,
    )?;
    if let Ok(rd) = std::fs::read_dir(&cand_prefix) {
        for ent in rd.flatten() {
            let p = ent.path();
            if let Err(e) = std::fs::remove_dir_all(&p) {
                return Err(format!(
                    "orphan candidate recovery: remove candidate root {} failed: {e}",
                    p.display()
                ));
            }
        }
    }
    err(&format!(
        "recovered marker-less orphaned candidate units: stopped {}, candidate links removed",
        active.join(", ")
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn phase_three(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    data: &Value,
    changed: &[String],
    want_enabled: &[String],
    stopped: &[String],
    apps_start_long: &[String],
    want_tz: &str,
    want_link: &str,
    want_target: &str,
    tz_etc_link: &Path,
    hook: bool,
    old_gen_dir: Option<&Path>,
    new_gen_dir: &Path,
    apply_entry: bool,
) -> Result<(), String> {
    let decl_timers = crate::generate::declaration_timer_units(data, want_enabled);
    let gen_script = paths.site_generator.as_str();
    let gen_changed = changed.iter().any(|p| {
        p.starts_with("quadlets/") || p.starts_with("timers/") || p.starts_with("services/")
    });
    // Stage candidate quadlets/runtime under a candidate root; the
    // production /run and systemd link surfaces are not rewritten before
    // entry probes succeed. The transition marker resolves this candidate
    // root only for daemon-reload generator passes during convergence.
    let candidate_root = prepare_transition_candidate(paths, new_gen_dir)?;
    let transition_marker = match TransitionMarker::install(paths, &candidate_root) {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&candidate_root);
            return Err(e);
        }
    };
    if gen_changed {
        let present = gen_script_executable(gen_script);
        if !present {
            if allow_env() {
                note(
                    receipt,
                    &format!(
                        "runtime unit sync skipped in fixture (no {gen_script}; production fails loud)"
                    ),
                );
            } else {
                drop(transition_marker);
                let _ = restore_production_runtime(paths, &candidate_root, receipt);
                return Err(format!(
                    "runtime unit sync unavailable ({gen_script} missing or not executable) while generated units changed"
                ));
            }
        }
    }
    if gen_changed && gen_script_executable(gen_script) {
        // Candidate-only unit sync: the candidate root carries remapped
        // app quadlets and no timers/services, so production timer/service
        // links are untouched until probes pass. The old generation's unit
        // files remain staged (KEEP_STALE=1) through the switch/drain.
        let mut gen_env = BTreeMap::new();
        gen_env.insert("DXP4800_GENERATOR_KEEP_STALE".to_string(), "1".to_string());
        if let Err(e) = run_cmd(
            &[
                gen_script,
                "/run/systemd/system",
                "--generation-dir",
                &candidate_root.to_string_lossy(),
            ],
            "runtime unit sync",
            Some(&gen_env),
        ) {
            drop(transition_marker);
            let restore = restore_production_runtime(paths, &candidate_root, receipt);
            return Err(match restore {
                Ok(()) => e,
                Err(re) => format!("{e}; {re}"),
            });
        }
    }
    // PB-2: generated units are enabled BY the generator (its
    // default.target.wants symlink IS the enablement; `systemctl
    // enable` refuses generated units with "transient or generated").
    // So: stop removed/disabled apps while their units are still
    // loaded, THEN reload, then restart starters. `enable/disable
    // --runtime` must never touch generated units. Instance-suffixed
    // generation units are resolved from the old generation's quadlets
    // (plus the legacy unsuffixed fallback), never guessed.
    for (name, unit) in stopped_units_for_names(old_gen_dir, stopped) {
        match run_cmd(
            &[&paths.systemctl, "stop", &unit],
            &format!("stop disabled {name}"),
            None,
        ) {
            Ok(_) => {}
            Err(e) => {
                let probe = std::process::Command::new(&paths.systemctl)
                    .args(["is-active", "--quiet", &unit])
                    .output();
                match probe {
                    Ok(o) if o.status.success() => {
                        return Err(format!("stop disabled {name} failed ({e})"));
                    }
                    _ => {
                        note(receipt, &format!("already stopped: {name}"));
                    }
                }
            }
        }
    }
    if changed.iter().any(|p| {
        p.starts_with("quadlets/") || p.starts_with("timers/") || p.starts_with("services/")
    }) && let Err(e) = run_cmd(&[&paths.systemctl, "daemon-reload"], "daemon-reload", None)
    {
        drop(transition_marker);
        let restore = restore_production_runtime(paths, &candidate_root, receipt);
        return Err(match restore {
            Ok(()) => e,
            Err(re) => format!("{e}; {re}"),
        });
    }
    if crate::lifecycle::lifecycle_enforced() {
        // Alpha.16 B-plan: converge owns startup after mount readback,
        // ownership checks, dependency ordering and ready probes.
        let lifecycle_errors = crate::lifecycle::start_enabled_apps(
            &paths.systemctl,
            &paths.podman,
            &paths.state_dir,
            &paths.system_persist,
            data,
            &paths.user_persist,
            &paths.run_dir,
            changed,
            want_enabled,
            receipt,
            old_gen_dir,
            new_gen_dir,
            apply_entry,
        );
        if !lifecycle_errors.is_empty() {
            let rollback_incomplete =
                crate::lifecycle::rollback_incomplete_present(&paths.system_persist);
            // Rollback restored current/last-good to the old generation (or
            // kept a degraded first-deploy candidate current). Drop the
            // candidate marker first. If rollback could not confirm the new
            // generation stopped (or old DNAT restore failed), retain
            // candidate-only unit links/root so running definitions are not
            // lost; next converge recovers by stopping new first.
            drop(transition_marker);
            let mut parts = vec![format!(
                "lifecycle: {} app(s) failed (degraded): {}",
                lifecycle_errors.len(),
                lifecycle_errors.join("; ")
            )];
            if rollback_incomplete {
                parts.push(
                    "rollback incomplete: new generation may still be running; candidate unit links/root retained and production restore/daemon-reload deferred until confirmed stop (next converge detects and recovers)"
                        .to_string(),
                );
            } else {
                // Marker-absent liveness check: the marker write itself may
                // have failed while the new generation is still running, so
                // marker absence alone must not trigger the restore (its
                // link cleanup would delete running units' definitions).
                // Fail-closed: confirmed-active, unknown liveness, and an
                // unreadable link directory ALL defer exactly like the
                // marked path; only a fully enumerated, all-inactive set
                // restores. Next converge recovers.
                let live =
                    candidate_link_liveness(&paths.systemctl, &paths.run_dir, &candidate_root);
                let mut unproven = live.active.clone();
                unproven.extend(live.unknown.iter().cloned());
                unproven.sort();
                if !live.dir_readable {
                    parts.push(
                        "rollback incomplete (marker unwritten): candidate link directory unreadable, nothing proven stopped; candidate unit links/root retained and production restore/daemon-reload deferred (next converge detects and recovers)"
                            .to_string(),
                    );
                } else if unproven.is_empty() {
                    if let Err(e) = restore_production_runtime(paths, &candidate_root, receipt) {
                        parts.push(format!("rollback runtime restore failed: {e}"));
                    }
                } else {
                    parts.push(format!(
                        "rollback incomplete (marker unwritten): {} still running or unproven; candidate unit links/root retained and production restore/daemon-reload deferred until confirmed stop (next converge detects and recovers)",
                        unproven.join(", ")
                    ));
                }
            }
            return Err(parts.join("; "));
        }
    } else {
        for name in apps_start_long {
            run_cmd(
                &[
                    &paths.systemctl,
                    "restart",
                    &format!("dxp4800-app-{name}.service"),
                ],
                &format!("start {name}"),
                None,
            )?;
        }
    }
    crate::lifecycle::flip_current_link(&paths.system_persist, new_gen_dir)
        .map_err(|e| format!("current flip failed after entry probes: {e}"))?;
    crate::lifecycle::advance_last_good(&paths.system_persist, new_gen_dir)
        .map_err(|e| format!("last-good advance failed after successful convergence: {e}"))?;
    // Blue/green succeeded and current/last-good point at the new
    // generation: drop the transition marker, materialize production /run
    // from the new generation and link/prune production units (old stale
    // quadlets disappear from systemd) only now, after probes/drain.
    drop(transition_marker);
    promote_production_runtime(paths, &candidate_root, gen_script, gen_changed, receipt)?;
    // Timezone canonical is the generation.
    let tz_link_ok = || -> bool {
        let Ok(actual) = std::fs::read_link(tz_etc_link) else {
            return false;
        };
        if actual.to_string_lossy() != want_link {
            return false;
        }
        let (Ok(current), Ok(want)) = (std::fs::read(tz_etc_link), std::fs::read(want_target))
        else {
            return false;
        };
        current == want
    };
    let mut tz_rebound = false;
    if changed.iter().any(|p| p == "timezone") || !tz_link_ok() {
        if !Path::new(&want_target).is_file() {
            return Err(format!(
                "system.timezone: unknown zone {want_tz} ({want_target} absent on this host)"
            ));
        }
        let slot_mount = if hook { None } else { tz_slot_topmount() };
        let root_fs_n = tz_root_fs();
        if slot_mount.is_none() && !hook && root_fs_n != "other" {
            return Err(format!(
                "{} (flag state unknown); refusing a possibly-writable success receipt",
                if root_fs_n == "btrfs" {
                    "btrfs root but booted slot not detectable"
                } else {
                    "root filesystem undetectable (findmnt + /proc/mounts failed)"
                }
            ));
        }
        if !hook {
            tz_rezone_pending_write(paths, want_tz).map_err(|e| {
                format!("pending timer re-zone record unwritable before TZ repair: {e}")
            })?;
            note(receipt, "pending timer re-zone recorded before TZ repair");
        }
        if let Some((dev, slot)) = slot_mount {
            match tz_rewrite_via_topmount(
                &dev,
                &slot,
                want_link,
                &PathBuf::from(&want_target),
                want_tz,
                tz_etc_link,
                hook,
            ) {
                Ok(detail) => {
                    note(
                        receipt,
                        &format!(
                            "effective timezone fixed via topmount (no / remount): {want_tz} ({detail})"
                        ),
                    );
                    tz_rebound = true;
                }
                Err(detail) => {
                    return Err(format!(
                        "effective timezone fix failed: {detail} (want {want_tz})"
                    ));
                }
            }
        } else {
            let (ok, dnote, rbound) = tz_direct_rewrite(
                tz_etc_link,
                want_link,
                Path::new(&want_target),
                want_tz,
                hook,
                "",
            );
            if !ok {
                return Err(format!(
                    "effective timezone fix failed: {dnote} (want {want_tz})"
                ));
            }
            note(receipt, &dnote);
            tz_rebound = rbound;
        }
    } else {
        let hook_n = hook;
        let slot_mount_n = tz_slot_topmount();
        if let Some((dev, slot)) = slot_mount_n {
            match tz_ensure_slot_ro(&dev, &slot) {
                (true, detail) => {
                    if detail.contains("re-asserted") {
                        note(receipt, &format!("slot ro flag {detail}"));
                    }
                }
                (false, detail) => return Err(format!("slot ro flag check failed: {detail}")),
            }
        } else if !hook_n && tz_root_fs() != "other" {
            return Err("btrfs root but booted slot not detectable (flag state unknown); refusing a possibly-writable success receipt".to_string());
        }
        if !hook_n {
            tz_quiet_display_verify_with_timers(
                paths,
                receipt,
                want_tz,
                false,
                Some(want_enabled.iter().cloned().collect()),
                Some(&decl_timers),
            )
            .map_err(|e| format!("stale zone display on normal path: {e}"))?;
            if tz_rezone_pending(paths) {
                tz_nudge_consumers_with_timers(
                    paths,
                    receipt,
                    want_tz,
                    false,
                    Some(want_enabled.iter().cloned().collect()),
                    Some(&decl_timers),
                )
                .map_err(|e| format!("pending timer re-zone on normal path: {e}"))?;
                note(receipt, "pending timer re-zone completed on normal path");
            }
        }
    }
    if tz_rebound {
        let want_set: BTreeSet<String> = want_enabled.iter().cloned().collect();
        tz_nudge_consumers_with_timers(
            paths,
            receipt,
            want_tz,
            hook,
            Some(want_set),
            Some(&decl_timers),
        )?;
    }
    // Changed timers take effect without a reboot: start the ones not active.
    let mut timer_units: Vec<String> = Vec::new();
    for path in changed {
        if path.starts_with("timers/")
            && path.ends_with(".timer")
            && let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
        {
            timer_units.push(base.to_string());
        }
    }
    if changed.is_empty() {
        timer_units.extend(decl_timers.iter().cloned());
    }
    timer_units.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
    let mut seen = std::collections::HashSet::new();
    timer_units.retain(|u| seen.insert(u.clone()));
    timer_units.sort();
    for unit in &timer_units {
        let en = std::process::Command::new(&paths.systemctl)
            .args(["is-enabled", "--quiet", unit])
            .output()
            .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
        if en.status.code() == Some(1) {
            let en_txt = std::process::Command::new(&paths.systemctl)
                .args(["is-enabled", unit])
                .output()
                .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&en_txt.stdout),
                String::from_utf8_lossy(&en_txt.stderr)
            );
            if text.contains("masked") {
                return Err(format!("timer {unit} is masked (would never fire)"));
            }
        }
        let probe = std::process::Command::new(&paths.systemctl)
            .args(["is-active", "--quiet", unit])
            .output()
            .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
        if !probe.status.success() {
            run_cmd(
                &[&paths.systemctl, "start", unit],
                &format!("start {unit}"),
                None,
            )?;
            note(receipt, &format!("timer started: {unit}"));
        }
    }
    // Boot-want services start on this boot (no reboot needed).
    for path in changed {
        if path.starts_with("services/")
            && path.ends_with(".boot-want")
            && let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
        {
            let unit = format!("{}.service", base.trim_end_matches(".boot-want"));
            let probe = std::process::Command::new(&paths.systemctl)
                .args(["is-active", "--quiet", &unit])
                .output();
            let inactive = match probe {
                Ok(o) => !o.status.success(),
                Err(_) => true,
            };
            if inactive {
                let _ = run_cmd(
                    &[&paths.systemctl, "start", "--no-block", &unit],
                    &format!("start {unit}"),
                    None,
                );
            }
        }
    }
    Ok(())
}

pub(super) fn heal_slot_flag(mp: &Path, slot: &str) -> bool {
    let heal = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "true",
        ])
        .output();
    let Ok(heal) = heal else { return false };
    if !heal.status.success() {
        return false;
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
    matches!(get, Ok(g) if g.status.success() && String::from_utf8_lossy(&g.stdout).trim() == "ro=true")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn test_paths(root: &std::path::Path) -> Paths {
        for d in ["system", "state", "run", "user"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        Paths {
            user_persist: root.join("user"),
            system_persist: root.join("system"),
            state_dir: root.join("state"),
            run_dir: root.join("run"),
            version_file: root.join("dxp4800-version"),
            update_sh: String::new(),
            podman: String::new(),
            systemctl: String::new(),
            timedatectl: String::new(),
            early_config: String::new(),
            site_generator: String::new(),
            release_base: String::new(),
            running_override: None,
            notify_override: None,
            no_reboot: true,
            notify_send: String::new(),
        }
    }

    fn euid() -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        // Unique probe per call: parallel tests share the process id,
        // and a shared probe name lets one test's cleanup win the
        // write/stat race, pushing the other onto the unwrap_or(0)
        // fallback (spurious uid 0, chown failure).
        let probe = std::env::temp_dir().join(format!(
            "dxp4800-euid-probe-{}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            std::thread::current().id()
        ));
        std::fs::write(&probe, b"x").unwrap();
        let uid = std::fs::metadata(&probe).map(|m| m.uid()).unwrap_or(0);
        let _ = std::fs::remove_file(&probe);
        uid
    }

    fn files_with_secret(uid: u32, secret_body: &[u8]) -> crate::generate::GenFiles {
        let mut files: crate::generate::GenFiles = BTreeMap::new();
        files.insert("secrets/svc.env".to_string(), (secret_body.to_vec(), 0o600));
        files.insert(
            "quadlets/dxp4800-net.network".to_string(),
            (b"[Network]\nDisableDNS=true\n".to_vec(), 0o644),
        );
        files.insert(
            crate::generate::SECRET_OWNERS_FILE.to_string(),
            (
                format!("{{\"secrets/svc.env\": {uid}}}").into_bytes(),
                0o644,
            ),
        );
        files
    }

    fn meta_for(files: &crate::generate::GenFiles) -> serde_json::Map<String, Value> {
        let mut meta = serde_json::Map::new();
        meta.insert("yaml_sha".to_string(), Value::String("a".repeat(64)));
        meta.insert(
            "fingerprint".to_string(),
            Value::String(crate::generate::generation_fingerprint(files)),
        );
        meta
    }

    #[test]
    fn generation_reuse_repairs_vanished_secret_from_fresh_render() {
        // Alpha.16.8 指摘2: a generation that lost a secrets file after a
        // degraded converge self-recovers — the fresh render (sops
        // envelope decrypted this run; the equal fingerprint proves the
        // bytes are the addressed content) re-stages it instead of
        // refusing the swap forever. Fails on the pre-fix code with
        // "expected secrets file ... missing".
        let root = std::env::temp_dir().join(format!(
            "dxp4800-gen-repair-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let paths = test_paths(&root);
        let uid = euid();
        let files = files_with_secret(uid, b"REPAIR_KEY=repaired-1\n");
        let meta = meta_for(&files);
        let mut repairs = Vec::new();
        let gendir = write_generation(&paths, &files, &meta, &mut repairs)
            .expect("first write must succeed");
        assert!(repairs.is_empty());
        assert!(gendir.join("secrets/svc.env").is_file());
        // The field state: the file vanished after the degraded converge.
        std::fs::remove_file(gendir.join("secrets/svc.env")).unwrap();
        let mut repairs2 = Vec::new();
        let gendir2 = write_generation(&paths, &files, &meta, &mut repairs2)
            .expect("reuse must self-recover by re-staging the secret");
        assert_eq!(gendir2, gendir);
        assert_eq!(
            std::fs::read(gendir.join("secrets/svc.env")).unwrap(),
            b"REPAIR_KEY=repaired-1\n"
        );
        assert!(
            repairs2.iter().any(|r| r.contains("re-staged")),
            "repair must be reported: {repairs2:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let m = std::fs::metadata(gendir.join("secrets/svc.env")).unwrap();
            assert_eq!(m.uid(), uid, "re-staged secret keeps the service uid");
            assert_eq!(m.mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn generation_reuse_missing_envelope_secret_still_fails_loud() {
        // Alpha.16.8 指摘2 negative, hardened in alpha.16.9: a secret the
        // fresh render does not carry either (envelope itself unavailable;
        // owners/file skew) still fails loud, and the old generation dir
        // is untouched. Since alpha.16.9 the owners/render skew is caught
        // by the staging gate BEFORE any generation bytes are written
        // (never carried into the swap/reuse path), so this shape now
        // fails at staging with the skew named.
        let root = std::env::temp_dir().join(format!(
            "dxp4800-gen-noenv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let paths = test_paths(&root);
        let uid = euid();
        // Files whose owners list a secret the render did not stage.
        let mut files: crate::generate::GenFiles = BTreeMap::new();
        files.insert(
            crate::generate::SECRET_OWNERS_FILE.to_string(),
            (
                format!("{{\"secrets/gone.env\": {uid}}}").into_bytes(),
                0o644,
            ),
        );
        let meta = meta_for(&files);
        // Pre-create the addressed generation dir WITHOUT the secret.
        let fp = crate::generate::generation_fingerprint(&files);
        let gen_name = format!("gen-{}-{}", &"a".repeat(64)[..12], &fp[..12]);
        let gen_dir = paths.system_persist.join(&gen_name);
        std::fs::create_dir_all(gen_dir.join("secrets")).unwrap();
        std::fs::write(
            gen_dir.join("generation.json"),
            dxp4800_core::json_sorted_string(&Value::Object(meta.clone())),
        )
        .unwrap();
        let before: Vec<String> = std::fs::read_dir(&gen_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let mut repairs = Vec::new();
        let err = write_generation(&paths, &files, &meta, &mut repairs)
            .expect_err("missing-from-render secret must fail loud");
        assert!(
            err.contains("secret owner without staged secret secrets/gone.env"),
            "{err}"
        );
        assert!(repairs.is_empty());
        assert!(
            !gen_dir.join("secrets/gone.env").is_file(),
            "failed swap must not fabricate the secret"
        );
        let after: Vec<String> = std::fs::read_dir(&gen_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(before, after, "old generation must be untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adopt_healed_render_propagates_preserve_notes_to_receipt() {
        // NAS-44: the heal path must propagate per-secret preserve notes
        // exactly like the normal path. The re-render heals nothing for
        // svc (still blocked); its fresh secret bytes are stripped by the
        // preserve and the old generation cannot restore them, so the
        // receipt must carry the per-secret reason. Pre-fix this cell
        // fails: the notes are dropped and the receipt stays silent.
        let root = std::env::temp_dir().join(format!(
            "dxp4800-heal-notes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut paths = test_paths(&root);
        // No old generation: nothing can restore the stripped secret
        // (the field state). /bin/true stands in for early-config replay
        // (args ignored, exit 0) so no fixture env is needed.
        paths.early_config = "/bin/true".to_string();
        let mut new_files: crate::generate::GenFiles = BTreeMap::new();
        new_files.insert(
            "apps-manifest.json".to_string(),
            (
                dxp4800_core::json_sorted_string(&serde_json::json!({
                    "svc": ["quadlets/dxp4800-app-svc-inst.container", "secrets/svc.env"],
                }))
                .into_bytes(),
                0o644,
            ),
        );
        new_files.insert(
            "quadlets/dxp4800-app-svc-inst.container".to_string(),
            (b"ContainerName=dxp4800-app-svc-inst\n".to_vec(), 0o644),
        );
        new_files.insert(
            "secrets/svc.env".to_string(),
            (b"SVC_KEY=s3cr3t\n".to_vec(), 0o600),
        );
        new_files.insert(
            crate::generate::SECRET_OWNERS_FILE.to_string(),
            (b"{\"secrets/svc.env\": 1732}".to_vec(), 0o644),
        );
        let data = serde_json::json!({
            "system": {"network": {"interfaces": {
                "enp6s0": {"address": "203.0.113.12/24"},
            }}},
        });
        let mut receipt = serde_json::Map::new();
        receipt.insert("notes".to_string(), Value::Array(vec![]));
        let mut meta = meta_for(&new_files);
        let mut files: crate::generate::GenFiles = BTreeMap::new();
        let mut fingerprint = String::new();
        let mut changed: Vec<String> = Vec::new();
        let mut gen_dir = PathBuf::new();
        let mut degraded_errors = vec!["app svc: stale blocked error".to_string()];
        let mut fail_candidate_root: Option<PathBuf> = None;
        let mut production_guard: Option<CandidateProductionGuard> = None;
        let mut new_failed = BTreeSet::new();
        new_failed.insert("svc".to_string());
        let mut new_blocked = BTreeSet::new();
        new_blocked.insert("svc".to_string());
        let mut healed_contract = BTreeSet::new();
        healed_contract.insert("svc".to_string());
        let adopted = adopt_healed_render(
            &paths,
            &data,
            &mut receipt,
            &mut meta,
            &mut files,
            new_files,
            &["app svc: fresh blocked error".to_string()],
            new_failed,
            new_blocked,
            &healed_contract,
            vec!["svc".to_string()],
            "test-heal",
            &mut fingerprint,
            &mut changed,
            &mut gen_dir,
            None,
            &mut degraded_errors,
            None,
            &mut fail_candidate_root,
            &mut production_guard,
        )
        .expect("heal adopt must succeed");
        assert_eq!(
            adopted.failed,
            BTreeSet::from(["svc".to_string()]),
            "still-failing set must survive the heal"
        );
        assert_eq!(
            degraded_errors,
            vec!["app svc: fresh blocked error".to_string()],
            "healed-contract errors must be replaced by the re-render report"
        );
        let notes = receipt
            .get("notes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            notes.iter().any(|n| {
                let s = n.as_str().unwrap_or("");
                s.contains("secrets/svc.env") && s.contains("svc") && s.contains("blocked")
            }),
            "receipt must carry the per-secret preserve reason: {notes:?}"
        );
        assert!(gen_dir.is_dir(), "healed generation must be written");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn staging_gate_rejects_owner_without_secret_before_any_write() {
        // Alpha.16.9 指摘1 negative: an owners/render skew must fail
        // loud at staging, BEFORE any generation bytes hit the disk —
        // never baked silently for the next same-fingerprint converge
        // to trip over at the reuse gate. Pre-fix this cell fails: the
        // fresh write succeeds and the skewed generation lands on disk.
        let root = std::env::temp_dir().join(format!(
            "dxp4800-gen-stagegate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let paths = test_paths(&root);
        let uid = euid();
        // Healthy service secret plus one skewed entry (owner, no bytes).
        let mut files = files_with_secret(uid, b"SVC_KEY=repair-gate-1\n");
        files.insert(
            crate::generate::SECRET_OWNERS_FILE.to_string(),
            (
                format!("{{\"secrets/svc.env\": {uid}, \"secrets/ghost.env\": {uid}}}")
                    .into_bytes(),
                0o644,
            ),
        );
        let meta = meta_for(&files);
        let mut repairs = Vec::new();
        let err = write_generation(&paths, &files, &meta, &mut repairs)
            .expect_err("owner without staged secret must fail loud at staging");
        assert!(
            err.contains("secret owner without staged secret secrets/ghost.env"),
            "{err}"
        );
        assert!(repairs.is_empty());
        let staged: Vec<String> = std::fs::read_dir(&paths.system_persist)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            staged.is_empty(),
            "skewed generation must not be written at all: {staged:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
