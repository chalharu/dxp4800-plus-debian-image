//! Transition-candidate staging, restore and promotion (split from converge::base).

use super::*;

pub(crate) fn stopped_units_for_names(
    old_gen: Option<&Path>,
    names: &[String],
) -> Vec<(String, String)> {
    use std::collections::BTreeSet;
    let mut out: BTreeSet<(String, String)> = BTreeSet::new();
    if let Some(gen_dir_old) = old_gen
        && let Ok(rd) = std::fs::read_dir(gen_dir_old.join("quadlets"))
    {
        for ent in rd.flatten() {
            let Some(fname) = ent.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(stem) = fname
                .strip_prefix("dxp4800-app-")
                .and_then(|s| s.strip_suffix(".container"))
            else {
                continue;
            };
            let matched = names
                .iter()
                .filter(|n| {
                    stem == n.as_str()
                        || stem
                            .strip_prefix(n.as_str())
                            .is_some_and(|rest| rest.starts_with('-'))
                })
                .max_by_key(|n| n.len());
            if let Some(name) = matched {
                out.insert((name.clone(), format!("dxp4800-app-{stem}.service")));
            }
        }
    }
    for name in names {
        if !out.iter().any(|(n, _)| n == name) {
            out.insert((name.clone(), format!("dxp4800-app-{name}.service")));
        }
    }
    out.into_iter().collect()
}

pub(crate) fn proc_starttime(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .unwrap_or("")
        .to_string()
}

/// Candidate runtime root: transition staging lives here (never in the
/// production /run/dxp4800, /run/systemd or /run/containers/systemd files
/// until probes pass). Mirrors RUN layout under `dxp4800/...`.
pub(crate) fn candidate_runtime_root(paths: &Paths, new_gen: &Path) -> PathBuf {
    let name = new_gen
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("gen");
    paths.run_dir.join("dxp4800").join("candidate").join(name)
}

fn rewrite_candidate_quadlet(text: &str, cand: &Path) -> String {
    let cand_dxp = cand.join("dxp4800");
    let cand_prefix = cand_dxp.to_string_lossy();
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        if let Some(rest) = body.strip_prefix("EnvironmentFile=/run/dxp4800/") {
            out.push_str("EnvironmentFile=");
            out.push_str(&cand_prefix);
            out.push('/');
            out.push_str(rest);
            out.push_str(nl);
            continue;
        }
        if let Some(rest) = body.strip_prefix("Volume=")
            && let Some((host, tail)) = rest.split_once(':')
            && let Some(rel) = host.strip_prefix("/run/dxp4800/")
        {
            out.push_str("Volume=");
            out.push_str(&cand_prefix);
            out.push('/');
            out.push_str(rel);
            out.push(':');
            out.push_str(tail);
            out.push_str(nl);
            continue;
        }
        out.push_str(line);
    }
    out
}

pub(crate) fn prepare_transition_candidate(
    paths: &Paths,
    new_gen: &Path,
) -> Result<PathBuf, String> {
    let cand = candidate_runtime_root(paths, new_gen);
    // Keep the stage-only runtime files materialized by phase_zero; only
    // refresh the candidate quadlet directory here.
    let quad_dir = cand.join("quadlets");
    let _ = std::fs::remove_dir_all(&quad_dir);
    std::fs::create_dir_all(&quad_dir)
        .map_err(|e| format!("candidate runtime stage {} failed: {e}", quad_dir.display()))?;
    let src_dir = new_gen.join("quadlets");
    let rd = match std::fs::read_dir(&src_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cand),
        Err(e) => {
            return Err(format!(
                "new generation quadlets {} unreadable: {e}",
                src_dir.display()
            ));
        }
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".container") {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("candidate quadlet {} unreadable: {e}", path.display()))?;
            let rewritten = rewrite_candidate_quadlet(&text, &cand);
            std::fs::write(quad_dir.join(name), rewritten.as_bytes())
                .map_err(|e| format!("candidate quadlet stage {name} failed: {e}"))?;
        } else if name.ends_with(".pod") {
            // NAS-62 SNI proxy pod: the .pod DEFINES the pod unit that
            // members join via `Pod=<pod>.pod`. Dropping it here stages
            // the members without their pod, so the later daemon-reload
            // never materializes the pod unit and `systemctl start
            // dxp4800-sni-proxy-*.service` fails with Unit not found
            // while the .container links look staged (alpha.16.16).
            // Stage verbatim (no Volume=/EnvironmentFile= rewrite: the
            // pod carries only Network=).
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("candidate quadlet {} unreadable: {e}", path.display()))?;
            std::fs::write(quad_dir.join(name), bytes)
                .map_err(|e| format!("candidate quadlet stage {name} failed: {e}"))?;
        } else if name.ends_with(".network") {
            // On an existing deployment the production network definition
            // is already authoritative; never repoint it before probes. A
            // first deployment stages the initial network so podman can
            // create dxp4800-net for the candidate.
            let prod = paths.run_dir.join("containers/systemd").join(name);
            if std::fs::symlink_metadata(&prod).is_err() {
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("candidate network {} unreadable: {e}", path.display()))?;
                std::fs::write(quad_dir.join(name), bytes)
                    .map_err(|e| format!("candidate network stage {name} failed: {e}"))?;
            }
        }
    }
    Ok(cand)
}

pub(crate) fn cleanup_candidate_links(paths: &Paths, cand: &Path) {
    let dir = paths.run_dir.join("containers/systemd");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for ent in rd.flatten() {
            let path = ent.path();
            if let Ok(target) = std::fs::read_link(&path)
                && target.starts_with(cand)
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Systemd unit name for a staged candidate quadlet link: podman names
/// the unit generated from `<stem>.pod` as `<stem>-pod.service`, while
/// `<stem>.container` becomes `<stem>.service`. Probing `<stem>.service`
/// for a pod reads a unit that never exists (alpha.16.17 field: staged
/// pod, Unit-not-found readback), so liveness and removal must map
/// through this helper. `None` for non-quadlet links.
pub(crate) fn candidate_link_unit(path: &std::path::Path) -> Option<String> {
    let ext = path.extension().and_then(|e| e.to_str())?;
    let stem = path.file_stem().and_then(|s| s.to_str())?;
    match ext {
        "container" => Some(format!("{stem}.service")),
        "pod" => Some(format!("{stem}-pod.service")),
        _ => None,
    }
}

/// Liveness of every candidate link, split so the failure path can tell
/// "confirmed inactive" (safe to remove) from "unknown" (retain,
/// fail-closed). An unreadable link directory also fails closed: with no
/// enumeration there is no proof any unit stopped.
pub(crate) struct CandidateLinkLiveness {
    pub active: Vec<String>,
    pub unknown: Vec<String>,
    pub dir_readable: bool,
}

pub(crate) fn candidate_link_liveness(
    systemctl: &str,
    run_dir: &Path,
    cand: &Path,
) -> CandidateLinkLiveness {
    use crate::lifecycle::UnitLiveness;
    let mut out = CandidateLinkLiveness {
        active: Vec::new(),
        unknown: Vec::new(),
        dir_readable: true,
    };
    let dir = run_dir.join("containers/systemd");
    // A missing link directory means no candidate links exist (this run
    // creates them there), so there is nothing to retain. Any other
    // enumeration failure fails closed: links may exist but be
    // unprovable, which must never read as "confirmed inactive".
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(_) => {
            out.dir_readable = false;
            return out;
        }
    };
    for ent in rd.flatten() {
        let path = ent.path();
        // Candidate units are .container AND .pod quadlets (the SNI
        // proxy pod is a .pod unit; ignoring it reads a running pod as
        // "nothing to retain").
        if let Ok(target) = std::fs::read_link(&path)
            && target.starts_with(cand)
            && let Some(unit) = candidate_link_unit(&path)
        {
            match crate::lifecycle::unit_liveness(systemctl, &unit) {
                UnitLiveness::Active => {
                    if !out.active.contains(&unit) {
                        out.active.push(unit);
                    }
                }
                UnitLiveness::Unknown => {
                    if !out.unknown.contains(&unit) {
                        out.unknown.push(unit);
                    }
                }
                UnitLiveness::Inactive => {}
            }
        }
    }
    out.active.sort();
    out.unknown.sort();
    out
}

/// Failure-path candidate link removal: never delete the definition of a
/// still-running unit (a failed rollback-marker write must not revive the
/// "deleted running unit" cell), and never delete on unknown liveness: a
/// failed probe or an unreadable link directory is NOT "inactive"
/// (fail-closed toward retention, loud + degraded). Removes only
/// confirmed-inactive units' links and returns the retained units plus
/// the unknown/dir state so the caller degrades loudly and retains the
/// candidate root while anything is unproven, for next-converge recovery.
pub(crate) struct InactiveRemoval {
    pub retained: Vec<String>,
    pub unknown: Vec<String>,
    pub dir_readable: bool,
}

pub(crate) fn remove_inactive_candidate_links(paths: &Paths, cand: &Path) -> InactiveRemoval {
    let live = candidate_link_liveness(&paths.systemctl, &paths.run_dir, cand);
    let dir = paths.run_dir.join("containers/systemd");
    if live.dir_readable
        && let Ok(rd) = std::fs::read_dir(&dir)
    {
        for ent in rd.flatten() {
            let path = ent.path();
            if let Ok(target) = std::fs::read_link(&path)
                && target.starts_with(cand)
                && let Some(unit) = candidate_link_unit(&path)
                && !live.active.contains(&unit)
                && !live.unknown.contains(&unit)
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    InactiveRemoval {
        retained: live.active,
        unknown: live.unknown,
        dir_readable: live.dir_readable,
    }
}

pub(crate) fn gen_script_executable(gen_script: &str) -> bool {
    Path::new(gen_script).is_file()
        && std::process::Command::new("test")
            .arg("-x")
            .arg(gen_script)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

pub(crate) fn run_restore_early_config(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
) -> Result<(), String> {
    let out = std::process::Command::new(&paths.early_config)
        .arg("--materialize-production")
        .env("DXP4800_GATE_LOG", "/dev/null")
        .output();
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let msg = format!(
                "early-config restore after rollback exited {}: {}",
                o.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string()),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>()
            );
            let _ = receipt;
            Err(msg)
        }
        Err(e) => {
            let msg = format!("early-config restore after rollback failed to spawn: {e}");
            let _ = receipt;
            Err(msg)
        }
    }
}

pub(crate) fn restore_production_runtime(
    paths: &Paths,
    cand: &Path,
    receipt: &mut Map<String, Value>,
) -> Result<(), String> {
    let gen_script = paths.site_generator.as_str();
    let mut errs: Vec<String> = Vec::new();
    cleanup_candidate_links(paths, cand);
    if let Err(e) = run_restore_early_config(paths, receipt) {
        errs.push(e);
    }
    if gen_script_executable(gen_script) {
        if let Err(e) = run_cmd(
            &[gen_script, "/run/systemd/system"],
            "runtime unit restore",
            None,
        ) {
            errs.push(e);
        }
    } else if !allow_env() {
        errs.push(format!(
            "runtime unit restore unavailable ({gen_script} missing or not executable)"
        ));
    } else {
        note(
            receipt,
            &format!(
                "runtime unit restore skipped in fixture (no {gen_script}; production fails loud)"
            ),
        );
    }
    if let Err(e) = run_cmd(
        &[&paths.systemctl, "daemon-reload"],
        "daemon-reload restore",
        None,
    ) {
        errs.push(e);
    }
    cleanup_candidate_links(paths, cand);
    if let Err(e) = std::fs::remove_dir_all(cand)
        && !allow_env()
    {
        errs.push(format!(
            "candidate runtime stage {} cleanup failed: {e}",
            cand.display()
        ));
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

pub(crate) fn promote_production_runtime(
    paths: &Paths,
    cand: &Path,
    gen_script: &str,
    gen_changed: bool,
    receipt: &mut Map<String, Value>,
) -> Result<(), String> {
    // Remove candidate-only symlinks first, then materialize production
    // /run from the new `current` and link/prune production units. A
    // failure here is loud (never a silent green over an inconsistent
    // runtime surface).
    cleanup_candidate_links(paths, cand);
    match std::process::Command::new(&paths.early_config)
        .arg("--materialize-production")
        .env("DXP4800_GATE_LOG", "/dev/null")
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let msg = format!(
                "production early-config promotion exited {}: {}",
                o.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string()),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>()
            );
            if allow_env() {
                note(receipt, &msg);
            } else {
                return Err(msg);
            }
        }
        Err(e) => {
            let msg = format!("production early-config promotion failed to spawn: {e}");
            if allow_env() {
                note(receipt, &msg);
            } else {
                return Err(msg);
            }
        }
    }
    if gen_script_executable(gen_script) {
        run_cmd(
            &[gen_script, "/run/systemd/system"],
            "runtime unit promote",
            None,
        )?;
    } else if gen_changed && !allow_env() {
        return Err(format!(
            "runtime unit promote unavailable ({gen_script} missing or not executable)"
        ));
    } else if gen_changed {
        note(
            receipt,
            &format!(
                "runtime unit promote skipped in fixture (no {gen_script}; production fails loud)"
            ),
        );
    }
    if gen_changed {
        run_cmd(
            &[&paths.systemctl, "daemon-reload"],
            "daemon-reload after blue/green commit",
            None,
        )?;
    }
    cleanup_candidate_links(paths, cand);
    let _ = std::fs::remove_dir_all(cand);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths(run_dir: &Path) -> Paths {
        Paths {
            user_persist: run_dir.join("user"),
            system_persist: run_dir.join("system"),
            state_dir: run_dir.join("state"),
            run_dir: run_dir.to_path_buf(),
            version_file: run_dir.join("version"),
            update_sh: String::new(),
            podman: String::new(),
            systemctl: String::new(),
            timedatectl: String::new(),
            early_config: String::new(),
            site_generator: String::new(),
            release_base: String::new(),
            running_override: None,
            notify_override: None,
            no_reboot: false,
            notify_send: String::new(),
        }
    }

    #[test]
    fn candidate_link_unit_names_pod_service_with_infix() {
        // Fail-before (alpha.16.17 field): the pod link probed as
        // `<stem>.service` reads Unit not found even with the pod
        // staged, because podman names it `<stem>-pod.service`
        // (proven with `quadlet -dryrun` on the real render).
        assert_eq!(
            candidate_link_unit(std::path::Path::new("dxp4800-sni-proxy-abcd1234.pod")),
            Some("dxp4800-sni-proxy-abcd1234-pod.service".to_string())
        );
        assert_eq!(
            candidate_link_unit(std::path::Path::new(
                "dxp4800-sni-proxy-abcd1234-haproxy.container"
            )),
            Some("dxp4800-sni-proxy-abcd1234-haproxy.service".to_string())
        );
        assert_eq!(
            candidate_link_unit(std::path::Path::new("dxp4800-net.network")),
            None
        );
    }

    #[test]
    fn candidate_stages_pod_quadlet_beside_members() {
        // Fail-before (alpha.16.16): only .container staged, so the pod
        // unit never materialized and `systemctl start
        // dxp4800-sni-proxy-*.service` failed with Unit not found while
        // the member links looked staged.
        let root = std::env::temp_dir().join(format!("dxp4800-cand-pod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let new_gen = root.join("gen");
        std::fs::create_dir_all(new_gen.join("quadlets")).unwrap();
        std::fs::write(
            new_gen.join("quadlets/dxp4800-sni-proxy-abcd1234.pod"),
            b"# pod\n[Pod]\nNetwork=dxp4800-net.network:ip=10.89.9.43\n",
        )
        .unwrap();
        std::fs::write(
            new_gen.join("quadlets/dxp4800-sni-proxy-abcd1234-haproxy.container"),
            b"# member\n[Container]\nImage=test\n",
        )
        .unwrap();
        let run_dir = root.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let paths = test_paths(&run_dir);
        let cand =
            prepare_transition_candidate(&paths, &new_gen).expect("candidate staging must succeed");
        assert!(
            cand.join("quadlets/dxp4800-sni-proxy-abcd1234.pod")
                .is_file(),
            "the .pod defines the pod unit converge starts; dropping it reproduces Unit not found"
        );
        assert!(
            cand.join("quadlets/dxp4800-sni-proxy-abcd1234-haproxy.container")
                .is_file(),
            "members still stage beside the pod"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
