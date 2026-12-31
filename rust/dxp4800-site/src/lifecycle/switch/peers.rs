//! CTDB peers file, tombstone markers and generation views (split from switch).

use super::*;

/// Load the old generation's persisted contract + merged params so rollback
/// probes execute the OLD probe command, never the new contract's script.
pub(crate) fn load_old_app_plan(old_gen: Option<&Path>, app: &str) -> Result<AppPlan, String> {
    let old_dir = old_gen.ok_or_else(|| {
        format!(
            "rollback old generation app {app}: no old generation dir for persisted old contract"
        )
    })?;
    let path = old_dir.join("contracts").join(format!("{app}.json"));
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "rollback old generation app {app}: persisted old contract {} unreadable: {e}",
            path.display()
        )
    })?;
    let v: Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "rollback old generation app {app}: persisted old contract {} corrupt: {e}",
            path.display()
        )
    })?;
    let contract = v.get("contract").cloned().ok_or_else(|| {
        format!("rollback old generation app {app}: persisted contract lacks contract")
    })?;
    let mut params: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(m) = v.get("params").and_then(Value::as_object) {
        for (k, val) in m {
            params.insert(k.clone(), val.clone());
        }
    }
    let deps = contract
        .get("data_dependencies")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let required_datasets = contract
        .get("required_datasets")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let drain = crate::entry::resolve_drain_policy(app, &contract, None).unwrap_or_default();
    Ok(AppPlan {
        name: app.to_string(),
        service: contract.get("model").and_then(Value::as_str) == Some("service"),
        container: String::new(),
        unit: String::new(),
        instance_id: String::new(),
        deps,
        required_datasets,
        drain,
        params,
        contract,
    })
}

/// Merge the desired active peer IPs into an existing peers file body
/// without deleting or reordering lines: existing order (including `# ip`
/// tombstones) is preserved, actives that left the set become `# ip`
/// comments, and new actives are appended at the end. Tombstones are never
/// garbage-collected: deleting a line would renumber every later PNN and
/// desynchronize the survivor/newcomer views on the next switch (the
/// newcomer derives its PNNs from this file while the survivor keeps its
/// acknowledged `/etc/ctdb/nodes` order).
fn merge_ctdb_peers(prev_body: &str, active: &[String]) -> String {
    let mut actives: Vec<&str> = Vec::new();
    for ip in active {
        let ip = ip.trim();
        if !ip.is_empty() && !actives.contains(&ip) {
            actives.push(ip);
        }
    }
    // Canonical IPs in first-seen order (tombstone `# ip` lines keep
    // their position so later PNNs never shift).
    let mut ordered: Vec<String> = Vec::new();
    for raw in prev_body.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let canon = match trimmed.strip_prefix('#') {
            Some(rest) => rest.trim(),
            None => trimmed,
        };
        if canon.is_empty() || ordered.iter().any(|c| c == canon) {
            continue;
        }
        ordered.push(canon.to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for canon in &ordered {
        if actives.contains(&canon.as_str()) {
            out.push(canon.clone());
        } else {
            out.push(format!("# {canon}"));
        }
    }
    for ip in &actives {
        if !ordered.iter().any(|c| c == *ip) {
            out.push(ip.to_string());
        }
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

/// Write the shared live-peer list for a CTDB app before/after a
/// blue/green switch. Both generations mount the same state host path, so
/// the old generation's peer watcher reloadnodes and the new generation's
/// startup see the exact two-generation node set. After the old unit stops
/// the survivors stay active and the stopped peers become `# ip`
/// tombstones instead of being deleted (see [`merge_ctdb_peers`]).
pub(crate) fn write_ctdb_peers_file(plan: &AppPlan, ips: &[String]) -> Result<(), String> {
    if plan
        .contract
        .pointer("/entry/switch")
        .and_then(Value::as_str)
        != Some("ctdb")
    {
        return Ok(());
    }
    let Some(Value::String(state)) = plan.params.get("state_host_path") else {
        return Err(format!(
            "app {}: CTDB peer file requires state_host_path param",
            plan.name
        ));
    };
    let dir = Path::new(state).join("ctdb");
    std::fs::create_dir_all(&dir).map_err(|e| {
        format!(
            "app {}: cannot create CTDB state dir {}: {e}",
            plan.name,
            dir.display()
        )
    })?;
    // Append-only merge (never overwrite): caller order supplies the
    // active set (old generation first, new appended) while existing
    // lines — including `# ip` tombstones — keep their positions so CTDB
    // PNN (line index) stays stable for both generations across the
    // overlap window and every later switch.
    // Event-channel contract with the in-container peers watcher
    // (the file-share member entrypoint's watch_ctdb_peers): every
    // running generation
    // owns `peers.fifo.<gen-id>` in this directory and holds it open
    // while blocking on reads; after the rename below, the producer
    // notifies every present FIFO so each generation reloads exactly
    // on change. No polling anywhere: the open is read-write (never
    // blocks) and the byte is smaller than PIPE_BUF (atomic). Bytes
    // are delivered only to a holding reader — a generation with no
    // watcher has no stale state to miss, since newcomers always
    // reconcile the file at startup.
    let target = dir.join("peers");
    // A first switch legitimately has no peers file yet (NotFound reads
    // as empty). Any other read failure is loud: merging over a silently
    // emptied file would drop every tombstone and renumber all PNNs.
    let prev = match std::fs::read_to_string(&target) {
        Ok(body) => body,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(format!(
                "app {}: read CTDB peers {} failed, refusing to merge over an unreadable file (tombstones must survive): {e}",
                plan.name,
                target.display()
            ));
        }
    };
    let body = merge_ctdb_peers(&prev, ips);
    let tmp = dir.join(format!(".peers.{}", std::process::id()));
    std::fs::write(&tmp, body).map_err(|e| {
        format!(
            "app {}: write CTDB peers {} failed: {e}",
            plan.name,
            tmp.display()
        )
    })?;
    if let Ok(fh) = std::fs::File::open(&tmp) {
        let _ = fh.sync_all();
    }
    std::fs::rename(&tmp, &target).map_err(|e| {
        format!(
            "app {}: rename CTDB peers {} failed: {e}",
            plan.name,
            target.display()
        )
    })?;
    notify_ctdb_peers_watchers(plan, &dir).map_err(|e| {
        format!(
            "app {}: peers file updated but watcher notify failed (a running generation would serve stale nodes): {e}",
            plan.name
        )
    })?;
    Ok(())
}

/// Notify every in-container peers watcher of the rewritten peers
/// file (see above): open each `peers.fifo.*` read-write (never
/// blocks) and write one wake byte. The byte reaches only a watcher
/// currently holding its FIFO open — which is exactly the set that
/// could serve stale nodes. A missing FIFO set is normal (no running
/// generation yet — newcomers reconcile at startup); any other
/// failure is loud and fails the switch: a missed notification leaves
/// a running generation serving a stale node list with no timer to
/// recover it.
pub(crate) fn notify_ctdb_peers_watchers(plan: &AppPlan, dir: &Path) -> Result<usize, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        format!(
            "app {}: cannot list CTDB state dir {} for watcher notify: {e}",
            plan.name,
            dir.display()
        )
    })?;
    let mut notified = 0;
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "app {}: cannot list CTDB state dir entry for watcher notify: {e}",
                plan.name
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("peers.fifo.") {
            continue;
        }
        let fifo = dir.join(&name);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true);
        let mut fh = opts.open(&fifo).map_err(|e| {
            format!(
                "app {}: cannot open peers event FIFO {} for watcher notify: {e}",
                plan.name,
                fifo.display()
            )
        })?;
        use std::io::Write as _;
        fh.write_all(b"1\n").map_err(|e| {
            format!(
                "app {}: cannot notify peers event FIFO {}: {e}",
                plan.name,
                fifo.display()
            )
        })?;
        notified += 1;
    }
    Ok(notified)
}

/// Mark a CTDB blue/green overlap window so the in-container lock-loss
/// fence does not mistake a joining peer for a dead cluster and commit
/// suicide mid-switch (a fenced old generation can never be joined, and
/// the wedge it leaves behind never heals). Every write failure is loud
/// AND fails the switch into the degraded terminal: proceeding with
/// fencing armed mid-switch risks fencing the join itself. The marker carries the switch start time
/// plus the overlapping generations (old + new container IPs, first and
/// last of `peers`): the in-container fence honors it only for those
/// generations, so a leftover marker from a crashed switch cannot suppress
/// an unrelated generation's fence (freshness alone is not enough — the
/// 15-minute bound only caps the stale window). Entries older than 15
/// minutes are ignored so a crashed switch cannot suppress fencing
/// forever. Cleared on every terminal path (prune after old drain/stop,
/// every rollback) via `clear_ctdb_switch_active`.
pub(crate) fn mark_ctdb_switch_active(plan: &AppPlan, peers: &[String]) -> Result<(), String> {
    if plan
        .contract
        .pointer("/entry/switch")
        .and_then(Value::as_str)
        != Some("ctdb")
    {
        return Ok(());
    }
    let Some(Value::String(state)) = plan.params.get("state_host_path") else {
        return Err(format!(
            "app {}: ctdb overlap marker requires state_host_path param",
            plan.name
        ));
    };
    let (Some(old_ip), Some(new_ip)) = (peers.first(), peers.last()) else {
        return Err(format!(
            "app {}: ctdb switch overlap marker NOT set (no overlapping peers; fencing stays armed)",
            plan.name
        ));
    };
    let dir = Path::new(state).join("ctdb");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return Err(format!(
            "app {}: ctdb switch overlap marker NOT set (cannot create {}: {e}; fencing stays armed)",
            plan.name,
            dir.display()
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let target = dir.join("switch_active");
    let tmp = dir.join(format!(".switch_active.{}", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, format!("{now} {old_ip} {new_ip}\n")) {
        return Err(format!(
            "app {}: ctdb switch overlap marker NOT set (write {} failed: {e}; fencing stays armed)",
            plan.name,
            tmp.display()
        ));
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "app {}: ctdb switch overlap marker NOT set (publish {} failed: {e}; fencing stays armed)",
            plan.name,
            target.display()
        ));
    }
    eprintln!(
        "site-converge: ctdb switch overlap marker set for app {} (generations {old_ip}/{new_ip}, fence suppression, 15min bound)",
        plan.name
    );
    Ok(())
}

/// Clear the overlap marker. A failed removal is loud AND fails the
/// caller into the degraded terminal (ninth-review finding 8): the
/// leftover marker keeps suppressing the fence until its bound expires,
/// so silence here would leave fencing suppressed with a success
/// terminal. Absence is fine (nothing to clear).
pub(crate) fn clear_ctdb_switch_active(plan: &AppPlan) -> Result<(), String> {
    if plan
        .contract
        .pointer("/entry/switch")
        .and_then(Value::as_str)
        != Some("ctdb")
    {
        return Ok(());
    }
    let Some(Value::String(state)) = plan.params.get("state_host_path") else {
        return Err(format!(
            "app {}: ctdb overlap marker clear requires state_host_path param",
            plan.name
        ));
    };
    let target = Path::new(state).join("ctdb").join("switch_active");
    match std::fs::remove_file(&target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "app {}: ctdb switch overlap marker NOT cleared (remove {} failed: {e}; suppression lingers until its 15min bound)",
            plan.name,
            target.display()
        )),
    }
}

/// Readback for the old-down post-switch completion: the peers file holds
/// exactly the newcomer IP as the only active line and no overlap marker
/// remains. The old-down prune/solo/clear runs while this is false, and
/// is SKIPPED while it is true — so a prune/solo/clear failure is
/// retried by the next converge instead of succeeding silently once and
/// never running again (twelfth-review finding 4). A present marker
/// (any content) means the clear never landed; an unreadable or
/// un-pruned peers file means the prune never landed — both read as
/// "not settled" (fail toward retry, never toward skipping).
/// Non-ctdb plans have nothing to settle and read as settled.
pub(crate) fn ctdb_post_switch_settled(plan: &AppPlan, new_ip: &str) -> bool {
    if plan
        .contract
        .pointer("/entry/switch")
        .and_then(Value::as_str)
        != Some("ctdb")
    {
        return true;
    }
    let Some(Value::String(state)) = plan.params.get("state_host_path") else {
        return false;
    };
    let dir = Path::new(state).join("ctdb");
    if dir.join("switch_active").symlink_metadata().is_ok() {
        return false;
    }
    let Ok(body) = std::fs::read_to_string(dir.join("peers")) else {
        return false;
    };
    let active: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    active == [new_ip]
}

/// Live-holder readback for stale peer IPs: `Ok(held)` lists the active
/// (non-`#`, non-blank) peers-file IPs other than the current generation
/// IP that a live container still holds; `Ok(empty)` means every stale
/// peer is dead and pruning is safe. Any podman failure is `Err`
/// (fail-closed): an unproven occupancy must never read as "nobody holds
/// it", or a still-running old generation would lose its cluster view to
/// a steady-state prune and split-brain against the newcomer.
pub(crate) fn stale_peer_holders(
    podman: &str,
    plan: &AppPlan,
    current_ip: &str,
) -> Result<Vec<String>, String> {
    let Some(Value::String(state)) = plan.params.get("state_host_path") else {
        return Err(format!(
            "app {}: stale-peer holder check requires state_host_path param",
            plan.name
        ));
    };
    let body = std::fs::read_to_string(Path::new(state).join("ctdb").join("peers")).map_err(|e| {
        format!(
            "app {}: stale-peer holder check cannot read peers (refusing to prune over an unreadable file): {e}",
            plan.name
        )
    })?;
    let stale: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != current_ip)
        .collect();
    if stale.is_empty() {
        return Ok(Vec::new());
    }
    let out = std::process::Command::new(podman)
        .args(["ps", "--format", "{{.Names}}"])
        .output()
        .map_err(|e| {
            format!(
                "app {}: stale-peer holder check cannot list containers (refusing to prune): {e}",
                plan.name
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "app {}: stale-peer holder check cannot list containers (refusing to prune)",
            plan.name
        ));
    }
    let mut held = Vec::new();
    for name in String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        let insp = std::process::Command::new(podman)
            .args([
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                name,
            ])
            .output()
            .map_err(|e| {
                format!(
                    "app {}: stale-peer holder check cannot inspect {name} (refusing to prune): {e}",
                    plan.name
                )
            })?;
        if !insp.status.success() {
            return Err(format!(
                "app {}: stale-peer holder check cannot inspect {name} (refusing to prune over unproven occupancy)",
                plan.name
            ));
        }
        let addrs = String::from_utf8_lossy(&insp.stdout);
        for ip in addrs.split_whitespace() {
            if stale.contains(&ip) && !held.contains(&ip.to_string()) {
                held.push(ip.to_string());
            }
        }
    }
    Ok(held)
}

/// Restore the pre-switch peer view on every rollback/degraded terminal
/// path (the overlap is over, fencing resumes). The peer restore runs
/// FIRST and the overlap marker is cleared only after the restore
/// succeeded (ninth-review finding 8): clearing first would leave a dead
/// new IP active with no marker while fencing resumes, and a silent
/// restore failure would strand it there. Both failures are loud AND fail
/// into the degraded terminal — never `let _`-discarded.
pub(crate) fn restore_ctdb_old_peers(
    plans: &[AppPlan],
    old_units: &BTreeMap<String, OldUnit>,
) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();
    for plan in plans {
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            != Some("ctdb")
        {
            continue;
        }
        let mut peers: Vec<String> = Vec::new();
        if let Some(old) = old_units.get(&plan.name)
            && let Some(ip) = old.container_ip.clone()
        {
            peers.push(ip);
        }
        match write_ctdb_peers_file(plan, &peers) {
            Ok(()) => {
                if let Err(e) = clear_ctdb_switch_active(plan) {
                    errs.push(e);
                }
            }
            Err(e) => errs.push(format!(
                "app {}: rollback peer restore failed ({e}); overlap marker kept so fencing stays suppressed until the restore succeeds",
                plan.name
            )),
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    fn ctdb_plan(state: &Path, tag: &str) -> AppPlan {
        let dir = state.join(tag);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        AppPlan {
            name: "ctdbtest".to_string(),
            contract: json!({"entry": {"switch": "ctdb"}}),
            params: BTreeMap::from([(
                "state_host_path".to_string(),
                Value::String(dir.to_string_lossy().to_string()),
            )]),
            deps: vec![],
            required_datasets: vec![],
            service: true,
            instance_id: String::new(),
            container: "dxp4800-app-ctdbtest-new".to_string(),
            unit: "dxp4800-app-ctdbtest-new.service".to_string(),
            drain: DrainPolicy::default(),
        }
    }

    fn peer_lines(state: &Path, tag: &str) -> Vec<String> {
        let body = std::fs::read_to_string(state.join(tag).join("ctdb/peers")).unwrap();
        body.lines().map(str::to_string).collect()
    }

    fn pnn(lines: &[String], ip: &str) -> Option<usize> {
        lines
            .iter()
            .position(|l| l.trim() == ip || l.trim() == format!("# {ip}").as_str())
    }

    #[test]
    fn ctdb_peers_prune_keeps_tombstone_for_next_switch_pnn() {
        // Fail-before: the old overwrite logic wrote just "new" here,
        // dropping the stopped generation's PNN slot.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f1-{}", std::process::id()));
        let plan = ctdb_plan(&state, "prune");
        let (old, new) = ("10.89.208.30".to_string(), "10.89.75.30".to_string());
        write_ctdb_peers_file(&plan, &[old.clone(), new.clone()]).unwrap();
        assert_eq!(peer_lines(&state, "prune"), vec![old.clone(), new.clone()]);
        write_ctdb_peers_file(&plan, std::slice::from_ref(&new)).unwrap();
        assert_eq!(
            peer_lines(&state, "prune"),
            vec![format!("# {old}"), new.clone()]
        );
        // Survivor view keeps new at PNN 1 (line index 1).
        assert_eq!(pnn(&peer_lines(&state, "prune"), &new), Some(1));
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_second_switch_appends_without_renumbering() {
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f1b-{}", std::process::id()));
        let plan = ctdb_plan(&state, "second");
        let (g1, g2, g3) = (
            "10.0.0.1".to_string(),
            "10.0.0.2".to_string(),
            "10.0.0.3".to_string(),
        );
        write_ctdb_peers_file(&plan, &[g1.clone(), g2.clone()]).unwrap();
        write_ctdb_peers_file(&plan, std::slice::from_ref(&g2)).unwrap();
        write_ctdb_peers_file(&plan, &[g2.clone(), g3.clone()]).unwrap();
        let lines = peer_lines(&state, "second");
        assert_eq!(lines, vec![format!("# {g1}"), g2.clone(), g3.clone()]);
        // PNN of g2 is identical (index 1) for survivor and newcomer views.
        assert_eq!(pnn(&lines, &g2), Some(1));
        assert_eq!(pnn(&lines, &g3), Some(2));
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_restore_uncomments_old_generation() {
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f1c-{}", std::process::id()));
        let plan = ctdb_plan(&state, "restore");
        let (old, new) = ("10.89.208.30".to_string(), "10.89.75.30".to_string());
        write_ctdb_peers_file(&plan, &[old.clone(), new.clone()]).unwrap();
        write_ctdb_peers_file(&plan, std::slice::from_ref(&new)).unwrap();
        write_ctdb_peers_file(&plan, std::slice::from_ref(&old)).unwrap();
        assert_eq!(
            peer_lines(&state, "restore"),
            vec![old.clone(), format!("# {new}")]
        );
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_unreadable_does_not_drop_tombstones() {
        // Eighth-review finding 6: a peers read failure (anything but
        // NotFound) must be loud, never a silent merge over an emptied
        // file that would drop every tombstone. Fail-before: the old
        // `unwrap_or_default` code returned Ok here.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f6-{}", std::process::id()));
        let plan = ctdb_plan(&state, "unreadable");
        write_ctdb_peers_file(&plan, &["10.89.0.11".to_string(), "10.89.0.13".to_string()])
            .unwrap();
        write_ctdb_peers_file(&plan, &["10.89.0.13".to_string()]).unwrap();
        assert_eq!(
            peer_lines(&state, "unreadable"),
            vec!["# 10.89.0.11".to_string(), "10.89.0.13".to_string()]
        );
        // Replace the peers file with a directory: reads fail with
        // EISDIR (not NotFound), so the merge must refuse loudly.
        std::fs::remove_file(state.join("unreadable/ctdb/peers")).unwrap();
        std::fs::create_dir(state.join("unreadable/ctdb/peers")).unwrap();
        let err = write_ctdb_peers_file(&plan, &["10.89.0.13".to_string()]).unwrap_err();
        assert!(
            err.contains("tombstones must survive"),
            "unreadable peers must fail loud: {err}"
        );
        let _ = std::fs::remove_dir_all(&state);
    }

    fn mkfifo(path: &Path) {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo must exist on the test host");
        assert!(st.success(), "mkfifo {} failed", path.display());
    }

    fn read_fifo_expect(path: &Path, notify: impl FnOnce()) -> String {
        // Hold the FIFO open (like the in-container watcher) while the
        // producer notifies, then read the wake byte. Bytes written
        // with no holding reader are lost with the closed pipe, so the
        // holder must exist before the notify runs — the barrier below
        // enforces that order. A missing byte fails the test instead
        // of hanging it.
        use std::sync::mpsc::channel;
        let path = path.to_path_buf();
        let (ready_tx, ready_rx) = channel::<()>();
        let (data_tx, data_rx) = channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true);
            let mut fh = opts.open(&path).expect("test fifo must open");
            let _ = ready_tx.send(());
            use std::io::Read as _;
            let mut buf = [0u8; 64];
            let n = fh.read(&mut buf).expect("fifo read must succeed");
            let _ = data_tx.send(buf[..n].to_vec());
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("holder must open its FIFO before the notify runs");
        notify();
        let bytes = data_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("notify byte must arrive: producer failed to wake the watcher");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn ctdb_peers_notify_wakes_every_present_watcher_fifo() {
        // Event contract: after the peers rewrite, every
        // `peers.fifo.*` present in the ctdb dir receives a byte, so
        // each running generation's blocked watcher wakes exactly on
        // change. Non-FIFO files are ignored.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-n1-{}", std::process::id()));
        let plan = ctdb_plan(&state, "notify");
        let dir = state.join("notify/ctdb");
        std::fs::create_dir_all(&dir).unwrap();
        mkfifo(&dir.join("peers.fifo.10.0.0.1"));
        mkfifo(&dir.join("peers.fifo.10.0.0.2"));
        mkfifo(&dir.join("peers.ignored.txt"));
        // Each generation holds its own FIFO; one producer pass wakes
        // both (each read races its own notify — the producer writes
        // every present FIFO on every pass).
        for fifo in ["peers.fifo.10.0.0.1", "peers.fifo.10.0.0.2"] {
            let n = read_fifo_expect(&dir.join(fifo), || {
                let got = notify_ctdb_peers_watchers(&plan, &dir).unwrap();
                assert_eq!(
                    got, 2,
                    "both generation FIFOs are notified, never the ignored file"
                );
            });
            assert_eq!(n, "1\n", "{fifo} wakes its holder");
        }
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_notify_with_no_watchers_is_a_quiet_success() {
        // No running generation yet (no FIFOs): the rewrite still
        // succeeds — newcomers reconcile at startup, so there is
        // nothing to wake.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-n2-{}", std::process::id()));
        let plan = ctdb_plan(&state, "notify-none");
        let dir = state.join("notify-none/ctdb");
        std::fs::create_dir_all(&dir).unwrap();
        let n = notify_ctdb_peers_watchers(&plan, &dir).unwrap();
        assert_eq!(n, 0);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_write_notifies_watchers_after_rename() {
        // End to end: the writer rewrites the file AND notifies, so a
        // blocked watcher learns the new node list without polling.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-n3-{}", std::process::id()));
        let plan = ctdb_plan(&state, "notify-e2e");
        let dir = state.join("notify-e2e/ctdb");
        std::fs::create_dir_all(&dir).unwrap();
        mkfifo(&dir.join("peers.fifo.10.0.0.9"));
        let n = read_fifo_expect(&dir.join("peers.fifo.10.0.0.9"), || {
            write_ctdb_peers_file(&plan, &["10.0.0.9".to_string()]).unwrap();
        });
        assert_eq!(n, "1\n");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn ctdb_peers_retry_keeps_middle_tombstone_in_place() {
        // Rollback-retry cell: survivor A stays first and active, failed
        // B is tombstoned in place, retry C appends. Any reorder here
        // desynchronizes the survivor/newcomer PNN views on retry.
        let out = merge_ctdb_peers(
            "10.89.0.11\n10.89.0.12\n",
            &["10.89.0.11".to_string(), "10.89.0.13".to_string()],
        );
        assert_eq!(out, "10.89.0.11\n# 10.89.0.12\n10.89.0.13\n");
    }

    fn old_unit_with_ip(ip: &str) -> BTreeMap<String, OldUnit> {
        BTreeMap::from([(
            "ctdbtest".to_string(),
            OldUnit {
                unit: "dxp4800-app-ctdbtest-old.service".to_string(),
                container: "dxp4800-app-ctdbtest-old".to_string(),
                instance_id: "old".to_string(),
                container_ip: Some(ip.to_string()),
            },
        )])
    }

    #[test]
    fn restore_old_peers_failure_is_loud_and_keeps_marker() {
        // Ninth-review finding 8: a peers restore failure must be loud
        // and fail into the degraded terminal — never `let _`-discarded
        // — and the overlap marker must be kept (restore runs BEFORE
        // clear), so fencing stays suppressed until the restore succeeds.
        // Fail-before: the old code returned () here (silent success).
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f8a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let plan = ctdb_plan(&state, "unwritable");
        // A live marker plus a read-only ctdb dir: the peers write fails,
        // so the marker must be kept (not cleared first).
        let ctdb_dir = state.join("unwritable/ctdb");
        std::fs::create_dir_all(&ctdb_dir).unwrap();
        std::fs::write(ctdb_dir.join("switch_active"), "1 10.89.0.11 10.89.0.13\n").unwrap();
        std::fs::write(ctdb_dir.join("peers"), "10.89.0.11\n10.89.0.13\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ctdb_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = restore_ctdb_old_peers(&[plan], &old_unit_with_ip("10.89.0.11")).unwrap_err();
        assert!(
            err.contains("rollback peer restore failed"),
            "peers restore failure must be loud: {err}"
        );
        assert!(
            ctdb_dir.join("switch_active").is_file(),
            "marker must be kept when the restore failed (restore runs before clear)"
        );
        assert_eq!(
            std::fs::read_to_string(ctdb_dir.join("peers")).unwrap(),
            "10.89.0.11\n10.89.0.13\n",
            "failed restore must not rewrite peers"
        );
        std::fs::set_permissions(&ctdb_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn post_switch_settled_requires_pruned_peers_and_absent_marker() {
        // Twelfth-review finding 4: the old-down post-switch work runs
        // while the outcome is unachieved and is skipped once achieved —
        // so a prune/solo/clear failure is retried next converge instead
        // of succeeding silently once. Fail-before: there was no settled
        // readback; the `started`-only gate never re-ran a failed cell.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f4d-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let plan = ctdb_plan(&state, "settled");
        let ctdb_dir = state.join("settled/ctdb");
        std::fs::create_dir_all(&ctdb_dir).unwrap();
        let new_ip = "10.89.0.13";
        // Unpruned peers plus a present marker: not settled, retry.
        std::fs::write(ctdb_dir.join("peers"), "10.89.0.11\n10.89.0.13\n").unwrap();
        std::fs::write(ctdb_dir.join("switch_active"), "1 10.89.0.11 10.89.0.13\n").unwrap();
        assert!(
            !ctdb_post_switch_settled(&plan, new_ip),
            "unpruned peers with a marker must read as unsettled"
        );
        // Pruned peers but the clear never landed: not settled, retry.
        std::fs::write(ctdb_dir.join("peers"), format!("# 10.89.0.11\n{new_ip}\n")).unwrap();
        assert!(
            !ctdb_post_switch_settled(&plan, new_ip),
            "a present marker must read as unsettled even with pruned peers"
        );
        // Pruned peers and no marker: settled, skip.
        std::fs::remove_file(ctdb_dir.join("switch_active")).unwrap();
        assert!(
            ctdb_post_switch_settled(&plan, new_ip),
            "pruned peers with no marker must read as settled"
        );
        // Missing peers file: not settled (fail toward retry, never skip).
        std::fs::remove_file(ctdb_dir.join("peers")).unwrap();
        assert!(
            !ctdb_post_switch_settled(&plan, new_ip),
            "an unreadable peers file must read as unsettled"
        );
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn restore_old_peers_clears_marker_only_after_successful_restore() {
        // Ninth-review finding 8: the marker is cleared only after the
        // restore succeeded. Here the restore succeeds (peers rewritten
        // to the old view) but the marker removal fails (a directory at
        // the marker path), which must also fail loud into the degraded
        // terminal. Fail-before: the old code cleared first and discarded
        // both failures, returning Ok here.
        let state = std::env::temp_dir().join(format!("dxp4800-peers-f8b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let plan = ctdb_plan(&state, "markerdir");
        let ctdb_dir = state.join("markerdir/ctdb");
        std::fs::create_dir_all(&ctdb_dir).unwrap();
        std::fs::write(ctdb_dir.join("peers"), "10.89.0.11\n10.89.0.13\n").unwrap();
        std::fs::create_dir(ctdb_dir.join("switch_active")).unwrap();
        let err = restore_ctdb_old_peers(&[plan], &old_unit_with_ip("10.89.0.11")).unwrap_err();
        assert!(
            err.contains("NOT cleared"),
            "marker clear failure must be loud: {err}"
        );
        assert_eq!(
            peer_lines(&state, "markerdir"),
            vec!["10.89.0.11".to_string(), "# 10.89.0.13".to_string()],
            "the peer restore must have run BEFORE the marker clear was attempted"
        );
        let _ = std::fs::remove_dir_all(&state);
    }
}
