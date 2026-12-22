//! Blue/green switch, rollback and entry-commit planning (split from lifecycle).

use super::*;

/// Load the old generation's persisted contract + merged params so rollback
/// probes execute the OLD probe command, never the new contract's script.
fn load_old_app_plan(old_gen: Option<&Path>, app: &str) -> Result<AppPlan, String> {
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

/// Revalidate every Volume= host path in a generated quadlet immediately
/// before the unit is started (TOCTOU: a generation-time check is stale if
/// a path component is swapped to a symlink while the switch is running).
pub(crate) fn revalidate_quadlet_volumes_before_start(
    gen_dir: Option<&Path>,
    app: &str,
    unit: &str,
) -> Result<(), String> {
    let gen_root = gen_dir.ok_or_else(|| {
        format!("app {app}: no generation directory for unit {unit} volume revalidation")
    })?;
    let stem = unit.strip_suffix(".service").unwrap_or(unit);
    let path = gen_root.join("quadlets").join(format!("{stem}.container"));
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "app {app}: quadlet {} unreadable for pre-start volume revalidation: {e}",
            path.display()
        )
    })?;
    for line in text.lines() {
        if let Some(rendered) = line.strip_prefix("Volume=") {
            crate::quadlet_util::validate_volume_host(app, rendered.trim()).map_err(|e| {
                format!(
                    "app {app}: quadlet {} volume revalidation failed before start: {e}",
                    path.display()
                )
            })?;
        }
    }
    Ok(())
}

/// Roll back a blue/green switch atomically:
/// 1. If production DNAT was committed, restore the old table FIRST. If
///    that restore fails, abort rollback without stopping new units or
///    restarting old ones (never strand traffic or double-write).
/// 2. Stop every started candidate unit. If ANY nonzero stop fails, DO NOT
///    restart old units (that would risk two writers).
/// 3. Restart stopped old units in dependency order and confirm each with a
///    real ready probe (or active readback for probe-less services).
/// 4. Restore current + last-good links (and drop staged candidate links).
#[allow(clippy::too_many_arguments)]
pub(crate) fn rollback_switch(
    systemctl: &str,
    podman: &str,
    system_persist: &Path,
    old_gen: Option<&Path>,
    old_last_good: Option<&Path>,
    started: &[(String, String)],
    dnat_committed: bool,
    entry_dirty: bool,
    old_nft: Option<&Path>,
    old_restarts: &[StoppedOld],
    order: &[String],
    plans: &[AppPlan],
    data: &Value,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed_apps: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if (dnat_committed || entry_dirty)
        && let Err(e) = apply_old_production_nft(old_nft)
    {
        errors.push(format!(
            "rollback restore old DNAT failed: {e}; aborting rollback before stopping new generation (no traffic-stranding stop/restart; candidate links retained for the running new generation and next converge recovery)"
        ));
        if let Err(me) = mark_rollback_incomplete(
            system_persist,
            started,
            old_restarts,
            "old DNAT restore failed; new generation left running",
        ) {
            errors.push(me);
        }
        // The new generation is deliberately left running (rollback aborted
        // before stopping it). When production was committed to it this
        // converge, live serves its running units: files-only close keeps
        // replay safe while the running new generation owns live state
        // (re-applying the old closed view would DNAT live traffic from
        // running new units to stopped old ones). When production was
        // never committed (entry-dirty pre-commit rollback), live still
        // carries the stale old view with blocked entries open
        // (tenth-review finding 6): close files AND live together, and
        // name any remaining mismatch explicitly in the degraded reason
        // instead of returning a files-only close.
        if dnat_committed {
            if let Err(ce) = close_generation_entries(old_gen, old_specs, closed_apps, data) {
                errors.push(format!("close old generation entries failed: {ce}"));
            }
        } else if let Err(e) = close_and_apply_old_entries(old_gen, old_specs, closed_apps, data) {
            errors.push(format!("close old generation entries failed: {e}"));
        }
        return;
    }
    let mut stop_failed = false;
    for (name, unit) in started {
        if let Err(e) = stop_unit_checked(systemctl, name, unit) {
            errors.push(e);
            stop_failed = true;
        }
    }
    if stop_failed {
        errors.push(
            "rollback: new-generation stop failed; refusing to restart old generation (would create two writers); candidate links retained for still-running new generation and next converge recovery"
                .to_string(),
        );
        if let Err(me) = mark_rollback_incomplete(
            system_persist,
            started,
            old_restarts,
            "new generation stop failed; new may still be running",
        ) {
            errors.push(me);
        }
    } else {
        let mut restarts: Vec<&StoppedOld> = old_restarts.iter().collect();
        restarts.sort_by_key(|r| {
            order
                .iter()
                .position(|n| n == &r.name)
                .unwrap_or(usize::MAX)
        });
        for r in restarts {
            if let Err(e) = revalidate_quadlet_volumes_before_start(old_gen, &r.name, &r.unit) {
                errors.push(format!(
                    "rollback old generation app {} ({}): volume revalidation before start failed: {e}",
                    r.name, r.unit
                ));
                continue;
            }
            if let Err(e) = run_systemctl_ok(systemctl, &["start", &r.unit]) {
                errors.push(format!(
                    "rollback failed to restore old generation app {} ({}): {e}",
                    r.name, r.unit
                ));
                continue;
            }
            let _ = plans;
            let old_plan = match load_old_app_plan(old_gen, &r.name) {
                Ok(p) => p,
                Err(e) => {
                    errors.push(format!(
                        "rollback old generation app {} ({}): cannot generate old-contract ready probe: {e}",
                        r.name, r.unit
                    ));
                    continue;
                }
            };
            let (kind, port, host_param) = probe_spec(&old_plan.contract);
            if !kind.is_empty() {
                let target = if probe_targets(&old_plan) {
                    Some(entry_probe_target(data, &old_plan, host_param.as_deref()))
                } else {
                    r.container_ip
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                };
                if let Some(ip) = target {
                    if let Err(e) = probe_app_in(podman, &r.container, &old_plan, &ip, port, &kind)
                    {
                        errors.push(format!(
                            "rollback old generation app {} ({} container {} at {ip}) ready probe failed: {e}",
                            r.name, r.unit, r.container
                        ));
                    }
                } else {
                    errors.push(format!(
                        "rollback old generation app {} ({}) has no container IP for ready probe",
                        r.name, r.unit
                    ));
                }
            } else if !unit_is_active(systemctl, &r.unit) {
                errors.push(format!(
                    "rollback old generation app {} ({}) is not active after start",
                    r.name, r.unit
                ));
            }
        }
    }
    // Always restore the old generation links unless the old DNAT restore
    // above failed (we returned early keeping the consistent new state).
    let old_target = old_gen.map(|p| Path::new(p.file_name().unwrap_or_default()));
    if let Err(e) = set_named_link(system_persist, "current", old_target) {
        errors.push(e);
    }
    if let Err(e) = set_named_link(system_persist, "last-good", old_last_good) {
        errors.push(e);
    }
    if !stop_failed {
        // New generation stop was confirmed: remove candidate-only quadlet
        // links and clear any prior incomplete marker (production restore
        // reloads consistent links from current).
        for (_, unit) in started {
            if let Some(stem) = unit.strip_suffix(".service") {
                let p = PathBuf::from("/run/containers/systemd").join(format!("{stem}.container"));
                if p.symlink_metadata().is_ok() {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        if let Err(e) = clear_rollback_incomplete(system_persist) {
            errors.push(e);
        }
    }
    // Ninth-review finding 3: files and the live table must agree, but
    // only when this converge actually touched live state. A pre-commit
    // rollback (e.g. direct-probe failure) never ran a DNAT transaction,
    // so files-only close preserves the no-nft-before-probe property;
    // re-applying live there would be a gratuitous production transaction.
    // A post-commit rollback re-applies the closed view live (the abort
    // cell: rollback restored the stale pre-close table, and only the
    // re-apply closes the live blocked entries so replay cannot revive
    // them). Mirrors the (dnat_committed || entry_dirty) gate above.
    if dnat_committed || entry_dirty {
        if let Err(e) = close_and_apply_old_entries(old_gen, old_specs, closed_apps, data) {
            errors.push(format!("close old generation entries failed: {e}"));
        }
    } else if let Err(e) = close_generation_entries(old_gen, old_specs, closed_apps, data) {
        errors.push(format!("close old generation entries failed: {e}"));
    }
    let _ = order;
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
    Ok(())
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

pub(crate) fn stop_blocked_app(
    systemctl: &str,
    plan: &AppPlan,
    old_unit: Option<&str>,
    reason: &str,
    errors: &mut Vec<String>,
    receipt: &mut serde_json::Map<String, Value>,
) {
    let mut units: Vec<String> = vec![plan.unit.clone()];
    if let Some(old) = old_unit
        && !units.iter().any(|u| u == old)
    {
        units.push(old.to_string());
    }
    for unit in units {
        if !unit_is_active(systemctl, &unit) {
            continue;
        }
        match stop_unit_checked(systemctl, &plan.name, &unit) {
            Ok(()) => {
                let text = format!(
                    "lifecycle: stopped active blocked app {} ({reason}, unit {unit}); it must not keep serving unverified state",
                    plan.name
                );
                note_receipt(receipt, &text);
                eprintln!("site-converge: {text}");
            }
            Err(e) => {
                let msg = format!(
                    "app {}: active blocked service {unit} could not be stopped ({e}); refusing to leave it running",
                    plan.name
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
            }
        }
    }
}

pub(crate) fn push_switch_trace(
    receipt: &mut serde_json::Map<String, Value>,
    app: &str,
    event: &str,
    detail: Option<Value>,
) {
    let entry = receipt
        .entry("switch_traces".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Value::Array(list) = entry else {
        return;
    };
    let mut obj = serde_json::Map::new();
    obj.insert("app".to_string(), Value::String(app.to_string()));
    obj.insert("event".to_string(), Value::String(event.to_string()));
    if let Some(d) = detail {
        obj.insert("detail".to_string(), d);
    }
    list.push(Value::Object(obj));
}

pub(crate) fn entry_specs_from(generation: &Path) -> BTreeMap<String, EntrySpec> {
    let mut out = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(generation.join("entry/plan.json")) else {
        return out;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return out;
    };
    for (app, v) in map {
        if let Ok(spec) = serde_json::from_value::<EntrySpec>(v) {
            out.insert(app, spec);
        }
    }
    out
}

pub(crate) fn quadlet_ip(generation: &Path, plan: &AppPlan) -> Option<String> {
    let path = generation.join("quadlets").join(format!(
        "{}.container",
        plan.unit.trim_end_matches(".service")
    ));
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|l| {
        l.strip_prefix("Network=dxp4800-net:ip=")
            .map(|s| s.trim().to_string())
    })
}

/// Compare new-generation container IPs against every still-known old
/// generation IP. A hash collision between old and new (same app or a
/// different app) would make the two generations indistinguishable on the
/// bridge and can never be switched safely.
pub fn check_generation_ip_collisions(
    new_specs: &BTreeMap<String, EntrySpec>,
    old_specs: &BTreeMap<String, EntrySpec>,
    old_units: &BTreeMap<String, (String, Option<String>)>,
) -> Result<(), String> {
    let mut old_owner: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (app, spec) in old_specs {
        if spec.host_network {
            continue;
        }
        old_owner.insert(
            spec.container_ip.clone(),
            (app.clone(), spec.instance_id.clone()),
        );
    }
    for (app, (unit, ip)) in old_units {
        let _ = unit;
        if let Some(ip) = ip.as_deref().filter(|s| !s.is_empty()) {
            let old_inst = old_specs
                .get(app)
                .map(|s| s.instance_id.clone())
                .unwrap_or_default();
            old_owner
                .entry(ip.to_string())
                .or_insert((app.clone(), old_inst));
        }
    }
    for (app, spec) in new_specs {
        if spec.host_network {
            continue;
        }
        if let Some((old_app, old_inst)) = old_owner.get(&spec.container_ip) {
            // An unchanged app keeps the same instance id and IPv4 in both
            // generations; that is the expected partial-update shape, not a
            // bridge collision. Any other reuse is ambiguous and fatal.
            if old_app == app && !spec.instance_id.is_empty() && old_inst == &spec.instance_id {
                continue;
            }
            if old_app != app {
                return Err(format!(
                    "entry: container IP collision {} between old app {old_app} and new app {app} (refusing ambiguous blue/green bridge address)",
                    spec.container_ip
                ));
            }
            return Err(format!(
                "entry: old/new generation container IP collision {} for app {app} (hash collision between generations; refusing same bridge address)",
                spec.container_ip
            ));
        }
    }
    Ok(())
}

/// Render the rollback-safe old production table: the old generation's
/// specs minus closed apps (blocked / stopped units) and disabled apps.
/// Returns None when the safe table is empty (rollback clears the table).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rollback_old_nft(
    old_nft_path: Option<&Path>,
    old_specs: &BTreeMap<String, EntrySpec>,
    old_app_names: &BTreeSet<String>,
    closed: &BTreeSet<String>,
    data: &Value,
    state_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let Some(old_nft) = old_nft_path else {
        return Ok(None);
    };
    if closed.is_empty() && old_specs.keys().all(|a| old_app_names.contains(a)) {
        return Ok(Some(old_nft.to_path_buf()));
    }
    let closed_for_rollback: BTreeSet<String> = closed
        .iter()
        .chain(
            old_app_names
                .iter()
                .filter(|a| !closed.contains(*a) && !old_specs.contains_key(*a)),
        )
        .cloned()
        .collect();
    let mut specs: Vec<EntrySpec> = old_specs
        .iter()
        .filter(|(a, s)| {
            old_app_names.contains(*a) && !closed_for_rollback.contains(*a) && !s.host_network
        })
        .map(|(_, s)| s.clone())
        .collect();
    specs.sort_by(|a, b| a.app.cmp(&b.app));
    if specs.is_empty() {
        return Ok(None);
    }
    let lan = crate::entry::lan_ips(data);
    // Never fall back to the full old table (it can target a stopped/dead
    // old IP): render failure is loud and aborts the switch before changes.
    let bytes =
        crate::entry::render_nft_with_ifname(&specs, &lan, crate::entry::BRIDGE_INTERFACE_NAME)
            .map_err(|e| format!("rollback old-entry table render failed: {e}"))?;
    let p = state_dir.join("entry-rollback-old.nft");
    std::fs::write(&p, bytes.as_bytes())
        .map_err(|e| format!("rollback old-entry table staging failed: {e}"))?;
    Ok(Some(p))
}

/// Persist the closed-entry view into the current/last-old generation dir
/// so boot replay also cannot resurrect a blocked/dead target.
fn remove_entry_file(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {} failed: {e}", path.display())),
    }
}

/// Atomically replace an entry file (temp write + fsync + rename + dir
/// sync) so a failed write never leaves a half-written table that boot
/// replay would apply. Tmp litter is removed when the rename fails.
fn replace_entry_file(path: &Path, bytes: &[u8], what: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("close generation entries create {what} dir failed: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes)
        .map_err(|e| format!("close generation entries write {what} failed: {e}"))?;
    if let Ok(fh) = std::fs::File::open(&tmp) {
        let _ = fh.sync_all();
    }
    let renamed = std::fs::rename(&tmp, path)
        .map_err(|e| format!("close generation entries publish {what} failed: {e}"));
    if renamed.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    renamed?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(crate) fn close_generation_entries(
    old_gen: Option<&Path>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed: &BTreeSet<String>,
    data: &Value,
) -> Result<(), String> {
    let Some(gdir) = old_gen else {
        return Ok(());
    };
    if closed.is_empty() {
        return Ok(());
    }
    let mut specs: Vec<EntrySpec> = old_specs
        .iter()
        .filter(|(a, s)| !closed.contains(*a) && !s.host_network)
        .map(|(_, s)| s.clone())
        .collect();
    specs.sort_by(|a, b| a.app.cmp(&b.app));
    if specs.is_empty() {
        // Remove the nft FIRST: boot replay applies the nft file, never the
        // plan, so a missing nft (closed) with a stale plan is the safe
        // direction. The reverse order (plan removed, nft write failed)
        // would resurrect blocked entries on the next boot replay.
        remove_entry_file(&gdir.join("nftables/dxp4800-entry.nft"))?;
        remove_entry_file(&gdir.join("entry/plan.json"))?;
        return Ok(());
    }
    let lan = crate::entry::lan_ips(data);
    // Ninth-review finding 4: a render failure must not leave the old pair
    // warm either. Fall back to removing the nft (absent reads as closed at
    // replay — the same safe direction as the empty-specs branch), and fail
    // loud so the degraded terminal retries the full consistent pair next
    // converge. A failed fallback removal is equally loud: the old pair
    // stays warm and replay would resurrect the blocked entry.
    let nft = match crate::entry::render_nft_with_ifname(
        &specs,
        &lan,
        crate::entry::BRIDGE_INTERFACE_NAME,
    ) {
        Ok(nft) => nft,
        Err(e) => {
            remove_entry_file(&gdir.join("nftables/dxp4800-entry.nft")).map_err(|re| {
                format!("close generation entries render failed: {e}; fallback nft removal also failed: {re}")
            })?;
            return Err(format!(
                "close generation entries render failed: {e}; nft removed so replay stays closed, retry next converge"
            ));
        }
    };
    let plan = crate::entry::plan_json(&specs);
    // The nft file is authoritative at boot, so it is replaced first. A
    // failed replace must not leave the old pair warm: boot replay would
    // resurrect the blocked entry from it. Remove the nft (an absent nft
    // reads as closed at replay — the same safe direction as the
    // empty-specs branch above) but still fail loud, so the degraded
    // terminal retries the full consistent pair next converge (which also
    // restores the sibling rules the removal drops). A failed removal is
    // loud, not discarded: it means the old pair is still warm.
    if let Err(e) = replace_entry_file(
        &gdir.join("nftables/dxp4800-entry.nft"),
        nft.as_bytes(),
        "nft",
    ) {
        remove_entry_file(&gdir.join("nftables/dxp4800-entry.nft"))
            .map_err(|re| format!("{e}; fallback nft removal also failed: {re}"))?;
        return Err(e);
    }
    replace_entry_file(&gdir.join("entry/plan.json"), plan.as_bytes(), "plan")?;
    Ok(())
}

/// Whether live nft actions run in this environment: production always,
/// fixtures only with an explicit nft hook so hermetic tests never touch
/// the host table.
fn live_nft_enabled() -> bool {
    !allow_env()
        || std::env::var("DXP4800_NFT_BIN")
            .ok()
            .is_some_and(|v| !v.is_empty())
}

/// Apply the already-closed old-generation file view to the live table
/// (or clear the table when no file remains — all closed), so file and
/// live views agree. Returns `Ok` without touching the host when live
/// actions are disabled (fixture without a hook).
fn apply_closed_view_live(old_gen: Option<&Path>) -> Result<(), String> {
    if !live_nft_enabled() {
        return Ok(());
    }
    let Some(gdir) = old_gen else {
        return Ok(());
    };
    let nft_path = gdir.join("nftables/dxp4800-entry.nft");
    if nft_path.is_file() {
        crate::entry::apply_nft_file(&nft_path)
            .map_err(|e| format!("closed-entry live re-apply failed: {e}"))?;
    } else {
        crate::entry::clear_nft_table()
            .map_err(|e| format!("closed-entry live clear failed: {e}"))?;
    }
    Ok(())
}

/// Close the old generation's entry files AND the live table together
/// (ninth-review finding 3): closing files alone leaves the previously
/// applied live table stale-open on a dead old IP until the next converge.
/// After the files close, the resulting old-generation nft file is applied
/// live (or the table is cleared when no file remains — all closed), so
/// file and live views always agree. A close failure still attempts the
/// live closure (tenth-review finding 3): files may be closed (or the nft
/// removed) while live carries the pre-close view with blocked entries
/// open, so the fallback clears live and says so loudly; a failed
/// fallback names the LIVE MISMATCH explicitly instead of returning the
/// file error alone. Fixture runs without an nft hook keep the old
/// files-only behavior so hermetic tests never touch the host.
pub(crate) fn close_and_apply_old_entries(
    old_gen: Option<&Path>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed: &BTreeSet<String>,
    data: &Value,
) -> Result<(), String> {
    if let Err(e) = close_generation_entries(old_gen, old_specs, closed, data) {
        if !live_nft_enabled() {
            return Err(format!(
                "{e}; live table untouched (no nft hook in this environment)"
            ));
        }
        match crate::entry::clear_nft_table() {
            Ok(()) => {
                return Err(format!(
                    "{e}; live entry table cleared as fallback so blocked entries stay closed live; next converge rewrites the full consistent pair"
                ));
            }
            Err(le) => {
                return Err(format!(
                    "{e}; LIVE MISMATCH: live clear also failed ({le}) so the live table still carries the pre-close view with blocked entries open; next converge must re-close before serving"
                ));
            }
        }
    }
    apply_closed_view_live(old_gen)
}

/// Effective production DNAT specs for a progress or final commit.
/// `closed_apps` are blocked/failed apps whose old units were stopped: they
/// are omitted entirely (no DNAT retained to a dead old IP; entry closed).
/// `committed_new` holds apps whose direct probe passed in dependency order;
/// their new spec is active while not-yet-probed apps keep their old spec.
/// `keep_old` holds apps whose new generation never started (dependency or
/// rebuild failure) while the old unit is confirmed running: the final
/// commit keeps their old target instead of DNATing to the unstarted new
/// IP (ninth-review finding 11). An app with no old spec reads as closed.
pub(crate) fn effective_commit_specs(
    new_specs: &BTreeMap<String, EntrySpec>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed_apps: &BTreeSet<String>,
    committed_new: &BTreeSet<String>,
    keep_old: &BTreeSet<String>,
    final_all_new: bool,
) -> Vec<EntrySpec> {
    let mut out: Vec<EntrySpec> = Vec::new();
    if final_all_new {
        for (app, spec) in new_specs {
            if keep_old.contains(app) {
                if let Some(old) = old_specs.get(app) {
                    out.push(old.clone());
                }
                continue;
            }
            if !closed_apps.contains(app) {
                out.push(spec.clone());
            }
        }
    } else {
        let mut apps: BTreeSet<String> = BTreeSet::new();
        apps.extend(new_specs.keys().cloned());
        apps.extend(old_specs.keys().cloned());
        for app in apps {
            if closed_apps.contains(&app) {
                continue;
            }
            if committed_new.contains(&app) {
                if let Some(spec) = new_specs.get(&app) {
                    out.push(spec.clone());
                }
            } else if let Some(old) = old_specs.get(&app) {
                out.push(old.clone());
            }
        }
    }
    out.sort_by(|a, b| a.app.cmp(&b.app));
    out
}

pub(crate) fn commit_entry_specs(
    podman: &str,
    data: &Value,
    new_gen: &Path,
    state_dir: &Path,
    specs: &[EntrySpec],
    final_write: bool,
) -> Result<Option<Vec<String>>, String> {
    if specs.is_empty() {
        crate::entry::clear_nft_table()?;
        if final_write {
            // Ninth-review finding 4: removal failures are loud, never
            // discarded — a leftover file would resurrect the closed entry
            // on the next boot replay. Absence is fine (nothing to clear).
            remove_entry_file(&new_gen.join("entry/plan.json"))
                .map_err(|e| format!("entry commit clear plan.json failed: {e}"))?;
            remove_entry_file(&new_gen.join("nftables/dxp4800-entry.nft"))
                .map_err(|e| format!("entry commit clear dxp4800-entry.nft failed: {e}"))?;
        }
        return Ok(None);
    }
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for spec in specs {
        if let Some(prev) = seen.insert(spec.container_ip.clone(), spec.app.clone()) {
            return Err(format!(
                "entry commit: container IP collision {} between apps {} and {}",
                spec.container_ip, prev, spec.app
            ));
        }
    }
    let bridge_ifname = read_bridge_ifname(podman)?;
    if bridge_ifname != crate::entry::BRIDGE_INTERFACE_NAME {
        return Err(format!(
            "entry: live bridge interface {bridge_ifname:?} differs from pinned network-unit bridge {:?} (refusing inconsistent probe/commit/boot table names)",
            crate::entry::BRIDGE_INTERFACE_NAME
        ));
    }
    let lan = crate::entry::lan_ips(data);
    let nft = crate::entry::render_nft_with_ifname(specs, &lan, &bridge_ifname)?;
    // Claim entry VIPs on the live bridge before committing DNAT that
    // hairpins through them (fails loud; no silent unanswerable VIP).
    crate::entry::ensure_entry_vips(&bridge_ifname, specs)?;
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("entry commit staging dir failed: {e}"))?;
    if final_write {
        std::fs::create_dir_all(new_gen.join("nftables"))
            .map_err(|e| format!("entry commit nftables dir failed: {e}"))?;
        std::fs::create_dir_all(new_gen.join("entry"))
            .map_err(|e| format!("entry commit plan dir failed: {e}"))?;
        std::fs::write(new_gen.join("nftables/dxp4800-entry.nft"), nft.as_bytes())
            .map_err(|e| format!("entry commit nft write failed: {e}"))?;
        std::fs::write(
            new_gen.join("entry/plan.json"),
            crate::entry::plan_json(specs).as_bytes(),
        )
        .map_err(|e| format!("entry commit plan write failed: {e}"))?;
    }
    let commit_file = state_dir.join("entry-commit.nft");
    std::fs::write(&commit_file, nft.as_bytes())
        .map_err(|e| format!("entry commit staging write failed: {e}"))?;
    crate::entry::apply_nft_file(&commit_file)?;
    verify_nft_table_present()?;
    Ok(Some(specs.iter().map(|s| s.app.clone()).collect()))
}

fn verify_nft_table_present() -> Result<(), String> {
    let out = std::process::Command::new(crate::entry::nft_bin())
        .args(["list", "table", "inet", "dxp4800_entry"])
        .output()
        .map_err(|e| format!("nft readback spawn failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(2000)
            .collect::<String>();
        Err(format!(
            "nft list table inet dxp4800_entry readback failed: {detail}"
        ))
    }
}

/// Wait until the old generation's CTDB daemon has settled on the shared
/// two-generation node list before the new generation's ctdbd boots.
///
/// Both daemons entering recovery at the same moment each complete a solo
/// single-node recovery and then refuse each other forever (mutual
/// "Incoming queue active, rejecting connection", divergent generations:
/// a split-brain CTDB never auto-merges). The old daemon's add-node
/// recovery always completes solo while the new peer stays absent, so
/// booting the new ctdbd only after the old cluster is back to NORMAL
/// with both nodes configured lets the new node join the stable cluster
/// through a single joint recovery.
///
/// A failed exec or empty status output skips the wait: hermetic fixtures
/// stub podman, and an unreachable old container has no live daemon to
/// collide with (the direct probe then fails loud downstream as before).
/// Pure predicate for the CTDB join gate: the old generation has settled
/// when its `ctdb status` shows NORMAL recovery, the expected ACTIVE node
/// count, and the old IP listed OK. The count line may carry a tombstone
/// suffix (`Number of nodes:3 (including 1 deleted nodes)`): ctdbd counts
/// `# ip` tombstone slots as deleted nodes, so the active count (total
/// minus deleted) is compared, never the raw substring.
fn ctdb_old_settled_output(output: &str, old_ip: &str, expected_active: usize) -> bool {
    if !output.contains("Recovery mode:NORMAL (0)") {
        return false;
    }
    let mut nodes_field: Option<&str> = None;
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("Number of nodes:") {
            nodes_field = Some(rest.trim());
        }
    }
    let Some(field) = nodes_field else {
        return false;
    };
    if crate::entry::ctdb_active_node_count(field) != Some(expected_active as u64) {
        return false;
    }
    output
        .lines()
        .any(|l| l.contains(old_ip) && l.contains("OK"))
}

pub(crate) fn wait_old_ctdb_settled(
    podman: &str,
    app: &str,
    old_container: &str,
    old_ip: &str,
    expected_nodes: usize,
) -> Result<(), String> {
    let wait_secs = if allow_env() {
        std::env::var("DXP4800_CTDB_JOIN_WAIT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(120)
    } else {
        120
    };
    if wait_secs == 0 {
        eprintln!("site-converge: ctdb join gate for app {app} skipped (wait disabled)");
        return Ok(());
    }
    eprintln!(
        "site-converge: ctdb join gate for app {app}: waiting for old {old_container} to settle ({expected_nodes} nodes, NORMAL, {old_ip} OK)"
    );
    let start = Instant::now();
    let deadline = start + Duration::from_secs(wait_secs.max(1));
    let mut last: String;
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", old_container, "ctdb", "status"])
            .output()
            .map_err(|e| {
                format!("app {app}: cannot exec ctdb status in old container {old_container}: {e}")
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() && !stdout.trim().is_empty() {
            let settled = ctdb_old_settled_output(&stdout, old_ip, expected_nodes);
            if settled {
                eprintln!(
                    "site-converge: ctdb join gate for app {app} passed after {}s; starting new generation",
                    start.elapsed().as_secs()
                );
                return Ok(());
            }
            last = stdout.trim().chars().take(1200).collect();
        } else if out.status.success() {
            return Ok(());
        } else {
            last = format!(
                "exec failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .chars()
                    .take(400)
                    .collect::<String>()
            );
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "app {app}: old CTDB generation in {old_container} did not settle ({expected_nodes} nodes, NORMAL, {old_ip} OK) within {wait_secs}s; refusing to boot the new ctdbd into overlapping recoveries (split-brain): {last}"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Wait for the surviving CTDB daemon to prove healthy solo operation
/// after the old generation stops, then clear the overlap marker. The
/// marker must survive until this point: clearing it while the survivor
/// still lists the stopped peer as DISCONNECTED re-arms the lock-loss
/// fence, and the fence suicides the last generation standing. On
/// timeout the overlap is over anyway (old is stopped) but the survivor
/// is left fenced-suppressed until the 15min bound expires rather than
/// fencing the sole survivor on the spot.
pub(crate) fn wait_new_ctdb_solo(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
) -> Result<(), String> {
    fn env_secs(key: &str, default: u64) -> u64 {
        if allow_env() {
            std::env::var(key)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(default)
        } else {
            default
        }
    }
    let wait_secs = env_secs("DXP4800_CTDB_SOLO_WAIT_SECS", 60);
    if wait_secs == 0 {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(wait_secs.max(1));
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", new_container, "ctdb", "status"])
            .output();
        let last: String = match out {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                if crate::entry::ctdb_status_solo_healthy(&stdout) {
                    eprintln!(
                        "site-converge: ctdb solo gate for app {app} passed; survivor {new_ip} healthy single-node, overlap over"
                    );
                    return Ok(());
                }
                stdout.lines().take(4).collect::<Vec<_>>().join(" | ")
            }
            Ok(out) => format!("ctdb status rc={}", out.status.code().unwrap_or(-1)),
            Err(_) => String::from("podman exec failed"),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "app {app}: surviving CTDB in {new_container} did not become healthy single-node after old stop within {wait_secs}s (last: {last}); leaving overlap suppression until its bound expires rather than fencing the sole survivor"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Heal a wedged CTDB cross-generation join while the ready probe is
/// still polling: when the new daemon keeps reporting a peer as
/// DISCONNECTED/UNHEALTHY/INACTIVE across consecutive polls, the wedge
/// is dead transport, not a dead peer (stalled sessions that CTDB's
/// two-hour keepalive never reaps, plus the far side's "Incoming queue
/// active" refusal that rejects every 1s reconnect forever: a
/// split-brain neither side leaves on its own). Force-close the
/// cross-generation 4379 sockets on both containers so both daemons
/// handshake fresh and merge through one joint recovery.
///
/// Sockets to a down peer are useless by definition (CTDB reconnects on
/// its own every second), so the reset is safe even when the peer is
/// truly down; a 10s fresh-TCP probe is logged for diagnosis only.
/// Best-effort and never loud-fails the switch; the ready probe stays the
/// loud gate. `DXP4800_CTDB_WATCHDOG_SECS=0` disables the reset; the
/// grace/budget knobs are `ALLOW_ENV`-gated so hermetic fixtures stay
/// fast and deterministic.
///
/// Verdict: `Some(true)` only when the peer is observed healthy (with or
/// without a reset — the observation is the readback, never the `ss -K`
/// rc); `Some(false)` when the wedge persists at the deadline (loudly
/// logged as NOT verified, never recorded as a success); `None` when the
/// watchdog never observed (disabled, or the container went away, in
/// which case the probe itself is loud).
pub(crate) fn reset_wedged_ctdb_transport(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
    old_container: &str,
    old_ip: &str,
) -> Option<bool> {
    fn env_secs(key: &str, default: u64) -> u64 {
        if allow_env() {
            std::env::var(key)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(default)
        } else {
            default
        }
    }
    let budget_secs = env_secs("DXP4800_CTDB_WATCHDOG_SECS", 50);
    if budget_secs == 0 {
        return None;
    }
    // Give the daemons a short quiet period to join on their own; the
    // wedge forms ~7s after boot and the solo decision lands ~30s, so
    // the grace must be well under that (the old 60s grace missed the
    // critical window entirely). Two consecutive DISCONNECTED polls
    // still guard against resetting a merely slow handshake.
    // The whole watchdog (grace + budget) stays inside the 120s probe
    // window so joining it never delays rollback past the probe.
    let grace_secs = env_secs("DXP4800_CTDB_WATCHDOG_GRACE_SECS", 10);
    std::thread::sleep(Duration::from_secs(grace_secs));
    let deadline = Instant::now() + Duration::from_secs(budget_secs.max(1));
    let poll_secs = env_secs("DXP4800_CTDB_WATCHDOG_POLL_SECS", 10).max(1);
    let mut dead_polls: u32 = 0;
    // A peer reported down on consecutive polls is a persistent wedge,
    // not a transient reconnect: reset only then, and cool down after
    // each reset so the fresh handshake settles undisturbed.
    let mut wedged_polls: u32 = 0;
    let mut polls_since_reset: u32 = u32::MAX;
    let mut reset_ran = false;
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", new_container, "ctdb", "status"])
            .output();
        let Ok(out) = out else {
            break;
        };
        if !out.status.success() || out.stdout.is_empty() {
            // New container gone or daemon not answering (mid-rollback
            // stop, wedged exec): never reset blind; the probe is loud.
            // A few misses in a row mean the container is gone for good.
            dead_polls += 1;
            if dead_polls >= 3 {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: no ctdb status from {new_container} {dead_polls}x; stopping (rollback or dead container)"
                );
                return None;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_secs(poll_secs));
            continue;
        }
        dead_polls = 0;
        polls_since_reset = polls_since_reset.saturating_add(1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let wedged = crate::entry::ctdb_unhealthy_peer_ips(&stdout, new_ip);
        // A peer missing from the newcomer status is not a healthy peer:
        // the newcomer may simply not have learned it yet while the old
        // side still holds dead transport toward the join. Only a listed
        // and healthy peer proves the transport needs no reset.
        let old_listed = crate::entry::ctdb_status_lists_peer(&stdout, old_ip);
        if wedged.is_empty() && old_listed {
            if reset_ran {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: peer {old_ip} OK in {new_container} observed after reset; join verified by readback (not by the ss -K rc)"
                );
            } else {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: peer {old_ip} OK in {new_container}; transport reset not needed"
                );
            }
            return Some(true);
        }
        wedged_polls += 1;
        if wedged_polls < 2 {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: peer down or unlisted in {new_container} (1st poll); watching for a persistent wedge before touching transport"
            );
        } else if polls_since_reset < 2 {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: wedge persists but a reset ran {polls_since_reset} poll(s) ago; cooling down"
            );
        } else {
            reset_wedged_peers(
                podman,
                app,
                new_container,
                new_ip,
                old_container,
                old_ip,
                &wedged,
                !old_listed,
            );
            reset_ran = true;
            polls_since_reset = 0;
        }
        if Instant::now() >= deadline {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: wedge persists at deadline; join NOT verified (no success recorded; the probe and solo gates stay loud)"
            );
            return Some(false);
        }
        std::thread::sleep(Duration::from_secs(poll_secs));
    }
    // Podman spawn failure: unobserved (the probe is loud about it).
    None
}

/// Count 4379 sockets toward `far` inside `container` (both ss spellings).
/// Used to prove a reset actually had something to close: `ss -K`
/// succeeds with rc=0 even when nothing matched, so a bare rc is never a
/// success record.
fn ss_sockets_toward(podman: &str, container: &str, far: &str) -> Result<usize, String> {
    for filter in [
        format!("state all dst {far} dport = 4379"),
        format!("dst {far} dport = 4379"),
    ] {
        let args: Vec<&str> = std::iter::once("exec")
            .chain(std::iter::once(container))
            .chain(["ss", "-H"])
            .chain(filter.split_whitespace())
            .collect();
        match std::process::Command::new(podman).args(&args).output() {
            Ok(o) if o.status.success() => {
                return Ok(String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count());
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if filter.starts_with("state all") {
                    eprintln!(
                        "site-converge: ctdb join watchdog: ss count {filter} refused ({detail}); trying fallback filter"
                    );
                    continue;
                }
                return Err(format!("ss count refused ({detail})"));
            }
            Err(e) => return Err(format!("ss count exec failed ({e})")),
        }
    }
    Err("ss count unavailable (all filters refused)".to_string())
}

/// Kill 4379 sockets toward `far` inside `container` (both ss -K
/// spellings). Returns true ONLY when matching sockets existed and a
/// filter took effect: a no-match `ss -K` rc=0 is explicitly NOT success
/// (it is logged as nothing-to-reset), and an unavailable `ss` warns
/// once via `warned_no_ss` instead of every poll.
fn ss_kill_toward(
    podman: &str,
    app: &str,
    container: &str,
    far: &str,
    warned_no_ss: &mut bool,
) -> bool {
    let before = match ss_sockets_toward(podman, container, far) {
        Ok(n) => n,
        Err(e) => {
            if !*warned_no_ss {
                *warned_no_ss = true;
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: ss unavailable in {container} ({e}); join relies on CTDB reconnect only"
                );
            }
            return false;
        }
    };
    if before == 0 {
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: no 4379 sockets toward {far} in {container}; nothing to reset (not counted as a success)"
        );
        return false;
    }
    // `state all` reaps SYN-SENT reconnect attempts too, not just the
    // dead ESTABLISHED sessions; fall back to the bare filter on older
    // iproute2.
    let mut killed = false;
    for filter in [
        format!("state all dst {far} dport = 4379"),
        format!("dst {far} dport = 4379"),
    ] {
        let args: Vec<&str> = std::iter::once("exec")
            .chain(std::iter::once(container))
            .chain(["ss", "-K"])
            .chain(filter.split_whitespace())
            .collect();
        match std::process::Command::new(podman).args(&args).output() {
            Ok(o) if o.status.success() => {
                killed = true;
                break;
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr).trim().to_string();
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: ss -K {filter} in {container} refused ({detail}); trying fallback filter"
                );
            }
            Err(e) => {
                if !*warned_no_ss {
                    *warned_no_ss = true;
                    eprintln!(
                        "site-converge: ctdb join watchdog for app {app}: ss -K exec in {container} failed ({e}); leaving transport alone"
                    );
                }
                break;
            }
        }
    }
    if !killed {
        return false;
    }
    // Ninth-review finding 9: recount readback gates success. `ss -K`
    // rc=0 alone proves nothing (it succeeds with no match), so the
    // reset counts as a success only when the socket count actually
    // drops. A flat or growing count means the closure is NOT verified —
    // logged loudly, never recorded as a closed transport. An unreadable
    // recount fails closed the same way.
    let after = ss_sockets_toward(podman, container, far).unwrap_or(usize::MAX);
    if after < before {
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: closed {before} wedged 4379 socket(s) toward {far} in {container} ({after} present after; reconnects expected)"
        );
        return true;
    }
    eprintln!(
        "site-converge: ctdb join watchdog for app {app}: reset ran but 4379 socket count toward {far} in {container} did not decrease (before {before}, after {after}); closure NOT verified, no success recorded"
    );
    false
}

/// Force-close the cross-generation 4379 sockets so both daemons
/// handshake fresh: the newcomer drops sockets toward every wedged peer,
/// and the old generation drops sockets toward the NEWCOMER (never toward
/// itself — resetting toward its own IP touches the wrong transport half
/// and leaves the real wedge in place). Sockets to a DISCONNECTED peer
/// are useless by definition (CTDB reconnects on its own every second),
/// so the reset is safe even when the peer is truly down: at worst it
/// speeds up the next reconnect. Never touches LISTEN (a listen socket
/// has no remote peer, so `dst` skips it).
#[allow(clippy::too_many_arguments)]
fn reset_wedged_peers(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
    old_container: &str,
    old_ip: &str,
    wedged: &[String],
    old_absent: bool,
) {
    let mut warned_no_ss = false;
    for peer in wedged {
        // Diagnostic only (10s): distinguishes fully-dead TCP from a
        // slow/flaky path in the log; the reset below runs either way.
        let mesh = std::process::Command::new(podman)
            .args([
                "exec",
                new_container,
                "timeout",
                "10",
                "bash",
                "-c",
                &format!("exec 3<>/dev/tcp/{peer}/4379"),
            ])
            .output();
        let mesh_ok = mesh.map(|o| o.status.success()).unwrap_or(false);
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: peer {peer} still down in {new_container} (persistent wedge; fresh TCP 4379 {})",
            if mesh_ok { "answers" } else { "unreachable" },
        );
        ss_kill_toward(podman, app, new_container, peer, &mut warned_no_ss);
    }
    // The old side must reset toward the newcomer: resetting toward its
    // own IP (the old code) never touches the wedged half, and an absent
    // peer in the newcomer status is not a healthy peer (the old side
    // may still hold dead transport toward the join).
    if wedged.iter().any(|p| p == old_ip) || old_absent {
        if old_absent {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: peer {old_ip} absent from {new_container} status (not healthy, just unlisted); resetting old-side transport toward newcomer {new_ip}"
            );
        }
        ss_kill_toward(podman, app, old_container, new_ip, &mut warned_no_ss);
    }
    // Otherwise the old peer is implicated by no poll: nothing to reset there.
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

    fn close_spec(app: &str, ip: &str) -> crate::entry::EntrySpec {
        crate::entry::EntrySpec {
            app: app.to_string(),
            switch: "single-writer".to_string(),
            vip: "203.0.113.12".to_string(),
            container_ip: ip.to_string(),
            ports: vec![crate::entry::PortSpec {
                proto: "tcp".to_string(),
                port: 1791,
                scope: "lan".to_string(),
            }],
            probe: None,
            drain: None,
            instance_id: "testinst".to_string(),
            host_network: false,
        }
    }

    fn close_data() -> Value {
        serde_json::json!({"system": {"network": {"interfaces": {
            "lan0": {"address": "192.0.2.1/24"}
        }}}})
    }

    fn close_old_specs() -> BTreeMap<String, crate::entry::EntrySpec> {
        BTreeMap::from([
            ("keepy".to_string(), close_spec("keepy", "10.89.0.21")),
            ("blocky".to_string(), close_spec("blocky", "10.89.0.22")),
        ])
    }

    fn write_old_pair(gdir: &Path, specs: &[crate::entry::EntrySpec]) {
        let lan = crate::entry::lan_ips(&close_data());
        let nft =
            crate::entry::render_nft_with_ifname(specs, &lan, crate::entry::BRIDGE_INTERFACE_NAME)
                .unwrap();
        std::fs::create_dir_all(gdir.join("entry")).unwrap();
        std::fs::create_dir_all(gdir.join("nftables")).unwrap();
        std::fs::write(gdir.join("entry/plan.json"), crate::entry::plan_json(specs)).unwrap();
        std::fs::write(gdir.join("nftables/dxp4800-entry.nft"), nft.as_bytes()).unwrap();
    }

    #[test]
    fn close_generation_entries_nft_failure_removes_nft_loud() {
        // Eighth-review finding 4: a failed nft replace must not leave
        // the old pair warm — boot replay applies the nft file, so the
        // blocked entry would revive. Fail-before: the old code left the
        // old nft in place and returned loud for a next-converge retry,
        // leaving resurrection on any reboot before the retry.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f4a-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        // Inject an nft write failure a permission bit cannot express as
        // root: a directory at the replace tmp path fails the tmp write
        // while the nft file itself stays removable, so the best-effort
        // removal fallback runs.
        let tmp = gdir.join(format!("nftables/dxp4800-entry.tmp-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        let closed = BTreeSet::from(["blocky".to_string()]);
        let err = close_generation_entries(Some(&gdir), &close_old_specs(), &closed, &close_data())
            .unwrap_err();
        assert!(err.contains("nft"), "nft failure must be loud: {err}");
        // Replay safety: the nft is gone, so boot replay reads the entry
        // as closed instead of resurrecting the blocked target.
        assert!(
            !gdir.join("nftables/dxp4800-entry.nft").exists(),
            "nft must be removed when its replace fails (absent reads as closed at replay)"
        );
        // The plan stays stale (blocked app still listed) and is rewritten
        // by the loud degraded retry next converge; the plan is never what
        // replay applies. Clean up the injected tmp dir first.
        std::fs::remove_dir(&tmp).unwrap();
        let plan = std::fs::read_to_string(gdir.join("entry/plan.json")).unwrap();
        assert!(
            plan.contains("blocky"),
            "plan failure must surface on the retry, not here: {plan}"
        );
        // No tmp litter left behind by the failed replace.
        let litter: Vec<_> = std::fs::read_dir(gdir.join("nftables"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .filter(|n| n.to_string_lossy().contains("tmp-"))
            .collect();
        assert!(
            litter.is_empty(),
            "failed replace left tmp litter: {litter:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn close_data_no_lan() -> Value {
        serde_json::json!({"system": {"network": {"interfaces": {}}}})
    }

    fn without_nft_hook<T>(f: impl FnOnce() -> T) -> T {
        // Live nft actions run in production or in fixtures with an
        // explicit hook: prove the hermetic no-hook path by entering
        // fixture mode without a hook for the duration of the closure,
        // then restoring whatever the ambient environment had.
        let saved_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
        let saved_bin = std::env::var("DXP4800_NFT_BIN").ok();
        unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
        unsafe { std::env::remove_var("DXP4800_NFT_BIN") };
        let out = f();
        match saved_allow {
            Some(v) => unsafe { std::env::set_var("DXP4800_ALLOW_ENV", v) },
            None => unsafe { std::env::remove_var("DXP4800_ALLOW_ENV") },
        }
        match saved_bin {
            Some(v) => unsafe { std::env::set_var("DXP4800_NFT_BIN", v) },
            None => unsafe { std::env::remove_var("DXP4800_NFT_BIN") },
        }
        out
    }

    #[test]
    fn close_and_apply_render_failure_names_live_untouched_without_hook() {
        // Tenth-review finding 3: a render failure with no nft hook
        // leaves the live table alone (nothing to close it with); the
        // error must say the live view is untouched instead of
        // implying closure. Fail-before: the old `?` propagated the
        // bare render error with no live statement.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f3u-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        let err = without_nft_hook(|| {
            close_and_apply_old_entries(
                Some(&gdir),
                &close_old_specs(),
                &closed,
                &close_data_no_lan(),
            )
            .unwrap_err()
        });
        assert!(
            err.contains("live table untouched (no nft hook"),
            "render failure must name the untouched live table: {err}"
        );
        // Replay safety from the ninth-review fallback is preserved: the
        // nft is removed so boot replay reads closed.
        assert!(
            !gdir.join("nftables/dxp4800-entry.nft").exists(),
            "failed render must still remove the nft (absent reads as closed at replay)"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_generation_entries_writes_closed_pair() {
        // Happy path: both files agree that the blocked entry is closed.
        // (Boot replay applies the nft file.)
        let root = std::env::temp_dir().join(format!("dxp4800-close-f4b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        close_generation_entries(Some(&gdir), &close_old_specs(), &closed, &close_data()).unwrap();
        let plan = std::fs::read_to_string(gdir.join("entry/plan.json")).unwrap();
        assert!(
            !plan.contains("blocky") && plan.contains("keepy"),
            "plan must close the blocked app: {plan}"
        );
        let nft = std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap();
        assert!(
            !nft.contains("10.89.0.22") && nft.contains("10.89.0.21"),
            "nft must close the blocked target: {nft}"
        );
        let _ = std::fs::remove_dir_all(&root);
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

    /// Fake podman for the ss tests: logs every invocation, answers the
    /// socket-count query with `$SS_COUNT_LINES`, and always exits 0 for
    /// `ss -K` (rc=0 even on no match — the very trap under test).
    fn fake_podman_ss(dir: &std::path::Path, var: &str, count_lines: &str) -> std::path::PathBuf {
        let fake = dir.join("podman");
        let log = dir.join("podman.log");
        std::fs::write(
            &fake,
            format!(
                "#!/usr/bin/env bash\necho \"podman $*\" >> \"{log}\"\nif [[ \"$*\" == *\" -K \"* ]]; then exit 0; fi\nprintf '%s' \"${var}\"\nexit 0\n",
                log = log.display(),
                var = var,
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var(var, count_lines) };
        fake
    }

    #[test]
    fn ss_kill_no_match_is_not_a_success() {
        // Eighth-review finding 6: `ss -K` exits 0 with no match, so the
        // old code recorded a reset success and claimed "reconnect fresh"
        // without closing anything. Fail-before: the old body returned
        // true here (kill rc=0); the fixed gate counts first and refuses.
        let dir = std::env::temp_dir().join(format!("dxp4800-sskill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss(&dir, "SS_COUNT_LINES_A", "");
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(!killed, "no-match ss -K must not count as a success");
        assert!(!warned, "no-match is not an unavailable ss");
        let log = std::fs::read_to_string(dir.join("podman.log")).unwrap();
        assert!(
            log.contains(" ss "),
            "the count query must run before any success claim: {log}"
        );
        assert!(
            !log.contains(" -K "),
            "no kill may run when nothing matched: {log}"
        );
        unsafe { std::env::remove_var("SS_COUNT_LINES_A") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fake podman for recount-gated ss tests: the first socket-count
    /// query answers `$BEFORE_VAR`, every later count query answers
    /// `$AFTER_VAR` (empty string = no sockets), and `ss -K` always
    /// exits 0. A call counter in the dir separates the before-count
    /// from the recount.
    fn fake_podman_ss_recount(
        dir: &std::path::Path,
        before_var: &str,
        before: &str,
        after_var: &str,
        after: &str,
    ) -> std::path::PathBuf {
        let fake = dir.join("podman");
        let log = dir.join("podman.log");
        let cnt = dir.join("count");
        std::fs::write(
            &fake,
            format!(
                "#!/usr/bin/env bash\necho \"podman $*\" >> \"{log}\"\nif [[ \"$*\" == *\" -K \"* ]]; then exit 0; fi\nn=$(cat \"{cnt}\" 2>/dev/null || echo 0)\necho $((n+1)) > \"{cnt}\"\nif [[ \"$n\" == 0 ]]; then printf '%s' \"${before_var}\"; else printf '%s' \"${after_var}\"; fi\nexit 0\n",
                log = log.display(),
                cnt = cnt.display(),
                before_var = before_var,
                after_var = after_var,
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var(before_var, before) };
        unsafe { std::env::set_var(after_var, after) };
        fake
    }

    #[test]
    fn ss_kill_success_requires_recount_decrease() {
        // Ninth-review finding 9: `ss -K` rc=0 alone is not success; the
        // recount must show the count dropped. Fail-before: the old body
        // returned true here (kill rc=0 with a flat count).
        let dir = std::env::temp_dir().join(format!("dxp4800-ssrec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_REC_BEFORE",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
            "SS_REC_AFTER",
            "",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(killed, "a recount decrease must count as a success");
        unsafe { std::env::remove_var("SS_REC_BEFORE") };
        unsafe { std::env::remove_var("SS_REC_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ss_kill_flat_recount_is_not_a_success() {
        // Ninth-review finding 9: kill rc=0 with a flat recount must not
        // record a closure success. Fail-before: the old body returned
        // true and logged "closed N wedged sockets" here.
        let dir = std::env::temp_dir().join(format!("dxp4800-ssflat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_FLAT_BEFORE",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
            "SS_FLAT_AFTER",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(
            !killed,
            "a flat recount must not count as a closed transport"
        );
        unsafe { std::env::remove_var("SS_FLAT_BEFORE") };
        unsafe { std::env::remove_var("SS_FLAT_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ss_kill_with_matching_sockets_kills() {
        // Guard against a vacuous always-false gate: real matches still
        // reset, and the recount readback runs. The recount must show the
        // decrease (ninth-review finding 9), so this uses the
        // before/after fake with sockets gone after the kill.
        let dir = std::env::temp_dir().join(format!("dxp4800-sskill2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_COUNT_LINES_B",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\n",
            "SS_COUNT_LINES_B_AFTER",
            "",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(killed, "matching sockets must still be reset");
        let log = std::fs::read_to_string(dir.join("podman.log")).unwrap();
        assert!(log.contains(" -K "), "kill must run on match: {log}");
        unsafe { std::env::remove_var("SS_COUNT_LINES_B") };
        unsafe { std::env::remove_var("SS_COUNT_LINES_B_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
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

    fn settled_status(count_line: &str, recovery: &str, nodes: &str) -> String {
        format!("{count_line}\n{nodes}\nGeneration:1722097466\nSize:2\n{recovery}\nLeader:1\n")
    }

    #[test]
    fn join_gate_accepts_plain_two_node_settled() {
        let st = settled_status(
            "Number of nodes:2",
            "Recovery mode:NORMAL (0)",
            "pnn:0 10.89.183.30 OK\npnn:1 10.89.119.30 OK (THIS NODE)",
        );
        assert!(ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_accepts_tombstone_suffixed_count() {
        // Fail-before: the legacy `contains("Number of nodes:2")` check
        // rejects this real second-switch status (CI: gen3 probe window),
        // even though both daemons agree on the active set. ctdbd counts
        // the `# ip` tombstone as a deleted slot, so the active count
        // (3 - 1 = 2) must be compared.
        let st = settled_status(
            "Number of nodes:3 (including 1 deleted nodes)",
            "Recovery mode:NORMAL (0)",
            "pnn:1 10.89.119.30 OK (THIS NODE)\npnn:2 10.89.137.30 UNKNOWN",
        );
        assert!(ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_rejects_recovering_old_generation() {
        let st = settled_status(
            "Number of nodes:3 (including 1 deleted nodes)",
            "Recovery mode:RECOVERY (1)",
            "pnn:1 10.89.119.30 OK (THIS NODE)\npnn:2 10.89.137.30 UNKNOWN",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_rejects_active_count_mismatch() {
        let st = settled_status(
            "Number of nodes:3 (including 2 deleted nodes)",
            "Recovery mode:NORMAL (0)",
            "pnn:2 10.89.137.30 OK (THIS NODE)",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.119.30", 2));
        assert!(!ctdb_old_settled_output(&st, "10.89.137.30", 2));
    }

    #[test]
    fn join_gate_rejects_old_ip_not_ok() {
        let st = settled_status(
            "Number of nodes:2",
            "Recovery mode:NORMAL (0)",
            "pnn:0 10.89.183.30 DISCONNECTED\npnn:1 10.89.119.30 OK (THIS NODE)",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.183.30", 2));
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
