//! Generation entry close/commit planning (split from switch).

use super::*;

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
/// bridge and can never be switched safely — with one exception: the same
/// app reusing its own IP while its old unit is verified down (a fenced
/// or crashed survivor). Then the bridge never holds both generations at
/// once and the switch is strictly sequential; anything else (old still
/// up, or a different app) stays fatal. `old_down` must name only
/// confirmed-inactive old units (fail-closed: unknown liveness never
/// lands here).
pub fn check_generation_ip_collisions(
    new_specs: &BTreeMap<String, EntrySpec>,
    old_specs: &BTreeMap<String, EntrySpec>,
    old_units: &BTreeMap<String, (String, Option<String>)>,
    old_down: &BTreeSet<String>,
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
            if old_down.contains(app) {
                eprintln!(
                    "site-converge: allowing same-IP sequential replacement for app {app} ({} reuses the verified-down old unit's address; no overlap possible)",
                    spec.container_ip
                );
                continue;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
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
}
