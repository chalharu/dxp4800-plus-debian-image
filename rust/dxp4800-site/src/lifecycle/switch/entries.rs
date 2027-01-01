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

/// Discriminate a ctdb newcomer's missing entry spec so the operator can
/// tell the three causes apart without guessing:
/// - the new generation has no `entry/plan.json` at all (render dropped
///   every spec: images unpulled at render time, pulled later in phase 2);
/// - the plan exists but is corrupt/unreadable, or parses yet carries no
///   usable spec for this app (render gap or corrupt entry);
/// - whether any older generation ever carried a spec (first render still
///   pending) or the new generation dropped one the old generation had
///   (re-render pending; the next converge heals it once the image pulls).
pub fn newcomer_missing_spec_cause(
    new_gen: &Path,
    name: &str,
    old_specs: &BTreeMap<String, EntrySpec>,
) -> String {
    let plan_path = new_gen.join("entry/plan.json");
    let old_hint = if old_specs.contains_key(name) {
        "the old generation still carries a spec for this app (the new generation dropped it; next converge re-renders after the pull)"
    } else {
        "no generation has carried a spec for this app yet (first render pending after the image pull)"
    };
    let text = match std::fs::read_to_string(&plan_path) {
        Err(_) => {
            return format!(
                "the new generation has no entry/plan.json at all (render dropped every spec); {old_hint}"
            );
        }
        Ok(t) => t,
    };
    let parsed: Value = match serde_json::from_str(&text) {
        Err(e) => {
            return format!("the new generation entry/plan.json is corrupt ({e}); {old_hint}");
        }
        Ok(v) => v,
    };
    let entry = parsed.get(name);
    if entry.is_none() {
        return format!(
            "the new generation entry/plan.json has no {name} entry (render dropped it although the contract resolves now); {old_hint}"
        );
    }
    match serde_json::from_value::<EntrySpec>(entry.cloned().unwrap()) {
        Err(e) => format!(
            "the new generation entry/plan.json carries an unparsable {name} entry ({e}); {old_hint}"
        ),
        Ok(_) => format!(
            "the new generation entry/plan.json carries an entry for {name} that failed spec validation; {old_hint}"
        ),
    }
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

/// Names actively enabled in the site config (`enabled: true`).
/// Only these may keep DNAT in a rewritten close pair: the schema
/// requires `enabled` to be a boolean and the engine activates solely
/// `enabled == true`, so `false`, a missing key, or absence from the
/// config (a deleted app) all read as not-enabled here — fail-closed,
/// consistent with generation and schema. A config WITHOUT an apps
/// array carries no enablement information at all: fail-closed, nothing
/// is enabled, so a rewritten close pair drops every old spec instead of
/// keeping the whole old table (a missing array must never read as
/// "keep everything warm"). Production data always carries the
/// schema-required array; hermetic fixtures must carry an apps array too.
fn enabled_apps(data: &Value) -> BTreeSet<String> {
    data.get("apps")
        .and_then(Value::as_array)
        .map(|apps| {
            apps.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter_map(|a| a.get("name").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn close_generation_entries(
    old_gen: Option<&Path>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed: &BTreeSet<String>,
    data: &Value,
) -> Result<bool, String> {
    let Some(gdir) = old_gen else {
        return Ok(false);
    };
    let enabled = enabled_apps(data);
    // Fast path with byte-identical outcome to the old closed-empty
    // no-op: nothing in the close set and every old spec stays enabled
    // (host-network specs never reach pair files, same as the stored
    // pair). The exclusion below still runs whenever closed is
    // non-empty or an app lost enablement (twelfth-review finding 1).
    let removes_any = old_specs
        .iter()
        .any(|(a, s)| closed.contains(a) || s.host_network || !enabled.contains(a.as_str()));
    if !removes_any {
        return Ok(false);
    }
    let mut specs: Vec<EntrySpec> = old_specs
        .iter()
        .filter(|(a, s)| !closed.contains(*a) && !s.host_network && enabled.contains(a.as_str()))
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
        // NAS-62: the sni view closes with the same set (removes the sni
        // file when no routes survive).
        close_sni_view(gdir, &closed.iter().cloned().collect::<Vec<_>>(), data)?;
        return Ok(true);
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
    // NAS-62: the sni view closes with the same set.
    close_sni_view(gdir, &closed.iter().cloned().collect::<Vec<_>>(), data)?;
    Ok(true)
}

/// Read back that no close-set app survives in the old generation's nft
/// file (fourteenth-review finding 1): after a degraded re-close the
/// file pair must not carry DNAT for any app in the rollback's close set
/// — otherwise boot replay would resurrect a dead target. Only the nft
/// file is read back: boot replay applies the nft, never the plan, and
/// the render-failure fallback deliberately leaves a stale plan for the
/// loud degraded retry next converge. Returns loud on the first survivor
/// found.
pub(crate) fn verify_close_set_absent_from_files(
    old_gen: Option<&Path>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed: &BTreeSet<String>,
) -> Result<(), String> {
    let Some(gdir) = old_gen else {
        return Ok(());
    };
    let nft_text =
        std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap_or_default();
    // NAS-62: the sni table must not route closed backends either
    // (their container IPs appear in its divert mark rules and DNAT
    // targets only the proxy, so any survivor IP here is a leak).
    let sni_text =
        std::fs::read_to_string(gdir.join("nftables/dxp4800-sni.nft")).unwrap_or_default();
    for app in closed {
        let Some(spec) = old_specs.get(app) else {
            continue;
        };
        if !spec.container_ip.is_empty() && nft_text.contains(spec.container_ip.as_str()) {
            return Err(format!(
                "close-set readback failed: app {app} IP {} still present in the old generation nft file after close (boot replay would resurrect it)",
                spec.container_ip
            ));
        }
        if !spec.container_ip.is_empty() && sni_text.contains(spec.container_ip.as_str()) {
            return Err(format!(
                "close-set readback failed: app {app} IP {} still present in the old generation sni nft file after close (boot replay would resurrect it via the proxy)",
                spec.container_ip
            ));
        }
    }
    Ok(())
}

/// NAS-62: close the sni view for closed apps. Rebuilds the old sni nft
/// from the old sni-443 table minus closed apps (removes the file when no
/// routes survive). Returns true when an sni table was present. The
/// sni-443 table already carries resolved hostnames, so no param
/// resolution is needed here.
pub(crate) fn close_sni_view(
    old_gen: &Path,
    closed: &[String],
    data: &Value,
) -> Result<bool, String> {
    let doc_path = old_gen.join("entry/sni-443.json");
    let doc_text = match std::fs::read_to_string(&doc_path) {
        Ok(t) => t,
        Err(_) => return Ok(false),
    };
    let doc: Value = serde_json::from_str(&doc_text).map_err(|e| {
        format!(
            "closed sni table parse failed for {}: {e}",
            doc_path.display()
        )
    })?;
    let table = doc
        .get("table")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let proxy_ip = doc
        .get("proxy_ip")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0.0");
    // Mirror the entry close: disabled apps close too, even when the
    // close set does not name them.
    let enabled = enabled_apps(data);
    let mut routes: Vec<crate::entry::sni::SniRoute> = Vec::new();
    for row in &table {
        let app = row.get("app").and_then(Value::as_str).unwrap_or("");
        if app.is_empty() || closed.iter().any(|c| c == app) || !enabled.contains(app) {
            continue;
        }
        let hostnames = row
            .get("hostnames")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        routes.push(crate::entry::sni::SniRoute {
            app: app.to_string(),
            hostnames,
            scope: row
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("lan")
                .to_string(),
            client_ip: row
                .get("client_ip")
                .and_then(Value::as_str)
                .unwrap_or("proxy")
                .to_string(),
            container_ip: row
                .get("container_ip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            port: row.get("port").and_then(Value::as_u64).unwrap_or(443) as u16,
        });
    }
    let sni_path = old_gen.join("nftables/dxp4800-sni.nft");
    if routes.is_empty() {
        if sni_path.is_file() {
            std::fs::remove_file(&sni_path).map_err(|e| {
                format!(
                    "closed sni nft remove failed for {}: {e}",
                    sni_path.display()
                )
            })?;
        }
        return Ok(true);
    }
    let lan = crate::entry::lan_ipv4_ips(data);
    let (instance, _) = crate::entry::sni::proxy_identity(&routes);
    let nft = crate::entry::sni::render_sni_nft(
        &routes,
        &lan,
        crate::entry::BRIDGE_INTERFACE_NAME,
        proxy_ip,
        crate::entry::sni::proxy_mark(&instance),
    )
    .map_err(|e| format!("closed sni nft rebuild failed: {e}"))?;
    std::fs::write(&sni_path, nft).map_err(|e| {
        format!(
            "closed sni nft write failed for {}: {e}",
            sni_path.display()
        )
    })?;
    Ok(true)
}

/// Apply the already-closed old-generation file view to the live table
/// (or clear the table when no file remains — all closed), so file and
/// live views agree. Returns `Ok` without touching the host when live
/// actions are disabled (fixture without a hook). A live re-apply
/// failure does NOT return the bare file error: the files are closed
/// but live still carries the pre-close view with blocked entries open,
/// so the fallback clears live and says so loudly; a failed fallback
/// names the LIVE MISMATCH explicitly (eleventh-review finding 7).
fn apply_closed_view_live(old_gen: Option<&Path>) -> Result<(), String> {
    if !live_nft_enabled() {
        return Ok(());
    }
    let Some(gdir) = old_gen else {
        return Ok(());
    };
    let nft_path = gdir.join("nftables/dxp4800-entry.nft");
    if nft_path.is_file() {
        if let Err(e) = crate::entry::apply_nft_file(&nft_path) {
            match crate::entry::clear_nft_table() {
                Ok(()) => {
                    return Err(format!(
                        "closed-entry live re-apply failed ({e}); live entry table cleared as fallback so blocked entries stay closed live; next converge rewrites the full consistent pair"
                    ));
                }
                Err(le) => {
                    return Err(format!(
                        "closed-entry live re-apply failed ({e}); LIVE MISMATCH: live clear also failed ({le}) so the live table still carries the pre-close view with blocked entries open; next converge must re-close before serving"
                    ));
                }
            }
        }
    } else {
        // All closed: the file pair is gone. Clear live too so a dead
        // generation's DNAT cannot linger; a successful delete IS the
        // readback (the table must be absent afterwards).
        crate::entry::clear_nft_table().map_err(|e| format!("closed-entry live clear failed ({e}); the file pair is gone but live still carries the pre-close view with blocked entries open (LIVE MISMATCH); next converge must re-close before serving"))?;
        // NAS-62: the sni view closes with the files (same safe
        // direction: absent reads as closed at replay) — only when the
        // old generation carried an sni view (zero sni nft calls
        // otherwise).
        if let Some(gdir) = old_gen
            && (gdir.join("nftables/dxp4800-sni.nft").is_file()
                || gdir.join("entry/sni-443.json").is_file())
        {
            super::sni_proxy::clear_sni_nft_table().map_err(|e| format!("closed-sni live clear failed ({e}); the sni pair is gone but live still carries the pre-close sni view (LIVE MISMATCH); next converge must re-close before serving"))?;
        }
        return Ok(());
    }
    verify_nft_table_present()
        .map_err(|e| format!("{e}; live table could not be read back after close"))?;
    // NAS-62: the sni view follows the same file/live agreement (apply
    // the rebuilt sni file, or clear when no routes survived).
    apply_closed_sni_view_live(old_gen)?;
    Ok(())
}

/// NAS-62 mirror of the entry close for the sni table: apply the rebuilt
/// sni file live, or clear the live sni table when no file remains. Same
/// fallback discipline (clear live loudly on re-apply failure).
fn apply_closed_sni_view_live(old_gen: Option<&Path>) -> Result<(), String> {
    if !live_nft_enabled() {
        return Ok(());
    }
    let Some(gdir) = old_gen else {
        return Ok(());
    };
    // NAS-62: SNI-less old generations make zero sni nft calls (no view
    // to apply or clear). Only a generation that carried an sni table
    // (nft file or its sni-443 source) touches the live sni table.
    if !gdir.join("nftables/dxp4800-sni.nft").is_file()
        && !gdir.join("entry/sni-443.json").is_file()
    {
        return Ok(());
    }
    let sni_path = gdir.join("nftables/dxp4800-sni.nft");
    if sni_path.is_file() {
        if let Err(e) = crate::entry::apply_nft_file(&sni_path) {
            match super::sni_proxy::clear_sni_nft_table() {
                Ok(()) => {
                    return Err(format!(
                        "closed-sni live re-apply failed ({e}); live sni table cleared as fallback so blocked backends stay closed live; next converge rewrites the full consistent pair"
                    ));
                }
                Err(le) => {
                    return Err(format!(
                        "closed-sni live re-apply failed ({e}); LIVE MISMATCH: live sni clear also failed ({le}) so the live table still carries the pre-close sni view with blocked backends open; next converge must re-close before serving"
                    ));
                }
            }
        }
    } else {
        super::sni_proxy::clear_sni_nft_table().map_err(|e| format!("closed-sni live clear failed ({e}); the sni pair is gone but live still carries the pre-close sni view with blocked backends open (LIVE MISMATCH); next converge must re-close before serving"))?;
        return Ok(());
    }
    super::sni_proxy::verify_sni_nft_present()
        .map_err(|e| format!("{e}; live sni table could not be read back after close"))?;
    // The rebuilt DNAT points at this generation's proxy IP: steer marked
    // egress there too (no-op for proxy-only files).
    super::sni_proxy::ensure_sni_return_for_file(crate::entry::BRIDGE_INTERFACE_NAME, &sni_path)
        .map_err(|e| format!("{e}; live sni return path could not be ensured after close"))?;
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
        // NAS-62: the sni files may already be closed above while live
        // still carries the pre-close sni view, so clear both tables —
        // but only when the old generation carried an sni view (SNI-less
        // generations make zero sni nft calls). A failed sni clear is
        // loud alongside the entry outcome.
        let sni_cleared = match old_gen {
            Some(gdir)
                if gdir.join("nftables/dxp4800-sni.nft").is_file()
                    || gdir.join("entry/sni-443.json").is_file() =>
            {
                super::sni_proxy::clear_sni_nft_table()
            }
            _ => Ok(()),
        };
        let sni_note = match &sni_cleared {
            Ok(()) => "live sni table cleared as fallback too".to_string(),
            Err(se) => format!("LIVE MISMATCH: live sni clear also failed ({se})"),
        };
        match crate::entry::clear_nft_table() {
            Ok(()) => {
                return Err(format!(
                    "{e}; live entry table cleared as fallback so blocked entries stay closed live ({sni_note}); next converge rewrites the full consistent pair"
                ));
            }
            Err(le) => {
                return Err(format!(
                    "{e}; LIVE MISMATCH: live clear also failed ({le}) so the live table still carries the pre-close view with blocked entries open ({sni_note}); next converge must re-close before serving"
                ));
            }
        }
    }
    // Twelfth-review finding 1: the live table is ALWAYS re-applied when
    // the hook exists — not only when the file close changed something.
    // A previous close may have written the files while its live apply
    // failed or was skipped, leaving live stale-open; skipping live on a
    // files-unchanged rerun would cement that staleness silently. The
    // re-apply is idempotent (same content) and rollback paths are
    // degraded-path-only, so the extra transaction is bounded. Without
    // the hook this is a no-op and hermetic tests keep files-only
    // behavior. (The dnat_committed files-only branch in rollback_switch
    // is untouched: there the running new generation owns live state.)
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
///
/// Thirteenth-review finding 1: both branches additionally keep ONLY
/// apps the current config enables (`enabled == true`). The old specs
/// come from the previous generation's pair, which still carries apps
/// the operator has since disabled or deleted; emitting those old specs
/// in a progress commit would re-inject dead DNAT live (and a rollback
/// restore failure would leave it stranded open). The enabled set is
/// fail-closed like the close path: a missing apps array enables nothing
/// (fixtures must carry the array), anything else must read
/// `enabled == true`.
pub(crate) fn effective_commit_specs(
    new_specs: &BTreeMap<String, EntrySpec>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed_apps: &BTreeSet<String>,
    committed_new: &BTreeSet<String>,
    keep_old: &BTreeSet<String>,
    final_all_new: bool,
    data: &Value,
) -> Vec<EntrySpec> {
    let enabled = enabled_apps(data);
    let is_enabled = |app: &str| enabled.contains(app);
    let mut out: Vec<EntrySpec> = Vec::new();
    if final_all_new {
        for (app, spec) in new_specs {
            if !is_enabled(app) {
                continue;
            }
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
            if !is_enabled(&app) {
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
                sni: None,
            }],
            probe: None,
            drain: None,
            instance_id: "testinst".to_string(),
            host_network: false,
        }
    }

    fn close_data() -> Value {
        serde_json::json!({
            "system": {"network": {"interfaces": {
                "lan0": {"address": "192.0.2.1/24"}
            }}},
            "apps": [
                {"name": "keepy", "enabled": true},
                {"name": "blocky", "enabled": true},
            ],
        })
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
        // Apps array present (fail-closed needs enablement info) but no
        // LAN interfaces, so the nft render fails after the filter keeps
        // the enabled survivors.
        serde_json::json!({
            "system": {"network": {"interfaces": {}}},
            "apps": [
                {"name": "keepy", "enabled": true},
                {"name": "blocky", "enabled": true},
            ],
        })
    }

    /// Serializes all tests that mutate the nft-hook environment so parallel
    /// test threads cannot observe each other's hook configuration.
    static NFT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn without_nft_hook<T>(f: impl FnOnce() -> T) -> T {
        // Live nft actions run in production or in fixtures with an
        // explicit hook: prove the hermetic no-hook path by entering
        // fixture mode without a hook for the duration of the closure,
        // then restoring whatever the ambient environment had.
        let _lock = NFT_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

    /// Stateful fake nft for live-table readback: `-f file` applies the
    /// file as the live table, `list` prints it (fails when absent),
    /// `delete` clears it. `fail_apply`/`fail_delete` inject the
    /// corresponding failure. Env is restored afterwards.
    fn with_fake_nft<T>(
        tag: &str,
        fail_apply: bool,
        fail_delete: bool,
        f: impl FnOnce(&std::path::Path) -> T,
    ) -> T {
        // Same hook-env lock as without_nft_hook: parallel test threads
        // must not interleave hook set/remove with a running close.
        let _lock = NFT_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root =
            std::env::temp_dir().join(format!("dxp4800-fakenft-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let state = root.join("applied.nft");
        // NAS-49: the fake nft binary goes through the shared dispatcher
        // (see crate::test_stub) so no test ever execs a freshly-written
        // file. The body stays byte-identical; only the delivery changes.
        // NAS-62: the fake is table-aware (entry vs sni state files) so
        // sni-table operations in shared close/rollback paths never clobber
        // the entry state the older assertions read back.
        let sni_state = root.join("applied-sni.nft");
        let body = format!(
            r#"#!/bin/sh
STATE="{state}"
SNISTATE="{sni_state}"
if [ "$1" = "-f" ]; then
  if [ "{fail_apply}" = "true" ]; then echo "fake nft: apply failed" >&2; exit 1; fi
  if grep -q "table ip dxp4800_sni" "$2" 2>/dev/null; then cp "$2" "$SNISTATE"; else cp "$2" "$STATE"; fi
  exit 0
fi
if [ "$1" = "delete" ]; then
  if [ "{fail_delete}" = "true" ]; then echo "fake nft: delete failed" >&2; exit 1; fi
  if [ "$4" = "dxp4800_sni" ]; then rm -f "$SNISTATE"; else rm -f "$STATE"; fi
  exit 0
fi
if [ "$1" = "list" ]; then
  if [ "$4" = "dxp4800_sni" ]; then
    if [ -f "$SNISTATE" ]; then cat "$SNISTATE"; exit 0; fi
    echo "table ip dxp4800_sni not found" >&2
    exit 1
  fi
  if [ -f "$STATE" ]; then cat "$STATE"; exit 0; fi
  echo "table inet dxp4800_entry not found" >&2
  exit 1
fi
echo "fake nft: unsupported $*" >&2
exit 1
"#,
            state = state.display(),
            sni_state = sni_state.display(),
            fail_apply = fail_apply,
            fail_delete = fail_delete,
        );
        let script = crate::test_stub::exec_stub(&root, "fake-nft", &body);
        let saved_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
        let saved_bin = std::env::var("DXP4800_NFT_BIN").ok();
        unsafe {
            std::env::set_var("DXP4800_ALLOW_ENV", "1");
            std::env::set_var("DXP4800_NFT_BIN", script.as_os_str());
        }
        let out = f(&state);
        unsafe {
            match saved_allow {
                Some(v) => std::env::set_var("DXP4800_ALLOW_ENV", v),
                None => std::env::remove_var("DXP4800_ALLOW_ENV"),
            }
            match saved_bin {
                Some(v) => std::env::set_var("DXP4800_NFT_BIN", v),
                None => std::env::remove_var("DXP4800_NFT_BIN"),
            }
        }
        let _ = std::fs::remove_dir_all(&root);
        out
    }

    fn close_data_with_disabled() -> Value {
        serde_json::json!({
            "system": {"network": {"interfaces": {"lan0": {"address": "192.0.2.1/24"}}}},
            "apps": [
                {"name": "keepy", "enabled": true},
                {"name": "disabld", "enabled": false},
                {"name": "blocky", "enabled": true},
            ],
        })
    }

    #[test]
    fn close_and_apply_excludes_disabled_from_files_and_live() {
        // Eleventh-review finding 3: an explicitly disabled app must not
        // be resurrected by a close — neither in the rewritten pair nor
        // in the live table (read back from the stateful fake, not the
        // files). Fail-before: the old filter kept every non-closed spec,
        // so the disabled DNAT came back both on disk and live.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f3d-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let mut specs = close_old_specs();
        specs.insert("disabld".to_string(), close_spec("disabld", "10.89.0.23"));
        let all: Vec<crate::entry::EntrySpec> = specs.values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        with_fake_nft("f3d", false, false, |state| {
            close_and_apply_old_entries(Some(&gdir), &specs, &closed, &close_data_with_disabled())
                .unwrap();
            let files = std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap();
            assert!(
                files.contains("10.89.0.21")
                    && !files.contains("10.89.0.22")
                    && !files.contains("10.89.0.23"),
                "closed files must keep only the enabled survivor: {files}"
            );
            let live = std::fs::read_to_string(state).unwrap();
            assert!(
                live.contains("10.89.0.21")
                    && !live.contains("10.89.0.22")
                    && !live.contains("10.89.0.23"),
                "live table must keep only the enabled survivor: {live}"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_and_apply_empty_closed_still_purges_unenabled_apps() {
        // Twelfth-review finding 1, the two cells the old early return
        // hid: (a) closed-empty reaches the disabled filter, and
        // (b) enablement is fail-closed — an app without an `enabled`
        // key and an app deleted from the config are excluded exactly
        // like `enabled: false`. Read back from both the files and the
        // APPLIED live table (stateful fake). Fail-before on HEAD:
        // `closed.is_empty()` returned before the filter, so the old
        // pair — disabled, keyless, and deleted DNAT included — stayed
        // on disk and live, and replay resurrected all of it.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f1e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let mut specs = close_old_specs();
        specs.insert("disabld".to_string(), close_spec("disabld", "10.89.0.23"));
        specs.insert("nokey".to_string(), close_spec("nokey", "10.89.0.24"));
        specs.insert("ghost".to_string(), close_spec("ghost", "10.89.0.25"));
        let all: Vec<crate::entry::EntrySpec> = specs.values().cloned().collect();
        write_old_pair(&gdir, &all);
        let data = serde_json::json!({
            "system": {"network": {"interfaces": {"lan0": {"address": "192.0.2.1/24"}}}},
            "apps": [
                {"name": "keepy", "enabled": true},
                {"name": "blocky", "enabled": true},
                {"name": "disabld", "enabled": false},
                {"name": "nokey"},
            ],
        });
        with_fake_nft("f1e", false, false, |state| {
            close_and_apply_old_entries(Some(&gdir), &specs, &BTreeSet::new(), &data).unwrap();
            for (what, body) in [
                (
                    "files",
                    std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap(),
                ),
                ("live", std::fs::read_to_string(state).unwrap()),
            ] {
                assert!(
                    body.contains("10.89.0.21")
                        && body.contains("10.89.0.22")
                        && !body.contains("10.89.0.23")
                        && !body.contains("10.89.0.24")
                        && !body.contains("10.89.0.25"),
                    "{what} must keep only enabled survivors with empty closed: {body}"
                );
            }
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_and_apply_empty_closed_still_reconciles_live() {
        // Twelfth-review finding 1 supersedes the old eleventh-review
        // skip policy this test once guarded: even with nothing closed,
        // the live table is re-applied when the nft hook exists, because
        // boot replay leaves live carrying the old pair as it stood —
        // including disabled DNAT — and a files-only close would leave
        // live open. The re-apply is idempotent (same full pair) and
        // never steers to the new generation. Fail-before: empty-closed
        // skipped the live re-apply, so a live table restored from the
        // stale old pair kept serving disabled entries with files closed.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f3e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        with_fake_nft("f3e", false, false, |state| {
            close_and_apply_old_entries(
                Some(&gdir),
                &close_old_specs(),
                &BTreeSet::new(),
                &close_data(),
            )
            .unwrap();
            let files = std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap();
            assert!(
                files.contains("10.89.0.21") && files.contains("10.89.0.22"),
                "files must still carry the full old pair: {files}"
            );
            let live = std::fs::read_to_string(state).unwrap();
            assert!(
                live.contains("10.89.0.21") && live.contains("10.89.0.22"),
                "live table must be reconciled to the full old pair even when nothing is closed: {live}"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_and_apply_live_readback_closes_blocked() {
        // Eleventh-review finding 7: the blocked entry must be closed in
        // the APPLIED live table, read back from the stateful fake —
        // asserting the hook log or the files alone is not evidence.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f7r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        with_fake_nft("f7r", false, false, |state| {
            close_and_apply_old_entries(Some(&gdir), &close_old_specs(), &closed, &close_data())
                .unwrap();
            let live = std::fs::read_to_string(state).unwrap();
            assert!(
                live.contains("10.89.0.21") && !live.contains("10.89.0.22"),
                "live table must serve the survivor and close the blocked target: {live}"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_and_apply_live_apply_failure_falls_back_and_names_open_live() {
        // Eleventh-review finding 7: files closed but live apply failed —
        // the fallback must clear live (no lingering open blocked
        // entry) and the degraded reason must say live was cleared as a
        // fallback, not imply a clean close.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f7f-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        with_fake_nft("f7f", true, false, |state| {
            let err = close_and_apply_old_entries(
                Some(&gdir),
                &close_old_specs(),
                &closed,
                &close_data(),
            )
            .unwrap_err();
            assert!(
                err.contains("cleared as fallback") && !err.contains("LIVE MISMATCH"),
                "fallback clear must be named, not a bare failure or a mismatch: {err}"
            );
            assert!(
                !state.exists(),
                "fallback must clear the live table so no blocked entry stays open"
            );
            let files = std::fs::read_to_string(gdir.join("nftables/dxp4800-entry.nft")).unwrap();
            assert!(
                files.contains("10.89.0.21") && !files.contains("10.89.0.22"),
                "files stay closed through the live fallback: {files}"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn close_and_apply_live_apply_and_clear_failure_names_live_mismatch() {
        // Eleventh-review finding 7: files closed, live apply failed, and
        // the fallback clear failed too — the degraded reason must name
        // the LIVE MISMATCH (live still carries the pre-close view with
        // blocked entries open) instead of returning a bare apply error.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f7m-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        with_fake_nft("f7m", true, true, |_state| {
            let err = close_and_apply_old_entries(
                Some(&gdir),
                &close_old_specs(),
                &closed,
                &close_data(),
            )
            .unwrap_err();
            assert!(
                err.contains("LIVE MISMATCH") && err.contains("still carries the pre-close view"),
                "double failure must name the live mismatch explicitly: {err}"
            );
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn entry_specs_from_drops_unparseable_app_entry() {
        // Thirteenth-review finding 5 documents the corruption shape its
        // four missing-spec guards handle: a generation plan.json whose
        // app entry does not deserialize to EntrySpec is silently dropped
        // from the spec map. That drop predates the finding (both old and
        // new code share it) — the loud refusal lives at the call sites,
        // which treat a missing spec for a ctdb plan as a corrupt
        // generation instead of writing a wrong peers file, an empty
        // prune, or a skipped settle.
        let dir = std::env::temp_dir().join(format!("specdrop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("entry")).unwrap();
        std::fs::write(
            dir.join("entry/plan.json"),
            r#"{"good":{"app":"good","switch":"ctdb","vip":"10.89.0.1","container_ip":"10.89.1.1","ports":[],"probe":null},"nullapp":null,"badapp":{"app":"badapp"}}"#,
        )
        .unwrap();
        let map = entry_specs_from(&dir);
        assert!(map.contains_key("good"));
        assert!(
            !map.contains_key("nullapp"),
            "a null plan entry must not parse as a spec"
        );
        assert!(
            !map.contains_key("badapp"),
            "an entry missing required spec fields must not parse as a spec"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn close_generation_entries_missing_apps_array_closes_everything_fail_closed() {
        // Fourteenth-review finding 5: a config without an apps array
        // carries no enablement information — the close must drop every
        // old spec instead of keeping the whole old table warm (fail
        // closed). Fail-before: the old `enabled_apps` returned None for
        // this input and the filter kept everything, so a disabled-or-
        // deleted world kept serving the full old table.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f14na-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let no_apps = serde_json::json!({"system": {"network": {"interfaces": {
            "lan0": {"address": "192.0.2.1/24"}
        }}}});
        let closed = BTreeSet::new();
        let changed =
            close_generation_entries(Some(&gdir), &close_old_specs(), &closed, &no_apps).unwrap();
        assert!(
            changed,
            "a missing apps array must close the pair, not keep it"
        );
        assert!(
            !gdir.join("nftables/dxp4800-entry.nft").exists(),
            "no apps array must remove the nft (absent reads as closed at replay)"
        );
        assert!(
            !gdir.join("entry/plan.json").exists(),
            "no apps array must remove the plan next to the nft"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_close_set_absent_from_files_names_survivors() {
        // Fourteenth-review finding 1: the degraded re-close readback must
        // catch a close-set app that survived in the files. Fail-before:
        // no such readback existed, so the narrow-set rewrite revived
        // restart-failed DNAT silently.
        let root = std::env::temp_dir().join(format!("dxp4800-close-f14vb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gdir = root.join("gen");
        let all: Vec<crate::entry::EntrySpec> = close_old_specs().values().cloned().collect();
        write_old_pair(&gdir, &all);
        let closed = BTreeSet::from(["blocky".to_string()]);
        let err = verify_close_set_absent_from_files(Some(&gdir), &close_old_specs(), &closed)
            .unwrap_err();
        assert!(
            err.contains("blocky"),
            "a surviving close-set app must be named loudly: {err}"
        );
        close_generation_entries(Some(&gdir), &close_old_specs(), &closed, &close_data()).unwrap();
        verify_close_set_absent_from_files(Some(&gdir), &close_old_specs(), &closed).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}
