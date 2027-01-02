//! Generation links, rollback markers and unit control (split from lifecycle).

use super::*;

pub(crate) fn set_named_link(
    system_persist: &Path,
    name: &str,
    target: Option<&Path>,
) -> Result<(), String> {
    let link = system_persist.join(name);
    let tmp = system_persist.join(format!(".{name}-rollback-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    match target {
        Some(target) => {
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &tmp)
                .map_err(|e| format!("cannot create rollback {name} symlink: {e}"))?;
            #[cfg(not(unix))]
            std::fs::write(&tmp, target.to_string_lossy().as_bytes())
                .map_err(|e| format!("cannot create rollback {name} symlink: {e}"))?;
            std::fs::rename(&tmp, &link)
                .map_err(|e| format!("cannot restore {name} symlink: {e}"))?;
        }
        None => {
            let _ = std::fs::remove_file(&link);
        }
    }
    Ok(())
}

pub(crate) fn flip_current_link(system_persist: &Path, new_gen: &Path) -> Result<(), String> {
    let base = new_gen
        .file_name()
        .ok_or_else(|| format!("new generation {} has no basename", new_gen.display()))?;
    set_named_link(system_persist, "current", Some(Path::new(base)))?;
    let readback = std::fs::read_link(system_persist.join("current"))
        .ok()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string));
    let want = base.to_str().unwrap_or("");
    if readback.as_deref() != Some(want) {
        return Err(format!(
            "current flip readback mismatch: want {want}, got {readback:?}"
        ));
    }
    Ok(())
}

fn read_link_raw(system_persist: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_link(system_persist.join(name)).ok()
}

pub(crate) fn run_systemctl_ok(systemctl: &str, args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new(systemctl)
        .args(args)
        .output()
        .map_err(|e| format!("{systemctl} {} spawn failed: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(2000)
            .collect::<String>();
        Err(format!(
            "{systemctl} {} exited {}: {detail}",
            args.join(" "),
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    }
}

/// Three-state unit liveness: a failed probe is NOT "inactive". Only a
/// confirmed terminal state (`inactive`, `failed`) reads as Inactive;
/// anything else — spawn failure, transitional states (`activating`,
/// `deactivating`), unexpected output, and the `unknown` word real
/// systemctl prints for a unit definition that does not exist — is
/// Unknown and must retain links/definitions (fail-closed), never clean
/// up. A missing unit definition is never "down": callers must also read
/// back the container/IP reality before treating an old generation as
/// gone (see [`old_down_confirmed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnitLiveness {
    Active,
    Inactive,
    Unknown,
}

/// Fail-closed liveness for retention decisions: same probe as
/// [`unit_is_active`] but WITHOUT `--quiet`, so the printed state tells
/// "confirmed inactive" (`inactive`, `failed`) apart from "unknown"
/// (spawn failure, transitional `activating`/`deactivating`, unexpected
/// output, and the `unknown` word for a missing unit definition). Call
/// shape differs from `unit_is_active` deliberately; test doubles must
/// match on `$2`/`--quiet` explicitly.
pub(crate) fn unit_liveness(systemctl: &str, unit: &str) -> UnitLiveness {
    let out = std::process::Command::new(systemctl)
        .args(["is-active", unit])
        .output();
    let Ok(out) = out else {
        return UnitLiveness::Unknown;
    };
    if out.status.success() {
        return UnitLiveness::Active;
    }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "inactive" | "failed" => UnitLiveness::Inactive,
        _ => UnitLiveness::Unknown,
    }
}

/// Fail-closed readback of whether the old generation still holds the
/// machine: `Some(true)` when the old container is verifiably running or
/// a live container verifiably holds the old IP; `Some(false)` only when
/// both are verifiably absent; `None` when podman itself cannot be
/// interrogated. An empty container name skips the container check
/// (nothing addressable to inspect); an empty IP skips the occupancy
/// check.
fn old_generation_holds(podman: &str, container: &str, ip: &str) -> Option<bool> {
    let running = std::process::Command::new(podman)
        .args(["ps", "--format", "{{.Names}}"])
        .output()
        .ok()?;
    if !running.status.success() {
        return None;
    }
    let names = String::from_utf8_lossy(&running.stdout);
    let live: Vec<String> = names
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if !container.is_empty() && live.contains(&container.to_owned()) {
        return Some(true);
    }
    if !ip.is_empty() {
        for n in &live {
            let out = std::process::Command::new(podman)
                .args([
                    "inspect",
                    "-f",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                    n,
                ])
                .output()
                .ok()?;
            if !out.status.success() {
                // Twelfth-review finding 4: a failed inspect is UNPROVEN
                // occupancy, never "gone". The container may have vanished
                // between ps and inspect (benign race — the next converge
                // then sees it absent and proceeds), or podman may have
                // failed to answer about a container that still holds the
                // old IP. Treating the failure as "holds nothing" would
                // read a live old generation as down and fork two writers.
                return None;
            }
            let addrs = String::from_utf8_lossy(&out.stdout);
            if addrs.split_whitespace().any(|a| a == ip) {
                return Some(true);
            }
        }
    }
    Some(false)
}

/// Settle a current generation whose post-switch outcome is unachieved
/// (twelfth-review finding 4): prune the peers to the current IP, prove
/// solo, clear the marker. `Ok(true)` means this call achieved it (the
/// caller receipts the success); `Ok(false)` means it was already
/// achieved (nothing to do); `Err` is loud and names the next-converge
/// retry. Stale peer IPs still held by a live container are NEVER
/// pruned: that shape is an interrupted overlap (the old generation
/// still serves), not a failed settle — pruning it would cut a live
/// generation out of the cluster view and split-brain the survivor.
fn settle_current_ctdb_post_switch(
    podman: &str,
    plan: &AppPlan,
    current_ip: &str,
) -> Result<bool, String> {
    if ctdb_post_switch_settled(plan, current_ip) {
        return Ok(false);
    }
    match stale_peer_holders(podman, plan, current_ip) {
        Ok(held) if held.is_empty() => {}
        Ok(held) => {
            return Err(format!(
                "app {}: post-switch peers still list {held:?} held by a live container; refusing to prune an overlapping generation (an interrupted switch needs drain, not prune); next converge retries after the overlap resolves",
                plan.name
            ));
        }
        Err(e) => return Err(e),
    }
    let peers = vec![current_ip.to_string()];
    if let Err(e) = write_ctdb_peers_file(plan, &peers) {
        return Err(format!(
            "app {}: steady-state peers prune failed: {e}; next converge retries (peers still unpruned)",
            plan.name
        ));
    }
    if let Err(e) = wait_new_ctdb_solo(podman, &plan.name, &plan.container, current_ip) {
        return Err(format!(
            "{e}; next converge retries (solo unproven, marker kept)"
        ));
    }
    if let Err(e) = clear_ctdb_switch_active(plan) {
        return Err(format!("{e}; next converge retries (marker still present)"));
    }
    Ok(true)
}

/// Confirmed-down old generation: systemctl liveness is Inactive AND the
/// old container is verifiably not running AND the old IP is verifiably
/// not held by a live container. Anything unproven — Unknown liveness, a
/// podman failure, a running old container, a held IP — is NOT down
/// (fail-closed toward keeping the old generation: a unit definition
/// that is absent while its container lives must never read as down).
fn old_down_confirmed(
    systemctl: &str,
    podman: &str,
    unit: &str,
    container: &str,
    ip: &str,
) -> bool {
    matches!(unit_liveness(systemctl, unit), UnitLiveness::Inactive)
        && old_generation_holds(podman, container, ip) == Some(false)
}

pub(crate) fn unit_is_active(systemctl: &str, unit: &str) -> bool {
    std::process::Command::new(systemctl)
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Join a spawned CTDB join watchdog without ever delaying the switch
/// past the probe verdict: on the failure path the watchdog (bounded
/// budget) already finished; on a fast success path it may still sit in
/// its grace sleep, in which case it is left detached to exit alone on
/// its next poll (it never fails loud and never touches healthy
/// transport, so abandoning the handle is safe). Returns the watchdog
/// verdict when observed: `Some(false)` means the wedge persisted and
/// the join was NOT verified (the caller must say so loudly instead of
/// recording a success).
fn join_ctdb_watchdog(handle: Option<std::thread::JoinHandle<Option<bool>>>) -> Option<bool> {
    let handle = handle?;
    let end = Instant::now() + Duration::from_secs(5);
    while !handle.is_finished() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
    if handle.is_finished() {
        handle.join().unwrap_or(None)
    } else {
        None
    }
}

pub(crate) fn stop_unit_checked(systemctl: &str, name: &str, unit: &str) -> Result<(), String> {
    run_systemctl_ok(systemctl, &["stop", unit]).map_err(|e| {
        format!("app {name}: stop of {unit} failed non-zero ({e}); refusing to treat it as stopped")
    })
}

/// Alpha.16.8 (NAS-30 direction, newcomer churn): degrade a TRUE newcomer
/// failure without rolling back the healthy apps that already switched.
///
/// A newcomer is an app with no old entry spec and no ACTIVE old unit —
/// nothing is serving it, so there is no old serving to restore and no
/// old DNAT to keep. (The old quadlet may exist from a previous degraded
/// converge that closed the app; what matters is that it never served:
/// no entry spec, old unit down.) When such an app fails BEFORE its own
/// production commit (volume revalidation, start, direct probe),
/// stopping its own new unit and closing its entry is sufficient:
/// dependents skip via the failed set, the final commit closes the
/// newcomer, and healthy switches stand — including on the retry, when
/// the closed quadlet is already in the current generation. Returns
/// false when old serving exists (or the own unit could not be stopped)
/// — the caller then takes the existing full rollback path.
#[allow(clippy::too_many_arguments)]
fn degrade_newcomer_without_rollback(
    systemctl: &str,
    plan: &AppPlan,
    old_units: &BTreeMap<String, OldUnit>,
    old_specs: &BTreeMap<String, EntrySpec>,
    started: &mut Vec<(String, String)>,
    failed: &mut BTreeSet<String>,
    soft_failed: &mut BTreeSet<String>,
    closed_apps: &mut BTreeSet<String>,
    entry_dirty: &mut bool,
    old_gen: Option<&Path>,
    data: &Value,
    state_dir: &Path,
    old_nft_path: Option<&Path>,
    old_app_names: &BTreeSet<String>,
    rollback_old_nft: &mut Option<PathBuf>,
    errors: &mut Vec<String>,
    receipt: &mut serde_json::Map<String, Value>,
) -> bool {
    let name = plan.name.clone();
    // Old serving exists when the old generation has an entry spec for
    // the app (it carried traffic) or its old unit is active right now.
    // A present-but-down old quadlet with no spec is a previously closed
    // newcomer, not serving — the retry stays soft.
    let old_active = old_units
        .get(&name)
        .is_some_and(|o| unit_is_active(systemctl, &o.unit));
    if old_specs.contains_key(&name) || old_active {
        return false;
    }
    if let Some(pos) = started.iter().position(|(n, _)| n == &name) {
        let unit = started[pos].1.clone();
        if let Err(e) = stop_unit_checked(systemctl, &name, &unit) {
            errors.push(format!(
                "app {name}: failed newcomer {unit} could not be stopped ({e}); falling back to full rollback"
            ));
            return false;
        }
        started.remove(pos);
    }
    failed.insert(name.clone());
    soft_failed.insert(name.clone());
    // The newcomer was never committed, so it must be closed (never
    // DNATed to the unstarted IP) — same as every other failed app.
    closed_apps.insert(name.clone());
    *entry_dirty = old_gen.is_some();
    match build_rollback_old_nft(
        old_nft_path,
        old_specs,
        old_app_names,
        closed_apps,
        data,
        state_dir,
    ) {
        Ok(v) => {
            *rollback_old_nft = v;
        }
        Err(e) => {
            errors.push(format!(
                "app {name}: rollback table rebuild failed after newcomer failure ({e}); falling back to full rollback"
            ));
            return false;
        }
    }
    push_switch_trace(
        receipt,
        &name,
        "NewcomerDegrade",
        Some(serde_json::json!({"no_old_serving": true, "healthy_switches_kept": true})),
    );
    note_receipt(
        receipt,
        &format!(
            "lifecycle: app {name} is a newcomer failure (nothing served it before); degraded alone, healthy apps keep their switches (no rollback churn)"
        ),
    );
    true
}

pub(crate) fn apply_old_production_nft(old_nft: Option<&Path>) -> Result<(), String> {
    if let Some(old) = old_nft {
        crate::entry::apply_nft_file(old)
    } else {
        crate::entry::clear_nft_table()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn start_enabled_apps(
    systemctl: &str,
    podman: &str,
    state_dir: &Path,
    system_persist: &Path,
    data: &Value,
    user_persist: &Path,
    run_dir: &Path,
    _changed: &[String],
    want_enabled: &[String],
    receipt: &mut serde_json::Map<String, Value>,
    old_gen: Option<&Path>,
    new_gen: &Path,
    apply_entry: bool,
) -> Vec<String> {
    // A3: invalid container DNS fails loud (never silently planned
    // without it): the caller fails the run on any non-empty error.
    let plans = match resolve_plans(data) {
        Ok(p) => p,
        Err(e) => return vec![e],
    };
    let (mut blocked, mut errors) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    // alpha.16.2 bridge verify-after-create: `podman network create`
    // (run by the quadlet-generated dxp4800-net-network.service) can
    // report success without persisting the definition (read-only /etc),
    // so the unit's rc=0 proves nothing. When any enabled app needs the
    // bridge, read the definition back (starting the network unit first
    // only when it is missing); absence fails loud and blocks bridge
    // apps, instead of failing each app start with "unable to find
    // network".
    let needs_bridge: Vec<String> = plans
        .iter()
        .filter(|p| {
            p.contract
                .pointer("/network/default")
                .and_then(Value::as_str)
                == Some("bridge")
        })
        .map(|p| p.name.clone())
        .collect();
    let old_units = old_app_units(old_gen, &plans);
    let mut bridge_refused: BTreeSet<String> = BTreeSet::new();
    if !needs_bridge.is_empty() {
        // NAS-38 A案: existence first (creates the network on a fresh
        // boot), then the effective dns_enabled readback. A legacy
        // dns_enabled bridge migrates once (prove the loaded generated
        // service fresh, stop old bridge units, recreate, verify false);
        // anything unverifiable or unmigrated blocks bridge apps loudly
        // instead of starting them over a dead aardvark-pointing
        // resolv.conf.
        //
        // Alpha.16.8: both the create path and the migration path prove
        // the loaded unit fresh first. The transition candidate never
        // stages the shared `.network` over an existing production link
        // and converge runs the manager reload with the old quadlet
        // stale-kept, so without this proof the recreate would silently
        // rebuild a legacy dns_enabled network (alpha.16.7 field
        // failure).
        let containers_dir = super::network_containers_dir(run_dir);
        let new_network_src = new_gen.join("quadlets/dxp4800-net.network");
        let new_network: Option<&Path> = new_network_src.is_file().then_some(&new_network_src);
        let bridge_gate: Result<(), String> = (|| {
            super::ensure_bridge_network(podman, systemctl, new_network, &containers_dir)?;
            // Fixture mode (podman stubbed) cannot answer the flag:
            // skip the migration decision, exactly like the live
            // interface-name fallback below.
            match super::read_bridge_dns_enabled(podman, super::allow_env())? {
                Some(false) | None => Ok(()),
                Some(true) => {
                    let mut old_bridge_units: Vec<String> = plans
                        .iter()
                        .filter(|p| needs_bridge.iter().any(|n| n == &p.name))
                        .filter_map(|p| old_units.get(&p.name).map(|o| o.unit.clone()))
                        .collect();
                    old_bridge_units.sort();
                    old_bridge_units.dedup();
                    super::migrate_bridge_network_for_dns(
                        podman,
                        systemctl,
                        &old_bridge_units,
                        new_network,
                        &containers_dir,
                        receipt,
                    )
                }
            }
        })();
        // Alpha.16.8: apps blocked ONLY by the refused bridge gate keep
        // their old serving and their old entry (see below). The refusal
        // stopped and removed nothing — the legacy network is intact —
        // so stopping the old units here would turn a degraded-but-
        // serving host into an outage while the next converge retries
        // the same refused migration.
        if let Err(e) = bridge_gate {
            eprintln!("site-converge: error: {e}");
            errors.push(e.clone());
            for name in &needs_bridge {
                blocked.entry(name.clone()).or_default().push(e.clone());
            }
            for name in &needs_bridge {
                if blocked
                    .get(name)
                    .is_some_and(|rs| rs.len() == 1 && rs[0] == e)
                {
                    bridge_refused.insert(name.clone());
                }
            }
        }
    }
    let plan_map: BTreeMap<String, &AppPlan> = plans.iter().map(|p| (p.name.clone(), p)).collect();
    let unresolved: BTreeSet<String> = want_enabled
        .iter()
        .filter(|n| !plan_map.contains_key(n.as_str()))
        .cloned()
        .collect();
    let order = match startup_order_with_unresolved(&plans, &unresolved) {
        Ok(o) => o,
        Err(e) => {
            errors.push(e);
            return errors;
        }
    };
    let old_last_good = read_link_raw(system_persist, "last-good");
    let new_specs: BTreeMap<String, EntrySpec> = entry_specs_from(new_gen);
    let old_specs: BTreeMap<String, EntrySpec> = old_gen.map(entry_specs_from).unwrap_or_default();
    // Alpha.16.4: the candidate generation must be internally consistent
    // BEFORE any stop/start. The render runs pre-pull with `--pull=never`
    // resolution, so a not-yet-pulled image used to render a partial
    // generation (preserved OLD instance quadlet names, withheld entry
    // specs) while these plans resolve POST-pull contracts (new instance
    // names). Starting from that skewed candidate failed mid-switch in
    // pre-start volume revalidation — after earlier apps may already have
    // been stopped. Refuse the whole switch up front instead: every
    // enabled service plan needs its own candidate quadlet, and every
    // ctdb plan needs its own candidate entry spec. A missing candidate
    // file is loud and leaves the old generation (and its entry) running.
    {
        let mut skewed: Vec<String> = Vec::new();
        for plan in &plans {
            if !plan.service {
                continue;
            }
            // Blocked apps are stopped and closed by design below (their
            // new artifacts are stripped from the candidate by preserve
            // and they are never started), so their missing candidate
            // files are not a render/preserve skew.
            if blocked.contains_key(&plan.name) {
                continue;
            }
            let stem = plan.unit.strip_suffix(".service").unwrap_or(&plan.unit);
            if !new_gen
                .join("quadlets")
                .join(format!("{stem}.container"))
                .is_file()
            {
                skewed.push(format!(
                    "app {}: candidate quadlet {}.container missing from the new generation (render/preserve skew: refusing to start; old generation kept)",
                    plan.name, stem
                ));
            }
            if plan
                .contract
                .pointer("/entry/switch")
                .and_then(Value::as_str)
                == Some("ctdb")
                && !new_specs.contains_key(&plan.name)
            {
                skewed.push(format!(
                    "app {}: candidate entry spec missing from the new generation (render/preserve skew: refusing to start a newcomer without its own cluster address; old generation kept)",
                    plan.name
                ));
            }
        }
        if !skewed.is_empty() {
            for s in &skewed {
                eprintln!("site-converge: error: {s}");
                errors.push(s.clone());
            }
            return errors;
        }
    }
    // Old/new generation IP hash collision is fatal before any stop/start —
    // except a same-app same-IP reuse whose old unit is confirmed down: a
    // fenced/crashed survivor can be replaced sequentially (the bridge
    // never holds both). Unknown liveness stays fatal (fail-closed).
    let old_unit_ips: BTreeMap<String, (String, Option<String>)> = old_units
        .iter()
        .map(|(app, u)| {
            (
                app.clone(),
                (
                    u.unit.clone(),
                    u.container_ip
                        .clone()
                        .or_else(|| old_specs.get(app).map(|s| s.container_ip.clone())),
                ),
            )
        })
        .collect();
    // Confirmed-down snapshot (eleventh-review finding 6): liveness
    // Inactive alone is not enough — a missing unit definition also
    // reads non-active. The old container must be verifiably not running
    // and the old IP verifiably not held by a live container; anything
    // unproven keeps the app out of old_down (fail-closed).
    let old_down: BTreeSet<String> = old_units
        .iter()
        .filter(|(_, u)| {
            old_down_confirmed(
                systemctl,
                podman,
                &u.unit,
                &u.container,
                u.container_ip.as_deref().unwrap_or(""),
            )
        })
        .map(|(app, _)| app.clone())
        .collect();
    if let Err(e) = check_generation_ip_collisions(&new_specs, &old_specs, &old_unit_ips, &old_down)
    {
        eprintln!("site-converge: error: {e}");
        errors.push(e);
        return errors;
    }
    // Fourteenth-review finding 4: same-IP sequential replacements whose
    // old unit is normalized (stopped) here must face the same
    // immediately-before-start recheck as units stopped later in the
    // start loop — the window between this normalization and the newcomer
    // start (peers/wait/volume/probe) is long enough for the old unit to
    // come back, which would fork two writers.
    let mut same_ip_normalized: BTreeSet<String> = BTreeSet::new();
    for app in &old_down {
        if let (Some(new), Some(old)) = (new_specs.get(app), old_specs.get(app))
            && new.container_ip == old.container_ip
            && new.instance_id != old.instance_id
        {
            push_switch_trace(
                receipt,
                app,
                "SameIpSequential",
                Some(serde_json::json!({"ip": new.container_ip, "old_down": true})),
            );
            // Normalize the verified-down old unit through systemctl
            // before the newcomer starts: the stop is a state no-op but
            // releases the old container, its IP lease, and the active
            // mapping, so the same-IP newcomer starts clean with no
            // manual container removal (production shape). Loud abort
            // pre-start on failure: nothing has been mutated yet.
            // Recorded for the immediately-before-start recheck below.
            same_ip_normalized.insert(app.clone());
            if let Some(old_unit) = old_units.get(app)
                && let Err(e) = stop_unit_checked(systemctl, app, &old_unit.unit)
            {
                errors.push(format!(
                    "app {app}: same-IP sequential replacement cannot normalize the verified-down old unit {}: {e}",
                    old_unit.unit
                ));
                return errors;
            }
        }
    }
    let old_nft_path: Option<PathBuf> = old_gen
        .map(|g| g.join("nftables/dxp4800-entry.nft"))
        .filter(|p| p.is_file());
    let mut failed: BTreeSet<String> = unresolved.clone();
    // Alpha.16.8: true newcomers that fail before any production commit
    // degrade alone instead of rolling back healthy apps (no rollback
    // churn). Membership here exempts the degraded terminal's rollback
    // ONLY when every failure is such a newcomer (or its dependent).
    let mut soft_failed: BTreeSet<String> = BTreeSet::new();
    // Thirteenth-review finding 5: the start-loop settle below and the
    // old-down prune/solo/clear loop deliberately avoid failed.insert on
    // some paths (cascade / already-failed). This set records only what
    // the receipts must not claim: a steady "started and probed" receipt
    // is a lie while post-switch settle is unverified for the app.
    let mut settle_failed: BTreeSet<String> = BTreeSet::new();
    for (name, reasons) in &blocked {
        for r in reasons {
            eprintln!("site-converge: error: {r}");
            errors.push(r.clone());
            // Alpha.16.5: keep mount/host-path/held reasons (and their
            // subject datasets) readable in the receipt, not only in the
            // error list: the alpha.16.4 incident receipt named only
            // preserved apps, so the hold pinning the preserve could not
            // be told apart from a contract failure.
            note_receipt(receipt, &format!("blocked {name}: {r}"));
        }
        failed.insert(name.clone());
    }
    // Closed apps: blocked apps and apps earlier blocked by dependency
    // failure. Their old unit is stopped, so their DNAT entry is omitted
    // (never left pointing at a dead old IP).
    let mut closed_apps: BTreeSet<String> = blocked.keys().cloned().collect();
    // Keep-old apps (ninth-review finding 11): dependency/rebuild failure
    // left the new generation unstarted while the old unit is confirmed
    // running. They stay OUT of closed_apps (the old target keeps
    // serving) and the final commit keeps their old spec instead of
    // DNATing to the unstarted new IP.
    //
    // Alpha.16.8: apps blocked ONLY by the refused bridge gate join
    // keep-old for the same reason — the legacy network is intact and
    // the old units keep serving it, degraded-loud, until the next
    // converge retries the migration. (First deploy has no old spec to
    // keep, so the final commit still closes them there.)
    let mut keep_old_apps: BTreeSet<String> = BTreeSet::new();
    for name in &bridge_refused {
        closed_apps.remove(name);
        keep_old_apps.insert(name.clone());
        note_receipt(
            receipt,
            &format!(
                "lifecycle: app {name} blocked only by the refused bridge migration; old serving and old entry kept (legacy network intact), next converge retries"
            ),
        );
    }
    let mut started: Vec<(String, String)> = Vec::new();
    let mut old_restarts: Vec<StoppedOld> = Vec::new();
    // Thirteenth-review finding 3: names whose old generation this converge
    // stopped. The pre-newcomer-start recheck below consults this set —
    // the start-of-converge snapshot alone cannot prove the old stayed
    // down across the stop.
    let mut stopped_this_converge: BTreeSet<String> = BTreeSet::new();
    type SwitchedOld = (String, String, String, Option<String>, Option<String>);
    let mut switched_old: Vec<SwitchedOld> = Vec::new();
    let mut switched_names: Vec<String> = Vec::new();
    let mut committed_new: BTreeSet<String> = BTreeSet::new();
    let mut production_committed = false;
    let mut final_committed = false;
    // True when blocked/closed old units were stopped before any DNAT
    // commit: early rollback must still apply the filtered old table so a
    // dead old IP entry is closed even when production was never touched.
    let mut entry_dirty = old_gen.is_some() && !closed_apps.is_empty();
    // Use a rollback-safe old production table that already excludes old
    // entries whose units are stopped (blocked apps / disabled apps).
    let old_app_names: BTreeSet<String> = old_specs
        .keys()
        .filter(|a| want_enabled.iter().any(|n| n == *a))
        .cloned()
        .collect();
    // NAS-62: the new generation's sni file, when present, is what a
    // rollback may need to clear live (a committed new proxy view). Absent
    // files mean zero sni nft calls (no table to restore or clear).
    let new_sni_nft: Option<PathBuf> = {
        let p = new_gen.join("nftables/dxp4800-sni.nft");
        p.is_file().then_some(p)
    };
    let mut rollback_old_nft: Option<PathBuf> = match build_rollback_old_nft(
        old_nft_path.as_deref(),
        &old_specs,
        &old_app_names,
        &closed_apps,
        data,
        state_dir,
    ) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!(
                "rollback old-entry table cannot be built ({e}); refusing to stop/switch any app without a safe rollback table"
            );
            eprintln!("site-converge: error: {msg}");
            errors.push(msg);
            return errors;
        }
    };
    for name in want_enabled {
        if blocked.contains_key(name)
            && let Some(plan) = plan_map.get(name.as_str())
        {
            // Bridge-refused apps keep serving (see above); stopping
            // their old units would strand a healthy legacy serving.
            if bridge_refused.contains(name) {
                continue;
            }
            stop_blocked_app(
                systemctl,
                plan,
                old_units.get(name).map(|o| o.unit.as_str()),
                "mount/host-path/held-dataset verification failed",
                &mut errors,
                receipt,
            );
        }
    }
    let early_commit_apps: BTreeSet<String> = plans
        .iter()
        .filter(|p| want_enabled.iter().any(|n| n == &p.name) && !blocked.contains_key(&p.name))
        .flat_map(|p| p.deps.iter().cloned())
        .collect();
    let commit_progress = |podman: &str,
                           data: &Value,
                           new_gen: &Path,
                           state_dir: &Path,
                           new_specs: &BTreeMap<String, EntrySpec>,
                           old_specs: &BTreeMap<String, EntrySpec>,
                           closed: &BTreeSet<String>,
                           committed_new: &BTreeSet<String>,
                           keep_old: &BTreeSet<String>,
                           errors: &mut Vec<String>,
                           receipt: &mut serde_json::Map<String, Value>|
     -> Result<(), String> {
        let specs = effective_commit_specs(
            new_specs,
            old_specs,
            closed,
            committed_new,
            keep_old,
            false,
            data,
        );
        let apps = commit_entry_specs(podman, data, new_gen, state_dir, &specs, false)?;
        if let Some(apps) = apps {
            let targets: Vec<Value> = specs
                .iter()
                .map(|spec| {
                    serde_json::json!({
                        "app": spec.app,
                        "container_ip": spec.container_ip,
                        "switch": spec.switch,
                    })
                })
                .collect();
            push_switch_trace(
                receipt,
                "*",
                "CommitDnat",
                Some(serde_json::json!({
                    "single_nft_transaction": true,
                    "partial_dependency_commit": true,
                    "apps": apps,
                    "targets": targets,
                    "readback": "nft list table inet dxp4800_entry",
                })),
            );
            note_receipt(
                receipt,
                &format!(
                    "entry DNAT dependency-ordered commit applied in one transaction (apps {apps:?})"
                ),
            );
            let _ = errors;
        }
        Ok(())
    };

    // Start each app in dependency order and IMMEDIATELY direct-probe it
    // against its own new container IP. Dependencies are committed before
    // their dependents start/probe so the dependent's VIP resolution never
    // points at a stopped old generation during the switch window.
    for name in &order {
        let Some(plan) = plan_map.get(name.as_str()).copied() else {
            continue;
        };
        if !want_enabled.iter().any(|n| n == name) {
            continue;
        }
        if let Some(dep) = plan.deps.iter().find(|d| failed.contains(*d)) {
            let msg = format!("app {name}: dependency {dep} failed; refusing to start");
            eprintln!("site-converge: error: {msg}");
            errors.push(msg);
            failed.insert(name.clone());
            // A dependent skipped only because a soft newcomer failed
            // stays soft too: it never started, so there is nothing to
            // roll back for it either.
            if soft_failed.contains(dep) {
                soft_failed.insert(name.clone());
            }
            closed_apps.insert(name.clone());
            entry_dirty = old_gen.is_some();
            match build_rollback_old_nft(
                old_nft_path.as_deref(),
                &old_specs,
                &old_app_names,
                &closed_apps,
                data,
                state_dir,
            ) {
                Ok(v) => {
                    rollback_old_nft = v;
                    if plan.service {
                        stop_blocked_app(
                            systemctl,
                            plan,
                            old_units.get(name).map(|o| o.unit.as_str()),
                            &format!("dependency {dep} failed"),
                            &mut errors,
                            receipt,
                        );
                    }
                }
                Err(e) => {
                    // Fail-closed, and never return early: only a
                    // CONFIRMED-running old unit keeps its DNAT (an
                    // unknown probe is not "running"). Anything else
                    // keeps the app closed and flows into the shared
                    // degraded terminal below (rollback + close), which
                    // closes plan and nft this converge. An early return
                    // would strand the open entry (and its old plan/nft)
                    // for boot replay to resurrect.
                    let old_confirmed_running = old_units.get(name).is_some_and(|o| {
                        matches!(unit_liveness(systemctl, &o.unit), UnitLiveness::Active)
                    });
                    if old_confirmed_running {
                        errors.push(format!(
                            "app {name}: rollback table rebuild failed after dependency {dep} failed ({e}); old unit confirmed running, keeping old unit/target for degraded rollback; next converge retries closure"
                        ));
                        closed_apps.remove(name);
                        // Ninth-review finding 11: the error above already
                        // promises the old TARGET is kept — record it so
                        // the final commit below keeps the old spec instead
                        // of DNATing to the unstarted new IP.
                        keep_old_apps.insert(name.clone());
                    } else {
                        errors.push(format!(
                            "app {name}: rollback table rebuild failed after dependency {dep} failed ({e}); old unit not confirmed running, closing the blocked entry fail-closed (no DNAT to a possibly dead target; degraded terminal below closes plan and nft this converge)"
                        ));
                    }
                }
            }
            continue;
        }
        if blocked.contains_key(name) || !plan.service {
            if blocked.contains_key(name) {
                failed.insert(name.clone());
                // Bridge-refused apps stay keep-old (never re-closed):
                // the old entry keeps serving the intact legacy network.
                if bridge_refused.contains(name) {
                    keep_old_apps.insert(name.clone());
                } else {
                    closed_apps.insert(name.clone());
                }
                entry_dirty = old_gen.is_some();
            }
            continue;
        }
        let old = old_units.get(name);
        let old_same = old
            .map(|o| o.instance_id == plan.instance_id)
            .unwrap_or(false);
        let active = unit_is_active(systemctl, &plan.unit);
        if old_same && active {
            // Twelfth-review finding 4: a previous converge may have
            // flipped the links and then failed prune/solo/clear (they run
            // after the flip). Skipping an unsettled generation would
            // succeed silently forever, so settle the current generation
            // now — loudly on failure. Deliberately no failed.insert
            // here: this runs inside the start loop, where a failed mark
            // would cascade into stopping healthy dependents (the old-down
            // loop may insert only because nothing runs after it).
            if let Some(spec) = new_specs.get(name) {
                match settle_current_ctdb_post_switch(podman, plan, &spec.container_ip) {
                    Ok(true) => note_receipt(
                        receipt,
                        &format!(
                            "lifecycle: app {name} post-switch settled with current generation (peers pruned, solo proven, marker cleared)"
                        ),
                    ),
                    // Already settled (including non-ctdb plans, which have
                    // nothing to settle): nothing to do, and crucially NOT
                    // a settle failure — marking it would lie in the
                    // receipt below about a pending settle that can never
                    // complete.
                    Ok(false) => {}
                    Err(e) => {
                        errors.push(e);
                        settle_failed.insert(name.clone());
                    }
                }
            } else if plan
                .contract
                .pointer("/entry/switch")
                .and_then(Value::as_str)
                == Some("ctdb")
            {
                // Thirteenth-review finding 5: a ctdb plan MUST have an
                // entry spec (materialization builds one for every enabled
                // contract with an entry section, and fails the whole
                // converge loudly otherwise), so a missing spec here is a
                // corrupt/desynced generation plan — skipping the settle
                // silently would leave peers/solo/marker unverified
                // forever. Name it loudly instead (the start loop still
                // avoids failed.insert here to prevent a cascade into
                // stopping healthy dependents; settle_failed keeps the
                // receipt truthful and the readback re-arms the retry next
                // converge). Non-ctdb plans without a spec (contracts with
                // no entry section) have nothing to settle, so skipping
                // them stays quiet and correct.
                errors.push(format!(
                    "app {name}: post-switch settle skipped: entry spec missing; peers/solo/marker unverified, next converge retries"
                ));
                settle_failed.insert(name.clone());
            }
            continue;
        }
        let old_active = old
            .map(|o| unit_is_active(systemctl, &o.unit))
            .unwrap_or(false);
        let single_writer = plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("single-writer");
        if old_active && !old_same && single_writer {
            let old = old_units.get(name).unwrap();
            if let Err(e) = stop_unit_checked(systemctl, name, &old.unit) {
                errors.push(e);
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            let old_ip = old
                .container_ip
                .clone()
                .or_else(|| old_specs.get(name).map(|s| s.container_ip.clone()));
            old_restarts.push(StoppedOld {
                name: name.clone(),
                unit: old.unit.clone(),
                container: old.container.clone(),
                container_ip: old_ip,
            });
            stopped_this_converge.insert(name.clone());
            push_switch_trace(
                receipt,
                name,
                "StopOld",
                Some(serde_json::json!({"unit": old.unit, "single_writer": true})),
            );
        }
        if !old_same
            && !old_active
            && let Some(old) = old_units.get(name)
        {
            // Twelfth-review finding 4: re-confirm immediately before the
            // newcomer starts. `old_down` is a start-of-converge snapshot;
            // stops, pulls, and probes ran since, and an old unit that
            // restarted in between (or whose IP got re-held) must not
            // still read as down. Only a FRESH confirmation records for
            // abort-restart; anything else fails the app loudly below.
            let confirmed_down = old_down.contains(name)
                && old_down_confirmed(
                    systemctl,
                    podman,
                    &old.unit,
                    &old.container,
                    old.container_ip.as_deref().unwrap_or(""),
                );
            if confirmed_down {
                // The survivor is confirmed down (Inactive liveness
                // plus verifiably absent container and unheld IP):
                // nothing to stop, but a later abort must restart it
                // — otherwise rollback leaves no generation serving.
                // Recording it here makes rollback_switch restart it
                // after the started new units stop cleanly; the
                // two-writer guard there still refuses the restart
                // when a new-unit stop failed, and a successful switch
                // never consults this list.
                let old_ip = old
                    .container_ip
                    .clone()
                    .or_else(|| old_specs.get(name).map(|s| s.container_ip.clone()));
                old_restarts.push(StoppedOld {
                    name: name.clone(),
                    unit: old.unit.clone(),
                    container: old.container.clone(),
                    container_ip: old_ip,
                });
                push_switch_trace(
                    receipt,
                    name,
                    "RecordDownOld",
                    Some(serde_json::json!({"unit": old.unit, "already_down": true})),
                );
            } else if !failed.contains(name) {
                // Not confirmed down right now: re-probe. Fresh Active
                // means the old generation came back after the stop
                // check above — starting the newcomer alongside it would
                // fork two writers, so refuse loudly instead (the old
                // unknown-rejection branch let exactly this Active cell
                // through to the newcomer start). Anything else is
                // unproven: same refusal, same reason. The degraded
                // terminal (not an early abort) owns the outcome.
                if matches!(unit_liveness(systemctl, &old.unit), UnitLiveness::Active) {
                    failed.insert(name.clone());
                    // The old generation is running here: the final commit
                    // must not DNAT the unstarted newcomer IP, so the old
                    // target is KEPT (alpha.16.6) — closing the entry would
                    // cut a live server on a mere pre-start race. Loud
                    // degraded + next-converge retry instead.
                    keep_old_apps.insert(name.clone());
                    entry_dirty = old_gen.is_some();
                    errors.push(format!(
                        "app {name}: old unit {} is running at newcomer pre-start (start snapshot said down or unproven); refusing to start a newcomer alongside a running old generation; keeping the old entry (loud degraded; next converge retries)",
                        old.unit
                    ));
                    continue;
                }
                failed.insert(name.clone());
                // An unproven old may still serve: the old target is KEPT
                // (alpha.16.6) instead of closed, and the unstarted
                // newcomer IP is never committed.
                keep_old_apps.insert(name.clone());
                entry_dirty = old_gen.is_some();
                errors.push(format!(
                        "app {name}: old unit {} state is unproven (neither confirmed down nor confirmed running); refusing to start a newcomer alongside a possibly-running old generation; keeping the old entry (loud degraded; next converge retries)",
                        old.unit
                    ));
                continue;
            }
        }
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("ctdb")
        {
            // Thirteenth-review finding 5 (same root cause as the
            // prune-path empty-peers refusal): a ctdb newcomer MUST know
            // its own IP. Starting it with a peers file that lists only
            // the old generation would silently break the overlap PNN
            // contract, so refuse loudly through the same rollback as a
            // peers-write failure instead of writing a wrong peers file.
            let Some(new_spec) = new_specs.get(name) else {
                // Discriminate the cause: the plan exists here, so the
                // contract resolved at switch time. A missing spec is
                // always a render-time gap (image unpulled at render,
                // pulled later in phase 2) or a corrupt plan entry —
                // never a wrong peers file, and never silent.
                let cause = newcomer_missing_spec_cause(new_gen, name, &old_specs);
                errors.push(format!(
                    "app {name}: overlap peers refused: entry spec missing ({cause}); refusing to start a newcomer without its own cluster address"
                ));
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            };
            // Solo-vs-overlap discrimination, re-proven immediately before
            // the peers write: the start-of-converge `old_down` snapshot
            // is stale by now, and an old generation that came back (or
            // was never provably down) must take the loud-refusal path
            // instead of being silently dropped from the cluster view
            // while it may still serve. A newcomer that lists a dead old
            // as active can never boot: the in-container startup gate
            // (`refusing partial cluster view`) kills it for the missing
            // peer, so a proven-down old is NOT listed — the newcomer
            // forms the cluster solo with a single-IP node list.
            let old_confirmed_down_now = old_down.contains(name)
                && old.as_ref().is_some_and(|o| {
                    old_down_confirmed(
                        systemctl,
                        podman,
                        &o.unit,
                        &o.container,
                        o.container_ip.as_deref().unwrap_or(""),
                    )
                });
            if old_down.contains(name) && !old_confirmed_down_now {
                // The old generation is no longer confirmed down: starting
                // the newcomer alongside it would fork two writers, so
                // refuse loudly; the old entry is KEPT (the unstarted
                // newcomer IP never reaches the final commit, and the
                // possibly-serving old keeps its DNAT).
                let msg = format!(
                    "app {name}: old generation liveness changed since the start-of-converge snapshot (no longer confirmed down); refusing to start a newcomer alongside a possibly-running old generation; keeping the old entry (loud degraded; next converge retries)"
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                keep_old_apps.insert(name.clone());
                entry_dirty = old_gen.is_some();
                continue;
            }
            let mut peers: Vec<String> = Vec::new();
            // Old generation first keeps its PNN (index 0); the new
            // generation is appended at PNN 1 for the overlap window.
            // A proven-down old is deliberately NOT listed: no live
            // daemon will ever join from it, and listing it bricks the
            // newcomer's startup gate (Size < active lines).
            if !old_confirmed_down_now
                && let Some(old) = old
                && let Some(ip) = old.container_ip.clone()
            {
                peers.push(ip);
            }
            if old_confirmed_down_now {
                eprintln!(
                    "site-converge: ctdb solo formation for app {name}: old generation verified down, newcomer {} boots solo (dead old tombstoned, only the newcomer active; no overlap, no join wait)",
                    new_spec.container_ip
                );
            }
            peers.push(new_spec.container_ip.clone());
            if let Err(e) = write_ctdb_peers_file(plan, &peers) {
                eprintln!("site-converge: error: {e}");
                errors.push(e);
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            if peers.len() >= 2 {
                // Overlap window: both daemons run, so neither side's
                // lock-loss fence may mistake the joining peer for a dead
                // cluster (a fenced generation can never be joined). The
                // marker is bound to these generations (old first, new
                // last) so a leftover marker cannot suppress fencing for
                // an unrelated generation. A marker failure aborts into
                // the degraded terminal: proceeding with fencing armed
                // mid-switch risks fencing the join itself.
                if let Err(e) = mark_ctdb_switch_active(plan, &peers) {
                    eprintln!("site-converge: error: {e}");
                    errors.push(e);
                    failed.insert(name.clone());
                    rollback_switch(
                        systemctl,
                        podman,
                        system_persist,
                        old_gen,
                        old_last_good.as_deref(),
                        &started,
                        production_committed,
                        entry_dirty,
                        rollback_old_nft.as_deref(),
                        new_sni_nft.as_deref(),
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                        errors.push(e);
                    }
                    return errors;
                }
            }
            // CTDB join ordering: boot the new ctdbd only after the old
            // daemon has settled on the two-generation node list. A new
            // daemon booting into the old daemon's add-node recovery each
            // complete a solo recovery and then refuse each other forever
            // (split-brain, divergent generations, no auto-merge).
            if peers.len() < 2 && !old_down.contains(name) {
                eprintln!(
                    "site-converge: ctdb join gate for app {name} skipped (single-node peers: no old generation to join)"
                );
            }
            if peers.len() < 2 && old_down.contains(name) {
                eprintln!(
                    "site-converge: ctdb join gate for app {name} skipped (old generation verified down, newcomer forms the cluster solo; no old cluster to settle)"
                );
            }
            if peers.len() >= 2
                && !old_down.contains(name)
                && let Some(old_unit) = old_units.get(name)
                && let Err(e) =
                    wait_old_ctdb_settled(podman, name, &old_unit.container, &peers[0], peers.len())
            {
                eprintln!("site-converge: error: {e}");
                errors.push(e);
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        }
        if let Err(e) = revalidate_quadlet_volumes_before_start(Some(new_gen), name, &plan.unit) {
            let msg = format!("app {name}: volume revalidation before start failed: {e}");
            eprintln!("site-converge: error: {msg}");
            errors.push(msg);
            failed.insert(name.clone());
            if degrade_newcomer_without_rollback(
                systemctl,
                plan,
                &old_units,
                &old_specs,
                &mut started,
                &mut failed,
                &mut soft_failed,
                &mut closed_apps,
                &mut entry_dirty,
                old_gen,
                data,
                state_dir,
                old_nft_path.as_deref(),
                &old_app_names,
                &mut rollback_old_nft,
                &mut errors,
                receipt,
            ) {
                continue;
            }
            rollback_switch(
                systemctl,
                podman,
                system_persist,
                old_gen,
                old_last_good.as_deref(),
                &started,
                production_committed,
                entry_dirty,
                rollback_old_nft.as_deref(),
                new_sni_nft.as_deref(),
                &old_restarts,
                &order,
                &plans,
                data,
                &old_specs,
                &closed_apps,
                &mut errors,
            );
            if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                errors.push(e);
            }
            return errors;
        }
        // Fifteenth-review item 5: snapshot-down olds recorded via
        // RecordDownOld above cross the same long prep window
        // (peers/wait/volume/probe) with no stop of their own — the two
        // named sets alone would skip them, so a return during the window
        // would fork two writers. Any recorded old (stopped this converge,
        // same-IP normalized, or recorded down from the snapshot) carries
        // an old_restarts entry, so membership there is the recheck gate.
        if stopped_this_converge.contains(name)
            || same_ip_normalized.contains(name)
            || old_restarts.iter().any(|r| r.name == *name)
        {
            // Thirteenth-review finding 3: this converge stopped the old
            // generation above. Re-verify it stayed down IMMEDIATELY
            // before the newcomer starts: an old generation that came
            // back in between would fork two writers. Refuse loudly
            // (fail the app, degraded terminal) instead of starting
            // alongside it. The window between this readback and the
            // start below is one condition — the smallest possible.
            // Fourteenth-review finding 4: same-IP normalized olds join
            // this recheck too — their stop ran long before the
            // peers/wait/volume window above, and skipping them would
            // start the newcomer next to a revived old.
            let stopped = old_restarts.iter().find(|r| r.name == *name);
            let still_down = stopped.is_some_and(|r| {
                old_down_confirmed(
                    systemctl,
                    podman,
                    &r.unit,
                    &r.container,
                    r.container_ip.as_deref().unwrap_or(""),
                )
            });
            if !still_down {
                let msg = if stopped_this_converge.contains(name) {
                    format!(
                        "app {name}: old generation returned after this converge stopped it; refusing to start a newcomer alongside a running old generation; keeping the old entry (loud degraded; next converge retries)"
                    )
                } else {
                    // Recorded-down (snapshot said down, never stopped):
                    // the old came back during the prep window.
                    format!(
                        "app {name}: old generation returned after the start-of-converge snapshot confirmed it down; refusing to start a newcomer alongside a running old generation; keeping the old entry (loud degraded; next converge retries)"
                    )
                };
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                // The refused app must be classified so the unstarted
                // newcomer IP never reaches the final commit's live+files
                // DNAT — but the entry is KEPT on the old target
                // (alpha.16.6), never closed: the old may be serving.
                keep_old_apps.insert(name.clone());
                entry_dirty = old_gen.is_some();
                continue;
            }
        }
        match run_systemctl_ok(systemctl, &["start", &plan.unit]) {
            Ok(()) => {}
            Err(e) => {
                let msg = format!("app {name}: start failed: {e}");
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                if degrade_newcomer_without_rollback(
                    systemctl,
                    plan,
                    &old_units,
                    &old_specs,
                    &mut started,
                    &mut failed,
                    &mut soft_failed,
                    &mut closed_apps,
                    &mut entry_dirty,
                    old_gen,
                    data,
                    state_dir,
                    old_nft_path.as_deref(),
                    &old_app_names,
                    &mut rollback_old_nft,
                    &mut errors,
                    receipt,
                ) {
                    continue;
                }
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        }
        started.push((name.clone(), plan.unit.clone()));
        push_switch_trace(
            receipt,
            name,
            "StartNew",
            Some(serde_json::json!({
                "unit": plan.unit,
                "parallel": !(old_active && !old_same && single_writer),
                "dependency_ordered": true
            })),
        );
        // Direct probe to the new generation container IP (no production
        // DNAT change for this app yet; upstream dependencies may already
        // be committed in their own direct-probe/commit step).
        let (kind, port, host_param) = probe_spec(&plan.contract);
        if !kind.is_empty() {
            let host_network = new_specs
                .get(name)
                .map(|s| s.host_network)
                .unwrap_or_else(|| probe_targets(plan));
            let direct_ip = if host_network {
                // Host-network apps listen in the host namespace (no
                // bridge container IP); probe the host LAN entry like
                // production does, never an unreachable 10.89 bridge IP.
                entry_probe_target(data, plan, host_param.as_deref())
            } else {
                new_specs
                    .get(name)
                    .map(|s| s.container_ip.clone())
                    .or_else(|| quadlet_ip(new_gen, plan))
                    .unwrap_or_default()
            };
            if direct_ip.is_empty() {
                let msg =
                    format!("app {name}: direct probe requires a new-generation container IP");
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                if degrade_newcomer_without_rollback(
                    systemctl,
                    plan,
                    &old_units,
                    &old_specs,
                    &mut started,
                    &mut failed,
                    &mut soft_failed,
                    &mut closed_apps,
                    &mut entry_dirty,
                    old_gen,
                    data,
                    state_dir,
                    old_nft_path.as_deref(),
                    &old_app_names,
                    &mut rollback_old_nft,
                    &mut errors,
                    receipt,
                ) {
                    continue;
                }
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                errors.push("direct probe failed; new generation rolled back before DNAT commit; old generation kept".to_string());
                return errors;
            }
            // While the direct probe polls, a background watchdog heals
            // the known CTDB failure mode (dead cross-generation
            // transport after a solo recovery: fresh TCP answers but
            // CTDB reports the peer down, a split-brain neither daemon
            // leaves on its own). Best-effort: the probe stays the loud
            // gate, and the watchdog is joined (bounded) on both probe
            // paths below so it never delays the switch past the probe.
            let ctdb_watch = if plan
                .contract
                .pointer("/entry/switch")
                .and_then(Value::as_str)
                == Some("ctdb")
                && !kind.is_empty()
                && !old_down.contains(name)
                && let Some(old_unit) = old_units.get(name)
                && let Some(old_ip) = old_unit.container_ip.clone()
                && let Some(new_spec) = new_specs.get(name)
                && !old_ip.is_empty()
                && !new_spec.container_ip.is_empty()
            {
                let podman_owned = podman.to_string();
                let app_owned = name.clone();
                let new_container_owned = plan.container.clone();
                let new_ip_owned = new_spec.container_ip.clone();
                let old_container_owned = old_unit.container.clone();
                Some(std::thread::spawn(move || {
                    reset_wedged_ctdb_transport(
                        &podman_owned,
                        &app_owned,
                        &new_container_owned,
                        &new_ip_owned,
                        &old_container_owned,
                        &old_ip,
                    )
                }))
            } else {
                None
            };
            if let Err(e) = probe_app(podman, plan, &direct_ip, port, &kind) {
                let _ = join_ctdb_watchdog(ctdb_watch);
                eprintln!("site-converge: error: app {name}: {e}");
                errors.push(format!(
                    "app {name}: direct probe (new IP {direct_ip}) failed: {e}"
                ));
                failed.insert(name.clone());
                if degrade_newcomer_without_rollback(
                    systemctl,
                    plan,
                    &old_units,
                    &old_specs,
                    &mut started,
                    &mut failed,
                    &mut soft_failed,
                    &mut closed_apps,
                    &mut entry_dirty,
                    old_gen,
                    data,
                    state_dir,
                    old_nft_path.as_deref(),
                    &old_app_names,
                    &mut rollback_old_nft,
                    &mut errors,
                    receipt,
                ) {
                    continue;
                }
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                errors.push("direct probe failed; new generation rolled back before DNAT commit; old generation kept".to_string());
                return errors;
            }
            // An unverified wedge is loud but never fails a probed switch:
            // the probe proves the new daemon serves; the watchdog only
            // records that the transport reset has no join readback, so
            // no success is claimed for it. The commit and solo gates
            // stay the join proof.
            if join_ctdb_watchdog(ctdb_watch) == Some(false) {
                let msg = format!(
                    "app {name}: ctdb join watchdog could not verify the join (wedge persisted); transport reset issued without readback, no success recorded"
                );
                eprintln!("site-converge: error: {msg}");
                note_receipt(receipt, &msg);
            }
            push_switch_trace(
                receipt,
                name,
                "DirectProbe",
                Some(serde_json::json!({
                    "target": direct_ip.clone(), "port": port, "via_dnat": false,
                    "dependency_ordered": true
                })),
            );
            // Old-down CTDB newcomer: no overlap ever existed (solo
            // peers, no marker), so the post-switch old-down loop below
            // would read this cell as already settled and never prove
            // anything. Prove the survivor healthy solo NOW, before the
            // DNAT commit: committing production to an unproven
            // singleton repeats the incident (newcomer listed a dead old,
            // died on the partial-view gate, rollback could not restart
            // the old either). A failed solo proof degrades loudly via
            // the same rollback as a failed direct probe.
            if plan
                .contract
                .pointer("/entry/switch")
                .and_then(Value::as_str)
                == Some("ctdb")
                && old_down.contains(name)
                && !failed.contains(name)
            {
                if let Err(e) = wait_new_ctdb_solo(podman, name, &plan.container, &direct_ip) {
                    eprintln!("site-converge: error: app {name}: {e}");
                    errors.push(format!(
                        "app {name}: solo formation failed (new IP {direct_ip}): {e}; next converge retries (solo unproven)"
                    ));
                    failed.insert(name.clone());
                    rollback_switch(
                        systemctl,
                        podman,
                        system_persist,
                        old_gen,
                        old_last_good.as_deref(),
                        &started,
                        production_committed,
                        entry_dirty,
                        rollback_old_nft.as_deref(),
                        new_sni_nft.as_deref(),
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                        errors.push(e);
                    }
                    errors.push("solo formation failed; new generation rolled back before DNAT commit; old generation kept".to_string());
                    return errors;
                }
                push_switch_trace(
                    receipt,
                    name,
                    "SoloProve",
                    Some(serde_json::json!({
                        "target": direct_ip, "via_dnat": false,
                        "solo_peers": true
                    })),
                );
                note_receipt(
                    receipt,
                    &format!(
                        "lifecycle: app {name} switched with old down (solo peers, solo proven, no overlap marker)"
                    ),
                );
            }
        } else {
            std::thread::sleep(Duration::from_millis(100));
            if !unit_is_active(systemctl, &plan.unit) {
                let msg = format!(
                    "app {name}: service has no declared probe and {} is not active after start (immediate death; converge failed)",
                    plan.unit
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                if degrade_newcomer_without_rollback(
                    systemctl,
                    plan,
                    &old_units,
                    &old_specs,
                    &mut started,
                    &mut failed,
                    &mut soft_failed,
                    &mut closed_apps,
                    &mut entry_dirty,
                    old_gen,
                    data,
                    state_dir,
                    old_nft_path.as_deref(),
                    &old_app_names,
                    &mut rollback_old_nft,
                    &mut errors,
                    receipt,
                ) {
                    continue;
                }
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            push_switch_trace(
                receipt,
                name,
                "DirectProbe",
                Some(serde_json::json!({"active": true, "via_dnat": false, "probe_less": true})),
            );
        }
        if new_specs.contains_key(name) {
            committed_new.insert(name.clone());
        }
        if let Some(old) = old {
            if old_active && !old_same && !single_writer {
                let old_ip = old
                    .container_ip
                    .clone()
                    .or_else(|| old_specs.get(name).map(|s| s.container_ip.clone()));
                switched_old.push((
                    name.clone(),
                    plan.unit.clone(),
                    old.unit.clone(),
                    old_ip,
                    Some(old.container.clone()),
                ));
            }
            if !old_same {
                switched_names.push(name.clone());
            }
        } else {
            switched_names.push(name.clone());
        }
        // Commit this dependency's new target before any dependent starts
        // its own container/probe (dependency VIP must not point at the
        // stopped old generation). Apps without dependents still commit in
        // one final transaction below.
        if apply_entry && early_commit_apps.contains(name) {
            if let Err(e) = commit_progress(
                podman,
                data,
                new_gen,
                state_dir,
                &new_specs,
                &old_specs,
                &closed_apps,
                &committed_new,
                &keep_old_apps,
                &mut errors,
                receipt,
            ) {
                errors.push(format!("entry DNAT dependency commit failed: {e}"));
                production_committed = true;
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            production_committed = true;
        }
    }

    // NAS-62: ensure the new generation's SNI proxy pod is serving before
    // the production commit routes 443 to it. A changed SNI table rotates
    // the proxy instance (the new pod starts beside the old one and its
    // units join `started` so rollback stops them); an unchanged table
    // reuses the running pod (nothing to start, nothing to roll back).
    // A failed ensure rolls back with the old tables still live, so 443
    // never goes dark for an unpublished or broken proxy image.
    let new_sni_proxy = read_sni_proxy(new_gen);
    let sni_proxy_fresh = match (&new_sni_proxy, old_gen.and_then(read_sni_proxy)) {
        (Some(n), Some(o)) => n.instance != o.instance,
        (Some(_), None) => true,
        _ => false,
    };
    if let Some(ref proxy_state) = new_sni_proxy
        && sni_proxy_fresh
    {
        match ensure_sni_proxy(systemctl, podman, proxy_state) {
            Ok(()) => {
                for unit in proxy_unit_names(proxy_state) {
                    started.push(("sni-proxy".to_string(), unit));
                }
                push_switch_trace(
                    receipt,
                    "sni-proxy",
                    "ProxyEnsure",
                    Some(serde_json::json!({
                        "instance": proxy_state.instance,
                        "ip": proxy_state.ip,
                        "apps": proxy_state.apps,
                    })),
                );
                note_receipt(
                    receipt,
                    &format!(
                        "sni proxy pod serving (instance {} at {})",
                        proxy_state.instance, proxy_state.ip
                    ),
                );
            }
            Err(e) => {
                let msg =
                    format!("sni proxy ensure failed: {e}; old tables kept, 443 keeps serving");
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        }
    }

    // Final production DNAT commit: every healthy enabled entry app now
    // targets its new-generation IP (blocked/failed apps are omitted so
    // their entry closes instead of pointing at a dead old IP; keep-old
    // apps whose new generation never started keep their old target).
    if apply_entry {
        let final_specs = effective_commit_specs(
            &new_specs,
            &old_specs,
            &closed_apps,
            &committed_new,
            &keep_old_apps,
            true,
            data,
        );
        match commit_entry_specs(podman, data, new_gen, state_dir, &final_specs, true) {
            Ok(committed_apps) => {
                production_committed = true;
                final_committed = true;
                let apps: Vec<String> = final_specs.iter().map(|s| s.app.clone()).collect();
                let targets: Vec<Value> = final_specs
                    .iter()
                    .map(|spec| {
                        serde_json::json!({
                            "app": spec.app,
                            "container_ip": spec.container_ip,
                            "switch": spec.switch,
                        })
                    })
                    .collect();
                let _ = committed_apps;
                push_switch_trace(
                    receipt,
                    "*",
                    "CommitDnat",
                    Some(serde_json::json!({
                        "single_nft_transaction": true,
                        "apps": apps,
                        "targets": targets,
                        "closed_apps": closed_apps.iter().collect::<Vec<_>>(),
                        "readback": "nft list table inet dxp4800_entry",
                    })),
                );
                note_receipt(
                    receipt,
                    &format!(
                        "entry DNAT production table committed in one transaction after direct probes (apps {apps:?}; closed {closed_apps:?})"
                    ),
                );
                // NAS-62: commit the sni table beside the entry table so
                // 443 routes to the new proxy in the same step. A failed
                // sni apply rolls back both tables; 443 never routes to a
                // proxy whose DNAT is missing.
                match apply_sni_nft_live(new_gen) {
                    Ok(true) => {
                        push_switch_trace(
                            receipt,
                            "sni-proxy",
                            "CommitSniDnat",
                            Some(serde_json::json!({
                                "readback": "nft list table ip dxp4800_sni",
                            })),
                        );
                        note_receipt(
                            receipt,
                            "sni DNAT production table committed beside the entry table (443 routes to the new proxy)",
                        );
                    }
                    Ok(false) => {}
                    Err(e) => {
                        errors.push(format!("sni DNAT commit failed: {e}"));
                        rollback_switch(
                            systemctl,
                            podman,
                            system_persist,
                            old_gen,
                            old_last_good.as_deref(),
                            &started,
                            production_committed,
                            entry_dirty,
                            rollback_old_nft.as_deref(),
                            new_sni_nft.as_deref(),
                            &old_restarts,
                            &order,
                            &plans,
                            data,
                            &old_specs,
                            &closed_apps,
                            &mut errors,
                        );
                        if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                            errors.push(e);
                        }
                        return errors;
                    }
                }
            }
            Err(e) => {
                production_committed = true;
                errors.push(format!("entry DNAT commit failed: {e}"));
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        }
    }

    // Stage 3: real entry probes through the committed production DNAT.
    // Probe every healthy enabled service, including an unchanged active
    // generation (so a degraded marker cannot be masked by a no-start
    // mutating cycle: steady-state converge proves real reachability).
    for name in &order {
        let Some(plan) = plan_map.get(name.as_str()).copied() else {
            continue;
        };
        if !want_enabled.iter().any(|n| n == name)
            || failed.contains(name)
            || blocked.contains_key(name)
            || !plan.service
        {
            continue;
        }
        let unit = plan.unit.clone();
        let (kind, port, host_param) = probe_spec(&plan.contract);
        if !kind.is_empty() {
            let target = entry_probe_target(data, plan, host_param.as_deref());
            if let Err(e) = probe_app(podman, plan, &target, port, &kind) {
                eprintln!("site-converge: error: app {name}: {e}");
                errors.push(format!("app {name}: entry probe failed: {e}"));
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                errors.push("entry probe failed; production DNAT restored to old and new generation stopped".to_string());
                return errors;
            }
            push_switch_trace(
                receipt,
                name,
                "EntryProbe",
                Some(serde_json::json!({"target": target, "port": port, "via_dnat": true})),
            );
        } else {
            std::thread::sleep(Duration::from_millis(100));
            if !unit_is_active(systemctl, &unit) {
                let msg = format!(
                    "app {name}: service has no declared probe and {unit} is not active after DNAT commit (immediate death; converge failed)"
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        }
    }

    // Degraded terminal: if an old generation existed, roll the healthy
    // switches back so the host never ends in committed/old-stopped/
    // last-good-unflipped state. A first-deployment degraded run keeps the
    // healthy new apps serving (no old generation to restore), flips current
    // for boot replay, and never writes last-good.
    //
    // Alpha.16.8: when EVERY failure is a true-newcomer degrade (or a
    // skip rooted in one), the healthy switches stand — there is no old
    // serving to restore and nothing to un-commit, so rolling back would
    // only churn serving apps (alpha.16.7 field: a newcomer probe
    // failure rolled back healthy apps every converge). The flow falls
    // through to the success path below with errors non-empty: the final
    // commit already closed the newcomers, links still flip, and the run
    // stays degraded-loud for the retry.
    if !errors.is_empty() {
        let newcomer_only = !failed.is_empty() && failed.iter().all(|n| soft_failed.contains(n));
        if newcomer_only && old_gen.is_some() {
            note_receipt(
                receipt,
                "lifecycle: newcomer-only failures — healthy switches kept, no rollback churn; degraded loud, next converge retries the newcomers",
            );
        }
        if old_gen.is_some() && !newcomer_only {
            let before = errors.len();
            let (rb_live_held, rb_close_set) = rollback_switch(
                systemctl,
                podman,
                system_persist,
                old_gen,
                old_last_good.as_deref(),
                &started,
                production_committed,
                entry_dirty,
                rollback_old_nft.as_deref(),
                new_sni_nft.as_deref(),
                &old_restarts,
                &order,
                &plans,
                data,
                &old_specs,
                &closed_apps,
                &mut errors,
            );
            if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                errors.push(e);
            }
            // Fourteenth-review finding 1: re-close with the SAME set the
            // rollback applied — never with the narrower `closed_apps`
            // alone. A restart-failed or un-restarted app outside
            // `closed_apps` would otherwise be rewritten to the files
            // (its old DNAT revives at boot replay) while live stays
            // closed: a silent files/live divergence. When the rollback's
            // stop failed, live still serves the running new generation,
            // so files alone are re-closed (like the rollback did) and the
            // mismatch stays named loudly below; otherwise files AND live
            // are re-applied together and the file pair is read back.
            if rb_live_held {
                if let Err(e) = close_generation_entries(old_gen, &old_specs, &rb_close_set, data) {
                    errors.push(format!("close old generation entries failed: {e}"));
                }
            } else if let Err(e) =
                close_and_apply_old_entries(old_gen, &old_specs, &rb_close_set, data)
            {
                errors.push(format!("close old generation entries failed: {e}"));
            }
            if let Err(e) = verify_close_set_absent_from_files(old_gen, &old_specs, &rb_close_set) {
                errors.push(e);
            }
            let _ = before;
            // Thirteenth-review finding 5: a settle that never achieved
            // its outcome must not vanish from the receipt. The steady
            // success loop below is unreachable on this path (the early
            // return above), so without this the failed receipt would say
            // nothing about an app that started and probed fine but whose
            // peers/solo/marker state is unverified. Record the pending
            // settle truthfully here; the settled readback re-arms the
            // retry next converge.
            for name in &settle_failed {
                note_receipt(
                    receipt,
                    &format!(
                        "lifecycle: app {name} started and probed; post-switch settle pending (peers/solo/marker unverified), next converge retries"
                    ),
                );
            }
            errors.push(
                "degraded terminal: switched healthy apps rolled back to old generation; blocked/closed apps have no DNAT entry"
                    .to_string(),
            );
            return errors;
        }
        if old_gen.is_none() {
            if let Err(e) = flip_current_link(system_persist, new_gen) {
                errors.push(format!("degraded first-deploy current flip failed: {e}"));
            }
            return errors;
        }
        // newcomer_only with an old generation: fall through to the
        // success path below (links flip, olds drain) with errors
        // non-empty, so the run stays degraded-loud for the retry.
    }

    // Success: current + last-good flip AFTER the entry probe succeeded,
    // BEFORE stopping/draining old units. Thus a crash/drain failure can
    // never leave committed + old-stopped + last-good-unflipped.
    if let Err(e) = flip_current_link(system_persist, new_gen)
        .and_then(|_| advance_last_good(system_persist, new_gen))
    {
        errors.push(format!("generation link flip failed: {e}"));
        rollback_switch(
            systemctl,
            podman,
            system_persist,
            old_gen,
            old_last_good.as_deref(),
            &started,
            production_committed,
            entry_dirty,
            rollback_old_nft.as_deref(),
            new_sni_nft.as_deref(),
            &old_restarts,
            &order,
            &plans,
            data,
            &old_specs,
            &closed_apps,
            &mut errors,
        );
        if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
            errors.push(e);
        }
        return errors;
    }
    push_switch_trace(
        receipt,
        "*",
        "LastGoodFlip",
        Some(serde_json::json!({
            "generation": new_gen.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        })),
    );

    // Drain old-generation sessions per contract policy, then stop old.
    for (name, new_unit, old_unit, old_ip, old_container) in &switched_old {
        let Some(plan) = plan_map.get(name.as_str()).copied() else {
            continue;
        };
        let old_ip = old_ip.as_deref().unwrap_or("");
        let old_container = old_container.as_deref().unwrap_or("");
        let ports = drain_port_filter(plan, old_specs.get(name));
        // NAS-62: haproxy-stats drains count old-generation sessions on
        // the OLD proxy's stats socket (host-side read, never the backend
        // container which has no socket); every other detector keeps its
        // existing path.
        let drained = if plan.drain.detect == "haproxy-stats" {
            match sni_drain_wait(
                run_dir,
                &plan.drain,
                name,
                old_gen,
                new_gen,
                old_ip,
                &ports,
                None,
            ) {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("app {name}: {e}"));
                    rollback_switch(
                        systemctl,
                        podman,
                        system_persist,
                        old_gen,
                        old_last_good.as_deref(),
                        &started,
                        production_committed,
                        entry_dirty,
                        rollback_old_nft.as_deref(),
                        new_sni_nft.as_deref(),
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                        errors.push(e);
                    }
                    return errors;
                }
            }
        } else {
            match drain_wait(podman, &plan.drain, old_ip, old_container, &ports) {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("app {name}: {e}"));
                    rollback_switch(
                        systemctl,
                        podman,
                        system_persist,
                        old_gen,
                        old_last_good.as_deref(),
                        &started,
                        production_committed,
                        entry_dirty,
                        rollback_old_nft.as_deref(),
                        new_sni_nft.as_deref(),
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                        errors.push(e);
                    }
                    return errors;
                }
            }
        };
        if !drained {
            if plan.drain.overrun == "force" {
                if let Err(e) = stop_unit_checked(systemctl, name, old_unit) {
                    errors.push(format!("app {name}: force drain stop old failed: {e}"));
                    rollback_switch(
                        systemctl,
                        podman,
                        system_persist,
                        old_gen,
                        old_last_good.as_deref(),
                        &started,
                        production_committed,
                        entry_dirty,
                        rollback_old_nft.as_deref(),
                        new_sni_nft.as_deref(),
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                        errors.push(e);
                    }
                    return errors;
                }
                old_restarts.push(StoppedOld {
                    name: name.clone(),
                    unit: old_unit.clone(),
                    container: old_container.to_string(),
                    container_ip: Some(old_ip.to_string()),
                });
                let msg = format!(
                    "app {name}: drain grace {}s exceeded; force policy explicitly stopped old session (session cut loud)",
                    plan.drain.grace_secs
                );
                eprintln!("site-converge: {msg}");
                note_receipt(receipt, &msg);
                push_switch_trace(
                    receipt,
                    name,
                    "ForceStopOld",
                    Some(serde_json::json!({"grace_secs": plan.drain.grace_secs})),
                );
            } else {
                errors.push(format!(
                    "app {name}: drain grace {}s exceeded with overrun=abort; rolling DNAT back to old and stopping new generation",
                    plan.drain.grace_secs
                ));
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
        } else {
            if let Err(e) = stop_unit_checked(systemctl, name, old_unit) {
                errors.push(format!("app {name}: old generation stop failed: {e}"));
                old_restarts.push(StoppedOld {
                    name: name.clone(),
                    unit: old_unit.clone(),
                    container: old_container.to_string(),
                    container_ip: Some(old_ip.to_string()),
                });
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            old_restarts.push(StoppedOld {
                name: name.clone(),
                unit: old_unit.clone(),
                container: old_container.to_string(),
                container_ip: Some(old_ip.to_string()),
            });
            push_switch_trace(
                receipt,
                name,
                "DrainOldAfterGrace",
                Some(serde_json::json!({"old_unit": old_unit, "old_ip": old_ip})),
            );
        }
        let _ = new_unit;
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("ctdb")
        {
            let Some(spec) = new_specs.get(name) else {
                // Thirteenth-review finding 5: a missing entry spec used to
                // write an EMPTY peers file here and continue as success.
                // Refuse loudly through the same rollback as a prune
                // failure instead — an empty peers file is never a
                // converged state.
                errors.push(format!(
                    "app {name}: post-switch peers prune refused: entry spec missing; refusing to write an empty peers file"
                ));
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            };
            let peers = vec![spec.container_ip.clone()];
            if let Err(e) = write_ctdb_peers_file(plan, &peers) {
                errors.push(e);
                rollback_switch(
                    systemctl,
                    podman,
                    system_persist,
                    old_gen,
                    old_last_good.as_deref(),
                    &started,
                    production_committed,
                    entry_dirty,
                    rollback_old_nft.as_deref(),
                    new_sni_nft.as_deref(),
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                if let Err(e) = restore_ctdb_old_peers(&plans, &old_units) {
                    errors.push(e);
                }
                return errors;
            }
            // Old unit stopped: prove the survivor healthy solo BEFORE
            // clearing the overlap marker. Clearing it while the survivor
            // still lists the stopped peer re-arms the fence, which
            // suicides the last generation standing.
            if peers.len() == 1
                && let Err(e) = wait_new_ctdb_solo(podman, name, &plan.container, &peers[0])
            {
                errors.push(e);
            } else if let Err(e) = clear_ctdb_switch_active(plan) {
                errors.push(e);
            } else {
                // Thirteenth-review finding 5: a failed solo proof or a
                // failed marker clear must not receipt a switch success.
                // (The old-down loop already gates its receipt this way;
                // the switched-old loop receipted unconditionally.)
                note_receipt(
                    receipt,
                    &format!("lifecycle: app {name} switched after drain (old unit stopped)"),
                );
            }
        }
    }

    // Old-down successful switches (eleventh-review finding 2): the
    // switched-old loop above never runs for a verified-down old, so
    // without this the peers file keeps both generations active, the
    // solo proof never runs, and the overlap marker suppresses fencing
    // for 15 minutes while last-good advances. Prune the peers to the
    // newcomer, prove the survivor healthy solo, then clear the marker —
    // failures degrade loudly instead of succeeding silently.
    for name in order.clone() {
        if !old_down.contains(&name) || failed.contains(&name) {
            continue;
        }
        let Some(plan) = plans.iter().find(|p| p.name == name) else {
            continue;
        };
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            != Some("ctdb")
        {
            continue;
        }
        let Some(spec) = new_specs.get(&name) else {
            // Thirteenth-review finding 5: a missing entry spec used to
            // skip the old-down prune/solo/clear silently while the
            // success receipt below stayed reachable. Name it loudly and
            // mark the app failed so the receipt is withheld and the next
            // converge retries (the settled readback skips only the
            // already-achieved cell).
            errors.push(format!(
                "app {name}: old-down post-switch settle skipped: entry spec missing; peers/solo/marker unverified, next converge retries"
            ));
            failed.insert(name.clone());
            continue;
        };
        // Twelfth-review finding 4: retry while the outcome is unachieved
        // instead of running only in the starting converge. The previous
        // `started`-only gate ran this exactly once: a prune/solo/clear
        // failure degraded that converge but was never retried, while the
        // receipt below still claimed prune+solo+clear. Now the settled
        // readback (pruned peers plus absent marker) both skips the
        // already-done cell and re-arms the failed one next converge.
        if ctdb_post_switch_settled(plan, &spec.container_ip) {
            continue;
        }
        let peers = vec![spec.container_ip.clone()];
        if let Err(e) = write_ctdb_peers_file(plan, &peers) {
            errors.push(format!(
                "app {name}: old-down success peers prune failed: {e}; next converge retries (peers still unpruned)"
            ));
            failed.insert(name.clone());
            continue;
        }
        // The newcomer replaced the old without overlap: prove it healthy
        // solo BEFORE clearing the overlap marker (same ordering as the
        // switched-old path — clearing first would re-arm the fence
        // against the last generation standing).
        if peers.len() == 1
            && let Err(e) = wait_new_ctdb_solo(podman, &name, &plan.container, &peers[0])
        {
            errors.push(format!(
                "{e}; next converge retries (solo unproven, marker kept)"
            ));
            failed.insert(name.clone());
        } else if let Err(e) = clear_ctdb_switch_active(plan) {
            errors.push(format!("{e}; next converge retries (marker still present)"));
            failed.insert(name.clone());
        } else {
            note_receipt(
                receipt,
                &format!(
                    "lifecycle: app {name} switched with old down (peers pruned, solo proven, marker cleared)"
                ),
            );
        }
    }

    if !production_committed && !switched_names.is_empty() {
        note_receipt(
            receipt,
            &format!("lifecycle: switched generation for apps {switched_names:?}"),
        );
    }
    for name in order {
        let Some(plan) = plan_map.get(name.as_str()) else {
            continue;
        };
        if want_enabled.iter().any(|n| n == &name) && !failed.contains(&name) && plan.service {
            note_receipt(
                receipt,
                &format!("lifecycle: app {name} started and probed"),
            );
            if started.iter().any(|(n, _)| n == &name) {
                push_switch_trace(
                    receipt,
                    &name,
                    "Done",
                    Some(serde_json::json!({"last_good_flipped": errors.is_empty()})),
                );
            }
        }
    }
    // NAS-62: stop the old proxy pod once its backends drained (or when
    // the new generation dropped the proxy entirely). A shared instance
    // (identical SNI table) is never stopped here: it still serves.
    if let Some(ref old_proxy) = old_gen.and_then(read_sni_proxy) {
        let shared = new_sni_proxy
            .as_ref()
            .is_some_and(|n| n.instance == old_proxy.instance);
        if !shared {
            // Alpha.16.17 round 2: never stop the old pod into a 443
            // blackhole silently. If the new generation carries no
            // proxy while its backend apps stay enabled, the render
            // lost SNI (stale contract, withheld spec) — fail loud
            // with the old pod still serving instead of dropping 443.
            let still_wanted =
                proxy_drop_still_wanted(old_proxy, new_sni_proxy.as_ref(), want_enabled);
            if !still_wanted.is_empty() {
                errors.push(format!(
                    "sni proxy vanished while app(s) {} stay enabled (old instance {} still serves 443; refusing proxy-less converge — refusing to stop the old pod into a 443 blackhole)",
                    still_wanted.join(", "),
                    old_proxy.instance
                ));
            } else {
                match stop_sni_proxy(systemctl, old_proxy) {
                    Ok(()) => {
                        push_switch_trace(
                            receipt,
                            "sni-proxy",
                            "StopOldProxy",
                            Some(serde_json::json!({"instance": old_proxy.instance})),
                        );
                        note_receipt(
                            receipt,
                            &format!(
                                "old sni proxy pod stopped (instance {})",
                                old_proxy.instance
                            ),
                        );
                        // The old pod is gone: drop its host steering and
                        // re-apply the plain current table so the merged old
                        // mark lines leave live with it. Loud on failure so
                        // a stale mark can never linger silently.
                        if old_proxy.has_transparent {
                            match prune_sni_return_to_current(
                                new_gen,
                                crate::entry::sni::proxy_mark(&old_proxy.instance),
                            ) {
                                Ok(()) => note_receipt(
                                    receipt,
                                    &format!(
                                        "old sni return path pruned (mark {:#x})",
                                        crate::entry::sni::proxy_mark(&old_proxy.instance)
                                    ),
                                ),
                                Err(e) => errors.push(format!("old sni return prune failed: {e}")),
                            }
                        }
                    }
                    Err(e) => {
                        errors.push(format!("old sni proxy stop failed: {e}"));
                    }
                }
            }
        }
    }
    let _ = final_committed;
    errors
}

/// Quiescent re-verification for the no-change fast path: mount source
/// readback, host-path ownership, held datasets, and real ready probes are
/// re-evaluated every cycle (never `is-active` alone), and certificate
/// monitoring is re-run by the caller. Returns loud errors (fast path must
/// then fail/degrade, not write a silent success receipt).
pub fn verify_quiescent(
    podman: &str,
    state_dir: &Path,
    data: &Value,
    user_persist: &Path,
    want_enabled: &[String],
) -> Vec<String> {
    if !lifecycle_enforced() {
        return Vec::new();
    }
    // A3: invalid container DNS fails loud on the fast path as well.
    let plans = match resolve_plans(data) {
        Ok(p) => p,
        Err(e) => return vec![e],
    };
    let (blocked, mut errors) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    for reasons in blocked.values() {
        for r in reasons {
            if !errors.contains(r) {
                errors.push(r.clone());
            }
        }
    }
    let by_name: BTreeMap<&str, &AppPlan> = plans.iter().map(|p| (p.name.as_str(), p)).collect();
    for name in want_enabled {
        let Some(plan) = by_name.get(name.as_str()) else {
            errors.push(format!("app {name}: contract unavailable on fast path"));
            continue;
        };
        if blocked.contains_key(name) || !plan.service {
            continue;
        }
        let (kind, port, host_param) = probe_spec(&plan.contract);
        if !kind.is_empty() {
            let target = entry_probe_target(data, plan, host_param.as_deref());
            if let Err(e) = probe_app(podman, plan, &target, port, &kind) {
                errors.push(format!("app {name}: {e}"));
            }
        }
    }
    errors
}

pub(crate) fn advance_last_good(system_persist: &Path, new_gen: &Path) -> Result<(), String> {
    let base = new_gen
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("new generation {} has no basename", new_gen.display()))?;
    let link = system_persist.join("last-good");
    let tmp = system_persist.join(format!(".last-good-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(base, &tmp)
            .map_err(|e| format!("last-good flip symlink failed: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, base).map_err(|e| format!("last-good flip write failed: {e}"))?;
    }
    std::fs::rename(&tmp, &link).map_err(|e| format!("last-good flip rename failed: {e}"))?;
    let readback = std::fs::read_link(&link)
        .ok()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string));
    if readback.as_deref() != Some(base) {
        return Err(format!(
            "last-good flip readback mismatch: want {base}, got {readback:?}"
        ));
    }
    Ok(())
}

pub(crate) fn rollback_incomplete_present(system_persist: &Path) -> bool {
    system_persist.join(ROLLBACK_INCOMPLETE_FILE).is_file()
}

pub(crate) fn clear_rollback_incomplete(system_persist: &Path) -> Result<(), String> {
    match std::fs::remove_file(system_persist.join(ROLLBACK_INCOMPLETE_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("clear rollback-incomplete marker failed: {e}")),
    }
}

pub(crate) fn read_rollback_incomplete(
    system_persist: &Path,
) -> Result<RollbackIncompleteMarker, String> {
    let path = system_persist.join(ROLLBACK_INCOMPLETE_FILE);
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "rollback-incomplete marker {} unreadable: {e}",
            path.display()
        )
    })?;
    let v: Value = serde_json::from_str(&text)
        .map_err(|e| format!("rollback-incomplete marker {} corrupt: {e}", path.display()))?;
    let pairs = |key: &str| -> Vec<(String, String)> {
        v.get(key)
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(|u| {
                        Some((
                            u.get("app")?.as_str()?.to_string(),
                            u.get("unit")?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(RollbackIncompleteMarker {
        reason: v
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("rollback incomplete")
            .to_string(),
        running_new_units: pairs("running_new_units"),
        old_restarts: pairs("old_restarts"),
    })
}

pub(crate) fn mark_rollback_incomplete(
    system_persist: &Path,
    started: &[(String, String)],
    old_restarts: &[StoppedOld],
    reason: &str,
) -> Result<(), String> {
    let units: Vec<Value> = started
        .iter()
        .map(|(n, u)| serde_json::json!({"app": n, "unit": u}))
        .collect();
    let mut restarts: Vec<Value> = old_restarts
        .iter()
        .map(|r| serde_json::json!({"app": r.name, "unit": r.unit}))
        .collect();
    restarts.dedup_by(|a, b| a.get("unit") == b.get("unit"));
    let body = dxp4800_core::json_sorted_string(&serde_json::json!({
        "schema": 2,
        "reason": reason,
        "running_new_units": units,
        "old_restarts": restarts,
        "candidate_links_retained": true,
    }));
    let path = system_persist.join(ROLLBACK_INCOMPLETE_FILE);
    let tmp = system_persist.join(format!(".rollback-incomplete.{}.tmp", std::process::id()));
    std::fs::write(&tmp, body.as_bytes())
        .map_err(|e| format!("write rollback-incomplete marker failed: {e}"))?;
    if let Ok(fh) = std::fs::File::open(&tmp) {
        let _ = fh.sync_all();
    }
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("rename rollback-incomplete marker failed: {e}"))?;
    if let Ok(dir) = std::fs::File::open(system_persist) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_podman(tag: &str, ps_out: &str, inspect_out: &str, inspect_code: i32) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("dxp4800-fakepod-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // NAS-49: shared dispatcher delivery (see crate::test_stub) so no
        // test ever execs a freshly-written file. Body byte-identical.
        crate::test_stub::exec_stub(
            &root,
            "podman",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = ps ]; then\nprintf '%s' \"{ps_out}\"\nexit 0\nfi\nif [ \"$1\" = inspect ]; then\nprintf '%s' \"{inspect_out}\"\nexit {inspect_code}\nfi\nexit 0\n",
            ),
        )
    }

    #[test]
    fn old_generation_holds_inspect_failure_is_unknown_not_gone() {
        // Twelfth-review finding 4: a failed `podman inspect` is UNPROVEN
        // occupancy, never "gone". Another live container is listed by ps
        // (it may hold the old IP) but its inspect cannot answer, and the
        // old container itself is absent — so occupancy is unproven.
        // Fail-before: the failure was skipped as "holds nothing", so a
        // live old generation read as down and forked two writers.
        // (A ps-listed old container name answers Some(true) before any
        // inspect; that path needs no failure handling.)
        let podman = fake_podman("f4b", "some-other-container\n", "", 1);
        assert_eq!(
            old_generation_holds(podman.to_str().unwrap(), "dxp4800-app-old", "10.89.0.11"),
            None,
            "inspect failure must read as unknown (fail-closed), not as absent"
        );
        let _ = std::fs::remove_dir_all(podman.parent().unwrap());
    }

    #[test]
    fn old_generation_holds_reads_present_and_absent() {
        // Controls for the fail-closed cell above: a verifiably running
        // container reads Some(true), a verifiably absent one Some(false).
        let podman = fake_podman("f4b2", "dxp4800-app-old\n", "10.89.0.11 ", 0);
        assert_eq!(
            old_generation_holds(podman.to_str().unwrap(), "dxp4800-app-old", "10.89.0.11"),
            Some(true)
        );
        let _ = std::fs::remove_dir_all(podman.parent().unwrap());
        let podman = fake_podman("f4b3", "", "", 0);
        assert_eq!(
            old_generation_holds(podman.to_str().unwrap(), "dxp4800-app-old", "10.89.0.11"),
            Some(false)
        );
        let _ = std::fs::remove_dir_all(podman.parent().unwrap());
    }
}
