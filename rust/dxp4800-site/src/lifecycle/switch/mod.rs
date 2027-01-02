//! Blue/green switch, rollback and entry-commit planning (split from lifecycle).

use super::*;

mod entries;
mod peers;
mod settle;
mod sni_proxy;
mod watchdog;

pub(crate) use entries::{
    build_rollback_old_nft, close_and_apply_old_entries, close_generation_entries,
    commit_entry_specs, effective_commit_specs, entry_specs_from, push_switch_trace, quadlet_ip,
    stop_blocked_app, verify_close_set_absent_from_files,
};
pub use entries::{check_generation_ip_collisions, newcomer_missing_spec_cause};
pub(crate) use peers::{
    clear_ctdb_switch_active, ctdb_post_switch_settled, load_old_app_plan, mark_ctdb_switch_active,
    restore_ctdb_old_peers, stale_peer_holders, write_ctdb_peers_file,
};
pub(crate) use settle::{wait_new_ctdb_solo, wait_old_ctdb_settled};
pub(crate) use sni_proxy::{
    apply_sni_nft_live, ensure_sni_proxy, proxy_drop_still_wanted, proxy_unit_names,
    prune_sni_return_to_current, read_sni_proxy, sni_drain_wait, stop_sni_proxy,
};

/// Whether live nft actions run in this environment: production always,
/// fixtures only with an explicit nft hook so hermetic tests never touch
/// the host table. Defined on the parent so both switch children share
/// one hook without a module cycle.
pub(crate) fn live_nft_enabled() -> bool {
    !allow_env()
        || std::env::var("DXP4800_NFT_BIN")
            .ok()
            .is_some_and(|v| !v.is_empty())
}
pub(crate) use watchdog::reset_wedged_ctdb_transport;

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
///
/// Returns `(live_held, applied_close_set)`: whether the live table is still
/// held by a running new generation and must NOT be re-applied (a failed
/// new-generation stop, or an aborted rollback that deliberately left the
/// new generation running after production was committed to it), and the
/// exact close set this rollback applied to the old generation files (and
/// live, unless live is held). The degraded terminal must re-close with
/// this same set — never with the narrower `closed_apps` alone — or
/// restart-failed apps revive at boot replay (fourteenth-review finding 1).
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
    new_sni_nft: Option<&Path>,
    old_restarts: &[StoppedOld],
    order: &[String],
    plans: &[AppPlan],
    data: &Value,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed_apps: &BTreeSet<String>,
    errors: &mut Vec<String>,
) -> (bool, BTreeSet<String>) {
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
        // Committed production still serves the deliberately-running new
        // generation here: live stays held, only files were closed.
        return (dnat_committed, closed_apps.clone());
    }
    // NAS-62: restore the old sni table beside the entry table (or clear
    // a committed new sni view when the old generation carried none).
    // SNI-less generations on both sides make zero sni nft calls. The new
    // proxy units ride `started` and stop below like any new unit; the old
    // proxy pod is untouched (it keeps serving the restored old view).
    if dnat_committed || entry_dirty {
        let old_sni = old_gen
            .map(|g| g.join("nftables/dxp4800-sni.nft"))
            .filter(|p| p.is_file());
        if (old_sni.is_some() || new_sni_nft.is_some())
            && let Err(e) = sni_proxy::rollback_sni_nft(old_sni.as_deref(), new_sni_nft)
        {
            errors.push(format!(
                "rollback restore old sni DNAT failed: {e}; aborting rollback before stopping new generation (no traffic-stranding stop/restart; candidate links retained)"
            ));
            if let Err(me) = mark_rollback_incomplete(
                system_persist,
                started,
                old_restarts,
                "old sni DNAT restore failed; new generation left running",
            ) {
                errors.push(me);
            }
            if dnat_committed {
                if let Err(ce) = close_generation_entries(old_gen, old_specs, closed_apps, data) {
                    errors.push(format!("close old generation entries failed: {ce}"));
                }
            } else if let Err(e) =
                close_and_apply_old_entries(old_gen, old_specs, closed_apps, data)
            {
                errors.push(format!("close old generation entries failed: {e}"));
            }
            return (dnat_committed, closed_apps.clone());
        }
    }
    let mut stop_failed = false;
    for (name, unit) in started {
        if let Err(e) = stop_unit_checked(systemctl, name, unit) {
            errors.push(e);
            stop_failed = true;
        }
    }
    // Apps whose old generation cannot be restarted: the live table
    // (restored to the old view above when live was touched) still DNATs
    // to a dead old, so their closure is attempted at the end even when
    // no DNAT was committed in this converge (eleventh-review finding 7).
    let mut restart_failed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // The exact close set this rollback applies (fourteenth-review finding
    // 1): the degraded terminal re-closes with this set, never with the
    // narrower `closed_apps` alone.
    let mut applied_close_set: BTreeSet<String> = closed_apps.clone();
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
        // Thirteenth-review finding 5: no old unit was restarted in this
        // cell, so the un-restarted set is the whole old generation. Close
        // it files-only: replay then boots with an empty old table instead
        // of reviving DNAT to dead old units. Live is deliberately left
        // untouched here — it carries the restored old view while the
        // still-running new generation is not owned by that view — and the
        // mismatch is named loudly below so the next converge reconciles
        // it. The unconditional live re-apply at the end of this function
        // must not run in this cell: it would steer live traffic from the
        // running new generation to the dead old generation.
        let mut unrestarted = closed_apps.clone();
        unrestarted.extend(old_specs.keys().cloned());
        if let Err(ce) = close_generation_entries(old_gen, old_specs, &unrestarted, data) {
            errors.push(format!("close old generation entries failed: {ce}"));
        }
        applied_close_set = unrestarted;
        errors.push(
            "LIVE MISMATCH: old generation stop failures left units un-restarted while the new generation may still be running; files closed for replay safety, live DNAT unreconciled, next converge must reconcile live"
                .to_string(),
        );
    } else {
        // Tombstone BEFORE restarting: a restarted survivor derives
        // /etc/ctdb/nodes from the shared peers file at container start.
        // A failed newcomer still listed active there bricks its startup
        // gate (Size < active lines → "refusing partial cluster view" →
        // exit), stranding the rollback after a successful restart. Merging
        // the old set first turns the dead newcomer into `# ip` so the
        // restart sees the post-rollback world. Only restarted apps are
        // merged here; running survivors keep the current view until the
        // existing post-rollback restore (idempotent merge + overlap marker
        // clear, which must remain after the stop/restart window so fencing
        // stays suppressed throughout).
        for r in old_restarts.iter() {
            let Some(plan) = plans.iter().find(|p| p.name == r.name) else {
                errors.push(format!("rollback pre-restart peer tombstone skipped for app {}: no matching plan in the current config (tombstone unwritten; restart proceeds; its startup gate verifies the live set)", r.name));
                continue;
            };
            let old_ip = r
                .container_ip
                .clone()
                .or_else(|| old_specs.get(&r.name).map(|s| s.container_ip.clone()));
            let Some(ip) = old_ip.filter(|s| !s.is_empty()) else {
                errors.push(format!("rollback pre-restart peer tombstone skipped for app {}: no container IP recorded (tombstone unwritten; restart proceeds; its startup gate verifies the live set)", r.name));
                continue;
            };
            if let Err(e) = write_ctdb_peers_file(plan, &[ip]) {
                errors.push(format!(
                    "rollback pre-restart peer tombstone failed for app {} (restart proceeds; its startup gate verifies the live set): {e}",
                    r.name
                ));
            }
        }
        let mut restarts: Vec<&StoppedOld> = old_restarts.iter().collect();
        restarts.sort_by_key(|r| {
            order
                .iter()
                .position(|n| n == &r.name)
                .unwrap_or(usize::MAX)
        });
        for r in restarts {
            if let Err(e) = revalidate_quadlet_volumes_before_start(old_gen, &r.name, &r.unit) {
                // Twelfth-review finding 4: a unit that never restarts is
                // a dead DNAT target like any other restart failure — join
                // the close set and name the live mismatch loudly instead
                // of leaving live DNAT to the dead old unnamed.
                let ip = r.container_ip.as_deref().unwrap_or("unknown");
                errors.push(format!(
                    "rollback old generation app {} ({}): volume revalidation before start failed: {e}; live DNAT still targets the dead old IP {ip}, attempting closure",
                    r.name, r.unit
                ));
                restart_failed.insert(r.name.clone());
                continue;
            }
            if let Err(e) = run_systemctl_ok(systemctl, &["start", &r.unit]) {
                let ip = r.container_ip.as_deref().unwrap_or("unknown");
                errors.push(format!(
                    "rollback failed to restore old generation app {} ({}): {e}; live DNAT still targets the dead old IP {ip}, attempting closure",
                    r.name, r.unit
                ));
                restart_failed.insert(r.name.clone());
                continue;
            }
            let _ = plans;
            let old_plan = match load_old_app_plan(old_gen, &r.name) {
                Ok(p) => p,
                Err(e) => {
                    // Twelfth-review finding 4: without the old plan there
                    // is no ready proof — the restart is unproven, so the
                    // app joins the close set like every other restart
                    // failure instead of keeping a live DNAT to a
                    // possibly dead old.
                    let ip = r.container_ip.as_deref().unwrap_or("unknown");
                    errors.push(format!(
                        "rollback old generation app {} ({}): cannot generate old-contract ready probe: {e}; live DNAT still targets the dead old IP {ip}, attempting closure",
                        r.name, r.unit
                    ));
                    restart_failed.insert(r.name.clone());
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
                            "rollback old generation app {} ({} container {} at {ip}) ready probe failed: {e}; live DNAT still targets the dead old IP {ip}, attempting closure",
                            r.name, r.unit, r.container
                        ));
                        restart_failed.insert(r.name.clone());
                    }
                } else {
                    // Twelfth-review finding 4: no probe target means no
                    // ready proof — same close-set treatment, with the
                    // live mismatch named loudly.
                    let ip = r.container_ip.as_deref().unwrap_or("unknown");
                    errors.push(format!(
                        "rollback old generation app {} ({}) has no container IP for ready probe; live DNAT still targets the dead old IP {ip}, attempting closure",
                        r.name, r.unit
                    ));
                    restart_failed.insert(r.name.clone());
                }
            } else if !unit_is_active(systemctl, &r.unit) {
                let ip = r.container_ip.as_deref().unwrap_or("unknown");
                errors.push(format!(
                    "rollback old generation app {} ({}) is not active after start; live DNAT still targets the dead old IP {ip}, attempting closure",
                    r.name, r.unit
                ));
                restart_failed.insert(r.name.clone());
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
                // Proxy pod units are .pod quadlets, members are
                // .container: remove whichever definition the candidate
                // staged (alpha.16.16 left stale .pod links behind when
                // only .container was pruned).
                for ext in ["container", "pod"] {
                    let p = PathBuf::from("/run/containers/systemd").join(format!("{stem}.{ext}"));
                    if p.symlink_metadata().is_ok() {
                        let _ = std::fs::remove_file(p);
                    }
                }
            }
        }
        if let Err(e) = clear_rollback_incomplete(system_persist) {
            errors.push(e);
        }
    }
    // Ninth-review finding 3, hardened by twelfth-review finding 1:
    // files and the live table must agree on every rollback that reaches
    // this point. A pre-commit rollback (e.g. direct-probe failure) never
    // ran a DNAT transaction, but boot replay applied the OLD pair as it
    // stood — including disabled DNAT the current config no longer
    // enables — so a files-only close would leave the live disabled
    // entry open until the next converge. The live re-apply here only
    // ever removes blocked entries or rewrites the identical table
    // (idempotent); it never steers traffic to the new generation. A
    // post-commit rollback re-applies the closed view live (the abort
    // cell: rollback restored the stale pre-close table, and only the
    // re-apply closes the live blocked entries so replay cannot revive
    // them). Apps whose old restart failed keep a live DNAT to a dead
    // old, so they join the close set (eleventh-review finding 7).
    // The stop_failed cell handled its files-only close above and must NOT
    // reach the live re-apply: its live table carries the restored old view
    // while some new units still run, and re-applying the closed old view
    // live would steer traffic from the running new generation to dead old
    // units (thirteenth-review finding 5).
    if !stop_failed {
        let mut close_set = closed_apps.clone();
        close_set.extend(restart_failed.iter().cloned());
        if let Err(e) = close_and_apply_old_entries(old_gen, old_specs, &close_set, data) {
            errors.push(format!("close old generation entries failed: {e}"));
        }
        applied_close_set = close_set;
    }
    let _ = order;
    (stop_failed, applied_close_set)
}
