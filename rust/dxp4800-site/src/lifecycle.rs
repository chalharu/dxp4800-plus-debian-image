//! Alpha.16 converge-owned application lifecycle:
//! full mount-source readback (never path existence), dependency/ready
//! probes, host-path ownership check, and strict success accounting.

use crate::app_contract::ContractStore;
use crate::entry::{DrainPolicy, EntrySpec};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

mod probe;
pub(crate) use probe::{probe_app, probe_app_in, probe_spec, probe_targets};
pub use probe::{probe_location, render_probe_script, run_host_probe_script};
mod drain;
pub use drain::{conntrack_reply_sessions, conntrack_reply_sessions_for_ports};
pub(crate) use drain::{drain_port_filter, drain_wait};
mod state;
pub(crate) use state::{
    UnitLiveness, advance_last_good, apply_old_production_nft, clear_rollback_incomplete,
    flip_current_link, mark_rollback_incomplete, read_rollback_incomplete,
    rollback_incomplete_present, run_systemctl_ok, set_named_link, stop_unit_checked,
    unit_is_active, unit_liveness,
};
pub use state::{start_enabled_apps, verify_quiescent};
mod switch;
pub(crate) use switch::{
    build_rollback_old_nft, clear_ctdb_switch_active, close_and_apply_old_entries,
    close_generation_entries, commit_entry_specs, ctdb_post_switch_settled, effective_commit_specs,
    entry_specs_from, mark_ctdb_switch_active, push_switch_trace, quadlet_ip,
    reset_wedged_ctdb_transport, restore_ctdb_old_peers, revalidate_quadlet_volumes_before_start,
    rollback_switch, stale_peer_holders, stop_blocked_app, verify_close_set_absent_from_files,
    wait_new_ctdb_solo, wait_old_ctdb_settled, write_ctdb_peers_file,
};
pub use switch::{check_generation_ip_collisions, newcomer_missing_spec_cause};

pub fn lifecycle_enforced() -> bool {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() != Ok("1") {
        return true;
    }
    std::env::var("DXP4800_ENFORCE_LIFECYCLE").as_deref() == Ok("1")
}

fn allow_env() -> bool {
    std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
}

fn env_or(key: &str, default: &str) -> String {
    if allow_env() {
        std::env::var(key)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default.to_string())
    } else {
        default.to_string()
    }
}

#[derive(Debug, Clone)]
pub struct AppPlan {
    pub name: String,
    pub contract: Value,
    pub params: BTreeMap<String, Value>,
    pub deps: Vec<String>,
    pub required_datasets: Vec<String>,
    pub service: bool,
    pub instance_id: String,
    pub container: String,
    pub unit: String,
    pub drain: DrainPolicy,
}

fn merged_params(contract: &Value, app: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (k, v) in crate::app_contract::site_defaults_from_contract(contract) {
        out.insert(k, v);
    }
    if let Some(Value::Object(m)) = app.get("params") {
        for (k, v) in m {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Parse `zfs/datasets.yaml` (same strict subset the boot gate consumes)
/// into dataset-name -> mountpoint (filesystem entries only).
pub fn dataset_mount_map(user_persist: &Path) -> Result<BTreeMap<String, String>, String> {
    let candidates = [
        user_persist.join("zfs/datasets.yaml"),
        user_persist.join("datasets.yaml"),
    ];
    let Some(path) = candidates.iter().find(|p| p.is_file()) else {
        return Ok(BTreeMap::new());
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    let (mut name, mut kind, mut mp, mut in_entry) =
        (String::new(), String::new(), String::new(), false);
    let mut flush = |name: &mut String,
                     kind: &mut String,
                     mp: &mut String,
                     in_entry: &mut bool|
     -> Result<(), String> {
        if !*in_entry {
            return Ok(());
        }
        if name.is_empty() {
            return Err("datasets file: entry without name".to_string());
        }
        let eff = if kind.is_empty() {
            "filesystem"
        } else {
            kind.as_str()
        };
        if eff == "filesystem" {
            if mp.is_empty() {
                return Err(format!("datasets file: {name} has no mountpoint"));
            }
            out.insert(name.clone(), mp.clone());
        } else if eff != "zvol" {
            return Err(format!("datasets file: {name} has unknown type {eff:?}"));
        }
        name.clear();
        kind.clear();
        mp.clear();
        *in_entry = false;
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- name:") {
            flush(&mut name, &mut kind, &mut mp, &mut in_entry)?;
            name = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            in_entry = true;
        } else if in_entry {
            if let Some(rest) = line.strip_prefix("type:") {
                kind = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("mountpoint:") {
                mp = rest
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
            }
        }
    }
    flush(&mut name, &mut kind, &mut mp, &mut in_entry)?;
    Ok(out)
}

pub(crate) fn resolve_plans(data: &Value) -> Result<Vec<AppPlan>, String> {
    let store = ContractStore::default();
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return Ok(out);
    };
    // NAS-38 A案: same DNS-folded instance material as the render and
    // entry paths (a mismatched unit name here would skew the candidate
    // check and the switch).
    // A3: invalid DNS fails loud (never silently planned without it):
    // every lifecycle decision below keys off instance-derived names.
    let site_dns = crate::entry::container_dns_servers(data).map_err(|e| {
        format!(
            "container DNS derivation failed ({e}); refusing lifecycle planning over unverified DNS"
        )
    })?;
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let Ok(contract) = store.resolve(name, image) else {
            continue;
        };
        let deps = contract
            .decl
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
            .decl
            .get("required_datasets")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let instance_id = crate::entry::instance_id_with_dns(app, &contract.decl, &site_dns);
        let drain = crate::entry::resolve_drain_policy(name, &contract.decl, app.get("drain"))
            .unwrap_or_default();
        out.push(AppPlan {
            name: name.to_string(),
            params: merged_params(&contract.decl, app),
            service: contract.decl.get("model").and_then(Value::as_str) == Some("service"),
            container: format!("dxp4800-app-{name}-{instance_id}"),
            unit: format!("dxp4800-app-{name}-{instance_id}.service"),
            instance_id,
            contract: contract.decl,
            deps,
            required_datasets,
            drain,
        });
    }
    Ok(out)
}

/// Topological order (parents before dependents); cycles/missing deps are loud.
pub fn startup_order(plans: &[AppPlan]) -> Result<Vec<String>, String> {
    let by_name: BTreeMap<&str, &AppPlan> = plans.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut out = Vec::new();
    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 1 visiting, 2 done
    fn visit<'a>(
        name: &'a str,
        by_name: &BTreeMap<&'a str, &'a AppPlan>,
        state: &mut BTreeMap<&'a str, u8>,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        match state.get(name).copied() {
            Some(2) => return Ok(()),
            Some(1) => return Err(format!("dependency cycle involving app {name}")),
            _ => {}
        }
        let Some(plan) = by_name.get(name) else {
            return Err(format!("unknown dependency app {name}"));
        };
        state.insert(name, 1);
        for dep in &plan.deps {
            if !by_name.contains_key(dep.as_str()) {
                return Err(format!(
                    "app {name} depends on enabled app {dep} which is missing"
                ));
            }
            visit(dep, by_name, state, out)?;
        }
        state.insert(name, 2);
        out.push(name.to_string());
        Ok(())
    }
    for plan in plans {
        visit(&plan.name, &by_name, &mut state, &mut out)?;
    }
    Ok(out)
}

/// Startup order for resolved plans while tolerating enabled apps whose
/// contract failed to resolve (they are loud/degraded, not a reason to
/// stop every unrelated app; dependents are blocked by the caller).
pub fn startup_order_with_unresolved(
    plans: &[AppPlan],
    unresolved: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let by_name: BTreeMap<&str, &AppPlan> = plans.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut out = Vec::new();
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    fn visit<'a>(
        name: &'a str,
        by_name: &BTreeMap<&'a str, &'a AppPlan>,
        unresolved: &BTreeSet<String>,
        state: &mut BTreeMap<&'a str, u8>,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        match state.get(name).copied() {
            Some(2) => return Ok(()),
            Some(1) => return Err(format!("dependency cycle involving app {name}")),
            _ => {}
        }
        let Some(plan) = by_name.get(name) else {
            return Err(format!("unknown dependency app {name}"));
        };
        state.insert(name, 1);
        for dep in &plan.deps {
            if !by_name.contains_key(dep.as_str()) {
                if unresolved.contains(dep) {
                    // Contract resolution failed for the dependency; the
                    // caller marks this app blocked/degraded rather than
                    // aborting the startup of every app on the host.
                    continue;
                }
                return Err(format!(
                    "app {name} depends on enabled app {dep} which is missing"
                ));
            }
            visit(dep, by_name, unresolved, state, out)?;
        }
        state.insert(name, 2);
        out.push(name.to_string());
        Ok(())
    }
    for plan in plans {
        visit(&plan.name, &by_name, unresolved, &mut state, &mut out)?;
    }
    Ok(out)
}

fn findmnt_source(findmnt: &str, mountpoint: &str) -> Option<String> {
    let out = std::process::Command::new(findmnt)
        .args(["-n", "-o", "SOURCE", mountpoint])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// Mount readback by SOURCE dataset identity (path existence is never
/// enough). Returns per-app failure messages.
pub fn verify_mounts(plans: &[AppPlan], user_persist: &Path) -> Vec<String> {
    if !lifecycle_enforced() {
        return Vec::new();
    }
    let findmnt = env_or("DXP4800_FINDMNT_BIN", "findmnt");
    let mounts = match dataset_mount_map(user_persist) {
        Ok(m) => m,
        Err(e) => return vec![format!("datasets declaration unreadable: {e}")],
    };
    let mut errors = Vec::new();
    for plan in plans {
        for ds in &plan.required_datasets {
            let Some(mp) = mounts.get(ds) else {
                errors.push(format!(
                    "app {}: required dataset {ds} is not declared in zfs/datasets.yaml",
                    plan.name
                ));
                continue;
            };
            match findmnt_source(&findmnt, mp) {
                Some(src) if src == *ds => {}
                Some(src) => errors.push(format!(
                    "app {}: dataset {ds} at {mp} has effective source {src} (not mounted from {ds})",
                    plan.name
                )),
                None => errors.push(format!(
                    "app {}: dataset {ds} at {mp} is not mounted (source readback failed)",
                    plan.name
                )),
            }
        }
    }
    errors
}

/// Contract-declared host path ownership/mode readback (F/E6). Returns
/// per-app errors; fixture mode skips unless explicitly enforced.
pub fn verify_host_paths(plans: &[AppPlan]) -> Vec<String> {
    if !lifecycle_enforced() {
        return Vec::new();
    }
    use std::os::unix::fs::MetadataExt;
    let mut errors = Vec::new();
    for plan in plans {
        let Some(paths) = plan.contract.get("host_paths").and_then(Value::as_array) else {
            continue;
        };
        for spec in paths {
            let Some(param) = spec.get("param").and_then(Value::as_str) else {
                continue;
            };
            let Some(Value::String(path)) = plan.params.get(param) else {
                continue;
            };
            let want_uid = spec.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
            let want_gid = spec
                .get("gid")
                .and_then(Value::as_u64)
                .unwrap_or(want_uid as u64) as u32;
            let want_mode = spec
                .get("mode")
                .and_then(Value::as_str)
                .and_then(|m| u32::from_str_radix(m.trim_start_matches('0'), 8).ok())
                .unwrap_or(0o700);
            match std::fs::metadata(path) {
                Ok(m) => {
                    let mode = m.mode() & 0o777;
                    if m.uid() != want_uid || m.gid() != want_gid || mode != want_mode {
                        errors.push(format!(
                            "app {}: host path {} ownership mismatch (uid:gid={}:{} mode={:04o}; want {}:{} {:04o})",
                            plan.name, path, m.uid(), m.gid(), mode, want_uid, want_gid, want_mode
                        ));
                    }
                }
                Err(e) => errors.push(format!(
                    "app {}: host path {} unreadable ({e}); refusing to start on unverified appdata ownership",
                    plan.name, path
                )),
            }
        }
    }
    errors
}

fn app_error_owner(e: &str) -> Option<String> {
    let rest = e.strip_prefix("app ")?;
    let (name, _) = rest.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn held_datasets(user_persist: &Path, state_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string(state_dir.join("datasets-held.json"))
        && let Ok(v) = serde_json::from_str::<Value>(&text)
        && let Some(list) = v.get("datasets").and_then(Value::as_array)
    {
        out.extend(list.iter().filter_map(Value::as_str).map(str::to_string));
    }
    // Also scan datasets declaration? Held state is the authoritative list.
    let _ = user_persist;
    out
}

fn entry_probe_target(data: &Value, plan: &AppPlan, host_param: Option<&str>) -> String {
    let lan6 = crate::entry::lan_ips(data);
    let lan4 = crate::entry::lan_ipv4_ips(data);
    let lan = if lan4.is_empty() { &lan6 } else { &lan4 };
    if probe_targets(plan) {
        // Host-network apps listen in the host namespace: there is no
        // bridge container IP and the DNS-only VIP is not a host address.
        // Prefer the declared IPv4 LAN address; on DHCP deployments (no
        // declared address) reach the listener via host loopback. IPv6 is
        // never selected for the IPv4 entry contract.
        return lan4
            .first()
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
    }
    if plan.contract.get("entry").is_some() {
        let ports = plan
            .contract
            .pointer("/entry/ports")
            .and_then(Value::as_array);
        let needs_lan = ports
            .map(|l| {
                l.iter()
                    .any(|p| p.get("scope").and_then(Value::as_str) == Some("lan"))
            })
            .unwrap_or(true);
        if needs_lan && let Some(ip) = lan.first() {
            return ip.clone();
        }
        if let Some(vip) = plan.contract.pointer("/entry/vip").and_then(Value::as_str) {
            return vip.to_string();
        }
        if let Some(ip) = lan.first() {
            return ip.clone();
        }
    }
    host_param
        .and_then(|p| plan.params.get(p))
        .and_then(Value::as_str)
        .unwrap_or(&plan.name)
        .to_string()
}

fn app_plan_block_reasons(
    data: &Value,
    plans: &[AppPlan],
    user_persist: &Path,
    state_dir: &Path,
) -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let pools_declared = data
        .pointer("/storage/pools")
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty());
    let mut mount_errors = if pools_declared {
        verify_mounts(plans, user_persist)
    } else {
        Vec::new()
    };
    mount_errors.extend(verify_host_paths(plans));
    let held = held_datasets(user_persist, state_dir);
    let mut by_app: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in mount_errors {
        if let Some(owner) = app_error_owner(&e) {
            by_app.entry(owner).or_default().push(e);
        } else {
            // Dataset declaration unreadable has no app owner: block every
            // app that requires a dataset (and jobs that read mounts).
            for p in plans {
                if !p.required_datasets.is_empty() {
                    by_app.entry(p.name.clone()).or_default().push(e.clone());
                }
            }
        }
    }
    for p in plans {
        for ds in &p.required_datasets {
            if held.iter().any(|h| h == ds) {
                by_app.entry(p.name.clone()).or_default().push(format!(
                    "app {}: dataset {ds} is held (datasets-apply degraded); refusing to start",
                    p.name
                ));
            }
        }
    }
    (by_app, Vec::new())
}

/// Block reasons per app for mount/host-path/held-dataset verification
/// this run (mount vs host-path vs held and the subject dataset stay
/// readable in the receipt; the alpha.16.4 incident receipt carried only
/// names, so the hold behind the preserve could not be told apart).
pub fn blocked_app_reasons(
    data: &Value,
    user_persist: &Path,
    state_dir: &Path,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let plans = resolve_plans(data)?;
    let (blocked, _) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    Ok(blocked)
}

/// App names blocked by mount/host-path/held-dataset verification this
/// run (used by generation preservation so a blocked app keeps its old
/// artifacts and never contributes a new-generation entry IP).
pub fn blocked_app_names(
    data: &Value,
    user_persist: &Path,
    state_dir: &Path,
) -> Result<BTreeSet<String>, String> {
    Ok(blocked_app_reasons(data, user_persist, state_dir)?
        .into_keys()
        .collect())
}

/// Converge-owned startup: enforce mount readback + ownership, then start
/// services in dependency order and gate dependents on a real ready probe.
/// Failures are dependency-scoped: an app with a mount/ownership/hold
/// failure is not started, and its dependents are blocked, while unrelated
/// apps still converge. Returns loud errors; callers keep successful apps
/// running and end the convergence degraded (never silent success).
fn note_receipt(receipt: &mut serde_json::Map<String, Value>, text: &str) {
    if let Some(Value::Array(notes)) = receipt.get_mut("notes") {
        notes.push(Value::String(text.to_string()));
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OldUnit {
    unit: String,
    container: String,
    instance_id: String,
    container_ip: Option<String>,
}

fn parse_quadlet_old(path: &Path, unit_stem: &str, instance_id: &str) -> OldUnit {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let container = text
        .lines()
        .find_map(|l| {
            l.strip_prefix("ContainerName=")
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| unit_stem.to_string());
    let container_ip = text.lines().find_map(|l| {
        l.strip_prefix("Network=dxp4800-net:ip=")
            .map(|s| s.trim().to_string())
    });
    OldUnit {
        unit: format!("{unit_stem}.service"),
        container,
        instance_id: instance_id.to_string(),
        container_ip,
    }
}

fn old_app_units(old_gen: Option<&Path>, plans: &[AppPlan]) -> BTreeMap<String, OldUnit> {
    let mut out = BTreeMap::new();
    let Some(old_gen) = old_gen else {
        return out;
    };
    let quad_dir = old_gen.join("quadlets");
    let Ok(rd) = std::fs::read_dir(&quad_dir) else {
        return out;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix("dxp4800-app-")
            .and_then(|s| s.strip_suffix(".container"))
        else {
            continue;
        };
        // Match the longest app name prefix (app names may contain '-').
        let Some(plan) = plans
            .iter()
            .filter(|p| rest == p.name || rest.starts_with(&format!("{}-", p.name)))
            .max_by_key(|p| p.name.len())
        else {
            continue;
        };
        let instance = if rest == plan.name {
            // Legacy pre-generation-id quadlet: no instance suffix.
            String::new()
        } else {
            rest[plan.name.len() + 1..].to_string()
        };
        let stem = format!("dxp4800-app-{rest}");
        out.insert(
            plan.name.clone(),
            parse_quadlet_old(&path, &stem, &instance),
        );
    }
    // Old entry plan fills in IPs when a quadlet lacks Network= (e.g. host network).
    if let Some(path) = old_gen.join("entry/plan.json").to_str()
        && let Ok(text) = std::fs::read_to_string(path)
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text)
    {
        for (app, val) in map {
            if let Ok(spec) = serde_json::from_value::<EntrySpec>(val)
                && let Some(old) = out.get_mut(&app)
                && old.container_ip.is_none()
            {
                old.container_ip = Some(spec.container_ip);
            }
        }
    }
    out
}

/// Bridge network verify-after-create (alpha.16.2). The quadlet-generated
/// `dxp4800-net-network.service` runs `podman network create`, whose rc=0
/// does not prove the definition persisted: on a read-only /etc the
/// create reports success (network name on stdout) yet nothing lands in
/// `podman network ls`. Read the definition back with
/// `podman network exists` first (steady state needs no unit churn);
/// only when it is missing, refresh the loaded unit definition to the
/// new generation, (re)start the network unit and read back
/// again. Remaining absence is a loud refusal to start bridge apps,
/// never a silent green.
pub(crate) fn ensure_bridge_network(
    podman: &str,
    systemctl: &str,
    new_network: Option<&Path>,
    containers_dir: &Path,
) -> Result<(), String> {
    if network_exists(podman) {
        return Ok(());
    }
    // Alpha.16.8 (NAS-38 follow-up): the loaded generated service may be
    // stale (pre-DisableDNS .network). Starting it as-is would create a
    // legacy dns_enabled network; refresh to the new definition first so
    // the create path carries the same guarantee as the migration path.
    if let Some(src) = new_network {
        refresh_network_unit_definition(systemctl, src, containers_dir).map_err(|e| {
            format!("bridge network: cannot refresh stale network unit before create ({e})")
        })?;
    }
    let out = std::process::Command::new(systemctl)
        .args(["start", "dxp4800-net-network.service"])
        .output()
        .map_err(|e| format!("bridge network: cannot start dxp4800-net-network.service ({e})"))?;
    if !out.status.success() {
        return Err(format!(
            "bridge network: dxp4800-net-network.service failed to start ({})",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    if network_exists(podman) {
        return Ok(());
    }
    Err(
        "bridge network: dxp4800-net missing after network unit start (definition not persisted; refusing bridge app startup)"
            .to_string(),
    )
}

/// Live containers dir carrying the `.network` link the podman quadlet
/// generator reads (production: `/run/containers/systemd`).
pub(crate) fn network_containers_dir(run_dir: &Path) -> PathBuf {
    run_dir.join("containers/systemd")
}

/// Read back the generated `dxp4800-net-network.service` definition the
/// manager currently holds. The podman quadlet generator turns
/// `DisableDNS=true` into a `--disable-dns` create flag in `ExecStart`;
/// a generated service without it is stale (pre-DisableDNS `.network`)
/// no matter what the on-disk file says.
pub(crate) fn read_network_service_execstart(systemctl: &str) -> Result<String, String> {
    let out = std::process::Command::new(systemctl)
        .args(["show", "-p", "ExecStart", "--", "dxp4800-net-network.service"])
        .output()
        .map_err(|e| {
            format!("bridge network migration: cannot read back dxp4800-net-network.service ExecStart ({e})")
        })?;
    if !out.status.success() {
        return Err(format!(
            "bridge network migration: systemctl show dxp4800-net-network.service failed ({}); refusing to recreate the network over an unverified unit",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Place the new generation's `.network` definition where the quadlet
/// generator reads it, reload the manager, and prove the loaded generated
/// service carries `--disable-dns` — BEFORE the old units stop or the
/// live network is removed. Any failure here leaves the old network and
/// the old serving untouched (the previous definition is restored when
/// it was overwritten).
pub(crate) fn refresh_network_unit_definition(
    systemctl: &str,
    new_network: &Path,
    containers_dir: &Path,
) -> Result<(), String> {
    let want = std::fs::read(new_network).map_err(|e| {
        format!(
            "bridge network migration: new generation carries no readable dxp4800-net.network ({}: {e}); refusing migration over an unverified unit",
            new_network.display()
        )
    })?;
    if !String::from_utf8_lossy(&want).contains("DisableDNS=true") {
        return Err(
            "bridge network migration: new dxp4800-net.network lacks DisableDNS=true; refusing to recreate the network from a legacy definition"
                .to_string(),
        );
    }
    std::fs::create_dir_all(containers_dir).map_err(|e| {
        format!(
            "bridge network migration: cannot stage the new network definition ({}: {e})",
            containers_dir.display()
        )
    })?;
    let live = containers_dir.join("dxp4800-net.network");
    let previous = std::fs::read(&live).ok();
    if previous.as_deref() != Some(want.as_slice()) {
        std::fs::write(&live, &want).map_err(|e| {
            format!(
                "bridge network migration: cannot place the new network definition ({}: {e})",
                live.display()
            )
        })?;
    }
    let restore_previous = |reason: String| -> String {
        // Best-effort restore of the previous on-disk definition so a
        // failed refresh never leaves a half-placed unit behind.
        if let Some(prev) = previous.as_deref() {
            let _ = std::fs::write(&live, prev);
        } else {
            let _ = std::fs::remove_file(&live);
        }
        let _ = std::process::Command::new(systemctl)
            .args(["daemon-reload"])
            .output();
        reason
    };
    if let Err(e) = std::process::Command::new(systemctl)
        .args(["daemon-reload"])
        .output()
        .map_err(|e| format!("bridge network migration: daemon-reload failed ({e})"))
        .and_then(|o| {
            if o.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "bridge network migration: daemon-reload failed ({}); refusing to recreate the network over a stale unit",
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect::<String>()
                ))
            }
        })
    {
        return Err(restore_previous(e));
    }
    match read_network_service_execstart(systemctl) {
        Ok(exec) if exec.contains("--disable-dns") => Ok(()),
        Ok(exec) => Err(restore_previous(format!(
            "bridge network migration: loaded dxp4800-net-network.service ExecStart lacks --disable-dns (stale generated unit still loaded after daemon-reload: {}); refusing to recreate the network before the old definition stops serving",
            exec.trim().chars().take(200).collect::<String>()
        ))),
        Err(e) => Err(restore_previous(e)),
    }
}

fn network_exists(podman: &str) -> bool {
    std::process::Command::new(podman)
        .args(["network", "exists", "dxp4800-net"])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Read back the live `DNSEnabled` flag of the shared bridge (NAS-38
/// A案). `fixture` selects the hermetic-stub behavior
/// (`DXP4800_ALLOW_ENV=1`, where podman is a stub answering nothing
/// parseable): an unestablishable value returns `None` and the caller
/// skips the migration decision. Production (`fixture == false`) treats
/// an unreadable flag as a loud error — starting bridge apps over an
/// unverified network is a silent-success risk, not an optimization.
///
/// The mode is an explicit parameter (not ambient env) so unit tests
/// stay parallel-safe: ambient `DXP4800_*` mutation races parallel
/// test threads.
pub(crate) fn read_bridge_dns_enabled(podman: &str, fixture: bool) -> Result<Option<bool>, String> {
    let out = match std::process::Command::new(podman)
        .args([
            "network",
            "inspect",
            "dxp4800-net",
            "--format",
            "{{.DNSEnabled}}",
        ])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            if fixture {
                return Ok(None);
            }
            return Err(format!("bridge network: cannot inspect dxp4800-net ({e})"));
        }
    };
    if !out.status.success() {
        if fixture {
            return Ok(None);
        }
        return Err(format!(
            "bridge network: podman network inspect dxp4800-net failed ({}); refusing bridge app startup over an unverified network",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    match parse_dns_enabled_output(&String::from_utf8_lossy(&out.stdout)) {
        Some(v) => Ok(Some(v)),
        None => {
            if fixture {
                return Ok(None);
            }
            Err(format!(
                "bridge network: cannot parse DNSEnabled value {:?} for dxp4800-net; refusing bridge app startup over an unverified network",
                String::from_utf8_lossy(&out.stdout).trim()
            ))
        }
    }
}

/// Pure parse of the `podman network inspect --format {{.DNSEnabled}}`
/// output. Kept separate so the full value matrix is unit-testable
/// without spawning processes: exec of a freshly-written stub script
/// fails nondeterministically with ETXTBSY under contention (see
/// proofs/alpha16/ExecCoherence.lean), so unit tests only exec
/// pre-existing binaries and cover canned outputs purely here.
pub(crate) fn parse_dns_enabled_output(out: &str) -> Option<bool> {
    match out.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// One-shot migration from a legacy dns_enabled bridge to the declared
/// `DisableDNS=true` definition (NAS-38 A案). Podman does not update an
/// existing network's parameters, and recreating the network drops every
/// attached container endpoint — so this first proves the loaded
/// generated service is fresh (new `.network` placed, manager reloaded,
/// `ExecStart` carries `--disable-dns`), and only then stops the old
/// generation's bridge units, removes the network, recreates it through
/// the quadlet-generated `dxp4800-net-network.service`, and reads back
/// `dns_enabled=false`. It runs at most once: after a successful
/// migration the readback is false and this function is never entered
/// again, so steady-state converges never churn the network.
///
/// The freshness gate runs before any stop or removal: a stale generated
/// service (pre-DisableDNS `.network` still loaded — the alpha.16.7
/// field failure, where the recreate silently rebuilt a dns_enabled
/// network) fails loud while the old network and the old serving are
/// still intact. On any later failure the run degrades loudly and the
/// stopped old units are started again (old generation serving is
/// restored; the network is never left removed).
///
/// A4: every outcome — success AND failure — is recorded in the receipt
/// under `bridge_dns_migration`. A failed attempt records `attempted`,
/// `ok: false`, the stage reached and the failure reason, so the next
/// same-type incident can be told apart from "no migration attempted".
/// The success shape is unchanged.
fn record_bridge_migration_attempt(
    receipt: &mut serde_json::Map<String, Value>,
    stage: &str,
    stopped_units: &[String],
    error: &str,
) {
    receipt.insert(
        "bridge_dns_migration".to_string(),
        serde_json::json!({
            "attempted": true,
            "ok": false,
            "stage": stage,
            "error": error,
            "stopped_units": stopped_units,
        }),
    );
}

pub(crate) fn migrate_bridge_network_for_dns(
    podman: &str,
    systemctl: &str,
    old_bridge_units: &[String],
    new_network: Option<&Path>,
    containers_dir: &Path,
    receipt: &mut serde_json::Map<String, Value>,
) -> Result<(), String> {
    use serde_json::json;
    // Alpha.16.8: prove the loaded unit is fresh BEFORE touching the old
    // serving or the live network. Without the new definition on disk
    // there is nothing safe to recreate from.
    let Some(src) = new_network else {
        let error = "bridge network migration: new generation carries no dxp4800-net.network definition; refusing to recreate the network over an unverified unit (old generation serving kept)";
        record_bridge_migration_attempt(receipt, "no-definition", &[], error);
        return Err(error.to_string());
    };
    if let Err(e) = refresh_network_unit_definition(systemctl, src, containers_dir) {
        record_bridge_migration_attempt(receipt, "freshness-gate", &[], &e);
        return Err(e);
    }
    let mut stopped: Vec<String> = Vec::new();
    for unit in old_bridge_units {
        if let Err(e) = state::run_systemctl_ok(systemctl, &["stop", unit]) {
            for started in &stopped {
                let _ = state::run_systemctl_ok(systemctl, &["start", started]);
            }
            let error = format!(
                "bridge network migration: cannot stop old {unit} ({e}); migration aborted, stopped units restarted"
            );
            record_bridge_migration_attempt(receipt, "stop-old", &stopped, &error);
            return Err(error);
        }
        stopped.push(unit.clone());
    }
    let fail_restore = |reason: String| -> String {
        // Never leave the network removed: best-effort recreate, then
        // restore the old generation's serving state.
        let _ = std::process::Command::new(systemctl)
            .args(["restart", "dxp4800-net-network.service"])
            .output();
        for unit in &stopped {
            let _ = state::run_systemctl_ok(systemctl, &["start", unit]);
        }
        format!("{reason}; stopped old units restarted (old generation serving restored)")
    };
    let rm = std::process::Command::new(podman)
        .args(["network", "rm", "dxp4800-net"])
        .output()
        .map_err(|e| {
            let reason = fail_restore(format!(
                "bridge network migration: cannot remove dxp4800-net ({e})"
            ));
            record_bridge_migration_attempt(receipt, "remove-network", &stopped, &reason);
            reason
        })?;
    if !rm.status.success() {
        let reason = fail_restore(format!(
            "bridge network migration: podman network rm dxp4800-net failed ({}); refusing to start bridge apps on the legacy dns_enabled network",
            String::from_utf8_lossy(&rm.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
        record_bridge_migration_attempt(receipt, "remove-network", &stopped, &reason);
        return Err(reason);
    }
    let recreate = std::process::Command::new(systemctl)
        .args(["restart", "dxp4800-net-network.service"])
        .output()
        .map_err(|e| {
            let reason = fail_restore(format!(
                "bridge network migration: cannot recreate dxp4800-net ({e})"
            ));
            record_bridge_migration_attempt(receipt, "recreate-network", &stopped, &reason);
            reason
        })?;
    if !recreate.status.success() {
        let reason = fail_restore(format!(
            "bridge network migration: dxp4800-net-network.service restart failed ({}); refusing to start bridge apps without a network",
            String::from_utf8_lossy(&recreate.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>()
        ));
        record_bridge_migration_attempt(receipt, "recreate-network", &stopped, &reason);
        return Err(reason);
    }
    // Post-recreate verification is always strict: a stubbed answer
    // here would mask a failed migration.
    match read_bridge_dns_enabled(podman, false) {
        Ok(Some(false)) => {}
        Ok(other) => {
            let reason = fail_restore(format!(
                "bridge network migration: recreated dxp4800-net reads back DNSEnabled={other:?}, want false; refusing to start bridge apps on an unverified network"
            ));
            record_bridge_migration_attempt(receipt, "verify-readback", &stopped, &reason);
            return Err(reason);
        }
        Err(e) => {
            let reason = fail_restore(format!(
                "bridge network migration: cannot verify recreated dxp4800-net ({e}); refusing to start bridge apps on an unverified network"
            ));
            record_bridge_migration_attempt(receipt, "verify-readback", &stopped, &reason);
            return Err(reason);
        }
    }
    receipt.insert(
        "bridge_dns_migration".to_string(),
        json!({
            "from_dns_enabled": true,
            "to_dns_enabled": false,
            "stopped_units": stopped,
            "recreated": true,
            "unit_freshness": "new quadlets/dxp4800-net.network placed, daemon-reload applied, ExecStart --disable-dns read back before any stop or removal",
        }),
    );
    Ok(())
}

fn read_bridge_ifname(podman: &str) -> Result<String, String> {
    if allow_env()
        && let Ok(v) = std::env::var("DXP4800_BRIDGE_IFNAME")
        && !v.is_empty()
    {
        return Ok(v);
    }
    let out = std::process::Command::new(podman)
        .args([
            "network",
            "inspect",
            "dxp4800-net",
            "--format",
            "{{.NetworkInterface}}",
        ])
        .output();
    if let Ok(o) = out
        && o.status.success()
    {
        let got = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !got.is_empty() {
            return Ok(got);
        }
    }
    if allow_env() {
        // Fixture/QEMU podman stub does not run a live network plugin; the
        // generated .network unit pins the bridge name option to this
        // constant and the production path above reads the live value.
        return Ok(crate::entry::BRIDGE_INTERFACE_NAME.to_string());
    }
    Err(format!(
        "entry: cannot read live bridge interface name for dxp4800-net via {podman} network inspect"
    ))
}

pub(crate) const ROLLBACK_INCOMPLETE_FILE: &str = ".rollback-incomplete.json";

#[derive(Debug, Clone)]
pub(crate) struct RollbackIncompleteMarker {
    pub reason: String,
    pub running_new_units: Vec<(String, String)>,
    pub old_restarts: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub(crate) struct StoppedOld {
    name: String,
    unit: String,
    container: String,
    container_ip: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn stub_bin(dir: &std::path::Path, name: &str, body: &str) -> String {
        // NAS-49: never publish a half-written executable. A direct
        // write + chmod + immediate exec races the writer against the
        // kernel's exec loader (ETXTBSY, os error 26): the loader can
        // open the inode while the page cache still holds the write.
        // Write the body to a sibling temp file, mark it executable,
        // then rename it over the final name — rename(2) is atomic, so
        // the final path appears only when the bytes are complete.
        let path = dir.join(name);
        let tmp = dir.join(format!(
            ".{name}.tmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&tmp, format!("#!/usr/bin/env bash\n{body}\n")).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn bridge_network_verify_after_create_detects_silent_success() {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-lifecycle-net-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // Silent-success simulation (alpha.16.1 nas102): the unit start
        // reports success, yet the definition never persists.
        let systemctl = stub_bin(&root, "systemctl-ok", "exit 0");
        let missing = stub_bin(
            &root,
            "podman-missing",
            "if [[ \"$1\" == \"network\" && \"$2\" == \"exists\" ]]; then exit 1; fi\nexit 0",
        );
        let err = ensure_bridge_network(&missing, &systemctl, None, &root)
            .expect_err("absent definition after unit start must fail loud");
        assert!(
            err.contains("missing after network unit start"),
            "silent success must be named, not a bare podman error: {err}"
        );
        // Loud service failure stays loud.
        let failing = stub_bin(&root, "systemctl-fail", "echo boom >&2\nexit 1");
        let err = ensure_bridge_network(&missing, &failing, None, &root)
            .expect_err("failed network unit start must fail loud");
        assert!(
            err.contains("dxp4800-net-network.service failed to start"),
            "{err}"
        );
        // Healthy path: definition already present, no unit churn needed.
        let live = stub_bin(&root, "podman-ok", "exit 0");
        assert!(ensure_bridge_network(&live, &systemctl, None, &root).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn net_root(tag: &str) -> PathBuf {
        // Atomic counter: parallel threads on coarse VM clocks can
        // observe identical timestamps, and sharing a scratch dir then
        // races file writes against exec (ETXTBSY).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "dxp4800-lifecycle-dns-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn bridge_dns_readback_parses_live_flag() {
        // Pure value matrix: no processes spawned.
        assert_eq!(parse_dns_enabled_output("true"), Some(true));
        assert_eq!(parse_dns_enabled_output("true\n"), Some(true));
        assert_eq!(parse_dns_enabled_output("  false  \n"), Some(false));
        for unparseable in ["", "\n", "dxp4800br0", "True", "1", "null", "[]"] {
            assert_eq!(
                parse_dns_enabled_output(unparseable),
                None,
                "must not parse {unparseable:?}"
            );
        }
        // Spawn behavior uses pre-existing binaries only: exec of a
        // freshly-written stub script fails nondeterministically with
        // ETXTBSY under contention (see
        // proofs/alpha16/ExecCoherence.lean), so unit tests never do it.
        // /bin/true exits 0 with empty output: unparseable.
        assert_eq!(read_bridge_dns_enabled("/bin/true", true).unwrap(), None);
        let err = read_bridge_dns_enabled("/bin/true", false)
            .expect_err("empty inspect output must fail loud outside fixtures");
        assert!(err.contains("cannot parse DNSEnabled"), "{err}");
        // /bin/false exits nonzero.
        assert_eq!(read_bridge_dns_enabled("/bin/false", true).unwrap(), None);
        let err = read_bridge_dns_enabled("/bin/false", false)
            .expect_err("failed inspect must fail loud outside fixtures");
        assert!(err.contains("refusing bridge app startup"), "{err}");
        // A missing binary fails to spawn: loud outside fixtures.
        let missing = "/nonexistent-dxp4800-podman-binary";
        assert_eq!(read_bridge_dns_enabled(missing, true).unwrap(), None);
        let err = read_bridge_dns_enabled(missing, false)
            .expect_err("spawn failure must fail loud outside fixtures");
        assert!(err.contains("cannot inspect"), "{err}");
    }

    /// Freshness-modeling systemctl stub: `daemon-reload` arms freshness,
    /// `show -p ExecStart` answers from the armed state plus the live
    /// `.network` file (stale until a reload after the new definition
    /// lands), and `restart` recreates the network with DNSEnabled
    /// following the LOADED unit, never the `rm` alone.
    fn freshness_systemctl(
        root: &std::path::Path,
        name: &str,
        sys_log: &std::path::Path,
        live_net: &std::path::Path,
        dns_flag: &std::path::Path,
        reload_flag: &std::path::Path,
    ) -> String {
        stub_bin(
            root,
            name,
            &format!(
                "echo \"systemctl $*\" >> \"{log}\"\nif [[ \"$1\" == daemon-reload ]]; then touch \"{rel}\"; exit 0; fi\nif [[ \"$1\" == show ]]; then if [[ -f \"{rel}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=--disable-dns argv[]=dxp4800-net }}\"; else echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=dxp4800-net }}\"; fi; exit 0; fi\nif [[ \"$2\" == dxp4800-net-network.service ]]; then if [[ -f \"{rel}\" && -f \"{live}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo false > \"{dns}\"; else echo true > \"{dns}\"; fi; fi\nexit 0",
                log = sys_log.display(),
                rel = reload_flag.display(),
                live = live_net.display(),
                dns = dns_flag.display(),
            ),
        )
    }

    #[test]
    fn bridge_dns_migration_recreates_and_records_receipt() {
        let root = net_root("migrate");
        let flag = root.join("dns-flag");
        std::fs::write(&flag, "true").unwrap();
        let podman = stub_bin(
            &root,
            "podman",
            &format!(
                "if [[ \"$1\" == network && \"$2\" == inspect ]]; then cat \"{f}\"; exit 0; fi\nif [[ \"$1\" == network && \"$2\" == rm ]]; then exit 0; fi\nexit 0",
                f = flag.display(),
            ),
        );
        let sys_log = root.join("sys.log");
        // Stale on-disk link (pre-DisableDNS .network) models the
        // alpha.16.7 field state: the loaded unit is stale until the
        // migration places the new definition and reloads.
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let live_net = containers.join("dxp4800-net.network");
        std::fs::write(
            &live_net,
            "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let reload_flag = root.join("reloaded");
        let systemctl =
            freshness_systemctl(&root, "systemctl", &sys_log, &live_net, &flag, &reload_flag);
        let new_net = root.join("new-net.network");
        std::fs::write(
            &new_net,
            "[Network]\nDriver=bridge\nDisableDNS=true\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let mut receipt = serde_json::Map::new();
        let old_units = vec!["dxp4800-app-dnsapp-aaaa1111.service".to_string()];
        migrate_bridge_network_for_dns(
            &podman,
            &systemctl,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt,
        )
        .expect("migration must succeed");
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("migration must be recorded in the receipt");
        // A4: the success shape is unchanged (no attempted/ok/stage keys).
        assert!(
            mig.get("attempted").is_none() && mig.get("ok").is_none() && mig.get("stage").is_none(),
            "success shape must stay unchanged: {mig}"
        );
        assert_eq!(
            mig.pointer("/from_dns_enabled"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            mig.pointer("/to_dns_enabled"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            mig.pointer("/stopped_units"),
            Some(&serde_json::json!(["dxp4800-app-dnsapp-aaaa1111.service"]))
        );
        let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
        assert!(
            sys_calls.contains("stop dxp4800-app-dnsapp-aaaa1111.service"),
            "{sys_calls}"
        );
        assert!(
            sys_calls.contains("restart dxp4800-net-network.service"),
            "{sys_calls}"
        );
        // No restart of the old app: the new generation starts it.
        assert!(
            !sys_calls.contains("start dxp4800-app-dnsapp-"),
            "{sys_calls}"
        );
        assert_eq!(std::fs::read_to_string(&flag).unwrap().trim(), "false");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_dns_migration_failure_restores_old_serving() {
        let root = net_root("migrate-fail");
        // Removal fails: the old units must be started again and the
        // network left intact (never a removed network with dead apps).
        let podman = stub_bin(
            &root,
            "podman",
            "if [[ \"$1\" == network && \"$2\" == rm ]]; then echo rm-boom >&2; exit 1; fi\nexit 0",
        );
        let sys_log = root.join("sys.log");
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let live_net = containers.join("dxp4800-net.network");
        let dns_flag = root.join("dns-flag");
        std::fs::write(&dns_flag, "true").unwrap();
        let reload_flag = root.join("reloaded");
        let systemctl = freshness_systemctl(
            &root,
            "systemctl",
            &sys_log,
            &live_net,
            &dns_flag,
            &reload_flag,
        );
        let new_net = root.join("new-net.network");
        std::fs::write(
            &new_net,
            "[Network]\nDriver=bridge\nDisableDNS=true\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let mut receipt = serde_json::Map::new();
        let old_units = vec!["dxp4800-app-dnsapp-aaaa1111.service".to_string()];
        let err = migrate_bridge_network_for_dns(
            &podman,
            &systemctl,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt,
        )
        .expect_err("failed removal must degrade loud");
        assert!(
            err.contains("podman network rm") && err.contains("serving restored"),
            "{err}"
        );
        // A4: the failed attempt is recorded with its stage and reason
        // (told apart from "no migration attempted").
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("failed rm attempt must be recorded in the receipt");
        assert_eq!(mig.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig.pointer("/stage"),
            Some(&serde_json::Value::String("remove-network".to_string()))
        );
        assert!(
            mig.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("podman network rm")),
            "attempt record must carry the failure reason: {mig}"
        );
        let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
        assert!(
            sys_calls.contains("stop dxp4800-app-dnsapp-aaaa1111.service"),
            "{sys_calls}"
        );
        assert!(
            sys_calls.contains("start dxp4800-app-dnsapp-aaaa1111.service"),
            "{sys_calls}"
        );
        // A stop failure aborts before touching the network.
        let sys_log2 = root.join("sys2.log");
        let systemctl_fail = stub_bin(
            &root,
            "systemctl-fail",
            &format!(
                "echo \"systemctl $*\" >> \"{l}\"\nif [[ \"$1\" == daemon-reload ]]; then exit 0; fi\nif [[ \"$1\" == show ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=--disable-dns }}\"; exit 0; fi\nif [[ \"$2\" == dxp4800-app-dnsapp-aaaa1111.service ]]; then exit 1; fi\nexit 0",
                l = sys_log2.display()
            ),
        );
        let pod_log = root.join("pod.log");
        let podman_log = stub_bin(
            &root,
            "podman-log",
            &format!(
                "echo \"podman $*\" >> \"{l}\"\nexit 0",
                l = pod_log.display()
            ),
        );
        let mut receipt2 = serde_json::Map::new();
        let err = migrate_bridge_network_for_dns(
            &podman_log,
            &systemctl_fail,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt2,
        )
        .expect_err("failed stop must abort migration");
        assert!(err.contains("cannot stop old"), "{err}");
        // A4: the failed stop is recorded with its stage and reason.
        let mig2 = receipt2
            .get("bridge_dns_migration")
            .expect("failed stop attempt must be recorded in the receipt");
        assert_eq!(mig2.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig2.pointer("/stage"),
            Some(&serde_json::Value::String("stop-old".to_string()))
        );
        assert!(
            mig2.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("cannot stop old")),
            "attempt record must carry the failure reason: {mig2}"
        );
        assert!(
            !std::fs::read_to_string(&pod_log)
                .unwrap_or_default()
                .contains("network rm"),
            "no removal after a stop failure"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_dns_migration_stale_unit_fails_before_any_removal() {
        // Alpha.16.8 negative cell: the loaded generated service stays
        // stale (no --disable-dns after reload) — the migration must fail
        // loud BEFORE stopping old units or removing the network, leaving
        // the old network and the old serving intact.
        let root = net_root("migrate-stale");
        let flag = root.join("dns-flag");
        std::fs::write(&flag, "true").unwrap();
        let podman = stub_bin(
            &root,
            "podman",
            &format!(
                "echo \"podman $*\" >> \"{l}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then cat \"{f}\"; exit 0; fi\nexit 0",
                l = root.join("pod.log").display(),
                f = flag.display(),
            ),
        );
        let sys_log = root.join("sys.log");
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let live_net = containers.join("dxp4800-net.network");
        let stale = "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n";
        std::fs::write(&live_net, stale).unwrap();
        // Reload succeeds, but the manager keeps serving the stale unit:
        // show never carries --disable-dns.
        let systemctl = stub_bin(
            &root,
            "systemctl",
            &format!(
                "echo \"systemctl $*\" >> \"{l}\"\nif [[ \"$1\" == show ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=dxp4800-net }}\"; exit 0; fi\nexit 0",
                l = sys_log.display()
            ),
        );
        let new_net = root.join("new-net.network");
        std::fs::write(
            &new_net,
            "[Network]\nDriver=bridge\nDisableDNS=true\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let mut receipt = serde_json::Map::new();
        let old_units = vec!["dxp4800-app-dnsapp-aaaa1111.service".to_string()];
        let err = migrate_bridge_network_for_dns(
            &podman,
            &systemctl,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt,
        )
        .expect_err("stale loaded unit must fail loud before any removal");
        assert!(
            err.contains("lacks --disable-dns"),
            "stale ExecStart must be named: {err}"
        );
        // A4: the PR #62 freshness-gate refusal is a recorded attempt,
        // not an absent key.
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("freshness-gate refusal must be recorded in the receipt");
        assert_eq!(mig.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig.pointer("/stage"),
            Some(&serde_json::Value::String("freshness-gate".to_string()))
        );
        assert!(
            mig.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("lacks --disable-dns")),
            "attempt record must carry the failure reason: {mig}"
        );
        let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
        assert!(
            !sys_calls.contains("stop dxp4800-app-dnsapp-aaaa1111.service"),
            "old serving must never stop on a stale unit: {sys_calls}"
        );
        let pod_calls = std::fs::read_to_string(root.join("pod.log")).unwrap_or_default();
        assert!(
            !pod_calls.contains("network rm"),
            "live network must never be removed on a stale unit: {pod_calls}"
        );
        // The failed refresh restores the previous on-disk definition.
        assert_eq!(std::fs::read_to_string(&live_net).unwrap(), stale);
        assert_eq!(std::fs::read_to_string(&flag).unwrap().trim(), "true");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bridge_dns_migration_records_untested_failure_stages() {
        // NAS-44 residue: the A4 receipt cells covered remove-network,
        // stop-old and freshness-gate, but no-definition, recreate-network
        // and verify-readback had recording code with no failing test.
        // This cell pins all three: each must degrade loud with its stage
        // and reason in the receipt (told apart from "no migration
        // attempted") and restore old serving where a stop already ran.
        let old_units = vec!["dxp4800-app-dnsapp-aaaa1111.service".to_string()];

        // no-definition: the new generation carries no .network unit.
        // Nothing is spawned or stopped; the attempt is still recorded.
        let root = net_root("migrate-nodef");
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let mut receipt = serde_json::Map::new();
        let err = migrate_bridge_network_for_dns(
            "/nonexistent-podman",
            "/nonexistent-systemctl",
            &old_units,
            None,
            &containers,
            &mut receipt,
        )
        .expect_err("missing new definition must refuse migration");
        assert!(
            err.contains("no-definition") || err.contains("no dxp4800-net.network"),
            "{err}"
        );
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("no-definition refusal must be recorded in the receipt");
        assert_eq!(mig.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig.pointer("/stage"),
            Some(&serde_json::Value::String("no-definition".to_string()))
        );
        assert!(
            mig.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "attempt record must carry the failure reason: {mig}"
        );
        let _ = std::fs::remove_dir_all(&root);

        // recreate-network: removal succeeds but the service restart fails.
        // The stopped old units must be started again (old serving kept).
        let root = net_root("migrate-recreate");
        let podman = stub_bin(
            &root,
            "podman",
            "if [[ \"$1\" == network && \"$2\" == rm ]]; then exit 0; fi\nexit 0",
        );
        let sys_log = root.join("sys.log");
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let live_net = containers.join("dxp4800-net.network");
        std::fs::write(
            &live_net,
            "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let reload_flag = root.join("reloaded");
        let dns_flag = root.join("dns-flag");
        std::fs::write(&dns_flag, "true").unwrap();
        let sys_armed = freshness_systemctl(
            &root,
            "systemctl-armed",
            &sys_log,
            &live_net,
            &dns_flag,
            &reload_flag,
        );
        // The armed stub always succeeds: wrap it so only the network
        // service restart fails (the recreate under test).
        let systemctl = stub_bin(
            &root,
            "systemctl",
            &format!(
                "echo \"systemctl $*\" >> \"{log}\"\nif [[ \"$1\" == restart && \"$2\" == dxp4800-net-network.service ]]; then echo recreate-boom >&2; exit 1; fi\nexec \"{armed}\" \"$@\"",
                log = sys_log.display(),
                armed = sys_armed,
            ),
        );
        let new_net = root.join("new-net.network");
        std::fs::write(
            &new_net,
            "[Network]\nDriver=bridge\nDisableDNS=true\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let mut receipt = serde_json::Map::new();
        let err = migrate_bridge_network_for_dns(
            &podman,
            &systemctl,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt,
        )
        .expect_err("failed recreate must degrade loud");
        assert!(
            err.contains("restart failed") && err.contains("serving restored"),
            "{err}"
        );
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("failed recreate must be recorded in the receipt");
        assert_eq!(mig.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig.pointer("/stage"),
            Some(&serde_json::Value::String("recreate-network".to_string()))
        );
        assert!(
            mig.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("restart failed")),
            "attempt record must carry the failure reason: {mig}"
        );
        assert_eq!(
            mig.pointer("/stopped_units"),
            Some(&serde_json::json!(["dxp4800-app-dnsapp-aaaa1111.service"])),
            "recreate ran after the stop, so the stopped set must be recorded: {mig}"
        );
        let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
        assert!(
            sys_calls.contains("start dxp4800-app-dnsapp-aaaa1111.service"),
            "old serving must be restored after a failed recreate: {sys_calls}"
        );
        let _ = std::fs::remove_dir_all(&root);

        // verify-readback: recreate succeeds but the network still reads
        // back dns_enabled. Old serving must be restored, never left
        // stopped beside an unverified network.
        let root = net_root("migrate-verify");
        // The inspect answer stays `true` even after the recreate flips the
        // stub flag file: that is exactly the unverified-network shape.
        let podman = stub_bin(
            &root,
            "podman",
            "if [[ \"$1\" == network && \"$2\" == inspect ]]; then echo \"true\"; exit 0; fi\nif [[ \"$1\" == network && \"$2\" == rm ]]; then exit 0; fi\nexit 0",
        );
        let sys_log = root.join("sys.log");
        let containers = root.join("containers");
        std::fs::create_dir_all(&containers).unwrap();
        let live_net = containers.join("dxp4800-net.network");
        std::fs::write(
            &live_net,
            "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let reload_flag = root.join("reloaded");
        let dns_flag = root.join("dns-flag");
        std::fs::write(&dns_flag, "true").unwrap();
        let systemctl = freshness_systemctl(
            &root,
            "systemctl",
            &sys_log,
            &live_net,
            &dns_flag,
            &reload_flag,
        );
        let new_net = root.join("new-net.network");
        std::fs::write(
            &new_net,
            "[Network]\nDriver=bridge\nDisableDNS=true\nNetworkName=dxp4800-net\n",
        )
        .unwrap();
        let mut receipt = serde_json::Map::new();
        let err = migrate_bridge_network_for_dns(
            &podman,
            &systemctl,
            &old_units,
            Some(new_net.as_path()),
            &containers,
            &mut receipt,
        )
        .expect_err("unverified readback must degrade loud");
        assert!(
            err.contains("DNSEnabled") && err.contains("serving restored"),
            "{err}"
        );
        let mig = receipt
            .get("bridge_dns_migration")
            .expect("failed verify-readback must be recorded in the receipt");
        assert_eq!(mig.pointer("/ok"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            mig.pointer("/stage"),
            Some(&serde_json::Value::String("verify-readback".to_string()))
        );
        assert!(
            mig.pointer("/error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("DNSEnabled")),
            "attempt record must carry the failure reason: {mig}"
        );
        let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
        assert!(
            sys_calls.contains("start dxp4800-app-dnsapp-aaaa1111.service"),
            "old serving must be restored after an unverified readback: {sys_calls}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pre_start_volume_revalidation_rejects_post_generation_change() {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-lifecycle-vol-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let gen_root = root.join("gen-test");
        let qdir = gen_root.join("quadlets");
        std::fs::create_dir_all(&qdir).unwrap();
        let q = qdir.join("dxp4800-app-appx-abc.container");
        std::fs::write(&q, "Volume=/mnt/tank/share:/mnt/share:z\n").unwrap();
        assert!(
            revalidate_quadlet_volumes_before_start(
                Some(&gen_root),
                "appx",
                "dxp4800-app-appx-abc.service"
            )
            .is_ok()
        );
        // Simulate a generation-time valid path being replaced with an
        // out-of-roots path before start.
        std::fs::write(&q, "Volume=/etc:/mnt/etc\n").unwrap();
        let err = revalidate_quadlet_volumes_before_start(
            Some(&gen_root),
            "appx",
            "dxp4800-app-appx-abc.service",
        )
        .expect_err("invalid post-generation volume must be rejected before start");
        assert!(
            err.contains("volume revalidation failed before start"),
            "{err}"
        );
        // Missing unit quadlet is loud too (never silently skip validation).
        let err =
            revalidate_quadlet_volumes_before_start(Some(&gen_root), "appx", "missing.service")
                .expect_err("missing quadlet must fail validation");
        assert!(
            err.contains("unreadable for pre-start volume revalidation"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn tombstone_test_plan(name: &str) -> AppPlan {
        AppPlan {
            name: name.to_string(),
            contract: serde_json::json!({}),
            params: Default::default(),
            deps: vec![],
            required_datasets: vec![],
            service: true,
            instance_id: "testinst".to_string(),
            container: format!("c-{name}"),
            unit: format!("u-{name}.service"),
            drain: Default::default(),
        }
    }

    #[test]
    fn rollback_tombstone_skips_are_loud_not_silent() {
        // Thirteenth-review finding 6: the pre-restart peer tombstone
        // skips (no matching plan in the current config / no container
        // IP recorded) must be loud errors, never silent continues.
        // Drives the real rollback_switch with a plan-less restart and
        // an IP-less restart and reads the loud messages back out of
        // the error list. (Fail-before: the grep-only static check
        // passed without ever executing this path.)
        let dir =
            std::env::temp_dir().join(format!("dxp4800-tombstone-loud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut errors: Vec<String> = Vec::new();
        switch::rollback_switch(
            "true",
            "true",
            &dir,
            None,
            None,
            &[],
            false,
            false,
            None,
            &[
                StoppedOld {
                    name: "ghost".to_string(),
                    unit: "u-ghost.service".to_string(),
                    container: "c-ghost".to_string(),
                    container_ip: Some("10.89.9.1".to_string()),
                },
                StoppedOld {
                    name: "noip".to_string(),
                    unit: "u-noip.service".to_string(),
                    container: "c-noip".to_string(),
                    container_ip: None,
                },
            ],
            &["ghost".to_string(), "noip".to_string()],
            &[tombstone_test_plan("noip")],
            &serde_json::json!({"apps": []}),
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
            &mut errors,
        );
        let joined = errors.join("\n");
        assert!(
            joined.contains(
                "rollback pre-restart peer tombstone skipped for app ghost: no matching plan"
            ),
            "plan-less tombstone skip must be loud: {joined}"
        );
        assert!(
            joined.contains(
                "rollback pre-restart peer tombstone skipped for app noip: no container IP recorded"
            ),
            "IP-less tombstone skip must be loud: {joined}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
