//! Alpha.16 converge-owned application lifecycle:
//! full mount-source readback (never path existence), dependency/ready
//! probes, host-path ownership check, and strict success accounting.

use crate::app_contract::ContractStore;
use crate::entry::{DrainPolicy, EntrySpec};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

pub(crate) fn resolve_plans(data: &Value) -> Vec<AppPlan> {
    let store = ContractStore::default();
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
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
        let instance_id = crate::entry::instance_id(app, &contract.decl);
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
    out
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

fn probe_timeout() -> Duration {
    if allow_env()
        && let Ok(s) = std::env::var("DXP4800_PROBE_TIMEOUT_SECS")
        && let Ok(v) = s.parse::<u64>()
    {
        return Duration::from_secs(v.max(1));
    }
    Duration::from_secs(120)
}

fn probe_once(
    podman: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<(), String> {
    let container = plan.container.clone();
    let template = plan
        .contract
        .pointer("/entry/probe/command")
        .or_else(|| plan.contract.pointer("/probe/command"))
        .and_then(Value::as_str);
    let script = if let Some(t) = template {
        let mut s = t
            .replace("{host}", target)
            .replace("{port}", &port.to_string());
        for (k, v) in &plan.params {
            s = s.replace(&format!("{{{k}}}"), &crate::generate::py_scalar_str(v));
        }
        s
    } else {
        match probe_kind {
            "tcp" | "" => format!("timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'"),
            other => return Err(format!("unknown probe kind {other:?}")),
        }
    };
    let out = std::process::Command::new(podman)
        .args(["exec", &container, "sh", "-c", &script])
        .output()
        .map_err(|e| format!("probe exec failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(200)
            .collect::<String>();
        Err(format!("ready probe {probe_kind} failed: {detail}"))
    }
}

fn probe_app(
    podman: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    kind: &str,
) -> Result<(), String> {
    if allow_env()
        && let Ok(stub) = std::env::var("DXP4800_PROBE_STUB")
    {
        if stub == "ok" {
            return Ok(());
        }
        if let Some(app) = stub.strip_prefix("fail:") {
            if app == plan.name {
                return Err(format!("probe stub failed for {}", plan.name));
            }
            return Ok(());
        }
    }
    let deadline = Instant::now() + probe_timeout();
    let mut last;
    loop {
        match probe_once(podman, plan, target, port, kind) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "app {} ready probe did not pass within {}s: {last}",
                plan.name,
                probe_timeout().as_secs()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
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
    let lan = crate::entry::lan_ips(data);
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
struct OldUnit {
    unit: String,
    _container: String,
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
        _container: container,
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

fn new_entry_specs(new_gen: &Path) -> Vec<EntrySpec> {
    let Ok(text) = std::fs::read_to_string(new_gen.join("entry/plan.json")) else {
        return Vec::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    let mut specs: Vec<EntrySpec> = map
        .into_values()
        .filter_map(|v| serde_json::from_value::<EntrySpec>(v).ok())
        .collect();
    specs.sort_by(|a, b| a.app.cmp(&b.app));
    specs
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

fn ss_bin() -> String {
    if allow_env()
        && let Ok(v) = std::env::var("DXP4800_SS_BIN")
        && !v.is_empty()
    {
        return v;
    }
    "ss".to_string()
}

fn drain_connections(old_ip: &str) -> Result<bool, String> {
    let out = std::process::Command::new(ss_bin())
        .args(["-Htn", "state", "established"])
        .output()
        .map_err(|e| format!("drain probe cannot run {}: {e}", ss_bin()))?;
    if !out.status.success() {
        return Err(format!(
            "drain probe {} exited {}: {}",
            ss_bin(),
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string()),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // A connection line mentioning the old container address means an old
    // generation session has not drained yet.
    let text = String::from_utf8_lossy(&out.stdout);
    if !old_ip.is_empty() && text.lines().any(|l| l.contains(old_ip)) {
        return Ok(true);
    }
    // conntrack's original/translated tuple may be available even when
    // ss only shows the stable VIP/local address; inspect it when present.
    if !old_ip.is_empty()
        && let Ok(ct) = std::fs::read_to_string("/proc/net/nf_conntrack")
    {
        for line in ct.lines() {
            if line.contains(old_ip) {
                let dst = line
                    .split_whitespace()
                    .any(|f| f.starts_with("dst=") && f.ends_with(old_ip));
                if dst {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn drain_wait(old_ip: &str, grace_secs: u64) -> Result<bool, String> {
    let deadline = Instant::now() + Duration::from_secs(grace_secs);
    loop {
        if !drain_connections(old_ip)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn set_current_link(system_persist: &Path, target: Option<&Path>) -> Result<(), String> {
    let link = system_persist.join("current");
    let tmp = system_persist.join(format!(".current-rollback-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    match target {
        Some(target_gen) => {
            let name = target_gen.file_name().ok_or_else(|| {
                format!("old generation {} has no basename", target_gen.display())
            })?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(name, &tmp)
                .map_err(|e| format!("cannot create rollback current symlink: {e}"))?;
            #[cfg(not(unix))]
            std::fs::write(&tmp, name.to_string_lossy().as_bytes())
                .map_err(|e| format!("cannot create rollback current symlink: {e}"))?;
            std::fs::rename(&tmp, &link)
                .map_err(|e| format!("cannot restore current symlink: {e}"))?;
        }
        None => {
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_file(system_persist.join("last-good"));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stop_units(systemctl: &str, units: &[(String, String)], errors: &mut Vec<String>) {
    for (name, unit) in units {
        match std::process::Command::new(systemctl)
            .args(["stop", unit])
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>();
                errors.push(format!(
                    "app {name}: rollback stop of {unit} failed ({detail})"
                ));
            }
            Err(e) => errors.push(format!(
                "app {name}: rollback stop of {unit} failed to spawn ({e})"
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rollback_switch(
    systemctl: &str,
    system_persist: &Path,
    old_gen: Option<&Path>,
    started: &[(String, String)],
    apply_entry: bool,
    old_nft: Option<&Path>,
    probe_table_applied: bool,
    errors: &mut Vec<String>,
) {
    if apply_entry {
        if probe_table_applied && let Err(e) = crate::entry::delete_nft_table("dxp4800_entry_probe")
        {
            errors.push(format!("rollback delete probe nft table failed: {e}"));
        }
        let restored = if let Some(old) = old_nft {
            crate::entry::apply_nft_file(old)
        } else {
            crate::entry::clear_nft_table()
        };
        if let Err(e) = restored {
            errors.push(format!("rollback restore old DNAT failed: {e}"));
        }
        // Best-effort cleanup of candidate quadlet symlinks staged for the
        // rolled-back units (production generator prunes them on reload too).
        for (_, unit) in started {
            if let Some(stem) = unit.strip_suffix(".service") {
                let p = PathBuf::from("/run/containers/systemd").join(format!("{stem}.container"));
                if p.symlink_metadata().is_ok() {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
    }
    stop_units(systemctl, started, errors);
    if let Err(e) = set_current_link(system_persist, old_gen) {
        errors.push(e);
    }
}

/// Write the shared live-peer list for a CTDB app before/after a
/// blue/green switch. Both generations mount the same state host path, so
/// the old generation's peer watcher reloadnodes and the new generation's
/// startup see the exact two-generation node set. After the old unit stops
/// the list is pruned back to the surviving generation.
fn write_ctdb_peers_file(plan: &AppPlan, ips: &[String]) -> Result<(), String> {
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
    let mut list: Vec<String> = ips
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect();
    list.sort();
    list.dedup();
    let body = if list.is_empty() {
        String::new()
    } else {
        format!("{}\n", list.join("\n"))
    };
    let target = dir.join("peers");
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

fn restore_ctdb_old_peers(plans: &[AppPlan], old_units: &BTreeMap<String, OldUnit>) {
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
        let _ = write_ctdb_peers_file(plan, &peers);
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
    _changed: &[String],
    want_enabled: &[String],
    receipt: &mut serde_json::Map<String, Value>,
    old_gen: Option<&Path>,
    new_gen: &Path,
    apply_entry: bool,
) -> Vec<String> {
    let plans = resolve_plans(data);
    let (blocked, mut errors) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    let by_name: BTreeMap<&str, &AppPlan> = plans.iter().map(|p| (p.name.as_str(), p)).collect();
    let unresolved: BTreeSet<String> = want_enabled
        .iter()
        .filter(|n| !by_name.contains_key(n.as_str()))
        .cloned()
        .collect();
    let order = match startup_order_with_unresolved(&plans, &unresolved) {
        Ok(o) => o,
        Err(e) => {
            errors.push(e);
            return errors;
        }
    };
    let old_units = old_app_units(old_gen, &plans);
    let mut failed: BTreeSet<String> = unresolved.clone();
    for (name, reasons) in &blocked {
        for r in reasons {
            eprintln!("site-converge: error: {r}");
            errors.push(r.clone());
        }
        failed.insert(name.clone());
    }
    let stop_blocked = |name: &str,
                        reason: &str,
                        errors: &mut Vec<String>,
                        receipt: &mut serde_json::Map<String, Value>| {
        let Some(plan) = by_name.get(name) else {
            return;
        };
        let unit = plan.unit.clone();
        let active = std::process::Command::new(systemctl)
            .args(["is-active", "--quiet", &unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !active {
            // Also inspect the old generation's unit name if the new config
            // is blocked before switch.
            if let Some(old) = old_units.get(name) {
                let old_active = std::process::Command::new(systemctl)
                    .args(["is-active", "--quiet", &old.unit])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if old_active {
                    let _ = std::process::Command::new(systemctl)
                        .args(["stop", &old.unit])
                        .output();
                }
            }
            return;
        }
        match std::process::Command::new(systemctl)
            .args(["stop", &unit])
            .output()
        {
            Ok(o) if o.status.success() => {
                let text = format!(
                    "lifecycle: stopped active blocked app {name} ({reason}); it must not keep serving unverified state"
                );
                note_receipt(receipt, &text);
                eprintln!("site-converge: {text}");
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(200)
                    .collect::<String>();
                let msg = format!(
                    "app {name}: active blocked service could not be stopped ({detail}); refusing to leave it running"
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
            }
            Err(e) => {
                let msg = format!(
                    "app {name}: active blocked service stop failed to spawn ({e}); refusing to leave it running"
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
            }
        }
    };
    for name in want_enabled {
        if blocked.contains_key(name) {
            stop_blocked(
                name,
                "mount/host-path/held-dataset verification failed",
                &mut errors,
                receipt,
            );
        }
    }

    let new_specs = new_entry_specs(new_gen);
    let spec_map: BTreeMap<String, EntrySpec> = new_specs
        .iter()
        .map(|s| (s.app.clone(), s.clone()))
        .collect();
    let old_nft_path: Option<PathBuf> = old_gen
        .map(|g| g.join("nftables/dxp4800-entry.nft"))
        .filter(|p| p.is_file());
    let mut probe_table_applied = false;
    let mut production_committed = false;
    let mut started: Vec<(String, String)> = Vec::new();
    let mut switched_old: Vec<(String, String, String, Option<String>)> = Vec::new();
    let mut switched_names: Vec<String> = Vec::new();

    // Start each service's new-generation unit while the old unit (when
    // its instance id differs) remains running in parallel.
    for name in &order {
        let Some(plan) = by_name.get(name.as_str()) else {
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
            if plan.service {
                stop_blocked(
                    name,
                    &format!("dependency {dep} failed"),
                    &mut errors,
                    receipt,
                );
            }
            continue;
        }
        if blocked.contains_key(name) || !plan.service {
            if blocked.contains_key(name) {
                failed.insert(name.clone());
            }
            continue;
        }
        let old = old_units.get(name);
        let old_same = old
            .map(|o| o.instance_id == plan.instance_id)
            .unwrap_or(false);
        let active = std::process::Command::new(systemctl)
            .args(["is-active", "--quiet", &plan.unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if old_same && active {
            continue;
        }
        // CTDB blue/green: publish the live two-generation node list to
        // the shared state volume BEFORE starting the new ctdbd, so the
        // new daemon binds both peers and the old generation's watcher
        // reloadnodes learns the new peer without a restart.
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("ctdb")
        {
            let mut peers: Vec<String> = Vec::new();
            if let Some(spec) = spec_map.get(name) {
                peers.push(spec.container_ip.clone());
            }
            if let Some(old) = old
                && let Some(ip) = old.container_ip.clone()
            {
                peers.push(ip);
            }
            if let Err(e) = write_ctdb_peers_file(plan, &peers) {
                eprintln!("site-converge: error: {e}");
                errors.push(e);
                failed.insert(name.clone());
                rollback_switch(
                    systemctl,
                    system_persist,
                    old_gen,
                    &started,
                    apply_entry,
                    old_nft_path.as_deref(),
                    probe_table_applied,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        }
        // Start (or restart-once) the new unit. For a changed instance the
        // old unit is still running under its own name; for the first
        // deploy there is no old unit.
        let out = std::process::Command::new(systemctl)
            .args(["start", &plan.unit])
            .output();
        let ok = out.as_ref().map(|o| o.status.success()).unwrap_or(false);
        if !ok {
            let detail = out
                .map(|o| {
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect::<String>()
                })
                .unwrap_or_else(|e| e.to_string());
            let msg = format!("app {name}: start failed: {detail}");
            eprintln!("site-converge: error: {msg}");
            errors.push(msg);
            failed.insert(name.clone());
            // Roll back any candidates started so far; old remains serving.
            rollback_switch(
                systemctl,
                system_persist,
                old_gen,
                &started,
                apply_entry,
                old_nft_path.as_deref(),
                probe_table_applied,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            return errors;
        }
        started.push((name.clone(), plan.unit.clone()));
        if let Some(old) = old {
            let old_active = std::process::Command::new(systemctl)
                .args(["is-active", "--quiet", &old.unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if old_active && !old_same {
                let old_ip = old.container_ip.clone().or_else(|| {
                    old_gen.and_then(|g| {
                        std::fs::read_to_string(g.join("entry/plan.json"))
                            .ok()
                            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                            .and_then(|v| {
                                v.get(name)
                                    .and_then(|s| s.get("container_ip"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                            })
                    })
                });
                switched_old.push((name.clone(), plan.unit.clone(), old.unit.clone(), old_ip));
                switched_names.push(name.clone());
            }
        }
    }

    // Apply a probe-only DNAT table that shadows production (-150 before
    // -100) so the real entry probes reach the new generation while LAN
    // production traffic stays on the old table until probes pass.
    if apply_entry && !new_specs.is_empty() {
        let bridge_ifname = match read_bridge_ifname(podman) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e);
                rollback_switch(
                    systemctl,
                    system_persist,
                    old_gen,
                    &started,
                    apply_entry,
                    old_nft_path.as_deref(),
                    false,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        };
        let lan = crate::entry::lan_ips(data);
        match crate::entry::render_nft_table(
            &new_specs,
            &lan,
            &bridge_ifname,
            "dxp4800_entry_probe",
            -150,
        ) {
            Ok(text) => {
                let probe_file = state_dir.join("entry-probe.nft");
                if let Err(e) = std::fs::write(&probe_file, text) {
                    errors.push(format!("entry probe nft write failed: {e}"));
                    rollback_switch(
                        systemctl,
                        system_persist,
                        old_gen,
                        &started,
                        apply_entry,
                        old_nft_path.as_deref(),
                        false,
                        &mut errors,
                    );
                    restore_ctdb_old_peers(&plans, &old_units);
                    return errors;
                }
                if let Err(e) = crate::entry::apply_nft_file(&probe_file) {
                    errors.push(e);
                    rollback_switch(
                        systemctl,
                        system_persist,
                        old_gen,
                        &started,
                        apply_entry,
                        old_nft_path.as_deref(),
                        false,
                        &mut errors,
                    );
                    restore_ctdb_old_peers(&plans, &old_units);
                    return errors;
                }
                probe_table_applied = true;
                note_receipt(
                    receipt,
                    &format!(
                        "entry probe DNAT shadow table applied with live bridge interface {bridge_ifname:?}"
                    ),
                );
            }
            Err(e) => {
                errors.push(e);
                rollback_switch(
                    systemctl,
                    system_persist,
                    old_gen,
                    &started,
                    apply_entry,
                    old_nft_path.as_deref(),
                    false,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        }
    }

    // Probe every healthy service through the entry after candidates are
    // up. Probes are real entry probes (lan/VIP target) and a failure rolls
    // back DNAT + stops the new generation while old keeps serving.
    let mut probe_failed = false;
    for name in &order {
        let Some(plan) = by_name.get(name.as_str()) else {
            continue;
        };
        if !want_enabled.iter().any(|n| n == name)
            || failed.contains(name)
            || blocked.contains_key(name)
            || !plan.service
        {
            continue;
        }
        let (kind, port, host_param) = probe_spec(&plan.contract);
        if !kind.is_empty() {
            let target = entry_probe_target(data, plan, host_param.as_deref());
            if let Err(e) = probe_app(podman, plan, &target, port, &kind) {
                eprintln!("site-converge: error: app {name}: {e}");
                errors.push(format!("app {name}: {e}"));
                failed.insert(name.clone());
                probe_failed = true;
            }
        } else {
            // No declared probe: still prove the started service stayed
            // alive; immediate death is a convergence failure.
            std::thread::sleep(Duration::from_millis(100));
            let alive = std::process::Command::new(systemctl)
                .args(["is-active", "--quiet", &plan.unit])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                let msg = format!(
                    "app {name}: service has no declared probe and {} is not active after start (immediate death; converge failed)",
                    plan.unit
                );
                eprintln!("site-converge: error: {msg}");
                errors.push(msg);
                failed.insert(name.clone());
                probe_failed = true;
            }
        }
    }
    if probe_failed {
        rollback_switch(
            systemctl,
            system_persist,
            old_gen,
            &started,
            apply_entry,
            old_nft_path.as_deref(),
            probe_table_applied,
            &mut errors,
        );
        restore_ctdb_old_peers(&plans, &old_units);
        errors
            .push("entry probe failed; old generation kept and new generation stopped".to_string());
        return errors;
    }

    // Probes passed: commit production DNAT (if this generation has entry
    // rules), then remove the probe shadow table.
    if apply_entry {
        let new_nft = new_gen.join("nftables/dxp4800-entry.nft");
        let commit_res = if new_nft.is_file() {
            crate::entry::apply_nft_file(&new_nft)
        } else {
            crate::entry::clear_nft_table()
        };
        if let Err(e) = commit_res {
            errors.push(format!("entry DNAT commit failed: {e}"));
            rollback_switch(
                systemctl,
                system_persist,
                old_gen,
                &started,
                apply_entry,
                old_nft_path.as_deref(),
                probe_table_applied,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            return errors;
        }
        production_committed = true;
        if probe_table_applied && let Err(e) = crate::entry::delete_nft_table("dxp4800_entry_probe")
        {
            errors.push(format!("entry probe table cleanup failed: {e}"));
            rollback_switch(
                systemctl,
                system_persist,
                old_gen,
                &started,
                apply_entry,
                old_nft_path.as_deref(),
                false,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            return errors;
        }
        note_receipt(
            receipt,
            "entry DNAT production table committed after successful entry probes",
        );
    }

    // Drain old-generation sessions per contract policy, then stop old.
    for (name, new_unit, old_unit, old_ip) in &switched_old {
        let Some(plan) = by_name.get(name.as_str()) else {
            continue;
        };
        let old_ip = old_ip.as_deref().unwrap_or("");
        let drained = match drain_wait(old_ip, plan.drain.grace_secs) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("app {name}: {e}"));
                rollback_switch(
                    systemctl,
                    system_persist,
                    old_gen,
                    &started,
                    apply_entry,
                    old_nft_path.as_deref(),
                    false,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        };
        if !drained {
            if plan.drain.overrun == "force" {
                if let Err(e) = std::process::Command::new(systemctl)
                    .args(["stop", old_unit])
                    .output()
                {
                    errors.push(format!("app {name}: force drain stop old failed: {e}"));
                    rollback_switch(
                        systemctl,
                        system_persist,
                        old_gen,
                        &started,
                        apply_entry,
                        old_nft_path.as_deref(),
                        false,
                        &mut errors,
                    );
                    restore_ctdb_old_peers(&plans, &old_units);
                    return errors;
                }
                let msg = format!(
                    "app {name}: drain grace {}s exceeded; force policy explicitly stopped old session (session cut loud)",
                    plan.drain.grace_secs
                );
                eprintln!("site-converge: {msg}");
                note_receipt(receipt, &msg);
            } else {
                errors.push(format!(
                    "app {name}: drain grace {}s exceeded with overrun=abort; rolling DNAT back to old and stopping new generation",
                    plan.drain.grace_secs
                ));
                rollback_switch(
                    systemctl,
                    system_persist,
                    old_gen,
                    &started,
                    apply_entry,
                    old_nft_path.as_deref(),
                    false,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        } else if let Err(e) = std::process::Command::new(systemctl)
            .args(["stop", old_unit])
            .output()
        {
            errors.push(format!("app {name}: old generation stop failed: {e}"));
            rollback_switch(
                systemctl,
                system_persist,
                old_gen,
                &started,
                apply_entry,
                old_nft_path.as_deref(),
                false,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            return errors;
        }
        let _ = new_unit;
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("ctdb")
        {
            let mut peers: Vec<String> = Vec::new();
            if let Some(spec) = spec_map.get(name) {
                peers.push(spec.container_ip.clone());
            }
            if let Err(e) = write_ctdb_peers_file(plan, &peers) {
                errors.push(e);
            }
        }
        note_receipt(
            receipt,
            &format!("lifecycle: app {name} switched after drain (old unit stopped)"),
        );
    }
    if !production_committed && !switched_names.is_empty() {
        note_receipt(
            receipt,
            &format!("lifecycle: switched generation for apps {switched_names:?}"),
        );
    }
    for name in order {
        let Some(plan) = by_name.get(name.as_str()) else {
            continue;
        };
        if want_enabled.iter().any(|n| n == &name) && !failed.contains(&name) && plan.service {
            note_receipt(
                receipt,
                &format!("lifecycle: app {name} started and probed"),
            );
        }
    }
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
    let plans = resolve_plans(data);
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

fn probe_spec(contract: &Value) -> (String, u64, Option<String>) {
    let probe = contract
        .pointer("/entry/probe")
        .or_else(|| contract.pointer("/probe"));
    let kind = probe
        .and_then(|p| p.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let host_param = probe
        .and_then(|p| p.get("host_param"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let port = probe
        .and_then(|p| p.get("port"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (kind, port, host_param)
}
