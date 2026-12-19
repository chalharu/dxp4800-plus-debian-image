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

pub fn render_probe_script(
    contract: &Value,
    params: &BTreeMap<String, Value>,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<String, String> {
    let template = contract
        .pointer("/entry/probe/command")
        .or_else(|| contract.pointer("/probe/command"))
        .and_then(Value::as_str);
    if let Some(t) = template {
        // Substitute only real placeholders, never shell parameter forms
        // such as `${param}` (a naive replace would rewrite `$name.domain`).
        let mut out = String::with_capacity(t.len());
        let chars: Vec<char> = t.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '{'
                && (i == 0 || chars[i - 1] != '$')
                && let Some(rel) = chars[i + 1..].iter().position(|c| *c == '}')
            {
                let key: String = chars[i + 1..i + 1 + rel].iter().collect();
                let replacement = if key == "host" {
                    Some(target.to_string())
                } else if key == "port" {
                    Some(port.to_string())
                } else {
                    params.get(&key).map(crate::generate::py_scalar_str)
                };
                if let Some(r) = replacement {
                    out.push_str(&r);
                    i = i + rel + 2;
                    continue;
                }
            }
            out.push(chars[i]);
            i += 1;
        }
        Ok(out)
    } else {
        match probe_kind {
            "tcp" | "" => Ok(format!(
                "timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'"
            )),
            other => Err(format!("unknown probe kind {other:?}")),
        }
    }
}

fn probe_once_in(
    podman: &str,
    container: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    probe_kind: &str,
) -> Result<(), String> {
    let script = render_probe_script(&plan.contract, &plan.params, target, port, probe_kind)?;
    let out = std::process::Command::new(podman)
        .args(["exec", container, "sh", "-c", &script])
        .output()
        .map_err(|e| format!("probe exec failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(2000)
            .collect::<String>();
        Err(format!("ready probe {probe_kind} failed: {detail}"))
    }
}

fn probe_app_in(
    podman: &str,
    container: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    kind: &str,
) -> Result<(), String> {
    let deadline = Instant::now() + probe_timeout();
    let mut last;
    loop {
        match probe_once_in(podman, container, plan, target, port, kind) {
            Ok(()) => return Ok(()),
            Err(e) => last = e,
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "app {} ready probe did not pass within {}s (container {container}): {last}",
                plan.name,
                probe_timeout().as_secs()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn probe_app(
    podman: &str,
    plan: &AppPlan,
    target: &str,
    port: u64,
    kind: &str,
) -> Result<(), String> {
    probe_app_in(podman, &plan.container, plan, target, port, kind)
}

fn probe_targets(plan: &AppPlan) -> bool {
    plan.contract
        .pointer("/network/default")
        .and_then(Value::as_str)
        == Some("host")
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

/// App names blocked by mount/host-path/held-dataset verification this
/// run (used by generation preservation so a blocked app keeps its old
/// artifacts and never contributes a new-generation entry IP).
pub fn blocked_app_names(data: &Value, user_persist: &Path, state_dir: &Path) -> BTreeSet<String> {
    let plans = resolve_plans(data);
    let (blocked, _) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    blocked.into_keys().collect()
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

fn conntrack_path() -> PathBuf {
    if allow_env()
        && let Ok(v) = std::env::var("DXP4800_CONNTRACK_FILE")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    PathBuf::from("/proc/net/nf_conntrack")
}

/// Parse `/proc/net/nf_conntrack`: the reply tuple is the second `src=`
/// field on a line. Default drain detection counts entries whose reply
/// source is the old container IP (never original destination).
pub fn conntrack_reply_sessions(text: &str, old_ip: &str) -> usize {
    if old_ip.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for line in text.lines() {
        let srcs: Vec<&str> = line
            .split_whitespace()
            .filter_map(|f| f.strip_prefix("src="))
            .collect();
        if srcs.len() >= 2 && srcs[1] == old_ip {
            count += 1;
        }
    }
    count
}

/// Count only live sessions belonging to the app's declared entry ports
/// (proto + reply service port). Connection-tracking peer chatter (e.g.
/// CTDB cluster TCP/UDP 4379 between old/new generations) must never keep
/// a drained app alive.
pub fn conntrack_reply_sessions_for_ports(
    text: &str,
    old_ip: &str,
    ports: &[(String, u16)],
) -> usize {
    if old_ip.is_empty() || ports.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let proto = fields[2];
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let srcs: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.strip_prefix("src="))
            .collect();
        if srcs.len() < 2 || srcs[1] != old_ip {
            continue;
        }
        // The reply tuple's sport is the old-generation service port.
        let sports: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.strip_prefix("sport="))
            .collect();
        if sports.len() < 2 {
            continue;
        }
        let Ok(sport) = sports[1].parse::<u16>() else {
            continue;
        };
        if ports.iter().any(|(p, port)| p == proto && *port == sport) {
            count += 1;
        }
    }
    count
}

fn entry_port_filter(plan: &AppPlan) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    if let Some(ports) = plan
        .contract
        .pointer("/entry/ports")
        .and_then(Value::as_array)
    {
        for p in ports {
            if let (Some(proto), Some(port)) = (
                p.get("proto").and_then(Value::as_str),
                p.get("port").and_then(Value::as_u64),
            ) {
                out.push((proto.to_string(), port as u16));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Drain filter is the union of the old and new generation entry ports:
/// an in-flight session is identified by the old generation's reply sport;
/// if the new contract changes/removes a port, counting only the new ports
/// would miss live old sessions and stop the old generation under them.
fn drain_port_filter(plan: &AppPlan, old_spec: Option<&EntrySpec>) -> Vec<(String, u16)> {
    let mut out = entry_port_filter(plan);
    if let Some(spec) = old_spec {
        for p in &spec.ports {
            out.push((p.proto.clone(), p.port));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn drain_has_sessions(
    podman: &str,
    policy: &DrainPolicy,
    old_ip: &str,
    old_container: &str,
    ports: &[(String, u16)],
) -> Result<bool, String> {
    match policy.detect.as_str() {
        "app-layer" => {
            let command = policy.app_session_command.as_deref().ok_or_else(|| {
                "drain app-layer detector requires app_session_command".to_string()
            })?;
            let out = std::process::Command::new(podman)
                .args(["exec", old_container, "sh", "-c", command])
                .output()
                .map_err(|e| format!("app-layer drain probe spawn failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "app-layer drain probe exited {}: {}",
                    out.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string()),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let n: u64 = text.trim().parse().map_err(|_| {
                format!(
                    "app-layer drain probe returned non-integer session count {:?}",
                    text.trim()
                )
            })?;
            Ok(n > 0)
        }
        "conntrack-reply" => {
            let path = conntrack_path();
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("drain probe cannot read {}: {e}", path.display()))?;
            Ok(conntrack_reply_sessions_for_ports(&text, old_ip, ports) > 0)
        }
        other => Err(format!(
            "unknown drain detector {other:?} (conntrack-reply|app-layer)"
        )),
    }
}

fn drain_wait(
    podman: &str,
    policy: &DrainPolicy,
    old_ip: &str,
    old_container: &str,
    ports: &[(String, u16)],
) -> Result<bool, String> {
    let deadline = Instant::now() + Duration::from_secs(policy.grace_secs);
    loop {
        if !drain_has_sessions(podman, policy, old_ip, old_container, ports)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn set_named_link(system_persist: &Path, name: &str, target: Option<&Path>) -> Result<(), String> {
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

fn run_systemctl_ok(systemctl: &str, args: &[&str]) -> Result<(), String> {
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

fn unit_is_active(systemctl: &str, unit: &str) -> bool {
    std::process::Command::new(systemctl)
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn stop_unit_checked(systemctl: &str, name: &str, unit: &str) -> Result<(), String> {
    run_systemctl_ok(systemctl, &["stop", unit]).map_err(|e| {
        format!("app {name}: stop of {unit} failed non-zero ({e}); refusing to treat it as stopped")
    })
}

fn apply_old_production_nft(old_nft: Option<&Path>) -> Result<(), String> {
    if let Some(old) = old_nft {
        crate::entry::apply_nft_file(old)
    } else {
        crate::entry::clear_nft_table()
    }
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

pub(crate) const ROLLBACK_INCOMPLETE_FILE: &str = ".rollback-incomplete.json";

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

#[derive(Debug, Clone)]
pub(crate) struct RollbackIncompleteMarker {
    pub reason: String,
    pub running_new_units: Vec<(String, String)>,
    pub old_restarts: Vec<(String, String)>,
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

fn mark_rollback_incomplete(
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

#[derive(Debug, Clone)]
struct StoppedOld {
    name: String,
    unit: String,
    container: String,
    container_ip: Option<String>,
}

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
fn revalidate_quadlet_volumes_before_start(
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
fn rollback_switch(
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
        if let Err(ce) = close_generation_entries(old_gen, old_specs, closed_apps, data) {
            errors.push(format!("close old generation entries failed: {ce}"));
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
    if let Err(e) = close_generation_entries(old_gen, old_specs, closed_apps, data) {
        errors.push(format!("close old generation entries failed: {e}"));
    }
    let _ = order;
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
    // Preserve caller order (old generation first, new appended) so CTDB
    // PNN (line index in /etc/ctdb/nodes) stays stable for both generations
    // across the overlap window; never sort/reorder existing node indexes.
    let mut list: Vec<String> = Vec::new();
    for ip in ips {
        let ip = ip.trim();
        if !ip.is_empty() && !list.iter().any(|x| x == ip) {
            list.push(ip.to_string());
        }
    }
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

fn stop_blocked_app(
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

fn push_switch_trace(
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

fn entry_specs_from(generation: &Path) -> BTreeMap<String, EntrySpec> {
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

fn quadlet_ip(generation: &Path, plan: &AppPlan) -> Option<String> {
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
fn build_rollback_old_nft(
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

fn close_generation_entries(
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
        remove_entry_file(&gdir.join("entry/plan.json"))?;
        remove_entry_file(&gdir.join("nftables/dxp4800-entry.nft"))?;
        return Ok(());
    }
    let lan = crate::entry::lan_ips(data);
    let nft =
        crate::entry::render_nft_with_ifname(&specs, &lan, crate::entry::BRIDGE_INTERFACE_NAME)
            .map_err(|e| format!("close generation entries render failed: {e}"))?;
    std::fs::create_dir_all(gdir.join("entry"))
        .map_err(|e| format!("close generation entries create entry dir failed: {e}"))?;
    std::fs::create_dir_all(gdir.join("nftables"))
        .map_err(|e| format!("close generation entries create nftables dir failed: {e}"))?;
    std::fs::write(
        gdir.join("entry/plan.json"),
        crate::entry::plan_json(&specs).as_bytes(),
    )
    .map_err(|e| format!("close generation entries write plan failed: {e}"))?;
    std::fs::write(gdir.join("nftables/dxp4800-entry.nft"), nft.as_bytes())
        .map_err(|e| format!("close generation entries write nft failed: {e}"))?;
    Ok(())
}

/// Effective production DNAT specs for a progress or final commit.
/// `closed_apps` are blocked/failed apps whose old units were stopped: they
/// are omitted entirely (no DNAT retained to a dead old IP; entry closed).
/// `committed_new` holds apps whose direct probe passed in dependency order;
/// their new spec is active while not-yet-probed apps keep their old spec.
fn effective_commit_specs(
    new_specs: &BTreeMap<String, EntrySpec>,
    old_specs: &BTreeMap<String, EntrySpec>,
    closed_apps: &BTreeSet<String>,
    committed_new: &BTreeSet<String>,
    final_all_new: bool,
) -> Vec<EntrySpec> {
    let mut out: Vec<EntrySpec> = Vec::new();
    if final_all_new {
        for (app, spec) in new_specs {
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

fn commit_entry_specs(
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
            let _ = std::fs::remove_file(new_gen.join("entry/plan.json"));
            let _ = std::fs::remove_file(new_gen.join("nftables/dxp4800-entry.nft"));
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
    let old_units = old_app_units(old_gen, &plans);
    let old_last_good = read_link_raw(system_persist, "last-good");
    let new_specs: BTreeMap<String, EntrySpec> = entry_specs_from(new_gen);
    let old_specs: BTreeMap<String, EntrySpec> = old_gen.map(entry_specs_from).unwrap_or_default();
    // Old/new generation IP hash collision is fatal before any stop/start.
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
    if let Err(e) = check_generation_ip_collisions(&new_specs, &old_specs, &old_unit_ips) {
        eprintln!("site-converge: error: {e}");
        errors.push(e);
        return errors;
    }
    let old_nft_path: Option<PathBuf> = old_gen
        .map(|g| g.join("nftables/dxp4800-entry.nft"))
        .filter(|p| p.is_file());
    let mut failed: BTreeSet<String> = unresolved.clone();
    for (name, reasons) in &blocked {
        for r in reasons {
            eprintln!("site-converge: error: {r}");
            errors.push(r.clone());
        }
        failed.insert(name.clone());
    }
    // Closed apps: blocked apps and apps earlier blocked by dependency
    // failure. Their old unit is stopped, so their DNAT entry is omitted
    // (never left pointing at a dead old IP).
    let mut closed_apps: BTreeSet<String> = blocked.keys().cloned().collect();
    let mut started: Vec<(String, String)> = Vec::new();
    let mut old_restarts: Vec<StoppedOld> = Vec::new();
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
                           errors: &mut Vec<String>,
                           receipt: &mut serde_json::Map<String, Value>|
     -> Result<(), String> {
        let specs = effective_commit_specs(new_specs, old_specs, closed, committed_new, false);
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
                    // Keep the old unit running and recorded in the rollback
                    // table: a table that cannot exclude the dead target must
                    // never be deployed or paired with stopping its old unit.
                    errors.push(format!(
                        "app {name}: rollback table rebuild failed after dependency {dep} failed ({e}); keeping old unit/target for degraded rollback"
                    ));
                    closed_apps.remove(name);
                }
            }
            continue;
        }
        if blocked.contains_key(name) || !plan.service {
            if blocked.contains_key(name) {
                failed.insert(name.clone());
                closed_apps.insert(name.clone());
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
            push_switch_trace(
                receipt,
                name,
                "StopOld",
                Some(serde_json::json!({"unit": old.unit, "single_writer": true})),
            );
        }
        if plan
            .contract
            .pointer("/entry/switch")
            .and_then(Value::as_str)
            == Some("ctdb")
        {
            let mut peers: Vec<String> = Vec::new();
            // Old generation first keeps its PNN (index 0); the new
            // generation is appended at PNN 1 for the overlap window.
            if let Some(old) = old
                && let Some(ip) = old.container_ip.clone()
            {
                peers.push(ip);
            }
            if let Some(spec) = new_specs.get(name) {
                peers.push(spec.container_ip.clone());
            }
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        }
        if let Err(e) = revalidate_quadlet_volumes_before_start(Some(new_gen), name, &plan.unit) {
            let msg = format!("app {name}: volume revalidation before start failed: {e}");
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
                &old_restarts,
                &order,
                &plans,
                data,
                &old_specs,
                &closed_apps,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            return errors;
        }
        match run_systemctl_ok(systemctl, &["start", &plan.unit]) {
            Ok(()) => {}
            Err(e) => {
                let msg = format!("app {name}: start failed: {e}");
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                errors.push("direct probe failed; new generation rolled back before DNAT commit; old generation kept".to_string());
                return errors;
            }
            if let Err(e) = probe_app(podman, plan, &direct_ip, port, &kind) {
                eprintln!("site-converge: error: app {name}: {e}");
                errors.push(format!(
                    "app {name}: direct probe (new IP {direct_ip}) failed: {e}"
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                errors.push("direct probe failed; new generation rolled back before DNAT commit; old generation kept".to_string());
                return errors;
            }
            push_switch_trace(
                receipt,
                name,
                "DirectProbe",
                Some(serde_json::json!({
                    "target": direct_ip, "port": port, "via_dnat": false,
                    "dependency_ordered": true
                })),
            );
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
            production_committed = true;
        }
    }

    // Final production DNAT commit: every healthy enabled entry app now
    // targets its new-generation IP (blocked/failed apps are omitted so
    // their entry closes instead of pointing at a dead old IP).
    if apply_entry {
        let final_specs =
            effective_commit_specs(&new_specs, &old_specs, &closed_apps, &committed_new, true);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
            }
        }
    }

    // Degraded terminal: if an old generation existed, roll the healthy
    // switches back so the host never ends in committed/old-stopped/
    // last-good-unflipped state. A first-deployment degraded run keeps the
    // healthy new apps serving (no old generation to restore), flips current
    // for boot replay, and never writes last-good.
    if !errors.is_empty() {
        if old_gen.is_some() {
            let before = errors.len();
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
                &old_restarts,
                &order,
                &plans,
                data,
                &old_specs,
                &closed_apps,
                &mut errors,
            );
            restore_ctdb_old_peers(&plans, &old_units);
            if let Err(e) = close_generation_entries(old_gen, &old_specs, &closed_apps, data) {
                errors.push(format!("close old generation entries failed: {e}"));
            }
            let _ = before;
            errors.push(
                "degraded terminal: switched healthy apps rolled back to old generation; blocked/closed apps have no DNAT entry"
                    .to_string(),
            );
        } else if let Err(e) = flip_current_link(system_persist, new_gen) {
            errors.push(format!("degraded first-deploy current flip failed: {e}"));
        }
        return errors;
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
            &old_restarts,
            &order,
            &plans,
            data,
            &old_specs,
            &closed_apps,
            &mut errors,
        );
        restore_ctdb_old_peers(&plans, &old_units);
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
        let drained = match drain_wait(podman, &plan.drain, old_ip, old_container, &ports) {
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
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
                        &old_restarts,
                        &order,
                        &plans,
                        data,
                        &old_specs,
                        &closed_apps,
                        &mut errors,
                    );
                    restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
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
            let mut peers: Vec<String> = Vec::new();
            if let Some(spec) = new_specs.get(name) {
                peers.push(spec.container_ip.clone());
            }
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
                    &old_restarts,
                    &order,
                    &plans,
                    data,
                    &old_specs,
                    &closed_apps,
                    &mut errors,
                );
                restore_ctdb_old_peers(&plans, &old_units);
                return errors;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
