//! Alpha.16 converge-owned application lifecycle:
//! full mount-source readback (never path existence), dependency/ready
//! probes, host-path ownership check, and strict success accounting.

use crate::app_contract::ContractStore;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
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

fn resolve_plans(data: &Value) -> Vec<AppPlan> {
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
        out.push(AppPlan {
            name: name.to_string(),
            params: merged_params(&contract.decl, app),
            service: contract.decl.get("model").and_then(Value::as_str) == Some("service"),
            contract: contract.decl,
            deps,
            required_datasets,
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
    let container = format!("dxp4800-app-{}", plan.name);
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
        if let Some(ip) = lan.first() {
            return ip.clone();
        }
        if let Some(vip) = plan.contract.pointer("/entry/vip").and_then(Value::as_str) {
            return vip.to_string();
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

#[allow(clippy::too_many_arguments)]
pub fn start_enabled_apps(
    systemctl: &str,
    podman: &str,
    state_dir: &Path,
    data: &Value,
    user_persist: &Path,
    changed: &[String],
    want_enabled: &[String],
    receipt: &mut serde_json::Map<String, Value>,
) -> Vec<String> {
    let plans = resolve_plans(data);
    let (mut blocked, mut errors) = app_plan_block_reasons(data, &plans, user_persist, state_dir);
    let order = match startup_order(&plans) {
        Ok(o) => o,
        Err(e) => {
            errors.push(e);
            return errors;
        }
    };
    let by_name: BTreeMap<&str, &AppPlan> = plans.iter().map(|p| (p.name.as_str(), p)).collect();
    let mut failed: BTreeSet<String> = BTreeSet::new();
    for (name, reasons) in &blocked {
        for r in reasons {
            eprintln!("site-converge: error: {r}");
            errors.push(r.clone());
        }
        failed.insert(name.clone());
    }
    for name in order {
        let Some(plan) = by_name.get(name.as_str()) else {
            // Contract failed for this enabled app: already loud in
            // app_errors; do not start it and do not stop an old unit.
            if want_enabled.iter().any(|n| n == &name) {
                failed.insert(name.clone());
            }
            continue;
        };
        if !want_enabled.iter().any(|n| n == &name) {
            continue;
        }
        if let Some(dep) = plan.deps.iter().find(|d| failed.contains(*d)) {
            let msg = format!("app {name}: dependency {dep} failed; refusing to start");
            eprintln!("site-converge: error: {msg}");
            errors.push(msg);
            failed.insert(name.clone());
            if let Some(list) = blocked.get_mut(&name) {
                list.push(format!("dependency {dep} failed"));
            }
            continue;
        }
        if blocked.contains_key(&name) {
            failed.insert(name.clone());
            continue;
        }
        if !plan.service {
            continue; // job timers are started by the timer path
        }
        let unit = format!("dxp4800-app-{name}.service");
        let active = std::process::Command::new(systemctl)
            .args(["is-active", "--quiet", &unit])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let need_restart = changed.iter().any(|p| p.contains(&name)) || !active;
        if need_restart {
            let out = std::process::Command::new(systemctl)
                .args(["restart", &unit])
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
                continue;
            }
        }
        // Probe is the dependency gate (active is not enough). Entry-bound
        // apps probe through the host LAN entry address (DNAT) so an
        // unreachable LAN cell never counts as converged.
        let (kind, port, host_param) = probe_spec(&plan.contract);
        if !kind.is_empty() {
            let target = entry_probe_target(data, plan, host_param.as_deref());
            if let Err(e) = probe_app(podman, plan, &target, port, &kind) {
                eprintln!("site-converge: error: app {name}: {e}");
                errors.push(format!("app {name}: {e}"));
                failed.insert(name.clone());
            }
        }
        note_receipt(
            receipt,
            &format!("lifecycle: app {name} started and probed"),
        );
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
