//! Renderer: site YAML -> system-persist generation (Rust port of
//! `updater/site_generate.py`).
//!
//! Each gen_* takes the validated site doc plus a context and returns a
//! map of relative path -> (bytes, mode). Pure function of (YAML bytes,
//! user-persist files, image defaults), except the sops decryptor lookup.

use std::collections::BTreeMap;
use std::path::Path;

use crate::quadlet_util::{require_single_line, substitute_once, validate_volume_host};
use regex::Regex;

mod generate_regex;
use generate_regex::{
    dev_path_re, host_label_re, if_escape_re, safe_duration_re, safe_env_key_re, safe_timer_re,
    unsafe_quadlet_re,
};
use serde_json::{Map, Value};

pub const SITE_ADMIN_UID: u32 = 1600;
pub const SOPS_FALLBACK: &str = "/persist/deploy/tools/bin/sops";

/// Generation file: content bytes + mode.
pub type GenFile = (Vec<u8>, u32);
pub type GenFiles = BTreeMap<String, GenFile>;

fn require_safe_timer(value: &str, field: &str) -> Result<String, String> {
    if unsafe_quadlet_re().is_match(value) || !safe_timer_re().is_match(value) {
        return Err(format!("{field}: unsafe systemd schedule {value:?}"));
    }
    Ok(value.to_string())
}

fn require_safe_duration(value: &str, field: &str) -> Result<String, String> {
    if unsafe_quadlet_re().is_match(value) || !safe_duration_re().is_match(value.trim()) {
        return Err(format!("{field}: unsafe duration {value:?}"));
    }
    Ok(value.to_string())
}

fn require_safe_env(key: &str, value: &str, field: &str) -> Result<(), String> {
    if !safe_env_key_re().is_match(key) {
        return Err(format!("{field}: bad env key {key:?}"));
    }
    if unsafe_quadlet_re().is_match(value) {
        return Err(format!("{field}: env value has newline {key:?}"));
    }
    Ok(())
}

pub fn sops_binary() -> Option<String> {
    let bundled = "/usr/bin/sops";
    if Path::new(bundled).is_file() && is_executable(bundled) {
        return Some(bundled.to_string());
    }
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
        && let Ok(ov) = std::env::var("SOPS_BIN")
        && !ov.is_empty()
    {
        return Some(ov);
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("sops");
            if candidate.is_file() && is_executable(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    if Path::new(SOPS_FALLBACK).is_file() && is_executable(Path::new(SOPS_FALLBACK)) {
        return Some(SOPS_FALLBACK.to_string());
    }
    None
}

#[cfg(unix)]
fn is_executable(path: impl AsRef<Path>) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path.as_ref())
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: impl AsRef<Path>) -> bool {
    true
}

pub fn sops_decrypt_to_dotenv(sops_path: &Path, user_persist: &str) -> Result<String, String> {
    let binary = sops_binary().ok_or_else(|| {
        format!(
            "sops binary not found (PATH or {SOPS_FALLBACK}); cannot render {}",
            sops_path.display()
        )
    })?;
    let mut cmd = std::process::Command::new(&binary);
    cmd.args([
        "--output-type",
        "dotenv",
        "-d",
        &sops_path.to_string_lossy(),
    ]);
    cmd.env_remove("SOPS_AGE_KEY");
    if !user_persist.is_empty() {
        cmd.env(
            "SOPS_AGE_KEY_FILE",
            format!("{user_persist}/secrets/age-key.txt"),
        );
    }
    let out = cmd
        .output()
        .map_err(|e| format!("sops decrypt failed for {}: {e}", sops_path.display()))?;
    if !out.status.success() {
        return Err(format!("sops decrypt failed for {}", sops_path.display()));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("sops output not UTF-8: {e}"))
}

fn get<'a>(data: &'a Value, key: &str) -> &'a Value {
    data.get(key).unwrap_or(&Value::Null)
}

fn get_str<'a>(data: &'a Value, key: &str) -> &'a str {
    data.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn gen_network(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let interfaces = data
        .pointer("/system/network/interfaces")
        .and_then(Value::as_object)
        .ok_or_else(|| "system.network.interfaces: must be a non-empty map".to_string())?;
    for (name, cfg) in interfaces {
        let safe: String = if_escape_re().replace_all(name, "_").into_owned();
        let mut lines = vec![
            format!("[Match]\nName={name}\n"),
            "\n[Network]\n".to_string(),
        ];
        if cfg.get("dhcp") == Some(&Value::Bool(true)) {
            lines.push("DHCP=yes\n".to_string());
        } else {
            lines.push(format!("Address={}\n", get_str(cfg, "address")));
            let gw = get_str(cfg, "gateway");
            if !gw.is_empty() {
                lines.push(format!("Gateway={gw}\n"));
            }
            if let Some(Value::Array(dns)) = cfg.get("dns") {
                for server in dns {
                    if let Some(s) = server.as_str() {
                        lines.push(format!("DNS={s}\n"));
                    }
                }
            }
        }
        lines.push("\n[DHCPv4]\nClientIdentifier=mac\n".to_string());
        out.insert(
            format!("network/10-site-{safe}.network"),
            (lines.concat().into_bytes(), 0o644),
        );
    }
    Ok(out)
}

pub fn gen_hostname(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    out.insert(
        "hostname".to_string(),
        (
            format!("{}\n", get_str(get(data, "system"), "hostname")).into_bytes(),
            0o644,
        ),
    );
    Ok(out)
}

fn user_record(user: &str, key_line: &str) -> Value {
    let mut m = Map::new();
    m.insert("userName".to_string(), Value::String(user.to_string()));
    m.insert("uid".to_string(), Value::from(SITE_ADMIN_UID));
    m.insert("gid".to_string(), Value::from(SITE_ADMIN_UID));
    m.insert(
        "realName".to_string(),
        Value::String("Site admin (GitOps userdb)".to_string()),
    );
    m.insert(
        "homeDirectory".to_string(),
        Value::String(format!("/persist/homes/{user}")),
    );
    m.insert("shell".to_string(), Value::String("/bin/bash".to_string()));
    m.insert(
        "memberOfGroups".to_string(),
        Value::Array(vec![Value::String("sudo".to_string())]),
    );
    m.insert(
        "sshAuthorizedKeys".to_string(),
        Value::Array(vec![Value::String(key_line.to_string())]),
    );
    Value::Object(m)
}

fn group_record(user: &str) -> Value {
    let mut m = Map::new();
    m.insert("groupName".to_string(), Value::String(user.to_string()));
    m.insert("gid".to_string(), Value::from(SITE_ADMIN_UID));
    m.insert(
        "description".to_string(),
        Value::String("Site admin primary group (GitOps userdb)".to_string()),
    );
    m.insert(
        "members".to_string(),
        Value::Array(vec![Value::String(user.to_string())]),
    );
    Value::Object(m)
}

fn read_ssh_key_lines(user_persist: &str, key_ref: &str) -> Result<Vec<String>, String> {
    let key_path = Path::new(user_persist).join(key_ref);
    let blob =
        std::fs::read(&key_path).map_err(|_| format!("admin ssh key not found: {key_ref}"))?;
    let text = String::from_utf8_lossy(&blob);
    let lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-") || l.starts_with("sk-"))
        .map(str::to_string)
        .collect();
    if lines.is_empty() {
        return Err(format!("admin ssh key has no key line: {key_ref}"));
    }
    Ok(lines)
}

pub fn gen_userdb(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let admin = get(get(data, "system"), "admin");
    let user = get_str(admin, "user");
    let key_ref = get_str(admin, "ssh_key_ref");
    // Multiple keys per admin.pub are supported officially (per-device +
    // spare): every valid key line is authorized.
    let keys = read_ssh_key_lines(user_persist, key_ref)?;
    let mut rec = user_record(user, &keys[0]);
    if let Some(obj) = rec.as_object_mut() {
        obj.insert(
            "sshAuthorizedKeys".to_string(),
            Value::Array(keys.iter().map(|k| Value::String(k.clone())).collect()),
        );
    }
    let blob = dxp4800_core::json_sorted_string(&rec);
    let group = dxp4800_core::json_sorted_string(&group_record(user));
    let mut out = GenFiles::new();
    out.insert(
        format!("userdb/{user}.user"),
        (blob.clone().into_bytes(), 0o644),
    );
    out.insert(
        format!("userdb/{}.user", SITE_ADMIN_UID),
        (blob.into_bytes(), 0o644),
    );
    out.insert(
        format!("userdb/{user}.group"),
        (group.clone().into_bytes(), 0o644),
    );
    out.insert(
        format!("userdb/{}.group", SITE_ADMIN_UID),
        (group.into_bytes(), 0o644),
    );
    Ok(out)
}

pub fn gen_gate(data: &Value) -> Result<GenFiles, String> {
    let pools = data
        .pointer("/storage/pools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let names: Vec<&str> = pools.iter().filter_map(Value::as_str).collect();
    let content = format!(
        "# Generated by site-converge from site.yaml (system-persist).\nPOOLS=\"{}\"\n",
        names.join(" ")
    );
    let mut out = GenFiles::new();
    out.insert(
        "gate/zfs-pools.conf".to_string(),
        (content.into_bytes(), 0o644),
    );
    Ok(out)
}

pub fn gen_zram(data: &Value) -> Result<GenFiles, String> {
    let size = data.pointer("/system/zram_size_mb");
    let content = format!(
        "# Generated by site-converge from site.yaml (system-persist).\nZRAM_SIZE_MB={}\n",
        json_num(size)
    );
    let mut out = GenFiles::new();
    out.insert(
        "defaults/dxp4800-zram".to_string(),
        (content.into_bytes(), 0o644),
    );
    Ok(out)
}

fn json_num(v: Option<&Value>) -> String {
    match v {
        Some(Value::Number(n)) => n.to_string(),
        _ => "null".to_string(),
    }
}

pub fn gen_modprobe(data: &Value) -> Result<GenFiles, String> {
    let arc = data.pointer("/system/zfs_arc_max");
    let content = format!(
        "# Generated by site-converge from site.yaml (system-persist).\noptions zfs zfs_arc_max={}\n",
        json_num(arc)
    );
    let mut out = GenFiles::new();
    out.insert(
        "modprobe/99-site-zfs.conf".to_string(),
        (content.into_bytes(), 0o644),
    );
    Ok(out)
}

pub const SECRET_OWNERS_FILE: &str = "secret-owners.json";

fn contract_for_app(app: &Value) -> Result<super::app_contract::Contract, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let image = app.get("image").and_then(Value::as_str).unwrap_or("");
    super::app_contract::load_contract(name, image)
}

fn contract_for_app_entry(name: &str) -> Result<super::app_contract::Contract, String> {
    super::app_contract::ContractStore::default().resolve(name, "")
}

/// Contract-derived classification helpers (site code never hardcodes app
/// names). A service model is long-running; a job model is a timer-driven
/// oneshot.
pub fn app_is_service(app: &Value) -> bool {
    contract_for_app(app)
        .ok()
        .and_then(|c| {
            c.decl
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some("service")
}

pub fn app_is_job(app: &Value) -> bool {
    contract_for_app(app)
        .ok()
        .and_then(|c| {
            c.decl
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some("job")
}

pub fn secret_ownership_plan(files: &GenFiles) -> Vec<(String, u32)> {
    let mut plan = Vec::new();
    if let Some((blob, _)) = files.get(SECRET_OWNERS_FILE)
        && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(blob)
    {
        for (rel, uid) in map {
            if let Some(uid) = uid.as_u64() {
                plan.push((rel, uid as u32));
            }
        }
    }
    plan.sort();
    plan
}

fn data_pointer<'a>(data: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = data;
    for part in dotted.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

/// Contract-declared parameter opt-in notification (no app names in the
/// site engine): when an enabled app's param equals `when`, the value is
/// explicit in the receipt and gets one dedicated notification.
#[derive(Debug, Clone)]
pub struct ParamOptIn {
    pub app: String,
    pub param: String,
    pub value: String,
    pub enabled: bool,
    pub active: bool,
    pub receipt_key: String,
    pub subject: String,
    pub event: String,
    pub note: String,
}

pub fn contract_optins(data: &Value) -> Vec<ParamOptIn> {
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
    for app in apps {
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Ok(contract) = contract_for_app(app) else {
            continue;
        };
        let mut decls: Vec<&Value> = Vec::new();
        match contract.decl.get("notify_on_param") {
            Some(Value::Object(_)) => {
                if let Some(v) = contract.decl.get("notify_on_param") {
                    decls.push(v);
                }
            }
            Some(Value::Array(l)) => decls.extend(l.iter()),
            _ => {}
        }
        let merged = merged_params_with_contract(&contract.decl, app).unwrap_or_default();
        for d in decls {
            let Some(param) = d.get("param").and_then(Value::as_str) else {
                continue;
            };
            let when = d.get("when").and_then(Value::as_str).unwrap_or("");
            let value = merged.get(param).map(py_scalar_str).unwrap_or_default();
            let enabled = app.get("enabled") == Some(&Value::Bool(true));
            let active = enabled && value == when;
            let fmt = |k: &str, fallback: &str| -> String {
                let raw = d.get(k).and_then(Value::as_str).unwrap_or(fallback);
                raw.replace("{value}", &value)
                    .replace("{app}", name)
                    .replace("{param}", param)
            };
            out.push(ParamOptIn {
                app: name.to_string(),
                param: param.to_string(),
                value: value.clone(),
                enabled,
                active,
                receipt_key: format!("{name}_{param}"),
                subject: fmt("subject", "{app} {param}={value} opt-in active"),
                event: fmt("event", "{app} {param} opt-in active"),
                note: fmt("note", "{app} {param}={value} opt-in active"),
            });
        }
    }
    out
}

/// Timer unit names declared by the enabled apps (contract timer.unit).
pub fn declaration_timer_units(data: &Value, want_enabled: &[String]) -> Vec<String> {
    let mut out = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
        "dxp4800-tempmon.timer".to_string(),
    ];
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
    for app in apps {
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !want_enabled.iter().any(|n| n == name) {
            continue;
        }
        let Ok(contract) = contract_for_app(app) else {
            continue;
        };
        if contract.decl.get("model").and_then(Value::as_str) != Some("job") {
            continue;
        }
        if let Some(unit) = contract.decl.pointer("/timer/unit").and_then(Value::as_str) {
            out.push(format!("{unit}.timer"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn timer_config(decl: &Value) -> Option<&Value> {
    decl.get("timer")
}

pub fn gen_timers(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let fetch_cal = match get(get(data, "fetch"), "on_calendar") {
        Value::String(s) => require_safe_timer(s, "fetch.on_calendar")?,
        _ => {
            return Err("fetch.on_calendar: non-empty schedule".to_string());
        }
    };
    out.insert(
        "timers/dxp4800-site-fetch.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Pull site snapshot per site.yaml fetch schedule\n\n[Timer]\nOnCalendar={fetch_cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    let apps = data
        .get("apps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for app in &apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
        let contract = match contract_for_app(app) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let decl = &contract.decl;
        if decl.get("model").and_then(Value::as_str) == Some("job")
            && let Some(timer) = timer_config(decl)
        {
            let unit = timer
                .get("unit")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("apps[{name}]: job contract timer.unit missing"))?;
            let cal_path = timer
                .get("on_calendar_from")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!("apps[{name}]: job contract timer.on_calendar_from missing")
                })?;
            let cal = match data_pointer(data, cal_path) {
                Some(Value::String(s)) => require_safe_timer(s, cal_path)?,
                _ => {
                    return Err(format!(
                        "{cal_path}: non-empty schedule (referenced by app {name} timer)"
                    ));
                }
            };
            let desc = timer
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("App {name} job per site.yaml"));
            out.insert(
                format!("timers/{unit}.timer"),
                (
                    format!(
                        "[Unit]\nDescription={desc}\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                    )
                    .into_bytes(),
                    0o644,
                ),
            );
            if let Some(boot_path) = timer.get("on_boot_from").and_then(Value::as_str)
                && data_pointer(data, boot_path) == Some(&Value::Bool(true))
            {
                out.insert(format!("services/{unit}.boot-want"), (Vec::new(), 0o644));
            }
        }
    }
    let scrub_cal = match get(get(get(data, "maintenance"), "scrub"), "on_calendar") {
        Value::String(s) => require_safe_timer(s, "maintenance.scrub.on_calendar")?,
        _ => return Err("maintenance.scrub.on_calendar: non-empty schedule".to_string()),
    };
    out.insert(
        "timers/dxp4800-scrub.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Pool scrub per site.yaml maintenance\n\n[Timer]\nOnCalendar={scrub_cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    let interval = match get(get(get(data, "maintenance"), "tempmon"), "interval") {
        Value::String(s) => require_safe_duration(s, "maintenance.tempmon.interval")?,
        _ => return Err("maintenance.tempmon.interval: non-empty duration".to_string()),
    };
    out.insert(
        "timers/dxp4800-tempmon.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Temperature monitor per site.yaml maintenance\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec={interval}\nPersistent=false\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    Ok(out)
}

const APP_CONTAINER_TEMPLATE: &str = "# Generated by site-converge from site.yaml (system-persist).\n[Unit]\nDescription=Site app {name} (GitOps quadlet)\nAfter=zfs-import-cache.service zfs-mount.service network-online.target\nWants=network-online.target\n{requires_mounts_for}[Container]\nImage={image}\n{container_name}{user}{hostname_line}{hosts_line}{network_line}{device_lines}{cap_lines}{env_file}{env_lines}{volume_lines}{publish_lines}{exec_line}[Service]\nRestart=no\nTimeoutStartSec=120\n";

/// Python `str()` for scalar template/env values.
pub fn py_scalar_str(value: &Value) -> String {
    match value {
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        other => dxp4800_core::json_sorted_string(other).trim().to_string(),
    }
}

fn merged_params_with_contract(
    decl: &Value,
    app: &Value,
) -> Result<BTreeMap<String, Value>, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let mut merged = BTreeMap::new();
    for (k, v) in super::app_contract::site_defaults_from_contract(decl) {
        merged.insert(k, v);
    }
    match app.get("params") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (k, v) in m {
                merged.insert(k.clone(), v.clone());
            }
        }
        Some(_) => return Err(format!("apps[{name}].params: must be a map")),
    }
    Ok(merged)
}

fn validate_merged_params(
    name: &str,
    decl: &Value,
    merged: &BTreeMap<String, Value>,
) -> Result<(), String> {
    for (key, value) in merged {
        let Some(entry) = super::app_contract::declared_param(decl, key) else {
            return Err(format!("apps[{name}].params: unknown param {key:?}"));
        };
        if let Some(problem) = super::app_contract::validate_param_value(name, entry, value) {
            return Err(format!("apps[{name}].{problem}"));
        }
        if let Value::String(s) = value {
            require_safe_env(key, s, &format!("apps[{name}].params"))?;
        }
    }
    Ok(())
}

/// Validate a generated-file destination relative path (template dest,
/// secrets file, keys, ...): never absolute, no `..`/`.`/empty segments, no
/// backslash/control characters. This is the single policy used by the
/// renderer and the generation stager.
pub fn validate_generation_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || unsafe_quadlet_re().is_match(rel)
    {
        return Err(format!(
            "generation path {rel:?} is unsafe (must be a relative path without control/backslash)"
        ));
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!(
                "generation path {rel:?} has an empty/traversal segment (absolute paths and '..' are forbidden)"
            ));
        }
    }
    if rel.len() > 512 {
        return Err(format!("generation path {rel:?} is too long"));
    }
    Ok(())
}

/// Confine a generated-file relative path under `staging` and refuse ANY
/// existing symlink component on the way (no symlink-based staging escape).
pub fn safe_staging_dest(staging: &Path, rel: &str) -> Result<std::path::PathBuf, String> {
    validate_generation_rel_path(rel)?;
    match std::fs::symlink_metadata(staging) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "staging root {} is a symlink (refusing out-of-staging write)",
                staging.display()
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err(format!(
                "staging root {} is not a directory",
                staging.display()
            ));
        }
        _ => {}
    }
    let mut dest = staging.to_path_buf();
    for part in rel.split('/') {
        dest.push(part);
        if let Ok(m) = std::fs::symlink_metadata(&dest)
            && m.file_type().is_symlink()
        {
            return Err(format!(
                "generation path {rel:?} traverses symlink {} (staging escape forbidden)",
                dest.display()
            ));
        }
    }
    Ok(dest)
}

/// Generation namespaces owned by the renderer itself (or by another
/// security-sensitive surface such as entry/nftables, quadlets, secrets,
/// keys, timers/services). A contract template must never be able to
/// overwrite any of these.
fn reserved_template_dest(rel: &str) -> bool {
    const RESERVED_PREFIXES: &[&str] = &[
        "quadlets/",
        "secrets/",
        "entry/",
        "nftables/",
        "network/",
        "timers/",
        "services/",
        "advertise/",
        "keys/",
        "notify/",
        "userdb/",
        "gate/",
        "defaults/",
        "modprobe/",
        "deadman/",
    ];
    const RESERVED_EXACT: &[&str] = &[
        "generation.json",
        "apps-manifest.json",
        "secret-owners.json",
        "hostname",
        "timezone",
        "datasets",
        "mountpoints",
    ];
    RESERVED_EXACT.contains(&rel)
        || RESERVED_PREFIXES
            .iter()
            .any(|p| rel == p.trim_end_matches('/') || rel.starts_with(p))
}

fn validate_template_dest(app: &str, dest: &str) -> Result<(), String> {
    validate_generation_rel_path(dest).map_err(|e| format!("apps[{app}]: template dest {e}"))?;
    if reserved_template_dest(dest) {
        return Err(format!(
            "apps[{app}]: template dest {dest:?} targets a reserved generation namespace (quadlets/secrets/entry/nftables/network/timers/services/advertise/keys/notify/userdb/gate/defaults/modprobe/deadman are renderer-owned)"
        ));
    }
    Ok(())
}

fn validate_template_source(
    contract: &super::app_contract::Contract,
    app_name: &str,
    source: &str,
) -> Result<std::path::PathBuf, String> {
    validate_generation_rel_path(source)
        .map_err(|e| format!("apps[{app_name}]: template source {e}"))?;
    let bundle = contract.bundle_dir.as_ref().ok_or_else(|| {
        format!(
            "apps[{app_name}]: template source {source:?} has no contract bundle directory to confine reads"
        )
    })?;
    let bundle_canon = std::fs::canonicalize(bundle).map_err(|e| {
        format!(
            "apps[{app_name}]: contract bundle {} unreadable for template confinement: {e}",
            bundle.display()
        )
    })?;
    let source_path = bundle_canon.join(source);
    let source_canon = std::fs::canonicalize(&source_path).map_err(|e| {
        format!(
            "apps[{app_name}]: contract template {} unreadable: {e}",
            source_path.display()
        )
    })?;
    if !source_canon.starts_with(&bundle_canon) {
        return Err(format!(
            "apps[{app_name}]: template source {source:?} resolves outside the contract bundle ({})",
            source_canon.display()
        ));
    }
    Ok(source_canon)
}

fn render_templates(
    contract: &super::app_contract::Contract,
    app_name: &str,
    merged: &BTreeMap<String, Value>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let Some(templates) = contract.decl.get("templates").and_then(Value::as_array) else {
        return Ok(out);
    };
    let leftover_re = Regex::new(r"@[A-Z][A-Z0-9_]*@").unwrap();
    let var_re = Regex::new(r"@([A-Z][A-Z0-9_]*)@").unwrap();
    for t in templates {
        let source = t.get("source").and_then(Value::as_str).unwrap_or("");
        let dest = t.get("dest").and_then(Value::as_str).unwrap_or("");
        if source.is_empty() || dest.is_empty() {
            return Err(format!("apps[{app_name}]: template needs source and dest"));
        }
        validate_template_dest(app_name, dest)?;
        let source_path = validate_template_source(contract, app_name, source)?;
        let text = std::fs::read_to_string(&source_path).map_err(|e| {
            format!(
                "apps[{app_name}]: contract template {} unreadable: {e}",
                source_path.display()
            )
        })?;
        let mut rendered = text;
        if let Some(vars) = t.get("vars").and_then(Value::as_object) {
            let mut replacements: BTreeMap<String, String> = BTreeMap::new();
            for (var, spec) in vars {
                let value = if let Some(param) = spec.get("param").and_then(Value::as_str) {
                    let raw = merged.get(param).ok_or_else(|| {
                        format!("apps[{app_name}]: template {source} needs param {param:?}")
                    })?;
                    if raw.is_array() {
                        return Err(format!(
                            "apps[{app_name}]: list param {param:?} cannot fill template var {var}"
                        ));
                    }
                    let base = py_scalar_str(raw);
                    let prefix = spec.get("prefix").and_then(Value::as_str).unwrap_or("");
                    format!("{prefix}{base}")
                } else if let Some(lit) = spec.get("literal").and_then(Value::as_str) {
                    lit.to_string()
                } else {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} needs param or literal"
                    ));
                };
                if value.is_empty() {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} rendered empty"
                    ));
                }
                if value.chars().any(char::is_control) {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} contains control characters"
                    ));
                }
                replacements.insert(var.clone(), value);
            }
            // One-pass substitution: values cannot introduce another @VAR@.
            let re = &var_re;
            let mut out_text = String::with_capacity(rendered.len());
            let mut last = 0;
            for cap in re.captures_iter(&rendered) {
                let whole = cap.get(0).unwrap();
                out_text.push_str(&rendered[last..whole.start()]);
                if let Some(v) = replacements.get(&cap[1]) {
                    out_text.push_str(v);
                } else {
                    out_text.push_str(whole.as_str());
                }
                last = whole.end();
            }
            out_text.push_str(&rendered[last..]);
            rendered = out_text;
        }
        let leftovers: Vec<String> = leftover_re
            .find_iter(&rendered)
            .map(|m| m.as_str().to_string())
            .collect();
        if !leftovers.is_empty() {
            let mut uniq = Vec::new();
            for l in leftovers {
                if !uniq.contains(&l) {
                    uniq.push(l);
                }
            }
            return Err(format!(
                "apps[{app_name}]: template {source} has unfilled placeholders: {uniq:?}"
            ));
        }
        out.push((dest.to_string(), rendered.into_bytes()));
    }
    Ok(out)
}

pub fn render_app_quadlet(app: &Value) -> Result<String, String> {
    render_app_quadlet_with_vips(app, &BTreeMap::new())
}

pub fn render_app_quadlet_with_vips(
    app: &Value,
    vips: &BTreeMap<String, String>,
) -> Result<String, String> {
    let __contract = contract_for_app(app)?;
    let __instance = crate::entry::instance_id(app, &__contract.decl);
    render_app_quadlet_with_vips_instance(app, vips, &__instance)
}

pub fn render_app_quadlet_with_vips_instance(
    app: &Value,
    vips: &BTreeMap<String, String>,
    instance: &str,
) -> Result<String, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let contract = contract_for_app(app)?;
    let decl = &contract.decl;
    if decl.get("model").and_then(Value::as_str) != Some("service") {
        return Err(format!(
            "apps[{name}]: model {:?} has no Quadlet",
            decl.get("model").unwrap_or(&Value::Null)
        ));
    }
    let merged = merged_params_with_contract(decl, app)?;
    validate_merged_params(name, decl, &merged)?;
    let network = decl
        .pointer("/network/default")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let network_line = match network {
        "none" => "Network=none\n".to_string(),
        "host" => "Network=host\n".to_string(),
        "pasta" => "Network=pasta\n".to_string(),
        "bridge" => {
            let vip = decl
                .pointer("/entry/vip")
                .and_then(Value::as_str)
                .unwrap_or("");
            if vip.is_empty() {
                "Network=dxp4800-net\n".to_string()
            } else {
                let octet = decl
                    .pointer("/entry/ip_octet")
                    .and_then(Value::as_u64)
                    .unwrap_or(10) as u8;
                let ip = crate::entry::container_ip_for_instance(
                    app.get("image").and_then(Value::as_str).unwrap_or(""),
                    octet,
                    instance,
                );
                format!("Network=dxp4800-net:ip={ip}\n")
            }
        }
        other => {
            return Err(format!(
                "apps[{name}]: unknown declaration network {other:?}"
            ));
        }
    }
    .to_string();
    let mut device_lines = String::new();
    if let Some(patterns) = decl.pointer("/devices/patterns").and_then(Value::as_array) {
        for d in patterns {
            let ds = d.as_str().unwrap_or("");
            if unsafe_quadlet_re().is_match(ds) || !(dev_path_re().is_match(ds) || ds.contains('*'))
            {
                return Err(format!("apps[{name}]: unsafe declaration device {ds:?}"));
            }
            if ds.trim() == "*" || ds.contains("..") {
                return Err(format!("apps[{name}]: glob bypass {ds:?}"));
            }
            device_lines.push_str(&format!("AddDevice={ds}\n"));
        }
    }
    let caps = decl
        .get("capabilities_max")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if caps.iter().any(|c| c.as_str() == Some("ALL")) {
        return Err(format!(
            "apps[{name}]: declaration capabilities ALL is forbidden"
        ));
    }
    let mut cap_lines = String::from("DropCapability=ALL\n");
    let cap_re = Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    for c in &caps {
        let Some(s) = c.as_str() else {
            return Err(format!("apps[{name}]: capability entry must be a string"));
        };
        require_single_line(s, &format!("apps[{name}].capabilities_max"))?;
        if !cap_re.is_match(s) {
            return Err(format!("apps[{name}]: invalid capability {s:?}"));
        }
        cap_lines.push_str(&format!("AddCapability={s}\n"));
    }
    let mut env_file = String::new();
    if let Some(path) = decl.get("environment_file").and_then(Value::as_str)
        && !path.is_empty()
        && app.get("secrets_ref").is_some()
    {
        crate::quadlet_util::validate_environment_file_path(name, path)?;
        env_file = format!("EnvironmentFile={path}\n");
    }
    let mut volume_lines = String::new();
    if let Some(volumes) = decl.get("volumes").and_then(Value::as_array) {
        let hole_re = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
        let hole_any = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
        for tmpl in volumes {
            let tmpl = tmpl.as_str().unwrap_or("");
            let mut holes: Vec<String> = hole_re
                .captures_iter(tmpl)
                .map(|c| c[1].to_string())
                .collect();
            holes.sort();
            holes.dedup();
            let mut list_hole: Option<String> = None;
            for hole in &holes {
                let replacement = merged
                    .get(hole)
                    .ok_or_else(|| format!("apps[{name}]: volume template needs param {hole:?}"))?;
                if replacement.is_array() {
                    if list_hole.is_some() {
                        return Err(format!(
                            "apps[{name}]: volume template {tmpl:?} expands more than one list param"
                        ));
                    }
                    list_hole = Some(hole.clone());
                }
            }
            let substitute_volume =
                |tmpl: &str, list_item: Option<&Value>| -> Result<String, String> {
                    let mut out_text = String::with_capacity(tmpl.len());
                    let mut last = 0;
                    for cap in hole_any.captures_iter(tmpl) {
                        let whole = cap.get(0).unwrap();
                        out_text.push_str(&tmpl[last..whole.start()]);
                        let hole = &cap[1];
                        let raw = match list_item {
                            Some(item) if hole == list_hole.as_deref().unwrap_or("") => item,
                            _ => merged.get(hole).ok_or_else(|| {
                                format!("apps[{name}]: volume template needs param {hole:?}")
                            })?,
                        };
                        out_text.push_str(&py_scalar_str(raw));
                        last = whole.end();
                    }
                    out_text.push_str(&tmpl[last..]);
                    Ok(out_text)
                };
            let rendered_templates: Vec<String> = if let Some(lh) = &list_hole {
                let items = merged
                    .get(lh)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    return Err(format!(
                        "apps[{name}]: list param {lh:?} is empty for volume template {tmpl:?}"
                    ));
                }
                let mut out = Vec::new();
                for item in items {
                    if !item.is_string() {
                        return Err(format!(
                            "apps[{name}]: list param {lh:?} must contain strings for volume template"
                        ));
                    }
                    // Single-pass substitution: braces in a param value can
                    // never be reinterpreted as another placeholder.
                    out.push(substitute_volume(tmpl, Some(&item))?);
                }
                out
            } else {
                vec![substitute_volume(tmpl, None)?]
            };
            for rendered in rendered_templates {
                if rendered.contains("{{") || rendered.contains("}}") {
                    return Err(format!("apps[{name}]: unfilled volume template {tmpl:?}"));
                }
                if unsafe_quadlet_re().is_match(&rendered) {
                    return Err(format!("apps[{name}]: unsafe volume {rendered:?}"));
                }
                validate_volume_host(name, &rendered)?;
                volume_lines.push_str(&format!("Volume={rendered}\n"));
            }
        }
    }
    let mut requires_mounts_for = String::new();
    let hosts: Vec<String> = decl
        .get("requires_mounts_for")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .filter_map(|p| merged.get(p))
                .filter_map(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !hosts.is_empty() {
        requires_mounts_for = format!("RequiresMountsFor={}\n", hosts.join(" "));
    }
    let user = match decl.get("user") {
        None | Some(Value::Null) => String::new(),
        Some(v) => {
            let u = py_scalar_str(v);
            require_single_line(&u, &format!("apps[{name}].user"))?;
            u
        }
    };
    let mut hostname_line = String::new();
    if let Some(param) = decl
        .pointer("/quadlet/hostname_from")
        .and_then(Value::as_str)
        && let Some(fqdn) = merged.get(param).and_then(Value::as_str)
    {
        let short = if decl.pointer("/quadlet/hostname_short") == Some(&Value::Bool(true)) {
            fqdn.split('.').next().unwrap_or("")
        } else {
            fqdn
        };
        if !short.is_empty() && host_label_re().is_match(short) {
            hostname_line = format!("HostName={short}\n");
        } else if !short.is_empty() {
            return Err(format!(
                "apps[{name}]: hostname_from param {param:?} is not a valid host label"
            ));
        }
    }
    let mut hosts_line = String::new();
    let own_vip = decl
        .pointer("/entry/vip")
        .and_then(Value::as_str)
        .or_else(|| {
            decl.pointer("/quadlet/add_hosts_ip")
                .and_then(Value::as_str)
        })
        .unwrap_or("127.0.0.1");
    let host_re = Regex::new(r"^[A-Za-z0-9_.:-]+$").unwrap();
    let mut add_host_entry = |param: &str, ip: &str| -> Result<(), String> {
        let Some(host) = merged.get(param).and_then(Value::as_str) else {
            return Ok(());
        };
        if host.is_empty() {
            return Ok(());
        }
        if unsafe_quadlet_re().is_match(host) || !host_re.is_match(host) {
            return Err(format!(
                "apps[{name}]: unsafe add_hosts value from param {param:?}"
            ));
        }
        if ip.is_empty() || unsafe_quadlet_re().is_match(ip) || !host_re.is_match(ip) {
            return Err(format!(
                "apps[{name}]: unsafe add_hosts target VIP for param {param:?}"
            ));
        }
        hosts_line.push_str(&format!("AddHost={host}:{ip}\n"));
        Ok(())
    };
    // Contract-declared dependency FQDNs point at the dependency app's
    // stable entry VIP (internal DNAT), not at this app's own VIP.
    if let Some(entries) = decl.pointer("/quadlet/add_hosts").and_then(Value::as_array) {
        for entry in entries {
            let param = entry.get("param").and_then(Value::as_str).unwrap_or("");
            let target = entry.get("app").and_then(Value::as_str).unwrap_or("");
            let ip = vips.get(target).cloned().or_else(|| {
                contract_for_app_entry(target).ok().and_then(|c| {
                    c.decl
                        .pointer("/entry/vip")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
            });
            let Some(ip) = ip else {
                return Err(format!(
                    "apps[{name}]: quadlet.add_hosts dependency {target:?} has no enabled entry.vip"
                ));
            };
            add_host_entry(param, &ip)?;
        }
    } else if let Some(params) = decl
        .pointer("/quadlet/add_hosts_from")
        .and_then(Value::as_array)
    {
        for p in params {
            if let Some(p) = p.as_str() {
                add_host_entry(p, own_vip)?;
            }
        }
    }
    let mut publish = String::new();
    let port_re = Regex::new(r"^[0-9]+(:[0-9]+)?(/[a-z]+)?$").unwrap();
    if let Some(ports) = decl.get("ports").and_then(Value::as_array) {
        for p in ports {
            let rendered = py_scalar_str(p);
            require_single_line(&rendered, &format!("apps[{name}].ports"))?;
            if !port_re.is_match(&rendered) {
                return Err(format!(
                    "apps[{name}]: invalid PublishPort value {rendered:?}"
                ));
            }
            publish.push_str(&format!("PublishPort={rendered}\n"));
        }
    }
    let exec = decl
        .get("exec")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !exec.is_empty() {
        require_single_line(&exec, &format!("apps[{name}].exec"))?;
    }
    let mut env_lines = String::new();
    for (key, value) in &merged {
        // Generation-side guard independent of schema validation: no
        // newline/control characters may reach a quadlet value.
        let rendered_check = match value {
            Value::Array(list) => list
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            Value::String(s) => s.clone(),
            other => py_scalar_str(other),
        };
        require_safe_env(key, &rendered_check, &format!("apps[{name}].quadlet"))?;
        match value {
            Value::Array(list) => {
                if !list.iter().all(|v| v.is_string()) {
                    return Err(format!("apps[{name}].params: bad list {key:?}"));
                }
                let flat: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
                env_lines.push_str(&format!("Environment={key}={}\n", flat.join(" ")));
            }
            Value::Bool(b) => {
                env_lines.push_str(&format!(
                    "Environment={key}={}\n",
                    if *b { "true" } else { "false" }
                ));
            }
            Value::Number(n) => {
                env_lines.push_str(&format!("Environment={key}={n}\n"));
            }
            _ => {
                env_lines.push_str(&format!("Environment={key}={}\n", py_scalar_str(value)));
            }
        }
    }
    if decl.pointer("/entry/switch").and_then(Value::as_str) == Some("ctdb")
        && let Some(ip) = network_line
            .lines()
            .find_map(|l| l.strip_prefix("Network=dxp4800-net:ip="))
    {
        env_lines.push_str(&format!("Environment=DXP4800_CTDB_SELF_IP={}\n", ip.trim()));
    }
    let container_name = format!("dxp4800-app-{name}-{instance}");
    let image_ref = app.get("image").and_then(Value::as_str).unwrap_or("");
    require_single_line(image_ref, &format!("apps[{name}].image"))?;
    let user_line = if user.is_empty() {
        String::new()
    } else {
        format!("User={user}\n")
    };
    let exec_line = if exec.is_empty() {
        String::new()
    } else {
        format!("Exec={exec}\n")
    };
    let values: BTreeMap<&str, String> = BTreeMap::from([
        ("name", name.to_string()),
        ("requires_mounts_for", requires_mounts_for),
        ("image", image_ref.to_string()),
        (
            "container_name",
            format!("ContainerName={container_name}\n"),
        ),
        ("hostname_line", hostname_line),
        ("hosts_line", hosts_line),
        ("user", user_line),
        ("network_line", network_line),
        ("device_lines", device_lines),
        ("cap_lines", cap_lines),
        ("env_file", env_file),
        ("env_lines", env_lines),
        ("volume_lines", volume_lines),
        ("publish_lines", publish),
        ("exec_line", exec_line),
    ]);
    Ok(substitute_once(APP_CONTAINER_TEMPLATE, &values))
}

pub fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn filter_secrets(
    name: &str,
    secrets_ref: &str,
    sec: &serde_json::Map<String, Value>,
    dotenv: &str,
) -> Result<String, String> {
    let file = sec.get("file").and_then(Value::as_str).unwrap_or("");
    let keys: Option<Vec<String>> = sec.get("keys").and_then(Value::as_array).map(|l| {
        l.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    });
    let forbidden: Vec<String> = sec
        .get("forbidden_prefixes")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let require_keys = sec.get("require_keys") == Some(&Value::Bool(true));
    let has_assignment = |text: &str| {
        text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty()
                && !t.starts_with('#')
                && !t.starts_with(';')
                && t.split_once('=')
                    .is_some_and(|(k, v)| !k.trim().is_empty() && !v.is_empty())
        })
    };
    for legacy in &forbidden {
        if dotenv.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.starts_with(legacy.as_str()) && t.contains('=')
        }) {
            return Err(format!(
                "apps[{name}]: sops envelope holds legacy {legacy} material (remove it; only declared {file} keys are accepted)"
            ));
        }
    }
    let Some(keep) = keys else {
        if !has_assignment(dotenv) {
            return Err(format!(
                "apps[{name}]: decrypted secrets envelope {secrets_ref} is empty (refusing to start with empty secrets)"
            ));
        }
        return Ok(dotenv.to_string());
    };
    let mut lines: Vec<String> = Vec::new();
    let mut present: BTreeMap<String, String> = BTreeMap::new();
    for line in dotenv.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if keep.iter().any(|x| x == k) {
            lines.push(line.to_string());
            present.insert(k.to_string(), v.to_string());
        }
    }
    if require_keys {
        for key in &keep {
            match present.get(key) {
                Some(v) if !v.is_empty() => {}
                _ => {
                    return Err(format!(
                        "apps[{name}]: filtered secrets secrets/{file} lacks required key {key} (need {} from {secrets_ref})",
                        keep.join("+")
                    ));
                }
            }
        }
    }
    let rendered = lines.join("\n") + "\n";
    if !has_assignment(&rendered) {
        return Err(format!(
            "apps[{name}]: filtered secrets secrets/{file} has no non-empty declared key (refusing to start with empty secrets)"
        ));
    }
    Ok(rendered)
}

fn gen_apps_impl(
    data: &Value,
    user_persist: &str,
    collect_app_errors: bool,
) -> Result<(GenFiles, Vec<String>), String> {
    let mut out = GenFiles::new();
    let mut app_errors: Vec<String> = Vec::new();
    let apps = data
        .get("apps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut canonical_creds: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut secret_owners: Map<String, Value> = Map::new();
    let mut app_vips: BTreeMap<String, String> = BTreeMap::new();
    let mut apps_manifest: Map<String, Value> = Map::new();
    for app in &apps {
        if app.get("enabled") == Some(&Value::Bool(true))
            && let Some(name) = app.get("name").and_then(Value::as_str)
            && let Ok(c) = contract_for_app(app)
            && let Some(vip) = c.decl.pointer("/entry/vip").and_then(Value::as_str)
        {
            app_vips.insert(name.to_string(), vip.to_string());
        }
    }
    for app in &apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
        let contract = match contract_for_app(app) {
            Ok(c) => c,
            Err(e) => {
                if collect_app_errors {
                    app_errors.push(format!("app {name}: {e}"));
                    continue;
                }
                return Err(e);
            }
        };
        let decl = &contract.decl;
        let mut owned_paths: Vec<String> = Vec::new();
        if decl.get("model").and_then(Value::as_str) == Some("plugin")
            && app.get("secrets_ref").is_some()
        {
            return Err(format!(
                "apps[{name}]: plugin app takes no per-app secrets_ref (global notify.secrets_ref owns channel envelopes)"
            ));
        }
        if let Some(secrets_ref) = app.get("secrets_ref") {
            let sec = decl
                .get("secrets")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    format!("apps[{name}]: secrets_ref set but contract has no secrets block")
                })?;
            let secret_file = sec
                .get("file")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("apps[{name}]: contract secrets.file missing"))?;
            if secret_file.is_empty()
                || secret_file.contains('/')
                || secret_file == "."
                || secret_file == ".."
                || unsafe_quadlet_re().is_match(secret_file)
            {
                return Err(format!(
                    "apps[{name}]: contract secrets.file {secret_file:?} must be a safe basename (no path traversal/absolute/symlink target)"
                ));
            }
            let uid = sec.get("uid").and_then(Value::as_u64).map(|u| u as u32);
            let sops_path = Path::new(user_persist).join(secrets_ref.as_str().unwrap_or(""));
            let dotenv = match sops_decrypt_to_dotenv(&sops_path, user_persist) {
                Ok(v) => v,
                Err(e) => {
                    if collect_app_errors {
                        app_errors.push(format!("app {name}: {e}"));
                        continue;
                    }
                    return Err(e);
                }
            };
            let rendered =
                match filter_secrets(name, secrets_ref.as_str().unwrap_or("?"), sec, &dotenv) {
                    Ok(v) => v,
                    Err(e) => {
                        if collect_app_errors {
                            app_errors.push(format!("app {name}: {e}"));
                            continue;
                        }
                        return Err(e);
                    }
                };
            let rel = format!("secrets/{secret_file}");
            validate_generation_rel_path(&rel).map_err(|e| format!("apps[{name}]: secrets {e}"))?;
            let keep: Vec<String> = sec
                .get("keys")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if sec.get("require_keys") == Some(&Value::Bool(true)) {
                for line in rendered.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        if !keep.iter().any(|x| x == k) {
                            continue;
                        }
                        if let Some((other_app, other_val)) = canonical_creds.get(k) {
                            if other_val != v {
                                return Err(format!(
                                    "apps[{name}]: {k} differs from the value rendered for apps[{other_app}] (shared auth credentials must match; use one sops envelope)"
                                ));
                            }
                        } else {
                            canonical_creds
                                .insert(k.to_string(), (name.to_string(), v.to_string()));
                        }
                    }
                }
            }
            if let Some((existing, _)) = out.get(&rel) {
                if existing != &rendered.as_bytes().to_vec() {
                    return Err(format!(
                        "apps[{name}]: decrypted {rel} differs from the already-rendered bytes"
                    ));
                }
            } else {
                out.insert(rel.clone(), (rendered.into_bytes(), 0o600));
                if let Some(uid) = uid {
                    secret_owners.insert(rel.clone(), Value::from(uid));
                }
                owned_paths.push(rel);
            }
        } else if decl.pointer("/secrets/required") == Some(&Value::Bool(true)) {
            let secret_file = decl
                .pointer("/secrets/file")
                .and_then(Value::as_str)
                .unwrap_or("<unknown>");
            return Err(format!(
                "apps[{name}]: enabled but secrets/{secret_file} is not rendered (give {name} a secrets_ref to its sops envelope)"
            ));
        }
        match decl.get("model").and_then(Value::as_str) {
            Some("service") => {
                let instance = crate::entry::instance_id(app, decl);
                let quadlet_rel = format!("quadlets/dxp4800-app-{name}-{instance}.container");
                out.insert(
                    quadlet_rel.clone(),
                    (
                        render_app_quadlet_with_vips_instance(app, &app_vips, &instance)?
                            .into_bytes(),
                        0o644,
                    ),
                );
                owned_paths.push(quadlet_rel);
                let merged = merged_params_with_contract(decl, app)?;
                for (dest, bytes) in render_templates(&contract, name, &merged)? {
                    owned_paths.push(dest.clone());
                    out.insert(dest, (bytes, 0o644));
                }
            }
            Some("job") => {
                let timer = timer_config(decl)
                    .ok_or_else(|| format!("apps[{name}]: job contract has no timer block"))?;
                let unit = timer
                    .get("unit")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("apps[{name}]: job contract timer.unit missing"))?;
                let networks = decl
                    .pointer("/network/default")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let dev_globs = decl
                    .pointer("/devices/patterns")
                    .and_then(Value::as_array)
                    .map(|l| {
                        l.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let caps = decl
                    .get("capabilities_max")
                    .and_then(Value::as_array)
                    .map(|l| {
                        l.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let mut lines = vec![
                    "# Generated by site-converge from site.yaml (system-persist).".to_string(),
                    format!(
                        "IMAGE={}",
                        sh_quote(app.get("image").and_then(Value::as_str).unwrap_or(""))
                    ),
                    format!("NETWORK={}", sh_quote(networks)),
                    format!("DEV_GLOBS={}", sh_quote(&dev_globs)),
                    format!("CAPS={}", sh_quote(&caps)),
                ];
                let merged = merged_params_with_contract(decl, app)?;
                validate_merged_params(name, decl, &merged)?;
                for (key, value) in &merged {
                    match value {
                        Value::Array(list) => {
                            let flat: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
                            let flat = flat.join(" ");
                            require_safe_env(key, &flat, &format!("apps[{name}].params"))?;
                            lines.push(format!("{}={}", key.to_uppercase(), sh_quote(&flat)));
                        }
                        Value::Bool(b) => {
                            lines.push(format!(
                                "{}={}",
                                key.to_uppercase(),
                                if *b { "true" } else { "false" }
                            ));
                        }
                        Value::Number(n) => {
                            lines.push(format!("{}={n}", key.to_uppercase()));
                        }
                        _ => {
                            let s = py_scalar_str(value);
                            require_safe_env(key, &s, &format!("apps[{name}].params"))?;
                            lines.push(format!("{}={}", key.to_uppercase(), sh_quote(&s)));
                        }
                    }
                }
                if let Some(extra) = decl.get("job_env").and_then(Value::as_array) {
                    for item in extra {
                        let env_name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("apps[{name}]: job_env entry missing name"))?;
                        if !safe_env_key_re().is_match(env_name) {
                            return Err(format!("apps[{name}]: bad job_env name {env_name:?}"));
                        }
                        let value = if let Some(from) = item.get("from").and_then(Value::as_str) {
                            data_pointer(data, from).cloned().unwrap_or(Value::Null)
                        } else {
                            item.get("value").cloned().unwrap_or(Value::Null)
                        };
                        match value {
                            Value::Number(n) => lines.push(format!("{env_name}={n}")),
                            Value::Bool(b) => lines
                                .push(format!("{env_name}={}", if b { "true" } else { "false" })),
                            Value::String(s) => {
                                require_safe_env(env_name, &s, &format!("apps[{name}].job_env"))?;
                                lines.push(format!("{env_name}={s}"));
                            }
                            _ => {
                                return Err(format!(
                                    "apps[{name}]: job_env {env_name} source value missing/invalid"
                                ));
                            }
                        }
                    }
                }
                let env_rel = format!("services/{unit}.env");
                out.insert(
                    env_rel.clone(),
                    ((lines.join("\n") + "\n").into_bytes(), 0o644),
                );
                owned_paths.push(env_rel);
                // Timer unit files come from gen_timers; record them in the
                // app manifest so a contract-failed job keeps its old timer.
                owned_paths.push(format!("timers/{unit}.timer"));
                owned_paths.push(format!("services/{unit}.boot-want"));
            }
            Some("plugin") => {
                // Notification-channel plugin image: invoked by the durable
                // queue core as a short-lived non-root container, never
                // auto-started as a long-running service or timer. The
                // shared channels.json is owned by every plugin app so a
                // contract failure preserves the old map across generations.
                owned_paths.push("notify/channels.json".to_string());
            }
            other => {
                return Err(format!("apps[{name}]: unknown contract model {other:?}"));
            }
        }
        owned_paths.sort();
        owned_paths.dedup();
        apps_manifest.insert(
            name.to_string(),
            Value::Array(owned_paths.into_iter().map(Value::String).collect()),
        );
    }
    out.insert(
        "apps-manifest.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(apps_manifest)).into_bytes(),
            0o644,
        ),
    );
    if !secret_owners.is_empty() {
        out.insert(
            SECRET_OWNERS_FILE.to_string(),
            (
                dxp4800_core::json_sorted_string(&Value::Object(secret_owners)).into_bytes(),
                0o644,
            ),
        );
    }
    Ok((out, app_errors))
}

pub fn gen_apps(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    Ok(gen_apps_impl(data, user_persist, false)?.0)
}

pub fn gen_entry(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let store = super::app_contract::ContractStore::default();
    let specs = crate::entry::resolve_entry_specs(data, &store)?;
    if specs.is_empty() {
        return Ok(out);
    }
    // Podman bridge network definition (generation-scoped IPs live on
    // the containers; the bridge subnet is stable).
    out.insert(
        "quadlets/dxp4800-net.network".to_string(),
        (
            format!(
                "[Network]\nDriver=bridge\nSubnet=10.89.0.0/16\nGateway=10.89.0.1\nNetworkName=dxp4800-net\nOptions=com.docker.network.bridge.name={}\n",
                crate::entry::BRIDGE_INTERFACE_NAME
            )
            .into_bytes(),
            0o644,
        ),
    );
    out.insert(
        "entry/plan.json".to_string(),
        (crate::entry::plan_json(&specs).into_bytes(), 0o644),
    );
    let lan = crate::entry::lan_ips(data);
    let nft = crate::entry::render_nft(&specs, &lan)?;
    out.insert(
        "nftables/dxp4800-entry.nft".to_string(),
        (nft.into_bytes(), 0o644),
    );
    Ok(out)
}

pub use crate::advertisements::{gen_discovery, gen_discovery_report};

/// Result of rendering: files for all healthy apps plus per-app loud
/// errors (contract read/schema failures) that must degrade the run.
pub struct RenderReport {
    pub files: GenFiles,
    pub app_errors: Vec<String>,
}

pub fn render_all_with_report(data: &Value, user_persist: &str) -> Result<RenderReport, String> {
    let mut merged: GenFiles = BTreeMap::new();
    let (apps_files, mut app_errors) = gen_apps_impl(data, user_persist, true)?;
    let (disc_files, disc_errors) = gen_discovery_report(data)?;
    app_errors.extend(disc_errors);
    let (plugin_map, plugin_errors) = notify_channel_plugins_report(data);
    app_errors.extend(plugin_errors.clone());
    let parts: Vec<Result<GenFiles, String>> = vec![
        gen_network(data),
        gen_hostname(data),
        gen_timezone(data),
        gen_mountpoints(data),
        gen_datasets(data, user_persist),
        gen_userdb(data, user_persist),
        gen_keys(data, user_persist),
        gen_gate(data),
        gen_zram(data),
        gen_modprobe(data),
        gen_maint(data),
        gen_deadman(data),
        gen_entry(data),
        Ok(disc_files),
        gen_timers(data),
        Ok(apps_files),
        gen_notify_with_plugins(data, user_persist, &plugin_map, plugin_errors.is_empty()),
    ];
    for part in parts {
        let part = match part {
            Ok(p) => p,
            Err(e) => {
                if !app_errors.is_empty() {
                    return Err(format!("{e}; app errors: {}", app_errors.join("; ")));
                }
                return Err(e);
            }
        };
        for (path, value) in part {
            if merged.contains_key(&path) {
                return Err(format!("renderer collision on {path}"));
            }
            merged.insert(path, value);
        }
    }
    apply_notify_secret_owners(&mut merged, data);
    Ok(RenderReport {
        files: merged,
        app_errors,
    })
}

fn valid_plugin_image(image: &str) -> bool {
    let Some((repo, digest)) = image.split_once('@') else {
        return false;
    };
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    repo.starts_with("ghcr.io/")
        && hex.len() == 64
        && hex.chars().all(|c| c.is_ascii_hexdigit())
        && hex != "0".repeat(64)
}

fn notify_channel_plugins_report(data: &Value) -> (Map<String, Value>, Vec<String>) {
    let mut plugins = Map::new();
    let mut errors = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return (plugins, errors);
    };
    let store = super::app_contract::ContractStore::default();
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let contract = match store.resolve_diag(name, image) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("app {name}: contract: {}", e.message));
                continue;
            }
        };
        if contract.decl.get("model").and_then(Value::as_str) != Some("plugin") {
            continue;
        }
        let channel = match contract
            .decl
            .pointer("/plugin/channel")
            .and_then(Value::as_str)
        {
            Some(c)
                if !c.is_empty()
                    && c.chars()
                        .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '-') =>
            {
                c.to_string()
            }
            _ => {
                errors.push(format!(
                    "app {name}: plugin contract has missing/invalid plugin.channel"
                ));
                continue;
            }
        };
        if !valid_plugin_image(image) {
            errors.push(format!(
                "app {name}: plugin image must be a digest-pinned ghcr.io ref (got {image:?})"
            ));
            continue;
        }
        let user = match contract.decl.get("user").and_then(Value::as_u64) {
            Some(u) if (1..=u32::MAX as u64).contains(&u) => u,
            other => {
                errors.push(format!(
                    "app {name}: plugin contract user must be a non-root numeric uid (got {other:?})"
                ));
                continue;
            }
        };
        let file = match contract
            .decl
            .pointer("/secrets/file")
            .and_then(Value::as_str)
        {
            Some(f)
                if !f.is_empty()
                    && !f.contains('/')
                    && !f.contains("..")
                    && f.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) =>
            {
                f.to_string()
            }
            _ => {
                errors.push(format!(
                    "app {name}: plugin contract secrets.file must be a safe basename"
                ));
                continue;
            }
        };
        let network = match contract
            .decl
            .pointer("/network/default")
            .and_then(Value::as_str)
        {
            Some(net) => {
                let allowed = contract
                    .decl
                    .pointer("/network/allow")
                    .and_then(Value::as_array)
                    .map(|l| l.iter().filter_map(Value::as_str).any(|x| x == net))
                    .unwrap_or(false);
                if !allowed || !["host", "none", "bridge"].contains(&net) {
                    errors.push(format!(
                        "app {name}: plugin network default {net:?} is not declared/allowed by the contract"
                    ));
                    continue;
                }
                net.to_string()
            }
            None => {
                errors.push(format!(
                    "app {name}: plugin contract network.default missing"
                ));
                continue;
            }
        };
        plugins.insert(
            channel.clone(),
            serde_json::json!({
                "channel": channel,
                "image": image,
                "user": user,
                "secrets_file": format!("/run/dxp4800/secrets/{file}"),
                "network": network,
            }),
        );
    }
    (plugins, errors)
}

fn notify_channel_plugins(data: &Value) -> Map<String, Value> {
    notify_channel_plugins_report(data).0
}

fn apply_notify_secret_owners(files: &mut GenFiles, data: &Value) {
    let plugins = notify_channel_plugins(data);
    if plugins.is_empty() {
        return;
    }
    let mut owners = files
        .get(SECRET_OWNERS_FILE)
        .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for (_channel, spec) in plugins {
        let Some(f) = spec.get("secrets_file").and_then(Value::as_str) else {
            continue;
        };
        let Some(basename) = Path::new(f).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(uid) = spec.get("user") {
            owners.insert(format!("secrets/{basename}"), uid.clone());
        }
    }
    if !owners.is_empty() {
        files.insert(
            SECRET_OWNERS_FILE.to_string(),
            (
                dxp4800_core::json_sorted_string(&Value::Object(owners)).into_bytes(),
                0o644,
            ),
        );
    }
}

pub fn gen_notify(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let (plugins, errors) = notify_channel_plugins_report(data);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    gen_notify_with_plugins(data, user_persist, &plugins, true)
}

fn gen_notify_with_plugins(
    data: &Value,
    user_persist: &str,
    plugins: &Map<String, Value>,
    write_channels: bool,
) -> Result<GenFiles, String> {
    let sops_path = Path::new(user_persist).join(
        get(get(data, "notify"), "secrets_ref")
            .as_str()
            .unwrap_or(""),
    );
    let dotenv = sops_decrypt_to_dotenv(&sops_path, user_persist)?;
    // Per-channel secret separation: a channel plugin receives ONLY the
    // keys its own channel owns (never a combined file carrying both
    // Gmail and LINE credentials).
    let channel_keys: [(&str, &[&str]); 2] = [
        (
            "gmail",
            &[
                "REPORT_EMAIL_FROM",
                "REPORT_EMAIL_TO",
                "GMAIL_CLIENT_ID",
                "GMAIL_CLIENT_SECRET",
                "GMAIL_REFRESH_TOKEN",
            ],
        ),
        ("line", &["LINE_CHANNEL_TOKEN", "LINE_NOTIFY_ID"]),
    ];
    let mut out = GenFiles::new();
    if write_channels && !plugins.is_empty() {
        // When contract-pinned channel plugin apps are enabled, the plugin
        // map is the delivery authority: each channel image runs non-root
        // with only its own mounted secret file, its declared network, and
        // no env override path. On a contract failure the old channels.json
        // is preserved by generation artifact preservation instead.
        out.insert(
            "notify/channels.json".to_string(),
            (
                dxp4800_core::json_sorted_string(&Value::Object(plugins.clone())).into_bytes(),
                0o644,
            ),
        );
    }
    let mut parsed: BTreeMap<String, String> = BTreeMap::new();
    for line in dotenv.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            parsed.insert(
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            );
        }
    }
    let mut all_missing: Vec<String> = Vec::new();
    for (channel, keys) in channel_keys {
        let missing: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|k| parsed.get(*k).map(|v| v.is_empty()).unwrap_or(true))
            .collect();
        if !missing.is_empty() {
            all_missing.extend(missing.into_iter().map(|k| format!("{channel}.{k}")));
        }
    }
    if !all_missing.is_empty() {
        return Err(format!(
            "notify secrets incomplete/empty, missing: {}",
            all_missing.join(", ")
        ));
    }
    for (channel, keys) in channel_keys {
        let mut body = String::new();
        for k in keys {
            body.push_str(&format!(
                "{k}={}\n",
                parsed.get(*k).cloned().unwrap_or_default()
            ));
        }
        out.insert(
            format!("secrets/notify-{channel}.env"),
            (body.into_bytes(), 0o600),
        );
    }
    let notify = get(data, "notify");
    let default_channels: Vec<Value> = notify
        .get("channels")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| {
            vec![
                Value::String("gmail".to_string()),
                Value::String("line".to_string()),
            ]
        });
    let rules = notify
        .get("routing")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let window_secs = notify
        .get("dedup_window_hours")
        .and_then(Value::as_u64)
        .map(|h| h.saturating_mul(3600))
        .unwrap_or(24 * 3600);
    let mut routing = Map::new();
    routing.insert(
        "default_channels".to_string(),
        Value::Array(default_channels),
    );
    routing.insert("rules".to_string(), Value::Array(rules));
    routing.insert("window_secs".to_string(), Value::from(window_secs));
    out.insert(
        "notify/routing.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(routing)).into_bytes(),
            0o644,
        ),
    );
    // Alpha.16 addendum v2: queue policy (severity expiries, spool capacity,
    // rate limits). Critical severity has no expiry.
    let mut expiry: Map<String, Value> = Map::new();
    for (sev, hours) in [("0", 24u64), ("1", 72u64), ("2", 168u64), ("3", 720u64)] {
        expiry.insert(sev.to_string(), Value::from(hours * 3600));
    }
    if let Some(Value::Object(map)) = notify.get("expiry_hours") {
        for (k, v) in map {
            if let Some(h) = v.as_u64() {
                expiry.insert(k.clone(), Value::from(h * 3600));
            }
        }
    }
    let int_or = |key: &str, default: u64| -> u64 {
        notify.get(key).and_then(Value::as_u64).unwrap_or(default)
    };
    let qconfig = serde_json::json!({
        "critical_severity": 4,
        "expiry_secs": expiry,
        "spool_max_messages": int_or("spool_max_messages", 5000),
        "spool_max_bytes": int_or("spool_max_bytes", 67_108_864),
        "rate_limit": {
            "global_per_minute": int_or("rate_limit_global_per_minute", 120),
            "per_source_per_minute": int_or("rate_limit_per_source_per_minute", 30),
            "per_severity_per_minute": int_or("rate_limit_per_severity_per_minute", 60),
            "critical_per_minute": int_or("rate_limit_critical_per_minute", 10),
        }
    });
    out.insert(
        "notify/config.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&qconfig).into_bytes(),
            0o644,
        ),
    );
    // SO_PEERCRED uid -> source attribution is generated from the
    // contract-declared app uids; no producer can spoof its source.
    let mut uid_sources = Map::new();
    uid_sources.insert("0".to_string(), Value::String("root".to_string()));
    for app in data
        .get("apps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(contract) = contract_for_app(app)
            && let Some(uid) = contract.decl.get("user").and_then(Value::as_u64)
        {
            uid_sources.insert(uid.to_string(), Value::String(name.to_string()));
        }
    }
    out.insert(
        "notify/uid-sources.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(uid_sources)).into_bytes(),
            0o644,
        ),
    );
    Ok(out)
}

pub fn gen_timezone(data: &Value) -> Result<GenFiles, String> {
    let tz = get(get(data, "system"), "timezone").as_str().unwrap_or("");
    let mut out = GenFiles::new();
    out.insert(
        "timezone".to_string(),
        (format!("{tz}\n").into_bytes(), 0o644),
    );
    Ok(out)
}

pub fn gen_mountpoints(data: &Value) -> Result<GenFiles, String> {
    let points = get(get(data, "storage"), "mountpoints");
    let mut list: Vec<&str> = points
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    list.sort();
    let mut out = GenFiles::new();
    out.insert(
        "mountpoints".to_string(),
        (format!("{}\n", list.join("\n")).into_bytes(), 0o644),
    );
    Ok(out)
}

/// Render the boot gate's dataset map from `zfs/datasets.yaml`.
///
/// Review-1 item-2: the gate must verify every DECLARED dataset, not just
/// the top-level `storage.mountpoints` skeleton. The map is
/// `<zfs source>\t<mountpoint>` per line: the pool root (mountpoint
/// `/mnt/<pool>`) plus every filesystem dataset. zvols have no mountpoint
/// and are deliberately absent. Parsing is the same strict line subset
/// `site-services/zfs/datasets-apply` consumes: unknown structure fails
/// closed here rather than silently dropping a dataset from the gate.
pub fn gen_datasets(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let reference = get_str(get(data, "storage"), "datasets_ref");
    if reference.is_empty() {
        return Ok(out);
    }
    let mut candidates = vec![reference.to_string()];
    // The applicator's B-1 fallback: zfs/ preferred, root name accepted.
    if reference == "zfs/datasets.yaml" {
        candidates.push("datasets.yaml".to_string());
    } else if reference == "datasets.yaml" {
        candidates.push("zfs/datasets.yaml".to_string());
    }
    let Some(path) = candidates
        .iter()
        .map(|rel| Path::new(user_persist).join(rel))
        .find(|p| p.is_file())
    else {
        return Err(format!(
            "storage.datasets_ref is {reference} but no datasets file exists under {user_persist}"
        ));
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut pool = String::new();
    let mut name = String::new();
    let mut kind = String::new();
    let mut mountpoint = String::new();
    let mut in_entry = false;
    let mut rows: Vec<(String, String)> = Vec::new();
    let flush = |name: &mut String,
                 kind: &mut String,
                 mountpoint: &mut String,
                 in_entry: &mut bool,
                 rows: &mut Vec<(String, String)>|
     -> Result<(), String> {
        if !*in_entry {
            return Ok(());
        }
        if name.is_empty() {
            return Err("datasets file: entry without a name".to_string());
        }
        let effective = if kind.is_empty() {
            "filesystem"
        } else {
            kind.as_str()
        };
        match effective {
            "filesystem" => {
                if mountpoint.is_empty() {
                    return Err(format!("datasets file: {name} has no mountpoint"));
                }
                rows.push((name.clone(), mountpoint.clone()));
            }
            "zvol" => {}
            other => {
                return Err(format!("datasets file: {name} has unknown type {other:?}"));
            }
        }
        name.clear();
        kind.clear();
        mountpoint.clear();
        *in_entry = false;
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("pool:") {
            pool = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
        } else if let Some(rest) = line.strip_prefix("- name:") {
            flush(
                &mut name,
                &mut kind,
                &mut mountpoint,
                &mut in_entry,
                &mut rows,
            )?;
            name = rest
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .to_string();
            in_entry = true;
        } else if in_entry {
            if let Some(rest) = line.strip_prefix("type:") {
                kind = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("mountpoint:") {
                mountpoint = rest
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
            }
        }
    }
    flush(
        &mut name,
        &mut kind,
        &mut mountpoint,
        &mut in_entry,
        &mut rows,
    )?;
    if pool.is_empty() {
        return Err("datasets file has no 'pool:' line (cannot verify the pool root)".to_string());
    }
    let mut lines = vec![format!("{pool}\t/mnt/{pool}")];
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    for (source, point) in rows {
        lines.push(format!("{source}\t{point}"));
    }
    out.insert(
        "datasets".to_string(),
        ((lines.join("\n") + "\n").into_bytes(), 0o644),
    );
    Ok(out)
}

pub fn gen_keys(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let admin = get(get(data, "system"), "admin");
    let user = get_str(admin, "user");
    let key_ref = get_str(admin, "ssh_key_ref");
    let keys = read_ssh_key_lines(user_persist, key_ref)?;
    let mut out = GenFiles::new();
    out.insert(
        format!("keys/{user}"),
        ((keys.join("\n") + "\n").into_bytes(), 0o600),
    );
    Ok(out)
}

pub fn gen_maint(data: &Value) -> Result<GenFiles, String> {
    let maint = get(data, "maintenance");
    let disk = get(maint, "disk");
    let tempmon = get(maint, "tempmon");
    let lines = [
        "# Generated by site-converge from site.yaml (system-persist).".to_string(),
        format!(
            "TEMP_DRIVE_WARN_C={}",
            json_num(tempmon.get("drive_warn_c"))
        ),
        format!("TEMP_CPU_WARN_C={}", json_num(tempmon.get("cpu_warn_c"))),
        format!("FAN_MIN_RPM={}", json_num(maint.get("fan_min_rpm"))),
        format!("HEALTH_WARN_PENDING={}", json_num(disk.get("warn_pending"))),
        format!(
            "HEALTH_WARN_REALLOCATED={}",
            json_num(disk.get("warn_reallocated"))
        ),
        format!(
            "HEALTH_WARN_UNCORRECTABLE={}",
            json_num(disk.get("warn_uncorrectable"))
        ),
    ];
    let mut out = GenFiles::new();
    out.insert(
        "services/site-maintenance.env".to_string(),
        ((lines.join("\n") + "\n").into_bytes(), 0o644),
    );
    Ok(out)
}

pub fn render_all(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let mut merged: GenFiles = BTreeMap::new();
    for part in [
        gen_network(data)?,
        gen_hostname(data)?,
        gen_timezone(data)?,
        gen_mountpoints(data)?,
        gen_datasets(data, user_persist)?,
        gen_userdb(data, user_persist)?,
        gen_keys(data, user_persist)?,
        gen_gate(data)?,
        gen_zram(data)?,
        gen_modprobe(data)?,
        gen_maint(data)?,
        gen_deadman(data)?,
        gen_entry(data)?,
        gen_discovery(data)?,
        gen_timers(data)?,
        gen_apps(data, user_persist)?,
        gen_notify(data, user_persist)?,
    ] {
        for (path, value) in part {
            if merged.contains_key(&path) {
                return Err(format!("renderer collision on {path}"));
            }
            merged.insert(path, value);
        }
    }
    apply_notify_secret_owners(&mut merged, data);
    Ok(merged)
}

pub fn generation_fingerprint(files: &GenFiles) -> String {
    // Python hashlib.sha256 over path + NUL + oct(mode) + NUL + content + NUL.
    let mut stream = Vec::new();
    let mut paths: Vec<&String> = files.keys().collect();
    paths.sort();
    for path in paths {
        let (content, mode) = &files[path];
        stream.extend_from_slice(path.as_bytes());
        stream.push(0);
        stream.extend_from_slice(format!("0o{mode:o}").as_bytes());
        stream.push(0);
        stream.extend_from_slice(content);
        stream.push(0);
    }
    dxp4800_core::sha256_hex_bytes(&stream)
}

pub fn b64_stable_file_list(files: &GenFiles) -> String {
    let mut names: Vec<&String> = files.keys().collect();
    names.sort();
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(
        names
            .into_iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
            .as_bytes(),
    )
}

pub fn gen_deadman(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let url = data
        .get("healthchecks_url")
        .and_then(Value::as_str)
        .unwrap_or("");
    if url.is_empty() {
        return Err(
            "healthchecks_url: dead-man endpoint is required (non-empty https:// URL)".to_string(),
        );
    }
    crate::schema::validate_healthchecks_url(url)?;
    out.insert(
        "deadman/healthchecks-url".to_string(),
        (format!("{url}\n").into_bytes(), 0o644),
    );
    Ok(out)
}

#[cfg(test)]
mod template_bound_tests {
    use super::*;
    use crate::app_contract::Contract;
    use serde_json::json;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-tmpl-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn contract_with(root: &Path, templates: serde_json::Value) -> Contract {
        Contract {
            decl: json!({"templates": templates}),
            bundle_dir: Some(root.join("bundle")),
            source: "test".into(),
        }
    }

    #[test]
    fn template_dest_reserved_namespaces_and_source_escape_are_rejected() {
        let root = temp_root("bounds");
        let bundle = root.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("shares.conf.tmpl"), "ok = configured\n").unwrap();
        let mut params = BTreeMap::new();
        params.insert("VALUE".to_string(), json!("x"));
        let ok_contract = contract_with(
            &root,
            json!([{"source": "shares.conf.tmpl", "dest": "appx/dxp4800-shares.conf"}]),
        );
        let rendered = render_templates(&ok_contract, "appx", &params).unwrap();
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0].0, "appx/dxp4800-shares.conf");
        for dest in [
            "quadlets/dxp4800-net.network",
            "secrets/appx.env",
            "entry/plan.json",
            "nftables/dxp4800-entry.nft",
            "network/10-site.network",
            "timers/x.timer",
            "services/x.env",
            "advertise/vip/x",
            "keys/siteadmin",
            "notify/config.json",
            "userdb/x.user",
            "gate/zfs-pools.conf",
            "defaults/dxp4800-zram",
            "modprobe/x.conf",
            "deadman/healthchecks-url",
            "generation.json",
            "apps-manifest.json",
            "secret-owners.json",
            "hostname",
            "timezone",
        ] {
            let c = contract_with(&root, json!([{"source": "shares.conf.tmpl", "dest": dest}]));
            let err = render_templates(&c, "appx", &params)
                .expect_err(&format!("reserved template dest {dest} accepted"));
            assert!(
                err.contains("reserved generation namespace"),
                "{dest}: {err}"
            );
        }
        // Source traversal/absolute is rejected by relative-path validation.
        for src in ["../outside", "/etc/passwd", "sub/../../outside"] {
            let c = contract_with(
                &root,
                json!([{"source": src, "dest": "appx/dxp4800-shares.conf"}]),
            );
            let err = render_templates(&c, "appx", &params)
                .expect_err(&format!("unsafe template source {src} accepted"));
            assert!(err.contains("template source"), "{src}: {err}");
        }
        // Symlink inside bundle resolving outside the bundle is rejected.
        let outside = root.join("outside.conf");
        std::fs::write(&outside, "outside-secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, bundle.join("escape.conf")).unwrap();
        let c = contract_with(
            &root,
            json!([{"source": "escape.conf", "dest": "appx/dxp4800-shares.conf"}]),
        );
        let err = render_templates(&c, "appx", &params)
            .expect_err("bundle-escaping template source accepted");
        assert!(
            err.contains("resolves outside the contract bundle"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
