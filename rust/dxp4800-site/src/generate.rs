//! Renderer: site YAML -> system-persist generation (Rust port of
//! `updater/site_generate.py`).
//!
//! Each gen_* takes the validated site doc plus a context and returns a
//! map of relative path -> (bytes, mode). Pure function of (YAML bytes,
//! user-persist files, image defaults), except the sops decryptor lookup.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde_json::{Map, Value};

pub const SITE_ADMIN_UID: u32 = 1600;
pub const SOPS_FALLBACK: &str = "/persist/deploy/tools/bin/sops";

/// Generation file: content bytes + mode.
pub type GenFile = (Vec<u8>, u32);
pub type GenFiles = BTreeMap<String, GenFile>;

fn if_escape_re() -> Regex {
    Regex::new(r"[^A-Za-z0-9_.\-]").unwrap()
}
fn unsafe_quadlet_re() -> Regex {
    Regex::new(r"[\n\r]").unwrap()
}
fn dev_path_re() -> Regex {
    Regex::new(r"^/dev/[A-Za-z0-9_.\-/]+$").unwrap()
}
fn host_label_re() -> Regex {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap()
}
fn safe_timer_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9 _\-:/.,*~]+$").unwrap()
}
fn safe_duration_re() -> Regex {
    Regex::new(r"^[0-9]+(s|min|h|d|w)?$").unwrap()
}
fn safe_env_key_re() -> Regex {
    Regex::new(r"(?i)^[a-z_][a-z0-9_]*$").unwrap()
}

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

pub fn gen_userdb(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let admin = get(get(data, "system"), "admin");
    let user = get_str(admin, "user");
    let key_ref = get_str(admin, "ssh_key_ref");
    let key_path = Path::new(user_persist).join(key_ref);
    let blob =
        std::fs::read(&key_path).map_err(|_| format!("admin ssh key not found: {key_ref}"))?;
    let text = String::from_utf8_lossy(&blob);
    let first = text.trim().split('\n').next().unwrap_or("");
    if first.is_empty()
        || !(first.starts_with("ssh-") || first.starts_with("ecdsa-") || first.starts_with("sk-"))
    {
        return Err(format!("admin ssh key has no key line: {key_ref}"));
    }
    let blob = dxp4800_core::json_sorted_string(&user_record(user, first));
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

pub const APP_SECRET_UID: &[(&str, u32)] = &[
    ("borg", 1730),
    ("samba", 1733),
    ("ldap", 1734),
    ("heimdal", 1735),
    ("lego", 1736),
];

/// Review7 item-3: the secrets files of THIS generation that must be owned
/// by a service uid (pure function of the rendered file list, so it is
/// unit-testable without privileges). The KDC needs no entry of its own:
/// it consumes the shared `secrets/samba.env` (rendered under the samba
/// name by `gen_apps`), which the samba entry already covers with uid
/// 1733 — the same uid the KDC runs as.
pub fn secret_ownership_plan(files: &GenFiles) -> Vec<(String, u32)> {
    let mut plan = Vec::new();
    for (app_name, uid) in APP_SECRET_UID {
        let rel = format!("secrets/{app_name}.env");
        if files.contains_key(&rel) {
            plan.push((rel, *uid));
        }
    }
    plan.sort();
    plan
}
pub const ONESHOT_APPS: &[&str] = &["smart", "borg"];
pub const LONG_RUNNING_APPS: &[&str] = &[
    "iscsi",
    "samba",
    "kdc",
    "versitygw",
    "ldap",
    "heimdal",
    "lego",
];
pub const STATIC_SERVICE_SMART: &str = "dxp4800-smart-collect.service";
pub const STATIC_SERVICE_BORG: &str = "dxp4800-borg-backup.service";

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
    let enabled: Vec<&str> = data
        .get("apps")
        .and_then(Value::as_array)
        .map(|apps| {
            apps.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter_map(|a| a.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if enabled.contains(&"smart") {
        let smart = get(get(data, "maintenance"), "smart");
        let cal = match get(smart, "on_calendar") {
            Value::String(s) => require_safe_timer(s, "maintenance.smart.on_calendar")?,
            _ => return Err("maintenance.smart.on_calendar: non-empty schedule".to_string()),
        };
        out.insert(
            "timers/dxp4800-smart-collect.timer".to_string(),
            (
                format!(
                    "[Unit]\nDescription=SMART collection per site.yaml maintenance\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                )
                .into_bytes(),
                0o644,
            ),
        );
        if smart.get("on_boot") == Some(&Value::Bool(true)) {
            out.insert(
                "services/dxp4800-smart-collect.boot-want".to_string(),
                (Vec::new(), 0o644),
            );
        }
    }
    if enabled.contains(&"borg") {
        let cal = match get(get(get(data, "maintenance"), "backup"), "on_calendar") {
            Value::String(s) => require_safe_timer(s, "maintenance.backup.on_calendar")?,
            _ => return Err("maintenance.backup.on_calendar: non-empty schedule".to_string()),
        };
        out.insert(
            "timers/dxp4800-borg-backup.timer".to_string(),
            (
                format!(
                    "[Unit]\nDescription=Borg backup per site.yaml maintenance\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                )
                .into_bytes(),
                0o644,
            ),
        );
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

const APP_CONTAINER_TEMPLATE: &str = "# Generated by site-converge from site.yaml (system-persist).\n[Unit]\nDescription=Site app {name} (GitOps quadlet)\nAfter=zfs-import-cache.service zfs-mount.service network-online.target\nWants=network-online.target\n{requires_mounts_for}[Container]\nImage={image}\n{container_name}{user}{hostname_line}{hosts_line}{network_line}{device_lines}{cap_lines}{env_file}{env_lines}{volume_lines}{publish_lines}{exec_line}[Service]\nRestart=always\nTimeoutStartSec=120\n\n[Install]\nWantedBy=default.target\n";

fn app_exec(name: &str) -> &'static str {
    match name {
        "iscsi" => "/apply.sh",
        _ => "",
    }
}

fn app_env_file(name: &str) -> &'static str {
    match name {
        "iscsi" => "/run/dxp4800/secrets/iscsi.env",
        "borg" => "/run/dxp4800/secrets/borg.env",
        "versitygw" => "/run/dxp4800/secrets/versitygw.env",
        _ => "",
    }
}

const SMB_TEMPLATE_VARS: &[&str] = &[
    "SMB_PUBLIC_PATH",
    "SMB_PUBLIC_USERS",
    "SMB_PRIVATE_PATH",
    "SMB_TM_PATH",
    "SMB_TM_USER",
    "SMB_TM_MAX_SIZE",
];

fn smb_template() -> Result<String, String> {
    // Image layout first (the IMAGE ships shares.conf.tmpl next to the
    // renderer), then the repo tree walked up from the binary and the
    // working directory (mirrors the script-relative lookup in Python:
    // the binary has no stable script dir, so anchor on repo markers).
    let mut anchors: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        anchors.push(dir.to_path_buf());
        let mut up = dir.parent().map(Path::to_path_buf);
        for _ in 0..16 {
            let Some(d) = up else { break };
            anchors.push(d.clone());
            up = d.parent().map(Path::to_path_buf);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        anchors.push(cwd);
    }
    let mut candidates = Vec::new();
    for base in &anchors {
        candidates.push(base.join("shares.conf.tmpl"));
    }
    for base in &anchors {
        candidates.push(base.join("updater/shares.conf.tmpl"));
        candidates.push(base.join("site-services/samba/shares.conf.tmpl"));
    }
    for cand in candidates {
        if let Ok(text) = std::fs::read_to_string(&cand) {
            return Ok(text);
        }
    }
    Err("shares.conf.tmpl not found (image staging or repo tree)".to_string())
}

pub fn render_smb_conf(params: &BTreeMap<String, Value>) -> Result<Vec<u8>, String> {
    let template = smb_template()?;
    let get = |k: &str| params.get(k).and_then(Value::as_str).unwrap_or("");
    // LDAP-canonical: Public access rides the LDAP posixGroup named by
    // public_group (rendered as @<group> for `valid users`).
    let public_group = get("public_group");
    let public_users = if public_group.is_empty() {
        String::new()
    } else {
        format!("@{public_group}")
    };
    let mapping = [
        ("SMB_PUBLIC_PATH", get("public_guest_path").to_string()),
        ("SMB_PUBLIC_USERS", public_users),
        ("SMB_PRIVATE_PATH", get("private_guest_path").to_string()),
        ("SMB_TM_PATH", get("tm_guest_path").to_string()),
        ("SMB_TM_USER", get("tm_user").to_string()),
        ("SMB_TM_MAX_SIZE", get("tm_max_size").to_string()),
    ];
    for (var, value) in &mapping {
        if value.is_empty() {
            return Err(format!("samba enabled but param {var:?} is empty"));
        }
    }
    let mut rendered = template;
    for (var, value) in &mapping {
        let hole = format!("@{var}@");
        rendered = rendered.replace(&hole, value);
    }
    let leftover_re = Regex::new(r"@SMB_[A-Z_]+@").unwrap();
    let leftovers: Vec<String> = leftover_re
        .find_iter(&rendered)
        .map(|m| m.as_str().to_string())
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut uniq = Vec::new();
    for l in leftovers {
        if seen.insert(l.clone()) {
            uniq.push(l);
        }
    }
    if !uniq.is_empty() {
        return Err(format!(
            "samba smb.conf has unfilled placeholders: {uniq:?}"
        ));
    }
    let _ = SMB_TEMPLATE_VARS;
    Ok(rendered.into_bytes())
}

/// Python `str()` for scalar template/env values (bool renders
/// capitalized, mirroring `str(True)` == `"True"`).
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

fn merged_params(app: &Value) -> Result<BTreeMap<String, Value>, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let mut merged = BTreeMap::new();
    for (k, v) in super::app_contract::site_defaults(name) {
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

pub fn render_app_quadlet(app: &Value) -> Result<String, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let decl = super::app_contract::load_declaration(name)?;
    if decl.get("model").and_then(Value::as_str) != Some("service") {
        return Err(format!(
            "apps[{name}]: model {:?} has no Quadlet",
            decl.get("model").unwrap_or(&Value::Null)
        ));
    }
    let merged = merged_params(app)?;
    for (key, value) in &merged {
        let Some(entry) = super::app_contract::declared_param(&decl, key) else {
            return Err(format!("apps[{name}].params: unknown param {key:?}"));
        };
        if let Some(problem) = super::app_contract::validate_param_value(name, entry, value) {
            return Err(format!("apps[{name}].{problem}"));
        }
        if let Value::String(s) = value {
            require_safe_env(key, s, &format!("apps[{name}].params"))?;
        }
    }
    let network = decl
        .pointer("/network/default")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let network_line = match network {
        "none" => "Network=none\n",
        "host" => "Network=host\n",
        "pasta" => "Network=pasta\n",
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
    for c in &caps {
        if let Some(s) = c.as_str() {
            cap_lines.push_str(&format!("AddCapability={s}\n"));
        }
    }
    let mut env_file = String::new();
    if !app_env_file(name).is_empty() && app.get("secrets_ref").is_some() {
        env_file = format!("EnvironmentFile={}\n", app_env_file(name));
    }
    let mut volume_lines = String::new();
    if let Some(volumes) = decl.get("volumes").and_then(Value::as_array) {
        let hole_re = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
        for tmpl in volumes {
            let tmpl = tmpl.as_str().unwrap_or("");
            let mut rendered = tmpl.to_string();
            let mut holes: Vec<String> = hole_re
                .captures_iter(tmpl)
                .map(|c| c[1].to_string())
                .collect();
            holes.sort();
            holes.dedup();
            for hole in holes {
                let replacement = merged
                    .get(&hole)
                    .ok_or_else(|| format!("apps[{name}]: volume template needs param {hole:?}"))?;
                if replacement.is_array() {
                    return Err(format!(
                        "apps[{name}]: list param {hole:?} cannot fill a volume template"
                    ));
                }
                rendered =
                    rendered.replace(&format!("{{{{{hole}}}}}"), &py_scalar_str(replacement));
            }
            if rendered.contains("{{") || rendered.contains("}}") {
                return Err(format!("apps[{name}]: unfilled volume template {tmpl:?}"));
            }
            if unsafe_quadlet_re().is_match(&rendered) {
                return Err(format!("apps[{name}]: unsafe volume {rendered:?}"));
            }
            volume_lines.push_str(&format!("Volume={rendered}\n"));
        }
    }
    let mut requires_mounts_for = String::new();
    // Host paths each app needs mounted before start (fail-closed
    // ordering via systemd, not comments).
    let mount_params: &[&str] = match name {
        "samba" => &[
            "public_host_path",
            "private_host_path",
            "tm_host_path",
            "state_host_path",
        ],
        "ldap" => &[
            "state_host_path",
            "ca_host_dir",
            "heimdal_state_host_path",
            "le_host_dir",
        ],
        "heimdal" => &["state_host_path", "keytab_host_dir", "ca_host_dir"],
        _ => &[],
    };
    if !mount_params.is_empty() {
        let hosts: Vec<&str> = mount_params
            .iter()
            .map(|k| merged.get(*k).and_then(Value::as_str).unwrap_or(""))
            .filter(|h| !h.is_empty())
            .collect();
        if !hosts.is_empty() {
            requires_mounts_for = format!("RequiresMountsFor={}\n", hosts.join(" "));
        }
    }
    let user = match decl.get("user") {
        None | Some(Value::Null) => String::new(),
        Some(v) => py_scalar_str(v),
    };
    // Give the SMB member a stable container hostname matching its
    // cifs/<fqdn> service principal (the keytab is fixed, so a runtime
    // random hostname would only confuse logs and client tooling).
    let mut hostname_line = String::new();
    if name == "samba"
        && let Some(fqdn) = merged.get("server_fqdn").and_then(Value::as_str)
    {
        let short = fqdn.split('.').next().unwrap_or("");
        if !short.is_empty() && host_label_re().is_match(short) {
            hostname_line = format!("HostName={short}\n");
        }
    }
    // The directory and the KDC talk ldaps://<fqdn>/ with demand
    // verification. slapd binds loopback by default (listen=loopback)
    // and the LAN only when the site declares listen=lan; either way
    // the local ldaps bind must not depend on site DNS, so pin the
    // FQDN (and the failover alt_fqdn) to loopback declaratively:
    // neither entrypoint can rely on writing /etc/hosts (non-root),
    // and site DNS rightly resolves the FQDN to the LAN address.
    // Quadlet's [Container] key is AddHost=name:ip (the Podman
    // generator rejects Hosts= as an unsupported key and emits no
    // unit at all).
    let mut hosts_line = String::new();
    if (name == "ldap" || name == "heimdal")
        && let Some(fqdn) = merged.get("server_fqdn").and_then(Value::as_str)
        && !fqdn.is_empty()
    {
        hosts_line = format!("AddHost={fqdn}:127.0.0.1\n");
        if name == "ldap"
            && let Some(alt) = merged.get("alt_fqdn").and_then(Value::as_str)
            && !alt.is_empty()
            && alt != fqdn
        {
            hosts_line.push_str(&format!("AddHost={alt}:127.0.0.1\n"));
        }
    }
    let mut publish = String::new();
    if let Some(ports) = decl.get("ports").and_then(Value::as_array) {
        for p in ports {
            publish.push_str(&format!("PublishPort={}\n", py_scalar_str(p)));
        }
    }
    let exec = decl
        .get("exec")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let exec = if exec.is_empty() {
        app_exec(name).to_string()
    } else {
        exec
    };
    let mut env_lines = String::new();
    for (key, value) in &merged {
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
    let container_name = name.to_string();
    Ok(APP_CONTAINER_TEMPLATE
        .replace("{name}", name)
        .replace("{requires_mounts_for}", &requires_mounts_for)
        .replace(
            "{image}",
            app.get("image").and_then(Value::as_str).unwrap_or(""),
        )
        .replace(
            "{container_name}",
            &format!("ContainerName={container_name}\n"),
        )
        .replace("{hostname_line}", &hostname_line)
        .replace("{hosts_line}", &hosts_line)
        .replace(
            "{user}",
            &if user.is_empty() {
                String::new()
            } else {
                format!("User={user}\n")
            },
        )
        .replace("{network_line}", &network_line)
        .replace("{device_lines}", &device_lines)
        .replace("{cap_lines}", &cap_lines)
        .replace("{env_file}", &env_file)
        .replace("{env_lines}", &env_lines)
        .replace("{volume_lines}", &volume_lines)
        .replace("{publish_lines}", &publish)
        .replace(
            "{exec_line}",
            &if exec.is_empty() {
                String::new()
            } else {
                format!("Exec={exec}\n")
            },
        ))
}

pub fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn gen_apps(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let mut kdc_enabled = false;
    let apps = data
        .get("apps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // Canonical trio credentials rendered across apps: key -> (app, value).
    // Same key must resolve to the same value wherever it is rendered
    // (shared secrets envelope; mismatched refs fail loud).
    let mut canonical_creds: BTreeMap<String, (String, String)> = BTreeMap::new();
    for app in &apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
        if name == "kdc" {
            kdc_enabled = true;
        }
        let decl = super::app_contract::load_declaration(name)?;
        if let Some(secrets_ref) = app.get("secrets_ref") {
            let sops_path = Path::new(user_persist).join(secrets_ref.as_str().unwrap_or(""));
            let dotenv = sops_decrypt_to_dotenv(&sops_path, user_persist)?;
            // LDAP-canonical: the shared samba.sops.yaml holds ONLY the
            // two directory credentials (LDAP_ADMIN_PASS + LDAP_READ_PASS).
            // Generation renders per-app FILTERED copies (least privilege):
            // ldap gets both, heimdal gets ADMIN only, samba gets READ
            // only. Old ACCOUNT_/UID_/GROUP_/GROUPS_ material fails loud
            // here (no silent dual ledger). The MIT kdc app is LEGACY and
            // keeps the full file (it needs ACCOUNT_); mixing it with the
            // canonical sops fails loud below (use heimdal instead).
            let rel = if name == "kdc" {
                "secrets/samba.env".to_string()
            } else {
                format!("secrets/{name}.env")
            };
            let rendered: String = if name == "kdc" {
                dotenv
            } else if ["ldap", "heimdal", "samba"].contains(&name) {
                // Fail loud on legacy dual-ledger material in the envelope.
                for legacy in ["ACCOUNT_", "UID_", "GROUP_", "GROUPS_"] {
                    if dotenv.lines().any(|l| {
                        let t = l.trim();
                        !t.starts_with('#') && t.starts_with(legacy) && t.contains('=')
                    }) {
                        return Err(format!(
                            "apps[{name}]: sops envelope holds legacy {legacy} material (LDAP is canonical now; remove it and add persons with ldapadd)"
                        ));
                    }
                }
                let keep: &[&str] = match name {
                    "ldap" => &["LDAP_ADMIN_PASS", "LDAP_READ_PASS"],
                    "heimdal" => &["LDAP_ADMIN_PASS"],
                    "samba" => &["LDAP_READ_PASS"],
                    _ => &[],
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
                    if keep.contains(&k) {
                        lines.push(line.to_string());
                        present.insert(k.to_string(), v.to_string());
                    }
                }
                // Required-key check AFTER filtering (presence of the
                // rendered file alone would let a missing READ/ADMIN
                // credential through: ldap needs both, heimdal ADMIN,
                // samba READ).
                for key in keep {
                    match present.get(*key) {
                        Some(v) if !v.is_empty() => {}
                        _ => {
                            return Err(format!(
                                "apps[{name}]: filtered secrets {} lacks required key {key} (need {} from {})",
                                rel,
                                keep.join("+"),
                                secrets_ref.as_str().unwrap_or("?")
                            ));
                        }
                    }
                    let value = present.get(*key).cloned().unwrap_or_default();
                    if let Some((other_app, other_val)) = canonical_creds.get(*key) {
                        if other_val != &value {
                            return Err(format!(
                                "apps[{name}]: {key} differs from the value rendered for apps[{other_app}] (shared auth credentials must match; use one sops envelope)"
                            ));
                        }
                    } else {
                        canonical_creds.insert((*key).to_string(), (name.to_string(), value));
                    }
                }
                lines.join("\n") + "\n"
            } else {
                dotenv
            };
            if let Some((existing, _)) = out.get(&rel) {
                if existing != &rendered.as_bytes().to_vec() {
                    return Err(format!(
                        "apps[{name}]: decrypted {rel} differs from the already-rendered bytes (kdc legacy and canonical samba cannot share one envelope; use heimdal)"
                    ));
                }
            } else {
                out.insert(rel, (rendered.into_bytes(), 0o600));
            }
        }
        let is_service = decl.get("model").and_then(Value::as_str) == Some("service");
        let is_long = LONG_RUNNING_APPS.contains(&name);
        let is_job = decl.get("model").and_then(Value::as_str) == Some("job");
        let is_oneshot = ONESHOT_APPS.contains(&name);
        if is_service && is_long {
            out.insert(
                format!("quadlets/dxp4800-app-{name}.container"),
                (render_app_quadlet(app)?.into_bytes(), 0o644),
            );
            if name == "samba" {
                out.insert(
                    "samba/dxp4800-shares.conf".to_string(),
                    (render_smb_conf(&merged_params(app)?)?, 0o644),
                );
            }
        } else if is_job && is_oneshot {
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
            let merged = merged_params(app)?;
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
            let svc = match name {
                "smart" => STATIC_SERVICE_SMART,
                "borg" => STATIC_SERVICE_BORG,
                _ => "",
            };
            if name == "smart" {
                let sm = get(get(data, "maintenance"), "smart");
                lines.push(format!("WARN_PENDING={}", json_num(sm.get("warn_pending"))));
                lines.push(format!(
                    "WARN_REALLOCATED={}",
                    json_num(sm.get("warn_reallocated"))
                ));
                lines.push(format!(
                    "WARN_UNCORRECTABLE={}",
                    json_num(sm.get("warn_uncorrectable"))
                ));
                lines.push("STATE_DIR=/persist/dxp4800-smart".to_string());
            } else if name == "borg" {
                lines.push("STATE_DIR=/persist/dxp4800-borg".to_string());
            }
            let fname = format!(
                "services/{}.env",
                svc.strip_suffix(".service").unwrap_or(svc)
            );
            out.insert(fname, ((lines.join("\n") + "\n").into_bytes(), 0o644));
        } else {
            return Err(format!("unknown app {name:?}"));
        }
    }
    // Review7 item-4: a lone KDC (samba disabled or missing) renders no
    // account material on its own. Without the shared samba.env the KDC
    // would start with zero principals: fail loud here instead of
    // serving an empty realm.
    if kdc_enabled && !out.contains_key("secrets/samba.env") {
        return Err(
            "kdc enabled but secrets/samba.env is not rendered (give kdc the samba secrets_ref, or enable samba with the same samba.sops.yaml)"
                .to_string(),
        );
    }
    // LDAP-canonical: each app renders its own filtered copy (least
    // privilege), so byte-divergence between trio copies is EXPECTED
    // (ldap=ADMIN+READ, heimdal=ADMIN, samba=READ). The old divergence
    // gate is removed; presence gates below stay (fail-closed when the
    // filtered credential is missing).
    // ldap needs both credentials rendered (rootdn + reader seed).
    if apps.iter().any(|a| {
        a.get("name").and_then(Value::as_str) == Some("ldap")
            && a.get("enabled") == Some(&Value::Bool(true))
    }) && !out.contains_key("secrets/ldap.env")
    {
        return Err(
            "ldap enabled but secrets/ldap.env is not rendered (give ldap a secrets_ref to the shared samba.sops.yaml)"
                .to_string(),
        );
    }
    // heimdal needs the admin credential rendered.
    if apps.iter().any(|a| {
        a.get("name").and_then(Value::as_str) == Some("heimdal")
            && a.get("enabled") == Some(&Value::Bool(true))
    }) && !out.contains_key("secrets/heimdal.env")
        && !out.contains_key("secrets/samba.env")
    {
        return Err(
            "heimdal enabled but no auth-trio secrets are rendered (give heimdal a secrets_ref to the shared samba.sops.yaml)"
                .to_string(),
        );
    }
    Ok(out)
}

pub fn gen_notify(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let sops_path = Path::new(user_persist).join(
        get(get(data, "notify"), "secrets_ref")
            .as_str()
            .unwrap_or(""),
    );
    let dotenv = sops_decrypt_to_dotenv(&sops_path, user_persist)?;
    let required = [
        "REPORT_EMAIL_FROM",
        "REPORT_EMAIL_TO",
        "GMAIL_CLIENT_ID",
        "GMAIL_CLIENT_SECRET",
        "GMAIL_REFRESH_TOKEN",
        "LINE_CHANNEL_TOKEN",
        "LINE_NOTIFY_ID",
    ];
    let mut keys = std::collections::HashSet::new();
    for line in dotenv.split('\n') {
        let l = line;
        if l.contains('=') && !l.starts_with('#') {
            keys.insert(l.split('=').next().unwrap_or("").to_string());
        }
    }
    let missing: Vec<&str> = required
        .into_iter()
        .filter(|k| !keys.contains(*k))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "notify secrets incomplete, missing: {}",
            missing.join(", ")
        ));
    }
    let mut empty = Vec::new();
    for line in dotenv.split('\n') {
        if line.contains('=') && !line.starts_with('#') {
            let (k, v) = line.split_once('=').unwrap();
            if v.trim().is_empty() {
                empty.push(k.to_string());
            }
        }
    }
    if !empty.is_empty() {
        return Err(format!(
            "notify secrets has empty values: {}",
            empty.join(", ")
        ));
    }
    let mut out = GenFiles::new();
    out.insert(
        "secrets/notify.env".to_string(),
        (dotenv.into_bytes(), 0o600),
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
    let key_path = Path::new(user_persist).join(key_ref);
    let blob =
        std::fs::read(&key_path).map_err(|_| format!("admin ssh key not found: {key_ref}"))?;
    let text = String::from_utf8_lossy(&blob);
    let mut first = "";
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        first = line;
        break;
    }
    if first.is_empty()
        || !(first.starts_with("ssh-") || first.starts_with("ecdsa-") || first.starts_with("sk-"))
    {
        return Err(format!("admin ssh key has no key line: {key_ref}"));
    }
    let mut out = GenFiles::new();
    out.insert(
        format!("keys/{user}"),
        (format!("{first}\n").into_bytes(), 0o600),
    );
    Ok(out)
}

pub fn gen_maint(data: &Value) -> Result<GenFiles, String> {
    let maint = get(data, "maintenance");
    let smart = get(maint, "smart");
    let tempmon = get(maint, "tempmon");
    let lines = [
        "# Generated by site-converge from site.yaml (system-persist).".to_string(),
        format!(
            "TEMP_DRIVE_WARN_C={}",
            json_num(tempmon.get("drive_warn_c"))
        ),
        format!("TEMP_CPU_WARN_C={}", json_num(tempmon.get("cpu_warn_c"))),
        format!("FAN_MIN_RPM={}", json_num(maint.get("fan_min_rpm"))),
        format!("SMART_WARN_PENDING={}", json_num(smart.get("warn_pending"))),
        format!(
            "SMART_WARN_REALLOCATED={}",
            json_num(smart.get("warn_reallocated"))
        ),
        format!(
            "SMART_WARN_UNCORRECTABLE={}",
            json_num(smart.get("warn_uncorrectable"))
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
