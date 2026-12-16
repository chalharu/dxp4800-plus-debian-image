//! Canonical site-YAML schema and validator (Rust port of
//! `updater/site_schema.py`).
//!
//! The site YAML is the single source of truth. Validation is
//! fail-closed: any error (or unknown key) aborts the converge with no
//! changes. Error strings preserve the Python needles the test suite
//! asserts on.

use dxp4800_core::py_repr;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;

pub const SCHEMA_VERSION: u64 = 1;

pub const KNOWN_APPS: &[&str] = &[
    "smart",
    "iscsi",
    "borg",
    "samba",
    "kdc",
    "versitygw",
    "ldap",
    "heimdal",
    "lego",
];
pub const KNOWN_NETWORKS: &[&str] = &["none", "host", "pasta"];
pub const ZERO_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn hostname_re() -> Regex {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap()
}
fn user_re() -> Regex {
    Regex::new(r"^[a-z_][a-z0-9_-]{0,31}$").unwrap()
}
fn ifname_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]{1,15}\*?$").unwrap()
}
fn pool_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]+$").unwrap()
}
fn release_re() -> Regex {
    Regex::new(r"^v\d+\.\d+\.\d+(-[A-Za-z0-9.]+)?$").unwrap()
}
fn repo_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$").unwrap()
}
fn ref_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9_./\-]+$").unwrap()
}
fn digest_re() -> Regex {
    Regex::new(r"^ghcr\.io/[a-z0-9_.\-]+/[a-z0-9_.\-]+@sha256:[0-9a-f]{64}$").unwrap()
}
fn tz_re() -> Regex {
    // Exactly the Python shape: Area/Location with an optional third
    // component; a bare zone without a slash is rejected.
    Regex::new(r"^[A-Za-z0-9_+\-]+/[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)?$").unwrap()
}
fn schedule_safe_re() -> Regex {
    Regex::new(r"^[A-Za-z0-9 _\-:/.,*~]+$").unwrap()
}
fn duration_re() -> Regex {
    Regex::new(r"^[0-9]+(s|min|h|d|w)?$").unwrap()
}
fn hex64_re() -> Regex {
    Regex::new(r"^[0-9a-f]{64}$").unwrap()
}
fn is_falsy(value: &Value) -> bool {
    // Python truthiness for the `or {}` shape.
    match value {
        Value::Null => true,
        Value::Bool(false) => true,
        Value::Number(n) => {
            n.as_i64() == Some(0) || n.as_u64() == Some(0) || n.as_f64() == Some(0.0)
        }
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(m) => m.is_empty(),
        Value::Bool(true) => false,
    }
}
fn is_positive_int(value: &Value) -> bool {
    // Python `type(value) is int` (excludes bool) plus the bound.
    match value {
        Value::Number(n) if n.is_i64() => n.as_i64().is_some_and(|v| v > 0),
        Value::Number(n) if n.is_u64() => n.as_u64().is_some_and(|v| v > 0),
        _ => false,
    }
}

fn is_nonnegative_int(value: &Value) -> bool {
    match value {
        Value::Number(n) if n.is_i64() => n.as_i64().is_some_and(|v| v >= 0),
        Value::Number(n) if n.is_u64() => true,
        _ => false,
    }
}

fn rel_path(value: &Value, field: &str, errors: &mut Vec<String>) {
    match value {
        Value::String(s)
            if !s.is_empty() && !s.starts_with(['/', '~']) && !s.split('/').any(|p| p == "..") =>
        {
            let _ = (s, field);
        }
        _ => errors.push(format!("{field}: must be a non-empty relative path")),
    }
}

fn is_bool(value: &Value) -> bool {
    matches!(value, Value::Bool(_))
}

fn check_schedule(value: &Value, field: &str, errors: &mut Vec<String>) {
    let s = match value {
        Value::String(s) if !s.trim().is_empty() => s,
        _ => {
            errors.push(format!("{field}: non-empty schedule"));
            return;
        }
    };
    if s.contains('\n') || s.contains('\r') {
        errors.push(format!("{field}: must not contain newlines"));
        return;
    }
    if !schedule_safe_re().is_match(s) {
        errors.push(format!(
            "{field}: unsafe characters for systemd timer: {s:?}"
        ));
    }
}

fn check_duration(value: &Value, field: &str, errors: &mut Vec<String>) {
    let s = match value {
        Value::String(s) if !s.trim().is_empty() => s,
        _ => {
            errors.push(format!("{field}: non-empty duration"));
            return;
        }
    };
    if s.contains('\n') || s.contains('\r') {
        errors.push(format!("{field}: must not contain newlines"));
        return;
    }
    if !duration_re().is_match(s.trim()) {
        errors.push(format!("{field}: must look like 5min/10s/1h: {s:?}"));
    }
}

fn validate_network(interfaces: &Value, errors: &mut Vec<String>) {
    let map = match interfaces {
        Value::Object(m) if !m.is_empty() => m,
        _ => {
            errors.push("system.network.interfaces: must be a non-empty map".to_string());
            return;
        }
    };
    for (name, cfg) in map {
        if !ifname_re().is_match(name) {
            errors.push(format!(
                "system.network.interfaces: bad interface name {name:?}"
            ));
            continue;
        }
        let cfgmap = match cfg {
            Value::Object(m) => m,
            _ => {
                errors.push(format!("system.network.interfaces.{name}: must be a map"));
                continue;
            }
        };
        for key in cfgmap.keys() {
            if !["dhcp", "address", "gateway", "dns"].contains(&key.as_str()) {
                errors.push(format!(
                    "system.network.interfaces.{name}: unknown key {key:?}"
                ));
            }
        }
        let dhcp_val = cfgmap.get("dhcp").unwrap_or(&Value::Bool(false));
        if !is_bool(dhcp_val) {
            errors.push(format!(
                "system.network.interfaces.{name}.dhcp: must be a boolean"
            ));
        }
        let dhcp = dhcp_val == &Value::Bool(true);
        let address = cfgmap.get("address");
        if dhcp && address.is_some() {
            errors.push(format!(
                "system.network.interfaces.{name}: dhcp and address conflict"
            ));
        }
        if !dhcp && address.is_none() {
            errors.push(format!(
                "system.network.interfaces.{name}: need dhcp: true or address"
            ));
        }
        if let Some(Value::String(addr)) = address {
            if parse_ip_interface(addr).is_none() {
                errors.push(format!(
                    "system.network.interfaces.{name}.address: bad CIDR {addr:?}"
                ));
            }
        } else if let Some(other) = address {
            errors.push(format!(
                "system.network.interfaces.{name}.address: bad CIDR {}",
                py_repr(other)
            ));
        }
        if let Some(gateway) = cfgmap.get("gateway") {
            match gateway {
                Value::String(g) if parse_ip_addr(g).is_some() => {}
                _ => errors.push(format!(
                    "system.network.interfaces.{name}.gateway: bad IP {}",
                    py_repr(gateway)
                )),
            }
        }
        match cfgmap.get("dns") {
            None => {
                if address.is_some() {
                    errors.push(format!(
                        "system.network.interfaces.{name}.dns: need a non-empty list"
                    ));
                }
            }
            Some(Value::Array(list)) if address.is_some() && list.is_empty() => {
                errors.push(format!(
                    "system.network.interfaces.{name}.dns: need a non-empty list"
                ));
            }
            Some(Value::Array(list)) => {
                for server in list {
                    match server {
                        Value::String(s) if parse_ip_addr(s).is_some() => {}
                        _ => errors.push(format!(
                            "system.network.interfaces.{name}.dns: bad IP {}",
                            py_repr(server)
                        )),
                    }
                }
            }
            Some(other) => {
                let _ = other;
                errors.push(format!(
                    "system.network.interfaces.{name}.dns: must be a list"
                ));
            }
        }
    }
}

/// Parse an IP address (v4/v6, no zone ids, no leading-zero octets).
pub fn parse_ip_addr(s: &str) -> Option<std::net::IpAddr> {
    if s.is_empty() || s.contains('%') {
        return None;
    }
    // Reject leading-zero IPv4 octets (Python ipaddress does).
    if s.contains('.') && !s.contains(':') {
        for part in s.split('.') {
            if part.len() > 1 && part.starts_with('0') && part.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
    }
    s.parse::<std::net::IpAddr>().ok()
}

/// Parse a CIDR interface address (address/prefix).
pub fn parse_ip_interface(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, prefix) = s.split_once('/')?;
    let ip = parse_ip_addr(addr)?;
    let bits: u8 = prefix.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return None;
    }
    Some((ip, bits))
}

fn validate_apps(apps: &Value, errors: &mut Vec<String>) {
    let list = match apps {
        Value::Array(l) => l,
        _ => {
            errors.push("apps: must be a list".to_string());
            return;
        }
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for (index, app) in list.iter().enumerate() {
        let wh = format!("apps[{index}]");
        let map = match app {
            Value::Object(m) => m,
            _ => {
                errors.push(format!("{wh}: must be a map"));
                continue;
            }
        };
        for key in map.keys() {
            match key.as_str() {
                "name" | "image" | "enabled" | "params" | "secrets_ref" => {}
                "network" | "devices" | "capabilities" | "config" => {
                    errors.push(format!(
                        "{wh}.{key}: removed (declaration-fixed; see docs/app-image-contract.md §4)"
                    ));
                }
                _ => errors.push(format!("{wh}: unknown key {key:?}")),
            }
        }
        let name = map.get("name").and_then(Value::as_str);
        match name {
            Some(n) if KNOWN_APPS.contains(&n) => {
                if !seen.insert(n) {
                    errors.push(format!("{wh}.name: duplicate app {n:?}"));
                }
            }
            _ => errors.push(format!("{wh}.name: must be one of {KNOWN_APPS:?}")),
        }
        match map.get("image") {
            Some(Value::String(image)) if digest_re().is_match(image) => {
                if is_zero_digest(image) {
                    if map.get("enabled") == Some(&Value::Bool(true)) {
                        errors.push(format!("{wh}.image: placeholder digest is not deployable"));
                    }
                } else if let Some(n) = name
                    && KNOWN_APPS.contains(&n)
                    && let Ok(want) = super::app_contract::expected_image_repo(n)
                {
                    let have = image.split('@').next().unwrap_or("");
                    if have != want {
                        errors.push(format!(
                                    "{wh}.image: repo must be {want} (declaration-fixed; only the digest is site-settable)"
                                ));
                    }
                }
            }
            _ => errors.push(format!(
                "{wh}.image: must be ghcr.io/<org>/<app>@sha256:<64hex>"
            )),
        }
        match map.get("enabled") {
            Some(Value::Bool(_)) => {}
            _ => errors.push(format!("{wh}.enabled: must be a boolean")),
        }
        if map.get("enabled") == Some(&Value::Bool(true))
            && let Some(n) = name
            && KNOWN_APPS.contains(&n)
            && let Ok(decl) = super::app_contract::load_declaration(n)
            && decl.get("enableable") == Some(&Value::Bool(false))
        {
            errors.push(format!("{wh}.enabled: {n} is a stub and cannot be enabled"));
        }
        if let Some(n) = name
            && KNOWN_APPS.contains(&n)
        {
            // `params = app.get("params", {}) or {}`: falsy values
            // (null/false/0/""/[]/{}) all mean "no params".
            let params = match map.get("params") {
                Some(v) if !is_falsy(v) => v.clone(),
                _ => Value::Object(Default::default()),
            };
            for problem in super::app_contract::validate_site_params(n, &params) {
                errors.push(format!("{wh}.{problem}"));
            }
        }
        if let Some(secrets_ref) = map.get("secrets_ref") {
            match secrets_ref {
                Value::String(s) if s.ends_with(".sops.yaml") => {
                    if !s.starts_with("secrets/") {
                        errors.push(format!(
                            "{wh}.secrets_ref: must live directly under secrets/"
                        ));
                    } else if s["secrets/".len()..].contains('/') {
                        errors.push(format!(
                            "{wh}.secrets_ref: no subdirectories (fetch allowlist)"
                        ));
                    } else {
                        rel_path(secrets_ref, &format!("{wh}.secrets_ref"), errors);
                    }
                }
                _ => errors.push(format!("{wh}.secrets_ref: must be a *.sops.yaml reference")),
            }
            if name == Some("smart") {
                errors.push(format!("{wh}.secrets_ref: smart takes no secrets (thresholds live under maintenance.smart)"));
            }
        }
    }
    // Cross-app identity coherence (fail closed at converge, not at 3am
    // with a realm/suffix split-brain): the auth trio must agree on the
    // realm, and ldap/heimdal must share the directory suffix.
    {
        let enabled_param = |app: &str, key: &str| -> Option<String> {
            list.iter()
                .filter_map(|a| a.as_object())
                .find(|m| {
                    m.get("name").and_then(Value::as_str) == Some(app)
                        && m.get("enabled") == Some(&Value::Bool(true))
                })
                .and_then(|m| m.get("params"))
                .and_then(|p| p.get(key))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let realms: Vec<(&str, Option<String>)> = ["ldap", "heimdal", "samba"]
            .iter()
            .map(|a| (*a, enabled_param(a, "realm")))
            .collect();
        let present: Vec<(&str, String)> = realms
            .iter()
            .filter_map(|(a, r)| r.clone().map(|v| (*a, v)))
            .collect();
        for w in present.windows(2) {
            if w[0].1 != w[1].1 {
                errors.push(format!(
                    "apps: realm mismatch ({}={:?} vs {}={:?}; the auth trio must share one realm)",
                    w[0].0, w[0].1, w[1].0, w[1].1
                ));
            }
        }
        match (enabled_param("ldap", "suffix"), enabled_param("heimdal", "suffix")) {
            (Some(l), Some(h)) if l != h => errors.push(format!(
                "apps: suffix mismatch (ldap={l:?} vs heimdal={h:?}; directory and KDC must share one suffix)"
            )),
            _ => {}
        }
        // MIT kdc is legacy (alpha.15.1): it must never serve
        // alongside the Heimdal KDC (split-brain realm). New
        // deployments use heimdal; alpha.16 removes the kdc app.
        let kdc_on = list.iter().filter_map(|a| a.as_object()).any(|m| {
            m.get("name").and_then(Value::as_str) == Some("kdc")
                && m.get("enabled") == Some(&Value::Bool(true))
        });
        let heimdal_on = list.iter().filter_map(|a| a.as_object()).any(|m| {
            m.get("name").and_then(Value::as_str) == Some("heimdal")
                && m.get("enabled") == Some(&Value::Bool(true))
        });
        if kdc_on && heimdal_on {
            errors.push(
                "apps: kdc (MIT legacy) must not be enabled together with heimdal (split-brain realm; use heimdal, removal in alpha.16)"
                    .to_string(),
            );
        }
    }
}

fn is_zero_digest(image: &str) -> bool {
    image.contains(&ZERO_DIGEST["sha256:".len()..])
}

/// Validate a decoded site document. Returns error strings (empty = OK).
pub fn validate(data: &Value) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let top = match data {
        Value::Object(m) => m,
        _ => return vec!["top level: must be a map".to_string()],
    };
    let allowed = [
        "schema_version",
        "pause",
        "system",
        "storage",
        "base_image",
        "reboot_policy",
        "fetch",
        "apps",
        "maintenance",
        "notify",
        "prune",
    ];
    for key in top.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(format!("top level: unknown key {key:?}"));
        }
    }
    for key in allowed {
        if !top.contains_key(key) {
            errors.push(format!("top level: missing key {key:?}"));
        }
    }
    if !errors.is_empty() {
        return errors;
    }
    if top.get("schema_version") != Some(&Value::from(SCHEMA_VERSION)) {
        errors.push(format!(
            "schema_version: must be {SCHEMA_VERSION}, got {}",
            py_repr(top.get("schema_version").unwrap_or(&Value::Null))
        ));
    }
    if !top.get("pause").map(is_bool).unwrap_or(false) {
        errors.push("pause: must be a boolean".to_string());
    }
    validate_system(top.get("system").unwrap_or(&Value::Null), &mut errors);
    validate_storage(top.get("storage").unwrap_or(&Value::Null), &mut errors);
    validate_base_image(top.get("base_image").unwrap_or(&Value::Null), &mut errors);
    match top.get("reboot_policy").and_then(Value::as_str) {
        Some("manual") | Some("maintenance-window") | Some("immediate") => {}
        _ => errors
            .push("reboot_policy: must be manual, maintenance-window or immediate".to_string()),
    }
    validate_fetch(top.get("fetch").unwrap_or(&Value::Null), &mut errors);
    validate_apps(top.get("apps").unwrap_or(&Value::Null), &mut errors);
    validate_maintenance(top.get("maintenance").unwrap_or(&Value::Null), &mut errors);
    validate_notify(top.get("notify").unwrap_or(&Value::Null), &mut errors);
    validate_prune(top.get("prune").unwrap_or(&Value::Null), &mut errors);
    errors
}

fn validate_system(system: &Value, errors: &mut Vec<String>) {
    let map = match system {
        Value::Object(m) => m,
        _ => {
            errors.push("system: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "hostname",
            "timezone",
            "admin",
            "network",
            "zfs_arc_max",
            "zram_size_mb",
        ]
        .contains(&key.as_str())
        {
            errors.push(format!("system: unknown key {key:?}"));
        }
    }
    match map.get("hostname") {
        Some(Value::String(h)) if hostname_re().is_match(h) => {}
        _ => errors
            .push("system.hostname: must match ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$".to_string()),
    }
    match map.get("timezone") {
        Some(Value::String(t)) if tz_re().is_match(t) => {}
        _ => errors.push("system.timezone: must look like Area/Location".to_string()),
    }
    match map.get("admin") {
        Some(Value::Object(admin)) => {
            for key in admin.keys() {
                if key != "user" && key != "ssh_key_ref" {
                    errors.push(format!("system.admin: unknown key {key:?}"));
                }
            }
            match admin.get("user") {
                Some(Value::String(u)) if user_re().is_match(u) => {}
                _ => errors.push("system.admin.user: bad unix name".to_string()),
            }
            rel_path(
                admin.get("ssh_key_ref").unwrap_or(&Value::Null),
                "system.admin.ssh_key_ref",
                errors,
            );
            if admin.get("ssh_key_ref").and_then(Value::as_str) != Some("admin.pub") {
                errors.push(
                    "system.admin.ssh_key_ref: must be \"admin.pub\" (fetch allowlist)".to_string(),
                );
            }
        }
        _ => errors.push("system.admin: must be a map".to_string()),
    }
    match map.get("network") {
        Some(Value::Object(net)) => {
            for key in net.keys() {
                if key != "interfaces" {
                    errors.push(format!("system.network: unknown key {key:?}"));
                }
            }
            validate_network(net.get("interfaces").unwrap_or(&Value::Null), errors);
        }
        _ => errors.push("system.network: must be a map".to_string()),
    }
    for key in ["zfs_arc_max", "zram_size_mb"] {
        if !map.get(key).map(is_positive_int).unwrap_or(false) {
            errors.push(format!("system.{key}: must be a positive integer"));
        }
    }
}

fn validate_storage(storage: &Value, errors: &mut Vec<String>) {
    let map = match storage {
        Value::Object(m) => m,
        _ => {
            errors.push("storage: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "pools",
            "mountpoints",
            "datasets_ref",
            "snapshot_policy_ref",
        ]
        .contains(&key.as_str())
        {
            errors.push(format!("storage: unknown key {key:?}"));
        }
    }
    match map.get("pools") {
        Some(Value::Array(pools))
            if pools
                .iter()
                .all(|p| matches!(p, Value::String(s) if pool_re().is_match(s))) =>
        {
            let _ = pools;
        }
        _ => errors.push(
            "storage.pools: need a list of pool names (may be empty: gates nothing)".to_string(),
        ),
    }
    match map.get("mountpoints") {
        Some(Value::Array(points))
            if !points.is_empty()
                && points
                    .iter()
                    .all(|m| matches!(m, Value::String(s) if s.starts_with('/'))) =>
        {
            let _ = points;
        }
        _ => errors.push("storage.mountpoints: need absolute paths".to_string()),
    }
    for key in ["datasets_ref", "snapshot_policy_ref"] {
        let Some(r) = map.get(key) else { continue };
        rel_path(r, &format!("storage.{key}"), errors);
        let Value::String(refstr) = r else { continue };
        let (want_zfs, want_root) = if key == "datasets_ref" {
            ("zfs/datasets.yaml", "datasets.yaml")
        } else {
            ("zfs/snapshot-policy.yaml", "snapshot-policy.yaml")
        };
        if refstr != want_zfs && refstr != want_root {
            errors.push(format!("storage.{key}: must be {want_zfs:?} (deprecated {want_root:?} still accepted) (fetch allowlist)"));
        }
    }
}

fn validate_base_image(base: &Value, errors: &mut Vec<String>) {
    let map = match base {
        Value::Object(m) => m,
        _ => {
            errors.push("base_image: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if key != "release" && key != "sha256" {
            errors.push(format!("base_image: unknown key {key:?}"));
        }
    }
    match map.get("release") {
        Some(Value::String(r)) if release_re().is_match(r) => {}
        _ => errors.push("base_image.release: must look like v0.1.0-alpha.13".to_string()),
    }
    if let Some(pin) = map.get("sha256") {
        match pin {
            Value::String(s) if hex64_re().is_match(s) => {}
            _ => errors.push("base_image.sha256: must be 64 lowercase hex".to_string()),
        }
    }
}

fn validate_fetch(fetch: &Value, errors: &mut Vec<String>) {
    let map = match fetch {
        Value::Object(m) => m,
        _ => {
            errors.push("fetch: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "repo",
            "ref",
            "on_calendar",
            "app_id",
            "client_id",
            "installation_id",
        ]
        .contains(&key.as_str())
        {
            errors.push(format!("fetch: unknown key {key:?}"));
        }
    }
    match map.get("repo") {
        Some(Value::String(r)) if repo_re().is_match(r) => {}
        _ => errors.push("fetch.repo: must look like owner/name".to_string()),
    }
    match map.get("ref") {
        Some(Value::String(r)) if !r.is_empty() && ref_re().is_match(r) => {}
        _ => errors.push("fetch.ref: must be a non-empty branch or tag".to_string()),
    }
    check_schedule(
        map.get("on_calendar").unwrap_or(&Value::Null),
        "fetch.on_calendar",
        errors,
    );
    for key in ["app_id", "installation_id"] {
        if let Some(v) = map.get(key)
            && !is_positive_int(v)
        {
            errors.push(format!("fetch.{key}: must be a positive integer"));
        }
    }
    if let Some(client_id) = map.get("client_id") {
        match client_id {
            Value::String(s) if !s.trim().is_empty() => {}
            _ => errors.push("fetch.client_id: must be a non-empty string".to_string()),
        }
    }
}

fn validate_maintenance(maintenance: &Value, errors: &mut Vec<String>) {
    let map = match maintenance {
        Value::Object(m) => m,
        _ => {
            errors.push("maintenance: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if !["smart", "scrub", "tempmon", "backup", "fan_min_rpm"].contains(&key.as_str()) {
            errors.push(format!("maintenance: unknown key {key:?}"));
        }
    }
    match map.get("smart") {
        Some(Value::Object(smart)) => {
            for key in smart.keys() {
                if ![
                    "on_calendar",
                    "on_boot",
                    "warn_pending",
                    "warn_reallocated",
                    "warn_uncorrectable",
                ]
                .contains(&key.as_str())
                {
                    errors.push(format!("maintenance.smart: unknown key {key:?}"));
                }
            }
            check_schedule(
                smart.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.smart.on_calendar",
                errors,
            );
            if !smart.get("on_boot").map(is_bool).unwrap_or(false) {
                errors.push("maintenance.smart.on_boot: must be a boolean".to_string());
            }
            for key in ["warn_pending", "warn_reallocated", "warn_uncorrectable"] {
                if !smart.get(key).map(is_nonnegative_int).unwrap_or(false) {
                    errors.push(format!("maintenance.smart.{key}: non-negative integer"));
                }
            }
        }
        _ => errors.push("maintenance.smart: must be a map".to_string()),
    }
    match map.get("scrub") {
        Some(Value::Object(scrub)) => {
            for key in scrub.keys() {
                if key != "on_calendar" {
                    errors.push(format!("maintenance.scrub: unknown key {key:?}"));
                }
            }
            check_schedule(
                scrub.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.scrub.on_calendar",
                errors,
            );
        }
        _ => errors.push("maintenance.scrub: must be a map".to_string()),
    }
    match map.get("backup") {
        Some(Value::Object(backup)) => {
            for key in backup.keys() {
                if key != "on_calendar" {
                    errors.push(format!("maintenance.backup: unknown key {key:?}"));
                }
            }
            check_schedule(
                backup.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.backup.on_calendar",
                errors,
            );
        }
        _ => errors.push("maintenance.backup: must be a map".to_string()),
    }
    match map.get("tempmon") {
        Some(Value::Object(tempmon)) => {
            for key in tempmon.keys() {
                if !["interval", "drive_warn_c", "cpu_warn_c"].contains(&key.as_str()) {
                    errors.push(format!("maintenance.tempmon: unknown key {key:?}"));
                }
            }
            check_duration(
                tempmon.get("interval").unwrap_or(&Value::Null),
                "maintenance.tempmon.interval",
                errors,
            );
            for key in ["drive_warn_c", "cpu_warn_c"] {
                match tempmon.get(key) {
                    Some(Value::Number(n)) if n.is_f64() || n.is_i64() || n.is_u64() => {}
                    _ => errors.push(format!("maintenance.tempmon.{key}: must be a number")),
                }
            }
        }
        _ => errors.push("maintenance.tempmon: must be a map".to_string()),
    }
    if !map
        .get("fan_min_rpm")
        .map(is_nonnegative_int)
        .unwrap_or(false)
    {
        errors.push("maintenance.fan_min_rpm: non-negative integer".to_string());
    }
}

fn validate_notify(notify: &Value, errors: &mut Vec<String>) {
    let map = match notify {
        Value::Object(m) => m,
        _ => {
            errors.push("notify: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if key != "secrets_ref" {
            errors.push(format!("notify: unknown key {key:?}"));
        }
    }
    match map.get("secrets_ref") {
        Some(Value::String(s)) if s.ends_with(".sops.yaml") => {
            if !s.starts_with("secrets/") {
                errors.push("notify.secrets_ref: must live directly under secrets/".to_string());
            } else if s["secrets/".len()..].contains('/') {
                errors.push("notify.secrets_ref: no subdirectories (fetch allowlist)".to_string());
            } else {
                rel_path(
                    map.get("secrets_ref").unwrap(),
                    "notify.secrets_ref",
                    errors,
                );
            }
        }
        _ => errors.push("notify.secrets_ref: must be a *.sops.yaml reference".to_string()),
    }
}

fn validate_prune(prune: &Value, errors: &mut Vec<String>) {
    let map = match prune {
        Value::Object(m) => m,
        _ => {
            errors.push("prune: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if key != "disk_pressure_threshold_percent" {
            errors.push(format!("prune: unknown key {key:?}"));
        }
    }
    match map.get("disk_pressure_threshold_percent") {
        Some(Value::Number(n)) => {
            let ok = n.as_u64().is_some_and(|v| (1..=99).contains(&v))
                || n.as_i64().is_some_and(|v| (1..=99).contains(&v));
            if !ok {
                errors.push("prune.disk_pressure_threshold_percent: integer 1..99".to_string());
            }
        }
        _ => errors.push("prune.disk_pressure_threshold_percent: integer 1..99".to_string()),
    }
}

/// Load YAML with duplicate-key rejection (fail-closed on dup keys).
/// Duplicate map keys are almost always operator typos; PyYAML would
/// silently keep the last, so refuse them here.
pub fn load_yaml_no_dup(text: &str) -> Result<Value, String> {
    use serde_saphyr::Options;
    let mut opts = Options::default();
    opts.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    serde_saphyr::from_str_with_options::<Value>(text, opts).map_err(|e| format!("{e}"))
}
