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

mod scalars;
pub(crate) use scalars::{
    app_name_re, check_duration, check_schedule, digest_re, hex64_re, hostname_re, ifname_re,
    is_bool, is_falsy, is_nonnegative_int, is_positive_int, pool_re, ref_re, rel_path, release_re,
    repo_re, tz_re, user_re,
};
mod sections;
pub(crate) use sections::{
    validate_base_image, validate_fetch, validate_maintenance, validate_notify, validate_prune,
    validate_storage, validate_system,
};
mod releases;
pub use releases::{compare_releases, release_is_downgrade, release_is_newer};

pub const SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagKind {
    Fatal,
    UnknownKey,
    MissingKey,
    UnknownParam,
    ContractExpression,
    FutureSchemaVersion,
}

#[derive(Debug, Clone)]
pub struct Diag {
    pub kind: DiagKind,
    pub message: String,
}

impl Diag {
    pub fn is_forward_compatible(&self, data: &Value) -> bool {
        let future_schema = data
            .get("schema_version")
            .and_then(Value::as_u64)
            .is_some_and(|v| v > SCHEMA_VERSION);
        match self.kind {
            DiagKind::Fatal => false,
            DiagKind::FutureSchemaVersion => future_schema,
            DiagKind::MissingKey => future_schema,
            DiagKind::UnknownKey | DiagKind::UnknownParam | DiagKind::ContractExpression => true,
        }
    }
}

#[derive(Debug, Default)]
pub struct Errors {
    pub items: Vec<Diag>,
}

impl Errors {
    pub fn push(&mut self, message: String) {
        self.items.push(Diag {
            kind: DiagKind::Fatal,
            message,
        });
    }
    pub fn forward(&mut self, kind: DiagKind, message: String) {
        self.items.push(Diag { kind, message });
    }
    fn into_messages(self) -> Vec<String> {
        self.items.into_iter().map(|d| d.message).collect()
    }
}

pub const KNOWN_NETWORKS: &[&str] = &["none", "host", "pasta", "bridge"];
pub const ZERO_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// Deprecated transitional placeholder: the only plaintext dead-man value
/// still accepted (treated as unset). Any other plaintext URL is rejected.
pub const HEALTHCHECKS_PLACEHOLDER: &str =
    "https://hc-ping.com/00000000-0000-0000-0000-000000000000";

fn validate_network(interfaces: &Value, errors: &mut Errors) {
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
                errors.forward(
                    DiagKind::UnknownKey,
                    format!("system.network.interfaces.{name}: unknown key {key:?}"),
                );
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

fn effective_param(contract: &Value, app: &Value, key: &str) -> Option<Value> {
    if let Some(v) = app
        .get("params")
        .and_then(Value::as_object)
        .and_then(|m| m.get(key))
    {
        return Some(v.clone());
    }
    super::app_contract::declared_param(contract, key)
        .and_then(|entry| entry.get("default"))
        .cloned()
}

fn enabled_app<'a>(apps: &'a Value, name: &str) -> Option<&'a Value> {
    apps.as_array()?.iter().find(|a| {
        a.get("name").and_then(Value::as_str) == Some(name)
            && a.get("enabled") == Some(&Value::Bool(true))
    })
}

fn validate_apps_with_store(
    apps: &Value,
    store: &super::app_contract::ContractStore,
    errors: &mut Errors,
    collect_app_errors: bool,
    app_errors: &mut Errors,
) {
    let list = match apps {
        Value::Array(l) => l,
        _ => {
            errors.push("apps: must be a list".to_string());
            return;
        }
    };
    let mut seen: HashSet<String> = HashSet::new();
    // Per-app resolved contracts for generic cross-app checks.
    let mut resolved: Vec<(String, Value, Value)> = Vec::new();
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
                "name" | "image" | "enabled" | "params" | "secrets_ref" | "drain" => {}
                "network" | "devices" | "capabilities" | "config" => {
                    errors.push(format!(
                        "{wh}.{key}: removed (declaration-fixed; see docs/app-image-contract.md §4)"
                    ));
                }
                _ => errors.forward(DiagKind::UnknownKey, format!("{wh}: unknown key {key:?}")),
            }
        }
        let name = map.get("name").and_then(Value::as_str);
        match name {
            Some(n) if app_name_re().is_match(n) => {
                if !seen.insert(n.to_string()) {
                    errors.push(format!("{wh}.name: duplicate app {n:?}"));
                }
            }
            _ => errors.push(format!(
                "{wh}.name: must be a lowercase app name (contract-supplied, no hardcoded list)"
            )),
        }
        let image = map.get("image").and_then(Value::as_str);
        match image {
            Some(img) if digest_re().is_match(img) => {
                if is_zero_digest(img) && map.get("enabled") == Some(&Value::Bool(true)) {
                    errors.push(format!("{wh}.image: placeholder digest is not deployable"));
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
        // Resolve the image contract (production: digest-pinned image;
        // repo checkout/tests: tools/tool-images). Unknown apps are now
        // defined solely by the contract inside the image.
        // NAS-93: a disabled app is excluded from convergence entirely
        // (no contract read, no image fetch, no generation), so the
        // converge (collect) path skips even the resolution — a disabled
        // app with a locally missing image must never produce a
        // repeating "image not known" error. Strict validation keeps
        // resolving (its job is judging the declaration text itself,
        // not converging it).
        let mut app_contract: Option<Value> = None;
        let converge_excluded =
            collect_app_errors && map.get("enabled") != Some(&Value::Bool(true));
        if let Some(n) = name
            && app_name_re().is_match(n)
            && !converge_excluded
        {
            let img = image.unwrap_or("");
            let placeholder = is_zero_digest(img);
            match store.resolve_diag(n, img) {
                Ok(c) => {
                    if !placeholder
                        && let Ok(want) =
                            super::app_contract::expected_image_repo_from_contract(&c.decl)
                    {
                        let have = img.split('@').next().unwrap_or("");
                        if have != want {
                            errors.push(format!(
                                "{wh}.image: repo must be {want} (contract-determined; only the digest is site-settable)"
                            ));
                        }
                    }
                    if map.get("enabled") == Some(&Value::Bool(true))
                        && c.decl.get("enableable") == Some(&Value::Bool(false))
                    {
                        errors.push(format!("{wh}.enabled: {n} is a stub and cannot be enabled"));
                    }
                    let params = match map.get("params") {
                        Some(v) if !is_falsy(v) => v.clone(),
                        _ => Value::Object(Default::default()),
                    };
                    for diag in super::app_contract::validate_params_with_contract_diags(
                        n, &c.decl, &params,
                    ) {
                        match diag.kind {
                            super::app_contract::ParamDiagKind::UnknownParam => errors
                                .forward(DiagKind::UnknownParam, format!("{wh}.{}", diag.message)),
                            super::app_contract::ParamDiagKind::InvalidValue => {
                                errors.push(format!("{wh}.{}", diag.message));
                            }
                        }
                    }
                    if let Err(e) = crate::entry::resolve_drain_policy(n, &c.decl, map.get("drain"))
                    {
                        errors.push(format!("{wh}.drain: {e}"));
                    }
                    if map.get("secrets_ref").is_some() && c.decl.get("secrets").is_none() {
                        errors.push(format!(
                            "{wh}.secrets_ref: {n} takes no secrets (contract has no secrets block)"
                        ));
                    }
                    if map.get("secrets_ref").is_some()
                        && c.decl.get("model").and_then(Value::as_str) == Some("plugin")
                    {
                        errors.push(format!(
                            "{wh}.secrets_ref: plugin {n} takes no per-app envelope (global notify.secrets_ref owns the channel envelopes)"
                        ));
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
                            _ => errors
                                .push(format!("{wh}.secrets_ref: must be a *.sops.yaml reference")),
                        }
                    }
                    resolved.push((n.to_string(), app.clone(), c.decl.clone()));
                    app_contract = Some(c.decl);
                }
                Err(e) => {
                    // Per-app contract failures are loud but do not block
                    // other apps during converge; strict validation keeps
                    // them as errors. Corrupt/unsupported contracts are
                    // Fatal; only an unavailable contract is forward-
                    // compatible (a newer declaration may reference a new
                    // app/contract expression before pre-pull).
                    use super::app_contract::ContractErrorKind;
                    let forward = matches!(
                        e.kind,
                        ContractErrorKind::NotFound | ContractErrorKind::ImageUnavailable
                    );
                    if map.get("enabled") == Some(&Value::Bool(true)) {
                        if collect_app_errors {
                            if forward {
                                app_errors.forward(
                                    DiagKind::ContractExpression,
                                    format!("app {n}: contract: {}", e.message),
                                );
                            } else {
                                app_errors.push(format!("app {n}: contract: {}", e.message));
                            }
                        } else if forward {
                            errors.forward(
                                DiagKind::ContractExpression,
                                format!("{wh}: contract: {}", e.message),
                            );
                        } else {
                            errors.push(format!("{wh}: contract: {}", e.message));
                        }
                    } else if !placeholder && !collect_app_errors {
                        if forward {
                            errors.forward(
                                DiagKind::ContractExpression,
                                format!("{wh}: contract: {}", e.message),
                            );
                        } else {
                            errors.push(format!("{wh}: contract: {}", e.message));
                        }
                    }
                }
            }
        }
        let _ = app_contract;
    }
    // Generic contract-driven cross-app coherence (requires_match and
    // conflicts): no app names are hardcoded in the site engine.
    let mut cross: Vec<String> = Vec::new();
    for (app_name, app_doc, contract) in &resolved {
        if app_doc.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        if let Some(reqs) = contract.get("requires_match").and_then(Value::as_array) {
            for req in reqs {
                let other_name = req.get("app").and_then(Value::as_str).unwrap_or("");
                let param = req.get("param").and_then(Value::as_str).unwrap_or("");
                if other_name.is_empty() || param.is_empty() {
                    continue;
                }
                let Some(other_doc) = enabled_app(apps, other_name) else {
                    continue;
                };
                let Some((_, _, other_contract)) =
                    resolved.iter().find(|(n, _, _)| n == other_name)
                else {
                    continue;
                };
                let a = effective_param(contract, app_doc, param);
                let b = effective_param(other_contract, other_doc, param);
                if let (Some(a), Some(b)) = (a, b)
                    && a != b
                {
                    let msg = format!(
                        "apps: {param} mismatch ({app_name}.{param}={a} vs {other_name}.{param}={b}; contract requires_match)"
                    );
                    if !cross.contains(&msg) {
                        cross.push(msg);
                    }
                }
            }
        }
        if let Some(conflicts) = contract.get("conflicts").and_then(Value::as_array) {
            for c in conflicts {
                if let Some(other) = c.as_str()
                    && enabled_app(apps, other).is_some()
                {
                    cross.push(format!(
                        "apps: {app_name} conflicts with {other} (contract conflicts)"
                    ));
                }
            }
        }
    }
    for e in cross {
        if !errors.items.iter().any(|d| d.message == e) {
            errors.push(e);
        }
    }
}

#[allow(dead_code)]
fn validate_apps(apps: &Value, errors: &mut Errors) {
    let store = super::app_contract::ContractStore::default();
    let mut app_errors = Errors::default();
    validate_apps_with_store(apps, &store, errors, false, &mut app_errors);
}

fn is_zero_digest(image: &str) -> bool {
    image.contains(&ZERO_DIGEST["sha256:".len()..])
}

/// Validate a decoded site document against an explicit resolver.
pub fn validate(data: &Value) -> Vec<String> {
    let store = super::app_contract::ContractStore::default();
    validate_with_store(data, &store)
}

/// Validate a decoded site document against an explicit resolver.
pub fn validate_with_store(
    data: &Value,
    store: &super::app_contract::ContractStore,
) -> Vec<String> {
    validate_impl(data, store, false).0.into_messages()
}

/// Converge-time validation: structural errors are fatal, while contract
/// resolution failures are returned per app so other apps can converge
/// and the run ends degraded (never a silent success).
pub fn validate_for_converge_with_store(
    data: &Value,
    store: &super::app_contract::ContractStore,
) -> (Vec<String>, Vec<String>) {
    let (e, a) = validate_impl(data, store, true);
    (e.into_messages(), a.into_messages())
}

/// Structured converge-time diagnostics: forward compatibility checks use
/// DiagKind, never error-string substring matching.
pub fn validate_for_converge_diags(
    data: &Value,
    store: &super::app_contract::ContractStore,
) -> (Vec<Diag>, Vec<Diag>) {
    let (e, a) = validate_impl(data, store, true);
    (e.items, a.items)
}

/// Top-level keys not known to this Base's schema.
pub fn unknown_top_level_keys(data: &Value) -> Vec<String> {
    const ALLOWED: &[&str] = &[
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
        "healthchecks_url",
        "healthchecks_ref",
    ];
    data.as_object()
        .map(|m| {
            m.keys()
                .filter(|k| !ALLOWED.contains(&k.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn validate_impl(
    data: &Value,
    store: &super::app_contract::ContractStore,
    collect_app_errors: bool,
) -> (Errors, Errors) {
    let mut errors = Errors::default();
    let mut app_errors = Errors::default();
    let top = match data {
        Value::Object(m) => m,
        _ => {
            errors.push("top level: must be a map".to_string());
            return (errors, app_errors);
        }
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
        "healthchecks_url",
        "healthchecks_ref",
    ];
    let mut structural = Errors::default();
    for key in top.keys() {
        if !allowed.contains(&key.as_str()) {
            structural.forward(
                DiagKind::UnknownKey,
                format!("top level: unknown key {key:?}"),
            );
        }
    }
    // Alpha.16.1: the dead-man heartbeat keys are optional (heartbeat
    // disabled when neither is set; the sops reference owns the live URL).
    // All other top-level keys remain required.
    for key in allowed {
        if key == "healthchecks_url" || key == "healthchecks_ref" {
            continue;
        }
        if !top.contains_key(key) {
            structural.forward(
                DiagKind::MissingKey,
                format!("top level: missing key {key:?}"),
            );
        }
    }
    // Immutable bootstrap fields are validated ALWAYS — even when unknown
    // keys/sections are present for forward compatibility. A corrupt
    // schema_version/base_image must never be swallowed by a forward
    // classification driven by an unrelated unknown key.
    if let Some(v) = top.get("schema_version")
        && v != &Value::from(SCHEMA_VERSION)
    {
        let msg = format!(
            "schema_version: must be {SCHEMA_VERSION}, got {}",
            py_repr(v)
        );
        if v.as_u64().is_some_and(|n| n > SCHEMA_VERSION) {
            errors.forward(DiagKind::FutureSchemaVersion, msg);
        } else {
            errors.push(msg);
        }
    }
    if let Some(base) = top.get("base_image") {
        validate_base_image(base, &mut errors);
    }
    let present = |key: &str| top.contains_key(key);
    if present("pause") && !top.get("pause").map(is_bool).unwrap_or(false) {
        errors.push("pause: must be a boolean".to_string());
    }
    if present("system") {
        validate_system(top.get("system").unwrap_or(&Value::Null), &mut errors);
    }
    if present("storage") {
        validate_storage(top.get("storage").unwrap_or(&Value::Null), &mut errors);
    }
    if present("reboot_policy") {
        match top.get("reboot_policy").and_then(Value::as_str) {
            Some("manual") | Some("maintenance-window") | Some("immediate") => {}
            _ => errors
                .push("reboot_policy: must be manual, maintenance-window or immediate".to_string()),
        }
    }
    if present("fetch") {
        validate_fetch(top.get("fetch").unwrap_or(&Value::Null), &mut errors);
    }
    if present("apps") {
        validate_apps_with_store(
            top.get("apps").unwrap_or(&Value::Null),
            store,
            &mut errors,
            collect_app_errors,
            &mut app_errors,
        );
    }
    if present("maintenance") {
        validate_maintenance(top.get("maintenance").unwrap_or(&Value::Null), &mut errors);
    }
    if present("notify") {
        validate_notify(top.get("notify").unwrap_or(&Value::Null), &mut errors);
    }
    if present("prune") {
        validate_prune(top.get("prune").unwrap_or(&Value::Null), &mut errors);
    }
    // Alpha.16.1: plaintext dead-man URL is abolished. The all-zero
    // placeholder is accepted as a deprecated transitional "unset" so an
    // old cached declaration still boots; any other plaintext value is a
    // loud error pointing at the sops reference. The live heartbeat comes
    // from `healthchecks_ref` (sops envelope) or is disabled when unset.
    if let Some(v) = top.get("healthchecks_url") {
        match v {
            Value::String(s) if s == HEALTHCHECKS_PLACEHOLDER => {}
            Value::String(_) => {
                errors.push(
                    "healthchecks_url: plaintext dead-man URL is forbidden (key-equivalent secret); remove it and use healthchecks_ref (sops envelope)"
                        .to_string(),
                );
            }
            _ => errors.push(
                "healthchecks_url: plaintext dead-man URL is forbidden; remove it and use healthchecks_ref (sops envelope)"
                    .to_string(),
            ),
        }
    }
    if let Some(v) = top.get("healthchecks_ref") {
        match v {
            Value::String(s) if s.ends_with(".sops.yaml") => {
                if !s.starts_with("secrets/") {
                    errors.push("healthchecks_ref: must live directly under secrets/".to_string());
                } else if s["secrets/".len()..].contains('/') {
                    errors
                        .push("healthchecks_ref: no subdirectories (fetch allowlist)".to_string());
                } else {
                    rel_path(v, "healthchecks_ref", &mut errors);
                }
            }
            _ => {
                errors.push("healthchecks_ref: must be a secrets/*.sops.yaml reference".to_string())
            }
        }
    }
    // Merge structural forward diagnostics (unknown keys/missing keys for
    // future schemas) without hiding any Fatal validation diagnostics above.
    let mut combined = Errors::default();
    combined.items.extend(structural.items);
    combined.items.extend(errors.items);
    (combined, app_errors)
}

/// Fetch-time bootstrap validation (alpha.16 forward compatibility):
/// verify only the immutable bootstrap subset (`schema_version`,
/// `base_image`, `fetch`). Unknown top-level/app keys are preserved in
/// the staged file and reported as loud warnings for the full validator
/// after reboot; they never silently drop fields.
pub fn validate_bootstrap(data: &Value) -> (Vec<String>, Vec<String>) {
    let mut errors = Errors::default();
    let mut warnings = Vec::new();
    let top = match data {
        Value::Object(m) => m,
        _ => return (vec!["top level: must be a map".to_string()], warnings),
    };
    let future_schema = top
        .get("schema_version")
        .and_then(Value::as_u64)
        .is_some_and(|v| v > SCHEMA_VERSION);
    // Bootstrap may see a newer declaration schema: the old Base must be
    // allowed to stage the newer Base declared alongside it rather than
    // quarantining a forward-compatible snapshot. The new Base performs
    // the exact-version full validation after reboot.
    match top.get("schema_version") {
        Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v >= SCHEMA_VERSION) => {}
        _ => errors.push(format!(
            "schema_version: must be an integer >= {SCHEMA_VERSION}, got {}",
            py_repr(top.get("schema_version").unwrap_or(&Value::Null))
        )),
    }
    if !top.contains_key("base_image") {
        errors.push("top level: missing key \"base_image\"".to_string());
    } else {
        validate_base_image(top.get("base_image").unwrap_or(&Value::Null), &mut errors);
    }
    if !top.contains_key("fetch") {
        if future_schema {
            warnings.push(
                "fetched declaration omits fetch (schema evolution may delete the key; full validation after reboot)"
                    .to_string(),
            );
        } else {
            errors.push("top level: missing key \"fetch\"".to_string());
        }
    } else {
        validate_fetch(top.get("fetch").unwrap_or(&Value::Null), &mut errors);
    }
    // Alpha.16.1: plaintext healthchecks_url is abolished; the sops
    // reference carries the live URL. Bootstrap must stage a newer
    // declaration carrying healthchecks_ref even when this Base does not
    // know it yet, and must reject a real plaintext URL loudly.
    match top.get("healthchecks_url") {
        None => {}
        Some(Value::String(s)) if s == HEALTHCHECKS_PLACEHOLDER => {
            warnings.push(
                "fetched declaration carries deprecated healthchecks_url placeholder (treated as unset; migrate to healthchecks_ref)"
                    .to_string(),
            );
        }
        Some(_) => {
            errors.push(
                "fetched healthchecks_url: plaintext dead-man URL is forbidden; remove it and use healthchecks_ref (sops envelope)"
                    .to_string(),
            );
        }
    }
    if let Some(v) = top.get("healthchecks_ref") {
        match v {
            Value::String(s)
                if s.ends_with(".sops.yaml")
                    && s.starts_with("secrets/")
                    && !s["secrets/".len()..].contains('/') => {}
            _ => {
                errors.push(
                    "fetched healthchecks_ref: must be a secrets/*.sops.yaml reference".to_string(),
                );
            }
        }
    } else if !top.contains_key("healthchecks_url") {
        warnings.push(
            "fetched declaration omits dead-man heartbeat (healthchecks_ref unset; heartbeat disabled until the sops reference lands)"
                .to_string(),
        );
    }
    let bootstrap = ["schema_version", "base_image", "fetch"];
    let known = [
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
        "healthchecks_url",
        "healthchecks_ref",
    ];
    for key in top.keys() {
        if !known.contains(&key.as_str()) {
            warnings.push(format!(
                "fetched declaration carries unknown top-level key {key:?}; preserved but not applied by the current bootstrap validator (full validation after reboot)"
            ));
        }
    }
    // Apps are intentionally not validated here: a new app, param or
    // top-level key from a newer declaration must not block staging.
    if let Some(apps) = top.get("apps") {
        if !apps.is_array() {
            errors.push("apps: must be a list".to_string());
        } else if let Some(list) = apps.as_array() {
            for (i, app) in list.iter().enumerate() {
                if let Some(obj) = app.as_object() {
                    for key in obj.keys() {
                        if !["name", "image", "enabled", "params", "secrets_ref"]
                            .contains(&key.as_str())
                        {
                            warnings.push(format!(
                                "fetched apps[{i}] carries unknown key {key:?}; preserved, full validation after reboot"
                            ));
                        }
                    }
                }
            }
        }
    }
    let _ = bootstrap;
    (errors.into_messages(), warnings)
}

/// Load YAML with duplicate-key rejection (fail-closed on dup keys).
/// Duplicate map keys are almost always operator typos; PyYAML would
/// silently keep the last, so refuse them here.
/// Strict dead-man heartbeat URL validation (https://host[:port][/path]).
/// Rejects whitespace/control/query/fragment/credentials and shell-hostile
/// URL characters; the generated URL is also handed to curl as an argv.
pub fn validate_healthchecks_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "healthchecks_url: must be an https:// URL".to_string())?;
    if rest.is_empty() || rest.len() > 2048 {
        return Err("healthchecks_url: must be an https:// URL with a host".to_string());
    }
    if rest.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '"' | '\''
                    | '`'
                    | '$'
                    | ';'
                    | '|'
                    | '&'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '\\'
                    | '@'
                    | '?'
                    | '#'
                    | '['
                    | ']'
                    | '!'
                    | '*'
                    | ','
            )
    }) {
        return Err(
            "healthchecks_url: invalid character in URL (query/fragment/credentials/shell chars forbidden)"
                .to_string(),
        );
    }
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if hostport.is_empty() {
        return Err("healthchecks_url: invalid/empty host".to_string());
    }
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') || p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("healthchecks_url: invalid host/port {hostport:?}"));
            }
            let n: u32 = p
                .parse()
                .map_err(|_| format!("healthchecks_url: invalid port in {hostport:?}"))?;
            if n == 0 || n > 65535 {
                return Err(format!(
                    "healthchecks_url: port out of range in {hostport:?} (1..65535)"
                ));
            }
            (h, Some(n))
        }
        None => (hostport, None),
    };
    let _ = port;
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("healthchecks_url: invalid/empty host".to_string());
    }
    if host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        || !host
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        || !host
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(format!("healthchecks_url: invalid host {host:?}"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("healthchecks_url: invalid host label in {host:?}"));
        }
    }
    if let Some(p) = path
        && (p.is_empty()
            || p.starts_with('/')
            || p.split('/')
                .any(|seg| seg.is_empty() || seg == ".." || seg == ".")
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '/')))
    {
        return Err(
            "healthchecks_url: invalid path (only [A-Za-z0-9._~/-], no empty segments/traversal)"
                .to_string(),
        );
    }
    Ok(())
}

pub fn load_yaml_no_dup(text: &str) -> Result<Value, String> {
    super::yaml::load_yaml_no_dup(text)
}
