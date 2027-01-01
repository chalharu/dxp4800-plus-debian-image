//! App-image contract loader and site-params validator.
//!
//! The canonical contract lives in the Public repo's `*.app.yaml` and is
//! baked into each app image at `/app-contract/app.yaml`. The host reads
//! the contract from the digest-pinned image (never from Base and never by
//! running the app), validates the site params against it, and renders
//! generic units. Development/test checkouts may resolve the same files
//! from the repo tree (`tools/tool-images`) without touching production
//! behavior (the installed host carries no repo tree).

use regex::Regex;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const CONTRACT_SCHEMA_VERSION: u64 = 1;
pub const IMAGE_CONTRACT_PATH: &str = "/app-contract/app.yaml";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Name prefix for throwaway contract-read containers (NAS-85).
pub const CONTRACT_CONTAINER_PREFIX: &str = "dxp4800-contract-";

/// True for containers owned by contract reads (exact prefix match).
pub fn is_contract_container_name(name: &str) -> bool {
    name.starts_with(CONTRACT_CONTAINER_PREFIX)
}

fn contract_podman() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_PODMAN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "podman".to_string())
    } else {
        "podman".to_string()
    }
}

/// Reap leaked contract-read containers (NAS-85 backstop).
///
/// Lists `podman ps -a` and force-removes every `dxp4800-contract-*`
/// container — e.g. left behind when a previous read crashed between
/// `create` and `rm`, which would otherwise also collide with a future
/// `create --name`. Returns the number reaped. A listing failure
/// returns 0 without failing the caller: post-use removal in
/// `load_contract_from_image` is the primary path and this is the
/// next-convergence backstop, so it must never fail convergence.
pub fn reap_stale_contract_containers() -> usize {
    let podman = contract_podman();
    let list = std::process::Command::new(&podman)
        .args(["ps", "-a", "--format", "{{.Names}}"])
        .output();
    let list = match list {
        Ok(o) if o.status.success() => o,
        _ => return 0,
    };
    let stdout = String::from_utf8_lossy(&list.stdout);
    let mut reaped = 0;
    for name in stdout.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if !is_contract_container_name(name) {
            continue;
        }
        let rm = std::process::Command::new(&podman)
            .args(["rm", "-f", name])
            .output();
        match rm {
            Ok(o) if o.status.success() => reaped += 1,
            _ => eprintln!("dxp4800-site: WARN: cannot reap stale contract container {name}"),
        }
    }
    reaped
}

/// Force-remove one contract container, loud on failure (NAS-85: the
/// post-use removal must not fail silently; the reaper backstop
/// collects anything this still misses on the next run).
fn remove_contract_container(podman: &str, cid: &str) {
    match std::process::Command::new(podman)
        .args(["rm", "-f", cid])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stderr)
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            eprintln!(
                "dxp4800-site: WARN: contract container {cid} removal failed (will be reaped next run: {detail})"
            );
        }
        Err(e) => {
            eprintln!(
                "dxp4800-site: WARN: contract container {cid} removal failed (will be reaped next run: {e})"
            );
        }
    }
}

fn secret_patterns() -> Vec<Regex> {
    vec![
        // Detector pattern, not key material (matches the Python source
        // marker so the secret scanner keeps ignoring this file).
        Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(), // detector-pattern
        Regex::new(r"gh[op]_[A-Za-z0-9]{20,}").unwrap(),
        Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
        Regex::new(r"xox[bap]-").unwrap(),
        Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
    ]
}

fn secret_key_hint() -> Regex {
    Regex::new(r"(?i)(password|passwd|secret|token|private_key|repokey)").unwrap()
}

fn snake_re() -> Regex {
    Regex::new(r"^[a-z_][a-z0-9_]*$").unwrap()
}

fn repo_tree_contract_dir() -> Option<PathBuf> {
    // Production MUST resolve contracts only from the digest-pinned image.
    // A repo-tree/cwd lookup is a test/development hook and is therefore
    // gated behind DXP4800_ALLOW_ENV=1 (or the cargo test-harness binary
    // living under target/.../deps); an installed host carrying a stray
    // `tools/tool-images` directory can never override the image contract
    // (digest pin stays authoritative).
    let allow_env = std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1");
    let test_harness = std::env::current_exe()
        .ok()
        .map(|p| {
            let s = p.to_string_lossy();
            s.contains("/target/") && (s.contains("/deps/") || s.contains("/build/"))
        })
        .unwrap_or(false);
    if !allow_env && !test_harness {
        return None;
    }
    if let Ok(dir) = std::env::var("DXP4800_CONTRACT_DIR")
        && !dir.is_empty()
        && Path::new(&dir).is_dir()
    {
        return Some(PathBuf::from(dir));
    }
    let mut anchors: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..16 {
            let Some(d) = dir else { break };
            anchors.push(d.join("tools").join("tool-images"));
            dir = d.parent().map(Path::to_path_buf);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        anchors.push(cwd.join("tools").join("tool-images"));
        anchors.push(cwd.join("..").join("tools").join("tool-images"));
        anchors.push(cwd.join("..").join("..").join("tools").join("tool-images"));
    }
    anchors.into_iter().find(|p| p.is_dir())
}

/// A resolved contract: parsed declaration plus the directory that carried
/// it (image-extracted or repo/test source, used for bundled templates).
#[derive(Debug, Clone)]
pub struct Contract {
    pub decl: Value,
    pub bundle_dir: Option<PathBuf>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractErrorKind {
    NotFound,
    Corrupt,
    UnsupportedSchema,
    ImageUnavailable,
    Other,
}

#[derive(Debug, Clone)]
pub struct ContractError {
    pub kind: ContractErrorKind,
    pub message: String,
}

impl ContractError {
    fn new(kind: ContractErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamDiagKind {
    UnknownParam,
    InvalidValue,
}

#[derive(Debug, Clone)]
pub struct ParamDiag {
    pub kind: ParamDiagKind,
    pub message: String,
}

/// Resolver for contracts. Production uses `Default` (image bundle);
/// tests may pin a local contract directory without touching process env.
pub struct ContractStore {
    local_dir: Option<PathBuf>,
    allow_image: bool,
    cache: RefCell<HashMap<String, Result<Contract, ContractError>>>,
}

impl Default for ContractStore {
    fn default() -> Self {
        Self::production()
    }
}

impl ContractStore {
    pub fn production() -> Self {
        Self {
            local_dir: repo_tree_contract_dir(),
            allow_image: true,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// Forward-compatibility probe resolver: uses only locally staged
    /// contracts (no image read/podman create/pre-pull), so a newer
    /// declaration can be classified before any pre-pull. In production
    /// with no local tree, contract resolution reports NotFound, which is
    /// classified as an unresolved contract expression, never corruption.
    pub fn forward_probe() -> Self {
        Self {
            local_dir: repo_tree_contract_dir(),
            allow_image: false,
            cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn local(dir: impl Into<PathBuf>) -> Self {
        Self {
            local_dir: Some(dir.into()),
            allow_image: false,
            cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn image_only() -> Self {
        Self {
            local_dir: None,
            allow_image: true,
            cache: RefCell::new(HashMap::new()),
        }
    }

    fn cache_key(app: &str, image: &str) -> String {
        format!("{app}\u{0}{image}")
    }

    /// Resolve `app`'s contract from its pinned image (or a configured
    /// local development directory). Unsupported contract schemas fail
    /// loud. The result is cached for this process.
    pub fn resolve(&self, app: &str, image: &str) -> Result<Contract, String> {
        self.resolve_diag(app, image).map_err(|e| e.message)
    }

    /// Structured contract resolution used by validation/forward-compat
    /// classification: corruption / unsupported schema are never confused
    /// with "contract not available yet".
    pub fn resolve_diag(&self, app: &str, image: &str) -> Result<Contract, ContractError> {
        let key = Self::cache_key(app, image);
        if let Some(hit) = self.cache.borrow().get(&key) {
            return hit.clone();
        }
        let result = self.resolve_uncached(app, image);
        self.cache.borrow_mut().insert(key, result.clone());
        result
    }

    fn local_resolve(&self, app: &str) -> Option<Result<Contract, ContractError>> {
        let dir = self.local_dir.as_ref()?;
        let path = dir.join(format!("dxp4800-{app}.app.yaml"));
        if !path.is_file() {
            return None;
        }
        Some(load_contract_file(app, &path, Some(dir.clone())))
    }

    fn resolve_uncached(&self, app: &str, image: &str) -> Result<Contract, ContractError> {
        if let Some(local) = self.local_resolve(app) {
            return local;
        }
        if self.allow_image && !image.is_empty() {
            return load_contract_from_image(app, image);
        }
        Err(ContractError::new(
            ContractErrorKind::NotFound,
            format!(
                "app {app:?}: contract not found (no local contract directory and image contract loading disabled)"
            ),
        ))
    }
}

fn has_control_char(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn validate_host_guest_separation(
    app: &str,
    _decl: &Value,
    map: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    let params: Vec<&str> = map
        .get("params")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|p| p.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    let is_host_param = |name: &str| name.contains("_host_");
    let placeholder_re = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
    if let Some(volumes) = map.get("volumes").and_then(Value::as_array) {
        for v in volumes {
            let Some(tmpl) = v.as_str() else { continue };
            let segments: Vec<&str> = tmpl.split(':').collect();
            // Volume syntax: host[:guest[:options]]. A single segment is
            // both sides (same path); host-only params are legal there only
            // as the source, never as the in-container destination.
            let guest_side = if segments.len() >= 2 {
                Some(segments[1])
            } else if segments.len() == 1 {
                // If it contains a host param with no distinct guest path,
                // it maps identically inside (still a container path).
                Some(segments[0])
            } else {
                None
            };
            if let Some(guest) = guest_side {
                for cap in placeholder_re.captures_iter(guest) {
                    let param = &cap[1];
                    if is_host_param(param) {
                        return Err(format!(
                            "app {app:?}: host_path param {{{{{param}}}}} is used as a container guest path in volume {tmpl:?} (declare a separate *_guest_* param)"
                        ));
                    }
                }
            }
            for cap in placeholder_re.captures_iter(tmpl) {
                let param = &cap[1];
                if !params.contains(&param) {
                    return Err(format!(
                        "app {app:?}: volume {tmpl:?} references undeclared param {param:?}"
                    ));
                }
            }
        }
    }
    if let Some(templates) = map.get("templates").and_then(Value::as_array) {
        for t in templates {
            if let Some(vars) = t.get("vars").and_then(Value::as_object) {
                for (var, spec) in vars {
                    if let Some(param) = spec.get("param").and_then(Value::as_str)
                        && is_host_param(param)
                    {
                        return Err(format!(
                            "app {app:?}: container template var {var} must not take *_host_* param {param:?}"
                        ));
                    }
                }
            }
        }
    }
    if let Some(paths) = map.get("host_paths") {
        let Some(list) = paths.as_array() else {
            return Err(format!("app {app:?}: host_paths must be a list"));
        };
        for entry in list {
            let Some(param) = entry.get("param").and_then(Value::as_str) else {
                return Err(format!("app {app:?}: host_paths entry lacks param"));
            };
            if !is_host_param(param) {
                return Err(format!(
                    "app {app:?}: host_paths param {param:?} must be a *_host_* parameter (separate from container paths)"
                ));
            }
            if !params.contains(&param) {
                return Err(format!(
                    "app {app:?}: host_paths references undeclared param {param:?}"
                ));
            }
        }
    }
    Ok(())
}

/// NAS-62 SNI port validation: `scope` admits `wan`; an `sni` map needs
/// `hostnames_param` + `client_ip` (transparent|proxy) and may only ride
/// tcp/443 with a lan/wan scope. `client_ip` is contract-owned: a site
/// param with the same name is rejected at merge time (the contract value
/// wins and the site cannot override it).
fn validate_entry_ports_sni(app: &str, decl: &Value) -> Result<(), String> {
    let Some(ports) = decl.pointer("/entry/ports").and_then(Value::as_array) else {
        return Ok(());
    };
    let param_names: std::collections::BTreeSet<&str> = decl
        .get("params")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|p| p.get("name").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    for p in ports {
        let obj = p
            .as_object()
            .ok_or_else(|| format!("app {app:?}: entry.ports entry must be a map"))?;
        let scope = obj
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("app {app:?}: entry.ports entry lacks scope"))?;
        if !["lan", "wan", "internal", "loopback"].contains(&scope) {
            return Err(format!(
                "app {app:?}: entry.ports scope {scope:?} is unknown (lan|wan|internal|loopback)"
            ));
        }
        let Some(sni) = obj.get("sni") else { continue };
        let sni_map = sni
            .as_object()
            .ok_or_else(|| format!("app {app:?}: entry.ports sni must be a map"))?;
        for k in sni_map.keys() {
            if !["hostnames_param", "client_ip", "wildcard"].contains(&k.as_str()) {
                return Err(format!("app {app:?}: entry.ports sni unknown key {k:?}"));
            }
        }
        let param = sni_map
            .get("hostnames_param")
            .and_then(Value::as_str)
            .unwrap_or("");
        if param.is_empty() {
            return Err(format!(
                "app {app:?}: entry.ports sni needs hostnames_param"
            ));
        }
        if !param_names.contains(param) {
            return Err(format!(
                "app {app:?}: entry.ports sni hostnames_param {param:?} is not a declared params entry (hostnames come from site params)"
            ));
        }
        match sni_map.get("client_ip").and_then(Value::as_str) {
            Some("transparent") | Some("proxy") => {}
            _ => {
                return Err(format!(
                    "app {app:?}: entry.ports sni client_ip must be transparent|proxy (contract self-declaration, site cannot override)"
                ));
            }
        }
        if let Some(w) = sni_map.get("wildcard")
            && !w.is_boolean()
        {
            return Err(format!(
                "app {app:?}: entry.ports sni wildcard must be a boolean"
            ));
        }
        let port = obj.get("port").and_then(Value::as_u64).unwrap_or(0);
        if port != 443 {
            return Err(format!(
                "app {app:?}: entry.ports sni is only supported on tcp/443 (got port {port})"
            ));
        }
        if obj.get("proto").and_then(Value::as_str) != Some("tcp") {
            return Err(format!("app {app:?}: entry.ports sni requires proto tcp"));
        }
        if scope != "lan" && scope != "wan" {
            return Err(format!(
                "app {app:?}: entry.ports sni scope {scope:?} must be lan or wan"
            ));
        }
    }
    Ok(())
}

/// NAS-62 proxy pod member enumeration (`containers: [{name, image}]`).
/// Only the SNI proxy contract carries this; ordinary backends omit it.
fn validate_entry_containers(app: &str, decl: &Value) -> Result<(), String> {
    let Some(list) = decl.get("containers") else {
        return Ok(());
    };
    let arr = list
        .as_array()
        .ok_or_else(|| format!("app {app:?}: containers must be a list"))?;
    if arr.is_empty() {
        return Err(format!("app {app:?}: containers must not be empty"));
    }
    for c in arr {
        let obj = c
            .as_object()
            .ok_or_else(|| format!("app {app:?}: containers entry must be a map"))?;
        for k in obj.keys() {
            if !["name", "image"].contains(&k.as_str()) {
                return Err(format!("app {app:?}: containers unknown key {k:?}"));
            }
        }
        let name = obj.get("name").and_then(Value::as_str).unwrap_or("");
        let image = obj.get("image").and_then(Value::as_str).unwrap_or("");
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!(
                "app {app:?}: containers entry needs a lowercase name"
            ));
        }
        if image.is_empty() {
            return Err(format!(
                "app {app:?}: containers entry {name:?} needs an image ref"
            ));
        }
    }
    Ok(())
}

fn validate_contract_decl(app: &str, decl: &Value) -> Result<(), String> {
    let map = decl
        .as_object()
        .ok_or_else(|| format!("app {app:?}: contract is not a map"))?;
    let schema = map
        .get("contract_schema")
        .or_else(|| map.get("schema_version"));
    match schema {
        Some(Value::Number(n)) if n.as_u64() == Some(CONTRACT_SCHEMA_VERSION) => {}
        Some(v) => {
            return Err(format!(
                "app {app:?}: unsupported contract schema version {} (this host supports {CONTRACT_SCHEMA_VERSION})",
                dxp4800_core::py_repr(v)
            ));
        }
        None => {
            return Err(format!(
                "app {app:?}: contract has no contract_schema version (refusing to guess)"
            ));
        }
    }
    for key in ["app", "model", "user", "network", "params"] {
        if !map.contains_key(key) {
            return Err(format!("app {app:?}: contract missing {key:?}"));
        }
    }
    if map.get("app").and_then(Value::as_str) != Some(app) {
        return Err(format!(
            "app {app:?}: contract app mismatch {}",
            dxp4800_core::py_repr(map.get("app").unwrap_or(&Value::Null))
        ));
    }
    match map.get("model").and_then(Value::as_str) {
        Some("job") | Some("service") => {}
        Some("plugin") => {
            let channel = decl
                .pointer("/plugin/channel")
                .and_then(Value::as_str)
                .unwrap_or("");
            if channel.is_empty()
                || !channel
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Err(format!(
                    "app {app:?}: model plugin requires plugin.channel (lowercase name)"
                ));
            }
        }
        _ => {
            return Err(format!(
                "app {app:?}: bad model {}",
                dxp4800_core::py_repr(map.get("model").unwrap_or(&Value::Null))
            ));
        }
    }
    validate_host_guest_separation(app, decl, map)?;
    // Quadlet add_hosts dependency declarations: each entry maps a site
    // param FQDN to another enabled app's stable entry VIP (contract
    // expression, no app-name literal in the site engine). Validate
    // shape here; the generator resolves the target app's entry.vip.
    if let Some(list) = decl.pointer("/quadlet/add_hosts") {
        let Some(arr) = list.as_array() else {
            return Err(format!("app {app:?}: quadlet.add_hosts must be a list"));
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                return Err(format!(
                    "app {app:?}: quadlet.add_hosts entry must be a map"
                ));
            };
            let param = obj.get("param").and_then(Value::as_str).unwrap_or("");
            let target = obj.get("app").and_then(Value::as_str).unwrap_or("");
            if param.is_empty()
                || target.is_empty()
                || !target
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            {
                return Err(format!(
                    "app {app:?}: quadlet.add_hosts needs param and app"
                ));
            }
            for k in obj.keys() {
                if k != "param" && k != "app" {
                    return Err(format!("app {app:?}: quadlet.add_hosts unknown key {k:?}"));
                }
            }
        }
    }
    // Required credentials must have a container delivery path: either an
    // EnvironmentFile (systemd injects the 0600 host file as env vars) or
    // a volume bind-mounting the rendered secrets file (for consumers
    // that read the file directly, e.g. dashed names that cannot ride
    // EnvironmentFile). Without either, the container would start with no
    // credentials and die at runtime — fail loud here at contract load
    // instead (a gateway app once shipped a secrets block with neither).
    // Plugin models are exempt (the queue core owns channel delivery).
    if map.get("model").and_then(Value::as_str) != Some("plugin")
        && let Some(sec) = map.get("secrets").and_then(Value::as_object)
    {
        let needs_delivery = sec.get("required") == Some(&Value::Bool(true))
            || sec.get("require_keys") == Some(&Value::Bool(true))
            || sec
                .get("keys")
                .and_then(Value::as_array)
                .is_some_and(|l| !l.is_empty());
        if needs_delivery {
            let file = sec.get("file").and_then(Value::as_str).unwrap_or("");
            let want = format!("/run/dxp4800/secrets/{file}");
            let via_env = !file.is_empty()
                && map
                    .get("environment_file")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p == want);
            let via_volume = !file.is_empty()
                && map
                    .get("volumes")
                    .and_then(Value::as_array)
                    .is_some_and(|vols| {
                        vols.iter()
                            .filter_map(Value::as_str)
                            .any(|v| v.contains(&want))
                    });
            if !via_env && !via_volume {
                return Err(format!(
                    "app {app:?}: contract declares secrets {file:?} but no container delivery (neither environment_file nor a {want} volume); the container would start without credentials"
                ));
            }
        }
    }
    // Entry probe execution-environment declaration (alpha.16.10 field
    // review): only `host` and `container` are meaningful. A typo here
    // would otherwise execute the probe in the wrong place (or fail with
    // the distroless `sh not found`), so reject it at contract load.
    for ptr in ["/entry/probe/location", "/probe/location"] {
        if let Some(v) = decl.pointer(ptr) {
            match v.as_str() {
                Some("host") | Some("container") => {}
                _ => {
                    return Err(format!(
                        "app {app:?}: probe location must be 'host' or 'container' (got {})",
                        dxp4800_core::py_repr(v)
                    ));
                }
            }
        }
    }
    // NAS-62: entry.ports SNI shape + scope allowlist + containers
    // enumeration. Hostnames/reach values come from site params; the
    // client_ip mode is contract self-declaration (site cannot override).
    validate_entry_ports_sni(app, decl)?;
    validate_entry_containers(app, decl)?;
    // Entry drain declaration schema (defaults are applied by resolver).
    if let Some(d) = decl.pointer("/entry/drain") {
        let obj = d
            .as_object()
            .ok_or_else(|| format!("app {app:?}: entry.drain must be a map"))?;
        for key in obj.keys() {
            if ![
                "grace_secs",
                "max_grace_secs",
                "overrun",
                "overrun_allowed",
                "detect",
                "app_session_command",
            ]
            .contains(&key.as_str())
            {
                return Err(format!("app {app:?}: entry.drain unknown key {key:?}"));
            }
        }
    }
    Ok(())
}

fn load_contract_file(
    app: &str,
    path: &Path,
    bundle_dir: Option<PathBuf>,
) -> Result<Contract, ContractError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        ContractError::new(
            ContractErrorKind::Corrupt,
            format!("app {app:?}: cannot read contract {}: {e}", path.display()),
        )
    })?;
    let decl: Value = parse_yaml_map(&text).map_err(|e| {
        ContractError::new(
            ContractErrorKind::Corrupt,
            format!("app {app:?}: bad contract YAML: {e}"),
        )
    })?;
    if let Some(Value::Number(n)) = decl
        .get("contract_schema")
        .or_else(|| decl.get("schema_version"))
        && n.as_u64().is_some_and(|v| v > CONTRACT_SCHEMA_VERSION)
    {
        return Err(ContractError::new(
            ContractErrorKind::UnsupportedSchema,
            format!(
                "app {app:?}: unsupported contract schema version {} (this host supports {CONTRACT_SCHEMA_VERSION})",
                dxp4800_core::py_repr(&Value::Number(n.clone()))
            ),
        ));
    }
    validate_contract_decl(app, &decl)
        .map_err(|e| ContractError::new(ContractErrorKind::Corrupt, e))?;
    Ok(Contract {
        decl,
        bundle_dir,
        source: path.display().to_string(),
    })
}

/// Copy `/app-contract` out of a digest-pinned image without running it
/// (`podman create --pull=never` + `podman cp` + `rm`). A missing image or
/// read failure is a loud error for this app only.
pub fn load_contract_from_image(app: &str, image: &str) -> Result<Contract, ContractError> {
    let podman = contract_podman();
    // NAS-85: collect residuals from crashed/interrupted reads before
    // creating our own container (also frees a colliding --name).
    let reaped = reap_stale_contract_containers();
    if reaped > 0 {
        eprintln!(
            "dxp4800-site: reaped {reaped} stale contract container(s) before reading app {app:?}"
        );
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("dxp4800-contract-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| {
        ContractError::new(
            ContractErrorKind::Other,
            format!("app {app:?}: cannot create contract temp dir: {e}"),
        )
    })?;
    let cid = format!("dxp4800-contract-{}-{seq}", std::process::id());
    let cleanup = |tmp: &Path| {
        let _ = std::fs::remove_dir_all(tmp);
    };
    let create = std::process::Command::new(&podman)
        .args(["create", "--pull=never", "--name", &cid, image])
        .output();
    match create {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stderr)
                .trim()
                .chars()
                .take(300)
                .collect::<String>();
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::ImageUnavailable,
                format!(
                    "app {app:?}: contract read failed for image {image} (image not pulled or podman create failed: {detail})"
                ),
            ));
        }
        Err(e) => {
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::Other,
                format!(
                    "app {app:?}: contract read failed for image {image} (cannot run {podman}: {e})"
                ),
            ));
        }
    }
    let cp = std::process::Command::new(&podman)
        .args([
            "cp",
            &format!("{cid}:/app-contract/."),
            &tmp.to_string_lossy(),
        ])
        .output();
    remove_contract_container(&podman, &cid);
    match cp {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let detail = String::from_utf8_lossy(&o.stderr)
                .trim()
                .chars()
                .take(300)
                .collect::<String>();
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::Corrupt,
                format!(
                    "app {app:?}: contract read failed for image {image} (image has no {IMAGE_CONTRACT_PATH} or podman cp failed: {detail})"
                ),
            ));
        }
        Err(e) => {
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::Other,
                format!(
                    "app {app:?}: contract read failed for image {image} (podman cp failed: {e})"
                ),
            ));
        }
    }
    let path = tmp.join("app.yaml");
    if !path.is_file() {
        cleanup(&tmp);
        return Err(ContractError::new(
            ContractErrorKind::Corrupt,
            format!(
                "app {app:?}: contract read failed for image {image} ({IMAGE_CONTRACT_PATH} missing in image bundle)"
            ),
        ));
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::Corrupt,
                format!("app {app:?}: cannot read image contract: {e}"),
            ));
        }
    };
    let decl = match parse_yaml_map(&text) {
        Ok(d) => d,
        Err(e) => {
            cleanup(&tmp);
            return Err(ContractError::new(
                ContractErrorKind::Corrupt,
                format!("app {app:?}: bad contract YAML: {e}"),
            ));
        }
    };
    if let Some(Value::Number(n)) = decl
        .get("contract_schema")
        .or_else(|| decl.get("schema_version"))
        && n.as_u64().is_some_and(|v| v > CONTRACT_SCHEMA_VERSION)
    {
        cleanup(&tmp);
        return Err(ContractError::new(
            ContractErrorKind::UnsupportedSchema,
            format!(
                "app {app:?}: unsupported contract schema version {} (this host supports {CONTRACT_SCHEMA_VERSION})",
                dxp4800_core::py_repr(&Value::Number(n.clone()))
            ),
        ));
    }
    if let Err(e) = validate_contract_decl(app, &decl) {
        cleanup(&tmp);
        return Err(ContractError::new(ContractErrorKind::Corrupt, e));
    }
    Ok(Contract {
        decl,
        bundle_dir: Some(tmp),
        source: format!("image {image}"),
    })
}

/// Load a contract for tests/legacy callers that only know the app name.
/// Resolves from the configured local tree (repo declarations) first.
pub fn load_declaration(app: &str) -> Result<Value, String> {
    let store = ContractStore::default();
    if let Some(local) = store.local_resolve(app) {
        return local.map(|c| c.decl).map_err(|e| e.message);
    }
    Err(format!(
        "app {app:?}: no local contract at {}",
        store
            .local_dir
            .as_ref()
            .map(|d| d
                .join(format!("dxp4800-{app}.app.yaml"))
                .display()
                .to_string())
            .unwrap_or_else(|| "<none>".to_string())
    ))
}

/// Resolve a contract for an app pinned to `image`.
pub fn load_contract(app: &str, image: &str) -> Result<Contract, String> {
    ContractStore::default().resolve(app, image)
}

/// Parse YAML into an untyped value (duplicate keys rejected).
pub fn parse_yaml_map(text: &str) -> Result<Value, String> {
    super::yaml::load_yaml_no_dup(text)
}

pub fn declared_param<'a>(decl: &'a Value, name: &str) -> Option<&'a Value> {
    decl.get("params")?.as_array()?.iter().find(|e| {
        e.as_object()
            .is_some_and(|m| m.get("name").and_then(Value::as_str) == Some(name))
    })
}

fn looks_like_secret(name: &str, value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    for pat in secret_patterns() {
        if pat.is_match(value) {
            return Some(format!(
                "param {name:?}: looks like committed key material (refuse plaintext)"
            ));
        }
    }
    if secret_key_hint().is_match(name) && value.len() >= 12 {
        return Some(format!(
            "param {name:?}: secret-sounding name must arrive via secrets_ref, not plaintext"
        ));
    }
    if value.len() >= 40
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
    {
        return Some(format!(
            "param {name:?}: looks like a committed token (refuse plaintext)"
        ));
    }
    None
}

fn has_dotdot(value: &str) -> bool {
    value.split('/').any(|p| p == "..")
}

fn contract_image_repo(decl: &Value) -> Option<String> {
    let reference = decl.get("image").and_then(Value::as_str).unwrap_or("");
    if !reference.contains('/') {
        return None;
    }
    Some(reference.split(':').next().unwrap_or("").to_string())
}

/// Repo prefix the site may pin for this app (`<contract image>@sha256:...`).
pub fn expected_image_repo_from_contract(decl: &Value) -> Result<String, String> {
    contract_image_repo(decl).ok_or_else(|| "contract has no image ref".to_string())
}

pub fn expected_image_repo(app: &str) -> Result<String, String> {
    let decl = load_declaration(app)?;
    expected_image_repo_from_contract(&decl).map_err(|e| format!("app {app:?}: {e}"))
}

/// Validate one site param value against its declaration. None = OK.
pub fn validate_param_value(decl_name: &str, entry: &Value, value: &Value) -> Option<String> {
    let entry_map = entry.as_object()?;
    let ename = entry_map.get("name").and_then(Value::as_str).unwrap_or("?");
    let ptype = entry_map
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("string");
    match ptype {
        "string" => {
            if !value.is_string() {
                return Some(format!("param {ename:?}: must be a string"));
            }
        }
        "integer" => {
            let n = match value {
                Value::Number(n) if n.is_i64() || n.is_u64() => {
                    n.as_i64().or_else(|| n.as_u64().map(|v| v as i64))
                }
                _ => None,
            };
            let Some(n) = n else {
                return Some(format!("param {ename:?}: must be an integer"));
            };
            if let Some(Value::Number(min)) = entry_map.get("min")
                && let Some(m) = min.as_i64().or(min.as_u64().map(|v| v as i64))
                && n < m
            {
                return Some(format!("param {ename:?}: below minimum {m}"));
            }
            if let Some(Value::Number(max)) = entry_map.get("max")
                && let Some(m) = max.as_i64().or(max.as_u64().map(|v| v as i64))
                && n > m
            {
                return Some(format!("param {ename:?}: above maximum {m}"));
            }
        }
        "boolean" => {
            if !matches!(value, Value::Bool(_)) {
                return Some(format!("param {ename:?}: must be a boolean"));
            }
        }
        "string-list" => {
            let list = match value {
                Value::Array(l) if l.iter().all(|v| v.is_string()) => l,
                _ => return Some(format!("param {ename:?}: must be a list of strings")),
            };
            if let Some(Value::String(pat)) = entry_map.get("item_pattern") {
                let rx = match Regex::new(&format!("^(?:{pat})$")) {
                    Ok(r) => r,
                    Err(e) => return Some(format!("param {ename:?}: bad item_pattern: {e}")),
                };
                for item in list {
                    let s = item.as_str().unwrap_or("");
                    // Full-string match: a pattern without an explicit `$`
                    // must not accept a valid prefix followed by junk.
                    if !rx.is_match(s) {
                        return Some(format!("param {ename:?}: entry {s:?} outside {pat}"));
                    }
                }
            }
        }
        _ => {
            return Some(format!(
                "param {ename:?}: unknown declaration type {ptype:?}"
            ));
        }
    }
    // `backup_time` is parsed by the `time` crate (ISO 8601 accepted
    // forms), never by a contract `pattern` regex: a pattern would
    // re-impose spelling limits (seconds, fractions, basic form, short
    // offsets) that the normalizer accepts. The declaration contract
    // therefore carries no `pattern` for it; validation here is the
    // authority and refuses loud on anything unparsable.
    if ename == "backup_time"
        && let Value::String(s) = value
    {
        if s.is_empty() {
            return Some(
                "param \"backup_time\": must not be empty (leave it unset for no scheduled backup)"
                    .to_string(),
            );
        }
        if let Err(e) = crate::backup_time::normalize_backup_time(s) {
            return Some(format!("apps[{decl_name}].param \"backup_time\": {e}"));
        }
        // Valid: fall through to the generic tail checks
        // (control characters, `..`) below; only the `pattern`/`enum`
        // spelling gate is skipped for this param.
    }
    if ptype == "string" {
        if ename != "backup_time"
            && let (Some(Value::Array(enums)), Value::String(s)) = (entry_map.get("enum"), value)
            && !enums.iter().any(|e| e.as_str() == Some(s))
        {
            return Some(format!("param {ename:?}: must be one of {enums:?}"));
        }
        if ename != "backup_time"
            && let (Some(Value::String(pat)), Value::String(s)) = (entry_map.get("pattern"), value)
        {
            let anchored = format!("^(?:{pat})$");
            match Regex::new(&anchored) {
                Ok(rx) => {
                    if !rx.is_match(s) {
                        return Some(format!("param {ename:?}: outside {pat}"));
                    }
                }
                Err(e) => return Some(format!("param {ename:?}: bad pattern: {e}")),
            }
        }
    }
    if ptype == "string-list"
        && let (Some(Value::Array(enums)), Value::Array(list)) = (entry_map.get("enum"), value)
    {
        let bad: Vec<&Value> = list
            .iter()
            .filter(|v| !enums.iter().any(|e| e == *v))
            .collect();
        if !bad.is_empty() {
            return Some(format!("param {ename:?}: {bad:?} not in {enums:?}"));
        }
    }
    if let Value::String(s) = value
        && let Some(hit) = looks_like_secret(ename, s)
    {
        return Some(hit);
    }
    if let Value::Array(list) = value {
        for item in list {
            if let Value::String(s) = item
                && let Some(hit) = looks_like_secret(ename, s)
            {
                return Some(hit);
            }
        }
    }
    let needles: Vec<&str> = match value {
        Value::String(s) => vec![s.as_str()],
        Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    for needle in needles {
        if has_control_char(needle) {
            return Some(format!(
                "param {ename:?}: must not contain control characters (including newline)"
            ));
        }
        if has_dotdot(needle) {
            return Some(format!("param {ename:?}: must not contain '..'"));
        }
    }
    let _ = decl_name;
    None
}

/// Structured param validation: unknown params are a distinct class from
/// invalid values (forward evolution vs fail-closed semantic errors).
pub fn validate_params_with_contract_diags(
    app_name: &str,
    decl: &Value,
    params: &Value,
) -> Vec<ParamDiag> {
    let params = match params {
        Value::Null => &Value::Object(Default::default()),
        v => v,
    };
    let map = match params.as_object() {
        Some(m) => m,
        None => {
            return vec![ParamDiag {
                kind: ParamDiagKind::InvalidValue,
                message: format!("apps[{app_name}].params: must be a map"),
            }];
        }
    };
    let mut errors = Vec::new();
    for key in map.keys() {
        if !snake_re().is_match(key) {
            errors.push(ParamDiag {
                kind: ParamDiagKind::InvalidValue,
                message: format!("apps[{app_name}].params: bad key {key:?} (snake_case)"),
            });
        }
    }
    let decl_names: Vec<String> = decl
        .get("params")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(|e| e.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for (key, value) in map {
        let entry = declared_param(decl, key);
        let Some(entry) = entry else {
            errors.push(ParamDiag {
                kind: ParamDiagKind::UnknownParam,
                message: format!(
                    "apps[{app_name}].params: unknown param {key:?} (declaration allows {decl_names:?})"
                ),
            });
            continue;
        };
        if let Some(problem) = validate_param_value(app_name, entry, value) {
            errors.push(ParamDiag {
                kind: ParamDiagKind::InvalidValue,
                message: format!("apps[{app_name}].{problem}"),
            });
        }
    }
    errors
}

/// Validate a site apps[].params map against a resolved contract.
pub fn validate_params_with_contract(app_name: &str, decl: &Value, params: &Value) -> Vec<String> {
    validate_params_with_contract_diags(app_name, decl, params)
        .into_iter()
        .map(|d| d.message)
        .collect()
}

/// Validate a site apps[].params map against the local declaration (compat).
pub fn validate_site_params(app_name: &str, params: &Value) -> Vec<String> {
    let decl = match load_declaration(app_name) {
        Ok(d) => d,
        Err(e) => return vec![e],
    };
    validate_params_with_contract(app_name, &decl, params)
}

/// Declared defaults for params the site omits (contract-driven).
pub fn site_defaults_from_contract(decl: &Value) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    if let Some(list) = decl.get("params").and_then(Value::as_array) {
        for entry in list {
            if let (Some(name), Some(def)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("default"),
            ) {
                out.insert(name.to_string(), def.clone());
            }
        }
    }
    out
}

/// Declared defaults for params the site omits (compat).
pub fn site_defaults(app_name: &str) -> serde_json::Map<String, Value> {
    let Ok(decl) = load_declaration(app_name) else {
        return serde_json::Map::new();
    };
    site_defaults_from_contract(&decl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_decl(extra: Value) -> Value {
        let mut base = json!({
            "contract_schema": 1,
            "app": "demo",
            "model": "service",
            "user": 1000,
            "network": {"allow": ["bridge"], "default": "bridge"},
            "params": [
                {"name": "state_host_path", "type": "string", "default": "/mnt/tank/state"},
                {"name": "state_guest_path", "type": "string", "default": "/var/lib/demo"}
            ],
            "volumes": ["{{state_host_path}}:{{state_guest_path}}:z"],
            "host_paths": [{"param": "state_host_path", "uid": 1000, "gid": 1000, "mode": "0700"}]
        });
        if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                b.insert(k.clone(), v.clone());
            }
        }
        base
    }

    #[test]
    fn host_param_as_guest_volume_path_is_rejected() {
        let decl = minimal_decl(json!({
            "volumes": ["{{state_host_path}}:{{state_host_path}}:z"]
        }));
        let err = validate_contract_decl("demo", &decl).unwrap_err();
        assert!(err.contains("container guest path"), "{err}");
    }

    #[test]
    fn host_paths_must_reference_host_param() {
        let decl = minimal_decl(json!({
            "host_paths": [{"param": "state_guest_path", "uid": 1000, "gid": 1000, "mode": "0700"}]
        }));
        let err = validate_contract_decl("demo", &decl).unwrap_err();
        assert!(err.contains("*_host_* parameter"), "{err}");
    }

    #[test]
    fn control_characters_in_params_are_rejected() {
        let entry = json!({"name": "p", "type": "string"});
        let err = validate_param_value("demo", &entry, &json!("good\tvalue")).unwrap();
        assert!(err.contains("control"), "{err}");
        let err = validate_param_value("demo", &entry, &json!("good\u{1b}value")).unwrap();
        assert!(err.contains("control"), "{err}");
    }

    #[test]
    fn required_secrets_without_delivery_are_rejected() {
        // NAS-38: a service declaring required secrets but neither an
        // EnvironmentFile nor a secrets volume must fail loud at contract
        // load, not as a container crash at runtime.
        let decl = minimal_decl(json!({
            "secrets": {
                "file": "demo.env",
                "uid": 1000,
                "keys": ["DEMO_TOKEN"],
                "require_keys": true,
                "required": true
            }
        }));
        let err = validate_contract_decl("demo", &decl).unwrap_err();
        assert!(err.contains("no container delivery"), "{err}");
    }

    #[test]
    fn required_secrets_with_environment_file_pass() {
        let decl = minimal_decl(json!({
            "secrets": {
                "file": "demo.env",
                "uid": 1000,
                "keys": ["DEMO_TOKEN"],
                "require_keys": true,
                "required": true
            },
            "environment_file": "/run/dxp4800/secrets/demo.env"
        }));
        validate_contract_decl("demo", &decl).unwrap();
    }

    #[test]
    fn required_secrets_with_volume_pass() {
        let decl = minimal_decl(json!({
            "secrets": {
                "file": "demo.env",
                "uid": 1000,
                "keys": ["DEMO_TOKEN"],
                "require_keys": true,
                "required": true
            },
            "volumes": ["/run/dxp4800/secrets/demo.env:/run/secrets/demo.env:ro"]
        }));
        validate_contract_decl("demo", &decl).unwrap();
    }

    #[test]
    fn secrets_without_keys_need_no_delivery() {
        // Keyless secrets blocks (e.g. unfiltered envelopes) stay exempt.
        let decl = minimal_decl(json!({
            "secrets": {"file": "demo.env"}
        }));
        validate_contract_decl("demo", &decl).unwrap();
    }
}
