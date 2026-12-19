//! Site snapshot fetcher (Rust port of `updater/site_fetch.py`).
//!
//! Pulls the private site repo as a GitHub tarball snapshot (no git on
//! the host) and converges `/persist/user-persist` toward it. Only data
//! files cross the channel (allowlist); the fetcher never installs code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

mod fetch_support;
use fetch_support::{fetch_notify, tempfile_dir};

pub const API_DEFAULT: &str = "https://api.github.com";
pub const MAX_TARBALL_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MEMBER_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_MEMBERS: usize = 32;
pub const NET_TIMEOUT_SECS: u64 = 60;
pub const DOWNLOAD_TIMEOUT_SECS: u64 = 300;

pub const ALLOW_TOP: &[&str] = &[
    "site.yaml",
    "admin.pub",
    "zfs/datasets.yaml",
    "zfs/snapshot-policy.yaml",
    "datasets.yaml",
    "snapshot-policy.yaml",
];
pub const ALLOW_SECRETS_SUFFIX: &str = ".sops.yaml";

pub fn api_base() -> String {
    let hook = std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1");
    match std::env::var("DXP4800_GITHUB_API")
        .ok()
        .filter(|v| !v.is_empty())
    {
        Some(url) if hook => url,
        _ => API_DEFAULT.to_string(),
    }
}

pub fn log(msg: &str) {
    println!("site-fetch: {msg}");
}

pub fn err(msg: &str) {
    eprintln!("site-fetch: error: {msg}");
}

pub fn b64url(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Parse KEY=VALUE-ish defaults (also tolerates `key: value` lines).
/// Quote stripping mirrors Python `strip().strip("'").strip('"')`.
pub fn load_simple_kv(text: &str) -> BTreeMap<String, String> {
    fn strip_quotes(value: &str) -> String {
        value
            .trim()
            .trim_matches('\'')
            .trim_matches('"')
            .to_string()
    }
    let mut out = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(eq) = line.find('=') {
            let before = &line[..eq];
            if !before.contains(':') {
                let key = before.trim();
                if !key.is_empty() {
                    out.insert(key.to_string(), strip_quotes(&line[eq + 1..]));
                }
                continue;
            }
        }
        if let Some(colon) = line.find(':') {
            let key = line[..colon].trim();
            if !key.is_empty() {
                out.insert(key.to_string(), strip_quotes(&line[colon + 1..]));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct FetchParams {
    pub repo: String,
    pub git_ref: String,
    pub app_id: Option<String>,
    pub client_id: Option<String>,
    pub installation_id: Option<String>,
    pub source: String,
}

fn as_int_or_none(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    match value.parse::<i64>() {
        Ok(_) => Some(value.to_string()),
        Err(_) => Some(value.to_string()),
    }
}

pub fn load_fetch_params(site_yaml: Option<&Path>, defaults: &Path) -> Result<FetchParams, String> {
    if let Some(sy) = site_yaml {
        if let Some(dir) = sy.parent() {
            let bootstrap = dir.join("fetch.conf");
            if bootstrap.is_file() {
                let text = std::fs::read_to_string(&bootstrap).unwrap_or_default();
                let kv = load_simple_kv(&text);
                let or_empty = |k: &str| kv.get(k).cloned().unwrap_or_default();
                return Ok(FetchParams {
                    repo: or_empty("repo"),
                    git_ref: {
                        let r = or_empty("ref");
                        if r.is_empty() { "main".to_string() } else { r }
                    },
                    app_id: kv.get("app_id").and_then(|v| as_int_or_none(v)),
                    client_id: kv.get("client_id").cloned(),
                    installation_id: kv.get("installation_id").and_then(|v| as_int_or_none(v)),
                    source: "fetch.conf".to_string(),
                });
            }
        }
        if sy.is_file() {
            let text =
                std::fs::read_to_string(sy).map_err(|e| format!("site YAML unreadable: {e}"))?;
            let data: Value = super::yaml::load_yaml_no_dup(&text)
                .map_err(|e| format!("site YAML unreadable: {e}"))?;
            let map = data
                .as_object()
                .ok_or_else(|| format!("site YAML top level must be a map: {}", sy.display()))?;
            let fetch = map.get("fetch").cloned().unwrap_or(Value::Null);
            let fmap = fetch.as_object();
            let get = |k: &str| fmap.and_then(|m| m.get(k));
            let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
            return Ok(FetchParams {
                repo: s(get("repo")),
                git_ref: {
                    let r = s(get("ref"));
                    if r.is_empty() { "main".to_string() } else { r }
                },
                app_id: get("app_id").map(json_scalar_string),
                client_id: get("client_id").map(json_scalar_string),
                installation_id: get("installation_id").map(json_scalar_string),
                source: "site.yaml".to_string(),
            });
        }
    }
    if defaults.is_file() {
        let text = std::fs::read_to_string(defaults).unwrap_or_default();
        let kv = load_simple_kv(&text);
        let or_empty = |k: &str| kv.get(k).cloned().unwrap_or_default();
        return Ok(FetchParams {
            repo: or_empty("repo"),
            git_ref: {
                let r = or_empty("ref");
                if r.is_empty() { "main".to_string() } else { r }
            },
            app_id: kv.get("app_id").and_then(|v| as_int_or_none(v)),
            client_id: kv.get("client_id").cloned(),
            installation_id: kv.get("installation_id").and_then(|v| as_int_or_none(v)),
            source: "defaults".to_string(),
        });
    }
    Ok(FetchParams::default())
}

fn json_scalar_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Null => "None".to_string(),
        other => other.to_string(),
    }
}

/// Refuse group/other-visible or implausibly sized key files.
pub fn check_key(key_path: &Path) -> Result<(), String> {
    let meta =
        std::fs::metadata(key_path).map_err(|e| format!("refusing: cannot stat key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "refusing: key {} is group/other-visible",
                key_path.display()
            ));
        }
    }
    if meta.len() == 0 || meta.len() > 16384 {
        return Err(format!(
            "refusing: key {} has implausible size",
            key_path.display()
        ));
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct JwtHeader {
    alg: &'static str,
    typ: &'static str,
}

#[derive(serde::Serialize)]
struct JwtPayload<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

pub fn mint_jwt(key_path: &Path, iss: &str) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let header = serde_json::to_string(&JwtHeader {
        alg: "RS256",
        typ: "JWT",
    })
    .unwrap();
    let payload = serde_json::to_string(&JwtPayload {
        iat: now - 60,
        exp: now + 600,
        iss,
    })
    .unwrap();
    use base64::Engine as _;
    let signing_input = format!(
        "{}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header.as_bytes()),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes())
    );
    let out = std::process::Command::new("openssl")
        .args(["dgst", "-sha256", "-sign", &key_path.to_string_lossy()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(signing_input.as_bytes())?;
            child.wait_with_output()
        })
        .map_err(|_| "JWT signing failed".to_string())?;
    if !out.status.success() {
        return Err("JWT signing failed".to_string());
    }
    Ok(format!(
        "{signing_input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&out.stdout)
    ))
}

fn http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .build()
        .into()
}

pub fn api_json(
    method: &str,
    url: &str,
    token: Option<&str>,
    payload: Option<&Value>,
) -> Result<Value, String> {
    let agent = http_agent(NET_TIMEOUT_SECS);
    if method == "POST" {
        let mut req = agent.post(url);
        req = req
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "dxp4800-site-fetch/1.0");
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        let mut resp = match payload {
            Some(p) => req.send_json(p),
            None => req.send_empty(),
        }
        .map_err(|e| format!("API request failed: {method} {url} ({e:?})"))?;
        resp.body_mut()
            .read_json::<Value>()
            .map_err(|e| format!("API request failed: {method} {url} ({e:?})"))
    } else {
        let mut req = agent.get(url);
        req = req
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "dxp4800-site-fetch/1.0");
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }
        let mut resp = req
            .call()
            .map_err(|e| format!("API request failed: {method} {url} ({e:?})"))?;
        resp.body_mut()
            .read_json::<Value>()
            .map_err(|e| format!("API request failed: {method} {url} ({e:?})"))
    }
}

pub fn installation_token(jwt: &str, installation_id: &str) -> Result<String, String> {
    let data = api_json(
        "POST",
        &format!(
            "{}/app/installations/{installation_id}/access_tokens",
            api_base()
        ),
        Some(jwt),
        None,
    )?;
    data.get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "token endpoint returned no token".to_string())
}

pub fn resolve_sha(repo: &str, git_ref: &str, token: &str) -> Result<String, String> {
    let data = api_json(
        "GET",
        &format!("{}/repos/{repo}/commits/{git_ref}", api_base()),
        Some(token),
        None,
    )?;
    match data.get("sha").and_then(Value::as_str) {
        Some(sha) if sha.len() == 40 => Ok(sha.to_string()),
        _ => Err("ref resolution returned no commit SHA".to_string()),
    }
}

pub fn download_tarball(repo: &str, sha: &str, token: &str, dest: &Path) -> Result<(), String> {
    let agent = http_agent(DOWNLOAD_TIMEOUT_SECS);
    let resp = agent
        .get(format!("{}/repos/{repo}/tarball/{sha}", api_base()))
        .header("Authorization", format!("Bearer {token}"))
        .header("Accept", "application/vnd.github.raw")
        .header("User-Agent", "dxp4800-site-fetch/1.0")
        .call()
        .map_err(|_| "snapshot download failed".to_string())?;
    let mut fh = std::fs::File::create(dest).map_err(|_| "snapshot download failed".to_string())?;
    let mut total: u64 = 0;
    let mut buf = [0u8; 65536];
    use std::io::Read as _;
    let mut reader = resp.into_body().into_reader();
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|_| "snapshot download failed".to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_TARBALL_BYTES {
            return Err(format!(
                "snapshot exceeds {MAX_TARBALL_BYTES} bytes (refusing)"
            ));
        }
        use std::io::Write as _;
        fh.write_all(&buf[..n])
            .map_err(|_| "snapshot download failed".to_string())?;
    }
    fh.sync_all()
        .map_err(|e| format!("snapshot download fsync failed: {e}"))?;
    drop(fh);
    fsync_dir(dest.parent().unwrap_or(Path::new(".")))?;
    Ok(())
}

/// Map a tarball member to its user-persist destination, or None.
pub fn allowed_member(name: &str) -> Option<String> {
    let rel = name.split_once('/')?.1;
    if ALLOW_TOP.contains(&rel) {
        return Some(rel.to_string());
    }
    if let Some(rest) = rel.strip_prefix("secrets/")
        && rest.ends_with(ALLOW_SECRETS_SUFFIX)
        && !rest.contains('/')
        && !rest.is_empty()
    {
        return Some(rel.to_string());
    }
    None
}

/// Lexically confine `rel` under `staging` (no absolute paths, no `..` escapes).
fn join_staging(staging: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') {
        return None;
    }
    let mut out = staging.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

pub fn extract_allowlisted(tarball: &Path, staging: &Path) -> Result<Vec<String>, String> {
    let data = std::fs::read(tarball).map_err(|e| format!("snapshot unreadable: {e}"))?;
    let gz = flate2::read::GzDecoder::new(&data[..]);
    let mut tar = tar::Archive::new(gz);
    let entries = tar
        .entries()
        .map_err(|e| format!("snapshot unreadable: {e}"))?;
    // First pass: collect regular files (count cap mirrors tar.getmembers).
    let mut members: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("snapshot unreadable: {e}"))?;
        if entry.header().entry_type().is_file() {
            let mut buf = Vec::new();
            use std::io::Read as _;
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("snapshot unreadable: {e}"))?;
            // Raw bytes: the validated `path()` rejects `..` members
            // outright, but traversal members must be *seen* (and skipped
            // by the allowlist) rather than fail the whole snapshot.
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            members.push((name, buf));
        }
    }
    if members.len() > MAX_MEMBERS * 4 {
        return Err("snapshot has too many files (refusing)".to_string());
    }
    let mut placed = Vec::new();
    let mut total: u64 = 0;
    for (name, body) in &members {
        let Some(dest_rel) = allowed_member(name) else {
            continue;
        };
        if body.len() as u64 > MAX_MEMBER_BYTES {
            return Err(format!("snapshot member too large: {dest_rel}"));
        }
        total += body.len() as u64;
        if total > MAX_TARBALL_BYTES {
            return Err("snapshot unpacked size exceeds limit (refusing)".to_string());
        }
        let Some(dest) = join_staging(staging, &dest_rel) else {
            continue;
        };
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("staging failed: {e}"))?;
        }
        std::fs::write(&dest, body).map_err(|e| format!("staging failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if dest_rel == "site.yaml" || dest_rel.starts_with("secrets/") {
                0o600
            } else {
                0o644
            };
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode));
        }
        placed.push(dest_rel);
    }
    // fsync the staging tree; durability failures are loud (never accept
    // an unconfirmed snapshot).
    for entry in walk_files(staging) {
        fsync_file(&entry)?;
    }
    fsync_dir(staging)?;
    Ok(placed)
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

pub fn file_sha256(path: &Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    Some(dxp4800_core::sha256_hex_bytes(&data))
}

pub fn read_manifest(manifest_file: &Path) -> BTreeMap<String, String> {
    let Ok(text) = std::fs::read_to_string(manifest_file) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return BTreeMap::new();
    };
    match map.get("files") {
        Some(Value::Object(files)) => files
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect(),
        _ => BTreeMap::new(),
    }
}

pub fn snapshot_incomplete(user_persist: &Path, manifest_file: &Path) -> bool {
    let files = read_manifest(manifest_file);
    if files.is_empty() {
        return !user_persist.join("site.yaml").is_file();
    }
    for (rel, want) in &files {
        // Python: `not isinstance(rel, str) or ("/" in rel and rel.startswith("/"))`
        // (JSON object keys are always strings, so this is the starts-with-/ case).
        if rel.starts_with('/') {
            return true;
        }
        match file_sha256(&user_persist.join(rel)) {
            Some(have) if have == *want => {}
            _ => return true,
        }
    }
    false
}

pub fn write_manifest(
    manifest_file: &Path,
    placed: &[String],
    user_persist: &Path,
) -> Result<(), String> {
    let mut files = BTreeMap::new();
    for rel in placed {
        let digest = file_sha256(&user_persist.join(rel))
            .ok_or_else(|| format!("installed file {rel} unreadable for manifest"))?;
        files.insert(rel.clone(), digest);
    }
    let mut map = serde_json::Map::new();
    map.insert(
        "files".to_string(),
        Value::Object(
            files
                .into_iter()
                .map(|(k, v)| (k, Value::String(v)))
                .collect(),
        ),
    );
    let face = manifest_file
        .parent()
        .ok_or_else(|| format!("manifest path {} has no parent", manifest_file.display()))?;
    let parent = face;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("manifest parent {} create failed: {e}", parent.display()))?;
    let tmp = manifest_file.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = dxp4800_core::fsync_write(
        &tmp,
        dxp4800_core::json_sorted_string(&Value::Object(map)).as_bytes(),
        0o644,
    ) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("manifest write failed: {e}"));
    }
    std::fs::rename(&tmp, manifest_file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("manifest rename failed: {e}")
    })?;
    fsync_dir(parent)?;
    Ok(())
}

pub fn prune_snapshot_gone(user_persist: &Path, manifest_file: &Path, placed: &BTreeSet<String>) {
    let files = read_manifest(manifest_file);
    let mut rels: Vec<&String> = files.keys().collect();
    rels.sort();
    for rel in rels {
        if placed.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() {
            continue;
        }
        if *rel == "site.yaml" {
            continue;
        }
        if std::fs::remove_file(user_persist.join(rel)).is_ok() {
            log(&format!("removed repo-deleted file: {rel}"));
        }
    }
}

/// Acquire the shared converge lock (fail fast after 30s, like the
/// Python fetcher: a converge reading mid-install must never mix
/// half-old/half-new snapshot files).
fn acquire_converge_lock(state_dir: &Path) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let _ = std::fs::create_dir_all(state_dir);
    // Lock file: never written, so truncation is irrelevant; state it
    // explicitly instead of leaving the mode implicit.
    let fh = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_dir.join("converge.lock"))
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let rc = unsafe { libc::flock(fh.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Some(fh);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

pub mod fetch_lock {
    //! Lock acquisition wrapper so the bin stays thin.
    use super::*;

    pub fn run(site_yaml: &Path, user_persist: &Path, defaults: &Path, state_dir: &Path) -> i32 {
        let _lock = match acquire_converge_lock(state_dir) {
            Some(fh) => fh,
            None => {
                err("converge lock busy (converge in progress); fetch deferred to next tick");
                return 1;
            }
        };
        fetch_main(site_yaml, user_persist, defaults, state_dir)
    }
}

pub fn fetch_main(site_yaml: &Path, user_persist: &Path, defaults: &Path, state_dir: &Path) -> i32 {
    if let Err(e) = recover_interrupted_transaction(user_persist) {
        err(&format!(
            "cannot recover interrupted snapshot transaction: {e} (nothing changed)"
        ));
        return 1;
    }
    let params = match load_fetch_params(Some(site_yaml), defaults) {
        Ok(p) => p,
        Err(e) => {
            err(&format!("cannot read fetch params: {e}"));
            return 1;
        }
    };
    let repo = params.repo.clone();
    let git_ref = if params.git_ref.is_empty() {
        "main".to_string()
    } else {
        params.git_ref.clone()
    };
    if repo.is_empty() {
        log("no repo configured (first boot before operator setup); idle");
        return 0;
    }
    let installation_id: i64 = match params.installation_id.as_deref().unwrap_or("").parse() {
        Ok(v) => v,
        Err(_) => {
            err("fetch.installation_id must be numeric (nothing changed)");
            return 1;
        }
    };
    let iss = params
        .client_id
        .clone()
        .filter(|s| !s.is_empty())
        .or(params.app_id.clone())
        .unwrap_or_default();
    if iss.is_empty() {
        err("fetch needs client_id or app_id (nothing changed)");
        return 1;
    }
    let key_path = user_persist.join("secrets/github-app.key");
    if !key_path.is_file() {
        err(&format!(
            "missing {} (operator places it; nothing changed)",
            key_path.display()
        ));
        return 1;
    }
    if let Err(e) = check_key(&key_path) {
        err(&format!("{e} (nothing changed)"));
        return 1;
    }
    let jwt = match mint_jwt(&key_path, &iss) {
        Ok(j) => j,
        Err(e) => {
            err(&format!("{e} (nothing changed)"));
            return 1;
        }
    };
    let token = match installation_token(&jwt, &installation_id.to_string()) {
        Ok(t) => t,
        Err(e) => {
            err(&format!("{e} (nothing changed)"));
            return 1;
        }
    };
    let sha = match resolve_sha(&repo, &git_ref, &token) {
        Ok(s) => s,
        Err(e) => {
            err(&format!("{e} (nothing changed)"));
            return 1;
        }
    };
    let sha_file = user_persist.join(".site-sha");
    let manifest_file = user_persist.join(".site-files");
    let recorded = std::fs::read_to_string(&sha_file)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let quarantine = state_dir.join(format!(
        "quarantine-decl-{}.json",
        &sha[..12.min(sha.len())]
    ));
    if quarantine.is_file() {
        err(&format!(
            "{repo}@{git_ref} -> {} is a quarantined declaration generation (full validation failed; not re-staged)",
            &sha[..12.min(sha.len())]
        ));
        fetch_notify(
            "dxp4800 fetch skipped quarantined declaration",
            &format!("{repo}@{git_ref} -> {}", &sha[..12.min(sha.len())]),
            &format!("quarantine-git:{}:{}", repo, &sha[..12.min(sha.len())]),
            3,
        );
        return 1;
    }
    if recorded == sha && !snapshot_incomplete(user_persist, &manifest_file) {
        log(&format!(
            "{repo}@{git_ref} unchanged ({}); nothing to do",
            &sha[..12.min(sha.len())]
        ));
        return 0;
    }
    if recorded == sha {
        log(&format!(
            "{repo}@{git_ref} SHA matches but local files need repair; re-fetching"
        ));
    }
    let tmpdir = match tempfile_dir(user_persist) {
        Some(d) => d,
        None => {
            err("cannot create staging dir (nothing changed)");
            return 1;
        }
    };
    let code = (|| -> i32 {
        let tarball = tmpdir.join("snapshot.tar.gz");
        if let Err(e) = download_tarball(&repo, &sha, &token, &tarball) {
            err(&format!("{e} (nothing changed)"));
            return 1;
        }
        let staging = tmpdir.join("staging");
        if std::fs::create_dir_all(&staging).is_err() {
            err("cannot create staging dir (nothing changed)");
            return 1;
        }
        let placed = match extract_allowlisted(&tarball, &staging) {
            Ok(p) => p,
            Err(e) => {
                err(&format!("{e} (nothing changed)"));
                return 1;
            }
        };
        if !placed.iter().any(|r| r == "site.yaml") {
            err("snapshot has no site.yaml at top level (nothing changed)");
            return 1;
        }
        let staged_yaml = staging.join("site.yaml");
        let staged_text = std::fs::read_to_string(&staged_yaml).unwrap_or_default();
        let staged_yaml_sha = dxp4800_core::sha256_hex_bytes(staged_text.as_bytes());
        let q_yaml = state_dir.join(format!(
            "quarantine-decl-{}.json",
            &staged_yaml_sha[..12.min(staged_yaml_sha.len())]
        ));
        if q_yaml.is_file() {
            err(&format!(
                "fetched site.yaml generation {} is quarantined (full validation failed on the running Base; not staged)",
                &staged_yaml_sha[..12.min(staged_yaml_sha.len())]
            ));
            fetch_notify(
                "dxp4800 fetch skipped quarantined declaration",
                &format!(
                    "{repo}@{git_ref} -> {} (declaration {} quarantined)",
                    &sha[..12.min(sha.len())],
                    &staged_yaml_sha[..12.min(staged_yaml_sha.len())]
                ),
                &format!(
                    "quarantine-decl:{}:{}",
                    repo,
                    &staged_yaml_sha[..12.min(staged_yaml_sha.len())]
                ),
                3,
            );
            return 1;
        }
        // Validate the fetched declaration before it replaces the live
        // one. A broken commit must never destroy the last-known-good.
        let staged_val = match super::yaml::load_yaml_no_dup(&staged_text) {
            Ok(Value::Object(map)) => Value::Object(map),
            Ok(_) => {
                err("fetched site.yaml is not a map (keeping live declaration)");
                return 1;
            }
            Err(e) if e.starts_with("duplicate key:") => {
                err(&format!(
                    "fetched site.yaml duplicate key: {e} (keeping live declaration)"
                ));
                fetch_notify(
                    "dxp4800 fetch rejected invalid declaration",
                    &format!(
                        "{repo}@{git_ref} -> {} duplicate key",
                        &sha[..12.min(sha.len())]
                    ),
                    &format!("reject-duplicate:{}:{}", repo, &sha[..12.min(sha.len())]),
                    3,
                );
                return 1;
            }
            Err(e) => {
                err(&format!(
                    "fetched site.yaml unreadable: {e} (keeping live declaration)"
                ));
                fetch_notify(
                    "dxp4800 fetch rejected unreadable declaration",
                    &format!(
                        "{repo}@{git_ref} -> {} does not parse",
                        &sha[..12.min(sha.len())]
                    ),
                    &format!("reject-parse:{}:{}", repo, &sha[..12.min(sha.len())]),
                    3,
                );
                return 1;
            }
        };
        // Release downgrade rejection against the live declaration (when
        // the live file is readable): a fetch snapshot must not roll the
        // declared Base backwards even if it carries unknown keys.
        if let Some(Value::String(live_text)) =
            std::fs::read_to_string(user_persist.join("site.yaml"))
                .ok()
                .map(Value::String)
            && let Ok(Value::Object(live_map)) = super::yaml::load_yaml_no_dup(&live_text)
        {
            let live_release = live_map
                .get("base_image")
                .and_then(|b| b.get("release"))
                .and_then(Value::as_str);
            let staged_release = staged_val
                .pointer("/base_image/release")
                .and_then(Value::as_str);
            if let (Some(live_rel), Some(staged_rel)) = (live_release, staged_release) {
                match crate::schema::compare_releases(staged_rel, live_rel) {
                    Some(std::cmp::Ordering::Less) => {
                        err(&format!(
                            "fetched base_image.release {staged_rel} is older than live {live_rel} (release downgrade rejected; keeping live declaration)"
                        ));
                        fetch_notify(
                            "dxp4800 fetch rejected downgrade declaration",
                            &format!(
                                "{repo}@{git_ref} -> {} targets older base {staged_rel} < {live_rel}",
                                &sha[..12.min(sha.len())]
                            ),
                            &format!("reject-downgrade:{}:{}", repo, &sha[..12.min(sha.len())]),
                            3,
                        );
                        return 1;
                    }
                    None => {
                        err(&format!(
                            "fetched base_image.release {staged_rel} cannot be compared with live {live_rel} (release comparison unknown/downgrade-indeterminate rejected; keeping live declaration)"
                        ));
                        fetch_notify(
                            "dxp4800 fetch rejected incomparable declaration",
                            &format!(
                                "{repo}@{git_ref} -> {} targets incomparable base {staged_rel} vs {live_rel}",
                                &sha[..12.min(sha.len())]
                            ),
                            &format!("reject-downgrade:{}:{}", repo, &sha[..12.min(sha.len())]),
                            3,
                        );
                        return 1;
                    }
                    Some(_) => {}
                }
            }
        }
        // Alpha.16 fetch forward compatibility (2-stage validation):
        // fetch verifies only the bootstrap subset (schema_version /
        // base_image / fetch), preserves unknown fields verbatim, and
        // raises a loud warning; the new Base validates the whole
        // declaration after reboot.
        let (bootstrap_errors, bootstrap_warnings) = super::schema::validate_bootstrap(&staged_val);
        if !bootstrap_errors.is_empty() {
            for item in &bootstrap_errors {
                err(&format!("fetched site.yaml bootstrap schema: {item}"));
            }
            err("fetched declaration invalid bootstrap subset (keeping live declaration)");
            fetch_notify(
                "dxp4800 fetch rejected invalid declaration",
                &format!(
                    "{repo}@{git_ref} -> {} failed bootstrap validation",
                    &sha[..12.min(sha.len())]
                ),
                &format!("reject-bootstrap:{}:{}", repo, &sha[..12.min(sha.len())]),
                3,
            );
            return 1;
        }
        for w in &bootstrap_warnings {
            log(&format!("WARNING: {w}"));
        }
        if !bootstrap_warnings.is_empty() {
            fetch_notify(
                "dxp4800 fetch staged forward-compatible declaration",
                &format!(
                    "{repo}@{git_ref} -> {}: {} unknown field(s) preserved, full validation after reboot",
                    &sha[..12.min(sha.len())],
                    bootstrap_warnings.len()
                ),
                &format!("forward:{}:{}", repo, &sha[..12.min(sha.len())]),
                2,
            );
        }
        let mut ordered: Vec<String> = placed
            .iter()
            .filter(|r| *r != "site.yaml")
            .cloned()
            .collect();
        ordered.sort();
        if placed.iter().any(|r| r == "site.yaml") {
            ordered.push("site.yaml".to_string());
        }
        let placed_set: std::collections::BTreeSet<String> = placed.into_iter().collect();
        let backup_root = tmpdir.join("backup");
        if let Err(e) = install_snapshot_transaction(
            &staging,
            user_persist,
            &ordered,
            &manifest_file,
            &placed_set,
            &backup_root,
            &sha,
            &sha_file,
        ) {
            err(&format!(
                "install failed: {e} (transaction rolled back; live snapshot unchanged)"
            ));
            return 1;
        }
        log(&format!(
            "{repo}@{git_ref} -> {} ({} data files)",
            &sha[..12.min(sha.len())],
            ordered.len()
        ));
        0
    })();
    let _ = std::fs::remove_dir_all(&tmpdir);
    code
}

fn txn_dir(user_persist: &Path) -> PathBuf {
    user_persist.join(".fetch-txn")
}

fn txn_journal_path(user_persist: &Path) -> PathBuf {
    txn_dir(user_persist).join("journal.json")
}

/// Whether a pending fetch transaction/journal needs recovery or cleanup.
pub fn transaction_recovery_pending(user_persist: &Path) -> bool {
    txn_dir(user_persist).exists()
}

/// Test-only fsync fault injection (honored only with DXP4800_ALLOW_ENV=1).
/// DXP4800_FETCH_FSYNC_FAIL=<substring> (optional dir:/file: prefix) and
/// DXP4800_FETCH_FSYNC_FAIL_SKIP=<n> skip the first n matching calls.
fn fsync_fault(path: &Path, kind: &str) -> Result<(), String> {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() != Ok("1") {
        return Ok(());
    }
    let Ok(spec) = std::env::var("DXP4800_FETCH_FSYNC_FAIL") else {
        return Ok(());
    };
    if spec.is_empty() {
        return Ok(());
    }
    let (want_kind, rest) = if let Some(rest) = spec.strip_prefix("dir:") {
        ("dir", rest)
    } else if let Some(rest) = spec.strip_prefix("file:") {
        ("file", rest)
    } else {
        ("", spec.as_str())
    };
    if !want_kind.is_empty() && want_kind != kind {
        return Ok(());
    }
    let (exact, needle) = if let Some(rest) = rest.strip_prefix("exact:") {
        (true, rest)
    } else {
        (false, rest)
    };
    let path_s = path.to_string_lossy();
    let matched = if exact {
        path_s == needle
    } else {
        path_s.contains(needle)
    };
    if !matched {
        return Ok(());
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    static MATCHES: AtomicUsize = AtomicUsize::new(0);
    let skip = std::env::var("DXP4800_FETCH_FSYNC_FAIL_SKIP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let n = MATCHES.fetch_add(1, Ordering::SeqCst);
    if n < skip {
        return Ok(());
    }
    Err(format!(
        "injected fsync failure ({kind}) for {}",
        path.display()
    ))
}

fn fsync_dir(dir: &Path) -> Result<(), String> {
    let fh = std::fs::File::open(dir)
        .map_err(|e| format!("fsync dir open {} failed: {e}", dir.display()))?;
    fsync_fault(dir, "dir")?;
    fh.sync_all()
        .map_err(|e| format!("fsync dir {} failed: {e}", dir.display()))
}

fn fsync_file(path: &Path) -> Result<(), String> {
    fsync_fault(path, "file")?;
    let fh = std::fs::File::open(path)
        .map_err(|e| format!("fsync open {} failed: {e}", path.display()))?;
    fh.sync_all()
        .map_err(|e| format!("fsync {} failed: {e}", path.display()))
}

fn copy_file_fsync(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("txn backup dir {} failed: {e}", parent.display()))?;
    }
    let tmp = dst.with_file_name(format!(
        ".{}.tmp.{}",
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp)
        .map_err(|e| format!("txn backup copy {} failed: {e}", src.display()))?;
    fsync_file(&tmp)?;
    std::fs::rename(&tmp, dst)
        .map_err(|e| format!("txn backup rename {} failed: {e}", dst.display()))?;
    if let Some(parent) = dst.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn backup_rel(user_persist: &Path, rel: &str) -> Result<(), String> {
    let src = user_persist.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&src) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() || meta.is_dir() {
        return Err(format!(
            "refusing to replace non-regular live snapshot path {rel} (symlink/dir)"
        ));
    }
    let dst = txn_dir(user_persist).join("backup").join(rel);
    copy_file_fsync(&src, &dst)
}

fn restore_rel(user_persist: &Path, rel: &str) -> Result<(), String> {
    let backup = txn_dir(user_persist).join("backup").join(rel);
    let dest = user_persist.join(rel);
    if backup.is_file() {
        let tmp = dest.with_file_name(format!(
            ".{}.restore.{}",
            dest.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
            std::process::id()
        ));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("txn restore dir for {rel} failed: {e}"))?;
        }
        let _ = std::fs::remove_file(&tmp);
        std::fs::copy(&backup, &tmp).map_err(|e| format!("txn restore copy {rel} failed: {e}"))?;
        fsync_file(&tmp)?;
        std::fs::rename(&tmp, &dest)
            .map_err(|e| format!("txn restore rename {rel} failed: {e}"))?;
    } else {
        match std::fs::symlink_metadata(&dest) {
            Ok(meta) if meta.is_dir() => {
                return Err(format!(
                    "txn restore found directory at {rel} where a file was expected"
                ));
            }
            Ok(_) => {
                std::fs::remove_file(&dest)
                    .map_err(|e| format!("txn restore remove {rel} failed: {e}"))?;
            }
            Err(_) => {}
        }
    }
    if let Some(parent) = dest.parent() {
        fsync_dir(parent)?;
    }
    Ok(())
}

fn read_txn_files(user_persist: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(txn_journal_path(user_persist))
        .map_err(|e| format!("txn journal unreadable: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("txn journal corrupt: {e}"))?;
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "txn journal has no files list".to_string())?;
    let mut out = Vec::new();
    for f in files {
        let rel = f
            .as_str()
            .ok_or_else(|| "txn journal path is not a string".to_string())?;
        join_staging(user_persist, rel)
            .ok_or_else(|| format!("txn journal unsafe path {rel:?}"))?;
        out.push(rel.to_string());
    }
    Ok(out)
}

/// Recover a fetch snapshot transaction interrupted by a crash/power loss.
/// The durable journal exists before the first live-file mutation, and
/// backups are copies (not renames), so recovery is idempotent: every path
/// in the journal is restored to its pre-transaction bytes (or removed if it
/// did not exist). No partial old/new snapshot is ever accepted.
pub fn recover_interrupted_transaction(user_persist: &Path) -> Result<(), String> {
    let txn = txn_dir(user_persist);
    if !txn.exists() {
        return Ok(());
    }
    let journal = txn_journal_path(user_persist);
    if !journal.is_file() {
        // Crash happened before the journal committed: live files untouched.
        if let Err(e) = std::fs::remove_dir_all(&txn)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("recovery cleanup of {} failed: {e}", txn.display()));
        }
        fsync_dir(user_persist)?;
        return Ok(());
    }
    let rels = read_txn_files(user_persist)?;
    log(&format!(
        "recovering interrupted snapshot transaction ({} path(s)); restoring pre-transaction snapshot",
        rels.len()
    ));
    for rel in &rels {
        restore_rel(user_persist, rel)?;
    }
    fsync_dir(user_persist)?;
    match std::fs::remove_file(&journal) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("recovery journal remove failed: {e}")),
    }
    fsync_dir(&txn)?;
    if let Err(e) = std::fs::remove_dir_all(&txn)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!(
            "recovery txn cleanup of {} failed: {e}",
            txn.display()
        ));
    }
    fsync_dir(user_persist)?;
    log("recovered interrupted snapshot transaction (old snapshot restored completely)");
    Ok(())
}

/// Install a staged snapshot transactionally with a crash-safe durable
/// journal: backups of every replaced/pruned user-persist file plus manifest
/// and `.site-sha` are copied under `.fetch-txn/` and fsynced BEFORE the
/// journal is written and before any live path changes. ANY in-process
/// failure rolls back immediately; an abrupt crash is rolled back at the
/// start of the next fetch (recover_interrupted_transaction), so a partial
/// old/new snapshot is never accepted. Manifest and `.site-sha` advance only
/// after every file moved and fsynced.
#[allow(clippy::too_many_arguments)]
fn install_snapshot_transaction(
    staging: &Path,
    user_persist: &Path,
    ordered: &[String],
    manifest_file: &Path,
    placed_set: &std::collections::BTreeSet<String>,
    _backup_root: &Path,
    sha: &str,
    sha_file: &Path,
) -> Result<(), String> {
    let txn = txn_dir(user_persist);
    let _ = std::fs::remove_dir_all(&txn);
    std::fs::create_dir_all(txn.join("backup"))
        .map_err(|e| format!("txn dir create failed: {e}"))?;
    let old_manifest_files = read_manifest(manifest_file);
    let manifest_rel = manifest_file
        .strip_prefix(user_persist)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or(".site-files")
        .to_string();
    let sha_rel = sha_file
        .strip_prefix(user_persist)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or(".site-sha")
        .to_string();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    for rel in ordered {
        touched.insert(rel.clone());
    }
    for rel in old_manifest_files.keys() {
        if placed_set.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() || rel == "site.yaml" {
            continue;
        }
        touched.insert(rel.clone());
    }
    touched.insert(manifest_rel);
    touched.insert(sha_rel);
    let touched_vec: Vec<String> = touched.iter().cloned().collect();
    // 1. Copy every potentially touched live file into the durable txn dir.
    for rel in &touched_vec {
        backup_rel(user_persist, rel)?;
    }
    fsync_dir(&txn.join("backup"))?;
    // 2. Write the durable journal; this is the commit-to-rollback point.
    let journal = txn.join("journal.json");
    let journal_body = dxp4800_core::json_sorted_string(&serde_json::json!({
        "version": 1,
        "files": touched_vec,
        "target_sha": sha,
    }));
    let jtmp = txn.join("journal.json.tmp");
    {
        use std::io::Write as _;
        let mut fh =
            std::fs::File::create(&jtmp).map_err(|e| format!("txn journal create failed: {e}"))?;
        fh.write_all(journal_body.as_bytes())
            .map_err(|e| format!("txn journal write failed: {e}"))?;
        fh.sync_all()
            .map_err(|e| format!("txn journal fsync failed: {e}"))?;
    }
    std::fs::rename(&jtmp, &journal).map_err(|e| format!("txn journal rename failed: {e}"))?;
    // Journal durability is the rollback guarantee: if this fsync fails the
    // journal may be lost across power loss while live files are mutated,
    // accepting a partial snapshot. Refuse acceptance loudly.
    if let Err(e) = fsync_dir(&txn) {
        let _ = std::fs::remove_file(&journal);
        let _ = std::fs::remove_dir_all(&txn);
        return Err(format!(
            "txn journal durability unconfirmed ({e}); refusing snapshot acceptance (live snapshot unchanged)"
        ));
    }
    let rollback_all = |user_persist: &Path| -> Result<(), String> {
        let mut errs = Vec::new();
        for rel in &touched_vec {
            if let Err(e) = restore_rel(user_persist, rel) {
                errs.push(e);
            }
        }
        if let Err(e) = fsync_dir(user_persist) {
            errs.push(e);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    };
    let fail = |msg: String, user_persist: &Path| -> Result<(), String> {
        match rollback_all(user_persist) {
            Ok(()) => {
                if let Err(e) = std::fs::remove_file(&journal)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("{msg}; rollback journal cleanup failed: {e}"));
                }
                if let Err(e) = std::fs::remove_dir_all(&txn)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!("{msg}; rollback txn cleanup failed: {e}"));
                }
                if let Err(e) = fsync_dir(user_persist) {
                    return Err(format!("{msg}; rollback cleanup durability failed: {e}"));
                }
                Err(msg)
            }
            Err(e) => Err(format!("{msg}; rollback also failed: {e}")),
        }
    };
    // 3. Install every staged file (rename replaces atomically).
    let crash_after = if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_FETCH_CRASH_AFTER_FILE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
    } else {
        None
    };
    let mut moved = 0usize;
    for rel in ordered {
        let dest = user_persist.join(rel);
        let src = staging.join(rel);
        if let Some(dir) = dest.parent()
            && let Err(e) = std::fs::create_dir_all(dir)
        {
            return fail(
                format!("install parent for {rel} failed: {e}"),
                user_persist,
            );
        }
        // Durability order: fsync staged file bytes -> rename into place ->
        // fsync parent directory (and again after each entry) before the
        // manifest/.site-sha commit can reference the new bytes.
        if let Err(e) = fsync_file(&src) {
            return fail(format!("install fsync for {rel} failed: {e}"), user_persist);
        }
        if let Err(e) = std::fs::rename(&src, &dest) {
            return fail(format!("install failed for {rel}: {e}"), user_persist);
        }
        if let Some(dir) = dest.parent()
            && let Err(e) = fsync_dir(dir)
        {
            return fail(
                format!("install parent fsync for {rel} failed: {e}"),
                user_persist,
            );
        }
        moved += 1;
        if crash_after == Some(moved) {
            // Simulated abrupt crash (test-only): no in-process rollback.
            std::process::exit(99);
        }
    }
    // 4. Prune repo-deleted allowlisted files from the old manifest.
    for rel in old_manifest_files.keys() {
        if placed_set.contains(rel.as_str()) {
            continue;
        }
        if allowed_member(&format!("x/{rel}")).is_none() || rel == "site.yaml" {
            continue;
        }
        let dest = user_persist.join(rel);
        if std::fs::symlink_metadata(&dest).is_err() {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&dest) {
            return fail(
                format!("prune of repo-deleted {rel} failed: {e}"),
                user_persist,
            );
        }
        if let Some(dir) = dest.parent()
            && let Err(e) = fsync_dir(dir)
        {
            return fail(
                format!("prune parent fsync for {rel} failed: {e}"),
                user_persist,
            );
        }
        log(&format!("removed repo-deleted file: {rel}"));
    }
    let placed_vec: Vec<String> = placed_set.iter().cloned().collect();
    if let Err(e) = write_manifest(manifest_file, &placed_vec, user_persist) {
        return fail(e, user_persist);
    }
    if let Err(e) = fsync_dir(user_persist) {
        return fail(format!("manifest parent fsync failed: {e}"), user_persist);
    }
    let tmp_sha = user_persist.join(".site-sha.tmp");
    let sha_res = (|| -> Result<(), String> {
        std::fs::write(&tmp_sha, format!("{sha}\n"))
            .map_err(|e| format!(".site-sha write failed: {e}"))?;
        fsync_file(&tmp_sha)?;
        std::fs::rename(&tmp_sha, sha_file).map_err(|e| format!(".site-sha rename failed: {e}"))?;
        if let Some(dir) = sha_file.parent() {
            fsync_dir(dir)?;
        }
        Ok(())
    })();
    if let Err(e) = sha_res {
        let _ = std::fs::remove_file(&tmp_sha);
        return fail(e, user_persist);
    }
    if let Err(e) = fsync_dir(user_persist) {
        return fail(format!(".site-sha parent fsync failed: {e}"), user_persist);
    }
    // 5. Commit point: remove journal first, then backup directory.
    match std::fs::remove_file(&journal) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("commit journal remove failed: {e}")),
    }
    fsync_dir(&txn)?;
    if let Err(e) = std::fs::remove_dir_all(&txn)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!("commit txn cleanup failed: {e}"));
    }
    fsync_dir(user_persist)?;
    Ok(())
}
