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

mod txn;
pub(crate) use txn::{acquire_converge_lock, fsync_dir, fsync_file, install_snapshot_transaction};
pub use txn::{recover_interrupted_transaction, transaction_recovery_pending};
mod snapshots;
pub use snapshots::{
    file_sha256, prune_snapshot_gone, read_manifest, snapshot_incomplete, write_manifest,
};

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

/// Running release for the quarantine lift, mirroring
/// `converge::base::running_release` without depending on the converger
/// (the fetcher must stay decoupled from it): ALLOW_ENV-gated override,
/// else the image version file.
fn running_release_for_lift() -> Option<String> {
    let allow_env = std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1");
    if allow_env
        && let Ok(r) = std::env::var("DXP4800_RUNNING_RELEASE")
        && let Some(normed) = norm_running_release(&r)
    {
        return Some(normed);
    }
    let version_file = if allow_env {
        std::env::var("DXP4800_IMAGE_VERSION_FILE")
            .unwrap_or_else(|_| "/etc/dxp4800-version".into())
    } else {
        "/etc/dxp4800-version".to_string()
    };
    let text = std::fs::read_to_string(version_file).ok()?;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("IMAGE_VERSION=") {
            let v = rest.trim().trim_matches(|c| c == '\'' || c == '"');
            if let Some(normed) = norm_running_release(v) {
                return Some(normed);
            }
        }
        if line.starts_with('v')
            && let Some(normed) = norm_running_release(line)
        {
            return Some(normed);
        }
    }
    None
}

/// Strip a leading `v` and surrounding whitespace (mirrors the converger's
/// release normalization without depending on it).
fn norm_running_release(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let v = trimmed.strip_prefix('v').unwrap_or(trimmed).trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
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
    // Alpha.16.5: quarantine verdicts are scoped to the running base that
    // recorded them. A declaration quarantined under an older base (or
    // before base scoping) gets one loud retry here — before the
    // quarantine refusals below — instead of failing fetch forever after
    // the underlying bug was fixed.
    let running = running_release_for_lift();
    for lifted in super::converge_support::lift_stale_quarantines(state_dir, running.as_deref()) {
        log(&lifted);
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
        // Suppressed as a lone send (notification policy): the skip
        // repeats every fetch while quarantined, so it is counted into
        // the suppressed aggregate and reported once with the next real
        // notice instead of spamming the queue.
        crate::notify_policy::StaleAggregate::record(state_dir, "FetchSkippedQuarantined");
        log("fetch skipped quarantined declaration (suppressed lone send; counted for aggregate)");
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
            // Suppressed as a lone send (notification policy): counted
            // into the suppressed aggregate, reported once with the next
            // real notice.
            crate::notify_policy::StaleAggregate::record(state_dir, "FetchSkippedQuarantined");
            log(
                "fetch skipped quarantined declaration (suppressed lone send; counted for aggregate)",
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
