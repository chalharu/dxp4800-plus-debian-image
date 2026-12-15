//! Gmail OAuth consent helper (Rust port of
//! `site-services/notify/gmail-auth.py`).
//!
//! Step 1 prints the consent URL (PKCE S256, state saved to a 0600 temp
//! file — no secret in it); step 2 trades the code for the refresh
//! token, printed on stdout ONLY.

use std::path::{Path, PathBuf};
use std::time::Duration;

use dxp4800_core::{json_sorted_string, sha256_hex_bytes};
use serde_json::{Map, Value};

use super::sender::form_encode;

pub const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL_DEFAULT: &str = "https://oauth2.googleapis.com/token";
pub const SCOPE: &str = "https://www.googleapis.com/auth/gmail.send.self";
pub const REDIRECT_DEFAULT: &str = "http://localhost";
pub const NET_TIMEOUT_SECS: u64 = 30;

pub fn default_state_file() -> PathBuf {
    std::env::temp_dir().join("dxp4800-gmail-auth.json")
}

/// urlsafe-base64 without padding of `n` random bytes (like
/// `secrets.token_urlsafe`).
pub fn token_urlsafe(nbytes: usize) -> Result<String, String> {
    use std::io::Read as _;
    let mut fh = std::fs::File::open("/dev/urandom").map_err(|e| format!("no randomness: {e}"))?;
    let mut buf = vec![0u8; nbytes];
    fh.read_exact(&mut buf)
        .map_err(|e| format!("short randomness read: {e}"))?;
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf))
}

pub fn token_url(token_url_arg: Option<&str>) -> String {
    if let Some(v) = token_url_arg.filter(|v| !v.is_empty()) {
        return v.to_string();
    }
    for key in ["GMAIL_TOKEN_URL", "NOTIFY_GMAIL_TOKEN_URL"] {
        if let Some(v) = std::env::var(key).ok().filter(|v| !v.is_empty()) {
            return v;
        }
    }
    TOKEN_URL_DEFAULT.to_string()
}

pub fn save_state(path: &Path, payload: &Value) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot write state file {}: {e}", path.display()))?;
    }
    dxp4800_core::fsync_write(path, json_sorted_string(payload).as_bytes(), 0o600)
        .map_err(|e| format!("cannot write state file {}: {e}", path.display()))
}

pub fn load_state(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read state file {} (run auth-url first): {e}",
            path.display()
        )
    })?;
    let data: Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "cannot read state file {} (run auth-url first): {e}",
            path.display()
        )
    })?;
    match &data {
        Value::Object(map)
            if map
                .get("verifier")
                .and_then(Value::as_str)
                .is_some_and(|v| !v.is_empty())
                && map
                    .get("state")
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty()) =>
        {
            Ok(data)
        }
        _ => Err(format!(
            "state file {} is incomplete (run auth-url first)",
            path.display()
        )),
    }
}

pub fn cmd_auth_url(client_id: Option<&str>, redirect_uri: &str, state_file: &Path) -> i32 {
    let client_id = client_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("GMAIL_CLIENT_ID")
                .ok()
                .filter(|v| !v.is_empty())
        });
    let Some(client_id) = client_id else {
        eprintln!("error: missing --client-id (or $GMAIL_CLIENT_ID)");
        return 2;
    };
    let verifier = match token_urlsafe(32) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let challenge_full = sha256_hex_bytes(verifier.as_bytes());
    let challenge_bytes = (0..challenge_full.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&challenge_full[i..i + 2], 16).unwrap_or(0))
        .collect::<Vec<u8>>();
    use base64::Engine as _;
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge_bytes);
    let state = match token_urlsafe(16) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let mut payload = Map::new();
    payload.insert("client_id".to_string(), Value::String(client_id.clone()));
    payload.insert(
        "redirect_uri".to_string(),
        Value::String(redirect_uri.to_string()),
    );
    payload.insert("verifier".to_string(), Value::String(verifier));
    payload.insert("state".to_string(), Value::String(state.clone()));
    if let Err(e) = save_state(state_file, &Value::Object(payload)) {
        eprintln!("error: {e}");
        return 2;
    }
    let params = form_encode(&[
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", redirect_uri),
        ("scope", SCOPE),
        ("access_type", "offline"),
        ("prompt", "consent"),
        ("state", &state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    println!("{AUTH_URL}?{params}");
    eprintln!(
        "open the URL above, approve (gmail.send.self only), then copy the code from the http://localhost/?code=... page and run: gmail-auth exchange <CODE> --client-id ... --client-secret ..."
    );
    0
}

pub fn cmd_exchange(
    code: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    redirect_uri: Option<&str>,
    state_arg: Option<&str>,
    state_file: &Path,
    token_url_arg: Option<&str>,
) -> i32 {
    let client_id = client_id
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("GMAIL_CLIENT_ID")
                .ok()
                .filter(|v| !v.is_empty())
        });
    let client_secret = client_secret
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("GMAIL_CLIENT_SECRET")
                .ok()
                .filter(|v| !v.is_empty())
        });
    let Some(client_id) = client_id else {
        eprintln!("error: missing --client-id (or $GMAIL_CLIENT_ID)");
        return 2;
    };
    let Some(client_secret) = client_secret else {
        eprintln!("error: missing --client-secret (or $GMAIL_CLIENT_SECRET)");
        return 2;
    };
    let saved = match load_state(state_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    if saved.get("client_id").and_then(Value::as_str) != Some(client_id.as_str()) {
        eprintln!("error: client_id differs from the auth-url step (re-run auth-url)");
        return 2;
    }
    if let Some(want) = state_arg.filter(|s| !s.is_empty())
        && saved.get("state").and_then(Value::as_str) != Some(want)
    {
        eprintln!("error: state mismatch (possible CSRF — re-run auth-url)");
        return 2;
    }
    let redirect = redirect_uri
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            saved
                .get("redirect_uri")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| REDIRECT_DEFAULT.to_string());
    let form = form_encode(&[
        ("client_id", &client_id),
        ("client_secret", &client_secret),
        ("code", code),
        ("grant_type", "authorization_code"),
        ("redirect_uri", &redirect),
        (
            "code_verifier",
            saved.get("verifier").and_then(Value::as_str).unwrap_or(""),
        ),
    ]);
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(NET_TIMEOUT_SECS)))
        .build()
        .into();
    let resp = agent
        .post(token_url(token_url_arg))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(form.as_str());
    let data: Value = match resp {
        Ok(r) => match r.into_body().read_json() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: token exchange failed ({e:?})");
                return 1;
            }
        },
        Err(e) => {
            eprintln!("error: token exchange failed ({e:?})");
            return 1;
        }
    };
    match data
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    {
        Some(token) => {
            println!("{token}");
            let _ = std::fs::remove_file(state_file);
            0
        }
        None => {
            let err = data
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            eprintln!(
                "error: no refresh_token issued ({err}): re-run auth-url (prompt=consent is required)"
            );
            1
        }
    }
}
