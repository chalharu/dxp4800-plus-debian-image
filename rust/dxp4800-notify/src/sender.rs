//! Single notify sender (Rust port of `site-services/notify/notify-send`).
//!
//! Sends subject+body via Gmail API (OAuth2 refresh-token flow) and LINE
//! Messaging API push. At-least-once: every notification is queued in an
//! outbox FIRST, removed only after ALL channels succeed. Exit codes:
//! 0 drained, 1 queued-but-undrained, 2 pre-enqueue death.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use dxp4800_core::py_repr;
use serde_json::Value;

pub const SCHEMA: u32 = 1;
pub const LINE_PUSH_URL: &str = "https://api.line.me/v2/bot/message/push";
pub const LINE_BODY_LIMIT: usize = 4000;
pub const GMAIL_TOKEN_URL_DEFAULT: &str = "https://oauth2.googleapis.com/token";
pub const GMAIL_API_URL_DEFAULT: &str =
    "https://gmail.googleapis.com/gmail/v1/users/me/messages/send";
pub const NET_TIMEOUT_SECS: u64 = 30;

pub const DEFAULT_SECRETS: &str = "/run/dxp4800/secrets/notify.env";
pub const DEFAULT_OUTBOX: &str = "/persist/dxp4800-notify/outbox";

pub const SECRET_KEYS: &[&str] = &[
    "REPORT_EMAIL_FROM",
    "REPORT_EMAIL_TO",
    "GMAIL_CLIENT_ID",
    "GMAIL_CLIENT_SECRET",
    "GMAIL_REFRESH_TOKEN",
    "LINE_CHANNEL_TOKEN",
    "LINE_NOTIFY_ID",
];

pub struct RunConfig {
    pub dry_run: bool,
}

pub type Config = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendError {
    pub message: String,
    pub permanent: bool,
}

impl SendError {
    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: false,
        }
    }
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: true,
        }
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SendError {}

fn permanent_http_status(code: u16) -> bool {
    // Any redirect is an endpoint/config misconfiguration (the hardcoded API
    // endpoints never redirect legitimately), not a transient network fault.
    (300..=399).contains(&code) || ((400..=499).contains(&code) && code != 408 && code != 429)
}

fn http_error(e: &ureq::Error) -> SendError {
    let label = short_error(e);
    match e {
        ureq::Error::StatusCode(code) if permanent_http_status(*code) => {
            SendError::permanent(format!("HTTPError({code})"))
        }
        _ => SendError::transient(label),
    }
}

/// Read KEY=VALUE secrets file. There is deliberately NO environment
/// overlay: the channel process runs in its own contract-pinned image with
/// exactly one read-only secret file mounted, so ambient env keys cannot
/// override or poison credentials.
pub fn load_config(secrets_path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(secrets_path)
        .map_err(|e| format!("cannot read secrets file {}: {e}", secrets_path.display()))?;
    let mut conf = Config::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap();
        let key = key.trim();
        // Python: value.strip().strip("'").strip('"') — strips whitespace,
        // then any leading/trailing single quotes, then double quotes.
        let value = value.trim().trim_matches('\'').trim_matches('"');
        if !key.is_empty() {
            conf.insert(key.to_string(), value.to_string());
        }
    }
    Ok(conf)
}

/// Fail closed on missing values. Never prints the values themselves.
pub fn check_config(conf: &Config) -> Result<(), String> {
    let mut missing: Vec<&str> = Vec::new();
    for key in [
        "REPORT_EMAIL_FROM",
        "REPORT_EMAIL_TO",
        "GMAIL_CLIENT_ID",
        "GMAIL_CLIENT_SECRET",
        "GMAIL_REFRESH_TOKEN",
    ] {
        if conf.get(key).is_none_or(|v| v.is_empty()) {
            missing.push(key);
        }
    }
    if conf.get("LINE_CHANNEL_TOKEN").is_none_or(|v| v.is_empty())
        || conf.get("LINE_NOTIFY_ID").is_none_or(|v| v.is_empty())
    {
        missing.push("LINE_CHANNEL_TOKEN/LINE_NOTIFY_ID");
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "notify not configured, missing: {} (see secrets/notify.sops.yaml)",
            missing.join(", ")
        ))
    }
}

pub fn gmail_token_url(conf: &Config) -> String {
    conf.get("GMAIL_TOKEN_URL")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| GMAIL_TOKEN_URL_DEFAULT.to_string())
}

pub fn gmail_api_url(conf: &Config) -> String {
    conf.get("GMAIL_API_URL")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| GMAIL_API_URL_DEFAULT.to_string())
}

pub fn line_url(conf: &Config) -> String {
    conf.get("LINE_PUSH_URL")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| LINE_PUSH_URL.to_string())
}

/// application/x-www-form-urlencoded with quote_plus semantics
/// (space becomes +, unreserved + a few marks pass through).
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    fn enc(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    }
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn http_client() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(NET_TIMEOUT_SECS)))
        .build()
        .into()
}

/// Exchange the refresh token for a short-lived access token.
/// The token lives in process memory only (never persisted, never logged).
pub fn get_access_token(conf: &Config) -> Result<String, SendError> {
    let form = form_encode(&[
        (
            "client_id",
            conf.get("GMAIL_CLIENT_ID")
                .map(String::as_str)
                .unwrap_or(""),
        ),
        (
            "client_secret",
            conf.get("GMAIL_CLIENT_SECRET")
                .map(String::as_str)
                .unwrap_or(""),
        ),
        (
            "refresh_token",
            conf.get("GMAIL_REFRESH_TOKEN")
                .map(String::as_str)
                .unwrap_or(""),
        ),
        ("grant_type", "refresh_token"),
    ]);
    let resp = http_client()
        .post(gmail_token_url(conf))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(form.as_str())
        .map_err(|e| {
            let tagged = http_error(&e);
            SendError {
                message: format!("token exchange failed ({tagged})"),
                permanent: tagged.permanent,
            }
        })?;
    let data: Value = resp
        .into_body()
        .read_json()
        .map_err(|e| SendError::transient(format!("token exchange failed ({e:?})")))?;
    match data
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    {
        Some(token) => Ok(token.to_string()),
        None => {
            let err = data
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("no access_token");
            let permanent = matches!(
                err,
                "invalid_grant"
                    | "invalid_client"
                    | "unauthorized_client"
                    | "invalid_request"
                    | "access_denied"
            );
            let message = format!("token exchange refused ({err})");
            if permanent {
                Err(SendError::permanent(message))
            } else {
                Err(SendError::transient(message))
            }
        }
    }
}

fn short_error(e: &ureq::Error) -> String {
    // Redacted labels only (never bodies or URLs): mirrors the Python
    // `type(exc).__name__` shape (URLError, HTTPError, TimeoutError).
    match e {
        ureq::Error::StatusCode(code) => format!("HTTPError({code})"),
        ureq::Error::Timeout(_) => "TimeoutError".to_string(),
        ureq::Error::HostNotFound => "HostNotFound".to_string(),
        ureq::Error::Io(_) => "URLError".to_string(),
        _ => "URLError".to_string(),
    }
}

/// Build the RFC822 message bytes (EmailMessage equivalent: From, To,
/// Subject, Content-Type, Content-Transfer-Encoding, blank, body).
pub fn mime_bytes(from: &str, to: &str, subject: &str, body: &str) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(&format!("From: {from}\n"));
    out.push_str(&format!("To: {to}\n"));
    out.push_str(&format!("Subject: {}\n", mime_header_value(subject)));
    out.push_str("Content-Type: text/plain; charset=\"utf-8\"\n");
    let cte = if body.is_ascii() { "7bit" } else { "8bit" };
    out.push_str(&format!("Content-Transfer-Encoding: {cte}\n"));
    out.push('\n');
    out.push_str(body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.into_bytes()
}

fn mime_header_value(value: &str) -> String {
    if value.is_ascii() && !value.contains('\n') && !value.contains('\r') {
        value.to_string()
    } else {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
        format!("=?utf-8?b?{encoded}?=")
    }
}

/// Send one mail via the Gmail API. Raises on failure; never logs secrets.
pub fn send_mail(conf: &Config, subject: &str, body: &str) -> Result<(), SendError> {
    let msg = mime_bytes(
        conf.get("REPORT_EMAIL_FROM")
            .map(String::as_str)
            .unwrap_or(""),
        conf.get("REPORT_EMAIL_TO")
            .map(String::as_str)
            .unwrap_or(""),
        subject,
        body,
    );
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::URL_SAFE.encode(&msg);
    let token = get_access_token(conf)?;
    let payload = serde_json::json!({ "raw": raw });
    http_client()
        .post(gmail_api_url(conf))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send_json(payload)
        .map_err(|e| {
            let tagged = http_error(&e);
            SendError {
                message: format!("gmail send failed ({tagged})"),
                permanent: tagged.permanent,
            }
        })?;
    Ok(())
}

/// Push one LINE message. Raises on any failure; never logs the token.
pub fn send_line(conf: &Config, body: &str) -> Result<(), SendError> {
    let text: String = body.chars().take(LINE_BODY_LIMIT).collect();
    let payload = serde_json::json!({
        "to": conf.get("LINE_NOTIFY_ID").map(String::as_str).unwrap_or(""),
        "messages": [{ "type": "text", "text": text }],
    });
    http_client()
        .post(line_url(conf))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                conf.get("LINE_CHANNEL_TOKEN")
                    .map(String::as_str)
                    .unwrap_or("")
            ),
        )
        .header("Content-Type", "application/json")
        .send_json(payload)
        .map_err(|e| {
            let tagged = http_error(&e);
            SendError {
                message: format!("line send failed ({tagged})"),
                permanent: tagged.permanent,
            }
        })?;
    Ok(())
}

/// Attempt both channels for one queued record; delete only on full
/// success. Returns true when delivered.
pub fn try_send_one(conf: &Config, path: &Path, record: &Value) -> bool {
    let subject = record
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or("(no subject)");
    let body = record.get("body").and_then(Value::as_str).unwrap_or("");
    let mut ok_mail = false;
    let mut ok_line = false;
    match send_mail(conf, subject, body) {
        Ok(()) => ok_mail = true,
        Err(e) => println!("notify: mail FAILED (gmail-api: {e})"),
    }
    let line_body = format!(
        "{}\n{}",
        record.get("subject").and_then(Value::as_str).unwrap_or(""),
        body
    );
    match send_line(conf, &line_body) {
        Ok(()) => ok_line = true,
        Err(e) => println!("notify: LINE FAILED ({e})"),
    }
    let id = record.get("id").and_then(Value::as_str).unwrap_or("?");
    if ok_mail && ok_line {
        if let Err(e) = std::fs::remove_file(path) {
            println!(
                "notify: sent but cannot drop outbox {}: {e}",
                path.display()
            );
            return false;
        }
        return true;
    }
    let mut updated = record.clone();
    let attempts = updated.get("attempts").and_then(Value::as_u64).unwrap_or(0);
    if let Some(map) = updated.as_object_mut() {
        map.insert("attempts".to_string(), Value::from(attempts + 1));
    }
    let tmp = path.with_extension("json.tmp");
    if dxp4800_core::fsync_write(
        &tmp,
        dxp4800_core::json_sorted_string(&updated).as_bytes(),
        0o644,
    )
    .is_err()
    {
        println!("notify: cannot update outbox {}", path.display());
    } else if let Err(e) = std::fs::rename(&tmp, path) {
        println!("notify: cannot update outbox {}: {e}", path.display());
    }
    let _ = id;
    false
}

pub fn cmd_send(
    conf: &Config,
    outbox_dir: &Path,
    subject: &str,
    body: &str,
    tag: &str,
    cfg: &RunConfig,
) -> i32 {
    if cfg.dry_run {
        let queued = dxp4800_outbox::list_queued(outbox_dir);
        println!(
            "[dry-run] would queue subject={} ({} bytes body) then flush {} queued record(s); no network, no outbox change",
            py_repr(&Value::String(subject.to_string())),
            body.len(),
            queued.len()
        );
        return 0;
    }
    let record_id = match dxp4800_outbox::enqueue(outbox_dir, subject, body, tag) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: cannot enqueue notification: {e}");
            return 2;
        }
    };
    println!("notify: queued {record_id}");
    cmd_flush(conf, outbox_dir, cfg)
}

pub fn cmd_queue(
    _conf: &Config,
    outbox_dir: &Path,
    subject: &str,
    body: &str,
    tag: &str,
    cfg: &RunConfig,
) -> i32 {
    if cfg.dry_run {
        println!(
            "[dry-run] would queue subject={}; no outbox change",
            py_repr(&Value::String(subject.to_string()))
        );
        return 0;
    }
    match dxp4800_outbox::enqueue(outbox_dir, subject, body, tag) {
        Ok(record_id) => {
            println!("notify: queued {record_id}");
            0
        }
        Err(e) => {
            eprintln!("error: cannot enqueue notification: {e}");
            2
        }
    }
}

pub fn cmd_flush(conf: &Config, outbox_dir: &Path, cfg: &RunConfig) -> i32 {
    if cfg.dry_run {
        let queued = dxp4800_outbox::list_queued(outbox_dir);
        println!(
            "[dry-run] would attempt {} queued record(s); no network, no outbox change",
            queued.len()
        );
        return 0;
    }
    let queued = dxp4800_outbox::list_queued(outbox_dir);
    if queued.is_empty() {
        println!("notify: outbox empty, nothing to send");
        return 0;
    }
    let total = queued.len();
    let mut sent = 0;
    for (path, record) in &queued {
        let value = serde_json::to_value(record).unwrap_or(Value::Null);
        if try_send_one(conf, path, &value) {
            sent += 1;
            println!("notify: sent {}", record.id);
        } else {
            println!("notify: kept {} (will retry next flush)", record.id);
        }
    }
    println!(
        "notify: flush done ({sent}/{total} sent, {} remain queued)",
        total - sent
    );
    if sent == total { 0 } else { 1 }
}
