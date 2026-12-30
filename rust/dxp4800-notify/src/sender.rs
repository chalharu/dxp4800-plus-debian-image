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
    /// A monthly-quota refusal (LINE 429 carrying a monthly-limit body):
    /// never permanent and never dead-lettered — the queue core holds
    /// the copy and escalates to mail instead.
    pub quota_held: bool,
}

impl SendError {
    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: false,
            quota_held: false,
        }
    }
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: true,
            quota_held: false,
        }
    }
    pub fn quota_held(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            permanent: false,
            quota_held: true,
        }
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SendError {}

/// Truncated response-body snippet for failure records (429 bodies tell
/// rate-limit apart from the monthly quota; never log credentials —
/// callers pass API error bodies only).
fn body_snippet(body: &str) -> String {
    body.chars()
        .take(500)
        .collect::<String>()
        .trim()
        .to_string()
}

/// True when an API error body names the monthly quota (as opposed to
/// a per-minute rate limit). Matched case-insensitively on the word
/// the providers use ("monthly").
fn is_monthly_quota_body(body: &str) -> bool {
    body.to_lowercase().contains("monthly")
}

fn permanent_http_status(code: u16) -> bool {
    // Any redirect is an endpoint/config misconfiguration (the hardcoded API
    // endpoints never redirect legitimately), not a transient network fault.
    // 429 is never permanent: a rate limit backs off and retries, a
    // monthly quota is held (never dead-lettered) and escalated to mail.
    (300..=399).contains(&code) || ((400..=499).contains(&code) && code != 408 && code != 429)
}

/// POST and always capture (status, body): error bodies are evidence
/// (429 rate-limit vs monthly quota), never discarded. Network faults
/// stay transient without a body.
fn post_capture(
    url: &str,
    headers: &[(&str, &str)],
    payload: serde_json::Value,
    what: &str,
) -> Result<(u16, String), SendError> {
    let mut req = http_client_no_status_error().post(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.send_json(payload).map_err(|e| match e {
        ureq::Error::StatusCode(code) => {
            // Unreachable with http_status_as_error(false); kept as a
            // fail-closed mapping so a client-config regression still
            // classifies 429 correctly (never permanent).
            if code == 429 {
                SendError::transient(format!("{what} failed (HTTPError(429))"))
            } else if permanent_http_status(code) {
                SendError::permanent(format!("{what} failed (HTTPError({code}))"))
            } else {
                SendError::transient(format!("{what} failed (HTTPError({code}))"))
            }
        }
        other => SendError::transient(format!("{what} failed ({})", short_error(&other))),
    })?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    Ok((status, body))
}

/// Classify a captured HTTP failure: 2xx is success (handled by the
/// caller), 429 records the response body and is never permanent
/// (rate limit → backoff retry; monthly quota → hold + escalate), any
/// other error status is permanent only per `permanent_http_status`.
fn classify_captured(status: u16, body: &str, what: &str) -> SendError {
    let snippet = body_snippet(body);
    if status == 429 {
        if is_monthly_quota_body(body) {
            return SendError::quota_held(format!(
                "{what} refused (HTTPError(429) monthly quota; holding, never dead-lettering; body: {snippet})"
            ));
        }
        return SendError::transient(format!(
            "{what} rate-limited (HTTPError(429); backing off; body: {snippet})"
        ));
    }
    let err = SendError {
        message: format!("{what} failed (HTTPError({status}); body: {snippet})"),
        permanent: permanent_http_status(status),
        quota_held: false,
    };
    err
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

/// Client that returns error statuses as responses instead of raising:
/// the response body is evidence (429 rate-limit vs monthly quota) and
/// must be recorded, never discarded with the status.
fn http_client_no_status_error() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(NET_TIMEOUT_SECS)))
        .http_status_as_error(false)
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
    // The token endpoint is form-encoded; capture its status/body the
    // same way so a 429 records its body instead of failing blind.
    let mut req = http_client_no_status_error().post(gmail_token_url(conf));
    req = req.header("Content-Type", "application/x-www-form-urlencoded");
    let mut resp = req.send(form.as_str()).map_err(|e| {
        SendError::transient(format!("token exchange failed ({})", short_error(&e)))
    })?;
    let status = resp.status().as_u16();
    let raw_body = resp.body_mut().read_to_string().unwrap_or_default();
    if !(200..=299).contains(&status) {
        return Err(classify_captured(status, &raw_body, "token exchange"));
    }
    let data: Value = serde_json::from_str(&raw_body)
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
    let (status, body) = post_capture(
        &gmail_api_url(conf),
        &[
            ("Authorization", &format!("Bearer {token}")),
            ("Content-Type", "application/json"),
        ],
        payload,
        "gmail send",
    )?;
    if (200..=299).contains(&status) {
        return Ok(());
    }
    Err(classify_captured(status, &body, "gmail send"))
}

/// Push one LINE message. Raises on any failure; never logs the token.
pub fn send_line(conf: &Config, body: &str) -> Result<(), SendError> {
    let text: String = body.chars().take(LINE_BODY_LIMIT).collect();
    let payload = serde_json::json!({
        "to": conf.get("LINE_NOTIFY_ID").map(String::as_str).unwrap_or(""),
        "messages": [{ "type": "text", "text": text }],
    });
    let (status, body) = post_capture(
        &line_url(conf),
        &[
            (
                "Authorization",
                &format!(
                    "Bearer {}",
                    conf.get("LINE_CHANNEL_TOKEN")
                        .map(String::as_str)
                        .unwrap_or("")
                ),
            ),
            ("Content-Type", "application/json"),
        ],
        payload,
        "line send",
    )?;
    if (200..=299).contains(&status) {
        return Ok(());
    }
    Err(classify_captured(status, &body, "line send"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// One-shot stub HTTP server: replies `status` + `body` to the
    /// first connection, then exits. Returns the base URL.
    fn stub_once(status: u16, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_string();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let reply = format!(
                "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        });
        format!("http://{addr}/")
    }

    fn line_conf(url: &str) -> Config {
        let mut conf = Config::new();
        conf.insert("LINE_CHANNEL_TOKEN".into(), "tok".into());
        conf.insert("LINE_NOTIFY_ID".into(), "nid".into());
        conf.insert("LINE_PUSH_URL".into(), url.into());
        conf
    }

    #[test]
    fn line_429_rate_limit_records_body_and_stays_transient() {
        // fail-before: a 429 recorded only its code and (in the shell
        // plugin) shared the permanent path with 4xx.
        let url = stub_once(429, r#"{"message":"Too many requests"}"#);
        let err = send_line(&line_conf(&url), "hello").expect_err("429 must fail");
        assert!(!err.permanent, "429 is never permanent: {err}");
        assert!(
            !err.quota_held,
            "rate limit is not the monthly quota: {err}"
        );
        assert!(err.message.contains("429"), "{err}");
        assert!(
            err.message.contains("Too many requests"),
            "response body must be recorded: {err}"
        );
    }

    #[test]
    fn line_429_monthly_quota_is_held_never_deadlettered() {
        let url = stub_once(
            429,
            r#"{"message":"You have reached your monthly limit of messages"}"#,
        );
        let err = send_line(&line_conf(&url), "hello").expect_err("quota 429 must fail");
        assert!(!err.permanent, "monthly quota is never permanent: {err}");
        assert!(err.quota_held, "monthly body must route to hold: {err}");
        assert!(err.message.contains("monthly"), "{err}");
    }

    #[test]
    fn line_500_stays_transient_and_400_is_permanent() {
        let url = stub_once(500, "boom");
        let err = send_line(&line_conf(&url), "hello").expect_err("500 must fail");
        assert!(!err.permanent && !err.quota_held, "{err}");
        assert!(err.message.contains("boom"), "body recorded: {err}");
        let url = stub_once(400, r#"{"message":"bad request"}"#);
        let err = send_line(&line_conf(&url), "hello").expect_err("400 must fail");
        assert!(err.permanent && !err.quota_held, "{err}");
    }

    #[test]
    fn line_200_sends() {
        let url = stub_once(200, "{}");
        send_line(&line_conf(&url), "hello").expect("2xx must succeed");
    }
}
