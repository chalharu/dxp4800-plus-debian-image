//! Fixture tests for the notify sender, mirroring the Python
//! `notify-send` contract (no outside network: localhost stub servers).
//!
//! The stub answers the token exchange, the Gmail send endpoint and the
//! LINE push endpoint; behavior toggles via shared flags.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_notify-send"))
}

/// Every request the stub saw: (path, body).
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct Stub {
    base: String,
    received: Received,
    mode: Arc<Mutex<StubMode>>,
}

#[derive(Clone, Copy, PartialEq)]
enum StubMode {
    Ok,
    TokenRefused,
    TokenError,
    GmailError,
}

impl Stub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let received = Arc::new(Mutex::new(Vec::new()));
        let mode = Arc::new(Mutex::new(StubMode::Ok));
        let received2 = received.clone();
        let mode2 = mode.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(1000) {
                let Ok(stream) = stream else { break };
                let received = received2.clone();
                let mode = mode2.clone();
                std::thread::spawn(move || handle(stream, &received, *mode.lock().unwrap()));
            }
        });
        Self {
            base,
            received,
            mode,
        }
    }

    fn set(&self, mode: StubMode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn bodies(&self, path: &str) -> Vec<Vec<u8>> {
        received(self)
            .into_iter()
            .filter(|(p, _)| p == path)
            .map(|(_, b)| b)
            .collect()
    }
}

fn received(stub: &Stub) -> Vec<(String, Vec<u8>)> {
    stub.received.lock().unwrap().clone()
}

fn handle(mut stream: std::net::TcpStream, received: &Received, mode: StubMode) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some(v) = line
            .strip_prefix("Content-Length:")
            .or_else(|| line.strip_prefix("content-length:"))
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    let _ = reader.read_exact(&mut body);
    received.lock().unwrap().push((path.clone(), body.clone()));
    let (status, payload): (u16, Vec<u8>) = match (path.as_str(), mode) {
        ("/token", StubMode::TokenRefused) => (400, br#"{"error": "invalid_grant"}"#.to_vec()),
        ("/token", StubMode::TokenError) => (500, br#"{"error": "boom"}"#.to_vec()),
        ("/token", _) => (
            200,
            format!(
                r#"{{"access_token": "tok-{}", "token_type": "Bearer"}}"#,
                path.len()
            )
            .into_bytes(),
        ),
        ("/gmail", StubMode::GmailError) => (500, br#"{"error": {"code": 500}}"#.to_vec()),
        ("/gmail", _) => (200, br#"{"id": "m1"}"#.to_vec()),
        ("/line", _) => (200, b"{}".to_vec()),
        _ => (404, b"{}".to_vec()),
    };
    let head = format!(
        "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&payload);
}

struct Env {
    dir: PathBuf,
    secrets: PathBuf,
    outbox: PathBuf,
}

impl Env {
    fn fresh(name: &str, stub: &Stub) -> Self {
        let dir = std::env::temp_dir().join(format!("notify-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secrets = dir.join("notify.env");
        std::fs::write(
            &secrets,
            format!(
                "REPORT_EMAIL_FROM=a@example.invalid\nREPORT_EMAIL_TO=b@example.invalid\nGMAIL_CLIENT_ID=cid\nGMAIL_CLIENT_SECRET=sec\nGMAIL_REFRESH_TOKEN=tok\nLINE_CHANNEL_TOKEN=line\nLINE_NOTIFY_ID=nid\nGMAIL_TOKEN_URL={}token\nGMAIL_API_URL={}gmail\nLINE_PUSH_URL={}line\n",
                stub.base, stub.base, stub.base
            ),
        )
        .unwrap();
        Self {
            outbox: dir.join("outbox"),
            secrets,
            dir,
        }
    }

    fn run(&self, _stub: &Stub, args: &[&str]) -> (i32, String) {
        let mut cmd = std::process::Command::new(bin());
        cmd.arg("--secrets")
            .arg(&self.secrets)
            .arg("--outbox")
            .arg(&self.outbox);
        cmd.args(args);
        // No environment override path: endpoints come from the per-channel
        // secrets file only (tests write the localhost stub URLs there).
        cmd.env_remove("GMAIL_TOKEN_URL");
        cmd.env_remove("GMAIL_API_URL");
        cmd.env_remove("NOTIFY_LINE_URL");
        cmd.env_remove("NOTIFY_SECRETS_FILE");
        cmd.env_remove("NOTIFY_OUTBOX_DIR");
        let out = cmd.output().unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(99), text)
    }

    fn queued_files(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.outbox)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|e| e == "json"))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn read_record(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn queue_writes_sorted_record() {
    let stub = Stub::start();
    let env = Env::fresh("queue", &stub);
    let (rc, out) = env.run(
        &stub,
        &["queue", "--subject", "S", "--body", "B", "--tag", "t"],
    );
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("notify: queued"));
    let files = env.queued_files();
    assert_eq!(files.len(), 1);
    let rec = read_record(&files[0]);
    assert_eq!(rec["subject"], serde_json::json!("S"));
    assert_eq!(rec["attempts"], serde_json::json!(0));
    // Sorted keys, Python parity: attempts body id schema subject tag.
    let text = std::fs::read_to_string(&files[0]).unwrap();
    let order: Vec<&str> = [
        "\"attempts\"",
        "\"body\"",
        "\"id\"",
        "\"schema\"",
        "\"subject\"",
        "\"tag\"",
    ]
    .into_iter()
    .filter(|k| text.contains(k))
    .collect();
    let mut sorted = order.clone();
    sorted.sort_by_key(|k| text.find(k).unwrap());
    assert_eq!(order, sorted);
    assert!(text.ends_with('\n'));
}

#[test]
fn send_drains_both_channels() {
    let stub = Stub::start();
    let env = Env::fresh("send", &stub);
    let (rc, out) = env.run(
        &stub,
        &[
            "send",
            "--subject",
            "Hello",
            "--body",
            "World",
            "--tag",
            "gate",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("flush done (1/1 sent"));
    assert!(env.queued_files().is_empty());
    // Gmail got one raw payload with the headers + body.
    let gmail = stub.bodies("/gmail");
    assert_eq!(gmail.len(), 1);
    let payload: serde_json::Value = serde_json::from_slice(&gmail[0]).unwrap();
    let raw = payload["raw"].as_str().unwrap();
    use base64::Engine as _;
    let mime = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE
            .decode(raw)
            .unwrap(),
    )
    .unwrap();
    assert!(mime.contains("From: a@example.invalid"));
    assert!(mime.contains("To: b@example.invalid"));
    assert!(mime.contains("Subject: Hello"));
    assert!(mime.contains("World"));
    // LINE got subject + body.
    let line = stub.bodies("/line");
    assert_eq!(line.len(), 1);
    let payload: serde_json::Value = serde_json::from_slice(&line[0]).unwrap();
    assert_eq!(payload["to"], serde_json::json!("nid"));
    assert!(
        payload["messages"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Hello")
    );
}

#[test]
fn refused_token_keeps_record_with_attempt() {
    let stub = Stub::start();
    stub.set(StubMode::TokenRefused);
    let env = Env::fresh("refused", &stub);
    let (rc, out) = env.run(&stub, &["send", "--subject", "S", "--body", "B"]);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("will retry"));
    let files = env.queued_files();
    assert_eq!(files.len(), 1);
    assert_eq!(read_record(&files[0])["attempts"], serde_json::json!(1));
}

#[test]
fn token_http_error_keeps_record_with_attempt() {
    // A 500 from the token endpoint is NOT a refused grant: the record must
    // stay queued with its attempt count bumped, exactly like a refusal.
    let stub = Stub::start();
    stub.set(StubMode::TokenError);
    let env = Env::fresh("tokenerr", &stub);
    let (rc, out) = env.run(&stub, &["send", "--subject", "S", "--body", "B"]);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("will retry"), "{out}");
    let files = env.queued_files();
    assert_eq!(files.len(), 1);
    assert_eq!(read_record(&files[0])["attempts"], serde_json::json!(1));
}

#[test]
fn gmail_http_error_keeps_record_with_attempt() {
    // Mail 500 but LINE succeeds: a partial send must NOT drop the record
    // (and the LINE side must have delivered the same story).
    let stub = Stub::start();
    stub.set(StubMode::GmailError);
    let env = Env::fresh("gmailerr", &stub);
    let (rc, out) = env.run(&stub, &["send", "--subject", "S", "--body", "B"]);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("mail FAILED"), "{out}");
    assert!(out.contains("will retry"), "{out}");
    let files = env.queued_files();
    assert_eq!(files.len(), 1);
    assert_eq!(read_record(&files[0])["attempts"], serde_json::json!(1));
    assert_eq!(stub.bodies("/line").len(), 1);
}

#[test]
fn dry_run_changes_nothing() {
    let stub = Stub::start();
    let env = Env::fresh("dry", &stub);
    let (rc, out) = env.run(
        &stub,
        &["--dry-run", "send", "--subject", "S", "--body", "B"],
    );
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("no network, no outbox change"));
    assert!(env.queued_files().is_empty());
    assert!(stub.bodies("/gmail").is_empty() && stub.bodies("/line").is_empty());
}

#[test]
fn missing_config_is_exit_2() {
    let stub = Stub::start();
    let env = Env::fresh("missing", &stub);
    let (rc, out) = env.run(&stub, &["send", "--subject", "S"]);
    // config exists here; break it by pointing at nothing is covered
    // below — this run must succeed (exit 0, drained).
    assert_eq!(rc, 0, "{out}");
    let missing = Env {
        dir: env.dir.clone(),
        secrets: env.dir.join("nope.env"),
        outbox: env.dir.join("o2"),
    };
    let (rc, out) = missing.run(&stub, &["queue", "--subject", "S"]);
    assert_eq!(rc, 2, "{out}");
    assert!(out.contains("cannot read secrets file"));
}

#[test]
fn line_body_truncated_to_limit() {
    let stub = Stub::start();
    let env = Env::fresh("trunc", &stub);
    let big = "x".repeat(9000);
    let (rc, _) = env.run(&stub, &["send", "--subject", "S", "--body", &big]);
    assert_eq!(rc, 0);
    let line = stub.bodies("/line");
    assert_eq!(line.len(), 1);
    let payload: serde_json::Value = serde_json::from_slice(&line[0]).unwrap();
    let text = payload["messages"][0]["text"].as_str().unwrap();
    assert!(text.len() <= 4000, "len={}", text.len());
}

#[test]
fn gmail_auth_round_trip() {
    // auth-url prints a consent URL; exchange trades the code.
    let gmail = PathBuf::from(env!("CARGO_BIN_EXE_gmail-auth"));
    let dir = std::env::temp_dir().join(format!("gmail-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.json");
    let out = std::process::Command::new(&gmail)
        .arg("auth-url")
        .arg("--client-id")
        .arg("cid")
        .arg("--state-file")
        .arg(&state)
        .output()
        .unwrap();
    assert!(out.status.success());
    let url = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(url.contains("accounts.google.com") && url.contains("code_challenge"));
    assert!(state.exists());
    // Exchange against a stub token endpoint.
    let stub = Stub::start();
    let out = std::process::Command::new(&gmail)
        .arg("exchange")
        .arg("CODE123")
        .arg("--client-id")
        .arg("cid")
        .arg("--client-secret")
        .arg("sec")
        .arg("--state-file")
        .arg(&state)
        .arg("--token-url")
        .arg(format!("{}exchange-token", stub.base))
        .env("GMAIL_TOKEN_URL", format!("{}exchange-token", stub.base))
        .output()
        .unwrap();
    // The stub has no /exchange-token route: any 404 body without a
    // refresh_token is a refusal (exit 1), never a crash.
    assert_eq!(out.status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_channel_plugin_ignores_env_overrides_and_classifies_permanent() {
    let stub = Stub::start();
    let dir = std::env::temp_dir().join(format!(
        "notify-channel-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let secrets = dir.join("gmail.env");
    std::fs::write(
        &secrets,
        format!(
            "REPORT_EMAIL_FROM=a@example.invalid\nREPORT_EMAIL_TO=b@example.invalid\nGMAIL_CLIENT_ID=cid\nGMAIL_CLIENT_SECRET=sec\nGMAIL_REFRESH_TOKEN=tok\nGMAIL_TOKEN_URL={}token\nGMAIL_API_URL={}gmail\n",
            stub.base, stub.base
        ),
    )
    .unwrap();
    let channel = PathBuf::from(env!("CARGO_BIN_EXE_notify-channel"));
    let run = |mode: StubMode| -> (i32, String) {
        stub.set(mode);
        let mut child = std::process::Command::new(&channel)
            .args([
                "--channel",
                "gmail",
                "--secrets",
                &secrets.to_string_lossy(),
            ])
            // Ambient env overrides must be ignored (only the file is read).
            .env("GMAIL_TOKEN_URL", "http://127.0.0.1:9/evil-token")
            .env("GMAIL_API_URL", "http://127.0.0.1:9/evil-api")
            .env("NOTIFY_GMAIL_CLIENT_ID", "evil")
            .env("NOTIFY_REPORT_EMAIL_TO", "evil@example.invalid")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(br#"{"subject":"S","body":"B"}"#)
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(99), text)
    };
    // File URLs are used (ambient env URLs are ignored): success = 0.
    let (rc, out) = run(StubMode::Ok);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("\"ack\":true"), "{out}");
    let sent = stub.bodies("/gmail");
    assert_eq!(sent.len(), 1, "message must be sent via file endpoint");
    let payload: serde_json::Value = serde_json::from_slice(&sent[0]).unwrap();
    use base64::Engine as _;
    let mime = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE
            .decode(payload["raw"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(
        mime.contains("To: b@example.invalid") && !mime.contains("evil@example.invalid"),
        "NOTIFY_* env override leaked into recipient: {mime}"
    );
    // 4xx invalid_grant = permanent (exit 2, queue may dead-letter poison).
    let (rc, out) = run(StubMode::TokenRefused);
    assert_eq!(rc, 2, "permanent token refusal must exit 2: {out}");
    // 5xx = transient (exit 1, queue retries).
    let (rc, out) = run(StubMode::TokenError);
    assert_eq!(rc, 1, "transient token error must exit 1: {out}");
    let _ = std::fs::remove_dir_all(&dir);
}
