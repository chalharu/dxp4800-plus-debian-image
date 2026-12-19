//! Common producer enqueue helper: stable message id across retries,
//! ack-wait timeout longer than core startup, and loud nonzero failure.
use serde_json::json;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn usage() -> ! {
    eprintln!(
        "usage: notify-enqueue --socket PATH --subject S [--body T|--body-file F] [--severity N] [--dedup-key K] [--correlation-group G] [--event-kind clear] [--target T]... [--id ID] [--ack-timeout SECS]"
    );
    std::process::exit(2);
}

fn main() {
    let mut socket = PathBuf::from("/run/dxp4800/notify.sock");
    let mut subject = String::new();
    let mut body = String::new();
    let mut body_file: Option<PathBuf> = None;
    let mut severity: u8 = 2;
    let mut dedup_key = String::new();
    let mut correlation_group: Option<String> = None;
    let mut event_kind: Option<String> = None;
    let mut targets: Vec<String> = Vec::new();
    let mut id: Option<String> = None;
    let mut ack_timeout = 180u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--subject" => subject = args.next().unwrap_or_else(|| usage()),
            "--body" => body = args.next().unwrap_or_default(),
            "--body-file" => {
                body_file = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())))
            }
            "--severity" => {
                severity = args
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            "--dedup-key" => dedup_key = args.next().unwrap_or_else(|| usage()),
            "--correlation-group" => correlation_group = args.next(),
            "--event-kind" => event_kind = args.next(),
            "--target" => targets.push(args.next().unwrap_or_else(|| usage())),
            "--id" => id = args.next(),
            "--ack-timeout" => {
                ack_timeout = args.next().and_then(|s| s.parse().ok()).unwrap_or(180)
            }
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    if subject.is_empty() || dedup_key.is_empty() {
        usage();
    }
    if let Some(f) = body_file {
        body = std::fs::read_to_string(f).unwrap_or_else(|e| {
            eprintln!("notify-enqueue: cannot read body file: {e}");
            std::process::exit(1);
        });
    }
    let id = id.unwrap_or_else(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("msg-{}-{}", std::process::id(), nanos)
    });
    let payload = json!({
        "schema_version": 1,
        "id": id,
        "created_at": "",
        "source": "",
        "severity": severity,
        "subject": subject,
        "body": body,
        "dedup_key": dedup_key,
        "expires_at": null,
        "event_kind": event_kind,
        "correlation_group": correlation_group,
        "targets": targets,
    });
    let line = serde_json::to_string(&payload).unwrap();
    // Default ack-wait is 180s (exceeding cold core start + persist mount
    // readiness). Production callers that explicitly pass a shorter,
    // deliberately bounded timeout (BootOrder: --ack-timeout 10 inside its
    // outer timeout 15) get exactly that aligned budget; an unavailable
    // core never silently upgrades it to 180s behind the outer bound.
    let deadline = Instant::now() + Duration::from_secs(ack_timeout);
    let mut last_err = String::from("no attempt");
    while Instant::now() < deadline {
        match UnixStream::connect(&socket) {
            Ok(mut stream) => {
                // Bound each ack read so a connected-but-silent core cannot
                // consume the whole retry budget: the same id is re-sent
                // until deadline (idempotent enqueue on the core).
                let remaining = deadline.saturating_duration_since(Instant::now());
                let per_attempt =
                    remaining.clamp(Duration::from_millis(200), Duration::from_secs(5));
                let _ = stream.set_read_timeout(Some(per_attempt.max(Duration::from_millis(50))));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let _ = stream.write_all(line.as_bytes());
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
                // Half-close the write side so even an older core that
                // waits for EOF can answer immediately; the new core
                // replies on the first newline.
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut buf = [0u8; 4096];
                let mut reply = String::new();
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            reply.push_str(&String::from_utf8_lossy(&buf[..n]));
                            if reply.contains('\n') {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !reply.trim().is_empty() {
                    if let Some(first) = reply.lines().next()
                        && let Ok(v) = serde_json::from_str::<serde_json::Value>(first)
                        && v.get("ack") == Some(&json!(true))
                    {
                        println!("{first}");
                        std::process::exit(0);
                    }
                    last_err = format!("core rejected: {}", reply.trim());
                } else {
                    last_err = "ack read failed".into();
                }
            }
            Err(e) => last_err = format!("connect failed: {e}"),
        }
        // Same message id is re-sent until the core acks (SO_PEERCRED +
        // id dedup make the retry idempotent).
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("notify-enqueue: no durable ack for {id} within {ack_timeout}s: {last_err}");
    std::process::exit(1);
}
