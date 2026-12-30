//! `notify-channel`: stateless single-channel delivery plugin invoked by
//! the notification core. Reads one message JSON from stdin and sends via
//! gmail or line using only its configured secret file.
use std::io::Read;
use std::path::PathBuf;

fn usage() -> ! {
    eprintln!("usage: notify-channel --channel gmail|line [--secrets FILE]");
    std::process::exit(2);
}

fn main() {
    let mut channel = String::new();
    let mut secrets: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--channel" => channel = args.next().unwrap_or_else(|| usage()),
            "--secrets" => secrets = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            _ => usage(),
        }
    }
    if channel != "gmail" && channel != "line" {
        usage();
    }
    // Each channel reads only its own secret file (never a combined env).
    let secrets = secrets
        .unwrap_or_else(|| PathBuf::from(format!("/run/dxp4800/secrets/notify-{channel}.env")));
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        std::process::exit(1);
    }
    let msg: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("notify-channel: invalid message: {e}");
            std::process::exit(1);
        }
    };
    let conf = match dxp4800_notify::load_config(&secrets) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("notify-channel: permanent config error: {e}");
            std::process::exit(2);
        }
    };
    let required: &[&str] = if channel == "gmail" {
        &[
            "REPORT_EMAIL_FROM",
            "REPORT_EMAIL_TO",
            "GMAIL_CLIENT_ID",
            "GMAIL_CLIENT_SECRET",
            "GMAIL_REFRESH_TOKEN",
        ]
    } else {
        &["LINE_CHANNEL_TOKEN", "LINE_NOTIFY_ID"]
    };
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|k| conf.get(*k).is_none_or(|v| v.is_empty()))
        .collect();
    if !missing.is_empty() {
        eprintln!(
            "notify-channel {channel}: permanent config error: missing/empty {} in {}",
            missing.join(", "),
            secrets.display()
        );
        std::process::exit(2);
    }
    let subject = msg
        .get("subject")
        .and_then(|v| v.as_str())
        .unwrap_or("(no subject)");
    let body = msg.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let result = if channel == "gmail" {
        dxp4800_notify::sender::send_mail(&conf, subject, body)
    } else {
        let line_body = format!("{subject}\n{body}");
        dxp4800_notify::sender::send_line(&conf, &line_body)
    };
    match result {
        Ok(()) => println!("{{\"ack\":true,\"channel\":\"{channel}\"}}"),
        Err(e) => {
            eprintln!("notify-channel {channel}: {e}");
            // Exit 2 is the permanent/config classification the queue core
            // uses to dead-letter permanently poisoned critical notices;
            // transient network/5xx/429 failures stay on the retry path.
            // Exit 3 is the monthly-quota hold: the core keeps the copy
            // (never dead-letters it) and escalates to mail instead.
            if e.quota_held {
                std::process::exit(3);
            }
            if e.permanent {
                std::process::exit(2);
            }
            std::process::exit(1);
        }
    }
}
