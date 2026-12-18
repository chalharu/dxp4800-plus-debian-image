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
    let mut secrets = PathBuf::from("/run/dxp4800/secrets/notify.env");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--channel" => channel = args.next().unwrap_or_else(|| usage()),
            "--secrets" => secrets = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    if channel != "gmail" && channel != "line" {
        usage();
    }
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
            eprintln!("notify-channel: {e}");
            std::process::exit(1);
        }
    };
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
            std::process::exit(1);
        }
    }
}
