//! `notify-send`: single notify sender for the site.
//!
//! Rust port of `site-services/notify/notify-send`. Same CLI
//! (`send/queue/flush --subject/--body/--body-file/--tag/--dry-run`,
//! `--secrets/--outbox` plus `NOTIFY_*` env), same stdout shapes,
//! same exit-code contract (0 delivered, 1 queued-but-undrained,
//! 2 pre-enqueue death).

use std::path::PathBuf;

use dxp4800_notify::{RunConfig, check_config, cmd_flush, cmd_queue, cmd_send, load_config};

fn usage() -> ! {
    eprintln!(
        "usage: notify-send [--secrets FILE] [--outbox DIR] [--dry-run] (send|queue|flush) [--subject S] [--body T|--body-file F] [--tag T]"
    );
    std::process::exit(2);
}

fn read_body(args_body: &Option<String>, body_file: &Option<PathBuf>) -> String {
    if let Some(path) = body_file {
        match std::fs::read_to_string(path) {
            Ok(text) => return text,
            Err(e) => {
                eprintln!("error: cannot read --body-file: {e}");
                std::process::exit(2);
            }
        }
    }
    args_body.clone().unwrap_or_default()
}

fn main() {
    let mut secrets: Option<PathBuf> = None;
    let mut outbox: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut rest: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--secrets" => secrets = args.next().map(PathBuf::from),
            "--outbox" => outbox = args.next().map(PathBuf::from),
            "--dry-run" => dry_run = true,
            _ => rest.push(arg),
        }
    }
    // Global flags live before the subcommand (argparse shape: trailing
    // options the subcommand does not define are a usage error).
    let mut command: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut body: Option<String> = None;
    let mut body_file: Option<PathBuf> = None;
    let mut tag = String::new();
    let mut tail = rest.into_iter().peekable();
    while let Some(arg) = tail.next() {
        match arg.as_str() {
            "send" | "queue" | "flush" if command.is_none() => command = Some(arg),
            "--subject" => subject = tail.next(),
            "--body" => body = tail.next(),
            "--body-file" => body_file = tail.next().map(PathBuf::from),
            "--tag" => tag = tail.next().unwrap_or_default(),
            _ => usage(),
        }
    }
    let Some(command) = command else { usage() };
    if (command == "send" || command == "queue") && subject.is_none() {
        usage();
    }
    if body.is_some() && body_file.is_some() {
        usage();
    }
    let secrets_path = secrets
        .or_else(|| std::env::var("NOTIFY_SECRETS_FILE").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/run/dxp4800/secrets/notify.env"));
    let outbox_dir = outbox
        .or_else(|| std::env::var("NOTIFY_OUTBOX_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/persist/dxp4800-notify/outbox"));
    let conf = load_config(&secrets_path).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if command == "send" || command == "flush" {
        check_config(&conf).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        });
    }
    let body_text = read_body(&body, &body_file);
    let cfg = RunConfig { dry_run };
    let rc = match command.as_str() {
        "send" => cmd_send(
            &conf,
            &outbox_dir,
            &subject.unwrap_or_default(),
            &body_text,
            &tag,
            &cfg,
        ),
        "queue" => cmd_queue(
            &conf,
            &outbox_dir,
            &subject.unwrap_or_default(),
            &body_text,
            &tag,
            &cfg,
        ),
        _ => cmd_flush(&conf, &outbox_dir, &cfg),
    };
    std::process::exit(rc);
}
