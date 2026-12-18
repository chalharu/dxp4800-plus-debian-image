//! `dxp4800-notify-core`: socket-activated notification core and delivery
//! loop. Spool lives on @persist (tank-independent); only the core reads
//! it. Channels are stateless subprocess plugins.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use dxp4800_queue::server::{Core, serve};
use dxp4800_queue::{QueueConfig, Spool, SpoolLimits, monotonic_now, wall_now};

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-notify-core [serve|deliver|metrics] [--spool DIR] [--socket PATH] [--routing FILE] [--config FILE] [--uid-sources FILE] [--channel-cmd PATH] [--channel NAME]"
    );
    std::process::exit(2);
}

fn main() {
    let mut mode = "serve".to_string();
    let mut spool_dir = PathBuf::from("/persist/dxp4800-notify/spool");
    let mut socket = PathBuf::from("/run/dxp4800/notify.sock");
    let mut routing = PathBuf::from("/run/dxp4800/notify/routing.json");
    let mut config_path = PathBuf::from("/run/dxp4800/notify/config.json");
    let mut uid_sources = PathBuf::from("/run/dxp4800/notify/uid-sources.json");
    let mut channel_cmd = PathBuf::from("/usr/libexec/dxp4800/notify-channel");
    let mut only_channel: Option<String> = None;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(a) = args.next() {
        match a.as_str() {
            "serve" | "deliver" | "metrics" => mode = a,
            "--spool" => spool_dir = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--socket" => socket = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--routing" => routing = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--config" => config_path = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--uid-sources" => uid_sources = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--channel-cmd" => channel_cmd = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--channel" => only_channel = Some(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    let config = match QueueConfig::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("notify-core: {e}");
            std::process::exit(2);
        }
    };
    match mode.as_str() {
        "metrics" => {
            let spool = Spool::new_with_limits(
                &spool_dir,
                SpoolLimits {
                    max_messages: config.spool_max_messages.max(1),
                    max_bytes: config.spool_max_bytes.max(1),
                },
            )
            .expect("spool");
            let m = spool.metrics(monotonic_now());
            println!(
                "{}",
                serde_json::to_string(&m).unwrap_or_else(|_| "{}".to_string())
            );
        }
        "deliver" => {
            let spool = Spool::new_with_limits(
                &spool_dir,
                SpoolLimits {
                    max_messages: config.spool_max_messages.max(1),
                    max_bytes: config.spool_max_bytes.max(1),
                },
            )
            .expect("spool");
            let routing = match dxp4800_queue::Routing::try_load(&routing) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("notify-core: {e}");
                    std::process::exit(2);
                }
            };
            let channels: Vec<String> = match &only_channel {
                Some(c) => vec![c.clone()],
                None => {
                    let mut c = spool.list_channels();
                    for d in routing
                        .default_channels
                        .iter()
                        .chain(routing.rules.iter().flat_map(|r| r.channels.iter()))
                    {
                        if !c.contains(d) {
                            c.push(d.clone());
                        }
                    }
                    c
                }
            };
            let mut any_failed = false;
            for ch in channels {
                while let Some(claimed) = spool
                    .claim_oldest(&ch, 120, monotonic_now(), wall_now())
                    .unwrap_or(None)
                {
                    if spool.is_delivered(&format!("{}--{}", claimed.message.id, ch)) {
                        let _ = spool.ack(&claimed);
                        continue;
                    }
                    let payload = serde_json::to_string(&claimed.message).unwrap_or_default();
                    let output = Command::new(&channel_cmd)
                        .args(["--channel", &ch])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::null())
                        .stderr(Stdio::inherit())
                        .spawn()
                        .and_then(|mut child| {
                            use std::io::Write;
                            if let Some(mut stdin) = child.stdin.take() {
                                stdin.write_all(payload.as_bytes())?;
                            }
                            child.wait()
                        });
                    let (ok, permanent) = match output {
                        Ok(s) if s.success() => (true, false),
                        Ok(s) => {
                            // Plugin contract: exit 2 = permanent/config
                            // failure (critical may dead-letter); exit 1 =
                            // transient retry.
                            (false, s.code() == Some(2))
                        }
                        Err(_) => (false, false),
                    };
                    if ok {
                        let _ = spool.ack(&claimed);
                    } else {
                        any_failed = true;
                        let _ = spool.fail(&claimed, permanent, 8, monotonic_now(), 30);
                    }
                }
            }
            std::process::exit(if any_failed { 1 } else { 0 });
        }
        _ => {
            let mut core =
                match Core::with_config_checked(&spool_dir, &routing, &uid_sources, config) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("notify-core: {e}");
                        std::process::exit(2);
                    }
                };
            if let Err(e) = serve(&mut core, &socket) {
                eprintln!("notify-core: {e}");
                std::process::exit(1);
            }
        }
    }
}
