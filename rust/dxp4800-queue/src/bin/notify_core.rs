//! `dxp4800-notify-core`: socket-activated notification core and delivery
//! loop. Spool lives on @persist (tank-independent); only the core reads
//! it. Channels are stateless subprocess plugins.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use dxp4800_queue::Spool;
use dxp4800_queue::server::{Core, serve};

fn usage() -> ! {
    eprintln!(
        "usage: dxp4800-notify-core [serve|deliver|metrics] [--spool DIR] [--socket PATH] [--routing FILE] [--uid-sources FILE] [--channel-cmd PATH] [--channel NAME]"
    );
    std::process::exit(2);
}

fn main() {
    let mut mode = "serve".to_string();
    let mut spool_dir = PathBuf::from("/persist/dxp4800-notify/spool");
    let mut socket = PathBuf::from("/run/dxp4800/notify.sock");
    let mut routing = PathBuf::from("/run/dxp4800/notify/routing.json");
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
            "--uid-sources" => uid_sources = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--channel-cmd" => channel_cmd = PathBuf::from(args.next().unwrap_or_else(|| usage())),
            "--channel" => only_channel = Some(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    match mode.as_str() {
        "metrics" => {
            let spool = Spool::new(&spool_dir).expect("spool");
            let m = spool.metrics(now());
            println!(
                "{}",
                serde_json::to_string(&m).unwrap_or_else(|_| "{}".to_string())
            );
        }
        "deliver" => {
            let spool = Spool::new(&spool_dir).expect("spool");
            let routing = dxp4800_queue::Routing::load(&routing);
            let channels: Vec<String> = match &only_channel {
                Some(c) => vec![c.clone()],
                None => {
                    let mut c = spool.list_channels();
                    for d in routing.default_channels {
                        if !c.contains(&d) {
                            c.push(d);
                        }
                    }
                    c
                }
            };
            let mut any_failed = false;
            for ch in channels {
                while let Some(claimed) = spool.claim_oldest(&ch, 120, now()).unwrap_or(None) {
                    // Channel idempotency check: success record already
                    // persisted (e.g. crash before claim release) -> ack.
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
                    let ok = output.map(|s| s.success()).unwrap_or(false);
                    if ok {
                        let _ = spool.ack(&claimed);
                    } else {
                        any_failed = true;
                        let permanent = false;
                        let _ = spool.fail(&claimed, permanent, 8, now(), 30);
                    }
                }
            }
            std::process::exit(if any_failed { 1 } else { 0 });
        }
        _ => {
            let mut core = Core::new(&spool_dir, &routing, &uid_sources);
            if let Err(e) = serve(&mut core, &socket) {
                eprintln!("notify-core: {e}");
                std::process::exit(1);
            }
        }
    }
}
