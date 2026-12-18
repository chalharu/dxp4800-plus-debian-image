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
    let mut channel_cmd: Option<PathBuf> = None;
    let mut channels_config = PathBuf::from("/run/dxp4800/notify/channels.json");
    let mut podman = "podman".to_string();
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
            "--channel-cmd" => {
                channel_cmd = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())))
            }
            "--channels-config" => {
                channels_config = PathBuf::from(args.next().unwrap_or_else(|| usage()))
            }
            "--podman" => podman = args.next().unwrap_or_else(|| usage()),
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
            let spool_root_str = spool_dir.to_string_lossy();
            if spool_root_str.starts_with("/persist")
                && !dxp4800_queue::server::persist_is_mounted()
            {
                eprintln!(
                    "notify-core: /persist is not mounted; refusing delivery against an unmounted spool"
                );
                std::process::exit(2);
            }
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
            let plugin_map: serde_json::Map<String, serde_json::Value> =
                std::fs::read_to_string(&channels_config)
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
            let mut any_failed = false;
            for ch in channels {
                if channel_cmd.is_none() && !plugin_map.contains_key(&ch) {
                    eprintln!(
                        "notify-core: delivery channel {ch:?} has no contract-pinned plugin in {} (queue retained; loud)",
                        channels_config.display()
                    );
                    any_failed = true;
                    continue;
                }
                loop {
                    let claimed = match spool.claim_oldest(&ch, 120, monotonic_now(), wall_now()) {
                        Ok(Some(c)) => c,
                        Ok(None) => break,
                        Err(e) => {
                            eprintln!(
                                "notify-core: delivery claim failed for channel {ch}: {e} (loud, retry next pass)"
                            );
                            any_failed = true;
                            break;
                        }
                    };
                    if spool.is_delivered(&format!("{}--{}", claimed.message.id, ch)) {
                        if let Err(e) = spool.ack(&claimed) {
                            eprintln!(
                                "notify-core: ack of already-delivered {}--{ch} failed: {e} (claim left in cur; loud)",
                                claimed.message.id
                            );
                            any_failed = true;
                        }
                        continue;
                    }
                    let payload = serde_json::to_string(&claimed.message).unwrap_or_default();
                    let output = if let Some(cmd) = channel_cmd.as_ref() {
                        Command::new(cmd)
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
                            })
                    } else {
                        let spec = &plugin_map[&ch];
                        let image = spec
                            .get("image")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let user = spec
                            .get("user")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(65534);
                        let secret_file = spec
                            .get("secrets_file")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let subject = claimed.message.subject.as_str();
                        let body = claimed.message.body.as_str();
                        Command::new(&podman)
                            // The channel image is a non-root, no-cap, read-only sender that
                            // needs outbound HTTPS; host networking is the
                            // declared supported egress mode on this
                            // netavark-free thin host.
                            .args(["run", "--rm", "--network", "host", "--cap-drop", "ALL"])
                            .args([
                                "--security-opt",
                                "no-new-privileges",
                                "--read-only",
                                "--tmpfs",
                                "/tmp",
                            ])
                            .args(["--user", &format!("{user}:{user}")])
                            .args(["-v", &format!("{secret_file}:/run/secrets/channel.env:ro")])
                            .args([
                                image,
                                "--secrets",
                                "/run/secrets/channel.env",
                                "--subject",
                                subject,
                                "--body",
                                body,
                            ])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::inherit())
                            .output()
                            .map(|o| o.status)
                    };
                    let (ok, permanent) = match output {
                        Ok(s) if s.success() => (true, false),
                        Ok(s) => {
                            // Plugin contract: exit 2 = permanent/config
                            // failure (critical may dead-letter); exit 1 =
                            // transient retry.
                            (false, s.code() == Some(2))
                        }
                        Err(e) => {
                            eprintln!(
                                "notify-core: channel {ch} spawn/io failure for {}: {e} (transient retry)",
                                claimed.message.id
                            );
                            (false, false)
                        }
                    };
                    if ok {
                        if let Err(e) = spool.ack(&claimed) {
                            eprintln!(
                                "notify-core: ack failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                claimed.message.id
                            );
                            any_failed = true;
                        }
                    } else {
                        any_failed = true;
                        if let Err(e) = spool.fail(&claimed, permanent, 8, monotonic_now(), 30) {
                            eprintln!(
                                "notify-core: fail/requeue failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                claimed.message.id
                            );
                        }
                    }
                }
            }
            std::process::exit(if any_failed { 1 } else { 0 });
        }
        _ => {
            let mut core = match Core::with_config_checked_path(
                &spool_dir,
                &routing,
                &uid_sources,
                &config_path,
                config,
            ) {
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
