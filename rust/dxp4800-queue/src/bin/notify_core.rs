//! `dxp4800-notify-core`: socket-activated notification core and delivery
//! loop. Spool lives on @persist (tank-independent); only the core reads
//! it. Channels are stateless subprocess plugins.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use dxp4800_queue::server::{Core, serve};
use dxp4800_queue::{QueueConfig, Spool, SpoolLimits, monotonic_now, wall_now};

fn valid_plugin_image(image: &str) -> bool {
    let Some((repo, digest)) = image.split_once('@') else {
        return false;
    };
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return false;
    };
    repo.starts_with("ghcr.io/")
        && hex.len() == 64
        && hex.chars().all(|c| c.is_ascii_hexdigit())
        && hex != "0".repeat(64)
}

fn valid_channel_secret_path(channel: &str, path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/run/dxp4800/secrets/") else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains("..") {
        return false;
    }
    if !rest.ends_with(".env")
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return false;
    }
    // Each plugin must carry its OWN channel secret file, never the other
    // channel's envelope or a combined legacy notify.env.
    rest == format!("notify-{channel}.env")
}

fn validate_channels_map(
    text: &str,
    source: &std::path::Path,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let v: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("channels config {} invalid JSON: {e}", source.display()))?;
    let map = v
        .as_object()
        .ok_or_else(|| format!("channels config {} must be a JSON object", source.display()))?;
    let mut seen_secrets: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (channel, raw) in map {
        if channel.is_empty()
            || !channel
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(format!(
                "channels config {}: invalid channel key {channel:?}",
                source.display()
            ));
        }
        let spec = raw.as_object().ok_or_else(|| {
            format!(
                "channels config {}: channel {channel} entry must be an object",
                source.display()
            )
        })?;
        if let Some(decl_ch) = spec.get("channel").and_then(|v| v.as_str())
            && decl_ch != channel
        {
            return Err(format!(
                "channels config {}: channel {channel} contract channel mismatch {decl_ch:?}",
                source.display()
            ));
        }
        let image = spec.get("image").and_then(|v| v.as_str()).ok_or_else(|| {
            format!(
                "channels config {}: channel {channel} image missing",
                source.display()
            )
        })?;
        if !valid_plugin_image(image) {
            return Err(format!(
                "channels config {}: channel {channel} image must be digest-pinned ghcr.io ref (got {image:?})",
                source.display()
            ));
        }
        let user = spec
            .get("user")
            .and_then(|v| v.as_u64())
            .filter(|u| (1..=u32::MAX as u64).contains(u))
            .ok_or_else(|| {
                format!(
                    "channels config {}: channel {channel} user must be a non-root numeric uid",
                    source.display()
                )
            })?;
        let _ = user;
        let secrets = spec
            .get("secrets_file")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!(
                    "channels config {}: channel {channel} secrets_file missing",
                    source.display()
                )
            })?;
        if !valid_channel_secret_path(channel, secrets) {
            return Err(format!(
                "channels config {}: channel {channel} secrets_file {secrets:?} must be its own 0600 file /run/dxp4800/secrets/notify-{channel}.env (no foreign/combined secret)",
                source.display()
            ));
        }
        if let Some(prev) = seen_secrets.insert(secrets.to_string(), channel.clone()) {
            return Err(format!(
                "channels config {}: channels {prev} and {channel} share secrets_file {secrets:?}",
                source.display()
            ));
        }
        let network = spec
            .get("network")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!(
                    "channels config {}: channel {channel} network declaration missing",
                    source.display()
                )
            })?;
        if !["host", "none", "bridge"].contains(&network) {
            return Err(format!(
                "channels config {}: channel {channel} network {network:?} unsupported (host|none|bridge)",
                source.display()
            ));
        }
    }
    Ok(map.clone())
}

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
            let plugin_map: serde_json::Map<String, serde_json::Value> = if channel_cmd.is_some() {
                serde_json::Map::new()
            } else {
                // NAS-93: a missing channels.json is absence (no channel
                // plugin app enabled, so generation wrote none) — the
                // same empty map as `{}`. Any other read/parse/validation
                // failure stays a loud failure (misconfiguration or a
                // corrupt map is never mistaken for "no channels").
                let text = match std::fs::read_to_string(&channels_config) {
                    Ok(t) => Some(t),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        eprintln!(
                            "notify-core: channels config {} unreadable: {e} (queue retained; contract-pinned plugin map invalid)",
                            channels_config.display()
                        );
                        std::process::exit(1);
                    }
                };
                match text {
                    None => serde_json::Map::new(),
                    Some(t) => match validate_channels_map(&t, &channels_config) {
                        Ok(m) => m,
                        Err(e) => {
                            eprintln!(
                                "notify-core: {e} (queue retained; contract-pinned plugin map invalid)"
                            );
                            std::process::exit(1);
                        }
                    },
                }
            };
            // NAS-93: no delivery channels configured (no channel plugin
            // app enabled, so no channels.json was generated) — delivery
            // is a no-op, never a failure. The queue is retained and the
            // pass succeeds, so the minutely timer stops failing while
            // remaining loud: the retained depth is logged every pass
            // (and visible via `notify-core metrics` and the converge
            // receipt's notify_channels) until a channel plugin is
            // enabled and drains it. A present-but-incomplete map stays
            // a loud failure below (misconfiguration, not absence).
            if channel_cmd.is_none() && plugin_map.is_empty() {
                let m = spool.metrics(monotonic_now());
                eprintln!(
                    "notify-core: no delivery channels configured ({} queued, oldest {}s, {} dead; queue retained, delivery deferred; enable a channel plugin app to drain)",
                    m.queued, m.oldest_age_secs, m.dead
                );
                std::process::exit(0);
            }
            // Freshness: expired notices are never delivered (the claim
            // path already moved them aside). Report the not-yet-reported
            // ones as ONE mail-only aggregate so recovery never replays
            // a flood and no expiry goes silently unreported.
            {
                let unreported = spool.unreported_expired();
                let gmail_ready = channel_cmd.is_some() || plugin_map.contains_key("gmail");
                if !unreported.is_empty() && gmail_ready {
                    use dxp4800_queue::{Message, spool::SPOOL_SCHEMA};
                    let n = unreported.len();
                    let aggregate = Message {
                        schema_version: SPOOL_SCHEMA,
                        id: format!("expired-aggregate-{}-{n}", wall_now()),
                        created_at: String::new(),
                        source: "notify-core".to_string(),
                        severity: 2,
                        subject: format!("dxp4800 expired notices discarded ({n})"),
                        body: format!(
                            "{n} expired notice(s) discarded without delivery (freshness: expired backlog is dropped, never replayed; ids: {}); recovery sends no replay.",
                            unreported.join(", ")
                        ),
                        dedup_key: "spool-expired-aggregate".to_string(),
                        expires_at: None,
                        event_kind: None,
                        correlation_group: None,
                        targets: Vec::new(),
                        channels: vec!["gmail".to_string()],
                    };
                    match spool.enqueue(&aggregate, "gmail", monotonic_now()) {
                        Ok(_) => {
                            if let Err(e) = spool.mark_expired_reported(&unreported) {
                                eprintln!(
                                    "notify-core: expired aggregate enqueued but ledger update failed: {e} (may re-report next pass; loud)"
                                );
                            } else {
                                eprintln!(
                                    "notify-core: {n} expired notice(s) aggregated into one gmail notice (freshness)"
                                );
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "notify-core: expired aggregate enqueue failed: {e} (loud; will retry next pass)"
                            );
                        }
                    }
                }
            }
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
                    // Plugin stderr is captured (not inherited): a 429
                    // records its response body here, and the monthly-quota
                    // routing below reads it back. The capture is re-emitted
                    // loud on failure so the journal keeps the evidence.
                    // (status, stderr) pair: plugin contract exit 0 = sent,
                    // 1 = transient retry, 2 = permanent/config failure
                    // (critical may dead-letter), 3 = monthly-quota hold
                    // (kept, never dead-lettered, escalated to mail).
                    let output: Result<(std::process::ExitStatus, String), std::io::Error> =
                        if let Some(cmd) = channel_cmd.as_ref() {
                            Command::new(cmd)
                                .args(["--channel", &ch])
                                .stdin(Stdio::piped())
                                .stdout(Stdio::null())
                                .stderr(Stdio::piped())
                                .spawn()
                                .and_then(|mut child| {
                                    use std::io::{Read, Write};
                                    if let Some(mut stdin) = child.stdin.take() {
                                        stdin.write_all(payload.as_bytes())?;
                                    }
                                    let status = child.wait()?;
                                    let mut err_text = String::new();
                                    if let Some(mut stderr) = child.stderr.take() {
                                        let _ = stderr.read_to_string(&mut err_text);
                                    }
                                    Ok((status, err_text))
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
                                .unwrap_or(0);
                            let secret_file = spec
                                .get("secrets_file")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            let network = spec
                                .get("network")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            if image.is_empty()
                                || user == 0
                                || secret_file.is_empty()
                                || network.is_empty()
                            {
                                eprintln!(
                                    "notify-core: channel {ch} plugin map incomplete (queue retained; loud)"
                                );
                                any_failed = true;
                                break;
                            }
                            let subject = claimed.message.subject.as_str();
                            let body = claimed.message.body.as_str();
                            Command::new(&podman)
                                // Start exactly with the contract-declared
                                // network (host egress for the channel images),
                                // pinned image only (--pull=never), non-root,
                                // read-only rootfs, cap-drop ALL, and only its
                                // own secret file mounted.
                                .args(["run", "--rm", "--network", network, "--cap-drop", "ALL"])
                                .args(["--pull=never", "--security-opt", "no-new-privileges"])
                                .args(["--read-only", "--tmpfs", "/tmp"])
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
                                .stderr(Stdio::piped())
                                .output()
                                .map(|o| {
                                    (o.status, String::from_utf8_lossy(&o.stderr).into_owned())
                                })
                                .map_err(|e| {
                                    std::io::Error::other(format!("podman output failed: {e}"))
                                })
                        };
                    enum Outcome {
                        Delivered,
                        Transient,
                        Permanent,
                        QuotaHeld,
                    }
                    let outcome = match output {
                        Ok((s, _)) if s.success() => Outcome::Delivered,
                        Ok((s, captured)) => {
                            let trimmed: String = captured.chars().take(2000).collect();
                            if !trimmed.trim().is_empty() {
                                eprintln!(
                                    "notify-core: channel {ch} plugin stderr for {}: {trimmed}",
                                    claimed.message.id
                                );
                            }
                            match s.code() {
                                // Plugin contract: exit 2 = permanent/config
                                // failure (critical may dead-letter);
                                // exit 1 = transient retry with backoff;
                                // exit 3 = monthly-quota hold (kept, never
                                // dead-lettered, escalated to mail).
                                // 429 is never permanent: the body above
                                // tells a rate limit (retry) apart from the
                                // monthly quota (hold).
                                Some(2) => Outcome::Permanent,
                                Some(3) => Outcome::QuotaHeld,
                                _ => Outcome::Transient,
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "notify-core: channel {ch} spawn/io failure for {}: {e} (transient retry)",
                                claimed.message.id
                            );
                            Outcome::Transient
                        }
                    };
                    match outcome {
                        Outcome::Delivered => {
                            if let Err(e) = spool.ack(&claimed) {
                                eprintln!(
                                    "notify-core: ack failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                    claimed.message.id
                                );
                                any_failed = true;
                            }
                        }
                        Outcome::Transient => {
                            any_failed = true;
                            if let Err(e) = spool.fail(&claimed, false, 8, monotonic_now(), 30) {
                                eprintln!(
                                    "notify-core: fail/requeue failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                    claimed.message.id
                                );
                            }
                        }
                        Outcome::Permanent => {
                            any_failed = true;
                            if let Err(e) = spool.fail(&claimed, true, 8, monotonic_now(), 30) {
                                eprintln!(
                                    "notify-core: fail/requeue failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                    claimed.message.id
                                );
                            }
                        }
                        Outcome::QuotaHeld => {
                            // Monthly quota: hold the copy with a long
                            // backoff (attempts untouched, so it can never
                            // dead-letter on exhaustion) and escalate a
                            // mail copy so the notice still reaches the
                            // operator. Loud, like every other retention.
                            any_failed = true;
                            if ch == "line" {
                                let mut mail = claimed.message.clone();
                                mail.body = format!(
                                    "{}\n\n[escalated from LINE: monthly quota reached; LINE copy held, never dropped]",
                                    mail.body
                                );
                                match spool.enqueue(&mail, "gmail", monotonic_now()) {
                                    Ok(_) => eprintln!(
                                        "notify-core: channel line monthly quota for {}: held + escalated to gmail",
                                        claimed.message.id
                                    ),
                                    Err(e) => eprintln!(
                                        "notify-core: channel line monthly quota for {}: held, gmail escalation failed: {e} (loud; line copy retained)",
                                        claimed.message.id
                                    ),
                                }
                            } else {
                                eprintln!(
                                    "notify-core: channel {ch} monthly quota for {}: held (retained, backoff 1h)",
                                    claimed.message.id
                                );
                            }
                            if let Err(e) = spool.hold(&claimed, monotonic_now(), 3600) {
                                eprintln!(
                                    "notify-core: hold failed for {}--{ch}: {e} (loud; claim remains for expiry)",
                                    claimed.message.id
                                );
                            }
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
