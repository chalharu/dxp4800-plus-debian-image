//! Notify channel plugin rendering (split from generate).

use super::*;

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

pub(crate) fn notify_channel_plugins_report(data: &Value) -> (Map<String, Value>, Vec<String>) {
    let mut plugins = Map::new();
    let mut errors = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return (plugins, errors);
    };
    let store = crate::app_contract::ContractStore::default();
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let contract = match store.resolve_diag(name, image) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("app {name}: contract: {}", e.message));
                continue;
            }
        };
        if contract.decl.get("model").and_then(Value::as_str) != Some("plugin") {
            continue;
        }
        let channel = match contract
            .decl
            .pointer("/plugin/channel")
            .and_then(Value::as_str)
        {
            Some(c)
                if !c.is_empty()
                    && c.chars()
                        .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '-') =>
            {
                c.to_string()
            }
            _ => {
                errors.push(format!(
                    "app {name}: plugin contract has missing/invalid plugin.channel"
                ));
                continue;
            }
        };
        if !valid_plugin_image(image) {
            errors.push(format!(
                "app {name}: plugin image must be a digest-pinned ghcr.io ref (got {image:?})"
            ));
            continue;
        }
        let user = match contract.decl.get("user").and_then(Value::as_u64) {
            Some(u) if (1..=u32::MAX as u64).contains(&u) => u,
            other => {
                errors.push(format!(
                    "app {name}: plugin contract user must be a non-root numeric uid (got {other:?})"
                ));
                continue;
            }
        };
        let file = match contract
            .decl
            .pointer("/secrets/file")
            .and_then(Value::as_str)
        {
            Some(f)
                if !f.is_empty()
                    && !f.contains('/')
                    && !f.contains("..")
                    && f.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) =>
            {
                f.to_string()
            }
            _ => {
                errors.push(format!(
                    "app {name}: plugin contract secrets.file must be a safe basename"
                ));
                continue;
            }
        };
        let network = match contract
            .decl
            .pointer("/network/default")
            .and_then(Value::as_str)
        {
            Some(net) => {
                let allowed = contract
                    .decl
                    .pointer("/network/allow")
                    .and_then(Value::as_array)
                    .map(|l| l.iter().filter_map(Value::as_str).any(|x| x == net))
                    .unwrap_or(false);
                if !allowed || !["host", "none", "bridge"].contains(&net) {
                    errors.push(format!(
                        "app {name}: plugin network default {net:?} is not declared/allowed by the contract"
                    ));
                    continue;
                }
                net.to_string()
            }
            None => {
                errors.push(format!(
                    "app {name}: plugin contract network.default missing"
                ));
                continue;
            }
        };
        plugins.insert(
            channel.clone(),
            serde_json::json!({
                "channel": channel,
                "image": image,
                "user": user,
                "secrets_file": format!("/run/dxp4800/secrets/{file}"),
                "network": network,
            }),
        );
    }
    (plugins, errors)
}

fn notify_channel_plugins(data: &Value) -> Map<String, Value> {
    notify_channel_plugins_report(data).0
}

pub(crate) fn apply_notify_secret_owners(files: &mut GenFiles, data: &Value) {
    let plugins = notify_channel_plugins(data);
    if plugins.is_empty() {
        return;
    }
    let mut owners = files
        .get(SECRET_OWNERS_FILE)
        .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for (_channel, spec) in plugins {
        let Some(f) = spec.get("secrets_file").and_then(Value::as_str) else {
            continue;
        };
        let Some(basename) = Path::new(f).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(uid) = spec.get("user") {
            owners.insert(format!("secrets/{basename}"), uid.clone());
        }
    }
    if !owners.is_empty() {
        files.insert(
            SECRET_OWNERS_FILE.to_string(),
            (
                dxp4800_core::json_sorted_string(&Value::Object(owners)).into_bytes(),
                0o644,
            ),
        );
    }
}

pub fn gen_notify(data: &Value, user_persist: &str) -> Result<GenFiles, String> {
    let (plugins, errors) = notify_channel_plugins_report(data);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    gen_notify_with_plugins(data, user_persist, &plugins, true)
}

pub(crate) fn gen_notify_with_plugins(
    data: &Value,
    user_persist: &str,
    plugins: &Map<String, Value>,
    write_channels: bool,
) -> Result<GenFiles, String> {
    let sops_path = Path::new(user_persist).join(
        get(get(data, "notify"), "secrets_ref")
            .as_str()
            .unwrap_or(""),
    );
    let dotenv = sops_decrypt_to_dotenv(&sops_path, user_persist)?;
    // Per-channel secret separation: a channel plugin receives ONLY the
    // keys its own channel owns (never a combined file carrying both
    // Gmail and LINE credentials).
    let channel_keys: [(&str, &[&str]); 2] = [
        (
            "gmail",
            &[
                "REPORT_EMAIL_FROM",
                "REPORT_EMAIL_TO",
                "GMAIL_CLIENT_ID",
                "GMAIL_CLIENT_SECRET",
                "GMAIL_REFRESH_TOKEN",
            ],
        ),
        ("line", &["LINE_CHANNEL_TOKEN", "LINE_NOTIFY_ID"]),
    ];
    let mut out = GenFiles::new();
    if write_channels && !plugins.is_empty() {
        // When contract-pinned channel plugin apps are enabled, the plugin
        // map is the delivery authority: each channel image runs non-root
        // with only its own mounted secret file, its declared network, and
        // no env override path. On a contract failure the old channels.json
        // is preserved by generation artifact preservation instead.
        out.insert(
            "notify/channels.json".to_string(),
            (
                dxp4800_core::json_sorted_string(&Value::Object(plugins.clone())).into_bytes(),
                0o644,
            ),
        );
    }
    let mut parsed: BTreeMap<String, String> = BTreeMap::new();
    for line in dotenv.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            parsed.insert(
                k.trim().to_string(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            );
        }
    }
    let mut all_missing: Vec<String> = Vec::new();
    for (channel, keys) in channel_keys {
        let missing: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|k| parsed.get(*k).map(|v| v.is_empty()).unwrap_or(true))
            .collect();
        if !missing.is_empty() {
            all_missing.extend(missing.into_iter().map(|k| format!("{channel}.{k}")));
        }
    }
    if !all_missing.is_empty() {
        return Err(format!(
            "notify secrets incomplete/empty, missing: {}",
            all_missing.join(", ")
        ));
    }
    for (channel, keys) in channel_keys {
        let mut body = String::new();
        for k in keys {
            body.push_str(&format!(
                "{k}={}\n",
                parsed.get(*k).cloned().unwrap_or_default()
            ));
        }
        out.insert(
            format!("secrets/notify-{channel}.env"),
            (body.into_bytes(), 0o600),
        );
    }
    let notify = get(data, "notify");
    let default_channels: Vec<Value> = notify
        .get("channels")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| {
            vec![
                Value::String("gmail".to_string()),
                Value::String("line".to_string()),
            ]
        });
    // Classification routing (notification policy): severity >= 3 is
    // the immediate class (gmail + LINE), severity <= 2 is mail-only
    // plus aggregated (gmail, never LINE — the monthly LINE quota is
    // spent only on actionable notices). When the site declares no
    // routing rules, these defaults apply; site-declared rules come
    // first and keep precedence. The mail-only tier drops "line" from
    // the configured default channels (falling back to the full set
    // only when that would leave nothing routable).
    let site_rules = notify
        .get("routing")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let configured: Vec<String> = default_channels
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let mail_only: Vec<Value> = {
        let mut keep: Vec<Value> = configured
            .iter()
            .filter(|c| c.as_str() != "line")
            .map(|c| Value::String(c.clone()))
            .collect();
        if keep.is_empty() {
            keep = default_channels.clone();
        }
        keep
    };
    let mut rules = site_rules;
    if rules.is_empty()
        && configured.iter().any(|c| c == "line")
        && configured.iter().any(|c| c == "gmail")
    {
        rules = vec![
            serde_json::json!({
                "severity_min": crate::notify_policy::IMMEDIATE_SEVERITY,
                "channels": default_channels.clone(),
            }),
            serde_json::json!({
                "severity_min": 0,
                "severity_max": crate::notify_policy::MAIL_ONLY_SEVERITY,
                "channels": mail_only,
            }),
        ];
    }
    let window_secs = notify
        .get("dedup_window_hours")
        .and_then(Value::as_u64)
        .map(|h| h.saturating_mul(3600))
        .unwrap_or(24 * 3600);
    let mut routing = Map::new();
    routing.insert(
        "default_channels".to_string(),
        Value::Array(default_channels),
    );
    routing.insert("rules".to_string(), Value::Array(rules));
    routing.insert("window_secs".to_string(), Value::from(window_secs));
    out.insert(
        "notify/routing.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(routing)).into_bytes(),
            0o644,
        ),
    );
    // Alpha.16 addendum v2: queue policy (severity expiries, spool capacity,
    // rate limits). Critical severity has no expiry.
    let mut expiry: Map<String, Value> = Map::new();
    for (sev, hours) in [("0", 24u64), ("1", 72u64), ("2", 168u64), ("3", 720u64)] {
        expiry.insert(sev.to_string(), Value::from(hours * 3600));
    }
    if let Some(Value::Object(map)) = notify.get("expiry_hours") {
        for (k, v) in map {
            if let Some(h) = v.as_u64() {
                expiry.insert(k.clone(), Value::from(h * 3600));
            }
        }
    }
    let int_or = |key: &str, default: u64| -> u64 {
        notify.get(key).and_then(Value::as_u64).unwrap_or(default)
    };
    let qconfig = serde_json::json!({
        "critical_severity": 4,
        "expiry_secs": expiry,
        "spool_max_messages": int_or("spool_max_messages", 5000),
        "spool_max_bytes": int_or("spool_max_bytes", 67_108_864),
        "rate_limit": {
            "global_per_minute": int_or("rate_limit_global_per_minute", 120),
            "per_source_per_minute": int_or("rate_limit_per_source_per_minute", 30),
            "per_severity_per_minute": int_or("rate_limit_per_severity_per_minute", 60),
            "critical_per_minute": int_or("rate_limit_critical_per_minute", 10),
        }
    });
    out.insert(
        "notify/config.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&qconfig).into_bytes(),
            0o644,
        ),
    );
    // SO_PEERCRED uid -> source attribution is generated from the
    // contract-declared app uids; no producer can spoof its source.
    let mut uid_sources = Map::new();
    uid_sources.insert("0".to_string(), Value::String("root".to_string()));
    for app in data
        .get("apps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(contract) = contract_for_app(app)
            && let Some(uid) = contract.decl.get("user").and_then(Value::as_u64)
        {
            uid_sources.insert(uid.to_string(), Value::String(name.to_string()));
        }
    }
    out.insert(
        "notify/uid-sources.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(uid_sources)).into_bytes(),
            0o644,
        ),
    );
    Ok(out)
}
