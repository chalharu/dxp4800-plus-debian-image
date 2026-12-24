//! Per-section site.yaml validators (split from schema).

use super::*;

pub(crate) fn validate_system(system: &Value, errors: &mut Errors) {
    let map = match system {
        Value::Object(m) => m,
        _ => {
            errors.push("system: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "hostname",
            "timezone",
            "admin",
            "network",
            "zfs_arc_max",
            "zram_size_mb",
        ]
        .contains(&key.as_str())
        {
            errors.forward(DiagKind::UnknownKey, format!("system: unknown key {key:?}"));
        }
    }
    match map.get("hostname") {
        Some(Value::String(h)) if hostname_re().is_match(h) => {}
        _ => errors
            .push("system.hostname: must match ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$".to_string()),
    }
    match map.get("timezone") {
        Some(Value::String(t)) if tz_re().is_match(t) => {}
        _ => errors.push("system.timezone: must look like Area/Location".to_string()),
    }
    match map.get("admin") {
        Some(Value::Object(admin)) => {
            for key in admin.keys() {
                if key != "user" && key != "ssh_key_ref" {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("system.admin: unknown key {key:?}"),
                    );
                }
            }
            match admin.get("user") {
                Some(Value::String(u)) if user_re().is_match(u) => {}
                _ => errors.push("system.admin.user: bad unix name".to_string()),
            }
            rel_path(
                admin.get("ssh_key_ref").unwrap_or(&Value::Null),
                "system.admin.ssh_key_ref",
                errors,
            );
            if admin.get("ssh_key_ref").and_then(Value::as_str) != Some("admin.pub") {
                errors.push(
                    "system.admin.ssh_key_ref: must be \"admin.pub\" (fetch allowlist)".to_string(),
                );
            }
        }
        _ => errors.push("system.admin: must be a map".to_string()),
    }
    match map.get("network") {
        Some(Value::Object(net)) => {
            for key in net.keys() {
                if key != "interfaces" {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("system.network: unknown key {key:?}"),
                    );
                }
            }
            validate_network(net.get("interfaces").unwrap_or(&Value::Null), errors);
        }
        _ => errors.push("system.network: must be a map".to_string()),
    }
    for key in ["zfs_arc_max", "zram_size_mb"] {
        if !map.get(key).map(is_positive_int).unwrap_or(false) {
            errors.push(format!("system.{key}: must be a positive integer"));
        }
    }
}

pub(crate) fn validate_storage(storage: &Value, errors: &mut Errors) {
    let map = match storage {
        Value::Object(m) => m,
        _ => {
            errors.push("storage: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "pools",
            "mountpoints",
            "datasets_ref",
            "snapshot_policy_ref",
        ]
        .contains(&key.as_str())
        {
            errors.forward(
                DiagKind::UnknownKey,
                format!("storage: unknown key {key:?}"),
            );
        }
    }
    match map.get("pools") {
        Some(Value::Array(pools))
            if pools
                .iter()
                .all(|p| matches!(p, Value::String(s) if pool_re().is_match(s))) =>
        {
            let _ = pools;
        }
        _ => errors.push(
            "storage.pools: need a list of pool names (may be empty: gates nothing)".to_string(),
        ),
    }
    match map.get("mountpoints") {
        Some(Value::Array(points))
            if !points.is_empty()
                && points
                    .iter()
                    .all(|m| matches!(m, Value::String(s) if s.starts_with('/'))) =>
        {
            let _ = points;
        }
        _ => errors.push("storage.mountpoints: need absolute paths".to_string()),
    }
    for key in ["datasets_ref", "snapshot_policy_ref"] {
        let Some(r) = map.get(key) else { continue };
        rel_path(r, &format!("storage.{key}"), errors);
        let Value::String(refstr) = r else { continue };
        let (want_zfs, want_root) = if key == "datasets_ref" {
            ("zfs/datasets.yaml", "datasets.yaml")
        } else {
            ("zfs/snapshot-policy.yaml", "snapshot-policy.yaml")
        };
        if refstr != want_zfs && refstr != want_root {
            errors.push(format!("storage.{key}: must be {want_zfs:?} (deprecated {want_root:?} still accepted) (fetch allowlist)"));
        }
    }
}

pub(crate) fn validate_base_image(base: &Value, errors: &mut Errors) {
    let map = match base {
        Value::Object(m) => m,
        _ => {
            errors.push("base_image: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if key != "release" && key != "sha256" {
            errors.forward(
                DiagKind::UnknownKey,
                format!("base_image: unknown key {key:?}"),
            );
        }
    }
    match map.get("release") {
        Some(Value::String(r)) if release_re().is_match(r) => {}
        _ => errors.push("base_image.release: must look like v0.1.0-alpha.13".to_string()),
    }
    if let Some(pin) = map.get("sha256") {
        match pin {
            Value::String(s) if hex64_re().is_match(s) => {}
            _ => errors.push("base_image.sha256: must be 64 lowercase hex".to_string()),
        }
    }
}

pub(crate) fn validate_fetch(fetch: &Value, errors: &mut Errors) {
    let map = match fetch {
        Value::Object(m) => m,
        _ => {
            errors.push("fetch: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "repo",
            "ref",
            "on_calendar",
            "app_id",
            "client_id",
            "installation_id",
        ]
        .contains(&key.as_str())
        {
            errors.forward(DiagKind::UnknownKey, format!("fetch: unknown key {key:?}"));
        }
    }
    match map.get("repo") {
        Some(Value::String(r)) if repo_re().is_match(r) => {}
        _ => errors.push("fetch.repo: must look like owner/name".to_string()),
    }
    match map.get("ref") {
        Some(Value::String(r)) if !r.is_empty() && ref_re().is_match(r) => {}
        _ => errors.push("fetch.ref: must be a non-empty branch or tag".to_string()),
    }
    check_schedule(
        map.get("on_calendar").unwrap_or(&Value::Null),
        "fetch.on_calendar",
        errors,
    );
    for key in ["app_id", "installation_id"] {
        if let Some(v) = map.get(key)
            && !is_positive_int(v)
        {
            errors.push(format!("fetch.{key}: must be a positive integer"));
        }
    }
    if let Some(client_id) = map.get("client_id") {
        match client_id {
            Value::String(s) if !s.trim().is_empty() => {}
            _ => errors.push("fetch.client_id: must be a non-empty string".to_string()),
        }
    }
}

pub(crate) fn validate_maintenance(maintenance: &Value, errors: &mut Errors) {
    let map = match maintenance {
        Value::Object(m) => m,
        _ => {
            errors.push("maintenance: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if !["disk", "scrub", "tempmon", "backup", "fan_min_rpm"].contains(&key.as_str()) {
            errors.forward(
                DiagKind::UnknownKey,
                format!("maintenance: unknown key {key:?}"),
            );
        }
    }
    match map.get("disk") {
        Some(Value::Object(disk)) => {
            for key in disk.keys() {
                if ![
                    "on_calendar",
                    "on_boot",
                    "warn_pending",
                    "warn_reallocated",
                    "warn_uncorrectable",
                ]
                .contains(&key.as_str())
                {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("maintenance.disk: unknown key {key:?}"),
                    );
                }
            }
            check_schedule(
                disk.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.disk.on_calendar",
                errors,
            );
            if !disk.get("on_boot").map(is_bool).unwrap_or(false) {
                errors.push("maintenance.disk.on_boot: must be a boolean".to_string());
            }
            for key in ["warn_pending", "warn_reallocated", "warn_uncorrectable"] {
                if !disk.get(key).map(is_nonnegative_int).unwrap_or(false) {
                    errors.push(format!("maintenance.disk.{key}: non-negative integer"));
                }
            }
        }
        _ => errors.push("maintenance.disk: must be a map".to_string()),
    }
    match map.get("scrub") {
        Some(Value::Object(scrub)) => {
            for key in scrub.keys() {
                if key != "on_calendar" {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("maintenance.scrub: unknown key {key:?}"),
                    );
                }
            }
            check_schedule(
                scrub.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.scrub.on_calendar",
                errors,
            );
        }
        _ => errors.push("maintenance.scrub: must be a map".to_string()),
    }
    match map.get("backup") {
        Some(Value::Object(backup)) => {
            for key in backup.keys() {
                if key != "on_calendar" {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("maintenance.backup: unknown key {key:?}"),
                    );
                }
            }
            check_schedule(
                backup.get("on_calendar").unwrap_or(&Value::Null),
                "maintenance.backup.on_calendar",
                errors,
            );
        }
        _ => errors.push("maintenance.backup: must be a map".to_string()),
    }
    match map.get("tempmon") {
        Some(Value::Object(tempmon)) => {
            for key in tempmon.keys() {
                if !["interval", "drive_warn_c", "cpu_warn_c"].contains(&key.as_str()) {
                    errors.forward(
                        DiagKind::UnknownKey,
                        format!("maintenance.tempmon: unknown key {key:?}"),
                    );
                }
            }
            check_duration(
                tempmon.get("interval").unwrap_or(&Value::Null),
                "maintenance.tempmon.interval",
                errors,
            );
            for key in ["drive_warn_c", "cpu_warn_c"] {
                match tempmon.get(key) {
                    Some(Value::Number(n)) if n.is_f64() || n.is_i64() || n.is_u64() => {}
                    _ => errors.push(format!("maintenance.tempmon.{key}: must be a number")),
                }
            }
        }
        _ => errors.push("maintenance.tempmon: must be a map".to_string()),
    }
    if !map
        .get("fan_min_rpm")
        .map(is_nonnegative_int)
        .unwrap_or(false)
    {
        errors.push("maintenance.fan_min_rpm: non-negative integer".to_string());
    }
}

pub(crate) fn validate_notify(notify: &Value, errors: &mut Errors) {
    let map = match notify {
        Value::Object(m) => m,
        _ => {
            errors.push("notify: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if ![
            "secrets_ref",
            "routing",
            "dedup_window_hours",
            "channels",
            "expiry_hours",
            "spool_max_messages",
            "spool_max_bytes",
            "rate_limit_global_per_minute",
            "rate_limit_per_source_per_minute",
            "rate_limit_per_severity_per_minute",
            "rate_limit_critical_per_minute",
        ]
        .contains(&key.as_str())
        {
            errors.forward(DiagKind::UnknownKey, format!("notify: unknown key {key:?}"));
        }
    }
    match map.get("secrets_ref") {
        Some(Value::String(s)) if s.ends_with(".sops.yaml") => {
            if !s.starts_with("secrets/") {
                errors.push("notify.secrets_ref: must live directly under secrets/".to_string());
            } else if s["secrets/".len()..].contains('/') {
                errors.push("notify.secrets_ref: no subdirectories (fetch allowlist)".to_string());
            } else {
                rel_path(
                    map.get("secrets_ref").unwrap(),
                    "notify.secrets_ref",
                    errors,
                );
            }
        }
        _ => errors.push("notify.secrets_ref: must be a *.sops.yaml reference".to_string()),
    }
    if let Some(hours) = map.get("dedup_window_hours")
        && !is_positive_int(hours)
    {
        errors.push("notify.dedup_window_hours: must be a positive integer".to_string());
    }
    for key in [
        "spool_max_messages",
        "spool_max_bytes",
        "rate_limit_global_per_minute",
        "rate_limit_per_source_per_minute",
        "rate_limit_per_severity_per_minute",
        "rate_limit_critical_per_minute",
    ] {
        if let Some(v) = map.get(key)
            && !is_positive_int(v)
        {
            errors.push(format!("notify.{key}: must be a positive integer"));
        }
    }
    if let Some(expiry) = map.get("expiry_hours") {
        match expiry {
            Value::Object(m) => {
                for (k, v) in m {
                    let Ok(sev) = k.parse::<u8>() else {
                        errors.push(format!(
                            "notify.expiry_hours: severity key {k:?} must be an integer 0..3"
                        ));
                        continue;
                    };
                    if sev >= 4 {
                        errors.push(format!(
                            "notify.expiry_hours: severity {sev} is critical and has no expiry (only 0..3 are configurable)"
                        ));
                        continue;
                    }
                    if !is_positive_int(v) {
                        errors.push(format!(
                            "notify.expiry_hours.{k}: must be a positive integer (hours)"
                        ));
                    }
                }
            }
            _ => errors.push("notify.expiry_hours: must be a severity -> hours map".to_string()),
        }
    }
    if let Some(channels) = map.get("channels") {
        match channels {
            Value::Array(list)
                if !list.is_empty()
                    && list
                        .iter()
                        .all(|c| matches!(c, Value::String(s) if !s.is_empty())) => {}
            _ => errors
                .push("notify.channels: must be a non-empty list of channel names".to_string()),
        }
    }
    if let Some(routing) = map.get("routing") {
        let list = match routing {
            Value::Array(l) => l,
            _ => {
                errors.push("notify.routing: must be a list".to_string());
                return;
            }
        };
        for (i, rule) in list.iter().enumerate() {
            let w = format!("notify.routing[{i}]");
            let Some(rm) = rule.as_object() else {
                errors.push(format!("{w}: must be a map"));
                continue;
            };
            for k in rm.keys() {
                if !["source", "severity_min", "severity_max", "channels"].contains(&k.as_str()) {
                    errors.forward(DiagKind::UnknownKey, format!("{w}: unknown key {k:?}"));
                }
            }
            if let Some(src) = rm.get("source")
                && !matches!(src, Value::String(s) if !s.is_empty())
            {
                errors.push(format!("{w}.source: must be a non-empty string"));
            }
            for k in ["severity_min", "severity_max"] {
                if let Some(v) = rm.get(k)
                    && !is_nonnegative_int(v)
                {
                    errors.push(format!("{w}.{k}: non-negative integer"));
                }
            }
            match rm.get("channels") {
                Some(Value::Array(cs))
                    if !cs.is_empty()
                        && cs
                            .iter()
                            .all(|c| matches!(c, Value::String(s) if !s.is_empty())) => {}
                _ => errors.push(format!(
                    "{w}.channels: must be a non-empty list of channel names"
                )),
            }
        }
    }
}

pub(crate) fn validate_prune(prune: &Value, errors: &mut Errors) {
    let map = match prune {
        Value::Object(m) => m,
        _ => {
            errors.push("prune: must be a map".to_string());
            return;
        }
    };
    for key in map.keys() {
        if key != "disk_pressure_threshold_percent" {
            errors.forward(DiagKind::UnknownKey, format!("prune: unknown key {key:?}"));
        }
    }
    match map.get("disk_pressure_threshold_percent") {
        Some(Value::Number(n)) => {
            let ok = n.as_u64().is_some_and(|v| (1..=99).contains(&v))
                || n.as_i64().is_some_and(|v| (1..=99).contains(&v));
            if !ok {
                errors.push("prune.disk_pressure_threshold_percent: integer 1..99".to_string());
            }
        }
        _ => errors.push("prune.disk_pressure_threshold_percent: integer 1..99".to_string()),
    }
}
