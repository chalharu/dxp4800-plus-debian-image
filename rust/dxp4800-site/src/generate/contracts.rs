//! Contract lookup, opt-ins and merged-param validation (split from generate).

use super::*;

pub(crate) fn contract_for_app(app: &Value) -> Result<crate::app_contract::Contract, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let image = app.get("image").and_then(Value::as_str).unwrap_or("");
    crate::app_contract::load_contract(name, image)
}

pub(crate) fn contract_for_app_entry(name: &str) -> Result<crate::app_contract::Contract, String> {
    crate::app_contract::ContractStore::default().resolve(name, "")
}

/// Contract-derived classification helpers (site code never hardcodes app
/// names). A service model is long-running; a job model is a timer-driven
/// oneshot.
pub fn app_is_service(app: &Value) -> bool {
    contract_for_app(app)
        .ok()
        .and_then(|c| {
            c.decl
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some("service")
}

pub fn app_is_job(app: &Value) -> bool {
    contract_for_app(app)
        .ok()
        .and_then(|c| {
            c.decl
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .as_deref()
        == Some("job")
}

pub fn secret_ownership_plan(files: &GenFiles) -> Vec<(String, u32)> {
    let mut plan = Vec::new();
    if let Some((blob, _)) = files.get(SECRET_OWNERS_FILE)
        && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(blob)
    {
        for (rel, uid) in map {
            if let Some(uid) = uid.as_u64() {
                plan.push((rel, uid as u32));
            }
        }
    }
    plan.sort();
    plan
}

pub(crate) fn data_pointer<'a>(data: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = data;
    for part in dotted.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

pub fn contract_optins(data: &Value) -> Vec<ParamOptIn> {
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
    for app in apps {
        // NAS-93: disabled apps are excluded from convergence entirely
        // (no contract read): their opt-ins are never active, so no
        // receipt key is emitted for them either.
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Ok(contract) = contract_for_app(app) else {
            continue;
        };
        let mut decls: Vec<&Value> = Vec::new();
        match contract.decl.get("notify_on_param") {
            Some(Value::Object(_)) => {
                if let Some(v) = contract.decl.get("notify_on_param") {
                    decls.push(v);
                }
            }
            Some(Value::Array(l)) => decls.extend(l.iter()),
            _ => {}
        }
        let merged = merged_params_with_contract(&contract.decl, app).unwrap_or_default();
        for d in decls {
            let Some(param) = d.get("param").and_then(Value::as_str) else {
                continue;
            };
            let when = d.get("when").and_then(Value::as_str).unwrap_or("");
            let value = merged.get(param).map(py_scalar_str).unwrap_or_default();
            // NAS-93: only enabled apps reach this loop; enabled is
            // therefore always true here (kept on the struct for the
            // notify gate in converge).
            let enabled = true;
            let active = value == when;
            let fmt = |k: &str, fallback: &str| -> String {
                let raw = d.get(k).and_then(Value::as_str).unwrap_or(fallback);
                raw.replace("{value}", &value)
                    .replace("{app}", name)
                    .replace("{param}", param)
            };
            out.push(ParamOptIn {
                app: name.to_string(),
                param: param.to_string(),
                value: value.clone(),
                enabled,
                active,
                receipt_key: format!("{name}_{param}"),
                subject: fmt("subject", "{app} {param}={value} opt-in active"),
                event: fmt("event", "{app} {param} opt-in active"),
                note: fmt("note", "{app} {param}={value} opt-in active"),
            });
        }
    }
    out
}

/// Timer unit names declared by the enabled apps (contract timer.unit).
pub fn declaration_timer_units(data: &Value, want_enabled: &[String]) -> Vec<String> {
    let mut out = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
        "dxp4800-tempmon.timer".to_string(),
    ];
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return out;
    };
    for app in apps {
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !want_enabled.iter().any(|n| n == name) {
            continue;
        }
        let Ok(contract) = contract_for_app(app) else {
            continue;
        };
        if contract.decl.get("model").and_then(Value::as_str) != Some("job") {
            continue;
        }
        if let Some(unit) = contract.decl.pointer("/timer/unit").and_then(Value::as_str) {
            out.push(format!("{unit}.timer"));
        }
    }
    out.sort();
    out.dedup();
    out
}

pub(crate) fn timer_config(decl: &Value) -> Option<&Value> {
    decl.get("timer")
}

pub fn gen_timers(data: &Value) -> Result<GenFiles, String> {
    let mut out = GenFiles::new();
    let fetch_cal = match get(get(data, "fetch"), "on_calendar") {
        Value::String(s) => require_safe_timer(s, "fetch.on_calendar")?,
        _ => {
            return Err("fetch.on_calendar: non-empty schedule".to_string());
        }
    };
    out.insert(
        "timers/dxp4800-site-fetch.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Pull site snapshot per site.yaml fetch schedule\n\n[Timer]\nOnCalendar={fetch_cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    let apps = data
        .get("apps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for app in &apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
        let contract = match contract_for_app(app) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let decl = &contract.decl;
        if decl.get("model").and_then(Value::as_str) == Some("job")
            && let Some(timer) = timer_config(decl)
        {
            let unit = timer
                .get("unit")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("apps[{name}]: job contract timer.unit missing"))?;
            let cal_path = timer
                .get("on_calendar_from")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    format!("apps[{name}]: job contract timer.on_calendar_from missing")
                })?;
            let cal = match data_pointer(data, cal_path) {
                Some(Value::String(s)) => require_safe_timer(s, cal_path)?,
                _ => {
                    return Err(format!(
                        "{cal_path}: non-empty schedule (referenced by app {name} timer)"
                    ));
                }
            };
            let desc = timer
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("App {name} job per site.yaml"));
            out.insert(
                format!("timers/{unit}.timer"),
                (
                    format!(
                        "[Unit]\nDescription={desc}\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                    )
                    .into_bytes(),
                    0o644,
                ),
            );
            if let Some(boot_path) = timer.get("on_boot_from").and_then(Value::as_str)
                && data_pointer(data, boot_path) == Some(&Value::Bool(true))
            {
                out.insert(format!("services/{unit}.boot-want"), (Vec::new(), 0o644));
            }
        }
    }
    let scrub_cal = match get(get(get(data, "maintenance"), "scrub"), "on_calendar") {
        Value::String(s) => require_safe_timer(s, "maintenance.scrub.on_calendar")?,
        _ => return Err("maintenance.scrub.on_calendar: non-empty schedule".to_string()),
    };
    out.insert(
        "timers/dxp4800-scrub.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Pool scrub per site.yaml maintenance\n\n[Timer]\nOnCalendar={scrub_cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    let interval = match get(get(get(data, "maintenance"), "tempmon"), "interval") {
        Value::String(s) => require_safe_duration(s, "maintenance.tempmon.interval")?,
        _ => return Err("maintenance.tempmon.interval: non-empty duration".to_string()),
    };
    out.insert(
        "timers/dxp4800-tempmon.timer".to_string(),
        (
            format!(
                "[Unit]\nDescription=Temperature monitor per site.yaml maintenance\n\n[Timer]\nOnBootSec=5min\nOnUnitActiveSec={interval}\nPersistent=false\n\n[Install]\nWantedBy=timers.target\n"
            )
            .into_bytes(),
            0o644,
        ),
    );
    Ok(out)
}

/// Python `str()` for scalar template/env values.
pub fn py_scalar_str(value: &Value) -> String {
    match value {
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Null => "None".to_string(),
        other => dxp4800_core::json_sorted_string(other).trim().to_string(),
    }
}

pub(crate) fn merged_params_with_contract(
    decl: &Value,
    app: &Value,
) -> Result<BTreeMap<String, Value>, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let mut merged = BTreeMap::new();
    for (k, v) in crate::app_contract::site_defaults_from_contract(decl) {
        merged.insert(k, v);
    }
    match app.get("params") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            for (k, v) in m {
                merged.insert(k.clone(), v.clone());
            }
        }
        Some(_) => return Err(format!("apps[{name}].params: must be a map")),
    }
    // `backup_time` leaves the contract layer normalized (RFC 3339
    // time-of-day): the Quadlet `Environment=` line and every other
    // consumer see the canonical value, never the declaration spelling.
    // Unparsable values fail loud here (contract validation reports the
    // same refusal through `validate_param_value`).
    if let Some(Value::String(raw)) = merged.get("backup_time").cloned() {
        match crate::backup_time::normalize_backup_time(&raw) {
            Ok(norm) => {
                merged.insert("backup_time".to_string(), Value::String(norm));
            }
            Err(e) => return Err(format!("apps[{name}].{e}")),
        }
    }
    Ok(merged)
}

pub(crate) fn validate_merged_params(
    name: &str,
    decl: &Value,
    merged: &BTreeMap<String, Value>,
) -> Result<(), String> {
    for (key, value) in merged {
        let Some(entry) = crate::app_contract::declared_param(decl, key) else {
            return Err(format!("apps[{name}].params: unknown param {key:?}"));
        };
        if let Some(problem) = crate::app_contract::validate_param_value(name, entry, value) {
            return Err(format!("apps[{name}].{problem}"));
        }
        if let Value::String(s) = value {
            require_safe_env(key, s, &format!("apps[{name}].params"))?;
        }
    }
    Ok(())
}
