//! Template rendering and quadlet unit writers (split from generate).

use super::*;

/// Validate a generated-file destination relative path (template dest,
/// secrets file, keys, ...): never absolute, no `..`/`.`/empty segments, no
/// backslash/control characters. This is the single policy used by the
/// renderer and the generation stager.
pub fn validate_generation_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || unsafe_quadlet_re().is_match(rel)
    {
        return Err(format!(
            "generation path {rel:?} is unsafe (must be a relative path without control/backslash)"
        ));
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!(
                "generation path {rel:?} has an empty/traversal segment (absolute paths and '..' are forbidden)"
            ));
        }
    }
    if rel.len() > 512 {
        return Err(format!("generation path {rel:?} is too long"));
    }
    Ok(())
}

/// Confine a generated-file relative path under `staging` and refuse ANY
/// existing symlink component on the way (no symlink-based staging escape).
pub fn safe_staging_dest(staging: &Path, rel: &str) -> Result<std::path::PathBuf, String> {
    validate_generation_rel_path(rel)?;
    match std::fs::symlink_metadata(staging) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!(
                "staging root {} is a symlink (refusing out-of-staging write)",
                staging.display()
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err(format!(
                "staging root {} is not a directory",
                staging.display()
            ));
        }
        _ => {}
    }
    let mut dest = staging.to_path_buf();
    for part in rel.split('/') {
        dest.push(part);
        if let Ok(m) = std::fs::symlink_metadata(&dest)
            && m.file_type().is_symlink()
        {
            return Err(format!(
                "generation path {rel:?} traverses symlink {} (staging escape forbidden)",
                dest.display()
            ));
        }
    }
    Ok(dest)
}

pub(crate) fn render_templates(
    contract: &crate::app_contract::Contract,
    app_name: &str,
    merged: &BTreeMap<String, Value>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut seen_dests: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let Some(templates) = contract.decl.get("templates").and_then(Value::as_array) else {
        return Ok(out);
    };
    let leftover_re = Regex::new(r"@[A-Z][A-Z0-9_]*@").unwrap();
    let var_re = Regex::new(r"@([A-Z][A-Z0-9_]*)@").unwrap();
    for t in templates {
        let source = t.get("source").and_then(Value::as_str).unwrap_or("");
        let dest = t.get("dest").and_then(Value::as_str).unwrap_or("");
        if source.is_empty() || dest.is_empty() {
            return Err(format!("apps[{app_name}]: template needs source and dest"));
        }
        validate_template_dest(app_name, dest)?;
        if !seen_dests.insert(dest.to_string()) {
            return Err(format!(
                "apps[{app_name}]: duplicate template dest {dest:?} (one destination per rendered file)"
            ));
        }
        let source_path = validate_template_source(contract, app_name, source)?;
        let text = std::fs::read_to_string(&source_path).map_err(|e| {
            format!(
                "apps[{app_name}]: contract template {} unreadable: {e}",
                source_path.display()
            )
        })?;
        let mut rendered = text;
        if let Some(vars) = t.get("vars").and_then(Value::as_object) {
            let mut replacements: BTreeMap<String, String> = BTreeMap::new();
            for (var, spec) in vars {
                let value = if let Some(param) = spec.get("param").and_then(Value::as_str) {
                    let raw = merged.get(param).ok_or_else(|| {
                        format!("apps[{app_name}]: template {source} needs param {param:?}")
                    })?;
                    if raw.is_array() {
                        return Err(format!(
                            "apps[{app_name}]: list param {param:?} cannot fill template var {var}"
                        ));
                    }
                    let base = py_scalar_str(raw);
                    let prefix = spec.get("prefix").and_then(Value::as_str).unwrap_or("");
                    format!("{prefix}{base}")
                } else if let Some(lit) = spec.get("literal").and_then(Value::as_str) {
                    lit.to_string()
                } else {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} needs param or literal"
                    ));
                };
                if value.is_empty() {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} rendered empty"
                    ));
                }
                if value.chars().any(char::is_control) {
                    return Err(format!(
                        "apps[{app_name}]: template var {var} contains control characters"
                    ));
                }
                replacements.insert(var.clone(), value);
            }
            // One-pass substitution: values cannot introduce another @VAR@.
            let re = &var_re;
            let mut out_text = String::with_capacity(rendered.len());
            let mut last = 0;
            for cap in re.captures_iter(&rendered) {
                let whole = cap.get(0).unwrap();
                out_text.push_str(&rendered[last..whole.start()]);
                if let Some(v) = replacements.get(&cap[1]) {
                    out_text.push_str(v);
                } else {
                    out_text.push_str(whole.as_str());
                }
                last = whole.end();
            }
            out_text.push_str(&rendered[last..]);
            rendered = out_text;
        }
        let leftovers: Vec<String> = leftover_re
            .find_iter(&rendered)
            .map(|m| m.as_str().to_string())
            .collect();
        if !leftovers.is_empty() {
            let mut uniq = Vec::new();
            for l in leftovers {
                if !uniq.contains(&l) {
                    uniq.push(l);
                }
            }
            return Err(format!(
                "apps[{app_name}]: template {source} has unfilled placeholders: {uniq:?}"
            ));
        }
        out.push((dest.to_string(), rendered.into_bytes()));
    }
    Ok(out)
}

pub fn render_app_quadlet(app: &Value, dns: &[String]) -> Result<String, String> {
    render_app_quadlet_with_vips(app, &BTreeMap::new(), dns)
}

pub fn render_app_quadlet_with_vips(
    app: &Value,
    vips: &BTreeMap<String, String>,
    dns: &[String],
) -> Result<String, String> {
    let __contract = contract_for_app(app)?;
    let __instance = crate::entry::instance_id_with_dns(app, &__contract.decl, dns);
    render_app_quadlet_with_vips_instance(app, vips, &__instance, dns)
}

pub fn render_app_quadlet_with_vips_instance(
    app: &Value,
    vips: &BTreeMap<String, String>,
    instance: &str,
    dns: &[String],
) -> Result<String, String> {
    let name = app.get("name").and_then(Value::as_str).unwrap_or("?");
    let contract = contract_for_app(app)?;
    let decl = &contract.decl;
    if decl.get("model").and_then(Value::as_str) != Some("service") {
        return Err(format!(
            "apps[{name}]: model {:?} has no Quadlet",
            decl.get("model").unwrap_or(&Value::Null)
        ));
    }
    let merged = merged_params_with_contract(decl, app)?;
    validate_merged_params(name, decl, &merged)?;
    let network = decl
        .pointer("/network/default")
        .and_then(Value::as_str)
        .unwrap_or("none");
    // NAS-38 A案: under DisableDNS=true the bridge ships no container
    // name resolution, so every bridge container carries the
    // site-declared DNS servers directly. Each value is re-validated as
    // a plain IP literal: a quadlet DNS= line must never carry an
    // injection, and an empty set fails loud (a DisableDNS bridge
    // container without DNS= would inherit the host stub resolver and
    // lose outbound resolution silently).
    let mut dns_lines = String::new();
    if network == "bridge" {
        if dns.is_empty() {
            return Err(format!(
                "apps[{name}]: bridge app with no site DNS declaration (system.network.interfaces.*.dns is required for bridge containers)"
            ));
        }
        for server in dns {
            if crate::schema::parse_ip_addr(server).is_none() {
                return Err(format!(
                    "apps[{name}]: unsafe container DNS value {server:?} (IP literal required)"
                ));
            }
            require_single_line(server, &format!("apps[{name}].container_dns"))?;
            dns_lines.push_str(&format!("DNS={server}\n"));
        }
    }
    let network_line = match network {
        "none" => "Network=none\n".to_string(),
        "host" => "Network=host\n".to_string(),
        "pasta" => "Network=pasta\n".to_string(),
        "bridge" => {
            let vip = decl
                .pointer("/entry/vip")
                .and_then(Value::as_str)
                .unwrap_or("");
            let base = if vip.is_empty() {
                "Network=dxp4800-net\n".to_string()
            } else {
                let octet = decl
                    .pointer("/entry/ip_octet")
                    .and_then(Value::as_u64)
                    .unwrap_or(10) as u8;
                let ip = crate::entry::container_ip_for_instance(
                    app.get("image").and_then(Value::as_str).unwrap_or(""),
                    octet,
                    instance,
                );
                format!("Network=dxp4800-net:ip={ip}\n")
            };
            format!("{base}{dns_lines}")
        }
        other => {
            return Err(format!(
                "apps[{name}]: unknown declaration network {other:?}"
            ));
        }
    }
    .to_string();
    let mut device_lines = String::new();
    if let Some(patterns) = decl.pointer("/devices/patterns").and_then(Value::as_array) {
        for d in patterns {
            let ds = d.as_str().unwrap_or("");
            if unsafe_quadlet_re().is_match(ds) || !(dev_path_re().is_match(ds) || ds.contains('*'))
            {
                return Err(format!("apps[{name}]: unsafe declaration device {ds:?}"));
            }
            if ds.trim() == "*" || ds.contains("..") {
                return Err(format!("apps[{name}]: glob bypass {ds:?}"));
            }
            // NAS-45: the `*` glob bypass skips the charset guard, so a
            // literal `%` in a device pattern would expand as a specifier.
            device_lines.push_str(&format!(
                "AddDevice={}\n",
                crate::quadlet_util::escape_systemd_specifiers(ds)
            ));
        }
    }
    let caps = decl
        .get("capabilities_max")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if caps.iter().any(|c| c.as_str() == Some("ALL")) {
        return Err(format!(
            "apps[{name}]: declaration capabilities ALL is forbidden"
        ));
    }
    let mut cap_lines = String::from("DropCapability=ALL\n");
    let cap_re = Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap();
    for c in &caps {
        let Some(s) = c.as_str() else {
            return Err(format!("apps[{name}]: capability entry must be a string"));
        };
        require_single_line(s, &format!("apps[{name}].capabilities_max"))?;
        if !cap_re.is_match(s) {
            return Err(format!("apps[{name}]: invalid capability {s:?}"));
        }
        cap_lines.push_str(&format!("AddCapability={s}\n"));
    }
    let mut env_file = String::new();
    if let Some(path) = decl.get("environment_file").and_then(Value::as_str)
        && !path.is_empty()
        && app.get("secrets_ref").is_some()
    {
        crate::quadlet_util::validate_environment_file_path(name, path)?;
        env_file = format!("EnvironmentFile={path}\n");
    }
    let mut volume_lines = String::new();
    if let Some(volumes) = decl.get("volumes").and_then(Value::as_array) {
        let hole_re = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
        let hole_any = Regex::new(r"\{\{([a-z_][a-z0-9_]*)\}\}").unwrap();
        for tmpl in volumes {
            let tmpl = tmpl.as_str().unwrap_or("");
            let mut holes: Vec<String> = hole_re
                .captures_iter(tmpl)
                .map(|c| c[1].to_string())
                .collect();
            holes.sort();
            holes.dedup();
            let mut list_hole: Option<String> = None;
            for hole in &holes {
                let replacement = merged
                    .get(hole)
                    .ok_or_else(|| format!("apps[{name}]: volume template needs param {hole:?}"))?;
                if replacement.is_array() {
                    if list_hole.is_some() {
                        return Err(format!(
                            "apps[{name}]: volume template {tmpl:?} expands more than one list param"
                        ));
                    }
                    list_hole = Some(hole.clone());
                }
            }
            let substitute_volume =
                |tmpl: &str, list_item: Option<&Value>| -> Result<String, String> {
                    let mut out_text = String::with_capacity(tmpl.len());
                    let mut last = 0;
                    for cap in hole_any.captures_iter(tmpl) {
                        let whole = cap.get(0).unwrap();
                        out_text.push_str(&tmpl[last..whole.start()]);
                        let hole = &cap[1];
                        let raw = match list_item {
                            Some(item) if hole == list_hole.as_deref().unwrap_or("") => item,
                            _ => merged.get(hole).ok_or_else(|| {
                                format!("apps[{name}]: volume template needs param {hole:?}")
                            })?,
                        };
                        out_text.push_str(&py_scalar_str(raw));
                        last = whole.end();
                    }
                    out_text.push_str(&tmpl[last..]);
                    Ok(out_text)
                };
            let rendered_templates: Vec<String> = if let Some(lh) = &list_hole {
                let items = merged
                    .get(lh)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    return Err(format!(
                        "apps[{name}]: list param {lh:?} is empty for volume template {tmpl:?}"
                    ));
                }
                let mut out = Vec::new();
                for item in items {
                    if !item.is_string() {
                        return Err(format!(
                            "apps[{name}]: list param {lh:?} must contain strings for volume template"
                        ));
                    }
                    // Single-pass substitution: braces in a param value can
                    // never be reinterpreted as another placeholder.
                    out.push(substitute_volume(tmpl, Some(&item))?);
                }
                out
            } else {
                vec![substitute_volume(tmpl, None)?]
            };
            for rendered in rendered_templates {
                if rendered.contains("{{") || rendered.contains("}}") {
                    return Err(format!("apps[{name}]: unfilled volume template {tmpl:?}"));
                }
                if unsafe_quadlet_re().is_match(&rendered) {
                    return Err(format!("apps[{name}]: unsafe volume {rendered:?}"));
                }
                validate_volume_host(name, &rendered)?;
                // NAS-45: volume paths come from site params and may carry
                // a literal `%`; escape after validation (validation is
                // lexical and `%`-agnostic).
                volume_lines.push_str(&format!(
                    "Volume={}\n",
                    crate::quadlet_util::escape_systemd_specifiers(&rendered)
                ));
            }
        }
    }
    let mut requires_mounts_for = String::new();
    let hosts: Vec<String> = decl
        .get("requires_mounts_for")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .filter_map(|p| merged.get(p))
                .filter_map(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !hosts.is_empty() {
        // NAS-45: host paths come from site params; escape a literal `%`.
        requires_mounts_for = format!(
            "RequiresMountsFor={}\n",
            crate::quadlet_util::escape_systemd_specifiers(&hosts.join(" "))
        );
    }
    let user = match decl.get("user") {
        None | Some(Value::Null) => String::new(),
        Some(v) => {
            let u = py_scalar_str(v);
            require_single_line(&u, &format!("apps[{name}].user"))?;
            u
        }
    };
    let mut hostname_line = String::new();
    if let Some(param) = decl
        .pointer("/quadlet/hostname_from")
        .and_then(Value::as_str)
        && let Some(fqdn) = merged.get(param).and_then(Value::as_str)
    {
        let short = if decl.pointer("/quadlet/hostname_short") == Some(&Value::Bool(true)) {
            fqdn.split('.').next().unwrap_or("")
        } else {
            fqdn
        };
        if !short.is_empty() && host_label_re().is_match(short) {
            hostname_line = format!("HostName={short}\n");
        } else if !short.is_empty() {
            return Err(format!(
                "apps[{name}]: hostname_from param {param:?} is not a valid host label"
            ));
        }
    }
    let mut hosts_line = String::new();
    let own_vip = decl
        .pointer("/entry/vip")
        .and_then(Value::as_str)
        .or_else(|| {
            decl.pointer("/quadlet/add_hosts_ip")
                .and_then(Value::as_str)
        })
        .unwrap_or("127.0.0.1");
    let host_re = Regex::new(r"^[A-Za-z0-9_.:-]+$").unwrap();
    let mut add_host_entry = |param: &str, ip: &str| -> Result<(), String> {
        let Some(host) = merged.get(param).and_then(Value::as_str) else {
            return Ok(());
        };
        if host.is_empty() {
            return Ok(());
        }
        if unsafe_quadlet_re().is_match(host) || !host_re.is_match(host) {
            return Err(format!(
                "apps[{name}]: unsafe add_hosts value from param {param:?}"
            ));
        }
        if ip.is_empty() || unsafe_quadlet_re().is_match(ip) || !host_re.is_match(ip) {
            return Err(format!(
                "apps[{name}]: unsafe add_hosts target VIP for param {param:?}"
            ));
        }
        hosts_line.push_str(&format!("AddHost={host}:{ip}\n"));
        Ok(())
    };
    // Contract-declared dependency FQDNs point at the dependency app's
    // stable entry VIP (internal DNAT), not at this app's own VIP.
    if let Some(entries) = decl.pointer("/quadlet/add_hosts").and_then(Value::as_array) {
        for entry in entries {
            let param = entry.get("param").and_then(Value::as_str).unwrap_or("");
            let target = entry.get("app").and_then(Value::as_str).unwrap_or("");
            let ip = vips.get(target).cloned().or_else(|| {
                contract_for_app_entry(target).ok().and_then(|c| {
                    c.decl
                        .pointer("/entry/vip")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
            });
            let Some(ip) = ip else {
                return Err(format!(
                    "apps[{name}]: quadlet.add_hosts dependency {target:?} has no enabled entry.vip"
                ));
            };
            add_host_entry(param, &ip)?;
        }
    } else if let Some(params) = decl
        .pointer("/quadlet/add_hosts_from")
        .and_then(Value::as_array)
    {
        for p in params {
            if let Some(p) = p.as_str() {
                add_host_entry(p, own_vip)?;
            }
        }
    }
    let mut publish = String::new();
    let port_re = Regex::new(r"^[0-9]+(:[0-9]+)?(/[a-z]+)?$").unwrap();
    if let Some(ports) = decl.get("ports").and_then(Value::as_array) {
        for p in ports {
            let rendered = py_scalar_str(p);
            require_single_line(&rendered, &format!("apps[{name}].ports"))?;
            if !port_re.is_match(&rendered) {
                return Err(format!(
                    "apps[{name}]: invalid PublishPort value {rendered:?}"
                ));
            }
            publish.push_str(&format!("PublishPort={rendered}\n"));
        }
    }
    let exec = decl
        .get("exec")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !exec.is_empty() {
        require_single_line(&exec, &format!("apps[{name}].exec"))?;
    }
    let mut env_lines = String::new();
    for (key, value) in &merged {
        // Generation-side guard independent of schema validation: no
        // newline/control characters may reach a quadlet value.
        let rendered_check = match value {
            Value::Array(list) => list
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            Value::String(s) => s.clone(),
            other => py_scalar_str(other),
        };
        require_safe_env(key, &rendered_check, &format!("apps[{name}].quadlet"))?;
        match value {
            Value::Array(list) => {
                if !list.iter().all(|v| v.is_string()) {
                    return Err(format!("apps[{name}].params: bad list {key:?}"));
                }
                let flat: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
                env_lines.push_str(&crate::quadlet_util::env_assignment_line(
                    key,
                    &flat.join(" "),
                ));
            }
            Value::Bool(b) => {
                env_lines.push_str(&crate::quadlet_util::env_assignment_line(
                    key,
                    if *b { "true" } else { "false" },
                ));
            }
            Value::Number(n) => {
                env_lines.push_str(&crate::quadlet_util::env_assignment_line(
                    key,
                    &n.to_string(),
                ));
            }
            _ => {
                env_lines.push_str(&crate::quadlet_util::env_assignment_line(
                    key,
                    &py_scalar_str(value),
                ));
            }
        }
    }
    if decl.pointer("/entry/switch").and_then(Value::as_str) == Some("ctdb")
        && let Some(ip) = network_line
            .lines()
            .find_map(|l| l.strip_prefix("Network=dxp4800-net:ip="))
    {
        env_lines.push_str(&crate::quadlet_util::env_assignment_line(
            "DXP4800_CTDB_SELF_IP",
            ip.trim(),
        ));
        // Per-generation CTDB state namespace (both generations run on the
        // same host/state volume: TDB/state/volatile/private dirs must be
        // separated per generation; the container IP is unique per
        // generation and stable across restarts of that generation).
        env_lines.push_str(&crate::quadlet_util::env_assignment_line(
            "DXP4800_CTDB_GEN_ID",
            ip.trim(),
        ));
    }
    let container_name = format!("dxp4800-app-{name}-{instance}");
    let image_ref = app.get("image").and_then(Value::as_str).unwrap_or("");
    require_single_line(image_ref, &format!("apps[{name}].image"))?;
    // NAS-45: `User=` and `Exec=` carry declaration text guarded only by
    // single-line checks, so a literal `%` would expand as a systemd
    // specifier. Escape it the same way as env values (the charset-guarded
    // paths below cannot carry `%` and need no change).
    let user_line = if user.is_empty() {
        String::new()
    } else {
        format!(
            "User={}\n",
            crate::quadlet_util::escape_systemd_specifiers(&user)
        )
    };
    let exec_line = if exec.is_empty() {
        String::new()
    } else {
        format!(
            "Exec={}\n",
            crate::quadlet_util::escape_systemd_specifiers(&exec)
        )
    };
    let values: BTreeMap<&str, String> = BTreeMap::from([
        ("name", name.to_string()),
        ("requires_mounts_for", requires_mounts_for),
        ("image", image_ref.to_string()),
        (
            "container_name",
            format!("ContainerName={container_name}\n"),
        ),
        ("hostname_line", hostname_line),
        ("hosts_line", hosts_line),
        ("user", user_line),
        ("network_line", network_line),
        ("device_lines", device_lines),
        ("cap_lines", cap_lines),
        ("env_file", env_file),
        ("env_lines", env_lines),
        ("volume_lines", volume_lines),
        ("publish_lines", publish),
        ("exec_line", exec_line),
    ]);
    Ok(substitute_once(APP_CONTAINER_TEMPLATE, &values))
}

pub fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(crate) fn filter_secrets(
    name: &str,
    secrets_ref: &str,
    sec: &serde_json::Map<String, Value>,
    dotenv: &str,
) -> Result<String, String> {
    let file = sec.get("file").and_then(Value::as_str).unwrap_or("");
    let keys: Option<Vec<String>> = sec.get("keys").and_then(Value::as_array).map(|l| {
        l.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    });
    let forbidden: Vec<String> = sec
        .get("forbidden_prefixes")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let require_keys = sec.get("require_keys") == Some(&Value::Bool(true));
    let has_assignment = |text: &str| {
        text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty()
                && !t.starts_with('#')
                && !t.starts_with(';')
                && t.split_once('=')
                    .is_some_and(|(k, v)| !k.trim().is_empty() && !v.is_empty())
        })
    };
    for legacy in &forbidden {
        if dotenv.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.starts_with(legacy.as_str()) && t.contains('=')
        }) {
            return Err(format!(
                "apps[{name}]: sops envelope holds legacy {legacy} material (remove it; only declared {file} keys are accepted)"
            ));
        }
    }
    let Some(keep) = keys else {
        if !has_assignment(dotenv) {
            return Err(format!(
                "apps[{name}]: decrypted secrets envelope {secrets_ref} is empty (refusing to start with empty secrets)"
            ));
        }
        return Ok(dotenv.to_string());
    };
    let mut lines: Vec<String> = Vec::new();
    let mut present: BTreeMap<String, String> = BTreeMap::new();
    for line in dotenv.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if keep.iter().any(|x| x == k) {
            lines.push(line.to_string());
            present.insert(k.to_string(), v.to_string());
        }
    }
    if require_keys {
        for key in &keep {
            match present.get(key) {
                Some(v) if !v.is_empty() => {}
                _ => {
                    return Err(format!(
                        "apps[{name}]: filtered secrets secrets/{file} lacks required key {key} (need {} from {secrets_ref})",
                        keep.join("+")
                    ));
                }
            }
        }
    }
    let rendered = lines.join("\n") + "\n";
    if !has_assignment(&rendered) {
        return Err(format!(
            "apps[{name}]: filtered secrets secrets/{file} has no non-empty declared key (refusing to start with empty secrets)"
        ));
    }
    Ok(rendered)
}
