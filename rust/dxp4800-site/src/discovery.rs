//! Discovery advertisement generation (mDNS/WS-D) from app contracts.

use serde_json::Value;

pub type DiscoveryFiles = std::collections::BTreeMap<String, (Vec<u8>, u32)>;
pub type DiscoveryReport = (DiscoveryFiles, Vec<String>);

/// Advertisements generated from each app contract's
/// `advertise` block and pointing at the stable entry VIP (mDNS/WS-D).
pub fn gen_discovery(data: &Value) -> Result<DiscoveryFiles, String> {
    let (files, errors) = gen_discovery_report(data)?;
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(files)
}

pub fn gen_discovery_report(
    data: &Value,
) -> Result<
    (
        std::collections::BTreeMap<String, (Vec<u8>, u32)>,
        Vec<String>,
    ),
    String,
> {
    let mut out = std::collections::BTreeMap::new();
    let mut app_errors = Vec::new();
    out.insert("advertise/vip/.keep".to_string(), (Vec::new(), 0o644));
    let store = super::app_contract::ContractStore::default();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return Ok((out, app_errors));
    };
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let contract = match store.resolve(name, image) {
            Ok(c) => c,
            Err(e) => {
                app_errors.push(format!("app {name}: {e}"));
                continue;
            }
        };
        let Some(disc) = contract.decl.get("advertise").and_then(Value::as_object) else {
            continue;
        };
        // Advertise the LAN-reachable entry address (the host LAN IP that
        // nftables DNAT listens on), never the internal bridge VIP
        // (10.89.0.0/16 is unreachable from LAN clients).
        let lan = crate::entry::lan_ips(data);
        let Some(vip) = lan.first().cloned() else {
            return Err(format!(
                "app {name}: advertisement needs a LAN entry address but system.network.interfaces has none"
            ));
        };
        if crate::schema::parse_ip_addr(&vip).is_none() {
            return Err(format!(
                "app {name}: advertisement entry address {vip:?} is invalid"
            ));
        }
        // Current entry IP marker read back by the advertisement probe: the
        // generated advertisement must point at this exact address.
        out.insert(
            format!("advertise/vip/{name}"),
            (format!("{vip}\n").into_bytes(), 0o644),
        );
        if let Some(mdns) = disc.get("mdns").and_then(Value::as_object) {
            let service = mdns
                .get("service")
                .and_then(Value::as_str)
                .unwrap_or("_smb._tcp");
            let port = mdns.get("port").and_then(Value::as_u64).unwrap_or(445);
            let fqdn = mdns
                .get("param")
                .and_then(Value::as_str)
                .and_then(|p| app.get("params").and_then(|v| v.get(p)))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{name}.local"));
            let host = fqdn.split('.').next().unwrap_or(name);
            let avahi = format!(
                "<?xml version=\"1.0\" standalone='no'?>\n<!DOCTYPE service-group SYSTEM \"avahi-service.dtd\">\n<service-group>\n  <name replace-wildcards=\"yes\">%h - {name}</name>\n  <service>\n    <type>{service}</type>\n    <port>{port}</port>\n    <host-name>{host}</host-name>\n    <address>{vip}</address>\n  </service>\n</service-group>\n"
            );
            out.insert(
                format!("advertise/avahi/{name}.service"),
                (avahi.into_bytes(), 0o644),
            );
        }
        if let Some(wsdd) = disc.get("wsdd").and_then(Value::as_object) {
            let port = wsdd.get("port").and_then(Value::as_u64).unwrap_or(445);
            let fqdn = wsdd
                .get("param")
                .and_then(Value::as_str)
                .and_then(|p| app.get("params").and_then(|v| v.get(p)))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{name}.local"));
            let host = fqdn.split('.').next().unwrap_or(name);
            out.insert(
                format!("advertise/wsdd/{name}.conf"),
                (
                    format!("hostname={host}\nworkgroup=WORKGROUP\nport={port}\naddress={vip}\n")
                        .into_bytes(),
                    0o644,
                ),
            );
        }
    }
    Ok((out, app_errors))
}
