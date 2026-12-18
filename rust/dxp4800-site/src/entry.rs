//! Alpha.16 blue/green entry planning (nftables DNAT + internal VIP).
//! Switch semantics are a pure state machine so probe-before-switch and
//! rollback are testable (Appendix G G4).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortSpec {
    pub proto: String,
    pub port: u16,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub kind: String,
    #[serde(default)]
    pub host_param: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySpec {
    pub app: String,
    pub switch: String,
    pub vip: String,
    pub container_ip: String,
    pub ports: Vec<PortSpec>,
    pub probe: Option<ProbeSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchKind {
    Drain,
    SingleWriter,
    Ctdb,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchStep {
    StopOld,
    StartNew,
    Probe,
    SwitchDnatNew,
    RollbackOld,
    DrainOldAfterGrace,
    StopNewOnFailure,
    KeepOld,
}

/// Single-writer: old stop -> new start -> probe -> only then DNAT;
/// probe failure restores old (never switch before probe).
pub fn single_writer_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StopOld, SwitchStep::StartNew, SwitchStep::Probe];
    if probe_ok {
        s.push(SwitchStep::SwitchDnatNew);
    } else {
        s.push(SwitchStep::StartNew); // restore old instance (start old)
        s.push(SwitchStep::RollbackOld);
    }
    s
}

pub fn drain_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::Probe];
    if probe_ok {
        s.push(SwitchStep::SwitchDnatNew);
        s.push(SwitchStep::DrainOldAfterGrace);
    } else {
        s.push(SwitchStep::StopNewOnFailure);
        s.push(SwitchStep::KeepOld);
    }
    s
}

pub fn ctdb_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::Probe];
    if probe_ok {
        s.push(SwitchStep::SwitchDnatNew);
        s.push(SwitchStep::DrainOldAfterGrace);
    } else {
        s.push(SwitchStep::StopNewOnFailure);
        s.push(SwitchStep::KeepOld);
    }
    s
}

pub fn switch_steps(kind: SwitchKind, probe_ok: bool) -> Vec<SwitchStep> {
    match kind {
        SwitchKind::SingleWriter => single_writer_steps(probe_ok),
        SwitchKind::Drain => drain_steps(probe_ok),
        SwitchKind::Ctdb => ctdb_steps(probe_ok),
        SwitchKind::None => Vec::new(),
    }
}

pub fn parse_switch(s: &str) -> SwitchKind {
    match s {
        "drain" => SwitchKind::Drain,
        "single-writer" => SwitchKind::SingleWriter,
        "ctdb" => SwitchKind::Ctdb,
        _ => SwitchKind::None,
    }
}

/// Container-internal IP derived from the digest-pinned image (old/new
/// generations of a patched image have different IPs) plus the contract's
/// fixed octet. Never a guess from host state.
pub fn container_ip(image: &str, octet: u8) -> String {
    let tail = image.rsplit("sha256:").next().unwrap_or("");
    let byte = tail
        .get(tail.len().saturating_sub(2)..)
        .and_then(|s| u8::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let third = 1 + (byte % 254);
    format!("10.89.{third}.{octet}")
}

pub fn lan_ips(data: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ifaces) = data
        .pointer("/system/network/interfaces")
        .and_then(Value::as_object)
    {
        for cfg in ifaces.values() {
            if let Some(addr) = cfg.get("address").and_then(Value::as_str)
                && let Some(ip) = addr.split('/').next()
            {
                out.push(ip.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

pub fn resolve_entry_specs(
    data: &Value,
    store: &crate::app_contract::ContractStore,
) -> Result<Vec<EntrySpec>, String> {
    let mut out = Vec::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return Ok(out);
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
            Ok(c) => c.decl,
            Err(_) => continue,
        };
        let Some(entry) = contract.get("entry").and_then(Value::as_object) else {
            continue;
        };
        let switch = entry
            .get("switch")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_string();
        let vip = entry
            .get("vip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !valid_ipv4(&vip) {
            return Err(format!("app {name}: entry.vip missing/invalid in contract"));
        }
        let octet = entry.get("ip_octet").and_then(Value::as_u64).unwrap_or(0) as u8;
        if octet == 0 {
            return Err(format!(
                "app {name}: entry.ip_octet missing/invalid in contract"
            ));
        }
        let ports = entry
            .get("ports")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(|p| {
                        Some(PortSpec {
                            proto: p.get("proto")?.as_str()?.to_string(),
                            port: p.get("port")?.as_u64()? as u16,
                            scope: p.get("scope")?.as_str()?.to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let probe = entry
            .get("probe")
            .and_then(|p| serde_json::from_value::<ProbeSpec>(p.clone()).ok());
        out.push(EntrySpec {
            app: name.to_string(),
            switch,
            vip,
            container_ip: container_ip(image, octet),
            ports,
            probe,
        });
    }
    out.sort_by(|a, b| a.app.cmp(&b.app));
    Ok(out)
}

/// Generate nftables DNAT rules: LAN scopes from each host LAN IP to the
/// generation's container IP; internal/loopback scopes via the stable VIP
/// (AddHost pins the FQDN to the VIP).
pub fn render_nft(specs: &[EntrySpec], lan_ips: &[String]) -> String {
    let mut out = String::new();
    out.push_str("# Generated by site-converge (alpha.16 blue/green entry)\n");
    out.push_str("table inet dxp4800_entry {\n");
    out.push_str(
        "  chain prerouting {\n    type nat hook prerouting priority -100; policy accept;\n",
    );
    for spec in specs {
        for p in &spec.ports {
            if p.scope == "lan" {
                for ip in lan_ips {
                    out.push_str(&format!(
                        "    ip daddr {ip} {} dport {} dnat to {}:{}\n",
                        p.proto, p.port, spec.container_ip, p.port
                    ));
                }
            }
        }
    }
    out.push_str("  }\n  chain output {\n    type nat hook output priority -100; policy accept;\n");
    for spec in specs {
        for p in &spec.ports {
            if p.scope == "internal" || p.scope == "loopback" {
                out.push_str(&format!(
                    "    ip daddr {} {} dport {} dnat to {}:{}\n",
                    spec.vip, p.proto, p.port, spec.container_ip, p.port
                ));
            }
        }
    }
    out.push_str("  }\n}\n");
    out
}

pub fn plan_json(specs: &[EntrySpec]) -> String {
    let map: serde_json::Map<String, Value> = specs
        .iter()
        .map(|s| {
            (
                s.app.clone(),
                serde_json::to_value(s).unwrap_or(Value::Null),
            )
        })
        .collect();
    dxp4800_core::json_sorted_string(&Value::Object(map))
}
