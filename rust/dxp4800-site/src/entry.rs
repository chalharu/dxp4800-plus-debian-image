//! Alpha.16 blue/green entry planning (nftables DNAT + internal VIP).
//! Switch semantics are a pure state machine so probe-before-switch and
//! rollback are testable (Appendix G G4).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic bridge interface name written into the generated Podman
/// network unit (`Options=com.docker.network.bridge.name=...`). The runtime
/// rule renderer still validates the live interface name read back from the
/// network rather than trusting a bare network name.
pub const BRIDGE_INTERFACE_NAME: &str = "dxp4800br0";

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
pub struct DrainPolicy {
    pub grace_secs: u64,
    pub max_grace_secs: u64,
    pub overrun: String,
    pub overrun_allowed: Vec<String>,
    /// Session detector: default `conntrack-reply` (count entries whose
    /// reply tuple source is the old container IP). A contract may declare
    /// `app-layer` plus `app_session_command` when the application exposes
    /// a more precise session count.
    #[serde(default = "default_drain_detect")]
    pub detect: String,
    #[serde(default)]
    pub app_session_command: Option<String>,
}

fn default_drain_detect() -> String {
    "conntrack-reply".to_string()
}

impl Default for DrainPolicy {
    fn default() -> Self {
        Self {
            grace_secs: 300,
            max_grace_secs: 3600,
            overrun: "abort".to_string(),
            overrun_allowed: vec!["abort".to_string()],
            detect: default_drain_detect(),
            app_session_command: None,
        }
    }
}

/// Resolve the per-app drain declaration and optional site override.
/// The contract declares the allowed range and overrun policies; the site
/// may only override within that declaration. Default overrun is abort;
/// force is accepted only when the contract explicitly allows it.
pub fn resolve_drain_policy(
    app_name: &str,
    decl: &Value,
    app_drain: Option<&Value>,
) -> Result<DrainPolicy, String> {
    let contract_drain = decl.pointer("/entry/drain");
    if app_drain.is_some() && contract_drain.is_none() {
        return Err(format!(
            "apps[{app_name}].drain: contract entry.drain declaration is absent (site may only override within declared range)"
        ));
    }
    let mut policy = DrainPolicy::default();
    if let Some(d) = contract_drain {
        let object = d
            .as_object()
            .ok_or_else(|| format!("app {app_name}: contract entry.drain must be a map"))?;
        for key in object.keys() {
            if ![
                "grace_secs",
                "max_grace_secs",
                "overrun",
                "overrun_allowed",
                "detect",
                "app_session_command",
            ]
            .contains(&key.as_str())
            {
                return Err(format!(
                    "app {app_name}: contract entry.drain unknown key {key:?}"
                ));
            }
        }
        let grace = object
            .get("grace_secs")
            .and_then(Value::as_u64)
            .unwrap_or(policy.grace_secs);
        let max_grace = object
            .get("max_grace_secs")
            .and_then(Value::as_u64)
            .unwrap_or(grace);
        let overrun = object
            .get("overrun")
            .and_then(Value::as_str)
            .unwrap_or("abort")
            .to_string();
        let mut allowed: Vec<String> = match object.get("overrun_allowed") {
            Some(Value::Array(l)) => l
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(_) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.overrun_allowed must be a list"
                ));
            }
            None => vec![overrun.clone()],
        };
        if allowed.is_empty() {
            return Err(format!(
                "app {app_name}: contract entry.drain.overrun_allowed must not be empty"
            ));
        }
        for p in &allowed {
            if p != "abort" && p != "force" {
                return Err(format!(
                    "app {app_name}: contract entry.drain policy {p:?} is unknown (abort|force)"
                ));
            }
        }
        if overrun != "abort" && overrun != "force" {
            return Err(format!(
                "app {app_name}: contract entry.drain overrun {overrun:?} is unknown (abort|force)"
            ));
        }
        if overrun == "force" && !allowed.iter().any(|p| p == "force") {
            return Err(format!(
                "app {app_name}: contract entry.drain force overrun is not in overrun_allowed"
            ));
        }
        if !allowed.iter().any(|p| p == &overrun) {
            return Err(format!(
                "app {app_name}: contract entry.drain default overrun {overrun:?} is not in overrun_allowed"
            ));
        }
        if grace > max_grace {
            return Err(format!(
                "app {app_name}: contract entry.drain grace_secs {grace} exceeds max_grace_secs {max_grace}"
            ));
        }
        allowed.sort();
        allowed.dedup();
        let detect = object
            .get("detect")
            .and_then(Value::as_str)
            .unwrap_or("conntrack-reply")
            .to_string();
        if detect != "conntrack-reply" && detect != "app-layer" {
            return Err(format!(
                "app {app_name}: contract entry.drain.detect {detect:?} is unknown (conntrack-reply|app-layer)"
            ));
        }
        let app_session_command = match object.get("app_session_command") {
            Some(Value::String(cmd)) if !cmd.trim().is_empty() => Some(cmd.clone()),
            Some(Value::String(_)) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.app_session_command must not be empty"
                ));
            }
            Some(_) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.app_session_command must be a string"
                ));
            }
            None => None,
        };
        if detect == "app-layer" && app_session_command.is_none() {
            return Err(format!(
                "app {app_name}: contract entry.drain.detect=app-layer requires app_session_command"
            ));
        }
        if detect == "conntrack-reply" && app_session_command.is_some() {
            return Err(format!(
                "app {app_name}: contract entry.drain.app_session_command is only valid with detect=app-layer"
            ));
        }
        policy = DrainPolicy {
            grace_secs: grace,
            max_grace_secs: max_grace,
            overrun,
            overrun_allowed: allowed,
            detect,
            app_session_command,
        };
    }
    if let Some(override_value) = app_drain {
        let object = override_value
            .as_object()
            .ok_or_else(|| format!("apps[{app_name}].drain: must be a map"))?;
        for key in object.keys() {
            if !["grace_secs", "overrun"].contains(&key.as_str()) {
                return Err(format!("apps[{app_name}].drain: unknown key {key:?}"));
            }
        }
        if let Some(grace) = object.get("grace_secs") {
            let Some(n) = grace.as_u64() else {
                return Err(format!(
                    "apps[{app_name}].drain.grace_secs: must be a non-negative integer"
                ));
            };
            if n > policy.max_grace_secs {
                return Err(format!(
                    "apps[{app_name}].drain.grace_secs: {n} exceeds contract max_grace_secs {}",
                    policy.max_grace_secs
                ));
            }
            policy.grace_secs = n;
        }
        if let Some(p) = object.get("overrun") {
            let Some(s) = p.as_str() else {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: must be abort or force"
                ));
            };
            if s != "abort" && s != "force" {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: must be abort or force (got {s:?})"
                ));
            }
            if !policy.overrun_allowed.iter().any(|a| a == s) {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: {s} is outside the contract overrun_allowed range {:?}",
                    policy.overrun_allowed
                ));
            }
            policy.overrun = s.to_string();
        }
    }
    Ok(policy)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntrySpec {
    pub app: String,
    pub switch: String,
    pub vip: String,
    pub container_ip: String,
    pub ports: Vec<PortSpec>,
    pub probe: Option<ProbeSpec>,
    #[serde(default)]
    pub drain: Option<DrainPolicy>,
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub host_network: bool,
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
    /// Direct probe to the new generation container IP (no DNAT).
    DirectProbe,
    /// One nft transaction committing production DNAT to the new generation.
    CommitDnat,
    /// Real entry probe through the committed production DNAT.
    EntryProbe,
    /// Advance last-good only after the entry probe succeeded.
    LastGoodFlip,
    Done,
    Probe,
    SwitchDnatNew,
    RollbackOld,
    RestoreOld,
    DrainOldAfterGrace,
    StopNewOnFailure,
    KeepOld,
    RollbackDnatOld,
    ForceStopOld,
    LoudSessionCut,
    FenceBothGenerations,
    LoudDegraded,
}

/// Two-stage switch semantics (operator decision 2026-12-19):
/// old running -> new start -> direct probe (new IP, no DNAT) -> one
/// production DNAT commit -> entry probe -> last-good flip -> drain old ->
/// done. Single-writer serializes old stop before new start.
pub fn single_writer_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![
        SwitchStep::StopOld,
        SwitchStep::StartNew,
        SwitchStep::DirectProbe,
    ];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::RestoreOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

pub fn drain_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::DirectProbe];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

pub fn ctdb_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::DirectProbe];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

/// Pure drain-overrun policy machine (Appendix G G4 + addendum v2):
/// - probe failure never switches DNAT and keeps old.
/// - successful probe switches DNAT; if old generation drains within grace,
///   old is stopped normally.
/// - overrun=abort rolls DNAT back, keeps old, and marks converge degraded.
/// - overrun=force stops old, loudly records session cut, and completes.
pub fn drain_overrun_steps(
    probe_ok: bool,
    drained_within_grace: bool,
    overrun: &str,
) -> Vec<SwitchStep> {
    if !probe_ok {
        return vec![
            SwitchStep::StartNew,
            SwitchStep::DirectProbe,
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ];
    }
    let mut s = vec![
        SwitchStep::StartNew,
        SwitchStep::DirectProbe,
        SwitchStep::CommitDnat,
        SwitchStep::EntryProbe,
        SwitchStep::LastGoodFlip,
    ];
    if drained_within_grace {
        s.push(SwitchStep::DrainOldAfterGrace);
        s.push(SwitchStep::Done);
        return s;
    }
    if overrun == "force" {
        s.push(SwitchStep::ForceStopOld);
        s.push(SwitchStep::LoudSessionCut);
        s.push(SwitchStep::Done);
    } else {
        // Abort after commit: traffic returns to old and old reachability
        // is restored before the degraded terminal state.
        s.push(SwitchStep::RollbackDnatOld);
        s.push(SwitchStep::StopNewOnFailure);
        s.push(SwitchStep::RestoreOld);
        s.push(SwitchStep::LoudDegraded);
    }
    s
}

/// CTDB cluster lock loss must stop writes on BOTH generations (fencing)
/// or end loudly degraded; never continue writing on both (split-brain).
pub fn ctdb_lock_steps(lock_ok: bool) -> Vec<SwitchStep> {
    if lock_ok {
        vec![
            SwitchStep::StartNew,
            SwitchStep::DirectProbe,
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]
    } else {
        vec![SwitchStep::FenceBothGenerations, SwitchStep::LoudDegraded]
    }
}

/// Parse `ctdb status` readback: healthy only when a node count is
/// present and no node is disconnected/unhealthy/inconsistent/split.
pub fn ctdb_status_healthy(output: &str) -> bool {
    let mut has_count = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Number of nodes:") {
            has_count = true;
        }
        if trimmed.contains("DISCONNECTED")
            || trimmed.contains("UNHEALTHY")
            || trimmed.contains("INCONSISTENT")
            || trimmed.contains("SPLITBRAIN")
            || trimmed
                .split_whitespace()
                .any(|w| matches!(w, "INACTIVE" | "BANNED" | "STOPPED"))
        {
            return false;
        }
    }
    has_count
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

/// Container-internal IP derived from the digest-pinned image plus the
/// contract's fixed octet. Kept for pure tests/callers that only have the
/// image reference; live generation uses `container_ip_for_instance`.
pub fn container_ip(image: &str, octet: u8) -> String {
    let tail = image.rsplit("sha256:").next().unwrap_or("");
    let byte = tail
        .get(tail.len().saturating_sub(2)..)
        .and_then(|s| u8::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let third = 1 + (byte % 223);
    format!("10.89.{third}.{octet}")
}

/// Stable per-configuration instance id (8 hex) from the app declaration
/// and its resolved contract. A config change yields a new unit/container
/// name and IP so the old and new generations can run in parallel.
pub fn instance_id(app: &Value, contract: &Value) -> String {
    let blob = dxp4800_core::json_sorted_string(&serde_json::json!({
        "app": app,
        "contract": contract,
    }));
    let hash = dxp4800_core::sha256_hex_bytes(blob.as_bytes());
    hash[..8].to_string()
}

/// Per-generation container IP: hash(image + instance id) picks the third
/// octet so two configs/images never share an address within a bridge.
pub fn container_ip_for_instance(image: &str, octet: u8, instance: &str) -> String {
    let material = format!("{image}\0{instance}");
    let hash = dxp4800_core::sha256_hex_bytes(material.as_bytes());
    let byte = u8::from_str_radix(&hash[..2], 16).unwrap_or(0);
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

/// IPv4 LAN addresses only. Entry DNAT targets are IPv4; probes and
/// Site advertisements must never pick an IPv6 LAN address merely
/// because lexical sorting places it first (mixed IPv4+IPv6 interfaces).
pub fn lan_ipv4_ips(data: &Value) -> Vec<String> {
    lan_ips(data)
        .into_iter()
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .collect()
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
        let drain = Some(resolve_drain_policy(name, &contract, app.get("drain"))?);
        let inst = instance_id(app, &contract);
        let host_network =
            contract.pointer("/network/default").and_then(Value::as_str) == Some("host");
        out.push(EntrySpec {
            app: name.to_string(),
            switch,
            vip,
            container_ip: container_ip_for_instance(image, octet, &inst),
            ports,
            probe,
            drain,
            instance_id: inst,
            host_network,
        });
    }
    out.sort_by(|a, b| a.app.cmp(&b.app));
    // Generation IP collisions are fatal: two apps must never share one
    // container address (the bridge routes traffic to a single endpoint).
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for spec in &out {
        if let Some(prev) = seen.insert(spec.container_ip.clone(), spec.app.clone()) {
            return Err(format!(
                "entry: container IP collision {} between apps {} and {} (refusing ambiguous DNAT)",
                spec.container_ip, prev, spec.app
            ));
        }
    }
    Ok(out)
}

/// Generate nftables DNAT rules: LAN scopes from each host LAN IP to the
/// generation's container IP; internal/loopback scopes via the stable VIP
/// (AddHost pins the FQDN to the VIP) from host output and from inside the
/// bridge. IPv6 LAN addresses are NOT supported for this IPv4 container
/// target: any IPv6 LAN address on an entry-bound deployment fails closed
/// (never an invalid ip6 rule, never a silent IPv4-only bypass). When a
/// LAN-scoped port exists without any LAN address the renderer fails
/// closed (a zero rule table must never count as a successful deployment).
pub fn render_nft(specs: &[EntrySpec], lan_ips: &[String]) -> Result<String, String> {
    render_nft_with_ifname(specs, lan_ips, BRIDGE_INTERFACE_NAME)
}

fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.contains(['/', ' ', '\n', '\r', '\t', '"', '\\'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Render nftables DNAT rules for a specific table/priority. Production
/// switching never uses a shadow/probe table: the new generation is
/// direct-probed before one atomic production-table commit, and the entry
/// probe runs afterwards through the committed production DNAT.
pub fn render_nft_table(
    specs: &[EntrySpec],
    lan_ips: &[String],
    bridge_ifname: &str,
    table: &str,
    priority: i32,
) -> Result<String, String> {
    if !valid_ifname(bridge_ifname) {
        return Err(format!(
            "entry: invalid/empty bridge interface name {bridge_ifname:?} (live readback required)"
        ));
    }
    if table.is_empty() || !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("entry: invalid nft table name {table:?}"));
    }
    let has_lan = specs
        .iter()
        .filter(|s| !s.host_network)
        .any(|s| s.ports.iter().any(|p| p.scope == "lan"));
    if has_lan && lan_ips.is_empty() {
        return Err(
            "entry: lan-scoped ports are declared but no system.network.interfaces address exists (refusing an empty DNAT rule set)"
                .to_string(),
        );
    }
    let mut lan4: Vec<&String> = Vec::new();
    let mut lan6: Vec<&String> = Vec::new();
    for ip in lan_ips {
        let parsed: std::net::IpAddr = ip
            .parse()
            .map_err(|_| format!("entry: invalid LAN address {ip:?}"))?;
        match parsed {
            std::net::IpAddr::V4(_) => lan4.push(ip),
            std::net::IpAddr::V6(_) => lan6.push(ip),
        }
    }
    if has_lan && lan4.is_empty() && lan6.is_empty() {
        return Err("entry: lan-scoped ports declared but no valid LAN IP".to_string());
    }
    let any_dnat = specs
        .iter()
        .filter(|s| !s.host_network)
        .any(|s| !s.ports.is_empty());
    if any_dnat
        && !lan6.is_empty()
        && let Some(spec) = specs
            .iter()
            .find(|s| !s.host_network && s.ports.iter().any(|p| p.scope == "lan"))
    {
        return Err(format!(
            "entry {}: LAN IPv6 address(es) {:?} cannot DNAT to IPv4 container target {} (address-family mismatch; refusing an invalid ip6 rule)",
            spec.app, lan6, spec.container_ip
        ));
    }
    let mut out = String::new();
    out.push_str("# Generated by site-converge (alpha.16 blue/green entry)\n");
    out.push_str(&format!("add table inet {table}\n"));
    out.push_str(&format!("flush table inet {table}\n"));
    out.push_str(&format!("table inet {table} {{\n"));
    out.push_str(&format!(
        "  chain prerouting {{\n    type nat hook prerouting priority {priority}; policy accept;\n"
    ));
    for spec in specs {
        if spec.host_network {
            // Host-network apps listen directly in the host namespace; no
            // DNAT rule is generated for their declared ports.
            continue;
        }
        for p in &spec.ports {
            match p.proto.as_str() {
                "tcp" | "udp" => {}
                other => {
                    return Err(format!(
                        "entry {}: unsupported protocol {other:?} (tcp|udp only)",
                        spec.app
                    ));
                }
            }
            match p.scope.as_str() {
                "lan" => {
                    for ip in &lan4 {
                        out.push_str(&format!(
                            "    ip daddr {ip} {} dport {} dnat to {}:{}\n",
                            p.proto, p.port, spec.container_ip, p.port
                        ));
                    }
                }
                "internal" => {
                    out.push_str(&format!(
                        "    iifname \"{bridge_ifname}\" ip daddr {} {} dport {} dnat to {}:{}\n",
                        spec.vip, p.proto, p.port, spec.container_ip, p.port
                    ));
                    // Declared VIPs are IPv4; IPv6 LAN addresses fail
                    // closed above rather than emitting a partial table.
                }
                "loopback" => {}
                other => {
                    return Err(format!(
                        "entry {}: unknown port scope {other:?} (lan|internal|loopback)",
                        spec.app
                    ));
                }
            }
        }
    }
    out.push_str(&format!(
        "  }}\n  chain output {{\n    type nat hook output priority {priority}; policy accept;\n"
    ));
    for spec in specs {
        if spec.host_network {
            continue;
        }
        for p in &spec.ports {
            if p.scope == "internal" || p.scope == "loopback" {
                out.push_str(&format!(
                    "    ip daddr {} {} dport {} dnat to {}:{}\n",
                    spec.vip, p.proto, p.port, spec.container_ip, p.port
                ));
            }
        }
    }
    out.push_str("  }\n");
    // Forward filter for exactly the committed DNAT flows. DNAT above
    // rewrites the destination, but the packet still has to be forwarded
    // (bridge in, bridge out for hairpins; uplink in, bridge out for LAN
    // entry), and container runtimes drop forwarded traffic by default.
    // Without these accepts the rewritten packets never reach the
    // container. Matches use the post-DNAT destination (the container IP,
    // which is what the forward hook sees), scoped to declared ports, so
    // nothing outside the committed entry flows is affected. The chain
    // runs ahead of the runtime filter hook so its accepts precede any
    // default drop; its policy accepts (falls through) for the rest.
    // Hairpin source NAT for the same committed flows. DNAT rewrites only
    // the destination, so a container-to-VIP hairpin returns to the bridge
    // carrying the container's own source MAC; the bridge then relearns
    // that MAC on its local port and reflects the frame instead of
    // delivering it to the container veth (MAC flap). Masquerading
    // bridge-to-bridge hairpins to the bridge address keeps the source
    // MAC stable (the bridge's own) so delivery is exact, and conntrack
    // restores both translations on the reply path. Scoped to committed
    // container IPs and declared ports (iif == oif == bridge is exactly
    // the hairpin shape); external clients keep their source address.
    out.push_str(
        "  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n",
    );
    for spec in specs {
        if spec.host_network {
            continue;
        }
        for p in &spec.ports {
            if p.scope != "internal" && p.scope != "lan" {
                continue;
            }
            out.push_str(&format!(
                "    iifname \"{bridge_ifname}\" oifname \"{bridge_ifname}\" ip daddr {} {} dport {} masquerade\n",
                spec.container_ip, p.proto, p.port
            ));
        }
    }
    out.push_str("  }\n");
    out.push_str(
        "  chain forward {\n    type filter hook forward priority filter - 10; policy accept;\n",
    );
    for spec in specs {
        if spec.host_network {
            continue;
        }
        for p in &spec.ports {
            // Proto/scope were validated while rendering the nat chains
            // above; only scopes with a DNAT rule need a forward accept.
            if p.scope != "internal" && p.scope != "lan" {
                continue;
            }
            out.push_str(&format!(
                "    oifname \"{bridge_ifname}\" ip daddr {} {} dport {} ct state established,related,new accept\n",
                spec.container_ip, p.proto, p.port
            ));
            // Return path of the same committed flow (the container
            // service replying to its clients). Replies are never new
            // connections, so established/related only.
            out.push_str(&format!(
                "    iifname \"{bridge_ifname}\" ip saddr {} {} sport {} ct state established,related accept\n",
                spec.container_ip, p.proto, p.port
            ));
        }
    }
    out.push_str("  }\n}\n");
    Ok(out)
}

pub fn render_nft_with_ifname(
    specs: &[EntrySpec],
    lan_ips: &[String],
    bridge_ifname: &str,
) -> Result<String, String> {
    render_nft_table(specs, lan_ips, bridge_ifname, "dxp4800_entry", -100)
}
/// nft binary (env override only with DXP4800_ALLOW_ENV=1, like all host
/// tool hooks).
pub fn nft_bin() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_NFT_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "nft".to_string())
    } else {
        "nft".to_string()
    }
}

/// `ip` binary (env override only with DXP4800_ALLOW_ENV=1, like all host
/// tool hooks).
pub fn ip_bin() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1") {
        std::env::var("DXP4800_IP_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ip".to_string())
    } else {
        "ip".to_string()
    }
}

/// Claim each distinct entry VIP (/32) on the bridge interface so the host
/// answers ARP for DNAT-only addresses nothing else owns. Without the
/// claim, same-subnet container-to-VIP traffic dies at L2 before nft DNAT
/// ever sees it, even with the forward accepts rendered above.
/// Skips silently when the bridge device does not exist (fixture/no-op
/// converges run without a bridge); fails loud when the bridge exists but
/// a VIP cannot be claimed. `binary` is the `ip` tool to invoke (tests
/// inject a stub; production passes [`ip_bin`]).
pub fn ensure_entry_vips_with(
    binary: &str,
    bridge_ifname: &str,
    specs: &[EntrySpec],
) -> Result<(), String> {
    let mut vips: BTreeSet<&str> = BTreeSet::new();
    for spec in specs {
        if !spec.host_network {
            vips.insert(spec.vip.as_str());
        }
    }
    if vips.is_empty() {
        return Ok(());
    }
    let link = std::process::Command::new(binary)
        .args(["link", "show", bridge_ifname])
        .output()
        .map_err(|e| format!("entry: cannot run {binary} link show: {e}"))?;
    if !link.status.success() {
        // No live bridge: fixture converge or a generation with no
        // bridge-attached apps. Nothing to claim on.
        return Ok(());
    }
    for vip in vips {
        let show = std::process::Command::new(binary)
            .args(["-o", "addr", "show", "dev", bridge_ifname])
            .output()
            .map_err(|e| format!("entry: cannot run {binary} addr show: {e}"))?;
        let want = format!("{vip}/32");
        let present = show.status.success()
            && String::from_utf8_lossy(&show.stdout)
                .split_whitespace()
                .any(|tok| tok == want);
        if present {
            continue;
        }
        let add = std::process::Command::new(binary)
            .args(["addr", "add", &want, "dev", bridge_ifname])
            .output()
            .map_err(|e| format!("entry: cannot run {binary} addr add: {e}"))?;
        if !add.status.success() {
            let detail: String = String::from_utf8_lossy(&add.stderr)
                .trim()
                .chars()
                .take(200)
                .collect();
            return Err(format!(
                "entry: cannot claim VIP {want} on {bridge_ifname} ({binary} addr add failed): {detail}"
            ));
        }
    }
    Ok(())
}

pub fn ensure_entry_vips(bridge_ifname: &str, specs: &[EntrySpec]) -> Result<(), String> {
    ensure_entry_vips_with(&ip_bin(), bridge_ifname, specs)
}

/// Apply a generated nftables file. Fails loud on any nonzero exit.
pub fn apply_nft_file(path: &std::path::Path) -> Result<(), String> {
    let out = std::process::Command::new(nft_bin())
        .args(["-f", &path.to_string_lossy()])
        .output()
        .map_err(|e| format!("nft apply: cannot run {}: {e}", nft_bin()))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(300)
            .collect::<String>();
        Err(format!("nft apply failed for {}: {detail}", path.display()))
    }
}

/// Delete a named nft table; absent table is not an error (first boot).
pub fn delete_nft_table(table: &str) -> Result<(), String> {
    let out = std::process::Command::new(nft_bin())
        .args(["delete", "table", "inet", table])
        .output()
        .map_err(|e| format!("nft delete {table}: cannot run {}: {e}", nft_bin()))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if text.to_ascii_lowercase().contains("no such file")
        || text.to_ascii_lowercase().contains("not found")
        || text.to_ascii_lowercase().contains("no such table")
    {
        return Ok(());
    }
    Err(format!("nft delete {table} failed: {}", text.trim()))
}

/// Delete the generated table (used when rolling back to a generation with
/// no entry apps and when probe-before-DNAT fails on a first deployment).
pub fn clear_nft_table() -> Result<(), String> {
    delete_nft_table("dxp4800_entry")
}

/// Backwards-compatible wrapper for callers/tests of the old signature.
pub fn clear_named_table(table: &str) -> Result<(), String> {
    delete_nft_table(table)
}

/// Execute the probe-before-DNAT part of the switch: apply the new rules
/// only when the new generation passed its real entry probe; on failure
/// restore the previous generation's rules (or clear on a first deploy)
/// and return SelectorError so converge ends degraded without switching.
pub fn apply_entry_switch(
    new_file: &std::path::Path,
    old_file: Option<&std::path::Path>,
    probe_ok: bool,
    probe_error: &str,
) -> Result<(), String> {
    if !probe_ok {
        if let Some(old) = old_file {
            let _ = apply_nft_file(old);
        } else {
            let _ = clear_nft_table();
        }
        return Err(format!(
            "entry probe failed before DNAT switch ({probe_error}); old generation kept"
        ));
    }
    apply_nft_file(new_file)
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
