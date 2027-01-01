//! Alpha.16 blue/green entry planning (nftables DNAT + internal VIP).
//! Switch semantics are a pure state machine so probe-before-switch and
//! rollback are testable (Appendix G G4).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod drain;
pub mod sni;
pub(crate) use drain::{ctdb_active_node_count, default_drain_detect};
pub use drain::{
    ctdb_lock_steps, ctdb_status_healthy, ctdb_status_lists_peer, ctdb_status_solo_healthy,
    ctdb_steps, ctdb_unhealthy_peer_ips, drain_overrun_steps, drain_steps, resolve_drain_policy,
    single_writer_steps,
};

/// Deterministic bridge interface name written into the generated Podman
/// network unit (`Options=com.docker.network.bridge.name=...`). The runtime
/// rule renderer still validates the live interface name read back from the
/// network rather than trusting a bare network name.
pub const BRIDGE_INTERFACE_NAME: &str = "dxp4800br0";

/// Single shared Podman bridge network definition (NAS-38 A案). Every
/// generation path (fresh render and preserve) must emit exactly these
/// bytes: the string literal lives here once, never duplicated.
///
/// `DisableDNS=true` is the point: the image ships no aardvark-dns
/// backend (netavark Recommends are off), so a dns_enabled bridge
/// leaves containers with a resolv.conf pointing at the dead gateway
/// address. With DNS disabled, quadlet `DNS=` lines (rendered from the
/// site-declared `system.network.interfaces.*.dns`) land directly in
/// the container resolv.conf.
pub const BRIDGE_NETWORK_UNIT: &str = "[Network]\nDriver=bridge\nSubnet=10.89.0.0/16\nGateway=10.89.0.1\nDisableDNS=true\nNetworkName=dxp4800-net\nOptions=com.docker.network.bridge.name=dxp4800br0\n";

/// Shared bridge network unit bytes for generation and preserve paths.
pub fn bridge_network_unit_bytes() -> Vec<u8> {
    BRIDGE_NETWORK_UNIT.as_bytes().to_vec()
}

/// Container DNS servers derived from the site declaration
/// (`system.network.interfaces.*.dns`), in deterministic interface-name
/// order with duplicates removed.
///
/// All interfaces contribute — including `dhcp: true` ones with a dns
/// declaration (host-side network files keep ignoring dns under dhcp;
/// that behavior is unchanged). Values are re-validated as plain IP
/// literals here so a quadlet `DNS=` line can never carry an injection.
///
/// A3: an invalid value fails loud (never a silent partial drop — the
/// old code skipped bad values, so a declaration with one bad server
/// silently rendered without it while the operator believed it was
/// effective). NAS-44 residue: a non-array `dns` shape fails loud here
/// too (it used to skip silently). Schema validation is the first defense
/// (the run fails there before any render); this is the second defense
/// for every direct render/lifecycle caller that bypasses the schema gate.
pub fn container_dns_servers(data: &Value) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let Some(ifaces) = data
        .pointer("/system/network/interfaces")
        .and_then(Value::as_object)
    else {
        return Ok(out);
    };
    let mut names: Vec<&String> = ifaces.keys().collect();
    names.sort();
    let mut bad: Vec<String> = Vec::new();
    for name in names {
        let Some(cfg) = ifaces.get(name) else {
            continue;
        };
        let Some(dns_val) = cfg.get("dns") else {
            continue;
        };
        // NAS-44 residue: a non-array `dns` (string, number, map, ...) must
        // fail loud, never skip silently. The schema gate already rejects
        // this shape (`must be a list`); this is the documented second
        // defense for direct callers that bypass the schema gate — a
        // site-declared server set that vanishes without a word is a
        // declared-vs-effective DNS divergence must stay visible.
        let Some(list) = dns_val.as_array() else {
            return Err(format!(
                "system.network.interfaces.{name}.dns: must be a list (refusing silent DNS drop: declaration and effective DNS must match)"
            ));
        };
        for server in list {
            let Some(s) = server.as_str() else {
                bad.push(format!("{name}: non-string dns entry"));
                continue;
            };
            if parse_container_ip(s).is_none() {
                bad.push(format!("{name}: {s:?}"));
                continue;
            }
            if !out.iter().any(|x| x == s) {
                out.push(s.to_string());
            }
        }
    }
    if !bad.is_empty() {
        return Err(format!(
            "system.network.interfaces dns: bad IP value(s) {} (refusing silent DNS drop: declaration and effective DNS must match)",
            bad.join(", ")
        ));
    }
    Ok(out)
}

/// True when the resolved contract attaches the app to the shared bridge.
pub fn contract_is_bridge(contract: &Value) -> bool {
    contract.pointer("/network/default").and_then(Value::as_str) == Some("bridge")
}

/// Plain IP literal check for container DNS values. This mirrors the
/// schema rule (no zones, no leading-zero IPv4 octets) locally so this
/// module does not depend on `schema` — `schema` already calls into
/// `entry`, and the reverse edge would be a circular dependency.
fn parse_container_ip(s: &str) -> Option<std::net::IpAddr> {
    if s.is_empty() || s.contains('%') {
        return None;
    }
    if s.contains('.') && !s.contains(':') {
        for part in s.split('.') {
            if part.len() > 1 && part.starts_with('0') && part.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
    }
    s.parse::<std::net::IpAddr>().ok()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortSpec {
    pub proto: String,
    pub port: u16,
    pub scope: String,
    /// NAS-62 SNI passthrough: optional per-port SNI routing. Hostnames
    /// resolve from site params (`hostnames_param`); `client_ip` is
    /// contract self-declaration and the site cannot override it.
    #[serde(default)]
    pub sni: Option<sni::SniSpec>,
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
    instance_id_with_dns(app, contract, &[])
}

/// Instance id with the site-declared container DNS folded in for bridge
/// apps (NAS-38 A案): changing only `system.network.interfaces.*.dns`
/// must change the unit/container/IP so the new generation does not
/// collide with the running old one. Host/none/pasta apps ignore DNS —
/// their instance is unchanged by a DNS declaration edit.
///
/// `dns` is materialized in derivation order (interface-name order,
/// declaration order within): a DNS reorder changes `resolv.conf`
/// precedence, so it rotates the instance too. Callers pass
/// `container_dns_servers` output, which is already IP-validated and
/// duplicate-free — no re-normalization here.
pub fn instance_id_with_dns(app: &Value, contract: &Value, dns: &[String]) -> String {
    let blob = if contract_is_bridge(contract) {
        dxp4800_core::json_sorted_string(&serde_json::json!({
            "app": app,
            "contract": contract,
            "dns": dns,
        }))
    } else {
        dxp4800_core::json_sorted_string(&serde_json::json!({
            "app": app,
            "contract": contract,
        }))
    };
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

/// Entry specs plus per-app entry errors (loud, never silent).
///
/// A contract that cannot be resolved for an ENABLED app is a loud per-app
/// error here, not a silent skip: the render happens before the phase-2
/// pull with `--pull=never` resolution, so an image that is not pulled yet
/// (new digest with a deferred/failed pre-pull, or a locally missing image
/// the pre-pull skipped) used to vanish from `entry/plan.json` with no
/// error at all (`Err(_) => continue`). Once the old generation's plan
/// also lacks the spec, no later preserve can restore it and every ctdb
/// newcomer for that app is refused forever. The error names the cause so
/// the operator can tell "not pulled yet" from "contract corrupt".
/// Contracts without an `entry` section (plugins, jobs) still skip
/// quietly: they have no entry by design, and the lifecycle settles
/// non-ctdb plans without a spec quietly and correctly.
pub fn resolve_entry_specs_report(
    data: &Value,
    store: &crate::app_contract::ContractStore,
) -> (Vec<EntrySpec>, Vec<String>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut errored: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut with_entry: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let Some(apps) = data.get("apps").and_then(Value::as_array) else {
        return (out, errors);
    };
    // Site-declared container DNS (NAS-38 A案): bridge app instance ids
    // fold this in so a DNS-only declaration change still rotates the
    // unit/container/IP instead of colliding with the running old one.
    // A3: invalid DNS withholds every spec loudly (a partial instance
    // set would skew the switch the same silent way a partial DNS did).
    let site_dns = match container_dns_servers(data) {
        Ok(dns) => dns,
        Err(e) => return (Vec::new(), vec![e]),
    };
    for app in apps {
        if app.get("enabled") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(name) = app.get("name").and_then(Value::as_str) else {
            continue;
        };
        let image = app.get("image").and_then(Value::as_str).unwrap_or("");
        let decl = match store.resolve_diag(name, image) {
            Ok(c) => c.decl,
            Err(e) => {
                let detail = match e.kind {
                    crate::app_contract::ContractErrorKind::ImageUnavailable => format!(
                        "image {image} not pulled locally (pre-pull deferred or failed); entry DNAT withheld until the image pulls"
                    ),
                    _ => e.message.clone(),
                };
                errors.push(format!("app {name}: entry spec withheld: {detail}"));
                errored.insert(name.to_string());
                continue;
            }
        };
        let Some(entry) = decl.get("entry").and_then(Value::as_object) else {
            continue;
        };
        with_entry.insert(name.to_string());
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
            errors.push(format!(
                "app {name}: entry spec withheld: entry.vip missing/invalid in contract"
            ));
            errored.insert(name.to_string());
            continue;
        }
        let octet = entry.get("ip_octet").and_then(Value::as_u64).unwrap_or(0) as u8;
        if octet == 0 {
            errors.push(format!(
                "app {name}: entry spec withheld: entry.ip_octet missing/invalid in contract"
            ));
            errored.insert(name.to_string());
            continue;
        }
        let ports = entry
            .get("ports")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(|p| {
                        let sni = p
                            .get("sni")
                            .and_then(|s| serde_json::from_value::<sni::SniSpec>(s.clone()).ok());
                        Some(PortSpec {
                            proto: p.get("proto")?.as_str()?.to_string(),
                            port: p.get("port")?.as_u64()? as u16,
                            scope: p.get("scope")?.as_str()?.to_string(),
                            sni,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let probe = entry
            .get("probe")
            .and_then(|p| serde_json::from_value::<ProbeSpec>(p.clone()).ok());
        let drain = match resolve_drain_policy(name, &decl, app.get("drain")) {
            Ok(d) => Some(d),
            Err(e) => {
                errors.push(format!("app {name}: entry spec withheld: {e}"));
                errored.insert(name.to_string());
                continue;
            }
        };
        // Bridge apps need site-declared DNS to render a working
        // resolv.conf under DisableDNS; without it the spec is withheld
        // loudly (a gateway-pointing container is never rendered quietly).
        if contract_is_bridge(&decl) && site_dns.is_empty() {
            errors.push(format!(
                "app {name}: entry spec withheld: bridge app with no site DNS declaration (system.network.interfaces.*.dns is required for bridge containers)"
            ));
            errored.insert(name.to_string());
            continue;
        }
        let inst = instance_id_with_dns(app, &decl, &site_dns);
        let host_network = decl.pointer("/network/default").and_then(Value::as_str) == Some("host");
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
    // Generation IP collisions withhold the later app's spec loudly: two
    // apps must never share one container address (the bridge routes
    // traffic to a single endpoint). Only the colliding app is degraded;
    // the first app's entry is unaffected.
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut deduped: Vec<EntrySpec> = Vec::new();
    for spec in out {
        if let Some(prev) = seen.get(&spec.container_ip) {
            errors.push(format!(
                "app {}: entry spec withheld: container IP collision {} with app {prev} (refusing ambiguous DNAT)",
                spec.app, spec.container_ip
            ));
            errored.insert(spec.app.clone());
            continue;
        }
        seen.insert(spec.container_ip.clone(), spec.app.clone());
        deduped.push(spec);
    }
    out = deduped;
    // Final sweep: every enabled app whose contract carries an `entry`
    // section must leave this function either with a spec or with a loud
    // per-app error. A silent drop here is what closed apps permanently.
    for name in with_entry {
        if !out.iter().any(|s| s.app == name) && !errored.contains(&name) {
            errors.push(format!(
                "app {name}: entry spec withheld: no spec rendered and no cause recorded (internal error; refusing silent drop)"
            ));
        }
    }
    (out, errors)
}

/// Fail-closed wrapper: any per-app entry error fails the whole call.
/// Render paths that tolerate per-app failure use
/// [`resolve_entry_specs_report`] and degrade per app instead.
pub fn resolve_entry_specs(
    data: &Value,
    store: &crate::app_contract::ContractStore,
) -> Result<Vec<EntrySpec>, String> {
    let (specs, errors) = resolve_entry_specs_report(data, store);
    if errors.is_empty() {
        Ok(specs)
    } else {
        Err(errors.join("; "))
    }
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
    // NAS-62: `wan` joins `lan` as a directly-DNATed reach scope.
    // SNI-routed 443 ports are excluded here: the proxy owns 443, and
    // the commit path applies the sni table beside the entry table.
    let direct = |p: &PortSpec| p.sni.is_none() && (p.scope == "lan" || p.scope == "wan");
    let has_lan = specs
        .iter()
        .filter(|s| !s.host_network)
        .any(|s| s.ports.iter().any(&direct));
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
        .any(|s| s.ports.iter().any(|p| direct(p) && !p.scope.is_empty()));
    if any_dnat
        && !lan6.is_empty()
        && let Some(spec) = specs.iter().find(|s| {
            !s.host_network
                && s.ports
                    .iter()
                    .any(|p| direct(p) && (p.scope == "lan" || p.scope == "wan"))
        })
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
            // NAS-62: SNI ports ride the sni table (applied beside
            // this one); the proxy owns 443, never a direct DNAT.
            if p.sni.is_some() {
                continue;
            }
            match p.scope.as_str() {
                "lan" | "wan" => {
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
                        "entry {}: unknown port scope {other:?} (lan|wan|internal|loopback)",
                        spec.app
                    ));
                }
            }
        }
    }
    // Host-originated entry (alpha.16.11 field fix): packets the NAS host
    // itself sends to its own LAN address never traverse the prerouting
    // hook — prerouting only sees packets arriving from the wire — so
    // without an output-chain DNAT the host's own entry probe (and any
    // operator read-back against the LAN address) hits nothing listening
    // on the host and refuses, even with the production table committed.
    // Mirror the prerouting LAN DNAT here so the host reaches the
    // committed container through the same DNAT the entry probe asserts.
    out.push_str(&format!(
        "  }}\n  chain output {{\n    type nat hook output priority {priority}; policy accept;\n"
    ));
    for spec in specs {
        if spec.host_network {
            continue;
        }
        for p in &spec.ports {
            if p.sni.is_some() {
                continue;
            }
            if p.scope == "lan" || p.scope == "wan" {
                for ip in &lan4 {
                    out.push_str(&format!(
                        "    ip daddr {ip} {} dport {} dnat to {}:{}\n",
                        p.proto, p.port, spec.container_ip, p.port
                    ));
                }
            } else if p.scope == "internal" || p.scope == "loopback" {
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
            if p.sni.is_some() {
                continue;
            }
            if p.scope != "internal" && p.scope != "lan" && p.scope != "wan" {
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
            // SNI ports ride the sni table (its own forward rules apply).
            if p.sni.is_some() {
                continue;
            }
            if p.scope != "internal" && p.scope != "lan" && p.scope != "wan" {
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

/// Delete a named nft table in the given family; absent table is not an
/// error (first boot).
pub fn delete_nft_table(family: &str, table: &str) -> Result<(), String> {
    let out = std::process::Command::new(nft_bin())
        .args(["delete", "table", family, table])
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
    delete_nft_table("inet", "dxp4800_entry")
}

/// Family-aware wrapper for named tables (the entry table is `inet`,
/// the SNI table is `crate::entry::sni::SNI_FAMILY`).
pub fn clear_named_table(family: &str, table: &str) -> Result<(), String> {
    delete_nft_table(family, table)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc_with_dns(ifaces: Value) -> Value {
        json!({
            "system": {"network": {"interfaces": ifaces}},
        })
    }

    #[test]
    fn container_dns_derives_in_order_with_dedup() {
        // Normal path is unchanged: interface-name order, declaration
        // order within, duplicates removed, dhcp interfaces included.
        let doc = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24", "dns": ["172.17.10.41", "2001:db8::1"]},
            "wlan0": {"dhcp": true, "dns": ["1.1.1.1", "172.17.10.41"]}
        }));
        assert_eq!(
            container_dns_servers(&doc).expect("valid DNS must derive"),
            vec!["172.17.10.41", "2001:db8::1", "1.1.1.1"]
        );
        // No interfaces: empty set (bridge gate demands DNS separately).
        assert_eq!(
            container_dns_servers(&json!({})).expect("absent interfaces must derive"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn container_dns_partial_invalid_fails_loud() {
        // A3 negative: one bad server among good ones must fail loud
        // (never a silent partial drop of the bad value).
        let doc = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24", "dns": ["172.17.10.41", "not-an-ip"]},
            "wlan0": {"dhcp": true, "dns": ["1.1.1.1"]}
        }));
        let err =
            container_dns_servers(&doc).expect_err("partial invalid DNS must fail loud, not skip");
        assert!(
            err.contains("eth0") && err.contains("not-an-ip"),
            "error must name the interface and value: {err}"
        );
        // All invalid is equally loud (not an empty set).
        let all_bad = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24", "dns": ["bogus"]}
        }));
        assert!(
            container_dns_servers(&all_bad).is_err(),
            "all-invalid DNS must fail loud, not derive empty"
        );
        // Non-string entries and leading-zero octets fail too (schema
        // parity: Python ipaddress rejects both).
        let non_string = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24", "dns": [7]}
        }));
        assert!(container_dns_servers(&non_string).is_err());
        let leading_zero = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24", "dns": ["010.0.0.1"]}
        }));
        assert!(container_dns_servers(&leading_zero).is_err());
    }

    #[test]
    fn container_dns_non_array_fails_loud() {
        // NAS-44 residue: a non-array `dns` shape must fail loud, never
        // skip silently (the old `and_then(Value::as_array)` + `continue`
        // dropped the whole declaration without a word). The schema gate
        // already rejects this shape; this cell pins the second defense.
        for bad in [
            json!("1.1.1.1"),
            json!(7),
            json!({"primary": "1.1.1.1"}),
            json!(null),
            json!(true),
        ] {
            let doc = doc_with_dns(json!({
                "eth0": {"address": "203.0.113.12/24", "dns": bad}
            }));
            let err =
                container_dns_servers(&doc).expect_err("non-array dns must fail loud, not skip");
            assert!(
                err.contains("eth0") && err.contains("must be a list"),
                "error must name the interface and the shape: {err}"
            );
        }
        // Absent `dns` still derives (empty set): only a PRESENT non-array
        // is loud. The bridge render path still demands a non-empty set.
        let absent = doc_with_dns(json!({
            "eth0": {"address": "203.0.113.12/24"}
        }));
        assert_eq!(
            container_dns_servers(&absent).expect("absent dns must derive"),
            Vec::<String>::new()
        );
    }
}
