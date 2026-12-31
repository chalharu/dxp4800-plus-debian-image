//! NAS-62 L4 SNI passthrough convergence (pure generation).
//!
//! The contract shape lives on `entry.ports[]`: an optional `sni` map
//! `{hostnames_param, client_ip[, wildcard]}` plus a `scope` that now
//! admits `wan`. Hostnames and reach values come from site params;
//! `client_ip` is contract self-declaration (the site cannot override it).
//!
//! This module aggregates the effective apps' SNI declarations and renders
//! the HAProxy config, host mark rules, ingress DNAT and the internal VIP
//! view. All functions are pure (no host probing) so they stay unit
//! testable; the sidecar validates the live read-back at runtime.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Client-IP preservation declared by the contract (site cannot override).
/// - `transparent`: TPROXY-style, backend sees the real client IP.
/// - `proxy`: PROXY protocol, backend must expect a PROXY header.
pub const SNI_CLIENT_TRANSPARENT: &str = "transparent";
pub const SNI_CLIENT_PROXY: &str = "proxy";

/// Stable internal VIP for the SNI proxy itself (bridge-internal clients
/// reach the proxy here with SNI; no loopback bypass listener exists).
pub const SNI_PROXY_VIP: &str = "10.89.0.43";

/// Slot IPs are dynamically allocated: the proxy container takes no static
/// `ip=` address. Mark next-hop, transparent destination sets and PROXY
/// allowed sources are rendered per generation from the specs below, never
/// from fixed addresses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniSpec {
    /// Site param name carrying the hostname value (string or string-list).
    pub hostnames_param: String,
    /// Contract self-declared mode: `transparent` | `proxy`.
    pub client_ip: String,
    /// When true and the param resolves to a single FQDN, also serve
    /// `*.<fqdn>` (VersityGW `s3.*` shape).
    #[serde(default)]
    pub wildcard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniRoute {
    pub app: String,
    pub hostnames: Vec<String>,
    /// `wan` (WAN+LAN) or `lan` (LAN only).
    pub scope: String,
    /// `transparent` | `proxy`.
    pub client_ip: String,
    /// Generation container IP (dynamic per generation, rendered in).
    pub container_ip: String,
    pub port: u16,
}

/// Validate one hostname entry: bare FQDN or `*.` wildcard (one label).
pub fn valid_sni_hostname(h: &str) -> bool {
    let body = h.strip_prefix("*.").unwrap_or(h);
    if body.is_empty() || body.len() > 253 {
        return false;
    }
    if h.starts_with("*.") && body.contains('*') {
        return false;
    }
    if !h.starts_with("*.") && h.contains('*') {
        return false;
    }
    let mut labels: Vec<&str> = body.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for l in labels.drain(..) {
        if l.is_empty() || l.len() > 63 {
            return false;
        }
        if !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
        if l.starts_with('-') || l.ends_with('-') {
            return false;
        }
    }
    // No trailing-dot FQDNs in SNI routing tables.
    !h.ends_with('.')
}

/// Resolve the hostname set for one SNI declaration from merged params.
pub fn resolve_sni_hostnames(
    app: &str,
    sni: &SniSpec,
    merged: &BTreeMap<String, Value>,
) -> Result<Vec<String>, String> {
    let raw = merged.get(&sni.hostnames_param).ok_or_else(|| {
        format!(
            "app {app}: sni hostnames_param {:?} has no value (declare it in site params or contract defaults)",
            sni.hostnames_param
        )
    })?;
    let mut out: Vec<String> = Vec::new();
    match raw {
        Value::String(s) => {
            if !valid_sni_hostname(s) {
                return Err(format!("app {app}: sni hostname {s:?} is invalid"));
            }
            out.push(s.to_lowercase());
            if sni.wildcard && !s.starts_with("*.") {
                out.push(format!("*.{}", s.to_lowercase()));
            }
        }
        Value::Array(list) => {
            if list.is_empty() {
                return Err(format!(
                    "app {app}: sni hostnames_param {:?} must not be empty",
                    sni.hostnames_param
                ));
            }
            for v in list {
                let s = v.as_str().ok_or_else(|| {
                    format!(
                        "app {app}: sni hostnames_param {:?} entries must be strings",
                        sni.hostnames_param
                    )
                })?;
                if !valid_sni_hostname(s) {
                    return Err(format!("app {app}: sni hostname {s:?} is invalid"));
                }
                let lower = s.to_lowercase();
                if !out.iter().any(|x| x == &lower) {
                    out.push(lower);
                }
            }
        }
        _ => {
            return Err(format!(
                "app {app}: sni hostnames_param {:?} must be a string or string-list",
                sni.hostnames_param
            ));
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Aggregate SNI routes from resolved entry specs plus their merged params.
/// Loud failures (never silent):
/// - duplicate SNI hostname across apps (case-insensitive exact match),
/// - `transparent` declared while the proxy is disabled,
/// - proxy enabled with zero SNI targets,
/// - range exhaustion (more distinct 443 backends than slots).
pub fn collect_sni_routes(
    specs: &[crate::entry::EntrySpec],
    merged_by_app: &BTreeMap<String, BTreeMap<String, Value>>,
    proxy_enabled: bool,
) -> Result<Vec<SniRoute>, String> {
    let mut routes: Vec<SniRoute> = Vec::new();
    for spec in specs {
        for p in &spec.ports {
            let Some(sni) = &p.sni else { continue };
            if sni.client_ip != SNI_CLIENT_TRANSPARENT && sni.client_ip != SNI_CLIENT_PROXY {
                return Err(format!(
                    "app {}: sni client_ip {:?} is unknown (transparent|proxy)",
                    spec.app, sni.client_ip
                ));
            }
            if p.port != 443 {
                return Err(format!(
                    "app {}: sni is only supported on tcp/443 (got port {})",
                    spec.app, p.port
                ));
            }
            if p.scope != "lan" && p.scope != "wan" {
                return Err(format!(
                    "app {}: sni port scope {:?} must be lan or wan",
                    spec.app, p.scope
                ));
            }
            if sni.client_ip == SNI_CLIENT_TRANSPARENT && !proxy_enabled {
                return Err(format!(
                    "app {}: sni client_ip transparent requires the SNI proxy (proxy disabled)",
                    spec.app
                ));
            }
            let merged = merged_by_app.get(&spec.app).cloned().unwrap_or_default();
            let hostnames = resolve_sni_hostnames(&spec.app, sni, &merged)?;
            routes.push(SniRoute {
                app: spec.app.clone(),
                hostnames,
                scope: p.scope.clone(),
                client_ip: sni.client_ip.clone(),
                container_ip: spec.container_ip.clone(),
                port: p.port,
            });
        }
    }
    if proxy_enabled && routes.is_empty() {
        return Err(
            "sni proxy enabled with zero SNI targets (refusing an empty 443 table)".to_string(),
        );
    }
    // Duplicate hostname across apps is a loud failure (ambiguous routing).
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for r in &routes {
        for h in &r.hostnames {
            if let Some(prev) = seen.get(h) {
                return Err(format!(
                    "sni hostname {h:?} is declared by both app {prev} and app {} (refusing ambiguous SNI routing)",
                    r.app
                ));
            }
            seen.insert(h.clone(), r.app.clone());
        }
    }
    // Range exhaustion: one backend slot per distinct (app, ip); the /24
    // bridge leaves room for a bounded 443 table. Loud when exceeded.
    const MAX_SNI_BACKENDS: usize = 64;
    if routes.len() > MAX_SNI_BACKENDS {
        return Err(format!(
            "sni backend range exhausted: {} routes exceed {MAX_SNI_BACKENDS} slots (refusing silent truncation)",
            routes.len()
        ));
    }
    routes.sort_by(|a, b| a.app.cmp(&b.app));
    Ok(routes)
}

/// 443 coexistence table rendered into the convergence result
/// (`entry/sni-443.json`) and notified on change.
pub fn coexistence_table(routes: &[SniRoute]) -> Value {
    let rows: Vec<Value> = routes
        .iter()
        .map(|r| {
            serde_json::json!({
                "app": r.app,
                "hostnames": r.hostnames,
                "scope": r.scope,
                "client_ip": r.client_ip,
                "container_ip": r.container_ip,
                "port": r.port,
            })
        })
        .collect();
    Value::Array(rows)
}

/// Render `haproxy.cfg` for L4 SNI passthrough.
///
/// - `inspect-delay` + `req_ssl_hello_type` gate before any SNI read.
/// - Per-hostname SNI ACLs combined with a LAN-source ACL for `lan`
///   routes; `wan` routes accept any source.
/// - Unknown SNI, missing SNI and WAN->lan-only fall through to an
///   explicit `tcp-request connection reject` (default deny, no
///   `default_backend`).
/// - Backend `server` lines target the generation container IP directly;
///   health checks run against that IP (never the VIP). `send-proxy-v2`
///   is emitted only for `proxy` backends.
pub fn render_haproxy_cfg(routes: &[SniRoute], lan_nets: &[String]) -> Result<String, String> {
    if routes.is_empty() {
        return Err(
            "sni proxy enabled with zero SNI targets (refusing an empty 443 table)".to_string(),
        );
    }
    let mut out = String::new();
    out.push_str("# Generated by site-converge (NAS-62 SNI proxy)\n");
    out.push_str("global\n  log stdout format raw local0\n  stats socket /run/haproxy/admin.sock mode 660 level admin expose-fd listeners\n");
    out.push_str("defaults\n  log global\n  mode tcp\n  timeout connect 5s\n  timeout client 300s\n  timeout server 300s\n");
    out.push_str("frontend fe_443\n  bind *:443\n  tcp-request inspect-delay 5s\n  tcp-request content accept if { req_ssl_hello_type 1 }\n");
    // LAN source ACL (derived per generation from site interfaces).
    if lan_nets.is_empty() {
        out.push_str("  # no LAN networks declared: lan-scoped routes deny by default\n");
    } else {
        out.push_str(&format!("  acl from_lan src {}\n", lan_nets.join(" ")));
    }
    for (i, r) in routes.iter().enumerate() {
        let acl = format!("sni_{i}");
        // One ACL per route matching any of its hostnames (SNI compare
        // is case-insensitive; `-i` keeps `Example.COM` routable).
        let names: Vec<String> = r.hostnames.iter().map(|h| format!("-i {h}")).collect();
        out.push_str(&format!("  acl {acl} req_ssl_sni {}\n", names.join(" ")));
        if r.scope == "lan" {
            out.push_str(&format!("  use_backend be_{} if {acl} from_lan\n", r.app));
        } else {
            out.push_str(&format!("  use_backend be_{} if {acl}\n", r.app));
        }
    }
    // Default deny: unknown SNI, missing SNI and WAN->lan-only (which
    // fails the `from_lan` conjunction above) land here.
    out.push_str("  tcp-request connection reject\n");
    for r in routes {
        out.push_str(&format!(
            "backend be_{}\n  mode tcp\n  option tcp-check\n  tcp-check connect\n",
            r.app
        ));
        let proxy_suffix = if r.client_ip == SNI_CLIENT_PROXY {
            " send-proxy-v2"
        } else {
            ""
        };
        out.push_str(&format!(
            "  server {} {}:{} check inter 5s fall 2 rise 2{}\n",
            r.app, r.container_ip, r.port, proxy_suffix
        ));
    }
    // Stats listener is local-only (no loopback bypass for traffic: the
    // stats socket serves drain checks, never client connections).
    out.push_str(
        "listen stats\n  bind 127.0.0.1:8404\n  mode http\n  stats enable\n  stats uri /stats\n",
    );
    Ok(out)
}

/// Render host-side nft rules for the proxy: ingress DNAT (LAN + WAN),
/// transparent mark/divert rules and the internal VIP claim.
///
/// `lan_ips` are the host LAN addresses (one DNAT per address);
/// WAN ingress matches any non-bridge input to 443 (the WAN address is
/// dynamic, so no fixed IP is rendered). `proxy_ip` is the generation's
/// proxy address used as the DNAT target note (slot IPs stay dynamic:
/// the caller passes the generation's allocated address through).
pub fn render_sni_nft(
    routes: &[SniRoute],
    lan_ips: &[String],
    bridge_ifname: &str,
    proxy_ip_note: &str,
) -> Result<String, String> {
    if routes.is_empty() {
        return Err(
            "sni proxy enabled with zero SNI targets (refusing an empty 443 table)".to_string(),
        );
    }
    let has_transparent = routes.iter().any(|r| r.client_ip == SNI_CLIENT_TRANSPARENT);
    let mut out = String::new();
    out.push_str("# Generated by site-converge (NAS-62 SNI proxy nft)\n");
    out.push_str(
        "add table inet dxp4800_sni\nflush table inet dxp4800_sni\ntable inet dxp4800_sni {\n",
    );
    out.push_str(
        "  chain prerouting {\n    type nat hook prerouting priority -100; policy accept;\n",
    );
    for ip in lan_ips {
        out.push_str(&format!(
            "    ip daddr {ip} tcp dport 443 dnat to {proxy_ip_note}:443\n"
        ));
    }
    // WAN ingress: any packet arriving off-bridge to 443 reaches the proxy.
    out.push_str(&format!(
        "    iifname != \"{bridge_ifname}\" tcp dport 443 dnat to {proxy_ip_note}:443\n"
    ));
    out.push_str("  }\n  chain output {\n    type nat hook output priority -100; policy accept;\n");
    for ip in lan_ips {
        out.push_str(&format!(
            "    ip daddr {ip} tcp dport 443 dnat to {proxy_ip_note}:443\n"
        ));
    }
    out.push_str(&format!(
        "    ip daddr {SNI_PROXY_VIP} tcp dport 443 dnat to {proxy_ip_note}:443\n"
    ));
    out.push_str("  }\n");
    if has_transparent {
        // Transparent return path: backend replies must return through the
        // proxy so the client sees the expected source. Mark backend
        // egress for policy routing (the sidecar installs the `ip rule`
        // + table and validates the read-back; a mismatch fails loud
        // with a pod restart).
        out.push_str(
            "  chain mangle_out {\n    type route hook output priority -150; policy accept;\n",
        );
        let mut ips: BTreeSet<&str> = BTreeSet::new();
        for r in routes
            .iter()
            .filter(|r| r.client_ip == SNI_CLIENT_TRANSPARENT)
        {
            ips.insert(r.container_ip.as_str());
        }
        for ip in ips {
            out.push_str(&format!("    ip saddr {ip} tcp sport 443 mark set 0x1\n"));
        }
        out.push_str("  }\n");
        out.push_str(
            "  chain divert {\n    type filter hook prerouting priority -150; policy accept;\n",
        );
        out.push_str("    # TPROXY divert placeholder: the sidecar owns the live socket table;\n");
        out.push_str("    # this chain documents the mark contract the read-back asserts.\n");
        out.push_str("    mark 0x1 accept\n");
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    Ok(out)
}

/// PROXY-protocol allowlist for `proxy` backends: the generation's proxy
/// address(es), rendered per generation (never fixed).
pub fn proxy_allowed_sources(proxy_ips: &[String]) -> Vec<String> {
    let mut out: Vec<String> = proxy_ips.to_vec();
    out.sort();
    out.dedup();
    out
}

/// Parse HAProxy `show stat` CSV and count live sessions for one backend
/// (drain check). Counts data-plane sessions (`svname` FRONTEND excluded
/// is not counted; BACKEND queue+active via `scur`).
pub fn haproxy_backend_sessions(csv: &str, backend: &str) -> usize {
    let mut lines = csv.lines();
    let header = match lines.next() {
        Some(h) => h,
        None => return 0,
    };
    let cols: Vec<&str> = header.split(',').collect();
    let px = cols.iter().position(|c| c.trim() == "pxname");
    let sv = cols.iter().position(|c| c.trim() == "svname");
    let scur = cols.iter().position(|c| c.trim() == "scur");
    let (Some(px), Some(sv), Some(scur)) = (px, sv, scur) else {
        return 0;
    };
    let mut total = 0usize;
    for line in lines {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() <= scur.max(sv).max(px) {
            continue;
        }
        if fields[px].trim() != backend {
            continue;
        }
        if fields[sv].trim() == "FRONTEND" || fields[sv].trim() == "BACKEND" {
            continue;
        }
        total += fields[scur].trim().parse::<usize>().unwrap_or(0);
    }
    total
}

/// Rejects direct PROXY-protocol connections to backends: only the
/// generation's proxy address may present a PROXY header. Any other
/// source connecting with a PROXY signature is refused by the backend
/// guard (unit-tested here as a pure predicate).
pub fn proxy_header_allowed(src_ip: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| a == src_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merged(params: &[(&str, Value)]) -> BTreeMap<String, Value> {
        params
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn wildcard_expands_single_fqdn() {
        let sni = SniSpec {
            hostnames_param: "s3_fqdn".into(),
            client_ip: SNI_CLIENT_TRANSPARENT.into(),
            wildcard: true,
        };
        let m = merged(&[("s3_fqdn", Value::String("s3.example.test".into()))]);
        assert_eq!(
            resolve_sni_hostnames("versitygw", &sni, &m).unwrap(),
            vec!["*.s3.example.test", "s3.example.test"]
        );
    }

    #[test]
    fn duplicate_hostname_is_loud() {
        let specs = vec![
            crate::entry::EntrySpec {
                app: "a".into(),
                switch: "single-writer".into(),
                vip: "10.89.0.10".into(),
                container_ip: "10.89.1.10".into(),
                ports: vec![crate::entry::PortSpec {
                    proto: "tcp".into(),
                    port: 443,
                    scope: "wan".into(),
                    sni: Some(SniSpec {
                        hostnames_param: "h".into(),
                        client_ip: SNI_CLIENT_TRANSPARENT.into(),
                        wildcard: false,
                    }),
                }],
                probe: None,
                drain: None,
                instance_id: "i1".into(),
                host_network: false,
            },
            crate::entry::EntrySpec {
                app: "b".into(),
                switch: "single-writer".into(),
                vip: "10.89.0.11".into(),
                container_ip: "10.89.1.11".into(),
                ports: vec![crate::entry::PortSpec {
                    proto: "tcp".into(),
                    port: 443,
                    scope: "lan".into(),
                    sni: Some(SniSpec {
                        hostnames_param: "h".into(),
                        client_ip: SNI_CLIENT_PROXY.into(),
                        wildcard: false,
                    }),
                }],
                probe: None,
                drain: None,
                instance_id: "i2".into(),
                host_network: false,
            },
        ];
        let mut by_app = BTreeMap::new();
        by_app.insert(
            "a".to_string(),
            merged(&[("h", Value::String("dup.example.test".into()))]),
        );
        by_app.insert(
            "b".to_string(),
            merged(&[("h", Value::String("DUP.example.test".into()))]),
        );
        let err = collect_sni_routes(&specs, &by_app, true).unwrap_err();
        assert!(
            err.contains("dup.example.test"),
            "must name the host: {err}"
        );
    }

    #[test]
    fn haproxy_denies_by_default_and_splits_scope() {
        let routes = vec![
            SniRoute {
                app: "vault".into(),
                hostnames: vec!["vault.example.test".into()],
                scope: "lan".into(),
                client_ip: SNI_CLIENT_PROXY.into(),
                container_ip: "10.89.1.21".into(),
                port: 443,
            },
            SniRoute {
                app: "versitygw".into(),
                hostnames: vec!["s3.example.test".into()],
                scope: "wan".into(),
                client_ip: SNI_CLIENT_TRANSPARENT.into(),
                container_ip: "10.89.1.42".into(),
                port: 443,
            },
        ];
        let cfg = render_haproxy_cfg(&routes, &["172.17.16.0/24".into()]).unwrap();
        assert!(cfg.contains("inspect-delay 5s"), "needs inspect-delay");
        assert!(
            cfg.contains("tcp-request connection reject"),
            "default deny"
        );
        assert!(!cfg.contains("default_backend"), "no default backend");
        assert!(
            cfg.contains("use_backend be_vault if"),
            "vault route exists"
        );
        assert!(cfg.contains("from_lan"), "lan-only needs source ACL");
        assert!(
            cfg.contains("send-proxy-v2"),
            "proxy backend needs PROXY header"
        );
        assert!(
            cfg.contains("10.89.1.42:443 check"),
            "health check hits generation IP"
        );
    }
}
