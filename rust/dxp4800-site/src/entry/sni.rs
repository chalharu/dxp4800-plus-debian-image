//! NAS-62 L4 SNI passthrough convergence (pure generation).
//!
//! The contract shape lives on `entry.ports[]`: an optional `sni` map
//! `{hostnames_param, client_ip[, wildcard]}` plus a `scope` that admits
//! `wan`. Hostnames and reach values come from site params; `client_ip`
//! is contract self-declaration (the site cannot override it).
//!
//! This module aggregates the effective apps' SNI declarations and renders
//! the HAProxy config, host mark rules, ingress DNAT and the internal VIP
//! view. The proxy is a blue/green pod per generation (own instance IP,
//! own config file): generation switches flip the sni DNAT to the new
//! proxy and drain the old one, with no config reload and no shared
//! process state. All functions are pure (no host probing) so they stay
//! unit testable; the sidecar validates the live read-back at runtime.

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

/// HAProxy official image, digest-pinned (source of truth mirrored in
/// `tools/tool-images/dxp4800-sni-divert.app.yaml` `containers`).
pub const SNI_PROXY_IMAGE: &str = "docker.io/library/haproxy:3.2@sha256:8c2b495613c8d6181021046ed1d4601f1b0639706d83fbe3d90d77cac09ddd6a";

/// Divert sidecar image, digest-pinned (published 1.0.0-p1; the pin is
/// the registry-resolved manifest digest, verified against the
/// published config: entrypoint dxp4800-sni-divert, user 99, amd64).
/// Mirrored in `tools/tool-images/dxp4800-sni-divert.app.yaml`
/// `containers`; the declaration `image:` tag stays as the release
/// channel the publish flow asserts.
pub const SNI_DIVERT_IMAGE: &str = "ghcr.io/chalharu/dxp4800-sni-divert:1.0.0-p1@sha256:1bb1c0d4e9a715be7af35202f822ab3164f67b65b991eef73c7cc17c74a41163";

/// Host directory holding per-instance proxy configs + stats sockets
/// (`/run` is volatile; early-config replays them from the generation).
pub const SNI_RUN_DIR: &str = "/run/dxp4800/sni-proxy";

/// nft table owned by the proxy path (applied beside `dxp4800_entry`).
pub const SNI_TABLE: &str = "dxp4800_sni";

/// Return-path mark (and host routing-table id) for one proxy
/// generation, derived from the generation instance: distinct
/// generations steer independently, so an old generation drains through
/// its own pod while the new one already serves. The low 24 bits of the
/// instance keep the value well inside the u32 mark and table-id range;
/// the high nibble keeps it clear of the small well-known marks and
/// tables. Deterministic per instance: re-renders and re-applies of the
/// same generation converge on the same mark without allocation state.
pub fn proxy_mark(instance: &str) -> u32 {
    let low = u32::from_str_radix(&instance[..instance.len().min(8)], 16).unwrap_or(0);
    0x1000000 | (low & 0xFFFFFF)
}
// NOTE: an earlier revision also owned a pod-netns nft table
// (`dxp4800_sni_pod`) for a TPROXY divert. It is gone: TPROXY diverts
// to a listening socket while a backend reply belongs to the already
// open backend-leg socket (misdelivery), and the mark it matched on
// does not survive into the pod. The pod now delivers locally by
// source-scoped policy routing (`ip rule from`), which needs no nft
// table at all.

/// nft family of the proxy table. `ip`, not `inet`: every match and
/// action in the table is IPv4-only, and bare `dnat to <v4>` is rejected
/// in `inet` on the target kernels (it would need a `dnat ip`
/// disambiguator). The entry table stays `inet`; only the SNI table
/// (whose content is provably v4-only) uses `ip`.
pub const SNI_FAMILY: &str = "ip";

/// Slot IPs are dynamically allocated per generation: the proxy takes a
/// per-instance bridge IP (never the VIP, never fixed). Mark next-hop,
/// transparent destination sets and PROXY allowed sources render per
/// generation from the specs below, never from fixed addresses.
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

/// Per-generation proxy identity: an 8-hex instance derived from the
/// SNI table contents plus a bridge IP in the dynamic slot range (never
/// the VIP range). Distinct generations get distinct instances, so old
/// and new proxy pods coexist during blue/green drain.
pub fn proxy_identity(routes: &[SniRoute]) -> (String, String) {
    // No reservations: the unsalted candidate always wins, so this is
    // infallible and byte-identical to every prior rendering (marks and
    // drain paths that recompute the identity stay stable).
    proxy_identity_avoiding(routes, &[])
        .expect("empty reservation set cannot exhaust the proxy IP range")
}

/// Proxy identity that steers the bridge IP around reserved addresses
/// (alpha.16.18 field: the proxy shares fourth octet 43 with app `lego`,
/// and nothing checked proxy-against-app collisions, so a colliding
/// generation's `pod create --network ...:ip=X` failed with the address
/// in use, no pod-id file was ever written, and the members looped on
/// `reading pod ID file`). The instance stays salt-free (unit names,
/// config filenames and drain marks never move); only the IP re-rolls,
/// deterministically: attempt 0 is the historical address, later
/// attempts salt the derivation. Same inputs always yield the same
/// address, so re-renders and re-applies converge instead of flapping.
pub fn proxy_identity_avoiding(
    routes: &[SniRoute],
    reserved_ips: &[String],
) -> Result<(String, String), String> {
    let mut parts: Vec<String> = routes
        .iter()
        .map(|r| {
            format!(
                "{}|{}|{}|{}|{}",
                r.app,
                r.container_ip,
                r.hostnames.join(","),
                r.scope,
                r.client_ip
            )
        })
        .collect();
    parts.sort();
    let material = parts.join("\n");
    let hash = dxp4800_core::sha256_hex_bytes(material.as_bytes());
    let instance = hash[..8].to_string();
    for attempt in 0..64 {
        let image = if attempt == 0 {
            "dxp4800-sni-proxy".to_string()
        } else {
            format!("dxp4800-sni-proxy#{attempt}")
        };
        let ip = crate::entry::container_ip_for_instance(&image, 43, &instance);
        if !reserved_ips.iter().any(|r| r == &ip) {
            return Ok((instance, ip));
        }
    }
    Err(format!(
        "sni proxy IP range exhausted: no free 10.89.x.43 address outside {} reserved (refusing an undeployable proxy generation)",
        reserved_ips.len()
    ))
}

/// Pod + container quadlet stems for one proxy instance. Stems match
/// the rendered quadlet filenames exactly (`render_proxy_quadlets`:
/// `{pod}.pod`, `{pod}-haproxy.container`, `{pod}-divert.container`
/// where `pod = dxp4800-sni-proxy-{instance}`). Stems are NOT systemd
/// unit names: members become `{stem}.service`, but podman names the
/// unit generated from `<stem>.pod` as `<stem>-pod.service` (proven
/// against the real quadlet generator: `quadlet -dryrun` materializes
/// `dxp4800-sni-proxy-<inst>-pod.service`). Use `proxy_pod_service`
/// for the pod unit; any drift starts a unit with no definition
/// (alpha.16.16 Unit not found on members, alpha.16.17 on the pod).
pub fn proxy_units(instance: &str, has_transparent: bool) -> Vec<String> {
    let pod = format!("dxp4800-sni-proxy-{instance}");
    let mut out = vec![pod.clone(), format!("{pod}-haproxy")];
    if has_transparent {
        out.push(format!("{pod}-divert"));
    }
    out
}

/// Systemd unit name for the proxy pod itself: podman appends `-pod`
/// to the `.pod` file stem (`<stem>.pod` -> `<stem>-pod.service`),
/// unlike `.container` files which map to `<stem>.service`. Every
/// converge readback/start/stop of the pod must use this name;
/// `{stem}.service` never exists and reads as Unit not found.
pub fn proxy_pod_service(instance: &str) -> String {
    format!("dxp4800-sni-proxy-{instance}-pod.service")
}

/// Match an SNI hostname against the rendered table: exact names first,
/// then `*.suffix` wildcard suffixes (case-insensitive). This mirrors the
/// HAProxy ACLs below, so the unit tests prove routing intent without a
/// live proxy — including that bucket-style names never fall to the
/// default deny.
pub fn sni_route_for<'a>(routes: &'a [SniRoute], hostname: &str) -> Option<&'a SniRoute> {
    let lower = hostname.to_lowercase();
    if let Some(r) = routes.iter().find(|r| {
        r.hostnames
            .iter()
            .filter(|h| !h.starts_with("*."))
            .any(|h| h == &lower)
    }) {
        return Some(r);
    }
    routes.iter().find(|r| {
        r.hostnames
            .iter()
            .filter_map(|h| h.strip_prefix('*'))
            .any(|suffix| {
                // `*.example.test` matches `bucket.example.test` (suffix
                // `.example.test`) but never the bare `example.test`.
                lower.len() > suffix.len() && lower.ends_with(suffix)
            })
    })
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
/// - Exact hostnames match with `-m str -i`; `*.suffix` wildcards match
///   with `-m end -i .suffix` so bucket-style names route instead of
///   falling to the default deny. Each route carries its own exact ACL
///   plus (when wildcards exist) a suffix ACL, OR'd at `use_backend`;
///   `lan` routes additionally require the LAN-source ACL. The `from_lan`
///   ACL is defined exactly when it is referenced (non-empty LAN nets);
///   with an empty LAN every `lan` route is an explicit per-ACL reject,
///   so no generated config ever references an undefined ACL.
/// - The frontend binds `transparent` so TPROXY-diverted backend returns
///   (foreign destinations) are accepted by the same listener.
/// - Unknown SNI, missing SNI and WAN->lan-only fall through to an
///   explicit `tcp-request content reject` (default deny, no
///   `default_backend`).
/// - Backend `server` lines target the generation container IP directly;
///   health checks run against that IP (never the VIP). `send-proxy-v2`
///   is emitted only for `proxy` backends; transparent backends spoof
///   the client source (`usesrc clientip`) while health checks ride the
///   plain source (checks never use the spoofed address).
/// - The stats socket lives on the shared per-instance volume so the
///   host drain detector reads it directly (no exec into containers).
pub fn render_haproxy_cfg(
    routes: &[SniRoute],
    lan_nets: &[String],
    proxy_ip: &str,
) -> Result<String, String> {
    if routes.is_empty() {
        return Err(
            "sni proxy enabled with zero SNI targets (refusing an empty 443 table)".to_string(),
        );
    }
    let mut out = String::new();
    out.push_str("# Generated by site-converge (NAS-62 SNI proxy)\n");
    // The generation's proxy address stays in the header so the rendered
    // artifact records which pod IP the ingress DNAT targets.
    out.push_str(&format!("# proxy generation IP: {proxy_ip}\n"));
    out.push_str("global\n  log stdout format raw local0\n  stats socket /sock/admin.sock mode 660 level operator expose-fd listeners\n");
    // No `hard-stop-after`: outside the HAProxy versions this config is
    // proven against, and the switch drains explicitly via the stats
    // socket before stopping the old proxy. Session caps ride the
    // client/server timeouts below.
    out.push_str("defaults\n  log global\n  mode tcp\n  timeout connect 5s\n  timeout client 300s\n  timeout server 300s\n");
    out.push_str("frontend fe_443\n  bind *:443 transparent\n  tcp-request inspect-delay 5s\n  tcp-request content accept if { req_ssl_hello_type 1 }\n");
    // LAN source ACL (derived per generation from site interfaces). It
    // is defined exactly when lan-scoped routes reference it below;
    // with no LAN networks every lan route denies on its own SNI ACLs.
    let reference_from_lan = !lan_nets.is_empty();
    if reference_from_lan {
        out.push_str(&format!("  acl from_lan src {}\n", lan_nets.join(" ")));
    } else {
        out.push_str("  # no LAN networks declared: lan-scoped routes deny by explicit reject\n");
    }
    for (i, r) in routes.iter().enumerate() {
        // Exact names match literally (case-insensitive); wildcard
        // entries match as suffixes so `bucket.s3.x` routes while the
        // bare `s3.x` only matches its exact ACL.
        let mut exact: Vec<String> = Vec::new();
        let mut suffix: Vec<String> = Vec::new();
        for h in &r.hostnames {
            if let Some(s) = h.strip_prefix('*') {
                suffix.push(format!("-i {s}"));
            } else {
                exact.push(format!("-i {h}"));
            }
        }
        // One `use_backend` per ACL (first match wins): compound
        // `or`+`and` conditions would read ambiguously, so exact and
        // suffix ACLs route on their own lines.
        let mut acls: Vec<String> = Vec::new();
        if !exact.is_empty() {
            let acl = format!("sni_{i}");
            out.push_str(&format!(
                "  acl {acl} req_ssl_sni -m str {}\n",
                exact.join(" ")
            ));
            acls.push(acl);
        }
        if !suffix.is_empty() {
            let acl = format!("sni_{i}_wild");
            out.push_str(&format!(
                "  acl {acl} req_ssl_sni -m end {}\n",
                suffix.join(" ")
            ));
            acls.push(acl);
        }
        for acl in acls {
            if r.scope == "lan" {
                if reference_from_lan {
                    out.push_str(&format!("  use_backend be_{} if {acl} from_lan\n", r.app));
                } else {
                    // No LAN exists, so no source can satisfy lan-only:
                    // deny on the SNI match in the content phase (where
                    // the hello has been inspected) instead of referencing
                    // an ACL that could never be defined.
                    out.push_str(&format!("  tcp-request content reject if {{{acl}}}\n"));
                }
            } else {
                out.push_str(&format!("  use_backend be_{} if {acl}\n", r.app));
            }
        }
    }
    // Default deny: unknown SNI, missing SNI and WAN->lan-only (which
    // fails the `from_lan` conjunction above) land here. Content phase,
    // not connection phase: a connection-phase reject would fire before
    // any SNI was read and deny even valid routed connections. Routing
    // (`use_backend ... if`) terminates evaluation on match, so only
    // unmatched connections reach this line.
    out.push_str("  tcp-request content reject\n");
    for r in routes {
        out.push_str(&format!(
            "backend be_{}\n  mode tcp\n  option tcp-check\n  tcp-check connect\n",
            r.app
        ));
        let mode_suffix = if r.client_ip == SNI_CLIENT_PROXY {
            " send-proxy-v2".to_string()
        } else {
            // Transparent: data connections spoof the real client IP;
            // health checks ride the plain source (checks never use the
            // spoofed address, so no check-source override is needed).
            " source 0.0.0.0 usesrc clientip".to_string()
        };
        out.push_str(&format!(
            "  server {} {}:{} check inter 5s fall 2 rise 2{}\n",
            r.app, r.container_ip, r.port, mode_suffix
        ));
    }
    // Stats listener is local-only (no loopback bypass for traffic: the
    // socket serves drain checks, never client connections).
    out.push_str(
        "listen stats\n  bind 127.0.0.1:8404\n  mode http\n  stats enable\n  stats uri /stats\n",
    );
    Ok(out)
}

/// Render host-side nft rules for the proxy: ingress DNAT (LAN + VIP +
/// WAN) plus the transparent return mark.
///
/// `lan_ips` are the host LAN addresses (one DNAT per address); the
/// internal VIP gets the same prerouting DNAT so containers reach
/// backends through it. WAN ingress matches any non-bridge input to 443
/// (the WAN address is dynamic, so no fixed IP is rendered). `proxy_ip`
/// is the generation's proxy address (slot IPs stay dynamic: the caller
/// passes the generation's allocated address through). The proxy IP is
/// assigned to the pod itself, so the DNAT target always exists. `mark`
/// is this generation's return-path mark (see `proxy_mark`); it also
/// names the host routing table that steers this generation's marks.
///
/// No output chain: host-originated 443 would spoof a host-local source
/// whose replies the FIB `local` rule captures before any fwmark rule
/// (see the mark section below), so host-originated flows fail fast at
/// INPUT instead of hanging mid-handshake; containers use the
/// prerouting rules instead.
///
/// No bridge-to-bridge masquerade is rendered anywhere here: same-subnet
/// traffic needs no source NAT, and masquerading proxy->backend packets
/// would destroy the transparent client source (`usesrc`) before it
/// reaches the backend. WAN egress SNAT stays where it belongs (the
/// outbound path), never in this table.
///
/// Transparent return path: the proxy reaches transparent backends with
/// the client source (`usesrc`), so backend replies are addressed to a
/// foreign client and must re-enter the proxy pod — never be forwarded
/// out with a spoofed source. The mangle rule marks transparent backend
/// egress here with the generation's mark (see `proxy_mark`); host
/// policy routing (`fwmark <mark> -> table <mark>`, installed and read
/// back by converge ensure and boot replay beside this table) steers
/// marked packets to the generation proxy IP, where the pod delivers
/// them locally by source-scoped policy routing. The host mark is
/// consumed by the host FIB before forward: it never reaches the pod
/// (measured), so the pod keys on backend source addresses, never on
/// the mark. An nft `fwd` statement cannot do this job: it is rejected
/// outside the netdev family (`unsupported family` in both `inet` and
/// `ip` on the target kernels), so delivery steering lives in host
/// routing tables, not in this file.
///
/// Cross-generation drain: the mark identifies the PROXY generation
/// (not the backend), so two generations drain side by side — the live
/// table carries both generations' mark rules (merged at apply time)
/// while each generation's host route steers its own marks to its own
/// pod. The old marks vanish with the next plain apply after the old
/// pod stops.
pub fn render_sni_nft(
    routes: &[SniRoute],
    lan_ips: &[String],
    bridge_ifname: &str,
    proxy_ip: &str,
    mark: u32,
) -> Result<String, String> {
    if routes.is_empty() {
        return Err(
            "sni proxy enabled with zero SNI targets (refusing an empty 443 table)".to_string(),
        );
    }
    let mut transparent_ips: BTreeSet<&str> = BTreeSet::new();
    for r in routes
        .iter()
        .filter(|r| r.client_ip == SNI_CLIENT_TRANSPARENT)
    {
        transparent_ips.insert(r.container_ip.as_str());
    }
    let mut out = String::new();
    out.push_str("# Generated by site-converge (NAS-62 SNI proxy nft)\n");
    // Family and name come from the SNI_FAMILY/SNI_TABLE constants the
    // apply/readback paths use, so render and runtime cannot drift apart.
    out.push_str(&format!(
        "add table {SNI_FAMILY} {SNI_TABLE}\nflush table {SNI_FAMILY} {SNI_TABLE}\ntable {SNI_FAMILY} {SNI_TABLE} {{\n"
    ));
    out.push_str(
        "  chain prerouting {\n    type nat hook prerouting priority -100; policy accept;\n",
    );
    for ip in lan_ips {
        out.push_str(&format!(
            "    ip daddr {ip} tcp dport 443 dnat to {proxy_ip}:443\n"
        ));
    }
    // Internal VIP ingress: containers reach backends through the VIP,
    // so the VIP needs a prerouting DNAT exactly like the LAN addresses
    // (container ingress traverses prerouting, never the output hook).
    // Container sources are foreign to the host FIB, so their replies
    // steer normally.
    out.push_str(&format!(
        "    ip daddr {SNI_PROXY_VIP} tcp dport 443 dnat to {proxy_ip}:443\n"
    ));
    // WAN ingress: any packet arriving off-bridge to 443 reaches the proxy.
    out.push_str(&format!(
        "    iifname != \"{bridge_ifname}\" tcp dport 443 dnat to {proxy_ip}:443\n"
    ));
    out.push_str("  }\n");
    // Transparent return mark (mangle runs before dstnat): backend
    // egress addressed to the foreign client is marked with this
    // generation's mark for the host fwmark policy route (see the render
    // doc: `fwd` cannot steer this in `ip`/`inet`, so converge installs
    // `fwmark <mark> -> table <mark>` + a default via the proxy IP and
    // reads both back). Without the mark the replies would route out
    // with a spoofed source straight to the client.
    //
    // NO output chain is rendered on purpose: a host-originated flow
    // would make the proxy spoof a host-local source, and the backend
    // reply to a host-local address is captured by the FIB `local` rule
    // (priority 0) before any fwmark rule can steer it — an unfixable
    // blackhole without host FIB surgery. Host-originated 443 to LAN/VIP
    // fails fast (refused) instead of hanging; containers reach the same
    // targets through the prerouting rules above.
    if !transparent_ips.is_empty() {
        out.push_str(
            "  chain mangle_in {\n    type filter hook prerouting priority mangle; policy accept;\n",
        );
        for ip in &transparent_ips {
            // No iifname gate: a routed packet's ingress interface is the
            // bridge PORT (br-xxx), never the bridge device itself, so an
            // `iifname "<bridge>"` match would never fire. The
            // backend-IP + sport-443 match is the scoping (generation
            // container IPs are unique per generation).
            out.push_str(&format!(
                "    ip saddr {ip} tcp sport 443 meta mark set 0x{mark:x}\n"
            ));
        }
        out.push_str("  }\n");
    }
    // Forward accepts for the committed proxy flows (the entry table no
    // longer carries them: SNI ports are excluded there). Backend egress
    // (established replies) is accepted here too, for every SNI backend
    // IP: without it the runtime filter drops the replies the entry
    // table used to accept. Bridge-to-bridge traffic is never
    // masqueraded here: same-subnet packets keep their source, which the
    // transparent path requires (a masquerade would replace the real
    // client source with the bridge address before it reaches the
    // backend).
    let mut backends: BTreeSet<(&str, &str, u16)> = BTreeSet::new();
    for r in routes {
        backends.insert((r.container_ip.as_str(), "tcp", r.port));
    }
    // No iifname/oifname gates on these rules: routed packets carry
    // the bridge PORT as ingress/egress interface, never the bridge
    // device, so a `"<bridge>"` interface match would never fire. The
    // generation's slot IPs scope the rules instead (unique per
    // generation). The chain keeps `policy accept` regardless, so an
    // unmatched packet still flows; these rules name the committed
    // proxy flows explicitly.
    out.push_str(
        "  chain forward {\n    type filter hook forward priority filter - 10; policy accept;\n",
    );
    out.push_str(&format!(
        "    ip daddr {proxy_ip} tcp dport 443 ct state established,related,new accept\n"
    ));
    out.push_str(&format!(
        "    ip saddr {proxy_ip} tcp sport 443 ct state established,related accept\n"
    ));
    for (ip, proto, port) in &backends {
        out.push_str(&format!(
            "    ip saddr {ip} {proto} sport {port} ct state established,related accept\n"
        ));
    }
    out.push_str("  }\n}\n");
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
/// server row (drain check). Each proxy generation carries exactly its own
/// generation's servers, so the old proxy's rows count only old-generation
/// sessions — never mixed with the new generation's traffic.
pub fn haproxy_backend_server_sessions(csv: &str, backend: &str, server: &str) -> usize {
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
        if fields[sv].trim() != server {
            continue;
        }
        total += fields[scur].trim().parse::<usize>().unwrap_or(0);
    }
    total
}

/// Whole-backend variant (proxy-level accounting; the drain check uses
/// the server-scoped form above so old and new generations never mix).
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
            resolve_sni_hostnames("gateway", &sni, &m).unwrap(),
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
                app: "gateway".into(),
                hostnames: vec!["s3.example.test".into()],
                scope: "wan".into(),
                client_ip: SNI_CLIENT_TRANSPARENT.into(),
                container_ip: "10.89.1.42".into(),
                port: 443,
            },
        ];
        let cfg = render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
        assert!(
            cfg.contains("bind *:443 transparent"),
            "listener accepts TPROXY-diverted returns"
        );
        assert!(cfg.contains("inspect-delay 5s"), "needs inspect-delay");
        assert!(
            cfg.contains("tcp-request content reject"),
            "default deny (content phase, after SNI routing)"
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
        assert!(
            cfg.contains("usesrc clientip"),
            "transparent backend spoofs the client source"
        );
        assert!(
            !cfg.contains("check-source"),
            "no check-source override: checks ride the plain source"
        );
        assert!(
            cfg.contains("/sock/admin.sock"),
            "stats socket lives on the shared volume"
        );
    }

    #[test]
    fn empty_lan_never_references_an_undefined_acl() {
        // Fail-before shape: lan routes referenced `from_lan` while no
        // LAN nets meant no definition existed, so HAProxy refused the
        // whole config. Now generation and reference agree: with an empty
        // LAN the route denies on its own SNI match instead.
        let routes = vec![SniRoute {
            app: "vault".into(),
            hostnames: vec!["vault.example.test".into()],
            scope: "lan".into(),
            client_ip: SNI_CLIENT_PROXY.into(),
            container_ip: "10.89.1.21".into(),
            port: 443,
        }];
        let cfg = render_haproxy_cfg(&routes, &[], "10.89.9.43").unwrap();
        assert!(
            !cfg.contains("from_lan"),
            "empty LAN defines and references no from_lan: {cfg}"
        );
        assert!(
            cfg.contains("tcp-request content reject if {sni_0}"),
            "lan route denies on its own SNI match (content phase, after hello inspect): {cfg}"
        );
        assert!(
            cfg.contains("acl sni_0 req_ssl_sni -m str -i vault.example.test"),
            "the SNI match still exists: {cfg}"
        );
    }

    #[test]
    fn wildcard_suffix_routes_buckets_without_falling_to_deny() {
        let routes = vec![SniRoute {
            app: "gateway".into(),
            hostnames: vec!["s3.example.test".into(), "*.s3.example.test".into()],
            scope: "wan".into(),
            client_ip: SNI_CLIENT_TRANSPARENT.into(),
            container_ip: "10.89.1.42".into(),
            port: 443,
        }];
        let cfg = render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
        assert!(
            cfg.contains("req_ssl_sni -m end -i .s3.example.test"),
            "wildcard renders as a suffix match"
        );
        assert!(
            cfg.contains("req_ssl_sni -m str -i s3.example.test"),
            "bare name keeps its exact match"
        );
        // The simulation mirrors the ACLs: bucket names route, hostile
        // suffixes and the bare name (via its own ACL) behave, unknown
        // names fall to the default deny (no route).
        assert_eq!(
            sni_route_for(&routes, "bucket-7.s3.example.test").map(|r| r.app.as_str()),
            Some("gateway")
        );
        assert_eq!(
            sni_route_for(&routes, "deep.bucket.s3.example.test").map(|r| r.app.as_str()),
            Some("gateway")
        );
        assert_eq!(
            sni_route_for(&routes, "s3.example.test").map(|r| r.app.as_str()),
            Some("gateway")
        );
        assert_eq!(
            sni_route_for(&routes, "S3.Example.Test").map(|r| r.app.as_str()),
            Some("gateway")
        );
        assert!(sni_route_for(&routes, "s3.example.test.evil.com").is_none());
        assert!(sni_route_for(&routes, "notexample.test").is_none());
        assert!(sni_route_for(&routes, "").is_none());
    }

    #[test]
    fn transparent_return_rejoins_via_mangle_fwd_without_masquerade() {
        let routes = vec![
            SniRoute {
                app: "gateway".into(),
                hostnames: vec!["s3.example.test".into()],
                scope: "wan".into(),
                client_ip: SNI_CLIENT_TRANSPARENT.into(),
                container_ip: "10.89.1.42".into(),
                port: 443,
            },
            SniRoute {
                app: "vault".into(),
                hostnames: vec!["vault.example.test".into()],
                scope: "lan".into(),
                client_ip: SNI_CLIENT_PROXY.into(),
                container_ip: "10.89.1.21".into(),
                port: 443,
            },
        ];
        let (instance, _) = proxy_identity(&routes);
        let nft = render_sni_nft(
            &routes,
            &["172.17.16.12".into()],
            "dxp4800br0",
            "10.89.9.43",
            proxy_mark(&instance),
        )
        .unwrap();
        // The transparent backend's egress is marked and forwarded to the
        // generation proxy pod in the mangle chain (return path rejoins
        // the proxy instead of leaking with a spoofed source); the PROXY
        // backend carries no such rule (its replies route directly).
        //
        // The table is `ip`, not `inet`: every statement is IPv4-only and
        // the `fwd` return primitive is rejected in `inet` on the target
        // kernels (real nft failure: `unsupported family`), as is bare
        // `dnat to <v4>` there. This assertion pins the fix.
        assert!(
            nft.contains("table ip dxp4800_sni"),
            "sni table renders in the ip family: {nft}"
        );
        assert!(
            !nft.contains("table inet"),
            "no inet table remains in the sni artifact: {nft}"
        );
        assert!(
            nft.contains("chain mangle_in"),
            "transparent return divert lives in a mangle chain"
        );
        let mark = proxy_mark(&instance);
        assert!(
            nft.contains(&format!(
                "ip saddr 10.89.1.42 tcp sport 443 meta mark set 0x{mark:x}"
            )),
            "backend egress carries the generation mark for the host fwmark policy route"
        );
        assert!(
            !nft.contains("fwd to"),
            "no nft fwd: unsupported outside netdev; delivery is policy routing: {nft}"
        );
        // Routed packets carry the bridge PORT as interface, never the
        // bridge device: a positive `"<bridge>"` interface match would be
        // dead text (the WAN rule's `!=` form is the only interface
        // match, and it is correct: WAN NICs are never bridge ports).
        assert!(
            !nft.contains("iifname \"dxp4800br0\""),
            "no dead positive iifname bridge match: {nft}"
        );
        assert!(
            !nft.contains("oifname \"dxp4800br0\""),
            "no dead positive oifname bridge match: {nft}"
        );
        for line in nft.lines().filter(|l| l.contains("mark set 0x")) {
            assert!(
                !line.contains("10.89.1.21"),
                "proxy-protocol backend needs no divert mark: {line}"
            );
        }
        // Same-subnet traffic keeps its source: no bridge-to-bridge
        // masquerade anywhere (it would destroy the transparent client
        // source before it reaches the backend).
        assert!(
            !nft.contains("masquerade"),
            "no masquerade in the sni table: {nft}"
        );
        assert!(!nft.contains("placeholder"), "no placeholder chains remain");
        // DNAT targets the generation proxy IP everywhere.
        assert!(nft.contains("dnat to 10.89.9.43:443"));
        // Internal VIP ingress rides prerouting (containers traverse
        // prerouting, never the output hook), so container sources stay
        // foreign to the host FIB and steer normally.
        assert!(
            nft.contains(&format!(
                "ip daddr {SNI_PROXY_VIP} tcp dport 443 dnat to 10.89.9.43:443"
            )),
            "VIP ingress DNATs in prerouting: {nft}"
        );
        // No output chain: host-originated flows would spoof a host-local
        // source whose replies the FIB local rule captures before any
        // fwmark rule (blackhole); they fail fast instead.
        assert!(
            !nft.contains("chain output"),
            "no host-output DNAT blackhole: {nft}"
        );
    }

    #[test]
    fn proxy_only_table_carries_no_mangle_chain() {
        let routes = vec![SniRoute {
            app: "vault".into(),
            hostnames: vec!["vault.example.test".into()],
            scope: "lan".into(),
            client_ip: SNI_CLIENT_PROXY.into(),
            container_ip: "10.89.1.21".into(),
            port: 443,
        }];
        let (instance, _) = proxy_identity(&routes);
        let nft = render_sni_nft(
            &routes,
            &["172.17.16.12".into()],
            "dxp4800br0",
            "10.89.9.43",
            proxy_mark(&instance),
        )
        .unwrap();
        assert!(
            !nft.contains("mangle_in") && !nft.contains("mark set"),
            "proxy-only tables need no return divert: {nft}"
        );
    }

    #[test]
    fn proxy_identity_is_stable_per_table_and_distinct_per_change() {
        let mk = |ip: &str| SniRoute {
            app: "gateway".into(),
            hostnames: vec!["s3.example.test".into()],
            scope: "wan".into(),
            client_ip: SNI_CLIENT_TRANSPARENT.into(),
            container_ip: ip.into(),
            port: 443,
        };
        let (inst_a, ip_a) = proxy_identity(&[mk("10.89.1.42")]);
        let (inst_a2, ip_a2) = proxy_identity(&[mk("10.89.1.42")]);
        assert_eq!((inst_a.clone(), ip_a.clone()), (inst_a2, ip_a2));
        assert_eq!(inst_a.len(), 8);
        assert!(ip_a.starts_with("10.89.") && ip_a.ends_with(".43"));
        assert!(!ip_a.starts_with("10.89.0."), "never the VIP range");
        let (inst_b, _) = proxy_identity(&[mk("10.89.1.43")]);
        assert_ne!(inst_a, inst_b, "backend IP change rotates the proxy");
    }

    // Alpha.16.18 field: a proxy IP colliding with an app container IP
    // made `pod create --network ...:ip=X` fail (address in use), so no
    // pod-id file was ever written and the members looped on
    // `reading pod ID file`. Avoidance re-rolls deterministically past
    // reservations, keeping the instance (names, marks) fixed.
    #[test]
    fn proxy_identity_avoiding_steers_past_reserved_app_ip() {
        let mk = |ip: &str| SniRoute {
            app: "gateway".into(),
            hostnames: vec!["s3.example.test".into()],
            scope: "wan".into(),
            client_ip: SNI_CLIENT_TRANSPARENT.into(),
            container_ip: ip.into(),
            port: 443,
        };
        let routes = vec![mk("10.89.1.42")];
        let (instance, plain_ip) = proxy_identity(&routes);
        // No reservations: avoiding agrees with the historical address.
        let (inst2, ip2) =
            proxy_identity_avoiding(&routes, &[]).expect("empty reservations never fail");
        assert_eq!((instance.clone(), plain_ip.clone()), (inst2, ip2));
        // Reserving the historical address re-rolls deterministically:
        // same inputs, same steered address, instance unchanged.
        let (inst3, ip3) = proxy_identity_avoiding(&routes, std::slice::from_ref(&plain_ip))
            .expect("one reservation must still leave room");
        assert_eq!(inst3, instance, "names and marks never move");
        assert_ne!(ip3, plain_ip, "colliding address is steered past");
        let (inst4, ip4) = proxy_identity_avoiding(&routes, std::slice::from_ref(&plain_ip))
            .expect("re-render must converge, not flap");
        assert_eq!((inst3.clone(), ip3.clone()), (inst4, ip4));
        assert!(ip3.ends_with(".43"), "still the proxy octet family");
        // Reserving BOTH the plain and the steered address moves further,
        // never back onto a reserved address.
        let (inst5, ip5) = proxy_identity_avoiding(&routes, &[plain_ip, ip3.clone()])
            .expect("two reservations must still leave room");
        assert_eq!(inst5, instance);
        assert_ne!(ip5, ip3);
    }

    #[test]
    fn proxy_mark_is_deterministic_per_instance_and_generation_sized() {
        // Same instance: same mark, no allocation state. Distinct
        // instances: distinct marks (up to the documented 2^-24 pair
        // collision of the low 24 bits).
        let m1 = proxy_mark("0f237b5b");
        assert_eq!(m1, proxy_mark("0f237b5b"));
        assert_ne!(m1, proxy_mark("ef2733fb"));
        for m in [m1, proxy_mark("ef2733fb"), proxy_mark("00000000")] {
            assert!(
                (0x1000000..=0x1FFFFFF).contains(&m),
                "mark stays in the generation lane: 0x{m:x}"
            );
        }
        // Short/garbage instances degrade to the lane base, never panic.
        assert_eq!(proxy_mark(""), 0x1000000);
        assert_eq!(proxy_mark("zzzzzzzz"), 0x1000000);
    }

    #[test]
    fn drain_counts_old_server_only() {
        let csv = "pxname,svname,scur\nbe_gateway,FRONTEND,5\nbe_gateway,gateway,3\nbe_gateway,BACKEND,0\nbe_vault,vault,9\n";
        assert_eq!(
            haproxy_backend_server_sessions(csv, "be_gateway", "gateway"),
            3
        );
        assert_eq!(
            haproxy_backend_server_sessions(csv, "be_gateway", "other"),
            0
        );
        assert_eq!(haproxy_backend_server_sessions(csv, "be_vault", "vault"), 9);
        assert_eq!(
            haproxy_backend_server_sessions(csv, "be_missing", "gateway"),
            0
        );
        assert_eq!(haproxy_backend_sessions(csv, "be_gateway"), 3);
    }
}
