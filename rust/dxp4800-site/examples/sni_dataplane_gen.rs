//! NAS-62 data-plane end-to-end helper: render a REAL SNI generation
//! (the same pure functions converge calls) for the netns e2e test.
//!
//! The test drives the topology (bridge, netns, nft, HAProxy, backends);
//! this binary only produces the generation artifacts from explicit
//! fixture inputs: backend IPs, LAN addresses/nets and hostnames.
//! Contract resolution is covered by the converge suite; the render path
//! here is byte-identical to production (`gen_sni_with_store` logic).
//!
//! Usage: sni_dataplane_gen --out DIR --backend-ip IP --backend-mode
//! transparent|proxy --portal-ip IP --lan-name NAME --lan-ip IP
//! --lan-cidr CIDR --wan-name NAME [--wildcard-suffix SUFFIX]

use dxp4800_site::entry::sni;
use std::collections::BTreeMap;

fn arg_value(args: &[String], name: &str) -> Result<String, String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .ok_or_else(|| format!("missing required arg {name}"))
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let out = std::path::PathBuf::from(arg_value(&args, "--out")?);
    let backend_ip = arg_value(&args, "--backend-ip")?;
    let portal_ip = arg_value(&args, "--portal-ip")?;
    let backend_mode = arg_value(&args, "--backend-mode")?;
    if backend_mode != sni::SNI_CLIENT_TRANSPARENT && backend_mode != sni::SNI_CLIENT_PROXY {
        return Err(format!(
            "backend-mode must be {} or {}",
            sni::SNI_CLIENT_TRANSPARENT,
            sni::SNI_CLIENT_PROXY
        ));
    }
    let lan_name = arg_value(&args, "--lan-name")?;
    let lan_ip = arg_value(&args, "--lan-ip")?;
    let lan_cidr = arg_value(&args, "--lan-cidr")?;
    let wan_name = arg_value(&args, "--wan-name")?;
    let mut wan_hostnames = vec![wan_name];
    if let Some(pos) = args.iter().position(|a| a == "--wildcard-suffix") {
        let suffix = args.get(pos + 1).ok_or("--wildcard-suffix needs a value")?;
        wan_hostnames.push(format!("*.{suffix}"));
    }
    // One WAN transparent route (SNI passthrough) plus one LAN-only
    // proxy-protocol route (WAN->lan-only must deny).
    let routes = vec![
        sni::SniRoute {
            app: "gw".to_string(),
            hostnames: wan_hostnames,
            scope: "wan".to_string(),
            client_ip: backend_mode.clone(),
            container_ip: backend_ip,
            port: 443,
        },
        sni::SniRoute {
            app: "portal".to_string(),
            hostnames: vec![lan_name],
            scope: "lan".to_string(),
            client_ip: sni::SNI_CLIENT_PROXY.to_string(),
            container_ip: portal_ip,
            port: 443,
        },
    ];
    // Steer the proxy IP around the backends (same avoidance production
    // uses against app container IPs): the e2e netns holds these
    // addresses, so a colliding proxy would fail exactly like the field.
    let reserved: Vec<String> = routes.iter().map(|r| r.container_ip.clone()).collect();
    let (proxy_instance, proxy_ip) = sni::proxy_identity_avoiding(&routes, &reserved)?;
    let cfg = sni::render_haproxy_cfg(&routes, &[lan_cidr], &proxy_ip)?;
    let nft = sni::render_sni_nft(
        &routes,
        &[lan_ip],
        dxp4800_site::entry::BRIDGE_INTERFACE_NAME,
        &proxy_ip,
        sni::proxy_mark(&proxy_instance),
    )?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert(
        format!("haproxy/haproxy-{proxy_instance}.cfg"),
        cfg.into_bytes(),
    );
    files.insert("nftables/dxp4800-sni.nft".to_string(), nft.into_bytes());
    let table = sni::coexistence_table(&routes);
    let doc = dxp4800_core::json_sorted_string(&serde_json::json!({
        "proxy_instance": proxy_instance,
        "proxy_ip": proxy_ip,
        "proxy_vip": sni::SNI_PROXY_VIP,
        "table": table,
        "notices": ["sni reach: app gw serves 443 via the proxy from WAN+LAN (scope wan)"],
    }));
    files.insert("entry/sni-443.json".to_string(), doc.into_bytes());
    let has_transparent = routes
        .iter()
        .any(|r| r.client_ip == sni::SNI_CLIENT_TRANSPARENT);
    let mut transparent_ips: Vec<String> = routes
        .iter()
        .filter(|r| r.client_ip == sni::SNI_CLIENT_TRANSPARENT)
        .map(|r| r.container_ip.clone())
        .collect();
    transparent_ips.sort();
    transparent_ips.dedup();
    for (rel, bytes) in dxp4800_site::generate::render_proxy_quadlets(
        &proxy_instance,
        &proxy_ip,
        has_transparent,
        &transparent_ips,
    ) {
        files.insert(rel, bytes);
    }
    for (rel, bytes) in &files {
        let path = out.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        std::fs::write(&path, bytes)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        println!("wrote {}", path.display());
    }
    println!("proxy_instance={proxy_instance} proxy_ip={proxy_ip}");
    Ok(())
}
