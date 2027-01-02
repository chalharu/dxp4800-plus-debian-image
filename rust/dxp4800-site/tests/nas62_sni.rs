//! NAS-62 SNI reverse proxy acceptance (fail-before/pass-after).
//!
//! Each cell names the acceptance bullet it proves. Pure generation and
//! contract validation only (no host nft/proxy); the sidecar owns the live
//! read-back at runtime.

use dxp4800_site::entry::sni;
use dxp4800_site::entry::{EntrySpec, PortSpec};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn spec(app: &str, ip: &str, scope: &str, param: &str, client: &str, wildcard: bool) -> EntrySpec {
    EntrySpec {
        app: app.into(),
        switch: "single-writer".into(),
        vip: "10.89.0.10".into(),
        container_ip: ip.into(),
        ports: vec![PortSpec {
            proto: "tcp".into(),
            port: 443,
            scope: scope.into(),
            sni: Some(sni::SniSpec {
                hostnames_param: param.into(),
                client_ip: client.into(),
                wildcard,
            }),
        }],
        probe: None,
        drain: None,
        instance_id: format!("inst-{app}"),
        host_network: false,
    }
}

fn merged(host: &str) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    m.insert("h".to_string(), Value::String(host.into()));
    m
}

// WAN source to a LAN-only hostname is denied: the lan route requires
// `from_lan` and the fallthrough rejects.
#[test]
fn wan_to_lan_only_hostname_is_denied() {
    let routes = vec![sni::SniRoute {
        app: "vault".into(),
        hostnames: vec!["vault.example.test".into()],
        scope: "lan".into(),
        client_ip: sni::SNI_CLIENT_PROXY.into(),
        container_ip: "10.89.1.21".into(),
        port: 443,
    }];
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    assert!(cfg.contains("use_backend be_vault if") && cfg.contains("from_lan"));
    assert!(cfg.contains("tcp-request content reject"));
}

// Unknown SNI and missing SNI hit the default deny (no default_backend).
#[test]
fn unknown_and_missing_sni_default_deny() {
    let routes = vec![sni::SniRoute {
        app: "versitygw".into(),
        hostnames: vec!["s3.example.test".into()],
        scope: "wan".into(),
        client_ip: sni::SNI_CLIENT_TRANSPARENT.into(),
        container_ip: "10.89.1.42".into(),
        port: 443,
    }];
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    assert!(
        !cfg.contains("default_backend"),
        "unknown SNI must not route anywhere"
    );
    assert!(
        cfg.contains("tcp-request content reject"),
        "missing SNI must be rejected"
    );
    assert!(
        cfg.contains("inspect-delay 5s"),
        "SNI needs inspect-delay before the read"
    );
}

// Duplicate SNI hostname across apps fails loud (ambiguous routing).
#[test]
fn sni_duplicate_hostname_is_loud() {
    let specs = vec![
        spec(
            "a",
            "10.89.1.10",
            "wan",
            "h",
            sni::SNI_CLIENT_TRANSPARENT,
            false,
        ),
        spec("b", "10.89.1.11", "lan", "h", sni::SNI_CLIENT_PROXY, false),
    ];
    let mut by_app = BTreeMap::new();
    by_app.insert("a".to_string(), merged("dup.example.test"));
    by_app.insert("b".to_string(), merged("DUP.example.test"));
    let err = sni::collect_sni_routes(&specs, &by_app, true).unwrap_err();
    assert!(
        err.contains("dup.example.test"),
        "must name the clash: {err}"
    );
}

// PROXY backends only accept the header from the generation proxy address.
#[test]
fn proxy_backend_direct_connection_refused() {
    assert!(sni::proxy_header_allowed(
        "10.89.0.43",
        &["10.89.0.43".into()]
    ));
    assert!(!sni::proxy_header_allowed(
        "203.0.113.9",
        &["10.89.0.43".into()]
    ));
    // Config side: only `proxy` backends carry send-proxy-v2.
    let routes = vec![
        sni::SniRoute {
            app: "gw".into(),
            hostnames: vec!["s3.example.test".into()],
            scope: "wan".into(),
            client_ip: sni::SNI_CLIENT_TRANSPARENT.into(),
            container_ip: "10.89.1.42".into(),
            port: 443,
        },
        sni::SniRoute {
            app: "vault".into(),
            hostnames: vec!["vault.example.test".into()],
            scope: "lan".into(),
            client_ip: sni::SNI_CLIENT_PROXY.into(),
            container_ip: "10.89.1.21".into(),
            port: 443,
        },
    ];
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    let gw_line = cfg
        .lines()
        .find(|l| l.contains("be_gw"))
        .expect("gw backend");
    let _ = gw_line;
    assert_eq!(
        cfg.matches("send-proxy-v2").count(),
        1,
        "only the proxy backend sends PROXY"
    );
}

// Transparent backend server lines carry the real generation IP (read-back
// target), and health checks run against that IP, never the VIP.
#[test]
fn transparent_backend_real_ip_readback() {
    let routes = vec![sni::SniRoute {
        app: "versitygw".into(),
        hostnames: vec!["s3.example.test".into(), "*.s3.example.test".into()],
        scope: "wan".into(),
        client_ip: sni::SNI_CLIENT_TRANSPARENT.into(),
        container_ip: "10.89.7.42".into(),
        port: 443,
    }];
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    assert!(
        cfg.contains("10.89.7.42:443 check"),
        "server line must carry the generation IP"
    );
    assert!(
        !cfg.contains("10.89.0.42:443 check"),
        "health check must not target the stable VIP"
    );
}

// Drain counts proxy/backend generation sessions via HAProxy stats.
#[test]
fn proxy_backend_generation_drain_counts() {
    let csv = "pxname,svname,scur,qcur\nbe_gw,FRONTEND,0,0\nbe_gw,server1,3,0\nbe_gw,BACKEND,0,1\nbe_other,server1,9,0\n";
    assert_eq!(sni::haproxy_backend_sessions(csv, "be_gw"), 3);
    assert_eq!(sni::haproxy_backend_sessions(csv, "be_other"), 9);
    assert_eq!(sni::haproxy_backend_sessions(csv, "be_missing"), 0);
}

// Range exhaustion fails loud instead of truncating the table silently.
#[test]
fn range_exhaustion_is_loud() {
    let mut specs = Vec::new();
    let mut by_app = BTreeMap::new();
    for i in 0..70 {
        let app = format!("app{i:03}");
        specs.push(spec(
            &app,
            &format!("10.89.1.{}", 10 + (i % 200)),
            "wan",
            "h",
            sni::SNI_CLIENT_PROXY,
            false,
        ));
        by_app.insert(app.clone(), {
            let mut m = BTreeMap::new();
            m.insert(
                "h".to_string(),
                Value::String(format!("{app}.example.test")),
            );
            m
        });
    }
    let err = sni::collect_sni_routes(&specs, &by_app, true).unwrap_err();
    assert!(
        err.contains("exhausted") || err.contains("64"),
        "must name exhaustion: {err}"
    );
}

// Transparent declared while the proxy is disabled fails loud; proxy
// enabled with zero targets fails loud too.
#[test]
fn transparent_without_proxy_and_empty_proxy_are_loud() {
    let specs = vec![spec(
        "a",
        "10.89.1.10",
        "wan",
        "h",
        sni::SNI_CLIENT_TRANSPARENT,
        false,
    )];
    let mut by_app = BTreeMap::new();
    by_app.insert("a".to_string(), merged("a.example.test"));
    let err = sni::collect_sni_routes(&specs, &by_app, false).unwrap_err();
    assert!(
        err.contains("proxy disabled"),
        "transparent needs the proxy: {err}"
    );
    let err = sni::render_haproxy_cfg(&[], &[], "10.89.9.43").unwrap_err();
    assert!(err.contains("zero"), "empty proxy table must fail: {err}");
}

// No loopback bypass listener exists; internal traffic uses VIP/container IP.
#[test]
fn no_loopback_bypass_listener() {
    let routes = vec![sni::SniRoute {
        app: "vault".into(),
        hostnames: vec!["vault.example.test".into()],
        scope: "lan".into(),
        client_ip: sni::SNI_CLIENT_PROXY.into(),
        container_ip: "10.89.1.21".into(),
        port: 443,
    }];
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    assert!(
        !cfg.contains("bind 127.0.0.1:443"),
        "no loopback 443 bypass"
    );
    assert!(
        cfg.contains("bind *:443 transparent"),
        "single ingress binds 443 transparent (accepts TPROXY-diverted returns)"
    );
    let (instance, _) = sni::proxy_identity(&routes);
    let nft = sni::render_sni_nft(
        &routes,
        &["172.17.16.12".into()],
        "dxp4800br0",
        sni::SNI_PROXY_VIP,
        sni::proxy_mark(&instance),
    )
    .unwrap();
    assert!(
        nft.contains(sni::SNI_PROXY_VIP),
        "internal clients reach the proxy VIP"
    );
}

// VersityGW keeps its 443 reachability through SNI (wan, transparent,
// bare + wildcard from the site s3_fqdn param).
#[test]
fn versitygw_443_rides_sni_with_wildcard() {
    let store = dxp4800_site::app_contract::ContractStore::local(std::path::PathBuf::from(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/tool-images"),
    ));
    let contract = store
        .resolve_diag("versitygw", "")
        .expect("versitygw contract resolves");
    let ports = contract
        .decl
        .pointer("/entry/ports")
        .and_then(Value::as_array)
        .unwrap();
    let p = ports
        .iter()
        .find(|p| p.get("port").and_then(Value::as_u64) == Some(443))
        .unwrap();
    assert_eq!(p.get("scope").and_then(Value::as_str), Some("wan"));
    let sni_map = p.get("sni").expect("443 carries sni");
    assert_eq!(
        sni_map.get("client_ip").and_then(Value::as_str),
        Some("transparent")
    );
    let s = sni::SniSpec {
        hostnames_param: "s3_fqdn".into(),
        client_ip: "transparent".into(),
        wildcard: true,
    };
    let mut m = BTreeMap::new();
    m.insert("s3_fqdn".to_string(), json!("s3.chalharu.top"));
    let hosts = sni::resolve_sni_hostnames("versitygw", &s, &m).unwrap();
    assert_eq!(hosts, vec!["*.s3.chalharu.top", "s3.chalharu.top"]);
}

// Proxy pod quadlets: per-instance pod + HAProxy always, divert sidecar
// only with a transparent backend. The proxy IP is per-generation (slot
// IPs stay dynamic, never the VIP); the config and stats socket mount
// from per-instance host paths.
#[test]
fn proxy_pod_sidecar_is_conditional_and_dynamic() {
    let with = dxp4800_site::generate::render_proxy_quadlets(
        "abcd1234",
        "10.89.9.43",
        true,
        &["10.89.1.42".to_string(), "10.89.1.43".to_string()],
    );
    let names: Vec<&str> = with.iter().map(|(r, _)| r.as_str()).collect();
    assert!(names.contains(&"quadlets/dxp4800-sni-proxy-abcd1234.pod"));
    assert!(names.contains(&"quadlets/dxp4800-sni-proxy-abcd1234-haproxy.container"));
    assert!(names.contains(&"quadlets/dxp4800-sni-proxy-abcd1234-divert.container"));
    let blob: String = with
        .iter()
        .map(|(_, b)| String::from_utf8_lossy(b))
        .collect();
    assert!(
        blob.contains("[Pod]\nNetwork=dxp4800-net.network:ip=10.89.9.43"),
        "proxy IP is assigned on the pod (member-level network would not take effect)"
    );
    let haproxy = with
        .iter()
        .find(|(r, _)| r.ends_with("-haproxy.container"))
        .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
        .unwrap();
    assert!(
        !haproxy.contains("Network="),
        "members inherit the pod netns; no member-level network line"
    );
    assert!(
        blob.contains("Volume=/run/dxp4800/sni-proxy/haproxy-abcd1234.cfg:"),
        "config mounts from the per-instance host copy"
    );
    assert!(
        blob.contains("Volume=/run/dxp4800/sni-proxy/sock-abcd1234:/sock"),
        "stats socket is shared on a per-instance volume"
    );
    assert!(
        blob.contains("Pod=dxp4800-sni-proxy-abcd1234.pod"),
        "members share the pod netns"
    );
    assert!(
        blob.contains("User=99"),
        "sidecar runs as the declared non-root user"
    );
    assert!(
        blob.contains("AddCapability=NET_ADMIN"),
        "transparent divert needs NET_ADMIN"
    );
    assert!(
        !blob.contains("NET_RAW"),
        "no host ARP from the pod: VIP/ARP are host-side duties"
    );
    let table = sni::proxy_mark("abcd1234");
    assert!(
        blob.contains(&format!(
            "--table {table} --backend-ip 10.89.1.42 --backend-ip 10.89.1.43"
        )),
        "sidecar receives its pod-local table id (the mark value, decimal) plus backend sources: the pod matches source addresses with plain routing, and marks do not survive into the pod"
    );
    assert!(
        !blob.contains("--pod-ip") && !blob.contains("--mark") && !blob.contains("--table 100"),
        "no pod IP, no mark match, and no fixed table: each generation owns its table"
    );
    assert!(
        !blob.contains("--proxy-vip") && !blob.contains("--bridge"),
        "sidecar takes no host-side arguments"
    );
    assert!(
        blob.contains("Restart=always"),
        "read-back failure restarts the pod"
    );
    let without =
        dxp4800_site::generate::render_proxy_quadlets("abcd1234", "10.89.9.43", false, &[]);
    let names: Vec<&str> = without.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(names.len(), 2);
    assert!(!names.iter().any(|n| n.contains("divert")));
}

// Entry DNAT no longer carries SNI 443: the proxy owns the port, and
// the sni table DNATs to the generation proxy IP.
#[test]
fn entry_dnat_excludes_sni_ports_proxy_table_routes_them() {
    use dxp4800_site::entry::sni;
    let specs = vec![spec(
        "gw",
        "10.89.1.42",
        "wan",
        "h",
        sni::SNI_CLIENT_TRANSPARENT,
        true,
    )];
    let nft = dxp4800_site::entry::render_nft(&specs, &["172.17.16.12".into()]).unwrap();
    assert!(
        !nft.contains("10.89.1.42"),
        "direct per-app 443 DNAT must be gone (proxy owns 443)"
    );
    let mut by_app = BTreeMap::new();
    by_app.insert("gw".to_string(), {
        let mut m = BTreeMap::new();
        m.insert("h".to_string(), Value::String("s3.example.test".into()));
        m
    });
    let routes = sni::collect_sni_routes(&specs, &by_app, true).unwrap();
    let (instance, proxy_ip) = sni::proxy_identity(&routes);
    assert!(!instance.is_empty());
    let mark = sni::proxy_mark(&instance);
    let snft = sni::render_sni_nft(
        &routes,
        &["172.17.16.12".into()],
        "dxp4800br0",
        &proxy_ip,
        mark,
    )
    .unwrap();
    assert!(
        snft.contains(&format!("dnat to {proxy_ip}:443")),
        "sni table DNATs ingress to the generation proxy IP"
    );
    assert!(
        snft.contains(&format!("mark set 0x{mark:x}")),
        "divert mark is the generation mark, not a constant"
    );
}

// End to end at generation level: site param -> wildcard expansion ->
// aggregation -> suffix routing of a bucket hostname.
#[test]
fn bucket_hostname_routes_end_to_end() {
    use dxp4800_site::entry::sni;
    let specs = vec![spec(
        "gw",
        "10.89.1.42",
        "wan",
        "h",
        sni::SNI_CLIENT_TRANSPARENT,
        true,
    )];
    let mut by_app = BTreeMap::new();
    by_app.insert("gw".to_string(), {
        let mut m = BTreeMap::new();
        m.insert("h".to_string(), Value::String("s3.example.test".into()));
        m
    });
    let routes = sni::collect_sni_routes(&specs, &by_app, true).unwrap();
    assert_eq!(
        routes[0].hostnames,
        vec!["*.s3.example.test", "s3.example.test"]
    );
    let cfg = sni::render_haproxy_cfg(&routes, &["172.17.16.0/24".into()], "10.89.9.43").unwrap();
    assert!(cfg.contains("req_ssl_sni -m end -i .s3.example.test"));
    // The simulator mirrors the rendered ACLs: bucket hostnames route,
    // hostile lookalikes and unknown names hit the default deny.
    for good in [
        "uploads.s3.example.test",
        "a.b.s3.example.test",
        "s3.example.test",
    ] {
        assert!(
            sni::sni_route_for(&routes, good).is_some(),
            "{good} must route, not default-deny"
        );
    }
    for bad in [
        "s3.example.test.evil.com",
        "s3example.test",
        "other.test",
        "",
    ] {
        assert!(
            sni::sni_route_for(&routes, bad).is_none(),
            "{bad:?} must hit the default deny"
        );
    }
}

// 443 coexistence table is explicit and WAN reach is notified.
#[test]
fn coexistence_table_and_reach_notice() {
    let routes = vec![
        sni::SniRoute {
            app: "versitygw".into(),
            hostnames: vec!["s3.example.test".into()],
            scope: "wan".into(),
            client_ip: sni::SNI_CLIENT_TRANSPARENT.into(),
            container_ip: "10.89.1.42".into(),
            port: 443,
        },
        sni::SniRoute {
            app: "vault".into(),
            hostnames: vec!["vault.example.test".into()],
            scope: "lan".into(),
            client_ip: sni::SNI_CLIENT_PROXY.into(),
            container_ip: "10.89.1.21".into(),
            port: 443,
        },
    ];
    let table = sni::coexistence_table(&routes);
    assert_eq!(table.as_array().unwrap().len(), 2);
    assert!(table.to_string().contains("s3.example.test"));
}

// Quadlet generation path (alpha.16.16): every systemd unit converge
// starts must have its quadlet definition staged. A dropped .pod leaves
// `dxp4800-sni-proxy-*.service` as Unit not found while the member
// .containers look staged.
#[test]
fn proxy_quadlet_set_matches_systemd_start_set() {
    for has_transparent in [true, false] {
        let quads = dxp4800_site::generate::render_proxy_quadlets(
            "abcd1234",
            "10.89.9.43",
            has_transparent,
            &["10.89.1.42".to_string()],
        );
        let units = sni::proxy_units("abcd1234", has_transparent);
        assert_eq!(
            quads.len(),
            units.len(),
            "one quadlet per started unit (transparent={has_transparent})"
        );
        for stem in &units {
            let pod_path = format!("quadlets/{stem}.pod");
            let container_path = format!("quadlets/{stem}.container");
            assert!(
                quads
                    .iter()
                    .any(|(rel, _)| *rel == pod_path || *rel == container_path),
                "started unit {stem} has no quadlet definition (half-staged pod)"
            );
        }
        // The pod definition itself must exist whenever members do.
        assert!(
            quads
                .iter()
                .any(|(rel, _)| *rel == "quadlets/dxp4800-sni-proxy-abcd1234.pod"),
            "members without their .pod never materialize the pod unit"
        );
    }
}
