use dxp4800_site::datasets::{Current, Desired, build_plan, parse_desired, pre_apply_guard};
use dxp4800_site::entry::{
    EntrySpec, PortSpec, SwitchStep, container_ip, drain_steps, render_nft, single_writer_steps,
};
use dxp4800_site::lifecycle::{AppPlan, dataset_mount_map, startup_order};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn single_writer_never_switches_dnat_before_probe_and_rolls_back() {
    let ok = single_writer_steps(true);
    let probe_pos = ok.iter().position(|s| *s == SwitchStep::Probe).unwrap();
    let dnat_pos = ok
        .iter()
        .position(|s| *s == SwitchStep::SwitchDnatNew)
        .unwrap();
    let stop_pos = ok.iter().position(|s| *s == SwitchStep::StopOld).unwrap();
    let start_pos = ok.iter().position(|s| *s == SwitchStep::StartNew).unwrap();
    assert!(stop_pos < start_pos && start_pos < probe_pos && probe_pos < dnat_pos);
    let fail = single_writer_steps(false);
    assert!(fail.contains(&SwitchStep::RollbackOld));
    assert!(!fail.contains(&SwitchStep::SwitchDnatNew));
}

#[test]
fn drain_probe_failure_keeps_old_and_success_drains_old() {
    let fail = drain_steps(false);
    assert!(fail.contains(&SwitchStep::KeepOld));
    assert!(!fail.contains(&SwitchStep::SwitchDnatNew));
    let ok = drain_steps(true);
    assert!(ok.contains(&SwitchStep::DrainOldAfterGrace));
}

#[test]
fn entry_nft_exposes_lan_636_and_internal_389_via_vip() {
    let spec = EntrySpec {
        app: "dir".into(),
        switch: "single-writer".into(),
        vip: "10.89.0.10".into(),
        container_ip: "10.89.171.10".into(),
        ports: vec![
            PortSpec {
                proto: "tcp".into(),
                port: 389,
                scope: "internal".into(),
            },
            PortSpec {
                proto: "tcp".into(),
                port: 636,
                scope: "lan".into(),
            },
        ],
        probe: None,
    };
    let nft = render_nft(&[spec], &["192.0.2.10".into()]);
    assert!(nft.contains("ip daddr 192.0.2.10 tcp dport 636 dnat to 10.89.171.10:636"));
    assert!(nft.contains("ip daddr 10.89.0.10 tcp dport 389 dnat to 10.89.171.10:389"));
    assert!(!nft.contains("ip daddr 192.0.2.10 tcp dport 389"));
    assert_ne!(
        container_ip(
            "ghcr.io/x/y@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            10
        ),
        container_ip(
            "ghcr.io/x/y@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            10
        )
    );
}

#[test]
fn datasets_creation_is_auto_destructive_is_held_until_exact_approval() {
    let desired = parse_desired(
        "pool: tank\ndefaults:\n  compression: lz4\ndatasets:\n  - name: tank/a\n    type: filesystem\n    mountpoint: /mnt/tank/a\n    snapshot: true\n    quota: 10G\n",
    )
    .unwrap();
    let mut current = BTreeMap::new();
    current.insert(
        "tank/a".to_string(),
        Current {
            exists: true,
            guid: Some("1234".into()),
            managed: Some("1".into()),
            used: Some(1),
            quota: Some(20 * 1024 * 1024 * 1024),
            kind: "filesystem".into(),
            props: BTreeMap::from([
                ("mountpoint".into(), "/mnt/tank/a".into()),
                ("compression".into(), "lz4".into()),
                ("quota".into(), "20G".into()),
                ("snapdir".into(), "visible".into()),
            ]),
            ..Current::default()
        },
    );
    let plan = build_plan(&desired, &current, "decl-sha", None).unwrap();
    assert!(
        plan.degraded(),
        "quota shrink must be held without approval"
    );
    let approval = json!({"declaration_sha": "decl-sha", "plan_digest": plan.digest});
    let approved = build_plan(&desired, &current, "decl-sha", Some(&approval)).unwrap();
    assert!(
        !approved.degraded(),
        "matching plan digest approval applies"
    );
    let stale = json!({"declaration_sha": "other-sha", "plan_digest": plan.digest});
    let denied = build_plan(&desired, &current, "decl-sha", Some(&stale)).unwrap();
    assert!(denied.degraded(), "declaration change invalidates approval");
    // quota TOCTOU guard: usage grew above the declared quota at apply time.
    let item = approved
        .items
        .iter()
        .find(|i| i.dataset == "tank/a")
        .unwrap();
    let mut used_now = current.get("tank/a").cloned().unwrap();
    used_now.used = Some(11 * 1024 * 1024 * 1024);
    assert!(pre_apply_guard(item, &used_now, true, true, false).is_err());
    // missing provenance is held (adoption explicit).
    let mut orphan = current.clone();
    orphan.get_mut("tank/a").unwrap().managed = None;
    let held = build_plan(&desired, &orphan, "decl-sha", None).unwrap();
    assert!(held.degraded());
    let _ = Desired {
        name: String::new(),
        kind: String::new(),
        mountpoint: None,
        volsize: None,
        snapshot: false,
        props: BTreeMap::new(),
    };
}

#[test]
fn lifecycle_startup_order_is_parent_before_child_and_cycle_is_loud() {
    let mk = |name: &str, deps: &[&str]| AppPlan {
        name: name.into(),
        contract: json!({"app": name, "model": "service", "network": {"default": "none"}, "user": 1, "params": []}),
        params: BTreeMap::new(),
        deps: deps.iter().map(|s| s.to_string()).collect(),
        required_datasets: vec![],
        service: true,
    };
    let plans = vec![
        mk("ldap", &[]),
        mk("heimdal", &["ldap"]),
        mk("samba", &["ldap", "heimdal"]),
    ];
    let order = startup_order(&plans).unwrap();
    assert!(order.iter().position(|x| x == "ldap") < order.iter().position(|x| x == "heimdal"));
    assert!(order.iter().position(|x| x == "heimdal") < order.iter().position(|x| x == "samba"));
    let cyclic = vec![mk("a", &["b"]), mk("b", &["a"])];
    assert!(startup_order(&cyclic).unwrap_err().contains("cycle"));
    let missing = vec![mk("a", &["nope"])];
    assert!(startup_order(&missing).unwrap_err().contains("missing"));
}

#[test]
fn dataset_mount_map_parses_filesystems_and_ignores_zvols() {
    let dir = std::env::temp_dir().join(format!("dxp4800-lifecycle-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("zfs")).unwrap();
    std::fs::write(
        dir.join("zfs/datasets.yaml"),
        "pool: tank\ndatasets:\n  - name: tank/appdata/ldap\n    type: filesystem\n    mountpoint: /mnt/tank/appdata/ldap\n    snapshot: true\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n    snapshot: false\n",
    )
    .unwrap();
    let map = dataset_mount_map(&dir).unwrap();
    assert_eq!(
        map.get("tank/appdata/ldap").map(String::as_str),
        Some("/mnt/tank/appdata/ldap")
    );
    assert!(!map.contains_key("tank/k8s"));
    let _ = std::fs::remove_dir_all(&dir);
}
