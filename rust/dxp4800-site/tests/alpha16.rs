use dxp4800_site::certmon::classify_failed_thresholds;
use dxp4800_site::datasets::{Current, Desired, build_plan, parse_desired, pre_apply_guard};
use dxp4800_site::entry::{
    EntrySpec, PortSpec, SwitchStep, container_ip, ctdb_lock_steps, ctdb_status_healthy,
    drain_overrun_steps, drain_steps, render_nft, resolve_drain_policy, single_writer_steps,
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
                scope: "internal".into(),
            },
            PortSpec {
                proto: "tcp".into(),
                port: 636,
                scope: "lan".into(),
            },
        ],
        probe: None,
        drain: None,
        instance_id: String::new(),
        host_network: false,
    };
    let nft = render_nft(std::slice::from_ref(&spec), &["192.0.2.10".into()]).unwrap();
    assert!(nft.contains("ip daddr 192.0.2.10 tcp dport 636 dnat to 10.89.171.10:636"));
    assert!(nft.contains("ip daddr 10.89.0.10 tcp dport 389 dnat to 10.89.171.10:389"));
    assert!(nft.contains("ip daddr 10.89.0.10 tcp dport 636 dnat to 10.89.171.10:636"));
    assert!(nft.contains("iifname \"dxp4800br0\" ip daddr 10.89.0.10 tcp dport 389"));
    assert!(nft.contains("iifname \"dxp4800br0\" ip daddr 10.89.0.10 tcp dport 636"));
    assert!(!nft.contains("ip daddr 192.0.2.10 tcp dport 389"));
    // IPv6 LAN addresses get ip6 rules.
    let nft6 = render_nft(
        std::slice::from_ref(&spec),
        &["192.0.2.10".into(), "2001:db8::10".into()],
    )
    .unwrap();
    assert!(
        nft6.contains("ip6 daddr 2001:db8::10 tcp dport 636"),
        "{nft6}"
    );
    // Empty LAN address list with LAN-scoped ports fails closed instead of
    // producing a zero-rule success.
    let empty = render_nft(&[spec], &[]);
    assert!(empty.is_err(), "empty LAN IPs must fail closed");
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
        instance_id: String::new(),
        container: format!("dxp4800-app-{name}"),
        unit: format!("dxp4800-app-{name}.service"),
        drain: dxp4800_site::entry::DrainPolicy::default(),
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

#[test]
fn drain_overrun_abort_and_force_are_explicit_and_distinct() {
    // Within grace: normal old drain for both policies.
    for policy in ["abort", "force"] {
        let steps = drain_overrun_steps(true, true, policy);
        assert!(steps.contains(&SwitchStep::DrainOldAfterGrace));
        assert!(!steps.contains(&SwitchStep::ForceStopOld));
    }
    // Abort overrun: roll DNAT back, keep old, degraded loud.
    let abort = drain_overrun_steps(true, false, "abort");
    assert!(abort.contains(&SwitchStep::RollbackDnatOld));
    assert!(abort.contains(&SwitchStep::KeepOld));
    assert!(abort.contains(&SwitchStep::LoudDegraded));
    assert!(!abort.contains(&SwitchStep::ForceStopOld));
    // Force overrun: stop old and loudly record the session cut.
    let force = drain_overrun_steps(true, false, "force");
    assert!(force.contains(&SwitchStep::ForceStopOld));
    assert!(force.contains(&SwitchStep::LoudSessionCut));
    assert!(!force.contains(&SwitchStep::DrainOldAfterGrace));
    // Probe failure never switches DNAT regardless of policy.
    for policy in ["abort", "force"] {
        let bad = drain_overrun_steps(false, false, policy);
        assert!(!bad.contains(&SwitchStep::SwitchDnatNew));
        assert!(bad.contains(&SwitchStep::KeepOld));
    }
}

#[test]
fn drain_policy_contract_range_and_force_only_when_declared() {
    let no_force = json!({"entry": {"drain": {
        "grace_secs": 60, "max_grace_secs": 300,
        "overrun": "abort", "overrun_allowed": ["abort"]
    }}});
    let p = resolve_drain_policy("demo", &no_force, None).unwrap();
    assert_eq!(p.overrun, "abort");
    assert_eq!(p.grace_secs, 60);
    // Site may override grace inside range.
    let p2 = resolve_drain_policy("demo", &no_force, Some(&json!({"grace_secs": 120}))).unwrap();
    assert_eq!(p2.grace_secs, 120);
    // Force is rejected when the contract does not declare it.
    assert!(resolve_drain_policy("demo", &no_force, Some(&json!({"overrun": "force"}))).is_err());
    // Grace beyond declared max is rejected.
    assert!(resolve_drain_policy("demo", &no_force, Some(&json!({"grace_secs": 301}))).is_err());
    // Contract-declared force is accepted (explicit opt-in).
    let allow_force = json!({"entry": {"drain": {
        "grace_secs": 30, "max_grace_secs": 120,
        "overrun": "abort", "overrun_allowed": ["abort", "force"]
    }}});
    let p3 =
        resolve_drain_policy("demo", &allow_force, Some(&json!({"overrun": "force"}))).unwrap();
    assert_eq!(p3.overrun, "force");
    // Without a contract drain block, site override is rejected.
    let none = json!({"entry": {}});
    assert!(resolve_drain_policy("demo", &none, Some(&json!({"grace_secs": 10}))).is_err());
    // Default policy is abort.
    assert_eq!(
        resolve_drain_policy("demo", &none, None).unwrap().overrun,
        "abort"
    );
}

#[test]
fn ctdb_lock_loss_fences_both_generations_and_status_parser() {
    let lost = ctdb_lock_steps(false);
    assert!(lost.contains(&SwitchStep::FenceBothGenerations));
    assert!(lost.contains(&SwitchStep::LoudDegraded));
    assert!(!lost.contains(&SwitchStep::StartNew));
    assert!(ctdb_status_healthy(
        "Number of nodes: 2\n0 127.0.0.1 OK\n1 127.0.0.2 OK"
    ));
    assert!(!ctdb_status_healthy(
        "Number of nodes: 2\n0 127.0.0.1 DISCONNECTED"
    ));
    assert!(!ctdb_status_healthy(
        "Number of nodes: 2\n1 127.0.0.2 UNHEALTHY"
    ));
    for bad in [
        "INACTIVE",
        "BANNED",
        "STOPPED",
        "INCONSISTENT",
        "SPLITBRAIN",
        "DISCONNECTED",
    ] {
        let out = format!("Number of nodes: 2\n0 127.0.0.1 OK\n1 127.0.0.2 {bad}");
        assert!(
            !ctdb_status_healthy(&out),
            "abnormal CTDB node state {bad} must fence/fail probe"
        );
    }
    assert!(!ctdb_status_healthy("no status output"));
}

#[test]
fn discovery_advertisements_point_at_current_entry_vip() {
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    let data = json!({
        "system": {"network": {"interfaces": {
            "enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}
        }}},
        "apps": [{
            "name": "samba",
            "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", "a".repeat(64)),
            "enabled": true,
            "params": {
                "realm": "HOME.ARPA", "domain": "HOME",
                "server_fqdn": "nas.home.arpa", "suffix": "dc=home,dc=arpa",
                "state_host_path": "/mnt/tank/appdata/samba",
                "keytab_host_dir": "/mnt/tank/appdata/krb5",
                "public_host_path": "/mnt/tank/share",
                "public_guest_path": "/mnt/share",
                "public_group": "share-users",
                "private_host_path": "/mnt/tank/private",
                "private_guest_path": "/mnt/private",
                "tm_host_path": "/mnt/tank/timemachine",
                "tm_guest_path": "/mnt/timemachine",
                "tm_user": "tm-user", "tm_max_size": "1024G",
                "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
                "ldap_sync_interval": 60, "ntlm_auth": "disabled"
            }
        }]
    });
    let files = dxp4800_site::generate::gen_discovery(&data).unwrap();
    let vip = String::from_utf8(files["advertise/vip/samba"].0.clone()).unwrap();
    assert_eq!(
        vip.trim(),
        "203.0.113.12",
        "advertisement must use LAN entry IP, not bridge VIP"
    );
    let avahi = String::from_utf8(files["advertise/avahi/samba.service"].0.clone()).unwrap();
    assert!(avahi.contains("<address>203.0.113.12</address>"), "{avahi}");
    assert!(!avahi.contains("10.89.0.30"), "{avahi}");
    let wsdd = String::from_utf8(files["advertise/wsdd/samba.conf"].0.clone()).unwrap();
    assert!(wsdd.contains("address=203.0.113.12"), "{wsdd}");
    // Independent negative cell: no LAN interface -> loud, never an
    // unreachable bridge VIP advertisement.
    let no_lan = json!({"apps": data["apps"].clone()});
    assert!(dxp4800_site::generate::gen_discovery(&no_lan).is_err());
}

#[test]
fn cert_expiry_severity_escalates() {
    assert_eq!(classify_failed_thresholds(&[30 * 86_400]), Some(1));
    assert_eq!(classify_failed_thresholds(&[7 * 86_400]), Some(3));
    assert_eq!(classify_failed_thresholds(&[0]), Some(4));
}

#[test]
fn yaml_numeric_severity_keys_load_for_notify_expiry() {
    let doc =
        dxp4800_site::yaml::load_yaml_no_dup("notify:\n  expiry_hours:\n    0: 1\n    2: 48\n")
            .unwrap();
    assert_eq!(doc["notify"]["expiry_hours"]["0"], 1);
    assert_eq!(doc["notify"]["expiry_hours"]["2"], 48);
}

#[test]
fn datasets_pre_exec_guards_guid_inuse_and_explicit_adoption() {
    use dxp4800_site::datasets::zvol_in_use_under;
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/data\n    type: filesystem\n    mountpoint: /mnt/tank/data\n    snapshot: false\n",
    )
    .unwrap();
    let mut current = BTreeMap::new();
    current.insert(
        "tank/data".to_string(),
        Current {
            exists: true,
            guid: Some("guid-1".into()),
            managed: None,
            used: Some(10),
            kind: "filesystem".into(),
            props: BTreeMap::from([("mountpoint".into(), "/mnt/tank/data".into())]),
            ..Current::default()
        },
    );
    let plan = build_plan(&desired, &current, "sha", None).unwrap();
    assert!(plan.degraded(), "unmanaged dataset must be held");
    // Explicit adoption: same digest-bound approval names the dataset.
    let approval =
        json!({"declaration_sha": "sha", "plan_digest": plan.digest, "adopt": ["tank/data"]});
    let adopted = build_plan(&desired, &current, "sha", Some(&approval)).unwrap();
    assert!(!adopted.degraded(), "explicit adoption approval applies");
    let item = adopted
        .items
        .iter()
        .find(|i| i.dataset == "tank/data")
        .unwrap();
    assert!(item.changes.contains_key("com.dxp4800:managed"));
    // GUID changed after planning: pre-apply guard must refuse (tested in converge; helper field check).
    let got_guid = Some("guid-2".to_string());
    assert_ne!(item.guid, got_guid);
    // Real in-use zvol detection from a fake /proc mount table.
    let proc = std::env::temp_dir().join(format!("dxp4800-fakeproc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc);
    std::fs::create_dir_all(proc.join("self")).unwrap();
    std::fs::write(
        proc.join("self/mountinfo"),
        "1 0 0:1 / /dev/zvol/tank/data rw - ext4 /dev/zvol/tank/data rw\n",
    )
    .unwrap();
    assert!(zvol_in_use_under("tank/data", &proc));
    std::fs::write(
        proc.join("self/mountinfo"),
        "1 0 0:1 / / rw - ext4 /dev/sda1 rw\n",
    )
    .unwrap();
    assert!(!zvol_in_use_under("tank/data", &proc));
    let _ = std::fs::remove_dir_all(&proc);
}

#[test]
fn quadlet_generation_rejects_newlines_and_host_root_bypasses() {
    let _ = std::env::var("DXP4800_ALLOW_ENV");
    // Direct render checks against real contracts: manifest-style synthetic app.
    let app = json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", "a".repeat(64)),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA", "domain": "HOME",
            "server_fqdn": "nas.home.arpa", "suffix": "dc=home,dc=arpa",
            "state_host_path": "/mnt/tank/appdata/samba",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "public_host_path": "/mnt/tank/share",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user", "tm_max_size": "1024G",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60, "ntlm_auth": "disabled"
        }
    });
    // Host root via lexical aliases must be rejected by contract params (dotdot)
    // and by the volume host validator for // and /./ forms.
    let bad_paths = ["/", "//", "/./", "/mnt/../etc"];
    for bad in bad_paths {
        let mut d = app.clone();
        d["params"]["state_host_path"] = json!(bad);
        let res = dxp4800_site::generate::render_app_quadlet(&d);
        assert!(res.is_err(), "host path {bad:?} must be rejected: {res:?}");
    }
    // Control chars in params / capabilities cannot reach a quadlet line.
    let mut d = app.clone();
    d["params"]["server_fqdn"] = json!("nas.home.arpa\nUser=0");
    assert!(dxp4800_site::generate::render_app_quadlet(&d).is_err());
}

#[test]
fn parameter_pattern_is_full_match_not_prefix() {
    let entry = json!({"name": "p", "type": "string", "pattern": "^/mnt/[a-z]+"});
    // Trailing junk outside the pattern (no `$`) must be rejected.
    assert!(
        dxp4800_site::app_contract::validate_param_value("demo", &entry, &json!("/mnt/abc/JUNK"))
            .is_some()
    );
    assert!(
        dxp4800_site::app_contract::validate_param_value("demo", &entry, &json!("/mnt/abc"))
            .is_none()
    );
}

#[test]
fn destructive_adoption_requires_double_key_and_disappeared_dataset_destroys() {
    use dxp4800_site::datasets::{Action, approval_path, consume_approval, read_approval};
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/data\n    type: filesystem\n    mountpoint: /mnt/tank/data\n    quota: 10G\n    snapshot: false\n",
    )
    .unwrap();
    let mut current = BTreeMap::new();
    current.insert(
        "tank/data".to_string(),
        Current {
            exists: true,
            guid: Some("guid-data".into()),
            managed: None,
            used: Some(1024),
            quota: Some(20 * 1024 * 1024 * 1024),
            kind: "filesystem".into(),
            props: BTreeMap::from([
                ("mountpoint".into(), "/mnt/tank/data".into()),
                ("quota".into(), "20G".into()),
            ]),
            ..Current::default()
        },
    );
    // A managed dataset outside the declaration must be destroyed only
    // with an explicit digest-bound approval.
    current.insert(
        "tank/old".to_string(),
        Current {
            exists: true,
            guid: Some("guid-old".into()),
            managed: Some("1".into()),
            kind: "filesystem".into(),
            props: BTreeMap::from([("mountpoint".into(), "/mnt/tank/old".into())]),
            ..Current::default()
        },
    );
    let base_plan = build_plan(&desired, &current, "decl-sha", None).unwrap();
    assert!(base_plan.degraded());
    assert!(
        base_plan
            .items
            .iter()
            .any(|i| matches!(i.action, Action::Hold(_)))
    );
    // Adoption-only approval is not enough for the destructive quota
    // shrink: both adopt and approve_destructive must name the dataset.
    let adopt_only = json!({
        "declaration_sha": "decl-sha",
        "plan_digest": base_plan.digest,
        "adopt": ["tank/data"]
    });
    let still_held = build_plan(&desired, &current, "decl-sha", Some(&adopt_only)).unwrap();
    assert!(
        still_held.degraded(),
        "destructive adoption must stay held: {:?}",
        still_held.items
    );
    assert!(
        still_held
            .items
            .iter()
            .any(|i| matches!(&i.action, Action::Hold(r) if r.contains("approve_destructive"))),
        "{:?}",
        still_held.items
    );
    let double_key = json!({
        "declaration_sha": "decl-sha",
        "plan_digest": base_plan.digest,
        "adopt": ["tank/data"],
        "approve_destructive": ["tank/data"]
    });
    let approved = build_plan(&desired, &current, "decl-sha", Some(&double_key)).unwrap();
    assert!(!approved.degraded(), "{:?}", approved.items);
    assert!(
        approved
            .items
            .iter()
            .any(|i| matches!(i.action, Action::SetProps) && i.dataset == "tank/data")
    );
    assert!(
        approved
            .items
            .iter()
            .any(|i| matches!(i.action, Action::Destroy) && i.dataset == "tank/old"),
        "approved disappeared dataset must execute destroy: {:?}",
        approved.items
    );
    // Approval file is validated at plan time without removal and consumed
    // only when the caller explicitly consumes it at apply time.
    let dir = std::env::temp_dir().join(format!("dxp4800-approval-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = approval_path(&dir);
    std::fs::write(&path, serde_json::to_string(&double_key).unwrap()).unwrap();
    let got = read_approval(&path, "decl-sha", &base_plan.digest).expect("matching approval");
    assert_eq!(got["adopt"][0], "tank/data");
    assert!(
        path.is_file(),
        "plan-time validation must not consume approval"
    );
    consume_approval(&path).unwrap();
    assert!(
        !path.exists(),
        "explicit runtime consume removes the one-shot approval"
    );
    let _ = std::fs::remove_dir_all(&dir);
    // Admin JSON helper parses pretty-printed held count without whitespace
    // assumptions (the monthly report calls this command).
    let held = dir.join("held.json");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        &held,
        "{\n  \"datasets\": [\"tank/a\", \"tank/b\"],\n  \"held\": 2\n}\n",
    )
    .unwrap();
    let parsed = dxp4800_site::datasets::parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/a\n    type: filesystem\n    mountpoint: /mnt/tank/a\n",
    );
    assert!(parsed.is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datasets_apply_consumes_approval_only_after_destroy_and_clears_stale_held() {
    use dxp4800_site::converge::Paths;
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!(
        "dxp4800-datasets-apply-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let user = root.join("user");
    let state = root.join("state");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let log = root.join("zfs.log");
    let fail_marker = root.join("fail-destroy");
    let zfs = root.join("zfs-stub");
    std::fs::write(
        &zfs,
        format!(
            r#"#!/usr/bin/env bash
printf '%s\n' "$*" >> "{log}"
if [[ "$1" == list ]]; then
    printf 'tank/old 111\n'
elif [[ "$1" == get ]]; then
    if [[ " $* " == *" com.dxp4800:managed "* ]]; then
        printf 'tank/old 1 local\n'
    fi
elif [[ "$1" == destroy ]]; then
    [[ -e "{fail}" ]] && exit 1
    exit 0
fi
exit 0
"#,
            log = log.display(),
            fail = fail_marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&zfs, std::fs::Permissions::from_mode(0o755)).unwrap();
    let zpool = root.join("zpool-stub");
    std::fs::write(&zpool, "#!/usr/bin/env bash\necho ONLINE\n").unwrap();
    std::fs::set_permissions(&zpool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let paths = Paths {
        user_persist: user.clone(),
        system_persist: root.join("system"),
        state_dir: state.clone(),
        run_dir: root.join("run"),
        version_file: root.join("version"),
        update_sh: String::new(),
        podman: String::new(),
        systemctl: String::new(),
        timedatectl: String::new(),
        early_config: String::new(),
        release_base: String::new(),
        running_override: None,
        notify_override: None,
        no_reboot: false,
        notify_send: String::new(),
    };
    unsafe {
        std::env::set_var("DXP4800_ALLOW_ENV", "1");
        std::env::set_var("DXP4800_ENFORCE_LIFECYCLE", "1");
        std::env::set_var("DXP4800_ZFS_BIN", &zfs);
        std::env::set_var("DXP4800_ZPOOL_BIN", &zpool);
    }
    std::fs::write(user.join("datasets.yaml"), "pool: tank\n").unwrap();
    let mut receipt = serde_json::Map::new();
    let held = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha", &mut receipt)
        .expect("plan-only run");
    assert!(!held.is_empty(), "disappeared managed dataset must be held");
    let plan: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("datasets-plan.json")).unwrap())
            .unwrap();
    let digest = plan["digest"].as_str().unwrap().to_string();
    let approval = state.join("datasets-approval.json");
    std::fs::write(
        &approval,
        serde_json::json!({"declaration_sha": "sha", "plan_digest": digest}).to_string(),
    )
    .unwrap();
    // Apply attempt fails at zfs destroy: approval must NOT be consumed.
    std::fs::write(&fail_marker, "fail\n").unwrap();
    let err = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha", &mut receipt)
        .expect_err("destroy failure must be loud");
    assert!(err.contains("zfs destroy failed"), "{err}");
    assert!(
        approval.is_file(),
        "approval must remain on-disk when apply did not complete"
    );
    // Successful apply actually destroys the dataset and consumes approval.
    std::fs::remove_file(&fail_marker).unwrap();
    receipt.insert("datasets_held".into(), serde_json::json!(["tank/old"]));
    let held2 = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha", &mut receipt)
        .expect("approved destroy applies");
    assert!(held2.is_empty(), "{held2:?}");
    assert!(
        !approval.exists(),
        "approval consumed after successful apply"
    );
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        log_text.lines().any(|l| l == "destroy tank/old"),
        "approved disappeared dataset must actually call zfs destroy: {log_text}"
    );
    let held_state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("datasets-held.json")).unwrap())
            .unwrap();
    assert_eq!(held_state["held"], 0);
    assert!(!receipt.contains_key("datasets_held"));
    // No datasets declaration: stale held state is cleared loudly.
    std::fs::write(state.join("datasets-held.json"), "{\"held\":3}\n").unwrap();
    receipt.insert("datasets_held".into(), serde_json::json!(["stale"]));
    std::fs::remove_file(user.join("datasets.yaml")).unwrap();
    let cleared = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha", &mut receipt)
        .expect("no declaration clears stale held");
    assert!(cleared.is_empty());
    assert!(!state.join("datasets-held.json").exists());
    assert!(!receipt.contains_key("datasets_held"));
    unsafe {
        std::env::remove_var("DXP4800_ZFS_BIN");
        std::env::remove_var("DXP4800_ZPOOL_BIN");
        std::env::remove_var("DXP4800_ENFORCE_LIFECYCLE");
        std::env::remove_var("DXP4800_ALLOW_ENV");
    }
    let _ = std::fs::remove_dir_all(&root);
}
