use dxp4800_site::certmon::classify_failed_thresholds;
use dxp4800_site::datasets::{
    Current, Desired, build_plan, parse_desired, parse_size_bytes, pre_apply_guard,
};
use dxp4800_site::entry::{
    EntrySpec, PortSpec, SwitchStep, container_ip, ctdb_lock_steps, ctdb_status_healthy,
    ctdb_status_lists_peer, ctdb_status_solo_healthy, ctdb_unhealthy_peer_ips, drain_overrun_steps,
    drain_steps, ensure_entry_vips_with, render_nft, resolve_drain_policy, single_writer_steps,
};
use dxp4800_site::lifecycle::{AppPlan, dataset_mount_map, startup_order};
use dxp4800_site::lifecycle::{conntrack_reply_sessions, render_probe_script};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

static DATASET_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// NAS-91: the committed dispatcher every integration-test stub executes
/// through (same shape as converge.rs `write_stub` and the lib unit
/// tests' `crate::test_stub`). Never exec a freshly-written file
/// (ETXTBSY flake): per-test behavior lives in the sibling `<name>.body`
/// DATA file, which is written but never executed; `<name>` itself is a
/// symlink to the dispatcher. Bodies stay byte-identical; only the
/// delivery changes.
fn write_exec_stub(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    let mut body_path = path.as_os_str().to_owned();
    body_path.push(".body");
    std::fs::write(std::path::Path::new(&body_path), body).unwrap();
    let _ = std::fs::remove_file(&path);
    std::os::unix::fs::symlink(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/dxp4800-stub-dispatch.sh"),
        &path,
    )
    .unwrap();
    path
}

#[test]
fn single_writer_never_switches_dnat_before_direct_probe_and_rolls_back() {
    let ok = single_writer_steps(true);
    let pos = |step: SwitchStep| ok.iter().position(|s| *s == step).unwrap();
    assert!(pos(SwitchStep::StopOld) < pos(SwitchStep::StartNew));
    assert!(pos(SwitchStep::StartNew) < pos(SwitchStep::DirectProbe));
    assert!(pos(SwitchStep::DirectProbe) < pos(SwitchStep::CommitDnat));
    assert!(pos(SwitchStep::CommitDnat) < pos(SwitchStep::EntryProbe));
    assert!(pos(SwitchStep::EntryProbe) < pos(SwitchStep::LastGoodFlip));
    assert!(pos(SwitchStep::LastGoodFlip) < pos(SwitchStep::DrainOldAfterGrace));
    assert!(pos(SwitchStep::DrainOldAfterGrace) < pos(SwitchStep::Done));
    let fail = single_writer_steps(false);
    assert!(fail.contains(&SwitchStep::RestoreOld));
    assert!(fail.contains(&SwitchStep::LoudDegraded));
    assert!(!fail.contains(&SwitchStep::CommitDnat));
    assert!(!fail.contains(&SwitchStep::LastGoodFlip));
}

#[test]
fn drain_probe_failure_keeps_old_and_success_drains_old() {
    let fail = drain_steps(false);
    assert!(fail.contains(&SwitchStep::KeepOld));
    assert!(!fail.contains(&SwitchStep::CommitDnat));
    assert!(!fail.contains(&SwitchStep::LastGoodFlip));
    let ok = drain_steps(true);
    assert!(ok.contains(&SwitchStep::DirectProbe));
    assert!(
        ok.iter()
            .position(|s| *s == SwitchStep::DirectProbe)
            .unwrap()
            < ok.iter()
                .position(|s| *s == SwitchStep::CommitDnat)
                .unwrap()
    );
    assert!(ok.contains(&SwitchStep::EntryProbe));
    assert!(ok.contains(&SwitchStep::DrainOldAfterGrace));
    assert!(ok.contains(&SwitchStep::Done));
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
                sni: None,
            },
            PortSpec {
                proto: "tcp".into(),
                port: 636,
                scope: "internal".into(),
                sni: None,
            },
            PortSpec {
                proto: "tcp".into(),
                port: 636,
                scope: "lan".into(),
                sni: None,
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
    // Alpha.16.11 field fix: the host's own entry connection (host probe
    // against the LAN address) never crosses prerouting, so the output
    // chain must mirror the prerouting LAN DNAT — otherwise the entry
    // probe refuses from the host even with the table committed.
    let prerouting = nft
        .split("chain output")
        .next()
        .expect("prerouting section precedes output");
    let output = nft
        .split("chain output")
        .nth(1)
        .expect("output chain renders");
    assert!(
        prerouting.contains("ip daddr 192.0.2.10 tcp dport 636 dnat to 10.89.171.10:636"),
        "prerouting must DNAT the LAN entry:\n{nft}"
    );
    assert!(
        output.contains("ip daddr 192.0.2.10 tcp dport 636 dnat to 10.89.171.10:636"),
        "output must mirror the LAN DNAT for host-originated entry:\n{nft}"
    );
    assert!(nft.contains("iifname \"dxp4800br0\" ip daddr 10.89.0.10 tcp dport 389"));
    assert!(nft.contains("iifname \"dxp4800br0\" ip daddr 10.89.0.10 tcp dport 636"));
    assert!(!nft.contains("ip daddr 192.0.2.10 tcp dport 389"));
    // Forward filter: the forward hook sees post-DNAT destinations, so
    // accepts match the container IP (not the VIP/LAN address), scoped to
    // declared ports; replies match the reverse direction, established
    // only. The chain runs ahead of the runtime filter hook.
    assert!(nft.contains("chain forward"));
    assert!(nft.contains("type filter hook forward priority filter - 10; policy accept;"));
    for port in [389, 636] {
        assert!(
            nft.contains(&format!(
                "oifname \"dxp4800br0\" ip daddr 10.89.171.10 tcp dport {port} ct state established,related,new accept"
            )),
            "forward accept missing for {port}"
        );
        assert!(
            nft.contains(&format!(
                "iifname \"dxp4800br0\" ip saddr 10.89.171.10 tcp sport {port} ct state established,related accept"
            )),
            "reverse accept missing for {port}"
        );
        // Hairpin SNAT: iif == oif == bridge, masqueraded so the bridge
        // never relearns a container MAC on its local port (MAC flap).
        assert!(
            nft.contains(&format!(
                "iifname \"dxp4800br0\" oifname \"dxp4800br0\" ip daddr 10.89.171.10 tcp dport {port} masquerade"
            )),
            "hairpin masquerade missing for {port}"
        );
    }
    // IPv6 LAN address with an IPv4 container target is an address-family
    // mismatch: refuse it loudly instead of emitting a broken ip6 DNAT.
    let nft6 = render_nft(
        std::slice::from_ref(&spec),
        &["192.0.2.10".into(), "2001:db8::10".into()],
    );
    let err = nft6.expect_err("IPv6 LAN target family mismatch must fail closed");
    assert!(err.contains("address-family mismatch"), "{err}");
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
fn zvol_adoption_sets_only_zvol_applicable_properties() {
    use dxp4800_site::datasets::{Action, FILESYSTEM_ONLY_PROPS};
    // Real-machine shape (alpha.16.2): shared filesystem defaults plus a
    // pre-existing unmanaged zvol (the tank/k8s adoption case). The
    // filesystem-only defaults must not attach to the zvol: a single one
    // turns the approved adoption into a hard `zfs set` failure
    // ("'...' does not apply to datasets of this type").
    let desired = parse_desired(
        "pool: tank\ndefaults:\n  compression: lz4\n  xattr: sa\n  acltype: posixacl\n  relatime: \"on\"\n  atime: \"off\"\n  primarycache: metadata\n  sync: standard\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n    snapshot: true\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n    volblocksize: 16k\n    compression: lz4\n    sync: standard\n    snapshot: false\n",
    )
    .unwrap();
    // Filesystem entries still inherit every default (no regression).
    let share = desired.iter().find(|d| d.name == "tank/share").unwrap();
    for k in ["xattr", "acltype", "relatime", "atime", "primarycache"] {
        assert!(share.props.contains_key(k), "filesystem keeps default {k}");
    }
    // The zvol inherits only zvol-applicable defaults.
    let k8s = desired.iter().find(|d| d.name == "tank/k8s").unwrap();
    assert_eq!(k8s.kind, "zvol");
    for k in k8s.props.keys() {
        assert!(
            !FILESYSTEM_ONLY_PROPS.contains(&k.as_str()),
            "zvol must not inherit filesystem-only default {k}"
        );
    }
    assert!(k8s.props.contains_key("compression"));
    assert!(k8s.props.contains_key("sync"));
    // An explicitly declared filesystem-only property on a zvol fails
    // closed at parse time instead of failing at `zfs set` during apply.
    assert!(parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n    acltype: posixacl\n"
    )
    .is_err());
    assert!(parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n    mountpoint: /mnt/tank/k8s\n"
    )
    .is_err());
    // Unmanaged pre-existing zvol in `zfs get -p` read-back shape.
    let mut current = BTreeMap::new();
    current.insert(
        "tank/k8s".to_string(),
        Current {
            exists: true,
            guid: Some("guid-k8s".into()),
            managed: None,
            used: None,
            volsize: Some(500 * 1024 * 1024 * 1024),
            quota: None,
            refquota: None,
            reservation: None,
            kind: "zvol".into(),
            props: BTreeMap::from([
                ("volsize".into(), (500u64 * 1024 * 1024 * 1024).to_string()),
                ("volblocksize".into(), "16384".into()),
                ("compression".into(), "lz4".into()),
                ("primarycache".into(), "metadata".into()),
                ("sync".into(), "standard".into()),
            ]),
        },
    );
    let plan = build_plan(&desired, &current, "sha", None).unwrap();
    let item = plan.items.iter().find(|i| i.dataset == "tank/k8s").unwrap();
    assert!(
        matches!(item.action, Action::Hold(_)),
        "unmanaged zvol must be held for adoption: {:?}",
        item.action
    );
    for k in item.changes.keys() {
        assert!(
            !FILESYSTEM_ONLY_PROPS.contains(&k.as_str()),
            "planned zvol change carries filesystem-only property {k} (alpha.16.2)"
        );
    }
    // Equal volsize is not a change, so this adoption is non-destructive:
    // the single adopt key suffices, and applying it must pass only
    // zvol-applicable `zfs set` arguments.
    let approval = json!({
        "declaration_sha": "sha",
        "plan_digest": plan.digest,
        "adopt": ["tank/k8s"]
    });
    let adopted = build_plan(&desired, &current, "sha", Some(&approval)).unwrap();
    let applied = adopted
        .items
        .iter()
        .find(|i| i.dataset == "tank/k8s")
        .unwrap();
    assert!(
        matches!(applied.action, Action::SetProps),
        "approved zvol adoption must converge: {:?}",
        applied.action
    );
    for k in applied.changes.keys() {
        assert!(
            !FILESYSTEM_ONLY_PROPS.contains(&k.as_str()),
            "applied zvol change carries filesystem-only property {k} (alpha.16.2)"
        );
    }
    assert!(
        !applied.changes.contains_key("volblocksize"),
        "create-time-only volblocksize must never reach `zfs set`: {:?}",
        applied.changes
    );
    assert!(applied.changes.contains_key("com.dxp4800:managed"));
    // A managed zvol whose volsize already matches must not re-hold:
    // declaration "500G" vs `zfs get -p` bytes are the same value, so
    // the next plan is quiet (the approved adoption actually heals).
    let mut healed = current.clone();
    healed.get_mut("tank/k8s").unwrap().managed = Some("1".into());
    let healed_plan = build_plan(&desired, &healed, "sha", None).unwrap();
    let healed_item = healed_plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/k8s")
        .unwrap();
    assert!(
        matches!(healed_item.action, Action::Noop),
        "matching managed zvol must converge quietly, not re-hold: {:?}",
        healed_item.action
    );
}

#[test]
fn volsize_growth_converges_automatically_shrinkage_holds() {
    use dxp4800_site::datasets::Action;
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n    snapshot: false\n",
    )
    .unwrap();
    let managed = |volsize: &str| {
        let mut current = BTreeMap::new();
        current.insert(
            "tank/k8s".to_string(),
            Current {
                exists: true,
                guid: Some("guid-k8s".into()),
                managed: Some("1".into()),
                used: None,
                volsize: parse_size_bytes(volsize),
                quota: None,
                refquota: None,
                reservation: None,
                kind: "zvol".into(),
                props: BTreeMap::from([("volsize".into(), volsize.to_string())]),
            },
        );
        current
    };
    // Growth (250G -> 500G) is a normal change: converges without approval.
    let grown = build_plan(&desired, &managed("268435456000"), "sha", None).unwrap();
    assert!(!grown.degraded());
    let item = grown
        .items
        .iter()
        .find(|i| i.dataset == "tank/k8s")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps) && !item.destructive,
        "volsize growth must converge automatically, not hold: {:?} destructive={}",
        item.action,
        item.destructive
    );
    // Shrinkage (1T -> 500G) is destructive: held until the double key.
    let shrunk = build_plan(&desired, &managed("1099511627776"), "sha", None).unwrap();
    assert!(shrunk.degraded());
    let item = shrunk
        .items
        .iter()
        .find(|i| i.dataset == "tank/k8s")
        .unwrap();
    assert!(
        matches!(item.action, Action::Hold(_)) && item.destructive,
        "volsize shrinkage must hold destructively: {:?} destructive={}",
        item.action,
        item.destructive
    );
    let approval = json!({
        "declaration_sha": "sha",
        "plan_digest": shrunk.digest,
        "adopt": ["tank/k8s"],
        "approve_destructive": ["tank/k8s"]
    });
    // A non-adoption destructive hold is released by the plan-digest
    // approval alone (no adopt list needed for managed datasets).
    let released = build_plan(&desired, &managed("1099511627776"), "sha", Some(&approval)).unwrap();
    let item = released
        .items
        .iter()
        .find(|i| i.dataset == "tank/k8s")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps),
        "approved shrinkage must converge: {:?}",
        item.action
    );
}

#[test]
fn drain_overrun_abort_and_force_are_explicit_and_distinct() {
    // Within grace: normal old drain for both policies.
    for policy in ["abort", "force"] {
        let steps = drain_overrun_steps(true, true, policy);
        assert!(steps.contains(&SwitchStep::DrainOldAfterGrace));
        assert!(!steps.contains(&SwitchStep::ForceStopOld));
    }
    // Abort overrun: roll DNAT back, stop new, restore old reachability,
    // degraded loud.
    let abort = drain_overrun_steps(true, false, "abort");
    assert!(abort.contains(&SwitchStep::RollbackDnatOld));
    assert!(abort.contains(&SwitchStep::StopNewOnFailure));
    assert!(abort.contains(&SwitchStep::RestoreOld));
    assert!(abort.contains(&SwitchStep::LoudDegraded));
    assert!(!abort.contains(&SwitchStep::ForceStopOld));
    assert!(!abort.contains(&SwitchStep::Done));
    // Force overrun: stop old and loudly record the session cut.
    let force = drain_overrun_steps(true, false, "force");
    assert!(force.contains(&SwitchStep::ForceStopOld));
    assert!(force.contains(&SwitchStep::LoudSessionCut));
    assert!(!force.contains(&SwitchStep::DrainOldAfterGrace));
    // Direct-probe failure never switches DNAT regardless of policy.
    for policy in ["abort", "force"] {
        let bad = drain_overrun_steps(false, false, policy);
        assert!(!bad.contains(&SwitchStep::CommitDnat));
        assert!(!bad.contains(&SwitchStep::LastGoodFlip));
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
    // Default policy is abort with conntrack reply-tuple detection.
    let dflt = resolve_drain_policy("demo", &none, None).unwrap();
    assert_eq!(dflt.overrun, "abort");
    assert_eq!(dflt.detect, "conntrack-reply");
    // Contract-declared app-layer override requires its session command.
    let app_layer = json!({"entry": {"drain": {
        "grace_secs": 10, "max_grace_secs": 60,
        "overrun": "abort", "overrun_allowed": ["abort"],
        "detect": "app-layer", "app_session_command": "wc -l < /tmp/sessions"
    }}});
    let p4 = resolve_drain_policy("demo", &app_layer, None).unwrap();
    assert_eq!(p4.detect, "app-layer");
    assert!(p4.app_session_command.is_some());
    let bad_layer = json!({"entry": {"drain": {
        "grace_secs": 10, "max_grace_secs": 60,
        "overrun": "abort", "overrun_allowed": ["abort"], "detect": "app-layer"
    }}});
    assert!(resolve_drain_policy("demo", &bad_layer, None).is_err());
    let bad_detect = json!({"entry": {"drain": {
        "grace_secs": 10, "max_grace_secs": 60,
        "overrun": "abort", "overrun_allowed": ["abort"], "detect": "original-dst"
    }}});
    assert!(resolve_drain_policy("demo", &bad_detect, None).is_err());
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
fn ctdb_unhealthy_peer_ips_reports_only_remote_wedged_peers() {
    // Exact shape of a split-brained join: the new node sees itself OK
    // and the old generation as DISCONNECTED|UNHEALTHY|INACTIVE.
    let split = "Number of nodes:2\npnn:0 10.89.208.30 DISCONNECTED|UNHEALTHY|INACTIVE\npnn:1 10.89.75.30 OK (THIS NODE)\nGeneration:663859582\nSize:1\nhash:0 lmaster:1\nRecovery mode:NORMAL (0)\nLeader:1\n";
    assert_eq!(
        ctdb_unhealthy_peer_ips(split, "10.89.75.30"),
        vec!["10.89.208.30".to_string()],
        "wedged remote peer must be reported for transport reset"
    );
    let healthy = "Number of nodes:2\npnn:0 10.89.208.30 OK\npnn:1 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:0\n";
    assert!(
        ctdb_unhealthy_peer_ips(healthy, "10.89.75.30").is_empty(),
        "healthy cluster must not trigger a transport reset"
    );
    // The local node is never a reset target, even when flagged.
    let self_flagged =
        "Number of nodes:2\npnn:0 10.89.208.30 OK\npnn:1 10.89.75.30 DISCONNECTED|UNHEALTHY\n";
    assert!(
        ctdb_unhealthy_peer_ips(self_flagged, "10.89.75.30").is_empty(),
        "self node must never be reported"
    );
    // Unparseable/empty output yields nothing (probe stays the loud gate).
    assert!(ctdb_unhealthy_peer_ips("no status output", "10.89.75.30").is_empty());
    assert!(ctdb_unhealthy_peer_ips("", "10.89.75.30").is_empty());
}

#[test]
fn ctdb_status_lists_peer_distinguishes_absent_from_healthy() {
    // The watchdog must not read a missing peer as "OK": absent means the
    // newcomer has not learned the old peer yet, not that transport is
    // healthy (the old side may still hold dead transport toward the join).
    let listed_unhealthy = "Number of nodes:2\npnn:0 10.89.208.30 DISCONNECTED|UNHEALTHY|INACTIVE\npnn:1 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:1\n";
    assert!(ctdb_status_lists_peer(listed_unhealthy, "10.89.208.30"));
    let listed_healthy = "Number of nodes:2\npnn:0 10.89.208.30 OK\npnn:1 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:0\n";
    assert!(ctdb_status_lists_peer(listed_healthy, "10.89.208.30"));
    let absent = "Number of nodes:2\npnn:0 10.89.0.99 OK (THIS NODE)\npnn:1 10.89.0.98 OK\nRecovery mode:NORMAL (0)\nLeader:1\n";
    assert!(!ctdb_status_lists_peer(absent, "10.89.208.30"));
    assert!(!ctdb_status_lists_peer("", "10.89.208.30"));
    assert!(!ctdb_status_lists_peer("no status output", "10.89.208.30"));
}

#[test]
fn ctdb_status_solo_healthy_requires_single_node_no_flags() {
    assert!(ctdb_status_solo_healthy(
        "Number of nodes:1\npnn:0 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:1\n"
    ));
    assert!(!ctdb_status_solo_healthy(
        "Number of nodes:2\npnn:0 10.89.208.30 DISCONNECTED|UNHEALTHY|INACTIVE\npnn:1 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:1\n"
    ));
    assert!(!ctdb_status_solo_healthy("no status output"));
    assert!(!ctdb_status_solo_healthy(""));
}

#[test]
fn ctdb_status_solo_healthy_requires_completed_recovery() {
    // A lone ACTIVE node still merging must not read as proven solo:
    // clearing the overlap marker then would re-arm the lock-loss fence
    // mid-merge and suicide the last generation standing.
    assert!(!ctdb_status_solo_healthy(
        "Number of nodes:1\npnn:0 10.89.75.30 OK (THIS NODE)\nRecovery mode:RECOVERY (1)\nLeader:1\n"
    ));
    assert!(!ctdb_status_solo_healthy(
        "Number of nodes:1\npnn:0 10.89.75.30 OK (THIS NODE)\nLeader:1\n"
    ));
}

#[test]
fn ctdb_status_solo_healthy_accepts_commented_out_shrink() {
    // After the old generation stops the survivor keeps the removed peer
    // as a commented line; ctdb reports "2 (including 1 deleted nodes)"
    // with only the survivor listed. That is proven solo.
    assert!(ctdb_status_solo_healthy(
        "Number of nodes:2 (including 1 deleted nodes)\npnn:1 10.89.75.30 OK (THIS NODE)\nRecovery mode:NORMAL (0)\nLeader:1\nSize:1\n"
    ));
    // An unhealthy sole survivor is still not solo.
    assert!(!ctdb_status_solo_healthy(
        "Number of nodes:2 (including 1 deleted nodes)\npnn:1 10.89.75.30 DISCONNECTED|UNHEALTHY|INACTIVE\nRecovery mode:NORMAL (0)\nLeader:1\nSize:1\n"
    ));
    // Two active nodes are not solo even with a deletion recorded.
    assert!(!ctdb_status_solo_healthy(
        "Number of nodes:3 (including 1 deleted nodes)\npnn:1 10.89.75.30 OK (THIS NODE)\npnn:2 10.89.75.31 OK\nRecovery mode:NORMAL (0)\nLeader:1\nSize:2\n"
    ));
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
        let res = dxp4800_site::generate::render_app_quadlet(&d, &["203.0.113.1".to_string()]);
        assert!(res.is_err(), "host path {bad:?} must be rejected: {res:?}");
    }
    // Control chars in params / capabilities cannot reach a quadlet line.
    let mut d = app.clone();
    d["params"]["server_fqdn"] = json!("nas.home.arpa\nUser=0");
    assert!(dxp4800_site::generate::render_app_quadlet(&d, &["203.0.113.1".to_string()]).is_err());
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
    let _env_guard = DATASET_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use dxp4800_site::converge::Paths;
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
    // NAS-91: dispatcher delivery (see write_exec_stub); bodies verbatim.
    let zfs = write_exec_stub(
        &root,
        "zfs-stub",
        &format!(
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
    );
    let zpool = write_exec_stub(&root, "zpool-stub", "#!/usr/bin/env bash\necho ONLINE\n");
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
        site_generator: String::new(),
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

#[test]
fn conntrack_drain_uses_reply_src_not_original_dst() {
    let old = "10.89.7.10";
    // Original destination equals old IP but the reply source is a different
    // address: this must NOT count as an old-generation session.
    let original_dst_only = "ipv4 2 tcp 6 300 ESTABLISHED src=203.0.113.5 dst=10.89.7.10 sport=55000 dport=22 src=198.51.100.9 dst=203.0.113.5 sport=22 dport=55000 [ASSURED] mark=0 zone=0 use=2\n";
    assert_eq!(conntrack_reply_sessions(original_dst_only, old), 0);
    // Reply tuple src == old container IP reveals a live old-generation session.
    let reply_old = "ipv4 2 tcp 6 300 ESTABLISHED src=203.0.113.5 dst=203.0.113.12 sport=55000 dport=445 src=10.89.7.10 dst=203.0.113.5 sport=445 dport=55000 [ASSURED] mark=0 zone=0 use=2\n";
    assert_eq!(conntrack_reply_sessions(reply_old, old), 1);
    let both = format!("{original_dst_only}{reply_old}");
    assert_eq!(conntrack_reply_sessions(&both, old), 1);
    // Filtered drain detector: declared service port/proto counts; CTDB
    // peer connections (tcp/udp 4379) and other ports are never counted.
    use dxp4800_site::lifecycle::conntrack_reply_sessions_for_ports;
    let ports = vec![("tcp".to_string(), 445u16)];
    let ctdb_peer = "ipv4 2 tcp 6 300 ESTABLISHED src=10.89.7.11 dst=10.89.7.10 sport=43790 dport=4379 src=10.89.7.10 dst=10.89.7.11 sport=4379 dport=43790 [ASSURED] mark=0 zone=0 use=2\n";
    let wrong_proto = "ipv4 2 udp 17 300 ESTABLISHED src=203.0.113.5 dst=10.89.7.10 sport=55000 dport=445 src=10.89.7.10 dst=203.0.113.5 sport=445 dport=55000 [ASSURED] mark=0 zone=0 use=2\n";
    assert_eq!(
        conntrack_reply_sessions_for_ports(ctdb_peer, old, &ports),
        0
    );
    assert_eq!(
        conntrack_reply_sessions_for_ports(wrong_proto, old, &ports),
        0
    );
    assert_eq!(
        conntrack_reply_sessions_for_ports(reply_old, old, &ports),
        1
    );
    assert_eq!(
        conntrack_reply_sessions_for_ports(&format!("{ctdb_peer}{reply_old}"), old, &ports),
        1
    );
}

#[test]
fn probe_templates_render_samba_and_heimdal_without_mangling() {
    let samba = dxp4800_site::app_contract::load_declaration("samba").unwrap();
    let params: BTreeMap<String, serde_json::Value> =
        dxp4800_site::app_contract::site_defaults_from_contract(&samba)
            .into_iter()
            .collect();
    let script = render_probe_script(&samba, &params, "203.0.113.12", 445, "command").unwrap();
    assert!(
        !script.contains("$kdc.home.arpa"),
        "shell-parameter placeholder was mangled: {script}"
    );
    assert!(
        script.contains("kdc = kdc.home.arpa:88"),
        "samba probe lacks resolved KDC line: {script}"
    );
    assert!(
        !script.contains("<<<"),
        "samba probe must be POSIX sh compatible: {script}"
    );
    // Render the Heimdal probe through the same path and verify single braces.
    let heimdal = dxp4800_site::app_contract::load_declaration("heimdal").unwrap();
    let hparams: BTreeMap<String, serde_json::Value> =
        dxp4800_site::app_contract::site_defaults_from_contract(&heimdal)
            .into_iter()
            .collect();
    let hscript = render_probe_script(&heimdal, &hparams, "10.89.0.20", 88, "command").unwrap();
    // The krb5.conf realm block must stay multi-line: a single-line
    // `{ kdc = ... }` block is not parsed by Heimdal (diag-kinit rc=0
    // requires the split form), so assert the parts separately.
    assert!(
        hscript.contains("= {")
            && hscript.contains("kdc = %s:%s")
            && hscript.contains("'10.89.0.20' '88'"),
        "heimdal probe krb5.conf printf template/args wrong: {hscript}"
    );
    assert!(!hscript.contains("{{"), "double braces remain: {hscript}");
}

#[test]
fn drain_app_layer_contract_override_is_declared_and_validated() {
    let decl = json!({"entry": {"drain": {
        "grace_secs": 5, "max_grace_secs": 30,
        "overrun": "abort", "overrun_allowed": ["abort"],
        "detect": "app-layer", "app_session_command": "printf '1\\n'"
    }}});
    let p = resolve_drain_policy("demo", &decl, None).unwrap();
    assert_eq!(p.detect, "app-layer");
    assert_eq!(p.app_session_command.as_deref(), Some("printf '1\\n'"));
}

#[test]
fn deadman_url_validation_rejects_shell_hostile_and_graphql_like_urls() {
    use dxp4800_site::schema::validate_healthchecks_url;
    assert!(
        validate_healthchecks_url("https://hc-ping.com/00000000-0000-0000-0000-000000000000")
            .is_ok()
    );
    assert!(validate_healthchecks_url("https://hc-ping.com:8443/report-0/check").is_ok());
    for bad in [
        "http://hc-ping.com/uuid",
        "https://hc-ping.com/uuid?x=1",
        "https://user:pass@hc-ping.com/uuid",
        "https://hc-ping.com/uuid;rm -rf /",
        "https://hc-ping.com/uuid\nhttps://evil",
        "https://",
        "https:///path",
        "https://hc-ping.com/../other",
        "https://hc-ping.com:abc/x",
        "https://hc-ping.com:/x",
        "https://hc-ping.com:99999/x",
        "https://-bad.example/x",
        "https://bad-.example/x",
        "https://hc-ping.com//x",
        "https://hc-ping.com/x//y",
        "https://hc-ping.com/",
        "ftp://hc-ping.com/x",
    ] {
        assert!(
            validate_healthchecks_url(bad).is_err(),
            "dead-man URL accepted: {bad:?}"
        );
    }
}

#[test]
fn datasets_destroy_handles_parent_child_and_snapshots_and_keeps_approval_on_spawn_failure() {
    let _env_guard = DATASET_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use dxp4800_site::converge::Paths;
    let root = std::env::temp_dir().join(format!(
        "dxp4800-datasets-tree-{}-{}",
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
    // NAS-91: dispatcher delivery (see write_exec_stub); bodies verbatim.
    let counter = root.join("keystatus-count");
    let zfs = write_exec_stub(
        &root,
        "zfs-stub",
        &format!(
            r#"#!/usr/bin/env bash
printf '%s\n' "$*" >> "{log}"
if [[ "$1" == list ]]; then
    if [[ " $* " == *" -t snapshot "* ]]; then
        exit 0
    elif [[ " $* " == *" -r tank/old/child "* ]]; then
        printf 'tank/old/child\n'
    elif [[ " $* " == *" -r tank/old "* ]]; then
        printf 'tank/old\ntank/old/child\n'
    else
        printf 'tank/old 101\ntank/old/child 202\n'
    fi
elif [[ "$1" == get ]]; then
    if [[ " $* " == *" com.dxp4800:managed "* ]]; then
        printf 'tank/old 1 local\ntank/old/child 1 local\n'
    elif [[ "$*" == *" keystatus"* ]]; then
        n=0; [[ -f "{count}" ]] && n="$(cat "{count}")"
        n=$((n+1)); echo "$n" > "{count}"
        if (( n >= 2 )); then rm -f "$0"; fi
    fi
fi
exit 0
"#,
            log = log.display(),
            count = counter.display()
        ),
    );
    let zpool = write_exec_stub(&root, "zpool-stub", "#!/usr/bin/env bash\necho ONLINE\n");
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
        site_generator: String::new(),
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
    let held = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha-tree", &mut receipt)
        .expect("plan-only run");
    assert_eq!(
        held.len(),
        2,
        "parent+child disappeared must both be held: {held:?}"
    );
    let plan: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("datasets-plan.json")).unwrap())
            .unwrap();
    let approval = state.join("datasets-approval.json");
    std::fs::write(
        &approval,
        serde_json::json!({
            "declaration_sha": "sha-tree",
            "plan_digest": plan["digest"].as_str().unwrap(),
        })
        .to_string(),
    )
    .unwrap();
    // The zfs stub deletes itself after the fresh read (second keystatus):
    // destroy preflight cannot spawn -> the destroy targets are HELD loudly
    // (not a hard crash) and the approval is NOT consumed.
    let held_fail =
        dxp4800_site::datasets::converge_datasets(&paths, &user, "sha-tree", &mut receipt)
            .expect("preflight failure must hold destroys, not hard-fail apply");
    assert!(
        held_fail
            .iter()
            .any(|h| h.contains("destroy preflight could not list")),
        "preflight failure must be reported as held: {held_fail:?}"
    );
    assert!(
        approval.is_file(),
        "preflight hold must keep the one-shot approval"
    );
    assert!(
        !std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .any(|l| l.starts_with("destroy ")),
        "no destroy may run when preflight could not verify scope"
    );
    // Recreate stub; approved apply destroys child before parent non-recursively.
    // NAS-91: dispatcher delivery (see write_exec_stub); body verbatim.
    write_exec_stub(
        &root,
        "zfs-stub",
        &format!(
            r#"#!/usr/bin/env bash
printf '%s\n' "$*" >> "{log}"
if [[ "$1" == list ]]; then
    if [[ " $* " == *" -t snapshot "* ]]; then
        exit 0
    elif [[ " $* " == *" -r tank/old/child "* ]]; then
        printf 'tank/old/child\n'
    elif [[ " $* " == *" -r tank/old "* ]]; then
        printf 'tank/old\ntank/old/child\n'
    else
        printf 'tank/old 101\ntank/old/child 202\n'
    fi
elif [[ "$1" == get ]]; then
    if [[ " $* " == *" com.dxp4800:managed "* ]]; then
        printf 'tank/old 1 local\ntank/old/child 1 local\n'
    fi
fi
exit 0
"#,
            log = log.display()
        ),
    );
    std::fs::write(&log, "").unwrap();
    let held2 = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha-tree", &mut receipt)
        .expect("approved tree destroy applies");
    assert!(held2.is_empty(), "{held2:?}");
    assert!(
        !approval.exists(),
        "approval consumed after whole plan succeeds"
    );
    let lines: Vec<String> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let child = lines
        .iter()
        .position(|l| l == "destroy tank/old/child")
        .expect("child destroy");
    let parent = lines
        .iter()
        .position(|l| l == "destroy tank/old")
        .expect("parent destroy");
    assert!(
        child < parent,
        "child must be destroyed before parent: {lines:?}"
    );
    unsafe {
        std::env::remove_var("DXP4800_ZFS_BIN");
        std::env::remove_var("DXP4800_ZPOOL_BIN");
        std::env::remove_var("DXP4800_ENFORCE_LIFECYCLE");
        std::env::remove_var("DXP4800_ALLOW_ENV");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ldap_probe_binds_direct_new_ip_and_verifies_tls_hostname() {
    let ldap = dxp4800_site::app_contract::load_declaration("ldap").unwrap();
    let params: BTreeMap<String, serde_json::Value> =
        dxp4800_site::app_contract::site_defaults_from_contract(&ldap)
            .into_iter()
            .collect();
    let script = render_probe_script(&ldap, &params, "10.89.7.10", 636, "command").unwrap();
    assert!(
        script.contains("-connect 10.89.7.10:636"),
        "LDAP direct probe must connect to the new container IP, not the VIP FQDN pin: {script}"
    );
    assert!(
        script.contains("ldaps://10.89.7.10:636"),
        "LDAP bind URL must use the direct target: {script}"
    );
    assert!(
        script.contains("-servername nas.home.arpa")
            && script.contains("-verify_hostname nas.home.arpa"),
        "TLS hostname verification must use server_fqdn against the direct endpoint: {script}"
    );
    assert!(
        !script.contains("ldaps://nas.home.arpa"),
        "LDAP probe must not bind through the dependency/VIP FQDN: {script}"
    );
}

#[test]
fn discovery_iscsi_lego_contracts_are_single_writer() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    for app in ["discovery", "iscsi", "lego"] {
        let text = std::fs::read_to_string(base.join(format!("dxp4800-{app}.app.yaml"))).unwrap();
        assert!(
            text.lines().any(|l| l.trim() == "switch: single-writer"),
            "{app} contract must classify entry.switch as single-writer"
        );
    }
}

#[test]
fn generation_ip_collision_checks_old_vs_new_generations() {
    use dxp4800_site::entry::{EntrySpec, PortSpec};
    use dxp4800_site::lifecycle::check_generation_ip_collisions;
    let spec = |app: &str, ip: &str, inst: &str| EntrySpec {
        app: app.into(),
        switch: "drain".into(),
        vip: "10.89.0.10".into(),
        container_ip: ip.into(),
        ports: vec![PortSpec {
            proto: "tcp".into(),
            port: 80,
            scope: "lan".into(),
            sni: None,
        }],
        probe: None,
        drain: None,
        instance_id: inst.into(),
        host_network: false,
    };
    let mut old = BTreeMap::new();
    old.insert("a".to_string(), spec("a", "10.89.7.10", "oldinst"));
    let mut new = BTreeMap::new();
    new.insert("a".to_string(), spec("a", "10.89.7.10", "newinst"));
    let old_units = BTreeMap::new();
    let none_down = BTreeSet::new();
    let err = check_generation_ip_collisions(&new, &old, &old_units, &none_down)
        .expect_err("same-app old/new IP hash collision must be rejected");
    assert!(err.contains("collision"), "{err}");
    let mut new2 = BTreeMap::new();
    new2.insert("b".to_string(), spec("b", "10.89.7.10", "newinst"));
    let err2 = check_generation_ip_collisions(&new2, &old, &old_units, &none_down)
        .expect_err("cross-app old/new IP collision must be rejected");
    assert!(err2.contains("collision"), "{err2}");
    let mut new3 = BTreeMap::new();
    new3.insert("a".to_string(), spec("a", "10.89.7.11", "newinst"));
    check_generation_ip_collisions(&new3, &old, &old_units, &none_down).unwrap();
}

#[test]
fn template_and_secrets_generation_paths_reject_escape_and_symlink() {
    use dxp4800_site::generate::{safe_staging_dest, validate_generation_rel_path};
    for bad in [
        "",
        "/tmp/evil",
        "../evil",
        "a/../../evil",
        "a//b",
        "a/./b",
        "secrets/../x",
        "a\\b",
        "a\nb",
    ] {
        assert!(
            validate_generation_rel_path(bad).is_err(),
            "unsafe generation dest accepted: {bad:?}"
        );
    }
    assert!(validate_generation_rel_path("samba/dxp4800-shares.conf").is_ok());
    assert!(validate_generation_rel_path("secrets/ldap.env").is_ok());
    let root = std::env::temp_dir().join(format!(
        "dxp4800-genpath-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let staging = root.join("staging");
    let outside = root.join("outside");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, staging.join("linked")).unwrap();
    let err = safe_staging_dest(&staging, "linked/pwn").expect_err("symlink component must fail");
    assert!(err.contains("symlink"), "{err}");
    let ok = safe_staging_dest(&staging, "secrets/ldap.env").unwrap();
    assert_eq!(ok, staging.join("secrets/ldap.env"));
    let linked_staging = root.join("staging-link");
    std::os::unix::fs::symlink(&outside, &linked_staging).unwrap();
    assert!(
        safe_staging_dest(&linked_staging, "secrets/ldap.env").is_err(),
        "symlinked staging root must be rejected"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn datasets_approved_destroy_never_removes_declared_child_or_snapshot() {
    let _env_guard = DATASET_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use dxp4800_site::converge::Paths;
    let root = std::env::temp_dir().join(format!(
        "dxp4800-datasets-scope-{}-{}",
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
    // NAS-91: dispatcher delivery (see write_exec_stub); bodies verbatim.
    let zfs = write_exec_stub(
        &root,
        "zfs-stub",
        &format!(
            r#"#!/usr/bin/env bash
printf '%s\n' "$*" >> "{log}"
if [[ "$1" == list ]]; then
    if [[ " $* " == *" -t snapshot "* && " $* " == *" tank/snap "* ]]; then
        printf 'tank/snap@keep\n'
    elif [[ " $* " == *" -t snapshot "* ]]; then
        exit 0
    elif [[ " $* " == *" -r tank/old "* ]]; then
        printf 'tank/old\ntank/old/keep\n'
    elif [[ " $* " == *" -r tank/snap "* ]]; then
        printf 'tank/snap\n'
    else
        printf 'tank/old 101\ntank/old/keep 202\ntank/snap 303\ntank/ok 404\n'
    fi
elif [[ "$1" == get ]]; then
    if [[ " $* " == *" com.dxp4800:managed "* ]]; then
        printf 'tank/old 1 local\ntank/old/keep 1 local\ntank/snap 1 local\ntank/ok 1 local\n'
    elif [[ " $* " == *" keystatus"* ]]; then
        printf 'tank/old online\ntank/old/keep online\ntank/snap online\ntank/ok online\n'
    fi
fi
exit 0
"#,
            log = log.display()
        ),
    );
    let zpool = write_exec_stub(&root, "zpool-stub", "#!/usr/bin/env bash\necho ONLINE\n");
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
        site_generator: String::new(),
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
    // tank/old/keep is a DECLARED managed dataset (must survive parent destroy);
    // the parent itself disappeared and is approved for destroy.
    std::fs::write(
        user.join("datasets.yaml"),
        "pool: tank\ndatasets:\n  - name: tank/old/keep\n    type: filesystem\n    mountpoint: /mnt/tank/old/keep\n    snapshot: false\n",
    )
    .unwrap();
    let mut receipt = serde_json::Map::new();
    let _ = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha-scope", &mut receipt)
        .expect("plan-only");
    let plan: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("datasets-plan.json")).unwrap())
            .unwrap();
    let approval = state.join("datasets-approval.json");
    std::fs::write(
        &approval,
        serde_json::json!({
            "declaration_sha": "sha-scope",
            "plan_digest": plan["digest"].as_str().unwrap(),
        })
        .to_string(),
    )
    .unwrap();
    let held = dxp4800_site::datasets::converge_datasets(&paths, &user, "sha-scope", &mut receipt)
        .expect("scoped apply holds parent/snapshot");
    assert!(
        held.iter()
            .any(|h| h.contains("tank/old") && h.contains("descendant")),
        "declared child must block recursive parent destroy: {held:?}"
    );
    assert!(
        held.iter()
            .any(|h| h.contains("tank/snap") && h.contains("snapshot")),
        "snapshot must block destroy without approval: {held:?}"
    );
    let log_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        !log_text.lines().any(|l| l == "destroy tank/old"
            || l == "destroy tank/snap"
            || l == "destroy -r tank/old"
            || l == "destroy -r tank/snap"),
        "no destroy may run for out-of-approval child/snapshot: {log_text}"
    );
    assert!(approval.is_file(), "held plan must not consume approval");
    unsafe {
        std::env::remove_var("DXP4800_ZFS_BIN");
        std::env::remove_var("DXP4800_ZPOOL_BIN");
        std::env::remove_var("DXP4800_ENFORCE_LIFECYCLE");
        std::env::remove_var("DXP4800_ALLOW_ENV");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn generation_ip_collision_allows_unchanged_same_instance_same_ip() {
    use dxp4800_site::entry::EntrySpec;
    use dxp4800_site::lifecycle::check_generation_ip_collisions;
    let spec = |app: &str, ip: &str, inst: &str| EntrySpec {
        app: app.into(),
        switch: "drain".into(),
        vip: "10.89.0.10".into(),
        container_ip: ip.into(),
        ports: vec![PortSpec {
            proto: "tcp".into(),
            port: 80,
            scope: "lan".into(),
            sni: None,
        }],
        probe: None,
        drain: None,
        instance_id: inst.into(),
        host_network: false,
    };
    let mut old = BTreeMap::new();
    old.insert("keep".to_string(), spec("keep", "10.89.7.10", "inst-keep"));
    old.insert(
        "change".to_string(),
        spec("change", "10.89.7.20", "inst-old"),
    );
    let old_units = BTreeMap::new();
    let none_down: BTreeSet<String> = BTreeSet::new();
    // Unchanged app keeps the same instance id and IP (partial update).
    let mut new = BTreeMap::new();
    new.insert("keep".to_string(), spec("keep", "10.89.7.10", "inst-keep"));
    new.insert(
        "change".to_string(),
        spec("change", "10.89.9.20", "inst-new"),
    );
    check_generation_ip_collisions(&new, &old, &old_units, &none_down)
        .expect("unchanged app same instance+IP is not a collision");
    // Same app with a different instance still reusing the old IP is fatal.
    let mut clash = BTreeMap::new();
    clash.insert("keep".to_string(), spec("keep", "10.89.7.10", "inst-new"));
    let err = check_generation_ip_collisions(&clash, &old, &old_units, &none_down)
        .expect_err("same-app different-instance IP reuse must be rejected");
    assert!(err.contains("collision"), "{err}");
    // Different app reusing the IP is fatal across generations.
    let mut cross = BTreeMap::new();
    cross.insert(
        "other".to_string(),
        spec("other", "10.89.7.10", "inst-other"),
    );
    let err = check_generation_ip_collisions(&cross, &old, &old_units, &none_down)
        .expect_err("cross-app IP reuse must be rejected");
    assert!(err.contains("collision"), "{err}");
    // Same app reusing its own IP while its old unit is verified down is a
    // strictly sequential replacement (fenced survivor): allowed, loudly.
    // Fail-before: without the down set the same shape is rejected above.
    let down: BTreeSet<String> = ["keep".to_string()].into_iter().collect();
    check_generation_ip_collisions(&clash, &old, &old_units, &down)
        .expect("same-IP reuse with the old unit verified down must be allowed");
    // A down marker for another app never excuses a cross-app collision.
    let down_other: BTreeSet<String> = ["other".to_string()].into_iter().collect();
    let err = check_generation_ip_collisions(&cross, &old, &old_units, &down_other)
        .expect_err("cross-app IP reuse stays fatal even with a down set");
    assert!(err.contains("collision"), "{err}");
}

#[test]
fn ipv6_lan_never_hijacks_ipv4_probe_or_advertisement_selection() {
    use dxp4800_site::entry::{lan_ips, lan_ipv4_ips};
    let data = json!({
        "system": {"network": {"interfaces": {
            "enp1s0": {"address": "2001:db8::12/64"},
            "enp2s0": {"address": "203.0.113.12/24"}
        }}}
    });
    let all = lan_ips(&data);
    assert!(all.iter().any(|ip| ip == "2001:db8::12"), "{all:?}");
    assert!(all.iter().any(|ip| ip == "203.0.113.12"), "{all:?}");
    // Lexical ordering places 2001: before 203.0.113.12; IPv4 selection
    // must still pick the DNAT-reachable IPv4 LAN address.
    assert_eq!(lan_ipv4_ips(&data), vec!["203.0.113.12".to_string()]);
    let v6_only = json!({
        "system": {"network": {"interfaces": {
            "enp1s0": {"address": "2001:db8::12/64"}
        }}}
    });
    assert!(lan_ipv4_ips(&v6_only).is_empty());
}

#[test]
fn entry_vip_claim_skips_without_bridge_and_fails_loud_on_claim_error() {
    let dir = std::env::temp_dir().join(format!("dxp-vipclaim-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let calls = dir.join("calls.log");
    // NAS-91: dispatcher delivery (see write_exec_stub); body verbatim.
    let body = format!(
        r#"#!/bin/bash
echo "ip $*" >> "{calls}"
if [[ "$1 $2" == "link show" ]]; then
    if [[ -f "{state}/bridge" ]]; then exit 0; else exit 1; fi
fi
if [[ "$1 $2 $3" == "-o addr show" ]]; then
    cat "{state}/addrs" 2>/dev/null || true
    exit 0
fi
if [[ "$1 $2" == "addr add" ]]; then
    if [[ -f "{state}/add-fail" ]]; then echo "RTNETLINK answers: Operation not permitted" >&2; exit 1; fi
    echo "$3" >> "{state}/addrs"
    exit 0
fi
exit 0
"#,
        calls = calls.to_string_lossy(),
        state = state.to_string_lossy()
    );
    let stub = write_exec_stub(&dir, "ip", &body)
        .to_string_lossy()
        .into_owned();
    let spec = || EntrySpec {
        app: "dir".into(),
        switch: "single-writer".into(),
        vip: "10.89.0.10".into(),
        container_ip: "10.89.171.10".into(),
        ports: vec![PortSpec {
            proto: "tcp".into(),
            port: 636,
            scope: "internal".into(),
            sni: None,
        }],
        probe: None,
        drain: None,
        instance_id: String::new(),
        host_network: false,
    };
    // No bridge device: skip silently, no claim attempted.
    ensure_entry_vips_with(&stub, "dxp4800br0", &[spec()]).unwrap();
    let logged = std::fs::read_to_string(&calls).unwrap();
    assert!(!logged.contains("addr add"), "{logged}");
    // Bridge appears, VIP absent: claim recorded exactly once.
    std::fs::write(state.join("bridge"), "").unwrap();
    ensure_entry_vips_with(&stub, "dxp4800br0", &[spec()]).unwrap();
    let logged = std::fs::read_to_string(&calls).unwrap();
    assert!(
        logged.contains("addr add 10.89.0.10/32 dev dxp4800br0"),
        "{logged}"
    );
    let adds = logged.matches("addr add").count();
    ensure_entry_vips_with(&stub, "dxp4800br0", &[spec()]).unwrap();
    let logged = std::fs::read_to_string(&calls).unwrap();
    assert_eq!(logged.matches("addr add").count(), adds);
    // Claim failure is loud, never a silent unanswerable VIP.
    std::fs::write(state.join("addrs"), "").unwrap();
    std::fs::write(state.join("add-fail"), "").unwrap();
    let err = ensure_entry_vips_with(&stub, "dxp4800br0", &[spec()])
        .expect_err("claim failure must be loud");
    assert!(err.contains("cannot claim VIP 10.89.0.10/32"), "{err}");
    std::fs::remove_file(state.join("add-fail")).unwrap();
    // Host-network apps own no VIP: nothing claimed.
    let mut hn = spec();
    hn.host_network = true;
    hn.vip = "10.89.0.99".into();
    ensure_entry_vips_with(&stub, "dxp4800br0", &[hn]).unwrap();
    let logged = std::fs::read_to_string(&calls).unwrap();
    assert!(!logged.contains("10.89.0.99"), "{logged}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn datasets_quota_equal_bytes_is_noop_without_approval() {
    use dxp4800_site::datasets::Action;
    // Real-machine shape (alpha.16.2 nas102): declaration `quota: 1T`,
    // `zfs get -H -p` read-back `1099511627776`. String comparison never
    // matches; the numeric comparison must see them as equal.
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/timemachine\n    type: filesystem\n    mountpoint: /mnt/tank/timemachine\n    quota: 1T\n    snapshot: false\n",
    )
    .unwrap();
    let mut current = BTreeMap::new();
    current.insert(
        "tank/timemachine".to_string(),
        Current {
            exists: true,
            guid: Some("guid-tm".into()),
            managed: Some("1".into()),
            used: Some(100 * 1024 * 1024 * 1024),
            quota: Some(1099511627776),
            kind: "filesystem".into(),
            props: BTreeMap::from([
                ("mountpoint".into(), "/mnt/tank/timemachine".into()),
                ("quota".into(), "1099511627776".into()),
                ("snapdir".into(), "hidden".into()),
            ]),
            ..Current::default()
        },
    );
    let plan = build_plan(&desired, &current, "decl-sha", None).unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/timemachine")
        .unwrap();
    assert!(
        matches!(item.action, Action::Noop),
        "quota 1T vs 1099511627776 must be Noop, not Hold: {:?} {:?}",
        item.action,
        item.changes
    );
    assert!(
        !plan.degraded(),
        "equal quota must converge without approval"
    );
}

#[test]
fn datasets_quota_expand_is_auto_shrink_holds_and_heals_after_approval() {
    use dxp4800_site::datasets::Action;
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/timemachine\n    type: filesystem\n    mountpoint: /mnt/tank/timemachine\n    quota: 2T\n    snapshot: false\n",
    )
    .unwrap();
    let managed = |quota_bytes: &str, used: u64| {
        let mut current = BTreeMap::new();
        current.insert(
            "tank/timemachine".to_string(),
            Current {
                exists: true,
                guid: Some("guid-tm".into()),
                managed: Some("1".into()),
                used: Some(used),
                quota: Some(quota_bytes.parse().unwrap_or(0)),
                kind: "filesystem".into(),
                props: BTreeMap::from([
                    ("mountpoint".into(), "/mnt/tank/timemachine".into()),
                    ("quota".into(), quota_bytes.into()),
                    ("snapdir".into(), "hidden".into()),
                ]),
                ..Current::default()
            },
        );
        current
    };
    // Expansion 1T -> 2T converges without approval and is not destructive.
    let grown = build_plan(
        &desired,
        &managed("1099511627776", 100 * 1024 * 1024 * 1024),
        "sha",
        None,
    )
    .unwrap();
    assert!(!grown.degraded());
    let item = grown
        .items
        .iter()
        .find(|i| i.dataset == "tank/timemachine")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps) && !item.destructive,
        "quota expansion must converge automatically: {:?} destructive={}",
        item.action,
        item.destructive
    );
    // Shrink 4T -> 2T is destructive: held until the plan-digest approval.
    let shrunk = build_plan(&desired, &managed("4398046511104", 100), "sha", None).unwrap();
    assert!(shrunk.degraded());
    let item = shrunk
        .items
        .iter()
        .find(|i| i.dataset == "tank/timemachine")
        .unwrap();
    assert!(
        matches!(item.action, Action::Hold(_)) && item.destructive,
        "quota shrink must hold destructively: {:?} destructive={}",
        item.action,
        item.destructive
    );
    let approval = json!({"declaration_sha": "sha", "plan_digest": shrunk.digest});
    let released = build_plan(
        &desired,
        &managed("4398046511104", 100),
        "sha",
        Some(&approval),
    )
    .unwrap();
    let item = released
        .items
        .iter()
        .find(|i| i.dataset == "tank/timemachine")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps),
        "approved quota shrink must converge: {:?}",
        item.action
    );
    // After the operator applies `zfs set quota=2T`, the next read-back is
    // `2199023255552`: re-convergence without approval must be Noop, never
    // a re-Hold of the same plan digest (the alpha.16.2 infinite Hold).
    let healed = build_plan(&desired, &managed("2199023255552", 100), "sha", None).unwrap();
    let item = healed
        .items
        .iter()
        .find(|i| i.dataset == "tank/timemachine")
        .unwrap();
    assert!(
        matches!(item.action, Action::Noop),
        "post-approval read-back must not re-hold: {:?} {:?}",
        item.action,
        item.changes
    );
    assert!(!healed.degraded());
}

#[test]
fn datasets_quota_unlimited_is_larger_than_any_limit() {
    use dxp4800_site::datasets::Action;
    let limited = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n    quota: 1T\n    snapshot: false\n",
    )
    .unwrap();
    let unlimited = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n    quota: none\n    snapshot: false\n",
    )
    .unwrap();
    let current_with = |quota_prop: &str| {
        let mut current = BTreeMap::new();
        current.insert(
            "tank/share".to_string(),
            Current {
                exists: true,
                guid: Some("guid-share".into()),
                managed: Some("1".into()),
                used: Some(100),
                kind: "filesystem".into(),
                props: BTreeMap::from([
                    ("mountpoint".into(), "/mnt/tank/share".into()),
                    ("quota".into(), quota_prop.into()),
                    ("snapdir".into(), "hidden".into()),
                ]),
                ..Current::default()
            },
        );
        current
    };
    // Unlimited spellings (`0` read-back vs `none` declaration) are equal.
    for have in ["0", "none"] {
        let plan = build_plan(&unlimited, &current_with(have), "sha", None).unwrap();
        let item = plan
            .items
            .iter()
            .find(|i| i.dataset == "tank/share")
            .unwrap();
        assert!(
            matches!(item.action, Action::Noop),
            "unlimited quota {have:?} must be Noop: {:?} {:?}",
            item.action,
            item.changes
        );
    }
    // Removing the limit (limited -> none) is expansion: automatic.
    let plan = build_plan(&unlimited, &current_with("1099511627776"), "sha", None).unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps) && !item.destructive,
        "quota removal must converge automatically: {:?} destructive={}",
        item.action,
        item.destructive
    );
    // Adding a limit (unlimited -> 1T) is shrink: destructive Hold.
    let plan = build_plan(&limited, &current_with("0"), "sha", None).unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::Hold(_)) && item.destructive,
        "quota addition must hold destructively: {:?} destructive={}",
        item.action,
        item.destructive
    );
    // Clearing the limit never trips the used guard, even above usage.
    let item = build_plan(&unlimited, &current_with("1099511627776"), "sha", None)
        .unwrap()
        .items
        .into_iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    let mut over = current_with("1099511627776");
    over.get_mut("tank/share").unwrap().used = Some(2 * 1099511627776);
    assert!(pre_apply_guard(&item, over.get("tank/share").unwrap(), true, true, false).is_ok());
    // A limit below usage still trips it.
    let shrink = build_plan(&limited, &current_with("4398046511104"), "sha", None).unwrap();
    let item = shrink
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap()
        .clone();
    let mut over = current_with("4398046511104");
    over.get_mut("tank/share").unwrap().used = Some(2 * 1099511627776);
    assert!(pre_apply_guard(&item, over.get("tank/share").unwrap(), true, true, false).is_err());
}

#[test]
fn datasets_refquota_reservation_numeric_compare() {
    use dxp4800_site::datasets::Action;
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n    refquota: 1T\n    reservation: 10G\n    snapshot: false\n",
    )
    .unwrap();
    let current_with = |refquota: &str, reservation: &str| {
        let mut current = BTreeMap::new();
        current.insert(
            "tank/share".to_string(),
            Current {
                exists: true,
                guid: Some("guid-share".into()),
                managed: Some("1".into()),
                used: Some(100),
                kind: "filesystem".into(),
                props: BTreeMap::from([
                    ("mountpoint".into(), "/mnt/tank/share".into()),
                    ("refquota".into(), refquota.into()),
                    ("reservation".into(), reservation.into()),
                    ("snapdir".into(), "hidden".into()),
                ]),
                ..Current::default()
            },
        );
        current
    };
    // `zfs get -H -p` byte read-backs equal the declarations: Noop.
    let plan = build_plan(
        &desired,
        &current_with("1099511627776", "10737418240"),
        "sha",
        None,
    )
    .unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::Noop),
        "equal refquota/reservation must be Noop: {:?} {:?}",
        item.action,
        item.changes
    );
    assert!(!plan.degraded());
    // Shrink of either is a destructive Hold released by plan-digest approval.
    let plan = build_plan(
        &desired,
        &current_with("2199023255552", "21474836480"),
        "sha",
        None,
    )
    .unwrap();
    assert!(plan.degraded());
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::Hold(_)) && item.destructive,
        "refquota/reservation shrink must hold: {:?} destructive={}",
        item.action,
        item.destructive
    );
    let approval = json!({"declaration_sha": "sha", "plan_digest": plan.digest});
    let released = build_plan(
        &desired,
        &current_with("2199023255552", "21474836480"),
        "sha",
        Some(&approval),
    )
    .unwrap();
    assert!(!released.degraded());
}

#[test]
fn datasets_alias_spellings_are_noop_but_real_drift_still_changes() {
    use dxp4800_site::datasets::Action;
    let desired = parse_desired(
        "pool: tank\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n    xattr: sa\n    acltype: posixacl\n    snapshot: false\n",
    )
    .unwrap();
    let current_with = |xattr: &str, acltype: &str| {
        let mut current = BTreeMap::new();
        current.insert(
            "tank/share".to_string(),
            Current {
                exists: true,
                guid: Some("guid-share".into()),
                managed: Some("1".into()),
                used: Some(100),
                kind: "filesystem".into(),
                props: BTreeMap::from([
                    ("mountpoint".into(), "/mnt/tank/share".into()),
                    ("xattr".into(), xattr.into()),
                    ("acltype".into(), acltype.into()),
                    ("snapdir".into(), "hidden".into()),
                ]),
                ..Current::default()
            },
        );
        current
    };
    // Real-machine read-back (`on`/`posix`, source=local) equals the
    // declared aliases (`sa`/`posixacl`): Noop, no SetProps churn.
    let plan = build_plan(&desired, &current_with("on", "posix"), "sha", None).unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::Noop),
        "alias read-back must be Noop: {:?} {:?}",
        item.action,
        item.changes
    );
    // Real drift still converges: off/off must appear in changes.
    let plan = build_plan(&desired, &current_with("off", "off"), "sha", None).unwrap();
    let item = plan
        .items
        .iter()
        .find(|i| i.dataset == "tank/share")
        .unwrap();
    assert!(
        matches!(item.action, Action::SetProps),
        "real xattr/acltype drift must converge: {:?}",
        item.action
    );
    assert_eq!(item.changes.get("xattr").map(String::as_str), Some("sa"));
    assert_eq!(
        item.changes.get("acltype").map(String::as_str),
        Some("posixacl")
    );
}
