use dxp4800_queue::dedup::{DedupDecision, DedupEngine};
use dxp4800_queue::server::Core;
use dxp4800_queue::spool::{Message, SPOOL_SCHEMA, Spool, SpoolLimits};
use dxp4800_queue::{QueueConfig, RateLimitConfig, Routing, route_channels};
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "dxp4800-queue-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn msg(id: &str, severity: u8, at: u64) -> Message {
    Message {
        schema_version: SPOOL_SCHEMA,
        id: id.to_string(),
        created_at: format!("2026-12-18T00:00:{at:02}Z"),
        source: "test".into(),
        severity,
        subject: "S".into(),
        body: "B".into(),
        dedup_key: "tank:state:UNAVAIL".into(),
        expires_at: None,
        event_kind: None,
        correlation_group: None,
        targets: vec![],
        channels: vec![],
    }
}

#[test]
fn enqueue_ack_roundtrip_and_idempotent_retry() {
    let root = tmp("roundtrip");
    let spool = Spool::new(&root).unwrap();
    let m = msg("m1", 3, 1);
    let (id, created) = spool.enqueue(&m, "gmail", 100).unwrap();
    assert!(created);
    assert!(
        spool
            .dir("new")
            .read_dir()
            .unwrap()
            .any(|e| e.unwrap().path().is_file())
    );
    let (id2, created2) = spool.enqueue(&m, "gmail", 101).unwrap();
    assert_eq!(id, id2);
    assert!(!created2);
    let c = spool.claim_oldest("gmail", 60, 102, 102).unwrap().unwrap();
    assert_eq!(c.message.id, "m1");
    assert!(spool.claim_oldest("gmail", 60, 103, 103).unwrap().is_none());
    spool.ack(&c).unwrap();
    assert!(spool.is_delivered(&id));
    assert!(spool.dir("cur").read_dir().unwrap().next().is_none());
    let (_, created3) = spool.enqueue(&m, "gmail", 104).unwrap();
    assert!(!created3);
}

#[test]
fn lease_expiry_redelivery_is_guarded_by_success_record() {
    let root = tmp("lease");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("m2", 2, 1), "line", 100).unwrap();
    let c = spool.claim_oldest("line", 10, 100, 100).unwrap().unwrap();
    spool.ack(&c).unwrap();
    let delivered = spool.dir("delivered").join("m2--line.json");
    assert!(delivered.is_file());
    assert!(spool.claim_oldest("line", 10, 200, 200).unwrap().is_none());
}

#[test]
fn transient_failure_backoff_then_dead_after_max_attempts() {
    let root = tmp("fail");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("m3", 2, 1), "line", 100).unwrap();
    let c = spool.claim_oldest("line", 10, 100, 100).unwrap().unwrap();
    spool.fail(&c, false, 2, 100, 30).unwrap();
    assert!(spool.claim_oldest("line", 10, 110, 110).unwrap().is_none());
    let c = spool.claim_oldest("line", 10, 140, 140).unwrap().unwrap();
    assert_eq!(c.attempts, 1);
    spool.fail(&c, false, 2, 140, 30).unwrap();
    assert!(spool.claim_oldest("line", 10, 999, 999).unwrap().is_none());
    assert_eq!(spool.dir("dead").read_dir().unwrap().count(), 1);
}

#[test]
fn oldest_is_delivered_before_newer_per_channel() {
    let root = tmp("order");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("old", 1, 1), "gmail", 100).unwrap();
    spool.enqueue(&msg("new", 1, 2), "gmail", 101).unwrap();
    let c = spool.claim_oldest("gmail", 60, 102, 102).unwrap().unwrap();
    assert_eq!(c.message.id, "old");
}

#[test]
fn dedup_clear_rearms_and_severity_or_target_expansion_passes() {
    let root = tmp("dedup");
    let path = root.join("dedup.json");
    let mut eng = DedupEngine::load(&path);
    let mut m = msg("d1", 1, 1);
    assert!(matches!(
        eng.process(&m, 100),
        DedupDecision::Deliver { .. }
    ));
    m.id = "d2".into();
    assert!(matches!(
        eng.process(&m, 101),
        DedupDecision::Fold { folded: 1, .. }
    ));
    m.id = "d3".into();
    m.severity = 2;
    assert!(matches!(
        eng.process(&m, 102),
        DedupDecision::Deliver {
            folded_previous: 1,
            ..
        }
    ));
    m.id = "d4".into();
    m.targets = vec!["app:samba".into()];
    assert!(matches!(
        eng.process(&m, 103),
        DedupDecision::Deliver {
            folded_previous: 0,
            ..
        }
    ));
    m.id = "d5".into();
    m.event_kind = Some("clear".into());
    assert!(matches!(
        eng.process(&m, 104),
        DedupDecision::Deliver { .. }
    ));
    m.event_kind = None;
    m.id = "d6".into();
    assert!(matches!(
        eng.process(&m, 105),
        DedupDecision::Deliver { .. }
    ));
    eng.save(&path).unwrap();
    assert!(path.is_file());
}

#[test]
fn expiry_returns_cur_to_new_and_routing_uses_site_rules() {
    let root = tmp("expire");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("e1", 4, 1), "gmail", 100).unwrap();
    let c = spool.claim_oldest("gmail", 10, 100, 100).unwrap().unwrap();
    assert_eq!(c.channel, "gmail");
    spool.expire_leases(200).unwrap();
    assert_eq!(spool.dir("cur").read_dir().unwrap().count(), 0);
    assert_eq!(spool.dir("new").read_dir().unwrap().count(), 1);
    let routing = Routing {
        default_channels: vec!["line".into()],
        rules: vec![dxp4800_queue::routing::Rule {
            source: Some("zed".into()),
            severity_min: 3,
            severity_max: None,
            channels: vec!["gmail".into()],
        }],
        window_secs: None,
    };
    let mut m = msg("r1", 3, 1);
    m.source = "zed".into();
    assert_eq!(route_channels(&routing, &m), vec!["gmail".to_string()]);
    m.source = "other".into();
    assert_eq!(route_channels(&routing, &m), vec!["line".to_string()]);
    let metrics = spool.metrics(250);
    assert!(metrics.queued >= 1);
}

fn core_fixture(name: &str, routing_json: &str, cfg: QueueConfig) -> (Core, std::path::PathBuf) {
    let root = tmp(name);
    let routing = root.join("routing.json");
    std::fs::write(&routing, routing_json).unwrap();
    let uid_sources = root.join("uid-sources.json");
    std::fs::write(&uid_sources, r#"{"0":"root"}"#).unwrap();
    let spool = root.join("spool");
    let core = Core::with_config(&spool, &routing, &uid_sources, cfg);
    (core, spool)
}

fn payload(id: &str, severity: u8, expires_at: Option<u64>) -> String {
    serde_json::json!({
        "schema_version": 1,
        "id": id,
        "created_at": "",
        "source": "",
        "severity": severity,
        "subject": "S",
        "body": "B",
        "dedup_key": format!("key:{id}"),
        "expires_at": expires_at,
        "event_kind": null,
        "correlation_group": null,
        "targets": [],
    })
    .to_string()
}

#[test]
fn critical_survives_expiry_window_while_noncritical_is_recorded_expired() {
    let root = tmp("expiry-critical");
    let spool = Spool::new(&root).unwrap();
    let mut crit = msg("crit", 4, 1);
    crit.expires_at = Some(1); // defensive: critical must ignore expires_at
    spool.enqueue(&crit, "gmail", 100).unwrap();
    let c = spool
        .claim_oldest("gmail", 10, 101, 10_000_000_000)
        .unwrap()
        .unwrap();
    assert_eq!(c.message.id, "crit");
    spool.ack(&c).unwrap();

    let mut normal = msg("normal", 2, 2);
    normal.expires_at = Some(100);
    spool.enqueue(&normal, "line", 100).unwrap();
    assert!(spool.claim_oldest("line", 10, 101, 200).unwrap().is_none());
    let m = spool.metrics(300);
    assert_eq!(m.expired, 1, "expired item must be retained and counted");
    assert_eq!(m.dead, 0, "expiry is not a delivery failure dead-letter");
    assert_eq!(spool.dir("expired").read_dir().unwrap().count(), 1);
}

#[test]
fn spool_capacity_full_rejects_without_ack_or_writing() {
    let root = tmp("capacity");
    let spool = Spool::new_with_limits(
        &root,
        SpoolLimits {
            max_messages: 1,
            max_bytes: 1_000_000,
        },
    )
    .unwrap();
    spool.enqueue(&msg("m1", 2, 1), "gmail", 100).unwrap();
    let err = spool.enqueue(&msg("m2", 2, 2), "gmail", 101).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::StorageFull, "{err}");
    assert_eq!(spool.metrics(102).queued, 1);

    let cfg = QueueConfig {
        spool_max_messages: 1,
        ..Default::default()
    };
    let (mut core, _spool) = core_fixture(
        "capacity-core",
        r#"{"default_channels":["gmail"],"rules":[]}"#,
        cfg,
    );
    assert_eq!(
        core.handle_json(&payload("c1", 2, None), Some(0), 100, 1000)["ack"],
        true
    );
    let r = core.handle_json(&payload("c2", 2, None), Some(0), 101, 1001);
    assert_eq!(r["ack"], false, "full spool must not be acknowledged: {r}");
    assert!(r["error"].as_str().unwrap_or("").contains("spool"), "{r}");
    assert_eq!(core.spool.metrics(102).queued, 1);
    assert_eq!(core.spool.metrics(102).rejected, 1);
    // Free space: the rejected notice must still be deliverable (dedup
    // state was not committed for the unsaved attempt).
    for ent in std::fs::read_dir(core.spool.dir("new")).unwrap() {
        std::fs::remove_file(ent.unwrap().path()).unwrap();
    }
    let retry = core.handle_json(&payload("c2", 2, None), Some(0), 102, 1002);
    assert_eq!(
        retry["ack"], true,
        "retry after space must succeed: {retry}"
    );
    assert_eq!(core.spool.metrics(103).queued, 1);
}

#[test]
fn unroutable_ingress_is_rejected_loudly_not_parked() {
    let (mut core, _spool) = core_fixture(
        "unroutable",
        r#"{"default_channels":[],"rules":[]}"#,
        QueueConfig::default(),
    );
    let r = core.handle_json(&payload("u1", 2, None), Some(0), 100, 1000);
    assert_eq!(r["ack"], false, "{r}");
    assert!(
        r["error"].as_str().unwrap_or("").contains("no channel"),
        "{r}"
    );
    assert_eq!(core.spool.metrics(101).queued, 0);
    assert_eq!(core.spool.metrics(101).rejected, 1);
}

#[test]
fn rate_limit_is_severity_and_source_split_with_critical_reserved_bucket() {
    let cfg = QueueConfig {
        rate_limit: RateLimitConfig {
            global_per_minute: 1,
            per_source_per_minute: 1,
            per_severity_per_minute: 1,
            critical_per_minute: 1,
        },
        ..Default::default()
    };
    let (mut core, _spool) =
        core_fixture("rate", r#"{"default_channels":["gmail"],"rules":[]}"#, cfg);
    assert_eq!(
        core.handle_json(&payload("n1", 2, None), Some(0), 100, 1000)["ack"],
        true
    );
    let n2 = core.handle_json(&payload("n2", 2, None), Some(0), 101, 1001);
    assert_eq!(
        n2["ack"], false,
        "normal flood over quota must reject: {n2}"
    );
    assert!(
        n2["error"].as_str().unwrap_or("").contains("rate limited"),
        "{n2}"
    );
    let crit = core.handle_json(&payload("cr1", 4, Some(1)), Some(0), 102, 1002);
    assert_eq!(
        crit["ack"], true,
        "critical must use its dedicated bucket: {crit}"
    );
    let crit2 = core.handle_json(&payload("cr2", 4, None), Some(0), 103, 1003);
    assert_eq!(
        crit2["ack"], false,
        "critical dedicated quota still bounds critical: {crit2}"
    );
    // A different source still has its own source quota (though global is spent).
    let cfg2 = QueueConfig {
        rate_limit: RateLimitConfig {
            global_per_minute: 100,
            per_source_per_minute: 1,
            per_severity_per_minute: 100,
            critical_per_minute: 10,
        },
        ..Default::default()
    };
    let (mut core2, _spool2) = core_fixture(
        "rate-source",
        r#"{"default_channels":["gmail"],"rules":[]}"#,
        cfg2,
    );
    let uid_sources = core2.uid_sources.clone();
    assert_eq!(uid_sources.len(), 1);
    assert_eq!(
        core2.handle_json(&payload("s1", 2, None), Some(0), 100, 1000)["ack"],
        true
    );
    let s2 = core2.handle_json(&payload("s2", 1, None), Some(0), 101, 1001);
    assert_eq!(
        s2["ack"], false,
        "same source quota must reject different severity too: {s2}"
    );
}

#[test]
fn critical_ingress_never_keeps_expires_at_and_noncritical_gets_ttl() {
    let (mut core, spool) = core_fixture(
        "expiry-ingress",
        r#"{"default_channels":["gmail"],"rules":[]}"#,
        QueueConfig::default(),
    );
    let r = core.handle_json(&payload("e1", 2, None), Some(0), 100, 1_000);
    assert_eq!(r["ack"], true, "{r}");
    let r = core.handle_json(&payload("e2", 4, Some(1)), Some(0), 101, 1_000);
    assert_eq!(r["ack"], true, "{r}");
    let new_dir = spool.join("new");
    let mut found = std::collections::BTreeMap::new();
    for ent in std::fs::read_dir(&new_dir).unwrap() {
        let path = ent.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let m: Message =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            found.insert(m.id.clone(), m);
        }
    }
    assert_eq!(found["e1"].expires_at, Some(1_000 + 604_800));
    assert_eq!(
        found["e2"].expires_at, None,
        "critical must never carry expires_at"
    );
}

#[test]
fn critical_is_never_dead_lettered_by_transient_attempt_cap() {
    let root = tmp("critical-dead");
    let spool = Spool::new(&root).unwrap();
    let m = msg("crit-retry", 4, 1);
    spool.enqueue(&m, "gmail", 100).unwrap();
    // Simulate repeated transient failures beyond max_attempts.
    let mut now = 100u64;
    for i in 0..12 {
        let c = spool
            .claim_oldest("gmail", 10, now, now)
            .unwrap()
            .unwrap_or_else(|| panic!("critical disappeared at attempt {i}"));
        assert_eq!(c.message.id, "crit-retry");
        spool.fail(&c, false, 3, now, 1).unwrap();
        now += 100;
    }
    assert_eq!(spool.dir("dead").read_dir().unwrap().count(), 0);
    assert!(spool.dir("new").read_dir().unwrap().count() >= 1);
    // Permanent failure classification still dead-letters critical loudly.
    let c = spool.claim_oldest("gmail", 10, now, now).unwrap().unwrap();
    spool.fail(&c, true, 3, now, 1).unwrap();
    assert_eq!(spool.dir("dead").read_dir().unwrap().count(), 1);
}

#[test]
fn socket_protocol_enqueue_ack_and_delivery_e2e() {
    use std::process::{Command, Stdio};
    let root = tmp("socket-e2e");
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let uid_sources = root.join("uid-sources.json");
    std::fs::write(&uid_sources, r#"{"0":"root"}"#).unwrap();
    let spool = root.join("spool");
    let socket = root.join("notify.sock");
    let delivered = root.join("channel-received.json");
    let channel = root.join("channel.sh");
    std::fs::write(
        &channel,
        format!(
            "#!/usr/bin/env bash\ncat > '{}'\nexit 0\n",
            delivered.display()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&channel, std::fs::Permissions::from_mode(0o755)).unwrap();
    let core_bin = env!("CARGO_BIN_EXE_dxp4800-notify-core");
    let mut server = Command::new(core_bin)
        .args([
            "serve",
            "--spool",
            &spool.to_string_lossy(),
            "--socket",
            &socket.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--uid-sources",
            &uid_sources.to_string_lossy(),
            "--channel-cmd",
            &channel.to_string_lossy(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(socket.exists(), "core socket never appeared");
    let enqueue_bin = env!("CARGO_BIN_EXE_notify-enqueue");
    let start = std::time::Instant::now();
    let out = Command::new(enqueue_bin)
        .args([
            "--socket",
            &socket.to_string_lossy(),
            "--subject",
            "socket e2e",
            "--body",
            "hello queue",
            "--dedup-key",
            "test:socket:e2e",
            "--ack-timeout",
            "3",
        ])
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        out.status.success(),
        "enqueue failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "ack must be returned immediately on newline, not after timeout: {elapsed:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("\"ack\":true"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Deliver through the same spool via the core deliver mode.
    let deliver = Command::new(core_bin)
        .args([
            "deliver",
            "--spool",
            &spool.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--channel-cmd",
            &channel.to_string_lossy(),
            "--channel",
            "gmail",
        ])
        .output()
        .unwrap();
    assert!(
        deliver.status.success(),
        "deliver failed: {}",
        String::from_utf8_lossy(&deliver.stderr)
    );
    let got = std::fs::read_to_string(&delivered).unwrap_or_default();
    assert!(got.contains("hello queue"), "channel got: {got}");
    assert!(
        spool.join("delivered").read_dir().unwrap().next().is_some(),
        "delivered record missing"
    );
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn queue_config_and_routing_fail_loud_and_window_is_applied() {
    let root = tmp("config-fail");
    let bad = root.join("bad.json");
    std::fs::write(&bad, "{not json").unwrap();
    assert!(
        QueueConfig::load(&bad).is_err(),
        "malformed config must fail loud"
    );
    let bad_route = root.join("bad-routing.json");
    std::fs::write(&bad_route, "not json").unwrap();
    assert!(Routing::try_load(&bad_route).is_err());
    let zero_window = root.join("zero-window.json");
    std::fs::write(
        &zero_window,
        r#"{"default_channels":["gmail"],"window_secs":0}"#,
    )
    .unwrap();
    assert!(Routing::try_load(&zero_window).is_err());
    // Declared window_secs is honored by the dedup engine (not ignored).
    let (mut core, _spool) = core_fixture(
        "window-honored",
        r#"{"default_channels":["gmail"],"rules":[],"window_secs":10}"#,
        QueueConfig::default(),
    );
    let keyed = |id: &str| payload(id, 2, None).replace(&format!("key:{id}"), "shared:window");
    assert_eq!(
        core.handle_json(&keyed("w1"), Some(0), 100, 1000)["ack"],
        true
    );
    let folded = core.handle_json(&keyed("w2"), Some(0), 105, 1005);
    assert_eq!(folded["folded"], true, "inside window folds: {folded}");
    let after = core.handle_json(&keyed("w3"), Some(0), 116, 1016);
    assert!(
        after.get("channels").is_some(),
        "after declared 10s window must deliver again: {after}"
    );
}

#[test]
fn schema_mismatch_ack_requires_durable_dead_record() {
    let root = tmp("schema-dead");
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let uid_sources = root.join("uid-sources.json");
    std::fs::write(&uid_sources, r#"{"0":"root"}"#).unwrap();
    let spool_root = root.join("spool");
    let mut core = Core::with_config(&spool_root, &routing, &uid_sources, QueueConfig::default());
    // Break the dead directory (replace with a regular file): dead write fails.
    let dead = spool_root.join("dead");
    let _ = std::fs::remove_dir_all(&dead);
    std::fs::write(&dead, "not a dir").unwrap();
    let raw = r#"{"schema_version":99,"id":"bad-ver","subject":"s","body":"b","dedup_key":"k"}"#;
    let r = core.handle_json(raw, Some(0), 100, 1000);
    assert_eq!(r["ack"], false, "must not ack when dead record failed: {r}");
    assert!(r["error"].as_str().unwrap_or("").contains("dead"), "{r}");
    // Missing peer credentials must be rejected, never attributed to root.
    let _ = std::fs::remove_file(&dead);
    std::fs::create_dir_all(&dead).unwrap();
    let r2 = core.handle_json(&payload("uidless", 2, None), None, 100, 1000);
    assert_eq!(r2["ack"], false, "uid None must not default to root: {r2}");
    assert!(
        r2["error"].as_str().unwrap_or("").contains("SO_PEERCRED"),
        "{r2}"
    );
}

#[test]
fn corrupt_spool_file_is_not_skipped_silently_and_critical_reserve_works() {
    let root = tmp("corrupt");
    let spool = Spool::new_with_limits(
        &root,
        SpoolLimits {
            max_messages: 1,
            max_bytes: 1_000_000,
        },
    )
    .unwrap();
    std::fs::write(spool.dir("new").join("garbage.json"), b"{broken").unwrap();
    // Corrupt file moved to dead loudly; channel remains usable.
    assert!(spool.claim_oldest("gmail", 10, 100, 100).unwrap().is_none());
    assert!(
        std::fs::read_dir(spool.dir("dead")).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("corrupt-garbage")),
        "corrupt file must be quarantined in dead"
    );
    spool.enqueue(&msg("n1", 2, 1), "gmail", 100).unwrap();
    let err = spool.enqueue(&msg("n2", 2, 2), "gmail", 101).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
    // Critical keeps its reserved capacity slice even when non-critical is full.
    let crit = spool.enqueue(&msg("c1", 4, 3), "gmail", 102);
    assert!(crit.is_ok(), "critical reserve must accept: {crit:?}");
    assert_eq!(spool.metrics(103).queued, 2);
}

#[test]
fn dedup_clear_keeps_folded_count_and_dead_first_report_reopens() {
    let root = tmp("dedup-clear-folded");
    let mut eng = DedupEngine::load(&root.join("dedup.json"));
    let mut m = msg("x1", 1, 1);
    let _ = eng.process(&m, 100);
    m.id = "x2".into();
    let _ = eng.process(&m, 101);
    m.id = "x3".into();
    let _ = eng.process(&m, 102);
    m.id = "x4".into();
    m.event_kind = Some("clear".into());
    match eng.process(&m, 103) {
        DedupDecision::Deliver {
            folded_previous, ..
        } => {
            assert_eq!(folded_previous, 2, "clear must not lose folded count")
        }
        other => panic!("expected clear deliver, got {other:?}"),
    }
    // First report lands in dead; repeat same dedup key must deliver again, not fold.
    let (mut core, _spool) = core_fixture(
        "dead-reopen",
        r#"{"default_channels":["gmail"],"rules":[]}"#,
        QueueConfig::default(),
    );
    let p1 = serde_json::json!({
        "schema_version": 1, "id": "dead1", "created_at": "", "source": "",
        "severity": 2, "subject": "S", "body": "B", "dedup_key": "repeat:key",
        "expires_at": null, "event_kind": null, "correlation_group": null, "targets": []
    })
    .to_string();
    assert_eq!(core.handle_json(&p1, Some(0), 100, 1000)["ack"], true);
    let claimed = core
        .spool
        .claim_oldest("gmail", 10, 101, 1001)
        .unwrap()
        .unwrap();
    core.spool.fail(&claimed, true, 8, 101, 30).unwrap();
    let p2 = p1.replace("dead1", "dead1-retry");
    let r2 = core.handle_json(&p2, Some(0), 102, 1002);
    assert_eq!(r2["ack"], true, "{r2}");
    assert!(
        r2.get("channels").is_some() && r2.get("folded").is_none(),
        "repeat after dead first report must deliver again: {r2}"
    );
}
