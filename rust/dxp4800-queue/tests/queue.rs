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
    // A third report in the same window folds normally: the historical
    // dead record must NOT disable dedup forever.
    let p3 = p1.replace("dead1", "dead1-third");
    let r3 = core.handle_json(&p3, Some(0), 103, 1003);
    assert_eq!(r3["ack"], true, "{r3}");
    assert_eq!(
        r3["folded"], true,
        "only the active delivered report's dead status reopens the key: {r3}"
    );
}

#[test]
fn core_reloads_generated_config_routing_and_refuses_invalid_replacement() {
    let root = tmp("reload-core");
    let config_path = root.join("config.json");
    let routing_path = root.join("routing.json");
    let uid_path = root.join("uid-sources.json");
    let cfg = QueueConfig::default();
    std::fs::write(&config_path, serde_json::to_string(&cfg).unwrap()).unwrap();
    std::fs::write(
        &routing_path,
        r#"{"default_channels":["gmail"],"rules":[]}"#,
    )
    .unwrap();
    std::fs::write(&uid_path, r#"{"0":"root"}"#).unwrap();
    let mut core = Core::with_config_checked_path(
        &root.join("spool"),
        &routing_path,
        &uid_path,
        &config_path,
        cfg.clone(),
    )
    .unwrap();
    let r1 = core.handle_json(&payload("cfg1", 2, None), Some(0), 100, 1000);
    assert_eq!(r1["ack"], true, "{r1}");
    assert_eq!(core.routing.default_channels, vec!["gmail".to_string()]);
    // A newer generation replaces routing + config while the core is live.
    std::fs::write(
        &routing_path,
        r#"{"default_channels":["line"],"rules":[],"window_secs":5}"#,
    )
    .unwrap();
    let new_cfg = QueueConfig {
        spool_max_messages: 17,
        ..Default::default()
    };
    std::fs::write(&config_path, serde_json::to_string(&new_cfg).unwrap()).unwrap();
    let r2 = core.handle_json(&payload("cfg2", 2, None), Some(0), 101, 1001);
    assert_eq!(r2["ack"], true, "{r2}");
    assert_eq!(
        core.routing.default_channels,
        vec!["line".to_string()],
        "routing change must be reloaded"
    );
    assert_eq!(
        core.config.spool_max_messages, 17,
        "policy reload must be applied"
    );
    assert_eq!(core.spool.limits.max_messages, 17, "spool limits updated");
    let names: Vec<String> = std::fs::read_dir(core.spool.dir("new"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    assert!(names.iter().any(|n| n.contains("__line__")), "{names:?}");
    // Invalid replacement must fail loud and refuse ingress (never serve
    // stale policy with ack:true).
    std::fs::write(&config_path, "{broken").unwrap();
    let r3 = core.handle_json(&payload("cfg3", 2, None), Some(0), 102, 1002);
    assert_eq!(r3["ack"], false, "{r3}");
    assert!(
        r3["error"].as_str().unwrap_or("").contains("reload failed"),
        "{r3}"
    );
}

#[test]
fn dedup_folded_counts_survive_restart_and_enqueue_retries_same_id() {
    let root = tmp("persist-folded");
    let path = root.join("dedup.json");
    let mut eng = DedupEngine::load(&path);
    let mut m = msg("p1", 2, 1);
    assert!(matches!(
        eng.process(&m, 100),
        DedupDecision::Deliver { .. }
    ));
    m.id = "p2".into();
    assert!(matches!(eng.process(&m, 101), DedupDecision::Fold { .. }));
    eng.save(&path).unwrap();
    // Simulate the saved state coming from a previous boot: load must
    // preserve folded counts while re-arming the monotonic window.
    let mut raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    raw["boot_id"] = serde_json::json!("previous-boot-id");
    std::fs::write(&path, serde_json::to_string(&raw).unwrap()).unwrap();
    let mut reloaded = DedupEngine::load(&path);
    m.id = "p3".into();
    match reloaded.process(&m, 102) {
        DedupDecision::Deliver {
            folded_previous, ..
        } => {
            assert_eq!(folded_previous, 1, "folded count survives restart/reboot")
        }
        other => panic!("expected deliver carrying folded count, got {other:?}"),
    }

    // notify-enqueue retries the exact same message id across socket
    // reconnects (first connection closes without ack).
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    let sock_dir = tmp("enqueue-retry");
    let socket = sock_dir.join("notify.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen2 = seen.clone();
    let server = std::thread::spawn(move || {
        for attempt in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            seen2
                .lock()
                .unwrap()
                .push(v["id"].as_str().unwrap_or("").to_string());
            if attempt == 1 {
                let _ = stream.write_all(b"{\"ack\":true}\n");
                let _ = stream.flush();
            }
        }
    });
    let enqueue_bin = env!("CARGO_BIN_EXE_notify-enqueue");
    let out = std::process::Command::new(enqueue_bin)
        .args([
            "--socket",
            &socket.to_string_lossy(),
            "--subject",
            "retry same id",
            "--body",
            "b",
            "--dedup-key",
            "retry:same:id",
            "--ack-timeout",
            "5",
        ])
        .env("DXP4800_ALLOW_ENV", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "enqueue retry failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    server.join().unwrap();
    let ids = seen.lock().unwrap().clone();
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert!(!ids[0].is_empty());
    assert_eq!(ids[0], ids[1], "retry must resend the same id: {ids:?}");
}

#[test]
fn mountinfo_persist_predicate_requires_real_mount() {
    let mounted = "36 35 0:32 / /persist rw,relatime - btrfs /dev/vda1 rw\n";
    let not_mounted = "36 35 0:32 / / rw,relatime - btrfs /dev/vda1 rw\n";
    assert!(dxp4800_queue::server::mountinfo_has_persist(mounted));
    assert!(!dxp4800_queue::server::mountinfo_has_persist(not_mounted));
    assert!(!dxp4800_queue::server::mountinfo_has_persist(""));
}

#[test]
fn deliver_plugin_uses_non_root_own_secret_and_permanent_failure_deadletters_critical() {
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("plugin-deliver");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    let mut m = msg("crit-plugin", 4, 1);
    m.subject = "critical subject".into();
    m.body = "critical body".into();
    spool.enqueue(&m, "gmail", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let channels = root.join("channels.json");
    std::fs::write(
        &channels,
        serde_json::json!({
            "gmail": {
                "channel": "gmail",
                "image": format!("ghcr.io/chalharu/dxp4800-notify-gmail@sha256:{}", "a".repeat(64)),
                "user": 1740,
                "secrets_file": "/run/dxp4800/secrets/notify-gmail.env",
                "network": "host"
            },
            "line": {
                "channel": "line",
                "image": format!("ghcr.io/chalharu/dxp4800-notify-line@sha256:{}", "b".repeat(64)),
                "user": 1741,
                "secrets_file": "/run/dxp4800/secrets/notify-line.env",
                "network": "host"
            }
        })
        .to_string(),
    )
    .unwrap();
    let args_log = root.join("podman.args");
    let podman = root.join("podman-stub");
    std::fs::write(
        &podman,
        format!(
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit \"${{PODMAN_RC:-0}}\"\n",
            args_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&podman, std::fs::Permissions::from_mode(0o755)).unwrap();
    let core_bin = env!("CARGO_BIN_EXE_dxp4800-notify-core");
    let run_deliver = |rc: &str, spool_dir: &std::path::Path| {
        std::process::Command::new(core_bin)
            .args([
                "deliver",
                "--spool",
                &spool_dir.to_string_lossy(),
                "--routing",
                &routing.to_string_lossy(),
                "--config",
                &config.to_string_lossy(),
                "--channels-config",
                &channels.to_string_lossy(),
                "--podman",
                &podman.to_string_lossy(),
                "--channel",
                "gmail",
            ])
            .env("PODMAN_RC", rc)
            .output()
            .unwrap()
    };
    // Transient exit 1 retains the critical notice for retry.
    let transient = run_deliver("1", &spool_root);
    assert!(!transient.status.success(), "transient failure is loud");
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_some(),
        "transient plugin failure must keep the queued notice"
    );
    let args = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        args.contains("run --rm --network host --cap-drop ALL"),
        "plugin must run with declared egress and no caps: {args}"
    );
    assert!(
        args.contains("--user 1740:1740")
            && args.contains("--read-only")
            && args
                .contains("-v /run/dxp4800/secrets/notify-gmail.env:/run/secrets/channel.env:ro"),
        "plugin must run non-root, read-only, with only own secret: {args}"
    );
    assert!(
        !args.contains("notify-line.env"),
        "gmail plugin must never see the LINE secret: {args}"
    );
    assert!(
        args.contains("--secrets /run/secrets/channel.env")
            && args.contains("--subject critical subject")
            && args.contains("--body critical body"),
        "payload args missing: {args}"
    );
    assert!(
        args.contains("dxp4800-notify-gmail@sha256:"),
        "contract-pinned plugin image must be used: {args}"
    );
    // Permanent exit 2 dead-letters the critical poison instead of retrying
    // forever. Use a fresh spool so the transient retry backoff (30s) does
    // not delay the permanent classification cell.
    let root2 = tmp("plugin-deliver-perm");
    let spool2_root = root2.join("spool");
    let spool2 = Spool::new(&spool2_root).unwrap();
    spool2.enqueue(&m, "gmail", 100).unwrap();
    let permanent = run_deliver("2", &spool2_root);
    assert!(!permanent.status.success(), "permanent failure is loud");
    let dead: Vec<_> = std::fs::read_dir(spool2_root.join("dead"))
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(
        dead.len(),
        1,
        "critical permanent failure must land in dead"
    );
    assert!(
        spool2_root.join("new").read_dir().unwrap().next().is_none(),
        "permanently dead critical notice must leave the retry queue"
    )
}

#[test]
fn deliver_without_any_channel_plugin_is_noop_and_retains_queue() {
    // NAS-93: no delivery channels configured (no channel plugin app
    // enabled) — delivery is a no-op that succeeds, never a failure.
    // The queue is retained, the pass stays loud (retained depth on
    // stderr), and the timer stops failing every minute. Covers both
    // absence shapes: the file missing entirely (generation wrote none)
    // and a present-but-empty map.
    let root = tmp("plugin-missing");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    spool
        .enqueue(&msg("missing-plugin", 3, 1), "gmail", 100)
        .unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let channels = root.join("channels.json");
    let run_noop = |extra: &[String]| {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"));
        cmd.args([
            "deliver",
            "--spool",
            &spool_root.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--channels-config",
            &channels.to_string_lossy(),
        ]);
        for a in extra {
            cmd.arg(a);
        }
        cmd.output().unwrap()
    };
    // Shape 1: channels.json absent (the field case — generation wrote
    // none because no channel plugin is enabled).
    assert!(!channels.is_file());
    let out = run_noop(&["--channel".to_string(), "gmail".to_string()]);
    assert!(
        out.status.success(),
        "absent channels.json must be a no-op success, not a failure: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no delivery channels configured") && stderr.contains("queue retained"),
        "{stderr}"
    );
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_some(),
        "no-op must not ack/drop the queued message"
    );
    // Shape 2: present-but-empty map behaves the same.
    std::fs::write(&channels, "{}").unwrap();
    let out = run_noop(&[]);
    assert!(
        out.status.success(),
        "empty channel map must be a no-op success: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no delivery channels configured") && stderr.contains("queue retained"),
        "{stderr}"
    );
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_some(),
        "no-op must not ack/drop the queued message"
    );
    // A corrupt/invalid map is misconfiguration, never absence: still loud.
    std::fs::write(&channels, "{not json").unwrap();
    let out = run_noop(&[]);
    assert!(!out.status.success(), "corrupt channel map must fail loud");
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_some(),
        "corrupt map must not ack/drop the queued message"
    );
}

#[test]
fn retained_queue_drains_once_channel_plugin_is_configured() {
    // NAS-93: a queue retained through the channel-less no-op period
    // delivers once a channel plugin is enabled (channels.json present
    // again) — nothing is lost by the no-op.
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("plugin-reenabled");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    let mut m = msg("retained-then-drained", 3, 1);
    m.subject = "retained subject".into();
    m.body = "retained body".into();
    spool.enqueue(&m, "gmail", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let channels = root.join("channels.json");
    // No-op pass while channel-less: succeeds, queue retained.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
        .args([
            "deliver",
            "--spool",
            &spool_root.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--channels-config",
            &channels.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_some(),
        "no-op must retain the queue"
    );
    // "Enable" the gmail channel plugin: a valid contract-pinned map
    // plus a succeeding podman stub drains the retained notice.
    std::fs::write(
        &channels,
        serde_json::json!({
            "gmail": {
                "channel": "gmail",
                "image": format!("ghcr.io/chalharu/dxp4800-notify-gmail@sha256:{}", "c".repeat(64)),
                "user": 1740,
                "secrets_file": "/run/dxp4800/secrets/notify-gmail.env",
                "network": "host"
            }
        })
        .to_string(),
    )
    .unwrap();
    let podman = root.join("podman-stub");
    std::fs::write(&podman, "#!/usr/bin/env bash\nexit 0\n").unwrap();
    std::fs::set_permissions(&podman, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
        .args([
            "deliver",
            "--spool",
            &spool_root.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--channels-config",
            &channels.to_string_lossy(),
            "--podman",
            &podman.to_string_lossy(),
            "--channel",
            "gmail",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "drain after enabling must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        spool_root.join("new").read_dir().unwrap().next().is_none(),
        "enabling the channel must drain the retained queue"
    );
    assert!(
        spool_root
            .join("delivered")
            .read_dir()
            .unwrap()
            .next()
            .is_some(),
        "drained notice must be recorded delivered"
    );
}

#[test]
fn stale_ack_after_lease_reclaim_is_rejected_without_delivery() {
    let root = tmp("stale-ack");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("epoch1", 3, 1), "gmail", 100).unwrap();
    let first = spool.claim_oldest("gmail", 10, 100, 100).unwrap().unwrap();
    assert_eq!(first.epoch, 1);
    spool.expire_leases(200).unwrap();
    let second = spool.claim_oldest("gmail", 10, 200, 200).unwrap().unwrap();
    assert_eq!(second.epoch, 2, "reclaim increments claim epoch");
    let stale = spool.ack(&first);
    assert!(
        stale.is_err(),
        "stale epoch ack must be rejected: {stale:?}"
    );
    assert!(
        !spool.is_delivered("epoch1--gmail"),
        "stale ack must not write a delivered record"
    );
    // The current owner's ack still succeeds.
    spool.ack(&second).unwrap();
    assert!(spool.is_delivered("epoch1--gmail"));
}

#[test]
fn resend_same_id_after_dead_is_loud_not_silent_ack() {
    let root = tmp("dead-resend");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("poison", 4, 1), "gmail", 100).unwrap();
    let c = spool.claim_oldest("gmail", 10, 100, 100).unwrap().unwrap();
    spool.fail(&c, true, 8, 100, 30).unwrap();
    let err = spool
        .enqueue(&msg("poison", 4, 1), "gmail", 110)
        .expect_err("resend of a dead id must not be silently acked");
    assert!(err.to_string().contains("dead-lettered"), "{err}");
    // Through the core: ack must be false (producer sees failure).
    let (mut core, _spool) = core_fixture(
        "dead-resend-core",
        r#"{"default_channels":["gmail"],"rules":[]}"#,
        QueueConfig::default(),
    );
    let p = payload("dead-id", 4, None);
    assert_eq!(core.handle_json(&p, Some(0), 100, 1000)["ack"], true);
    let c = core
        .spool
        .claim_oldest("gmail", 10, 100, 1000)
        .unwrap()
        .unwrap();
    core.spool.fail(&c, true, 8, 100, 30).unwrap();
    let r = core.handle_json(&p, Some(0), 110, 1010);
    assert_eq!(r["ack"], false, "dead-id resend must not silently ack: {r}");
    assert!(
        r["error"].as_str().unwrap_or("").contains("dead-lettered"),
        "{r}"
    );
}

#[test]
fn corrupt_dedup_state_is_loud_not_silently_reset() {
    let root = tmp("dedup-corrupt");
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let uid_sources = root.join("uid-sources.json");
    std::fs::write(&uid_sources, r#"{"0":"root"}"#).unwrap();
    let spool = root.join("spool");
    std::fs::create_dir_all(spool.join("state")).unwrap();
    std::fs::write(spool.join("state/dedup.json"), "{corrupt").unwrap();
    let err = Core::with_config_checked_path(
        &spool,
        &routing,
        &uid_sources,
        &root.join("config.json"),
        QueueConfig::default(),
    )
    .err()
    .expect("corrupt dedup state must fail closed loudly");
    assert!(err.contains("corrupt"), "{err}");
}

#[test]
fn channels_contract_validation_rejects_bad_fields_and_retains_queue() {
    let root = tmp("channels-invalid");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    spool.enqueue(&msg("retain", 3, 1), "gmail", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let base = serde_json::json!({
        "gmail": {
            "channel": "gmail",
            "image": format!("ghcr.io/chalharu/dxp4800-notify-gmail@sha256:{}", "a".repeat(64)),
            "user": 1740,
            "secrets_file": "/run/dxp4800/secrets/notify-gmail.env",
            "network": "host"
        }
    });
    let cases = [
        ("user0", {
            let mut v = base.clone();
            v["gmail"]["user"] = serde_json::json!(0);
            v
        }),
        ("foreign-secret", {
            let mut v = base.clone();
            v["gmail"]["secrets_file"] = serde_json::json!("/run/dxp4800/secrets/notify-line.env");
            v
        }),
        ("missing-network", {
            let mut v = base.clone();
            v["gmail"].as_object_mut().unwrap().remove("network");
            v
        }),
        ("bad-network", {
            let mut v = base.clone();
            v["gmail"]["network"] = serde_json::json!("pasta");
            v
        }),
        ("unpinned-image", {
            let mut v = base.clone();
            v["gmail"]["image"] = serde_json::json!("ghcr.io/chalharu/dxp4800-notify-gmail:latest");
            v
        }),
    ];
    for (name, doc) in cases {
        let channels = root.join(format!("channels-{name}.json"));
        std::fs::write(&channels, doc.to_string()).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
            .args([
                "deliver",
                "--spool",
                &spool_root.to_string_lossy(),
                "--routing",
                &routing.to_string_lossy(),
                "--config",
                &config.to_string_lossy(),
                "--channels-config",
                &channels.to_string_lossy(),
                "--channel",
                "gmail",
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{name}: invalid channels map must fail loud"
        );
        assert!(
            spool_root.join("new").read_dir().unwrap().next().is_some(),
            "{name}: invalid channels map must retain queue"
        );
    }
}

#[test]
fn ack_lock_prevents_reclaim_toctou_discard() {
    let root = tmp("ack-lock-toctou");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("race1", 4, 1), "gmail", 100).unwrap();
    let claimed = spool.claim_oldest("gmail", 10, 100, 100).unwrap().unwrap();
    assert_eq!(claimed.epoch, 1);
    unsafe {
        std::env::set_var("DXP4800_ALLOW_ENV", "1");
        std::env::set_var("DXP4800_SPOOL_ACK_DELAY_MS", "250");
    }
    let spool_a = spool.clone();
    let ack_thread = std::thread::spawn(move || spool_a.ack(&claimed));
    std::thread::sleep(std::time::Duration::from_millis(80));
    // Reclaim attempt races the in-flight ack: the spool mutex serializes
    // it after ack completion, so it observes the delivered message (no
    // claim of an undelivered copy and no discarded delivered record).
    let second = spool.claim_oldest("gmail", 10, 500, 500).unwrap();
    let ack_res = ack_thread.join().unwrap();
    unsafe {
        std::env::remove_var("DXP4800_SPOOL_ACK_DELAY_MS");
        std::env::remove_var("DXP4800_ALLOW_ENV");
    }
    assert!(ack_res.is_ok(), "ack must succeed: {ack_res:?}");
    assert!(
        second.is_none(),
        "reclaim racing ack must not obtain a stale/duplicate claim: {second:?}"
    );
    assert!(
        spool.is_delivered("race1--gmail"),
        "durable delivered record must exist after atomic ack"
    );
    assert!(
        spool.dir("new").read_dir().unwrap().next().is_none()
            && spool.dir("cur").read_dir().unwrap().next().is_none(),
        "delivered message must not remain queued/claimed"
    );
}

#[test]
fn notify_enqueue_honors_explicit_bounded_ack_timeout_in_production_env() {
    use std::process::Command;
    let root = tmp("enqueue-timeout");
    let start = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_notify-enqueue"))
        .args([
            "--socket",
            &root.join("no-such.sock").to_string_lossy(),
            "--subject",
            "bounded timeout",
            "--body",
            "b",
            "--dedup-key",
            "bounded:timeout",
            "--ack-timeout",
            "1",
        ])
        .env_remove("DXP4800_ALLOW_ENV")
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    assert!(!out.status.success(), "missing socket must fail loud");
    assert!(
        elapsed < std::time::Duration::from_secs(8),
        "explicit --ack-timeout 1 must not be clamped to 180s in production: {elapsed:?}"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("within 1s"),
        "failure must report the effective 1s budget: {err}"
    );
}

#[test]
fn concurrent_counter_updates_are_serialized_under_spool_lock() {
    use std::sync::Arc;
    let root = tmp("counter-lock");
    let spool = Arc::new(Spool::new(&root).unwrap());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = spool.clone();
        handles.push(std::thread::spawn(move || {
            for _ in 0..50 {
                s.bump_counter("folded", 1);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let path = spool.dir("state").join("folded.count");
    let got: u64 = std::fs::read_to_string(&path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        got, 400,
        "bump_counter must serialize read-modify-rename under state/spool.lock (got {got})"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn line_monthly_quota_exit3_is_held_and_escalated_never_deadlettered() {
    // Notification policy, monthly LINE quota: plugin exit 3 (429 with
    // a monthly-limit body) holds the LINE copy with attempts untouched
    // (it can never dead-letter on exhaustion) and escalates a mail
    // copy. fail-before: a 429 was transient-only and eventually died
    // in dead after 8 attempts, or was treated as permanent.
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("quota-hold");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    let mut m = msg("quota-1", 3, 1);
    m.subject = "LINE quota notice".into();
    m.body = "quota body".into();
    spool.enqueue(&m, "line", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(
        &routing,
        r#"{"default_channels":["line","gmail"],"rules":[]}"#,
    )
    .unwrap();
    let log = root.join("channel-calls.log");
    let stub = root.join("quota-stub");
    std::fs::write(
        &stub,
        format!(
            "#!/usr/bin/env bash\nlog={:?}\necho \"CHANNEL $*\" >> \"$log\"\ncat >> \"$log\"\necho '---' >> \"$log\"\nif [[ \" $* \" == *\" line \"* ]]; then echo \"HTTPError(429) monthly quota; body: You have reached your monthly limit\" >&2; exit 3; fi\nexit 0\n",
            log.to_string_lossy()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Ten passes: a transient retry would dead-letter after 8 attempts;
    // a hold keeps the copy queued with attempts untouched (later
    // passes are quiet — the copy backs off — but nothing is dropped).
    let deliver = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
            .args([
                "deliver",
                "--spool",
                &spool_root.to_string_lossy(),
                "--routing",
                &routing.to_string_lossy(),
                "--config",
                &config.to_string_lossy(),
                "--channel-cmd",
                &stub.to_string_lossy(),
            ])
            .output()
            .unwrap()
    };
    let out = deliver();
    assert!(
        !out.status.success(),
        "quota hold keeps the pass loud: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("monthly"),
        "429 body must be recorded loud: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for _ in 0..9 {
        let _ = deliver();
    }
    assert!(
        spool_root.join("dead").read_dir().unwrap().next().is_none(),
        "held quota copy must never dead-letter"
    );
    let line_files: Vec<String> = ["new", "cur"]
        .iter()
        .flat_map(|d| spool_root.join(d).read_dir().unwrap().flatten())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !line_files.is_empty(),
        "LINE copy must be retained (held, never dropped)"
    );
    assert!(
        line_files.iter().all(|n| n.contains("__a0__")),
        "hold must not consume attempts: {line_files:?}"
    );
    let delivered: Vec<String> = spool_root
        .join("delivered")
        .read_dir()
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        delivered.iter().any(|n| n.contains("--gmail")),
        "the notice must be escalated to gmail: {delivered:?}"
    );
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        calls.contains("escalated from LINE"),
        "gmail copy must carry the escalation note"
    );
}

#[test]
fn rate_limit_429_body_is_recorded_and_retried_transient() {
    // 429 without a monthly body is a rate limit: transient retry with
    // backoff (attempts consumed), the response body recorded loud —
    // and never permanent.
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("ratelimit-429");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    let mut m = msg("rl-1", 3, 1);
    m.subject = "rate limit notice".into();
    spool.enqueue(&m, "line", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["line"],"rules":[]}"#).unwrap();
    let log = root.join("channel-calls.log");
    let stub = root.join("rl-stub");
    std::fs::write(
        &stub,
        format!(
            "#!/usr/bin/env bash\nlog={:?}\ncat >> \"$log\"\necho '---' >> \"$log\"\necho \"HTTPError(429); body: Too Many Requests retry after 60\" >&2\nexit 1\n",
            log.to_string_lossy()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
        .args([
            "deliver",
            "--spool",
            &spool_root.to_string_lossy(),
            "--routing",
            &routing.to_string_lossy(),
            "--config",
            &config.to_string_lossy(),
            "--channel-cmd",
            &stub.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "transient failure keeps the pass loud"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("Too Many Requests"),
        "429 response body must be recorded: {stderr}"
    );
    assert!(
        spool_root.join("dead").read_dir().unwrap().next().is_none(),
        "a rate limit must never dead-letter at once"
    );
    let queued: Vec<String> = spool_root
        .join("new")
        .read_dir()
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        queued.iter().any(|n| n.contains("__a1__")),
        "transient retry consumes one attempt with backoff: {queued:?}"
    );
}

#[test]
fn expired_notices_aggregate_once_to_gmail_and_never_deliver() {
    // Freshness: an expired backlog item is never delivered; it is
    // reported as ONE mail-only aggregate, and recovery sends no
    // replay. fail-before: expiries sat silent in expired/ with no
    // report at all (or were retried as live mail).
    use std::os::unix::fs::PermissionsExt;
    let root = tmp("expired-aggregate");
    let spool_root = root.join("spool");
    let spool = Spool::new(&spool_root).unwrap();
    let mut m = msg("ORIGINAL-DO-NOT-DELIVER", 2, 1);
    m.subject = "ORIGINAL-DO-NOT-DELIVER".into();
    m.expires_at = Some(1);
    spool.enqueue(&m, "gmail", 100).unwrap();
    let config = root.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_string(&QueueConfig::default()).unwrap(),
    )
    .unwrap();
    let routing = root.join("routing.json");
    std::fs::write(&routing, r#"{"default_channels":["gmail"],"rules":[]}"#).unwrap();
    let log = root.join("channel-calls.log");
    let stub = root.join("drain-stub");
    std::fs::write(
        &stub,
        format!(
            "#!/usr/bin/env bash\nlog={:?}\ncat >> \"$log\"\necho '---' >> \"$log\"\nexit 0\n",
            log.to_string_lossy()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_dxp4800-notify-core"))
            .args([
                "deliver",
                "--spool",
                &spool_root.to_string_lossy(),
                "--routing",
                &routing.to_string_lossy(),
                "--config",
                &config.to_string_lossy(),
                "--channel-cmd",
                &stub.to_string_lossy(),
            ])
            .output()
            .unwrap()
    };
    // Pass 1: the claim path expires the item (no delivery of it).
    let _ = run();
    // Pass 2: the aggregate is enqueued and delivered once via gmail.
    let _ = run();
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !calls.contains("\"subject\":\"ORIGINAL-DO-NOT-DELIVER\""),
        "the expired original must never be delivered as a notice (its id may appear inside the aggregate): {calls}"
    );
    assert!(
        calls.contains("expired notices discarded (1)"),
        "one aggregate must report the discard: {calls}"
    );
    // Pass 3: no replay (the ledger covers the expired id).
    let _ = run();
    let calls2 = std::fs::read_to_string(&log).unwrap_or_default();
    assert_eq!(
        calls2.matches("expired notices discarded").count(),
        1,
        "the aggregate must fire exactly once: {calls2}"
    );
}
