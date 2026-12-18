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
