use dxp4800_queue::dedup::{DedupDecision, DedupEngine};
use dxp4800_queue::spool::{Message, SPOOL_SCHEMA, Spool};
use dxp4800_queue::{Routing, route_channels};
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
    let c = spool.claim_oldest("gmail", 60, 102).unwrap().unwrap();
    assert_eq!(c.message.id, "m1");
    assert!(spool.claim_oldest("gmail", 60, 103).unwrap().is_none());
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
    let c = spool.claim_oldest("line", 10, 100).unwrap().unwrap();
    spool.ack(&c).unwrap();
    let delivered = spool.dir("delivered").join("m2--line.json");
    assert!(delivered.is_file());
    assert!(spool.claim_oldest("line", 10, 200).unwrap().is_none());
}

#[test]
fn transient_failure_backoff_then_dead_after_max_attempts() {
    let root = tmp("fail");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("m3", 2, 1), "line", 100).unwrap();
    let c = spool.claim_oldest("line", 10, 100).unwrap().unwrap();
    spool.fail(&c, false, 2, 100, 30).unwrap();
    assert!(spool.claim_oldest("line", 10, 110).unwrap().is_none());
    let c = spool.claim_oldest("line", 10, 140).unwrap().unwrap();
    assert_eq!(c.attempts, 1);
    spool.fail(&c, false, 2, 140, 30).unwrap();
    assert!(spool.claim_oldest("line", 10, 999).unwrap().is_none());
    assert_eq!(spool.dir("dead").read_dir().unwrap().count(), 1);
}

#[test]
fn oldest_is_delivered_before_newer_per_channel() {
    let root = tmp("order");
    let spool = Spool::new(&root).unwrap();
    spool.enqueue(&msg("old", 1, 1), "gmail", 100).unwrap();
    spool.enqueue(&msg("new", 1, 2), "gmail", 101).unwrap();
    let c = spool.claim_oldest("gmail", 60, 102).unwrap().unwrap();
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
    let c = spool.claim_oldest("gmail", 10, 100).unwrap().unwrap();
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
