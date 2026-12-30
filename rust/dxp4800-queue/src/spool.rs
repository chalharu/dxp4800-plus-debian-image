//! Maildir-style spool with durable enqueue, capacity bounds, oldest-only
//! claim, lease expiry, non-critical expiry accounting, and
//! success-record-before-release (G2).
//!
//! Interval clocks (created/ordering, retry backoff, leases) are
//! CLOCK_MONOTONIC based and reset on a new boot id. Wall-clock time is
//! only compared against `expires_at`.

use crate::clock::{boot_id, wall_now};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const SPOOL_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    pub schema_version: u32,
    pub id: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub severity: u8,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub dedup_key: String,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub event_kind: Option<String>,
    #[serde(default)]
    pub correlation_group: Option<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub path: PathBuf,
    pub message: Message,
    pub channel: String,
    pub attempts: u32,
    pub lease_until: u64,
    /// Claim epoch (incremented on every successful claim/reclaim). An ack
    /// or fail carrying a stale epoch is rejected without writing a success
    /// record, closing the lease-reclaim stale-ack race.
    pub epoch: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Metrics {
    pub queued: usize,
    pub queued_bytes: u64,
    pub oldest_age_secs: u64,
    pub dead: usize,
    pub expired: usize,
    pub last_delivery_success: Option<String>,
    pub rejected: u64,
    pub folded: u64,
    pub spool_max_messages: usize,
    pub spool_max_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SpoolLimits {
    pub max_messages: usize,
    pub max_bytes: u64,
}

impl Default for SpoolLimits {
    fn default() -> Self {
        Self {
            max_messages: crate::config::DEFAULT_SPOOL_MAX_MESSAGES,
            max_bytes: crate::config::DEFAULT_SPOOL_MAX_BYTES,
        }
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map(|s| s.replace("+00:00", "Z"))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    let fh = File::open(dir)?;
    fh.sync_all()
}

pub fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 160
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !id.contains("__")
}

pub fn safe_channel(ch: &str) -> bool {
    !ch.is_empty()
        && ch.len() <= 32
        && ch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

#[derive(Debug, Clone)]
struct Meta {
    created: u64,
    id: String,
    channel: String,
    attempts: u32,
    next_attempt: u64,
    lease_until: u64,
    epoch: u64,
}

impl Meta {
    fn filename(&self) -> String {
        format!(
            "{:010}__{}__{}__a{}__n{}__l{}__e{}.json",
            self.created,
            self.id,
            self.channel,
            self.attempts,
            self.next_attempt,
            self.lease_until,
            self.epoch
        )
    }

    fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".json")?;
        let parts: Vec<&str> = stem.split("__").collect();
        if parts.len() != 6 && parts.len() != 7 {
            return None;
        }
        let created = parts[0].parse().ok()?;
        let id = parts[1].to_string();
        let channel = parts[2].to_string();
        let attempts = parts[3].strip_prefix('a')?.parse().ok()?;
        let next_attempt = parts[4].strip_prefix('n')?.parse().ok()?;
        let lease_until = parts[5].strip_prefix('l')?.parse().ok()?;
        let epoch = match parts.get(6) {
            Some(part) => part.strip_prefix('e')?.parse().ok()?,
            None => 0,
        };
        Some(Meta {
            created,
            id,
            channel,
            attempts,
            next_attempt,
            lease_until,
            epoch,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Spool {
    pub root: PathBuf,
    pub limits: SpoolLimits,
}

impl Spool {
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<Self> {
        Self::new_with_limits(root, SpoolLimits::default())
    }

    pub fn new_with_limits(root: impl Into<PathBuf>, limits: SpoolLimits) -> std::io::Result<Self> {
        let root = root.into();
        for d in ["tmp", "new", "cur", "dead", "expired", "delivered", "state"] {
            let p = root.join(d);
            fs::create_dir_all(&p)?;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
            fsync_dir(&p)?;
        }
        fsync_dir(&root)?;
        let spool = Self { root, limits };
        spool.sync_boot_epoch()?;
        Ok(spool)
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Cross-process spool mutation lock: epoch check -> delivered record ->
    /// claim removal (and every claim/reclaim/enqueue/fail) is serialized so
    /// a lease reclaim can never interleave inside an ack.
    fn state_lock(&self) -> std::io::Result<File> {
        use std::os::unix::io::AsRawFd;
        let path = self.dir("state").join("spool.lock");
        let fh = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        let rc = unsafe { libc::flock(fh.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fh)
    }

    /// Monotonic intervals are meaningful only within one boot. On a new
    /// boot id, clear old leases/backoffs so no stale monotonic value can
    /// pin a message for the uptime of a previous boot.
    fn sync_boot_epoch(&self) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let current = boot_id();
        let path = self.dir("state").join("clock-boot");
        let previous = fs::read_to_string(&path).unwrap_or_default();
        if previous.trim() == current {
            return Ok(());
        }
        for (path, meta) in self.walk_files("cur") {
            if meta.lease_until == 0 {
                continue;
            }
            let new_meta = Meta {
                lease_until: 0,
                next_attempt: 0,
                ..meta
            };
            let dst = self.dir("cur").join(new_meta.filename());
            let _ = fs::rename(&path, &dst);
        }
        for (path, meta) in self.walk_files("new") {
            if meta.next_attempt == 0 {
                continue;
            }
            let new_meta = Meta {
                next_attempt: 0,
                ..meta
            };
            let dst = self.dir("new").join(new_meta.filename());
            let _ = fs::rename(&path, &dst);
        }
        let tmp = self.dir("state").join(".clock-boot.tmp");
        dxp4800_core::fsync_write(&tmp, current.as_bytes(), 0o600)?;
        let _ = fs::rename(&tmp, &path);
        fsync_dir(&self.dir("state"))?;
        Ok(())
    }

    fn queued_files_and_bytes(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for dir_name in ["new", "cur"] {
            if let Ok(rd) = fs::read_dir(self.dir(dir_name)) {
                for ent in rd.flatten() {
                    let path = ent.path();
                    if path.is_file() {
                        count += 1;
                        bytes =
                            bytes.saturating_add(fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
                    }
                }
            }
        }
        (count, bytes)
    }

    /// Enqueue one channel copy idempotently by base message id.
    /// Durability: tmp write + file fsync + rename to new + dir fsync.
    /// Capacity: when the spool is full (messages or bytes) this returns
    /// an error and writes/acks nothing (never ack an unsaved notice).
    pub fn enqueue(
        &self,
        msg: &Message,
        channel: &str,
        now_mono: u64,
    ) -> std::io::Result<(String, bool)> {
        let _lock = self.state_lock()?;
        if !safe_id(&msg.id) || !safe_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsafe id or channel",
            ));
        }
        let full_id = format!("{}--{}", msg.id, channel);
        // Same-id retries are idempotent while queued/claimed/delivered,
        // but a resend of an id already dead-lettered must NOT return a
        // silent successful ack (the notice would be lost): fail loud so
        // the producer knows the id is permanently poisoned.
        if self.id_in_dead(&full_id)? {
            return Err(std::io::Error::other(format!(
                "message id {full_id} is already dead-lettered; refusing a silent ack (use a new id)"
            )));
        }
        if self.id_exists(&full_id)? {
            return Ok((full_id, false));
        }
        let mut copy = msg.clone();
        if !copy.channels.iter().any(|c| c == channel) {
            copy.channels.push(channel.to_string());
        }
        let meta = Meta {
            created: now_mono,
            id: full_id.clone(),
            channel: channel.to_string(),
            attempts: 0,
            next_attempt: 0,
            lease_until: 0,
            epoch: 0,
        };
        let tmp = self.dir("tmp").join(format!(".{}.tmp", meta.filename()));
        let new_path = self.dir("new").join(meta.filename());
        let value = serde_json::to_value(&copy).map_err(std::io::Error::other)?;
        let bytes = dxp4800_core::json_sorted_string(&value);
        let (queued_count, queued_bytes) = self.queued_files_and_bytes();
        let incoming = bytes.len() as u64;
        // Critical messages keep a reserved slice of spool capacity so a
        // non-critical flood can never block the notices that matter most.
        let critical = copy.severity >= crate::config::CRITICAL_SEVERITY;
        let reserve_msgs = self.limits.max_messages.div_ceil(10).max(1);
        let reserve_bytes = self.limits.max_bytes.div_ceil(10).max(1);
        let max_msgs = if critical {
            self.limits.max_messages.saturating_add(reserve_msgs)
        } else {
            self.limits.max_messages
        };
        let max_bytes = if critical {
            self.limits.max_bytes.saturating_add(reserve_bytes)
        } else {
            self.limits.max_bytes
        };
        if queued_count >= max_msgs {
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                format!(
                    "spool full: {} queued messages at limit {} (message {} not accepted)",
                    queued_count, max_msgs, msg.id
                ),
            ));
        }
        if queued_bytes.saturating_add(incoming) > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                format!(
                    "spool full: {} bytes + {} exceeds limit {} (message {} not accepted)",
                    queued_bytes, incoming, max_bytes, msg.id
                ),
            ));
        }
        {
            let mut fh = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            fh.write_all(bytes.as_bytes())?;
            fh.flush()?;
            fh.sync_all()?;
        }
        fs::rename(&tmp, &new_path)?;
        fsync_dir(&self.dir("tmp"))?;
        fsync_dir(&self.dir("new"))?;
        Ok((full_id, true))
    }

    fn walk_files(&self, dir_name: &str) -> Vec<(PathBuf, Meta)> {
        let dir = self.dir(dir_name);
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&dir) else {
            return out;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if let Some(meta) = Meta::parse(name) {
                out.push((path, meta));
            }
        }
        out.sort_by_key(|a| a.1.filename());
        out
    }

    fn id_in_dead(&self, full_id: &str) -> std::io::Result<bool> {
        Ok(self.walk_files("dead").iter().any(|(_, m)| m.id == full_id))
    }

    fn id_exists(&self, full_id: &str) -> std::io::Result<bool> {
        for d in ["new", "cur", "dead", "expired", "delivered"] {
            if self.walk_files(d).iter().any(|(_, m)| m.id == full_id) {
                return Ok(true);
            }
        }
        Ok(self
            .dir("delivered")
            .join(format!("{full_id}.json"))
            .is_file())
    }

    fn read_message(&self, path: &Path) -> std::io::Result<Message> {
        let mut text = String::new();
        File::open(path)?.read_to_string(&mut text)?;
        serde_json::from_str(&text).map_err(std::io::Error::other)
    }

    /// Recover expired `cur` leases back to `new` (or finish when a
    /// durable success record already exists). `now` is monotonic.
    pub fn expire_leases(&self, now: u64) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        self.expire_leases_locked(now)
    }

    fn expire_leases_locked(&self, now: u64) -> std::io::Result<()> {
        for (path, mut meta) in self.walk_files("cur") {
            if meta.lease_until > now {
                continue;
            }
            if self.delivered_record(&meta.id).is_file() {
                let _ = fs::remove_file(&path);
                fsync_dir(&self.dir("cur"))?;
                continue;
            }
            let dst = self.dir("new").join(
                Meta {
                    lease_until: 0,
                    next_attempt: 0,
                    ..meta.clone()
                }
                .filename(),
            );
            meta.lease_until = 0;
            meta.next_attempt = 0;
            fs::rename(&path, &dst)?;
            fsync_dir(&self.dir("cur"))?;
            fsync_dir(&self.dir("new"))?;
        }
        Ok(())
    }

    fn delivered_record(&self, id: &str) -> PathBuf {
        self.dir("delivered").join(format!("{id}.json"))
    }

    pub fn is_delivered(&self, full_id: &str) -> bool {
        self.delivered_record(full_id).is_file()
    }

    /// Claim the oldest deliverable message for a channel. If any message
    /// for this channel is already claimed (`cur`), return None so order
    /// is preserved and only the oldest is ever in flight.
    ///
    /// `now_mono` is CLOCK_MONOTONIC; `now_wall` is wall-clock and is used
    /// ONLY for `expires_at`. Expired non-critical items move to `expired`
    /// (record kept, counted in metrics), never silently discarded.
    pub fn claim_oldest(
        &self,
        channel: &str,
        lease_secs: u64,
        now_mono: u64,
        now_wall: u64,
    ) -> std::io::Result<Option<Claimed>> {
        let _lock = self.state_lock()?;
        if !safe_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bad channel",
            ));
        }
        self.expire_leases_locked(now_mono)?;
        if self
            .walk_files("cur")
            .iter()
            .any(|(_, m)| m.channel == channel)
        {
            return Ok(None);
        }
        // Corrupt/unparseable spool files must not silently stop the
        // channel forever: move them to dead loudly and continue.
        if let Ok(rd) = fs::read_dir(self.dir("new")) {
            for ent in rd.flatten() {
                let path = ent.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') || !name.ends_with(".json") {
                    continue;
                }
                if Meta::parse(name).is_none() {
                    eprintln!(
                        "notify-spool: corrupt spool filename {name} moved to dead (not silently skipped)"
                    );
                    let dead = self.dir("dead").join(format!("corrupt-{name}"));
                    let _ = fs::rename(&path, &dead);
                    fsync_dir(&self.dir("new"))?;
                    fsync_dir(&self.dir("dead"))?;
                    self.bump_counter_locked("rejected", 1);
                }
            }
        }
        for (path, meta) in self.walk_files("new") {
            if meta.channel != channel {
                continue;
            }
            // Oldest-only: if the oldest message for this channel is in
            // retry backoff, wait for it rather than delivering newer mail
            // out of order.
            if meta.next_attempt > now_mono {
                return Ok(None);
            }
            let msg = match self.read_message(&path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!(
                        "notify-spool: corrupt spool message {} moved to dead: {e}",
                        path.display()
                    );
                    let dead = self
                        .dir("dead")
                        .join(format!("corrupt-{}", meta.filename()));
                    let _ = fs::rename(&path, &dead);
                    fsync_dir(&self.dir("new"))?;
                    fsync_dir(&self.dir("dead"))?;
                    self.bump_counter_locked("rejected", 1);
                    continue;
                }
            };
            // Critical never expires even if a malformed record somehow
            // carries expires_at; wall clock is compared only here.
            if msg.severity < crate::config::CRITICAL_SEVERITY
                && let Some(exp) = msg.expires_at
                && exp <= now_wall
            {
                let expired = self.dir("expired").join(
                    Meta {
                        lease_until: 0,
                        ..meta.clone()
                    }
                    .filename(),
                );
                fs::rename(&path, &expired)?;
                fsync_dir(&self.dir("new"))?;
                fsync_dir(&self.dir("expired"))?;
                self.bump_counter_locked("expired", 1);
                continue;
            }
            let lease_until = now_mono.saturating_add(lease_secs);
            let claim_epoch = meta.epoch.saturating_add(1);
            let claimed_meta = Meta {
                lease_until,
                epoch: claim_epoch,
                ..meta.clone()
            };
            let dst = self.dir("cur").join(claimed_meta.filename());
            if self.delivered_record(&meta.id).is_file() {
                let _ = fs::remove_file(&path);
                fsync_dir(&self.dir("new"))?;
                continue;
            }
            fs::rename(&path, &dst)?;
            fsync_dir(&self.dir("new"))?;
            fsync_dir(&self.dir("cur"))?;
            return Ok(Some(Claimed {
                path: dst,
                message: msg,
                channel: channel.to_string(),
                attempts: meta.attempts,
                lease_until,
                epoch: claim_epoch,
            }));
        }
        Ok(None)
    }

    fn verify_claim_current(&self, claimed: &Claimed, full_id: &str) -> std::io::Result<()> {
        let current = self.walk_files("cur").into_iter().any(|(path, meta)| {
            path == claimed.path && meta.id == full_id && meta.epoch == claimed.epoch
        });
        if !current || !claimed.path.exists() {
            return Err(std::io::Error::other(format!(
                "stale claim token (epoch {}) for {full_id}: lease was reclaimed or a newer claim took ownership; refusing",
                claimed.epoch
            )));
        }
        Ok(())
    }

    /// Persist the success record (fsynced) BEFORE releasing the claim.
    /// This is the G2 idempotency guard against lease-expiry redelivery and
    /// the claim-epoch guard against a stale worker's ack.
    pub fn ack(&self, claimed: &Claimed) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let full_id = format!("{}--{}", claimed.message.id, claimed.channel);
        self.verify_claim_current(claimed, &full_id)?;
        if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
            && let Ok(ms) = std::env::var("DXP4800_SPOOL_ACK_DELAY_MS")
            && let Ok(ms) = ms.parse::<u64>()
        {
            // Test hook: widen the verify->commit window to prove the lock
            // makes epoch check + delivered write + claim removal atomic.
            std::thread::sleep(std::time::Duration::from_millis(ms.min(2000)));
        }
        let rec = serde_json::json!({
            "id": full_id,
            "channel": claimed.channel,
            "delivered_at": now_rfc3339(),
            "subject": claimed.message.subject,
        });
        let body = dxp4800_core::json_sorted_string(&rec);
        let path = self.delivered_record(&full_id);
        let tmp = self.dir("delivered").join(format!(".{full_id}.tmp"));
        {
            let mut fh = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            fh.write_all(body.as_bytes())?;
            fh.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        fsync_dir(&self.dir("delivered"))?;
        fs::remove_file(&claimed.path)?;
        fsync_dir(&self.dir("cur"))?;
        Ok(())
    }

    /// Failed delivery: permanent or max-attempts -> dead, otherwise
    /// back to new with incrementing attempt and monotonic backoff.
    pub fn fail(
        &self,
        claimed: &Claimed,
        permanent: bool,
        max_attempts: u32,
        now_mono: u64,
        backoff_secs: u64,
    ) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let full_id = format!("{}--{}", claimed.message.id, claimed.channel);
        self.verify_claim_current(claimed, &full_id)?;
        let meta = Meta::parse(
            claimed
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(""),
        )
        .ok_or_else(|| std::io::Error::other("bad cur name"))?;
        let attempts = meta.attempts.saturating_add(1);
        // Critical notifications may dead-letter only on a permanent
        // failure classification; transient channel/network failures keep
        // them retrying (never silently dropped by an attempt cap).
        let critical = claimed.message.severity >= crate::config::CRITICAL_SEVERITY;
        let exhausted = !critical && attempts >= max_attempts;
        let target_dir = if permanent || exhausted {
            "dead"
        } else {
            "new"
        };
        let new_meta = Meta {
            attempts,
            next_attempt: if target_dir == "new" {
                now_mono.saturating_add(backoff_secs.saturating_mul(attempts as u64))
            } else {
                0
            },
            lease_until: 0,
            ..meta
        };
        let dst = self.dir(target_dir).join(new_meta.filename());
        fs::rename(&claimed.path, &dst)?;
        fsync_dir(&self.dir("cur"))?;
        fsync_dir(&self.dir(target_dir))?;
        if target_dir == "dead" {
            eprintln!(
                "notify-spool: message {}--{} dead-lettered ({})",
                claimed.message.id,
                claimed.channel,
                if permanent {
                    "permanent channel/config failure"
                } else {
                    "max attempts exhausted"
                }
            );
        }
        Ok(())
    }

    /// Quota hold (monthly quota, plugin exit 3): back to new with a long
    /// backoff but WITHOUT incrementing the attempt counter, so a quota
    /// that lasts weeks can never push the copy into dead via attempt
    /// exhaustion. The copy is retained (never dropped) until the quota
    /// clears; the core additionally escalates a mail copy for LINE.
    pub fn hold(&self, claimed: &Claimed, now_mono: u64, backoff_secs: u64) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let full_id = format!("{}--{}", claimed.message.id, claimed.channel);
        self.verify_claim_current(claimed, &full_id)?;
        let meta = Meta::parse(
            claimed
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(""),
        )
        .ok_or_else(|| std::io::Error::other("bad cur name"))?;
        let new_meta = Meta {
            next_attempt: now_mono.saturating_add(backoff_secs),
            lease_until: 0,
            ..meta
        };
        let dst = self.dir("new").join(new_meta.filename());
        fs::rename(&claimed.path, &dst)?;
        fsync_dir(&self.dir("cur"))?;
        fsync_dir(&self.dir("new"))?;
        eprintln!(
            "notify-spool: message {}--{} held (monthly quota; retained, attempts kept at {})",
            claimed.message.id, claimed.channel, meta.attempts,
        );
        Ok(())
    }

    /// Ids currently sitting in `expired/` (oldest first).
    pub fn expired_ids(&self) -> Vec<String> {
        self.walk_files("expired")
            .into_iter()
            .map(|(_, m)| m.id)
            .collect()
    }

    /// Ids of expired notices already reported through the single
    /// aggregate notice (bounded: keeps the most recent entries).
    pub fn reported_expired(&self) -> std::collections::BTreeSet<String> {
        std::fs::read_to_string(self.dir("state").join("expired-reported.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    /// Expired ids not yet covered by the aggregate notice.
    pub fn unreported_expired(&self) -> Vec<String> {
        let reported = self.reported_expired();
        self.expired_ids()
            .into_iter()
            .filter(|id| !reported.contains(id))
            .collect()
    }

    /// Mark expired ids as covered by the aggregate notice.
    pub fn mark_expired_reported(&self, ids: &[String]) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let mut reported = self.reported_expired();
        for id in ids {
            reported.insert(id.clone());
        }
        // Bound the ledger so a year of expiries cannot grow it without
        // limit: keep the newest entries (sorted ids carry the claim
        // epoch in their names only loosely, so keep count-based).
        while reported.len() > 5000 {
            if let Some(first) = reported.iter().next().cloned() {
                reported.remove(&first);
            } else {
                break;
            }
        }
        let kept: Vec<&String> = reported.iter().collect();
        let tmp = self.dir("state").join(".expired-reported.tmp");
        dxp4800_core::fsync_write(
            &tmp,
            serde_json::to_string(&kept)
                .map_err(std::io::Error::other)?
                .as_bytes(),
            0o600,
        )?;
        fs::rename(&tmp, self.dir("state").join("expired-reported.json"))?;
        fsync_dir(&self.dir("state"))?;
        Ok(())
    }

    /// Did the specific delivered report `base_id` land in dead? The core
    /// tracks the active dedup entry's last delivered message id, so a
    /// historical dead record does not disable dedup forever after a later
    /// report was delivered successfully.
    pub fn dead_for_id(&self, base_id: &str) -> bool {
        for (path, _meta) in self.walk_files("dead") {
            if let Ok(m) = self.read_message(&path)
                && m.id == base_id
            {
                return true;
            }
        }
        false
    }

    /// Backwards-compatible helper (matches the current key only).
    pub fn dead_for_message(&self, msg: &Message) -> bool {
        for (path, _meta) in self.walk_files("dead") {
            if let Ok(m) = self.read_message(&path)
                && m.id == msg.id
            {
                return true;
            }
        }
        false
    }

    pub fn list_channels(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for (_, m) in self.walk_files("new") {
            set.insert(m.channel);
        }
        set.into_iter().collect()
    }

    pub fn metrics(&self, now_mono: u64) -> Metrics {
        let queued_files = self.walk_files("new");
        let cur_files = self.walk_files("cur");
        let queued = queued_files.len() + cur_files.len();
        let oldest_age_secs = queued_files
            .first()
            .map(|(_, m)| now_mono.saturating_sub(m.created))
            .unwrap_or(0);
        let dead = self.walk_files("dead").len();
        let expired = self.walk_files("expired").len();
        let mut queued_bytes = 0u64;
        for dir in ["new", "cur"] {
            if let Ok(rd) = fs::read_dir(self.dir(dir)) {
                for ent in rd.flatten() {
                    if let Ok(m) = ent.metadata() {
                        queued_bytes = queued_bytes.saturating_add(m.len());
                    }
                }
            }
        }
        let mut delivered_paths: Vec<(std::time::SystemTime, PathBuf)> =
            fs::read_dir(self.dir("delivered"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.path())
                        .filter_map(|p| {
                            let m = fs::metadata(&p).ok()?.modified().ok()?;
                            Some((m, p))
                        })
                        .collect()
                })
                .unwrap_or_default();
        delivered_paths.sort_by_key(|(t, _)| *t);
        let last_delivery_success = delivered_paths
            .last()
            .and_then(|(t, _)| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| {
                time::OffsetDateTime::from_unix_timestamp(d.as_secs() as i64)
                    .ok()
                    .and_then(|dt| {
                        dt.format(&time::format_description::well_known::Rfc3339)
                            .ok()
                    })
                    .map(|s| s.replace("+00:00", "Z"))
                    .unwrap_or_default()
            });
        let rejected = self.counter("rejected");
        let folded = self.counter("folded");
        Metrics {
            queued,
            queued_bytes,
            oldest_age_secs,
            dead,
            expired,
            last_delivery_success,
            rejected,
            folded,
            spool_max_messages: self.limits.max_messages,
            spool_max_bytes: self.limits.max_bytes,
        }
    }

    fn bump_counter_locked(&self, name: &str, delta: u64) {
        let path = self.dir("state").join(format!("{name}.count"));
        let cur: u64 = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let tmp = self.dir("state").join(format!(".{name}.tmp"));
        if dxp4800_core::fsync_write(&tmp, format!("{}\n", cur + delta).as_bytes(), 0o600).is_ok()
            && fs::rename(&tmp, &path).is_ok()
        {
            let _ = fsync_dir(&self.dir("state"));
        }
    }

    /// Counter updates are spool mutations too: serialize them under the
    /// same cross-process lock and fsync the state directory after rename
    /// so a concurrent ack/claim cannot lose a metric update.
    pub fn bump_counter(&self, name: &str, delta: u64) {
        if let Ok(_lock) = self.state_lock() {
            self.bump_counter_locked(name, delta);
        }
    }

    fn counter(&self, name: &str) -> u64 {
        fs::read_to_string(self.dir("state").join(format!("{name}.count")))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Record a rejected/unknown-version raw message in dead and bump the
    /// rejected counter (never silently discarded).
    pub fn record_dead_raw(&self, id_hint: &str, raw: &[u8]) -> std::io::Result<()> {
        let _lock = self.state_lock()?;
        let safe: String = id_hint
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(80)
            .collect();
        let id = if safe.is_empty() {
            format!("rejected-{}", wall_now())
        } else {
            safe
        };
        let meta = Meta {
            created: crate::clock::monotonic_now(),
            id,
            channel: "dead".to_string(),
            attempts: 0,
            next_attempt: 0,
            lease_until: 0,
            epoch: 0,
        };
        let tmp = self.dir("tmp").join(format!(".{}.tmp", meta.filename()));
        let dst = self.dir("dead").join(meta.filename());
        {
            let mut fh = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            fh.write_all(raw)?;
            fh.sync_all()?;
        }
        fs::rename(&tmp, &dst)?;
        fsync_dir(&self.dir("dead"))?;
        self.bump_counter_locked("rejected", 1);
        Ok(())
    }
}
