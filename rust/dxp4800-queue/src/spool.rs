//! Maildir-style spool with durable enqueue, oldest-only claim, lease
//! expiry, and success-record-before-release (G2).

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Metrics {
    pub queued: usize,
    pub oldest_age_secs: u64,
    pub dead: usize,
    pub last_delivery_success: Option<String>,
    pub rejected: u64,
    pub folded: u64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map(|s| s.replace("+00:00", "Z"))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn fsync_dir(dir: &Path) {
    if let Ok(fh) = File::open(dir) {
        let _ = fh.sync_all();
    }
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
}

impl Meta {
    fn filename(&self) -> String {
        format!(
            "{:010}__{}__{}__a{}__n{}__l{}.json",
            self.created, self.id, self.channel, self.attempts, self.next_attempt, self.lease_until
        )
    }

    fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".json")?;
        let parts: Vec<&str> = stem.split("__").collect();
        if parts.len() != 6 {
            return None;
        }
        let created = parts[0].parse().ok()?;
        let id = parts[1].to_string();
        let channel = parts[2].to_string();
        let attempts = parts[3].strip_prefix('a')?.parse().ok()?;
        let next_attempt = parts[4].strip_prefix('n')?.parse().ok()?;
        let lease_until = parts[5].strip_prefix('l')?.parse().ok()?;
        Some(Meta {
            created,
            id,
            channel,
            attempts,
            next_attempt,
            lease_until,
        })
    }
}

#[derive(Debug, Clone)]
pub struct Spool {
    pub root: PathBuf,
}

impl Spool {
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<Self> {
        let root = root.into();
        for d in ["tmp", "new", "cur", "dead", "delivered", "state"] {
            let p = root.join(d);
            fs::create_dir_all(&p)?;
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
            fsync_dir(&p);
        }
        fsync_dir(&root);
        Ok(Self { root })
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Enqueue one channel copy idempotently by base message id.
    /// Durability: tmp write + file fsync + rename to new + dir fsync.
    pub fn enqueue(
        &self,
        msg: &Message,
        channel: &str,
        created: u64,
    ) -> std::io::Result<(String, bool)> {
        if !safe_id(&msg.id) || !safe_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsafe id or channel",
            ));
        }
        let full_id = format!("{}--{}", msg.id, channel);
        if self.id_exists(&full_id)? {
            return Ok((full_id, false));
        }
        let mut copy = msg.clone();
        if !copy.channels.iter().any(|c| c == channel) {
            copy.channels.push(channel.to_string());
        }
        let meta = Meta {
            created,
            id: full_id.clone(),
            channel: channel.to_string(),
            attempts: 0,
            next_attempt: 0,
            lease_until: 0,
        };
        let tmp = self.dir("tmp").join(format!(".{}.tmp", meta.filename()));
        let new_path = self.dir("new").join(meta.filename());
        let value = serde_json::to_value(&copy).map_err(std::io::Error::other)?;
        let bytes = dxp4800_core::json_sorted_string(&value);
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
        fsync_dir(&self.dir("tmp"));
        fsync_dir(&self.dir("new"));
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
        out.sort_by(|a, b| a.1.filename().cmp(&b.1.filename()));
        out
    }

    fn id_exists(&self, full_id: &str) -> std::io::Result<bool> {
        for d in ["new", "cur", "dead", "delivered"] {
            if self.walk_files(d).iter().any(|(_, m)| m.id == full_id) {
                return Ok(true);
            }
        }
        // Legacy delivered marker by exact id (before channel suffix).
        if self
            .dir("delivered")
            .join(format!("{full_id}.json"))
            .is_file()
        {
            return Ok(true);
        }
        Ok(false)
    }

    fn read_message(&self, path: &Path) -> std::io::Result<Message> {
        let mut text = String::new();
        File::open(path)?.read_to_string(&mut text)?;
        serde_json::from_str(&text).map_err(std::io::Error::other)
    }

    /// Recover expired `cur` leases back to `new` (or finish when a
    /// durable success record already exists).
    pub fn expire_leases(&self, now: u64) -> std::io::Result<()> {
        for (path, mut meta) in self.walk_files("cur") {
            if meta.lease_until > now {
                continue;
            }
            if self.delivered_record(&meta.id).is_file() {
                let _ = fs::remove_file(&path);
                fsync_dir(&self.dir("cur"));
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
            fsync_dir(&self.dir("cur"));
            fsync_dir(&self.dir("new"));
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
    pub fn claim_oldest(
        &self,
        channel: &str,
        lease_secs: u64,
        now: u64,
    ) -> std::io::Result<Option<Claimed>> {
        if !safe_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bad channel",
            ));
        }
        self.expire_leases(now)?;
        if self
            .walk_files("cur")
            .iter()
            .any(|(_, m)| m.channel == channel)
        {
            return Ok(None);
        }
        for (path, meta) in self.walk_files("new") {
            if meta.channel != channel {
                continue;
            }
            if meta.next_attempt > now {
                continue;
            }
            let msg = self.read_message(&path)?;
            if let Some(exp) = msg.expires_at
                && exp <= now
            {
                let dead = self.dir("dead").join(
                    Meta {
                        lease_until: 0,
                        ..meta.clone()
                    }
                    .filename(),
                );
                fs::rename(&path, &dead)?;
                fsync_dir(&self.dir("new"));
                fsync_dir(&self.dir("dead"));
                continue;
            }
            let lease_until = now.saturating_add(lease_secs);
            let claimed_meta = Meta {
                lease_until,
                ..meta.clone()
            };
            let dst = self.dir("cur").join(claimed_meta.filename());
            if self.delivered_record(&meta.id).is_file() {
                let _ = fs::remove_file(&path);
                fsync_dir(&self.dir("new"));
                continue;
            }
            fs::rename(&path, &dst)?;
            fsync_dir(&self.dir("new"));
            fsync_dir(&self.dir("cur"));
            return Ok(Some(Claimed {
                path: dst,
                message: msg,
                channel: channel.to_string(),
                attempts: meta.attempts,
                lease_until,
            }));
        }
        Ok(None)
    }

    /// Persist the success record (fsynced) BEFORE releasing the claim.
    /// This is the G2 idempotency guard against lease-expiry redelivery.
    pub fn ack(&self, claimed: &Claimed) -> std::io::Result<()> {
        let full_id = format!("{}--{}", claimed.message.id, claimed.channel);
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
        fsync_dir(&self.dir("delivered"));
        fs::remove_file(&claimed.path)?;
        fsync_dir(&self.dir("cur"));
        Ok(())
    }

    /// Failed delivery: permanent or max-attempts -> dead, otherwise
    /// back to new with incrementing attempt and next_attempt policy.
    pub fn fail(
        &self,
        claimed: &Claimed,
        permanent: bool,
        max_attempts: u32,
        now: u64,
        backoff_secs: u64,
    ) -> std::io::Result<()> {
        let meta = Meta::parse(
            claimed
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(""),
        )
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "bad cur name"))?;
        let attempts = meta.attempts.saturating_add(1);
        let target_dir = if permanent || attempts >= max_attempts {
            "dead"
        } else {
            "new"
        };
        let new_meta = Meta {
            attempts,
            next_attempt: if target_dir == "new" {
                now.saturating_add(backoff_secs.saturating_mul(attempts as u64))
            } else {
                0
            },
            lease_until: 0,
            ..meta
        };
        let dst = self.dir(target_dir).join(new_meta.filename());
        fs::rename(&claimed.path, &dst)?;
        fsync_dir(&self.dir("cur"));
        fsync_dir(&self.dir(target_dir));
        Ok(())
    }

    pub fn list_channels(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for (_, m) in self.walk_files("new") {
            set.insert(m.channel);
        }
        set.into_iter().collect()
    }

    pub fn metrics(&self, now: u64) -> Metrics {
        let queued_files = self.walk_files("new");
        let queued = queued_files.len() + self.walk_files("cur").len();
        let oldest_age_secs = queued_files
            .first()
            .map(|(_, m)| now.saturating_sub(m.created))
            .unwrap_or(0);
        let dead = self.walk_files("dead").len();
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
        delivered_paths.sort_by(|a, b| a.0.cmp(&b.0));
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
            oldest_age_secs,
            dead,
            last_delivery_success,
            rejected,
            folded,
        }
    }

    pub fn bump_counter(&self, name: &str, delta: u64) {
        let path = self.dir("state").join(format!("{name}.count"));
        let cur: u64 = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let tmp = self.dir("state").join(format!(".{name}.tmp"));
        if dxp4800_core::fsync_write(&tmp, format!("{}\n", cur + delta).as_bytes(), 0o600).is_ok() {
            let _ = fs::rename(&tmp, &path);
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
        let safe: String = id_hint
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(80)
            .collect();
        let id = if safe.is_empty() {
            format!("rejected-{}", now_unix())
        } else {
            safe
        };
        let meta = Meta {
            created: now_unix(),
            id,
            channel: "dead".to_string(),
            attempts: 0,
            next_attempt: 0,
            lease_until: 0,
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
        fsync_dir(&self.dir("dead"));
        self.bump_counter("rejected", 1);
        Ok(())
    }
}
