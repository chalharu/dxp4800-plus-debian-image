//! At-least-once notify outbox (alpha.15 item-6 foundation).
//!
//! Mirrors the `notify-send` outbox discipline exactly so the future Rust
//! notify core can adopt this crate without changing on-disk semantics:
//! - one JSON record per `<id>.json` file, written via tmp-file + rename
//!   with file + directory fsync (a power loss between enqueue and the
//!   next btrfs commit must never lose a queued mail);
//! - readers skip `*.tmp` and unparseable files (a torn write or a corrupt
//!   record never blocks the queue);
//! - a record leaves the outbox only after ALL channels succeed (the
//!   caller deletes); attempts are tracked in-record.
//!
//! No network, no YAML here: the channel plugins and the routing live in
//! later crates. JSON (serde_json) is the record encoding, matching the
//! Python implementation byte-for-byte in shape.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use dxp4800_core::json_sorted_string;
use serde::{Deserialize, Serialize};

/// On-disk record schema version (matches notify-send `SCHEMA`).
pub const SCHEMA: u32 = 1;

/// Per-process enqueue sequence: two enqueues in the same second with the
/// same tag must never share an id (mirrors the notify-send hardening —
/// the old {time}-{pid}-{tag} shape let the second write silently
/// overwrite the first). Pre-increment like the Python module global,
/// so the first id in a process ends in -0001.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// One queued notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    pub id: String,
    pub ts: String,
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub attempts: u64,
}

/// Path of the queue file for `id` inside `dir`.
pub fn record_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

/// Enqueue a notification. Returns the record id.
///
/// Durability: tmp-file + rename, fsync the file, then fsync the
/// directory. fsync failures are tolerated exactly like the Python
/// implementation (best effort on exotic filesystems), but a failed
/// rename propagates.
pub fn enqueue(dir: &Path, subject: &str, body: &str, tag: &str) -> std::io::Result<String> {
    fs::create_dir_all(dir)?;
    let now = time::OffsetDateTime::now_utc();
    let ts = now
        .format(&time::format_description::well_known::Rfc3339)
        .map(|s| s.replace("+00:00", "Z"))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let id = format!(
        "{}-{}-{}-{:04}",
        now.unix_timestamp(),
        std::process::id(),
        tag_or_manual(tag),
        SEQ.fetch_add(1, Ordering::Relaxed) + 1
    );
    let record = Record {
        schema: SCHEMA,
        id: id.clone(),
        ts,
        subject: subject.to_string(),
        body: body.to_string(),
        tag: tag.to_string(),
        attempts: 0,
    };
    let tmp_path = dir.join(format!(".{id}.json.tmp"));
    let path = record_path(dir, &id);
    {
        let mut fh = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)?;
        let value = serde_json::to_value(&record).map_err(std::io::Error::other)?;
        let buf = json_sorted_string(&value);
        fh.write_all(buf.as_bytes())?;
        fh.flush()?;
        let _ = fh.sync_all();
    }
    fs::rename(&tmp_path, &path)?;
    if let Ok(dirfh) = File::open(dir) {
        let _ = dirfh.sync_all();
    }
    Ok(id)
}

fn tag_or_manual(tag: &str) -> &str {
    if tag.is_empty() { "manual" } else { tag }
}

/// List queued records in filename order, skipping `*.tmp` leftovers and
/// unparseable files (they must never block the queue).
pub fn list_queued(dir: &Path) -> Vec<(PathBuf, Record)> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension().is_some_and(|ext| ext == "json")
                        && !path
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().ends_with(".tmp"))
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut out = Vec::new();
    for path in names {
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "outbox: unreadable record {}: {e}; leaving it queued",
                    path.display()
                );
                continue;
            }
        };
        let record = match serde_json::from_slice::<Record>(&data) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "outbox: CORRUPT record {}: {e}; skipping it (queue continues, operator action required)",
                    path.display()
                );
                continue;
            }
        };
        out.push((path, record));
    }
    out
}

/// Record one delivery attempt (atomic rewrite). Called by the core after
/// each channel round, before deciding success/failure.
pub fn mark_attempted(path: &Path) -> std::io::Result<()> {
    let data = fs::read(path)?;
    let mut record: Record = serde_json::from_slice(&data).map_err(std::io::Error::other)?;
    record.attempts = record.attempts.saturating_add(1);
    let tmp_path = path.with_extension("json.tmp");
    {
        let mut fh = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&tmp_path)?;
        let value = serde_json::to_value(&record).map_err(std::io::Error::other)?;
        let buf = json_sorted_string(&value);
        fh.write_all(buf.as_bytes())?;
        fh.flush()?;
        let _ = fh.sync_all();
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Remove a record after ALL channels succeeded.
pub fn dequeue(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn tmpdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("dxp4800-outbox-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn enqueue_list_round_trip() {
        let dir = tmpdir("roundtrip");
        let id = enqueue(&dir, "subject A", "body A", "gate").unwrap();
        let queued = list_queued(&dir);
        assert_eq!(queued.len(), 1);
        let (path, rec) = &queued[0];
        assert_eq!(path, &record_path(&dir, &id));
        assert_eq!(rec.schema, SCHEMA);
        assert_eq!(rec.subject, "subject A");
        assert_eq!(rec.body, "body A");
        assert_eq!(rec.tag, "gate");
        assert_eq!(rec.attempts, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tmp_and_corrupt_files_never_block_the_queue() {
        let dir = tmpdir("skip");
        fs::write(dir.join(".abc.json.tmp"), b"partial").unwrap();
        fs::write(dir.join("broken.json"), b"not json{{").unwrap();
        let id = enqueue(&dir, "s", "b", "").unwrap();
        let queued = list_queued(&dir);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.id, id);
        assert_eq!(queued[0].1.tag, "");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attempts_increment_and_dequeue_removes() {
        let dir = tmpdir("attempts");
        let id = enqueue(&dir, "s", "b", "t").unwrap();
        let path = record_path(&dir, &id);
        mark_attempted(&path).unwrap();
        mark_attempted(&path).unwrap();
        let queued = list_queued(&dir);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.attempts, 2);
        dequeue(&path).unwrap();
        assert!(list_queued(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ids_are_unique_across_enqueues() {
        let dir = tmpdir("unique");
        let mut ids = HashSet::new();
        for _ in 0..50 {
            ids.insert(enqueue(&dir, "s", "b", "t").unwrap());
        }
        assert_eq!(ids.len(), 50);
        assert_eq!(list_queued(&dir).len(), 50);
        let _ = fs::remove_dir_all(&dir);
    }
}
