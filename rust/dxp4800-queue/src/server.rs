//! Notification core Unix socket ingress (socket activation aware) and
//! SO_PEERCRED source attribution. Ack is returned only after durable
//! spool/dedup state. Critical severity has a reserved rate bucket and
//! never expires; capacity-full rejects loudly without ack.

use crate::clock::{boot_id, monotonic_now, wall_now};
use crate::config::QueueConfig;
use crate::dedup::{DedupDecision, DedupEngine};
use crate::routing::{Routing, route_channels};
use crate::spool::{Message, SPOOL_SCHEMA, Spool, SpoolLimits};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 { Some(cred.uid) } else { None }
}

fn load_uid_sources(path: &Path) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    if let Ok(text) = fs::read_to_string(path)
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text)
    {
        for (k, v) in map {
            if let (Ok(uid), Some(src)) = (k.parse::<u32>(), v.as_str()) {
                out.insert(uid, src.to_string());
            }
        }
    }
    out
}

#[derive(Debug, Default)]
struct RateLimiter {
    window_start: u64,
    noncritical_global: u64,
    critical: u64,
    by_source: BTreeMap<String, u64>,
    by_severity: BTreeMap<u8, u64>,
}

impl RateLimiter {
    fn reset_if_needed(&mut self, now_mono: u64) {
        if self.window_start == 0 || now_mono.saturating_sub(self.window_start) >= 60 {
            self.window_start = now_mono;
            self.noncritical_global = 0;
            self.critical = 0;
            self.by_source.clear();
            self.by_severity.clear();
        }
    }

    /// Critical traffic uses its own reserved quota and is never refused
    /// because non-critical notices exhausted the global/severity/source
    /// buckets. Non-critical traffic is bounded globally, per severity,
    /// and per source.
    fn allow(
        &mut self,
        now_mono: u64,
        source: &str,
        severity: u8,
        cfg: &QueueConfig,
    ) -> Result<(), String> {
        self.reset_if_needed(now_mono);
        let r = &cfg.rate_limit;
        if cfg.is_critical(severity) {
            if r.critical_per_minute > 0 && self.critical >= r.critical_per_minute {
                return Err(format!(
                    "critical rate limit reached ({}/min)",
                    r.critical_per_minute
                ));
            }
            self.critical = self.critical.saturating_add(1);
            return Ok(());
        }
        if r.global_per_minute > 0 && self.noncritical_global >= r.global_per_minute {
            return Err(format!(
                "non-critical global rate limit reached ({}/min)",
                r.global_per_minute
            ));
        }
        if r.per_source_per_minute > 0 {
            let cur = self.by_source.get(source).copied().unwrap_or(0);
            if cur >= r.per_source_per_minute {
                return Err(format!(
                    "source {source} rate limit reached ({}/min)",
                    r.per_source_per_minute
                ));
            }
        }
        if r.per_severity_per_minute > 0 {
            let cur = self.by_severity.get(&severity).copied().unwrap_or(0);
            if cur >= r.per_severity_per_minute {
                return Err(format!(
                    "severity {severity} rate limit reached ({}/min)",
                    r.per_severity_per_minute
                ));
            }
        }
        self.noncritical_global = self.noncritical_global.saturating_add(1);
        *self.by_source.entry(source.to_string()).or_default() += 1;
        *self.by_severity.entry(severity).or_default() += 1;
        Ok(())
    }
}

pub struct Core {
    pub spool: Spool,
    pub dedup: DedupEngine,
    pub dedup_path: PathBuf,
    pub routing: Routing,
    pub uid_sources: BTreeMap<u32, String>,
    pub config: QueueConfig,
    limiter: RateLimiter,
    boot: String,
    config_path: PathBuf,
    routing_path: PathBuf,
    uid_sources_path: PathBuf,
    fingerprints: (String, String, String),
}

fn file_fingerprint(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => dxp4800_core::sha256_hex_bytes(&bytes),
        Err(_) => "missing".to_string(),
    }
}

fn fingerprints(paths: (&Path, &Path, &Path)) -> (String, String, String) {
    (
        file_fingerprint(paths.0),
        file_fingerprint(paths.1),
        file_fingerprint(paths.2),
    )
}

/// Pure mountinfo predicate: `/persist` must appear as a mount point.
pub fn mountinfo_has_persist(text: &str) -> bool {
    for line in text.lines() {
        let Some(mp) = line.split_whitespace().nth(4) else {
            continue;
        };
        if mp == "/persist" {
            return true;
        }
    }
    false
}

/// True when `/persist` is a real mount point (the notification spool must
/// never silently ack against a directory that is actually the read-only
/// root filesystem fallback).
pub fn persist_is_mounted() -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .map(|t| mountinfo_has_persist(&t))
        .unwrap_or(false)
}

impl Core {
    pub fn new(spool_root: &Path, routing_path: &Path, uid_sources_path: &Path) -> Self {
        Self::with_config(
            spool_root,
            routing_path,
            uid_sources_path,
            QueueConfig::default(),
        )
    }

    pub fn with_config(
        spool_root: &Path,
        routing_path: &Path,
        uid_sources_path: &Path,
        config: QueueConfig,
    ) -> Self {
        Self::with_config_checked(spool_root, routing_path, uid_sources_path, config)
            .expect("queue core init")
    }

    /// Fallible constructor: malformed routing / a declared dedup window
    /// that cannot be applied is loud, never fail-open.
    pub fn with_config_checked(
        spool_root: &Path,
        routing_path: &Path,
        uid_sources_path: &Path,
        config: QueueConfig,
    ) -> Result<Self, String> {
        let config_path = routing_path.with_file_name("config.json");
        Self::with_config_checked_path(
            spool_root,
            routing_path,
            uid_sources_path,
            &config_path,
            config,
        )
    }

    pub fn with_config_checked_path(
        spool_root: &Path,
        routing_path: &Path,
        uid_sources_path: &Path,
        config_path: &Path,
        config: QueueConfig,
    ) -> Result<Self, String> {
        let spool = Spool::new_with_limits(
            spool_root,
            SpoolLimits {
                max_messages: config.spool_max_messages.max(1),
                max_bytes: config.spool_max_bytes.max(1),
            },
        )
        .map_err(|e| format!("spool init failed: {e}"))?;
        let dedup_path = spool.dir("state").join("dedup.json");
        let routing = Routing::try_load(routing_path)?;
        let mut dedup = DedupEngine::load_checked(&dedup_path)?;
        // The generated routing file carries the declared dedup window;
        // apply it instead of silently ignoring the declaration.
        dedup.set_window_secs(routing.window_secs)?;
        let fp = fingerprints((config_path, routing_path, uid_sources_path));
        Ok(Self {
            dedup,
            dedup_path,
            routing,
            uid_sources: load_uid_sources(uid_sources_path),
            spool,
            config,
            limiter: RateLimiter::default(),
            boot: boot_id(),
            config_path: config_path.to_path_buf(),
            routing_path: routing_path.to_path_buf(),
            uid_sources_path: uid_sources_path.to_path_buf(),
            fingerprints: fp,
        })
    }

    /// Reload generated queue policy/routing/uid map whenever a newer
    /// generation replaces them. Invalid files fail loud (the caller
    /// rejects ingress, never serving stale policy silently).
    pub fn reload_if_changed(&mut self) -> Result<bool, String> {
        let fp = fingerprints((
            &self.config_path,
            &self.routing_path,
            &self.uid_sources_path,
        ));
        if fp == self.fingerprints {
            return Ok(false);
        }
        let config = QueueConfig::load(&self.config_path)?;
        let routing = Routing::try_load(&self.routing_path)?;
        let mut dedup = DedupEngine::load_checked(&self.dedup_path)?;
        dedup.set_window_secs(routing.window_secs)?;
        self.spool.limits = SpoolLimits {
            max_messages: config.spool_max_messages.max(1),
            max_bytes: config.spool_max_bytes.max(1),
        };
        self.config = config;
        self.routing = routing;
        self.dedup = dedup;
        self.uid_sources = load_uid_sources(&self.uid_sources_path);
        self.limiter = RateLimiter::default();
        self.fingerprints = fp;
        eprintln!("notify-core: reloaded queue config/routing/uid map after generation change");
        Ok(true)
    }

    fn spool_mounted(&self) -> bool {
        let root = self.spool.root.to_string_lossy();
        if root.starts_with("/persist") {
            persist_is_mounted()
        } else {
            true
        }
    }

    fn reject(&mut self, message: &str) -> Value {
        self.spool.bump_counter("rejected", 1);
        eprintln!("notify-core: rejected ingress: {message}");
        json!({"ack": false, "error": message})
    }

    pub fn handle_json(
        &mut self,
        raw: &str,
        uid: Option<u32>,
        now_mono: u64,
        now_wall: u64,
    ) -> Value {
        if let Err(e) = self.reload_if_changed() {
            return self.reject(&format!(
                "queue config reload failed (refusing stale policy): {e}"
            ));
        }
        // Never acknowledge a notice when /persist is not a mount: the
        // spool would be a transient directory on the wrong filesystem.
        if !self.spool_mounted() {
            return self.reject(
                "persist mount unavailable (refusing to acknowledge into an unmounted spool)",
            );
        }
        // A different boot id means stored monotonic intervals are stale.
        if self.boot != boot_id() {
            self.boot = boot_id();
            self.dedup.rebase_boot();
            self.limiter = RateLimiter::default();
        }
        let value: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(_) => return self.reject("invalid json"),
        };
        let schema = value.get("schema_version").and_then(Value::as_u64);
        if schema != Some(SPOOL_SCHEMA as u64) {
            let hint = value.get("id").and_then(Value::as_str).unwrap_or("");
            // Ack only after the dead record is durably persisted; a failed
            // dead write must be loud and must not acknowledge.
            return match self.spool.record_dead_raw(hint, raw.as_bytes()) {
                Ok(()) => json!({"ack": true, "dead": true, "error": "schema_version mismatch"}),
                Err(e) => json!({
                    "ack": false,
                    "error": format!("schema mismatch dead record failed: {e}")
                }),
            };
        }
        let mut msg: Message = match serde_json::from_value(value) {
            Ok(m) => m,
            Err(e) => return self.reject(&format!("schema: {e}")),
        };
        if msg.id.is_empty() || msg.dedup_key.is_empty() {
            return self.reject("id and dedup_key are required");
        }
        if !crate::spool::safe_id(&msg.id) {
            return self.reject("unsafe id");
        }
        // Source is derived from SO_PEERCRED, never trusted from payload.
        // If peer credentials are unavailable we must NOT default to root
        // (that would let an unauthenticated producer spoof uid 0).
        let Some(uid) = uid else {
            return self.reject("SO_PEERCRED unavailable (refusing to attribute as root)");
        };
        msg.source = self
            .uid_sources
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| format!("uid:{uid}"));
        if msg.created_at.is_empty() {
            msg.created_at = time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .map(|s| s.replace("+00:00", "Z"))
                .unwrap_or_default();
        }
        // Severity-based expiry: critical never expires (even if the
        // producer supplied expires_at); non-critical uses explicit value
        // or the configured severity TTL.
        msg.expires_at = self
            .config
            .effective_expires_at(msg.severity, msg.expires_at, now_wall);
        // Producer cannot choose channels. Routing must produce a channel;
        // an unroutable notice is rejected loudly now, never parked forever.
        msg.channels.clear();
        let channels = route_channels(&self.routing, &msg);
        let channels: Vec<String> = channels
            .into_iter()
            .filter(|c| crate::spool::safe_channel(c))
            .collect();
        if channels.is_empty() {
            return self.reject(&format!(
                "no channel configured for severity {} source {}",
                msg.severity, msg.source
            ));
        }
        // Rate limit per severity/source with a reserved critical quota.
        if let Err(e) = self
            .limiter
            .allow(now_mono, &msg.source, msg.severity, &self.config)
        {
            return self.reject(&format!("rate limited: {e}"));
        }
        // Compute the dedup transition on a copy: dedup state is committed
        // only after the spool copies are durable, so a full spool never
        // suppresses the retry of a notice that was never saved.
        let mut candidate = self.dedup.clone();
        let previous_delivered = candidate.active_delivered_id(&msg);
        let mut decision = candidate.process(&msg, now_mono);
        if matches!(decision, DedupDecision::Fold { .. })
            && previous_delivered
                .as_deref()
                .is_some_and(|id| self.spool.dead_for_id(id))
        {
            // The active entry's last delivered report landed in dead: do
            // not fold repeats forever; deliver again carrying the folded
            // count. Only that specific dead report reopens the key (a
            // historical dead record must not disable dedup permanently).
            let folded = candidate.reopen(&msg, now_mono);
            let key = msg
                .correlation_group
                .as_ref()
                .filter(|g| !g.is_empty())
                .map(|g| format!("group:{g}"))
                .unwrap_or_else(|| msg.dedup_key.clone());
            decision = DedupDecision::Deliver {
                folded_previous: folded,
                key,
            };
        }
        match decision {
            DedupDecision::Fold { folded, .. } => {
                if let Err(e) = candidate.save(&self.dedup_path) {
                    return json!({"ack": false, "error": format!("dedup state fsync failed: {e}")});
                }
                self.dedup = candidate;
                self.spool.bump_counter("folded", 1);
                json!({"ack": true, "id": msg.id, "folded": true, "folded_count": folded})
            }
            DedupDecision::Deliver {
                folded_previous, ..
            } => {
                if folded_previous > 0 {
                    msg.body = format!(
                        "{}\n\n[folded {} earlier report(s) in this correlation group]",
                        msg.body, folded_previous
                    );
                }
                let mut ids = Vec::new();
                for ch in channels {
                    match self.spool.enqueue(&msg, &ch, now_mono) {
                        Ok((id, _)) => ids.push(id),
                        Err(e) => {
                            // Never ack an unsaved notice; dedup state is not
                            // committed either, so retry after space succeeds.
                            self.spool.bump_counter("rejected", 1);
                            return json!({"ack": false, "error": format!("spool enqueue failed: {e}")});
                        }
                    }
                }
                if let Err(e) = candidate.save(&self.dedup_path) {
                    return json!({"ack": false, "error": format!("dedup state fsync failed: {e}")});
                }
                self.dedup = candidate;
                json!({"ack": true, "id": msg.id, "channels": ids})
            }
        }
    }

    fn handle_stream(&mut self, mut stream: UnixStream) {
        let uid = peer_uid(&stream);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        // Newline-framed protocol: reply as soon as one JSON line arrives,
        // never waiting for EOF (a producer that keeps the write side open
        // used to deadlock until its ack timeout).
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.contains(&b'\n') || buf.len() > 1_048_576 {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        let raw = String::from_utf8_lossy(&buf);
        let line = raw.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        let r = if line.is_empty() {
            self.reject("empty request")
        } else if uid.is_none() {
            json!({"ack": false, "error": "SO_PEERCRED unavailable (refusing ingress)"})
        } else {
            self.handle_json(line, uid, monotonic_now(), wall_now())
        };
        let _ = stream.write_all(r.to_string().as_bytes());
        let _ = stream.write_all(b"\n");
        let _ = stream.flush();
    }
}

/// Bind the Unix socket (or adopt systemd socket activation fd 3) and
/// serve connections forever.
pub fn serve(core: &mut Core, socket_path: &Path) -> std::io::Result<()> {
    let listeners: Vec<UnixListener> = if std::env::var("LISTEN_FDS").as_deref() == Ok("1") {
        let fd = 3;
        vec![unsafe { UnixListener::from_raw_fd(fd) }]
    } else {
        if let Some(parent) = socket_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)?;
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660));
        vec![listener]
    };
    loop {
        for listener in &listeners {
            match listener.accept() {
                Ok((stream, _)) => core.handle_stream(stream),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
    }
}
