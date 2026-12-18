//! Notification core Unix socket ingress (socket activation aware) and
//! SO_PEERCRED source attribution. Ack is returned only after durable
//! spool/dedup state.

use crate::dedup::{DedupDecision, DedupEngine};
use crate::routing::{Routing, route_channels};
use crate::spool::{Message, SPOOL_SCHEMA, Spool};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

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

pub struct Core {
    pub spool: Spool,
    pub dedup: DedupEngine,
    pub dedup_path: PathBuf,
    pub routing: Routing,
    pub uid_sources: BTreeMap<u32, String>,
}

impl Core {
    pub fn new(spool_root: &Path, routing_path: &Path, uid_sources_path: &Path) -> Self {
        let spool = Spool::new(spool_root).expect("spool init");
        let dedup_path = spool.dir("state").join("dedup.json");
        Self {
            dedup: DedupEngine::load(&dedup_path),
            dedup_path,
            routing: Routing::load(routing_path),
            uid_sources: load_uid_sources(uid_sources_path),
            spool,
        }
    }

    pub fn handle_json(&mut self, raw: &str, uid: Option<u32>, now: u64) -> Value {
        let value: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(_) => {
                self.spool.bump_counter("rejected", 1);
                return json!({"ack": false, "error": "invalid json"});
            }
        };
        let schema = value.get("schema_version").and_then(Value::as_u64);
        if schema != Some(SPOOL_SCHEMA as u64) {
            let hint = value.get("id").and_then(Value::as_str).unwrap_or("");
            let _ = self.spool.record_dead_raw(hint, raw.as_bytes());
            return json!({"ack": true, "dead": true, "error": "schema_version mismatch"});
        }
        let mut msg: Message = match serde_json::from_value(value) {
            Ok(m) => m,
            Err(e) => {
                self.spool.bump_counter("rejected", 1);
                return json!({"ack": false, "error": format!("schema: {e}")});
            }
        };
        if msg.id.is_empty() || msg.dedup_key.is_empty() {
            self.spool.bump_counter("rejected", 1);
            return json!({"ack": false, "error": "id and dedup_key are required"});
        }
        if !crate::spool::safe_id(&msg.id) {
            self.spool.bump_counter("rejected", 1);
            return json!({"ack": false, "error": "unsafe id"});
        }
        // Source is derived from SO_PEERCRED, never trusted from payload.
        let uid = uid.unwrap_or(0);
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
        // Producer cannot choose channels.
        msg.channels.clear();
        let decision = self.dedup.process(&msg, now);
        if let Err(e) = self.dedup.save(&self.dedup_path) {
            return json!({"ack": false, "error": format!("dedup state fsync failed: {e}")});
        }
        match decision {
            DedupDecision::Fold { folded, .. } => {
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
                let channels = route_channels(&self.routing, &msg);
                let mut ids = Vec::new();
                for ch in channels {
                    match self.spool.enqueue(&msg, &ch, now) {
                        Ok((id, _)) => ids.push(id),
                        Err(e) => {
                            return json!({"ack": false, "error": format!("spool fsync failed: {e}")});
                        }
                    }
                }
                json!({"ack": true, "id": msg.id, "channels": ids})
            }
        }
    }

    fn handle_stream(&mut self, mut stream: UnixStream) {
        let uid = peer_uid(&stream);
        let mut buf = Vec::new();
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let _ = stream.read_to_end(&mut buf);
        let raw = String::from_utf8_lossy(&buf);
        let reply = for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let r = self.handle_json(line, uid, now_unix());
            let _ = stream.write_all(r.to_string().as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
            break;
        };
        let _ = reply;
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
    // Simple sequential accept loop: each request is short and fsync
    // bound; socket activation keeps connections queued during startup.
    loop {
        for listener in &listeners {
            match listener.accept() {
                Ok((stream, _)) => core.handle_stream(stream),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
    }
}
