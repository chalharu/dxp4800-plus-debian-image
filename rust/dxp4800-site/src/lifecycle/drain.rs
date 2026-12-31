//! Conntrack session drain and port filters (split from lifecycle).

use super::*;

fn entry_port_filter(plan: &AppPlan) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    if let Some(ports) = plan
        .contract
        .pointer("/entry/ports")
        .and_then(Value::as_array)
    {
        for p in ports {
            if let (Some(proto), Some(port)) = (
                p.get("proto").and_then(Value::as_str),
                p.get("port").and_then(Value::as_u64),
            ) {
                out.push((proto.to_string(), port as u16));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Drain filter is the union of the old and new generation entry ports:
/// an in-flight session is identified by the old generation's reply sport;
/// if the new contract changes/removes a port, counting only the new ports
/// would miss live old sessions and stop the old generation under them.
pub(crate) fn drain_port_filter(
    plan: &AppPlan,
    old_spec: Option<&EntrySpec>,
) -> Vec<(String, u16)> {
    let mut out = entry_port_filter(plan);
    if let Some(spec) = old_spec {
        for p in &spec.ports {
            out.push((p.proto.clone(), p.port));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn drain_has_sessions(
    podman: &str,
    policy: &DrainPolicy,
    old_ip: &str,
    old_container: &str,
    ports: &[(String, u16)],
) -> Result<bool, String> {
    match policy.detect.as_str() {
        "app-layer" => {
            let command = policy.app_session_command.as_deref().ok_or_else(|| {
                "drain app-layer detector requires app_session_command".to_string()
            })?;
            let out = std::process::Command::new(podman)
                .args(["exec", old_container, "sh", "-c", command])
                .output()
                .map_err(|e| format!("app-layer drain probe spawn failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "app-layer drain probe exited {}: {}",
                    out.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string()),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let n: u64 = text.trim().parse().map_err(|_| {
                format!(
                    "app-layer drain probe returned non-integer session count {:?}",
                    text.trim()
                )
            })?;
            Ok(n > 0)
        }
        "conntrack-reply" => {
            let path = conntrack_path();
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("drain probe cannot read {}: {e}", path.display()))?;
            Ok(conntrack_reply_sessions_for_ports(&text, old_ip, ports) > 0)
        }
        "haproxy-stats" => {
            // NAS-62: proxy/backend generation drain counts via HAProxy
            // stats (per-backend live sessions), not conntrack. The stats
            // socket is queried through the proxy container; the CSV is
            // parsed by `haproxy_backend_sessions`.
            let out = std::process::Command::new(podman)
                .args([
                    "exec",
                    old_container,
                    "sh",
                    "-c",
                    "echo 'show stat' | socat unix-connect:/run/haproxy/admin.sock stdio 2>/dev/null || cat /run/haproxy/stats.csv 2>/dev/null",
                ])
                .output()
                .map_err(|e| format!("haproxy-stats drain probe spawn failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "haproxy-stats drain probe exited {}: {}",
                    out.status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_string()),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let text = String::from_utf8_lossy(&out.stdout);
            Ok(crate::entry::sni::haproxy_backend_sessions(&text, old_container) > 0)
        }
        other => Err(format!(
            "unknown drain detector {other:?} (conntrack-reply|app-layer|haproxy-stats)"
        )),
    }
}

pub(crate) fn drain_wait(
    podman: &str,
    policy: &DrainPolicy,
    old_ip: &str,
    old_container: &str,
    ports: &[(String, u16)],
) -> Result<bool, String> {
    let deadline = Instant::now() + Duration::from_secs(policy.grace_secs);
    loop {
        if !drain_has_sessions(podman, policy, old_ip, old_container, ports)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn conntrack_path() -> PathBuf {
    if allow_env()
        && let Ok(v) = std::env::var("DXP4800_CONNTRACK_FILE")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    PathBuf::from("/proc/net/nf_conntrack")
}

/// Parse `/proc/net/nf_conntrack`: the reply tuple is the second `src=`
/// field on a line. Default drain detection counts entries whose reply
/// source is the old container IP (never original destination).
pub fn conntrack_reply_sessions(text: &str, old_ip: &str) -> usize {
    if old_ip.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for line in text.lines() {
        let srcs: Vec<&str> = line
            .split_whitespace()
            .filter_map(|f| f.strip_prefix("src="))
            .collect();
        if srcs.len() >= 2 && srcs[1] == old_ip {
            count += 1;
        }
    }
    count
}

/// Count only live sessions belonging to the app's declared entry ports
/// (proto + reply service port). Connection-tracking peer chatter (e.g.
/// CTDB cluster TCP/UDP 4379 between old/new generations) must never keep
/// a drained app alive.
pub fn conntrack_reply_sessions_for_ports(
    text: &str,
    old_ip: &str,
    ports: &[(String, u16)],
) -> usize {
    if old_ip.is_empty() || ports.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let proto = fields[2];
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let srcs: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.strip_prefix("src="))
            .collect();
        if srcs.len() < 2 || srcs[1] != old_ip {
            continue;
        }
        // The reply tuple's sport is the old-generation service port.
        let sports: Vec<&str> = fields
            .iter()
            .filter_map(|f| f.strip_prefix("sport="))
            .collect();
        if sports.len() < 2 {
            continue;
        }
        let Ok(sport) = sports[1].parse::<u16>() else {
            continue;
        };
        if ports.iter().any(|(p, port)| p == proto && *port == sport) {
            count += 1;
        }
    }
    count
}
