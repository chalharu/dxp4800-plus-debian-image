//! CTDB settle/solo readiness gates (split from switch).

use super::*;

/// Wait until the old generation's CTDB daemon has settled on the shared
/// two-generation node list before the new generation's ctdbd boots.
///
/// Both daemons entering recovery at the same moment each complete a solo
/// single-node recovery and then refuse each other forever (mutual
/// "Incoming queue active, rejecting connection", divergent generations:
/// a split-brain CTDB never auto-merges). The old daemon's add-node
/// recovery always completes solo while the new peer stays absent, so
/// booting the new ctdbd only after the old cluster is back to NORMAL
/// with both nodes configured lets the new node join the stable cluster
/// through a single joint recovery.
///
/// A failed exec or empty status output skips the wait: hermetic fixtures
/// stub podman, and an unreachable old container has no live daemon to
/// collide with (the direct probe then fails loud downstream as before).
/// Pure predicate for the CTDB join gate: the old generation has settled
/// when its `ctdb status` shows NORMAL recovery, the expected ACTIVE node
/// count, and the old IP listed OK. The count line may carry a tombstone
/// suffix (`Number of nodes:3 (including 1 deleted nodes)`): ctdbd counts
/// `# ip` tombstone slots as deleted nodes, so the active count (total
/// minus deleted) is compared, never the raw substring.
fn ctdb_old_settled_output(output: &str, old_ip: &str, expected_active: usize) -> bool {
    if !output.contains("Recovery mode:NORMAL (0)") {
        return false;
    }
    let mut nodes_field: Option<&str> = None;
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("Number of nodes:") {
            nodes_field = Some(rest.trim());
        }
    }
    let Some(field) = nodes_field else {
        return false;
    };
    if crate::entry::ctdb_active_node_count(field) != Some(expected_active as u64) {
        return false;
    }
    output
        .lines()
        .any(|l| l.contains(old_ip) && l.contains("OK"))
}

pub(crate) fn wait_old_ctdb_settled(
    podman: &str,
    app: &str,
    old_container: &str,
    old_ip: &str,
    expected_nodes: usize,
) -> Result<(), String> {
    let wait_secs = if allow_env() {
        std::env::var("DXP4800_CTDB_JOIN_WAIT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(120)
    } else {
        120
    };
    if wait_secs == 0 {
        eprintln!("site-converge: ctdb join gate for app {app} skipped (wait disabled)");
        return Ok(());
    }
    eprintln!(
        "site-converge: ctdb join gate for app {app}: waiting for old {old_container} to settle ({expected_nodes} nodes, NORMAL, {old_ip} OK)"
    );
    let start = Instant::now();
    let deadline = start + Duration::from_secs(wait_secs.max(1));
    let mut last: String;
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", old_container, "ctdb", "status"])
            .output()
            .map_err(|e| {
                format!("app {app}: cannot exec ctdb status in old container {old_container}: {e}")
            })?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() && !stdout.trim().is_empty() {
            let settled = ctdb_old_settled_output(&stdout, old_ip, expected_nodes);
            if settled {
                eprintln!(
                    "site-converge: ctdb join gate for app {app} passed after {}s; starting new generation",
                    start.elapsed().as_secs()
                );
                return Ok(());
            }
            last = stdout.trim().chars().take(1200).collect();
        } else if out.status.success() {
            return Ok(());
        } else {
            last = format!(
                "exec failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .chars()
                    .take(400)
                    .collect::<String>()
            );
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "app {app}: old CTDB generation in {old_container} did not settle ({expected_nodes} nodes, NORMAL, {old_ip} OK) within {wait_secs}s; refusing to boot the new ctdbd into overlapping recoveries (split-brain): {last}"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Wait for the surviving CTDB daemon to prove healthy solo operation
/// after the old generation stops, then clear the overlap marker. The
/// marker must survive until this point: clearing it while the survivor
/// still lists the stopped peer as DISCONNECTED re-arms the lock-loss
/// fence, and the fence suicides the last generation standing. On
/// timeout the overlap is over anyway (old is stopped) but the survivor
/// is left fenced-suppressed until the 15min bound expires rather than
/// fencing the sole survivor on the spot.
pub(crate) fn wait_new_ctdb_solo(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
) -> Result<(), String> {
    fn env_secs(key: &str, default: u64) -> u64 {
        if allow_env() {
            std::env::var(key)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(default)
        } else {
            default
        }
    }
    let wait_secs = env_secs("DXP4800_CTDB_SOLO_WAIT_SECS", 60);
    if wait_secs == 0 {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(wait_secs.max(1));
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", new_container, "ctdb", "status"])
            .output();
        let last: String = match out {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                if crate::entry::ctdb_status_solo_healthy(&stdout) {
                    eprintln!(
                        "site-converge: ctdb solo gate for app {app} passed; survivor {new_ip} healthy single-node, overlap over"
                    );
                    return Ok(());
                }
                stdout.lines().take(4).collect::<Vec<_>>().join(" | ")
            }
            Ok(out) => format!("ctdb status rc={}", out.status.code().unwrap_or(-1)),
            Err(_) => String::from("podman exec failed"),
        };
        if Instant::now() >= deadline {
            return Err(format!(
                "app {app}: surviving CTDB in {new_container} did not become healthy single-node after old stop within {wait_secs}s (last: {last}); leaving overlap suppression until its bound expires rather than fencing the sole survivor"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn settled_status(count_line: &str, recovery: &str, nodes: &str) -> String {
        format!("{count_line}\n{nodes}\nGeneration:1722097466\nSize:2\n{recovery}\nLeader:1\n")
    }

    #[test]
    fn join_gate_accepts_plain_two_node_settled() {
        let st = settled_status(
            "Number of nodes:2",
            "Recovery mode:NORMAL (0)",
            "pnn:0 10.89.183.30 OK\npnn:1 10.89.119.30 OK (THIS NODE)",
        );
        assert!(ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_accepts_tombstone_suffixed_count() {
        // Fail-before: the legacy `contains("Number of nodes:2")` check
        // rejects this real second-switch status (CI: gen3 probe window),
        // even though both daemons agree on the active set. ctdbd counts
        // the `# ip` tombstone as a deleted slot, so the active count
        // (3 - 1 = 2) must be compared.
        let st = settled_status(
            "Number of nodes:3 (including 1 deleted nodes)",
            "Recovery mode:NORMAL (0)",
            "pnn:1 10.89.119.30 OK (THIS NODE)\npnn:2 10.89.137.30 UNKNOWN",
        );
        assert!(ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_rejects_recovering_old_generation() {
        let st = settled_status(
            "Number of nodes:3 (including 1 deleted nodes)",
            "Recovery mode:RECOVERY (1)",
            "pnn:1 10.89.119.30 OK (THIS NODE)\npnn:2 10.89.137.30 UNKNOWN",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.119.30", 2));
    }

    #[test]
    fn join_gate_rejects_active_count_mismatch() {
        let st = settled_status(
            "Number of nodes:3 (including 2 deleted nodes)",
            "Recovery mode:NORMAL (0)",
            "pnn:2 10.89.137.30 OK (THIS NODE)",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.119.30", 2));
        assert!(!ctdb_old_settled_output(&st, "10.89.137.30", 2));
    }

    #[test]
    fn join_gate_rejects_old_ip_not_ok() {
        let st = settled_status(
            "Number of nodes:2",
            "Recovery mode:NORMAL (0)",
            "pnn:0 10.89.183.30 DISCONNECTED\npnn:1 10.89.119.30 OK (THIS NODE)",
        );
        assert!(!ctdb_old_settled_output(&st, "10.89.183.30", 2));
    }
}
