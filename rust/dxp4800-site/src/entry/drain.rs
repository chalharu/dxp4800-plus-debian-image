//! Connection-drain policy and pre-switch step planning (split from entry).

use super::*;

pub(crate) fn default_drain_detect() -> String {
    "conntrack-reply".to_string()
}

/// Resolve the per-app drain declaration and optional site override.
/// The contract declares the allowed range and overrun policies; the site
/// may only override within that declaration. Default overrun is abort;
/// force is accepted only when the contract explicitly allows it.
pub fn resolve_drain_policy(
    app_name: &str,
    decl: &Value,
    app_drain: Option<&Value>,
) -> Result<DrainPolicy, String> {
    let contract_drain = decl.pointer("/entry/drain");
    if app_drain.is_some() && contract_drain.is_none() {
        return Err(format!(
            "apps[{app_name}].drain: contract entry.drain declaration is absent (site may only override within declared range)"
        ));
    }
    let mut policy = DrainPolicy::default();
    if let Some(d) = contract_drain {
        let object = d
            .as_object()
            .ok_or_else(|| format!("app {app_name}: contract entry.drain must be a map"))?;
        for key in object.keys() {
            if ![
                "grace_secs",
                "max_grace_secs",
                "overrun",
                "overrun_allowed",
                "detect",
                "app_session_command",
            ]
            .contains(&key.as_str())
            {
                return Err(format!(
                    "app {app_name}: contract entry.drain unknown key {key:?}"
                ));
            }
        }
        let grace = object
            .get("grace_secs")
            .and_then(Value::as_u64)
            .unwrap_or(policy.grace_secs);
        let max_grace = object
            .get("max_grace_secs")
            .and_then(Value::as_u64)
            .unwrap_or(grace);
        let overrun = object
            .get("overrun")
            .and_then(Value::as_str)
            .unwrap_or("abort")
            .to_string();
        let mut allowed: Vec<String> = match object.get("overrun_allowed") {
            Some(Value::Array(l)) => l
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(_) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.overrun_allowed must be a list"
                ));
            }
            None => vec![overrun.clone()],
        };
        if allowed.is_empty() {
            return Err(format!(
                "app {app_name}: contract entry.drain.overrun_allowed must not be empty"
            ));
        }
        for p in &allowed {
            if p != "abort" && p != "force" {
                return Err(format!(
                    "app {app_name}: contract entry.drain policy {p:?} is unknown (abort|force)"
                ));
            }
        }
        if overrun != "abort" && overrun != "force" {
            return Err(format!(
                "app {app_name}: contract entry.drain overrun {overrun:?} is unknown (abort|force)"
            ));
        }
        if overrun == "force" && !allowed.iter().any(|p| p == "force") {
            return Err(format!(
                "app {app_name}: contract entry.drain force overrun is not in overrun_allowed"
            ));
        }
        if !allowed.iter().any(|p| p == &overrun) {
            return Err(format!(
                "app {app_name}: contract entry.drain default overrun {overrun:?} is not in overrun_allowed"
            ));
        }
        if grace > max_grace {
            return Err(format!(
                "app {app_name}: contract entry.drain grace_secs {grace} exceeds max_grace_secs {max_grace}"
            ));
        }
        allowed.sort();
        allowed.dedup();
        let detect = object
            .get("detect")
            .and_then(Value::as_str)
            .unwrap_or("conntrack-reply")
            .to_string();
        if detect != "conntrack-reply" && detect != "app-layer" && detect != "haproxy-stats" {
            return Err(format!(
                "app {app_name}: contract entry.drain.detect {detect:?} is unknown (conntrack-reply|app-layer|haproxy-stats)"
            ));
        }
        let app_session_command = match object.get("app_session_command") {
            Some(Value::String(cmd)) if !cmd.trim().is_empty() => Some(cmd.clone()),
            Some(Value::String(_)) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.app_session_command must not be empty"
                ));
            }
            Some(_) => {
                return Err(format!(
                    "app {app_name}: contract entry.drain.app_session_command must be a string"
                ));
            }
            None => None,
        };
        if detect == "app-layer" && app_session_command.is_none() {
            return Err(format!(
                "app {app_name}: contract entry.drain.detect=app-layer requires app_session_command"
            ));
        }
        if detect == "conntrack-reply" && app_session_command.is_some() {
            return Err(format!(
                "app {app_name}: contract entry.drain.app_session_command is only valid with detect=app-layer"
            ));
        }
        if detect == "haproxy-stats" && app_session_command.is_some() {
            return Err(format!(
                "app {app_name}: contract entry.drain.app_session_command is only valid with detect=app-layer"
            ));
        }
        policy = DrainPolicy {
            grace_secs: grace,
            max_grace_secs: max_grace,
            overrun,
            overrun_allowed: allowed,
            detect,
            app_session_command,
        };
    }
    if let Some(override_value) = app_drain {
        let object = override_value
            .as_object()
            .ok_or_else(|| format!("apps[{app_name}].drain: must be a map"))?;
        for key in object.keys() {
            if !["grace_secs", "overrun"].contains(&key.as_str()) {
                return Err(format!("apps[{app_name}].drain: unknown key {key:?}"));
            }
        }
        if let Some(grace) = object.get("grace_secs") {
            let Some(n) = grace.as_u64() else {
                return Err(format!(
                    "apps[{app_name}].drain.grace_secs: must be a non-negative integer"
                ));
            };
            if n > policy.max_grace_secs {
                return Err(format!(
                    "apps[{app_name}].drain.grace_secs: {n} exceeds contract max_grace_secs {}",
                    policy.max_grace_secs
                ));
            }
            policy.grace_secs = n;
        }
        if let Some(p) = object.get("overrun") {
            let Some(s) = p.as_str() else {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: must be abort or force"
                ));
            };
            if s != "abort" && s != "force" {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: must be abort or force (got {s:?})"
                ));
            }
            if !policy.overrun_allowed.iter().any(|a| a == s) {
                return Err(format!(
                    "apps[{app_name}].drain.overrun: {s} is outside the contract overrun_allowed range {:?}",
                    policy.overrun_allowed
                ));
            }
            policy.overrun = s.to_string();
        }
    }
    Ok(policy)
}

/// Two-stage switch semantics (operator decision 2026-12-19):
/// old running -> new start -> direct probe (new IP, no DNAT) -> one
/// production DNAT commit -> entry probe -> last-good flip -> drain old ->
/// done. Single-writer serializes old stop before new start.
pub fn single_writer_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![
        SwitchStep::StopOld,
        SwitchStep::StartNew,
        SwitchStep::DirectProbe,
    ];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::RestoreOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

pub fn drain_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::DirectProbe];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

pub fn ctdb_steps(probe_ok: bool) -> Vec<SwitchStep> {
    let mut s = vec![SwitchStep::StartNew, SwitchStep::DirectProbe];
    if probe_ok {
        s.extend([
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]);
    } else {
        s.extend([
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ]);
    }
    s
}

/// Pure drain-overrun policy machine (Appendix G G4 + addendum v2):
/// - probe failure never switches DNAT and keeps old.
/// - successful probe switches DNAT; if old generation drains within grace,
///   old is stopped normally.
/// - overrun=abort rolls DNAT back, keeps old, and marks converge degraded.
/// - overrun=force stops old, loudly records session cut, and completes.
pub fn drain_overrun_steps(
    probe_ok: bool,
    drained_within_grace: bool,
    overrun: &str,
) -> Vec<SwitchStep> {
    if !probe_ok {
        return vec![
            SwitchStep::StartNew,
            SwitchStep::DirectProbe,
            SwitchStep::RollbackDnatOld,
            SwitchStep::StopNewOnFailure,
            SwitchStep::KeepOld,
            SwitchStep::LoudDegraded,
        ];
    }
    let mut s = vec![
        SwitchStep::StartNew,
        SwitchStep::DirectProbe,
        SwitchStep::CommitDnat,
        SwitchStep::EntryProbe,
        SwitchStep::LastGoodFlip,
    ];
    if drained_within_grace {
        s.push(SwitchStep::DrainOldAfterGrace);
        s.push(SwitchStep::Done);
        return s;
    }
    if overrun == "force" {
        s.push(SwitchStep::ForceStopOld);
        s.push(SwitchStep::LoudSessionCut);
        s.push(SwitchStep::Done);
    } else {
        // Abort after commit: traffic returns to old and old reachability
        // is restored before the degraded terminal state.
        s.push(SwitchStep::RollbackDnatOld);
        s.push(SwitchStep::StopNewOnFailure);
        s.push(SwitchStep::RestoreOld);
        s.push(SwitchStep::LoudDegraded);
    }
    s
}

/// CTDB cluster lock loss must stop writes on BOTH generations (fencing)
/// or end loudly degraded; never continue writing on both (split-brain).
pub fn ctdb_lock_steps(lock_ok: bool) -> Vec<SwitchStep> {
    if lock_ok {
        vec![
            SwitchStep::StartNew,
            SwitchStep::DirectProbe,
            SwitchStep::CommitDnat,
            SwitchStep::EntryProbe,
            SwitchStep::LastGoodFlip,
            SwitchStep::DrainOldAfterGrace,
            SwitchStep::Done,
        ]
    } else {
        vec![SwitchStep::FenceBothGenerations, SwitchStep::LoudDegraded]
    }
}

/// Collect the IPs of peers that `ctdb status` reports as not OK
/// (DISCONNECTED/UNHEALTHY/INACTIVE/...). The local node (`(THIS NODE)`
/// or `self_ip`) is never reported: only a remote peer can wedge the
/// cross-generation transport. Empty output or a missing node count
/// yields no peers (nothing actionable; the probe stays the loud gate).
pub fn ctdb_unhealthy_peer_ips(output: &str, self_ip: &str) -> Vec<String> {
    let mut peers = Vec::new();
    let mut has_count = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Number of nodes:") {
            has_count = true;
            continue;
        }
        // Real `ctdb status` lines look like
        // `pnn:0 10.89.208.30 DISCONNECTED|UNHEALTHY|INACTIVE`.
        let mut words = trimmed.split_whitespace();
        let (Some(first), Some(ip)) = (words.next(), words.next()) else {
            continue;
        };
        if !first.starts_with("pnn:") || ip == self_ip {
            continue;
        }
        let rest: Vec<&str> = words.collect();
        if rest.iter().any(|w| w.contains("(THIS")) {
            continue;
        }
        let flags = rest.join(" ");
        if flags.contains("DISCONNECTED")
            || flags.contains("UNHEALTHY")
            || flags.contains("INACTIVE")
            || flags.contains("INCONSISTENT")
            || flags.contains("SPLITBRAIN")
            || flags.contains("BANNED")
            || flags.contains("STOPPED")
        {
            peers.push(ip.to_string());
        }
    }
    if has_count { peers } else { Vec::new() }
}

/// True when `ctdb status` output lists `ip` as a node at all (any flags).
/// Unlike [`ctdb_unhealthy_peer_ips`], a missing peer is not "OK": the
/// join watchdog must not declare transport healthy just because the new
/// side has not learned the old peer yet (the old side may still hold
/// dead transport toward the newcomer).
pub fn ctdb_status_lists_peer(output: &str, ip: &str) -> bool {
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("pnn:") {
            continue;
        }
        let mut words = trimmed.split_whitespace();
        if words.next().is_some_and(|w| w.starts_with("pnn:"))
            && words.next().is_some_and(|w| w == ip)
        {
            return true;
        }
    }
    false
}

/// Solo health after the old generation stops: exactly one ACTIVE node
/// and no unhealthy flags. A shrunk cluster keeps removed peers as
/// commented lines and ctdb reports them as "N (including M deleted
/// nodes)" instead of renumbering, so the active count (N - M) is what
/// must be 1. The overlap marker must only be cleared once the survivor
/// proves this; clearing it earlier re-arms the lock-loss fence
/// while the survivor still lists the stopped peer as DISCONNECTED,
/// and the fence suicides the last generation standing.
pub fn ctdb_status_solo_healthy(output: &str) -> bool {
    let mut nodes: Option<&str> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Number of nodes:") {
            nodes = Some(rest.trim());
        }
    }
    if ctdb_active_node_count(nodes.unwrap_or("")) != Some(1) {
        return false;
    }
    // `ctdb_status_healthy` (not just the peer check) so an unhealthy
    // sole survivor itself — e.g. a BANNED (THIS NODE) line — never
    // reads as proven solo.
    if !ctdb_status_healthy(output) {
        return false;
    }
    // Recovery must have completed: a lone ACTIVE node still merging
    // (RECOVERY, not NORMAL) is not a proven solo survivor. Clearing the
    // overlap marker on a merging node re-arms the lock-loss fence
    // mid-merge and suicides the last generation standing.
    output.lines().any(|line| {
        line.trim()
            .strip_prefix("Recovery mode:")
            .is_some_and(|rest| rest.split_whitespace().next() == Some("NORMAL"))
    })
}

/// Active node count from a `ctdb status` "Number of nodes" field:
/// "1", or "2 (including 1 deleted nodes)" after a comment-out shrink.
/// Shared with the lifecycle join gate: both must derive the same active
/// count from the same status line or the old/new generations disagree
/// about the cluster size once tombstones exist.
pub(crate) fn ctdb_active_node_count(field: &str) -> Option<u64> {
    let total: u64 = field.split_whitespace().next()?.parse().ok()?;
    let mut words = field.split_whitespace();
    let mut deleted = 0u64;
    while let Some(word) = words.next() {
        if word.trim_matches(|c| c == '(' || c == ')') == "including" {
            deleted = words.next()?.parse().ok()?;
            break;
        }
    }
    total.checked_sub(deleted)
}

/// Parse `ctdb status` readback: healthy only when a node count is
/// present and no node is disconnected/unhealthy/inconsistent/split.
pub fn ctdb_status_healthy(output: &str) -> bool {
    let mut has_count = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Number of nodes:") {
            has_count = true;
        }
        if trimmed.contains("DISCONNECTED")
            || trimmed.contains("UNHEALTHY")
            || trimmed.contains("INCONSISTENT")
            || trimmed.contains("SPLITBRAIN")
            || trimmed
                .split_whitespace()
                .any(|w| matches!(w, "INACTIVE" | "BANNED" | "STOPPED"))
        {
            return false;
        }
    }
    has_count
}
