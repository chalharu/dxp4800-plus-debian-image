//! Wedged-transport reset backstop (split from switch).

use super::*;

/// Heal a wedged CTDB cross-generation join while the ready probe is
/// still polling: when the new daemon keeps reporting a peer as
/// DISCONNECTED/UNHEALTHY/INACTIVE across consecutive polls, the wedge
/// is dead transport, not a dead peer (stalled sessions that CTDB's
/// two-hour keepalive never reaps, plus the far side's "Incoming queue
/// active" refusal that rejects every 1s reconnect forever: a
/// split-brain neither side leaves on its own). Force-close the
/// cross-generation 4379 sockets on both containers so both daemons
/// handshake fresh and merge through one joint recovery.
///
/// Sockets to a down peer are useless by definition (CTDB reconnects on
/// its own every second), so the reset is safe even when the peer is
/// truly down; a 10s fresh-TCP probe is logged for diagnosis only.
/// Best-effort and never loud-fails the switch; the ready probe stays the
/// loud gate. `DXP4800_CTDB_WATCHDOG_SECS=0` disables the reset; the
/// grace/budget knobs are `ALLOW_ENV`-gated so hermetic fixtures stay
/// fast and deterministic.
///
/// Verdict: `Some(true)` only when the peer is observed healthy (with or
/// without a reset — the observation is the readback, never the `ss -K`
/// rc); `Some(false)` when the wedge persists at the deadline (loudly
/// logged as NOT verified, never recorded as a success); `None` when the
/// watchdog never observed (disabled, or the container went away, in
/// which case the probe itself is loud).
pub(crate) fn reset_wedged_ctdb_transport(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
    old_container: &str,
    old_ip: &str,
) -> Option<bool> {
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
    let budget_secs = env_secs("DXP4800_CTDB_WATCHDOG_SECS", 50);
    if budget_secs == 0 {
        return None;
    }
    // Give the daemons a short quiet period to join on their own; the
    // wedge forms ~7s after boot and the solo decision lands ~30s, so
    // the grace must be well under that (the old 60s grace missed the
    // critical window entirely). Two consecutive DISCONNECTED polls
    // still guard against resetting a merely slow handshake.
    // The whole watchdog (grace + budget) stays inside the 120s probe
    // window so joining it never delays rollback past the probe.
    let grace_secs = env_secs("DXP4800_CTDB_WATCHDOG_GRACE_SECS", 10);
    std::thread::sleep(Duration::from_secs(grace_secs));
    let deadline = Instant::now() + Duration::from_secs(budget_secs.max(1));
    let poll_secs = env_secs("DXP4800_CTDB_WATCHDOG_POLL_SECS", 10).max(1);
    let mut dead_polls: u32 = 0;
    // A peer reported down on consecutive polls is a persistent wedge,
    // not a transient reconnect: reset only then, and cool down after
    // each reset so the fresh handshake settles undisturbed.
    let mut wedged_polls: u32 = 0;
    let mut polls_since_reset: u32 = u32::MAX;
    let mut reset_ran = false;
    loop {
        let out = std::process::Command::new(podman)
            .args(["exec", new_container, "ctdb", "status"])
            .output();
        let Ok(out) = out else {
            break;
        };
        if !out.status.success() || out.stdout.is_empty() {
            // New container gone or daemon not answering (mid-rollback
            // stop, wedged exec): never reset blind; the probe is loud.
            // A few misses in a row mean the container is gone for good.
            dead_polls += 1;
            if dead_polls >= 3 {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: no ctdb status from {new_container} {dead_polls}x; stopping (rollback or dead container)"
                );
                return None;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_secs(poll_secs));
            continue;
        }
        dead_polls = 0;
        polls_since_reset = polls_since_reset.saturating_add(1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let wedged = crate::entry::ctdb_unhealthy_peer_ips(&stdout, new_ip);
        // A peer missing from the newcomer status is not a healthy peer:
        // the newcomer may simply not have learned it yet while the old
        // side still holds dead transport toward the join. Only a listed
        // and healthy peer proves the transport needs no reset.
        let old_listed = crate::entry::ctdb_status_lists_peer(&stdout, old_ip);
        if wedged.is_empty() && old_listed {
            if reset_ran {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: peer {old_ip} OK in {new_container} observed after reset; join verified by readback (not by the ss -K rc)"
                );
            } else {
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: peer {old_ip} OK in {new_container}; transport reset not needed"
                );
            }
            return Some(true);
        }
        wedged_polls += 1;
        if wedged_polls < 2 {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: peer down or unlisted in {new_container} (1st poll); watching for a persistent wedge before touching transport"
            );
        } else if polls_since_reset < 2 {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: wedge persists but a reset ran {polls_since_reset} poll(s) ago; cooling down"
            );
        } else {
            reset_wedged_peers(
                podman,
                app,
                new_container,
                new_ip,
                old_container,
                old_ip,
                &wedged,
                !old_listed,
            );
            reset_ran = true;
            polls_since_reset = 0;
        }
        if Instant::now() >= deadline {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: wedge persists at deadline; join NOT verified (no success recorded; the probe and solo gates stay loud)"
            );
            return Some(false);
        }
        std::thread::sleep(Duration::from_secs(poll_secs));
    }
    // Podman spawn failure: unobserved (the probe is loud about it).
    None
}

/// Count 4379 sockets toward `far` inside `container` (both ss spellings).
/// Used to prove a reset actually had something to close: `ss -K`
/// succeeds with rc=0 even when nothing matched, so a bare rc is never a
/// success record.
fn ss_sockets_toward(podman: &str, container: &str, far: &str) -> Result<usize, String> {
    for filter in [
        format!("state all dst {far} dport = 4379"),
        format!("dst {far} dport = 4379"),
    ] {
        let args: Vec<&str> = std::iter::once("exec")
            .chain(std::iter::once(container))
            .chain(["ss", "-H"])
            .chain(filter.split_whitespace())
            .collect();
        match std::process::Command::new(podman).args(&args).output() {
            Ok(o) if o.status.success() => {
                return Ok(String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count());
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if filter.starts_with("state all") {
                    eprintln!(
                        "site-converge: ctdb join watchdog: ss count {filter} refused ({detail}); trying fallback filter"
                    );
                    continue;
                }
                return Err(format!("ss count refused ({detail})"));
            }
            Err(e) => return Err(format!("ss count exec failed ({e})")),
        }
    }
    Err("ss count unavailable (all filters refused)".to_string())
}

/// Kill 4379 sockets toward `far` inside `container` (both ss -K
/// spellings). Returns true ONLY when matching sockets existed and a
/// filter took effect: a no-match `ss -K` rc=0 is explicitly NOT success
/// (it is logged as nothing-to-reset), and an unavailable `ss` warns
/// once via `warned_no_ss` instead of every poll.
fn ss_kill_toward(
    podman: &str,
    app: &str,
    container: &str,
    far: &str,
    warned_no_ss: &mut bool,
) -> bool {
    let before = match ss_sockets_toward(podman, container, far) {
        Ok(n) => n,
        Err(e) => {
            if !*warned_no_ss {
                *warned_no_ss = true;
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: ss unavailable in {container} ({e}); join relies on CTDB reconnect only"
                );
            }
            return false;
        }
    };
    if before == 0 {
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: no 4379 sockets toward {far} in {container}; nothing to reset (not counted as a success)"
        );
        return false;
    }
    // `state all` reaps SYN-SENT reconnect attempts too, not just the
    // dead ESTABLISHED sessions; fall back to the bare filter on older
    // iproute2.
    let mut killed = false;
    for filter in [
        format!("state all dst {far} dport = 4379"),
        format!("dst {far} dport = 4379"),
    ] {
        let args: Vec<&str> = std::iter::once("exec")
            .chain(std::iter::once(container))
            .chain(["ss", "-K"])
            .chain(filter.split_whitespace())
            .collect();
        match std::process::Command::new(podman).args(&args).output() {
            Ok(o) if o.status.success() => {
                killed = true;
                break;
            }
            Ok(o) => {
                let detail = String::from_utf8_lossy(&o.stderr).trim().to_string();
                eprintln!(
                    "site-converge: ctdb join watchdog for app {app}: ss -K {filter} in {container} refused ({detail}); trying fallback filter"
                );
            }
            Err(e) => {
                if !*warned_no_ss {
                    *warned_no_ss = true;
                    eprintln!(
                        "site-converge: ctdb join watchdog for app {app}: ss -K exec in {container} failed ({e}); leaving transport alone"
                    );
                }
                break;
            }
        }
    }
    if !killed {
        return false;
    }
    // Ninth-review finding 9: recount readback gates success. `ss -K`
    // rc=0 alone proves nothing (it succeeds with no match), so the
    // reset counts as a success only when the socket count actually
    // drops. A flat or growing count means the closure is NOT verified —
    // logged loudly, never recorded as a closed transport. An unreadable
    // recount fails closed the same way.
    let after = ss_sockets_toward(podman, container, far).unwrap_or(usize::MAX);
    if after < before {
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: closed {before} wedged 4379 socket(s) toward {far} in {container} ({after} present after; reconnects expected)"
        );
        return true;
    }
    eprintln!(
        "site-converge: ctdb join watchdog for app {app}: reset ran but 4379 socket count toward {far} in {container} did not decrease (before {before}, after {after}); closure NOT verified, no success recorded"
    );
    false
}

/// Force-close the cross-generation 4379 sockets so both daemons
/// handshake fresh: the newcomer drops sockets toward every wedged peer,
/// and the old generation drops sockets toward the NEWCOMER (never toward
/// itself — resetting toward its own IP touches the wrong transport half
/// and leaves the real wedge in place). Sockets to a DISCONNECTED peer
/// are useless by definition (CTDB reconnects on its own every second),
/// so the reset is safe even when the peer is truly down: at worst it
/// speeds up the next reconnect. Never touches LISTEN (a listen socket
/// has no remote peer, so `dst` skips it).
#[allow(clippy::too_many_arguments)]
fn reset_wedged_peers(
    podman: &str,
    app: &str,
    new_container: &str,
    new_ip: &str,
    old_container: &str,
    old_ip: &str,
    wedged: &[String],
    old_absent: bool,
) {
    let mut warned_no_ss = false;
    for peer in wedged {
        // Diagnostic only (10s): distinguishes fully-dead TCP from a
        // slow/flaky path in the log; the reset below runs either way.
        let mesh = std::process::Command::new(podman)
            .args([
                "exec",
                new_container,
                "timeout",
                "10",
                "bash",
                "-c",
                &format!("exec 3<>/dev/tcp/{peer}/4379"),
            ])
            .output();
        let mesh_ok = mesh.map(|o| o.status.success()).unwrap_or(false);
        eprintln!(
            "site-converge: ctdb join watchdog for app {app}: peer {peer} still down in {new_container} (persistent wedge; fresh TCP 4379 {})",
            if mesh_ok { "answers" } else { "unreachable" },
        );
        ss_kill_toward(podman, app, new_container, peer, &mut warned_no_ss);
    }
    // The old side must reset toward the newcomer: resetting toward its
    // own IP (the old code) never touches the wedged half, and an absent
    // peer in the newcomer status is not a healthy peer (the old side
    // may still hold dead transport toward the join).
    if wedged.iter().any(|p| p == old_ip) || old_absent {
        if old_absent {
            eprintln!(
                "site-converge: ctdb join watchdog for app {app}: peer {old_ip} absent from {new_container} status (not healthy, just unlisted); resetting old-side transport toward newcomer {new_ip}"
            );
        }
        ss_kill_toward(podman, app, old_container, new_ip, &mut warned_no_ss);
    }
    // Otherwise the old peer is implicated by no poll: nothing to reset there.
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Fake podman for the ss tests: logs every invocation, answers the
    /// socket-count query with `$SS_COUNT_LINES`, and always exits 0 for
    /// `ss -K` (rc=0 even on no match — the very trap under test).
    fn fake_podman_ss(dir: &std::path::Path, var: &str, count_lines: &str) -> std::path::PathBuf {
        let fake = dir.join("podman");
        let log = dir.join("podman.log");
        std::fs::write(
            &fake,
            format!(
                "#!/usr/bin/env bash\necho \"podman $*\" >> \"{log}\"\nif [[ \"$*\" == *\" -K \"* ]]; then exit 0; fi\nprintf '%s' \"${var}\"\nexit 0\n",
                log = log.display(),
                var = var,
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var(var, count_lines) };
        fake
    }

    #[test]
    fn ss_kill_no_match_is_not_a_success() {
        // Eighth-review finding 6: `ss -K` exits 0 with no match, so the
        // old code recorded a reset success and claimed "reconnect fresh"
        // without closing anything. Fail-before: the old body returned
        // true here (kill rc=0); the fixed gate counts first and refuses.
        let dir = std::env::temp_dir().join(format!("dxp4800-sskill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss(&dir, "SS_COUNT_LINES_A", "");
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(!killed, "no-match ss -K must not count as a success");
        assert!(!warned, "no-match is not an unavailable ss");
        let log = std::fs::read_to_string(dir.join("podman.log")).unwrap();
        assert!(
            log.contains(" ss "),
            "the count query must run before any success claim: {log}"
        );
        assert!(
            !log.contains(" -K "),
            "no kill may run when nothing matched: {log}"
        );
        unsafe { std::env::remove_var("SS_COUNT_LINES_A") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fake podman for recount-gated ss tests: the first socket-count
    /// query answers `$BEFORE_VAR`, every later count query answers
    /// `$AFTER_VAR` (empty string = no sockets), and `ss -K` always
    /// exits 0. A call counter in the dir separates the before-count
    /// from the recount.
    fn fake_podman_ss_recount(
        dir: &std::path::Path,
        before_var: &str,
        before: &str,
        after_var: &str,
        after: &str,
    ) -> std::path::PathBuf {
        let fake = dir.join("podman");
        let log = dir.join("podman.log");
        let cnt = dir.join("count");
        std::fs::write(
            &fake,
            format!(
                "#!/usr/bin/env bash\necho \"podman $*\" >> \"{log}\"\nif [[ \"$*\" == *\" -K \"* ]]; then exit 0; fi\nn=$(cat \"{cnt}\" 2>/dev/null || echo 0)\necho $((n+1)) > \"{cnt}\"\nif [[ \"$n\" == 0 ]]; then printf '%s' \"${before_var}\"; else printf '%s' \"${after_var}\"; fi\nexit 0\n",
                log = log.display(),
                cnt = cnt.display(),
                before_var = before_var,
                after_var = after_var,
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        unsafe { std::env::set_var(before_var, before) };
        unsafe { std::env::set_var(after_var, after) };
        fake
    }

    #[test]
    fn ss_kill_success_requires_recount_decrease() {
        // Ninth-review finding 9: `ss -K` rc=0 alone is not success; the
        // recount must show the count dropped. Fail-before: the old body
        // returned true here (kill rc=0 with a flat count).
        let dir = std::env::temp_dir().join(format!("dxp4800-ssrec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_REC_BEFORE",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
            "SS_REC_AFTER",
            "",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(killed, "a recount decrease must count as a success");
        unsafe { std::env::remove_var("SS_REC_BEFORE") };
        unsafe { std::env::remove_var("SS_REC_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ss_kill_flat_recount_is_not_a_success() {
        // Ninth-review finding 9: kill rc=0 with a flat recount must not
        // record a closure success. Fail-before: the old body returned
        // true and logged "closed N wedged sockets" here.
        let dir = std::env::temp_dir().join(format!("dxp4800-ssflat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_FLAT_BEFORE",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
            "SS_FLAT_AFTER",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\\n",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(
            !killed,
            "a flat recount must not count as a closed transport"
        );
        unsafe { std::env::remove_var("SS_FLAT_BEFORE") };
        unsafe { std::env::remove_var("SS_FLAT_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ss_kill_with_matching_sockets_kills() {
        // Guard against a vacuous always-false gate: real matches still
        // reset, and the recount readback runs. The recount must show the
        // decrease (ninth-review finding 9), so this uses the
        // before/after fake with sockets gone after the kill.
        let dir = std::env::temp_dir().join(format!("dxp4800-sskill2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake = fake_podman_ss_recount(
            &dir,
            "SS_COUNT_LINES_B",
            "ESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\nESTAB 0 0 10.89.0.8:4379 10.89.0.9:4379\n",
            "SS_COUNT_LINES_B_AFTER",
            "",
        );
        let mut warned = false;
        let killed = ss_kill_toward(
            fake.to_str().unwrap(),
            "testapp",
            "dxp4800-app-test-x",
            "10.89.0.9",
            &mut warned,
        );
        assert!(killed, "matching sockets must still be reset");
        let log = std::fs::read_to_string(dir.join("podman.log")).unwrap();
        assert!(log.contains(" -K "), "kill must run on match: {log}");
        unsafe { std::env::remove_var("SS_COUNT_LINES_B") };
        unsafe { std::env::remove_var("SS_COUNT_LINES_B_AFTER") };
        let _ = std::fs::remove_dir_all(&dir);
    }
}
