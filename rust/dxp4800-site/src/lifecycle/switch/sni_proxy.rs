//! NAS-62 SNI proxy lifecycle: pod ensure/start/stop, sni-table
//! commit/rollback/close and proxy-side drain.
//!
//! The proxy is a blue/green pod per generation (own instance IP, own
//! config file and stats socket). Switches flip the sni DNAT to the new
//! proxy, entry-probe through it, then drain the old generation's
//! sessions by reading the OLD proxy's `show stat` socket on the host —
//! never by execing into a backend container that has no socket.

use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Parsed proxy view of one generation (`entry/sni-443.json`).
#[derive(Debug, Clone)]
pub struct SniProxyState {
    pub instance: String,
    pub ip: String,
    pub has_transparent: bool,
    pub apps: Vec<String>,
}

/// Read a generation's proxy view. `None` means the generation carries
/// no SNI proxy (pre-SNI generation or SNI-less site).
pub fn read_sni_proxy(gendir: &Path) -> Option<SniProxyState> {
    let text = std::fs::read_to_string(gendir.join("entry/sni-443.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let instance = v.get("proxy_instance")?.as_str()?.to_string();
    let ip = v.get("proxy_ip")?.as_str()?.to_string();
    if instance.is_empty() || ip.is_empty() {
        return None;
    }
    let mut apps: Vec<String> = Vec::new();
    let mut has_transparent = false;
    if let Some(table) = v.get("table").and_then(Value::as_array) {
        for row in table {
            if let Some(app) = row.get("app").and_then(Value::as_str) {
                apps.push(app.to_string());
            }
            if row.get("client_ip").and_then(Value::as_str)
                == Some(crate::entry::sni::SNI_CLIENT_TRANSPARENT)
            {
                has_transparent = true;
            }
        }
    }
    if apps.is_empty() {
        return None;
    }
    apps.sort();
    apps.dedup();
    Some(SniProxyState {
        instance,
        ip,
        has_transparent,
        apps,
    })
}

/// Systemd unit names for one proxy instance, start order (pod, haproxy,
/// sidecar). Stops run in reverse.
pub fn proxy_unit_names(state: &SniProxyState) -> Vec<String> {
    crate::entry::sni::proxy_units(&state.instance, state.has_transparent)
        .iter()
        .map(|s| format!("{s}.service"))
        .collect()
}

/// Host path of one proxy instance's stats socket. The haproxy config
/// mounts it at `/sock/admin.sock`; the detector reads the host path.
pub fn proxy_sock_path(run_root: &Path, instance: &str) -> PathBuf {
    run_root
        .join("dxp4800/sni-proxy")
        .join(format!("sock-{instance}"))
        .join("admin.sock")
}

/// `ip` binary honoring the fixture hook (same discipline as
/// `nft_bin`: fixtures point `DXP4800_IP_BIN` at a fake script; without
/// `DXP4800_ALLOW_ENV=1` the real binary is used).
fn ip_bin() -> String {
    if crate::lifecycle::allow_env() {
        std::env::var("DXP4800_IP_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ip".to_string())
    } else {
        "ip".to_string()
    }
}

/// Ensure the proxy VIP exists on the host bridge (host-side address
/// duty; the pod sidecar never touches host addresses). Idempotent:
/// missing VIPs are claimed, present ones are left alone, and the claim
/// is read back. Boot replay performs the same claim in `sni-apply`.
/// Skipped entirely when live host mutation is disabled (SNI-less or
/// fixture environments make zero host calls).
pub fn ensure_sni_vip(bridge: &str) -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    ensure_sni_vip_on(&ip_bin(), bridge, crate::entry::sni::SNI_PROXY_VIP)
}

/// Testable core of the VIP ensure: always acts (no environment gate),
/// so fixtures drive it with a fake `ip` script and no global state.
fn ensure_sni_vip_on(ip_bin: &str, bridge: &str, vip: &str) -> Result<(), String> {
    let want = format!("{vip}/32");
    let show = std::process::Command::new(ip_bin)
        .args(["-o", "addr", "show", "dev", bridge])
        .output()
        .map_err(|e| format!("sni VIP readback spawn failed ({ip_bin}): {e}"))?;
    if !show.status.success() {
        return Err(format!(
            "sni VIP readback failed on {bridge}: {}",
            String::from_utf8_lossy(&show.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&show.stdout);
    if text.split_whitespace().any(|w| w == want) {
        return Ok(());
    }
    let add = std::process::Command::new(ip_bin)
        .args(["addr", "add", &want, "dev", bridge])
        .output()
        .map_err(|e| format!("sni VIP claim spawn failed ({ip_bin}): {e}"))?;
    if !add.status.success() {
        return Err(format!(
            "sni VIP claim failed ({want} on {bridge}): {}; proxy DNAT target would not exist",
            String::from_utf8_lossy(&add.stderr).trim()
        ));
    }
    // Read the claim back: a silent no-op add must not pass.
    let re = std::process::Command::new(ip_bin)
        .args(["-o", "addr", "show", "dev", bridge])
        .output()
        .map_err(|e| format!("sni VIP re-readback spawn failed ({ip_bin}): {e}"))?;
    let re_text = String::from_utf8_lossy(&re.stdout);
    if re.status.success() && re_text.split_whitespace().any(|w| w == want) {
        // Best-effort gratuitous ARP so the LAN learns the proxy MAC
        // promptly; a missing/broken arping never fails the ensure.
        match std::process::Command::new("arping")
            .args(["-q", "-c", "2", "-A", "-I", bridge, vip])
            .output()
        {
            Ok(o) if o.status.success() => {}
            _ => eprintln!("site-converge: sni gratuitous ARP send failed (non-fatal)"),
        }
        return Ok(());
    }
    Err(format!(
        "sni VIP claim of {want} on {bridge} did not read back (loud: refusing a DNAT without its VIP)"
    ))
}

/// Prove the DNAT target exists: TCP-connect to the generation proxy IP
/// before the sni table flips traffic at it. Bounded startup probe
/// (deadline, 1s cadence): this is a one-shot readiness gate, not a
/// hold loop. Loud on timeout so the switch rolls back instead of
/// DNATing 443 at a dead address.
pub fn probe_proxy_port(ip: &str, port: u16) -> Result<(), String> {
    probe_proxy_port_with(ip, port, Duration::from_secs(30))
}

fn probe_proxy_port_with(ip: &str, port: u16, deadline: Duration) -> Result<(), String> {
    let addr = format!("{ip}:{port}");
    let start = std::time::Instant::now();
    loop {
        match std::net::TcpStream::connect_timeout(
            &addr
                .parse()
                .map_err(|e| format!("sni proxy address {addr} is invalid: {e}"))?,
            Duration::from_secs(2),
        ) {
            Ok(s) => {
                drop(s);
                return Ok(());
            }
            Err(_) if std::time::Instant::now() - start < deadline => {
                std::thread::sleep(Duration::from_secs(1));
            }
            Err(e) => {
                return Err(format!(
                    "sni proxy {addr} not reachable within {}s ({e}); refusing to DNAT 443 at a dead address",
                    deadline.as_secs()
                ));
            }
        }
    }
}

/// Pull a proxy image loudly (fail-closed: no image, no activation).
fn pull_proxy_image(podman: &str, image: &str) -> Result<(), String> {
    let out = std::process::Command::new(podman)
        .args(["pull", image])
        .output()
        .map_err(|e| format!("sni proxy image pull spawn failed for {image}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "sni proxy image pull failed for {image}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Ensure the new generation's proxy pod is pulled and running (start
/// order: pod, haproxy, sidecar). Loud on any failure; the caller rolls
/// back with the old tables still live, so 443 never goes dark.
pub fn ensure_sni_proxy(
    systemctl: &str,
    podman: &str,
    state: &SniProxyState,
) -> Result<(), String> {
    for image in [
        crate::entry::sni::SNI_PROXY_IMAGE,
        crate::entry::sni::SNI_DIVERT_IMAGE,
    ] {
        // The sidecar image is only needed with transparent backends.
        if image == crate::entry::sni::SNI_DIVERT_IMAGE && !state.has_transparent {
            continue;
        }
        pull_proxy_image(podman, image)?;
    }
    for unit in proxy_unit_names(state) {
        super::state::run_systemctl_ok(systemctl, &["start", &unit]).map_err(|e| {
            format!("sni proxy unit {unit} start failed: {e} (proxy not serving; old tables kept)")
        })?;
        if !super::state::unit_is_active(systemctl, &unit) {
            return Err(format!(
                "sni proxy unit {unit} is not active after start (proxy not serving; old tables kept)"
            ));
        }
    }
    // Host-side address duty (never the sidecar's): the VIP must exist
    // on the bridge before traffic is steered at the proxy.
    ensure_sni_vip(crate::entry::BRIDGE_INTERFACE_NAME)?;
    // Prove the DNAT target exists: the committed sni table points 443
    // at this IP, so a silent dead listener would darken 443. Loud here
    // rolls the switch back with the old tables live instead.
    probe_proxy_port(&state.ip, 443).map_err(|e| {
        format!("{e} (proxy units are up but the DNAT target is dead; old tables kept)")
    })?;
    Ok(())
}

/// Stop a proxy instance (reverse start order). Best-effort loud: a
/// failed stop is an error, never a silent leak.
pub fn stop_sni_proxy(systemctl: &str, state: &SniProxyState) -> Result<(), String> {
    let mut units = proxy_unit_names(state);
    units.reverse();
    for unit in units {
        if super::state::unit_is_active(systemctl, &unit)
            && let Err(e) = super::state::stop_unit_checked(systemctl, "sni-proxy", &unit)
        {
            return Err(format!("sni proxy unit {unit} stop failed: {e}"));
        }
    }
    Ok(())
}

/// Apply the new generation's sni table live. `Ok(false)` when the
/// generation carries no sni file (SNI-less site: nothing to apply).
pub fn apply_sni_nft_live(new_gen: &Path) -> Result<bool, String> {
    if !super::live_nft_enabled() {
        return Ok(false);
    }
    let path = new_gen.join("nftables/dxp4800-sni.nft");
    if !path.is_file() {
        return Ok(false);
    }
    crate::entry::apply_nft_file(&path)?;
    verify_sni_nft_present()
        .map_err(|e| format!("{e}; live sni table could not be read back after apply"))?;
    Ok(true)
}

/// Restore the old sni table when the old generation carried one;
/// otherwise clear the live table only when the new generation committed
/// one (a rolled-back new sni view must not keep routing). Both absent:
/// nothing to restore or clear, zero nft calls. Mirrors the entry-table
/// rollback semantics.
pub fn rollback_sni_nft(
    old_sni_nft: Option<&Path>,
    new_sni_nft: Option<&Path>,
) -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    match (old_sni_nft, new_sni_nft) {
        (Some(path), _) => {
            crate::entry::apply_nft_file(path)?;
            verify_sni_nft_present().map_err(|e| {
                format!("{e}; live sni table could not be read back after rollback")
            })?;
            Ok(())
        }
        // The old generation carried no sni view: clear live only when
        // the new generation committed one. Both absent: zero nft calls.
        (None, Some(_)) => clear_sni_nft_table(),
        (None, None) => Ok(()),
    }
}

/// Clear the live sni table (SNI removed or full close).
pub fn clear_sni_nft_table() -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    crate::entry::delete_nft_table(
        crate::entry::sni::SNI_FAMILY,
        crate::entry::sni::SNI_TABLE,
    )
    .map_err(|e| {
        format!("closed sni live clear failed ({e}); the file pair is gone but live still carries the pre-close sni view")
    })
}

/// Read back the live sni table (fails loud when absent).
pub fn verify_sni_nft_present() -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    let out = std::process::Command::new(crate::entry::nft_bin())
        .args([
            "list",
            "table",
            crate::entry::sni::SNI_FAMILY,
            crate::entry::sni::SNI_TABLE,
        ])
        .output()
        .map_err(|e| format!("nft readback spawn failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(2000)
            .collect::<String>();
        Err(format!(
            "nft list table {} {} readback failed: {detail}",
            crate::entry::sni::SNI_FAMILY,
            crate::entry::sni::SNI_TABLE
        ))
    }
}

/// Read one proxy instance's `show stat` CSV through its host socket.
/// An explicit fixture CSV wins (deterministic unit tests, no global
/// state); otherwise fixtures may point `DXP4800_HAPROXY_STATS_FILE` at
/// a canned CSV (same hook discipline as the conntrack fixture path).
pub fn read_proxy_stat_csv(
    run_root: &Path,
    instance: &str,
    fixture: Option<&Path>,
) -> Result<String, String> {
    if let Some(f) = fixture {
        return std::fs::read_to_string(f)
            .map_err(|e| format!("haproxy stats fixture read failed for {}: {e}", f.display()));
    }
    if crate::lifecycle::allow_env()
        && let Ok(v) = std::env::var("DXP4800_HAPROXY_STATS_FILE")
        && !v.is_empty()
    {
        return std::fs::read_to_string(&v)
            .map_err(|e| format!("haproxy stats fixture read failed for {v}: {e}"));
    }
    let path = proxy_sock_path(run_root, instance);
    let mut sock = UnixStream::connect(&path).map_err(|e| {
        format!(
            "haproxy stats socket connect failed ({}): {e}",
            path.display()
        )
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("haproxy stats socket timeout set failed: {e}"))?;
    sock.write_all(b"show stat\n")
        .map_err(|e| format!("haproxy stats socket write failed: {e}"))?;
    let _ = sock.shutdown(std::net::Shutdown::Write);
    let mut text = String::new();
    sock.read_to_string(&mut text)
        .map_err(|e| format!("haproxy stats socket read failed: {e}"))?;
    if text.is_empty() {
        return Err("haproxy stats socket returned no data".to_string());
    }
    Ok(text)
}

/// Count one backend's live sessions on one proxy instance (drain input).
/// The queried proxy serves exactly its own generation's backends, so
/// old and new sessions never mix in the count.
pub fn proxy_backend_live_sessions(
    run_root: &Path,
    instance: &str,
    app: &str,
    fixture: Option<&Path>,
) -> Result<usize, String> {
    let csv = read_proxy_stat_csv(run_root, instance, fixture)?;
    Ok(crate::entry::sni::haproxy_backend_server_sessions(
        &csv,
        &format!("be_{app}"),
        app,
    ))
}

/// Old proxy instance for drain: the OLD generation's `entry/sni-443.json`.
/// `None` means the old generation predates the proxy (first SNI switch):
/// drain falls back to conntrack on the old IP, loudly noted once.
pub fn old_proxy_instance(old_gen: Option<&Path>) -> Option<String> {
    let gdir = old_gen?;
    read_sni_proxy(gdir).map(|s| s.instance)
}

/// Drain one SNI backend's old-generation sessions through its OLD proxy.
/// Same-instance generations (identical SNI table) share the pod: there
/// is nothing to drain, so they complete immediately instead of counting
/// the shared pod's new sessions. A missing old proxy (pre-SNI old
/// generation) falls back to conntrack on the old IP with a loud note.
#[allow(clippy::too_many_arguments)]
pub fn sni_drain_wait(
    run_root: &Path,
    policy: &crate::entry::DrainPolicy,
    app: &str,
    old_gen: Option<&Path>,
    new_gen: &Path,
    old_ip: &str,
    ports: &[(String, u16)],
    stats_fixture: Option<&Path>,
) -> Result<bool, String> {
    let new_instance = read_sni_proxy(new_gen).map(|s| s.instance);
    match (old_proxy_instance(old_gen), new_instance) {
        (Some(old), Some(new)) if old == new => {
            // Shared pod: the table did not move, so no old-generation
            // sessions exist under a distinct proxy. Old sessions die
            // with the old backend itself (down before its replacement
            // serves, enforced by the switch order).
            Ok(true)
        }
        (Some(old), _) => {
            let deadline = std::time::Instant::now() + Duration::from_secs(policy.grace_secs);
            loop {
                let sessions = proxy_backend_live_sessions(run_root, &old, app, stats_fixture)?;
                if sessions == 0 {
                    return Ok(true);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(false);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        (None, _) => {
            eprintln!(
                "site-converge: app {app}: old generation predates the SNI proxy; draining old IP {old_ip} via conntrack fallback (one-time migration path)"
            );
            Ok(crate::lifecycle::drain::drain_wait(
                "podman", policy, old_ip, "", ports,
            )?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_sni_443(gdir: &Path, instance: &str, ip: &str, apps: &[(&str, &str, &str)]) {
        let table: Vec<Value> = apps
            .iter()
            .map(|(app, host, mode)| {
                serde_json::json!({"app": app, "hostnames": [host], "client_ip": mode})
            })
            .collect();
        let doc = serde_json::json!({
            "proxy_instance": instance,
            "proxy_ip": ip,
            "proxy_vip": crate::entry::sni::SNI_PROXY_VIP,
            "table": table,
        });
        std::fs::create_dir_all(gdir.join("entry")).unwrap();
        std::fs::write(gdir.join("entry/sni-443.json"), doc.to_string()).unwrap();
    }

    #[test]
    fn read_sni_proxy_parses_instance_and_transparency() {
        let root = std::env::temp_dir().join(format!("dxp4800-sni-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        write_sni_443(
            &root,
            "abcd1234",
            "10.89.9.43",
            &[("gateway", "s3.example.test", "transparent")],
        );
        let st = read_sni_proxy(&root).expect("parses");
        assert_eq!(st.instance, "abcd1234");
        assert_eq!(st.ip, "10.89.9.43");
        assert!(st.has_transparent);
        assert_eq!(st.apps, vec!["gateway".to_string()]);
        assert_eq!(
            proxy_unit_names(&st),
            vec![
                "dxp4800-sni-proxy-abcd1234.service",
                "dxp4800-sni-proxy-haproxy-abcd1234.service",
                "dxp4800-sni-proxy-divert-abcd1234.service",
            ]
        );
        assert_eq!(
            proxy_sock_path(Path::new("/run"), "abcd1234"),
            PathBuf::from("/run/dxp4800/sni-proxy/sock-abcd1234/admin.sock")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn haproxy_policy() -> crate::entry::DrainPolicy {
        crate::entry::DrainPolicy {
            grace_secs: 0,
            max_grace_secs: 0,
            overrun: "abort".to_string(),
            overrun_allowed: vec!["abort".to_string()],
            detect: "haproxy-stats".to_string(),
            app_session_command: None,
        }
    }

    fn write_stats_csv(dir: &Path, name: &str, csv: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, csv).unwrap();
        p
    }

    #[test]
    fn sni_drain_completes_without_rollback_when_sessions_drained() {
        // Fail-before shape: the old code read the backend container
        // (no socket there) and drained instantly even with live
        // sessions; the proxy-side count must gate the switch. Fixture
        // CSVs pass explicitly (no global env), so parallel tests
        // cannot interleave hook state.
        let root = std::env::temp_dir().join(format!("dxp4800-sni-drain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let old_gen = root.join("old");
        let new_gen = root.join("new");
        write_sni_443(
            &old_gen,
            "oldinst1",
            "10.89.9.41",
            &[("gw", "s3.example.test", "proxy")],
        );
        write_sni_443(
            &new_gen,
            "newinst2",
            "10.89.9.42",
            &[("gw", "s3.example.test", "proxy")],
        );
        let drained = write_stats_csv(
            &root,
            "drained.csv",
            "pxname,svname,scur\nbe_gw,FRONTEND,0\nbe_gw,gw,0\nbe_gw,BACKEND,0\n",
        );
        let done = sni_drain_wait(
            &root,
            &haproxy_policy(),
            "gw",
            Some(&old_gen),
            &new_gen,
            "10.89.1.10",
            &[],
            Some(&drained),
        )
        .expect("drained sessions complete without rollback");
        assert!(done, "zero sessions must drain (switch proceeds)");
        let busy = write_stats_csv(
            &root,
            "busy.csv",
            "pxname,svname,scur\nbe_gw,FRONTEND,0\nbe_gw,gw,2\nbe_gw,BACKEND,0\n",
        );
        let done = sni_drain_wait(
            &root,
            &haproxy_policy(),
            "gw",
            Some(&old_gen),
            &new_gen,
            "10.89.1.10",
            &[],
            Some(&busy),
        )
        .expect("busy sessions are countable");
        assert!(
            !done,
            "live sessions must hold the switch (rollback on overrun, never silent)"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sni_drain_skips_shared_instance_without_counting_new_sessions() {
        // Identical tables share one pod: counting its sessions would mix
        // new traffic into the drain signal and wedge the switch.
        let root = std::env::temp_dir().join(format!("dxp4800-sni-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let old_gen = root.join("old");
        let new_gen = root.join("new");
        for g in [&old_gen, &new_gen] {
            write_sni_443(
                g,
                "sameinst",
                "10.89.9.41",
                &[("gw", "s3.example.test", "proxy")],
            );
        }
        let busy = write_stats_csv(
            &root,
            "busy.csv",
            "pxname,svname,scur\nbe_gw,FRONTEND,0\nbe_gw,gw,7\nbe_gw,BACKEND,0\n",
        );
        let done = sni_drain_wait(
            &root,
            &haproxy_policy(),
            "gw",
            Some(&old_gen),
            &new_gen,
            "10.89.1.10",
            &[],
            Some(&busy),
        )
        .expect("shared instance never blocks");
        assert!(done, "shared pod must not drain-gate on new sessions");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Fake `ip` script: records argv lines to a log file and answers
    /// `-o addr show` from a state file (written by the test to flip
    /// the VIP between absent and present).
    fn write_fake_ip(dir: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let bin = dir.join(name);
        let log = dir.join(format!("{name}.log"));
        let state = dir.join(format!("{name}.state"));
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nLOG=\"{log}\"\nSTATE=\"{state}\"\necho \"ip $*\" >> \"$LOG\"\nif [ \"$1\" = \"-o\" ]; then cat \"$STATE\" 2>/dev/null || true; exit 0; fi\nif [ \"$1\" = \"addr\" ] && [ \"$2\" = \"add\" ]; then echo \"2: br0: <UP> inet {vip}/32 scope host br0\" >> \"$STATE\"; exit 0; fi\nexit 0\n",
                log = log.display(),
                state = state.display(),
                vip = crate::entry::sni::SNI_PROXY_VIP,
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&bin).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&bin, p).unwrap();
        }
        (bin, log, state)
    }

    #[test]
    fn vip_ensure_claims_missing_vip_and_reads_it_back() {
        let root = std::env::temp_dir().join(format!("dxp4800-sni-vip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (fake, log, _state) = write_fake_ip(&root, "ip-fake");
        // VIP absent: the ensure must claim it (addr add) and read back.
        ensure_sni_vip_on(
            fake.to_str().unwrap(),
            "dxp4800br0",
            crate::entry::sni::SNI_PROXY_VIP,
        )
        .expect("VIP claim must succeed");
        let calls = std::fs::read_to_string(&log).unwrap();
        assert!(
            calls.contains("addr add 10.89.0.43/32"),
            "missing VIP must be claimed: {calls}"
        );
        // VIP present: idempotent, no claim call.
        std::fs::remove_file(&log).unwrap();
        ensure_sni_vip_on(
            fake.to_str().unwrap(),
            "dxp4800br0",
            crate::entry::sni::SNI_PROXY_VIP,
        )
        .expect("present VIP is a no-op");
        let calls = std::fs::read_to_string(&log).unwrap();
        assert!(
            !calls.contains("addr add"),
            "present VIP must not be re-claimed: {calls}"
        );
        // A readback failure is loud (fail-closed: no silent DNAT).
        let err = ensure_sni_vip_on(
            "/nonexistent-ip-binary",
            "dxp4800br0",
            crate::entry::sni::SNI_PROXY_VIP,
        )
        .expect_err("spawn failure must be loud");
        assert!(err.contains("spawn failed"), "loud spawn failure: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_proves_listener_presence_and_dead_addresses_loud() {
        // Success path: a real local listener proves the probe.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        probe_proxy_port_with("127.0.0.1", port, Duration::from_secs(5))
            .expect("listening port must probe open");
        drop(listener);
        // Dead address: loud within the (short, test-only) deadline,
        // never a silent pass.
        let err = probe_proxy_port_with("127.0.0.1", port, Duration::from_secs(0))
            .expect_err("closed port must fail loud");
        assert!(
            err.contains("not reachable") && err.contains("refusing to DNAT"),
            "dead DNAT target is loud: {err}"
        );
        let err = probe_proxy_port_with("999.999.999.999", 443, Duration::from_secs(0))
            .expect_err("invalid address must fail loud");
        assert!(err.contains("invalid"), "invalid address is loud: {err}");
    }

    #[test]
    fn old_proxy_instance_absent_without_sni_file() {
        let root = std::env::temp_dir().join(format!("dxp4800-sni-abs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(read_sni_proxy(&root).is_none());
        assert!(old_proxy_instance(Some(&root)).is_none());
        assert!(old_proxy_instance(None).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }
}
