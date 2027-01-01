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
    if !super::entries::live_nft_enabled() {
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
    if !super::entries::live_nft_enabled() {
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
    if !super::entries::live_nft_enabled() {
        return Ok(());
    }
    crate::entry::delete_nft_table(crate::entry::sni::SNI_TABLE).map_err(|e| {
        format!("closed sni live clear failed ({e}); the file pair is gone but live still carries the pre-close sni view")
    })
}

/// Read back the live sni table (fails loud when absent).
pub fn verify_sni_nft_present() -> Result<(), String> {
    if !super::entries::live_nft_enabled() {
        return Ok(());
    }
    let out = std::process::Command::new(crate::entry::nft_bin())
        .args(["list", "table", "inet", crate::entry::sni::SNI_TABLE])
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
            "nft list table inet {} readback failed: {detail}",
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
