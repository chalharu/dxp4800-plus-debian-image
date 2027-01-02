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
/// sidecar). Stops run in reverse. The pod unit carries podman's `-pod`
/// infix (`<stem>.pod` -> `<stem>-pod.service`); members are plain
/// `<stem>.service`. Addressing the pod as `<stem>.service` reads as
/// Unit not found even with the pod staged (alpha.16.17 field).
pub fn proxy_unit_names(state: &SniProxyState) -> Vec<String> {
    let mut out = vec![
        crate::entry::sni::proxy_pod_service(&state.instance),
        format!("dxp4800-sni-proxy-{}-haproxy.service", state.instance),
    ];
    if state.has_transparent {
        out.push(format!(
            "dxp4800-sni-proxy-{}-divert.service",
            state.instance
        ));
    }
    out
}

/// Backend apps of the old proxy that the site still enables. When the
/// new generation carries no proxy at all, stopping the old pod would
/// drop 443 for these apps with no replacement — the caller must fail
/// loud instead (alpha.16.17 round 2: never stop the old pod into a
/// 443 blackhole silently; an intentional removal disables the backend
/// apps first, which empties this set).
pub fn proxy_drop_still_wanted(
    old_proxy: &SniProxyState,
    new_proxy: Option<&SniProxyState>,
    want_enabled: &[String],
) -> Vec<String> {
    if new_proxy.is_some() {
        return Vec::new();
    }
    let mut out: Vec<String> = old_proxy
        .apps
        .iter()
        .filter(|a| want_enabled.iter().any(|n| n == *a))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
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

/// Ensure the host return path for transparent backends (host-side duty;
/// the pod sidecar never touches host routing). Marked backend egress
/// (nft `meta mark set <mark>`) is steered by `ip rule fwmark <mark>
/// lookup <mark>` plus a default route via the generation proxy IP in
/// that table; the pod delivers the packets locally by backend source
/// address. The mark (and table id) identify the PROXY generation (see
/// `proxy_mark`), so an old generation drains through its own pod while
/// the new one already serves: each generation owns its rule+route, both
/// coexist during drain, and the old pair is pruned after the old pod
/// stops. An nft `fwd` statement cannot do this job (rejected outside
/// the netdev family on the target kernels), so delivery steering lives
/// in host routing, installed and read back beside the nft table.
/// Idempotent: a present rule+route is left alone; `replace` (never bare
/// `add`) converges a stale route for the same mark to this generation's
/// proxy IP. Loud on any mismatch (fail-closed: without the return
/// route, transparent replies would leak out with a spoofed source).
/// Skipped when live host mutation is disabled.
pub fn ensure_sni_return(bridge: &str, proxy_ip: &str, mark: u32) -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    ensure_sni_return_on(&ip_bin(), bridge, proxy_ip, mark)
}

/// Run `ip` and return stdout, loud on spawn failure or nonzero exit.
fn run_ip(ip_bin: &str, args: &[&str], what: &str) -> Result<String, String> {
    let out = std::process::Command::new(ip_bin)
        .args(args)
        .output()
        .map_err(|e| format!("sni return path {what} spawn failed ({ip_bin}): {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "sni return path {what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// True when an `ip` failure means "no such table" (already clear /
/// nothing installed), never a real failure. Real iproute2 prints
/// `Error: FIB table does not exist.` (or `RTNETLINK answers: No such
/// file or directory`) for a missing table id; both read as empty.
fn is_missing_table_err(e: &str) -> bool {
    let l = e.to_lowercase();
    l.contains("does not exist")
        || l.contains("no such file")
        || l.contains("unknown table")
        || l.contains("cannot find")
        || (l.contains("fib") && l.contains("exist"))
}

/// `ip route show table <id>` with a missing table read as empty (clean
/// / nothing installed) instead of a loud failure. Any other failure
/// stays loud.
fn route_show_or_empty(ip_bin: &str, table_s: &str) -> Result<String, String> {
    match run_ip(
        ip_bin,
        &["route", "show", "table", table_s],
        "route readback",
    ) {
        Ok(s) => Ok(s),
        Err(e) if is_missing_table_err(&e) => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// Testable core of the return-path ensure: always acts (no environment
/// gate), so fixtures drive it with a fake `ip` script and no global
/// state.
fn ensure_sni_return_on(
    ip_bin: &str,
    bridge: &str,
    proxy_ip: &str,
    mark: u32,
) -> Result<(), String> {
    // The table id is the mark: one generation, one mark, one table, no
    // allocation state and no cross-generation drift.
    if bridge.is_empty() || proxy_ip.is_empty() || mark == 0 {
        return Err(
            "sni return path needs a bridge, a proxy IP and a nonzero mark; refusing a blind install"
                .to_string(),
        );
    }
    let mark_s = format!("0x{mark:x}");
    let table_s = mark.to_string();
    if !return_rule_present(
        &run_ip(ip_bin, &["rule", "show"], "rule readback")?,
        mark,
        mark,
    ) {
        run_ip(
            ip_bin,
            &["rule", "add", "fwmark", &mark_s, "table", &table_s],
            "fwmark rule install",
        )?;
    }
    if !return_route_present(&route_show_or_empty(ip_bin, &table_s)?, proxy_ip, bridge) {
        run_ip(
            ip_bin,
            &[
                "route", "replace", "default", "via", proxy_ip, "dev", bridge, "table", &table_s,
            ],
            "return route install",
        )?;
    }
    // Read both back: a silent no-op install must not pass.
    if !return_rule_present(
        &run_ip(ip_bin, &["rule", "show"], "rule re-readback")?,
        mark,
        mark,
    ) {
        return Err(format!(
            "sni fwmark rule (fwmark {mark_s} lookup {mark}) did not read back (loud: transparent replies would leak)"
        ));
    }
    if !return_route_present(&route_show_or_empty(ip_bin, &table_s)?, proxy_ip, bridge) {
        return Err(format!(
            "sni return route (default via {proxy_ip} dev {bridge} table {mark}) did not read back (loud: transparent replies would leak)"
        ));
    }
    Ok(())
}

/// Parse a fwmark token as u32, accepting the hex form `ip` prints
/// (`0x1`) and plain decimal. `None` for anything else (never panics on
/// unexpected rule output).
fn parse_mark(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// True when `ip rule show` carries `fwmark <mark> ... lookup <table>`.
/// Marks compare by value (hex or decimal renderings match).
fn return_rule_present(show: &str, mark: u32, table: u32) -> bool {
    let want = Some(mark);
    show.lines().any(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        let got_mark = t
            .iter()
            .position(|w| *w == "fwmark")
            .and_then(|i| t.get(i + 1))
            .and_then(|s| parse_mark(s));
        let got_table = t
            .iter()
            .position(|w| *w == "lookup")
            .and_then(|i| t.get(i + 1))
            .and_then(|s| s.parse::<u32>().ok());
        want.is_some() && got_mark == want && got_table == Some(table)
    })
}

/// True when `ip route show table <table>` carries
/// `default via <proxy_ip> dev <bridge>` (extra flags tolerated).
fn return_route_present(show: &str, proxy_ip: &str, bridge: &str) -> bool {
    show.lines().any(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        t.first() == Some(&"default")
            && t.windows(2).any(|w| w[0] == "via" && w[1] == proxy_ip)
            && t.windows(2).any(|w| w[0] == "dev" && w[1] == bridge)
    })
}

/// Clear one generation's host return path (its fwmark rule and its
/// table's default route only; other tables and other routes are
/// untouched). Missing pieces are clean (already cleared / first boot);
/// a piece that is still present after its delete is loud. Skipped when
/// live host mutation is disabled.
pub fn clear_sni_return_for_mark(mark: u32) -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    clear_sni_return_on(&ip_bin(), mark)
}

/// Testable core of the return-path clear: always acts (no environment
/// gate) so fixtures drive it with a fake `ip` script.
fn clear_sni_return_on(ip_bin: &str, mark: u32) -> Result<(), String> {
    let mark_s = format!("0x{mark:x}");
    let table_s = mark.to_string();
    // Delete, tolerating an already-absent piece; fail only when the
    // piece is still verifiably present afterwards.
    if run_ip(
        ip_bin,
        &["rule", "del", "fwmark", &mark_s, "table", &table_s],
        "fwmark rule delete",
    )
    .is_err()
        && return_rule_present(
            &run_ip(ip_bin, &["rule", "show"], "rule re-readback")?,
            mark,
            mark,
        )
    {
        return Err(format!(
            "sni fwmark rule (fwmark {mark_s} lookup {mark}) survived its delete (loud: stale steering would hijack marked egress)"
        ));
    }
    // A missing FIB table is already-clear (first boot / already
    // pruned): the delete fails and the readback reports no table, both
    // of which read as clean. Only a still-present default route is loud
    // (alpha.16.16 treated "FIB table does not exist" as a failure and
    // left mixed generations behind).
    if run_ip(
        ip_bin,
        &["route", "del", "default", "table", &table_s],
        "return route delete",
    )
    .is_err()
        && !route_show_or_empty(ip_bin, &table_s)?
            .lines()
            .all(|l| !l.split_whitespace().any(|w| w == "default"))
    {
        return Err(format!(
            "sni return route (table {mark} default) survived its delete (loud: stale steering would hijack marked egress)"
        ));
    }
    Ok(())
}

/// First `dnat to <ip>:443` target in a rendered sni nft file: the
/// generation proxy IP the ingress DNAT (and the return route) points at.
/// One generation renders one proxy IP across all its DNAT lines. `None`
/// when the file carries no DNAT target.
fn sni_proxy_ip_from_nft(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((_, rest)) = line.split_once("dnat to ") {
            let ip = rest.split(':').next().unwrap_or("").trim();
            if !ip.is_empty() && ip.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// (backend IP, mark) pairs rendered in an sni nft file. One generation
/// renders one mark across all its transparent backends; merged tables
/// (live only, never on disk) may carry several generations' pairs.
pub fn sni_marks_in_text(text: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("meta mark set") {
            continue;
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        let ip = t
            .iter()
            .position(|w| *w == "saddr")
            .and_then(|i| t.get(i + 1));
        let mark = t
            .iter()
            .position(|w| *w == "set")
            .and_then(|i| t.get(i + 1))
            .and_then(|s| parse_mark(s));
        if let (Some(ip), Some(mark)) = (ip, mark) {
            out.push((ip.to_string(), mark));
        }
    }
    out
}

/// Distinct marks in backend order (stable for deterministic deletes).
fn distinct_marks(pairs: &[(String, u32)]) -> Vec<u32> {
    let mut out = Vec::new();
    for (_, m) in pairs {
        if !out.contains(m) {
            out.push(*m);
        }
    }
    out
}

/// Merge live mark lines into a fresh render: the new file takes over
/// DNAT while every still-live generation keeps its own mark steering,
/// so old transparent sessions drain through the old pod instead of
/// breaking at the flip. Lines whose backend already renders in the new
/// file stay single-sourced (no duplicates); live-only backends ride
/// along until the next plain apply prunes them. Pure string surgery,
/// fully unit-tested; never touches disk.
pub fn merge_sni_marks(new_text: &str, live_text: &str) -> String {
    let mut new_backends = std::collections::BTreeSet::new();
    for (ip, _) in sni_marks_in_text(new_text) {
        new_backends.insert(ip);
    }
    let mut extra = Vec::new();
    for line in live_text.lines() {
        if !line.contains("meta mark set") {
            continue;
        }
        let backend = line
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[0] == "saddr")
            .map(|w| w[1].to_string());
        if let Some(ip) = backend
            && !new_backends.contains(&ip)
        {
            extra.push(line.to_string());
        }
    }
    if extra.is_empty() {
        return new_text.to_string();
    }
    // Splice into the new mangle chain; synthesize one when the new
    // generation is proxy-only but an old transparent generation still
    // drains through this table.
    let mut lines: Vec<&str> = new_text.lines().collect();
    if let Some(start) = lines.iter().position(|l| l.contains("chain mangle_in"))
        && let Some(rel) = lines[start..].iter().position(|l| *l == "  }")
    {
        let at = start + rel;
        let mut merged = Vec::new();
        merged.extend_from_slice(&lines[..at]);
        for e in &extra {
            merged.push(e);
        }
        merged.extend_from_slice(&lines[at..]);
        return merged.join("\n") + "\n";
    }
    let mut block = vec![
        "  chain mangle_in {",
        "    type filter hook prerouting priority mangle; policy accept;",
    ];
    for e in &extra {
        block.push(e);
    }
    block.push("  }");
    if let Some(at) = lines.iter().position(|l| l.contains("chain forward")) {
        let mut merged = Vec::new();
        merged.extend_from_slice(&lines[..at]);
        merged.extend(block);
        merged.extend_from_slice(&lines[at..]);
        return merged.join("\n") + "\n";
    }
    lines.extend(block);
    lines.join("\n") + "\n"
}

/// Live table text when an sni table is currently applied; `None` on a
/// clean host or a readback failure (the caller decides loudness).
fn live_sni_nft_text() -> Option<String> {
    let out = std::process::Command::new(crate::entry::nft_bin())
        .args([
            "list",
            "table",
            crate::entry::sni::SNI_FAMILY,
            crate::entry::sni::SNI_TABLE,
        ])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

/// Live (backend, mark) pairs, empty when no sni table is applied.
fn live_sni_marks() -> Vec<(String, u32)> {
    match live_sni_nft_text() {
        Some(text) => sni_marks_in_text(&text),
        None => Vec::new(),
    }
}

/// Apply nft text atomically via a temp file (removed afterwards): the
/// merged table never touches the generation dir, so on-disk files stay
/// the plain per-generation render while live carries the drain merge.
fn apply_nft_text(text: &str, what: &str) -> Result<(), String> {
    let path = std::env::temp_dir().join(format!("dxp4800-sni-apply-{}.nft", std::process::id()));
    std::fs::write(&path, text).map_err(|e| format!("sni {what}: cannot stage nft text: {e}"))?;
    let r = crate::entry::apply_nft_file(&path);
    let _ = std::fs::remove_file(&path);
    r.map_err(|e| format!("sni {what} failed: {e}"))
}

/// Ensure the return path for an applied sni nft file: no-op when the
/// file carries no mark rules (proxy-only generation needs no steering);
/// otherwise one rule+route per distinct mark in the file, all pointing
/// at the file's own DNAT target. Used by rollback and close re-apply,
/// which hold the file but not the spec.
pub(crate) fn ensure_sni_return_for_file(bridge: &str, path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("sni return path: cannot read {}: {e}", path.display()))?;
    let marks = distinct_marks(&sni_marks_in_text(&text));
    if marks.is_empty() {
        return Ok(());
    }
    match sni_proxy_ip_from_nft(&text) {
        Some(ip) => {
            for mark in marks {
                ensure_sni_return(bridge, &ip, mark)?;
            }
            Ok(())
        }
        None => Err(format!(
            "sni nft {} marks transparent egress but carries no dnat target; cannot steer the return path",
            path.display()
        )),
    }
}

/// Prune a stopped generation: drop its host rule+route, then re-apply
/// the current generation's plain file so the merged old mark lines
/// leave the live table with the pod they steered to. Established flows
/// keep their conntrack entries across the atomic swap, so the current
/// generation serves uninterrupted.
pub fn prune_sni_return_to_current(new_gen: &Path, old_mark: u32) -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    clear_sni_return_for_mark(old_mark).map_err(|e| {
        format!(
            "old sni return-path prune failed ({e}); stale steering lingers past the stopped pod"
        )
    })?;
    let path = new_gen.join("nftables/dxp4800-sni.nft");
    if !path.is_file() {
        return Ok(());
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("sni prune re-apply: cannot read {}: {e}", path.display()))?;
    apply_nft_text(&text, "prune re-apply")?;
    verify_sni_nft_present()
        .map_err(|e| format!("{e}; live sni table could not be read back after prune"))?;
    Ok(())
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
/// Verify the manager actually holds every proxy unit definition after
/// the candidate daemon-reload, BEFORE attempting any start. A missing
/// `.pod` quadlet stages the members without their pod (alpha.16.16:
/// `/run/containers/systemd` holds `-haproxy.container` and
/// `-divert.container` but no `.pod`, so the pod unit reads as
/// `Unit not found`). Fail loud here instead of starting half a pod.
fn verify_proxy_units_loaded(systemctl: &str, state: &SniProxyState) -> Result<(), String> {
    for unit in proxy_unit_names(state) {
        let out = std::process::Command::new(systemctl)
            .args(["cat", &unit])
            .output()
            .map_err(|e| {
                format!("sni proxy unit {unit} readback spawn failed ({systemctl}): {e}")
            })?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr)
                .trim()
                .chars()
                .take(500)
                .collect::<String>();
            return Err(format!(
                "sni proxy unit {unit} has no loaded definition after daemon-reload ({detail}); refusing to start a half-staged pod (missing .pod quadlet? old tables kept)"
            ));
        }
    }
    Ok(())
}

pub fn ensure_sni_proxy(
    systemctl: &str,
    podman: &str,
    state: &SniProxyState,
) -> Result<(), String> {
    // Read back the staged definitions first: a dropped .pod must fail
    // loud here, never as a half-started member set.
    verify_proxy_units_loaded(systemctl, state)?;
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
    // Host-side return duty (never the sidecar's): transparent backend
    // egress must route back into this generation's pod, or replies leak
    // with a spoofed source. Proxy-only generations need no steering.
    if state.has_transparent {
        ensure_sni_return(
            crate::entry::BRIDGE_INTERFACE_NAME,
            &state.ip,
            crate::entry::sni::proxy_mark(&state.instance),
        )?;
    }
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

/// Apply the new generation's sni table live, merged with any still-live
/// older marks: the new file takes over DNAT while an older
/// generation's transparent backends keep their own steering until they
/// drain (and are pruned once the old pod stops). `Ok(false)` when the
/// generation carries no sni file (SNI-less site: nothing to apply).
pub fn apply_sni_nft_live(new_gen: &Path) -> Result<bool, String> {
    if !super::live_nft_enabled() {
        return Ok(false);
    }
    let path = new_gen.join("nftables/dxp4800-sni.nft");
    if !path.is_file() {
        return Ok(false);
    }
    let new_text = std::fs::read_to_string(&path)
        .map_err(|e| format!("sni nft apply: cannot read {}: {e}", path.display()))?;
    let merged = match live_sni_nft_text() {
        Some(live) => merge_sni_marks(&new_text, &live),
        None => new_text,
    };
    apply_nft_text(&merged, "apply")?;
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
            let old_text = std::fs::read_to_string(path)
                .map_err(|e| format!("sni nft rollback: cannot read {}: {e}", path.display()))?;
            // Keep any newer marks already live (a new generation that
            // briefly served keeps draining), the same merge as apply.
            let merged = match live_sni_nft_text() {
                Some(live) => merge_sni_marks(&old_text, &live),
                None => old_text,
            };
            apply_nft_text(&merged, "rollback")?;
            verify_sni_nft_present().map_err(|e| {
                format!("{e}; live sni table could not be read back after rollback")
            })?;
            // The old DNAT points at the old proxy IP: steer marked
            // egress back there too, or the rolled-back transparent path
            // leaks. No-op for proxy-only files.
            ensure_sni_return_for_file(crate::entry::BRIDGE_INTERFACE_NAME, path)?;
            Ok(())
        }
        // The old generation carried no sni view: clear live only when
        // the new generation committed one. Both absent: zero nft calls.
        (None, Some(path)) => clear_sni_nft_marks(&[path]),
        (None, None) => Ok(()),
    }
}

/// Clear the live sni view: delete the nft table, then drop every
/// generation's host return-path rule+route still live (new-file marks
/// plus any merged leftovers). Both halves clear together so no part of
/// one generation's steering can linger. `paths` are the generation
/// files whose marks must go; live-only leftovers ride along.
fn clear_sni_nft_marks(paths: &[&Path]) -> Result<(), String> {
    let mut marks = distinct_marks(&live_sni_marks());
    for path in paths {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("sni live clear: cannot read {}: {e}", path.display()))?;
        for mark in distinct_marks(&sni_marks_in_text(&text)) {
            if !marks.contains(&mark) {
                marks.push(mark);
            }
        }
    }
    crate::entry::delete_nft_table(
        crate::entry::sni::SNI_FAMILY,
        crate::entry::sni::SNI_TABLE,
    )
    .map_err(|e| {
        format!("closed sni live clear failed ({e}); the file pair is gone but live still carries the pre-close sni view")
    })?;
    for mark in marks {
        clear_sni_return_for_mark(mark).map_err(|e| {
            format!("closed sni return-path clear failed ({e}); the nft table is gone but marked egress still steers at a dead proxy")
        })?;
    }
    Ok(())
}

/// Clear the live sni view (SNI removed or full close): the nft table
/// plus every generation's host return-path rule/route (a stale
/// default-via-old-proxy would hijack marked egress after the DNAT is
/// gone). Live carries the mark truth, so no file is needed.
pub fn clear_sni_nft_table() -> Result<(), String> {
    if !super::live_nft_enabled() {
        return Ok(());
    }
    clear_sni_nft_marks(&[])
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
                "dxp4800-sni-proxy-abcd1234-pod.service",
                "dxp4800-sni-proxy-abcd1234-haproxy.service",
                "dxp4800-sni-proxy-abcd1234-divert.service",
            ]
        );
        assert_eq!(
            proxy_sock_path(Path::new("/run"), "abcd1234"),
            PathBuf::from("/run/dxp4800/sni-proxy/sock-abcd1234/admin.sock")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proxy_drop_refuses_silent_443_blackhole() {
        // Fail-before (alpha.16.17): the new generation lost the proxy
        // (stale contract, withheld spec) and the switch stopped the
        // old pod anyway — 443 went dark with no proxy error. The drop
        // must name the still-enabled backend apps loudly instead.
        let old = SniProxyState {
            instance: "aaaa1111".into(),
            ip: "10.89.9.43".into(),
            has_transparent: true,
            apps: vec!["gw".into()],
        };
        let wanted = proxy_drop_still_wanted(&old, None, &["gw".to_string()]);
        assert_eq!(wanted, vec!["gw".to_string()]);
        // Replacement present: nothing to refuse.
        let new = SniProxyState {
            instance: "bbbb2222".into(),
            ip: "10.89.9.44".into(),
            has_transparent: true,
            apps: vec!["gw".into()],
        };
        assert!(proxy_drop_still_wanted(&old, Some(&new), &["gw".to_string()]).is_empty());
        // Intentional removal (backend app disabled first): nothing to
        // refuse, the old pod stops quietly.
        assert!(proxy_drop_still_wanted(&old, None, &["portal".to_string()]).is_empty());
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

    /// Fake `ip` for the return path: answers `rule show` and
    /// `route show table <id>` from state files, applies `rule add/del`
    /// and `route replace/del` to them, and logs every argv line.
    fn write_fake_ip_return(dir: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let bin = dir.join(name);
        let log = dir.join(format!("{name}.log"));
        let rules = dir.join(format!("{name}.rules"));
        let routes = dir.join(format!("{name}.routes"));
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nLOG=\"{log}\"\nRULES=\"{rules}\"\nROUTES=\"{routes}\"\n\
                echo \"ip $*\" >> \"$LOG\"\ntouch \"$RULES\" \"$ROUTES\"\n\
                if [ \"$1\" = \"rule\" ] && [ \"$2\" = \"show\" ]; then cat \"$RULES\"; exit 0; fi\n\
                if [ \"$1\" = \"rule\" ] && [ \"$2\" = \"add\" ]; then echo \"0: from all fwmark $4 lookup $6\" >> \"$RULES\"; exit 0; fi\n\
                if [ \"$1\" = \"rule\" ] && [ \"$2\" = \"del\" ]; then grep -v \"fwmark $4 lookup $6\" \"$RULES\" > \"$RULES.tmp\" && mv \"$RULES.tmp\" \"$RULES\"; exit 0; fi\n\
                if [ \"$1\" = \"route\" ] && [ \"$2\" = \"show\" ]; then cat \"$ROUTES\"; exit 0; fi\n\
                if [ \"$1\" = \"route\" ] && [ \"$2\" = \"replace\" ]; then grep -v \"^default \" \"$ROUTES\" > \"$ROUTES.tmp\"; echo \"default via $5 dev $7\" >> \"$ROUTES.tmp\" && mv \"$ROUTES.tmp\" \"$ROUTES\"; exit 0; fi\n\
                if [ \"$1\" = \"route\" ] && [ \"$2\" = \"del\" ]; then grep -v \"^default \" \"$ROUTES\" > \"$ROUTES.tmp\" && mv \"$ROUTES.tmp\" \"$ROUTES\"; exit 0; fi\n\
                exit 0\n",
                log = log.display(),
                rules = rules.display(),
                routes = routes.display(),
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
        (bin, log, rules, routes)
    }

    #[test]
    fn return_path_installs_rule_and_route_and_reads_them_back() {
        let root = std::env::temp_dir().join(format!("dxp4800-sni-ret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (fake, log, rules, routes) = write_fake_ip_return(&root, "ip-ret");
        let fake = fake.to_str().unwrap();
        // A realistic per-generation mark (table id == mark, decimal).
        let mark = crate::entry::sni::proxy_mark("01234567");
        assert_eq!(mark, 0x1234567);
        // Absent: both halves install.
        ensure_sni_return_on(fake, "dxp4800br0", "10.89.9.43", mark)
            .expect("return ensure must install");
        let calls = std::fs::read_to_string(&log).unwrap();
        assert!(
            calls.contains("rule add fwmark 0x1234567 table 19088743"),
            "missing fwmark rule must be installed: {calls}"
        );
        assert!(
            calls.contains("route replace default via 10.89.9.43 dev dxp4800br0 table 19088743"),
            "missing return route must be installed: {calls}"
        );
        assert!(
            std::fs::read_to_string(&rules)
                .unwrap()
                .contains("fwmark 0x1234567 lookup 19088743"),
            "rule must read back"
        );
        assert!(
            std::fs::read_to_string(&routes)
                .unwrap()
                .contains("default via 10.89.9.43 dev dxp4800br0"),
            "route must read back"
        );
        // Present: idempotent, no second install.
        ensure_sni_return_on(fake, "dxp4800br0", "10.89.9.43", mark)
            .expect("present return path is a no-op");
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            calls.matches("rule add").count(),
            1,
            "present rule must not be re-added: {calls}"
        );
        assert_eq!(
            calls.matches("route replace").count(),
            1,
            "present route must not be re-installed: {calls}"
        );
        // Stale route (old generation's proxy IP) converges to this one.
        std::fs::write(&routes, "default via 10.89.9.99 dev dxp4800br0\n").unwrap();
        ensure_sni_return_on(fake, "dxp4800br0", "10.89.9.43", mark)
            .expect("stale route must converge");
        let routes_text = std::fs::read_to_string(&routes).unwrap();
        assert!(
            routes_text.contains("default via 10.89.9.43 dev dxp4800br0"),
            "route must converge to the new proxy IP: {routes_text}"
        );
        assert!(
            !routes_text.contains("10.89.9.99"),
            "stale proxy IP must be gone: {routes_text}"
        );
        // Blind installs and dead binaries are loud.
        ensure_sni_return_on(fake, "", "10.89.9.43", mark).expect_err("empty bridge is loud");
        ensure_sni_return_on(fake, "dxp4800br0", "", mark).expect_err("empty proxy IP is loud");
        ensure_sni_return_on(fake, "dxp4800br0", "10.89.9.43", 0).expect_err("zero mark is loud");
        ensure_sni_return_on("/nonexistent-ip-binary", "dxp4800br0", "10.89.9.43", mark)
            .expect_err("spawn failure is loud");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn return_path_clear_is_surgical_and_idempotent() {
        let root = std::env::temp_dir().join(format!("dxp4800-sni-retclr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (fake, _log, rules, routes) = write_fake_ip_return(&root, "ip-retclr");
        let fake = fake.to_str().unwrap();
        let mark = crate::entry::sni::proxy_mark("01234567");
        // Seed this generation's pieces plus an unrelated main entry.
        std::fs::write(
            &rules,
            "0: from all fwmark 0x1234567 lookup 19088743\n32766: from all lookup main\n",
        )
        .unwrap();
        std::fs::write(
            &routes,
            "default via 10.89.9.43 dev dxp4800br0\n10.0.0.0/8 dev eth0\n",
        )
        .unwrap();
        clear_sni_return_on(fake, mark).expect("clear must succeed");
        let rules_text = std::fs::read_to_string(&rules).unwrap();
        let routes_text = std::fs::read_to_string(&routes).unwrap();
        assert!(
            !rules_text.contains("fwmark 0x1234567"),
            "fwmark rule must be gone: {rules_text}"
        );
        assert!(
            rules_text.contains("lookup main"),
            "unrelated rules must survive: {rules_text}"
        );
        assert!(
            !routes_text.lines().any(|l| l.starts_with("default ")),
            "default route must be gone: {routes_text}"
        );
        assert!(
            routes_text.contains("10.0.0.0/8 dev eth0"),
            "unrelated routes must survive: {routes_text}"
        );
        // Already clear: clean no-op, never an error.
        clear_sni_return_on(fake, mark).expect("second clear is clean");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn return_path_parsers_match_real_ip_output() {
        // Real `ip rule show` / `ip route show table` shapes with a
        // per-generation mark (table id == mark, decimal in `ip` output).
        let mark = crate::entry::sni::proxy_mark("01234567");
        let rules = "0:\tfrom all lookup local\n32765:\tfrom all fwmark 0x1234567 lookup 19088743\n32766:\tfrom all lookup main\n";
        assert!(return_rule_present(rules, mark, mark));
        assert!(!return_rule_present(rules, mark, mark + 1));
        assert!(!return_rule_present(rules, mark + 1, mark));
        assert!(!return_rule_present(
            "32766:\tfrom all lookup main\n",
            mark,
            mark
        ));
        let routes = "default via 10.89.9.43 dev dxp4800br0\n";
        assert!(return_route_present(routes, "10.89.9.43", "dxp4800br0"));
        assert!(!return_route_present(routes, "10.89.9.99", "dxp4800br0"));
        assert!(!return_route_present(routes, "10.89.9.43", "eth0"));
        assert!(!return_route_present("", "10.89.9.43", "dxp4800br0"));
        // Decimal mark forms compare by value, never by string.
        assert!(return_rule_present(
            "0: from all fwmark 19088743 lookup 19088743\n",
            mark,
            mark
        ));
        // DNAT target parsing takes the first generation proxy IP.
        let nft = "    ip daddr 1.2.3.4 tcp dport 443 dnat to 10.89.9.43:443\n    ip daddr 5.6.7.8 tcp dport 443 dnat to 10.89.9.43:443\n";
        assert_eq!(sni_proxy_ip_from_nft(nft).as_deref(), Some("10.89.9.43"));
        assert!(sni_proxy_ip_from_nft("table ip t { }").is_none());
    }

    #[test]
    fn sni_marks_parse_from_rendered_and_live_text() {
        let old_mark = crate::entry::sni::proxy_mark("aaaaaaaa");
        let new_mark = crate::entry::sni::proxy_mark("bbbbbbbb");
        // Two transparent backends in one rendered file, one mark each.
        let file = format!(
            "table ip dxp4800_sni {{\n  chain mangle_in {{\n    type filter hook prerouting priority mangle; policy accept;\n    ip saddr 10.89.0.11 tcp dport 443 meta mark set {old_mark:#x} accept\n    ip saddr 10.89.0.12 tcp dport 443 meta mark set {old_mark:#x} accept\n  }}\n}}\n"
        );
        let pairs = sni_marks_in_text(&file);
        assert_eq!(
            pairs,
            vec![
                ("10.89.0.11".to_string(), old_mark),
                ("10.89.0.12".to_string(), old_mark),
            ],
            "every mark line parses to (backend, mark)"
        );
        // A proxy-only file carries no marks.
        assert!(sni_marks_in_text("table ip dxp4800_sni {\n  chain in {\n  }\n}\n").is_empty());
        // Decimal set values (never rendered, but tolerated) parse too.
        let live = format!(
            "table ip dxp4800_sni {{\n    ip saddr 10.89.0.21 tcp dport 443 meta mark set {new_mark} accept\n}}\n"
        );
        assert_eq!(
            sni_marks_in_text(&live),
            vec![("10.89.0.21".to_string(), new_mark)]
        );
        // The kernel zero-pads `nft list` marks (`0x01237b5b` for a
        // rendered `0x1237b5b`): live read-backs parse to the same value.
        let padded = format!(
            "\t\tip saddr 10.89.0.31 tcp sport 443 meta mark set 0x{:08x}\n",
            old_mark
        );
        assert_eq!(
            sni_marks_in_text(&padded),
            vec![("10.89.0.31".to_string(), old_mark)]
        );
        // Non-mark lines never parse.
        assert!(
            sni_marks_in_text("    ip daddr 1.2.3.4 tcp dport 443 dnat to 10.89.9.43:443\n")
                .is_empty()
        );
    }

    #[test]
    fn sni_merge_keeps_old_marks_while_new_takes_over_dnat() {
        let old_mark = crate::entry::sni::proxy_mark("aaaaaaaa");
        let new_mark = crate::entry::sni::proxy_mark("bbbbbbbb");
        // Old generation served 10.89.0.11; the new one serves .12.
        let live = format!(
            "table ip dxp4800_sni {{\n  chain mangle_in {{\n    type filter hook prerouting priority mangle; policy accept;\n    ip saddr 10.89.0.11 tcp dport 443 meta mark set {old_mark:#x} accept\n  }}\n}}\n"
        );
        let new = format!(
            "table ip dxp4800_sni {{\n  chain mangle_in {{\n    type filter hook prerouting priority mangle; policy accept;\n    ip saddr 10.89.0.12 tcp dport 443 meta mark set {new_mark:#x} accept\n  }}\n}}\n"
        );
        let merged = merge_sni_marks(&new, &live);
        assert!(
            merged.contains(&format!("meta mark set {new_mark:#x}")),
            "new steering survives: {merged}"
        );
        assert!(
            merged.contains(&format!("meta mark set {old_mark:#x}")),
            "draining old steering rides along: {merged}"
        );
        assert_eq!(
            merged.matches("meta mark set").count(),
            2,
            "no duplicates: {merged}"
        );
        // Re-rendering the same backend in the new file stays
        // single-sourced: the stale old line for it must not duplicate.
        let live_dup = format!(
            "table ip dxp4800_sni {{\n  chain mangle_in {{\n    type filter hook prerouting priority mangle; policy accept;\n    ip saddr 10.89.0.12 tcp dport 443 meta mark set {old_mark:#x} accept\n  }}\n}}\n"
        );
        let merged = merge_sni_marks(&new, &live_dup);
        assert_eq!(
            merged.matches("meta mark set").count(),
            1,
            "same-backend old line must not duplicate: {merged}"
        );
        assert!(
            merged.contains(&format!("meta mark set {new_mark:#x}")),
            "the new line wins: {merged}"
        );
        // Clean live (no old marks): the merge is the new text.
        assert_eq!(merge_sni_marks(&new, "table ip dxp4800_sni {\n}\n"), new);
        // Proxy-only new generation still drains old transparent marks:
        // the mangle chain is synthesized around the carried lines.
        let proxy_only = "table ip dxp4800_sni {\n  chain forward {\n  }\n}\n";
        let merged = merge_sni_marks(proxy_only, &live);
        assert!(
            merged.contains("chain mangle_in")
                && merged.contains(&format!("meta mark set {old_mark:#x}")),
            "proxy-only new file still carries old drain marks: {merged}"
        );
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
    fn missing_fib_table_reads_as_clean_never_loud() {
        // Fail-before (alpha.16.16): `ip route show/del table <mark>`
        // on a never-created table prints `Error: FIB table does not
        // exist.` and exits nonzero. The clear must read that as
        // already-clear, not fail loud and strand mixed generations.
        assert!(is_missing_table_err("Error: FIB table does not exist."));
        assert!(is_missing_table_err(
            "RTNETLINK answers: No such file or directory"
        ));
        assert!(!is_missing_table_err(
            "sni return path route delete failed: boom"
        ));
        // End-to-end through the testable core with a fake `ip` that
        // answers the missing-table error for route show/del.
        let root =
            std::env::temp_dir().join(format!("dxp4800-sni-missingtbl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let bin = root.join("ip-missing");
        let log = root.join("ip-missing.log");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nLOG=\"{log}\"\necho \"ip $*\" >> \"$LOG\"\n\
                if [ \"$1\" = \"rule\" ]; then echo \"32766: from all lookup main\"; exit 0; fi\n\
                if [ \"$1\" = \"route\" ]; then echo \"Error: FIB table does not exist.\" >&2; exit 2; fi\n\
                exit 0\n",
                log = log.display(),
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
        let mark = crate::entry::sni::proxy_mark("01234567");
        // Delete fails (no table) and show reports no table: clean.
        clear_sni_return_on(bin.to_str().unwrap(), mark)
            .expect("missing FIB table must read as already-clear");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proxy_unit_readback_fails_loud_on_half_staged_pod() {
        // Fail-before (alpha.16.16): only -haproxy/-divert .containers
        // staged, no .pod, so the pod unit has no definition. The
        // pre-start readback must name the unit loudly instead of
        // attempting a half-pod start. The pod unit carries podman's
        // `-pod` infix (alpha.16.17 field: `<stem>.service` never
        // exists even with the pod staged).
        let root = std::env::temp_dir().join(format!("dxp4800-sni-cat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let bin = root.join("systemctl");
        std::fs::write(
            &bin,
            "#!/bin/sh\nif [ \"$1\" = \"cat\" ]; then case \"$2\" in *dxp4800-sni-proxy-abcdef12-pod\\.service) echo \"Unit not found.\" >&2; exit 1;; *) exit 0;; esac; fi\nexit 0\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&bin).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&bin, p).unwrap();
        }
        let state = SniProxyState {
            instance: "abcdef12".to_string(),
            ip: "10.89.9.43".to_string(),
            has_transparent: true,
            apps: vec!["gw".to_string()],
        };
        let err = verify_proxy_units_loaded(bin.to_str().unwrap(), &state)
            .expect_err("half-staged pod must fail loud before start");
        assert!(
            err.contains("dxp4800-sni-proxy-abcdef12-pod.service")
                && err.contains("no loaded definition"),
            "must name the missing pod unit: {err}"
        );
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
