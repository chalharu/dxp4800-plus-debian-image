//! dxp4800-ldap-sync: RFC 4533 syncrepl subscription for one directory scope.
//!
//! Holds a persistent refreshAndPersist search, tracks present
//! completion and resume cookies in a [`sync::Subscriber`] state
//! machine, and pokes a notify FIFO on every live change. The shell
//! reconciler (which re-reads the whole ledger per wake-up) does the
//! rest. Disconnects reconnect with the stored cookie; only
//! configuration errors exit non-zero. Directory outages never exit:
//! they are logged loud and retried with a capped backoff.

use std::net::ToSocketAddrs as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dxp4800_ldap_sync::cookie::{self, fingerprint};
use dxp4800_ldap_sync::notify;
use dxp4800_ldap_sync::sync::{Action, EntryKind, Event, Subscriber, split_sync_info};
use ldap3::{
    LdapConn, LdapConnSettings, LdapError, ResultEntry, Scope,
    controls::{
        ControlParser, MakeCritical, RefreshMode, SyncDone, SyncRequest, SyncState, parse_syncinfo,
    },
};
use rustls_pki_types::{CertificateDer, pem::PemObject};

const PROG: &str = "dxp4800-ldap-sync";

// RFC 4533 response control OIDs (stable protocol constants).
const SYNC_STATE_OID: &str = "1.3.6.1.4.1.4203.1.9.1.2";
const SYNC_DONE_OID: &str = "1.3.6.1.4.1.4203.1.9.1.3";

fn log(level: &str, scope: &str, msg: String) {
    eprintln!("{PROG}: {level} scope={scope} {msg}");
}

#[derive(Debug)]
struct Config {
    scope_name: String,
    uri: String,
    bind_dn: String,
    bind_pass: String,
    base: String,
    scope: Scope,
    filter: String,
    ca_bundle: PathBuf,
    cookie_file: PathBuf,
    notify_fifo: PathBuf,
}

fn usage_error(msg: &str) -> ! {
    eprintln!("{PROG}: ERROR {msg}");
    eprintln!(
        "usage: {PROG} --scope-name NAME --uri ldaps://host[:port] --bind-dn DN \
         --base DN --filter FILTER [--scope one|sub|base] \
         --ca-bundle PATH --cookie-file PATH --notify-fifo PATH"
    );
    eprintln!("  bind password comes from $DXP4800_LDAP_READ_PASS (never argv)");
    std::process::exit(2);
}

fn take_value(args: &[String], i: &mut usize, flag: &str) -> String {
    *i += 1;
    if *i >= args.len() {
        usage_error(&format!("{flag} needs a value"));
    }
    args[*i].clone()
}

fn parse_args() -> Config {
    let args: Vec<String> = std::env::args().collect();
    let mut scope_name = None;
    let mut uri = None;
    let mut bind_dn = None;
    let mut base = None;
    let mut filter = None;
    let mut scope = Scope::OneLevel;
    let mut ca_bundle = None;
    let mut cookie_file = None;
    let mut notify_fifo = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--scope-name" => scope_name = Some(take_value(&args, &mut i, "--scope-name")),
            "--uri" => uri = Some(take_value(&args, &mut i, "--uri")),
            "--bind-dn" => bind_dn = Some(take_value(&args, &mut i, "--bind-dn")),
            "--base" => base = Some(take_value(&args, &mut i, "--base")),
            "--filter" => filter = Some(take_value(&args, &mut i, "--filter")),
            "--scope" => {
                let s = take_value(&args, &mut i, "--scope");
                scope = match s.as_str() {
                    "one" => Scope::OneLevel,
                    "sub" => Scope::Subtree,
                    "base" => Scope::Base,
                    _ => usage_error("--scope wants one|sub|base"),
                };
            }
            "--ca-bundle" => {
                ca_bundle = Some(PathBuf::from(take_value(&args, &mut i, "--ca-bundle")))
            }
            "--cookie-file" => {
                cookie_file = Some(PathBuf::from(take_value(&args, &mut i, "--cookie-file")))
            }
            "--notify-fifo" => {
                notify_fifo = Some(PathBuf::from(take_value(&args, &mut i, "--notify-fifo")))
            }
            "--help" | "-h" => {
                eprintln!("{PROG}: RFC 4533 syncrepl subscriber (one scope)");
                std::process::exit(0);
            }
            other => usage_error(&format!("unknown argument {other}")),
        }
        i += 1;
    }
    let bind_pass = std::env::var("DXP4800_LDAP_READ_PASS").unwrap_or_default();
    if bind_pass.is_empty() {
        usage_error("$DXP4800_LDAP_READ_PASS is empty or unset (bind password never goes on argv)");
    }
    Config {
        scope_name: scope_name.unwrap_or_else(|| usage_error("--scope-name is required")),
        uri: uri.unwrap_or_else(|| usage_error("--uri is required")),
        bind_dn: bind_dn.unwrap_or_else(|| usage_error("--bind-dn is required")),
        bind_pass,
        base: base.unwrap_or_else(|| usage_error("--base is required")),
        scope,
        filter: filter.unwrap_or_else(|| usage_error("--filter is required")),
        ca_bundle: ca_bundle.unwrap_or_else(|| usage_error("--ca-bundle is required")),
        cookie_file: cookie_file.unwrap_or_else(|| usage_error("--cookie-file is required")),
        notify_fifo: notify_fifo.unwrap_or_else(|| usage_error("--notify-fifo is required")),
    }
}

fn build_tls_config(ca_bundle: &Path) -> Result<Arc<rustls::ClientConfig>, String> {
    let data = std::fs::read(ca_bundle)
        .map_err(|e| format!("cannot read CA bundle {}: {e}", ca_bundle.display()))?;
    // Same iterator rustls-pemfile::certs wrapped (it is a thin wrapper
    // over this API): CERTIFICATE sections only, parse errors surfaced
    // per item below.
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&data).collect();
    if certs.is_empty() {
        return Err(format!(
            "CA bundle {} holds no certificates (TLS would verify nothing)",
            ca_bundle.display()
        ));
    }
    let mut valid = 0;
    let mut store = rustls::RootCertStore::empty();
    for cert in certs {
        match cert {
            Ok(c) => {
                store
                    .add(c)
                    .map_err(|e| format!("bad certificate in bundle: {e}"))?;
                valid += 1;
            }
            Err(e) => return Err(format!("cannot parse CA bundle: {e}")),
        }
    }
    if valid == 0 {
        return Err("CA bundle holds no valid certificates".to_string());
    }
    // Explicit ring provider (the same one ldap3 gets through the
    // tls-rustls-ring feature): pinning it here keeps the client and
    // the library from ever disagreeing on the provider. The
    // deprecation on ring::default_provider is about post-quantum
    // breadth, not soundness — LDAPS here does not need PQ key
    // exchange, and aws-lc would drag a C++ toolchain into the build.
    #[allow(deprecated)]
    let provider: std::sync::Arc<rustls::crypto::CryptoProvider> =
        rustls::crypto::ring::default_provider().into();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions unavailable: {e}"))?
        .with_root_certificates(store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Fatal (exit) vs transient (reconnect) classification, mirroring
/// NAS-84: permanent misconfiguration is loud and terminal; anything
/// the directory side can heal (outage, timeout, reset) reconnects.
fn classify_fatal(err: &LdapError) -> Option<String> {
    match err {
        LdapError::LdapResult { result, .. } if result.rc == 49 || result.rc == 48 => {
            Some(format!(
                "bind refused rc={} (invalid credentials or inappropriate auth: fix config, not retryable)",
                result.rc
            ))
        }
        _ => None,
    }
}

/// Describe the resume point for reconnect logs: it must reflect the
/// cookie actually held, never a stale earlier decision (every
/// resubscribe builds a fresh state machine from the held cookie, so
/// the wording and the request always agree).
fn resume_wording(stored: &Option<Vec<u8>>) -> &'static str {
    if stored.as_ref().is_some_and(|c| !c.is_empty()) {
        "with stored cookie"
    } else {
        "without cookie (initial full present)"
    }
}

// Capped backoff between reconnect attempts ONLY: the trigger is
// always a failure event, never a timer. The cap keeps a downed or
// flapping directory from spinning the supervisor; every wait is
// logged loud with its cause.
fn backoff_sleep(cfg: &Config, failures: u32, cause: &str) {
    let wait = (1u64 << failures.min(5)).min(30);
    log(
        "ERROR",
        &cfg.scope_name,
        format!("{cause}; retrying in {wait}s (failure #{failures})"),
    );
    std::thread::sleep(Duration::from_secs(wait));
}

/// Connect timeout: a blackholed directory must fail loud instead of
/// hanging the subscribe forever (the loop has no other timer).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Configuration errors become I/O errors with InvalidInput: they fail
/// the connect loud and retryable, never misclassified as fatal.
fn invalid_uri(msg: String) -> LdapError {
    LdapError::from(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
}

/// Parse an ldap(s) URI into host + port (explicit port wins, else the
/// scheme default). Only what the client is configured with; no DNS
/// tricks, no fallback hosts.
fn split_host_port(uri: &str) -> Result<(String, u16), LdapError> {
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or_else(|| invalid_uri(format!("no scheme in URI: {uri}")))?;
    let default_port = match scheme {
        "ldap" => 389,
        "ldaps" => 636,
        _ => return Err(LdapError::UnknownScheme(scheme.to_string())),
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = match authority.strip_prefix('[') {
        // Bracketed IPv6 literal, optional port.
        Some(inner) => match inner.split_once("]:") {
            Some((h, p)) => (format!("[{h}]"), p.parse().unwrap_or(default_port)),
            None => (authority.to_string(), default_port),
        },
        None => match authority.rsplit_once(':') {
            // A single trailing :port (hostname or IPv4 literal).
            Some((h, p)) if !p.contains(':') => (h.to_string(), p.parse().unwrap_or(default_port)),
            _ => (authority.to_string(), default_port),
        },
    };
    if host.is_empty() {
        return Err(invalid_uri(format!("no host in URI: {uri}")));
    }
    Ok((host, port))
}

fn connect_and_bind(cfg: &Config, tls: &Arc<rustls::ClientConfig>) -> Result<LdapConn, LdapError> {
    // Own socket (not ldap3's bare connect): kernel TCP keepalive
    // probes a half-open peer — a dead directory with no FIN/RST is
    // detected at the TCP layer, with no application timer and no
    // periodic wakeup. Idle 60s + 6 probes every 10s bounds silent
    // death at ~2 minutes; the capped reconnect backoff takes over
    // from there, loud.
    let (host, port) = split_host_port(&cfg.uri)?;
    let mut addrs = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(LdapError::from)?;
    let addr = addrs
        .next()
        .ok_or_else(|| invalid_uri(format!("cannot resolve: {host}")))?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(LdapError::from)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10))
        .with_retries(6);
    socket
        .set_tcp_keepalive(&keepalive)
        .map_err(LdapError::from)?;
    socket
        .connect_timeout(&addr.into(), CONNECT_TIMEOUT)
        .map_err(LdapError::from)?;
    let std_stream: std::net::TcpStream = socket.into();
    let settings = LdapConnSettings::default()
        .set_config(Arc::clone(tls))
        .set_std_stream(ldap3::StdStream::Tcp(std_stream));
    let mut conn = LdapConn::with_settings(settings, &cfg.uri)?;
    conn.simple_bind(&cfg.bind_dn, &cfg.bind_pass)?.success()?;
    Ok(conn)
}

fn entry_kind_of(entry: &ResultEntry) -> Option<(EntryKind, Vec<u8>, Option<Vec<u8>>)> {
    for c in &entry.1 {
        if c.1.ctype == SYNC_STATE_OID {
            let val = c.1.val.as_ref()?;
            let parsed = SyncState::parse(val);
            return Some((
                EntryKind::from(&parsed.state),
                parsed.entry_uuid,
                parsed.cookie,
            ));
        }
    }
    None
}

fn sync_done_of(entry: &ResultEntry) -> Option<SyncDone> {
    for c in &entry.1 {
        if c.1.ctype == SYNC_DONE_OID {
            let val = c.1.val.as_ref()?;
            return Some(SyncDone::parse(val));
        }
    }
    None
}

/// Run one refreshAndPersist subscription until the server ends it.
/// Returns whether the subscription proved liveness by waking the
/// reconciler at least once (a persist-phase change). The caller
/// resubscribes at once on `Ok(true)` and backs off otherwise.
fn run_subscription(
    cfg: &Config,
    conn: &mut LdapConn,
    sub: &mut Subscriber,
) -> Result<bool, LdapError> {
    let mut live = false;
    let request = SyncRequest {
        mode: RefreshMode::RefreshAndPersist,
        cookie: sub.cookie().map(<[u8]>::to_vec),
        reload_hint: false,
    };
    conn.with_controls(request.critical());
    if sub.resumed() {
        if let Some(c) = sub.cookie() {
            log(
                "INFO",
                &cfg.scope_name,
                format!("subscribing with stored cookie fp={}", fingerprint(c)),
            );
        }
    } else {
        log(
            "INFO",
            &cfg.scope_name,
            "subscribing without cookie (initial full present)".to_string(),
        );
    }
    let mut stream = conn.streaming_search(&cfg.base, cfg.scope, &cfg.filter, vec!["1.1"])?;
    loop {
        let next = stream.next()?;
        let entry = match next {
            Some(e) => e,
            None => {
                // Server closed the search without an error result:
                // resubscribe (the cookie on file is the resume point).
                log(
                    "WARN",
                    &cfg.scope_name,
                    "server closed the subscription (clean end); resubscribing".to_string(),
                );
                return Ok(live);
            }
        };
        // IntermediateResponse (id 25) carries SyncInfo; anything else
        // is a result entry possibly carrying Sync State/Done controls.
        let is_intermediate = entry.0.id == 25;
        if is_intermediate {
            let info = parse_syncinfo(entry);
            let outcome = split_sync_info(info);
            if let Some(c) = outcome.new_cookie {
                for a in sub.on_event(Event::NewCookie(c)) {
                    live |= execute_live(&a, cfg, sub);
                }
            }
            // A refreshDone ends the present even with no cookie (the
            // server may confirm completion without a resume point);
            // an id set wakes the reconciler (deletions sweep by
            // absence).
            if outcome.present_done {
                for a in sub.on_event(Event::PresentDone {
                    cookie: outcome.done_cookie,
                }) {
                    live |= execute_live(&a, cfg, sub);
                }
            }
            if outcome.notify {
                for a in sub.on_event(Event::SyncIdSet) {
                    live |= execute_live(&a, cfg, sub);
                }
            }
            continue;
        }
        if let Some(done) = sync_done_of(&entry) {
            for a in sub.on_event(Event::SyncDone {
                cookie: done.cookie,
                refresh_deletes: done.refresh_deletes,
            }) {
                live |= execute_live(&a, cfg, sub);
            }
            continue;
        }
        match entry_kind_of(&entry) {
            Some((kind, uuid, _entry_cookie)) => {
                for a in sub.on_event(Event::Entry {
                    kind,
                    uuid,
                    cookie: None,
                }) {
                    live |= execute_live(&a, cfg, sub);
                }
            }
            None => {
                log("WARN", &cfg.scope_name, "entry without Sync State control (unexpected under syncrepl); treating as a change".to_string());
                for a in sub.on_event(Event::EntryBare) {
                    live |= execute_live(&a, cfg, sub);
                }
            }
        }
    }
}

/// Run one state-machine action, reporting whether it woke the
/// reconciler. The caller ORs these flags to prove the subscription
/// is live: a subscription that ends without ever notifying earned
/// its reconnect backoff.
fn execute_live(action: &Action, cfg: &Config, sub: &mut Subscriber) -> bool {
    let live = matches!(action, Action::Notify);
    execute(action, cfg, sub);
    live
}

fn execute(action: &Action, cfg: &Config, sub: &mut Subscriber) {
    match action {
        Action::Notify => {
            if let Err(e) = notify::poke_fifo(&cfg.notify_fifo) {
                log(
                    "ERROR",
                    &cfg.scope_name,
                    format!(
                        "cannot poke notify fifo {}: {e} (change noticed but reconciler not woken)",
                        cfg.notify_fifo.display()
                    ),
                );
            }
        }
        Action::SaveCookie => {
            if let Some(c) = sub.cookie().map(<[u8]>::to_vec)
                && let Err(e) = cookie::save_cookie(&cfg.cookie_file, &c)
            {
                log(
                    "ERROR",
                    &cfg.scope_name,
                    format!(
                        "cannot persist cookie to {}: {e} (resume will replay)",
                        cfg.cookie_file.display()
                    ),
                );
            }
        }
        Action::PresentComplete { entries } => {
            log(
                "INFO",
                &cfg.scope_name,
                format!(
                    "present complete entries={entries} resumed={} cookie_fp={}",
                    sub.resumed(),
                    sub.cookie()
                        .map(fingerprint)
                        .unwrap_or_else(|| "-".to_string())
                ),
            );
        }
    }
}

fn main() {
    let cfg = parse_args();
    let tls = match build_tls_config(&cfg.ca_bundle) {
        Ok(t) => t,
        Err(e) => {
            log("ERROR", &cfg.scope_name, format!("TLS setup failed: {e}"));
            std::process::exit(2);
        }
    };
    if !cfg.notify_fifo.exists() {
        log(
            "ERROR",
            &cfg.scope_name,
            format!(
                "notify fifo {} missing (supervisor creates it before spawn)",
                cfg.notify_fifo.display()
            ),
        );
        std::process::exit(2);
    }
    // Ignore a stale stored cookie that cannot be read: resume degrades
    // to an initial full present, which the startup sync already
    // covered — but a mid-run cookie loss must be LOUD, not silent, so
    // only NotFound degrades quietly; other errors exit.
    let mut consecutive_failures: u32 = 0;
    // First connection attempt happens below in the loop; a stored
    // cookie is loaded once here (reloaded from disk after every save
    // is unnecessary — this process is the sole writer).
    let stored = match cookie::load_cookie(&cfg.cookie_file) {
        // An empty file is no resume point (the server would treat it
        // as no cookie); only a non-empty cookie resumes.
        Ok(c) => c.filter(|c| !c.is_empty()),
        Err(e) => {
            log(
                "ERROR",
                &cfg.scope_name,
                format!(
                    "cannot read cookie file {}: {e} (refusing to guess the resume point)",
                    cfg.cookie_file.display()
                ),
            );
            std::process::exit(2);
        }
    };
    // The resume point this process holds: loaded once, then kept
    // fresher than the file (this process is the sole writer — the
    // file is re-read only by a fresh process after a restart). Every
    // resubscribe builds a NEW state machine from it, so the phase
    // always restarts at present and the resumed flag always reflects
    // the cookie actually sent (never a stale earlier decision).
    let mut stored = stored;
    loop {
        match connect_and_bind(&cfg, &tls) {
            Ok(mut conn) => {
                let mut sub = Subscriber::new(stored.clone());
                match run_subscription(&cfg, &mut conn, &mut sub) {
                    Ok(true) => {
                        // Liveness proved (a persist change woke the
                        // reconciler): resubscribe at once, no backoff —
                        // delaying here would stall real change flow.
                        consecutive_failures = 0;
                        stored = sub.cookie().map(<[u8]>::to_vec);
                        log(
                            "WARN",
                            &cfg.scope_name,
                            format!(
                                "subscription ended after delivering changes; resubscribing {}",
                                resume_wording(&stored)
                            ),
                        );
                    }
                    Ok(false) => {
                        // Ended without delivering anything: a flapping
                        // directory must not spin the supervisor.
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        stored = sub.cookie().map(<[u8]>::to_vec);
                        backoff_sleep(
                            &cfg,
                            consecutive_failures,
                            "subscription ended with no changes delivered",
                        );
                    }
                    Err(e) => {
                        if let Some(fatal) = classify_fatal(&e) {
                            log("ERROR", &cfg.scope_name, fatal);
                            std::process::exit(3);
                        }
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        stored = sub.cookie().map(<[u8]>::to_vec);
                        backoff_sleep(
                            &cfg,
                            consecutive_failures,
                            &format!(
                                "subscription lost ({e}); reconnecting {}",
                                resume_wording(&stored)
                            ),
                        );
                    }
                }
                let _ = conn.unbind();
            }
            Err(e) => {
                if let Some(fatal) = classify_fatal(&e) {
                    log("ERROR", &cfg.scope_name, fatal);
                    std::process::exit(3);
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                backoff_sleep(
                    &cfg,
                    consecutive_failures,
                    &format!("connect/bind failed ({e})"),
                );
                continue;
            }
        }
    }
}
