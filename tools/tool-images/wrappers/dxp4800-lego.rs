//! dxp4800-lego -- ACME client entrypoint (static Rust rewrite).
//!
//! Principle (alpha.15.1): server certificates are Let's Encrypt;
//! client certificates stay on the internal CA. This app issues one
//! key+certificate per service (ldap, versitygw) with Cloudflare DNS-01,
//! ARI-driven renewal and ECDSA P-384 keys. Each service fails
//! independently: one service's issuance/renewal failure never removes or
//! blocks another service's bundle (per-service loud failure, proven by
//! the Pebble E2E isolation cell).
//!
//! This is a line-for-line port of the retired dxp4800-lego.sh: same
//! environment contract, same log lines (the Pebble E2E greps them), same
//! loud-failure semantics — but no shell, no openssl(1): X.509 read-backs
//! live in cert.rs (pure DER), and every external call is `lego` itself.
//! Anything this binary cannot do without a shell (minting throwaway
//! P-384 keys in --smoke) moved to build-time proofs: the builder stage
//! runs the unit tests below, and run-static-checks.sh pins the
//! --key-type ec384 default plus the ARI-disable-flag absence.

#[path = "cert.rs"]
mod cert;

use std::env;
use std::fs;
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

/// Upstream lego pin this wrapper drives (mirrors the Containerfile
/// fetch and the app.yaml version; --smoke reads it back from the
/// binary, so a skew fails loud at build time).
const LEGO_VERSION_PIN: &str = "5.10.3";
/// Container uid/gid contract (mirrors the image USER and the bundle
/// group-share with the LDAP reader uid 1734).
const LEGO_UID: u32 = 1736;
const SHARE_GID: u32 = 1734;

macro_rules! log {
    ($($t:tt)*) => {{ eprintln!("dxp4800-lego: {}", format!($($t)*)); }};
}
macro_rules! die {
    ($($t:tt)*) => {{ eprintln!("dxp4800-lego: ERROR: {}", format!($($t)*)); std::process::exit(1); }};
}

#[derive(Clone)]
struct Config {
    primary_fqdn: String,
    short_host: String,
    dns_zone: String,
    services: String,
    acme_email: String,
    acme_server: String,
    state_dir: String,
    out_dir: String,
    secrets_file: String,
}

fn env_or(name: &str, default: &str) -> String {
    match env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

fn load_config() -> Config {
    Config {
        primary_fqdn: env::var("primary_fqdn").unwrap_or_default(),
        short_host: env::var("short_host").unwrap_or_default(),
        dns_zone: env::var("dns_zone").unwrap_or_default(),
        services: env_or("services", "ldap"),
        acme_email: env::var("acme_email").unwrap_or_default(),
        acme_server: env_or(
            "acme_server",
            "https://acme-v02.api.letsencrypt.org/directory",
        ),
        state_dir: env_or("DXP4800_LEGO_STATE_DIR", "/var/lib/lego"),
        out_dir: env_or("DXP4800_LEGO_OUT_DIR", "/lego-out"),
        secrets_file: env_or("DXP4800_LEGO_SECRETS_FILE", "/run/secrets/lego.env"),
    }
}

fn require_site(cfg: &Config) {
    if cfg.primary_fqdn.is_empty() {
        die!("primary_fqdn is required");
    }
    if cfg.short_host.is_empty() {
        die!("short_host is required");
    }
    if cfg.dns_zone.is_empty() {
        die!("dns_zone is required");
    }
    if !cfg.primary_fqdn.contains('.') {
        die!("primary_fqdn must be an FQDN");
    }
    if !cfg.primary_fqdn.ends_with(&format!(".{}", cfg.dns_zone)) {
        die!(
            "primary_fqdn {} must sit inside dns_zone {}",
            cfg.primary_fqdn,
            cfg.dns_zone
        );
    }
    if cfg.services.split_whitespace().next().is_none() {
        die!("services must list at least ldap");
    }
    if cfg.acme_server.is_empty() {
        die!("acme_server is required");
    }
}

fn dns_provider() -> String {
    // CI-only override (Pebble E2E); production is always cloudflare.
    // Not a declared param, hence unreachable from site.yaml.
    let p = env_or("DXP4800_LEGO_DNS", "cloudflare");
    if p != "cloudflare" && p != "exec" {
        die!("DXP4800_LEGO_DNS must be cloudflare or exec (got {p})");
    }
    p
}

fn load_secrets(cfg: &Config) -> (String, String) {
    let raw = fs::read(&cfg.secrets_file).unwrap_or_else(|_| {
        die!("secrets file {} is missing", cfg.secrets_file);
    });
    if raw.is_empty() {
        die!("secrets file {} is empty", cfg.secrets_file);
    }
    let text = String::from_utf8(raw).unwrap_or_else(|_| {
        die!("secrets file {} is not UTF-8", cfg.secrets_file);
    });
    let mut token = String::new();
    let mut email = String::new();
    for line in text.split('\n') {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let (key, mut value) = (line[..eq].to_string(), line[eq + 1..].to_string());
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        match key.as_str() {
            "CLOUDFLARE_DNS_API_TOKEN" => token = value,
            "LEGO_EMAIL" => email = value,
            _ => {}
        }
    }
    if dns_provider() == "cloudflare" {
        if token.is_empty() {
            die!("CLOUDFLARE_DNS_API_TOKEN is missing (least-privilege CNAME token preferred)");
        }
        if token.contains('\n') {
            die!("token must be a single line");
        }
    }
    if email.is_empty() {
        if cfg.acme_email.is_empty() {
            die!("LEGO_EMAIL missing and acme_email empty");
        }
        email = cfg.acme_email.clone();
    }
    (token, email)
}

/// service_sans <service> -> the SAN set, one per line: the triple
/// <primary_fqdn>, <service>.<short_host>.<parent>,
/// <service>.<parent>, plus s3.<parent> for versitygw (the bundle
/// directory is `versitygw` but it terminates the public S3 endpoint
/// s3.<dns_zone>; ldap keeps its exact triple).
fn service_sans(cfg: &Config, svc: &str) -> Vec<String> {
    let mut sans = vec![
        cfg.primary_fqdn.clone(),
        format!("{svc}.{}.{parent}", cfg.short_host, parent = cfg.dns_zone),
        format!("{svc}.{}", cfg.dns_zone),
    ];
    if svc == "versitygw" {
        sans.push(format!("s3.{}", cfg.dns_zone));
    }
    sans
}

/// Per-service lego home: accounts + certificates namespaced by service
/// (alpha.16.10 field review, item 3). The pre-fix layout shared one
/// `--path` for every service; lego keys stored certificates by the
/// first `-d` domain (the primary_fqdn, identical for all services), so
/// every bundle copied the same cert object and key — the field showed
/// one 6-SAN cert in both the ldap and versitygw bundles with a shared
/// key, against the declared per-service policy. Separate homes separate
/// keys and SAN sets by construction; lego never merges across them.
fn svc_home(cfg: &Config, svc: &str) -> String {
    format!("{}/{}", cfg.state_dir, svc)
}

fn account_dir_for_current(home: &str, server: &str, email: &str) -> String {
    // Same layout lego v5 uses: accounts/<sanitized server host>/<account id>.
    let after_scheme = server.split("://").nth(1).unwrap_or(server);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host: String = host
        .chars()
        .map(|c| {
            if c == ':' || c == '/' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!("{home}/accounts/{host}/{email}")
}

fn account_server_prefix(home: &str, server: &str) -> String {
    let after_scheme = server.split("://").nth(1).unwrap_or(server);
    let host = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host: String = host
        .chars()
        .map(|c| {
            if c == ':' || c == '/' || c == '\\' {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!("{home}/accounts/{host}/")
}

/// scan_field <json> <field>: find `"field" : "` or `"field" : {`
/// (whitespace-tolerant, like the old grep -E read-back).
fn scan_field(json: &str, field: &str, open: char) -> bool {
    let mut search = json;
    let needle = format!("\"{field}\"");
    while let Some(i) = search.find(&needle) {
        let mut rest = &search[i + needle.len()..];
        while rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('\n') {
            rest = &rest[1..];
        }
        if !rest.starts_with(':') {
            search = &search[i + needle.len()..];
            continue;
        }
        rest = &rest[1..];
        while rest.starts_with(' ') || rest.starts_with('\t') || rest.starts_with('\n') {
            rest = &rest[1..];
        }
        if rest.starts_with(open) {
            return true;
        }
        search = &search[i + needle.len()..];
    }
    false
}

fn account_locally_registered(acct_dir: &str) -> bool {
    let json_path = format!("{acct_dir}/account.json");
    let Ok(raw) = fs::read(&json_path) else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    scan_field(&text, "registration", '{') && scan_field(&text, "accountURL", '"')
}

fn read_marker(marker: &str) -> (String, String) {
    let mut server = String::new();
    let mut email = String::new();
    if let Ok(text) = fs::read_to_string(marker) {
        let (mut got_server, mut got_email) = (false, false);
        for line in text.split('\n') {
            if let Some(eq) = line.find('=') {
                // First wins (the shell read-back takes the first match).
                match &line[..eq] {
                    "server" if !got_server => {
                        server = line[eq + 1..].to_string();
                        got_server = true;
                    }
                    "email" if !got_email => {
                        email = line[eq + 1..].to_string();
                        got_email = true;
                    }
                    _ => {}
                }
            }
        }
    }
    (server, email)
}

fn utc_now_stamp() -> String {
    // Seconds -> civil date (Howard Hinnant's algorithm, proleptic
    // Gregorian), formatted as RFC3339 UTC for the marker's
    // registered_at line.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let time = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        m,
        d,
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

fn write_account_marker(home: &str, server: &str, email: &str) {
    let marker = format!("{home}/.account-registered");
    let tmp = format!("{marker}.tmp.{}", std::process::id());
    let body = format!(
        "server={server}\nemail={email}\nregistered_at={}\n",
        utc_now_stamp()
    );
    if fs::write(&tmp, body.as_bytes()).is_err() {
        die!("cannot write account marker {tmp}");
    }
    if fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).is_err() {
        let _ = fs::remove_file(&tmp);
        die!("cannot chmod 600 the account marker");
    }
    if fs::rename(&tmp, &marker).is_err() {
        let _ = fs::remove_file(&tmp);
        die!("cannot publish the account marker");
    }
}

/// Run `lego accounts register` and return (success, merged output).
/// lego v5: `accounts register` carries --accept-tos (the `run`
/// subcommand takes no such flag — passing it there dies loud with
/// "flag provided but not defined", so the register call below is the
/// only place --accept-tos may appear).
fn run_account_register(home: &str, server: &str, email: &str) -> (bool, String) {
    // lego v5: accounts register --accept-tos (register carries it, run does not).
    let out = Command::new("lego")
        .args([
            "accounts",
            "register",
            "--accept-tos",
            "--path",
            home,
            "--server",
            server,
            "--email",
            email,
            "--key-type",
            "ec384",
        ])
        .output();
    match out {
        Ok(o) => {
            let mut merged = Vec::new();
            merged.extend_from_slice(&o.stdout);
            merged.extend_from_slice(&o.stderr);
            let text = String::from_utf8_lossy(&merged).into_owned();
            if !text.is_empty() {
                eprint!("{text}");
                if !text.ends_with('\n') {
                    eprintln!();
                }
            }
            (o.status.success(), text)
        }
        Err(e) => (false, format!("cannot execute lego: {e}")),
    }
}

fn ensure_account_registered(home: &str, server: &str, email: &str) -> Result<(), String> {
    let acct_dir = account_dir_for_current(home, server, email);
    let marker = format!("{home}/.account-registered");
    let (m_server, m_email) = read_marker(&marker);
    let marker_ok = !m_server.is_empty() && m_server == server && m_email == email;

    if marker_ok && account_locally_registered(&acct_dir) {
        log!("ACME account marker matches {server} / {email}; skipping registration");
        return Ok(());
    }
    if Path::new(&marker).exists() {
        log!("ACME account marker mismatched for {server} / {email}; re-evaluating registration");
    } else {
        log!("ACME account marker absent; registering/checking {email} at {server}");
    }

    // A: fresh state registers. B mismatch: lego no-ops for an already
    // registered local account. D: key + account.json already exist and
    // are registered server-side (crash before local save/marker), so
    // lego resolves the existing key and saves its account URL.
    let (ok, err) = run_account_register(home, server, email);
    if ok {
        write_account_marker(home, server, email);
        return Ok(());
    }

    if !err.contains("accountDoesNotExist") {
        // E: network/TOS/rate-limit/etc. Keep every state file and fail
        // loud; a later retry must not fall into the C removal path.
        return Err(format!(
            "account registration failed for {email} at {server}; state preserved (error was not accountDoesNotExist)"
        ));
    }

    // C: the key/account.json was created locally but never registered
    // on this server. Remove ONLY this server/email account directory
    // (other servers/emails, certificates and the rest of state stay)
    // and re-register exactly once. Validate the prefix structurally so
    // a malformed server/email can never widen rm -rf beyond its
    // account dir.
    let want_prefix = account_server_prefix(home, server);
    if !acct_dir.starts_with(&want_prefix) {
        return Err(format!(
            "refusing to remove account directory outside prefix {want_prefix}: {acct_dir}"
        ));
    }
    if acct_dir == want_prefix
        || acct_dir.starts_with(&format!("{want_prefix}."))
        || acct_dir.contains("..")
    {
        return Err(format!(
            "refusing unsafe account directory path: {acct_dir}"
        ));
    }
    log!("accountDoesNotExist for {email} at {server}; removing only unregistered account directory {acct_dir} (other accounts/certs preserved)");
    if fs::remove_dir_all(&acct_dir).is_err() {
        return Err(format!(
            "cannot remove unregistered account directory {acct_dir}"
        ));
    }
    let (retry_ok, _) = run_account_register(home, server, email);
    if !retry_ok {
        return Err(format!(
            "account registration retry failed after removing unregistered account directory {acct_dir}"
        ));
    }
    write_account_marker(home, server, email);
    Ok(())
}

fn install_mode(src: &Path, dst: &Path, mode: u32, what: &str) -> Result<(), String> {
    fs::copy(src, dst).map_err(|e| format!("cannot stage {what}: {e}"))?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("cannot chmod {what}: {e}"))?;
    Ok(())
}

/// Remove every stored per-domain artifact for one SAN set (alpha.16.11
/// field fix, nas102): lego v5 keeps the domain's state as a SET of
/// files under `{home}/certificates/` (`{leaf}.crt`, `{leaf}.key`,
/// `{leaf}.issuer.crt`, plus the `{leaf}.json` resource record the
/// renewal path reads). Deleting only the PEM trio leaves the `.json`
/// behind, and the next `lego run` then fails against the orphaned
/// record (`.../certificates/{leaf}.crt: no such file`) instead of
/// issuing fresh — the exact 16.11 backoff-retry loop. Prefix-matching
/// clears the whole set (present and future suffixes alike) while other
/// domains' files and the account state stay untouched. Missing files
/// are not an error (idempotent: a second reset after a failed issuance
/// is a no-op, never a storm of deletions).
fn reset_stored_certs(home: &str, leaf_name: &str) -> Result<(), String> {
    let dir = Path::new(home).join("certificates");
    let entries = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "cannot list stored certs in {}: {e}",
                dir.display()
            ));
        }
    };
    let prefix = format!("{leaf_name}.");
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("cannot list stored certs in {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) {
            continue;
        }
        // Structural guard: the file really lives directly under the
        // certificates dir (no `..`, no subdir escape via a crafted leaf).
        if name.contains('/') || name.contains('\\') {
            return Err(format!("refusing unsafe stored cert name: {name}"));
        }
        let p = dir.join(&name);
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "cannot reset stale stored cert {}: {e}",
                    p.display()
                ));
            }
        }
    }
    Ok(())
}

/// Reuse threshold (rate-limit care, alpha.16.10 field review item 3):
/// a bundle is reused without any ACME traffic only while more than a
/// third of its lifetime remains. Expiring-soon bundles fall through to
/// the normal `lego run`, whose own ARI/clock due-gate decides renewal —
/// so repeated acceptance failures on the same SAN set never reissue.
fn lifetime_ok(not_before: i64, not_after: i64, now: i64) -> bool {
    if not_after <= not_before || now < not_before {
        return false;
    }
    (not_after - now) * 3 > (not_after - not_before)
}

fn sorted_sans(mut sans: Vec<String>) -> Vec<String> {
    sans.sort();
    sans
}

/// What the on-disk bundle says, without touching ACME.
#[derive(Debug, PartialEq)]
enum BundleState {
    /// Present and reusable (exact SANs, key matches leaf, chain parses,
    /// P-384, unexpired with more than a third of lifetime left).
    Reusable,
    /// Present but the SAN set no longer matches the declaration (the
    /// field shape: one shared 6-SAN cert over two bundles). The stored
    /// certs for this service are reset (account kept) and reissued.
    StaleSans { got: Vec<String> },
    /// Present but unusable (unparseable/key mismatch/chain/expiry, or
    /// expiring soon): reissue through the normal lego due-gate.
    Unusable { reason: String },
    /// Nothing usable on disk: fresh issuance.
    Missing,
}

fn inspect_bundle(svc_dir: &str, sans: &[String]) -> BundleState {
    let read = |name: &str| match fs::read(Path::new(svc_dir).join(name)) {
        Ok(b) if !b.is_empty() => Some(b),
        _ => None,
    };
    let (Some(cert_pem), Some(key_pem), Some(chain_pem)) =
        (read("cert.pem"), read("key.pem"), read("chain.pem"))
    else {
        return BundleState::Missing;
    };
    let info = match cert::parse_pem_cert(&cert_pem) {
        Ok(i) => i,
        Err(e) => {
            return BundleState::Unusable {
                reason: format!("leaf unreadable: {e}"),
            };
        }
    };
    if sorted_sans(info.sans.clone()) != sorted_sans(sans.to_vec()) {
        return BundleState::StaleSans { got: info.sans };
    }
    match cert::parse_ec_key(&key_pem) {
        Ok((Some(point), true)) if point == info.spki_point => {}
        Ok((_, is_p384)) if !is_p384 => {
            return BundleState::Unusable {
                reason: "key is not P-384".to_string(),
            };
        }
        Ok(_) => {
            return BundleState::Unusable {
                reason: "key does not match the leaf".to_string(),
            };
        }
        Err(e) => {
            return BundleState::Unusable {
                reason: format!("key unreadable: {e}"),
            };
        }
    }
    let chain = match cert::parse_pem_cert_any(&chain_pem) {
        Ok(c) => c,
        Err(_) => {
            return BundleState::Unusable {
                reason: "chain unreadable".to_string(),
            };
        }
    };
    let now = match cert::now_unix() {
        Ok(n) => n,
        Err(e) => {
            return BundleState::Unusable {
                reason: format!("cannot read the clock: {e}"),
            };
        }
    };
    if info.not_after <= now {
        return BundleState::Unusable {
            reason: "leaf expired".to_string(),
        };
    }
    if chain.not_after <= now {
        return BundleState::Unusable {
            reason: "chain expired".to_string(),
        };
    }
    if !lifetime_ok(info.not_before, info.not_after, now) {
        return BundleState::Unusable {
            reason: "leaf renewal due soon".to_string(),
        };
    }
    BundleState::Reusable
}

/// Verify a staged (not yet published) bundle before it can replace the
/// live one: the declaration's EXACT SAN set (issuer-side strictness —
/// the field's merged set must never distribute again), P-384, key
/// matching the leaf, parseable chain, unexpired. Any failure keeps the
/// old bundle live and fails loud.
fn verify_staged(staging: &str, svc: &str, sans: &[String]) -> Result<cert::CertInfo, String> {
    let cert_pem = fs::read(Path::new(staging).join("cert.pem"))
        .map_err(|e| format!("cannot read staged cert.pem: {e}"))?;
    let info = cert::parse_pem_cert(&cert_pem)
        .map_err(|e| format!("{svc}: staged leaf unreadable: {e}"))?;
    if sorted_sans(info.sans.clone()) != sorted_sans(sans.to_vec()) {
        return Err(format!(
            "{svc}: staged leaf SAN set differs (got [{}], want [{}]); refusing to distribute",
            info.sans.join(","),
            sans.join(",")
        ));
    }
    let key_pem = fs::read(Path::new(staging).join("key.pem"))
        .map_err(|e| format!("cannot read staged key.pem: {e}"))?;
    let (point, is_p384) =
        cert::parse_ec_key(&key_pem).map_err(|e| format!("{svc}: staged key unreadable: {e}"))?;
    if point.is_none() {
        return Err(format!(
            "{svc}: staged key carries no public point (SEC1 EC PRIVATE KEY required)"
        ));
    }
    if !is_p384 {
        return Err(format!("{svc}: staged key is not P-384"));
    }
    if point.as_deref() != Some(info.spki_point.as_slice()) {
        return Err(format!("{svc}: staged key does not match the leaf"));
    }
    let chain_pem = fs::read(Path::new(staging).join("chain.pem"))
        .map_err(|e| format!("cannot read staged chain.pem: {e}"))?;
    // The chain is a CA/intermediate certificate: it legitimately
    // carries no SANs, so it parses without the leaf SAN requirement
    // (the E2E caught the old check rejecting Pebble's chain). The
    // chain-of-trust proof itself happens at the consumer via TLS
    // verification; here the chain must be structurally valid and
    // unexpired.
    let chain = cert::parse_pem_cert_any(&chain_pem)
        .map_err(|e| format!("{svc}: staged chain unreadable: {e}"))?;
    let now = cert::now_unix().map_err(|e| format!("{svc}: cannot read the clock: {e}"))?;
    if info.not_after <= now {
        return Err(format!("{svc}: staged cert expired"));
    }
    if chain.not_after <= now {
        return Err(format!("{svc}: staged chain expired"));
    }
    Ok(info)
}

/// Atomically publish a verified staging directory: byte-identical
/// bundles are a no-op (no consumer-visible churn); otherwise the live
/// bundle rotates to `<svc>.prev` (one previous generation, the restore
/// target) and staging becomes live. Publish failures leave the old
/// bundle live and fail loud.
fn publish_bundle(out_dir: &str, svc: &str, staging: &str) -> Result<(), String> {
    let svc_dir = format!("{out_dir}/{svc}");
    let live = |name: &str| fs::read(Path::new(&svc_dir).join(name)).ok();
    let staged = |name: &str| fs::read(Path::new(staging).join(name)).ok();
    if ["cert.pem", "key.pem", "chain.pem"]
        .iter()
        .all(|f| live(f) == staged(f))
        && Path::new(&svc_dir).is_dir()
    {
        let _ = fs::remove_dir_all(staging);
        log!("{svc}: bundle unchanged (byte-identical); keeping the live bundle");
        return Ok(());
    }
    let prev = format!("{svc_dir}.prev");
    // ensure_service pre-creates the (empty) live dir before issuance,
    // so "directory exists" is not proof of a previous generation: only
    // rotate when a live bundle (at least its leaf) is actually there.
    // A fresh publish onto an empty dir must leave no .prev behind.
    if Path::new(&svc_dir).join("cert.pem").is_file() {
        let _ = fs::remove_dir_all(&prev);
        fs::rename(&svc_dir, &prev)
            .map_err(|e| format!("cannot rotate the live bundle to {prev}: {e}"))?;
    } else {
        let _ = fs::remove_dir_all(&svc_dir);
    }
    fs::rename(staging, &svc_dir)
        .map_err(|e| format!("cannot publish the staged bundle for {svc}: {e}"))?;
    log!(
        "{svc}: bundle published; previous generation kept at {prev} \
         (restore with: mv {svc_dir} {svc_dir}.replaced && mv {prev} {svc_dir})"
    );
    Ok(())
}

fn ensure_bundle_perms(svc_dir: &str, svc: &str) -> Result<(), String> {
    // Consumer contract: bundles are 0640 1736:1734. The LDAP reader is
    // uid 1734 with no shared group, so group-share explicitly; legal
    // for non-root (the image joins the issuer to supplementary 1734).
    for f in ["cert.pem", "key.pem", "chain.pem"] {
        let p = Path::new(svc_dir).join(f);
        chown(&p, None, Some(SHARE_GID))
            .map_err(|e| format!("cannot group-share the bundle with uid 1734 for {svc}: {e}"))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640))
            .map_err(|e| format!("cannot chmod 640 {f}: {e}"))?;
    }
    Ok(())
}

// ensure_service <svc>: issue when missing; renew when due. Provider
// dispatch (review-3): cloudflare in production; exec only via the
// CI-only DXP4800_LEGO_DNS override. DXP4800_* overrides are never
// rendered by generate (declared params only become Environment=
// lines), hence unreachable from site.yaml — the converge negative
// cells prove unknown test knobs fail closed. The same holds for
// DXP4800_LEGO_ACME_SERVER (test ACME endpoint),
// DXP4800_LEGO_CA_CERT (test trust bundle, exported as
// LEGO_CA_CERTIFICATES), DXP4800_LEGO_RESOLVERS (test resolvers for
// --dns.resolvers), DXP4800_LEGO_DNS_SKIP_PROPAGATION=1 (mock DNS has
// no NS/SOA apex; both client pre-checks off in CI) and
// DXP4800_LEGO_FORCE_RENEW (CI-only renewal trigger). Production
// knows one server (LE), one provider (cloudflare), the system trust
// pool, system DNS, RNS pre-check disabled, ANS pre-check enabled
// with a 300s Cloudflare propagation window, and CA validation.
#[allow(clippy::too_many_lines)]
fn ensure_service(cfg: &Config, svc: &str, email: &str) -> Result<(), String> {
    let sans = service_sans(cfg, svc);
    // Per-service lego home (item 3 root fix): accounts and stored
    // certificates live under {state_dir}/{svc}, so one service's
    // issuance can never touch another's key or SAN set.
    let home = svc_home(cfg, svc);
    let svc_dir = format!("{}/{}", cfg.out_dir, svc);
    fs::create_dir_all(&home).map_err(|e| format!("cannot create {home}: {e}"))?;
    fs::create_dir_all(&svc_dir).map_err(|e| format!("cannot create {svc_dir}: {e}"))?;
    let provider = dns_provider();
    let acme_server_url = env_or("DXP4800_LEGO_ACME_SERVER", &cfg.acme_server);
    let mut lego_extra: Vec<String> = Vec::new();
    if let Ok(ca) = env::var("DXP4800_LEGO_CA_CERT") {
        if !ca.is_empty() {
            if fs::metadata(&ca).map(|m| m.len()).unwrap_or(0) == 0 {
                return Err(format!(
                    "DXP4800_LEGO_CA_CERT points at a missing bundle ({ca})"
                ));
            }
            env::set_var("LEGO_CA_CERTIFICATES", &ca);
        }
    }
    if let Ok(resolvers) = env::var("DXP4800_LEGO_RESOLVERS") {
        // Space-separated "host:port" list (lego takes repeats).
        for r in resolvers.split_whitespace() {
            lego_extra.push("--dns.resolvers".to_string());
            lego_extra.push(r.to_string());
        }
    }
    if provider == "cloudflare" {
        // Cloudflare provider default is 120s; widen the ANS propagation
        // window to 300s (observed 120s timeout while other names
        // validated seconds later). exec provider (CI) is unaffected.
        if env::var_os("CLOUDFLARE_PROPAGATION_TIMEOUT").is_none() {
            env::set_var("CLOUDFLARE_PROPAGATION_TIMEOUT", "300");
        }
    } else {
        env::remove_var("CLOUDFLARE_PROPAGATION_TIMEOUT");
    }
    if env_or("DXP4800_LEGO_DNS_SKIP_PROPAGATION", "0") == "1" {
        // CI-only (mock DNS has no NS/SOA apex, so lego's own
        // propagation pre-checks could never pass). The real gate is
        // CA-side validation, proven via challtestsrv
        // dns-request-history.
        lego_extra.push("--dns.propagation.disable-ans".to_string());
        lego_extra.push("--dns.propagation.disable-rns".to_string());
    } else {
        // Production: disable ONLY the recursive-NS pre-check. System
        // and site DNS can split-horizon, cache the pre-insert CNAME
        // NXDOMAIN, or lag the CA's view; ANS stays enabled as the
        // meaningful pre-check and CA validation remains the final gate.
        lego_extra.push("--dns.propagation.disable-rns".to_string());
    }
    if provider == "exec" {
        let exec_path = env::var("EXEC_PATH").unwrap_or_default();
        let is_exec = fs::metadata(&exec_path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
        if exec_path.is_empty() || !is_exec {
            return Err(
                "exec provider needs an executable EXEC_PATH (CI mounts the challtestsrv script)"
                    .to_string(),
            );
        }
    }
    let mut force_args: Vec<String> = Vec::new();
    if env_or("DXP4800_LEGO_FORCE_RENEW", "0") == "1" {
        // CI-only renewal-equivalence trigger (Pebble E2E second
        // issuance). Never set in production: without it lego renews
        // only when ARI + its dynamic clock (~1/3 of lifetime left,
        // i.e. ~2/3 elapsed for 90d/45d profiles) say due.
        force_args.push("--renew-force".to_string());
        force_args.push("--no-random-sleep".to_string());
    }
    // Account registration is explicit in v5: `run` carries no
    // --accept-tos (that flag lives on `accounts register` only).
    // ensure_account_registered implements states A-E: marker
    // match/mismatch, idempotent local re-check, accountDoesNotExist
    // recovery (only the current server/email directory), and
    // state-preserving loud failure for every other error. The account
    // lives in the per-service home, so one service's recovery can
    // never touch another's.
    ensure_account_registered(&home, &acme_server_url, email)?;
    // Reuse gate (rate-limit care): a fresh, matching bundle needs no
    // ACME traffic at all — skip the run, keep the log phrase the
    // read-back below emits. Forced renewal (CI-only) bypasses the gate.
    let forced = env_or("DXP4800_LEGO_FORCE_RENEW", "0") == "1";
    if !forced {
        match inspect_bundle(&svc_dir, &sans) {
            BundleState::Reusable => {
                ensure_bundle_perms(&svc_dir, svc)?;
                log!("{svc}: presented leaf OK (reused bundle, no ACME traffic)");
                return Ok(());
            }
            BundleState::StaleSans { got } => {
                // Declaration changed (or the field's shared cert sits
                // here): reset THIS service's stored certs so the run
                // below issues the declared set fresh. The account stays
                // (no re-registration storm); other services are
                // untouched. A new SAN set is never a duplicate-cert
                // of the old one.
                log!(
                    "{svc}: bundle SAN set [{}] differs from declared [{}]; resetting stored certs (account kept)",
                    got.join(","),
                    sans.join(",")
                );
                let leaf_name = &sans[0];
                reset_stored_certs(&home, leaf_name).map_err(|e| format!("{e} for {svc}"))?;
            }
            BundleState::Unusable { reason } => {
                log!("{svc}: existing bundle unusable ({reason}); running issuance");
            }
            BundleState::Missing => {
                log!("{svc}: no bundle yet; running issuance");
            }
        }
    }
    // v5 takes subcommand-first: everything except the global log/config
    // flags must follow `run` (pre-subcommand app flags die loud with
    // "flag provided but not defined").
    log!("issuing/renewing {svc} via {provider} ({})", sans.join(" "));
    let mut cmd = Command::new("lego");
    cmd.arg("run")
        .arg("--path")
        .arg(&home)
        .arg("--server")
        .arg(&acme_server_url)
        .arg("--email")
        .arg(email)
        .arg("--dns")
        .arg(&provider)
        .arg("--key-type")
        .arg("ec384");
    for a in &lego_extra {
        cmd.arg(a);
    }
    for s in &sans {
        cmd.arg("-d").arg(s);
    }
    for a in &force_args {
        cmd.arg(a);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("cannot execute lego run: {e}"))?;
    if !status.success() {
        // The old bundle (if any) stays live untouched: never
        // distribute half-issued material, never delete on failure.
        return Err(format!(
            "issuance/renewal failed for {svc} (existing bundle kept live; token scope? CNAME delegation? check Cloudflare)"
        ));
    }
    // Stage, verify, then atomically publish: the live bundle is only
    // ever replaced by a fully verified one, and the previous
    // generation is kept for rollback.
    let leaf_name = &sans[0];
    let state_crt = Path::new(&home).join(format!("certificates/{leaf_name}.crt"));
    let state_key = Path::new(&home).join(format!("certificates/{leaf_name}.key"));
    let state_chain = Path::new(&home).join(format!("certificates/{leaf_name}.issuer.crt"));
    let staging = format!("{svc_dir}.staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("cannot create staging {staging}: {e}"))?;
    install_mode(
        &state_crt,
        &Path::new(&staging).join("cert.pem"),
        0o640,
        "cert.pem",
    )?;
    install_mode(
        &state_key,
        &Path::new(&staging).join("key.pem"),
        0o640,
        "key.pem",
    )?;
    install_mode(
        &state_chain,
        &Path::new(&staging).join("chain.pem"),
        0o640,
        "chain.pem",
    )?;
    ensure_bundle_perms(&staging, svc)?;
    if let Err(e) = verify_staged(&staging, svc, &sans) {
        let _ = fs::remove_dir_all(&staging);
        return Err(format!(
            "{e} (staged bundle dropped; existing bundle kept live)"
        ));
    }
    publish_bundle(&cfg.out_dir, svc, &staging)?;
    // Read-back of what consumers will see (keeps the historical phrase
    // the Pebble E2E waits on).
    let cert_pem = fs::read(Path::new(&svc_dir).join("cert.pem"))
        .map_err(|e| format!("cannot read back cert.pem: {e}"))?;
    let info =
        cert::parse_pem_cert(&cert_pem).map_err(|e| format!("{svc}: leaf unreadable: {e}"))?;
    log!(
        "{svc}: presented leaf OK ({} SANs + P-384 + valid)",
        info.sans.len()
    );
    Ok(())
}

fn run_lego(cfg: &Config) {
    require_site(cfg);
    let (token, email) = load_secrets(cfg);
    env::set_var("CLOUDFLARE_DNS_API_TOKEN", &token);
    env::set_var("LEGO_EMAIL", &email);
    let max_delay: u64 = 86400;
    let initial_delay: u64 = 300;
    // Initial pass: every service must issue before the 24h loop.
    let mut delay = initial_delay;
    loop {
        let mut pass_ok = true;
        for svc in cfg.services.split_whitespace() {
            if let Err(e) = ensure_service(cfg, svc, &email) {
                pass_ok = false;
                log!("ERROR: {e}");
                log!("initial issuance/renewal failed for {svc} (loud; exponential backoff before retry)");
            }
        }
        if pass_ok {
            break;
        }
        if env_or("DXP4800_LEGO_INITIAL_BACKOFF", "1") == "0" {
            // CI-only negative cell: keep the terminal exit-code contract.
            die!(
                "initial issuance/renewal pass failed; failing loud (converge/systemd will retry)"
            );
        }
        log!("initial issuance/renewal pass failed; retrying in {delay}s (loud exponential backoff, cap {max_delay}s)");
        thread::sleep(Duration::from_secs(delay));
        delay = if delay >= max_delay {
            max_delay
        } else {
            (delay * 2).min(max_delay)
        };
    }
    let mut delay = max_delay;
    log!("initial issuance/renewal pass done; entering 24h loop");
    loop {
        thread::sleep(Duration::from_secs(delay));
        let mut pass_ok = true;
        for svc in cfg.services.split_whitespace() {
            if let Err(e) = ensure_service(cfg, svc, &email) {
                pass_ok = false;
                log!("ERROR: {e}");
                log!("renewal pass failed for {svc} (retry after backoff)");
            }
        }
        if pass_ok {
            delay = max_delay;
        } else {
            // Renewal failure: do not wait a fixed 24h before retrying.
            // After a successful 24h cycle, reset to the base retry delay
            // (300s) and back off exponentially up to max_delay.
            if delay >= max_delay {
                delay = 300;
            } else {
                delay = (delay * 2).min(max_delay);
            }
            log!("renewal pass had failures; next backoff {delay}s");
        }
    }
}

/// smoke: offline proof (version + SAN render + P-384 + ARI +
/// token-shape refusal); requires DXP4800_LEGO_SMOKE=1.
fn smoke(cfg: &Config) {
    if env_or("DXP4800_LEGO_SMOKE", "") != "1" {
        die!("--smoke is offline-only; set DXP4800_LEGO_SMOKE=1 to allow it");
    }
    // Version pin read-back.
    let out = Command::new("lego")
        .arg("--version")
        .output()
        .map_err(|e| format!("smoke: cannot execute lego: {e}"))
        .unwrap_or_else(|e| die!("{e}"));
    let ver = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    if !ver.contains(LEGO_VERSION_PIN) {
        die!(
            "smoke: lego is not v{LEGO_VERSION_PIN} ({})",
            ver.lines().next().unwrap_or("?")
        );
    }
    log!("smoke: version pin proven (v{LEGO_VERSION_PIN})");
    // SAN render read-back (triple premise). Defaults mirror the old
    // shell smoke so the same fixture zone is covered.
    let render = Config {
        primary_fqdn: if cfg.primary_fqdn.is_empty() {
            "nas.home.arpa".to_string()
        } else {
            cfg.primary_fqdn.clone()
        },
        short_host: if cfg.short_host.is_empty() {
            "nas".to_string()
        } else {
            cfg.short_host.clone()
        },
        dns_zone: if cfg.dns_zone.is_empty() {
            "home.arpa".to_string()
        } else {
            cfg.dns_zone.clone()
        },
        ..cfg.clone()
    };
    let sans = service_sans(&render, "ldap");
    for want in ["nas.home.arpa", "ldap.nas.home.arpa", "ldap.home.arpa"] {
        if !sans.contains(&want.to_string()) {
            die!("smoke: SAN lacks {want}");
        }
    }
    if sans.len() != 3 {
        die!("smoke: ldap SAN set is not exactly the triple");
    }
    log!("smoke: SAN triple proven");
    // Service-to-hostname mapping: the versitygw bundle is the triple
    // plus the public S3 endpoint name (s3.<dns_zone>), four SANs total.
    let vsans = service_sans(&render, "versitygw");
    for want in [
        "nas.home.arpa",
        "versitygw.nas.home.arpa",
        "versitygw.home.arpa",
        "s3.home.arpa",
    ] {
        if !vsans.contains(&want.to_string()) {
            die!("smoke: versitygw SAN lacks {want}");
        }
    }
    if vsans.len() != 4 {
        die!("smoke: versitygw SAN set is not exactly triple-plus-S3");
    }
    log!("smoke: versitygw SAN set proven (triple + S3 endpoint name)");
    // P-384 default: parse a committed P-384 module fixture and read
    // back the curve (the old shell generated an ephemeral key with
    // openssl; without a shell/crypto CLI the fixture plus the
    // --key-type ec384 call-line proof below carries the same
    // assurance: the read-back path recognises P-384).
    let fixture = include_str!("testdata/p384-sec1.pem");
    match cert::parse_ec_key(fixture.as_bytes()) {
        Ok((Some(point), true)) if point.len() == 97 && point[0] == 0x04 => {
            log!("smoke: P-384 proven");
        }
        _ => die!("smoke: P-384 read-back failed"),
    }
    // ARI default: lego v5 enables ARI unless its disable flag is
    // passed; this wrapper never passes that flag (proven statically:
    // the source carries no such flag, asserted by
    // run-static-checks.sh).
    log!("smoke: ARI enabled (no ARI-disable flag on any lego call; statically proven)");
    // Token-shape refusal (no network): empty file must fail loud, and
    // the token must stay inside this container (no other app mounts
    // lego.env — asserted by the app-contract volumes, not here).
    let tmp = env::temp_dir().join(format!("dxp4800-lego-smoke-{}", std::process::id()));
    if fs::create_dir_all(&tmp).is_err() {
        die!("smoke: cannot create throwaway dir");
    }
    let empty = tmp.join("empty.env");
    if fs::write(&empty, b"").is_err() {
        let _ = fs::remove_dir_all(&tmp);
        die!("smoke: cannot stage the empty token");
    }
    let probe = Config {
        secrets_file: empty.to_string_lossy().into_owned(),
        ..cfg.clone()
    };
    // load_secrets must die on the empty file; run it in a child so the
    // loud die does not end the smoke (exit code proves refusal).
    let refused = Command::new("/proc/self/exe")
        .arg("--check-secrets")
        .env("DXP4800_LEGO_SECRETS_FILE", &probe.secrets_file)
        .env("DXP4800_LEGO_DNS", "cloudflare")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true);
    let _ = fs::remove_dir_all(&tmp);
    if !refused {
        die!("smoke: empty token SUCCEEDED (must be loud)");
    }
    log!("smoke: empty token refused loud");
    if env_or("DXP4800_LEGO_SMOKE_HOST_MOUNTS", "") == "1" {
        // Host!=guest mount readback: create a persistent-side proof in
        // the guest paths (/var/lib/lego, /lego-out) and ensure no
        // *_host_* path was created inside the container.
        if fs::create_dir_all(&cfg.state_dir).is_err() || fs::create_dir_all(&cfg.out_dir).is_err()
        {
            die!("smoke: cannot create state/out dirs");
        }
        if fs::write(
            Path::new(&cfg.state_dir).join(".smoke-write-proof"),
            b"state-write-proof\n",
        )
        .is_err()
            || fs::write(
                Path::new(&cfg.out_dir).join(".smoke-write-proof"),
                b"output-write-proof\n",
            )
            .is_err()
        {
            die!("smoke: cannot write the mount readback proofs");
        }
        for host_only in [
            env::var("state_host_path").unwrap_or_default(),
            env::var("output_host_dir").unwrap_or_default(),
        ] {
            if host_only.is_empty() {
                continue;
            }
            if Path::new(&host_only).exists() {
                die!("smoke: host-only path {host_only} was created inside the container (host/guest mix-up)");
            }
        }
        log!("smoke: host!=guest persistent mount readback proof written");
    }
    log!("lego offline proof complete (version + SAN + P-384 + ARI + token)");
    // SMOKE-OK receipt carries the binary's own version read-back.
    let v3 = ver
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|t| t.chars().filter(|c| *c == '.').count() == 2 && !t.is_empty())
        .unwrap_or(LEGO_VERSION_PIN);
    println!("SMOKE-OK lego {v3}");
}

/// --check-secrets (smoke helper, not for production use): load the
/// secrets file and exit 0 iff it parses. The smoke runs this in a
/// child to prove an empty token dies loud without ending itself.
fn check_secrets(cfg: &Config) {
    let (token, email) = load_secrets(cfg);
    if token.is_empty() || email.is_empty() {
        std::process::exit(1);
    }
    println!("secrets parse OK");
}

fn print_help() {
    println!(
        "dxp4800-lego -- ACME client (static entrypoint, no shell).\n\
         \n\
         Modes:\n  \
           (none)    issue missing bundles, then renew-due loop (24h)\n  \
           --smoke   offline proof (version + SAN + P-384 + ARI +\n  \
                     token-shape refusal); requires DXP4800_LEGO_SMOKE=1\n  \
           --version print lego version"
    );
}

fn main() {
    let cfg = load_config();
    // Sanity: the image contract runs this binary as uid 1736.
    if let Some(uid) = self_uid() {
        if uid != LEGO_UID {
            log!("WARNING: running as uid {uid} (image contract is uid {LEGO_UID})");
        }
    }
    match env::args().nth(1).as_deref() {
        None => run_lego(&cfg),
        Some("--smoke") => smoke(&cfg),
        Some("--version") | Some("-V") => {
            // v5 takes subcommand-first for app flags, but --version is
            // a global: exec keeps the exact upstream output.
            let err = Command::new("lego").arg("--version").exec();
            die!("cannot execute lego --version: {err}");
        }
        Some("--help") | Some("-h") => print_help(),
        Some("--check-secrets") => check_secrets(&cfg),
        Some(other) => die!("unknown argument: {other} (try --help)"),
    }
}

/// Minimal uid reader without extra crates (chown above likewise uses
/// only std): parse /proc/self/status, which the container runtime
/// always provides. Returns None when unreadable (no loud failure:
/// the image USER already enforces the uid).
fn self_uid() -> Option<u32> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    for line in text.split('\n') {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(first) = rest.split_whitespace().next() {
                if let Ok(uid) = first.parse::<u32>() {
                    return Some(uid);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        Config {
            primary_fqdn: "nas.home.arpa".to_string(),
            short_host: "nas".to_string(),
            dns_zone: "home.arpa".to_string(),
            services: "ldap versitygw".to_string(),
            acme_email: "admin@home.arpa".to_string(),
            acme_server: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            state_dir: "/tmp/dxp4800-lego-test-state".to_string(),
            out_dir: "/tmp/dxp4800-lego-test-out".to_string(),
            secrets_file: "/tmp/dxp4800-lego-test.env".to_string(),
        }
    }

    #[test]
    fn sans_triple_and_quad() {
        let cfg = test_config();
        assert_eq!(
            service_sans(&cfg, "ldap"),
            vec![
                "nas.home.arpa".to_string(),
                "ldap.nas.home.arpa".to_string(),
                "ldap.home.arpa".to_string(),
            ]
        );
        assert_eq!(service_sans(&cfg, "versitygw").len(), 4);
        assert!(service_sans(&cfg, "versitygw").contains(&"s3.home.arpa".to_string()));
    }

    #[test]
    fn account_dir_layout_matches_lego_v5() {
        let cfg = test_config();
        let home = svc_home(&cfg, "ldap");
        assert_eq!(home, "/tmp/dxp4800-lego-test-state/ldap");
        assert_eq!(
            account_dir_for_current(&home, "https://127.0.0.1:14000/dir", "a@b.c"),
            "/tmp/dxp4800-lego-test-state/ldap/accounts/127.0.0.1_14000/a@b.c"
        );
        assert_eq!(
            account_server_prefix(&home, "https://127.0.0.1:14000/dir"),
            "/tmp/dxp4800-lego-test-state/ldap/accounts/127.0.0.1_14000/"
        );
    }

    #[test]
    fn account_locally_registered_shapes() {
        let dir = "/tmp/dxp4800-lego-acct-test";
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).unwrap();
        // Missing file: not registered.
        assert!(!account_locally_registered(dir));
        // registration:null (state D shape): not registered.
        fs::write(
            format!("{dir}/account.json"),
            r#"{"id":"a","registration":null}"#,
        )
        .unwrap();
        assert!(!account_locally_registered(dir));
        // Registered shape (whitespace-tolerant): registered.
        fs::write(
            format!("{dir}/account.json"),
            "{\n  \"registration\" : {\n \"accountURL\" : \"https://x/acct/1\"\n}\n}",
        )
        .unwrap();
        assert!(account_locally_registered(dir));
        let _ = fs::remove_dir_all(dir);
    }

    fn unit_dir(tag: &str) -> String {
        let dir = format!("/tmp/dxp4800-lego-unit-{tag}-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn stage_bundle(dir: &str, cert: &[u8], key: &[u8], chain: &[u8]) {
        fs::write(format!("{dir}/cert.pem"), cert).unwrap();
        fs::write(format!("{dir}/key.pem"), key).unwrap();
        fs::write(format!("{dir}/chain.pem"), chain).unwrap();
    }

    const LEAF: &str = include_str!("testdata/p384-cert.pem");
    const KEY: &str = include_str!("testdata/p384-sec1.pem");
    const OTHER_KEY: &str = include_str!("testdata/lego-test-other-key.pem");
    const P256_KEY: &str = include_str!("testdata/p256-sec1.pem");
    const EXPIRED_LEAF: &str = include_str!("testdata/lego-test-leaf-expired.pem");
    const SOON_LEAF: &str = include_str!("testdata/lego-test-leaf-soon.pem");
    // A CA certificate with no SAN extension at all: the chain file in
    // every bundle looks like this (the E2E caught the old check
    // demanding SANs from it).
    const CA_NO_SAN: &str = include_str!("testdata/lego-test-ca-no-san.pem");

    #[test]
    fn lifetime_gate_keeps_more_than_a_third() {
        // 90-day cert: reusable while more than 30 days remain.
        assert!(lifetime_ok(0, 90 * 86400, 0));
        assert!(lifetime_ok(0, 90 * 86400, 59 * 86400));
        assert!(!lifetime_ok(0, 90 * 86400, 60 * 86400));
        assert!(!lifetime_ok(0, 90 * 86400, 100 * 86400));
        assert!(!lifetime_ok(100, 50, 0));
        assert!(!lifetime_ok(100, 200, 50));
    }

    #[test]
    fn per_service_homes_never_share() {
        let cfg = test_config();
        assert_ne!(svc_home(&cfg, "ldap"), svc_home(&cfg, "versitygw"));
        assert!(svc_home(&cfg, "ldap").ends_with("/ldap"));
    }

    #[test]
    fn inspect_bundle_reuses_matching_fresh_material() {
        // The chain is a SAN-less CA certificate (the real bundle
        // shape): reuse must accept it.
        let dir = unit_dir("reuse");
        stage_bundle(&dir, LEAF.as_bytes(), KEY.as_bytes(), CA_NO_SAN.as_bytes());
        assert_eq!(
            inspect_bundle(&dir, &["smoke.test".to_string()]),
            BundleState::Reusable
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_without_sans_parses_as_chain_not_as_leaf() {
        // The leaf parser must keep demanding SANs; the chain parser
        // must accept a SAN-less CA (E2E regression: Pebble's chain
        // was rejected by the leaf check).
        assert!(cert::parse_pem_cert(CA_NO_SAN.as_bytes()).is_err());
        let chain = cert::parse_pem_cert_any(CA_NO_SAN.as_bytes())
            .expect("SAN-less CA must parse as a chain");
        assert!(chain.sans.is_empty());
        assert!(chain.not_after > chain.not_before);
    }

    #[test]
    fn inspect_bundle_flags_san_drift_for_reissue() {
        // The field shape: a shared/merged cert sitting in the bundle.
        let dir = unit_dir("drift");
        stage_bundle(&dir, LEAF.as_bytes(), KEY.as_bytes(), LEAF.as_bytes());
        match inspect_bundle(&dir, &["other.test".to_string()]) {
            BundleState::StaleSans { got } => assert_eq!(got, vec!["smoke.test".to_string()]),
            other => panic!("SAN drift must force reissue, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_stored_certs_clears_the_whole_domain_set() {
        // Alpha.16.11 field shape (nas102): the stale per-service store
        // holds the full lego artifact set for the union SAN leaf —
        // including the .json resource record the renewal path reads.
        // Removing only the PEM trio orphans the .json and the next
        // `lego run` dies on `certificates/{leaf}.crt: no such file`
        // instead of issuing fresh.
        let home = unit_dir("reset");
        let certs = format!("{home}/certificates");
        fs::create_dir_all(&certs).unwrap();
        let leaf = "nas102.example.test";
        for ext in ["crt", "key", "issuer.crt", "json"] {
            fs::write(format!("{certs}/{leaf}.{ext}"), b"stale").unwrap();
        }
        // Another domain and the account state must survive the reset.
        fs::write(format!("{certs}/other.example.test.crt"), b"other").unwrap();
        fs::create_dir_all(format!("{home}/accounts")).unwrap();
        fs::write(format!("{home}/accounts/.sentinel"), b"account").unwrap();
        reset_stored_certs(&home, leaf).unwrap();
        let remaining: Vec<String> = fs::read_dir(&certs)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["other.example.test.crt".to_string()]);
        assert!(
            Path::new(&format!("{home}/accounts/.sentinel")).exists(),
            "account state must survive a cert reset"
        );
        // Idempotent: a second reset after a failed issuance is a no-op,
        // never a deletion storm; a missing certificates dir is fine too.
        reset_stored_certs(&home, leaf).unwrap();
        reset_stored_certs(format!("{home}-absent").as_str(), leaf).unwrap();
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn inspect_bundle_rejects_expired_expiring_and_mismatched_keys() {
        let dir = unit_dir("badmat");
        // Expired leaf (stays expired forever: committed backdated).
        stage_bundle(
            &dir,
            EXPIRED_LEAF.as_bytes(),
            KEY.as_bytes(),
            LEAF.as_bytes(),
        );
        match inspect_bundle(&dir, &["smoke.test".to_string()]) {
            BundleState::Unusable { reason } => assert!(reason.contains("expired"), "{reason}"),
            other => panic!("expired leaf must be unusable, got {other:?}"),
        }
        // Expiring-soon leaf: unusable (reason rots to expired
        // eventually; either way it must never be reused).
        stage_bundle(&dir, SOON_LEAF.as_bytes(), KEY.as_bytes(), LEAF.as_bytes());
        assert!(
            matches!(
                inspect_bundle(&dir, &["smoke.test".to_string()]),
                BundleState::Unusable { .. }
            ),
            "expiring-soon leaf must never be reused"
        );
        // Right curve, wrong key: no silent sharing.
        stage_bundle(&dir, LEAF.as_bytes(), OTHER_KEY.as_bytes(), LEAF.as_bytes());
        match inspect_bundle(&dir, &["smoke.test".to_string()]) {
            BundleState::Unusable { reason } => assert!(reason.contains("match"), "{reason}"),
            other => panic!("mismatched key must be unusable, got {other:?}"),
        }
        // Wrong curve entirely.
        stage_bundle(&dir, LEAF.as_bytes(), P256_KEY.as_bytes(), LEAF.as_bytes());
        match inspect_bundle(&dir, &["smoke.test".to_string()]) {
            BundleState::Unusable { reason } => assert!(reason.contains("P-384"), "{reason}"),
            other => panic!("non-P-384 key must be unusable, got {other:?}"),
        }
        // Missing files: fresh issuance, not reuse.
        let _ = fs::remove_file(format!("{dir}/chain.pem"));
        assert_eq!(
            inspect_bundle(&dir, &["smoke.test".to_string()]),
            BundleState::Missing
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_staged_is_exact_and_publish_keeps_one_previous() {
        let base = unit_dir("publish");
        let staging = format!("{base}.staging");
        fs::create_dir_all(&staging).unwrap();
        // Wrong SANs never distribute.
        stage_bundle(
            &staging,
            LEAF.as_bytes(),
            KEY.as_bytes(),
            CA_NO_SAN.as_bytes(),
        );
        let err = verify_staged(&staging, "svc", &["other.test".to_string()]).unwrap_err();
        assert!(err.contains("differs"), "{err}");
        // Wrong key never distributes.
        stage_bundle(
            &staging,
            LEAF.as_bytes(),
            OTHER_KEY.as_bytes(),
            LEAF.as_bytes(),
        );
        assert!(verify_staged(&staging, "svc", &["smoke.test".to_string()]).is_err());
        // Good staging on a fresh dir: published, no previous.
        stage_bundle(
            &staging,
            LEAF.as_bytes(),
            KEY.as_bytes(),
            CA_NO_SAN.as_bytes(),
        );
        verify_staged(&staging, "svc", &["smoke.test".to_string()]).unwrap();
        // publish_bundle takes the parent out dir (svc_dir = out/svc).
        fs::create_dir_all(&base).unwrap();
        let out = base.clone();
        // ensure_service pre-creates the (empty) live dir before
        // issuance: a fresh publish onto it must still leave no .prev.
        fs::create_dir_all(format!("{out}/svc")).unwrap();
        publish_bundle(&out, "svc", &staging).unwrap();
        assert!(!Path::new(&format!("{out}/svc.prev")).exists());
        // Identical re-publish: no churn, no .prev created.
        let staging2 = format!("{base}.staging2");
        fs::create_dir_all(&staging2).unwrap();
        stage_bundle(
            &staging2,
            LEAF.as_bytes(),
            KEY.as_bytes(),
            CA_NO_SAN.as_bytes(),
        );
        publish_bundle(&out, "svc", &staging2).unwrap();
        assert!(!Path::new(&format!("{out}/svc.prev")).exists());
        assert!(!Path::new(&staging2).exists());
        // Changed bundle: old generation rotates to .prev.
        let staging3 = format!("{base}.staging3");
        fs::create_dir_all(&staging3).unwrap();
        stage_bundle(
            &staging3,
            SOON_LEAF.as_bytes(),
            KEY.as_bytes(),
            CA_NO_SAN.as_bytes(),
        );
        publish_bundle(&out, "svc", &staging3).unwrap();
        let prev_cert = fs::read(format!("{out}/svc.prev/cert.pem")).unwrap();
        assert_eq!(prev_cert, LEAF.as_bytes());
        let live_cert = fs::read(format!("{out}/svc/cert.pem")).unwrap();
        assert_eq!(live_cert, SOON_LEAF.as_bytes());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_field_tolerates_whitespace() {
        assert!(scan_field(
            r#"{"registration" : {"accountURL" : "u"}}"#,
            "registration",
            '{'
        ));
        assert!(scan_field(
            r#"{"registration":{"accountURL":"u"}}"#,
            "accountURL",
            '"'
        ));
        assert!(!scan_field(r#"{"registration":null}"#, "registration", '{'));
        assert!(!scan_field(r#"{"other": {}}"#, "registration", '{'));
    }
}
