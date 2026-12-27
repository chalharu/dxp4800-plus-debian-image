//! dxp4800-versitygw -- the site's S3 endpoint entrypoint (static rewrite).
//!
//! The gateway translates S3 to the existing tank mirror target:
//! top-level subdirectories of the data dir are buckets. TLS terminates
//! here on :443 with the lego-published per-app bundle
//! (/tls-le/versitygw/{cert.pem,key.pem,chain.pem}). The only socket is
//! :443 and it serves TLS only: plain HTTP gets a 400 TLS-only refusal,
//! never S3. Port 7070 is never bound, even for probes.
//!
//! This is a line-for-line port of the retired dxp4800-versitygw.sh:
//! same environment contract, same TLS-bundle loud-fail semantics (the
//! CI host-side smoke greps them), same credential discipline (presence
//! only, values never reach the log) — but no shell, no openssl(1), no
//! python3: X.509 read-backs live in cert.rs (pure DER), the S3
//! round-trip moved to the CI host side (build-tool-images.sh drives
//! the python SigV4 client against the serving container), and every
//! external call is `versitygw` itself.

#[path = "cert.rs"]
mod cert;

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

/// Upstream VersityGW pin this wrapper drives (mirrors the
/// Containerfile fetch and the app.yaml version; --smoke reads it back
/// from the binary, so a skew fails loud at build time).
const VGW_VERSION_PIN: &str = "1.12.0";
/// Container uid contract (mirrors the image USER).
const VGW_UID: u32 = 1732;

macro_rules! log {
    ($($t:tt)*) => {{ eprintln!("dxp4800-versitygw: {}", format!($($t)*)); }};
}
macro_rules! die {
    ($($t:tt)*) => {{ eprintln!("dxp4800-versitygw: ERROR: {}", format!($($t)*)); std::process::exit(1); }};
}

struct Config {
    s3_fqdn: String,
    region: String,
    tls_dir: String,
    data_dir: String,
    state_dir: String,
    port: String,
}

fn env_or(name: &str, default: &str) -> String {
    match env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

fn load_config() -> Config {
    let state_dir = env_or("DXP4800_VGW_STATE_DIR", "/var/lib/versitygw");
    Config {
        s3_fqdn: env::var("s3_fqdn").unwrap_or_default(),
        region: env_or("region", "us-east-1"),
        tls_dir: env_or("DXP4800_VGW_TLS_DIR", "/tls-le/versitygw"),
        data_dir: env_or("DXP4800_VGW_DATA_DIR", "/data"),
        state_dir,
        port: env_or("DXP4800_VGW_PORT", "443"),
    }
}

fn iam_dir(cfg: &Config) -> String {
    format!("{}/iam", cfg.state_dir)
}

fn combined(cfg: &Config) -> String {
    format!("{}/tls/combined.pem", cfg.state_dir)
}

fn require_site(cfg: &Config) {
    if cfg.s3_fqdn.is_empty() {
        die!("s3_fqdn is required (the S3 endpoint name, e.g. s3.example.test)");
    }
    if !cfg.s3_fqdn.contains('.') {
        die!("s3_fqdn must be an FQDN (got {})", cfg.s3_fqdn);
    }
    if cfg.region.is_empty() {
        die!("region is required");
    }
    if cfg.region.chars().any(|c| c.is_whitespace()) {
        die!("region must not contain whitespace");
    }
}

fn require_creds() {
    // Presence only: values never reach the log.
    if env::var("ROOT_ACCESS_KEY_ID")
        .unwrap_or_default()
        .is_empty()
    {
        die!("ROOT_ACCESS_KEY_ID is missing (render the secrets file first)");
    }
    if env::var("ROOT_SECRET_ACCESS_KEY")
        .unwrap_or_default()
        .is_empty()
    {
        die!("ROOT_SECRET_ACCESS_KEY is missing (render the secrets file first)");
    }
}

/// assert_bundle <dir> <fqdn>: the LE bundle is complete, unexpired,
/// covers the endpoint name, and the key matches the leaf. Anything
/// else is a loud startup failure — never a plaintext fallback, never
/// an old bundle.
fn assert_bundle(cfg: &Config, dir: &str, want: &str) {
    for f in ["cert.pem", "key.pem", "chain.pem"] {
        let p = Path::new(dir).join(f);
        if fs::metadata(&p).map(|m| m.len()).unwrap_or(0) == 0 {
            die!("tls bundle {dir}/{f} is missing (lego has not published versitygw yet?)");
        }
    }
    let cert_pem = fs::read(Path::new(dir).join("cert.pem")).unwrap_or_else(|_| {
        die!("tls bundle {dir}/cert.pem is unreadable");
    });
    let info = cert::parse_pem_cert(&cert_pem).unwrap_or_else(|_| {
        die!("tls bundle {dir}/cert.pem is unreadable (got: unreadable)");
    });
    if !info.sans.contains(&want.to_string()) {
        die!(
            "leaf lacks SAN {want} (got: {})",
            if info.sans.is_empty() {
                "unreadable".to_string()
            } else {
                info.sans.join(" ")
            }
        );
    }
    let now = cert::now_unix().unwrap_or_else(|e| die!("cannot read the clock: {e}"));
    if info.not_after <= now {
        die!("leaf is expired (renew first)");
    }
    let key_pem = fs::read(Path::new(dir).join("key.pem")).unwrap_or_else(|_| {
        die!("tls bundle {dir}/key.pem is unreadable");
    });
    let (point, _) = cert::parse_ec_key(&key_pem).unwrap_or_else(|_| {
        die!("key does not match the leaf (not logging key material)");
    });
    match point {
        Some(p) if p == info.spki_point => {}
        _ => die!("key does not match the leaf (not logging key material)"),
    }
    let _ = cfg;
    log!("TLS bundle OK ({dir}: SAN {want} present, unexpired, key matches)");
}

fn assemble_chain(cfg: &Config) {
    // Go serves the intermediates from the --cert file: concatenate leaf
    // + chain (0600, gateway uid owns the state dir). Rebuilt every start
    // so a renewed bundle can never serve a stale chain.
    let combined = combined(cfg);
    if let Some(parent) = Path::new(&combined).parent() {
        if fs::create_dir_all(parent).is_err() {
            die!("cannot create the chain dir for {combined}");
        }
    }
    let cert = fs::read(Path::new(&cfg.tls_dir).join("cert.pem")).unwrap_or_else(|_| {
        die!("cannot read the leaf for chain assembly");
    });
    let chain = fs::read(Path::new(&cfg.tls_dir).join("chain.pem")).unwrap_or_else(|_| {
        die!("cannot read the chain for chain assembly");
    });
    let tmp = format!("{combined}.tmp");
    let mut out = cert;
    out.extend_from_slice(&chain);
    if fs::write(&tmp, &out).is_err() {
        die!("cannot stage the assembled chain");
    }
    if fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).is_err() {
        let _ = fs::remove_file(&tmp);
        die!("cannot chmod 600 the assembled chain");
    }
    if fs::rename(&tmp, &combined).is_err() {
        let _ = fs::remove_file(&tmp);
        die!("cannot publish the assembled chain");
    }
    let staged = fs::read(&combined).unwrap_or_else(|_| {
        die!("assembled chain does not load (not serving)");
    });
    let info = cert::parse_pem_cert(&staged).unwrap_or_else(|_| {
        die!("assembled chain does not load (not serving)");
    });
    let now = cert::now_unix().unwrap_or_else(|e| die!("cannot read the clock: {e}"));
    if info.not_after <= now {
        die!("assembled chain does not load (not serving)");
    }
}

/// serve <port>: run the gateway in the FOREGROUND (exec, never return).
fn serve(cfg: &Config, port: &str) {
    if !Path::new(&cfg.data_dir).is_dir() {
        die!(
            "data dir {} is missing (mount the mirror target first)",
            cfg.data_dir
        );
    }
    // r+x for our own uid: opening the dir for listing proves both.
    if fs::read_dir(&cfg.data_dir).is_err() {
        let uid = self_uid()
            .map(|u| u.to_string())
            .unwrap_or_else(|| "?".to_string());
        die!("data dir {} is not accessible to uid {uid}", cfg.data_dir);
    }
    if fs::create_dir_all(iam_dir(cfg)).is_err() {
        die!("cannot create the IAM dir {}", iam_dir(cfg));
    }
    log!(
        "serving S3 on :{port} for {} (region {}, posix {})",
        cfg.s3_fqdn,
        cfg.region,
        cfg.data_dir
    );
    // Env carries the root credential (never the command line: visible
    // in ps). Log level stays at the upstream default (silent): debug/
    // unsafe would print request material. No --admin-port (no second
    // socket); no --webui (no management browser surface); no 7070
    // anywhere.
    let err = Command::new("versitygw")
        .arg("--port")
        .arg(format!(":{port}"))
        .arg("--cert")
        .arg(combined(cfg))
        .arg("--key")
        .arg(Path::new(&cfg.tls_dir).join("key.pem"))
        .arg("--region")
        .arg(&cfg.region)
        .arg("--iam-dir")
        .arg(iam_dir(cfg))
        .arg("posix")
        .arg(&cfg.data_dir)
        .exec();
    die!("cannot execute versitygw: {err}");
}

fn versitygw_version() -> String {
    let out = Command::new("versitygw").arg("--version").output();
    match out {
        Ok(o) => {
            let mut merged = o.stdout;
            merged.extend_from_slice(&o.stderr);
            String::from_utf8_lossy(&merged).into_owned()
        }
        Err(_) => String::new(),
    }
}

/// smoke: offline proof (version pin + bundle assertion + chain
/// assembly). The serving proof (TLS handshake, plaintext refusal,
/// full S3 round-trip, negatives) runs host-side in
/// build-tool-images.sh against the serving container (the old shell
/// did both inside the image; without a shell/openssl/python in the
/// image the serving half moved out, the offline half stays in).
fn smoke(cfg: &Config) {
    if env_or("DXP4800_VGW_SMOKE", "") != "1" {
        die!("--smoke is offline-only; set DXP4800_VGW_SMOKE=1 to allow it");
    }
    // Version pin read-back.
    let ver = versitygw_version();
    if !ver.contains(VGW_VERSION_PIN) {
        die!(
            "smoke: versitygw is not v{VGW_VERSION_PIN} ({})",
            ver.lines().next().unwrap_or("?")
        );
    }
    log!("smoke: version pin proven (v{VGW_VERSION_PIN})");
    // The production bundle assertion (the shipped function, not a copy)
    // runs against the host-staged throwaway bundle: SAN/expiry/key-match
    // proven. Missing-bundle negative: the same assertion must die loud
    // on an empty dir (proves the plaintext-fallback refusal, not just
    // words). Both run in a child so the loud die does not end the smoke.
    require_site(cfg);
    let exe = "/proc/self/exe";
    let ok = Command::new(exe)
        .arg("--assert-only")
        .arg(&cfg.s3_fqdn)
        .env("DXP4800_VGW_TLS_DIR", &cfg.tls_dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        die!("smoke: bundle assertion failed for the staged bundle");
    }
    log!("smoke: bundle assertion proven (SAN/expiry/key-match)");
    // Missing-bundle negative: the same assertion must die loud on an
    // empty dir (proves the plaintext-fallback refusal, not just words).
    let empty = env::temp_dir().join(format!("dxp4800-vgw-smoke-empty-{}", std::process::id()));
    if fs::create_dir_all(&empty).is_err() {
        die!("smoke: cannot stage the empty bundle dir");
    }
    let neg = Command::new(exe)
        .arg("--assert-only")
        .arg(&cfg.s3_fqdn)
        .env("DXP4800_VGW_TLS_DIR", &empty)
        .status()
        .map(|s| s.success())
        .unwrap_or(true);
    let _ = fs::remove_dir_all(&empty);
    if neg {
        die!("smoke: empty bundle SUCCEEDED (must fail loud)");
    }
    log!("smoke: missing bundle refused loud");
    assemble_chain(cfg);
    log!("smoke: chain assembly proven");
    let v3 = ver
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|t| t.chars().filter(|c| *c == '.').count() == 2 && !t.is_empty())
        .unwrap_or(VGW_VERSION_PIN);
    println!("SMOKE-OK versitygw {v3}");
}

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

fn print_help() {
    println!(
        "dxp4800-versitygw -- the site's S3 endpoint (static entrypoint, no shell).\n\
         \n\
         Modes:\n  \
           (none)    assert TLS + creds, assemble the chain bundle, exec gateway\n  \
           --smoke   offline proof (version + bundle assert + chain assembly);\n  \
                     requires DXP4800_VGW_SMOKE=1 (serving proof is host-side)\n  \
           --version print the gateway version"
    );
}

fn main() {
    let cfg = load_config();
    // Sanity: the image contract runs this binary as uid 1732.
    if let Some(uid) = self_uid() {
        if uid != VGW_UID {
            log!("WARNING: running as uid {uid} (image contract is uid {VGW_UID})");
        }
    }
    match env::args().nth(1).as_deref() {
        None => {
            require_site(&cfg);
            require_creds();
            assert_bundle(&cfg, &cfg.tls_dir.clone(), &cfg.s3_fqdn.clone());
            assemble_chain(&cfg);
            serve(&cfg, &cfg.port.clone());
        }
        Some("--smoke") => smoke(&cfg),
        Some("--version") | Some("-V") => {
            let err = Command::new("versitygw").arg("--version").exec();
            die!("cannot execute versitygw --version: {err}");
        }
        Some("--assert-only") => {
            let want = env::args().nth(2).unwrap_or_else(|| {
                die!("--assert-only needs an FQDN");
            });
            require_site(&cfg);
            assert_bundle(&cfg, &cfg.tls_dir.clone(), &want);
        }
        Some("--help") | Some("-h") => print_help(),
        Some(other) => die!("unknown argument: {other} (try --help)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_pin_shape() {
        // The pin must stay a plain upstream triple (the app.yaml
        // version is "<triple>-p<N>", the binary reports the triple).
        assert_eq!(VGW_VERSION_PIN.matches('.').count(), 2);
        assert_eq!(VGW_VERSION_PIN, "1.12.0");
    }
}
