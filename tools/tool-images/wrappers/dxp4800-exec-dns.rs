//! CI-only DNS-01 exec provider for the Pebble E2E, as a static binary.
//!
//! Port of the retired `tools/pebble/exec-dns.sh`. The shell script had
//! to go: the distroless lego image carries no shell, and a script's
//! shebang fails with ENOENT when its interpreter is missing — which
//! lego reports as `fork/exec ...: no such file or directory` for the
//! script path, failing every issuance. This helper is pure std with
//! no dependencies, so it links statically and runs on distroless.
//!
//! lego calls it (EXEC_PATH) as:
//!   present <fqdn-with-trailing-dot> <txt-value>
//!   cleanup <fqdn-with-trailing-dot> <txt-value>
//! and it programs the throwaway pebble-challtestsrv via its
//! (unauthenticated) management API. The API is reachable only inside
//! the isolated E2E pod (no published ports) — never from site.yaml:
//! EXEC_PATH is a lego-native variable the generator never renders
//! (not a declared param), so the production declaration cannot
//! enable this path (converge negative cells prove unknown test
//! knobs fail closed). Production uses the Cloudflare provider, which
//! never invokes this binary.
//!
//! CNAME-delegation cell: names listed in E2E_CNAME_FROM (space
//! separated, no trailing dot) are answered by challtestsrv with a
//! CNAME to E2E_CNAME_TARGET; the TXT is then placed at the target
//! (mirrors the production CNAME-delegation token shape). All other
//! names get the TXT placed directly.
//!
//! CI-only wrong-TXT negatives: E2E_CORRUPT=1 poisons every name;
//! E2E_CORRUPT_NAMES (space-separated bare names, no trailing dot)
//! poisons only the listed names so a sibling service with honest
//! names still issues (the isolation cell).

use std::env;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);

fn usage() -> ! {
    eprintln!("usage: dxp4800-exec-dns present|cleanup <fqdn> [value]");
    std::process::exit(2);
}

/// Name with exactly one trailing dot.
fn with_dot(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

fn bare(name: &str) -> &str {
    name.trim_end_matches('.')
}

/// Resolve the challtestsrv host: prefer the CNAME target when the
/// bare name is listed in E2E_CNAME_FROM, else the queried name.
fn select_target(fqdn: &str) -> String {
    let b = bare(fqdn).to_string();
    if let (Ok(from), Ok(to)) = (env::var("E2E_CNAME_FROM"), env::var("E2E_CNAME_TARGET")) {
        if !from.is_empty() && !to.is_empty() && from.split_whitespace().any(|n| n == b) {
            return with_dot(&to);
        }
    }
    with_dot(&b)
}

/// Wrong-TXT poisoning for the negative cells.
fn is_corrupt(fqdn: &str) -> bool {
    if env::var("E2E_CORRUPT").map(|v| v == "1").unwrap_or(false) {
        return true;
    }
    if let Ok(names) = env::var("E2E_CORRUPT_NAMES") {
        let b = bare(fqdn);
        if names.split_whitespace().any(|n| n == b) {
            return true;
        }
    }
    false
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

struct Api {
    host: String,
    port: u16,
}

fn parse_api(raw: &str) -> Result<Api, String> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| format!("challtestsrv URL must be http:// (got {raw:?})"))?;
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("bad challtestsrv port in {raw:?}"))?,
        ),
        None => (hostport.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("empty challtestsrv host in {raw:?}"));
    }
    Ok(Api { host, port })
}

/// Minimal HTTP/1.1 POST with a JSON body; the status line must be 200.
fn post(api: &Api, path: &str, body: &str) -> Result<(), String> {
    let addr = (api.host.as_str(), api.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}:{}: {e}", api.host, api.port))?
        .next()
        .ok_or_else(|| format!("cannot resolve {}:{}", api.host, api.port))?;
    let mut sock = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|e| format!("cannot connect to {}:{}: {e}", api.host, api.port))?;
    sock.set_read_timeout(Some(TIMEOUT))
        .and(sock.set_write_timeout(Some(TIMEOUT)))
        .map_err(|e| format!("cannot set timeouts: {e}"))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        host = api.host,
        len = body.len(),
    );
    sock.write_all(req.as_bytes())
        .and(sock.write_all(body.as_bytes()))
        .map_err(|e| format!("POST {path} write failed: {e}"))?;
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp)
        .map_err(|e| format!("POST {path} read failed: {e}"))?;
    let status = resp
        .split(|b| *b == b'\n')
        .next()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    if status.contains(" 200 ") || status.ends_with(" 200") || status.contains(" 200\r") {
        Ok(())
    } else {
        Err(format!("POST {path} refused: {status:?}"))
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        usage();
    }
    let (action, fqdn) = (args[1].as_str(), args[2].as_str());
    let value = args.get(3).map(String::as_str).unwrap_or("");
    let api_raw =
        env::var("CHALLTESTSRV_URL").unwrap_or_else(|_| "http://127.0.0.1:8055".to_string());
    let api = parse_api(&api_raw)?;
    let target = select_target(fqdn);
    match action {
        "present" => {
            if value.is_empty() {
                eprintln!("present needs a value");
                std::process::exit(2);
            }
            let mut v = value.to_string();
            if is_corrupt(fqdn) {
                // Post a value Pebble will reject, proving loud
                // issuance failure (never silent).
                v.push_str("-corrupt");
            }
            let body = format!(
                "{{\"host\":\"{}\", \"value\":\"{}\"}}",
                json_escape(&target),
                json_escape(&v)
            );
            post(&api, "/set-txt", &body)
                .map_err(|e| format!("set-txt failed for {target}: {e}"))?;
        }
        "cleanup" => {
            let body = format!("{{\"host\":\"{}\"}}", json_escape(&target));
            post(&api, "/clear-txt", &body)
                .map_err(|e| format!("clear-txt failed for {target}: {e}"))?;
        }
        _ => usage(),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dxp4800-exec-dns: error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_env(k: &str, v: Option<&str>) {
        match v {
            Some(val) => env::set_var(k, val),
            None => env::remove_var(k),
        }
    }

    #[test]
    fn dot_is_idempotent() {
        assert_eq!(with_dot("a.example.test"), "a.example.test.");
        assert_eq!(with_dot("a.example.test."), "a.example.test.");
        assert_eq!(with_dot("a.example.test..."), "a.example.test.");
        assert_eq!(bare("a.example.test."), "a.example.test");
    }

    #[test]
    fn cname_target_wins_for_listed_names() {
        with_env("E2E_CNAME_FROM", Some("_acme-challenge.ldap.example.test"));
        with_env("E2E_CNAME_TARGET", Some("txt-delegated.example.test"));
        assert_eq!(
            select_target("_acme-challenge.ldap.example.test."),
            "txt-delegated.example.test."
        );
        assert_eq!(
            select_target("_acme-challenge.other.example.test."),
            "_acme-challenge.other.example.test."
        );
        with_env("E2E_CNAME_FROM", None);
        with_env("E2E_CNAME_TARGET", None);
        assert_eq!(
            select_target("_acme-challenge.ldap.example.test."),
            "_acme-challenge.ldap.example.test."
        );
    }

    #[test]
    fn corrupt_flags() {
        with_env("E2E_CORRUPT", None);
        with_env("E2E_CORRUPT_NAMES", None);
        assert!(!is_corrupt("a.example.test."));
        with_env("E2E_CORRUPT", Some("1"));
        assert!(is_corrupt("anything.example.test."));
        with_env("E2E_CORRUPT", Some("0"));
        with_env("E2E_CORRUPT_NAMES", Some("a.example.test c.example.test"));
        assert!(is_corrupt("a.example.test."));
        assert!(!is_corrupt("b.example.test."));
        with_env("E2E_CORRUPT_NAMES", None);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("line\nbreak"), "line\\u000abreak");
        assert_eq!(json_escape("plain.example.test."), "plain.example.test.");
    }

    #[test]
    fn api_parsing() {
        let a = parse_api("http://127.0.0.1:8055").unwrap();
        assert_eq!((a.host, a.port), ("127.0.0.1".into(), 8055));
        assert!(parse_api("https://127.0.0.1:8055").is_err());
        assert!(parse_api("http://:8055").is_err());
        assert!(parse_api("http://127.0.0.1:NaN").is_err());
    }

    #[test]
    fn post_refuses_non_200() {
        let api = Api {
            host: "127.0.0.1".into(),
            port: 1,
        };
        assert!(post(&api, "/set-txt", "{}").is_err());
    }
}
