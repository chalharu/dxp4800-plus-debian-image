//! Alpha.16.10 field review, item 1: host-located ready-probe acceptance.
//!
//! The nas102 field failure: the versitygw command probe was executed via
//! `podman exec <container> sh -c <script>`, but the runtime image is
//! distroless (no sh at all), so every probe died with
//! `crun: executable file 'sh' not found` and the entry switch never
//! passed. The fix runs the identical rendered script on the NAS host
//! (`location: host`) with `{param}` placeholders rendered to host paths.
//!
//! These tests prove, against real openssl/bash/TLS (no stubs for the
//! security semantics):
//! - the versitygw contract declares `location: host` and renders host
//!   paths (no `/tls-le` remnants), keeping TLS verify + S3 401/403 +
//!   expiry-check semantics byte-identical otherwise;
//! - the other five command-probe contracts stay container-located
//!   (their Debian images do ship sh);
//! - an unknown location is rejected at contract load (never guessed);
//! - the rendered host script passes against a real TLS server answering
//!   S3 403, and fails closed on cert mismatch, anonymous 200, refused
//!   connection, silent hold (timeout, not hang), and an expired bundle
//!   leaf (the checkend stage).
//!
//! The distroless half of the contract (no container-located command
//! probe on a shell-less image) is enforced by
//! tools/tool-images/check-probe-tools.py, including negative fixtures.

use dxp4800_site::app_contract::{ContractStore, load_declaration, site_defaults_from_contract};
use dxp4800_site::lifecycle::{probe_location, render_probe_script, run_host_probe_script};
use std::collections::BTreeMap;
use std::process::{Command, Stdio};

fn params_with(
    decl: &serde_json::Value,
    pairs: &[(&str, &str)],
) -> BTreeMap<String, serde_json::Value> {
    let mut params: BTreeMap<String, serde_json::Value> =
        site_defaults_from_contract(decl).into_iter().collect();
    for (k, v) in pairs {
        params.insert(
            (*k).to_string(),
            serde_json::Value::String((*v).to_string()),
        );
    }
    params
}

#[test]
fn versitygw_probe_is_host_located_with_host_paths_and_undiminished_semantics() {
    let decl = load_declaration("versitygw").expect("versitygw contract loads");
    assert_eq!(
        probe_location(&decl).expect("location parses"),
        "host",
        "distroless versitygw must run its command probe on the host"
    );
    let dir = tempfile_host_dir("vgw-render");
    let le = dir.join("le");
    std::fs::create_dir_all(le.join("versitygw")).unwrap();
    let params = params_with(
        &decl,
        &[
            ("s3_fqdn", "s3.example.test"),
            ("le_host_dir", le.to_str().unwrap()),
        ],
    );
    let script =
        render_probe_script(&decl, &params, "10.89.0.42", 443, "command").expect("probe renders");
    assert!(
        !script.contains("/tls-le"),
        "host probe must not reference the in-container /tls-le mount: {script}"
    );
    assert!(
        script.contains(&format!("{}/versitygw/chain.pem", le.display())),
        "chain must resolve to the host LE dir: {script}"
    );
    assert!(
        script.contains(&format!("{}/versitygw/cert.pem", le.display())),
        "expiry check must read the host bundle leaf: {script}"
    );
    for needle in [
        "openssl s_client",
        "-ign_eof",
        "-verify_hostname",
        "-verify_return_error",
        "40[13]",
        "checkend 0",
        "s3.example.test",
        "10.89.0.42",
    ] {
        assert!(
            script.contains(needle),
            "probe semantics weakened (missing {needle:?}): {script}"
        );
    }
}

#[test]
fn debian_image_command_probes_stay_container_located() {
    for app in ["discovery", "heimdal", "iscsi", "ldap", "samba"] {
        let decl = load_declaration(app).expect("contract loads");
        assert_eq!(
            probe_location(&decl).expect("location parses"),
            "container",
            "{app} runs on a Debian image with sh: location must stay the default"
        );
    }
}

#[test]
fn unknown_probe_location_is_rejected_at_contract_load() {
    let dir = tempfile_host_dir("vgw-badloc");
    let src = probe_contract_path("versitygw");
    let text = std::fs::read_to_string(&src).expect("real contract readable");
    assert!(
        text.contains("location: host"),
        "fixture contract shape changed"
    );
    std::fs::write(
        dir.join("dxp4800-versitygw.app.yaml"),
        text.replace("location: host", "location: moon"),
    )
    .unwrap();
    let store = ContractStore::local(&dir);
    let err = store
        .resolve("versitygw", "ghcr.io/chalharu/dxp4800-versitygw:0.0.0-t0")
        .expect_err("unknown probe location must fail loud");
    assert!(
        err.contains("probe location"),
        "rejection must name the cause: {err}"
    );
}

fn tempfile_host_dir(tag: &str) -> std::path::PathBuf {
    // pid + nanos: cargo runs test targets in parallel, so pid alone
    // can collide across processes.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-probe-host-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn probe_contract_path(app: &str) -> std::path::PathBuf {
    // Mirrors ContractStore::default()'s repo-tree lookup from the
    // rust/ workspace member up to the repo root tool-images dir.
    let mut d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("../../tools/tool-images");
    d.join(format!("dxp4800-{app}.app.yaml"))
}

// --- live TLS fixtures (real openssl + real python TLS servers) ---

fn require_tool(name: &str) -> String {
    let out = Command::new("sh")
        .args(["-c", &format!("command -v {name}")])
        .output()
        .expect("sh runs");
    assert!(
        out.status.success(),
        "acceptance needs {name} on PATH (CI runners, dev hosts and the NAS image all ship it)"
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct TlsFixture {
    dir: std::path::PathBuf,
}

/// Build a fixture CA, a valid leaf (SAN probe.test), a wrong-SAN leaf
/// and a properly-signed-but-expired leaf, using the host openssl.
/// Returns the fixture dir holding ca.crt + per-case le dirs.
fn build_tls_fixture(tag: &str) -> TlsFixture {
    require_tool("openssl");
    require_tool("python3");
    let dir = tempfile_host_dir(tag);
    let run = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap_or_else(|e| panic!("openssl {args:?} failed to spawn: {e}"));
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "30",
        "-nodes",
        "-subj",
        "/CN=probe-test-ca",
    ]);
    for (key, csr, cn) in [
        ("leaf.key", "leaf.csr", "probe.test"),
        ("wrong.key", "wrong.csr", "wrong.test"),
        ("old.key", "old.csr", "probe.test"),
    ] {
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key,
            "-out",
            csr,
            "-nodes",
            "-subj",
            &format!("/CN={cn}"),
        ]);
    }
    std::fs::write(dir.join("ext-good.cnf"), "subjectAltName=DNS:probe.test").unwrap();
    std::fs::write(dir.join("ext-wrong.cnf"), "subjectAltName=DNS:wrong.test").unwrap();
    // Minimal openssl CA database for backdated signing.
    std::fs::create_dir_all(dir.join("cadb/newcerts")).unwrap();
    std::fs::write(dir.join("cadb/index.txt"), "").unwrap();
    std::fs::write(dir.join("cadb/serial"), "1000").unwrap();
    std::fs::write(
        dir.join("ca.cnf"),
        "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = cadb/index.txt\n\
         new_certs_dir = cadb/newcerts\ncertificate = ca.crt\nprivate_key = ca.key\n\
         serial = cadb/serial\ndefault_md = sha256\ndefault_days = 10\npolicy = policy_any\n\
         unique_subject = no\n[ policy_any ]\ncommonName = supplied\n\
         [ req ]\ndistinguished_name = req_dn\n[ req_dn ]\n",
    )
    .unwrap();
    let sign = |csr: &str, out: &str, ext: &str, extra: &[&str]| {
        let mut args = vec![
            "ca", "-batch", "-config", "ca.cnf", "-in", csr, "-out", out, "-extfile", ext,
        ];
        args.extend_from_slice(extra);
        run(&args);
    };
    sign("leaf.csr", "leaf.crt", "ext-good.cnf", &[]);
    sign("wrong.csr", "wrong.crt", "ext-wrong.cnf", &[]);
    // Properly CA-signed but already expired (proves the checkend stage,
    // not a signature failure: the TLS handshake below uses leaf.crt).
    sign(
        "old.csr",
        "old-expired.crt",
        "ext-good.cnf",
        &["-startdate", "260101000000Z", "-enddate", "260102000000Z"],
    );
    TlsFixture { dir }
}

const TLS_SERVER_PY: &str = r#"
import socket, ssl, sys
port_file, cert, key, mode = sys.argv[1:5]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0))
srv.listen(16)
open(port_file, 'w').write(str(srv.getsockname()[1]))
if mode == 'deny403':
    body = b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
elif mode == 'ok200':
    body = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
else:
    body = None
while True:
    conn, _ = srv.accept()
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        tls.settimeout(10)
        try:
            data = tls.recv(4096)
        except Exception:
            data = b''
        if mode == 'hold' and data:
            import time as _t
            _t.sleep(60)
        elif body is not None:
            try:
                tls.sendall(body)
            except Exception:
                pass
        try:
            tls.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        tls.close()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
"#;

struct TlsServer {
    child: std::process::Child,
    port: u16,
}

fn start_tls_server(dir: &std::path::Path, cert: &str, key: &str, mode: &str) -> TlsServer {
    let py = dir.join("tls-server.py");
    if !py.exists() {
        std::fs::write(&py, TLS_SERVER_PY).unwrap();
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let port_file = dir.join(format!("port-{mode}-{}-{nanos}.txt", std::process::id()));
    let _ = std::fs::remove_file(&port_file);
    let mut child = Command::new("python3")
        .args([
            py.to_str().unwrap(),
            port_file.to_str().unwrap(),
            cert,
            key,
            mode,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("python3 TLS server spawns");
    // Wait for the ephemeral port (bounded: never hang the suite).
    let mut port = 0u16;
    for _ in 0..100 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if let Ok(t) = std::fs::read_to_string(&port_file)
            && let Ok(p) = t.trim().parse::<u16>()
        {
            port = p;
            break;
        }
        if child
            .try_wait()
            .expect("server liveness readable")
            .is_some()
        {
            panic!("TLS server died before publishing its port");
        }
    }
    assert!(port != 0, "TLS server published no port");
    TlsServer { child, port }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn closed_port() -> u16 {
    let s = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback binds");
    let port = s.local_addr().unwrap().port();
    drop(s);
    port
}

/// Render the real versitygw host probe against a fixture LE dir.
fn render_case(fx: &TlsFixture, case: &str, chain_src: &str, cert_src: &str, port: u16) -> String {
    let decl = load_declaration("versitygw").expect("versitygw contract loads");
    let le = fx.dir.join(case);
    let sub = le.join("versitygw");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(fx.dir.join(chain_src), sub.join("chain.pem")).unwrap();
    std::fs::copy(fx.dir.join(cert_src), sub.join("cert.pem")).unwrap();
    let params = params_with(
        &decl,
        &[
            ("s3_fqdn", "probe.test"),
            ("le_host_dir", le.to_str().unwrap()),
        ],
    );
    render_probe_script(&decl, &params, "127.0.0.1", port as u64, "command").expect("probe renders")
}

#[test]
fn host_probe_passes_real_tls_403_and_fails_closed_on_all_negatives() {
    // Serialized: every subcase writes/reads the fixed /tmp probe CA
    // bundle path, and the hanging subcase takes ~10s by design.
    let fx = build_tls_fixture("tls-matrix");
    let leaf = fx.dir.join("leaf.crt").to_str().unwrap().to_string();
    let leaf_key = fx.dir.join("leaf.key").to_str().unwrap().to_string();
    let wrong = fx.dir.join("wrong.crt").to_str().unwrap().to_string();
    let wrong_key = fx.dir.join("wrong.key").to_str().unwrap().to_string();

    // 1. pass: trusted chain, matching SAN, S3 answers 403.
    let srv = start_tls_server(&fx.dir, &leaf, &leaf_key, "deny403");
    let script = render_case(&fx, "pass", "ca.crt", "leaf.crt", srv.port);
    run_host_probe_script(&script)
        .unwrap_or_else(|e| panic!("valid TLS 403 must pass the host probe: {e}"));
    drop(srv);

    // 2. cert mismatch: same CA, SAN for another name.
    let srv = start_tls_server(&fx.dir, &wrong, &wrong_key, "deny403");
    let script = render_case(&fx, "mismatch", "ca.crt", "leaf.crt", srv.port);
    let err = run_host_probe_script(&script).expect_err("wrong-SAN cert must fail");
    assert!(!err.is_empty(), "mismatch failure must not be silent");
    drop(srv);

    // 3. anonymous 200: TLS fine, but the bucket answers 200 without
    // credentials — fail closed (anonymous access), never success.
    let srv = start_tls_server(&fx.dir, &leaf, &leaf_key, "ok200");
    let script = render_case(&fx, "anon200", "ca.crt", "leaf.crt", srv.port);
    let err = run_host_probe_script(&script).expect_err("anonymous 200 must fail closed");
    assert!(!err.is_empty(), "anon-200 failure must not be silent");
    drop(srv);

    // 4. refused: nothing listens — fail, never success.
    let script = render_case(&fx, "refused", "ca.crt", "leaf.crt", closed_port());
    let err = run_host_probe_script(&script).expect_err("refused connection must fail");
    assert!(!err.is_empty(), "refused failure must not be silent");

    // 5. silent hold: the peer accepts and never answers — the probe
    // must time out (~10s s_client bound) rather than hang the switch.
    let srv = start_tls_server(&fx.dir, &leaf, &leaf_key, "hold");
    let script = render_case(&fx, "hold", "ca.crt", "leaf.crt", srv.port);
    let err = run_host_probe_script(&script).expect_err("silent peer must time out loud");
    assert!(!err.is_empty(), "timeout failure must not be silent");
    drop(srv);

    // 6. expired bundle leaf: TLS itself is fresh (leaf.crt), but the
    // on-disk cert.pem is expired — the checkend stage must fail.
    let srv = start_tls_server(&fx.dir, &leaf, &leaf_key, "deny403");
    let script = render_case(&fx, "expired", "ca.crt", "old-expired.crt", srv.port);
    let err = run_host_probe_script(&script).expect_err("expired leaf must fail");
    assert!(!err.is_empty(), "expiry failure must not be silent");
    drop(srv);

    let _ = std::fs::remove_dir_all(&fx.dir);
}
