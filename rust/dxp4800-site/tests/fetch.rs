//! Fixture tests for the site fetcher, ported from
//! `tests/test-site-fetch.py` (no root, no outside network).
//!
//! API + tarball are stubbed with a localhost HTTP server
//! (DXP4800_GITHUB_API with DXP4800_ALLOW_ENV=1).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dxp4800-site-fetch"))
}

struct Stub {
    base: String,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Stub {
    fn start(tarball: Vec<u8>, sha: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits2 = hits.clone();
        let tarball = std::sync::Arc::new(tarball);
        let sha = sha.to_string();
        let tarball2 = tarball.clone();
        let sha2 = sha.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(200) {
                let Ok(stream) = stream else { break };
                let hits = hits2.clone();
                let tarball = tarball2.clone();
                let sha = sha2.clone();
                std::thread::spawn(move || handle(stream, &hits, &tarball, &sha));
            }
        });
        Self { base, hits }
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
}

fn read_line_capped(reader: &mut BufReader<std::net::TcpStream>) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        _ => Some(line),
    }
}

fn handle(mut stream: std::net::TcpStream, hits: &Mutex<Vec<String>>, tarball: &[u8], sha: &str) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let request = match read_line_capped(&mut reader) {
        Some(l) => l,
        None => return,
    };
    let mut parts = request.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    let mut auth = String::new();
    loop {
        let line = match read_line_capped(&mut reader) {
            Some(l) => l,
            None => return,
        };
        let t = line.trim_end().to_string();
        if t.is_empty() {
            break;
        }
        // Header names are case-insensitive (ureq sends lowercase);
        // values keep their original case.
        let tl = t.to_ascii_lowercase();
        if let Some(v) = tl.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if tl.starts_with("authorization:")
            && let Some(v) = t.split_once(':')
        {
            auth = v.1.trim().to_string();
        }
    }
    if content_length > 0 {
        let mut rest = vec![0u8; content_length.min(1 << 20)];
        let _ = reader.read_exact(&mut rest);
    }
    {
        let mut h = hits.lock().unwrap();
        if path.contains("/access_tokens") {
            assert!(auth.starts_with("Bearer "), "JWT missing");
            h.push(format!("POST {path}"));
        } else {
            h.push(format!("GET {path}"));
        }
    }
    let (status, body, ctype): (u16, Vec<u8>, &str) = if path.contains("/access_tokens") {
        (
            200,
            br#"{"token": "test-token"}"#.to_vec(),
            "application/json",
        )
    } else if path.contains("/repos/") && path.contains("/commits/") {
        (
            200,
            format!(r#"{{"sha": "{sha}"}}"#).into_bytes(),
            "application/json",
        )
    } else if path.contains("/tarball/") {
        assert_eq!(auth, "Bearer test-token", "installation token missing");
        (200, tarball.to_vec(), "application/octet-stream")
    } else {
        (404, b"{}".to_vec(), "application/json")
    };
    let head = format!(
        "HTTP/1.1 {status} x\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
}

fn make_tarball(members: &[(&str, &str)]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::Builder;
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = Builder::new(enc);
    for (name, content) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(
            &mut header,
            format!("repo-abc123/{name}"),
            content.as_bytes(),
        )
        .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn gen_rsa_key(path: &Path) {
    let out = std::process::Command::new("openssl")
        .args(["genrsa", "-out", &path.to_string_lossy(), "2048"])
        .output()
        .unwrap();
    assert!(out.status.success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct Env {
    dir: PathBuf,
    user: PathBuf,
}

impl Env {
    fn fresh(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fetch-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let user = dir.join("user-persist");
        std::fs::create_dir_all(user.join("secrets")).unwrap();
        let key = user.join("secrets/github-app.key");
        // The key file must exist for the fetcher config, but the path is
        // not asserted on afterwards.
        gen_rsa_key(&key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self { dir, user }
    }

    fn write_site_yaml(&self, repo: &str, gitref: &str) -> PathBuf {
        let path = self.dir.join(format!("site-{}.yaml", std::process::id()));
        std::fs::write(
            &path,
            format!("fetch:\n  repo: {repo}\n  ref: {gitref}\n  installation_id: 1\n  app_id: 2\n"),
        )
        .unwrap();
        path
    }

    fn run_with_env(
        &self,
        stub: Option<&Stub>,
        site_yaml: &Path,
        extra: &[(&str, &str)],
    ) -> (i32, String) {
        let mut cmd = std::process::Command::new(bin());
        cmd.arg("--site-yaml")
            .arg(site_yaml)
            .arg("--user-persist")
            .arg(&self.user)
            .arg("--defaults")
            .arg(self.dir.join("nope"))
            .arg("--state-dir")
            .arg(self.dir.join("state"));
        cmd.env("DXP4800_ALLOW_ENV", "1");
        for (k, v) in extra {
            cmd.env(k, v);
        }
        if let Some(s) = stub {
            cmd.env("DXP4800_GITHUB_API", &s.base);
        }
        let out = cmd.output().unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(99), text)
    }

    fn run(&self, stub: Option<&Stub>, site_yaml: &Path) -> (i32, String) {
        let mut cmd = std::process::Command::new(bin());
        cmd.arg("--site-yaml")
            .arg(site_yaml)
            .arg("--user-persist")
            .arg(&self.user)
            .arg("--defaults")
            .arg(self.dir.join("nope"))
            .arg("--state-dir")
            .arg(self.dir.join("state"));
        cmd.env("DXP4800_ALLOW_ENV", "1");
        if let Some(s) = stub {
            cmd.env("DXP4800_GITHUB_API", &s.base);
        }
        let out = cmd.output().unwrap();
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().unwrap_or(99), text)
    }
}

fn staged_doc() -> &'static str {
    r#"schema_version: 1
pause: false
system:
  hostname: sitehost01
  timezone: Asia/Tokyo
  admin: {user: siteadmin, ssh_key_ref: admin.pub}
  network:
    interfaces:
      lan0: {address: 203.0.113.12/24, gateway: 203.0.113.1, dns: [203.0.113.1]}
  zfs_arc_max: 2147483648
  zram_size_mb: 4096
storage: {pools: [tank], mountpoints: [/mnt/tank]}
base_image: {release: v0.1.0-alpha.13}
healthchecks_url: https://hc-ping.com/00000000-0000-0000-0000-000000000000
reboot_policy: manual
fetch: {repo: o/r, ref: main, on_calendar: hourly, installation_id: 1, app_id: 2}
apps: []
maintenance:
  smart: {on_calendar: daily, on_boot: true, warn_pending: 1, warn_reallocated: 1, warn_uncorrectable: 1}
  scrub: {on_calendar: 'Sun *-*-1..7 02:00:00'}
  backup: {on_calendar: daily}
  tempmon: {interval: 5min, drive_warn_c: 50, cpu_warn_c: 85}
  fan_min_rpm: 500
notify: {secrets_ref: secrets/notify.sops.yaml}
prune: {disk_pressure_threshold_percent: 85}
"#
}

#[test]
fn allowlist() {
    use dxp4800_site::fetch::allowed_member;
    assert_eq!(allowed_member("x/site.yaml").as_deref(), Some("site.yaml"));
    assert_eq!(allowed_member("x/admin.pub").as_deref(), Some("admin.pub"));
    assert_eq!(
        allowed_member("x/zfs/datasets.yaml").as_deref(),
        Some("zfs/datasets.yaml")
    );
    assert_eq!(
        allowed_member("x/zfs/snapshot-policy.yaml").as_deref(),
        Some("zfs/snapshot-policy.yaml")
    );
    assert_eq!(
        allowed_member("x/secrets/notify.sops.yaml").as_deref(),
        Some("secrets/notify.sops.yaml")
    );
    assert_eq!(allowed_member("x/zfs/README.md"), None);
    assert_eq!(allowed_member("x/deploy.sh"), None);
    assert_eq!(allowed_member("x/services/a.sh"), None);
    assert_eq!(allowed_member("x/secrets/plain.env"), None);
    assert_eq!(allowed_member("x/secrets/a/b.sops.yaml"), None);
    assert_eq!(allowed_member("top-only"), None);
}

#[test]
fn extract_skips_code_and_evil() {
    use dxp4800_site::fetch::extract_allowlisted;
    let dir = std::env::temp_dir().join(format!("fetch-extract-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Build the tarball with an explicit traversal entry. The `tar`
    // crate refuses to *write* `..` names, so the hostile member is laid
    // down as a raw ustar block (exactly what a hostile snapshot would
    // carry on the wire).
    fn raw_member(name: &str, content: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(format!("{:07o}\0", 0o644).as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
        hdr[136..144].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar ");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        hdr[136..144].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = hdr.to_vec();
        out.extend_from_slice(content);
        while out.len() % 512 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::Builder;
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = Builder::new(enc);
    for (name, content) in [
        ("repo-1/site.yaml", "schema_version: 1\n"),
        ("repo-1/deploy.sh", "evil\n"),
        ("repo-1/zfs/datasets.yaml", "pool: tank\n"),
        ("repo-1/zfs/README.md", "docs\n"),
        ("repo-1/secrets/notify.sops.yaml", "ENC[x]\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, content.as_bytes())
            .unwrap();
    }
    let mut gz = tar.into_inner().unwrap();
    use std::io::Write as _;
    gz.write_all(&raw_member("repo-1/../escape", b"evil\n"))
        .unwrap();
    let bytes = gz.finish().unwrap();
    let tarball = dir.join("s.tar.gz");
    std::fs::write(&tarball, &bytes).unwrap();
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let mut placed = extract_allowlisted(&tarball, &staging).unwrap();
    placed.sort();
    assert_eq!(
        placed,
        vec!["secrets/notify.sops.yaml", "site.yaml", "zfs/datasets.yaml"]
    );
    assert!(staging.join("zfs/datasets.yaml").is_file());
    assert!(!dir.join("escape").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mint_jwt_shape() {
    let dir = std::env::temp_dir().join(format!("fetch-jwt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("k.key");
    gen_rsa_key(&key);
    let token = dxp4800_site::fetch::mint_jwt(&key, "Iv1.test").unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    use base64::Engine as _;
    let depad = |s: &str| s.trim_end_matches('=').to_string();
    let header: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(depad(parts[0]))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["alg"], serde_json::json!("RS256"));
    let payload: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(depad(parts[1]))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload["iss"], serde_json::json!("Iv1.test"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn key_mode_refused() {
    let dir = std::env::temp_dir().join(format!("fetch-keymode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("k.key");
    gen_rsa_key(&key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(dxp4800_site::fetch::check_key(&key).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defaults_empty_repo_idle() {
    let env = Env::fresh("idle");
    let defaults = env.dir.join("defaults");
    std::fs::write(&defaults, "repo: \nref: main\non_calendar: hourly\n").unwrap();
    let mut cmd = std::process::Command::new(bin());
    cmd.arg("--site-yaml")
        .arg(env.dir.join("nope.yaml"))
        .arg("--user-persist")
        .arg(&env.user)
        .arg("--defaults")
        .arg(&defaults)
        .arg("--state-dir")
        .arg(env.dir.join("state"));
    cmd.env("DXP4800_ALLOW_ENV", "1");
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn end_to_end_and_idempotent() {
    let env = Env::fresh("e2e");
    let members = [
        ("site.yaml", staged_doc().to_string()),
        ("admin.pub", "ssh-ed25519 AAA test\n".to_string()),
        ("deploy.sh", "evil-sh\n".to_string()),
        ("notify-send.py", "evil-py\n".to_string()),
        ("secrets/notify.sops.yaml", "ENC[x]\n".to_string()),
        ("secrets/plain.env", "SECRET=1\n".to_string()),
    ];
    let refs: Vec<(&str, &str)> = members.iter().map(|(a, b)| (*a, b.as_str())).collect();
    let tarball = make_tarball(&refs);
    let mut hasher = Sha1::default();
    hasher.update(&tarball);
    let sha = hex20(&hasher.finalize());
    let api = Stub::start(tarball, &sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    let (rc, _out) = env.run(Some(&api), &site_yaml);
    assert_eq!(rc, 0);
    assert!(
        std::fs::read_to_string(env.user.join("site.yaml"))
            .unwrap()
            .contains("schema_version")
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        sha
    );
    assert!(!env.user.join("deploy.sh").exists());
    assert!(!env.user.join("secrets/plain.env").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(env.user.join("secrets/notify.sops.yaml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let hits_before = api.hits().len();
    let (rc, _out) = env.run(Some(&api), &site_yaml);
    assert_eq!(rc, 0);
    assert!(
        api.hits()[hits_before..]
            .iter()
            .any(|h| h.contains("commits"))
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn sha_match_with_a_missing_file_repairs_the_snapshot() {
    let env = Env::fresh("repair");
    let members = [
        ("site.yaml", staged_doc()),
        ("admin.pub", "ssh-ed25519 AAA repair\n"),
    ];
    let tarball = make_tarball(&members);
    let mut hasher = Sha1::default();
    hasher.update(&tarball);
    let sha = hex20(&hasher.finalize());
    let api = Stub::start(tarball, &sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    assert_eq!(env.run(Some(&api), &site_yaml).0, 0);
    std::fs::remove_file(env.user.join("admin.pub")).unwrap();
    let hits_before = api.hits().len();
    let (rc, out) = env.run(Some(&api), &site_yaml);
    assert_eq!(rc, 0, "{out}");
    assert!(
        env.user.join("admin.pub").is_file(),
        "missing file repaired"
    );
    assert!(
        out.contains("SHA matches but local files need repair"),
        "repair path not taken: {out}"
    );
    assert!(
        api.hits()[hits_before..]
            .iter()
            .any(|h| h.contains("/tarball/")),
        "repair must re-download the snapshot"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn repo_deleted_file_is_pruned_from_user_persist() {
    let env = Env::fresh("prune");
    let first = make_tarball(&[
        ("site.yaml", staged_doc()),
        ("zfs/datasets.yaml", "pool: tank\n"),
    ]);
    let mut hasher = Sha1::default();
    hasher.update(&first);
    let sha1 = hex20(&hasher.finalize());
    let api1 = Stub::start(first, &sha1);
    let site_yaml = env.write_site_yaml("o/r", "main");
    assert_eq!(env.run(Some(&api1), &site_yaml).0, 0);
    assert!(env.user.join("zfs/datasets.yaml").is_file());
    // The next commit deletes the dataset file.
    let second = make_tarball(&[("site.yaml", staged_doc())]);
    let mut hasher = Sha1::default();
    hasher.update(&second);
    let sha2 = hex20(&hasher.finalize());
    let api2 = Stub::start(second, &sha2);
    let (rc, out) = env.run(Some(&api2), &site_yaml);
    assert_eq!(rc, 0, "{out}");
    assert!(
        !env.user.join("zfs/datasets.yaml").exists(),
        "repo-deleted allowlisted file must be pruned: {out}"
    );
    assert!(
        out.contains("removed repo-deleted file: zfs/datasets.yaml"),
        "prune must be logged loudly: {out}"
    );
    assert!(
        env.user.join("site.yaml").is_file(),
        "site.yaml is never pruned"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn unparseable_snapshot_is_refused_and_live_declaration_kept() {
    let env = Env::fresh("bad-yaml");
    let good = make_tarball(&[("site.yaml", staged_doc())]);
    let mut hasher = Sha1::default();
    hasher.update(&good);
    let sha_good = hex20(&hasher.finalize());
    let api1 = Stub::start(good, &sha_good);
    let site_yaml = env.write_site_yaml("o/r", "main");
    assert_eq!(env.run(Some(&api1), &site_yaml).0, 0);
    let live = std::fs::read(env.user.join("site.yaml")).unwrap();
    // Duplicate key: the snapshot must be rejected before any install.
    let bad = make_tarball(&[(
        "site.yaml",
        "schema_version: 1\nschema_version: 2\npause: false\n",
    )]);
    let mut hasher = Sha1::default();
    hasher.update(&bad);
    let sha_bad = hex20(&hasher.finalize());
    let api2 = Stub::start(bad, &sha_bad);
    let (rc, out) = env.run(Some(&api2), &site_yaml);
    assert_ne!(rc, 0, "unparseable snapshot must fail: {out}");
    assert!(
        out.contains("duplicate key") && out.contains("keeping live declaration"),
        "rejection must be loud and keep the live file: {out}"
    );
    assert_eq!(
        std::fs::read(env.user.join("site.yaml")).unwrap(),
        live,
        "the live declaration must not be replaced by a broken snapshot"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        sha_good,
        "a rejected snapshot must not advance the SHA marker"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

// Minimal SHA-1 (test-only helper; production uses SHA-256).
#[test]
fn forward_key_deletion_with_future_schema_is_staged_without_deadlock() {
    let env = Env::fresh("forward-key-delete");
    let mut doc = staged_doc().replace("schema_version: 1", "schema_version: 2");
    doc = doc.replace("prune: {disk_pressure_threshold_percent: 85}\n", "");
    let tarball = make_tarball(&[("site.yaml", doc.as_str())]);
    let mut hasher = Sha1::default();
    hasher.update(&tarball);
    let sha = hex20(&hasher.finalize());
    let api = Stub::start(tarball, &sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    let (rc, out) = env.run(Some(&api), &site_yaml);
    assert_eq!(
        rc, 0,
        "key-deletion evolution must not deadlock fetch: {out}"
    );
    let staged = std::fs::read_to_string(env.user.join("site.yaml")).unwrap();
    assert!(
        !staged.contains("prune:"),
        "deleted key stays deleted: {staged}"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn partial_install_failure_rolls_back_every_file_and_sha_marker() {
    let env = Env::fresh("txn-rollback");
    let old_doc = staged_doc();
    let old_members = [
        ("site.yaml", old_doc.to_string()),
        ("admin.pub", "ssh-ed25519 OLDKEY\n".to_string()),
        ("secrets/notify.sops.yaml", "ENC[OLD]\n".to_string()),
    ];
    let old_refs: Vec<(&str, &str)> = old_members.iter().map(|(a, b)| (*a, b.as_str())).collect();
    let old_tar = make_tarball(&old_refs);
    let mut h = Sha1::default();
    h.update(&old_tar);
    let old_sha = hex20(&h.finalize());
    let api1 = Stub::start(old_tar, &old_sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    assert_eq!(env.run(Some(&api1), &site_yaml).0, 0);
    let old_site = std::fs::read(env.user.join("site.yaml")).unwrap();
    let old_key = std::fs::read(env.user.join("admin.pub")).unwrap();
    // Block creation of zfs/ (a file at that path): zfs/datasets.yaml is
    // last in sorted install order, so earlier files would already have
    // been replaced if the transaction did not roll back.
    std::fs::write(env.user.join("zfs"), "not a directory\n").unwrap();
    let new_doc = staged_doc().replace("hostname: sitehost01", "hostname: sitehost02");
    let new_tar = make_tarball(&[
        ("site.yaml", new_doc.as_str()),
        ("admin.pub", "ssh-ed25519 NEWKEY\n"),
        ("secrets/notify.sops.yaml", "ENC[NEW]\n"),
        ("zfs/datasets.yaml", "pool: tank\n"),
    ]);
    let mut h = Sha1::default();
    h.update(&new_tar);
    let new_sha = hex20(&h.finalize());
    let api2 = Stub::start(new_tar, &new_sha);
    let (rc, out) = env.run(Some(&api2), &site_yaml);
    assert_ne!(rc, 0, "install failure must fail loud: {out}");
    assert!(
        out.contains("rolled back"),
        "rollback must be reported: {out}"
    );
    assert_eq!(std::fs::read(env.user.join("site.yaml")).unwrap(), old_site);
    assert_eq!(std::fs::read(env.user.join("admin.pub")).unwrap(), old_key);
    assert_eq!(
        std::fs::read_to_string(env.user.join("secrets/notify.sops.yaml")).unwrap(),
        "ENC[OLD]\n"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        old_sha,
        "failed transaction must not advance .site-sha"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

struct Sha1 {
    h: [u32; 5],
    buf: Vec<u8>,
    len: u64,
}
impl Default for Sha1 {
    fn default() -> Self {
        Self {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: Vec::new(),
            len: 0,
        }
    }
}
impl Sha1 {
    fn update(&mut self, data: &[u8]) {
        self.len += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 64 {
            let block: Vec<u8> = self.buf.drain(..64).collect();
            Self::compress(&mut self.h, &block);
        }
    }
    fn finalize(mut self) -> [u8; 20] {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.buf.len() % 64 != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 20];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
    fn compress(h: &mut [u32; 5], b: &[u8]) {
        let mut w = [0u32; 80];
        for (i, c) in b.as_chunks::<4>().0.iter().enumerate().take(16) {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | ((!b) & d), 0x5A827999),
                20..40 => (b ^ c ^ d, 0x6ED9EBA1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
}
fn hex20(bytes: &[u8; 20]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn quarantined_declaration_generation_is_not_staged() {
    let env = Env::fresh("quarantine-decl");
    let doc = staged_doc();
    let yaml_sha = dxp4800_core::sha256_hex_bytes(doc.as_bytes());
    let state = env.dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join(format!("quarantine-decl-{}.json", &yaml_sha[..12])),
        "{\"reason\":\"full validation failed\"}",
    )
    .unwrap();
    let tarball = make_tarball(&[("site.yaml", doc)]);
    let git_sha = "b".repeat(40);
    let stub = Stub::start(tarball, &git_sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    let (rc, out) = env.run(Some(&stub), &site_yaml);
    assert_ne!(rc, 0, "quarantined declaration must not be staged: {out}");
    assert!(out.contains("quarantined"), "{out}");
    assert!(
        !env.user.join("site.yaml").exists(),
        "live declaration must not be replaced by quarantined generation"
    );
    assert!(
        !env.user.join(".site-sha").exists(),
        "fetch marker must not advance for quarantined generation"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn forward_compatible_schema_version_and_nested_unknown_is_staged() {
    let env = Env::fresh("forward-schema");
    let mut doc = staged_doc().replace("schema_version: 1", "schema_version: 2");
    doc.push_str("\n# nested unknown key in future schema\n");
    doc = doc.replace(
        "  zfs_arc_max: 2147483648",
        "  zfs_arc_max: 2147483648\n  future_nested_knob: {enabled: true}",
    );
    let tarball = make_tarball(&[("site.yaml", doc.as_str())]);
    let mut hasher = Sha1::default();
    hasher.update(&tarball);
    let sha = hex20(&hasher.finalize());
    let api = Stub::start(tarball, &sha);
    let site_yaml = env.write_site_yaml("o/r", "main");
    let (rc, out) = env.run(Some(&api), &site_yaml);
    assert_eq!(
        rc, 0,
        "future schema + nested unknown must stage for newer Base: {out}"
    );
    assert!(env.user.join("site.yaml").is_file());
    let staged = std::fs::read_to_string(env.user.join("site.yaml")).unwrap();
    assert!(
        staged.contains("future_nested_knob"),
        "unknown nested key preserved verbatim: {staged}"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        sha
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn unknown_key_does_not_hide_schema_or_base_image_corruption() {
    let env = Env::fresh("forward-corrupt-base");
    let site_yaml = env.write_site_yaml("o/r", "main");
    for bad_doc in [
        staged_doc().replace(
            "base_image: {release: v0.1.0-alpha.13}",
            "base_image: {release: not-a-release}",
        ) + "future_top_key: true\n",
        staged_doc().replace("schema_version: 1", "schema_version: 0") + "future_top_key: true\n",
        staged_doc().replace(
            "base_image: {release: v0.1.0-alpha.13}",
            "base_image: {release: v0.1.0-alpha.13, sha256: nothex}",
        ) + "future_top_key: true\n",
    ] {
        let tarball = make_tarball(&[("site.yaml", bad_doc.as_str())]);
        let mut hasher = Sha1::default();
        hasher.update(&tarball);
        let sha = hex20(&hasher.finalize());
        let api = Stub::start(tarball, &sha);
        let (rc, out) = env.run(Some(&api), &site_yaml);
        assert_ne!(rc, 0, "invalid bootstrap with unknown key must fail: {out}");
        assert!(
            out.contains("bootstrap schema") || out.contains("schema_version"),
            "failure must name the bootstrap/schema error, not swallow it: {out}"
        );
        assert!(
            !env.user.join("site.yaml").exists(),
            "rejected forward snapshot must not replace live declaration"
        );
    }
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn fetch_rejects_release_downgrade_even_with_unknown_key() {
    let env = Env::fresh("downgrade");
    let site_yaml = env.write_site_yaml("o/r", "main");
    let old = make_tarball(&[("site.yaml", staged_doc())]);
    let mut h = Sha1::default();
    h.update(&old);
    let sha_old = hex20(&h.finalize());
    let api_old = Stub::start(old, &sha_old);
    assert_eq!(env.run(Some(&api_old), &site_yaml).0, 0);
    let live_before = std::fs::read(env.user.join("site.yaml")).unwrap();
    let mut down = staged_doc()
        .replace(
            "base_image: {release: v0.1.0-alpha.13}",
            "base_image: {release: v0.1.0-alpha.12}",
        )
        .replace("schema_version: 1", "schema_version: 2");
    down.push_str("future_top_key: true\n");
    let tar_down = make_tarball(&[("site.yaml", down.as_str())]);
    let mut h = Sha1::default();
    h.update(&tar_down);
    let sha_down = hex20(&h.finalize());
    let api_down = Stub::start(tar_down, &sha_down);
    let (rc, out) = env.run(Some(&api_down), &site_yaml);
    assert_ne!(rc, 0, "downgrade must be rejected: {out}");
    assert!(out.contains("downgrade"), "downgrade reason missing: {out}");
    assert_eq!(
        std::fs::read(env.user.join("site.yaml")).unwrap(),
        live_before,
        "downgrade must keep live declaration"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn crash_mid_install_recovers_old_snapshot_then_applies_new_completely() {
    let env = Env::fresh("crash-txn");
    let site_yaml = env.write_site_yaml("o/r", "main");
    let old_doc = staged_doc();
    let old_tar = make_tarball(&[
        ("site.yaml", old_doc),
        ("admin.pub", "ssh-ed25519 OLDKEY crash\n"),
        ("zfs/datasets.yaml", "pool: tank\n# old\n"),
    ]);
    let mut h = Sha1::default();
    h.update(&old_tar);
    let old_sha = hex20(&h.finalize());
    let api_old = Stub::start(old_tar, &old_sha);
    assert_eq!(env.run(Some(&api_old), &site_yaml).0, 0);
    let new_doc = staged_doc().replace("hostname: sitehost01", "hostname: sitehost02");
    let new_tar = make_tarball(&[
        ("site.yaml", new_doc.as_str()),
        ("admin.pub", "ssh-ed25519 NEWKEY crash\n"),
        ("zfs/datasets.yaml", "pool: tank\n# new\n"),
    ]);
    let mut h = Sha1::default();
    h.update(&new_tar);
    let new_sha = hex20(&h.finalize());
    let api_new = Stub::start(new_tar, &new_sha);
    // Abrupt crash after the first live file rename: no in-process rollback.
    let (rc, _out) = env.run_with_env(
        Some(&api_new),
        &site_yaml,
        &[("DXP4800_FETCH_CRASH_AFTER_FILE", "1")],
    );
    assert_eq!(rc, 99, "simulated crash hook must exit 99");
    assert!(
        env.user.join(".fetch-txn/journal.json").is_file(),
        "durable journal must survive crash"
    );
    // Next startup recovery restores the COMPLETE old snapshot (no partial
    // mix); prove it before doing another fetch.
    dxp4800_site::fetch::recover_interrupted_transaction(&env.user).unwrap();
    assert_eq!(
        std::fs::read(env.user.join("site.yaml")).unwrap(),
        old_doc.as_bytes()
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("admin.pub")).unwrap(),
        "ssh-ed25519 OLDKEY crash\n"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("zfs/datasets.yaml")).unwrap(),
        "pool: tank\n# old\n"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        old_sha
    );
    assert!(!env.user.join(".fetch-txn").exists());
    // A later normal fetch applies the new snapshot completely.
    let (rc2, out2) = env.run(Some(&api_new), &site_yaml);
    assert_eq!(rc2, 0, "{out2}");
    assert_eq!(
        std::fs::read_to_string(env.user.join("admin.pub")).unwrap(),
        "ssh-ed25519 NEWKEY crash\n"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("zfs/datasets.yaml")).unwrap(),
        "pool: tank\n# new\n"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha"))
            .unwrap()
            .trim(),
        new_sha
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn fetch_rejects_incomparable_release_comparison_cell() {
    let env = Env::fresh("incomparable");
    let site_yaml = env.write_site_yaml("o/r", "main");
    // Live declaration has a malformed/unparseable release; the fetched
    // staged declaration must not silently bypass downgrade protection
    // just because compare_releases returns None.
    let live = staged_doc().replace(
        "base_image: {release: v0.1.0-alpha.13}",
        "base_image: {release: v0.1.x}",
    );
    std::fs::write(env.user.join("site.yaml"), &live).unwrap();
    let staged = staged_doc();
    let tarball = make_tarball(&[("site.yaml", staged)]);
    let mut h = Sha1::default();
    h.update(&tarball);
    let sha = hex20(&h.finalize());
    let api = Stub::start(tarball, &sha);
    let (rc, out) = env.run(Some(&api), &site_yaml);
    assert_ne!(rc, 0, "incomparable release must be rejected: {out}");
    assert!(
        out.contains("cannot be compared") || out.contains("incomparable"),
        "reason must name the comparison failure: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("site.yaml")).unwrap(),
        live,
        "incomparable snapshot must keep the live declaration"
    );
    assert!(
        !env.user.join(".site-sha").exists(),
        "incomparable snapshot must not advance .site-sha"
    );
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn journal_fsync_failure_refuses_partial_snapshot_acceptance() {
    let env = Env::fresh("fsync");
    let members1 = [
        ("site.yaml", staged_doc()),
        ("admin.pub", "ssh-ed25519 AAA old\n"),
    ];
    let tarball1 = make_tarball(&members1);
    let mut h1 = Sha1::default();
    h1.update(&tarball1);
    let sha1 = hex20(&h1.finalize());
    let api1 = Stub::start(tarball1, &sha1);
    let site_yaml = env.write_site_yaml("o/r", "main");
    let (rc, out) = env.run(Some(&api1), &site_yaml);
    assert_eq!(rc, 0, "{out}");
    let old_site = std::fs::read_to_string(env.user.join("site.yaml")).unwrap();
    let old_sha = std::fs::read_to_string(env.user.join(".site-sha")).unwrap();
    assert_eq!(old_sha.trim(), sha1);

    let new_doc = staged_doc().replace("sitehost01", "sitehost02");
    let members2 = [
        ("site.yaml", new_doc.as_str()),
        ("admin.pub", "ssh-ed25519 AAA new\n"),
    ];
    let tarball2 = make_tarball(&members2);
    let mut h2 = Sha1::default();
    h2.update(&tarball2);
    let sha2 = hex20(&h2.finalize());
    let api2 = Stub::start(tarball2, &sha2);
    let txn = env.user.join(".fetch-txn");
    let fail_spec = format!("dir:exact:{}", txn.display());
    let (rc2, out2) = env.run_with_env(
        Some(&api2),
        &site_yaml,
        &[("DXP4800_FETCH_FSYNC_FAIL", fail_spec.as_str())],
    );
    assert_ne!(
        rc2, 0,
        "journal durability failure must be non-success: {out2}"
    );
    assert!(
        out2.contains("journal durability unconfirmed")
            || out2.contains("refusing snapshot acceptance"),
        "fsync failure not loud: {out2}"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("site.yaml")).unwrap(),
        old_site,
        "partial new snapshot must not be accepted when journal durability is unconfirmed"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join(".site-sha")).unwrap(),
        old_sha,
        ".site-sha must remain on the old snapshot"
    );
    assert_eq!(
        std::fs::read_to_string(env.user.join("admin.pub")).unwrap(),
        "ssh-ed25519 AAA old\n"
    );
    assert!(!txn.exists(), "unconfirmed transaction dir must be cleaned");
    let _ = std::fs::remove_dir_all(&env.dir);
}
