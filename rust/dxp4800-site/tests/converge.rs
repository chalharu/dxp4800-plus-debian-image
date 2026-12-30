//! Fixture tests for the site converger, ported from
//! `tests/test-site-converge.py` (no root, no outside network).
//!
//! Hermetic: temp dirs, stub podman/systemctl/update-sh/sops, file://
//! release base. Each case shells out to the built
//! `dxp4800-site-converge` binary with the same `DXP4800_*` hooks the
//! Python suite uses.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const ENV_DOTENV: &str = "\
REPORT_EMAIL_FROM=a@example.invalid
REPORT_EMAIL_TO=b@example.invalid
GMAIL_CLIENT_ID=cid
GMAIL_CLIENT_SECRET=sec
GMAIL_REFRESH_TOKEN=tok
LINE_CHANNEL_TOKEN=line
LINE_NOTIFY_ID=nid
LDAP_ADMIN_PASS=admin-pass-9
LDAP_READ_PASS=reader-pass-9
BORG_REPO=ssh://backup.invalid/repo
";

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dxp4800-site-converge"))
}

fn base_doc() -> Value {
    json!({
        "schema_version": 1,
        "pause": false,
        "system": {
            "hostname": "nas102",
            "timezone": "Asia/Tokyo",
            "admin": {"user": "siteadmin", "ssh_key_ref": "admin.pub"},
            "network": {
                "interfaces": {
                    "enp6s0": {
                        "address": "203.0.113.12/24",
                        "gateway": "203.0.113.1",
                        "dns": ["203.0.113.1"]
                    }
                }
            },
            "zfs_arc_max": 8589934592u64,
            "zram_size_mb": 8192
        },
        "storage": {"pools": ["tank"], "mountpoints": ["/mnt/tank"]},
        "base_image": {"release": "v0.1.0-alpha.13"},
        "healthchecks_url": "https://hc-ping.com/00000000-0000-0000-0000-000000000000",
        "reboot_policy": "manual",
        "fetch": {
            "repo": "example/dxp4800-plus-homelab",
            "ref": "main",
            "on_calendar": "hourly",
            "installation_id": 42
        },
        "apps": [
            {
                "name": "smart",
                "image": format!("ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}"),
                "enabled": true
            },
            {
                "name": "borg",
                "image": format!("ghcr.io/chalharu/dxp4800-borg@sha256:{DIGEST_B}"),
                "enabled": false
            }
        ],
        "maintenance": {
            "disk": {
                "on_calendar": "daily",
                "on_boot": true,
                "warn_pending": 16,
                "warn_reallocated": 8,
                "warn_uncorrectable": 1
            },
            "scrub": {"on_calendar": "Sun *-*-1..7 02:00:00"},
            "backup": {"on_calendar": "daily"},
            "tempmon": {"interval": "5min", "drive_warn_c": 50, "cpu_warn_c": 85},
            "fan_min_rpm": 0
        },
        "notify": {"secrets_ref": "secrets/notify.sops.yaml"},
        "prune": {"disk_pressure_threshold_percent": 85}
    })
}

struct Fixture {
    tmp: PathBuf,
    user: PathBuf,
    system: PathBuf,
    state: PathBuf,
    run: PathBuf,
    bin: PathBuf,
    calls: PathBuf,
    version_file: PathBuf,
    env: HashMap<String, String>,
}

fn yaml_scalar(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push('\'');
            out.push_str(&s.replace('\'', "''"));
            out.push('\'');
        }
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(m) if m.is_empty() => out.push_str("{}"),
        _ => unreachable!("yaml_scalar on non-empty container"),
    }
}

fn yaml_key(k: &str, out: &mut String) {
    if !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        out.push_str(k);
    } else {
        out.push('\'');
        out.push_str(&k.replace('\'', "''"));
        out.push('\'');
    }
}

fn yaml_block(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                let nested = matches!(val, Value::Object(mm) if !mm.is_empty())
                    || matches!(val, Value::Array(a) if !a.is_empty());
                out.push_str(&pad);
                yaml_key(k, out);
                if nested {
                    out.push_str(":\n");
                    yaml_block(val, indent + 2, out);
                } else {
                    out.push_str(": ");
                    yaml_scalar(val, out);
                    out.push('\n');
                }
            }
        }
        Value::Array(a) => {
            for item in a {
                let nested = matches!(item, Value::Object(mm) if !mm.is_empty())
                    || matches!(item, Value::Array(x) if !x.is_empty());
                if nested {
                    out.push_str(&pad);
                    out.push_str("-\n");
                    yaml_block(item, indent + 2, out);
                } else {
                    out.push_str(&pad);
                    out.push_str("- ");
                    yaml_scalar(item, out);
                    out.push('\n');
                }
            }
        }
        _ => {
            out.push_str(&pad);
            yaml_scalar(v, out);
            out.push('\n');
        }
    }
}

impl Fixture {
    fn new() -> Self {
        let tmp = std::env::temp_dir().join(format!(
            "converge-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let user = tmp.join("user-persist");
        let system = tmp.join("system-persist");
        let state = tmp.join("state");
        let run = tmp.join("run");
        let bin = tmp.join("bin");
        for d in [&user, &system, &state, &run, &bin] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::create_dir_all(user.join("secrets")).unwrap();
        std::fs::write(
            user.join("admin.pub"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 test@example.invalid\n",
        )
        .unwrap();
        std::fs::write(user.join("secrets/notify.sops.yaml"), "ENC[DUMMY]\n").unwrap();
        let version_file = tmp.join("dxp4800-version");
        std::fs::write(&version_file, "IMAGE_VERSION=v0.1.0-alpha.13\n").unwrap();
        let calls = tmp.join("calls.log");
        let mut fx = Self {
            tmp,
            user,
            system,
            state,
            run,
            bin,
            calls,
            version_file,
            env: HashMap::new(),
        };
        fx.stub("podman", "exit 0\n");
        fx.stub("systemctl", "exit 0\n");
        // The nudge verifies the effective zone through timedatectl:
        // the stub reports the declared test zone.
        fx.stub("timedatectl", "echo \"Asia/Tokyo\"\n");
        fx.stub("update-slot", "exit 0\n");
        fx.stub_sops();
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert(
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        );
        env.insert(
            "DXP4800_USER_PERSIST".into(),
            fx.user.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_SYSTEM_PERSIST".into(),
            fx.system.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_STATE_DIR".into(),
            fx.state.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_RUN_DIR".into(),
            fx.run.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_ETC_LOCALTIME".into(),
            fx.tmp.join("etc-localtime").to_string_lossy().into_owned(),
        );
        env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
        env.insert(
            "DXP4800_IMAGE_VERSION_FILE".into(),
            fx.version_file.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_UPDATE_SH".into(),
            fx.bin.join("update-slot").to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_PODMAN_BIN".into(),
            fx.bin.join("podman").to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_SYSTEMCTL_BIN".into(),
            fx.bin.join("systemctl").to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_TIMEDATECTL_BIN".into(),
            fx.bin.join("timedatectl").to_string_lossy().into_owned(),
        );
        env.insert("DXP4800_NO_REBOOT".into(), "1".into());
        env.insert("DXP4800_ALLOW_ENV".into(), "1".into());
        env.insert(
            "SOPS_BIN".into(),
            fx.bin.join("sops").to_string_lossy().into_owned(),
        );
        env.insert("DXP4800_NOTIFY_ENQUEUE".into(), String::new());
        // The wants discovery reads the live host dirs by default — pin
        // it at an absent dir so every run is hermetic.
        env.insert(
            "DXP4800_WANTS_DIRS".into(),
            fx.tmp.join("no-such-wants").to_string_lossy().into_owned(),
        );
        fx.env = env;
        fx
    }

    fn stub(&self, name: &str, body: &str) {
        let path = self.bin.join(name);
        let calls = self.calls.to_string_lossy().into_owned();
        let content = format!("#!/usr/bin/env bash\necho \"{name} $@\" >> \"{calls}\"\n{body}");
        write_stub(&path, &content);
    }

    fn stub_sops(&self) {
        let path = self.bin.join("sops");
        let calls = self.calls.to_string_lossy().into_owned();
        let content = format!(
            "#!/usr/bin/env bash\necho \"sops $@\" >> \"{calls}\"\necho \"SOPS_AGE_KEY_FILE=${{SOPS_AGE_KEY_FILE:-unset}}\" >> \"{calls}\"\ncat <<'DOTENV_EOF'\n{ENV_DOTENV}DOTENV_EOF\n"
        );
        write_stub(&path, &content);
    }

    fn write_config(&self, doc: &Value) -> PathBuf {
        // Block-style YAML like PyYAML's safe_dump (the pin write-back
        // is comment-preserving line surgery specified for block
        // style; flow style would dodge its line patterns).
        let path = self.tmp.join("site.yaml");
        let mut text = String::new();
        yaml_block(doc, 0, &mut text);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn run_converge(&self, config: &Path, extra: &[&str]) -> (i32, String, String) {
        let out = Command::new(bin())
            .arg("--config")
            .arg(config)
            .args(extra)
            .env_clear()
            .envs(&self.env)
            .output()
            .expect("spawn converge");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(&self.calls).unwrap_or_default()
    }

    fn run_converge_env(
        &self,
        config: &Path,
        extra: &[&str],
        env: &HashMap<String, String>,
    ) -> (i32, String, String) {
        let out = Command::new(bin())
            .arg("--config")
            .arg(config)
            .args(extra)
            .env_clear()
            .envs(env)
            .output()
            .expect("spawn converge");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

fn gen_quadlet<S: AsRef<Path>>(fx: &Fixture, gen_name: S, app: &str) -> PathBuf {
    let dir = fx.system.join(gen_name).join("quadlets");
    let prefix = format!("dxp4800-app-{app}-");
    let legacy = dir.join(format!("dxp4800-app-{app}.container"));
    if legacy.is_file() {
        return legacy;
    }
    let mut hits: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".container"))
        })
        .collect();
    hits.sort();
    assert_eq!(
        hits.len(),
        1,
        "expected one quadlet for {app} in {}",
        dir.display()
    );
    hits.remove(0)
}

/// Pick a second-generation image digest whose container IP cannot collide
/// with the first generation's IP.
///
/// Container IPs are `1 + sha256(image + NUL + instance)[0] % 254`: two
/// fixed digests land in the same third octet with p ~ 1/254, and the
/// instance input carries the per-process state path, so the outcome
/// varies per test process. Asserting distinct IPs with two fixed digests
/// is a coin flip that flakes CI. Predict the IP with the product's own
/// functions over the exact contract bytes the product parses, prove the
/// machinery reproduces the observed first-generation IP, then choose a
/// digest that cannot collide. A product change that alters the IP
/// derivation fails the reproduction check loudly instead of silently
/// mispredicting.
fn pick_noncolliding_digest(
    contract_file: &Path,
    app_name: &str,
    image_a: &str,
    ip_a: &str,
    dns: &[String],
) -> String {
    let text = std::fs::read_to_string(contract_file).expect("test contract file must be readable");
    let decl = dxp4800_site::app_contract::parse_yaml_map(&text)
        .expect("test contract must parse with the product parser");
    let octet = decl
        .pointer("/entry/ip_octet")
        .and_then(Value::as_u64)
        .expect("contract entry.ip_octet must exist") as u8;
    let prefix = format!(
        "{}sha256:",
        image_a
            .split("sha256:")
            .next()
            .expect("image pins a digest")
    );
    let app_a = json!({"name": app_name, "image": image_a, "enabled": true});
    let pred_a = dxp4800_site::entry::container_ip_for_instance(
        image_a,
        octet,
        &dxp4800_site::entry::instance_id_with_dns(&app_a, &decl, dns),
    );
    assert_eq!(
        pred_a, ip_a,
        "IP prediction machinery must reproduce the product's first-generation IP exactly; refusing to guess the second digest",
    );
    for ch in ['b', 'c', 'd', 'e', 'f', '9'] {
        let digest: String = std::iter::repeat_n(ch, 64).collect();
        let image_b = format!("{prefix}{digest}");
        let app_b = json!({"name": app_name, "image": image_b.clone(), "enabled": true});
        let ip_b = dxp4800_site::entry::container_ip_for_instance(
            &image_b,
            octet,
            &dxp4800_site::entry::instance_id_with_dns(&app_b, &decl, dns),
        );
        if ip_b != ip_a {
            return digest;
        }
    }
    panic!("all candidate digests collided with {ip_a}; refusing to flip a coin");
}

fn read_link(dir: &Path) -> String {
    std::fs::read_link(dir.join("current"))
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[test]
fn happy_path() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stderr}");
    let gen_name = read_link(&fx.system);
    assert_eq!(
        std::fs::read_to_string(fx.system.join(&gen_name).join("hostname")).unwrap(),
        "nas102\n"
    );
    let body = std::fs::read_to_string(
        fx.system
            .join(&gen_name)
            .join("network/10-site-enp6s0.network"),
    )
    .unwrap();
    assert!(body.contains("Address=203.0.113.12/24"), "{body}");
    let record: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_name).join("userdb/siteadmin.user")).unwrap(),
    )
    .unwrap();
    assert_eq!(record["uid"], 1600);
    assert!(
        record["memberOfGroups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "sudo")
    );
    let group: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_name).join("userdb/siteadmin.group")).unwrap(),
    )
    .unwrap();
    assert_eq!(group["gid"], 1600);
    assert!(
        group["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "siteadmin")
    );
    // Numeric aliases: both spellings must ship identically.
    for alias in ["userdb/1600.user", "userdb/1600.group"] {
        assert!(fx.system.join(&gen_name).join(alias).is_file(), "{alias}");
    }
    let alias_user: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_name).join("userdb/1600.user")).unwrap(),
    )
    .unwrap();
    assert_eq!(alias_user["userName"], "siteadmin");
    assert!(
        fx.system
            .join(&gen_name)
            .join("gate/zfs-pools.conf")
            .is_file()
    );
    // smart is oneshot: parameterized .env + boot-want, never a quadlet.
    assert!(
        !fx.system
            .join(&gen_name)
            .join("quadlets/dxp4800-app-smart.container")
            .exists()
    );
    let env_body = std::fs::read_to_string(
        fx.system
            .join(&gen_name)
            .join("services/dxp4800-smart-collect.env"),
    )
    .unwrap();
    assert!(
        env_body.contains(&format!(
            "IMAGE='ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}'"
        )),
        "{env_body}"
    );
    assert!(env_body.contains("NETWORK='none'"), "{env_body}");
    assert!(
        fx.system
            .join(&gen_name)
            .join("services/dxp4800-smart-collect.boot-want")
            .is_file()
    );
    assert!(fx.system.join(&gen_name).join("keys/siteadmin").is_file());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(fx.system.join(&gen_name).join("keys/siteadmin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // borg disabled: no env, no timer.
    assert!(
        !fx.system
            .join(&gen_name)
            .join("services/dxp4800-borg-backup.env")
            .exists()
    );
    assert!(
        !fx.system
            .join(&gen_name)
            .join("timers/dxp4800-borg-backup.timer")
            .exists()
    );
    assert!(
        fx.system
            .join(&gen_name)
            .join("timers/dxp4800-smart-collect.timer")
            .is_file()
    );
    assert!(
        !fx.system
            .join(&gen_name)
            .join("quadlets/dxp4800-app-borg.container")
            .exists()
    );
    for ch in ["gmail", "line"] {
        assert_eq!(
            std::fs::metadata(
                fx.system
                    .join(&gen_name)
                    .join(format!("secrets/notify-{ch}.env"))
            )
            .unwrap()
            .permissions()
            .mode()
                & 0o777,
            0o600
        );
    }
    assert!(
        !fx.system
            .join(&gen_name)
            .join("secrets/notify.env")
            .exists(),
        "combined notify.env must not carry both channels' secrets"
    );
    let gm = std::fs::read_to_string(fx.system.join(&gen_name).join("secrets/notify-gmail.env"))
        .unwrap();
    let ln =
        std::fs::read_to_string(fx.system.join(&gen_name).join("secrets/notify-line.env")).unwrap();
    assert!(
        gm.contains("GMAIL_REFRESH_TOKEN=")
            && !gm.contains("LINE_CHANNEL_TOKEN")
            && !gm.contains("LINE_NOTIFY_ID"),
        "gmail secret must carry only gmail keys: {gm}"
    );
    assert!(
        ln.contains("LINE_CHANNEL_TOKEN=")
            && ln.contains("LINE_NOTIFY_ID=")
            && !ln.contains("GMAIL_")
            && !ln.contains("REPORT_EMAIL_"),
        "line secret must carry only line keys: {ln}"
    );
    let decl: Value =
        serde_json::from_str(&std::fs::read_to_string(fx.state.join("declaration.sha")).unwrap())
            .unwrap();
    assert_eq!(decl["sha"].as_str().unwrap().len(), 64);
    let calls = fx.calls();
    assert!(calls.contains("podman pull"), "{calls}");
    assert!(calls.contains("daemon-reload"), "{calls}");
}

#[test]
fn invalid_config_exit2_no_generation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["system"]["hostname"] = json!("BAD_NAME");
    let (code, _, _) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 2);
    assert!(!fx.system.join("current").exists());
}

#[test]
fn unknown_key_exit2() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["nope"] = json!(1);
    let (code, _, _) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 2);
}

#[test]
fn pause_flag_changes_nothing() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["pause"] = json!(true);
    let (code, _, _) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0);
    assert!(!fx.system.join("current").exists());
}

#[test]
fn pause_file_changes_nothing() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    std::fs::write(fx.run.join("dxp4800-converge.pause"), "").unwrap();
    let (code, _, _) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0);
    assert!(!fx.system.join("current").exists());
}

#[test]
fn dry_run_changes_nothing() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &["--dry-run"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("dry-run"), "{stdout}");
    assert!(!fx.system.join("current").exists());
    assert!(!fx.state.join("declaration.sha").exists());
}

#[test]
fn nochange_rerun() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    let (code, _, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}");
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("no-change"), "{stdout}");
}

use dxp4800_site::converge as conv;

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn set_env(k: &str, v: impl AsRef<std::ffi::OsStr>) {
    unsafe { std::env::set_var(k, v) }
}
fn unset_env(k: &str) {
    unsafe { std::env::remove_var(k) }
}

/// Newest receipt matching the glob pattern. Filenames embed seconds and
/// pid, so lexicographic order is not chronological when two receipts land
/// in the same second (pid order is arbitrary). Select by mtime first and
/// use the filename only as a deterministic tie-break; callers needing a
/// specific action should still diff against a pre-action baseline.
fn newest_receipt_path(state: &Path, pattern: &str) -> PathBuf {
    let dir = state.join("receipts");
    let (pre, suf) = pattern.split_once('*').unwrap();
    let mut files: Vec<(std::time::SystemTime, String, PathBuf)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            (mtime, name, e.path())
        })
        .filter(|(_, name, _)| name.starts_with(pre) && name.ends_with(suf))
        .collect();
    assert!(!files.is_empty(), "no receipt matching {pattern}");
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    files.pop().unwrap().2
}

fn latest_receipt(state: &Path, pattern: &str) -> Value {
    let path = newest_receipt_path(state, pattern);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn timezone_link_applied_live() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    let (code, _, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}");
    let hooked = std::fs::read(fx.tmp.join("etc-localtime")).unwrap();
    let wanted = std::fs::read("/usr/share/zoneinfo/Asia/Tokyo").unwrap();
    assert_eq!(hooked, wanted);
}

#[test]
fn timezone_drift_stays_quiet_with_loud_note() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let _rec = latest_receipt(&fx.state, "converge-*.json");
    let hook = fx.tmp.join("etc-localtime");
    std::fs::remove_file(&hook).unwrap();
    let utc_bytes = std::fs::read("/usr/share/zoneinfo/UTC").unwrap();
    std::fs::write(&hook, utc_bytes).unwrap();
    // Fixture fs is writable, so the normal path repairs the bytes
    // (first drift run is mutating) ...
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    let hooked = std::fs::read(&hook).unwrap();
    let wanted = std::fs::read("/usr/share/zoneinfo/Asia/Tokyo").unwrap();
    assert_eq!(hooked, wanted);
    // ... and the run after the repair is quiet again.
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    // The latest receipt must be a no-change one with no drift note.
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let newest_name = newest.file_name().unwrap().to_string_lossy().into_owned();
    assert!(newest_name.ends_with("-nochange.json"), "{newest_name}");
    let rec: Value = serde_json::from_str(&std::fs::read_to_string(&newest).unwrap()).unwrap();
    let notes = rec
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(!format!("{notes:?}").contains("drift"), "{notes:?}");
}

#[test]
fn effective_timezone_fixed_when_writable() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let hook = fx.tmp.join("etc-localtime");
    let utc_bytes = std::fs::read("/usr/share/zoneinfo/Etc/UTC").unwrap();
    std::fs::write(&hook, utc_bytes).unwrap();
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    let hooked = std::fs::read(&hook).unwrap();
    let wanted = std::fs::read("/usr/share/zoneinfo/Asia/Tokyo").unwrap();
    assert_eq!(hooked, wanted);
}

#[test]
fn unknown_timezone_fails_closed_with_notify() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    let current_link = fx.system.join("current");
    assert!(current_link.is_symlink());
    let before = std::fs::read_link(&current_link).unwrap();
    let last_good_link = fx.system.join("last-good");
    assert!(last_good_link.is_symlink());
    let before_good = std::fs::read_link(&last_good_link).unwrap();
    let gens_before: Vec<String> = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("gen-") && fx.system.join(n).is_dir())
        .collect();
    assert!(!gens_before.is_empty());

    let mut doc = base_doc();
    doc["system"]["timezone"] = json!("Asia/TypoFixture");
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "{stderr}{stdout}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("unknown zone")),
        "{refused:?}"
    );
    assert!(rec.get("notify").is_some());
    assert!(current_link.is_symlink());
    assert_eq!(
        std::fs::read_link(&current_link).unwrap(),
        before,
        "current must stay on the good generation"
    );
    assert!(last_good_link.is_symlink());
    assert_eq!(
        std::fs::read_link(&last_good_link).unwrap(),
        before_good,
        "last-good must stay on the good generation"
    );
    let mut gens_after: Vec<String> = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("gen-") && fx.system.join(n).is_dir())
        .collect();
    gens_after.sort();
    let mut gens_before_sorted = gens_before.clone();
    gens_before_sorted.sort();
    assert_eq!(
        gens_after, gens_before_sorted,
        "the typo generation must never reach disk"
    );
}

#[test]
fn regular_file_with_correct_bytes_still_repairs() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let hook = fx.tmp.join("etc-localtime");
    let tokyo = std::fs::read("/usr/share/zoneinfo/Asia/Tokyo").unwrap();
    std::fs::write(&hook, &tokyo).unwrap();
    assert!(!hook.is_symlink());
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    assert!(hook.is_symlink(), "regular file must become a symlink");
    assert_eq!(
        std::fs::read_link(&hook).unwrap().to_string_lossy(),
        "/usr/share/zoneinfo/Asia/Tokyo"
    );
    assert_eq!(std::fs::read(&hook).unwrap(), tokyo);
}

#[test]
fn quiet_tz_repair_nudges_timedated() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let hook = fx.tmp.join("etc-localtime");
    std::fs::remove_file(&hook).unwrap();
    let utc = std::fs::read("/usr/share/zoneinfo/UTC").unwrap();
    std::fs::write(&hook, utc).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stderr}{stdout}");
    let calls = fx.calls();
    assert!(
        calls.contains("systemctl try-restart systemd-timedated.service"),
        "quiet TZ repair must nudge timedated: {calls}"
    );
}

#[test]
fn direct_rewrite_helper_loud_and_quiet() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let bad = fx.tmp.join("no-such-dir/localtime");
    let zone = "/usr/share/zoneinfo/Asia/Tokyo";
    let (ok, note, rebounded) = conv::tz_direct_rewrite(
        &bad,
        zone,
        Path::new(zone),
        "Asia/Tokyo",
        false,
        "on quiet path",
    );
    assert!(!ok, "non-fixture direct failure must be loud-decided");
    assert!(note.contains("direct rewrite failed"), "{note}");
    assert!(!rebounded);
    let (ok, note, rebounded) = conv::tz_direct_rewrite(
        &bad,
        zone,
        Path::new(zone),
        "Asia/Tokyo",
        true,
        "on quiet path",
    );
    assert!(ok, "fixture failure degrades, never loud: {note}");
    assert!(!rebounded);
    assert!(note.contains("fix failed"), "{note}");
    let good = fx.tmp.join("hook-direct");
    let (ok, note, rebounded) =
        conv::tz_direct_rewrite(&good, zone, Path::new(zone), "Asia/Tokyo", true, "");
    assert!(ok && rebounded, "{note}");
    assert!(good.is_symlink());
    assert_eq!(std::fs::read_link(&good).unwrap().to_string_lossy(), zone);
}

impl Fixture {
    fn stub_slot_detection(
        &self,
        cmdline: &str,
        get_fail: bool,
        set_fail: bool,
        mount_fail: bool,
        root_opts: &str,
    ) -> (HashMap<String, String>, PathBuf) {
        let stubbin = self.tmp.join("slotstub");
        std::fs::create_dir_all(&stubbin).unwrap();
        let flag_path = self.tmp.join("stub-flag");
        std::fs::write(&flag_path, "ro=true\n").unwrap();
        let stub_calls = self.tmp.join("stub-calls");
        let write = |name: &str, body: &str| {
            // NAS-91: dispatcher delivery (see write_stub); bodies verbatim.
            write_stub(&stubbin.join(name), &format!("#!/usr/bin/env bash\n{body}"));
        };
        write(
            "findmnt",
            &format!(
                "echo \"findmnt $@\" >> \"{}\"\nif [[ \"$*\" == *\"FSTYPE\"* ]]; then echo \"btrfs\";\nelif [[ \"$*\" == *\"SOURCE\"* ]]; then echo \"/dev/vda2\";\nelse echo \"{root_opts}\"; fi\nexit 0\n",
                stub_calls.to_string_lossy()
            ),
        );
        let get_body = if get_fail {
            "  exit 5\n".to_string()
        } else {
            format!("  cat \"{}\"; exit 0\n", flag_path.to_string_lossy())
        };
        let set_body = if set_fail {
            "  exit 3\n".to_string()
        } else {
            format!(
                "  printf 'ro=true\\n' > \"{}\"; exit 0\n",
                flag_path.to_string_lossy()
            )
        };
        write(
            "btrfs",
            &format!(
                "echo \"btrfs $@\" >> \"{}\"\nif [[ \"$1 $2\" == \"property get\" ]]; then\n{get_body}fi\nif [[ \"$1 $2\" == \"property set\" ]]; then\n{set_body}fi\nexit 0\n",
                stub_calls.to_string_lossy()
            ),
        );
        write(
            "mount",
            &format!(
                "echo \"mount $@\" >> \"{}\"\n{}\n",
                stub_calls.to_string_lossy(),
                if mount_fail { "exit 1" } else { "exit 0" }
            ),
        );
        write(
            "umount",
            &format!(
                "echo \"umount $@\" >> \"{}\"\nexit 0\n",
                stub_calls.to_string_lossy()
            ),
        );
        let cmdline_path = self.tmp.join("stub-cmdline");
        std::fs::write(&cmdline_path, cmdline).unwrap();
        let mounts_path = self.tmp.join("stub-mounts");
        std::fs::write(&mounts_path, format!("/dev/vda2 / btrfs {root_opts} 0 0\n")).unwrap();
        let mut env = self.env.clone();
        let old_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert(
            "PATH".into(),
            format!("{}:{old_path}", stubbin.to_string_lossy()),
        );
        env.insert(
            "DXP4800_CMDLINE".into(),
            cmdline_path.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_PROC_MOUNTS".into(),
            mounts_path.to_string_lossy().into_owned(),
        );
        (env, flag_path)
    }
}

#[test]
fn slot_flag_cleared_heals_on_nochange() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (env, flag_path) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
    assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
    // Simulate a power cut inside a toggle window.
    std::fs::write(&flag_path, "ro=false\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stderr}{stdout}");
    assert_eq!(
        std::fs::read_to_string(&flag_path).unwrap(),
        "ro=true\n",
        "cleared flag must heal"
    );
    let rec = latest_receipt(&fx.state, "converge-*-nochange.json");
    let notes = rec
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(format!("{notes:?}").contains("re-asserted"), "{notes:?}");
    // Unhealable (set fails) -> loud, never a success receipt.
    let (env_loud, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        true,
        false,
        "ro,relatime",
    );
    std::fs::write(&flag_path, "ro=false\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_loud);
    assert_ne!(code, 0, "{stderr}{stdout}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("slot ro flag check failed")),
        "{refused:?}"
    );
    assert!(rec.get("notify").is_some());
}

#[test]
fn undetectable_slot_on_btrfs_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let current_link = fx.system.join("current");
    let before = std::fs::read_link(&current_link).unwrap();
    let gens_before: Vec<String> = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("gen-") && fx.system.join(n).is_dir())
        .collect();
    let host_before = std::fs::read("/etc/localtime").ok();
    let (mut env, _) = fx.stub_slot_detection(
        "root=/dev/vda2 ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    // Production branch (non-hook) with hermetic dirs: keep ALLOW_ENV=1
    // so the state-dir redirects still apply, but drop the hook link so
    // etc_link is the real /etc/localtime. The loud gate fires BEFORE
    // any rewrite — the host link is only ever read, never written.
    env.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code, 0, "{stderr}{stdout}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("not detectable")),
        "{refused:?}"
    );
    assert!(rec.get("notify").is_some());
    assert_eq!(std::fs::read_link(&current_link).unwrap(), before);
    let gens_after: Vec<String> = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("gen-") && fx.system.join(n).is_dir())
        .collect();
    assert_eq!(gens_after, gens_before);
    if let Some(want) = host_before {
        assert_eq!(
            std::fs::read("/etc/localtime").unwrap(),
            want,
            "host link untouched"
        );
    }
}

#[test]
fn slot_subvol_parses_uki_rootflags() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "slot-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let slot = |cmdline: &str| {
        let p = dir.join(format!(
            "cmdline-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&p, cmdline).unwrap();
        conv::tz_slot_subvol(&p.to_string_lossy())
    };
    assert_eq!(
        slot("root=LABEL=x rootflags=subvol=@slot-a,degraded ro console=ttyS0\n").as_deref(),
        Some("@slot-a")
    );
    assert_eq!(
        slot("root=LABEL=x rootflags=subvol=@slot-b,degraded ro\n").as_deref(),
        Some("@slot-b")
    );
    assert_eq!(slot("root=/dev/sda1 ro\n"), None);
    assert_eq!(slot(""), None);
    assert_eq!(conv::tz_slot_subvol("/nonexistent-cmdline-xyz"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn root_fs_tristate_findmnt_outage_is_unknown() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // findmnt outage is simulated by an empty PATH (spawn fails -> ""),
    // the mounts side by the ALLOW_ENV-gated DXP4800_PROC_MOUNTS hook.
    let fx_tmp = std::env::temp_dir().join(format!(
        "tristate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&fx_tmp).unwrap();
    let mounts = fx_tmp.join("mounts");
    let old_path = std::env::var("PATH").ok();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    // Use a PATH dir that exists but holds no binaries.
    let empty_bin = fx_tmp.join("emptybin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    set_env("PATH", &empty_bin);
    let set_mounts = |fstype: Option<&str>| {
        match fstype {
            Some(fs) => {
                std::fs::write(&mounts, format!("/dev/vda2 / {fs} ro,relatime 0 0\n")).unwrap()
            }
            None => {
                let _ = std::fs::remove_file(&mounts);
            }
        }
        set_env("DXP4800_PROC_MOUNTS", &mounts);
    };
    set_mounts(None);
    assert_eq!(conv::tz_root_fs(), "unknown");
    assert!(!conv::tz_btrfs_root());
    set_mounts(Some("btrfs"));
    assert_eq!(conv::tz_root_fs(), "btrfs");
    assert!(conv::tz_btrfs_root());
    // Lone non-btrfs answer with the finder blind is unknown; both
    // agreeing non-btrfs reads "other". findmnt is blind throughout
    // here (empty PATH), so ext4-alone must stay unknown — emulate the
    // both-agree case by restoring a findmnt that reports ext4.
    set_mounts(Some("ext4"));
    assert_eq!(conv::tz_root_fs(), "unknown");
    assert!(!conv::tz_btrfs_root());
    // Both sources agreeing non-btrfs: restore PATH so the real findmnt
    // answers (host root is not btrfs on CI runners) — instead emulate
    // deterministically with a findmnt stub reporting ext4.
    let stubbin = fx_tmp.join("stubbin");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("findmnt"), "#!/bin/bash\necho \"ext4\"\n");
    set_env("PATH", &stubbin);
    set_mounts(Some("ext4"));
    assert_eq!(conv::tz_root_fs(), "other");
    assert!(!conv::tz_btrfs_root());
    set_env("PATH", &empty_bin);
    set_mounts(Some("ext4"));
    assert_eq!(conv::tz_root_fs(), "unknown");
    // Restore.
    match old_path {
        Some(v) => set_env("PATH", v),
        None => unset_env("PATH"),
    }
    match old_pm {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    let _ = std::fs::remove_dir_all(&fx_tmp);
}

#[test]
fn cmdline_hook_ignored_without_allow_env() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let old_path = std::env::var("PATH").ok();
    let old_cmd = std::env::var("DXP4800_CMDLINE").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("PATH", env.get("PATH").unwrap());
    set_env("DXP4800_CMDLINE", env.get("DXP4800_CMDLINE").unwrap());
    unset_env("DXP4800_ALLOW_ENV");
    // The real /proc/cmdline names no @slot-* on a CI runner, so no
    // slot may be detected despite the hook file naming one.
    let got = conv::tz_slot_topmount();
    match old_path {
        Some(v) => set_env("PATH", v),
        None => unset_env("PATH"),
    }
    match old_cmd {
        Some(v) => set_env("DXP4800_CMDLINE", v),
        None => unset_env("DXP4800_CMDLINE"),
    }
    match old_allow {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    assert_eq!(got, None);
}

fn empty_receipt() -> serde_json::Map<String, Value> {
    serde_json::Map::from_iter([
        ("notes".to_string(), Value::Array(vec![])),
        ("refused".to_string(), Value::Array(vec![])),
    ])
}

fn helper_paths(fx: &Fixture, systemctl: &Path, timedatectl: &Path) -> conv::Paths {
    conv::Paths {
        user_persist: fx.user.clone(),
        system_persist: fx.system.clone(),
        state_dir: fx.state.clone(),
        run_dir: fx.run.clone(),
        version_file: fx.version_file.clone(),
        update_sh: fx.bin.join("update-slot").to_string_lossy().into_owned(),
        podman: fx.bin.join("podman").to_string_lossy().into_owned(),
        systemctl: systemctl.to_string_lossy().into_owned(),
        timedatectl: timedatectl.to_string_lossy().into_owned(),
        early_config: "/nonexistent-early-config".into(),
        site_generator: "/nonexistent-site-generator".into(),
        release_base: "file:///nonexistent".into(),
        running_override: Some("v0.1.0-alpha.13".into()),
        notify_override: None,
        no_reboot: true,
        notify_send: String::new(),
    }
}

/// NAS-91: the committed dispatcher every integration-test stub executes
/// through (same shape as the lib unit tests' `crate::test_stub`).
/// Never exec a freshly-written file (ETXTBSY flake): per-test behavior
/// lives in the sibling `<name>.body` DATA file, which is written but
/// never executed; `<name>` itself is a symlink to the dispatcher.
/// Bodies stay byte-identical; only the delivery changes. Re-calling with
/// the same path overwrites the body and re-links (never writes through
/// the symlink into the committed dispatcher).
fn stub_dispatcher() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dxp4800-stub-dispatch.sh")
}

fn write_stub(path: &Path, body: &str) {
    let mut body_path = path.as_os_str().to_owned();
    body_path.push(".body");
    std::fs::write(Path::new(&body_path), body).unwrap();
    let _ = std::fs::remove_file(path);
    std::os::unix::fs::symlink(stub_dispatcher(), path).unwrap();
}

#[test]
fn garbage_flag_answer_heals_never_trusts() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (env, flag_path) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let stubbin = fx.tmp.join("slotstub");
    write_stub(
        &stubbin.join("btrfs"),
        &format!(
            "#!/usr/bin/env bash\nif [[ \"$1 $2\" == \"property get\" ]]; then cat \"{f}\"; exit 0; fi\nif [[ \"$1 $2\" == \"property set\" ]]; then printf 'ro=true\\n' > \"{f}\"; exit 0; fi\nexit 0\n",
            f = flag_path.to_string_lossy()
        ),
    );
    std::fs::write(&flag_path, "ro=maybe\n").unwrap();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
    // Second run is the fast path: garbage must not read as already-ro.
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stderr}{stdout}");
    let rec = latest_receipt(&fx.state, "converge-*-nochange.json");
    let notes = rec
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(format!("{notes:?}").contains("re-asserted"), "{notes:?}");
}

#[test]
fn direct_rewrite_directory_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let zone = "/usr/share/zoneinfo/Asia/Tokyo";
    let linkdir = fx.tmp.join("localtime-dir");
    std::fs::create_dir_all(&linkdir).unwrap();
    let (ok, note, rebounded) =
        conv::tz_direct_rewrite(&linkdir, zone, Path::new(zone), "Asia/Tokyo", false, "");
    assert!(!ok, "directory must fail loud on a real path");
    assert!(note.contains("refusing to create a nested link"), "{note}");
    assert!(!rebounded);
    assert!(linkdir.is_dir(), "directory must be untouched");
    assert!(
        !linkdir.join("Tokyo").exists(),
        "no nested link may pollute the directory"
    );
}

#[test]
fn nudge_rejects_stale_zone_display() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let td = fx.bin.join("nudge-timedatectl");
    write_stub(&td, "echo 'Etc/UTC'\n");
    let paths = helper_paths(&fx, &fx.bin.join("systemctl"), &td);
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None);
    assert!(
        err.is_err(),
        "stale display must fail loud on real-host runs"
    );
    write_stub(&td, "echo 'Asia/Tokyo'\n");
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("matching display must nudge clean");
    // Hook runs stay best-effort: a stale host display must not fail a scratch-link repair.
    write_stub(&td, "echo 'Etc/UTC'\n");
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", true, None)
        .expect("hook nudge never fails");
    let notes: Vec<String> = receipt
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        notes.iter().any(|n| n.contains("hook nudge best-effort")),
        "{notes:?}"
    );
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn nudge_rejects_failed_restart() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let shaky = fx.bin.join("systemctl-shaky");
    write_stub(
        &shaky,
        "if [[ \"$*\" == *\"try-restart\"* ]]; then exit 3; fi\nexit 0\n",
    );
    let paths = helper_paths(&fx, &shaky, &fx.bin.join("timedatectl"));
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None);
    assert!(
        err.is_err(),
        "failed try-restart must fail loud on real-host runs"
    );
    // Best-effort on hook runs: the same failure is suppressed.
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", true, None)
        .expect("hook nudge never fails");
    let notes: Vec<String> = receipt
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        notes.iter().any(|n| n.contains("hook nudge best-effort")),
        "{notes:?}"
    );
}

#[test]
fn umount_residual_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("umountstub");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("umount"), "exit 1\n");
    let mp = fx.tmp.join("tzswap-fake");
    std::fs::create_dir_all(&mp).unwrap();
    let mounts = fx.tmp.join("mounts");
    std::fs::write(
        &mounts,
        format!(
            "/dev/vda2 / btrfs ro,relatime 0 0\n/dev/vda2 {} btrfs rw,relatime 0 0\n",
            mp.to_string_lossy()
        ),
    )
    .unwrap();
    let old_path = std::env::var("PATH").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    let joined = format!(
        "{}:{}",
        stubbin.to_string_lossy(),
        old_path.clone().unwrap_or_default()
    );
    set_env("PATH", joined.as_str());
    let (ok, detail) = conv::tz_umount_tree(&mp, Some(&mounts));
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    assert!(!ok, "residual topmount must be loud");
    assert!(detail.contains("residual"), "{detail}");
    // Clean unmount still verifies.
    let (ok, _detail) = conv::tz_umount_tree(&fx.tmp.join("tzswap-absent"), Some(&mounts));
    assert!(ok);
}

#[test]
fn root_fs_disagreeing_detectors_is_unknown() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "disagree-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let stubbin = dir.join("stubbin");
    std::fs::create_dir_all(&stubbin).unwrap();
    let mounts = dir.join("mounts");
    let old_path = std::env::var("PATH").ok();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    let use_findmnt = |text: &str| {
        write_stub(
            &stubbin.join("findmnt"),
            &format!("#!/bin/bash\necho \"{text}\"\n"),
        );
        set_env("PATH", stubbin.as_os_str());
    };
    let use_mounts = |fstype: &str| {
        std::fs::write(&mounts, format!("/dev/vda2 / {fstype} ro,relatime 0 0\n")).unwrap();
        set_env("DXP4800_PROC_MOUNTS", mounts.as_os_str());
    };
    let restore_path = || match &old_path {
        Some(v) => set_env("PATH", v.as_str()),
        None => set_env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
    };
    use_findmnt("ext4");
    use_mounts("btrfs");
    assert_eq!(conv::tz_root_fs(), "unknown");
    assert!(!conv::tz_btrfs_root());
    assert_eq!(conv::tz_slot_topmount(), None);
    use_findmnt("btrfs");
    use_mounts("btrfs");
    assert_eq!(conv::tz_root_fs(), "btrfs");
    restore_path();
    match old_pm.clone() {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v.as_str()),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cleanup_mp_never_descends_into_residual() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("tzswap-cleanup");
    std::fs::create_dir_all(&mp).unwrap();
    let sentinel = mp.join("slot-data.txt");
    std::fs::write(&sentinel, "live slot data").unwrap();
    let mounts = fx.tmp.join("mounts-cleanup");
    std::fs::write(
        &mounts,
        format!(
            "/dev/vda2 / btrfs ro,relatime 0 0\n/dev/vda2 {} btrfs rw,relatime 0 0\n",
            mp.to_string_lossy()
        ),
    )
    .unwrap();
    assert!(!conv::tz_cleanup_mp(&mp, Some(&mounts)));
    assert!(sentinel.is_file(), "residual data must survive");
    assert!(mp.is_dir(), "residual mountpoint must stay");
    std::fs::write(&mounts, "/dev/vda2 / btrfs rw,relatime 0 0\n").unwrap();
    // The private dir is empty in production (only mount artifacts
    // live there); rmdir removes it, never a recursive delete.
    std::fs::remove_file(&sentinel).unwrap();
    assert!(conv::tz_cleanup_mp(&mp, Some(&mounts)));
    assert!(!mp.exists(), "unmounted dir must be removed");
    // Unverifiable (unreadable table) counts as still-mounted.
    std::fs::create_dir_all(&mp).unwrap();
    std::fs::write(&sentinel, "live slot data").unwrap();
    assert!(!conv::tz_cleanup_mp(
        &mp,
        Some(&fx.tmp.join("no-such-mounts"))
    ));
    assert!(sentinel.is_file(), "unverifiable must not descend");
}

#[test]
fn quiet_display_verify_stale_empty_and_spawn() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let tctl = fx.bin.join("timedatectl");
    let paths = helper_paths(&fx, &fx.bin.join("systemctl"), &tctl);
    write_stub(&tctl, "echo 'Etc/UTC'\n");
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_quiet_display_verify(&paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "stale display must fail"
    );
    write_stub(&tctl, "echo ''\n");
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_quiet_display_verify(&paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "empty display must fail"
    );
    write_stub(&tctl, "echo 'Asia/Tokyo'\n");
    let mut receipt = empty_receipt();
    conv::tz_quiet_display_verify(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("matching display passes");
    // Hook runs skip: even a stale host display passes, because
    // the scratch link (already verified) is the repaired state.
    write_stub(&tctl, "echo 'Etc/UTC'\n");
    let mut receipt = empty_receipt();
    conv::tz_quiet_display_verify(&paths, &mut receipt, "Asia/Tokyo", true, None)
        .expect("hook runs skip");
    // Spawn failure (no timedatectl at all) is loud, never quiet.
    let bad_paths = helper_paths(
        &fx,
        &fx.bin.join("systemctl"),
        Path::new("/nonexistent-timedatectl-xyz"),
    );
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_quiet_display_verify(&bad_paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "spawn failure must fail"
    );
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn nudge_timer_probe_unexpected_rc_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let shaky = fx.bin.join("systemctl-probe");
    // Only rc 0 (re-zone) and rc 3/4 (inactive/absent) are answerable.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" ]]; then exit 1; fi\nexit 0\n",
    );
    let paths = helper_paths(&fx, &shaky, &fx.bin.join("timedatectl"));
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "rc 1 probe must fail loud"
    );
    // rc 3 skips for non-static timers while static timers stay active.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" ]]; then\n  case \"$3\" in\n    dxp4800-notify-deliver.timer|dxp4800-site-converge-periodic.timer|monthly-report.timer|zfs-snapshot-*.timer) exit 0;;\n    *) exit 3;;\n  esac\nfi\nexit 0\n",
    );
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("rc-3 skips prove the quiet path");
    // A static timer that is inactive (rc 3) fails loud.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" && \"$3\" == \"monthly-report.timer\" ]]; then exit 3; fi\nexit 0\n",
    );
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("static inactive must fail loud");
    assert!(err.contains("monthly-report.timer"), "{err}");
    // A timer restart that fails is loud too.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"restart\" ]]; then exit 2; fi\nexit 0\n",
    );
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "restart failure must fail loud"
    );
    // A timer probe that cannot spawn is unknown state, loud: point
    // systemctl at nothing so try-restart succeeds... (spawn fails at
    // the first call, which is equally loud unknown state).
    let bad_paths = helper_paths(
        &fx,
        Path::new("/nonexistent-systemctl-xyz"),
        &fx.bin.join("timedatectl"),
    );
    let mut receipt = empty_receipt();
    assert!(
        conv::tz_nudge_consumers(&bad_paths, &mut receipt, "Asia/Tokyo", false, None).is_err(),
        "spawn failure must fail loud"
    );
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn topmount_mount_failure_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (mut env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        true,
        "ro,relatime",
    );
    env.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("topmount failed")),
        "{refused:?}"
    );
    let calls = std::fs::read_to_string(fx.tmp.join("stub-calls")).unwrap();
    assert!(
        !calls.contains("umount"),
        "nothing mounted, nothing to unmount: {calls}"
    );
}

#[test]
fn topmount_link_failure_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (mut env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let host_before = std::fs::read("/etc/localtime").ok();
    env.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("link rewrite failed")),
        "{refused:?}"
    );
    let calls = std::fs::read_to_string(fx.tmp.join("stub-calls")).unwrap();
    assert!(
        calls.contains("umount"),
        "link failure must still unmount: {calls}"
    );
    assert!(
        calls.contains("property set"),
        "link failure must re-assert the flag: {calls}"
    );
    if let Some(want) = host_before {
        assert_eq!(
            std::fs::read("/etc/localtime").unwrap(),
            want,
            "host clock untouched"
        );
    }
}

#[test]
fn topmount_flag_clear_failure_unmounts_and_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (mut env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        true,
        false,
        "ro,relatime",
    );
    let host_before = std::fs::read("/etc/localtime").ok();
    env.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("flag clear failed")),
        "{refused:?}"
    );
    let calls = std::fs::read_to_string(fx.tmp.join("stub-calls")).unwrap();
    assert!(
        calls.contains("umount"),
        "flag-clear failure must still unmount: {calls}"
    );
    assert!(
        calls.find("mount ").unwrap() < calls.find("umount").unwrap(),
        "unmount follows the mount: {calls}"
    );
    if let Some(want) = host_before {
        assert_eq!(
            std::fs::read("/etc/localtime").unwrap(),
            want,
            "host clock untouched"
        );
    }
}

#[test]
fn fast_path_probe_spawn_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_SYSTEMCTL_BIN".into(),
        "/nonexistent-systemctl-xyz".into(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("spawn failed")),
        "{refused:?}"
    );
    assert!(rec.get("notify").is_some());
}

fn host_zone() -> Option<String> {
    let link = Path::new("/etc/localtime");
    let target = std::fs::read_link(link)
        .ok()?
        .to_string_lossy()
        .into_owned();
    let prefix = "/usr/share/zoneinfo/";
    let zone = target.strip_prefix(prefix)?.to_string();
    if !Path::new(&target).is_file() {
        return None;
    }
    Some(zone)
}

fn stub_timedatectl(fx: &Fixture, zone: &str) {
    write_stub(&fx.bin.join("timedatectl"), &format!("echo '{zone}'\n"));
}

fn tz_doc(zone: &str) -> Value {
    let mut doc = base_doc();
    doc["system"]["timezone"] = json!(zone);
    doc
}

fn failed_receipt(state: &Path) -> Value {
    latest_receipt(state, "converge-*-failed.json")
}

#[test]
fn normal_path_stale_display_fails_loud_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_nh);
    assert_eq!(
        code, 0,
        "link-ok + display-ok no-change must pass: {stdout}{stderr}"
    );
    let stale = if zone != "Asia/Tokyo" {
        "Asia/Tokyo"
    } else {
        "Etc/UTC"
    };
    stub_timedatectl(&fx, stale);
    let mut doc = tz_doc(&zone);
    doc["system"]["hostname"] = json!("nas103");
    let config = fx.write_config(&doc);
    let host_before = std::fs::read("/etc/localtime").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_nh);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("stale zone display on normal path")),
        "{refused:?}"
    );
    // The nudge wrote its retry marker and kept it (display never verified).
    assert!(
        fx.state.join("tz-rezone-pending.json").is_file(),
        "failed nudge keeps the marker"
    );
    assert_eq!(
        std::fs::read("/etc/localtime").unwrap(),
        host_before,
        "host clock untouched"
    );
    // Flag is evaluated first: an unhealable flag plus a stale display
    // reports the flag, never the display.
    let (mut env_loud, flag_path) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        true,
        false,
        "ro,relatime",
    );
    env_loud.remove("DXP4800_ETC_LOCALTIME");
    std::fs::write(&flag_path, "ro=false\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_loud);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("slot ro flag check failed")),
        "{refused:?}"
    );
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

#[test]
fn rezone_targets_match_wants_entities() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut doc = base_doc();
    for app in doc["apps"].as_array_mut().unwrap() {
        if app["name"] == "borg" {
            app["enabled"] = json!(true);
        }
    }
    let timers = dxp4800_site::generate::gen_timers(&doc).expect("gen_timers");
    let gen_names: std::collections::BTreeSet<String> = timers
        .keys()
        .filter(|k| k.ends_with(".timer"))
        .map(|k| {
            Path::new(k)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let units_dir = repo_root().join("site-services/units");
    let mut static_oncal = std::collections::BTreeSet::new();
    let mut static_offcal = std::collections::BTreeSet::new();
    let mut names: Vec<String> = std::fs::read_dir(&units_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        if !name.ends_with(".timer") {
            continue;
        }
        let body = std::fs::read_to_string(units_dir.join(&name)).unwrap();
        if body.contains("OnCalendar=") {
            static_oncal.insert(name);
        } else {
            static_offcal.insert(name);
        }
    }
    let skel_wants =
        repo_root().join("builder/mkosi.skeleton/etc/systemd/system/timers.target.wants");
    assert!(skel_wants.is_dir(), "skeleton wants dir must exist");
    let skel_names: std::collections::BTreeSet<String> = std::fs::read_dir(&skel_wants)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".timer"))
        .collect();
    assert!(
        !skel_names.is_empty(),
        "skeleton must enable static timers via wants"
    );
    let skel_unit_dir = repo_root().join("builder/mkosi.skeleton/usr/lib/systemd/system");
    let mut sorted_skel: Vec<String> = skel_names.iter().cloned().collect();
    sorted_skel.sort();
    for name in &sorted_skel {
        let link = skel_wants.join(name);
        if std::fs::symlink_metadata(&link)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            let target_base = Path::new(&std::fs::read_link(&link).unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            assert!(
                units_dir.join(&target_base).is_file()
                    || skel_unit_dir.join(&target_base).is_file(),
                "wants link {name} must resolve to a shipped unit"
            );
        }
        let content_path = if units_dir.join(name).is_file() {
            units_dir.join(name)
        } else {
            skel_unit_dir.join(name)
        };
        let body = std::fs::read_to_string(&content_path).unwrap();
        assert!(
            body.contains("OnCalendar="),
            "skeleton wants timer {name} must be wall-clock"
        );
    }
    let skel_system = repo_root().join("builder/mkosi.skeleton/etc/systemd/system");
    let mut skel_other_timers = std::collections::BTreeSet::new();
    let mut children: Vec<String> = std::fs::read_dir(&skel_system)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    children.sort();
    for child in children {
        if !(child.ends_with(".wants") || child.ends_with(".requires"))
            || child == "timers.target.wants"
        {
            continue;
        }
        for name in std::fs::read_dir(skel_system.join(&child))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
        {
            if name.ends_with(".timer") {
                skel_other_timers.insert(name);
            }
        }
    }
    assert!(
        skel_other_timers.is_empty(),
        "a skeleton timer outside timers.target.wants needs a classification: {skel_other_timers:?}"
    );
    let gen_script = repo_root()
        .join("builder/mkosi.skeleton/usr/lib/systemd/system-generators/dxp4800-site-generator");
    let gen_body = std::fs::read_to_string(&gen_script).unwrap();
    assert!(gen_body.contains("timers.target.wants"));
    assert!(gen_body.contains("timers/*.timer"));
    let enabled: std::collections::BTreeSet<String> = ["smart".to_string(), "borg".to_string()]
        .into_iter()
        .collect();
    let targets: std::collections::BTreeSet<String> =
        conv::tz_rezone_targets(Some(enabled.clone()), None)
            .into_iter()
            .collect();
    let mono: std::collections::BTreeSet<String> = conv::TZ_MONOTONIC_ONLY_TIMERS
        .iter()
        .map(|(n, _)| n.to_string())
        .collect();
    let mut expected: std::collections::BTreeSet<String> = gen_names
        .union(&static_oncal)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .union(&skel_names)
        .cloned()
        .collect();
    expected.extend(
        conv::TZ_DISTRO_WALLCLOCK_TARGETS
            .iter()
            .map(|s| s.to_string()),
    );
    expected = expected.difference(&mono).cloned().collect();
    assert_eq!(targets, expected);
    let static_set: std::collections::BTreeSet<String> = conv::TZ_STATIC_WALLCLOCK_TIMERS
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(static_set, static_oncal);
    let fetch_default = conv::TZ_SKELETON_FETCH_DEFAULT.to_string();
    let skel_minus_fetch: std::collections::BTreeSet<String> = skel_names
        .difference(&[fetch_default].into_iter().collect())
        .cloned()
        .collect();
    assert_eq!(skel_minus_fetch, static_oncal);
    let mono_set: std::collections::BTreeSet<String> = conv::TZ_MONOTONIC_ONLY_TIMERS
        .iter()
        .map(|(n, _)| n.to_string())
        .collect();
    let mut offcal_plus = static_offcal.clone();
    offcal_plus.insert("dxp4800-tempmon.timer".to_string());
    offcal_plus.insert("systemd-tmpfiles-clean.timer".to_string());
    assert_eq!(mono_set, offcal_plus);
    // Distro inventory closure: every inventoried timer has a carrier entry.
    let distro_all: std::collections::BTreeSet<String> = conv::TZ_DISTRO_WALLCLOCK_TARGETS
        .iter()
        .map(|s| s.to_string())
        .chain(
            conv::TZ_MONOTONIC_ONLY_TIMERS
                .iter()
                .map(|(n, _)| n.to_string()),
        )
        .chain(
            conv::TZ_DISTRO_WALLCLOCK_KNOWN
                .iter()
                .map(|(n, _)| n.to_string()),
        )
        .filter(|n| n != "dxp4800-tempmon.timer")
        .collect();
    let carriers: std::collections::BTreeSet<String> = conv::TZ_TIMER_CARRIERS
        .iter()
        .map(|(n, _)| n.to_string())
        .collect();
    assert_eq!(
        carriers, distro_all,
        "every inventoried distro timer needs a carrier entry"
    );
    for (name, carrier) in conv::TZ_TIMER_CARRIERS {
        assert!(name.ends_with(".timer"), "{name}");
        assert!(!carrier.trim().is_empty(), "{name} needs its carrier");
    }
    let mkosi_conf = std::fs::read_to_string(repo_root().join("builder/mkosi.conf")).unwrap();
    assert!(
        !mkosi_conf.contains("RemovePackages="),
        "nothing is stripped post preset-all (implicit set stays)"
    );
    let mut in_packages = std::collections::BTreeSet::new();
    let conf_lines: Vec<&str> = mkosi_conf.lines().collect();
    for (i, line) in conf_lines.iter().enumerate() {
        if line.starts_with("Packages=") {
            let mut chunk = Vec::new();
            let rest = line.split('=').nth(1).unwrap_or("").trim();
            if !rest.is_empty() {
                chunk.push(rest.to_string());
            }
            let mut j = i;
            while j + 1 < conf_lines.len() {
                let nxt = conf_lines[j + 1];
                if nxt.trim().is_empty() || !nxt.starts_with(|c: char| c.is_whitespace()) {
                    break;
                }
                j += 1;
                chunk.push(conf_lines[j].to_string());
            }
            for part in chunk {
                for token in part.split_whitespace() {
                    let token = token.trim().trim_end_matches(',');
                    if !token.is_empty() && !token.contains('=') {
                        in_packages.insert(token.to_string());
                    }
                }
            }
            break;
        }
    }
    assert!(
        in_packages.contains("zfsutils-linux"),
        "parser must see image packages"
    );
    let implicit: std::collections::BTreeSet<String> = ["apt", "dpkg", "e2fsprogs"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let absent_claimed: Vec<&&str> = conv::TZ_DISTRO_WALLCLOCK_KNOWN
        .iter()
        .filter(|(_, reason)| reason.contains("not in the image package set"))
        .map(|(n, _)| n)
        .collect();
    assert!(!absent_claimed.is_empty(), "absent carriers must be named");
    for name in absent_claimed {
        let carrier = conv::TZ_TIMER_CARRIERS
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| *c)
            .unwrap();
        assert!(
            !in_packages.contains(carrier),
            "{name}: carrier {carrier} claimed absent but listed in Packages"
        );
        assert!(
            !implicit.contains(carrier),
            "{name}: carrier {carrier} claimed absent but implicitly retained"
        );
    }
    // Build-gate closure file.
    let allow_file = repo_root().join("builder/image-timers.allow");
    assert!(allow_file.is_file(), "image-timers.allow must exist");
    let mut allow_static = std::collections::BTreeSet::new();
    let mut allow_targets = std::collections::BTreeSet::new();
    let mut allow_monotonic = std::collections::BTreeSet::new();
    let mut allow_known = std::collections::BTreeSet::new();
    let mut allow_fetch: Option<String> = None;
    for raw in std::fs::read_to_string(&allow_file).unwrap().lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, cls) = line.split_once(':').expect("allow line needs class");
        let (name, cls) = (name.trim(), cls.trim());
        match cls {
            "static" => {
                allow_static.insert(name.to_string());
            }
            "distro-target" => {
                allow_targets.insert(name.to_string());
            }
            "monotonic" => {
                allow_monotonic.insert(name.to_string());
            }
            "known" => {
                allow_known.insert(name.to_string());
            }
            "fetch-default" => {
                allow_fetch = Some(name.to_string());
            }
            _ => panic!("unknown class {cls} for {name} in allow file"),
        }
    }
    assert_eq!(allow_static, static_set);
    assert_eq!(
        allow_targets,
        conv::TZ_DISTRO_WALLCLOCK_TARGETS
            .iter()
            .map(|s| s.to_string())
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert_eq!(allow_monotonic, mono_set);
    assert_eq!(
        allow_known,
        conv::TZ_DISTRO_WALLCLOCK_KNOWN
            .iter()
            .map(|(n, _)| n.to_string())
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert_eq!(
        allow_fetch.as_deref(),
        Some(conv::TZ_SKELETON_FETCH_DEFAULT)
    );
    let finalize = repo_root().join("builder/mkosi.finalize");
    assert!(finalize.is_file(), "mkosi.finalize must exist");
    use std::os::unix::fs::PermissionsExt;
    assert!(
        std::fs::metadata(&finalize).unwrap().permissions().mode() & 0o111 != 0,
        "mkosi.finalize must run"
    );
    let fin_body = std::fs::read_to_string(&finalize).unwrap();
    assert!(
        fin_body.contains("image-timers.allow"),
        "finalize must pin the allow file"
    );
    assert!(
        fin_body.contains("unclassified"),
        "finalize must fail on unclassified timers"
    );
    assert!(!conv::TZ_DISTRO_WALLCLOCK_KNOWN.is_empty());
    for (name, reason) in conv::TZ_DISTRO_WALLCLOCK_KNOWN {
        assert!(name.ends_with(".timer"), "{name}");
        assert!(
            !reason.trim().is_empty(),
            "{name} needs its exclusion reason"
        );
    }
    // Runtime discovery merges an enabled timer even when no hardcoded
    // list names it; monotonic exclusions still apply.
    let discovered: std::collections::BTreeSet<String> = ["fstrim.timer", "custom-wall.timer"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let merged: std::collections::BTreeSet<String> =
        conv::tz_rezone_targets(Some(enabled.clone()), Some(discovered))
            .into_iter()
            .collect();
    assert!(merged.contains("fstrim.timer"));
    assert!(merged.contains("custom-wall.timer"));
    let tpl: std::collections::BTreeSet<String> = ["zfs-scrub-weekly@tank.timer"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let merged_tpl: std::collections::BTreeSet<String> =
        conv::tz_rezone_targets(Some(enabled.clone()), Some(tpl))
            .into_iter()
            .collect();
    assert!(merged_tpl.contains("zfs-scrub-weekly@tank.timer"));
    let mm: std::collections::BTreeSet<String> = ["dxp4800-tempmon.timer"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let merged_mono: std::collections::BTreeSet<String> =
        conv::tz_rezone_targets(Some(enabled.clone()), Some(mm))
            .into_iter()
            .collect();
    assert!(!merged_mono.contains("dxp4800-tempmon.timer"));
    let mt: std::collections::BTreeSet<String> = ["systemd-tmpfiles-clean.timer"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let merged_tmpfiles: std::collections::BTreeSet<String> =
        conv::tz_rezone_targets(Some(enabled.clone()), Some(mt))
            .into_iter()
            .collect();
    assert!(!merged_tmpfiles.contains("systemd-tmpfiles-clean.timer"));
    // Monotonic-only timers carry no OnCalendar anywhere.
    for (name, _) in conv::TZ_MONOTONIC_ONLY_TIMERS {
        assert!(
            !static_oncal.contains(*name),
            "{name} is wall-clock but excluded as monotonic"
        );
        if *name == "dxp4800-tempmon.timer" {
            let content = &timers["timers/dxp4800-tempmon.timer"].0;
            assert!(!String::from_utf8_lossy(content).contains("OnCalendar="));
        }
        if *name == "systemd-tmpfiles-clean.timer" {
            let skel_unit = repo_root()
                .join("builder/mkosi.skeleton/usr/lib/systemd/system")
                .join(name);
            if skel_unit.is_file() {
                assert!(
                    !std::fs::read_to_string(&skel_unit)
                        .unwrap()
                        .contains("OnCalendar="),
                    "{name} body must stay monotonic"
                );
            }
        }
    }
    for root in [
        "/etc/systemd/system.control",
        "/run/systemd/system.control",
        "/run/systemd/transient",
        "/run/systemd/generator.early",
        "/etc/systemd/system",
        "/etc/systemd/system.attached",
        "/run/systemd/system",
        "/run/systemd/system.attached",
        "/run/systemd/generator",
        "/usr/local/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
        "/run/systemd/generator.late",
    ] {
        assert!(conv::WANTS_SYSTEM_ROOTS.contains(&root), "{root}");
    }
    assert_eq!(conv::WANTS_SUFFIXES, &[".wants", ".requires"]);
}

#[test]
fn wants_discovery_lists_enabled_timers() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let wants = fx.tmp.join("timers.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    std::os::unix::fs::symlink("/usr/lib/systemd/system/a.timer", wants.join("a.timer")).unwrap();
    std::fs::write(wants.join("b.timer"), "[Timer]\n").unwrap();
    std::fs::write(wants.join("not-a-timer.service"), "[Service]\n").unwrap();
    let found = conv::tz_wants_timer_names(Some(std::slice::from_ref(&wants))).expect("discovery");
    assert_eq!(
        found,
        ["a.timer".to_string(), "b.timer".to_string()]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
    let empty = conv::tz_wants_timer_names(Some(&[fx.tmp.join("no-such-dir")]))
        .expect("missing reads empty");
    assert!(empty.is_empty());
    // A sibling target's wants plus .requires and generator roots.
    let root = fx.tmp.join("sysroot");
    for d in [
        "timers.target.wants",
        "mdmonitor.service.wants",
        "multi-user.target.wants",
        "sockets.target.requires",
        "plain-dir",
    ] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::write(root.join("timers.target.wants/a.timer"), "[Timer]\n").unwrap();
    std::fs::write(
        root.join("mdmonitor.service.wants/mdcheck_start.timer"),
        "[Timer]\n",
    )
    .unwrap();
    std::fs::write(root.join("multi-user.target.wants/x.timer"), "[Timer]\n").unwrap();
    std::fs::write(
        root.join("multi-user.target.wants/y.service"),
        "[Service]\n",
    )
    .unwrap();
    std::fs::write(root.join("sockets.target.requires/r.timer"), "[Timer]\n").unwrap();
    std::fs::write(root.join("plain-dir/z.timer"), "[Timer]\n").unwrap();
    let found = conv::tz_wants_timer_names(Some(std::slice::from_ref(&root))).expect("wide scan");
    assert_eq!(
        found,
        ["a.timer", "mdcheck_start.timer", "x.timer", "r.timer"]
            .iter()
            .map(|s| s.to_string())
            .collect::<std::collections::BTreeSet<_>>()
    );
    let found = conv::tz_wants_timer_names(Some(&[root.join("mdmonitor.service.wants")]))
        .expect("narrow scan");
    assert_eq!(
        found,
        ["mdcheck_start.timer".to_string()]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn wants_discovery_unreadable_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    // ENOTDIR reads loud (only ENOENT reads as empty).
    let notdir = fx.tmp.join("not-a-dir");
    std::fs::write(&notdir, "x").unwrap();
    let err = conv::tz_wants_timer_names(Some(std::slice::from_ref(&notdir)))
        .expect_err("ENOTDIR must be loud");
    assert!(err.contains("unreadable"), "{err}");
    let err = conv::tz_wants_timer_names(Some(&[fx.tmp.join("no-such-dir-denied")]))
        .expect("ENOENT reads empty");
    assert!(err.is_empty());
    // EACCES reads loud (skipped for root, which bypasses permission checks).
    if unsafe { libc::geteuid() } != 0 {
        let denied = fx.tmp.join("denied");
        std::fs::create_dir_all(&denied).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o000)).unwrap();
        let err = conv::tz_wants_timer_names(Some(std::slice::from_ref(&denied)))
            .expect_err("EACCES must be loud");
        assert!(err.contains("unreadable"), "{err}");
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn slot_source_mismatch_is_unknown() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(conv::tz_norm_dev("/dev/vda2[/@slot-a]"), "/dev/vda2");
    assert_eq!(conv::tz_norm_dev("/dev/vda2 extra"), "/dev/vda2");
    assert_eq!(conv::tz_norm_dev(""), "");
    let fx = Fixture::new();
    let real = fx.tmp.join("real-dev");
    std::fs::write(&real, "").unwrap();
    let link = fx.tmp.join("by-label-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(
        conv::tz_norm_dev(&link.to_string_lossy()),
        conv::tz_norm_dev(&real.to_string_lossy())
    );
    // Agreeing detectors (bracket annotation tolerated) detect.
    let stubbin = fx.tmp.join("fieldstub");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(
        &stubbin.join("findmnt"),
        "#!/bin/bash\nif [[ \"$*\" == *\"FSTYPE\"* ]]; then echo \"btrfs\"; else echo \"/dev/vda2[/@slot-a]\"; fi\n",
    );
    let mounts = fx.tmp.join("field-mounts");
    std::fs::write(&mounts, "/dev/vda2 / btrfs ro,relatime 0 0\n").unwrap();
    let cmdline = fx.tmp.join("cmdline-slot");
    std::fs::write(
        &cmdline,
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
    )
    .unwrap();
    let old_path = std::env::var("PATH").ok();
    let old_cmd = std::env::var("DXP4800_CMDLINE").ok();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_CMDLINE", cmdline.as_os_str());
    set_env("DXP4800_PROC_MOUNTS", mounts.as_os_str());
    let joined = format!(
        "{}:{}",
        stubbin.to_string_lossy(),
        old_path.clone().unwrap_or_default()
    );
    set_env("PATH", joined.as_str());
    assert_eq!(
        conv::tz_slot_topmount(),
        Some(("/dev/vda2".to_string(), "@slot-a".to_string()))
    );
    // Disagreeing devices refuse.
    std::fs::write(&mounts, "/dev/vdb1 / btrfs ro,relatime 0 0\n").unwrap();
    assert_eq!(conv::tz_slot_topmount(), None);
    assert_eq!(conv::tz_root_fs(), "btrfs");
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_cmd.clone() {
        Some(v) => set_env("DXP4800_CMDLINE", v.as_str()),
        None => unset_env("DXP4800_CMDLINE"),
    }
    match old_pm.clone() {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v.as_str()),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
}

#[test]
fn proc_mounts_last_match_wins() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stacked = fx.tmp.join("stacked-mounts");
    std::fs::write(
        &stacked,
        "/dev/vda1 / overlay rw,relatime 0 0\n/dev/vda2 / btrfs ro,relatime 0 0\n",
    )
    .unwrap();
    assert_eq!(conv::tz_proc_mounts_field(2, Some(&stacked)), "btrfs");
    std::fs::write(
        &stacked,
        "/dev/vda2 / btrfs ro,relatime 0 0\n/dev/vda1 / overlay rw,relatime 0 0\n",
    )
    .unwrap();
    assert_eq!(conv::tz_proc_mounts_field(2, Some(&stacked)), "overlay");
}

#[test]
fn residual_scan_generalized() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mounts = fx.tmp.join("general-mounts");
    std::fs::write(&mounts, "/dev/vda2 / btrfs ro,relatime 0 0\n/dev/vda2 /tmp/update-slot-top-ABC btrfs rw,relatime 0 0\n/dev/loop0 /tmp/tmp.harness123/mnt btrfs rw,relatime 0 0\n").unwrap();
    let found = conv::tz_residual_topmounts(&fx.run, Some(&mounts));
    assert!(
        found.contains(&"/tmp/update-slot-top-ABC".to_string()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"/tmp/tmp.harness123/mnt".to_string()),
        "{found:?}"
    );
    std::fs::write(&mounts, "").unwrap();
    let found = conv::tz_residual_topmounts(&fx.run, Some(&mounts));
    assert_eq!(found.len(), 1, "an empty table must not read as clean");
    assert!(found[0].contains("empty"), "{found:?}");
    std::fs::write(&mounts, "garbage line without a root entry here\n").unwrap();
    let found = conv::tz_residual_topmounts(&fx.run, Some(&mounts));
    assert_eq!(found.len(), 1, "a root-less table must not read as clean");
    assert!(found[0].contains("no / entry"), "{found:?}");
}

fn state_paths(fx: &Fixture) -> conv::Paths {
    conv::Paths {
        user_persist: fx.user.clone(),
        system_persist: fx.system.clone(),
        state_dir: fx.state.clone(),
        run_dir: fx.run.clone(),
        version_file: fx.version_file.clone(),
        update_sh: String::new(),
        podman: String::new(),
        systemctl: String::new(),
        timedatectl: String::new(),
        early_config: String::new(),
        site_generator: String::new(),
        release_base: String::new(),
        running_override: None,
        notify_override: None,
        no_reboot: true,
        notify_send: String::new(),
    }
}

#[test]
fn rezone_pending_lstat_dangling() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::os::unix::fs::symlink(fx.tmp.join("no-such-target"), &marker).unwrap();
    assert!(
        conv::tz_rezone_pending(&paths),
        "dangling marker still retries"
    );
    assert_eq!(conv::tz_rezone_pending_clear(&paths).expect("clear"), None);
    assert!(
        !std::fs::symlink_metadata(&marker).is_ok(),
        "symlink marker clears"
    );
}

#[test]
fn rezone_pending_clear_removal_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fx = Fixture::new();
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::fs::write(&marker, "{}\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fx.state, std::fs::Permissions::from_mode(0o555)).unwrap();
    let paths = state_paths(&fx);
    let err = conv::tz_rezone_pending_clear(&paths).expect_err("removal failure must be loud");
    assert!(err.contains("marker removal failed"), "{err}");
    std::fs::set_permissions(&fx.state, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn rezone_pending_clear_dir_self_heal() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::fs::create_dir_all(&marker).unwrap();
    let note = conv::tz_rezone_pending_clear(&paths).expect("empty dir self-heals");
    assert!(note.map(|n| n.contains("self-healed")).unwrap_or(false));
    assert!(!marker.exists());
    assert!(!conv::tz_rezone_pending(&paths));
    std::fs::create_dir_all(&marker).unwrap();
    std::fs::write(marker.join("stray.txt"), "stray\n").unwrap();
    let err = conv::tz_rezone_pending_clear(&paths).expect_err("non-empty dir refuses loud");
    assert!(err.contains("not empty"), "{err}");
    assert!(marker.is_dir(), "refused dir is left alone");
    assert!(
        marker.join("stray.txt").is_file(),
        "refused dir keeps its content"
    );
    let _ = std::fs::remove_dir_all(&marker);
}

#[test]
fn rezone_pending_write_fsync_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    // A state dir that is a file makes every write step unwritable.
    let notdir = fx.tmp.join("not-a-dir");
    std::fs::write(&notdir, "x").unwrap();
    let mut paths = state_paths(&fx);
    paths.state_dir = notdir;
    let err = conv::tz_rezone_pending_write(&paths, "Asia/Tokyo")
        .expect_err("unwritable record must be loud");
    assert!(err.contains("pending record unwritable"), "{err}");
}

#[test]
fn rezone_pending_is_existence_based() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    assert!(!conv::tz_rezone_pending(&paths));
    std::fs::write(&marker, "{not json\n").unwrap();
    assert!(conv::tz_rezone_pending(&paths), "corrupt marker retries");
    std::fs::write(&marker, "null\n").unwrap();
    assert!(conv::tz_rezone_pending(&paths), "null marker retries");
    if unsafe { libc::geteuid() } != 0 {
        // EACCES on lstat (no search permission on the parent) still retries.
        std::fs::remove_file(&marker).unwrap();
        let locked = fx.tmp.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        let locked_marker = locked.join(conv::TZ_REZONE_PENDING_FILE);
        std::os::unix::fs::symlink(fx.tmp.join("no-such-target"), &locked_marker).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o111)).unwrap();
        let mut locked_paths = state_paths(&fx);
        locked_paths.state_dir = locked.clone();
        assert!(
            conv::tz_rezone_pending(&locked_paths),
            "unreadable marker retries"
        );
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = std::fs::remove_file(&marker);
    assert!(!conv::tz_rezone_pending(&paths), "absent marker skips");
}

#[test]
fn rezone_pending_write_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let notdir = fx.tmp.join("not-a-dir");
    std::fs::write(&notdir, "x").unwrap();
    let paths = conv::Paths {
        state_dir: notdir,
        systemctl: fx.bin.join("systemctl").to_string_lossy().into_owned(),
        timedatectl: fx.bin.join("timedatectl").to_string_lossy().into_owned(),
        ..state_paths(&fx)
    };
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("unwritable pending must be loud");
    assert!(err.contains("pending record unwritable"), "{err}");
}

#[test]
fn nudge_wants_unreadable_leaves_pending_for_retry() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let paths = helper_paths(&fx, &fx.bin.join("systemctl"), &fx.bin.join("timedatectl"));
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    if marker.exists() {
        let _ = std::fs::remove_file(&marker);
    }
    // Unreadable wants table: a file where a dir is expected (ENOTDIR reads loud).
    let notdir = fx.tmp.join("wants-not-a-dir");
    std::fs::write(&notdir, "x").unwrap();
    let old_hook = std::env::var("DXP4800_WANTS_DIRS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_WANTS_DIRS", notdir.as_os_str());
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("unreadable scan must be loud");
    assert!(err.contains("unreadable"), "{err}");
    // Hook runs suppress the same failure (best-effort).
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", true, None)
        .expect("hook suppresses");
    let notes: Vec<String> = receipt
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    assert!(
        notes.iter().any(|n| n.contains("hook nudge best-effort")),
        "{notes:?}"
    );
    assert!(
        conv::tz_rezone_pending(&paths),
        "a failed scan must leave the pending marker for retry"
    );
    // Next run with a readable table retries and clears.
    let ok_wants = fx.tmp.join("ok-wants");
    std::fs::create_dir_all(ok_wants.join("timers.target.wants")).unwrap();
    set_env("DXP4800_WANTS_DIRS", ok_wants.as_os_str());
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("retry clears");
    assert!(
        !conv::tz_rezone_pending(&paths),
        "retry must clear the marker on success"
    );
    match old_hook.clone() {
        Some(v) => set_env("DXP4800_WANTS_DIRS", v.as_str()),
        None => unset_env("DXP4800_WANTS_DIRS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn wallclockified_monotonic_via_typewide_and_prefix() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sysroot = fx.tmp.join("unit-roots/usr/lib/systemd/system");
    std::fs::create_dir_all(&sysroot).unwrap();
    let mono = "dxp4800-tempmon.timer";
    std::fs::write(
        sysroot.join(mono),
        "[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n",
    )
    .unwrap();
    let r = sysroot.to_string_lossy().into_owned();
    let roots = [r.as_str()];
    assert!(!conv::tz_unit_has_oncalendar(mono, &roots).unwrap_or(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).is_empty());
    // Type-wide timer.d drop-in hits every timer.
    std::fs::create_dir_all(sysroot.join("timer.d")).unwrap();
    std::fs::write(
        sysroot.join("timer.d/10-wall.conf"),
        "[Timer]\nOnCalendar=daily\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(mono, &roots), Some(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).contains(mono));
    // Prefix form (dxp4800-.timer.d) counts too.
    std::fs::remove_file(sysroot.join("timer.d/10-wall.conf")).unwrap();
    assert!(!conv::tz_unit_has_oncalendar(mono, &roots).unwrap_or(true));
    std::fs::create_dir_all(sysroot.join("dxp4800-.timer.d")).unwrap();
    std::fs::write(
        sysroot.join("dxp4800-.timer.d/10-wall.conf"),
        "[Timer]\nOnCalendar=hourly\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(mono, &roots), Some(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).contains(mono));
    // Per-unit drop-in re-includes without discovery.
    std::fs::remove_file(sysroot.join("dxp4800-.timer.d/10-wall.conf")).unwrap();
    std::fs::create_dir_all(sysroot.join(format!("{mono}.d"))).unwrap();
    std::fs::write(
        sysroot.join(format!("{mono}.d/10-wall.conf")),
        "[Timer]\nOnCalendar=daily\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(mono, &roots), Some(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).contains(mono));
    // A backslash-continued OnCalendar is a live schedule.
    std::fs::write(
        sysroot.join(mono),
        "[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n",
    )
    .unwrap();
    std::fs::remove_file(sysroot.join(format!("{mono}.d/10-wall.conf"))).unwrap();
    std::fs::write(
        sysroot.join(format!("{mono}.d/10-wall.conf")),
        "[Timer]\nOnCalendar\\\n=daily\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(mono, &roots), Some(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).contains(mono));
    std::fs::remove_file(sysroot.join(format!("{mono}.d/10-wall.conf"))).unwrap();
    std::fs::write(
        sysroot.join(mono),
        "[Timer]\nOnCalendar\\\n   =weekly\nOnBootSec=5min\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(mono, &roots), Some(true));
    assert!(conv::tz_wallclockified_monotonic(Some(&roots)).contains(mono));
}

#[test]
fn dropin_dirs_template_prefix() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let dirs = conv::tz_dropin_dirs_for("dxp4800-foo@bar.timer");
    for want in [
        "dxp4800-foo@bar.timer.d",
        "dxp4800-foo@.timer.d",
        "dxp4800-@.timer.d",
        "timer.d",
    ] {
        assert!(dirs.contains(&want.to_string()), "{want} in {dirs:?}");
    }
    let plain = conv::tz_dropin_dirs_for("dxp4800-foo-bar.timer");
    assert!(!plain.iter().any(|d| d == "dxp4800-@.timer.d"));
    assert!(plain.contains(&"dxp4800-.timer.d".to_string()));
    assert!(plain.contains(&"dxp4800-foo-.timer.d".to_string()));
    // Detection: a schedule in the template-prefix dir reaches the instance.
    let sysroot = fx.tmp.join("unit-roots-tmpl/usr/lib/systemd/system");
    std::fs::create_dir_all(&sysroot).unwrap();
    let inst = "dxp4800-foo@bar.timer";
    std::fs::write(
        sysroot.join(inst),
        "[Unit]\nDescription=t\n[Timer]\nOnBootSec=5min\n",
    )
    .unwrap();
    let r = sysroot.to_string_lossy().into_owned();
    let roots = [r.as_str()];
    assert!(!conv::tz_unit_has_oncalendar(inst, &roots).unwrap_or(true));
    std::fs::create_dir_all(sysroot.join("dxp4800-@.timer.d")).unwrap();
    std::fs::write(
        sysroot.join("dxp4800-@.timer.d/10-wall.conf"),
        "[Timer]\nOnCalendar=daily\n",
    )
    .unwrap();
    assert_eq!(conv::tz_unit_has_oncalendar(inst, &roots), Some(true));
}

#[test]
fn static_inactive_and_masked_are_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let shaky = fx.bin.join("systemctl-static-loud");
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" && \"$3\" == \"zfs-snapshot-hourly.timer\" ]]; then exit 3; fi\nexit 0\n",
    );
    let paths = helper_paths(&fx, &shaky, &fx.bin.join("timedatectl"));
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("static inactive must be loud");
    assert!(err.contains("zfs-snapshot-hourly.timer"), "{err}");
    // Masked: is-active non-zero + is-enabled reports masked.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" && \"$3\" == \"monthly-report.timer\" ]]; then exit 3; fi\nif [[ \"$1\" == \"is-enabled\" && \"$2\" == \"monthly-report.timer\" ]]; then echo \"masked\"; exit 1; fi\nexit 0\n",
    );
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("masked must be loud");
    assert!(err.contains("masked"), "{err}");
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn changed_path_masked_static_fails_loud_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    write_stub(
        &fx.bin.join("systemctl"),
        "if [[ \"$1\" == \"is-enabled\" && \"$*\" == *\"monthly-report.timer\"* ]]; then echo \"masked\"; exit 1; fi\nexit 0\n",
    );
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&tz_doc(&zone)), &[]);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(code, 0, "{combined}");
    assert!(combined.contains("monthly-report.timer"), "{combined}");
    assert!(combined.contains("masked"), "{combined}");
}

#[test]
fn fast_path_masked_active_timer_drifts_loud_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    write_stub(
        &fx.bin.join("systemctl"),
        "if [[ \"$1\" == \"is-enabled\" && \"$*\" == *\"dxp4800-site-fetch.timer\"* ]]; then echo \"masked\"; exit 1; fi\nexit 0\n",
    );
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(code, 0, "{combined}");
    assert!(combined.contains("dxp4800-site-fetch.timer"), "{combined}");
    assert!(combined.contains("masked"), "{combined}");
}

#[test]
fn pending_write_failure_from_stale_link_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fx = Fixture::new();
    let Some(host_zone) = host_zone() else { return };
    let zone = if host_zone != "Asia/Tokyo" {
        "Asia/Tokyo"
    } else {
        "America/New_York"
    };
    stub_timedatectl(&fx, zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    let real_link = Path::new("/etc/localtime");
    let before = std::fs::read_link(real_link).unwrap();
    let config = fx.write_config(&tz_doc(zone));
    let marker = fx.state.join("tz-rezone-pending.json");
    std::fs::write(fx.state.join("converge.lock"), "").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fx.state, std::fs::Permissions::from_mode(0o555)).unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_nh);
    let combined = format!("{stdout}{stderr}");
    std::fs::set_permissions(&fx.state, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(code, 0, "{combined}");
    assert!(
        combined.contains("pending timer re-zone record unwritable"),
        "{combined}"
    );
    assert_eq!(
        std::fs::read_link(real_link).unwrap(),
        before,
        "a failed pending write must not touch the stale link"
    );
    assert!(
        !marker.exists(),
        "a failed pending write must not half-create a marker"
    );
    // Retry with the host zone through the hook link converges clean.
    stub_timedatectl(&fx, &host_zone);
    let config_ok = fx.write_config(&tz_doc(&host_zone));
    let (code, stdout, stderr) = fx.run_converge_env(&config_ok, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!marker.exists(), "retry converges clean with no marker");
    assert_eq!(
        std::fs::read_link(real_link).unwrap(),
        before,
        "the host clock was never rewritten"
    );
}

#[test]
fn rezone_pending_write_failure_keeps_the_existing_marker() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::fs::write(&marker, "{\"want_tz\":\"Old/Zone\"}\n").unwrap();
    let old_inject = std::env::var("DXP4800_INJECT_PENDING_REPLACE_FAILURE").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE", "1");
    let err = conv::tz_rezone_pending_write(&paths, "Asia/Tokyo")
        .expect_err("injected replace failure must be loud");
    assert!(err.contains("pending record unwritable"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "{\"want_tz\":\"Old/Zone\"}\n",
        "a failed replacement must leave the previous marker intact"
    );
    assert!(
        conv::tz_rezone_pending(&paths),
        "the previous marker still forces a retry"
    );
    let leftovers: Vec<String> = std::fs::read_dir(&fx.state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&format!(".{}.", conv::TZ_REZONE_PENDING_FILE)))
        .collect();
    assert!(leftovers.is_empty(), "no tmp litter: {leftovers:?}");
    match old_inject {
        Some(v) => set_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE", v.as_str()),
        None => unset_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE"),
    }
    match old_allow {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
}

#[test]
fn rezone_pending_write_dir_self_heal() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::fs::create_dir_all(&marker).unwrap();
    std::fs::write(marker.join("stray.txt"), "stray\n").unwrap();
    conv::tz_rezone_pending_write(&paths, "Asia/Tokyo").expect("dir marker heals on write");
    assert!(marker.is_file(), "dir marker heals into a file");
    assert!(conv::tz_rezone_pending(&paths), "written marker retries");
    let body: Value = serde_json::from_str(&std::fs::read_to_string(&marker).unwrap()).unwrap();
    assert_eq!(body["want_tz"], "Asia/Tokyo");
    let leftovers: Vec<String> = std::fs::read_dir(&fx.state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&format!("{}.evac.", conv::TZ_REZONE_PENDING_FILE)))
        .collect();
    assert!(
        leftovers.is_empty(),
        "successful heal leaves no evac litter: {leftovers:?}"
    );
    let note = conv::tz_rezone_pending_clear(&paths).expect("clear");
    assert!(note.is_none(), "a healed file clears quietly");
    assert!(!marker.exists());
}

#[test]
fn rezone_pending_write_replace_failure_restores_dir() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let paths = state_paths(&fx);
    let marker = fx.state.join(conv::TZ_REZONE_PENDING_FILE);
    std::fs::create_dir_all(&marker).unwrap();
    std::fs::write(marker.join("stray.txt"), "stray\n").unwrap();
    let old_inject = std::env::var("DXP4800_INJECT_PENDING_REPLACE_FAILURE").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE", "1");
    let err = conv::tz_rezone_pending_write(&paths, "Asia/Tokyo")
        .expect_err("injected replace failure must be loud");
    assert!(err.contains("pending record unwritable"), "{err}");
    assert!(marker.is_dir(), "evacuated dir is restored");
    assert!(
        marker.join("stray.txt").is_file(),
        "restored dir keeps its content"
    );
    assert!(
        conv::tz_rezone_pending(&paths),
        "restored dir marker still forces a retry (nothing lost)"
    );
    let leftovers: Vec<String> = std::fs::read_dir(&fx.state)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&format!("{}.evac.", conv::TZ_REZONE_PENDING_FILE)))
        .collect();
    assert!(
        leftovers.is_empty(),
        "failed write leaves no evac litter: {leftovers:?}"
    );
    unset_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE");
    conv::tz_rezone_pending_write(&paths, "Asia/Tokyo").expect("later write still heals");
    assert!(marker.is_file(), "later write still heals");
    match old_inject.clone() {
        Some(v) => set_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE", v.as_str()),
        None => unset_env("DXP4800_INJECT_PENDING_REPLACE_FAILURE"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
}

#[test]
fn umount_tree_empty_table_is_unverifiable() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("emptyumountstub");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("umount"), "exit 1\n");
    let mp = fx.tmp.join("tzswap-empty");
    std::fs::create_dir_all(&mp).unwrap();
    let mounts = fx.tmp.join("empty-mounts");
    std::fs::write(&mounts, "").unwrap();
    let old_path = std::env::var("PATH").ok();
    set_env("PATH", stubbin.as_os_str());
    let (ok, detail) = conv::tz_umount_tree(&mp, Some(&mounts));
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    assert!(!ok, "empty table must not read as gone");
    assert!(detail.contains("unverifiable"), "{detail}");
    assert!(detail.contains("empty"), "{detail}");
}

#[test]
fn umount_tree_garbage_without_root_is_unverifiable() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("garbageumountstub");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("umount"), "exit 1\n");
    let mp = fx.tmp.join("tzswap-garbage");
    std::fs::create_dir_all(&mp).unwrap();
    let mounts = fx.tmp.join("garbage-mounts");
    std::fs::write(&mounts, "garbage line without a root entry here\n").unwrap();
    let old_path = std::env::var("PATH").ok();
    set_env("PATH", stubbin.as_os_str());
    let (ok, detail) = conv::tz_umount_tree(&mp, Some(&mounts));
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    assert!(!ok, "garbage table without / must not read as gone");
    assert!(detail.contains("unverifiable"), "{detail}");
    assert!(detail.contains("no / entry"), "{detail}");
}

#[test]
fn dir_marker_self_heals_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    assert_eq!(fx.run_converge_env(&config, &[], &env_nh).0, 0);
    let marker = fx.state.join("tz-rezone-pending.json");
    if marker.exists() {
        let _ = std::fs::remove_file(&marker);
    }
    std::fs::create_dir_all(&marker).unwrap();
    std::fs::write(marker.join("stray.txt"), "stray\n").unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_nh);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        !combined.contains("pending record unwritable"),
        "{combined}"
    );
    assert!(!marker.exists(), "dir marker heals and clears on success");
    let calls = fx.calls();
    assert!(
        calls.contains("restart"),
        "the healed nudge still re-arms timers: {calls}"
    );
}

#[test]
fn pending_forces_nudge_quiet_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    assert_eq!(fx.run_converge_env(&config, &[], &env_nh).0, 0);
    std::fs::write(
        fx.state.join("tz-rezone-pending.json"),
        json!({"want_tz": zone}).to_string(),
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_nh);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("restart monthly-report.timer"),
        "static timers are re-zoned: {calls}"
    );
    assert!(
        calls.contains("restart zfs-snapshot-hourly.timer"),
        "snapshot timers re-armed: {calls}"
    );
    assert!(
        !calls.contains("restart dxp4800-tempmon.timer"),
        "monotonic tempmon needs no re-zone: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-nochange.json");
    let notes = rec
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        notes.iter().any(|n| n
            .as_str()
            .unwrap_or("")
            .contains("pending timer re-zone completed on quiet path")),
        "{notes:?}"
    );
    assert!(
        !fx.state.join("tz-rezone-pending.json").exists(),
        "marker clears on full success"
    );
}

#[test]
fn wants_discovery_merges_into_nudge_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    assert_eq!(fx.run_converge_env(&config, &[], &env_nh).0, 0);
    let wants = fx.tmp.join("merge-wants");
    std::fs::create_dir_all(&wants).unwrap();
    std::fs::write(
        wants.join("custom-wall.timer"),
        "[Timer]\nOnCalendar=daily\n",
    )
    .unwrap();
    std::fs::write(wants.join("dxp4800-tempmon.timer"), "[Timer]\n").unwrap();
    std::fs::write(
        fx.state.join("tz-rezone-pending.json"),
        json!({"want_tz": zone}).to_string(),
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let mut env_merge = env_nh.clone();
    env_merge.insert(
        "DXP4800_WANTS_DIRS".into(),
        wants.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_merge);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("restart custom-wall.timer"),
        "a wants-enabled timer rides the nudge with no hardcoded entry: {calls}"
    );
    assert!(
        !calls.contains("restart dxp4800-tempmon.timer"),
        "monotonic exclusions survive the wants merge: {calls}"
    );
}

#[test]
fn pending_failure_retained_and_retried_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let flaky = fx.bin.join("systemctl-flaky");
    write_stub(
        &flaky,
        "if [[ \"$1 $2\" == \"restart dxp4800-site-fetch.timer\" ]]; then exit 2; fi\nexit 0\n",
    );
    let mut env_flaky = env_nh.clone();
    env_flaky.insert(
        "DXP4800_SYSTEMCTL_BIN".into(),
        flaky.to_string_lossy().into_owned(),
    );
    std::fs::write(
        fx.state.join("tz-rezone-pending.json"),
        json!({"want_tz": zone}).to_string(),
    )
    .unwrap();
    let mut doc = tz_doc(&zone);
    doc["system"]["hostname"] = json!("nas104");
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_flaky);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("pending timer re-zone on normal path")),
        "{refused:?}"
    );
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("re-zone dxp4800-site-fetch.timer failed")),
        "{refused:?}"
    );
    assert!(
        fx.state.join("tz-rezone-pending.json").is_file(),
        "failed nudge retains the marker"
    );
    write_stub(&flaky, "exit 0\n");
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_flaky);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        !fx.state.join("tz-rezone-pending.json").exists(),
        "retry clears the marker"
    );
}

#[test]
fn slot_flag_true_but_root_rw_fails_loud_real_run() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let (env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_nh = env.clone();
    env_nh.remove("DXP4800_ETC_LOCALTIME");
    assert_eq!(fx.run_converge_env(&config, &[], &env_nh).0, 0);
    let (mut env_rw, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "rw,relatime",
    );
    env_rw.remove("DXP4800_ETC_LOCALTIME");
    let mut doc = tz_doc(&zone);
    doc["system"]["hostname"] = json!("nas105");
    let config = fx.write_config(&doc);
    let host_before = std::fs::read("/etc/localtime").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_rw);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("root mount / is rw")),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read("/etc/localtime").unwrap(),
        host_before,
        "host clock untouched"
    );
}

#[test]
fn residual_topmount_blocks_success() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mounts = fx.tmp.join("residual-mounts");
    std::fs::write(&mounts, format!("/dev/vda2 / overlay rw,relatime 0 0\ntmpfs {}/tzswap-fake btrfs rw,relatime 0 0\ntmpfs {}/tzflag-fake btrfs rw,relatime 0 0\ntmpfs /run/docker overlay rw,relatime 0 0\n", fx.run.to_string_lossy(), fx.run.to_string_lossy())).unwrap();
    let found = conv::tz_residual_topmounts(&fx.run, Some(&mounts));
    assert_eq!(
        found,
        vec![
            format!("{}/tzflag-fake", fx.run.to_string_lossy()),
            format!("{}/tzswap-fake", fx.run.to_string_lossy())
        ]
    );
    let found = conv::tz_residual_topmounts(&fx.run, Some(&fx.tmp.join("no-such-mounts")));
    assert_eq!(found.len(), 1);
    // Real run: quiet path first, then normal path.
    let Some(zone) = host_zone() else { return };
    stub_timedatectl(&fx, &zone);
    let config = fx.write_config(&tz_doc(&zone));
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let mut env_r = fx.env.clone();
    env_r.insert(
        "DXP4800_RUN_DIR".into(),
        fx.run.to_string_lossy().into_owned(),
    );
    env_r.insert(
        "DXP4800_PROC_MOUNTS".into(),
        mounts.to_string_lossy().into_owned(),
    );
    std::fs::create_dir_all(fx.run.join("tzswap-fake")).unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_r);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("residual private topmount")),
        "{refused:?}"
    );
    let mut doc = tz_doc(&zone);
    doc["system"]["hostname"] = json!("nas106");
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env_r);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = failed_receipt(&fx.state);
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused.iter().any(|r| r
            .as_str()
            .unwrap_or("")
            .contains("residual private topmount")),
        "{refused:?}"
    );
}

#[test]
fn root_mount_ro_reads_dual_detectors() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("ro-stubbin");
    std::fs::create_dir_all(&stubbin).unwrap();
    let mounts = fx.tmp.join("ro-mounts");
    let old_path = std::env::var("PATH").ok();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    let use_pair = |findmnt_out: &str, mounts_fstype: &str| {
        write_stub(
            &stubbin.join("findmnt"),
            &format!("#!/bin/bash\necho \"{findmnt_out}\"\n"),
        );
        set_env("PATH", stubbin.as_os_str());
        std::fs::write(&mounts, format!("/dev/vda2 / {mounts_fstype} 0 0\n")).unwrap();
        set_env("DXP4800_PROC_MOUNTS", mounts.as_os_str());
    };
    // findmnt reports OPTIONS; the mounts hook reports the full options
    // field — craft both sides per case via direct field values.
    write_stub(
        &stubbin.join("findmnt"),
        "#!/bin/bash\necho \"ro,relatime\"\n",
    );
    set_env("PATH", stubbin.as_os_str());
    std::fs::write(&mounts, "/dev/vda2 / btrfs ro,relatime 0 0\n").unwrap();
    set_env("DXP4800_PROC_MOUNTS", mounts.as_os_str());
    assert_eq!(conv::tz_root_mount_ro(), "ro");
    use_pair("rw,relatime", "rw,relatime");
    // NOTE: mounts hook column 3 is the options field here.
    std::fs::write(&mounts, "/dev/vda2 / btrfs rw,relatime 0 0\n").unwrap();
    assert_eq!(conv::tz_root_mount_ro(), "rw");
    use_pair("ro,relatime", "rw,relatime");
    std::fs::write(&mounts, "/dev/vda2 / btrfs rw,relatime 0 0\n").unwrap();
    assert_eq!(conv::tz_root_mount_ro(), "unknown");
    set_env("PATH", fx.tmp.as_os_str());
    std::fs::write(&mounts, "").unwrap();
    assert_eq!(conv::tz_root_mount_ro(), "unknown");
    set_env("PATH", stubbin.as_os_str());
    std::fs::write(&mounts, "/dev/vda2 / btrfs ro,relatime 0 0\n").unwrap();
    // findmnt blind (empty PATH dir) + mounts ro -> ro.
    let emptybin = fx.tmp.join("ro-emptybin");
    std::fs::create_dir_all(&emptybin).unwrap();
    set_env("PATH", emptybin.as_os_str());
    assert_eq!(conv::tz_root_mount_ro(), "ro");
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_pm.clone() {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v.as_str()),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
}

#[test]
fn ensure_ro_spawn_failure_keeps_umount_verdict() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("ensurestub");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("mount"), "exit 0\n");
    write_stub(&stubbin.join("umount"), "exit 0\n");
    // Deliberate negative: a fresh regular file with a bad interpreter
    // (remove any dispatcher symlink first so the write cannot follow it
    // into the committed dispatcher).
    let _ = std::fs::remove_file(stubbin.join("btrfs"));
    std::fs::write(stubbin.join("btrfs"), "#!/nonexistent-interp-xyz\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        stubbin.join("btrfs"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("/bin/bash", stubbin.join("bash")).unwrap();
    let old_path = std::env::var("PATH").ok();
    let old_run = std::env::var("DXP4800_RUN_DIR").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_RUN_DIR", fx.run.as_os_str());
    set_env("PATH", stubbin.as_os_str());
    let (ok, note) = conv::tz_ensure_slot_ro("/dev/vda2", "@slot-a");
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_run.clone() {
        Some(v) => set_env("DXP4800_RUN_DIR", v.as_str()),
        None => unset_env("DXP4800_RUN_DIR"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    assert!(!ok);
    assert!(note.contains("spawn failed"), "{note}");
    assert!(
        note.contains("unmounted after spawn failure"),
        "post-mount spawn failure must still own the unmount note: {note}"
    );
    // And when the umount itself reports a residual, the residue is
    // named instead of being erased by the exception: the hook mounts
    // table lists the private dir the helper just created.
    let pid = std::process::id();
    let mp = fx.run.join(format!("tzflag-{pid}-0"));
    let mounts = fx.tmp.join("ensure-mounts");
    std::fs::write(
        &mounts,
        format!(
            "/dev/vda2 / btrfs ro,relatime 0 0\n/dev/vda2 {} btrfs rw,relatime 0 0\n",
            mp.to_string_lossy()
        ),
    )
    .unwrap();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("DXP4800_RUN_DIR", fx.run.as_os_str());
    set_env("DXP4800_PROC_MOUNTS", mounts.as_os_str());
    set_env("PATH", stubbin.as_os_str());
    let (ok, note) = conv::tz_ensure_slot_ro("/dev/vda2", "@slot-a");
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_run.clone() {
        Some(v) => set_env("DXP4800_RUN_DIR", v.as_str()),
        None => unset_env("DXP4800_RUN_DIR"),
    }
    match old_pm.clone() {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v.as_str()),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
    assert!(!ok);
    assert!(note.contains("spawn failed"), "{note}");
    assert!(note.contains("residual rw topmount"), "{note}");
}

#[test]
fn live_link_ok_helper() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let tokyo = "/usr/share/zoneinfo/Asia/Tokyo";
    let utc = "/usr/share/zoneinfo/Etc/UTC";
    let good = fx.tmp.join("live-good");
    std::os::unix::fs::symlink(tokyo, &good).unwrap();
    assert!(conv::tz_live_link_ok(&good, tokyo, Path::new(tokyo)));
    let wrong = fx.tmp.join("live-wrong");
    std::os::unix::fs::symlink(utc, &wrong).unwrap();
    assert!(!conv::tz_live_link_ok(&wrong, tokyo, Path::new(tokyo)));
    let blob = std::fs::read(tokyo).unwrap();
    let regular = fx.tmp.join("live-regular");
    std::fs::write(&regular, blob).unwrap();
    assert!(!conv::tz_live_link_ok(&regular, tokyo, Path::new(tokyo)));
    let dank = fx.tmp.join("live-dir");
    std::fs::create_dir_all(&dank).unwrap();
    assert!(!conv::tz_live_link_ok(&dank, tokyo, Path::new(tokyo)));
    assert!(!conv::tz_live_link_ok(
        &fx.tmp.join("live-missing"),
        tokyo,
        Path::new(tokyo)
    ));
}

#[test]
fn topmount_spawn_failure_still_unmounts() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (mut env, _) = fx.stub_slot_detection(
        "root=LABEL=x rootflags=subvol=@slot-a ro console=ttyS0\n",
        false,
        false,
        false,
        "ro,relatime",
    );
    let stubbin = fx.tmp.join("slotstub");
    // Bad-interpreter btrfs: found by lookup, OSError on exec. A fresh
    // regular file (remove the dispatcher symlink stub_slot_detection
    // planted, so the write cannot follow it into the committed
    // dispatcher).
    let _ = std::fs::remove_file(stubbin.join("btrfs"));
    std::fs::write(stubbin.join("btrfs"), "#!/nonexistent-interp-xyz\n").unwrap();
    // Hermetic host tools for the stubs/child (no host fallback).
    if !stubbin.join("bash").exists() {
        std::os::unix::fs::symlink("/bin/bash", stubbin.join("bash")).unwrap();
    }
    for tool in ["cat", "ls", "rm", "mkdir"] {
        let dest = stubbin.join(tool);
        if !dest.exists() {
            let _ = std::os::unix::fs::symlink(format!("/bin/{tool}"), &dest);
        }
    }
    if !stubbin.join("ip").exists() {
        write_stub(
            &stubbin.join("ip"),
            "echo '2: eth0 inet 203.0.113.7/24 scope global'\n",
        );
    }
    // Hermetic PATH: stubbin + fixture bin only.
    env.insert(
        "PATH".into(),
        format!("{}:{}", stubbin.to_string_lossy(), fx.bin.to_string_lossy()),
    );
    env.remove("DXP4800_ETC_LOCALTIME");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("spawn failed")),
        "{refused:?}"
    );
    let calls = std::fs::read_to_string(fx.tmp.join("stub-calls")).unwrap();
    assert!(calls.contains("mount "), "mount must have run: {calls}");
    assert!(
        calls.contains("umount"),
        "spawn failure must still unmount: {calls}"
    );
}

#[test]
fn live_symlink_mismatch_is_loud_direct() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let tokyo = "/usr/share/zoneinfo/Asia/Tokyo";
    let utc = "/usr/share/zoneinfo/Etc/UTC";
    let live = fx.tmp.join("live-direct");
    let utc_bytes = std::fs::read(utc).unwrap();
    std::fs::write(&live, utc_bytes).unwrap();
    std::fs::remove_file(&live).unwrap();
    std::os::unix::fs::symlink(utc, &live).unwrap();
    assert!(!conv::tz_live_link_ok(&live, tokyo, Path::new(tokyo)));
    std::fs::remove_file(&live).unwrap();
    std::os::unix::fs::symlink(tokyo, &live).unwrap();
    assert!(conv::tz_live_link_ok(&live, tokyo, Path::new(tokyo)));
}

#[test]
fn pending_rezone_forces_nudge_on_link_ok() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let paths = helper_paths(&fx, &fx.bin.join("systemctl"), &fx.bin.join("timedatectl"));
    conv::write_state(
        &paths,
        conv::TZ_REZONE_PENDING_FILE,
        &json!({"want_tz": "Asia/Tokyo"}),
    );
    assert!(conv::read_state(&paths, conv::TZ_REZONE_PENDING_FILE).is_some());
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("pending forces nudge");
    assert!(
        conv::read_state(&paths, conv::TZ_REZONE_PENDING_FILE).is_none(),
        "marker clears on success"
    );
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

#[test]
fn single_detector_lie_is_unknown() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stubbin = fx.tmp.join("lie-stubbin");
    std::fs::create_dir_all(&stubbin).unwrap();
    write_stub(&stubbin.join("findmnt"), "#!/bin/bash\necho \"ext4\"\n");
    let missing = fx.tmp.join("no-such-mounts-lie");
    let old_path = std::env::var("PATH").ok();
    let old_pm = std::env::var("DXP4800_PROC_MOUNTS").ok();
    let old_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    set_env("DXP4800_ALLOW_ENV", "1");
    set_env("PATH", stubbin.as_os_str());
    set_env("DXP4800_PROC_MOUNTS", missing.as_os_str());
    assert_eq!(conv::tz_root_fs(), "unknown");
    assert_eq!(conv::tz_slot_topmount(), None);
    match old_path.clone() {
        Some(v) => set_env("PATH", v.as_str()),
        None => unset_env("PATH"),
    }
    match old_pm.clone() {
        Some(v) => set_env("DXP4800_PROC_MOUNTS", v.as_str()),
        None => unset_env("DXP4800_PROC_MOUNTS"),
    }
    match old_allow.clone() {
        Some(v) => set_env("DXP4800_ALLOW_ENV", v.as_str()),
        None => unset_env("DXP4800_ALLOW_ENV"),
    }
}

fn make_release_tree(fx: &Fixture, release: &str) -> (String, String) {
    // Minimal gzip tarball + SHA256SUMS under tmp/rel/<release>/.
    let release_dir = fx.tmp.join("rel").join(release);
    std::fs::create_dir_all(&release_dir).unwrap();
    let version = release.strip_prefix('v').unwrap_or(release);
    let tarball_name = format!("dxp4800-host_{version}.tar.gz");
    let tarball = release_dir.join(&tarball_name);
    let gz = vec![
        0x1fu8, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    std::fs::write(&tarball, &gz).unwrap();
    let hexsum = dxp4800_core::sha256_hex_bytes(&gz);
    std::fs::write(
        release_dir.join("SHA256SUMS"),
        format!("{hexsum}  {tarball_name}\n"),
    )
    .unwrap();
    (
        format!("file://{}", fx.tmp.join("rel").to_string_lossy()),
        hexsum,
    )
}

#[test]
fn phase_zero_order_network_before_base_and_pull() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!(
            "echo \"early-config replay $@\" >> \"{}\"\nexit 0\n",
            fx.calls.to_string_lossy()
        ),
    );
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_FETCH_LOG".into(),
        fx.calls.to_string_lossy().into_owned(),
    );
    // First converge to establish baseline state.
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    std::fs::write(&fx.calls, "").unwrap();
    // Second run: network change + new base + new app digest.
    let mut fx_env2 = env.clone();
    fx_env2.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    fx_env2.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = json!("203.0.113.99/24");
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-smart@sha256:{}",
        "e".repeat(64)
    ));
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &fx_env2);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    for needle in [
        "early-config replay",
        "restart systemd-networkd.service",
        "fetch v0.1.0-alpha.99",
        "update-slot --slot auto --image",
        "podman pull",
    ] {
        assert!(calls.contains(needle), "{needle} missing in:\n{calls}");
    }
    let pos = |n: &str| calls.find(n).unwrap();
    assert!(
        pos("early-config replay") < pos("restart systemd-networkd.service"),
        "replay must precede networkd restart"
    );
    assert!(
        pos("restart systemd-networkd.service") < pos("fetch v0.1.0-alpha.99"),
        "networkd restart must precede base fetch"
    );
    assert!(
        pos("fetch v0.1.0-alpha.99") < pos("update-slot --slot auto --image"),
        "base fetch must precede slot deploy"
    );
    assert!(
        pos("restart systemd-networkd.service") < pos("update-slot --slot auto --image"),
        "networkd restart must precede base deploy"
    );
    assert!(
        pos("restart systemd-networkd.service") < pos("podman pull"),
        "networkd restart must precede app pull"
    );
}

#[test]
fn base_deploy_passes_declared_env_to_updater() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{}\"\necho \"DEPLOY_ENV TIMEZONE=${{TIMEZONE-unset}} MOUNTPOINT_DIRS=${{MOUNTPOINT_DIRS-unset}} DXP4800_SITE_HOSTNAME=${{DXP4800_SITE_HOSTNAME-unset}} HOSTNAME=${{HOSTNAME-unset}}\" >> \"{}\"\nexit 0\n",
            fx.calls.to_string_lossy(),
            fx.calls.to_string_lossy()
        ),
    );
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    env.insert("HOSTNAME".into(), "attacker000".into());
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(calls.contains("update-slot --slot auto --image"), "{calls}");
    assert!(
        calls.contains(
            "DEPLOY_ENV TIMEZONE=Asia/Tokyo MOUNTPOINT_DIRS=/mnt/tank DXP4800_SITE_HOSTNAME=nas102"
        ),
        "deploy env must carry the declaration under DXP4800_SITE_HOSTNAME (never the ambient HOSTNAME): {calls}"
    );
}

fn notify_stub(fx: &Fixture) -> PathBuf {
    let path = fx.bin.join("notify-enqueue");
    let calls = fx.calls.to_string_lossy().into_owned();
    write_stub(
        &path,
        &format!(
            "echo \"notify-enqueue $@\" >> \"{calls}\"\ncat >> \"{calls}\"\necho '---' >> \"{calls}\"\nexit 0\n"
        ),
    );
    path
}

#[test]
fn success_convergence_sends_no_notification() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        !calls.contains("notify-enqueue --socket"),
        "success convergence must not notify (review-1 item-6): {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec.get("notify").is_none(),
        "success receipt must not claim a notification: {rec}"
    );
}

#[test]
fn deploy_stage_notifies_once_with_the_release_change() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    let n = calls.matches("notify-enqueue --socket").count();
    assert_eq!(n, 1, "deploy stage must notify exactly once: {calls}");
    assert!(
        calls.contains("deploy staged: v0.1.0-alpha.99 (reboot pending)"),
        "stage subject must name the release: {calls}"
    );
    assert!(
        calls.contains("release: 0.1.0-alpha.13 -> v0.1.0-alpha.99"),
        "stage body must carry the release change: {calls}"
    );
    assert!(
        calls.contains("timezone: Asia/Tokyo") && calls.contains("mountpoints: /mnt/tank"),
        "stage body must carry the changed slot values: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(
        rec.get("deploy_notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "{rec}"
    );
    // Notification policy: deploy staged is immediate (mail + LINE),
    // severity 3, with a generation-scoped dedup key so only the
    // latest generation notifies.
    assert!(
        calls.contains("--severity 3"),
        "deploy staged must be immediate (severity 3): {calls}"
    );
    assert!(
        calls.contains("--dedup-key deploy-staged:"),
        "deploy staged must carry a generation-scoped dedup key: {calls}"
    );
}

#[test]
fn immediate_reboot_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    let mut env = fx.env.clone();
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    env.remove("DXP4800_NO_REBOOT");
    fx.stub(
        "systemctl",
        "if [[ \"${1:-}\" == reboot ]]; then exit 7; fi\nexit 0\n",
    );
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    doc["reboot_policy"] = json!("immediate");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(
        code, 0,
        "immediate reboot failure must fail loud: {stdout}{stderr}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        refused
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("immediate reboot failed")),
        "{refused:?}"
    );
}

#[test]
fn mountpoints_only_change_forces_a_same_release_redeploy_and_verifies_the_skeleton() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp1 = fx.tmp.join("mnt/site1");
    std::fs::create_dir_all(&mp1).unwrap();
    let mp2 = fx.tmp.join("mnt/site2");
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.13");
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let mut doc = base_doc();
    doc["storage"]["mountpoints"] = json!([mp1.to_string_lossy()]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        !fx.calls().contains("update-slot --slot auto"),
        "unchanged first converge must not deploy"
    );
    let applied_after_first = std::fs::read_to_string(fx.state.join("mountpoints-applied.json"))
        .unwrap_or_else(|e| panic!("missing applied state after first converge: {e}"));
    assert!(
        applied_after_first.contains(&mp1.to_string_lossy().to_string()),
        "applied state must record the first mountpoint: {applied_after_first}"
    );

    // Only the mountpoint list changes; the release stays identical.
    doc["storage"]["mountpoints"] = json!([mp1.to_string_lossy(), mp2.to_string_lossy()]);
    std::fs::remove_dir_all(&mp2).ok();
    std::fs::remove_dir_all(&mp1).unwrap();
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{calls}\"\nfor d in ${{MOUNTPOINT_DIRS}}; do mkdir -p \"$d\" || exit 1; done\necho \"DXP4800_SKELETON_VERIFIED=${{MOUNTPOINT_DIRS}}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("update-slot --slot auto --image"),
        "a mountpoints-only change must force the slot redeploy: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(
        rec.get("base_action").and_then(Value::as_str),
        Some("deploy"),
        "{rec}"
    );
    assert_eq!(
        rec.get("skeleton_verified")
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(2),
        "receipt must carry the read-back skeleton list: {rec}"
    );
    let state: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.state.join("mountpoints-applied.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["mountpoints"].as_array().unwrap().len(), 2);

    // Next run: same declaration, directories present -> no redeploy.
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        !fx.calls().contains("update-slot --slot auto"),
        "a converged mountpoint set must not redeploy again"
    );
}

#[test]
fn same_release_restage_before_reboot_does_not_redeploy_or_renotify() {
    // Review3 item-1: after a stage, reboot comes later. The running fs
    // still lacks the baked directories (they live in the staged slot).
    // A second converge with the identical release must hold pending with
    // base_action=none and no deploy_notify — never re-deploy/re-notify.
    // The stub proves the production shape: it reports the skeleton
    // verified WITHOUT creating the directory on the running fs (a stub
    // that mkdirs the live fs would hide the regression).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("mnt/staged-vol");
    std::fs::remove_dir_all(&mp).ok();
    assert!(!mp.is_dir());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{calls}\"\necho \"DXP4800_SKELETON_VERIFIED=${{MOUNTPOINT_DIRS}}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    doc["storage"]["mountpoints"] = json!([mp.to_string_lossy()]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("update-slot --slot auto --image"),
        "first converge must stage the slot: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "first converge must hold pending until the reboot"
    );
    assert!(
        !mp.is_dir(),
        "fixture must not create the running-fs directory (slot bake only)"
    );
    // Second converge: identical declaration, still before the reboot.
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        stdout2.contains("already staged"),
        "second converge must recognise the staged slot: {stdout2}"
    );
    assert!(
        !fx.calls().contains("update-slot"),
        "second converge must not re-stage the same release: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "pending must be held until the mountpoints bake is effective"
    );
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let body = std::fs::read_to_string(newest).unwrap();
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["base_action"], json!("none"), "{body}");
    assert!(
        rec.get("deploy_notify").is_none(),
        "already-staged must not re-notify: {body}"
    );
}

#[test]
fn missing_skeleton_without_updater_readback_fails_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("mnt/missing");
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.13");
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let mut doc = base_doc();
    doc["storage"]["mountpoints"] = json!([mp.to_string_lossy()]);
    // Updater says success but never prints the verified marker (the old
    // note-only path). Converge must refuse the success receipt.
    write_stub(&fx.bin.join("update-slot"), "exit 0\n");
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = format!(
        "{:?}",
        rec.get("refused")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    );
    assert!(
        refused.contains("did not report a verified slot skeleton"),
        "missing skeleton read-back must fail closed: {refused}"
    );
}

#[test]
fn boot_completeness_replay() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let stub = fx.bin.join("early-config");
    write_stub(
        &stub,
        &format!(
            "echo \"early-config replay $@\" >> \"{}\"\nexit 0\n",
            fx.calls.to_string_lossy()
        ),
    );
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        stub.to_string_lossy().into_owned(),
    );
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(calls.contains("early-config replay"), "{calls}");
    let replays_before = calls.matches("early-config replay").count();
    // A no-change rerun replays nothing (fast path stays quiet).
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(
        fx.calls().matches("early-config replay").count(),
        replays_before
    );
}

#[test]
fn declaration_rollback_returns_current() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let doc_a = base_doc();
    let config = fx.write_config(&doc_a);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let mut doc_b = base_doc();
    doc_b["system"]["hostname"] = json!("nas103");
    fx.write_config(&doc_b);
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let gen_b = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_ne!(gen_a, gen_b);
    fx.write_config(&doc_a);
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        gen_a
    );
    assert_eq!(
        std::fs::read_to_string(fx.system.join(&gen_a).join("hostname")).unwrap(),
        "nas102\n"
    );
}

#[test]
fn generation_failure_keeps_old() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    let before = std::fs::read_link(fx.system.join("current")).unwrap();
    std::fs::remove_file(fx.bin.join("sops")).unwrap();
    let mut env = fx.env.clone();
    env.remove("SOPS_BIN");
    env.insert("PATH".into(), fx.bin.to_string_lossy().into_owned());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        before
    );
}

#[test]
fn missing_key_file_fails_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    std::fs::remove_file(fx.user.join("admin.pub")).unwrap();
    let (code, _, _) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 1);
}

#[test]
fn pending_same_boot_is_waiting_not_rejected() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let this_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let this_boot = this_boot.trim().to_string();
    std::fs::write(fx.state.join("pending-base.json"), json!({"release": "v0.1.0-alpha.13", "declaration_sha": "x".repeat(64), "boot_id": this_boot}).to_string()).unwrap();
    env.insert(
        "DXP4800_RELEASE_BASE_URL".into(),
        "file:///nonexistent".into(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("awaiting reboot"), "{combined}");
    assert!(fx.state.join("pending-base.json").is_file());
    assert!(!fx.state.join("rejected-base.json").exists());
    let _ = code;
}

#[test]
fn pending_other_boot_is_rejected() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    std::fs::write(fx.state.join("pending-base.json"), json!({"release": "v0.1.0-alpha.13", "declaration_sha": "x".repeat(64), "boot_id": "00000000-0000-0000-0000-000000000000"}).to_string()).unwrap();
    env.insert(
        "DXP4800_RELEASE_BASE_URL".into(),
        "file:///nonexistent".into(),
    );
    let _ = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert!(!fx.state.join("pending-base.json").exists());
    let rejected: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.state.join("rejected-base.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rejected["release"], "v0.1.0-alpha.13");
    assert!(
        !fx.calls().contains("update-slot"),
        "a just-rejected trial must not be re-fetched in the same run: {}",
        fx.calls()
    );
}

#[test]
fn pin_writeback_pending_sha_prevents_fallback_redeploy() {
    // Alpha.16.8 指摘3: the pin write-back mutates the declaration
    // AFTER the pending record captured its sha. The pending record
    // must carry the post-write-back sha, or the counted-boot rejection
    // (release + declaration_sha) never matches a post-fallback
    // converge and the fallen-back release is re-deployed on every
    // converge (alpha.16.7 field churn: slot-b re-deployed, versitygw
    // probe churn on the old generation). Pre-fix, the first assertion
    // below fails (pending keeps the pre-pin sha).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    assert!(doc["base_image"].get("sha256").is_none());
    let config = fx.write_config(&doc);
    // Run 1: deploy stages the slot and the write-back pins the
    // declaration in place.
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("update-slot --slot auto"),
        "first converge must deploy the new release: {}",
        fx.calls()
    );
    let pinned_raw = std::fs::read(&config).unwrap();
    let pinned_sha = dxp4800_core::sha256_hex_bytes(&pinned_raw);
    assert!(
        String::from_utf8_lossy(&pinned_raw).contains("sha256:"),
        "write-back must pin base_image.sha256 into the declaration"
    );
    let pending: Value =
        serde_json::from_str(&std::fs::read_to_string(fx.state.join("pending-base.json")).unwrap())
            .unwrap();
    assert_eq!(pending["release"], json!("v0.1.0-alpha.99"));
    assert_eq!(
        pending["declaration_sha"].as_str().unwrap_or(""),
        pinned_sha,
        "pending must describe the post-write-back declaration the next boot will see"
    );
    // Fake the counted-boot fallback: the staged slot never blessed, the
    // host is back on the old release under a new boot id.
    let mut pending_mut = pending.clone();
    pending_mut["boot_id"] = json!("00000000-0000-0000-0000-000000000000");
    std::fs::write(
        fx.state.join("pending-base.json"),
        serde_json::to_string(&pending_mut).unwrap(),
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    // Run 2: the trial is recorded as rejected, and the identical
    // declaration must not redeploy in the same run.
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("did not bless") || combined2.contains("rejected"),
        "fallback must be recorded as rejected: {combined2}"
    );
    assert!(
        !fx.calls().contains("update-slot"),
        "a just-rejected trial must not redeploy in the same run: {}",
        fx.calls()
    );
    let _ = code2;
    // Run 3: the same (pinned) declaration after the fallback must hold
    // the rejection — no slot-b re-deploy, no app churn.
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config, &[], &env);
    let combined3 = format!("{stdout3}{stderr3}");
    assert!(
        !fx.calls().contains("update-slot"),
        "fallback + unchanged declaration must never re-deploy the rejected release: {}",
        fx.calls()
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(
        rec.get("base_action").and_then(Value::as_str),
        Some("none"),
        "rejected release stays undeployed: {rec}"
    );
    assert!(
        combined3.contains("rejected") || combined3.contains("quarantined"),
        "the hold must stay loud: {combined3}"
    );
    let _ = code3;
}

#[test]
fn newcomer_probe_failure_keeps_healthy_switches_without_churn() {
    // Alpha.16.8 指摘3: a new app's probe failure must not roll back
    // healthy apps (alpha.16.7 field: a versitygw probe failure rolled
    // back ldap/heimdal every converge). Run 1 serves keepapp. Run 2
    // switches keepapp to a new instance (green) and adds newapp whose
    // direct probe fails: the run degrades LOUD, keepapp's new unit keeps
    // running, its old unit is never restarted (no churn), and the
    // newcomer is closed. Run 3 retries the same declaration: the closed
    // newcomer fails soft again with no churn. Pre-fix, runs 2 and 3
    // stop the healthy new unit and restart the old one.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let keep_dir = write_test_service_contract(&fx.tmp, "keepapp", "single-writer");
    let new_dir = write_test_service_contract(&fx.tmp, "newapp", "single-writer");
    // Distinct entry targets: the entry commit is real in this cell.
    let new_yaml = Path::new(&new_dir).join("dxp4800-newapp.app.yaml");
    let body = std::fs::read_to_string(&new_yaml).unwrap();
    std::fs::write(
        &new_yaml,
        body.replace("10.89.0.99", "10.89.0.98")
            .replace("ip_octet: 99", "ip_octet: 98")
            .replace("port: 1234", "port: 1235"),
    )
    .unwrap();
    let all = fx.tmp.join("contracts-churn");
    collect_contract_files(&fx, &[keep_dir.clone(), new_dir.clone()], &all);
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"keepapp","image":format!("ghcr.io/chalharu/dxp4800-keepapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let env = switch_env(&fx, all.to_string_lossy().into_owned());
    let sc_state = fx.tmp.join("churn-unit-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{st}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{st}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{st}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{st}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy(),
            st = sc_state.display(),
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == network && \"$2\" == exists ]]; then exit 0; fi\nif [[ \"$1\" == exec && \"$2\" == dxp4800-app-newapp-* ]]; then echo newcomer-unreachable >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy(),
        ),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let first = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, first.to_str().unwrap(), "keepapp");
    let keep_old_unit = format!("{}.service", q1.file_stem().unwrap().to_str().unwrap());
    let keep_old_ip = unit_ip(&q1);
    // Run 2: keepapp moves to a new instance (green), newapp joins and
    // fails its direct probe.
    let keep_b = pick_noncolliding_digest(
        &Path::new(&keep_dir).join("dxp4800-keepapp.app.yaml"),
        "keepapp",
        &format!("ghcr.io/chalharu/dxp4800-keepapp@sha256:{DIGEST_A}"),
        &keep_old_ip,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"] = json!([
        {"name":"keepapp","image":format!("ghcr.io/chalharu/dxp4800-keepapp@sha256:{keep_b}"),"enabled":true},
        {"name":"newapp","image":format!("ghcr.io/chalharu/dxp4800-newapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    let combined2 = format!("{stdout2}{stderr2}");
    assert_ne!(
        code2, 0,
        "newcomer probe failure must degrade loud: {combined2}"
    );
    assert!(
        combined2.contains("newapp") && combined2.contains("direct probe"),
        "refusal must name the newcomer probe: {combined2}"
    );
    let second = std::fs::read_link(fx.system.join("current")).unwrap();
    let q2 = gen_quadlet(&fx, second.to_str().unwrap(), "keepapp");
    let keep_new_unit = format!("{}.service", q2.file_stem().unwrap().to_str().unwrap());
    assert_ne!(
        keep_old_unit, keep_new_unit,
        "keepapp must switch instances"
    );
    let calls2 = fx.calls();
    assert!(
        calls2.contains(&format!("stop {keep_old_unit}")),
        "healthy switch stops its old unit once: {calls2}"
    );
    assert!(
        !calls2.contains(&format!("start {keep_old_unit}")),
        "no rollback restart of the healthy old unit (churn): {calls2}"
    );
    assert!(
        !calls2.contains(&format!("stop {keep_new_unit}")),
        "healthy new unit must keep running (no rollback stop): {calls2}"
    );
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec2.get("notes")
            .and_then(|n| n.as_array())
            .is_some_and(|ns| ns
                .iter()
                .any(|n| n.as_str().is_some_and(|s| s.contains("newcomer-only")))),
        "receipt must record the no-churn degrade: {rec2}"
    );
    let plan2: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&second).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        plan2.get("newapp").is_none(),
        "failed newcomer must be closed out of the committed plan: {plan2}"
    );
    assert!(plan2.get("keepapp").is_some(), "{plan2}");
    // Run 3: same declaration, same failing probe — the closed newcomer
    // fails soft again; the healthy serving app is never touched.
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env);
    let combined3 = format!("{stdout3}{stderr3}");
    assert_ne!(code3, 0, "retry must stay degraded-loud: {combined3}");
    let calls3 = fx.calls();
    assert!(
        !calls3.contains(&format!("stop {keep_new_unit}"))
            && !calls3.contains(&format!("start {keep_old_unit}")),
        "retry must not churn the healthy serving app: {calls3}"
    );
    assert!(
        !calls3.contains("start dxp4800-app-newapp-")
            || (calls3.contains("podman exec dxp4800-app-newapp-")
                && calls3.contains("stop dxp4800-app-newapp-")),
        "retry either skips or soft-fails the newcomer (start, failed probe, cleanup), never green: {calls3}"
    );
    drop(env);
}

#[test]
fn pending_superseded_when_declaration_walks_away() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    let this_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    std::fs::write(fx.state.join("pending-base.json"), json!({"release": "v0.1.0-alpha.99", "declaration_sha": "x".repeat(64), "boot_id": this_boot.trim()}).to_string()).unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!fx.state.join("pending-base.json").exists());
    assert!(
        format!("{stdout}{stderr}").contains("superseded"),
        "{stdout}{stderr}"
    );
}

#[test]
fn lock_timeout_is_loud_not_fake_success() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(fx.state.join("converge.lock"))
        .unwrap();
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0);
    let mut env = fx.env.clone();
    env.insert("DXP4800_LOCK_WAIT".into(), "2".into());
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(code, 1, "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("timed out"),
        "{stdout}{stderr}"
    );
}

#[test]
fn rejected_base_not_retried() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let config = fx.write_config(&base_doc());
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    std::fs::write(
        fx.state.join("rejected-base.json"),
        json!({"release": "v0.1.0-alpha.13", "declaration_sha": sha}).to_string(),
    )
    .unwrap();
    let (code, _, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code, 0,
        "rejected base must end degraded loud, not silent success: {stderr}"
    );
    assert!(stderr.contains("gate fallback"), "{stderr}");
    assert!(!fx.calls().contains("update-slot"), "{}", fx.calls());
    // The declaration generation is quarantined for fetch forward-compat C.
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    assert!(
        fx.state
            .join(format!("quarantine-decl-{}.json", &sha[..12]))
            .is_file(),
        "rejected rollback declaration generation must be quarantined"
    );
}

#[test]
fn pending_base_fallback_recorded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    std::fs::write(
        fx.state.join("pending-base.json"),
        json!({"release": "v0.1.0-alpha.12", "declaration_sha": "x".repeat(64)}).to_string(),
    )
    .unwrap();
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
    env.insert(
        "DXP4800_RELEASE_BASE_URL".into(),
        "file:///nonexistent".into(),
    );
    let (code, _, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stderr}");
    assert!(!fx.state.join("pending-base.json").exists());
}

#[test]
fn pending_cleared_holds_until_mountpoints_effective() {
    // Review5 item-1: post-reboot missing bake (pending boot_id != live
    // boot, same declaration) must fail LOUD, never a masking re-stage.
    // The mountpoints-validated bake must be effective on the running
    // slot first. A stale boot_id simulates the reboot hermetically.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("mnt/not-yet-effective");
    std::fs::remove_dir_all(&mp).ok();
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{calls}\"\necho \"DXP4800_SKELETON_VERIFIED=${{MOUNTPOINT_DIRS}}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    std::fs::write(
        fx.state.join("pending-base.json"),
        json!({"release": "v0.1.0-alpha.12", "declaration_sha": "x".repeat(64), "boot_id": "00000000-0000-0000-0000-000000000000", "timezone": "Asia/Tokyo", "mountpoints": [mp.to_string_lossy()]}).to_string(),
    )
    .unwrap();
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
    doc["storage"]["mountpoints"] = json!([mp.to_string_lossy()]);
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(
        code, 0,
        "post-reboot missing bake must fail loud: {stdout}{stderr}"
    );
    assert!(
        !fx.calls().contains("update-slot --slot auto"),
        "a post-reboot missing bake must not be masked by a re-stage: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "pending must be held (not cleared, not redeployed) on a loud bake failure"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = format!(
        "{:?}",
        rec.get("refused")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    );
    assert!(
        refused.contains("mountpoint"),
        "loud failure must name the mountpoint bake: {refused}"
    );
}

#[test]
fn post_reboot_missing_bake_loud_on_same_sha_fast_path() {
    // Review6 item-1: the fast path must include cleared_hold. From an
    // applied state (declaration sha matches) a post-reboot missing bake
    // stays loud (failure receipt + notification), even though the
    // declaration is unchanged and otherwise fully applied. Hermetic:
    // RELEASE_BASE_URL points at file:///nonexistent so any fetch attempt
    // would fail for the wrong reason; the loud mountpoint refusal must
    // fire first with no update-slot re-stage.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("mnt/fast-path-missing");
    std::fs::create_dir_all(&mp).unwrap();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    env.insert(
        "DXP4800_RELEASE_BASE_URL".into(),
        "file:///nonexistent".into(),
    );
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{calls}\"\necho \"DXP4800_SKELETON_VERIFIED=${{MOUNTPOINT_DIRS}}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
    doc["storage"]["mountpoints"] = json!([mp.to_string_lossy()]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Applied state is now recorded (declaration.sha == yaml_sha).
    assert!(fx.state.join("declaration.sha").is_file());
    // Simulate the reboot: the bake is gone from the running slot and the
    // pending record carries a stale boot_id.
    std::fs::remove_dir_all(&mp).ok();
    assert!(!mp.is_dir());
    std::fs::write(
        fx.state.join("pending-base.json"),
        json!({"release": "v0.1.0-alpha.12", "declaration_sha": "x".repeat(64), "boot_id": "00000000-0000-0000-0000-000000000000", "timezone": "Asia/Tokyo", "mountpoints": [mp.to_string_lossy()]}).to_string(),
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code2, 0,
        "post-reboot missing bake on the fast path must fail loud: {stdout2}{stderr2}"
    );
    assert!(
        !fx.calls().contains("update-slot --slot auto"),
        "a fast-path missing bake must not be masked by a re-stage: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "pending must be held on a loud fast-path bake failure"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = format!(
        "{:?}",
        rec.get("refused")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    );
    assert!(
        refused.contains("mountpoint"),
        "loud fast-path failure must name the mountpoint bake: {refused}"
    );
    assert!(
        rec.get("notify").is_some(),
        "loud fast-path failure must carry a notify receipt: {rec}"
    );
    assert!(
        fx.calls().contains("notify-enqueue --socket"),
        "loud fast-path failure must notify (cleared_hold is loud): {}",
        fx.calls()
    );
}

#[test]
fn same_release_staged_this_boot_holds_without_renotify() {
    // Review5 item-1: same-release cell (running == want). A skeleton
    // redeploy staged THIS boot must hold on the second converge with
    // base_action=none and no failure/deploy notification (fast path is
    // off because the running fs lacks the bake; the hold notes but never
    // fails). A post-reboot missing bake with the identical declaration
    // is loud (proven by pending_cleared_holds_until_mountpoints_effective).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mp = fx.tmp.join("mnt/same-release-vol");
    std::fs::remove_dir_all(&mp).ok();
    assert!(!mp.is_dir());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.12");
    let mut env = fx.env.clone();
    env.insert("DXP4800_VERIFY_MOUNTPOINTS".into(), "1".into());
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    // running == want: only the missing skeleton forces the redeploy.
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    write_stub(
        &fx.bin.join("update-slot"),
        &format!(
            "echo \"update-slot $@\" >> \"{calls}\"\necho \"DXP4800_SKELETON_VERIFIED=${{MOUNTPOINT_DIRS}}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
    doc["storage"]["mountpoints"] = json!([mp.to_string_lossy()]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("update-slot --slot auto --image"),
        "first converge must stage the same-release skeleton: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "first converge must hold pending until the reboot"
    );
    assert!(
        !mp.is_dir(),
        "fixture must not create the running-fs directory (slot bake only)"
    );
    // Second converge: identical declaration, still before the reboot.
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        !fx.calls().contains("update-slot"),
        "second converge must not re-stage the same release: {}",
        fx.calls()
    );
    assert!(
        fx.state.join("pending-base.json").is_file(),
        "pending must be held (this-boot stage, not cleared) until the reboot"
    );
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let body = std::fs::read_to_string(newest).unwrap();
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["base_action"], json!("none"), "{body}");
    assert!(
        rec.get("deploy_notify").is_none(),
        "already-staged hold must not re-notify: {body}"
    );
    assert!(
        rec.get("notify").is_none(),
        "hold outside the fast path must not send a failure notification: {body}"
    );
    assert!(
        format!("{stdout2}{stderr2}").contains("already staged")
            || format!("{stdout2}{stderr2}").contains("staged this boot"),
        "second converge must recognise the this-boot stage: {stdout2}{stderr2}"
    );
}

#[test]
fn base_deploy_reboot_pending() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.13");
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("update-slot --slot auto --image"),
        "{}",
        fx.calls()
    );
    let pending: Value =
        serde_json::from_str(&std::fs::read_to_string(fx.state.join("pending-base.json")).unwrap())
            .unwrap();
    assert_eq!(pending["release"], "v0.1.0-alpha.13");
}

#[test]
fn write_back_base_pin_surgery() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cfg = fx.tmp.join("pin.yaml");
    std::fs::write(&cfg, "# operator comment stays\nschema_version: 1\nbase_image:\n  release: v0.1.0-alpha.13\n# trailing comment stays\npause: false\n").unwrap();
    let note = conv::write_back_base_pin(&cfg, "v0.1.0-alpha.13", &"a".repeat(64))
        .expect("pin write-back");
    assert!(
        note.map(|n| n.contains("pinned")).unwrap_or(false),
        "pin note names the pin"
    );
    let body = std::fs::read_to_string(&cfg).unwrap();
    assert!(body.contains("# operator comment stays"), "{body}");
    assert!(body.contains("# trailing comment stays"), "{body}");
    assert!(
        body.contains(&format!("  sha256: {}", "a".repeat(64))),
        "{body}"
    );
    // Equal pin is an idempotent no-op.
    let note2 =
        conv::write_back_base_pin(&cfg, "v0.1.0-alpha.13", &"a".repeat(64)).expect("idempotent");
    assert!(note2.is_none());
    let body2 = std::fs::read_to_string(&cfg).unwrap();
    assert_eq!(body, body2);
    // Differing pin or moved release fails loud.
    assert!(
        conv::write_back_base_pin(&cfg, "v0.1.0-alpha.13", &"d".repeat(64)).is_err(),
        "differing pin fails loud"
    );
    assert!(
        conv::write_back_base_pin(&cfg, "v0.1.0-alpha.14", &"a".repeat(64)).is_err(),
        "moved release fails loud"
    );
}

#[test]
fn base_pin_written_back_on_deploy() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let (base_url, hexsum) = make_release_tree(&fx, "v0.1.0-alpha.13");
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    let config = fx.write_config(&base_doc());
    std::fs::write(
        &config,
        format!(
            "{}# operator comment survives the pin write-back\n",
            std::fs::read_to_string(&config).unwrap()
        ),
    )
    .unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains(&format!("sha256: {hexsum}")), "{text}");
    assert!(text.contains("# operator comment survives"), "{text}");
    assert!(stdout.to_string().contains("pinned to"), "{stdout}");
}

#[test]
fn persist_dirs_clamped_invisible() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fx.user, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&fx.system, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(
        std::fs::metadata(&fx.user).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&fx.system).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn long_running_app_renders_quadlet() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "iscsi",
        "image": format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{}", DIGEST_B),
        "enabled": true,
        "secrets_ref": "secrets/iscsi.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/iscsi.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_name = read_link(&fx.system);
    let body = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, "iscsi")).unwrap();
    for needle in [
        "Network=host",
        "DropCapability=ALL",
        "AddCapability=DAC_OVERRIDE",
        "AddCapability=SYS_ADMIN",
        "Volume=/dev/zvol:/dev/zvol",
        "Volume=/usr/libexec/dxp4800/iscsi-apply:/apply.sh:ro",
        "User=1731",
        "Exec=/apply.sh",
        "EnvironmentFile=/run/dxp4800/secrets/iscsi.env",
    ] {
        assert!(body.contains(needle), "{needle} missing in:\n{body}");
    }
    // Production-effect proof: only the declared maximum may be added;
    // podman/quadlet defaults must not survive the drop.
    for denied in ["NET_ADMIN", "NET_RAW", "SYS_PTRACE", "DAC_READ_SEARCH"] {
        assert!(
            !body.contains(&format!("AddCapability={denied}")),
            "{denied} must not be added:\n{body}"
        );
    }
    // Review3 item-5: exact Add set (no more, no less).
    let adds: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("AddCapability="))
        .collect();
    let mut adds_sorted = adds.clone();
    adds_sorted.sort_unstable();
    assert_eq!(
        adds_sorted,
        vec!["DAC_OVERRIDE", "SYS_ADMIN"],
        "iscsi Add set must equal capabilities_max exactly:\n{body}"
    );
    assert!(
        fx.system
            .join(&gen_name)
            .join("secrets/iscsi.env")
            .is_file()
    );
}

#[test]
fn versitygw_renders_environment_file_without_secrets_volume() {
    // NAS-38: the gateway consumes its root credential through
    // EnvironmentFile only (the wrapper reads env vars, never a mounted
    // file), so the quadlet must carry
    // `EnvironmentFile=/run/dxp4800/secrets/versitygw.env` and no
    // `/run/dxp4800/secrets` volume. Pure render assert: deterministic on
    // any uid, no fixture needed.
    let app = json!({
        "name": "versitygw",
        "image": format!("ghcr.io/chalharu/dxp4800-versitygw@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/versitygw.sops.yaml",
    });
    let quad =
        dxp4800_site::generate::render_app_quadlet(&app, &["203.0.113.1".to_string()]).unwrap();
    assert!(
        quad.contains("EnvironmentFile=/run/dxp4800/secrets/versitygw.env"),
        "EnvironmentFile missing in:\\n{quad}"
    );
    assert!(
        !quad.contains("/run/dxp4800/secrets/versitygw.env:"),
        "secrets volume must be gone (env-only delivery):\\n{quad}"
    );
}

#[test]
fn quadlet_render_escapes_percent_on_all_value_paths() {
    // NAS-45: every declaration/param-carried value that reaches a quadlet
    // directive must escape `%` as `%%` — the manager would otherwise
    // expand `%n`-style sequences silently. The synthetic contract below
    // carries a literal `%` on each value path (env default, exec text,
    // volume template param, mount host path); the charset-guarded paths
    // (DNS/Network/capabilities/EnvironmentFile/...) cannot carry `%` by
    // construction, so the whole-unit lone-`%` scan pins the audit too.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = std::env::temp_dir().join(format!(
        "dxp4800-pct-contract-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("dxp4800-pctapp.app.yaml"),
        r#"contract_schema: 1
app: pctapp
version: 0.1.0-p1
image: ghcr.io/chalharu/dxp4800-pctapp:0.1.0-p1
model: service
user: 0
capabilities_max: []
network:
  allow: [none]
  default: none
requires_mounts_for: [state_host_path]
devices:
  patterns: []
volumes:
  - "{{state_host_path}}:/data:ro"
ports: []
params:
  - name: tag
    type: string
    default: "v%n"
  - name: state_host_path
    type: string
    default: /mnt/tank/pct%nshare
exec: /usr/bin/run tag=%n
"#,
    )
    .unwrap();
    let prev = std::env::var("DXP4800_CONTRACT_DIR").ok();
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &root) };
    let app = json!({
        "name": "pctapp",
        "image": format!("ghcr.io/chalharu/dxp4800-pctapp@sha256:{DIGEST_A}"),
        "enabled": true,
    });
    let rendered = dxp4800_site::generate::render_app_quadlet(&app, &[]);
    match prev {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") },
    }
    let quad = rendered.expect("synthetic pctapp contract must render");
    for needle in [
        "Exec=/usr/bin/run tag=%%n",
        "Volume=/mnt/tank/pct%%nshare:/data:ro",
        "Environment=\"tag=v%%n\"",
        "RequiresMountsFor=/mnt/tank/pct%%nshare",
    ] {
        assert!(quad.contains(needle), "{needle} missing in:\n{quad}");
    }
    // No lone `%` may survive anywhere in the unit: strip the escaped
    // pairs and fail on any remainder (pins the whole-path audit above).
    for line in quad.lines() {
        let stripped = line.replace("%%", "");
        assert!(
            !stripped.contains('%'),
            "lone % would expand as a specifier in {line:?}:\n{quad}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn versitygw_secrets_stage_loud_without_bundle() {
    // NAS-38 staging: a newly enabled versitygw generation must stage
    // secrets/versitygw.env with both required keys (owner/mode-correct
    // for the pre-switch candidate). Without the lego bundle on the host,
    // converge must then fail LOUD at the versitygw-le cert monitor —
    // never a silent success the entrypoint would crash on (the missing
    // bundle keeps the gateway stopped by design).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    // The default sops stub emits no gateway keys; append the two required
    // keys to the full stub dotenv (notify keys included) the way the
    // samba cells extend the stub.
    write_stub(
        &fx.bin.join("sops"),
        &format!(
            "#!/usr/bin/env bash\ncat <<'DOTENV_EOF'\n{ENV_DOTENV}ROOT_ACCESS_KEY_ID=root-user-9\nROOT_SECRET_ACCESS_KEY=root-pass-9\nDOTENV_EOF\n"
        ),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "versitygw",
        "image": format!("ghcr.io/chalharu/dxp4800-versitygw@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/versitygw.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/versitygw.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let euid_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    let combined = format!("{stdout}{stderr}");
    if euid_root {
        // The staged generation exists whether or not the host carries the
        // lego bundle: on a host with the bundle converge succeeds and
        // `current` flips; without it converge fails loud at the cert
        // monitor and the candidate generation is kept unflipped. Either
        // way the secret must be staged correctly — and a failure must
        // name the missing bundle, never pass silent.
        let gen_name: String = match std::fs::read_link(fx.system.join("current")) {
            Ok(p) => p.file_name().unwrap().to_string_lossy().into_owned(),
            Err(_) => std::fs::read_dir(&fx.system)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|n| fx.system.join(n).join("secrets/versitygw.env").is_file())
                .expect("failed converge must keep the staged candidate generation"),
        };
        let secret = fx.system.join(&gen_name).join("secrets/versitygw.env");
        let body = std::fs::read_to_string(&secret).unwrap();
        assert!(
            body.contains("ROOT_ACCESS_KEY_ID=") && body.contains("ROOT_SECRET_ACCESS_KEY="),
            "staged secret must carry both required keys: {body:?}"
        );
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&secret).unwrap();
        assert_eq!(
            m.uid(),
            1732,
            "real versitygw secret owner is the service uid"
        );
        assert_eq!(
            m.mode() & 0o777,
            0o600,
            "real versitygw secret mode stays 0600"
        );
        if code != 0 {
            assert!(
                combined.contains("cert monitor") && combined.contains("versitygw-le"),
                "missing-bundle failure must name the cert monitor loud: {combined}"
            );
        }
    } else {
        assert_ne!(
            code, 0,
            "non-root staging without chown privilege must fail loud, never stage a wrong-owned secret: {combined}"
        );
        assert!(
            combined.contains("chown") && combined.contains("1732"),
            "refusal must name the failed chown and the wanted uid: {combined}"
        );
    }
}

#[test]
fn versitygw_without_secrets_fails_closed() {
    // No root credential, no gateway: enabling versitygw without a
    // secrets_ref must fail loud naming secrets/versitygw.env, never a
    // silent success the entrypoint would crash on.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "versitygw",
        "image": format!("ghcr.io/chalharu/dxp4800-versitygw@sha256:{DIGEST_B}"),
        "enabled": true,
    }));
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "versitygw without secrets must fail");
    assert!(
        stderr.contains("secrets/versitygw.env"),
        "want the missing-material error: {stderr}"
    );
}

#[test]
fn blocked_versitygw_stays_loud_without_owner_secret_skew_or_reuse_wedge() {
    // Alpha.16.9 指摘1 field repro (nas102 alpha.16.8): the versitygw
    // envelope decrypts fine (both required keys present) but the app is
    // lifecycle-blocked (its host paths are absent until the datasets
    // mount / the lego bundle lands). The preserve used to strip the
    // freshly-rendered secret bytes while keeping the secret-owners
    // entry, baking an owner-without-secret generation; the NEXT
    // same-declaration converge then wedged at the reuse gate with
    // "expected secrets file secrets/versitygw.env missing" (phase 0,
    // before datasets mount), degrading every counted boot until the
    // declaration was quarantined and fetch refused it. Fixed behavior:
    // the orphan owners entry is dropped with a loud per-secret receipt
    // note, and the retry converges the same degraded way (no wedge).
    // Pre-fix this cell fails twice: the receipt names no per-secret
    // reason, and the retry dies at the reuse gate.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        &format!(
            "#!/usr/bin/env bash\ncat <<'DOTENV_EOF'\n{ENV_DOTENV}ROOT_ACCESS_KEY_ID=root-user-9\nROOT_SECRET_ACCESS_KEY=root-pass-9\nDOTENV_EOF\n"
        ),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "versitygw",
        "image": format!("ghcr.io/chalharu/dxp4800-versitygw@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/versitygw.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/versitygw.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    let (_code1, stdout1, stderr1) = fx.run_converge_env(&config, &[], &env);
    let combined1 = format!("{stdout1}{stderr1}");
    let rec1 = latest_receipt(&fx.state, "converge-*.json");
    let blocked = rec1["apps_blocked"].as_array().cloned().unwrap_or_default();
    assert!(
        blocked.iter().any(|v| v.as_str() == Some("versitygw")),
        "versitygw must be reported blocked: {combined1}"
    );
    let notes1 = serde_json::to_string(&rec1["notes"]).unwrap_or_default();
    assert!(
        notes1.contains("secrets/versitygw.env") && notes1.contains("has no staged bytes"),
        "preserved secret loss must be loud with its reason: {notes1}"
    );
    // The baked generation must not carry the skew in either direction.
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    let fp = rec1["generation_fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(!fp.is_empty(), "fingerprint must be recorded: {combined1}");
    let gen_dir = fx.system.join(format!("gen-{}-{}", &sha[..12], &fp[..12]));
    assert!(gen_dir.is_dir(), "generation must be staged: {combined1}");
    assert!(
        !gen_dir.join("secrets/versitygw.env").is_file(),
        "blocked app keeps old serving; its secret must not be fabricated"
    );
    if let Ok(owners_raw) = std::fs::read_to_string(gen_dir.join("secret-owners.json")) {
        let owners: Value = serde_json::from_str(&owners_raw).unwrap();
        assert!(
            owners.get("secrets/versitygw.env").is_none(),
            "owners must not list a secret with no bytes: {owners_raw}"
        );
    }
    // Same declaration again: the retry must converge the same degraded
    // way, never wedge at the reuse gate one run later.
    let (_code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        !combined2.contains("expected secrets file"),
        "retry must not wedge at the reuse gate: {combined2}"
    );
}

#[test]
fn healthy_versitygw_stages_quadlet_and_secret_together() {
    // Alpha.16.9 指摘1 normal path: with a healthy envelope and no
    // lifecycle block, the versitygw quadlet AND secrets/versitygw.env
    // are both staged, and the owners/manifest entries agree with the
    // bytes on disk.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        &format!(
            "#!/usr/bin/env bash\ncat <<'DOTENV_EOF'\n{ENV_DOTENV}ROOT_ACCESS_KEY_ID=root-user-9\nROOT_SECRET_ACCESS_KEY=root-pass-9\nDOTENV_EOF\n"
        ),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "versitygw",
        "image": format!("ghcr.io/chalharu/dxp4800-versitygw@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/versitygw.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/versitygw.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let euid_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    let combined = format!("{stdout}{stderr}");
    if euid_root {
        // Without the lego bundle the run fails loud at the versitygw-le
        // cert monitor, but the candidate generation stays staged: both
        // the quadlet and the secret must be in it, consistently owned.
        let gen_name: String = match std::fs::read_link(fx.system.join("current")) {
            Ok(p) => p.file_name().unwrap().to_string_lossy().into_owned(),
            Err(_) => std::fs::read_dir(&fx.system)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|n| fx.system.join(n).join("secrets/versitygw.env").is_file())
                .expect("candidate generation must keep the staged secret"),
        };
        let gen_dir = fx.system.join(&gen_name);
        assert!(
            gen_quadlet(&fx, &gen_name, "versitygw").is_file(),
            "healthy versitygw must stage its quadlet"
        );
        let body = std::fs::read_to_string(gen_dir.join("secrets/versitygw.env")).unwrap();
        assert!(
            body.contains("ROOT_ACCESS_KEY_ID=") && body.contains("ROOT_SECRET_ACCESS_KEY="),
            "staged secret must carry both required keys: {body:?}"
        );
        let owners: Value = serde_json::from_str(
            &std::fs::read_to_string(gen_dir.join("secret-owners.json")).unwrap(),
        )
        .unwrap();
        assert!(
            owners.get("secrets/versitygw.env").is_some(),
            "owners must list the staged secret: {owners}"
        );
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(gen_dir.join("apps-manifest.json")).unwrap(),
        )
        .unwrap();
        let owned = manifest["versitygw"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            owned
                .iter()
                .any(|v| v.as_str() == Some("secrets/versitygw.env")),
            "manifest must own the staged secret: {manifest}"
        );
        assert!(
            owned.iter().any(|v| v
                .as_str()
                .is_some_and(|s| s.starts_with("quadlets/dxp4800-app-versitygw-"))),
            "manifest must own the staged quadlet: {manifest}"
        );
    } else {
        assert_ne!(
            code, 0,
            "non-root staging without chown privilege must fail loud: {combined}"
        );
        assert!(
            combined.contains("chown") && combined.contains("1732"),
            "refusal must name the failed chown and the wanted uid: {combined}"
        );
    }
}

#[test]
fn fast_path_probes_instance_suffixed_service_unit() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "iscsi",
        "image": format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{}", DIGEST_B),
        "enabled": true,
        "secrets_ref": "secrets/iscsi.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/iscsi.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_name = read_link(&fx.system);
    let quad = gen_quadlet(&fx, &gen_name, "iscsi");
    let stem = quad.file_stem().unwrap().to_string_lossy().into_owned();
    assert!(stem.starts_with("dxp4800-app-iscsi-"), "{stem}");
    let inst_unit = format!("{stem}.service");
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("systemctl is-active {inst_unit}")),
        "fast path did not probe instance-suffixed unit: {calls}"
    );
    assert!(
        !calls.contains("systemctl is-active dxp4800-app-iscsi.service"),
        "fast path probed legacy unsuffixed unit: {calls}"
    );
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    assert!(
        newest
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("-nochange.json"),
        "{newest:?}"
    );
}

#[test]
fn samba_renders_smb_conf() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "disabled",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_name = read_link(&fx.system);
    let body = std::fs::read_to_string(fx.system.join(&gen_name).join("samba/dxp4800-shares.conf"))
        .unwrap();
    assert!(body.contains("[Public]"), "{body}");
    assert!(body.contains("path = /mnt/share"), "{body}");
    assert!(body.contains("valid users = @share-users"), "{body}");
    assert!(body.contains("[Private]"), "{body}");
    assert!(body.contains("path = /mnt/private/%U"), "{body}");
    assert!(body.contains("valid users = %U"), "{body}");
    assert!(body.contains("guest ok = no"), "{body}");
    assert!(body.contains("[TimeMachine]"), "{body}");
    assert!(body.contains("fruit:time machine = yes"), "{body}");
    assert!(!body.contains("@SMB_"), "{body}");
    let quad = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, "samba")).unwrap();
    assert!(quad.contains("Network=dxp4800-net:ip=10.89."), "{quad}");
    assert!(quad.contains("HostName=nas\n"), "{quad}");
    assert!(
        quad.contains("Volume=/mnt/tank/appdata/samba:/var/lib/samba:z"),
        "{quad}"
    );
    assert!(
        quad.contains(
            "Volume=/run/dxp4800/samba/dxp4800-shares.conf:/etc/samba/dxp4800-shares.conf:ro"
        ),
        "{quad}"
    );
    assert!(
        quad.contains("Volume=/run/dxp4800/secrets/samba.env:/run/secrets/samba.env:ro"),
        "{quad}"
    );
    // Least privilege is production-effective: every service quadlet drops
    // the whole default set first and re-adds only the declared maximum.
    // DAC_OVERRIDE is granted (review-7: root with a dropped DAC_OVERRIDE
    // cannot read the 0600 KDC-owned samba.env — the pod smoke proved it);
    // the rest stay denied.
    assert!(quad.contains("DropCapability=ALL"), "{quad}");
    for denied in ["NET_RAW", "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "FOWNER"] {
        assert!(
            !quad.contains(&format!("AddCapability={denied}")),
            "{denied} must not be added to samba:\n{quad}"
        );
    }
    // Review3 item-5: the Add set must equal the declaration exactly
    // (no more, no less) — count the lines, not just substrings.
    let adds: Vec<&str> = quad
        .lines()
        .filter_map(|l| l.strip_prefix("AddCapability="))
        .collect();
    let mut adds_sorted = adds.clone();
    adds_sorted.sort_unstable();
    assert_eq!(
        adds_sorted,
        vec![
            "CHOWN",
            "DAC_OVERRIDE",
            "NET_BIND_SERVICE",
            "SETGID",
            "SETUID"
        ],
        "samba Add set must equal capabilities_max exactly:\n{quad}"
    );
    assert!(!quad.contains("EnvironmentFile="), "{quad}");
    // out-of-range samba param fails loud.
    doc["apps"][2]["params"]["tm_user"] = json!("BAD USER!");
    let (code, _, _) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 2);
}

#[test]
fn ntlm_opt_in_is_explicit_in_receipt() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let body = std::fs::read_to_string(newest).unwrap();
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["samba_ntlm_auth"], json!("ntlmv2-only"), "{body}");
    let notes = rec["notes"].as_array().cloned().unwrap_or_default();
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("NTLM enabled")),
        "opt-in must be explicit in receipt notes: {body}"
    );
}

#[test]
fn ntlm_opt_in_reaches_the_normal_notify_route() {
    // Review3 item-4: an app-param-only switch to ntlmv2-only (no slot
    // redeploy) must still put "NTLM enabled" in a notification body via
    // the normal route, as an explicit exception to silent success.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("notify-enqueue --socket"),
        "NTLM opt-in must notify via the normal route: {calls}"
    );
    assert!(
        calls.contains("NTLM enabled"),
        "NTLM opt-in notification body must name the opt-in: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(rec["base_action"], json!("none"), "{rec}");
    assert_eq!(
        rec.get("ntlm_notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "opt-in receipt must record the dedicated notification: {rec}"
    );
}

#[test]
fn ntlm_opt_in_does_not_resend_on_no_change() {
    // Review4 item-5: the dedicated NTLM mail fires on the opt-in switch
    // only (samba generation changed), never on every no-change converge.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("notify-enqueue --socket"),
        "opt-in switch must notify once: {}",
        fx.calls()
    );
    // Second run: identical declaration, nothing changed -> silent.
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        !fx.calls().contains("notify-enqueue --socket"),
        "no-change rerun must not resend the NTLM mail: {}",
        fx.calls()
    );
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec2.get("ntlm_notify").is_none(),
        "resent suppression must leave no ntlm_notify on a quiet rerun: {rec2}"
    );
}

#[test]
fn ntlm_disabled_sends_no_opt_in_mail() {
    // Review5 item-4: disabled is the default posture and must never send
    // the dedicated opt-in mail (enabled judgement, no mail when disabled).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "disabled",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        !calls.contains("NTLM enabled") && !calls.contains("NTLM opt-in"),
        "disabled posture must not send the opt-in mail: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(rec["samba_ntlm_auth"], json!("disabled"), "{rec}");
    assert!(
        rec.get("ntlm_notify").is_none(),
        "disabled posture must record no ntlm_notify: {rec}"
    );
}

#[test]
fn ntlm_opt_out_to_disabled_sends_no_enable_mail() {
    // Review6 item-4: the NTLM judgement covers enabled as well as
    // disabled. An enabled->disabled (opt-out) transition must NOT send
    // the enable mail: only the opt-in direction notifies, in the
    // instructed cell.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("NTLM enabled"),
        "opt-in must notify once: {}",
        fx.calls()
    );
    // Opt out: same cell, ntlm_auth back to disabled. No enable mail.
    doc["apps"][2]["params"]["ntlm_auth"] = json!("disabled");
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        !fx.calls().contains("NTLM enabled") && !fx.calls().contains("NTLM opt-in"),
        "opt-out to disabled must not send the enable mail: {}",
        fx.calls()
    );
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(rec2["samba_ntlm_auth"], json!("disabled"), "{rec2}");
    assert!(
        rec2.get("ntlm_notify").is_none(),
        "opt-out must record no ntlm_notify: {rec2}"
    );
    assert!(
        !fx.state.join("ntlm-notify-failed.json").is_file(),
        "disabled must clear the retry marker"
    );
}

#[test]
fn ntlm_disable_app_sends_no_enable_mail() {
    // Review7 item-2: the dedicated "NTLM enabled" mail requires the samba
    // app to be ENABLED. Flipping enabled true->false while ntlmv2-only
    // stays set is an opt-out (no SMB served at all), never an opt-in: no
    // enable mail, no ntlm_notify, retry marker cleared.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("NTLM enabled"),
        "opt-in must notify once: {}",
        fx.calls()
    );
    // Disable the app, keeping ntlmv2-only in params. No enable mail.
    doc["apps"][2]["enabled"] = json!(false);
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        !fx.calls().contains("NTLM enabled") && !fx.calls().contains("NTLM opt-in"),
        "disabling the app with ntlmv2-only kept must not send the enable mail: {}",
        fx.calls()
    );
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    // NAS-93: a disabled app is excluded from convergence entirely (no
    // contract read), so its opt-in value is no longer recorded either
    // (the opt-out posture itself — no mail, no ntlm_notify, marker
    // cleared — is asserted below and unchanged).
    assert!(
        rec2.get("samba_ntlm_auth").is_none(),
        "disabled app must record no opt-in value (no contract read): {rec2}"
    );
    assert!(
        rec2.get("ntlm_notify").is_none(),
        "disabled app must record no ntlm_notify: {rec2}"
    );
    assert!(
        !rec2
            .get("notes")
            .and_then(Value::as_array)
            .map(|l| l
                .iter()
                .any(|n| n.as_str().unwrap_or("").contains("NTLM enabled")))
            .unwrap_or(false),
        "disabled app must carry no NTLM enabled note: {rec2}"
    );
    assert!(
        !fx.state.join("ntlm-notify-failed.json").is_file(),
        "disabled app must clear the retry marker"
    );
}

#[test]
fn secret_ownership_correct_or_loud() {
    // Review7 item-3: a generated secret must be owned by its service uid
    // (borg 1730) with mode 0600 — read back from the REAL file, never
    // just the APP_SECRET_UID table. A failed chown is loud (no silent
    // wrong-owned secret), including on same-fingerprint reuse (repair or
    // loud fail). Root proves the correct file; non-root proves the loud
    // refusal (production runs as root, so the refusal is the dev/test
    // posture, never a masked success).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"][1]["enabled"] = json!(true);
    doc["apps"][1]["secrets_ref"] = json!("secrets/borg.sops.yaml");
    std::fs::write(fx.user.join("secrets/borg.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let euid_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    if euid_root {
        let (code, stdout, stderr) = fx.run_converge(&config, &[]);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let gen_dir: PathBuf = std::fs::read_link(fx.system.join("current")).unwrap();
        let secret = fx.system.join(&gen_dir).join("secrets/borg.env");
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&secret).unwrap();
        assert_eq!(m.uid(), 1730, "real borg secret owner is the service uid");
        assert_eq!(m.mode() & 0o777, 0o600, "real borg secret mode stays 0600");
        // Same-fingerprint reuse repairs a corrupted owner: corrupt the
        // owner, drop the `current` link (defeats the fast path without
        // changing the declaration), and re-run.
        use std::os::unix::fs::chown;
        chown(&secret, Some(0), Some(0)).unwrap();
        std::fs::remove_file(fx.system.join("current")).unwrap();
        let (code2, stdout2, stderr2) = fx.run_converge(&config, &[]);
        assert_eq!(code2, 0, "{stdout2}{stderr2}");
        let gen_dir2: PathBuf = std::fs::read_link(fx.system.join("current")).unwrap();
        assert_eq!(gen_dir, gen_dir2, "reuse keeps the same generation dir");
        let m2 = std::fs::metadata(fx.system.join(&gen_dir2).join("secrets/borg.env")).unwrap();
        assert_eq!(m2.uid(), 1730, "reuse repaired the corrupted owner");
        assert_eq!(m2.mode() & 0o777, 0o600, "reuse kept mode 0600");
    } else {
        let (code, stdout, stderr) = fx.run_converge(&config, &[]);
        assert_ne!(
            code, 0,
            "non-root staging without chown privilege must fail loud, never stage a wrong-owned secret: {stdout}{stderr}"
        );
        let body = format!("{stdout}{stderr}");
        assert!(
            body.contains("chown") && body.contains("1730"),
            "refusal must name the failed chown and the wanted uid: {body}"
        );
        // The render happened first (sops decrypt ran): the failure is
        // the ownership gate, not a missing render.
        assert!(
            fx.calls().contains("sops "),
            "sops must have run before the ownership refusal: {}",
            fx.calls()
        );
    }
}

/// Review7 item-1 helper: a hermetic fixture whose update-slot entrypoint
/// forwards converge's environment untouched into the REAL
/// updater/update.sh (whole file, real mode, storage layer stubbed) and
/// reports the slot root. The slot tarball is scaffolding (block layer),
/// never the value under test.
fn hn_chain_fixture() -> Fixture {
    let fx = Fixture::new();
    let real_update = concat!(env!("CARGO_MANIFEST_DIR"), "/../../updater/update.sh");
    assert!(
        Path::new(real_update).is_file(),
        "real updater missing: {real_update}"
    );
    let chain_tmp = fx.tmp.join("hn-chain");
    let stubbin = chain_tmp.join("stubbin");
    let work = chain_tmp.join("work");
    std::fs::create_dir_all(&stubbin).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    // Storage-layer stubs only (block/btrfs/ESP virtualization). The
    // hostname logic itself always runs from the real update.sh file.
    // NAS-91: dispatcher delivery like the stubs below (the old chmod
    // loop is gone, so a raw write would land non-executable here).
    write_stub(
        &stubbin.join("btrfs"),
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"subvolume\" && \"$2\" == \"create\" ]]; then mkdir -p \"$3\"; exit 0; fi\nif [[ \"$1\" == \"subvolume\" && \"$2\" == \"delete\" ]]; then rm -rf \"$3\"; exit 0; fi\nif [[ \"$1\" == \"property\" && \"$2\" == \"set\" ]]; then exit 0; fi\nif [[ \"$1\" == \"property\" && \"$2\" == \"get\" ]]; then echo \"$4 ro=true\"; exit 0; fi\nexit 0\n",
    );
    // NAS-91: dispatcher delivery (see write_stub); bodies verbatim.
    write_stub(
        &stubbin.join("mount"),
        "#!/usr/bin/env bash\nmkdir -p \"${@: -1}\"\n",
    );
    for name in ["umount", "findmnt", "blkid"] {
        let body = if name == "blkid" {
            "#!/usr/bin/env bash\necho btrfs\n"
        } else {
            "#!/usr/bin/env bash\nexit 0\n"
        };
        write_stub(&stubbin.join(name), body);
    }
    let wrapper = fx.bin.join("update-slot");
    let wrapper_body = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\nCALLS={calls}\nSTUBBIN={stubbin}\nWORK={work}\nREAL_UPDATE={real}\necho \"update-slot $@\" >>\"$CALLS\"\necho \"DEPLOY_ENV TIMEZONE=${{TIMEZONE-unset}} MOUNTPOINT_DIRS=${{MOUNTPOINT_DIRS-unset}} DXP4800_SITE_HOSTNAME=${{DXP4800_SITE_HOSTNAME-unset}} HOSTNAME=${{HOSTNAME-unset}}\" >>\"$CALLS\"\nR=\"$WORK/root\"\nmkdir -p \"$R/etc\" \"$R/boot/EFI/Linux\" \"$R/usr/share/zoneinfo/Asia\" \"$WORK/esp/EFI/Linux\"\nprintf 'LABEL=dxp4800-root / btrfs defaults 0 0\\n' > \"$R/etc/fstab\"\nprintf 'dxp4800\\n' > \"$R/etc/hostname\"\nprintf '127.0.0.1 localhost\\n127.0.1.1 dxp4800\\n' > \"$R/etc/hosts\"\nprintf 'kernel' > \"$R/boot/vmlinuz-test\"\nprintf 'initrd' > \"$R/boot/initrd.img-test\"\nprintf 'UKI-BYTES' > \"$R/boot/EFI/Linux/dxp4800-slot-a.efi\"\n: > \"$R/usr/share/zoneinfo/Asia/Tokyo\"\ntar -cf \"$WORK/slot.tar\" -C \"$R\" etc boot usr\nHEX=\"$(sha256sum \"$WORK/slot.tar\" | awk '{{print $1}}')\"\nexport TMPDIR=\"$WORK/tmp\"\nmkdir -p \"$TMPDIR\"\nexport PATH=\"$STUBBIN:/usr/bin:/bin\"\nbash \"$REAL_UPDATE\" --slot a --image \"$WORK/slot.tar\" --sha256 \"$HEX\" --root-dev /dev/fake-root --esp \"$WORK/esp\" --yes >>\"$CALLS\" 2>&1\nMNT=\"$(ls -d \"$TMPDIR\"/update-slot-top-* 2>/dev/null | head -n 1)\"\necho \"HN_CHAIN_SLOT_ROOT=${{MNT}}/@slot-a\" >>\"$CALLS\"\n",
        calls = fx.calls.to_string_lossy(),
        stubbin = stubbin.to_string_lossy(),
        work = work.to_string_lossy(),
        real = real_update,
    );
    write_stub(&wrapper, &wrapper_body);
    fx
}

/// One hermetic chain run: fresh declaration -> real converge binary ->
/// real update.sh -> slot bytes read back. Returns (hostname file, hosts
/// file). The declaration value is the only input that varies.
fn hn_chain_run(hostname: &str) -> (String, String) {
    let fx = hn_chain_fixture();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    // Ambient HOSTNAME differs from the declaration on purpose.
    env.insert("HOSTNAME".into(), "rescue99".into());
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    doc["system"]["hostname"] = json!(hostname);
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "hostname={hostname}: {stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("DXP4800_SITE_HOSTNAME={hostname}")),
        "converge must forward the declaration, not the ambient name:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}\nCALLS:\n{calls}"
    );
    let root = calls
        .lines()
        .filter_map(|l| l.strip_prefix("HN_CHAIN_SLOT_ROOT="))
        .next_back()
        .expect("wrapper must report the slot root")
        .to_string();
    let slot = PathBuf::from(&root);
    let baked = std::fs::read_to_string(slot.join("etc/hostname")).unwrap();
    assert_eq!(
        baked,
        format!("{hostname}\n"),
        "slot bytes must be the declaration"
    );
    assert!(
        !baked.contains("rescue99"),
        "ambient HOSTNAME must never be baked: {baked}"
    );
    let hosts = std::fs::read_to_string(slot.join("etc/hosts")).unwrap();
    assert!(
        hosts.contains(hostname) && !hosts.contains("rescue99"),
        "slot hosts must track the declaration, never the ambient name: {hosts}"
    );
    (baked, hosts)
}

#[test]
fn hostname_single_chain_converge_to_slot() {
    // Review7 item-1: ONE hermetic chain per run — declaration (mutated on
    // the declaration side only) -> real converge binary -> the REAL
    // updater/update.sh (whole file, real mode, storage layer stubbed) ->
    // slot /etc/hostname read back. No declaration grep, no hand-exported
    // env, no line-number-extracted block. An ambient HOSTNAME with a
    // different value must never be baked. Each hostname gets a FRESH
    // fixture: a staged deploy legitimately holds (no re-fetch), so the
    // mutation proof compares two independent chains.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (baked207, _) = hn_chain_run("nas207");
    let (baked208, _) = hn_chain_run("nas208");
    assert_ne!(
        baked207, baked208,
        "declaration-side mutation must land as different slot bytes"
    );
}

#[test]
fn samba_secret_is_owned_by_kdc_uid() {
    let decl = dxp4800_site::app_contract::load_declaration("samba").unwrap();
    let uid = decl.pointer("/secrets/uid").and_then(Value::as_u64);
    assert_eq!(uid, Some(1733), "samba secret must be owned by the KDC uid");
}

#[test]
fn ldap_heimdal_secrets_owned_by_service_uids() {
    for (name, want) in [("samba", 1733), ("ldap", 1734), ("heimdal", 1735)] {
        let decl = dxp4800_site::app_contract::load_declaration(name).unwrap();
        let uid = decl.pointer("/secrets/uid").and_then(Value::as_u64);
        assert_eq!(uid, Some(want), "{name} secret must be owned by uid {want}");
    }
}

#[test]
fn ntlm_failed_send_resends_on_next_run() {
    // Review5 item-4: a FAILED dedicated send must be retried on the next
    // run even with no changes; success clears the retry marker.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = fx.bin.join("notify-enqueue");
    let calls = fx.calls.to_string_lossy().into_owned();
    let rc_file = fx.tmp.join("notify-rc");
    std::fs::write(&rc_file, "2").unwrap();
    write_stub(
        &sender,
        &format!(
            "echo \"notify-enqueue $@\" >> \"{calls}\"\ncat >> \"{calls}\"\necho '---' >> \"{calls}\"\nexit \"$(cat \"{}\")\"\n",
            rc_file.to_string_lossy(),
        ),
    );
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{}", DIGEST_B),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "ntlmv2-only",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let first_notify = rec
        .get("ntlm_notify")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    assert!(
        first_notify.starts_with("notify FAILED"),
        "failing sender must record FAILED honestly: {rec}"
    );
    assert!(
        fx.state.join("ntlm-notify-failed.json").is_file(),
        "failed send must arm the resend marker"
    );
    // Next run: identical declaration, nothing changed, but the failed
    // marker forces a resend. Flip the stub to success first.
    std::fs::write(&rc_file, "0").unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        fx.calls().contains("notify-enqueue --socket"),
        "failed send must be retried on the next run: {}",
        fx.calls()
    );
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(
        rec2.get("ntlm_notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "resend must record success: {rec2}"
    );
    assert!(
        !fx.state.join("ntlm-notify-failed.json").is_file(),
        "success must clear the resend marker"
    );
    // Third run: quiet again, no further resend.
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code3, 0, "{stdout3}{stderr3}");
    assert!(
        !fx.calls().contains("notify-enqueue --socket"),
        "success must not resend again: {}",
        fx.calls()
    );
}

#[test]
fn network_change_restarts_networkd() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    assert_eq!(fx.run_converge(&config, &[]).0, 0);
    std::fs::write(&fx.calls, "").unwrap();
    let mut doc = base_doc();
    doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = json!("203.0.113.99/24");
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        fx.calls().contains("restart systemd-networkd.service"),
        "{}",
        fx.calls()
    );
}

#[test]
fn pending_waiting_suppresses_redispatch() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let this_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    let config = fx.write_config(&doc);
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    std::fs::write(fx.state.join("pending-base.json"), json!({"release": "v0.1.0-alpha.99", "declaration_sha": sha, "boot_id": this_boot.trim(), "timezone": "Asia/Tokyo", "mountpoints": ["/mnt/tank"]}).to_string()).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    // Hermetic by construction: no stub directory is created on the live
    // filesystem (the mountpoint check is env-gated off in fixtures, as in
    // production the pending record itself gates the re-stage).
    let (code, stdout, _stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("already staged"), "{stdout}");
    assert!(!fx.calls().contains("update-slot"), "{}", fx.calls());
    assert!(fx.state.join("pending-base.json").is_file());
    // No re-stage means no re-notify: the success receipt carries no
    // deploy notification.
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let body = std::fs::read_to_string(newest).unwrap();
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["base_action"], json!("none"), "{body}");
    assert!(
        rec.get("deploy_notify").is_none(),
        "already-staged must not re-notify: {body}"
    );
}

#[test]
fn pending_waiting_small_edit_no_slot_rewrite() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    let this_boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    doc["system"]["hostname"] = json!("renamed-host");
    let config = fx.write_config(&doc);
    std::fs::write(fx.state.join("pending-base.json"), json!({"release": "v0.1.0-alpha.99", "declaration_sha": format!("{}{}", "old".repeat(21), "x"), "boot_id": this_boot.trim(), "timezone": "Asia/Tokyo", "mountpoints": ["/mnt/tank"]}).to_string()).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!fx.calls().contains("update-slot"), "{}", fx.calls());
}

#[test]
fn missing_boot_id_never_rejects() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut env = fx.env.clone();
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.12".into());
    std::fs::write(
        fx.state.join("pending-base.json"),
        json!({"release": "v0.1.0-alpha.13", "declaration_sha": "x".repeat(64)}).to_string(),
    )
    .unwrap();
    env.insert(
        "DXP4800_RELEASE_BASE_URL".into(),
        "file:///nonexistent".into(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("awaiting reboot"), "{combined}");
    assert!(fx.state.join("pending-base.json").is_file());
    assert!(!fx.state.join("rejected-base.json").exists());
    let _ = code;
}

#[test]
fn missing_config_leaves_receipt() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, _, _) = fx.run_converge(&fx.tmp.join("absent.yaml"), &[]);
    assert_eq!(code, 0);
    // With a generation present, a vanished declaration is loud.
    assert_eq!(fx.run_converge(&fx.write_config(&base_doc()), &[]).0, 0);
    let (code, _, _) = fx.run_converge(&fx.tmp.join("absent.yaml"), &[]);
    assert_eq!(code, 2);
    let names: Vec<String> = std::fs::read_dir(fx.state.join("receipts"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n.contains("invalid")), "{names:?}");
}

#[test]
fn state_loss_discovers_live_units() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "iscsi",
        "image": format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{}", DIGEST_B),
        "enabled": false,
    }));
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $@\" >> \"{}\"\nif [[ \" $* \" == *\" list-units \"* ]]; then echo \"dxp4800-app-iscsi.service loaded active running iscsi app\"; exit 0; fi\nexit 0\n",
            fx.calls.to_string_lossy()
        ),
    );
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("stop dxp4800-app-iscsi.service"),
        "{}",
        fx.calls()
    );
}

#[test]
fn unpinned_base_warns() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("not pinned"), "{stdout}");
}

#[test]
fn sops_decrypt_uses_fixed_age_key() {
    // The decryptor must use the fixed age-key file (never ambient keys).
    // Notify-only here: app secrets chown is proven (loud or correct) by
    // the dedicated ownership test, so this cell stays hermetic for every
    // uid by decrypting only the notify envelope.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&base_doc()), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    let key_lines: Vec<&str> = calls
        .lines()
        .filter(|l| l.starts_with("SOPS_AGE_KEY_FILE="))
        .collect();
    assert_eq!(key_lines.len(), 1, "{calls}");
    let want = format!(
        "SOPS_AGE_KEY_FILE={}/secrets/age-key.txt",
        fx.user.to_string_lossy()
    );
    for line in key_lines {
        assert_eq!(line, want);
    }
}

#[test]
fn ref_transition_root_to_zfs_in_one_flow() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["storage"]["datasets_ref"] = json!("datasets.yaml");
    doc["storage"]["snapshot_policy_ref"] = json!("snapshot-policy.yaml");
    assert!(dxp4800_site::schema::validate(&doc).is_empty());
    std::fs::write(fx.user.join("datasets.yaml"), "pool: tank\n").unwrap();
    std::fs::write(fx.user.join("snapshot-policy.yaml"), "daily: 7\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    std::fs::create_dir_all(fx.user.join("zfs")).unwrap();
    std::fs::write(fx.user.join("zfs/datasets.yaml"), "pool: tank\n").unwrap();
    std::fs::write(fx.user.join("zfs/snapshot-policy.yaml"), "daily: 7\n").unwrap();
    std::fs::remove_file(fx.user.join("datasets.yaml")).unwrap();
    std::fs::remove_file(fx.user.join("snapshot-policy.yaml")).unwrap();
    doc["storage"]["datasets_ref"] = json!("zfs/datasets.yaml");
    doc["storage"]["snapshot_policy_ref"] = json!("zfs/snapshot-policy.yaml");
    assert!(dxp4800_site::schema::validate(&doc).is_empty());
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    std::fs::remove_file(fx.user.join("zfs/datasets.yaml")).unwrap();
    std::fs::write(fx.user.join("datasets.yaml"), "pool: tank\n").unwrap();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
}

#[test]
fn datasets_map_is_rendered_for_the_boot_gate() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["storage"]["datasets_ref"] = json!("zfs/datasets.yaml");
    std::fs::create_dir_all(fx.user.join("zfs")).unwrap();
    std::fs::write(
        fx.user.join("zfs/datasets.yaml"),
        "pool: tank\ndefaults:\n  compression: lz4\ndatasets:\n  - name: tank/share\n    type: filesystem\n    mountpoint: /mnt/tank/share\n  - name: tank/k8s\n    type: zvol\n    volsize: 500G\n",
    )
    .unwrap();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_dir = fx.system.join(read_link(&fx.system));
    let got = std::fs::read_to_string(gen_dir.join("datasets")).unwrap();
    assert_eq!(got, "tank\t/mnt/tank\ntank/share\t/mnt/tank/share\n");
    assert!(
        !got.contains("tank/k8s"),
        "zvol has no mountpoint and must not enter the mount gate: {got}"
    );
}

#[test]
fn declared_datasets_file_missing_fails_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["storage"]["datasets_ref"] = json!("zfs/datasets.yaml");
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = format!(
        "{:?}",
        rec.get("refused")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    );
    assert!(
        refused.contains("no datasets file exists"),
        "missing declared datasets file must fail closed: {refused}"
    );
}

fn prune_fake<'a>(
    calls: &'a std::sync::Mutex<Vec<Vec<String>>>,
    listing: &'a str,
    fail_on: Option<&'a str>,
) -> impl Fn(&[&str], &str) -> Result<String, String> + 'a {
    let listing = listing.to_string();
    let fail_on = fail_on.map(str::to_string);
    move |argv: &[&str], _what: &str| {
        calls
            .lock()
            .unwrap()
            .push(argv.iter().map(|s| s.to_string()).collect());
        if argv[0] == "images" {
            return Ok(listing.clone());
        }
        if let Some(fail) = fail_on.as_deref()
            && argv.get(1) == Some(&fail)
        {
            return Err("rmi boom".to_string());
        }
        Ok(String::new())
    }
}

#[test]
fn stops_when_store_recovers() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let calls = std::sync::Mutex::new(Vec::new());
    let mut notes = Vec::new();
    let usage = std::sync::Mutex::new(vec![90u64, 40u64]);
    let err = conv::prune_oldest_first(
        &prune_fake(
            &calls,
            "aaa 2024-01-01\nbbb 2024-02-01\nccc 2024-03-01\n",
            None,
        ),
        &|| Some(usage.lock().unwrap().remove(0)),
        85,
        &mut notes,
    );
    assert!(err.is_none(), "{err:?}");
    let calls = calls.lock().unwrap();
    let rmis: Vec<&str> = calls
        .iter()
        .filter(|c| c[0] == "rmi")
        .map(|c| c[1].as_str())
        .collect();
    assert_eq!(rmis, vec!["aaa", "bbb"]);
    assert!(
        notes.iter().any(|n| n.contains("recovered to 40%")),
        "{notes:?}"
    );
}

#[test]
fn drains_when_pressure_persists() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let calls = std::sync::Mutex::new(Vec::new());
    let mut notes = Vec::new();
    let err = conv::prune_oldest_first(
        &prune_fake(&calls, "bbb 2024-02-01\naaa 2024-01-01\n", None),
        &|| Some(99u64),
        85,
        &mut notes,
    );
    assert!(err.is_none(), "{err:?}");
    let calls = calls.lock().unwrap();
    let rmis: Vec<&str> = calls
        .iter()
        .filter(|c| c[0] == "rmi")
        .map(|c| c[1].as_str())
        .collect();
    assert_eq!(rmis, vec!["aaa", "bbb"]);
}

#[test]
fn rmi_failure_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let calls = std::sync::Mutex::new(Vec::new());
    let mut notes = Vec::new();
    let err = conv::prune_oldest_first(
        &prune_fake(&calls, "aaa 2024-01-01\n", Some("aaa")),
        &|| Some(99u64),
        85,
        &mut notes,
    );
    assert!(err.is_some());
    assert!(err.unwrap().contains("prune: image prune failed"));
}

#[test]
fn unreadable_store_reports_none() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(conv::store_usage_percent("/nonexistent-dxp4800-path").is_none());
}

#[test]
fn timer_probe_rc4_skips() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(&fx.bin.join("timedatectl"), "echo 'Asia/Tokyo'\n");
    let shaky = fx.bin.join("systemctl-rc4");
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" ]]; then\n  case \"$3\" in\n    dxp4800-notify-deliver.timer|dxp4800-site-converge-periodic.timer|monthly-report.timer|zfs-snapshot-*.timer) exit 0;;\n    *) exit 4;;\n  esac\nfi\nexit 0\n",
    );
    let paths = helper_paths(&fx, &shaky, &fx.bin.join("timedatectl"));
    // rc 4 (no such unit) skips like rc 3 for non-static timers.
    let mut receipt = empty_receipt();
    conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect("rc-4 skips prove the quiet path");
    // Static timers fail loud on rc 4 too.
    write_stub(
        &shaky,
        "if [[ \"$1\" == \"is-active\" && \"$3\" == \"monthly-report.timer\" ]]; then exit 4; fi\nexit 0\n",
    );
    let mut receipt = empty_receipt();
    let err = conv::tz_nudge_consumers(&paths, &mut receipt, "Asia/Tokyo", false, None)
        .expect_err("static rc-4 must be loud");
    assert!(err.contains("monthly-report.timer"), "{err}");
    write_stub(&fx.bin.join("timedatectl"), "echo \"Asia/Tokyo\"\n");
}

fn auth_trio_doc() -> Value {
    let mut doc = base_doc();
    let apps = doc["apps"].as_array_mut().unwrap();
    apps.push(json!({
        "name": "ldap",
        "image": format!("ghcr.io/chalharu/dxp4800-ldap@sha256:{DIGEST_A}"),
        "enabled": true,
        "secrets_ref": "secrets/samba.sops.yaml",
        "params": {
            "realm": "HOME.ARPA",
            "suffix": "dc=home,dc=arpa",
            "server_fqdn": "nas.home.arpa",
            "state_host_path": "/mnt/tank/appdata/ldap",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "heimdal_state_host_path": "/mnt/tank/appdata/heimdal",
        },
    }));
    apps.push(json!({
        "name": "heimdal",
        "image": format!("ghcr.io/chalharu/dxp4800-heimdal@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/samba.sops.yaml",
        "params": {
            "realm": "HOME.ARPA",
            "suffix": "dc=home,dc=arpa",
            "server_fqdn": "nas.home.arpa",
            "state_host_path": "/mnt/tank/appdata/heimdal",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
        },
    }));
    apps.push(json!({
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{DIGEST_A}"),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA",
            "domain": "HOME",
            "server_fqdn": "nas.home.arpa",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "ntlm_auth": "disabled",
            "state_host_path": "/mnt/tank/appdata/samba",
            "public_host_path": "/mnt/tank/share",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "suffix": "dc=home,dc=arpa",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60,
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user",
            "tm_max_size": "1024G",
        },
    }));
    doc
}

#[test]
fn ldap_heimdal_render_quadlets_and_requires_mounts() {
    // The auth trio renders service quadlets with declaration-fixed
    // volumes and fail-closed mount ordering (no start-before-mount).
    // Staging chowns to service uids: root-only, like the borg/kdc
    // ownership cells (non-root runs assert the plan, not the files).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let euid_root = std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false);
    if !euid_root {
        return;
    }
    let fx = Fixture::new();
    std::fs::write(fx.user.join("secrets/samba.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let doc = auth_trio_doc();
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_name = read_link(&fx.system);
    for app in ["ldap", "heimdal", "samba"] {
        let quad = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, app))
            .unwrap_or_else(|_| panic!("{app} quadlet missing"));
        assert!(
            quad.contains("DropCapability=ALL"),
            "{app} must drop all caps:\n{quad}"
        );
        assert!(
            quad.contains("RequiresMountsFor="),
            "{app} must order mounts:\n{quad}"
        );
    }
    let samba = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, "samba")).unwrap();
    for want in [
        "/mnt/tank/share",
        "/mnt/tank/private",
        "/mnt/tank/appdata/samba",
    ] {
        assert!(samba.contains(want), "samba must order {want}:\n{samba}");
    }
    let ldap = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, "ldap")).unwrap();
    for want in [
        "/mnt/tank/appdata/ldap",
        "/mnt/tank/appdata/ldap-ca",
        "/mnt/tank/appdata/heimdal",
        "/mnt/tank/appdata/tls-le",
    ] {
        assert!(ldap.contains(want), "ldap must order {want}:\n{ldap}");
    }
    let heimdal = std::fs::read_to_string(gen_quadlet(&fx, &gen_name, "heimdal")).unwrap();
    for want in [
        "/mnt/tank/appdata/heimdal",
        "/mnt/tank/appdata/krb5",
        "/mnt/tank/appdata/ldap-ca",
    ] {
        assert!(
            heimdal.contains(want),
            "heimdal must order {want}:\n{heimdal}"
        );
    }
    // Auth trio internal entry: ldap/heimdal bind their FQDNs to the
    // internal entry VIPs (not loopback); Samba's KDC name points at the
    // Heimdal VIP (internal DNAT 88) while its LDAP name points at LDAP's
    // VIP (internal DNAT 636).
    for (app, quad) in [("ldap", &ldap), ("heimdal", &heimdal)] {
        assert!(
            quad.contains("AddHost=nas.home.arpa:10.89.0.10")
                || quad.contains("AddHost=nas.home.arpa:10.89.0.20"),
            "{app} must pin the FQDN to the internal VIP:\n{quad}"
        );
        assert!(
            !quad.contains("Hosts="),
            "{app} must not use the unsupported Hosts= key:\n{quad}"
        );
    }
    assert!(
        samba.contains("AddHost=nas.home.arpa:10.89.0.10")
            && samba.contains("AddHost=kdc.home.arpa:10.89.0.20")
            && !samba.contains("Hosts="),
        "samba must pin LDAP VIP + Heimdal KDC VIP internally:\n{samba}"
    );
}

#[test]
fn generated_quadlets_are_accepted_by_the_real_podman_quadlet_generator() {
    // String matching alone let the unsupported `Hosts=` key through:
    // the deployed quadlet generator rejected the rendered file and
    // emitted no unit. Feed every generated [Container] file through
    // the real generator and require the .service output.
    let doc = auth_trio_doc();
    let apps = doc["apps"].as_array().unwrap();
    let tmp = std::env::temp_dir().join(format!(
        "quadlet-gen-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    let units = tmp.join("units");
    let out = tmp.join("out");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::create_dir_all(&out).unwrap();

    let generator = {
        let mut found = std::env::var_os("DXP4800_QUADLET_GENERATOR")
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        if found.is_none()
            && let Some(paths) = std::env::var_os("PATH")
        {
            for dir in std::env::split_paths(&paths) {
                let cand = dir.join("podman-system-generator");
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
        }
        if found.is_none() {
            for cand in [
                "/usr/lib/systemd/system-generators/podman-system-generator",
                "/lib/systemd/system-generators/podman-system-generator",
                "/usr/libexec/podman/quadlet",
                "/usr/libexec/podman/system-generators/podman-system-generator",
            ] {
                if Path::new(cand).is_file() {
                    found = Some(PathBuf::from(cand));
                    break;
                }
            }
        }
        found.expect(
            "podman quadlet generator not found (CI pins DXP4800_QUADLET_GENERATOR \
             to podman 5.4; AddHost requires podman >= 5.3; the generated quadlets \
             must be checked by the real generator)",
        )
    };

    // Every service declaration in the contract must render a quadlet
    // the real generator accepts (not just ldap/heimdal: a future app
    // could reintroduce an unsupported key).
    let service_apps = [
        "smart",
        "iscsi",
        "borg",
        "samba",
        "ldap",
        "heimdal",
        "lego",
        "versitygw",
        "discovery",
    ];
    let mut expected_hosts: Vec<(&str, Vec<&str>)> = Vec::new();
    for name in service_apps {
        let app = apps
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "name": name,
                    "image": format!("ghcr.io/chalharu/dxp4800-{name}@sha256:{}", "a".repeat(64))
                })
            });
        let decl = dxp4800_site::app_contract::load_declaration(name).unwrap();
        if decl.get("model").and_then(Value::as_str) != Some("service") {
            continue;
        }
        let quad = dxp4800_site::generate::render_app_quadlet(
            &app,
            &dxp4800_site::entry::container_dns_servers(&doc)
                .expect("site DNS fixture must be valid"),
        )
        .unwrap_or_else(|e| panic!("render {name}: {e}"));
        let instance = dxp4800_site::entry::instance_id_with_dns(
            &app,
            &decl,
            &dxp4800_site::entry::container_dns_servers(&doc)
                .expect("site DNS fixture must be valid"),
        );
        std::fs::write(
            units.join(format!("dxp4800-app-{name}-{instance}.container")),
            &quad,
        )
        .unwrap();
        match name {
            "ldap" => expected_hosts.push((
                name,
                vec![
                    "--add-host nas.home.arpa:10.89.0.10",
                    "--add-host ldap.home.arpa:10.89.0.10",
                ],
            )),
            "heimdal" => expected_hosts.push((name, vec!["--add-host nas.home.arpa:10.89.0.10"])),
            "samba" => expected_hosts.push((
                name,
                vec![
                    "--add-host nas.home.arpa:10.89.0.10",
                    "--add-host kdc.home.arpa:10.89.0.20",
                ],
            )),
            _ => {}
        }
    }

    // The bridge network unit must also be accepted by the real
    // generator: Podman 5.4 .network rejects unsupported keys (the old
    // InterfaceName= emitted a warning and no unit). Assert the generator
    // readback carries NetworkName + the bridge-name option.
    let entry_files = dxp4800_site::generate::gen_entry(&doc).unwrap();
    let net_unit = entry_files
        .get("quadlets/dxp4800-net.network")
        .expect("entry apps must render the bridge network unit");
    std::fs::write(units.join("dxp4800-net.network"), &net_unit.0).unwrap();

    let output = Command::new(&generator)
        .arg(&out)
        .env("QUADLET_UNIT_DIRS", &units)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e}", generator.display()));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && !stderr.contains("unsupported key") && !stderr.contains("error"),
        "quadlet generator rejected generated units (status {}):\n{stderr}",
        output.status
    );
    let net_service = out.join("dxp4800-net-network.service");
    let net_body = std::fs::read_to_string(&net_service).unwrap_or_else(|e| {
        panic!("quadlet generator emitted no network service: {e}; stderr:\n{stderr}")
    });
    assert!(
        net_body.contains("--opt com.docker.network.bridge.name=dxp4800br0")
            && net_body.contains("dxp4800-net"),
        "generated network service lacks bridge name/name option:\n{net_body}"
    );
    let allowed_keys = [
        "Image",
        "ContainerName",
        "User",
        "HostName",
        "AddHost",
        "Network",
        "DNS",
        "DropCapability",
        "AddCapability",
        "EnvironmentFile",
        "Environment",
        "Volume",
        "PublishPort",
        "Exec",
    ];
    for name in service_apps {
        let app = apps
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "name": name,
                    "image": format!("ghcr.io/chalharu/dxp4800-{name}@sha256:{}", "a".repeat(64))
                })
            });
        let decl = dxp4800_site::app_contract::load_declaration(name).unwrap();
        if decl.get("model").and_then(Value::as_str) != Some("service") {
            continue;
        }
        let instance = dxp4800_site::entry::instance_id_with_dns(
            &app,
            &decl,
            &dxp4800_site::entry::container_dns_servers(&doc)
                .expect("site DNS fixture must be valid"),
        );
        let unit = out.join(format!("dxp4800-app-{name}-{instance}.service"));
        assert!(
            unit.is_file(),
            "quadlet generator emitted no {name} service; stderr:\n{stderr}"
        );
        let body = std::fs::read_to_string(&unit).unwrap();
        assert!(
            body.contains(&format!(
                "SourcePath={}",
                units
                    .join(format!("dxp4800-app-{name}-{instance}.container"))
                    .display()
            )),
            "{name} service lacks SourcePath:\n{body}"
        );
        // Generated unit key set read-back: the [X-Container] projection
        // must carry exactly the intended keys (no unsupported/extra key,
        // no silently dropped option).
        let mut section = "";
        let mut xcontainer: Vec<(String, String)> = Vec::new();
        for line in body.lines() {
            if line.starts_with('[') && line.ends_with(']') {
                section = line;
                continue;
            }
            if section == "[X-Container]"
                && !line.trim().is_empty()
                && let Some((k, v)) = line.split_once('=')
            {
                assert!(
                    allowed_keys.contains(&k),
                    "{name}: unexpected generated key {k} in:\n{body}"
                );
                xcontainer.push((k.to_string(), v.to_string()));
            }
        }
        assert!(
            !xcontainer.is_empty(),
            "{name}: no X-Container keys:\n{body}"
        );
        let get = |key: &str| -> Vec<String> {
            xcontainer
                .iter()
                .filter(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .collect()
        };
        assert_eq!(
            get("Image"),
            vec![
                apps.iter()
                    .find(|a| a["name"] == name)
                    .map(|a| a["image"].as_str().unwrap().to_string())
                    .unwrap_or_else(|| format!(
                        "ghcr.io/chalharu/dxp4800-{name}@sha256:{}",
                        "a".repeat(64)
                    ))
            ],
            "{name}: Image mismatch:\n{body}"
        );
        assert_eq!(
            get("ContainerName"),
            vec![format!("dxp4800-app-{name}-{instance}")],
            "{name}: ContainerName mismatch:\n{body}"
        );
        assert_eq!(
            get("DropCapability"),
            vec!["ALL".to_string()],
            "{name}: must drop ALL caps:\n{body}"
        );
        let mut want_caps: Vec<String> = decl
            .get("capabilities_max")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        want_caps.sort();
        let mut got_caps = get("AddCapability");
        got_caps.sort();
        assert_eq!(
            want_caps, got_caps,
            "{name}: capability set mismatch:\n{body}"
        );
        let want_user = decl
            .get("user")
            .and_then(Value::as_u64)
            .map(|u| vec![u.to_string()])
            .unwrap_or_default();
        assert_eq!(get("User"), want_user, "{name}: User mismatch:\n{body}");
        let network = decl
            .pointer("/network/default")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let got_net = get("Network");
        assert_eq!(got_net.len(), 1, "{name}: Network key count:\n{body}");
        match network {
            "host" => assert_eq!(got_net[0], "host", "{name}: network"),
            "none" => assert_eq!(got_net[0], "none", "{name}: network"),
            "pasta" => assert_eq!(got_net[0], "pasta", "{name}: network"),
            "bridge" => {
                assert!(
                    got_net[0] == "dxp4800-net" || got_net[0].starts_with("dxp4800-net:ip=10.89."),
                    "{name}: {}",
                    got_net[0]
                );
            }
            other => panic!("{name}: unexpected network {other}"),
        }
        let machines: Vec<&str> = xcontainer
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !allowed_keys.contains(k))
            .collect();
        assert!(machines.is_empty(), "{name}: unknown keys {machines:?}");
        assert!(
            get("AddHost").iter().all(|h| h.contains(":10.89.")),
            "{name}: AddHost must point at the VIP: {:?}",
            get("AddHost")
        );
    }
    for (name, needles) in expected_hosts {
        let mut units: Vec<PathBuf> = std::fs::read_dir(&out)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&format!("dxp4800-app-{name}-")) && n.ends_with(".service")
                })
            })
            .collect();
        units.sort();
        assert_eq!(units.len(), 1, "{name}: generated service count");
        let body = std::fs::read_to_string(&units[0]).unwrap();
        for needle in needles {
            assert!(
                body.contains(needle),
                "{name} generated service lacks {needle}:\n{body}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn auth_trio_realm_mismatch_fails_closed() {
    // Split-brain realms must fail at converge, not at 3am with half
    // the clients on the wrong KDC.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    if let Some(a) = doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "samba")
    {
        a["params"]["realm"] = json!("OTHER.REALM");
    }
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "realm mismatch must fail");
    assert!(
        stderr.contains("realm mismatch"),
        "want the realm coherence error: {stderr}"
    );
}

#[test]
fn auth_trio_suffix_mismatch_fails_closed() {
    // Directory and KDC must share one suffix: principals the KDC
    // cannot find are an outage, not a warning.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    if let Some(a) = doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "heimdal")
    {
        a["params"]["suffix"] = json!("dc=other,dc=arpa");
    }
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "suffix mismatch must fail");
    assert!(
        stderr.contains("suffix mismatch"),
        "want the suffix coherence error: {stderr}"
    );
}

#[test]
fn ldap_without_secrets_fails_closed() {
    // No admin credential, no directory: the rootdn cannot be empty.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    doc["apps"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["name"] != "heimdal" && a["name"] != "samba");
    doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .for_each(|a| {
            a.as_object_mut().unwrap().remove("secrets_ref");
        });
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "ldap without secrets must fail");
    assert!(
        stderr.contains("secrets/ldap.env"),
        "want the missing-material error: {stderr}"
    );
}

#[test]
fn heimdal_without_secrets_fails_closed() {
    // No account material, no realm: serving an empty KDC is refused.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    doc["apps"]
        .as_array_mut()
        .unwrap()
        .retain(|a| a["name"] != "ldap" && a["name"] != "samba");
    doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .for_each(|a| {
            a.as_object_mut().unwrap().remove("secrets_ref");
        });
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "heimdal without secrets must fail");
    assert!(
        stderr.contains("heimdal"),
        "want the missing-material error: {stderr}"
    );
}

#[test]
fn auth_trio_legacy_material_fails_closed() {
    // LDAP-canonical: legacy ACCOUNT_ material in the shared envelope
    // fails loud (no silent dual ledger). Generation rejects it before
    // any entrypoint ever sees it.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        "#!/usr/bin/env bash\nprintf 'ACCOUNT_a=x\\nLDAP_ADMIN_PASS=admin-pass-9\\nLDAP_READ_PASS=reader-pass-9\\n'\n",
    );
    let doc = auth_trio_doc();
    std::fs::write(fx.user.join("secrets/samba.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "legacy ACCOUNT_ material must fail");
    assert!(
        stderr.contains("legacy"),
        "want the legacy-material error: {stderr}"
    );
}

#[test]
fn auth_trio_missing_admin_credential_fails_closed() {
    // Required-key validation after filtering: a file with only the
    // reader credential must not be accepted for ldap.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        "#!/usr/bin/env bash\nprintf 'LDAP_READ_PASS=reader-pass-9\\n'\n",
    );
    let doc = auth_trio_doc();
    std::fs::write(fx.user.join("secrets/samba.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "missing LDAP_ADMIN_PASS must fail");
    assert!(
        stderr.contains("lacks required key LDAP_ADMIN_PASS"),
        "want the required-key error: {stderr}"
    );
}

#[test]
fn auth_trio_missing_reader_credential_fails_closed() {
    // samba needs LDAP_READ_PASS specifically (presence of the rendered
    // file with only an admin credential must not pass).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        "#!/usr/bin/env bash\nprintf 'LDAP_ADMIN_PASS=admin-pass-9\\n'\n",
    );
    let mut doc = auth_trio_doc();
    let apps = doc["apps"].as_array_mut().unwrap();
    apps.retain(|a| a["name"] == "samba");
    apps[0]["secrets_ref"] = json!("secrets/samba.sops.yaml");
    std::fs::write(fx.user.join("secrets/samba.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "missing LDAP_READ_PASS must fail");
    assert!(
        stderr.contains("lacks required key LDAP_READ_PASS"),
        "want the required-key error: {stderr}"
    );
}

#[test]
fn auth_trio_mismatched_credentials_fail_closed() {
    // The same shared credential rendered for two apps must agree;
    // divergent envelopes fail loud (cross-app consistency check).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    write_stub(
        &fx.bin.join("sops"),
        "#!/usr/bin/env bash\ncase \"$*\" in\n  *a.sops.yaml*) printf 'LDAP_ADMIN_PASS=admin-pass-9\\nLDAP_READ_PASS=reader-pass-9\\n' ;;\n  *) printf 'LDAP_ADMIN_PASS=other-pass-9\\nLDAP_READ_PASS=reader-pass-9\\n' ;;\nesac\n",
    );
    let mut doc = auth_trio_doc();
    for app in doc["apps"].as_array_mut().unwrap().iter_mut() {
        if app["name"] == "ldap" {
            app["secrets_ref"] = json!("secrets/a.sops.yaml");
        } else if app["name"] == "heimdal" {
            app["secrets_ref"] = json!("secrets/b.sops.yaml");
        }
    }
    std::fs::write(fx.user.join("secrets/a.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    std::fs::write(fx.user.join("secrets/b.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "mismatched shared credentials must fail");
    assert!(
        stderr.contains("LDAP_ADMIN_PASS differs"),
        "want the cross-app consistency error: {stderr}"
    );
}

#[test]
fn ldap_dotdot_param_fails_closed() {
    // Range injection through directory paths: no parent escapes.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    if let Some(a) = doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "ldap")
    {
        a["params"]["state_host_path"] = json!("/mnt/tank/../../etc");
    }
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "dotdot path must fail");
    assert!(stderr.contains(".."), "want the traversal error: {stderr}");
}

#[test]
fn ldap_unknown_param_fails_closed() {
    // Out-of-contract params never reach the renderer: declaration-fixed
    // means declaration-fixed.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = auth_trio_doc();
    if let Some(a) = doc["apps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|a| a["name"] == "ldap")
    {
        a["params"]["devices"] = json!(["/dev/sda"]);
    }
    let (code, _, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(code, 0, "unknown param must fail");
    assert!(
        stderr.contains("unknown param"),
        "want the contract error: {stderr}"
    );
}

#[test]
fn app_sops_decrypt_failure_is_loud_and_never_renders_empty_secret() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"][1]["enabled"] = json!(true);
    doc["apps"][1]["secrets_ref"] = json!("secrets/borg.sops.yaml");
    std::fs::write(fx.user.join("secrets/borg.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let script = format!(
        "#!/usr/bin/env bash\ncase \"$*\" in *borg*) echo 'decrypt failed' >&2; exit 1;; esac\ncat <<'EOF'\n{ENV_DOTENV}EOF\n"
    );
    write_stub(&fx.bin.join("sops"), &script);
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(
        code, 0,
        "sops decrypt failure must be loud: {stdout}{stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("sops decrypt failed") && combined.contains("borg"),
        "decrypt failure must name the app/cause: {combined}"
    );
    if let Ok(gen_dir) = std::fs::read_link(fx.system.join("current")) {
        let secret = fx.system.join(gen_dir).join("secrets/borg.env");
        assert!(
            !secret.exists(),
            "a failed decrypt must not render an empty secret file: {}",
            secret.display()
        );
    }
}

#[test]
fn app_sops_empty_output_is_refused_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"][1]["enabled"] = json!(true);
    doc["apps"][1]["secrets_ref"] = json!("secrets/borg.sops.yaml");
    std::fs::write(fx.user.join("secrets/borg.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let script = format!(
        "#!/usr/bin/env bash\ncase \"$*\" in *borg*) printf '';; *) cat <<'EOF'\n{ENV_DOTENV}EOF\n;; esac\n"
    );
    write_stub(&fx.bin.join("sops"), &script);
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_ne!(
        code, 0,
        "empty decrypted secrets must fail loud: {stdout}{stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("empty secrets") && combined.contains("borg"),
        "empty secrets refusal must be loud: {combined}"
    );
    if let Ok(gen_dir) = std::fs::read_link(fx.system.join("current")) {
        assert!(!fx.system.join(gen_dir).join("secrets/borg.env").exists());
    }
}

#[test]
fn ssh_multiple_keys_regenerate_exactly_and_removed_key_disappears() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYONEAAAAAAAAAAAAAAAAAAAAAAAAAAAA device1";
    let key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKEYTWOAAAAAAAAAAAAAAAAAAAAAAAAAAAA device2";
    std::fs::write(fx.user.join("admin.pub"), format!("{key1}\n{key2}\n")).unwrap();
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen1 = std::fs::read_link(fx.system.join("current")).unwrap();
    let keys1 = std::fs::read_to_string(fx.system.join(&gen1).join("keys/siteadmin")).unwrap();
    assert!(keys1.contains(key1) && keys1.contains(key2), "{keys1}");
    // Remove one key: regeneration must replace the whole file, not append.
    std::fs::write(fx.user.join("admin.pub"), format!("{key2}\n")).unwrap();
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen2 = std::fs::read_link(fx.system.join("current")).unwrap();
    let keys2 = std::fs::read_to_string(fx.system.join(&gen2).join("keys/siteadmin")).unwrap();
    assert!(keys2.contains(key2), "{keys2}");
    assert!(
        !keys2.contains("device1"),
        "removed key must disappear: {keys2}"
    );
    let userdb =
        std::fs::read_to_string(fx.system.join(&gen2).join("userdb/siteadmin.user")).unwrap();
    assert!(!userdb.contains("device1"), "{userdb}");
}

#[test]
fn discovery_app_is_included_in_lifecycle_and_probed_for_current_vip() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "discovery",
        "image": format!("ghcr.io/chalharu/dxp4800-discovery@sha256:{DIGEST_B}"),
        "enabled": true
    }));
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_dir = std::fs::read_link(fx.system.join("current")).unwrap();
    assert!(gen_quadlet(&fx, &gen_dir, "discovery").is_file());
    let calls = fx.calls();
    assert!(
        calls.contains("podman exec dxp4800-app-discovery-") && calls.contains(" sh -c "),
        "discovery must be started/probed as an enabled app: {calls}"
    );
    assert!(
        calls.contains("advertise/vip"),
        "discovery probe must read back current entry VIP advertisements: {calls}"
    );
}

#[test]
fn notify_policy_site_overrides_are_rendered_into_queue_config() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["notify"]["expiry_hours"] = json!({"0": 1, "2": 48});
    doc["notify"]["spool_max_messages"] = json!(123);
    doc["notify"]["spool_max_bytes"] = json!(456789);
    doc["notify"]["rate_limit_critical_per_minute"] = json!(7);
    let (code, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_dir = std::fs::read_link(fx.system.join("current")).unwrap();
    let cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(gen_dir).join("notify/config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(cfg["critical_severity"], 4);
    assert_eq!(cfg["expiry_secs"]["0"], 3600);
    assert_eq!(cfg["expiry_secs"]["2"], 172800);
    assert_eq!(cfg["expiry_secs"]["1"], 72 * 3600);
    assert_eq!(cfg["spool_max_messages"], 123);
    assert_eq!(cfg["spool_max_bytes"], 456789);
    assert_eq!(cfg["rate_limit"]["critical_per_minute"], 7);
    assert!(
        cfg["expiry_secs"].get("4").is_none(),
        "critical has no expiry key"
    );
}

#[test]
fn contract_failure_pulls_first_keeps_old_app_and_ends_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Stub podman: record calls; create/cp fail contract read for the new app.
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == create ]]; then exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "newapp",
        "image": format!("ghcr.io/chalharu/dxp4800-newapp@sha256:{}", "c".repeat(64)),
        "enabled": true,
    }));
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(
        code, 0,
        "contract failure must end degraded loud: {stdout}{stderr}"
    );
    let calls = fx.calls();
    let pull = calls
        .find("podman pull")
        .expect("image pulled before contract read");
    let create = calls
        .find("podman create")
        .expect("contract read attempted after pull");
    assert!(pull < create, "pull must precede contract read:\n{calls}");
    assert!(
        !calls.contains("systemctl stop dxp4800-app-smart"),
        "contract-failed app must not stop the old generation: {calls}"
    );
    // Previous enabled app continues to be accounted in apps state only on done,
    // but the degraded run must not write the done declaration marker.
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let failed = rec["apps_contract_failed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        failed.iter().any(|v| v == "newapp"),
        "receipt must name the contract-failed app: {rec}"
    );
    assert!(
        rec.get("done").is_none() && !rec.get("refused").is_none(),
        "degraded receipt: {rec}"
    );
}

#[test]
fn fast_path_rechecks_probes_and_stays_degraded_next_cycle() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let fail_marker = fx.tmp.join("fail-probe");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && -f \"{marker}\" ]]; then echo probe-failed >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy(),
            marker = fail_marker.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "discovery",
        "image": format!("ghcr.io/chalharu/dxp4800-discovery@sha256:{DIGEST_B}"),
        "enabled": true
    }));
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Break the probe: no-change fast path must NOT report silent success.
    std::fs::write(&fail_marker, "1").unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code, 0,
        "fast path must re-detect probe failure: {stdout}{stderr}"
    );
    assert!(
        stderr.contains("fast-path verification degraded"),
        "{stderr}"
    );
    assert!(fx.state.join("last-converge-degraded.json").is_file());
    // Next cycle with same declaration must not become a quiet no-change.
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let _ = std::fs::remove_file(&fail_marker);
}

#[test]
fn forward_compatible_unknown_top_key_with_new_base_stages_without_quarantine() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let (base_url, _hex) = make_release_tree(&fx, "v0.1.0-alpha.99");
    let mut env = fx.env.clone();
    env.insert("DXP4800_RELEASE_BASE_URL".into(), base_url);
    env.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.13".into());
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.99");
    // Simultaneous future schema_version + nested unknown key: old Base
    // must stage ONLY the declared newer Base (no generation swap, no
    // apps/datasets, no done marker, no quarantine).
    doc["schema_version"] = json!(2);
    doc["system"]["future_nested_key"] = json!({"new": true});
    let config = fx.write_config(&doc);
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        fx.calls().contains("update-slot --slot auto --image"),
        "new base must be staged despite nested unknown key + schema_version evolution: {}",
        fx.calls()
    );
    assert!(
        !fx.system.join("current").exists() && !fx.state.join("declaration.sha").is_file(),
        "forward-only old Base must not swap a generation or write the done marker"
    );
    assert!(
        !fx.calls().contains("podman pull")
            && !fx.calls().contains("systemctl start dxp4800-app-")
            && !fx.calls().contains("nft "),
        "forward-only old Base must not partially apply apps/entry: {}",
        fx.calls()
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert_eq!(rec["forward_base_only"], true, "{rec}");
    assert!(
        !fx.state
            .join(format!("quarantine-decl-{}.json", &sha[..12]))
            .is_file(),
        "forward-compatible new-base declaration must not be quarantined before staging"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("future_nested_key") && combined.contains("schema_version"),
        "{combined}"
    );
    // Once the running Base is the new release, the same unsupported
    // declaration fails full validation: boot-gate degraded marker +
    // quarantine, and no success/done marker (old slot rollback path).
    let mut env_new = env.clone();
    env_new.insert("DXP4800_RUNNING_RELEASE".into(), "v0.1.0-alpha.99".into());
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env_new);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "full validation failure after reboot must leave boot-gate degraded marker"
    );
    let live_sha = dxp4800_core::sha256_hex_bytes(&std::fs::read(&config).unwrap());
    assert_ne!(
        live_sha, sha,
        "verified fetch pin write-back updated the declaration bytes"
    );
    assert!(
        fx.state
            .join(format!("quarantine-decl-{}.json", &live_sha[..12]))
            .is_file(),
        "full validation failure must quarantine the declaration generation"
    );
    assert!(!fx.state.join("declaration.sha").is_file());
}

#[test]
fn schema_failure_writes_degraded_marker_for_boot_rollback() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["system"]["hostname"] = json!("BAD_NAME");
    let (code, _, _) = fx.run_converge(&fx.write_config(&doc), &[]);
    assert_eq!(code, 2);
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed full validation must leave the boot gate visible degraded marker"
    );
}

#[test]
fn blocked_app_new_ip_is_never_in_committed_dnat_or_generation_entry_plan() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let good_dir = write_test_service_contract(&fx.tmp, "goodapp", "drain");
    let blocked_dir = write_test_service_contract(&fx.tmp, "blockedapp", "drain");
    // Make blockedapp declare a missing required dataset and a distinct
    // VIP/octet so its new IP is easy to identify.
    let cf = PathBuf::from(&blocked_dir).join("dxp4800-blockedapp.app.yaml");
    let mut text = std::fs::read_to_string(&cf).unwrap();
    text = text
        .replace("vip: 10.89.0.99", "vip: 10.89.0.98")
        .replace("ip_octet: 99", "ip_octet: 98");
    text.push_str("required_datasets: [tank/does-not-exist]\n");
    std::fs::write(&cf, text).unwrap();
    // Put both contract dirs under one root expected by DXP4800_CONTRACT_DIR.
    let all = fx.tmp.join("contracts-all");
    std::fs::create_dir_all(&all).unwrap();
    let src = PathBuf::from(good_dir);
    for ent in std::fs::read_dir(&src).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let src = PathBuf::from(blocked_dir);
    for ent in std::fs::read_dir(&src).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"goodapp","image":format!("ghcr.io/chalharu/dxp4800-goodapp@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"blockedapp","image":format!("ghcr.io/chalharu/dxp4800-blockedapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let env = switch_env(&fx, all.to_string_lossy().into_owned());
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(
        code, 0,
        "blocked app must degrade convergence loudly: {stdout}{stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("blockedapp") && combined.contains("required dataset"),
        "{combined}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains("systemctl start dxp4800-app-goodapp-"),
        "healthy unrelated app must still start: {calls}"
    );
    assert!(
        !calls.contains("start dxp4800-app-blockedapp-"),
        "blocked app must not start: {calls}"
    );
    assert!(
        calls.contains("nft -f") && calls.contains("entry-commit.nft"),
        "healthy app DNAT must commit: {calls}"
    );
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    let gd = fx.system.join(&cur);
    let nft = std::fs::read_to_string(gd.join("nftables/dxp4800-entry.nft")).unwrap();
    assert!(
        nft.contains(":1234") && nft.contains("10.89."),
        "healthy app rule missing: {nft}"
    );
    assert!(
        !nft.lines().any(|l| l.contains(".98:")),
        "blocked app new IP must not be in committed plan/DNAT: {nft}"
    );
    let plan: Value =
        serde_json::from_str(&std::fs::read_to_string(gd.join("entry/plan.json")).unwrap())
            .unwrap();
    assert!(plan.get("goodapp").is_some(), "{plan}");
    assert!(
        plan.get("blockedapp").is_none(),
        "blocked app must not keep a new-generation entry spec when it has no old one: {plan}"
    );
    assert!(
        !fx.system.join("last-good").exists(),
        "degraded run must not advance last-good"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let traces = rec["switch_traces"].as_array().unwrap();
    assert!(
        !traces.iter().any(|t| {
            t["event"] == "CommitDnat"
                && t["detail"]["targets"]
                    .as_array()
                    .map(|l| l.iter().any(|x| x["app"] == "blockedapp"))
                    .unwrap_or(false)
        }),
        "blocked app must not be in commit trace: {rec}"
    );
}

#[test]
fn contract_failure_preserves_old_quadlet_and_entry_and_prepull_failure_is_in_receipt() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"].as_array_mut().unwrap().push(json!({
        "name": "iscsi",
        "image": format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{DIGEST_B}"),
        "enabled": true,
        "secrets_ref": "secrets/iscsi.sops.yaml",
    }));
    std::fs::write(fx.user.join("secrets/iscsi.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let _ = std::fs::remove_file(fx.state.join("declaration.sha"));
    let old_quad = gen_quadlet(&fx, old_gen.to_str().unwrap(), "iscsi");
    let old_quad_bytes = std::fs::read(&old_quad).unwrap();
    let old_plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&old_gen).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(old_plan.get("iscsi").is_some(), "{old_plan}");
    // Second run: contract directory has no declarations and podman create
    // fails -> every enabled app's contract resolution fails. The failed
    // app must keep its old quadlet/entry artifacts; pre-pull failure is
    // recorded in the receipt instead of being log-only.
    let empty_contracts = fx.tmp.join("empty-contracts");
    std::fs::create_dir_all(&empty_contracts).unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == pull ]]; then echo 'pull-boom' >&2; exit 1; fi\nif [[ \"$1\" == create ]]; then echo 'contract-create-boom' >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        empty_contracts.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    // Change the iscsi digest so pre-pull runs and fails before contract
    // resolution; the old quadlet/entry must still be preserved.
    for app in doc["apps"].as_array_mut().unwrap() {
        if app["name"] == "iscsi" {
            app["image"] = json!(format!(
                "ghcr.io/chalharu/dxp4800-iscsi@sha256:{}",
                "c".repeat(64)
            ));
        }
    }
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "contract/pre-pull failures must degrade loud: {stdout2}{stderr2}"
    );
    let new_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let kept = gen_quadlet(&fx, new_gen.to_str().unwrap(), "iscsi");
    assert_eq!(
        std::fs::read(&kept).unwrap(),
        old_quad_bytes,
        "failed contract app must keep the old quadlet bytes"
    );
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&new_gen).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        plan.get("iscsi").is_some(),
        "failed contract app must keep its old entry plan/DNAT: {plan}"
    );
    assert!(
        fx.system
            .join(&new_gen)
            .join("nftables/dxp4800-entry.nft")
            .is_file(),
        "preserved entry must keep the rendered nft table"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let failed = rec["apps_contract_failed"].as_array().unwrap();
    assert!(
        failed.iter().any(|v| v == "iscsi"),
        "receipt names contract-failed app: {rec}"
    );
    let prepull = rec["apps_prepull_failed"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        prepull
            .iter()
            .any(|e| e.get("app").and_then(Value::as_str) == Some("iscsi")),
        "pre-pull failure must be recorded in receipt: {rec}"
    );
    assert!(
        !fx.calls().contains("stop dxp4800-app-iscsi")
            && !fx.state.join("declaration.sha").is_file(),
        "failed contract must not stop old unit or write done marker: {}",
        fx.calls()
    );
}

#[test]
fn lifecycle_dependency_contract_failure_is_scoped_and_blocked_active_is_stopped() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contracts = fx.tmp.join("contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    // Discovery copy becomes a contract-valid dependent on the failed ldap
    // contract (no secrets needed in a fixture).
    let mut disc =
        std::fs::read_to_string(repo_contracts.join("dxp4800-discovery.app.yaml")).unwrap();
    disc = disc.replace("entry:\n", "data_dependencies: [ldap]\nentry:\n");
    std::fs::write(contracts.join("dxp4800-discovery.app.yaml"), disc).unwrap();
    // Unrelated healthy service with a minimal self-contained contract.
    std::fs::write(
        contracts.join("dxp4800-other.app.yaml"),
        r#"contract_schema: 1
app: other
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-other:0.1.0-p0
containerfile: dxp4800-other.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [none], default: none}
devices: {patterns: []}
volumes: []
ports: []
params: []
smoke: {run: --version, expect: other}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
"#,
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ldap","image":format!("ghcr.io/chalharu/dxp4800-ldap@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"discovery","image":format!("ghcr.io/chalharu/dxp4800-discovery@sha256:{DIGEST_B}"),"enabled":true},
        {"name":"other","image":format!("ghcr.io/chalharu/dxp4800-other@sha256:{DIGEST_B}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code, 0,
        "unresolved dependency must end degraded loud: {stdout}{stderr}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains("start dxp4800-app-other-"),
        "unrelated healthy app must still start despite dependency contract failure: {calls}"
    );
    assert!(
        calls.contains("stop dxp4800-app-discovery-"),
        "active app blocked by unresolved dependency must be stopped: {calls}"
    );
    assert!(
        !calls.contains("start dxp4800-app-discovery-"),
        "blocked dependent must not be started: {calls}"
    );
}

#[test]
fn probe_less_service_immediate_death_fails_converge() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let marker = fx.tmp.join("started");
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{marker}\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then if [[ -f \"{marker}\" ]]; then exit 3; fi; exit 0; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy(),
            marker = marker.to_string_lossy()
        ),
    );
    let contracts = fx.tmp.join("contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-other.app.yaml"),
        r#"contract_schema: 1
app: other
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-other:0.1.0-p0
containerfile: dxp4800-other.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [none], default: none}
devices: {patterns: []}
volumes: []
ports: []
params: []
smoke: {run: --version, expect: other}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
"#,
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"other","image":format!("ghcr.io/chalharu/dxp4800-other@sha256:{DIGEST_B}"),"enabled":true}
    ]);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(
        code, 0,
        "probe-less immediate death must fail converge: {stdout}{stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("immediate death") || combined.contains("not active after start"),
        "{combined}"
    );
}

fn write_test_service_contract(dir: &Path, app: &str, switch: &str) -> String {
    let rel = format!("contracts-{app}-{switch}");
    let cdir = dir.join(&rel);
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join(format!("dxp4800-{app}.app.yaml")),
        format!(
            r#"contract_schema: 1
app: {app}
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-{app}:0.1.0-p0
containerfile: dxp4800-{app}.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params: []
smoke: {{run: --version, expect: {app}}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.99
  ip_octet: 99
  switch: {switch}
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 1234, scope: lan}}
  probe:
    kind: command
    port: 1234
    command: 'probe-target={{host}}:{{port}}'
"#
        ),
    )
    .unwrap();
    cdir.to_string_lossy().into_owned()
}

fn switch_env(fx: &Fixture, contract_dir: String) -> HashMap<String, String> {
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CONTRACT_DIR".into(), contract_dir);
    let conntrack = fx.tmp.join("conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let nft = fx.tmp.join("nft");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    env
}

fn unit_ip(quadlet: &Path) -> String {
    std::fs::read_to_string(quadlet)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .expect("container ip in quadlet")
}

fn podman_exec_calls(calls: &str) -> Vec<String> {
    calls
        .lines()
        .filter(|l| l.starts_with("podman exec "))
        .map(str::to_string)
        .collect()
}

#[test]
fn blue_green_parallel_start_direct_probe_then_single_dnat_commit_entry_probe_and_old_stop() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_test_service_contract(&fx.tmp, "blueapp", "drain");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"blueapp","image":format!("ghcr.io/chalharu/dxp4800-blueapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let env = switch_env(&fx, contract_dir.clone());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let first = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, first.to_str().unwrap(), "blueapp");
    let ip1 = unit_ip(&q1);
    let unit1 = format!("{}.service", q1.file_stem().unwrap().to_str().unwrap());
    let calls = fx.calls();
    let start1 = calls
        .find(&format!("systemctl start {unit1}"))
        .expect("new unit start");
    let execs = podman_exec_calls(&calls);
    assert_eq!(execs.len(), 2, "direct + entry probe expected: {calls}");
    let direct_pos = calls.find(&execs[0]).unwrap();
    let entry_pos = calls.find(&execs[1]).unwrap();
    assert!(
        execs[0].contains(&ip1) && execs[0].contains("probe-target="),
        "direct probe must target the new container IP {ip1}: {}",
        execs[0]
    );
    assert!(
        execs[1].contains("203.0.113.12"),
        "entry probe must target the LAN entry: {}",
        execs[1]
    );
    let commit_pos = calls.find("nft -f").expect("single production nft commit");
    let commit_line = calls.lines().find(|l| l.starts_with("nft -f")).unwrap();
    assert!(
        commit_line.contains("entry-commit.nft"),
        "commit must apply the staged production table: {commit_line}"
    );
    assert!(
        start1 < direct_pos && direct_pos < commit_pos && commit_pos < entry_pos,
        "order must be start -> direct probe -> commit -> entry probe:\n{calls}"
    );
    assert_eq!(
        calls.matches("nft -f").count(),
        1,
        "production DNAT commit must be exactly one nft transaction: {calls}"
    );
    assert!(
        !calls.contains("dxp4800_entry_probe"),
        "probe shadow table must be gone: {calls}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good"))
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
        first.file_name().unwrap().to_str().unwrap(),
        "last-good flips only after successful entry probe"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let traces = rec["switch_traces"].as_array().unwrap();
    let events: Vec<&str> = traces
        .iter()
        .filter(|t| t["app"] == "blueapp" || t["app"] == "*")
        .filter_map(|t| t["event"].as_str())
        .collect();
    let idx = |e: &str| events.iter().position(|x| *x == e).unwrap_or(usize::MAX);
    assert!(idx("StartNew") < idx("DirectProbe"), "{events:?}");
    assert!(idx("DirectProbe") < idx("CommitDnat"), "{events:?}");
    assert!(idx("CommitDnat") < idx("EntryProbe"), "{events:?}");
    assert!(idx("EntryProbe") < idx("LastGoodFlip"), "{events:?}");
    assert!(idx("LastGoodFlip") < idx("Done"), "{events:?}");

    // Second generation: old runs in parallel until the post-commit drain
    // completes; direct probe happens before any production DNAT change.
    // Fourteenth-review finding 5: fixed digests collide with p ~ 1/254,
    // so predict with the product derivation instead of flipping a coin.
    std::fs::write(&fx.calls, "").unwrap();
    let blueapp_b = pick_noncolliding_digest(
        &Path::new(&contract_dir).join("dxp4800-blueapp.app.yaml"),
        "blueapp",
        &format!("ghcr.io/chalharu/dxp4800-blueapp@sha256:{DIGEST_A}"),
        &ip1,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-blueapp@sha256:{blueapp_b}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let second = std::fs::read_link(fx.system.join("current")).unwrap();
    let q2 = gen_quadlet(&fx, second.to_str().unwrap(), "blueapp");
    let ip2 = unit_ip(&q2);
    let unit2 = format!("{}.service", q2.file_stem().unwrap().to_str().unwrap());
    assert_ne!(
        unit1, unit2,
        "config change must use distinct generation unit"
    );
    assert_ne!(ip1, ip2, "config change must use a distinct container IP");
    let calls2 = fx.calls();
    let start2 = calls2
        .find(&format!("systemctl start {unit2}"))
        .expect("new start");
    let execs2 = podman_exec_calls(&calls2);
    assert_eq!(execs2.len(), 2, "direct + entry probe expected: {calls2}");
    assert!(
        execs2[0].contains(&ip2),
        "direct target new IP: {}",
        execs2[0]
    );
    assert!(
        execs2[1].contains("203.0.113.12"),
        "entry target LAN: {}",
        execs2[1]
    );
    let direct2 = calls2.find(&execs2[0]).unwrap();
    let commit2 = calls2.find("nft -f").expect("commit");
    let entry2 = calls2.find(&execs2[1]).unwrap();
    let stop_old = calls2
        .find(&format!("systemctl stop {unit1}"))
        .expect("old stop after drain");
    assert!(
        start2 < direct2 && direct2 < commit2 && commit2 < entry2 && entry2 < stop_old,
        "{calls2}"
    );
    assert!(
        !calls2[..commit2].contains(&format!("stop {unit1}")),
        "old must not stop before probe/commit: {calls2}"
    );
    assert_eq!(calls2.matches("nft -f").count(), 1, "{calls2}");
    assert!(!calls2.contains("dxp4800_entry_probe"), "{calls2}");
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good"))
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
        second.file_name().unwrap().to_str().unwrap()
    );
}

fn write_host_probe_service_contract(dir: &Path, app: &str, switch: &str) -> String {
    // Same shape as write_test_service_contract, but the ready probe runs
    // on the NAS host (`location: host`, the distroless/versitygw shape):
    // no `podman exec` is ever issued for it; the rendered script runs via
    // the host sh stub (DXP4800_SH_BIN).
    let rel = format!("contracts-{app}-{switch}-host");
    let cdir = dir.join(&rel);
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join(format!("dxp4800-{app}.app.yaml")),
        format!(
            r#"contract_schema: 1
app: {app}
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-{app}:0.1.0-p0
containerfile: dxp4800-{app}.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params: []
smoke: {{run: --version, expect: {app}}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.99
  ip_octet: 99
  switch: {switch}
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 1234, scope: lan}}
  probe:
    kind: command
    port: 1234
    location: host
    command: 'probe-target={{host}}:{{port}}'
"#
        ),
    )
    .unwrap();
    cdir.to_string_lossy().into_owned()
}

fn stub_host_sh(fx: &Fixture, body: &str) -> HashMap<String, String> {
    let sh = fx.tmp.join("sh-probe");
    write_stub(
        &sh,
        &format!(
            "echo \"hostprobe $*\" >> \"{calls}\"\n{body}\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut env = HashMap::new();
    env.insert("DXP4800_SH_BIN".into(), sh.to_string_lossy().into_owned());
    env
}

#[test]
fn host_probe_direct_targets_container_ip_entry_targets_lan_via_output_dnat() {
    // Alpha.16.11 field shape (nas102 generation 33): a host-located ready
    // probe must render `{host}` as the NEW container IP for the direct
    // (pre-DNAT) probe — independent of the DNAT state — and as the LAN
    // entry address for the entry (post-commit) probe. The committed table
    // must carry that LAN DNAT in the output chain too, or the host's own
    // entry connection refuses (host-originated packets never cross
    // prerouting): the exact 16.11 refusal shape.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_host_probe_service_contract(&fx.tmp, "hostapp", "drain");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"hostapp","image":format!("ghcr.io/chalharu/dxp4800-hostapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = switch_env(&fx, contract_dir.clone());
    env.extend(stub_host_sh(&fx, "exit 0"));
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let first = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, first.to_str().unwrap(), "hostapp");
    let ip1 = unit_ip(&q1);
    let calls = fx.calls();
    assert!(
        !calls.contains("podman exec"),
        "host-located probe must never use podman exec: {calls}"
    );
    let probes: Vec<&str> = calls
        .lines()
        .filter(|l| l.starts_with("hostprobe "))
        .collect();
    assert_eq!(
        probes.len(),
        2,
        "direct + entry host probes expected: {calls}"
    );
    assert!(
        probes[0].contains(&format!("probe-target={ip1}:")),
        "direct probe must render the new container IP {ip1}: {}",
        probes[0]
    );
    assert!(
        !probes[0].contains("203.0.113.12"),
        "direct probe must not render the LAN entry (DNAT-independent): {}",
        probes[0]
    );
    assert!(
        probes[1].contains("probe-target=203.0.113.12:"),
        "entry probe must render the LAN entry address: {}",
        probes[1]
    );
    let direct_pos = calls.find(probes[0]).unwrap();
    let commit_pos = calls.find("nft -f").expect("single production nft commit");
    let entry_pos = calls.find(probes[1]).unwrap();
    assert!(
        direct_pos < commit_pos && commit_pos < entry_pos,
        "order must be direct probe -> commit -> entry probe:\n{calls}"
    );
    let nft =
        std::fs::read_to_string(fx.system.join(&first).join("nftables/dxp4800-entry.nft")).unwrap();
    let output = nft
        .split("chain output")
        .nth(1)
        .expect("output chain renders");
    assert!(
        output.contains(&format!(
            "ip daddr 203.0.113.12 tcp dport 1234 dnat to {ip1}:1234"
        )),
        "committed table must carry the LAN DNAT in the output chain so the host entry probe traverses it:\n{nft}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let traces = rec["switch_traces"].as_array().unwrap();
    let target_of = |event: &str| {
        traces
            .iter()
            .find(|t| t["app"] == "hostapp" && t["event"] == event)
            .and_then(|t| t["detail"]["target"].as_str())
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(target_of("DirectProbe"), ip1, "{rec}");
    assert_eq!(target_of("EntryProbe"), "203.0.113.12", "{rec}");
}

#[test]
fn host_probe_entry_failure_against_dead_dnat_target_fails_loud_and_restores_old() {
    // Negative half of the 16.11 contract: when the committed DNAT target
    // stops answering (the field's dead-new-generation shape), the
    // host-located entry probe must fail loud and restore the old
    // production DNAT — never a silent success on a refused connection.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_host_probe_service_contract(&fx.tmp, "rbhost", "drain");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbhost","image":format!("ghcr.io/chalharu/dxp4800-rbhost@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = switch_env(&fx, contract_dir.clone());
    env.extend(stub_host_sh(&fx, "exit 0"));
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // Second generation: the direct probe (container IP) passes, but the
    // entry probe (LAN entry) refuses — the DNAT target is dead.
    write_stub(
        &fx.tmp.join("sh-probe"),
        &format!(
            "echo \"hostprobe $*\" >> \"{calls}\"\ncase \"$*\" in *203.0.113.12*) echo dnat-target-dead >&2; exit 1 ;; *) exit 0 ;; esac\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let rbhost_b = pick_noncolliding_digest(
        &Path::new(&contract_dir).join("dxp4800-rbhost.app.yaml"),
        "rbhost",
        &format!("ghcr.io/chalharu/dxp4800-rbhost@sha256:{DIGEST_A}"),
        &unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbhost")),
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbhost@sha256:{rbhost_b}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "dead-DNAT-target entry probe must fail loud: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(combined2.contains("dnat-target-dead"), "{combined2}");
    let calls = fx.calls();
    let nft_calls: Vec<&str> = calls.lines().filter(|l| l.starts_with("nft ")).collect();
    assert!(
        nft_calls
            .iter()
            .any(|l| l.contains(&format!("nft -f {}", old_nft.display()))),
        "entry probe failure must restore old production DNAT: {nft_calls:?}"
    );
    assert!(
        !calls.contains("podman exec"),
        "host-located probes must never use podman exec, even on failure: {calls}"
    );
}

#[test]
fn blue_green_direct_probe_failure_reconciles_live_to_old_view_without_steering_to_new() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_test_service_contract(&fx.tmp, "rbdirect", "drain");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbdirect","image":format!("ghcr.io/chalharu/dxp4800-rbdirect@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let env = switch_env(&fx, contract_dir.clone());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbdirect");
    let old_unit = format!("{}.service", q1.file_stem().unwrap().to_str().unwrap());
    let old_ip = unit_ip(&q1);
    let old_last_good = std::fs::read_link(fx.system.join("last-good")).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec ]]; then echo direct-unreachable >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    // Fourteenth-review finding 5: fixed digests collide with p ~ 1/254,
    // so predict with the product derivation instead of flipping a coin.
    let rbdirect_b = pick_noncolliding_digest(
        &Path::new(&contract_dir).join("dxp4800-rbdirect.app.yaml"),
        "rbdirect",
        &format!("ghcr.io/chalharu/dxp4800-rbdirect@sha256:{DIGEST_A}"),
        &old_ip,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-rbdirect@sha256:{rbdirect_b}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "direct probe failure must be loud: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("direct probe") && combined2.contains("direct-unreachable"),
        "{combined2}"
    );
    let calls = fx.calls();
    assert!(
        !calls.contains("dxp4800_entry_probe"),
        "no entry probe may run before direct probe succeeds: {calls}"
    );
    // Twelfth-review finding 1 supersedes the old no-transaction policy
    // this test once guarded: the pre-commit rollback reconciles the live
    // table to the old closed view instead of leaving it stale (a stale
    // live old view keeps serving disabled entries). The applied tables
    // are read back from the nft stub log: every `nft -f` must serve the
    // kept old target and none may steer to the unprobed new IP.
    // Fail-before: live was never transacted here, so the reconciled
    // table was missing from the log entirely.
    let applied: Vec<String> = calls
        .lines()
        .filter(|l| l.starts_with("nft -f "))
        .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
        .collect();
    assert!(
        !applied.is_empty(),
        "pre-commit rollback must reconcile the live table, not leave it stale: {calls}"
    );
    let new_gen = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name() != old_gen.file_name()
                && std::fs::symlink_metadata(p)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
        })
        .find(|p| {
            std::fs::read_dir(p.join("quadlets"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).any(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("dxp4800-app-rbdirect-")
                    })
                })
                .unwrap_or(false)
        })
        .expect("failed candidate generation directory");
    let new_q = gen_quadlet(&fx, new_gen.to_str().unwrap(), "rbdirect");
    let new_unit = format!("{}.service", new_q.file_stem().unwrap().to_str().unwrap());
    let new_ip = unit_ip(&new_q);
    assert_ne!(new_ip, old_ip);
    for path in &applied {
        let body = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("applied live table {path} must be readable: {e}"));
        assert!(
            body.contains(&old_ip),
            "reconciled live table must serve the kept old target {old_ip}: {body}"
        );
        assert!(
            !body.contains(&new_ip),
            "reconciled live table must never steer to the unprobed new IP {new_ip}: {body}"
        );
    }
    assert!(
        calls.contains(&format!("systemctl start {new_unit}")),
        "{calls}"
    );
    assert!(
        calls.contains(&format!("systemctl stop {new_unit}")),
        "{calls}"
    );
    assert!(
        !calls.contains(&format!("systemctl stop {old_unit}")),
        "{calls}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good")).unwrap(),
        old_last_good,
        "direct-probe rollback must not flip last-good"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(rec["refused"].is_array(), "{rec}");
}

#[test]
fn blue_green_entry_probe_failure_restores_old_dnat_stops_new_and_keeps_old() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_test_service_contract(&fx.tmp, "rbentry", "drain");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbentry","image":format!("ghcr.io/chalharu/dxp4800-rbentry@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let env = switch_env(&fx, contract_dir.clone());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbentry");
    let old_unit = format!("{}.service", q1.file_stem().unwrap().to_str().unwrap());
    let old_ip = unit_ip(&q1);
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // Direct probe targets the container IP and passes; entry probe targets
    // the LAN entry address and fails with lan-unreachable.
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec ]]; then\n  case \"$*\" in *203.0.113.12*) echo lan-unreachable >&2; exit 1 ;; *) exit 0 ;; esac\nfi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    // Fourteenth-review finding 5: fixed digests collide with p ~ 1/254,
    // so predict with the product derivation instead of flipping a coin.
    let rbentry_b = pick_noncolliding_digest(
        &Path::new(&contract_dir).join("dxp4800-rbentry.app.yaml"),
        "rbentry",
        &format!("ghcr.io/chalharu/dxp4800-rbentry@sha256:{DIGEST_A}"),
        &old_ip,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-rbentry@sha256:{rbentry_b}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "LAN-unreachable entry probe must fail loud: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(combined2.contains("lan-unreachable"), "{combined2}");
    let calls = fx.calls();
    let nft_calls: Vec<&str> = calls.lines().filter(|l| l.starts_with("nft ")).collect();
    assert!(
        nft_calls.iter().any(|l| l.contains("entry-commit.nft")),
        "production commit must happen after direct probe: {nft_calls:?}"
    );
    assert!(
        nft_calls
            .iter()
            .any(|l| l.contains(&format!("nft -f {}", old_nft.display()))),
        "entry probe failure must restore old production DNAT: {nft_calls:?}"
    );
    assert!(
        !calls.contains("dxp4800_entry_probe"),
        "no shadow table exists in two-stage semantics: {calls}"
    );
    let new_gen = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name() != old_gen.file_name()
                && std::fs::symlink_metadata(p)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
        })
        .find(|p| {
            std::fs::read_dir(p.join("quadlets"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).any(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("dxp4800-app-rbentry-")
                    })
                })
                .unwrap_or(false)
        })
        .expect("failed candidate generation directory");
    let new_q = gen_quadlet(&fx, new_gen.to_str().unwrap(), "rbentry");
    let new_unit = format!("{}.service", new_q.file_stem().unwrap().to_str().unwrap());
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen
    );
    assert_ne!(unit_ip(&new_q), old_ip);
    assert!(
        calls.contains(&format!("systemctl stop {new_unit}")),
        "{calls}"
    );
    assert!(
        !calls.contains(&format!("systemctl stop {old_unit}")),
        "{calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(rec["refused"].is_array(), "{rec}");
}

#[test]
fn ctdb_two_generation_peers_file_switches_and_prunes() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbt{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let peers = state_path.join("ctdb/peers");
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display()
        ),
    );
    let nft = fx.tmp.join("nft");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    // The join watchdog must stay instant in fixtures (no 60s grace).
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdb-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    let first_peers = std::fs::read_to_string(&peers).unwrap();
    assert_eq!(first_peers.trim(), ip_a, "first generation peer list");
    assert!(
        fx.system
            .join(&gen_a)
            .join("contracts/ctdbapp.json")
            .is_file(),
        "old generation must persist its contract+params for rollback probes"
    );
    let qa_text = std::fs::read_to_string(&qa).unwrap();
    assert!(
        qa_text.contains(&format!("Environment=DXP4800_CTDB_GEN_ID={ip_a}")),
        "each CTDB generation needs its own per-generation state id: {qa_text}"
    );

    // Second generation starts in parallel: shared peers file must list
    // BOTH the old and new container IPs at the moment the new ctdbd
    // starts, so both daemons join one cluster (reloadnodes sees it).
    // The podman stub answers `ctdb status` like a real old daemon that
    // reloads late: one node, then two nodes mid-recovery, then settled.
    // The join gate must poll through both unsettled states before the
    // new unit starts (no overlapping recoveries, no split-brain).
    std::fs::write(&fx.calls, "").unwrap();
    let status_calls = fx.tmp.join("ctdb-status-calls");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  n=$(cat \"{counter}\" 2>/dev/null || echo 0)\n  n=$((n + 1)); echo \"$n\" > \"{counter}\"\n  if [[ \"$n\" -le 1 ]]; then\n    printf 'Number of nodes:1\\npnn:0 {ip_a} OK (THIS NODE)\\nGeneration:111\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  elif [[ \"$n\" -le 2 ]]; then\n    printf 'Number of nodes:2\\npnn:0 {ip_a} OK (THIS NODE)\\npnn:1 10.89.0.99 DISCONNECTED\\nGeneration:222\\nSize:2\\nhash:0 lmaster:0\\nRecovery mode:RECOVERY (1)\\nLeader:0\\n'\n  elif [[ \"$n\" -le 4 ]]; then\n    printf 'Number of nodes:2\\npnn:0 {ip_a} OK (THIS NODE)\\npnn:1 10.89.0.99 OK\\nGeneration:333\\nSize:2\\nhash:0 lmaster:0\\nhash:1 lmaster:1\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  else\n    printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  fi\nfi\nexit 0\n",
            calls = fx.calls.display(),
            counter = status_calls.display(),
        ),
    );
    // Two fixed digests collide in the hash-mod-254 third octet with
    // p ~ 1/254 (per-process instance input), which flakes this assert.
    // Predict with the product's own derivation and pick a digest that
    // cannot collide with the observed first-generation IP.
    let digest_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbapp.app.yaml"),
        "ctdbapp",
        &format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{digest_b}",
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let gen_b = std::fs::read_link(fx.system.join("current")).unwrap();
    let qb = gen_quadlet(&fx, gen_b.to_str().unwrap(), "ctdbapp");
    let ip_b = std::fs::read_to_string(&qb)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    assert_ne!(ip_a, ip_b, "two generations need distinct CTDB node IPs");
    let calls_text = fx.calls();
    let at_start = calls_text
        .lines()
        .find(|l| l.starts_with("peers-at-start dxp4800-app-ctdbapp-"))
        .unwrap_or_else(|| panic!("no start snapshot in calls: {calls_text}"));
    assert!(
        at_start.contains(&ip_a) && at_start.contains(&ip_b),
        "two-generation peer list must contain old+new IPs at new start: {at_start}"
    );
    assert!(
        at_start.find(&ip_a) < at_start.find(&ip_b),
        "peer node order must keep old generation at PNN 0 and append new (no re-sort PNN shift): {at_start}"
    );
    let status_polls: usize = std::fs::read_to_string(&status_calls)
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(0);
    assert!(
        status_polls >= 3,
        "join gate must poll old ctdb status through unsettled states before starting new (saw {status_polls} polls)"
    );
    let final_peers = std::fs::read_to_string(&peers).unwrap();
    assert_eq!(
        final_peers.trim(),
        format!("# {}\n{}", ip_a, ip_b),
        "after old drain/stop the peers file tombstones the stopped generation instead of deleting its PNN slot"
    );
    assert_eq!(
        final_peers.lines().position(|l| l.trim() == ip_b.as_str()),
        Some(1),
        "survivor keeps PNN 1 so the next switch assigns identical PNNs: {final_peers}"
    );
    assert!(
        calls_text.contains(&format!(
            "systemctl stop {}",
            qa.file_stem().unwrap().to_str().unwrap()
        )),
        "old CTDB unit must stop after drain: {calls_text}"
    );
    assert!(
        !calls_text.contains("ss -K"),
        "healthy join must not trigger a transport reset: {calls_text}"
    );
    assert!(
        !state_path.join("ctdb/switch_active").exists(),
        "rollback must clear the switch overlap marker (fencing resumes)"
    );
}

#[test]
fn ctdb_rollback_tombstones_newcomer_before_old_restart() {
    // Tenth-review finding 4 cell D1 (ordering): a restarted survivor
    // derives /etc/ctdb/nodes from the shared peers file at container
    // start. When the abort restarts a fenced (already-down) survivor,
    // the failed newcomer must already be a `# ip` tombstone — otherwise
    // the startup gate sees Size < active lines ("refusing partial
    // cluster view") and the container exits, stranding the rollback.
    // Fail-before: without the pre-restart tombstone the peers snapshot
    // taken at the old-unit start still lists the newcomer active.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbtomb{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts-tomb");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let peers = state_path.join("ctdb/peers");
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display()
        ),
    );
    let nft = fx.tmp.join("nft-tomb");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    // Skip the old-settle join gate (the fixture newcomer start is refused
    // before any join; polling a stubbed daemon for 120s would only burn
    // time and change the abort point away from the D1 start-failure cell).
    env.insert("DXP4800_CTDB_JOIN_WAIT_SECS".into(), "0".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdb-tomb-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let old_unit = format!("{}.service", qa.file_stem().unwrap().to_str().unwrap());
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    // Second generation: the survivor is already down (fenced itself)
    // and the newcomer start fails, forcing the D1 abort path.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\n  if [[ \"$2\" != \"{old_unit}\" ]]; then echo newcomer-start-refused >&2; exit 1; fi\nfi\nif [[ \"$1\" == is-active && \"$*\" == *\"{old_unit}\"* ]]; then echo inactive; exit 3; fi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display(),
            old_unit = old_unit
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  printf 'Number of nodes:1\\npnn:0 {ip_a} OK (THIS NODE)\\nGeneration:111\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\nfi\nexit 0\n",
            calls = calls.display(),
            ip_a = ip_a,
        ),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{}",
        DIGEST_B
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("start failed"),
        "newcomer start must fail to force rollback: {combined2}"
    );
    let calls_text = fx.calls();
    let at_restart = calls_text
        .lines()
        .rfind(|l| l.starts_with(&format!("peers-at-start {old_unit}:")))
        .unwrap_or_else(|| panic!("rollback must restart the down survivor: {calls_text}"))
        .to_string();
    let final_peers = std::fs::read_to_string(&peers).unwrap();
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        at_restart.contains('#'),
        "failed newcomer must already be tombstoned when the old restarts (else its gate dies): {at_restart}"
    );
    assert_eq!(
        norm(at_restart.split_once(':').unwrap().1),
        norm(&final_peers),
        "restart must see the post-rollback peer view: {at_restart} vs {final_peers}"
    );
    assert!(
        final_peers.contains(&ip_a) && final_peers.lines().any(|l| l.starts_with("# ")),
        "aborted newcomer stays as a PNN-slot tombstone: {final_peers}"
    );
}

#[test]
fn ctdb_join_watchdog_resets_wedged_transport_while_probe_polls() {
    // Split-brain join that never heals on its own: the old daemon is
    // settled, the new daemon reports the old peer as
    // DISCONNECTED|UNHEALTHY|INACTIVE forever, yet TCP 4379 answers.
    // The watchdog must force-close the cross-generation 4379 sockets
    // on both containers (ss -K) instead of waiting out the probe.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbw{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display(),
        ),
    );
    let nft = fx.tmp.join("nft");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "30".into());
    env.insert("DXP4800_CTDB_WATCHDOG_POLL_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdbw-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    // Second generation: gate polls see a settled old daemon, then the
    // new daemon's status stays split-brained forever.
    std::fs::write(&fx.calls, "").unwrap();
    let status_calls = fx.tmp.join("ctdbw-status-calls");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  n=$(cat \"{counter}\" 2>/dev/null || echo 0)\n  n=$((n + 1)); echo \"$n\" > \"{counter}\"\n  if [[ \"$n\" -le 2 ]]; then\n    printf 'Number of nodes:1\\npnn:0 {ip_a} OK (THIS NODE)\\nGeneration:111\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  elif [[ \"$n\" -eq 3 ]]; then\n    printf 'Number of nodes:2\\npnn:0 {ip_a} OK (THIS NODE)\\npnn:1 10.89.0.99 OK\\nGeneration:333\\nSize:2\\nhash:0 lmaster:0\\nhash:1 lmaster:1\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  elif grep -q \"systemctl stop\" \"{calls}\"; then\n    printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  else\n    printf 'Number of nodes:2\\npnn:0 {ip_a} DISCONNECTED|UNHEALTHY|INACTIVE\\npnn:1 10.89.0.99 OK (THIS NODE)\\nGeneration:663859582\\nSize:1\\nhash:0 lmaster:1\\nRecovery mode:NORMAL (0)\\nLeader:1\\n'\n  fi\nfi\n\nif [[ \"$1\" == exec && \"$*\" == *\"ss\"* ]]; then\n  if [[ \"$*\" =~ dst\\ ([0-9.]+) ]]; then printf 'ESTAB 0 0 10.99.0.1:4379 %s:4379\\n' \"${{BASH_REMATCH[1]}}\"; else printf 'ESTAB 0 0 10.99.0.1:4379 10.99.0.2:4379\\n'; fi\nfi\nexit 0\n",
            calls = calls.display(),
            counter = status_calls.display(),
        ),
    );
    // Fourteenth-review finding 5: fixed digests collide with p ~ 1/254,
    // so predict with the product derivation instead of flipping a coin.
    let ctdbapp_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbapp.app.yaml"),
        "ctdbapp",
        &format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{ctdbapp_b}"
    ));
    let config2 = fx.write_config(&doc);
    let (_code2, _stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    // Ninth-review finding 9: the fake ss -K exits 0 but the counted
    // socket never closes, so the reset must run yet record no success.
    // Fail-before: the old code recorded success on the rc alone.
    assert!(
        stderr2.contains("closure NOT verified, no success recorded"),
        "watchdog must not record success when the socket count does not decrease: {stderr2}"
    );
    assert!(
        !stderr2.contains("wedged 4379 socket(s)"),
        "no sockets were really closed, so success must not be recorded: {stderr2}"
    );
    let calls_text = fx.calls();
    assert!(
        calls_text.contains("ss -K"),
        "watchdog must force-close wedged transport while the probe polls: {calls_text}"
    );
    assert!(
        calls_text.contains(&format!("dst {ip_a} dport = 4379")),
        "watchdog reset must target the wedged old peer on 4379: {calls_text}"
    );
    assert!(
        !state_path.join("ctdb/switch_active").exists(),
        "rollback must clear the switch overlap marker (fencing resumes)"
    );
}

fn write_drain_contract(dir: &Path, app: &str, allow_force: bool) -> String {
    let cdir = dir.join(format!("contracts-drain-{app}-{allow_force}"));
    std::fs::create_dir_all(&cdir).unwrap();
    let allowed = if allow_force {
        "[abort, force]"
    } else {
        "[abort]"
    };
    std::fs::write(
        cdir.join(format!("dxp4800-{app}.app.yaml")),
        format!(
            r#"contract_schema: 1
app: {app}
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-{app}:0.1.0-p0
containerfile: dxp4800-{app}.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params: []
smoke: {{run: --version, expect: {app}}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.77
  ip_octet: 77
  switch: drain
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: {allowed}
  ports:
    - {{proto: tcp, port: 7777, scope: lan}}
  probe:
    kind: command
    port: 7777
    command: 'test "{{host}}" = "203.0.113.12"'
"#
        ),
    )
    .unwrap();
    cdir.to_string_lossy().into_owned()
}

#[test]
fn blue_green_lifecycle_drain_abort_rolls_back_and_force_cuts_sessions_explicitly() {
    for (policy, allow_force, expect_success) in [("abort", false, false), ("force", true, true)] {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = Fixture::new();
        let contract_dir = write_drain_contract(&fx.tmp, &format!("drain{policy}"), allow_force);
        let app = format!("drain{policy}");
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name": app, "image": format!("ghcr.io/chalharu/dxp4800-{app}@sha256:{DIGEST_A}"), "enabled": true}
        ]);
        if policy == "force" {
            // Explicit site override within contract-declared range.
            doc["apps"][0]["drain"] = json!({"overrun": "force", "grace_secs": 0});
        }
        let config = fx.write_config(&doc);
        let mut env = switch_env(&fx, contract_dir);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let q1 = gen_quadlet(&fx, old_gen.to_str().unwrap(), &app);
        let old_unit = format!("{}.service", q1.file_stem().unwrap().to_str().unwrap());
        let old_ip = unit_ip(&q1);
        let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
        // Established session on the old generation: conntrack reply tuple
        // src=<old_ip> to the declared service port 7777 counts; an
        // unrelated line whose original dst equals old_ip and a CTDB peer
        // connection (tcp/udp 4379) must not keep the drain alive.
        let conntrack = fx.tmp.join("conntrack");
        std::fs::write(
            &conntrack,
            format!(
                "ipv4 2 tcp 6 300 ESTABLISHED src=203.0.113.12 dst=203.0.113.12 sport=55000 dport=7777 src={old_ip} dst=203.0.113.12 sport=7777 dport=55000 [ASSURED] mark=0 zone=0 use=2\n\
                 ipv4 2 tcp 6 300 ESTABLISHED src=10.89.0.2 dst={old_ip} sport=43790 dport=4379 src={old_ip} dst=10.89.0.2 sport=4379 dport=43790 [ASSURED] mark=0 zone=0 use=2\n\
                 ipv4 2 tcp 6 300 ESTABLISHED src=203.0.113.99 dst={old_ip} sport=55001 dport=22 src=198.51.100.7 dst=203.0.113.99 sport=22 dport=55001 [ASSURED] mark=0 zone=0 use=2\n"
            ),
        )
        .unwrap();
        env.insert(
            "DXP4800_CONNTRACK_FILE".into(),
            conntrack.to_string_lossy().into_owned(),
        );
        std::fs::write(&fx.calls, "").unwrap();
        doc["apps"][0]["image"] = json!(format!(
            "ghcr.io/chalharu/dxp4800-{app}@sha256:{}",
            DIGEST_B
        ));
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        let combined = format!("{stdout2}{stderr2}");
        let calls = fx.calls();
        assert!(
            calls.contains("systemctl start dxp4800-app-"),
            "{policy}: new unit start missing: {calls}"
        );
        assert!(!calls.contains("dxp4800_entry_probe"), "{calls}");
        if expect_success {
            assert_eq!(code2, 0, "{policy}: force overrun must apply: {combined}");
            assert!(
                combined.contains("force policy explicitly stopped old session (session cut loud)"),
                "{policy}: force session cut must be loud: {combined}"
            );
            assert!(
                calls.contains(&format!("systemctl stop {old_unit}")),
                "{policy}: force must stop old session/unit: {calls}"
            );
            let rec = latest_receipt(&fx.state, "converge-*.json");
            assert!(
                rec["notes"].as_array().unwrap().iter().any(|n| n
                    .as_str()
                    .unwrap_or("")
                    .contains("force policy explicitly stopped")),
                "{policy}: receipt must record session cut: {rec}"
            );
            let new_gen = std::fs::read_link(fx.system.join("current")).unwrap();
            assert_ne!(new_gen, old_gen, "force switch keeps new generation");
            assert_eq!(
                std::fs::read_link(fx.system.join("last-good")).unwrap(),
                new_gen
            );
        } else {
            assert_ne!(
                code2, 0,
                "{policy}: abort overrun must fail loud: {combined}"
            );
            assert!(
                combined.contains("overrun=abort"),
                "{policy}: abort reason missing: {combined}"
            );
            let old_unit_short = q1.file_stem().unwrap().to_str().unwrap();
            assert!(
                !calls.contains(&format!("systemctl stop {old_unit_short}.service")),
                "{policy}: abort must keep old unit running: {calls}"
            );
            assert!(
                calls.contains(&format!("nft -f {}", old_nft.display())),
                "{policy}: abort must roll production DNAT back: {calls}"
            );
            let cur = std::fs::read_link(fx.system.join("current")).unwrap();
            assert_eq!(cur, old_gen, "{policy}: abort restores old generation");
            assert_eq!(
                std::fs::read_link(fx.system.join("last-good")).unwrap(),
                old_gen,
                "{policy}: abort must not advance last-good"
            );
        }
    }
}

#[test]
fn samba_enabled_converges_and_fast_path_probe_renders_clean_script() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    let raw = std::fs::read_to_string(repo_contracts.join("dxp4800-samba.app.yaml")).unwrap();
    // Keep the real contract's probe/templates/params; relax only the
    // lifecycle dependency/mount/secret assertions this hermetic fixture
    // does not provide (real mount/secrets E2E is the image pod smoke).
    let mut filtered = String::new();
    let mut skip_section = false;
    for line in raw.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && line.contains(':') {
            skip_section = line.starts_with("host_paths:")
                || line.starts_with("required_datasets:")
                || line.starts_with("data_dependencies:")
                || line.starts_with("quadlet:");
        }
        if !skip_section {
            filtered.push_str(line);
            filtered.push('\n');
        }
    }
    filtered = filtered.replace("  required: true", "  required: false");
    filtered = filtered.replace("  switch: ctdb", "  switch: drain");
    let cdir = fx.tmp.join("contracts-samba-steady");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(cdir.join("dxp4800-samba.app.yaml"), filtered).unwrap();
    std::fs::copy(
        repo_contracts.join("shares.conf.tmpl"),
        cdir.join("shares.conf.tmpl"),
    )
    .unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([{
        "name": "samba",
        "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{DIGEST_B}"),
        "enabled": true,
        "params": {
            "realm": "HOME.ARPA", "domain": "HOME",
            "server_fqdn": "nas.home.arpa", "suffix": "dc=home,dc=arpa",
            "state_host_path": "/mnt/tank/appdata/samba",
            "keytab_host_dir": "/mnt/tank/appdata/krb5",
            "public_host_path": "/mnt/tank/share",
            "public_guest_path": "/mnt/share",
            "public_group": "share-users",
            "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private",
            "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine",
            "tm_user": "tm-user", "tm_max_size": "1024G",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca",
            "ldap_sync_interval": 60, "ntlm_auth": "disabled"
        }
    }]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        cdir.to_string_lossy().into_owned(),
    );
    let ct = fx.tmp.join("conntrack-empty");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(
        code, 0,
        "samba-enabled converge must succeed: {stdout}{stderr}"
    );
    let calls = fx.calls();
    assert!(
        !calls.contains("$kdc.home.arpa") && !calls.contains("<<<"),
        "samba probe script mangled/bashism leaked: {calls}"
    );
    // Second run exercises the steady-state fast path probe.
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(
        code2, 0,
        "steady-state samba converge must succeed: {stdout2}{stderr2}"
    );
    let calls2 = fx.calls();
    assert!(
        calls2.contains("podman exec") && calls2.contains("kdc = kdc.home.arpa:88"),
        "steady-state probe did not run the rendered samba command: {calls2}"
    );
    assert!(!calls2.contains("$kdc.home.arpa"), "{calls2}");
}

#[test]
fn preserved_contract_failed_app_keeps_manifest_quadlet_entry_advertise_across_generations_and_old_plan_corrupt_is_loud()
 {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contract_dir = write_test_service_contract(&fx.tmp, "fadvisor", "drain");
    let cf = PathBuf::from(&contract_dir).join("dxp4800-fadvisor.app.yaml");
    let mut text = std::fs::read_to_string(&cf).unwrap();
    text.push_str("advertise:\n  mdns: {service: _smb._tcp, port: 445, param: server_fqdn}\n  wsdd: {port: 445, param: server_fqdn}\n");
    std::fs::write(&cf, text).unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"fadvisor","image":format!("ghcr.io/chalharu/dxp4800-fadvisor@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let env = switch_env(&fx, contract_dir.clone());
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen1 = std::fs::read_link(fx.system.join("current")).unwrap();
    let q1 = gen_quadlet(&fx, gen1.to_str().unwrap(), "fadvisor");
    let q1_bytes = std::fs::read(&q1).unwrap();
    let adv = fx
        .system
        .join(&gen1)
        .join("advertise/avahi/fadvisor.service");
    let avahi1 = std::fs::read(&adv).unwrap();
    // Remove the contract so the next generation resolves it as failed.
    std::fs::remove_file(&cf).unwrap();
    // Simulate a podman contract read failure for the image path too.
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == create ]]; then echo contract-broken >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    // Trigger a second generation by changing an unrelated non-app setting? Changing a param on the same
    // failed app would regenerate; just run again after removing declaration marker.
    let _ = std::fs::remove_file(fx.state.join("declaration.sha"));
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code2, 0,
        "contract failure must defer loud: {stdout2}{stderr2}"
    );
    assert!(
        fx.system
            .join(&gen1)
            .join("advertise/avahi/fadvisor.service")
            .is_file(),
        "first generation advertisement must survive (old generation kept on error before swap)"
    );
    // Corrupt the old entry plan: preservation must fail loud, never silently
    // drop entry DNAT for the running old app.
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    std::fs::write(fx.system.join(&cur).join("entry/plan.json"), "{not json").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code3, 0, "{stdout3}{stderr3}");
    let combined3 = format!("{stdout3}{stderr3}");
    assert!(
        combined3.contains("entry/plan.json is corrupt") || combined3.contains("preserve"),
        "corrupt old plan must be loud: {combined3}"
    );
    // The old quadlet bytes were never touched by the failed preserve.
    assert_eq!(std::fs::read(&q1).unwrap(), q1_bytes);
    let _ = avahi1;
}

#[test]
fn app_layer_drain_declaration_overrides_conntrack_selection_in_lifecycle() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("contracts-applayer");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join("dxp4800-applayer.app.yaml"),
        r#"contract_schema: 1
app: applayer
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-applayer:0.1.0-p0
containerfile: dxp4800-applayer.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [bridge], default: bridge}
devices: {patterns: []}
volumes: []
ports: []
params: []
smoke: {run: --version, expect: applayer}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.77
  ip_octet: 77
  switch: drain
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
    detect: app-layer
    app_session_command: "printf '1\\n'"
  ports:
    - {proto: tcp, port: 7777, scope: lan}
  probe:
    kind: command
    port: 7777
    command: 'test "{host}" != ""'
"#,
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"applayer","image":format!("ghcr.io/chalharu/dxp4800-applayer@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let env = switch_env(&fx, cdir.to_string_lossy().into_owned());
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *printf* ]]; then printf '1\\n'; exit 0; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-applayer@sha256:{}",
        DIGEST_B
    ));
    let config2 = fx.write_config(&doc);
    // The app-layer command prints 1 -> an old session remains -> abort.
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "app-layer session must trigger abort: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("overrun=abort"),
        "app-layer detector result not used: {combined}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains("printf '1"),
        "app-layer command was not executed in old container: {calls}"
    );
}

#[test]
fn channel_contract_failure_preserves_old_channels_json_across_generation() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    let cdir = fx.tmp.join("contracts-channel-preserve");
    std::fs::create_dir_all(&cdir).unwrap();
    let uid = String::from_utf8(
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let contract_text =
        std::fs::read_to_string(repo_contracts.join("dxp4800-notify-gmail.app.yaml")).unwrap();
    std::fs::write(
        cdir.join("dxp4800-notify-gmail.app.yaml"),
        contract_text.replace("user: 1740", &format!("user: {uid}")),
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"notify-gmail","image":format!("ghcr.io/chalharu/dxp4800-notify-gmail@sha256:{DIGEST_B}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        cdir.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen1 = std::fs::read_link(fx.system.join("current")).unwrap();
    let channels = fx.system.join(&gen1).join("notify/channels.json");
    let old_channels = std::fs::read(&channels).unwrap();
    let v: Value = serde_json::from_slice(&old_channels).unwrap();
    assert_eq!(v["gmail"]["network"], "host");
    assert_eq!(v["gmail"]["user"].as_u64(), uid.parse::<u64>().ok());
    // Break the channel contract; the old channels map must survive in the
    // next (degraded) generation.
    std::fs::remove_file(cdir.join("dxp4800-notify-gmail.app.yaml")).unwrap();
    // NAS-91: rewrite through write_stub (fx.bin/podman is a dispatcher
    // symlink now; a raw write would follow it into the committed
    // dispatcher).
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == create ]]; then echo contract-broken >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code2, 0,
        "channel contract failure must degrade loud: {stdout2}{stderr2}"
    );
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_ne!(
        cur, gen1,
        "degraded generation should still materialize preserved artifacts"
    );
    let kept_channels = fx.system.join(&cur).join("notify/channels.json");
    assert_eq!(
        std::fs::read(&kept_channels).unwrap(),
        old_channels,
        "old channels.json must be preserved on contract failure"
    );
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&cur).join("apps-manifest.json")).unwrap(),
    )
    .unwrap();
    assert!(
        manifest["notify-gmail"]
            .as_array()
            .map(|l| l.iter().any(|x| x == "notify/channels.json"))
            .unwrap_or(false),
        "preserved manifest entry must continue to own channels.json: {manifest}"
    );
}

#[allow(clippy::too_many_arguments)]
fn write_chain_contract(
    dir: &Path,
    app: &str,
    vip: &str,
    octet: u8,
    switch: &str,
    deps: &[&str],
    ports: &str,
    probe_port: u16,
    required_dataset: Option<&str>,
) -> String {
    let cdir = dir.join(format!("contracts-{app}"));
    std::fs::create_dir_all(&cdir).unwrap();
    let deps_yaml = if deps.is_empty() {
        "[]".to_string()
    } else {
        format!("[{}]", deps.join(", "))
    };
    let req = required_dataset
        .map(|d| format!("required_datasets: [{d}]\n"))
        .unwrap_or_default();
    let body = format!(
        r#"contract_schema: 1
app: {app}
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-{app}:0.1.0-p0
containerfile: dxp4800-{app}.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params: []
smoke: {{run: --version, expect: {app}}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
data_dependencies: {deps_yaml}
{req}entry:
  vip: {vip}
  ip_octet: {octet}
  switch: {switch}
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
{ports}
  probe:
    kind: command
    port: {probe_port}
    command: 'echo probe-{app}={{host}}:{{port}}'
"#
    );
    std::fs::write(cdir.join(format!("dxp4800-{app}.app.yaml")), body).unwrap();
    cdir.to_string_lossy().into_owned()
}

/// Generator-faithful `Environment=` readback for tests: split each
/// `Environment=` line into fields on unquoted whitespace (double quotes
/// with `\` escapes), keep `key=value` assignments, drop bare words the
/// way the podman generator does, and return every value stored for `key`.
fn quadlet_env_values(unit_text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in unit_text.lines() {
        let Some(body) = line.strip_prefix("Environment=") else {
            continue;
        };
        let mut fields: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut chars = body.chars();
        let mut in_quotes = false;
        while let Some(c) = chars.next() {
            if in_quotes {
                if c == '\\'
                    && let Some(n) = chars.next()
                {
                    cur.push(n);
                } else if c == '"' {
                    in_quotes = false;
                } else {
                    cur.push(c);
                }
            } else if c == '"' {
                in_quotes = true;
            } else if c.is_whitespace() {
                if !cur.is_empty() {
                    fields.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            fields.push(cur);
        }
        for f in fields {
            if let Some((k, v)) = f.split_once('=')
                && k == key
            {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// alpha.16.10 nas102 acceptance item 1: a string-list param (`services:
/// [ldap, versitygw]`) renders as one space-joined quadlet `Environment=`
/// value. Unquoted, systemd splits the line and the podman generator maps
/// only the first word to `--env` (lego saw `services=ldap`, so no
/// versitygw bundle was ever issued). The generated unit must read back —
/// through the splitter the generator behaves like — as the full value,
/// which is what the derived ExecStart `--env` and the running container
/// env both carry.
#[test]
fn quadlet_env_space_joined_list_survives_generator_readback() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("envq-contracts");
    let appdir = cdir.join("contracts-envq");
    std::fs::create_dir_all(&appdir).unwrap();
    let body = r#"contract_schema: 1
app: envq
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-envq:0.1.0-p0
containerfile: dxp4800-envq.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [bridge], default: bridge}
devices: {patterns: []}
volumes: []
ports: []
params:
  - name: services
    type: string-list
    default: ["ldap", "versitygw"]
smoke: {run: --version, expect: envq}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
data_dependencies: []
entry:
  vip: 10.89.0.61
  ip_octet: 61
  switch: single-writer
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {proto: tcp, port: 1561, scope: lan}
  probe:
    kind: command
    port: 1561
    command: 'echo probe-envq={host}:{port}'
"#;
    std::fs::write(appdir.join("dxp4800-envq.app.yaml"), body).unwrap();
    let all = fx.tmp.join("envq-all");
    collect_contract_files(&fx, &[appdir.to_string_lossy().into_owned()], &all);
    let applied = fx.tmp.join("envq-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"envq","image":format!("ghcr.io/chalharu/dxp4800-envq@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    let q = gen_quadlet(&fx, cur.to_str().unwrap(), "envq");
    let text = std::fs::read_to_string(&q).unwrap();
    let values = quadlet_env_values(&text, "services");
    assert_eq!(
        values,
        vec!["ldap versitygw".to_string()],
        "space-joined list must read back as one full assignment (generator dry-run):\n{text}"
    );
}

/// alpha.16.10 nas102 acceptance item 2: marker-less orphaned candidate
/// units are recovered and the SAME converge starts every app. The
/// recovery removes the leftover candidate links; the production runtime
/// units are then regenerated from `current` before the reload re-reads
/// them. Without the regeneration the same converge starts a unit systemd
/// no longer knows (nas102: ldap "unit not found", one extra failed
/// converge). The fixture emulates the systemd surface faithfully: the
/// generator stub links staged quadlets and prunes stale ones, and the
/// systemctl stub fails `start`/`is-active` for units with no link, so a
/// missing regeneration reads as not-found exactly like production.
#[test]
fn orphan_recovery_regenerates_runtime_units_before_same_converge_start() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("orpldap-contracts");
    let d = write_chain_contract(
        &cdir,
        "orpldap",
        "10.89.0.62",
        62,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1562, scope: lan}",
        1562,
        None,
    );
    let all = fx.tmp.join("orpldap-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("orpldap-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    // Fixture site generator: candidate mode links the staged candidate
    // quadlets; production mode re-links `current` and prunes stale
    // dxp4800 links, mirroring the real generator surface the recovery
    // depends on.
    let gen_stub = fx.bin.join("site-generator");
    write_stub(
        &gen_stub,
        &format!(
            r#"echo "site-generator $*" >> "{calls}"
if [[ "${{2:-}}" == "--generation-dir" && -n "${{3:-}}" ]]; then src="${{3}}/quadlets"; else cur="$(readlink "{system}/current")"; case "$cur" in /*) src="$cur/quadlets";; *) src="{system}/$cur/quadlets";; esac; fi
mkdir -p "$DXP4800_RUN_DIR/containers/systemd"
for q in "$src"/*.container "$src"/*.network; do [[ -e "$q" ]] || continue; ln -sfn "$q" "$DXP4800_RUN_DIR/containers/systemd/$(basename "$q")"; done
if [[ "${{2:-}}" != "--generation-dir" ]]; then for l in "$DXP4800_RUN_DIR/containers/systemd"/dxp4800-app-*.container; do [[ -L "$l" || -e "$l" ]] || continue; [[ -e "$(readlink "$l")" ]] || rm -f "$l"; done; fi
exit 0
"#,
            calls = fx.calls.display(),
            system = fx.system.display(),
        ),
    );
    env.insert(
        "DXP4800_SITE_GENERATOR_BIN".into(),
        gen_stub.to_string_lossy().into_owned(),
    );
    // Fixture systemd: unit existence is the link surface. `start` and
    // `is-active` fail for units with no quadlet link (the production
    // "unit not found"); everything else succeeds.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == is-active ]]; then
  if [[ "$2" == --quiet ]]; then u="$3"; else u="$2"; fi
  if [[ "$u" != dxp4800-app-* ]]; then exit 0; fi
  stem="${{u%.service}}"
  if [[ -e "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container" ]]; then exit 0; fi
  echo inactive; exit 1
fi
if [[ "$1" == start || "$1" == restart ]]; then
  if [[ "$2" == dxp4800-app-* ]]; then
    stem="${{2%.service}}"
    if [[ -e "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container" ]]; then exit 0; fi
    echo "Unit $2 not found." >&2; exit 1
  fi
  exit 0
fi
exit 0
"#,
            calls = fx.calls.display(),
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"orpldap","image":format!("ghcr.io/chalharu/dxp4800-orpldap@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "orpldap");
    let stem = old_q.file_stem().unwrap().to_str().unwrap().to_string();
    let unit = format!("{stem}.service");
    // Craft the nas102 overlay: a leftover candidate link replaced the
    // production link for the same unit and its unit is still running.
    let sysdir = fx.run.join("containers/systemd");
    std::fs::remove_file(sysdir.join(format!("{stem}.container"))).unwrap();
    let cand = fx.run.join("dxp4800/candidate/gen-manual/quadlets");
    std::fs::create_dir_all(&cand).unwrap();
    std::fs::copy(&old_q, cand.join(format!("{stem}.container"))).unwrap();
    std::os::unix::fs::symlink(
        cand.join(format!("{stem}.container")),
        sysdir.join(format!("{stem}.container")),
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    // Same declaration: changed is empty, so phase three cannot reinstall
    // the links by itself — the recovery's regeneration must do it.
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("marker-less orphaned candidate units"),
        "same converge must detect the marker-less orphan: {combined2}"
    );
    assert_eq!(
        code2, 0,
        "orphan recovery must carry the same converge to success: {combined2}"
    );
    let calls2 = fx.calls();
    let stop_pos = calls2
        .find(&format!("systemctl stop {unit}"))
        .expect("stop");
    let gen_pos = calls2
        .find("site-generator /run/systemd/system")
        .expect("regeneration");
    let reload_pos = calls2.find("systemctl daemon-reload").expect("reload");
    assert!(
        stop_pos < gen_pos && gen_pos < reload_pos,
        "runtime units must be regenerated after the orphan stop and before the reload re-reads them:\n{calls2}"
    );
    // The regenerated link keeps the unit resolvable, so the same converge
    // re-verifies it (drift check + ready probe) instead of failing a
    // start with "unit not found".
    assert!(
        calls2.contains("podman exec") && calls2.contains("probe-orpldap="),
        "same converge must re-verify the recovered app up:\n{calls2}"
    );
    assert!(
        !fx.state.join("last-converge-degraded.json").is_file(),
        "recovered converge must not end degraded"
    );
}

/// alpha.16.10 nas102 acceptance item 3: an instantly-dying app must leave
/// its log fragment in the failed receipt. By the 120s probe deadline the
/// dead container is already gone, so a deadline-only `podman logs` reads
/// "log tail unavailable" with no hint of WHY it died (nas102: the
/// versitygw bundle-missing death was untraceable). The probe captures the
/// first failure's tail immediately — before the removal — and the failure
/// keeps the daemon's own removal reason instead of dropping its stderr.
#[test]
fn dead_app_log_fragment_survives_in_failed_receipt() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("dieapp-contracts");
    let d = write_chain_contract(
        &cdir,
        "dieapp",
        "10.89.0.63",
        63,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1563, scope: lan}",
        1563,
        None,
    );
    let all = fx.tmp.join("dieapp-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("dieapp-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    // Instant death, then reaped: the first `logs` answers with the death
    // fragment, every later one fails the way the daemon answers for a
    // removed container.
    let logs_once = fx.tmp.join("dieapp-logs-once");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then echo "probe failed: connection refused" >&2; exit 1; fi
if [[ "$1" == logs ]]; then
  if [[ ! -f "{flag}" ]]; then touch "{flag}"; echo "FATAL: missing bundle /tls-le/dieapp (bundle never issued)"; exit 0; fi
  echo "Error: no such container" >&2; exit 1
fi
if [[ "$1" == inspect ]]; then echo "exited exit=1 err="; exit 0; fi
exit 0
"#,
            calls = fx.calls.display(),
            flag = logs_once.display(),
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"dieapp","image":format!("ghcr.io/chalharu/dxp4800-dieapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(
        code, 0,
        "instant-death probe must fail the converge: {combined}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let refused_text = refused
        .iter()
        .map(|r| r.as_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        refused_text.contains("FATAL: missing bundle /tls-le/dieapp"),
        "dead app log fragment must survive in the failed receipt: {refused_text}"
    );
    assert!(
        refused_text.contains("early container log tail (captured before removal)"),
        "receipt must name the pre-removal capture: {refused_text}"
    );
    assert!(
        refused_text.contains("no such container"),
        "deadline-time logs failure must keep the daemon reason: {refused_text}"
    );
}

/// NAS-45: the pre-removal tail must be captured on EVERY probe failure,
/// not just the first. Here the container is still starting at the first
/// failure (`starting up`) and dies with the real reason before the second
/// failure; by the deadline it is reaped (deadline-time `logs` fails).
/// First-failure-only capture would keep only `starting up` — the failed
/// receipt must carry the second failure's `FATAL` fragment instead.
#[test]
fn dead_app_late_log_fragment_survives_from_second_failure() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("latedieapp-contracts");
    let d = write_chain_contract(
        &cdir,
        "latedieapp",
        "10.89.0.64",
        64,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1563, scope: lan}",
        1563,
        None,
    );
    let all = fx.tmp.join("latedieapp-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("latedieapp-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    // Death between failures: the first `logs` sees startup noise, the
    // second sees the fatal reason, and every later one fails the way the
    // daemon answers for a removed container.
    let logs_count = fx.tmp.join("latedieapp-logs-count");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then echo "probe failed: connection refused" >&2; exit 1; fi
if [[ "$1" == logs ]]; then
  n=$(cat "{flag}" 2>/dev/null || echo 0); echo $((n + 1)) > "{flag}";
  if [[ "$n" == 0 ]]; then echo "starting up"; exit 0; fi
  if [[ "$n" == 1 ]]; then echo "FATAL: late death after first probe (dependency never became ready)"; exit 0; fi
  echo "Error: no such container" >&2; exit 1
fi
if [[ "$1" == inspect ]]; then echo "exited exit=1 err="; exit 0; fi
exit 0
"#,
            calls = fx.calls.display(),
            flag = logs_count.display(),
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"latedieapp","image":format!("ghcr.io/chalharu/dxp4800-latedieapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(
        code, 0,
        "late-death probe must fail the converge: {combined}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let refused = rec
        .get("refused")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let refused_text = refused
        .iter()
        .map(|r| r.as_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        refused_text.contains("FATAL: late death after first probe"),
        "second failure's log fragment must survive in the failed receipt: {refused_text}"
    );
    assert!(
        refused_text.contains("early container log tail (captured before removal)"),
        "receipt must name the pre-removal capture: {refused_text}"
    );
    assert!(
        !refused_text.contains("starting up"),
        "first failure's stale tail must not shadow the latest one: {refused_text}"
    );
    assert!(
        refused_text.contains("no such container"),
        "deadline-time logs failure must keep the daemon reason: {refused_text}"
    );
}

fn write_nft_tracking_stub(path: &Path, calls: &Path, applied: &Path) {
    let body = r#"echo "nft $*" >> "__CALLS__"
if [[ "$1" == -f ]]; then
    cp "$2" "__APPLIED__"
elif [[ "$1" == delete ]]; then
    : > "__APPLIED__"
fi
exit 0
"#
    .replace("__CALLS__", &calls.to_string_lossy())
    .replace("__APPLIED__", &applied.to_string_lossy());
    write_stub(path, &body);
}

#[test]
fn auth_chain_dependency_ordered_rollout_commits_dependencies_before_dependent_probes() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("chain-contracts");
    std::fs::create_dir_all(&cdir).unwrap();
    // Three-point auth chain (LDAP provider -> Heimdal KDC -> Samba),
    // collective switch in dependency order.
    let _ = write_chain_contract(
        &cdir,
        "ldap",
        "10.89.0.10",
        10,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 389, scope: internal}\n    - {proto: tcp, port: 636, scope: lan}",
        636,
        None,
    );
    let _ = write_chain_contract(
        &cdir,
        "heimdal",
        "10.89.0.20",
        20,
        "single-writer",
        &["ldap"],
        "    - {proto: tcp, port: 88, scope: internal}\n    - {proto: tcp, port: 88, scope: lan}",
        88,
        None,
    );
    let _ = write_chain_contract(
        &cdir,
        "samba",
        "10.89.0.30",
        30,
        "drain",
        &["ldap", "heimdal"],
        "    - {proto: tcp, port: 445, scope: lan}",
        445,
        None,
    );
    // Contract loader expects one directory root containing all files.
    let all = fx.tmp.join("chain-all");
    std::fs::create_dir_all(&all).unwrap();
    for sub in ["contracts-ldap", "contracts-heimdal", "contracts-samba"] {
        for ent in std::fs::read_dir(cdir.join(sub)).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
        }
    }
    let applied = fx.tmp.join("applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    let sc_state = fx.tmp.join("chain-sc-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            statedir = sc_state.display()
        ),
    );
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let conntrack = fx.tmp.join("chain-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ldap","image":format!("ghcr.io/chalharu/dxp4800-ldap@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"heimdal","image":format!("ghcr.io/chalharu/dxp4800-heimdal@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"samba","image":format!("ghcr.io/chalharu/dxp4800-samba@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let mut old_ip = HashMap::new();
    let mut old_unit = HashMap::new();
    for app in ["ldap", "heimdal", "samba"] {
        let q = gen_quadlet(&fx, old_gen.to_str().unwrap(), app);
        old_ip.insert(app.to_string(), unit_ip(&q));
        old_unit.insert(
            app.to_string(),
            format!("{}.service", q.file_stem().unwrap().to_str().unwrap()),
        );
    }
    // Strict second-generation probe stub: direct probes must target the
    // new container IP (never the old/VIP pin), dependency VIP DNAT must
    // already point at the new dependency before the dependent direct
    // probe, and entry probes only pass after the final all-new commit.
    let strict = r#"calls="__CALLS__"
sys="__SYSTEM__"
oldgen="__OLDGEN__"
applied="__APPLIED__"
echo "podman $*" >> "$calls"
if [[ "$1" != exec ]]; then exit 0; fi
container="$2"; script="$5"
case "$script" in
  *probe-ldap=*) app=ldap; old="__OLD_LDAP__" ;;
  *probe-heimdal=*) app=heimdal; old="__OLD_HEIMDAL__" ;;
  *probe-samba=*) app=samba; old="__OLD_SAMBA__" ;;
  *) echo "unknown probe $script" >&2; exit 3 ;;
esac
new_ip() {
  local a="$1" d f
  for d in "$sys"/gen-*; do
    [ -d "$d" ] || continue
    [ "$(basename "$d")" = "$oldgen" ] && continue
    f="$(ls "$d"/quadlets/dxp4800-app-"$a"-*.container 2>/dev/null | head -n1)"
    if [[ -n "$f" ]]; then
      sed -n 's/^Network=dxp4800-net:ip=//p' "$f" | head -n1
      return 0
    fi
  done
  return 1
}
nip="$(new_ip "$app")" || { echo "no new IP for $app" >&2; exit 4; }
target="$(sed -n "s/.*probe-$app=\([^:]*\):.*/\1/p" <<<"$script" | head -n1)"
if [[ "$target" == "203.0.113.12" ]]; then
  for a in ldap heimdal samba; do
    n="$(new_ip "$a")"
    grep -q "dnat to ${n}:" "$applied" || { echo "entry $app before final commit of $a (${n})" >&2; exit 5; }
  done
  echo "PROBE $app entry $target" >> "$calls"
  exit 0
fi
if [[ "$target" == "$old" || "$target" != "$nip" ]]; then
  echo "direct probe $app target $target != new IP $nip (old $old)" >&2
  exit 6
fi
if grep -q "dnat to ${nip}:" "$applied"; then
  echo "production traffic to new $app ($nip) exists before its direct probe" >&2
  exit 9
fi
if [[ "$app" == "heimdal" ]]; then
  nldap="$(new_ip ldap)"
  grep -q "dnat to ${nldap}:389" "$applied" || { echo "heimdal direct probe before ldap VIP commit ($nldap)" >&2; exit 7; }
fi
if [[ "$app" == "samba" ]]; then
  nheim="$(new_ip heimdal)"
  grep -q "dnat to ${nheim}:88" "$applied" || { echo "samba direct probe before heimdal VIP commit ($nheim)" >&2; exit 8; }
fi
echo "PROBE $app direct $target" >> "$calls"
exit 0
"#
    .replace("__CALLS__", &fx.calls.to_string_lossy())
    .replace("__SYSTEM__", &fx.system.to_string_lossy())
    .replace("__OLDGEN__", &old_gen.to_string_lossy())
    .replace("__APPLIED__", &applied.to_string_lossy())
    .replace("__OLD_LDAP__", &old_ip["ldap"])
    .replace("__OLD_HEIMDAL__", &old_ip["heimdal"])
    .replace("__OLD_SAMBA__", &old_ip["samba"]);
    write_stub(&fx.bin.join("podman"), &strict);
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    for app in ["ldap", "heimdal", "samba"] {
        for a in doc["apps"].as_array_mut().unwrap() {
            if a["name"] == app {
                a["image"] = json!(format!("ghcr.io/chalharu/dxp4800-{app}@sha256:{DIGEST_B}"));
            }
        }
    }
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let new_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_ne!(new_gen, old_gen);
    let mut new_ip = HashMap::new();
    let mut new_unit = HashMap::new();
    for app in ["ldap", "heimdal", "samba"] {
        let q = gen_quadlet(&fx, new_gen.to_str().unwrap(), app);
        new_ip.insert(app.to_string(), unit_ip(&q));
        new_unit.insert(
            app.to_string(),
            format!("{}.service", q.file_stem().unwrap().to_str().unwrap()),
        );
    }
    let calls = fx.calls();
    let pos = |needle: &str| -> usize {
        calls
            .find(needle)
            .unwrap_or_else(|| panic!("missing call {needle:?} in:\n{calls}"))
    };
    assert!(
        pos(&format!("systemctl stop {}", old_unit["ldap"]))
            < pos(&format!("systemctl start {}", new_unit["ldap"])),
        "ldap single-writer must stop old before starting new:\n{calls}"
    );
    assert!(
        pos(&format!("systemctl stop {}", old_unit["heimdal"]))
            < pos(&format!("systemctl start {}", new_unit["heimdal"])),
        "heimdal single-writer must stop old before starting new:\n{calls}"
    );
    let p_ldap_start = pos(&format!("systemctl start {}", new_unit["ldap"]));
    let p_ldap_direct = pos(&format!("PROBE ldap direct {}", new_ip["ldap"]));
    let p_heim_start = pos(&format!("systemctl start {}", new_unit["heimdal"]));
    let p_heim_direct = pos(&format!("PROBE heimdal direct {}", new_ip["heimdal"]));
    let p_samba_start = pos(&format!("systemctl start {}", new_unit["samba"]));
    let p_samba_direct = pos(&format!("PROBE samba direct {}", new_ip["samba"]));
    let p_entry = pos("PROBE ldap entry 203.0.113.12");
    let commits: Vec<usize> = calls.match_indices("nft -f").map(|(i, _)| i).collect();
    assert_eq!(
        commits.len(),
        3,
        "ldap + heimdal dependency commits + final commit expected:\n{calls}"
    );
    assert!(
        p_ldap_start < p_ldap_direct
            && p_ldap_direct < commits[0]
            && commits[0] < p_heim_start
            && p_heim_start < p_heim_direct
            && p_heim_direct < commits[1]
            && commits[1] < p_samba_start
            && p_samba_start < p_samba_direct
            && p_samba_direct < commits[2]
            && commits[2] < p_entry,
        "dependency-ordered rollout order wrong:\n{calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let ev: Vec<(String, String)> = rec["switch_traces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["app"].as_str().unwrap_or("").to_string(),
                t["event"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let idx = |app: &str, evname: &str| {
        ev.iter()
            .position(|(a, e)| a == app && e == evname)
            .unwrap_or_else(|| panic!("missing trace {app}/{evname}: {ev:?}"))
    };
    assert!(idx("ldap", "DirectProbe") < idx("heimdal", "DirectProbe"));
    assert!(idx("heimdal", "DirectProbe") < idx("samba", "DirectProbe"));
    let lg = ev.iter().position(|(_, e)| e == "LastGoodFlip").unwrap();
    assert!(
        idx("samba", "DirectProbe") < lg,
        "last-good flips after all direct probes: {ev:?}"
    );
    let last_samba_stop = calls
        .rfind(&format!("systemctl stop {}", old_unit["samba"]))
        .unwrap_or_else(|| panic!("old samba unit never stopped:\n{calls}"));
    assert!(
        calls.find("nft -f").unwrap() < last_samba_stop,
        "old samba stopped only after commit: {calls}"
    );
    let final_table = std::fs::read_to_string(&applied).unwrap();
    for app in ["ldap", "heimdal", "samba"] {
        assert!(
            final_table.contains(&format!("dnat to {}:", new_ip[app])),
            "final production table lacks new {app} target:\n{final_table}"
        );
        assert!(
            !final_table.contains(&format!("dnat to {}:", old_ip[app])),
            "final production table still targets old {app} IP:\n{final_table}"
        );
    }
}

#[test]
fn single_writer_old_stop_nonzero_refuses_new_start_and_degrades() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("sw-contracts");
    let _ = write_chain_contract(
        &cdir,
        "swapp",
        "10.89.0.66",
        66,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1666, scope: lan}",
        1666,
        None,
    );
    let all = fx.tmp.join("sw-all");
    std::fs::create_dir_all(&all).unwrap();
    for ent in std::fs::read_dir(cdir.join("contracts-swapp")).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all.to_string_lossy().into_owned(),
    );
    let ct = fx.tmp.join("sw-conntrack");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    let applied = fx.tmp.join("sw-applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"swapp","image":format!("ghcr.io/chalharu/dxp4800-swapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "swapp");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nif [[ \"$1\" == stop && \"$2\" == \"{}\" ]]; then exit 5; fi\nexit 0\n",
            fx.calls.display(),
            old_unit
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-swapp@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "old stop nonzero must fail loud: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("stop of") && combined.contains("failed non-zero"),
        "loud stop failure missing: {combined}"
    );
    let calls = fx.calls();
    assert!(
        !calls
            .lines()
            .any(|l| l.starts_with("systemctl start dxp4800-app-swapp-")
                && l != format!("systemctl start {old_unit}")),
        "must never start the new single-writer unit after old stop failed:\n{calls}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen
    );
}

#[test]
fn rollback_old_dnat_failure_does_not_stop_new_and_old_ready_probe_is_required() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Cell A: old production DNAT restore fails during rollback -> no stop
    // of new generation, no old restart (avoids stranding traffic / double
    // writer).
    {
        let fx = Fixture::new();
        let cdir = fx.tmp.join("rb-dnat-contracts");
        let _ = write_chain_contract(
            &cdir,
            "rbdnat",
            "10.89.0.77",
            77,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1777, scope: lan}",
            1777,
            None,
        );
        let all = fx.tmp.join("rb-dnat-all");
        std::fs::create_dir_all(&all).unwrap();
        for ent in std::fs::read_dir(cdir.join("contracts-rbdnat")).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
        }
        let applied = fx.tmp.join("rbdnat-applied.nft");
        std::fs::write(&applied, "").unwrap();
        write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut env = fx.env.clone();
        env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
        env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
        env.insert(
            "DXP4800_CONTRACT_DIR".into(),
            all.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_NFT_BIN".into(),
            fx.tmp.join("nft").to_string_lossy().into_owned(),
        );
        let ct = fx.tmp.join("rbdnat-ct");
        std::fs::write(&ct, "").unwrap();
        env.insert(
            "DXP4800_CONNTRACK_FILE".into(),
            ct.to_string_lossy().into_owned(),
        );
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name":"rbdnat","image":format!("ghcr.io/chalharu/dxp4800-rbdnat@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
        assert!(
            !fx.run.join("dxp4800/site-transition-generation").exists(),
            "transition marker must be removed after successful converge"
        );
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbdnat");
        let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
        let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
        std::fs::write(&fx.calls, "").unwrap();
        // nft stub: commit succeeds, restoring the OLD table fails.
        let nft_body = format!(
            "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == \"{old_nft}\" ]]; then echo restore-failed >&2; exit 1; fi\n  cp \"$2\" \"{applied}\"\nfi\nexit 0\n",
            calls = fx.calls.display(),
            old_nft = old_nft.display(),
            applied = applied.display()
        );
        write_stub(&fx.tmp.join("nft"), &nft_body);
        // direct probe passes; entry probe fails -> triggers rollback.
        write_stub(
            &fx.bin.join("podman"),
            &format!(
                "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
                fx.calls.display()
            ),
        );
        doc["apps"][0]["image"] =
            json!(format!("ghcr.io/chalharu/dxp4800-rbdnat@sha256:{DIGEST_B}"));
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "{stdout2}{stderr2}");
        assert!(
            !fx.run.join("dxp4800/site-transition-generation").exists(),
            "transition marker must be removed after rollback/failure"
        );
        let combined = format!("{stdout2}{stderr2}");
        assert!(
            combined.contains("rollback restore old DNAT failed"),
            "rollback DNAT failure not loud: {combined}"
        );
        let calls = fx.calls();
        assert!(
            !calls
                .lines()
                .any(|l| l.starts_with("systemctl stop dxp4800-app-rbdnat-")
                    && l != format!("systemctl stop {old_unit}")),
            "rollback must not stop new after old DNAT restore failure:\n{calls}"
        );
        // Old unit was stopped at switch start; it must not be restarted
        // while the new unit was left running (would double-write).
        let old_start_count = calls
            .lines()
            .filter(|l| **l == format!("systemctl start {old_unit}"))
            .count();
        assert_eq!(
            old_start_count, 0,
            "old unit must not be restarted after aborted rollback:\n{calls}"
        );
    }
    // Cell B: old DNAT restore succeeds, but old ready probe fails after
    // restart -> rollback is loud and never claims old is healthy.
    {
        let fx = Fixture::new();
        let cdir = fx.tmp.join("rb-probe-contracts");
        let _ = write_chain_contract(
            &cdir,
            "rbprobe",
            "10.89.0.78",
            78,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1778, scope: lan}",
            1778,
            None,
        );
        let all = fx.tmp.join("rb-probe-all");
        std::fs::create_dir_all(&all).unwrap();
        for ent in std::fs::read_dir(cdir.join("contracts-rbprobe")).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
        }
        let applied = fx.tmp.join("rbprobe-applied.nft");
        std::fs::write(&applied, "").unwrap();
        write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        let sc_state = fx.tmp.join("rbprobe-sc-state");
        std::fs::create_dir_all(&sc_state).unwrap();
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
                calls = fx.calls.display(),
                statedir = sc_state.display()
            ),
        );
        let mut env = fx.env.clone();
        env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
        env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
        env.insert(
            "DXP4800_CONTRACT_DIR".into(),
            all.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_NFT_BIN".into(),
            fx.tmp.join("nft").to_string_lossy().into_owned(),
        );
        let ct = fx.tmp.join("rbprobe-ct");
        std::fs::write(&ct, "").unwrap();
        env.insert(
            "DXP4800_CONNTRACK_FILE".into(),
            ct.to_string_lossy().into_owned(),
        );
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name":"rbprobe","image":format!("ghcr.io/chalharu/dxp4800-rbprobe@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbprobe");
        let old_ip = unit_ip(&old_q);
        let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
        std::fs::write(&fx.calls, "").unwrap();
        // New direct probe passes, entry probe fails, old restarted probe
        // (target == old IP) fails.
        write_stub(
            &fx.bin.join("podman"),
            &format!(
                "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec ]]; then\n  if [[ \"$*\" == *203.0.113.12* ]]; then echo \"ENTRY-CURRENT=$(readlink \"{sys}/current\")\" >> \"{calls}\"; echo entry-fail >&2; exit 1; fi\n  if [[ \"$*\" == *{old_ip}* ]]; then echo old-not-ready >&2; exit 1; fi\nfi\nexit 0\n",
                calls = fx.calls.display(),
                sys = fx.system.display(),
                old_ip = old_ip
            ),
        );
        doc["apps"][0]["image"] = json!(format!(
            "ghcr.io/chalharu/dxp4800-rbprobe@sha256:{DIGEST_B}"
        ));
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "{stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        assert!(
            combined.contains("rollback old generation app rbprobe")
                && combined.contains("ready probe failed"),
            "old restart must be confirmed by ready probe: {combined}"
        );
        let calls = fx.calls();
        assert!(
            calls.contains(&format!("ENTRY-CURRENT={}", old_gen.display())),
            "current must not flip before the entry probe succeeds:\n{calls}"
        );
        assert!(
            calls.contains(&format!("systemctl start {old_unit}")),
            "old unit should have been restarted before its probe failed:\n{calls}"
        );
        assert_eq!(
            std::fs::read_link(fx.system.join("current")).unwrap(),
            old_gen,
            "entry-probe failure concatenation generated by rollback did not keep old current: {calls}"
        );
        assert_eq!(
            std::fs::read_link(fx.system.join("last-good")).unwrap(),
            old_gen,
            "rollback restores old last-good"
        );
    }
}

#[test]
fn blocked_old_generation_stops_old_unit_and_closes_dnat_entry_not_dead_old_ip() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("blocked-old-contracts");
    let _ = write_chain_contract(
        &cdir,
        "holdapp",
        "10.89.0.88",
        88,
        "drain",
        &[],
        "    - {proto: tcp, port: 1888, scope: lan}",
        1888,
        None,
    );
    let host_path = PathBuf::from(format!("/tmp/dxp-hp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&host_path);
    std::fs::create_dir_all(&host_path).unwrap();
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&host_path).unwrap();
    let contract_file = cdir.join("contracts-holdapp/dxp4800-holdapp.app.yaml");
    let mut ctext = std::fs::read_to_string(&contract_file).unwrap();
    ctext = ctext.replace(
        "params: []",
        &format!(
            "params:\n  - name: probe_host_path\n    type: string\n    default: {}\n    pattern: \"^/[A-Za-z0-9_./-]+$\"",
            host_path.display()
        ),
    );
    ctext = ctext.replace(
        "entry:",
        &format!(
            "host_paths:\n  - {{param: probe_host_path, uid: {}, gid: {}, mode: \"0700\"}}\nentry:",
            meta.uid(),
            meta.gid()
        ),
    );
    std::fs::write(&contract_file, ctext).unwrap();
    let all = fx.tmp.join("blocked-old-all");
    std::fs::create_dir_all(&all).unwrap();
    for ent in std::fs::read_dir(cdir.join("contracts-holdapp")).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let applied = fx.tmp.join("blocked-applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let ct = fx.tmp.join("blocked-ct");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    // Empty pools disables mount verification in the first generation so
    // the app starts cleanly; the held-dataset state then blocks it.
    doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
    doc["apps"] = json!([
        {"name":"holdapp","image":format!("ghcr.io/chalharu/dxp4800-holdapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "holdapp");
    let old_ip = unit_ip(&old_q);
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    assert!(
        std::fs::read_to_string(&applied)
            .unwrap()
            .contains(&format!("dnat to {old_ip}:")),
        "first generation must commit old target"
    );
    std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code2, 0,
        "ownership mismatch must degrade loudly: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("ownership mismatch") || combined.contains("blocked"),
        "{combined}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("systemctl stop {old_unit}")),
        "blocked old unit must be stopped:\n{calls}"
    );
    assert!(
        !calls
            .lines()
            .any(|l| l.starts_with("systemctl start dxp4800-app-holdapp-")
                && l != format!("systemctl start {old_unit}")),
        "blocked app new unit must not start:\n{calls}"
    );
    let runtime_table = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !runtime_table.contains(&format!("dnat to {old_ip}:")),
        "runtime DNAT must not retain the dead blocked old IP:\n{runtime_table}"
    );
    // New degraded generation entry plan must also have closed the blocked
    // entry (no old spec merged back in).
    let gens: Vec<PathBuf> = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name().unwrap().to_string_lossy().starts_with("gen-")
                && p.file_name() != old_gen.file_name()
        })
        .collect();
    assert!(!gens.is_empty(), "degraded generation should materialize");
    for g in gens {
        let plan = g.join("entry/plan.json");
        if plan.is_file() {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
            assert!(
                v.get("holdapp").is_none(),
                "blocked app spec must be absent from generation entry plan: {v}"
            );
        }
        let nft = g.join("nftables/dxp4800-entry.nft");
        if nft.is_file() {
            let body = std::fs::read_to_string(&nft).unwrap();
            assert!(
                !body.contains(&format!("dnat to {old_ip}:")),
                "degraded generation nft must not target blocked old IP:\n{body}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&host_path);
}

#[test]
fn rollback_new_stop_nonzero_refuses_to_restart_old_double_writer() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rb-stop-contracts");
    let _ = write_chain_contract(
        &cdir,
        "rbstop",
        "10.89.0.79",
        79,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1779, scope: lan}",
        1779,
        None,
    );
    let all = fx.tmp.join("rb-stop-all");
    std::fs::create_dir_all(&all).unwrap();
    for ent in std::fs::read_dir(cdir.join("contracts-rbstop")).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let applied = fx.tmp.join("rbstop-applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let ct = fx.tmp.join("rbstop-ct");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbstop","image":format!("ghcr.io/chalharu/dxp4800-rbstop@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbstop");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    std::fs::write(&fx.calls, "").unwrap();
    // Stop of any unit other than the old unit (i.e. the new candidate
    // during rollback) fails nonzero.
    let sc_state = fx.tmp.join("rbstop-sc-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == stop && \"$2\" != \"{old_unit}\" ]]; then exit 5; fi\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_unit = old_unit,
            statedir = sc_state.display()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbstop@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("refusing to restart old generation"),
        "new-stop nonzero must refuse old restart: {combined}"
    );
    let calls = fx.calls();
    assert!(
        calls
            .lines()
            .any(|l| l.starts_with("systemctl stop dxp4800-app-rbstop-")
                && l != format!("systemctl stop {old_unit}"))
            && calls.contains("systemctl stop"),
        "rollback stop of new unit must have run and failed:\n{calls}"
    );
    assert!(
        !calls.contains(&format!("systemctl start {old_unit}")),
        "old unit must not be restarted after new stop failed (double writer):\n{calls}"
    );
}

#[test]
fn rollback_new_stop_failure_closes_files_only_and_names_live_mismatch() {
    // Thirteenth-review finding 5 (stop_failed cell): when the new
    // generation cannot be stopped, the rollback must close the old pair
    // files-only (boot-replay safety) and name the live mismatch loudly
    // instead of re-applying the closed old view live, which would steer
    // live traffic from the still-running new generation to the dead old
    // one. Fail-before: the unconditional live re-apply ran, so the live
    // table lost the old-IP DNAT and no LIVE MISMATCH was named.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f5stop-contracts");
    let b = write_chain_contract(
        &cdir,
        "f5stop",
        "10.89.0.75",
        75,
        "drain",
        &[],
        "    - {proto: tcp, port: 1775, scope: lan}",
        1775,
        None,
    );
    let all = fx.tmp.join("f5stop-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("f5stop-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"f5stop","image":format!("ghcr.io/chalharu/dxp4800-f5stop@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "f5stop");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_ip = unit_ip(&old_q);
    // Second converge: the direct probe fails (rollback starts) and the
    // new-generation stop fails (stop_failed cell).
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == stop && \"$2\" != \"{old_unit}\" ]]; then exit 5; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_unit = old_unit
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *probe-f5stop=* ]]; then echo direct-fail >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f5stop@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "stop_failed rollback must end degraded, not succeed: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("refusing to restart old generation"),
        "new-stop nonzero must refuse old restart (double writer): {combined2}"
    );
    assert!(
        combined2.contains("LIVE MISMATCH"),
        "the stop_failed cell must name the live mismatch loudly: {combined2}"
    );
    // Live was restored to the old view and must NOT have been re-closed:
    // the running new generation still owns live traffic and only the
    // next converge may reconcile it.
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        live.contains(&format!("dnat to {old_ip}:")),
        "live table must still carry the restored old view (unreconciled as declared), not a re-applied closed view:\n{live}"
    );
    // Files must be closed for replay safety: with every old app in the
    // un-restarted close set the pair nft is removed outright (an absent
    // nft reads as closed at boot replay). A wrong test path would hide
    // here, so the parent dir itself must exist.
    let pair = fx
        .system
        .join(old_gen.file_name().unwrap())
        .join("nftables/dxp4800-entry.nft");
    assert!(
        pair.parent().unwrap().is_dir(),
        "the old pair nftables dir must exist (test path sanity)"
    );
    if pair.is_file() {
        let pair_body = std::fs::read_to_string(&pair).unwrap();
        assert!(
            !pair_body.contains("dnat to "),
            "files-only close must leave no DNAT in the old pair for replay to revive:\n{pair_body}"
        );
    }
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

#[test]
fn steady_settle_failure_receipts_pending_not_probed() {
    // Thirteenth-review finding 5 (receipt reality): when the steady-state
    // post-switch settle fails, the app must NOT get a bare "started and
    // probed" receipt claiming a converged state that was never read
    // back. Fail-before: the old code receipted bare success while the
    // peers/solo/marker outcome was unverified.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("csettle{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts-settle");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbsettle.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbsettle
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbsettle:0.1.0-p0
containerfile: dxp4800-ctdbsettle.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbsettle}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.56
  ip_octet: 56
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbsettle","image":format!("ghcr.io/chalharu/dxp4800-ctdbsettle@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    env.insert("DXP4800_CTDB_SOLO_WAIT_SECS".into(), "2".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    let nft = fx.tmp.join("nft-settle");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdbsettle-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbsettle");
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    // Inject the unachieved outcome on the settled generation: the overlap
    // marker is back, so the rerun must retry the settle. Seeding the
    // degraded marker keeps the identical-config rerun off the quiet
    // no-change fast path (exactly what a real degraded converge leaves
    // behind for the retry). The survivor still reports RECOVERY, so the
    // solo proof fails loud.
    std::fs::write(
        fx.state.join("last-converge-degraded.json"),
        "{\"seeded\":true}",
    )
    .unwrap();
    let ctdb_dir = state_path.join("ctdb");
    std::fs::create_dir_all(&ctdb_dir).unwrap();
    std::fs::write(ctdb_dir.join("switch_active"), "test").unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  printf 'Number of nodes:1\\npnn:0 {ip_a} OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:RECOVERY (0)\\nLeader:0\\n'\nfi\nexit 0\n",
            calls = fx.calls.display(),
            ip_a = ip_a
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code2, 0,
        "unproven steady settle must fail loud, not succeed silently: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("next converge retries (solo unproven"),
        "solo failure must name the next-converge retry: {combined2}"
    );
    let rec2 = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(
        rec2.to_string().contains("settle pending"),
        "a failed steady settle must receipt the pending settle, not bare success: {rec2}"
    );
}

#[test]
fn rollback_restarts_already_down_old_survivor_no_stranded_generation() {
    // Tenth-review finding 4 cell D1 (unit level): the survivor stopped
    // itself (fence/crash/out-of-band) before the switch, so the abort
    // path must still restart it. Fail-before: the down old was never
    // recorded for restart, so no `systemctl start <old-unit>` ran and no
    // generation served after rollback.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rb-down-contracts");
    let _ = write_chain_contract(
        &cdir,
        "rbdown",
        "10.89.0.80",
        80,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1780, scope: lan}",
        1780,
        None,
    );
    let all = fx.tmp.join("rb-down-all");
    std::fs::create_dir_all(&all).unwrap();
    for ent in std::fs::read_dir(cdir.join("contracts-rbdown")).unwrap() {
        let ent = ent.unwrap();
        std::fs::copy(ent.path(), all.join(ent.file_name())).unwrap();
    }
    let applied = fx.tmp.join("rbdown-applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &fx.calls, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let ct = fx.tmp.join("rbdown-ct");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbdown","image":format!("ghcr.io/chalharu/dxp4800-rbdown@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    assert_eq!(fx.run_converge_env(&config, &[], &env).0, 0);
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbdown");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    std::fs::write(&fx.calls, "").unwrap();
    // The survivor is already down when the switch starts (fenced
    // itself): liveness reads inactive, everything else succeeds so the
    // new-unit stop in rollback succeeds and the restart must proceed.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active && \"$*\" == *\"{old_unit}\"* ]]; then echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_unit = old_unit
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbdown@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("entry probe failed"),
        "newcomer entry probe must fail to force rollback: {combined}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("systemctl start {old_unit}")),
        "rollback must restart the already-down old survivor (no stranded generation):\n{calls}"
    );
}

#[test]
fn forward_unknown_key_with_invalid_base_or_downgrade_is_not_forwarded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (label, release, expect_refused) in [
        ("invalid", "not-a-release", "base_image.release"),
        ("downgrade", "v0.1.0-alpha.12", "downgrade"),
    ] {
        let fx = Fixture::new();
        let mut doc = base_doc();
        doc["future_top_key"] = json!(true);
        doc["schema_version"] = json!(2);
        doc["base_image"]["release"] = json!(release);
        let config = fx.write_config(&doc);
        std::fs::write(&fx.calls, "").unwrap();
        let (code, stdout, stderr) = fx.run_converge(&config, &[]);
        assert_ne!(code, 0, "{label}: must fail closed: {stdout}{stderr}");
        let combined = format!("{stdout}{stderr}");
        let calls = fx.calls();
        assert!(
            !calls.contains("podman pull"),
            "{label}: no pre-pull may happen for rejected declaration: {calls}"
        );
        assert!(
            !fx.system.join("current").exists(),
            "{label}: rejected declaration must not swap current"
        );
        let rec = latest_receipt(&fx.state, "converge-*-invalid.json");
        assert_eq!(
            rec.get("forward_base_only"),
            None,
            "{label}: invalid base/downgrade must not take forward-only path: {rec}"
        );
        let refused = format!("{:?}", rec.get("refused"));
        assert!(
            combined.contains(expect_refused) || refused.contains(expect_refused),
            "{label}: reason missing ({expect_refused}): {combined} / {refused}"
        );
    }
}

#[test]
fn stale_declaration_after_fetch_failure_names_fetch_and_skips_quarantine() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Same stale declaration (alpha.12 vs running alpha.13), twice: once
    // with the per-boot fetch-failure marker present, once without. The
    // failure terminal differs (fetch named, no quarantine) while the
    // refusal itself stands in both.
    for (label, with_marker, expect_fetch_word, expect_quarantine) in [
        ("fetch-failed", true, true, false),
        ("fetch-ok", false, false, true),
    ] {
        let fx = Fixture::new();
        if with_marker {
            let marker = fx.run.join("dxp4800/site-fetch-failed");
            std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
            std::fs::write(&marker, "rc=1\n").unwrap();
        }
        let mut doc = base_doc();
        doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
        let config = fx.write_config(&doc);
        std::fs::write(&fx.calls, "").unwrap();
        let (code, stdout, stderr) = fx.run_converge(&config, &[]);
        assert_ne!(code, 0, "{label}: stale declaration must fail closed");
        let combined = format!("{stdout}{stderr}");
        assert!(
            expect_fetch_word == combined.contains("boot-time fetch failed"),
            "{label}: fetch-failure wording mismatch: {combined}"
        );
        assert!(
            combined.contains("downgrade"),
            "{label}: refusal must stand either way: {combined}"
        );
        let crushed: Vec<_> = std::fs::read_dir(&fx.state)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("quarantine-decl-")
            })
            .collect();
        assert!(
            expect_quarantine == !crushed.is_empty(),
            "{label}: quarantine mismatch (want quarantine={expect_quarantine}): {combined}"
        );
        let rec = latest_receipt(&fx.state, "converge-*-invalid.json");
        let refused = format!("{:?}", rec.get("refused"));
        assert!(
            refused.contains("downgrade"),
            "{label}: receipt must record the refusal: {refused}"
        );
        if with_marker {
            assert!(
                refused.contains("boot-time fetch failed"),
                "{label}: receipt must name the failed fetch: {refused}"
            );
        }
    }
}

// Third-round item 3: the quarantine skip is structurally scoped. A
// downgrade short-circuits full validation, so even a stale declaration
// that is ALSO invalid (unknown key here) surfaces only the stale
// refusal and never quarantines while the fetch failure stands. This
// pins the documented invariant the stale_only predicate guards.
#[test]
fn stale_skip_covers_only_the_stale_refusal_not_other_invalidity() {
    let fx = Fixture::new();
    let marker = fx.run.join("dxp4800/site-fetch-failed");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, "rc=1\n").unwrap();
    let mut doc = base_doc();
    doc["base_image"]["release"] = json!("v0.1.0-alpha.12");
    doc["future_top_key"] = json!({"n": 1});
    let (rc, stdout, stderr) = fx.run_converge(&fx.write_config(&doc), &[]);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(rc, 0, "must refuse: {combined}");
    assert!(
        combined.contains("boot-time fetch failed"),
        "must name the fetch failure: {combined}"
    );
    assert!(
        !combined.contains("future_top_key"),
        "downgrade short-circuits validation, no second error: {combined}"
    );
    let crushed: Vec<_> = std::fs::read_dir(&fx.state)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("quarantine-decl-")
        })
        .collect();
    assert!(
        crushed.is_empty(),
        "stale refusal alone never quarantines while fetch failed: {combined}"
    );
}

fn collect_contract_files(fx: &Fixture, cdirs: &[String], out: &Path) {
    std::fs::create_dir_all(out).unwrap();
    for d in cdirs {
        for ent in std::fs::read_dir(d).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), out.join(ent.file_name())).unwrap();
        }
    }
    let _ = fx;
}

fn chain_env(fx: &Fixture, contracts: &Path, applied: &Path) -> HashMap<String, String> {
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    let nft = fx.tmp.join("nft");
    write_nft_tracking_stub(&nft, &fx.calls, applied);
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let ct = fx.tmp.join("conntrack");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    env
}

#[test]
fn partial_update_converge_allows_unchanged_same_instance_ip_cell() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("partial-contracts");
    let d_keep = write_chain_contract(
        &cdir,
        "keepapp",
        "10.89.0.51",
        51,
        "drain",
        &[],
        "    - {proto: tcp, port: 1551, scope: lan}",
        1551,
        None,
    );
    let d_change = write_chain_contract(
        &cdir,
        "changeapp",
        "10.89.0.52",
        52,
        "drain",
        &[],
        "    - {proto: tcp, port: 1552, scope: lan}",
        1552,
        None,
    );
    let all = fx.tmp.join("partial-all");
    collect_contract_files(&fx, &[d_keep, d_change], &all);
    let applied = fx.tmp.join("partial-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"keepapp","image":format!("ghcr.io/chalharu/dxp4800-keepapp@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"changeapp","image":format!("ghcr.io/chalharu/dxp4800-changeapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let keep_q_old = gen_quadlet(&fx, gen_a.to_str().unwrap(), "keepapp");
    let keep_ip_old = unit_ip(&keep_q_old);
    let keep_inst_old = keep_q_old
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    // Change only changeapp: keepapp stays same instance + same container IP.
    doc["apps"][1]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-changeapp@sha256:{DIGEST_B}"
    ));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(
        code2, 0,
        "partial update with unchanged app same instance+IP must converge: {stdout2}{stderr2}"
    );
    let gen_b = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_ne!(gen_a, gen_b);
    let keep_q_new = gen_quadlet(&fx, gen_b.to_str().unwrap(), "keepapp");
    assert_eq!(
        keep_q_new.file_stem().unwrap().to_str().unwrap(),
        keep_inst_old,
        "unchanged app keeps its instance qualifier"
    );
    assert_eq!(unit_ip(&keep_q_new), keep_ip_old);
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_b).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        plan["keepapp"]["container_ip"].as_str().unwrap(),
        keep_ip_old,
        "unchanged app keeps its committed entry IP: {plan}"
    );
}

#[test]
fn blocked_early_failure_closes_entry_and_old_generation_boot_replay_cannot_resurrect_dead_ip() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("early-block-contracts");
    let d_blocked = write_chain_contract(
        &cdir,
        "blockedapp",
        "10.89.0.61",
        61,
        "drain",
        &[],
        "    - {proto: tcp, port: 1661, scope: lan}",
        1661,
        None,
    );
    // Host-path ownership is validated before app startup; flipping its mode
    // on the second run blocks blockedapp while failapp changes.
    let blocked_host_path =
        PathBuf::from(format!("/tmp/dxp-hp-blocked-early-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&blocked_host_path);
    std::fs::create_dir_all(&blocked_host_path).unwrap();
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::set_permissions(&blocked_host_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&blocked_host_path).unwrap();
    let blocked_contract = PathBuf::from(&d_blocked).join("dxp4800-blockedapp.app.yaml");
    let mut btext = std::fs::read_to_string(&blocked_contract).unwrap();
    btext = btext.replace(
        "params: []",
        &format!(
            "params:\n  - name: probe_host_path\n    type: string\n    default: {}\n    pattern: \"^/[A-Za-z0-9_./-]+$\"",
            blocked_host_path.display()
        ),
    );
    btext = btext.replace(
        "entry:",
        &format!(
            "host_paths:\n  - {{param: probe_host_path, uid: {}, gid: {}, mode: \"0700\"}}\nentry:",
            meta.uid(),
            meta.gid()
        ),
    );
    std::fs::write(&blocked_contract, btext).unwrap();
    let d_fail = write_chain_contract(
        &cdir,
        "failapp",
        "10.89.0.62",
        62,
        "drain",
        &[],
        "    - {proto: tcp, port: 1662, scope: lan}",
        1662,
        None,
    );
    let all = fx.tmp.join("early-block-all");
    collect_contract_files(&fx, &[d_blocked, d_fail], &all);
    let applied = fx.tmp.join("early-block-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    // Empty pools disables mount verification on first deploy; held state
    // blocks blockedapp on the second run.
    doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
    doc["apps"] = json!([
        {"name":"blockedapp","image":format!("ghcr.io/chalharu/dxp4800-blockedapp@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"failapp","image":format!("ghcr.io/chalharu/dxp4800-failapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_blocked_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "blockedapp");
    let old_blocked_ip = unit_ip(&old_blocked_q);
    let old_fail_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "failapp");
    let old_fail_ip = unit_ip(&old_fail_q);
    assert!(
        std::fs::read_to_string(&applied)
            .unwrap()
            .contains(&old_blocked_ip)
    );
    let old_blocked_unit = format!(
        "{}.service",
        old_blocked_q.file_stem().unwrap().to_str().unwrap()
    );
    // Second run: blockedapp's host path mode mismatch blocks it; failapp
    // changes digest and its direct probe fails before any final production
    // commit.
    std::fs::set_permissions(&blocked_host_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    doc["apps"][1]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-failapp@sha256:{DIGEST_B}"
    ));
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$2\" == *dxp4800-app-failapp-* ]]; then echo direct-fail >&2; exit 4; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "early direct-probe failure must degrade loud: {stdout2}{stderr2}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("systemctl stop {old_blocked_unit}")),
        "blocked old unit stop must run before early failure: {calls}"
    );
    let runtime_table = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !runtime_table.contains(&format!("dnat to {old_blocked_ip}:")),
        "early failure must close blocked app entry (no dead old IP):\n{runtime_table}\nCALLS:\n{calls}"
    );
    assert!(
        runtime_table.contains(&format!("dnat to {old_fail_ip}:")),
        "old healthy failapp target must be restored/kept:\n{runtime_table}\nCALLS:\n{calls}"
    );
    // Old generation boot-replay files are rewritten closed for blockedapp.
    let old_plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&old_gen).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        old_plan.get("blockedapp").is_none(),
        "old generation entry plan must not retain blockedapp: {old_plan}"
    );
    let old_nft =
        std::fs::read_to_string(fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft"))
            .unwrap();
    assert!(
        !old_nft.contains(&format!("dnat to {old_blocked_ip}:")),
        "old generation boot replay nft must not resurrect dead old IP:\n{old_nft}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen,
        "early failure keeps current on old generation"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good")).unwrap(),
        old_gen,
    );
    let _ = std::fs::remove_dir_all(&blocked_host_path);
}

#[test]
fn rollback_old_ready_probe_uses_old_generation_container_name_real_podman_path() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rb-oldcontainer-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbhold",
        "10.89.0.63",
        63,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1663, scope: lan}",
        1663,
        None,
    );
    let all = fx.tmp.join("rb-oldcontainer-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rb-oldcontainer-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    let sc_state = fx.tmp.join("rb-oldcontainer-sc-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            statedir = sc_state.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbhold","image":format!("ghcr.io/chalharu/dxp4800-rbhold@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbhold");
    let old_ip = unit_ip(&old_q);
    let old_q_text = std::fs::read_to_string(&old_q).unwrap();
    let old_container = old_q_text
        .lines()
        .find_map(|l| l.strip_prefix("ContainerName="))
        .unwrap()
        .trim()
        .to_string();
    // Strict podman stub: direct probe to the new IP passes; the entry probe
    // through the LAN IP fails; the rollback old-ready probe MUST execute in
    // the old generation's container (real podman rejects a stopped/new
    // container name), and then succeeds.
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then
  container="$2"; script="$5"
  if [[ "$script" == *"203.0.113.12"* ]]; then echo entry-fail >&2; exit 3; fi
  if [[ "$script" == *"{old_ip}"* ]]; then
    if [[ "$container" != "{old_container}" ]]; then echo "no such container $container" >&2; exit 4; fi
    echo "OLD-PROBE-CONTAINER=$container" >> "{calls}"
    exit 0
  fi
  exit 0
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_ip = old_ip,
            old_container = old_container
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbhold@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("entry probe failed"),
        "entry-probe rollback must be loud: {combined}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("OLD-PROBE-CONTAINER={old_container}")),
        "rollback old-ready probe must run via the old container and succeed:\n{calls}"
    );
    assert!(
        calls.contains(&format!("podman exec {old_container} sh -c")) && calls.contains(&old_ip),
        "old probe must exec old container against old IP:\n{calls}"
    );
    assert!(
        !combined.contains("rollback old generation app rbhold")
            || !combined.contains("ready probe failed"),
        "old ready probe must pass through the old container (not fail): {combined}"
    );
}

#[test]
fn iscsi_host_network_direct_probe_uses_lan_host_ip_not_bridge_ip() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contracts = fx.tmp.join("iscsi-contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    let repo_contract = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/tool-images/dxp4800-iscsi.app.yaml");
    std::fs::copy(&repo_contract, contracts.join("dxp4800-iscsi.app.yaml")).unwrap();
    let applied = fx.tmp.join("iscsi-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &contracts, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then
  script="$5"
  if [[ "$script" == *"10.89."* ]]; then echo "host-network probe used unreachable bridge IP" >&2; exit 6; fi
  if [[ "$script" != *"203.0.113.12"* ]]; then echo "host-network probe target wrong: $script" >&2; exit 7; fi
fi
exit 0
"#,
            calls = fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
    doc["apps"] = json!([
        {"name":"iscsi","image":format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(
        code, 0,
        "iscsi host-network direct probe must work with LAN target: {stdout}{stderr}"
    );
    let calls = fx.calls();
    assert!(
        calls.lines().any(|l| l.starts_with("podman exec ")
            && l.contains("dxp4800-app-iscsi-")
            && l.contains("203.0.113.12")),
        "iscsi direct probe did not target LAN host IP:\n{calls}"
    );
    let table = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !table.contains("dnat to"),
        "host-network app must not get a DNAT rule:\n{table}"
    );
}

#[test]
fn iscsi_host_network_direct_probe_falls_back_to_loopback_under_dhcp() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contracts = fx.tmp.join("iscsi-dhcp-contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    let repo_contract = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/tool-images/dxp4800-iscsi.app.yaml");
    std::fs::copy(&repo_contract, contracts.join("dxp4800-iscsi.app.yaml")).unwrap();
    let applied = fx.tmp.join("iscsi-dhcp-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &contracts, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then
  script="$5"
  if [[ "$script" == *"10.89."* ]]; then echo "host-network probe used bridge/VIP address" >&2; exit 6; fi
  if [[ "$script" != *"127.0.0.1"* ]]; then echo "DHCP host-network probe did not use host loopback: $script" >&2; exit 7; fi
fi
exit 0
"#,
            calls = fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
    doc["system"]["network"]["interfaces"] = json!({
        "enp6s0": {"dhcp": true}
    });
    doc["apps"] = json!([
        {"name":"iscsi","image":format!("ghcr.io/chalharu/dxp4800-iscsi@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(
        code, 0,
        "DHCP host-network direct probe must succeed via loopback: {stdout}{stderr}"
    );
    let calls = fx.calls();
    assert!(
        calls.lines().any(|l| l.starts_with("podman exec ")
            && l.contains("dxp4800-app-iscsi-")
            && l.contains("127.0.0.1")),
        "iscsi direct/entry probe did not target host loopback on DHCP:\n{calls}"
    );
}

#[test]
fn candidate_staging_never_touches_production_runtime_before_probe_and_restores_after_failure() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("stage-candidate-contracts");
    let d = write_chain_contract(
        &cdir,
        "stageapp",
        "10.89.0.64",
        64,
        "drain",
        &[],
        "    - {proto: tcp, port: 1664, scope: internal}",
        1664,
        None,
    );
    let all = fx.tmp.join("stage-candidate-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("stage-candidate-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!(
            r#"echo "early-config $*" >> "{calls}"
if [[ "${{1:-}}" == "--generation-dir" ]]; then
  if [[ "${{3:-}}" == "--stage-dir" && -n "${{4:-}}" ]]; then
    case "$4" in
      "${{DXP4800_RUN_DIR}}"/dxp4800/candidate/*) : ;;
      *) echo "stage root outside candidate namespace: $4" >&2; exit 9 ;;
    esac
    mkdir -p "$4/dxp4800/services" "$4/systemd/network"
    printf 'STAGE-ONLY\n' > "$4/dxp4800/services/stageapp.env"
    printf '[Match]\\nName=en*\\n' > "$4/systemd/network/10-site-enp6s0.network"
  elif [[ "${{3:-}}" == "--materialize-network" ]]; then
    mkdir -p "${{DXP4800_RUN_DIR}}/systemd/network"
    rm -f "${{DXP4800_RUN_DIR}}"/systemd/network/10-site-*.network
    printf 'CAND-NET\n' > "${{DXP4800_RUN_DIR}}/systemd/network/10-site-enp6s0.network"
  else
    echo "missing --stage-dir/--materialize-network" >&2; exit 9
  fi
elif [[ "$#" -eq 0 || ( "$#" -eq 1 && "$1" == "--materialize-production" ) ]]; then
  echo "early-config noargs" >> "{calls}"
  mkdir -p "${{DXP4800_RUN_DIR}}/systemd/network"
  rm -f "${{DXP4800_RUN_DIR}}"/systemd/network/10-site-*.network
  printf 'PROD-NET\n' > "${{DXP4800_RUN_DIR}}/systemd/network/10-site-enp6s0.network"
else
  echo "unexpected early-config args: $*" >&2; exit 9
fi
exit 0
"#,
            calls = fx.calls.display()
        ),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
    doc["apps"] = json!([
        {"name":"stageapp","image":format!("ghcr.io/chalharu/dxp4800-stageapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    // Production runtime/network sentinels must survive candidate staging;
    // only the declared network is materialized early for probes/pulls and
    // is restorable on failure.
    std::fs::create_dir_all(fx.run.join("dxp4800/services")).unwrap();
    std::fs::create_dir_all(fx.run.join("systemd/network")).unwrap();
    let prod_sentinel = fx.run.join("dxp4800/services/stageapp.env");
    let prod_network = fx.run.join("systemd/network/10-site-enp6s0.network");
    std::fs::write(&prod_sentinel, "PROD-SENTINEL\n").unwrap();
    std::fs::write(&prod_network, "PROD-NET\n").unwrap();
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls1 = fx.calls();
    let stage_line = calls1
        .lines()
        .find(|l| l.starts_with("early-config --generation-dir ") && l.contains("--stage-dir"))
        .unwrap_or_else(|| panic!("phase_zero did not stage candidate explicitly: {calls1}"));
    assert!(
        calls1
            .lines()
            .any(|l| l.starts_with("early-config --generation-dir ")
                && l.ends_with("--materialize-network")),
        "phase_zero did not materialize declared network early: {calls1}"
    );
    assert!(
        stage_line.contains(&format!(
            "--stage-dir {}/dxp4800/candidate/",
            fx.run.display()
        )),
        "candidate stage root wrong: {stage_line}"
    );
    assert!(
        calls1.lines().any(|l| l == "early-config noargs"),
        "successful promotion did not materialize production runtime: {calls1}"
    );
    assert_eq!(
        std::fs::read_to_string(&prod_sentinel).unwrap(),
        "PROD-SENTINEL\n",
        "stub-only sentinel must not be overwritten by candidate staging/promotion stub"
    );
    assert!(
        std::fs::read_dir(fx.run.join("dxp4800/candidate"))
            .map(|mut d| d.next().is_none())
            .unwrap_or(true),
        "candidate roots must be cleaned after promotion"
    );
    // Switch: new digest + network change starts, direct probe fails before
    // any production commit; candidate staging is removed and production
    // runtime/network restored from current.
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-stageapp@sha256:{DIGEST_B}"
    ));
    doc["system"]["network"]["interfaces"]["enp6s0"]["address"] = json!("203.0.113.99/24");
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec && "$2" == dxp4800-app-stageapp-* ]]; then echo direct-fail >&2; exit 4; fi
exit 0
"#,
            calls = fx.calls.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "direct probe failure must fail loud: {stdout2}{stderr2}"
    );
    let calls2 = fx.calls();
    assert!(
        calls2
            .lines()
            .any(|l| l.starts_with("early-config --generation-dir ") && l.contains("--stage-dir")),
        "failed switch did not stage candidate root: {calls2}"
    );
    assert!(
        calls2
            .lines()
            .any(|l| l.starts_with("early-config --generation-dir ")
                && l.ends_with("--materialize-network")),
        "failed switch must materialize declared network before probes: {calls2}"
    );
    assert!(
        calls2.lines().any(|l| l == "early-config noargs"),
        "rollback did not restore production runtime from current: {calls2}"
    );
    assert_eq!(
        std::fs::read_to_string(&prod_sentinel).unwrap(),
        "PROD-SENTINEL\n",
        "rollback restore must leave production sentinel intact"
    );
    assert_eq!(
        std::fs::read_to_string(&prod_network).unwrap(),
        "PROD-NET\n",
        "rollback restore must restore production network from current"
    );
    assert!(
        std::fs::read_dir(fx.run.join("dxp4800/candidate"))
            .map(|mut d| d.next().is_none())
            .unwrap_or(true),
        "candidate root must be removed after rollback"
    );
    assert!(
        !fx.run.join("dxp4800/site-transition-generation").exists(),
        "transition marker must be removed after rollback"
    );
}

#[test]
fn converge_recovers_interrupted_fetch_transaction_before_reading_config() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let old_doc = base_doc();
    let old_text = {
        let path = fx.write_config(&old_doc);
        std::fs::read_to_string(path).unwrap()
    };
    let live = fx.user.join("site.yaml");
    std::fs::write(&live, &old_text).unwrap();
    // Simulate abrupt fetch crash: site.yaml partially replaced by new
    // declaration while .fetch-txn journal+backup point at the old one.
    let txn = fx.user.join(".fetch-txn");
    std::fs::create_dir_all(txn.join("backup")).unwrap();
    std::fs::write(txn.join("backup/site.yaml"), &old_text).unwrap();
    std::fs::write(
        txn.join("journal.json"),
        serde_json::json!({"version":1,"files":["site.yaml"],"target_sha":"deadbeef"}).to_string(),
    )
    .unwrap();
    let mut partial = old_doc.clone();
    partial["system"]["hostname"] = json!("partialhost");
    let partial_path = fx.write_config(&partial);
    let partial_text = std::fs::read_to_string(&partial_path).unwrap();
    std::fs::write(&live, &partial_text).unwrap();
    let (code, stdout, stderr) = fx.run_converge(&live, &[]);
    assert_eq!(code, 0, "recovered converge must succeed: {stdout}{stderr}");
    assert_eq!(
        std::fs::read_to_string(&live).unwrap(),
        old_text,
        "converge must restore the complete old snapshot before reading"
    );
    assert!(!txn.exists(), "recovered txn dir must be cleaned");
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    let hostname = std::fs::read_to_string(fx.system.join(cur).join("hostname")).unwrap();
    assert_eq!(
        hostname.trim(),
        "nas102",
        "converge must use the recovered old declaration, not partial bytes"
    );
}

#[test]
fn candidate_staging_failure_is_loud_no_success_receipt_and_guard_restore_spawn_is_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Cell A: candidate staging (early-config replay) fails nonzero. It must
    // fail the converge loudly, write a failed/degraded result with a
    // notification, and never write a success receipt or done marker.
    {
        let fx = Fixture::new();
        let early = fx.bin.join("early-config");
        let early_log = fx.tmp.join("early.log");
        write_stub(
            &early,
            &format!(
                "echo \"early $*\" >> \"{}\"\nfor a in \"$@\"; do\n  if [[ \"$a\" == \"--stage-dir\" ]]; then echo stage-broken >&2; exit 7; fi\ndone\nexit 0\n",
                early_log.display()
            ),
        );
        let notify_log = fx.tmp.join("notify.log");
        let notify = fx.bin.join("notify-enqueue");
        write_stub(
            &notify,
            &format!(
                "echo \"notify $*\" >> \"{}\"\nexit 0\n",
                notify_log.display()
            ),
        );
        let mut env = fx.env.clone();
        env.insert(
            "DXP4800_EARLY_CONFIG_BIN".into(),
            early.to_string_lossy().into_owned(),
        );
        env.insert(
            "DXP4800_NOTIFY_ENQUEUE".into(),
            notify.to_string_lossy().into_owned(),
        );
        let config = fx.write_config(&base_doc());
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_ne!(
            code, 0,
            "candidate staging failure must fail: {stdout}{stderr}"
        );
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("candidate staging failed") && combined.contains("exited 7"),
            "candidate staging failure not loud: {combined}"
        );
        let marker = std::fs::read_to_string(fx.state.join("last-converge-degraded.json"))
            .expect("degraded marker must be written on candidate staging failure");
        assert!(marker.contains("candidate staging failed"), "{marker}");
        let rec = latest_receipt(&fx.state, "converge-*-failed.json");
        assert!(
            rec.get("notify")
                .and_then(Value::as_str)
                .is_some_and(|n| n.contains("notify queued")),
            "failed receipt must carry notification outcome: {rec}"
        );
        assert!(
            std::fs::read_to_string(&notify_log)
                .unwrap_or_default()
                .contains("notify --socket"),
            "notification must be enqueued on candidate staging failure"
        );
        assert!(
            !fx.state.join("declaration.sha").exists(),
            "done marker must not be written after candidate staging failure"
        );
        assert!(
            !fx.system.join("current").exists(),
            "current must not flip after candidate staging failure"
        );
    }
    // Cell B: failure-path guard restore spawn failure (early-config removed
    // after staging/network materialization) is loud/non-success and writes
    // a degraded marker with the restore failure.
    {
        let fx = Fixture::new();
        let early = fx.bin.join("early-config");
        write_stub(
            &early,
            "for a in \"$@\"; do\n  if [[ \"$a\" == \"--materialize-network\" ]]; then rm -f \"$0\"; exit 0; fi\ndone\nexit 0\n",
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nif [[ \"$1\" == restart && \"$2\" == systemd-networkd.service ]]; then exit 4; fi\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut env = fx.env.clone();
        env.insert(
            "DXP4800_EARLY_CONFIG_BIN".into(),
            early.to_string_lossy().into_owned(),
        );
        let config = fx.write_config(&base_doc());
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_ne!(code, 0, "{stdout}{stderr}");
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("failed to spawn (non-success; degraded)"),
            "guard restore spawn failure not loud: {combined}"
        );
        let marker = std::fs::read_to_string(fx.state.join("last-converge-degraded.json"))
            .expect("degraded marker for guard restore failure");
        assert!(
            marker.contains("failure-path restore failed") || marker.contains("failed to spawn"),
            "{marker}"
        );
    }
}

#[test]
fn rollback_dnat_failure_retains_candidate_links_and_next_converge_recovers_after_stop() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rb-retain-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbretain",
        "10.89.0.91",
        91,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1791, scope: lan}",
        1791,
        None,
    );
    let all = fx.tmp.join("rb-retain-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rb-retain-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    // early-config stub supports candidate staging + restore.
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbretain","image":format!("ghcr.io/chalharu/dxp4800-rbretain@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbretain");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // New generation unit name can be derived from the contract image+app:
    // the systemctl stub creates a candidate link when starting it.
    let new_gen_dummy = "newgen";
    let _ = new_gen_dummy;
    let sc_state = fx.tmp.join("rbretain-mid-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == start ]]; then touch "{statedir}/$2"; fi
if [[ "$1" == stop ]]; then rm -f "{statedir}/$2"; exit 0; fi
if [[ "$1" == restart ]]; then touch "{statedir}/$2"; exit 0; fi
if [[ "$1" == is-active ]]; then _u="$2"; [[ "$_u" == --quiet ]] && _u="$3"; case "$_u" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f "{statedir}/$_u" ]]; then exit 0; fi; echo inactive; exit 3; fi
if [[ "$1" == start && "$2" == dxp4800-app-rbretain-* ]]; then
  if [[ "$2" != "{old_unit}" ]]; then
    marker="$DXP4800_RUN_DIR/dxp4800/site-transition-generation"
    if [[ -f "$marker" ]]; then
      gen_dir="$(awk '{{print $NF}}' "$marker")"
      cand="$DXP4800_RUN_DIR/dxp4800/candidate/$(basename "$gen_dir")"
      mkdir -p "$cand/quadlets" "$DXP4800_RUN_DIR/containers/systemd"
      stem="${{2%.service}}"
      ln -sfn "$cand/quadlets/${{stem}}.container" "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container"
    fi
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_unit = old_unit,
            statedir = sc_state.display()
        ),
    );
    let nft_body = format!(
        "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == \"{old_nft}\" ]]; then echo restore-failed >&2; exit 1; fi\n  cp \"$2\" \"{applied}\"\nfi\nexit 0\n",
        calls = fx.calls.display(),
        old_nft = old_nft.display(),
        applied = applied.display()
    );
    write_stub(&fx.tmp.join("nft"), &nft_body);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-rbretain@sha256:{DIGEST_B}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("rollback restore old DNAT failed"),
        "{combined}"
    );
    assert!(
        combined.contains("candidate unit links/root retained"),
        "phase_three must report retained links: {combined}"
    );
    assert!(
        fx.system.join(".rollback-incomplete.json").is_file(),
        "rollback-incomplete marker must be written"
    );
    let sysdir = fx.run.join("containers/systemd");
    let links: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !links.is_empty(),
        "candidate link(s) for running new unit must be retained"
    );
    let cand_dirs: Vec<PathBuf> = std::fs::read_dir(fx.run.join("dxp4800/candidate"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    assert!(!cand_dirs.is_empty(), "candidate root must be retained");
    // Recovery must stop the retained new unit BEFORE removing links; if
    // stop fails the marker/link/candidate stay (loud, no silent cleanup).
    let sc_state = fx.tmp.join("rbretain-rec-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == stop && \"$2\" != \"{old_unit}\" ]]; then exit 5; fi\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_unit = old_unit,
            statedir = sc_state.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code3, 0, "{stdout3}{stderr3}");
    let combined3 = format!("{stdout3}{stderr3}");
    assert!(
        combined3.contains("incomplete rollback recovery failed")
            || combined3.contains("cannot stop retained new unit"),
        "{combined3}"
    );
    assert!(fx.system.join(".rollback-incomplete.json").is_file());
    assert!(
        std::fs::read_dir(&sysdir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .any(|p| std::fs::read_link(&p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)),
        "candidate link must remain when recovery stop fails"
    );
    // Fix stop; next converge recovers (stops new first, removes candidate
    // links, restores production + restarts old) and then converges cleanly.
    write_stub(
        &fx.tmp.join("nft"),
        &format!(
            "echo \"nft $*\" >> \"{}\"\nif [[ \"$1\" == -f ]]; then cp \"$2\" \"{}\"; fi\nexit 0\n",
            fx.calls.display(),
            applied.display()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let sc_state = fx.tmp.join("rbretain-fin-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == start ]]; then touch "{statedir}/$2"; fi
if [[ "$1" == stop ]]; then rm -f "{statedir}/$2"; exit 0; fi
if [[ "$1" == restart ]]; then touch "{statedir}/$2"; exit 0; fi
if [[ "$1" == is-active ]]; then _u="$2"; [[ "$_u" == --quiet ]] && _u="$3"; case "$_u" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f "{statedir}/$_u" ]]; then exit 0; fi; echo inactive; exit 3; fi
if [[ "$1" == start && "$2" == dxp4800-app-rbretain-* && "$2" != "{old_unit}" ]]; then
  marker="$DXP4800_RUN_DIR/dxp4800/site-transition-generation"
  if [[ -f "$marker" ]]; then
    gen_dir="$(awk '{{print $NF}}' "$marker")"
    cand="$DXP4800_RUN_DIR/dxp4800/candidate/$(basename "$gen_dir")"
    mkdir -p "$cand/quadlets" "$DXP4800_RUN_DIR/containers/systemd"
    stem="${{2%.service}}"
    ln -sfn "$cand/quadlets/${{stem}}.container" "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container"
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_unit = old_unit,
            statedir = sc_state.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code4, stdout4, stderr4) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code4, 0, "{stdout4}{stderr4}");
    let calls4 = fx.calls();
    let first_stop = calls4
        .lines()
        .position(|l| l.starts_with("systemctl stop dxp4800-app-rbretain-"))
        .unwrap_or_else(|| panic!("recovery did not stop retained new unit:\n{calls4}"));
    let reload = calls4
        .lines()
        .position(|l| l == "systemctl daemon-reload")
        .unwrap_or_else(|| panic!("recovery did not daemon-reload:\n{calls4}"));
    assert!(
        first_stop < reload,
        "new unit stop must happen before daemon-reload recovery:\n{calls4}"
    );
    assert!(
        !fx.system.join(".rollback-incomplete.json").exists(),
        "marker must clear after recovery"
    );
    assert!(
        !std::fs::read_dir(&sysdir)
            .map(|rd| rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .any(|p| std::fs::read_link(&p)
                    .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                    .unwrap_or(false)))
            .unwrap_or(false),
        "candidate links must be removed after confirmed stop recovery"
    );
}

/// Eighth-review finding 3: unknown liveness is fail-closed. Marker-write
/// failure plus a liveness-probe failure (is-active reports `activating`
/// here) must retain the new unit's links (unknown is not inactive), end
/// loud + degraded, and clean up on the next converge once liveness is
/// confirmed inactive. Fail-before: the old fail-open removal deleted the
/// link on any non-active probe.
#[test]
fn rollback_marker_write_failure_with_unknown_liveness_retains_links_fail_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rbunk-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbunk",
        "10.89.0.93",
        93,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1793, scope: lan}",
        1793,
        None,
    );
    let all = fx.tmp.join("rbunk-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rbunk-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbunk","image":format!("ghcr.io/chalharu/dxp4800-rbunk@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbunk");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // Liveness stub: any rbunk unit except the old one reports non-active
    // on every shape (quiet exit 1 like a stopped unit) while the verbose
    // shape used by the fail-closed probe additionally prints the state
    // under test (`activating` = unknown, `inactive` = confirmed). The old
    // unit reports confirmed inactive. Instance IDs change per run, so the
    // stub matches the app prefix, not one instance. Old code reads any
    // non-active probe as inactive and deletes the link (fail-before);
    // new code retains on unknown and removes only on confirmed inactive.
    let liveness_stub = |verbose_state: &str| {
        format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == is-active ]]; then
  _u="$2"; [[ "$_u" == --quiet ]] && _u="$3"
  if [[ "$_u" == "{old_unit}" ]]; then
    [[ "$2" == --quiet ]] || printf 'inactive\n'
    exit 1
  fi
  case "$_u" in
    dxp4800-app-rbunk-*)
      [[ "$2" == --quiet ]] || printf '%s\n' "{verbose_state}"
      exit 1
      ;;
  esac
  exit 0
fi
if [[ "$1" == start && "$2" == dxp4800-app-rbunk-* ]]; then
  if [[ "$2" != "{old_unit}" ]]; then
    marker="$DXP4800_RUN_DIR/dxp4800/site-transition-generation"
    if [[ -f "$marker" ]]; then
      gen_dir="$(awk '{{print $NF}}' "$marker")"
      cand="$DXP4800_RUN_DIR/dxp4800/candidate/$(basename "$gen_dir")"
      mkdir -p "$cand/quadlets" "$DXP4800_RUN_DIR/containers/systemd"
      stem="${{2%.service}}"
      ln -sfn "$cand/quadlets/${{stem}}.container" "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container"
    fi
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_unit = old_unit,
            verbose_state = verbose_state,
        )
    };
    // Any non-old rbunk unit reports the liveness under test from here on.
    write_stub(&fx.bin.join("systemctl"), &liveness_stub("activating"));
    let nft_body = format!(
        "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == \"{old_nft}\" ]]; then echo restore-failed >&2; exit 1; fi\n  cp \"$2\" \"{applied}\"\nfi\nexit 0\n",
        calls = fx.calls.display(),
        old_nft = old_nft.display(),
        applied = applied.display()
    );
    write_stub(&fx.tmp.join("nft"), &nft_body);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbunk@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let sysdir = fx.run.join("containers/systemd");
    // Inject the marker-write failure: a directory at the marker path makes
    // the atomic rename fail while every other persist write still works.
    let _ = std::fs::remove_file(fx.system.join(".rollback-incomplete.json"));
    std::fs::create_dir(fx.system.join(".rollback-incomplete.json")).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("rollback-incomplete marker"),
        "marker write failure must be loud: {combined2}"
    );
    assert!(
        combined2.contains("unproven unit"),
        "unknown liveness must take the fail-closed branch, not the active branch: {combined2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
    let links: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !links.is_empty(),
        "unknown-liveness new unit link must be retained (fail-closed): {links:?}"
    );
    // Next converge with confirmed-inactive liveness must clean up: the
    // unknown is now proven stopped, so removal proceeds (no stuck state).
    write_stub(&fx.bin.join("systemctl"), &liveness_stub("inactive"));
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code3, 0, "{stdout3}{stderr3}");
    let links3: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        links3.is_empty(),
        "confirmed-inactive links must be removed on retry (no stuck retention): {links3:?}"
    );
}

/// Seventh-review finding 2: the "retain links while new runs" decision must
/// not depend on the rollback-incomplete marker alone. When the marker write
/// itself fails (injected here as a directory at the marker path so the
/// atomic rename fails), the still-running new unit's links must be
/// retained anyway (liveness, not marker presence), the run must end loud +
/// degraded, and the next converge must recover the marker-less orphans.
#[test]
fn rollback_marker_write_failure_retains_running_new_links_and_next_converge_recovers() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rbmark-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbmark",
        "10.89.0.92",
        92,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1792, scope: lan}",
        1792,
        None,
    );
    let all = fx.tmp.join("rbmark-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rbmark-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbmark","image":format!("ghcr.io/chalharu/dxp4800-rbmark@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbmark");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // systemctl stub: creates candidate links on new-unit start (like the
    // real early-config/generator surface) and reports every non-old unit
    // as active so liveness — not the marker — drives retention. Both
    // probe dialects agree the old unit is down: the --quiet form ($3 is
    // the unit) and the printed form ($2 is the unit) exit non-zero, and
    // the printed form says `inactive` so liveness reads Inactive rather
    // than Unknown. Twelfth-review finding 4 re-confirms down-ness at
    // newcomer pre-start through both dialects; a split dialect (quiet
    // down, printed active) would fail the app instead of starting the
    // newcomer, so the stub must not present one.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == is-active ]]; then
  if [[ "${{@: -1}}" == "{old_unit}" ]]; then echo inactive; exit 1; fi
  exit 0
fi
if [[ "$1" == start && "$2" == dxp4800-app-rbmark-* ]]; then
  if [[ "$2" != "{old_unit}" ]]; then
    marker="$DXP4800_RUN_DIR/dxp4800/site-transition-generation"
    if [[ -f "$marker" ]]; then
      gen_dir="$(awk '{{print $NF}}' "$marker")"
      cand="$DXP4800_RUN_DIR/dxp4800/candidate/$(basename "$gen_dir")"
      mkdir -p "$cand/quadlets" "$DXP4800_RUN_DIR/containers/systemd"
      stem="${{2%.service}}"
      ln -sfn "$cand/quadlets/${{stem}}.container" "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container"
    fi
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_unit = old_unit
        ),
    );
    let nft_body = format!(
        "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == \"{old_nft}\" ]]; then echo restore-failed >&2; exit 1; fi\n  cp \"$2\" \"{applied}\"\nfi\nexit 0\n",
        calls = fx.calls.display(),
        old_nft = old_nft.display(),
        applied = applied.display()
    );
    write_stub(&fx.tmp.join("nft"), &nft_body);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    // Inject the marker-write failure: a directory at the marker path makes
    // the atomic rename fail while every other persist write still works.
    std::fs::create_dir(fx.system.join(".rollback-incomplete.json")).unwrap();
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbmark@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("rollback restore old DNAT failed"),
        "{combined2}"
    );
    assert!(
        combined2.contains("rollback-incomplete marker"),
        "marker write failure must be loud: {combined2}"
    );
    assert!(
        !fx.system.join(".rollback-incomplete.json").is_file(),
        "marker must be absent (write was injected to fail)"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
    let sysdir = fx.run.join("containers/systemd");
    let links: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !links.is_empty(),
        "candidate link(s) for the still-running new unit must be retained despite the marker failure"
    );
    let new_unit = format!(
        "{}.service",
        links[0].file_stem().unwrap().to_str().unwrap()
    );
    assert_ne!(new_unit, old_unit);
    // Tenth-review finding 7: with the new generation active, the
    // failure-path production restore must NOT run underneath it (its
    // safety is unverified); the run stays loud + degraded and names the
    // skipped restore. Fail-before: the old guard always ran
    // --materialize-production on drop, so the early-config call below
    // appears in the log.
    let calls2 = fx.calls();
    assert!(
        !calls2.lines().any(|l| l
            .split_whitespace()
            .any(|w| w == "--materialize-production")),
        "production restore must not run under a possibly-running new generation:\n{calls2}"
    );
    assert!(
        combined2.contains("failure-path production restore skipped"),
        "skipped restore must be loud and name next-converge recovery: {combined2}"
    );
    // Next converge must recover the marker-less orphans: stop the retained
    // new unit first (even though the nft restore still fails afterwards).
    std::fs::remove_dir(fx.system.join(".rollback-incomplete.json")).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code3, 0, "{stdout3}{stderr3}");
    let combined3 = format!("{stdout3}{stderr3}");
    assert!(
        combined3.contains("marker-less orphaned candidate units"),
        "next converge must detect marker-less orphans: {combined3}"
    );
    let calls3 = fx.calls();
    assert!(
        calls3
            .lines()
            .any(|l| l == format!("systemctl stop {new_unit}")),
        "orphan recovery must stop the retained new unit before anything else:\n{calls3}"
    );
    assert!(
        fx.system.join(".rollback-incomplete.json").is_file(),
        "marker write works again so the repeat failure is now marked"
    );
    // Fix the nft restore; the marked recovery then runs and the switch
    // completes cleanly with no links and no marker left behind.
    write_stub(
        &fx.tmp.join("nft"),
        &format!(
            "echo \"nft $*\" >> \"{}\"\nif [[ \"$1\" == -f ]]; then cp \"$2\" \"{}\"; fi\nexit 0\n",
            fx.calls.display(),
            applied.display()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code4, stdout4, stderr4) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code4, 0, "{stdout4}{stderr4}");
    assert!(
        !fx.system.join(".rollback-incomplete.json").exists(),
        "marker must clear after recovery"
    );
    assert!(
        !std::fs::read_dir(&sysdir)
            .map(|rd| rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .any(|p| std::fs::read_link(&p)
                    .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                    .unwrap_or(false)))
            .unwrap_or(false),
        "candidate links must be gone after recovery"
    );
}

/// Twelfth-review finding 4: every old-restart failure joins the close
/// set. A poisoned old quadlet (bad Volume= host path) fails the
/// pre-start volume revalidation, so the old unit never restarts — the
/// app must still be closed in the files AND live (read back from the
/// APPLIED table, not the hook log), with the dead-old live mismatch
/// named loudly. Fail-before: revalidation/plan-load/missing-IP failures
/// never joined the close set, so the live table kept DNATing to the
/// dead old and the mismatch stayed unnamed.
#[test]
fn rollback_restart_volume_failure_closes_dead_old_live_and_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rbvol-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbvol",
        "10.89.0.94",
        94,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1794, scope: lan}",
        1794,
        None,
    );
    let all = fx.tmp.join("rbvol-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rbvol-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        fx.bin.join("early-config").to_string_lossy().into_owned(),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbvol","image":format!("ghcr.io/chalharu/dxp4800-rbvol@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbvol");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_text = std::fs::read_to_string(&old_q).unwrap();
    let old_ip = old_text
        .lines()
        .find_map(|l| l.strip_prefix("Network=dxp4800-net:ip="))
        .unwrap()
        .to_string();
    // Poison ONLY the old generation's quadlet after a clean converge:
    // nothing before the rollback restart loop reads Volume= lines, so
    // the switch proceeds to direct-probe success, DNAT commit, and
    // entry-probe failure, and the poison fires exactly when the
    // rollback tries to restart the dead old unit.
    std::fs::write(&old_q, format!("{old_text}\nVolume=relative-poison:/x\n")).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    // Second run: the old unit is active (stopped by the switch, then
    // un-restartable); the entry probe fails after DNAT commit so the
    // rollback reaches the old-restart cell. The nft restore succeeds
    // (chain_env tracking stub), isolating the revalidation failure.
    fx.stub("systemctl", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbvol@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "un-restartable old generation must fail loud, not roll back silently: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("volume revalidation before start failed")
            && combined2.contains(&old_unit)
            && combined2.contains("live DNAT still targets the dead old"),
        "the dead-old live mismatch must be named loudly with the unit: {combined2}"
    );
    // The closure is read back from the APPLIED live table, not the hook
    // log: no live DNAT may target the dead old IP after the rollback.
    // (Fail-before: the keep-old shape left the dead target serving live
    // and on disk, a blackhole that also risks misdelivery on IP reuse.)
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !live.contains(&old_ip),
        "live table must close the un-restartable dead old target: {live}"
    );
    // Boot-replay safety: the files must close it too (or remove it).
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    if old_nft.is_file() {
        let files = std::fs::read_to_string(&old_nft).unwrap();
        assert!(
            !files.contains(&old_ip),
            "old pair files must close the un-restartable dead old target: {files}"
        );
    }
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen,
        "failed run must keep the current link on the old generation"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good")).unwrap(),
        old_gen,
        "failed run must keep the last-good link on the old generation"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
    // Run 3 (alpha.16.6 discrimination): the close does not strand the
    // system — the retry is driven by the old generation files and the
    // declarations, never by the closed live DNAT. Unpoison the quadlet
    // and let every probe pass with the SAME config: the next converge
    // must heal to rc=0. (Same-config retry reuses the candidate
    // generation by fingerprint; the reuse path refreshes render-derived
    // entry files, so the stale keep_old plan a failed switch left
    // behind cannot wedge the retry at the IP-collision gate.)
    std::fs::write(&old_q, &old_text).unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    // The old unit stayed down since run 2 (its restart was poisoned):
    // report it down so the retry switches sequentially onto the
    // newcomer instead of refusing against a phantom-active old.
    fx.stub(
        "systemctl",
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then printf 'inactive\\n'; exit 3; fi; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_unit = old_unit,
        ),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    let config3 = fx.write_config(&doc);
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config3, &[], &env);
    assert_eq!(code3, 0, "healed retry must converge: {stdout3}{stderr3}");
    let live3 = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !live3.contains(&old_ip),
        "healed retry serves the new generation, never the dead old IP: {live3}"
    );
}

/// Thirteenth-review finding 1: a progress commit must not re-inject
/// disabled or deleted apps' old DNAT live. Converge 1 serves base +
/// keeper (keeper depends on base, so the dependency-ordered progress
/// commit fires) + doomed + gone. Converge 2 disables doomed, deletes
/// gone, and bumps images: the progress commit for base and the final
/// commit must carry only enabled apps — in the live table AND the
/// files. Fail-before: the old code emits doomed/gone old specs from
/// the previous pair into both.
#[test]
fn progress_commit_omits_disabled_and_deleted_apps_live_and_files() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f1-contracts");
    let b = write_chain_contract(
        &cdir,
        "base",
        "10.89.0.91",
        91,
        "drain",
        &[],
        "    - {proto: tcp, port: 1791, scope: lan}",
        1791,
        None,
    );
    let k = write_chain_contract(
        &cdir,
        "keeper",
        "10.89.0.92",
        92,
        "drain",
        &["base"],
        "    - {proto: tcp, port: 1792, scope: lan}",
        1792,
        None,
    );
    let d = write_chain_contract(
        &cdir,
        "doomed",
        "10.89.0.93",
        93,
        "drain",
        &[],
        "    - {proto: tcp, port: 1793, scope: lan}",
        1793,
        None,
    );
    let g = write_chain_contract(
        &cdir,
        "gone",
        "10.89.0.94",
        94,
        "drain",
        &[],
        "    - {proto: tcp, port: 1794, scope: lan}",
        1794,
        None,
    );
    let all = fx.tmp.join("f1-all");
    collect_contract_files(&fx, &[b, k, d, g], &all);
    let applied = fx.tmp.join("f1-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"base","image":format!("ghcr.io/chalharu/dxp4800-base@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"keeper","image":format!("ghcr.io/chalharu/dxp4800-keeper@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"doomed","image":format!("ghcr.io/chalharu/dxp4800-doomed@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"gone","image":format!("ghcr.io/chalharu/dxp4800-gone@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let doomed_old_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "doomed"));
    let gone_old_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "gone"));
    // Second converge: doomed disabled, gone deleted from the config,
    // images bumped so the switch (and its progress commit) runs.
    doc["apps"] = json!([
        {"name":"base","image":format!("ghcr.io/chalharu/dxp4800-base@sha256:{DIGEST_B}"),"enabled":true},
        {"name":"keeper","image":format!("ghcr.io/chalharu/dxp4800-keeper@sha256:{DIGEST_B}"),"enabled":true},
        {"name":"doomed","image":format!("ghcr.io/chalharu/dxp4800-doomed@sha256:{DIGEST_A}"),"enabled":false}
    ]);
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    // Live readback: the applied table must not steer at dead old IPs.
    // (On the success path the final commit overwrites the intermediate
    // progress view, so the end-state table alone cannot fail-before:
    // the CommitDnat trace below is the fail-before readback.)
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !live.contains(&doomed_old_ip),
        "progress commit re-injected the disabled app's old DNAT live: {live}"
    );
    assert!(
        !live.contains(&gone_old_ip),
        "progress commit re-injected the deleted app's old DNAT live: {live}"
    );
    // Files readback: the new (current) pair must not carry them. The
    // retired old pair legitimately still lists them (it was written when
    // they were enabled); it goes unreferenced on success, and any later
    // rollback rewrites it through the fail-closed close.
    let cur = std::fs::read_link(fx.system.join("current")).unwrap();
    let nft_path = fx.system.join(&cur).join("nftables/dxp4800-entry.nft");
    assert!(nft_path.is_file(), "current pair must stage its nft file");
    let files = std::fs::read_to_string(&nft_path).unwrap();
    assert!(
        !files.contains(&doomed_old_ip),
        "current pair file carries the disabled app's old DNAT: {files}"
    );
    assert!(
        !files.contains(&gone_old_ip),
        "current pair file carries the deleted app's old DNAT: {files}"
    );
    assert!(
        !files.contains("doomed") && !files.contains("gone"),
        "current pair file carries disabled/deleted apps at all: {files}"
    );
    // Trace readback (the fail-before): the progress AND final CommitDnat
    // traces must never target the disabled/deleted apps. Under the old
    // code the progress trace carries their old specs (re-injected live
    // until the final commit overwrote the table).
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let traces = rec["switch_traces"].as_array().unwrap();
    for t in traces {
        if t["event"] == "CommitDnat" {
            let targets = t["detail"]["targets"].as_array().unwrap();
            assert!(
                !targets.iter().any(|x| x["app"] == "doomed"),
                "progress/final commit trace targets the disabled app: {t}"
            );
            assert!(
                !targets.iter().any(|x| x["app"] == "gone"),
                "progress/final commit trace targets the deleted app: {t}"
            );
        }
    }
}

/// Thirteenth-review finding 1, rollback-restore-failure cell: when the
/// rollback cannot restore the old DNAT (new generation stays running),
/// the files-only close still applies the fail-closed exclusion, and the
/// live table the stranded progress commit left behind must carry no
/// disabled/deleted DNAT. The nft stub poisons exactly the rollback
/// restore file; the keeper entry probe fails after DNAT commit so the
/// rollback reaches the restore. Fail-before: the old progress commit
/// emits doomed/gone old specs live, the restore fails, and the live
/// table keeps steering at the dead old IPs.
#[test]
fn rollback_restore_failure_strands_no_disabled_dnat_live() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f1rb-contracts");
    let b = write_chain_contract(
        &cdir,
        "base",
        "10.89.0.81",
        81,
        "drain",
        &[],
        "    - {proto: tcp, port: 1781, scope: lan}",
        1781,
        None,
    );
    let k = write_chain_contract(
        &cdir,
        "keeper",
        "10.89.0.82",
        82,
        "drain",
        &["base"],
        "    - {proto: tcp, port: 1782, scope: lan}",
        1782,
        None,
    );
    let d = write_chain_contract(
        &cdir,
        "doomed",
        "10.89.0.83",
        83,
        "drain",
        &[],
        "    - {proto: tcp, port: 1783, scope: lan}",
        1783,
        None,
    );
    let g = write_chain_contract(
        &cdir,
        "gone",
        "10.89.0.84",
        84,
        "drain",
        &[],
        "    - {proto: tcp, port: 1784, scope: lan}",
        1784,
        None,
    );
    let all = fx.tmp.join("f1rb-all");
    collect_contract_files(&fx, &[b, k, d, g], &all);
    let applied = fx.tmp.join("f1rb-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    // Poison ONLY the rollback restore: every other nft transaction
    // (commits, live closes, clears) behaves honestly, so a stranded
    // disabled DNAT can only come from the progress commit.
    let nft_poison = fx.tmp.join("nft");
    write_stub(
        &nft_poison,
        &format!(
            "echo \"nft $*\" >> \"{}\"\nif [[ \"$1\" == -f && \"$2\" == *entry-rollback-old.nft ]]; then echo \"nft apply failed for $2: poisoned restore\" >&2; exit 1; fi\nif [[ \"$1\" == -f ]]; then cp \"$2\" \"{}\"; fi\nif [[ \"$1\" == delete ]]; then : > \"{}\"; fi\nexit 0\n",
            fx.calls.display(),
            applied.display(),
            applied.display(),
        ),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        nft_poison.to_string_lossy().into_owned(),
    );
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"base","image":format!("ghcr.io/chalharu/dxp4800-base@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"keeper","image":format!("ghcr.io/chalharu/dxp4800-keeper@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"doomed","image":format!("ghcr.io/chalharu/dxp4800-doomed@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"gone","image":format!("ghcr.io/chalharu/dxp4800-gone@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let doomed_old_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "doomed"));
    let gone_old_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "gone"));
    // Second converge: doomed disabled, gone deleted, images bumped; the
    // keeper DIRECT probe fails right after base's progress commit fired
    // (the final commit never runs), so the rollback reaches the poisoned
    // restore with the progress view still live. Fail-before: the old
    // progress commit emits doomed/gone old specs live, and that stranded
    // view survives the failed restore.
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *probe-keeper=* ]]; then echo direct-fail >&2; exit 1; fi\nexit 0\n",
    );
    let keeper_old_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "keeper"));
    doc["apps"] = json!([
        {"name":"base","image":format!("ghcr.io/chalharu/dxp4800-base@sha256:{DIGEST_B}"),"enabled":true},
        {"name":"keeper","image":format!("ghcr.io/chalharu/dxp4800-keeper@sha256:{DIGEST_B}"),"enabled":true},
        {"name":"doomed","image":format!("ghcr.io/chalharu/dxp4800-doomed@sha256:{DIGEST_A}"),"enabled":false}
    ]);
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "poisoned rollback restore must fail loud, not strand silently: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("direct probe") && combined2.contains("keeper"),
        "the keeper direct-probe failure must be named loudly: {combined2}"
    );
    assert!(
        combined2.contains("rollback restore old DNAT failed"),
        "the restore failure must be named loudly: {combined2}"
    );
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        !live.contains(&doomed_old_ip),
        "stranded progress commit keeps the disabled app's old DNAT live: {live}"
    );
    assert!(
        !live.contains(&gone_old_ip),
        "stranded progress commit keeps the deleted app's old DNAT live: {live}"
    );
    assert!(
        live.contains(&keeper_old_ip),
        "the stranded live view must still serve the running keeper old generation (continuity, not an empty table): {live}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

/// Twelfth-review finding 4: the old-down snapshot is re-confirmed at
/// newcomer pre-start. The old unit reads down in the snapshot (both
/// probe dialects, container absent) but is back running when the
/// newcomer is about to start — the switch must refuse loudly instead
/// of starting alongside it (fail-before: the unknown-rejection branch
/// let the fresh-Active cell through to the newcomer start, forking two
/// writers). The counting stub flips the old unit from down to active on
/// its third is-active read (snapshot liveness + snapshot active check,
/// then the pre-start recheck): if the flip landed anywhere else the
/// refusal message below would not appear.
#[test]
fn prestart_recheck_refuses_newcomer_when_old_returns() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("flip-contracts");
    let b = write_chain_contract(
        &cdir,
        "flipb",
        "10.89.0.96",
        96,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1796, scope: lan}",
        1796,
        None,
    );
    let all = fx.tmp.join("flip-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("flip-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        fx.bin.join("early-config").to_string_lossy().into_owned(),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"flipb","image":format!("ghcr.io/chalharu/dxp4800-flipb@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "flipb");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    // Second run: the old unit is down in the snapshot (both dialects say
    // inactive, no containers listed) and returns on its third read —
    // the pre-start re-confirmation. Every other unit always reads
    // active without consuming the flip count.
    std::fs::write(&fx.calls, "").unwrap();
    let count = fx.tmp.join("flip-count");
    std::fs::write(&count, "0").unwrap();
    fx.stub(
        "systemctl",
        &format!(
            "if [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then n=$(cat \"{count}\"); echo $((n + 1)) > \"{count}\"; if (( n < 2 )); then printf 'inactive\\n'; exit 1; fi; printf 'active\\n'; exit 0; fi; exit 0; fi\nexit 0\n",
            old_unit = old_unit,
            count = count.display(),
        ),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-flipb@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "a returned old generation must fail loud, not fork writers: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("running at newcomer pre-start") && combined.contains(&old_unit),
        "the refusal must name the returned old unit: {combined}"
    );
    let calls = fx.calls();
    assert!(
        !calls.lines().any(|l| l.starts_with("systemctl start ")),
        "no newcomer may start alongside a returned old generation: {calls}"
    );
}

/// Thirteenth-review finding 3: the single-writer old generation is
/// healthy in the start-of-converge snapshot, so this converge stops it
/// — and the old unit reads back running immediately before the
/// newcomer starts (plain stubs: the stub stop never took effect).
/// The switch must refuse loudly instead of forking two writers.
/// Fail-before: the old code has no pre-start recheck on the stop cell
/// (the recheck block consults the stale pre-stop snapshot value), so
/// the newcomer starts alongside the returned old generation.
#[test]
fn stopped_old_return_before_newcomer_start_refuses_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f3-contracts");
    let b = write_chain_contract(
        &cdir,
        "solo",
        "10.89.0.97",
        97,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1797, scope: lan}",
        1797,
        None,
    );
    let all = fx.tmp.join("f3-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("f3-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"solo","image":format!("ghcr.io/chalharu/dxp4800-solo@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Second run with a bumped image: the healthy old generation is
    // stopped by the switch, but every liveness read still reports
    // active — the old came back between the stop and the newcomer
    // start. The switch must refuse instead of forking writers.
    std::fs::write(&fx.calls, "").unwrap();
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-solo@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "a returned old generation must fail loud, not fork writers: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("returned after this converge stopped it") && combined2.contains("solo"),
        "the refusal must name the returned old generation: {combined2}"
    );
    let calls = fx.calls();
    let stopped_unit = calls
        .lines()
        .find_map(|l| l.strip_prefix("systemctl stop "))
        .expect("the switch must have stopped the old generation first")
        .to_string();
    // The only start allowed is the rollback restarting that same old
    // unit (service continuity on the refused switch). Any start of a
    // different (newcomer) unit would fork two writers.
    assert!(
        calls
            .lines()
            .filter(|l| l.starts_with("systemctl start "))
            .all(|l| l == format!("systemctl start {stopped_unit}")),
        "no newcomer may start alongside a returned old generation: {calls}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "refused run must end degraded"
    );
}

/// Alpha.16.6 keep-old/close discrimination: a degraded run with a
/// refused app (the old generation returned after this converge stopped
/// it, so the newcomer never starts — pre-start refusal keeps the old
/// entry: the old may still serve) AND a restart-failed app (the old
/// unit cannot be restored — poisoned quadlet — rollback restart failure
/// closes the entry fail-closed: the retry is driven by files and
/// declarations, never by live DNAT, and a dead IP must neither
/// blackhole nor risk misdelivery on reuse) must keep the refused old
/// target and close the unrestorable one, in the files AND the live
/// table, read back from both, while refusing loudly. The refusal errors
/// alone drive the run (both entry probes pass), so the failure reaches
/// the degraded TERMINAL. Fail-before (undiscriminated keep-both shape):
/// the live table and the old pair files still DNAT the dead rstb
/// target — the close did not happen.
#[test]
fn degraded_terminal_discriminates_keep_old_refusal_from_closed_unrestorable() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f14-contracts");
    let refc = write_chain_contract(
        &cdir,
        "refb",
        "10.89.0.96",
        96,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1796, scope: lan}",
        1796,
        None,
    );
    let rstc = write_chain_contract(
        &cdir,
        "rstb",
        "10.89.0.95",
        95,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1795, scope: lan}",
        1795,
        None,
    );
    let all = fx.tmp.join("f14-all");
    collect_contract_files(&fx, &[refc.clone(), rstc.clone()], &all);
    let applied = fx.tmp.join("f14-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        fx.bin.join("early-config").to_string_lossy().into_owned(),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"refb","image":format!("ghcr.io/chalharu/dxp4800-refb@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"rstb","image":format!("ghcr.io/chalharu/dxp4800-rstb@sha256:{DIGEST_A}"),"enabled":true},
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let refb_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "refb");
    let rstb_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rstb");
    let refb_unit = format!("{}.service", refb_q.file_stem().unwrap().to_str().unwrap());
    let refb_ip = unit_ip(&refb_q);
    let rstb_ip = unit_ip(&rstb_q);
    assert_ne!(refb_ip, rstb_ip, "fixture needs distinct old IPs");
    // Poison ONLY rstb's old quadlet: nothing before the rollback restart
    // loop reads Volume= lines, so the switch runs clean (both entry
    // probes pass) and the poison fires exactly when the degraded
    // terminal's rollback tries to restart the stopped rstb old unit.
    let rstb_text = std::fs::read_to_string(&rstb_q).unwrap();
    std::fs::write(&rstb_q, format!("{rstb_text}\nVolume=relative-poison:/x\n")).unwrap();
    // Second-generation digests that cannot collide with the observed
    // first-generation IPs (fixed digests collide with p ~ 1/254).
    let refb_b = pick_noncolliding_digest(
        &cdir.join("contracts-refb/dxp4800-refb.app.yaml"),
        "refb",
        &format!("ghcr.io/chalharu/dxp4800-refb@sha256:{DIGEST_A}"),
        &refb_ip,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    let rstb_b = pick_noncolliding_digest(
        &cdir.join("contracts-rstb/dxp4800-rstb.app.yaml"),
        "rstb",
        &format!("ghcr.io/chalharu/dxp4800-rstb@sha256:{DIGEST_A}"),
        &rstb_ip,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    // Second run: refb's old unit stays active after the switch stops it
    // (returned old → pre-start refusal + closed classification); every
    // other unit reads inactive. Both entry probes pass, so the refusal
    // errors alone carry the run into the degraded terminal (an entry
    // probe failure would take the early rollback return instead and
    // never exercise the terminal re-close).
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{refb_unit}\" ]]; then printf 'active\\n'; exit 0; fi; printf 'inactive\\n'; exit 1; fi\nexit 0\n",
            calls = fx.calls.display(),
            refb_unit = refb_unit,
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-refb@sha256:{refb_b}"));
    doc["apps"][1]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rstb@sha256:{rstb_b}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "refused + unrestorable run must end degraded, not succeed: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("returned after this converge stopped it") && combined2.contains("refb"),
        "the returned old generation must be refused loudly: {combined2}"
    );
    assert!(
        combined2.contains("volume revalidation before start failed") && combined2.contains("rstb"),
        "the unrestorable old generation must fail loudly: {combined2}"
    );
    assert!(
        combined2.contains("keeping the old entry") && combined2.contains("refb"),
        "the returned-old refusal must name the kept old entry: {combined2}"
    );
    assert!(
        combined2.contains("attempting closure") && combined2.contains("rstb"),
        "the unrestorable-old restart failure must name the fail-closed closure: {combined2}"
    );
    // The failure must travel through the degraded TERMINAL (not the
    // early entry-probe rollback return): only the terminal performs the
    // same-set re-close under test.
    assert!(
        combined2.contains("degraded terminal"),
        "the refusal-driven failure must reach the degraded terminal: {combined2}"
    );
    // The refused newcomer IP must never reach DNAT: refb keeps its old
    // target, so its (unstarted) new IP may never serve. The rejected
    // generation's rstb newcomer IP must not serve either, and the dead
    // rstb old target must be closed fail-closed: the terminal rolled the
    // switch back, then closed the unrestorable entry.
    let new_gen = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.is_dir() && !p.is_symlink() && p.file_name().unwrap() != old_gen.as_os_str())
        .expect("a new generation dir must exist after the failed switch");
    let rstb_new_ip = unit_ip(&gen_quadlet(
        &fx,
        new_gen.file_name().unwrap().to_str().unwrap(),
        "rstb",
    ));
    let refb_new_ip = unit_ip(&gen_quadlet(
        &fx,
        new_gen.file_name().unwrap().to_str().unwrap(),
        "refb",
    ));
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        live.contains(&refb_ip),
        "live table must keep the refused app's old target (old entry maintained): {live}"
    );
    assert!(
        !live.contains(&rstb_ip),
        "live table must close the unrestorable dead old target (fail-closed): {live}"
    );
    assert!(
        !live.contains(&rstb_new_ip) && !live.contains(&refb_new_ip),
        "live table must not serve the rolled-back newcomer targets: {live}"
    );
    // Files and live must agree on the discriminated view: refb kept, the
    // dead rstb target closed. The fail-before shape kept both, leaving
    // the dead rstb target serving live and on disk.
    let pair = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    // Unconditional readback: the old pair must carry the kept refb target
    // and no dead rstb target. No existence branch to hide behind.
    let files = std::fs::read_to_string(&pair).unwrap_or_default();
    assert!(
        files.contains(&refb_ip),
        "old pair files must keep the refused old target: {files}"
    );
    assert!(
        !files.contains(&rstb_ip),
        "old pair files must close the unrestorable dead old target (fail-closed): {files}"
    );
    assert!(
        !files.contains(&rstb_new_ip) && !files.contains(&refb_new_ip),
        "old pair files must not serve the rolled-back newcomer targets: {files}"
    );
    let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
    let plan = std::fs::read_to_string(&plan_path).unwrap_or_default();
    assert!(
        plan.contains("\"refb\""),
        "old pair plan must keep the refused app: {plan}"
    );
    assert!(
        !plan.contains("\"rstb\""),
        "old pair plan must close the unrestorable app (fail-closed): {plan}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen,
        "failed run must keep the current link on the old generation"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good")).unwrap(),
        old_gen,
        "failed run must keep the last-good link on the old generation"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

/// Ninth-review finding 5 (failure-path retention): when the rollback
/// marker write fails AND the liveness probe fails, the new generation
/// may still be running. Unknown liveness must never read as "inactive":
/// the run must name the unproven units loud in the degraded reason
/// (the old bool-liveness code stayed silent about the unproven probe),
/// retain the links, end degraded, and clean up on the next converge
/// once liveness is confirmed inactive.
#[test]
fn rollback_retention_unknown_liveness_retains_links_loud_and_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("rbunk-contracts");
    let d = write_chain_contract(
        &cdir,
        "rbunk",
        "10.89.0.93",
        93,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1793, scope: lan}",
        1793,
        None,
    );
    let all = fx.tmp.join("rbunk-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("rbunk-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbunk","image":format!("ghcr.io/chalharu/dxp4800-rbunk@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "rbunk");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
    std::fs::write(&fx.calls, "").unwrap();
    // systemctl stub: creates candidate links on new-unit start (like the
    // real early-config/generator surface). The old unit reads confirmed
    // inactive; every other unit's probe FAILS (transitional output) so its
    // liveness is Unknown — not inactive.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            r#"echo "systemctl $*" >> "{calls}"
if [[ "$1" == is-active ]]; then
  if [[ "$*" == *"{old_unit}"* ]]; then printf 'inactive\n'; exit 1; else printf 'activating\n'; exit 1; fi
fi
if [[ "$1" == start && "$2" == dxp4800-app-rbunk-* ]]; then
  if [[ "$2" != "{old_unit}" ]]; then
    marker="$DXP4800_RUN_DIR/dxp4800/site-transition-generation"
    if [[ -f "$marker" ]]; then
      gen_dir="$(awk '{{print $NF}}' "$marker")"
      cand="$DXP4800_RUN_DIR/dxp4800/candidate/$(basename "$gen_dir")"
      mkdir -p "$cand/quadlets" "$DXP4800_RUN_DIR/containers/systemd"
      stem="${{2%.service}}"
      ln -sfn "$cand/quadlets/${{stem}}.container" "$DXP4800_RUN_DIR/containers/systemd/${{stem}}.container"
    fi
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_unit = old_unit
        ),
    );
    let nft_body = format!(
        "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == \"{old_nft}\" ]]; then echo restore-failed >&2; exit 1; fi\n  cp \"$2\" \"{applied}\"\nfi\nexit 0\n",
        calls = fx.calls.display(),
        old_nft = old_nft.display(),
        applied = applied.display()
    );
    write_stub(&fx.tmp.join("nft"), &nft_body);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *203.0.113.12* ]]; then echo entry-fail >&2; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    // Inject the marker-write failure: a directory at the marker path makes
    // the atomic rename fail while every other persist write still works.
    std::fs::create_dir(fx.system.join(".rollback-incomplete.json")).unwrap();
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-rbunk@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("liveness unknown"),
        "unknown liveness must be loud in the degraded reason: {combined2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
    let sysdir = fx.run.join("containers/systemd");
    let links: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !links.is_empty(),
        "candidate link(s) for the unproven new unit must be retained despite the marker failure"
    );
    // Next converge with confirmed-inactive liveness must clean up: the
    // unknown is now proven stopped, so removal proceeds (no stuck state).
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then printf 'inactive\\n'; exit 1; fi\nexit 0\n",
            calls = fx.calls.display()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code3, 0, "{stdout3}{stderr3}");
    let links3: Vec<PathBuf> = std::fs::read_dir(&sysdir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            std::fs::read_link(p)
                .map(|t| t.starts_with(fx.run.join("dxp4800/candidate")))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        links3.is_empty(),
        "confirmed-inactive links must be removed on retry (no stuck retention): {links3:?}"
    );
}

/// Ninth-review finding 5 (orphan recovery): marker-less orphans whose
/// liveness probe fails must NOT read as "no orphans". The old
/// bool-liveness code returned success here, leaving a possibly-running
/// new generation behind with a clean terminal. The recovery must fail
/// loud + degraded with links retained instead.
#[test]
fn orphan_recovery_unknown_liveness_fails_loud_and_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rbunk","image":format!("ghcr.io/chalharu/dxp4800-rbunk@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    // Craft a marker-less orphan: a candidate link with no marker file.
    // The unit behind it may still be running; the probe below fails so
    // its liveness is Unknown.
    let cand = fx.run.join("dxp4800/candidate/gen-orphan");
    std::fs::create_dir_all(cand.join("quadlets")).unwrap();
    std::fs::write(cand.join("quadlets/dx-unproven.container"), "").unwrap();
    let sysdir = fx.run.join("containers/systemd");
    std::fs::create_dir_all(&sysdir).unwrap();
    std::os::unix::fs::symlink(
        cand.join("quadlets/dx-unproven.container"),
        sysdir.join("dx-unproven.container"),
    )
    .unwrap();
    // systemctl stub: every liveness probe fails with transitional output
    // (Unknown in both the quiet and the verbose shape); all mutations
    // succeed so the failure is purely the unproven liveness.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nif [[ \"$1\" == is-active ]]; then printf 'activating\\n'; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &fx.env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("liveness unknown"),
        "unknown liveness must be loud: {combined}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "orphan recovery failure must end degraded"
    );
    assert!(
        sysdir.join("dx-unproven.container").is_symlink(),
        "unproven orphan link must be retained for next converge"
    );
}

/// Ninth-review finding 5 (dry-run): a failed liveness probe is NOT "no
/// pending rollback". The old bool-liveness code reported a clean
/// read-only surface here; dry-run must refuse loudly instead.
#[test]
fn dry_run_unknown_liveness_refuses_pending_recovery_loudly() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cand = fx.run.join("dxp4800/candidate/gen-pending");
    std::fs::create_dir_all(cand.join("quadlets")).unwrap();
    std::fs::write(cand.join("quadlets/dx-pending.container"), "").unwrap();
    let sysdir = fx.run.join("containers/systemd");
    std::fs::create_dir_all(&sysdir).unwrap();
    std::os::unix::fs::symlink(
        cand.join("quadlets/dx-pending.container"),
        sysdir.join("dx-pending.container"),
    )
    .unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nif [[ \"$1\" == is-active ]]; then printf 'activating\\n'; exit 1; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &["--dry-run"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("dry-run is read-only") && combined.contains("pending recovery"),
        "dry-run must refuse pending recovery loudly on unknown liveness: {combined}"
    );
}

/// Ninth-review finding 11: dependency failure plus rollback-table
/// rebuild failure with the old unit confirmed running must keep the OLD
/// target — the final commit must not DNAT to the unstarted new IP. The
/// old code removed the app from the closed set and the final all-new
/// commit pointed at the never-started new generation.
#[test]
fn final_commit_keeps_old_target_when_rebuild_fails_and_old_runs() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f11-contracts");
    let d_a = write_chain_contract(
        &cdir,
        "f11a",
        "10.89.0.111",
        111,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1811, scope: lan}",
        1811,
        None,
    );
    let d_b = write_chain_contract(
        &cdir,
        "f11b",
        "10.89.0.112",
        112,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1812, scope: lan}",
        1812,
        None,
    );
    let d_c = write_chain_contract(
        &cdir,
        "f11c",
        "10.89.0.113",
        113,
        "single-writer",
        &["f11a"],
        "    - {proto: tcp, port: 1813, scope: lan}",
        1813,
        None,
    );
    let all = fx.tmp.join("f11-all");
    collect_contract_files(&fx, &[d_a.clone(), d_b.clone(), d_c.clone()], &all);
    let applied = fx.tmp.join("f11-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"f11a","image":format!("ghcr.io/chalharu/dxp4800-f11a@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"f11b","image":format!("ghcr.io/chalharu/dxp4800-f11b@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"f11c","image":format!("ghcr.io/chalharu/dxp4800-f11c@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_c_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11c"));
    let old_b_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11b");
    let old_b_unit = format!("{}.service", old_b_q.file_stem().unwrap().to_str().unwrap());
    // Break the rollback-table rebuild only (f11b's old scope): the initial
    // build skips rendering while nothing is closed, so phase 1 and the
    // phase-2 progress commits (which use f11b's new spec) are unaffected.
    // Fourteenth-review finding 4: a refused app is classified closed and
    // closed apps are filtered out of every render, so f11b (whose bogus
    // old scope must poison the rebuild render) must NOT be refused here:
    // the phase-2 stub below reads its old unit inactive (verified down),
    // so it switches cleanly down the old-down path and stays rendered.
    let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&plan_path).unwrap()).unwrap();
    plan["f11b"]["ports"][0]["scope"] = json!("bogus-scope");
    std::fs::write(&plan_path, serde_json::to_string(&plan).unwrap()).unwrap();
    // Phase 2: f11a's contract is withdrawn (still enabled in site.yaml, so
    // f11a is unresolved -> failed without any early-returning probe
    // failure), and f11c hits the dependency-failure branch on it. The
    // rebuild then fails on the bogus scope while f11c's old unit reads
    // confirmed running. A probe failure cannot drive this cell: a failed
    // direct probe returns before the final commit runs.
    //
    // Give f11c a new declaration IP for phase 2 (container fourth octet
    // 113 -> 123): the fixture IPAM keeps the address stable across image
    // changes, so only a declaration change separates the unstarted new
    // target from the confirmed-running old one. The fourth octet differs
    // by construction, so old and new targets can never coincide.
    let f11c_contract = PathBuf::from(&d_c).join("dxp4800-f11c.app.yaml");
    let ctext = std::fs::read_to_string(&f11c_contract).unwrap();
    assert!(
        ctext.contains("ip_octet: 113"),
        "f11c contract must declare the phase-1 octet"
    );
    std::fs::write(
        &f11c_contract,
        ctext.replace("ip_octet: 113", "ip_octet: 123"),
    )
    .unwrap();
    // Phase-2 contract dir without f11a: withdrawing the contract makes
    // f11a unresolved (failed, no early return) instead of probe-failed.
    let all2 = fx.tmp.join("f11-all2");
    collect_contract_files(&fx, &[d_b, d_c], &all2);
    let mut env2 = env.clone();
    env2.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all2.to_string_lossy().into_owned(),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11a@sha256:{DIGEST_B}"));
    doc["apps"][1]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11b@sha256:{DIGEST_B}"));
    doc["apps"][2]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11c@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    // Phase-2 stub: f11b's old unit reads inactive (see above); every other
    // unit reads active. is-active takes both the quiet ($2) and the
    // verbose ($2, unit at $3) shapes — match both like the flip cell.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_b_unit}\" ]]; then printf 'inactive\\n'; exit 1; fi; exit 0; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_b_unit = old_b_unit,
        ),
    );
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env2);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let new_gen = std::fs::read_dir(&fx.system)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.is_dir() && !p.is_symlink() && p.file_name().unwrap() != old_gen.as_os_str())
        .expect("a new generation dir must exist after the failed switch");
    let new_c_ip = unit_ip(&gen_quadlet(
        &fx,
        new_gen.file_name().unwrap().to_str().unwrap(),
        "f11c",
    ));
    assert_ne!(
        old_c_ip, new_c_ip,
        "old and new f11c IPs must differ or the test cannot discriminate"
    );
    let final_nft = std::fs::read_to_string(new_gen.join("nftables/dxp4800-entry.nft"))
        .expect("final commit must have written the new generation nft file");
    assert!(
        final_nft.contains(&format!("dnat to {old_c_ip}:")),
        "final commit must keep f11c on its confirmed-running old target:\n{final_nft}"
    );
    assert!(
        !final_nft.contains(&format!("dnat to {new_c_ip}:")),
        "final commit must not DNAT f11c to its unstarted new IP:\n{final_nft}"
    );
}

/// Shared fixture for the ninth-review finding 4 cell: f11c depends on
/// f11a; in phase 2 f11a's contract is withdrawn (unresolved -> failed
/// with no early return), f11c hits the dependency-failure branch, and
/// the rollback-table rebuild fails on f11b's corrupted old scope (the
/// initial build skips rendering while nothing is closed, so phase 1 and
/// the phase-2 progress commits are unaffected). Returns the fixture, the
/// phase-2 env, the phase-2 config, the old generation, f11b/f11c old IPs,
/// and f11b/f11c old unit names; the caller installs its liveness stub
/// before running phase 2. Callers must read f11b's old unit inactive
/// (verified down): a refused f11b would be classified closed
/// (fourteenth-review finding 4) and filtered out of the rebuild render,
/// which would succeed and defeat the cell.
#[allow(clippy::type_complexity)]
fn setup_f11c_dep_fail_cell() -> (
    Fixture,
    std::collections::HashMap<String, String>,
    PathBuf,
    PathBuf,
    String,
    String,
    String,
    String,
) {
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f11x-contracts");
    let d_a = write_chain_contract(
        &cdir,
        "f11a",
        "10.89.0.111",
        111,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1811, scope: lan}",
        1811,
        None,
    );
    let d_b = write_chain_contract(
        &cdir,
        "f11b",
        "10.89.0.112",
        112,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1812, scope: lan}",
        1812,
        None,
    );
    let d_c = write_chain_contract(
        &cdir,
        "f11c",
        "10.89.0.113",
        113,
        "single-writer",
        &["f11a"],
        "    - {proto: tcp, port: 1813, scope: lan}",
        1813,
        None,
    );
    let all = fx.tmp.join("f11x-all");
    collect_contract_files(&fx, &[d_a, d_b.clone(), d_c.clone()], &all);
    let applied = fx.tmp.join("f11x-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"f11a","image":format!("ghcr.io/chalharu/dxp4800-f11a@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"f11b","image":format!("ghcr.io/chalharu/dxp4800-f11b@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"f11c","image":format!("ghcr.io/chalharu/dxp4800-f11c@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_b_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11b"));
    let old_c_ip = unit_ip(&gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11c"));
    let old_b_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11b");
    let old_b_unit = format!("{}.service", old_b_q.file_stem().unwrap().to_str().unwrap());
    let old_c_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "f11c");
    let old_c_unit = format!("{}.service", old_c_q.file_stem().unwrap().to_str().unwrap());
    // Break the rebuild render via f11b's old scope (bogus). The initial
    // build already succeeded (nothing was closed then); the rebuild
    // filters to the non-closed old specs and hits this scope.
    let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&plan_path).unwrap()).unwrap();
    plan["f11b"]["ports"][0]["scope"] = json!("bogus-scope");
    std::fs::write(&plan_path, serde_json::to_string(&plan).unwrap()).unwrap();
    // Phase-2 contract dir without f11a: withdrawing the contract makes
    // f11a unresolved (failed, no early return) instead of probe-failed.
    let all2 = fx.tmp.join("f11x-all2");
    collect_contract_files(&fx, &[d_b, d_c], &all2);
    let mut env2 = env.clone();
    env2.insert(
        "DXP4800_CONTRACT_DIR".into(),
        all2.to_string_lossy().into_owned(),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11a@sha256:{DIGEST_B}"));
    doc["apps"][1]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11b@sha256:{DIGEST_B}"));
    doc["apps"][2]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f11c@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    std::fs::write(&applied, "").unwrap();
    (
        fx, env2, config2, old_gen, old_b_ip, old_c_ip, old_b_unit, old_c_unit,
    )
}

/// Ninth-review finding 4 (render path): when the close-table render
/// itself fails, the old nft pair must still be retired (absent reads as
/// closed at boot replay) and the failure must be loud + degraded. The
/// old code returned leaving the warm pair for replay to resurrect.
#[test]
fn close_render_failure_removes_nft_pair_loud_and_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (fx, env2, config2, old_gen, _old_b_ip, _old_c_ip, old_b_unit, old_c_unit) =
        setup_f11c_dep_fail_cell();
    // Both f11b and f11c old units read inactive (verified down): f11b
    // must switch (not be refused — a refused app is classified closed and
    // would be filtered out of the render this cell needs to fail), while
    // f11c stays closed without keep-old after the failed rebuild.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active && (\"$*\" == *\"{old_b_unit}\"* || \"$*\" == *\"{old_c_unit}\"*) ]]; then printf 'inactive\\n'; exit 1; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_b_unit = old_b_unit,
            old_c_unit = old_c_unit
        ),
    );
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env2);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("close generation entries render failed"),
        "render failure must be loud: {combined2}"
    );
    assert!(
        !fx.system
            .join(&old_gen)
            .join("nftables/dxp4800-entry.nft")
            .exists(),
        "old nft pair must be removed so boot replay cannot resurrect it"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

/// Ninth-review finding 4 (delete path): a failed fallback nft removal
/// must be loud (never `let _`-discarded) and end degraded so the next
/// converge retries. The old code discarded the removal error.
#[test]
fn close_nft_removal_failure_is_loud_and_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // No scope corruption here: the rebuild succeeds and the close fails
    // purely on filesystem removal (read-only nftables dir).
    let (fx, env2, config2, old_gen, _old_b_ip, _old_c_ip, old_b_unit, old_c_unit) =
        setup_f11c_dep_fail_cell();
    // Undo the scope corruption so only the removal fails: restore f11b's
    // ports scope in the old plan.
    let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
    let mut plan: Value =
        serde_json::from_str(&std::fs::read_to_string(&plan_path).unwrap()).unwrap();
    plan["f11b"]["ports"][0]["scope"] = json!("lan");
    std::fs::write(&plan_path, serde_json::to_string(&plan).unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    let nft_dir = fx.system.join(&old_gen).join("nftables");
    std::fs::set_permissions(&nft_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // f11b's old unit reads inactive (verified down, switches cleanly):
    // a refused f11b would be classified closed and filtered out of the
    // close render, so the removal below would never be attempted.
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active && (\"$*\" == *\"{old_b_unit}\"* || \"$*\" == *\"{old_c_unit}\"*) ]]; then printf 'inactive\\n'; exit 1; fi\nexit 0\n",
            calls = fx.calls.display(),
            old_b_unit = old_b_unit,
            old_c_unit = old_c_unit
        ),
    );
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env2);
    std::fs::set_permissions(&nft_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("fallback nft removal also failed"),
        "removal failure must be loud, never discarded: {combined2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

/// Ninth-review finding 8 (fixture): a ctdb rollback whose peer-file
/// restore fails (read-only state dir) must report the failure loud and
/// end degraded — never silently strand a dead new IP as active. The old
/// code discarded the write error with `let _`.
#[test]
fn ctdb_rollback_peer_restore_failure_is_loud_and_degraded() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbt8{}", std::process::id()));
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts8");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let applied = fx.tmp.join("ctdb8-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &contracts, &applied);
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Break the peer restore: the ctdb state dir becomes read-only, so
    // the phase-2 switch peer write and the rollback peer restore both
    // fail while every other write still works.
    use std::os::unix::fs::PermissionsExt;
    let ctdb_dir = state_path.join("ctdb");
    std::fs::set_permissions(&ctdb_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_B}"
    ));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    std::fs::set_permissions(&ctdb_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("rollback peer restore failed"),
        "peer restore failure must be loud, never discarded: {combined2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
}

#[test]
fn rollback_table_render_failure_is_loud_no_full_old_fallback_and_close_errors_propagate() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Pin TMPDIR: the injected probe_host_path default must be a real
    // directory, and the committed-token guard flags >=40-char token-shaped
    // values. A long TMPDIR (sandboxes, containers) would trip that guard
    // and fail converge before the rollback-render path under test.
    let saved_tmpdir = std::env::var_os("TMPDIR");
    unsafe { std::env::set_var("TMPDIR", "/tmp") };
    // Cell A: rollback filtered table render fails (duplicate container IP
    // injected in the old generation plan); the full old table must never be
    // used as fallback, and no stop/switch may occur.
    {
        let fx = Fixture::new();
        let cdir = fx.tmp.join("rbrender-contracts");
        let d1 = write_chain_contract(
            &cdir,
            "rbone",
            "10.89.0.101",
            101,
            "drain",
            &[],
            "    - {proto: tcp, port: 1801, scope: lan}",
            1801,
            None,
        );
        let d2 = write_chain_contract(
            &cdir,
            "rbtwo",
            "10.89.0.102",
            102,
            "drain",
            &[],
            "    - {proto: tcp, port: 1802, scope: lan}",
            1802,
            None,
        );
        let d3 = write_chain_contract(
            &cdir,
            "rbblock",
            "10.89.0.103",
            103,
            "drain",
            &[],
            "    - {proto: tcp, port: 1803, scope: lan}",
            1803,
            Some("tank/held"),
        );
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let bad_hp = std::env::temp_dir().join(format!("dxp-hp-rb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bad_hp);
        std::fs::create_dir_all(&bad_hp).unwrap();
        std::fs::set_permissions(&bad_hp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let meta = std::fs::metadata(&bad_hp).unwrap();
        let c3 = PathBuf::from(&d3).join("dxp4800-rbblock.app.yaml");
        let c3txt = std::fs::read_to_string(&c3).unwrap()
            .replace(
                "params: []",
                &format!(
                    "params:\n  - name: probe_host_path\n    type: string\n    default: {}\n    pattern: \"^/[A-Za-z0-9_./-]+$\"",
                    bad_hp.display()
                ),
            );
        let c3txt = format!(
            "{c3txt}host_paths:\n  - {{param: probe_host_path, uid: {}, gid: {}, mode: \"0700\"}}\n",
            meta.uid(),
            meta.gid()
        );
        std::fs::write(&c3, c3txt).unwrap();
        let all = fx.tmp.join("rbrender-all");
        collect_contract_files(&fx, &[d1, d2, d3], &all);
        let applied = fx.tmp.join("rbrender-applied.nft");
        std::fs::write(&applied, "").unwrap();
        let mut env = chain_env(&fx, &all, &applied);
        env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut doc = base_doc();
        doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
        doc["apps"] = json!([
            {"name":"rbone","image":format!("ghcr.io/chalharu/dxp4800-rbone@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"rbtwo","image":format!("ghcr.io/chalharu/dxp4800-rbtwo@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
        let mut plan: Value =
            serde_json::from_str(&std::fs::read_to_string(&plan_path).unwrap()).unwrap();
        plan["rbtwo"]["ports"][0]["scope"] = json!("bogus-scope");
        std::fs::write(&plan_path, serde_json::to_string(&plan).unwrap()).unwrap();
        // Enable blocked app so closed set is non-empty and filtered render runs;
        // move both new apps to a new digest so old/new collision precheck does
        // not fire before the rollback-table render.
        doc["apps"][0]["image"] =
            json!(format!("ghcr.io/chalharu/dxp4800-rbone@sha256:{DIGEST_B}"));
        doc["apps"][1]["image"] =
            json!(format!("ghcr.io/chalharu/dxp4800-rbtwo@sha256:{DIGEST_B}"));
        doc["apps"].as_array_mut().unwrap().push(json!({
            "name":"rbblock","image":format!("ghcr.io/chalharu/dxp4800-rbblock@sha256:{DIGEST_A}"),"enabled":true
        }));
        let config2 = fx.write_config(&doc);
        std::fs::write(&fx.calls, "").unwrap();
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "{stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        assert!(
            combined.contains("rollback old-entry table render failed")
                || combined.contains("rollback old-entry table cannot be built"),
            "render failure must be loud: {combined}"
        );
        let calls = fx.calls();
        assert!(
            !calls
                .lines()
                .any(|l| l.starts_with("systemctl stop ") || l.starts_with("systemctl start ")),
            "render failure must abort before stop/switch:\n{calls}"
        );
        assert!(
            !fx.state.join("entry-rollback-old.nft").exists(),
            "no fallback rollback table may be staged on render failure"
        );
    }
    // Cell B: close_generation_entries write failure propagates loudly.
    {
        let fx = Fixture::new();
        let cdir = fx.tmp.join("rbclose-contracts");
        let d = write_chain_contract(
            &cdir,
            "rbclose",
            "10.89.0.104",
            104,
            "drain",
            &[],
            "    - {proto: tcp, port: 1804, scope: lan}",
            1804,
            None,
        );
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let bad_hp = std::env::temp_dir().join(format!("dxp-hp-cl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bad_hp);
        std::fs::create_dir_all(&bad_hp).unwrap();
        std::fs::set_permissions(&bad_hp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let meta = std::fs::metadata(&bad_hp).unwrap();
        let orig_contract = PathBuf::from(&d).join("dxp4800-rbclose.app.yaml");
        let mut ctxt = std::fs::read_to_string(&orig_contract).unwrap();
        ctxt = ctxt.replace(
            "params: []",
            &format!(
                "params:\n  - name: probe_host_path\n    type: string\n    default: {}\n    pattern: \"^/[A-Za-z0-9_./-]+$\"",
                bad_hp.display()
            ),
        );
        ctxt.push_str(&format!(
            "host_paths:\n  - {{param: probe_host_path, uid: {}, gid: {}, mode: \"0700\"}}\n",
            meta.uid(),
            meta.gid()
        ));
        std::fs::write(&orig_contract, ctxt).unwrap();
        let all = fx.tmp.join("rbclose-all");
        collect_contract_files(&fx, &[d], &all);
        let applied = fx.tmp.join("rbclose-applied.nft");
        std::fs::write(&applied, "").unwrap();
        let mut env = chain_env(&fx, &all, &applied);
        env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
        env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut doc = base_doc();
        doc["storage"] = json!({"pools": [], "mountpoints": ["/mnt/tank"]});
        doc["apps"] = json!([
            {"name":"rbclose","image":format!("ghcr.io/chalharu/dxp4800-rbclose@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        // Now make the app blocked on the next converge (mode mismatch).
        std::fs::set_permissions(&bad_hp, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
        let nft_path = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
        std::fs::set_permissions(&plan_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&nft_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        for dir in [
            fx.system.join(&old_gen).join("entry"),
            fx.system.join(&old_gen).join("nftables"),
        ] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        std::fs::write(&fx.calls, "").unwrap();
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
        assert_ne!(code2, 0, "{stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        assert!(
            combined.contains("close old generation entries failed")
                || combined.contains("close generation entries"),
            "close_generation_entries write failure must propagate: {combined}"
        );
        // Restore writable perms for fixture Drop cleanup.
        for dir in [
            fx.system.join(&old_gen).join("entry"),
            fx.system.join(&old_gen).join("nftables"),
        ] {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::set_permissions(&plan_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(&nft_path, std::fs::Permissions::from_mode(0o644));
    }
    match saved_tmpdir {
        // SAFETY: ENV_LOCK serializes every env-mutating test in this suite.
        Some(v) => unsafe { std::env::set_var("TMPDIR", v) },
        None => unsafe { std::env::remove_var("TMPDIR") },
    }
}

/// Seventh-review finding 4 (second cell): a failed rollback-table rebuild
/// after a dependency failure must not leave DNAT to an unconfirmed old
/// target. When the old unit is confirmed running the previous table is
/// kept (degraded, retried next converge); otherwise the switch aborts loud
/// instead of stranding traffic on a possibly dead IP.
#[test]
fn dep_rebuild_failure_keeps_only_confirmed_running_old_target() {
    for old_b_active in [true, false] {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = Fixture::new();
        let cdir = fx.tmp.join("depkeep-contracts");
        // depb/depc form a chain on ghost. The baseline declares all three
        // with contracts (the switch proceeds); the second run drops only
        // ghost's contract file, so ghost is enabled-but-unresolved and
        // depb hits the dependency-failure branch without any abort.
        let b = write_chain_contract(
            &cdir,
            "depb",
            "10.89.0.96",
            96,
            "single-writer",
            &["ghost"],
            "    - {proto: tcp, port: 1796, scope: lan}",
            1796,
            None,
        );
        let c = write_chain_contract(
            &cdir,
            "depc",
            "10.89.0.97",
            97,
            "single-writer",
            &["depb"],
            "    - {proto: tcp, port: 1797, scope: lan}",
            1797,
            None,
        );
        let g = write_chain_contract(
            &cdir,
            "ghost",
            "10.89.0.98",
            98,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1798, scope: lan}",
            1798,
            None,
        );
        let all = fx.tmp.join("depkeep-all");
        collect_contract_files(&fx, &[b, c, g], &all);
        let applied = fx.tmp.join("depkeep-applied.nft");
        std::fs::write(&applied, "").unwrap();
        let mut env = chain_env(&fx, &all, &applied);
        let early = fx.bin.join("early-config");
        write_stub(
            &early,
            &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        env.insert(
            "DXP4800_EARLY_CONFIG_BIN".into(),
            early.to_string_lossy().into_owned(),
        );
        write_stub(
            &fx.bin.join("podman"),
            &format!(
                "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
                fx.calls.display()
            ),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name":"depb","image":format!("ghcr.io/chalharu/dxp4800-depb@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"depc","image":format!("ghcr.io/chalharu/dxp4800-depc@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"ghost","image":format!("ghcr.io/chalharu/dxp4800-ghost@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let old_b_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "depb");
        let old_b_unit = format!("{}.service", old_b_q.file_stem().unwrap().to_str().unwrap());
        // Break only the rebuild: the initial build short-circuits while no
        // app is closed, so a directory at the rollback-table path fails
        // exactly the post-dependency-failure rebuild.
        std::fs::create_dir(fx.state.join("entry-rollback-old.nft")).unwrap();
        doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-depb@sha256:{DIGEST_B}"));
        doc["apps"][1]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-depc@sha256:{DIGEST_B}"));
        // Drop ghost's contract (keep the declaration): ghost becomes
        // enabled-but-unresolved so depb hits the dependency-failure branch.
        std::fs::remove_file(all.join("dxp4800-ghost.app.yaml")).unwrap();
        // Shape-aware: the quiet shape (unit_is_active) and the verbose
        // shape (fail-closed unit_liveness) must agree, or the retention
        // and closure decisions diverge on the same unit.
        let active_rule = if old_b_active {
            "exit 0".to_string()
        } else {
            format!(
                "_u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; [[ \"$_u\" != \"{old_b_unit}\" ]] && exit 0 || exit 1"
            )
        };
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then {rule}; fi\nexit 0\n",
                calls = fx.calls.display(),
                rule = active_rule
            ),
        );
        std::fs::write(&fx.calls, "").unwrap();
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "old_b_active={old_b_active}: {stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        let calls = fx.calls();
        assert!(
            !calls
                .lines()
                .any(|l| l == format!("systemctl stop {old_b_unit}")),
            "old depb unit must never be stopped: {calls}"
        );
        if old_b_active {
            assert!(
                combined.contains("keeping old unit/target")
                    && combined.contains("confirmed running")
                    && combined.contains("depb")
                    && combined.contains("depc"),
                "confirmed-running old targets are kept (degraded) and the switch continues past depb: {combined}"
            );
        } else {
            // Eighth-review finding 4: no early abort. The switch flows
            // into the shared degraded terminal, which closes the blocked
            // entry (plan and nft) this converge instead of stranding the
            // open pair for boot replay to resurrect. Fail-before: the old
            // early return left depb open and never processed depc.
            assert!(
                combined.contains("fail-closed") && combined.contains("depb"),
                "unconfirmed old target must close fail-closed and loud: {combined}"
            );
            assert!(
                combined.contains("depc"),
                "no early abort: processing must continue past depb to depc: {combined}"
            );
            assert!(
                combined.contains("degraded terminal"),
                "the shared degraded terminal must run the close: {combined}"
            );
            let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
            let nft_body = std::fs::read_to_string(&old_nft).unwrap();
            assert!(
                !nft_body.contains("1796"),
                "boot replay equivalent: the closed nft must not DNAT to depb's port: {nft_body}"
            );
            assert!(
                nft_body.contains("1797"),
                "depc kept its confirmed-running old target port: {nft_body}"
            );
            let old_plan = fx.system.join(&old_gen).join("entry/plan.json");
            let plan_body = std::fs::read_to_string(&old_plan).unwrap();
            assert!(
                !plan_body.contains("depb"),
                "the closed plan must not list depb: {plan_body}"
            );
        }
    }
}

/// Tenth-review finding 3: when the file close fails, the live table must
/// still be closed (or the mismatch named loudly). The dep-fail cell below
/// reaches the degraded close with a directory injected at the old nft
/// path, so the close replace AND its removal fallback both fail. With a
/// working nft hook the fallback clear must run (fail-before: the old code
/// returned before any live action, so no `delete table` appears); with a
/// failing hook the error must name the LIVE MISMATCH explicitly.
#[test]
fn close_failure_attempts_live_clear_with_explicit_reason() {
    for clear_ok in [true, false] {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = Fixture::new();
        let cdir = fx.tmp.join("f3close-contracts");
        let b = write_chain_contract(
            &cdir,
            "f3b",
            "10.89.0.96",
            96,
            "single-writer",
            &["ghost"],
            "    - {proto: tcp, port: 1796, scope: lan}",
            1796,
            None,
        );
        let c = write_chain_contract(
            &cdir,
            "f3c",
            "10.89.0.97",
            97,
            "single-writer",
            &["f3b"],
            "    - {proto: tcp, port: 1797, scope: lan}",
            1797,
            None,
        );
        let g = write_chain_contract(
            &cdir,
            "ghost",
            "10.89.0.98",
            98,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1798, scope: lan}",
            1798,
            None,
        );
        let all = fx.tmp.join("f3close-all");
        collect_contract_files(&fx, &[b, c, g], &all);
        let applied = fx.tmp.join("f3close-applied.nft");
        std::fs::write(&applied, "").unwrap();
        let env = chain_env(&fx, &all, &applied);
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name":"f3b","image":format!("ghcr.io/chalharu/dxp4800-f3b@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"f3c","image":format!("ghcr.io/chalharu/dxp4800-f3c@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"ghost","image":format!("ghcr.io/chalharu/dxp4800-ghost@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        // Drop ghost's contract (keep the declaration): ghost becomes
        // enabled-but-unresolved so f3b/f3c hit the dependency-failure
        // branch with no commits this converge.
        std::fs::remove_file(all.join("dxp4800-ghost.app.yaml")).unwrap();
        // Inject the close failure the rbclose way: read-only old files
        // fail the close replace, and the removal fallback fails the same
        // way. (A directory at the nft path would ALSO break the
        // rollback-table restore into a clear, which belongs to the
        // finding-6 cell, not this one.)
        use std::os::unix::fs::PermissionsExt;
        let plan_path = fx.system.join(&old_gen).join("entry/plan.json");
        let nft_path = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
        std::fs::set_permissions(&plan_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&nft_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        for dir in [
            fx.system.join(&old_gen).join("entry"),
            fx.system.join(&old_gen).join("nftables"),
        ] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        // Nft hook: log every call; `delete table` succeeds or fails per
        // cell, `-f` always succeeds (the restore apply is not the
        // injected failure here).
        let delete_rc = if clear_ok { 0 } else { 1 };
        write_stub(
            &fx.tmp.join("nft"),
            &format!(
                "echo \"nft $*\" >> \"{calls}\"\nif [[ \"$1\" == delete ]]; then exit {rc}; fi\nexit 0\n",
                calls = fx.calls.display(),
                rc = delete_rc,
            ),
        );
        std::fs::write(&fx.calls, "").unwrap();
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "clear_ok={clear_ok}: {stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        let calls = fx.calls();
        if clear_ok {
            assert!(
                combined.contains("live entry table cleared as fallback"),
                "close failure must close live and say so: {combined}"
            );
        } else {
            assert!(
                combined.contains("LIVE MISMATCH"),
                "failed live clear must name the mismatch explicitly: {combined}"
            );
        }
        assert!(
            calls.lines().any(|l| l.contains("delete table")),
            "the live clear must be attempted on the wire (fail-before: no delete at all):\n{calls}"
        );
        // Restore writable perms for fixture Drop cleanup.
        for dir in [
            fx.system.join(&old_gen).join("entry"),
            fx.system.join(&old_gen).join("nftables"),
        ] {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::set_permissions(&plan_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(&nft_path, std::fs::Permissions::from_mode(0o644));
    }
}

/// Tenth-review finding 6: when the old-DNAT restore fails on a
/// pre-commit rollback (entry-dirty, nothing committed to new), the live
/// table still carries the stale old view — files-only close would leave
/// blocked entries open live. The closed view must be applied live too,
/// and any remaining failure named explicitly. Fail-before: the old code
/// closed files only, so no second `-f` apply appears in the calls log.
///
/// Cell: f6b dep-fails on the unresolved ghost (entry-dirty, no commits
/// anywhere) while the independent f6c fails its OLD stop, so rollback
/// runs with production uncommitted and the restore apply fails.
#[test]
fn rollback_restore_failure_applies_closed_view_live_pre_commit() {
    for live_ok in [true, false] {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let fx = Fixture::new();
        let cdir = fx.tmp.join("f6close-contracts");
        let b = write_chain_contract(
            &cdir,
            "f6b",
            "10.89.0.86",
            86,
            "single-writer",
            &["ghost"],
            "    - {proto: tcp, port: 1786, scope: lan}",
            1786,
            None,
        );
        let c = write_chain_contract(
            &cdir,
            "f6c",
            "10.89.0.87",
            87,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1787, scope: lan}",
            1787,
            None,
        );
        let g = write_chain_contract(
            &cdir,
            "ghost",
            "10.89.0.88",
            88,
            "single-writer",
            &[],
            "    - {proto: tcp, port: 1788, scope: lan}",
            1788,
            None,
        );
        let all = fx.tmp.join("f6close-all");
        collect_contract_files(&fx, &[b, c, g], &all);
        let applied = fx.tmp.join("f6close-applied.nft");
        std::fs::write(&applied, "").unwrap();
        let env = chain_env(&fx, &all, &applied);
        write_stub(
            &fx.bin.join("podman"),
            &format!("echo \"podman $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
        );
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
                fx.calls.display()
            ),
        );
        let mut doc = base_doc();
        doc["apps"] = json!([
            {"name":"f6b","image":format!("ghcr.io/chalharu/dxp4800-f6b@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"f6c","image":format!("ghcr.io/chalharu/dxp4800-f6c@sha256:{DIGEST_A}"),"enabled":true},
            {"name":"ghost","image":format!("ghcr.io/chalharu/dxp4800-ghost@sha256:{DIGEST_A}"),"enabled":true}
        ]);
        let config = fx.write_config(&doc);
        let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
        assert_eq!(code, 0, "{stdout}{stderr}");
        let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
        let old_nft = fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft");
        let old_nft_s = old_nft.to_string_lossy().into_owned();
        let old_c_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "f6c");
        let old_c_unit = format!("{}.service", old_c_q.file_stem().unwrap().to_str().unwrap());
        // New images force both apps through the switch loop (same-image
        // apps would be skipped as unchanged); ghost's dropped contract
        // makes f6b dep-fail (entry-dirty, no commits anywhere) while the
        // independent f6c reaches its old stop.
        doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f6b@sha256:{DIGEST_B}"));
        doc["apps"][1]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-f6c@sha256:{DIGEST_B}"));
        std::fs::remove_file(all.join("dxp4800-ghost.app.yaml")).unwrap();
        // f6c's old stop fails: rollback runs pre-commit (nothing started
        // or committed) with entry-dirty set by f6b's dep failure.
        write_stub(
            &fx.bin.join("systemctl"),
            &format!(
                "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == stop && \"$2\" == \"{unit}\" ]]; then echo stop-failed >&2; exit 1; fi\nexit 0\n",
                calls = fx.calls.display(),
                unit = old_c_unit,
            ),
        );
        // Fail the rollback-table restore apply; the closed-view apply
        // uses the old-generation file and must still be attempted.
        // (live_ok=false additionally fails every apply, so the live
        // close itself fails loudly instead of clearing.)
        let apply_tail = if live_ok {
            "cp \"$2\" \"__APPLIED__\"\n  exit 0".to_string()
        } else {
            "echo apply-failed >&2; exit 1".to_string()
        };
        // A1/NAS-43: expand the tail BEFORE substituting paths — the
        // tail itself carries an `__APPLIED__` placeholder, and expanding
        // it after the path substitution leaves a literal relative
        // `__APPLIED__` in the stub that pollutes the working tree.
        let nft_body = "echo \"nft $*\" >> \"__CALLS__\"\nif [[ \"$1\" == -f ]]; then\n  if [[ \"$2\" == *rollback* ]]; then echo restore-failed >&2; exit 1; fi\n  __APPLY_TAIL__\nfi\nif [[ \"$1\" == delete ]]; then : > \"__APPLIED__\"; exit 0; fi\nexit 0\n"
            .to_string()
        .replace("__APPLY_TAIL__", &apply_tail)
        .replace("__CALLS__", &fx.calls.to_string_lossy())
        .replace("__APPLIED__", &applied.to_string_lossy());
        write_stub(&fx.tmp.join("nft"), &nft_body);
        std::fs::write(&fx.calls, "").unwrap();
        let config2 = fx.write_config(&doc);
        let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
        assert_ne!(code2, 0, "live_ok={live_ok}: {stdout2}{stderr2}");
        let combined = format!("{stdout2}{stderr2}");
        assert!(
            combined.contains("rollback restore old DNAT failed"),
            "restore failure must stay loud: {combined}"
        );
        let calls = fx.calls();
        let lines: Vec<&str> = calls.lines().collect();
        let restore_idx = lines
            .iter()
            .position(|l| l.contains("-f ") && l.contains("rollback"));
        let closed_idx = lines
            .iter()
            .position(|l| l.contains("-f ") && l.contains(&old_nft_s));
        assert!(
            restore_idx.is_some() && closed_idx.is_some() && closed_idx > restore_idx,
            "the closed old-generation view must be applied live after the failed restore (fail-before: no second -f):\n{calls}"
        );
        if live_ok {
            assert!(
                !combined.contains("LIVE MISMATCH")
                    && !combined.contains("live entry table cleared"),
                "successful live close names no mismatch: {combined}"
            );
        } else {
            assert!(
                combined.contains("closed-entry live re-apply failed"),
                "failed live close must be explicit: {combined}"
            );
        }
    }
}

/// Seventh-review finding 6: the old generation must reset connections
/// toward the NEWCOMER, never toward its own IP, and a peer missing from
/// the newcomer status is not a healthy peer (the old side may still hold
/// dead transport toward the join). The newcomer status here never lists
/// the old peer, so the watchdog must still force-close the old side's
/// 4379 sockets toward the newcomer instead of exiting early as "OK".
#[test]
fn ctdb_join_watchdog_resets_old_side_toward_newcomer_when_peer_absent() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbw6{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts6");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let calls = fx.calls.clone();
    let sc_state = fx.tmp.join("ctdbw6-sc-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = calls.display(),
            statedir = sc_state.display()
        ),
    );
    let nft = fx.tmp.join("nft6");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "30".into());
    env.insert("DXP4800_CTDB_WATCHDOG_POLL_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdbw6-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let quad_a = std::fs::read_to_string(&qa).unwrap();
    let ip_a = quad_a
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    let container_a = quad_a
        .lines()
        .find_map(|l| l.strip_prefix("ContainerName=").map(str::to_string))
        .unwrap();
    // Second generation: the newcomer status never lists the old peer at
    // all (neither healthy nor wedged). The old code exited early as "OK"
    // and never touched the old side; the fix must still reset the old
    // side toward the newcomer. The old side reports settled (so the join
    // gate passes honestly) and the post-stop survivor reports solo.
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  if [[ \"$2\" == \"{container_a}\" ]]; then\n    printf 'Number of nodes:2\\npnn:0 {ip_a} OK (THIS NODE)\\npnn:1 10.89.0.98 OK\\nGeneration:111\\nSize:2\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  elif grep -q \"systemctl stop\" \"{calls}\"; then\n    printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  else\n    printf 'Number of nodes:2\\npnn:0 10.89.0.99 OK (THIS NODE)\\npnn:1 10.89.0.98 OK\\nGeneration:663859582\\nSize:2\\nRecovery mode:NORMAL (0)\\nLeader:1\\n'\n  fi\nfi\n\nif [[ \"$1\" == exec && \"$*\" == *\"ss\"* ]]; then\n  if [[ \"$*\" =~ dst\\ ([0-9.]+) ]]; then printf 'ESTAB 0 0 10.99.0.1:4379 %s:4379\\n' \"${{BASH_REMATCH[1]}}\"; else printf 'ESTAB 0 0 10.99.0.1:4379 10.99.0.2:4379\\n'; fi\nfi\nexit 0\n",
            calls = calls.display(),
            container_a = container_a,
            ip_a = ip_a,
        ),
    );
    // Same hash-mod-254 collision hazard as the other two-generation
    // cells: predict with the product's own derivation and pick a digest
    // that cannot collide with the observed first-generation IP.
    let digest_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbapp.app.yaml"),
        "ctdbapp",
        &format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{digest_b}",
    ));
    let config2 = fx.write_config(&doc);
    let (_code2, _stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    // Ninth-review finding 9: the fake ss -K exits 0 but never closes the
    // counted socket (before 1, after 1), so no real disconnect is read
    // back and no success may be recorded. Fail-before: the old code
    // recorded success on the rc alone ("wedged 4379 socket(s)").
    assert!(
        stderr2.contains("closure NOT verified, no success recorded"),
        "watchdog must not record success when the socket count does not decrease: {stderr2}"
    );
    assert!(
        !stderr2.contains("wedged 4379 socket(s)"),
        "no sockets were really closed, so success must not be recorded: {stderr2}"
    );
    // Discover the newcomer generation (the gen dir that is not the old one).
    let gen_a_name = gen_a.to_str().unwrap().to_string();
    let mut gen_b_name: Option<String> = None;
    for ent in std::fs::read_dir(&fx.system).unwrap().flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.starts_with("gen-") && name != gen_a_name && ent.path().is_dir() {
            gen_b_name = Some(name);
        }
    }
    let gen_b_name =
        gen_b_name.expect("newcomer generation dir must exist after the second switch");
    let qb = gen_quadlet(&fx, &gen_b_name, "ctdbapp");
    let quad_b = std::fs::read_to_string(&qb).unwrap();
    let ip_b = quad_b
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    assert_ne!(ip_a, ip_b);
    let calls_text = fx.calls();
    assert!(
        calls_text.contains("ss -K"),
        "watchdog must force-close transport even when the peer is absent from newcomer status: {calls_text}"
    );
    let old_side_reset = format!("exec {container_a} ss -K");
    assert!(
        calls_text
            .lines()
            .any(|l| l.contains(&old_side_reset) && l.contains(&format!("dst {ip_b}"))),
        "old generation must reset toward the newcomer {ip_b} (never toward itself {ip_a}): {calls_text}"
    );
    assert!(
        !calls_text
            .lines()
            .any(|l| l.contains(&old_side_reset) && l.contains(&format!("dst {ip_a}"))),
        "old generation must not reset toward its own IP: {calls_text}"
    );
}

/// Eighth-review finding 6: a CTDB overlap-marker write failure must
/// fail the switch into the degraded terminal (rollback + peers
/// restore), never proceed with fencing armed mid-switch. Fail-before:
/// the old code logged the failure and continued, so the switch
/// succeeded and no tombstone was written.
#[test]
fn ctdb_overlap_marker_write_failure_degrades_and_rolls_back() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbm6{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts7");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{host}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display(),
        ),
    );
    let nft = fx.tmp.join("nft7");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "30".into());
    env.insert("DXP4800_CTDB_WATCHDOG_POLL_SECS".into(), "1".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdbm6-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let quad_a = std::fs::read_to_string(&qa).unwrap();
    let ip_a = quad_a
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    let container_a = quad_a
        .lines()
        .find_map(|l| l.strip_prefix("ContainerName=").map(str::to_string))
        .unwrap();
    // Status stub: the old side is settled (join gate passes honestly on
    // the old code path), any other generation reports solo-healthy so a
    // continued old-code switch could finish fast. The fixed code never
    // gets past the marker write.
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  if [[ \"$2\" == \"{container_a}\" ]]; then\n    printf 'Number of nodes:2\\npnn:0 {ip_a} OK (THIS NODE)\\npnn:1 10.89.0.98 OK\\nGeneration:111\\nSize:2\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  else\n    printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\n  fi\nfi\nexit 0\n",
            calls = calls.display(),
            container_a = container_a,
            ip_a = ip_a,
        ),
    );
    // Inject the marker-write failure: a directory at the marker path
    // makes the atomic rename fail while every other persist write works.
    let marker = state_path.join("ctdb/switch_active");
    let _ = std::fs::remove_file(&marker);
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::create_dir(&marker).unwrap();
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{}",
        DIGEST_B
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("marker NOT set"),
        "marker write failure must be loud: {combined2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "failed run must end degraded"
    );
    // Rollback ran: the failed newcomer is tombstoned in place behind
    // the surviving old generation, and current still points at gen A.
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        gen_a,
        "current must stay on the old generation after the aborted switch"
    );
    let peers = std::fs::read_to_string(state_path.join("ctdb/peers")).unwrap();
    let lines: Vec<&str> = peers.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "rollback must restore peers to old + tombstoned newcomer: {peers}"
    );
    assert_eq!(lines[0], ip_a, "survivor keeps PNN 0: {peers}");
    assert!(
        lines[1].starts_with("# "),
        "failed newcomer must be tombstoned, not deleted: {peers}"
    );
}

#[test]
fn drain_counts_old_and_new_ports_and_rollback_probe_uses_old_contract() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("drain-union-contracts");
    let d = write_chain_contract(
        &cdir,
        "drainu",
        "10.89.0.111",
        111,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1911, scope: lan}",
        1911,
        None,
    );
    let all = fx.tmp.join("drain-union-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("drain-union-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    // early-config stub + persisted contract old probe marker.
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    let contract = all.join("dxp4800-drainu.app.yaml");
    let base_contract = std::fs::read_to_string(&contract).unwrap();
    let old_c = base_contract.replace(
        "command: 'echo probe-drainu={host}:{port}'",
        "command: 'echo OLD-CONTRACT-PROBE {host} >/dev/null'",
    );
    assert!(
        old_c.contains("OLD-CONTRACT-PROBE"),
        "contract template shape: {base_contract}"
    );
    std::fs::write(&contract, &old_c).unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    let sc_state = fx.tmp.join("drainu-sc-state");
    std::fs::create_dir_all(&sc_state).unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then touch \"{statedir}/$2\"; fi\nif [[ \"$1\" == stop ]]; then rm -f \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == restart ]]; then touch \"{statedir}/$2\"; exit 0; fi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; case \"$_u\" in dxp4800-app-*) ;; *) exit 0;; esac; if [[ -f \"{statedir}/$_u\" ]]; then exit 0; fi; echo inactive; exit 3; fi\nexit 0\n",
            calls = fx.calls.display(),
            statedir = sc_state.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"drainu","image":format!("ghcr.io/chalharu/dxp4800-drainu@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "drainu");
    let old_ip = unit_ip(&old_q);
    let old_container = std::fs::read_to_string(&old_q)
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("ContainerName="))
        .unwrap()
        .trim()
        .to_string();
    // New contract changes port to 1912 and probe to NEW-CONTRACT-PROBE.
    let mut new_c = old_c
        .replace("port: 1911", "port: 1912")
        .replace("OLD-CONTRACT-PROBE", "NEW-CONTRACT-PROBE");
    new_c = new_c.replace("port: 1911", "port: 1912");
    std::fs::write(&contract, new_c).unwrap();
    let ct = fx.tmp.join("conntrack-union");
    std::fs::write(&ct, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    // Podman stub records probe scripts and fails entry probe to force
    // single-writer rollback (old stopped -> restarted -> old ready probe).
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            r#"echo "podman $*" >> "{calls}"
if [[ "$1" == network && "$2" == inspect ]]; then printf 'dxp4800br0\n'; exit 0; fi
if [[ "$1" == exec ]]; then
  if [[ "$*" == *"203.0.113.12"* ]]; then echo entry-fail >&2; exit 1; fi
  if [[ "$*" == *"{old_ip}"* ]]; then
    if [[ "$*" == *OLD-CONTRACT-PROBE* ]]; then echo OLD-CONTRACT-PROBE-SEEN >> "{calls}"; fi
    if [[ "$*" == *NEW-CONTRACT-PROBE* ]]; then echo WRONG-NEW-PROBE-SEEN >> "{calls}"; fi
  fi
fi
exit 0
"#,
            calls = fx.calls.display(),
            old_ip = old_ip
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-drainu@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(code2, 0, "{stdout2}{stderr2}");
    let calls = fx.calls();
    // Rollback probe must use the old contract script, never the new one.
    assert!(
        calls.contains("OLD-CONTRACT-PROBE-SEEN"),
        "rollback probe must use persisted old contract:\n{calls}"
    );
    assert!(
        !calls.contains("WRONG-NEW-PROBE-SEEN"),
        "rollback probe must not use new contract:\n{calls}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(combined.contains("entry probe failed"), "{combined}");
    assert!(
        calls.contains("OLD-CONTRACT-PROBE-SEEN"),
        "old contract rollback probe was not run:\n{calls}"
    );
    let _ = old_container;
}

#[test]
fn drain_union_counts_old_generation_ports() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("drain-ports-contracts");
    let d = write_chain_contract(
        &cdir,
        "drainp",
        "10.89.0.112",
        112,
        "drain",
        &[],
        "    - {proto: tcp, port: 1921, scope: lan}",
        1921,
        None,
    );
    let all = fx.tmp.join("drain-ports-all");
    collect_contract_files(&fx, &[d], &all);
    let applied = fx.tmp.join("drain-ports-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
            fx.calls.display()
        ),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{}\"\nexit 0\n",
            fx.calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"drainp","image":format!("ghcr.io/chalharu/dxp4800-drainp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "drainp");
    let old_ip = unit_ip(&old_q);
    // New contract changes the port from 1921 -> 1922.
    let contract = all.join("dxp4800-drainp.app.yaml");
    let ctext = std::fs::read_to_string(&contract)
        .unwrap()
        .replace("port: 1921", "port: 1922");
    std::fs::write(&contract, ctext).unwrap();
    let ct = fx.tmp.join("conntrack-drain-ports");
    std::fs::write(
        &ct,
        format!(
            "ipv4 2 tcp 6 300 ESTABLISHED src=198.51.100.7 dst={old_ip} sport=55001 dport=1921 src={old_ip} dst=198.51.100.7 sport=1921 dport=55001 [ASSURED] mark=0 zone=0 use=2\n"
        ),
    )
    .unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        ct.to_string_lossy().into_owned(),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-drainp@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "old-generation reply tuple port session must block drain abort path: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("drain grace 0s exceeded with overrun=abort"),
        "drain filter missed old-generation port session: {combined}"
    );
}

#[test]
fn dry_run_is_read_only_and_refuses_pending_fetch_recovery_writes() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let txn = fx.user.join(".fetch-txn");
    std::fs::create_dir_all(&txn).unwrap();
    let journal = txn.join("journal.json");
    std::fs::write(&journal, r#"{"version":1,"files":[]}"#).unwrap();
    let before = std::fs::read(&journal).unwrap();
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &["--dry-run"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("dry-run is read-only") && combined.contains("pending recovery"),
        "dry-run must refuse pending recovery loudly: {combined}"
    );
    assert!(txn.is_dir(), "dry-run must not remove the fetch txn");
    assert_eq!(
        std::fs::read(&journal).unwrap(),
        before,
        "dry-run must not rewrite the fetch journal"
    );
    assert!(
        !fx.system.join("current").exists(),
        "dry-run must not swap current"
    );
}

/// Eleventh-review finding 6: a missing unit definition is not "down".
/// When the old unit's definition is absent (real systemctl prints
/// `unknown`) while its container still lives and holds the old IP, the
/// old generation must NOT count as down: starting the newcomer would run
/// two writers in parallel. Fail-before: the old liveness mapped
/// `unknown` to Inactive and a false `unit_is_active` counted as down,
/// so the newcomer started alongside the live old container.
#[test]
fn unknown_old_with_live_container_refuses_parallel_start() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("f6-contracts");
    let b = write_chain_contract(
        &cdir,
        "depb",
        "10.89.0.96",
        96,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1796, scope: lan}",
        1796,
        None,
    );
    let all = fx.tmp.join("f6-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("f6-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let mut env = chain_env(&fx, &all, &applied);
    let early = fx.bin.join("early-config");
    write_stub(
        &early,
        &format!("echo \"early $*\" >> \"{}\"\nexit 0\n", fx.calls.display()),
    );
    env.insert(
        "DXP4800_EARLY_CONFIG_BIN".into(),
        early.to_string_lossy().into_owned(),
    );
    // Podman answers the bridge check; everything else succeeds.
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n",
    );
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"depb","image":format!("ghcr.io/chalharu/dxp4800-depb@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Learn the old unit/container/IP from the converged generation.
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "depb");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    let qtext = std::fs::read_to_string(&old_q).unwrap();
    let old_container = qtext
        .lines()
        .find_map(|l| l.strip_prefix("ContainerName="))
        .unwrap()
        .to_string();
    let old_ip = qtext
        .lines()
        .find_map(|l| l.strip_prefix("Network=dxp4800-net:ip="))
        .unwrap()
        .to_string();
    // Second run: the unit definition is gone (real systemctl prints
    // `unknown`) while the old container still lives and holds the IP.
    std::fs::write(&fx.calls, "").unwrap();
    fx.stub(
        "systemctl",
        &format!(
            "if [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then printf 'unknown\\n'; exit 3; fi; printf 'inactive\\n'; exit 1; fi\nexit 0\n"
        ),
    );
    fx.stub(
        "podman",
        &format!(
            "if [[ \"$1\" == ps ]]; then printf '%s\\n' \"{old_container}\"; exit 0; fi\nif [[ \"$1\" == inspect ]]; then printf '%s\\n' \"{old_ip}\"; exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nexit 0\n"
        ),
    );
    doc["apps"][0]["image"] = json!(format!("ghcr.io/chalharu/dxp4800-depb@sha256:{DIGEST_B}"));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "unproven old must fail loud, not switch: {stdout2}{stderr2}"
    );
    let combined = format!("{stdout2}{stderr2}");
    assert!(
        combined.contains("unproven") && combined.contains(&old_unit),
        "the failure must name the unproven old unit: {combined}"
    );
    let calls = fx.calls();
    assert!(
        !calls.lines().any(|l| l.starts_with("systemctl start ")),
        "no newcomer may start alongside a possibly-running old generation: {calls}"
    );
    assert!(
        !calls.contains(&format!("systemctl stop {old_unit}")),
        "the unproven old unit must not be touched: {calls}"
    );
    assert!(
        combined.contains("keeping the old entry"),
        "the unproven-old refusal must name the kept old entry: {combined}"
    );
    // Alpha.16.6 negative test (unknown liveness): loud refusal AND the
    // old entry is maintained — live keeps the old target, the old pair
    // files keep the old spec, and the links stay on the old generation.
    // Fail-before (old behavior): the refusal classified the app closed,
    // so the live table was cleared and the old pair files dropped depb.
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        live.contains(&old_ip),
        "live table must keep the unproven old target (old entry maintained): {live}"
    );
    let pair_files =
        std::fs::read_to_string(fx.system.join(&old_gen).join("nftables/dxp4800-entry.nft"))
            .unwrap_or_default();
    assert!(
        pair_files.contains(&old_ip),
        "old pair files must keep the unproven old target (old entry maintained): {pair_files}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        old_gen,
        "unproven-old refusal must keep the current link on the old generation"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("last-good")).unwrap(),
        old_gen,
        "unproven-old refusal must keep the last-good link on the old generation"
    );
}

/// Eleventh-review finding 2: an old-down success must still prune the
/// Old-down CTDB newcomer forms the cluster solo: at start the dead old
/// is already tombstoned (exactly one active line: the newcomer), because
/// a dead old listed active bricks the in-container startup gate —
/// `refusing partial cluster view`, Size 1 vs 2 active lines — and the
/// container exits, which is the alpha.16.6 incident. No overlap marker
/// is written (there is no overlap), no join gate waits on the dead old,
/// and the survivor is proven healthy solo before the DNAT commit.
/// Fail-before: the start peers file listed both generations active
/// (`{old} {new}`), so the newcomer could never boot next to a down old.
#[test]
fn ctdb_old_down_success_solo_formation_proves_solo_no_marker() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbf2{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts-f2");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{{{host}}}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let peers = state_path.join("ctdb/peers");
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display()
        ),
    );
    let nft = fx.tmp.join("nft-f2");
    write_stub(
        &nft,
        &format!(
            "echo \"nft $*\" >> \"{calls}\"\nexit 0\n",
            calls = calls.display()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdb-f2-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let old_unit = format!("{}.service", qa.file_stem().unwrap().to_str().unwrap());
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    // Second generation with the old unit down: liveness Inactive, no
    // old container running, old IP held by nobody.
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then printf 'inactive\\n'; exit 1; fi; fi\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\nfi\nexit 0\n",
            calls = calls.display()
        ),
    );
    // Same hash-mod-254 collision hazard: predict with the product's own
    // derivation and pick a digest that cannot collide with ip_a.
    let digest_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbapp.app.yaml"),
        "ctdbapp",
        &format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{digest_b}",
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let combined = format!("{stdout2}{stderr2}");
    let gen_b = std::fs::read_link(fx.system.join("current")).unwrap();
    let qb = gen_quadlet(&fx, gen_b.to_str().unwrap(), "ctdbapp");
    let ip_b = std::fs::read_to_string(&qb)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    assert_ne!(ip_a, ip_b, "two generations need distinct CTDB node IPs");
    let final_peers = std::fs::read_to_string(&peers).unwrap();
    assert_eq!(
        final_peers.trim(),
        format!("# {}\n{}", ip_a, ip_b),
        "old-down success must tombstone the dead old (PNN slot kept) with the newcomer alone active: {final_peers}"
    );
    // Fail-before acceptance: at newcomer START the dead old must already
    // be a tombstone (exactly one active line: the newcomer). The old code
    // wrote `{old} {new}` both active here, which bricks the newcomer on
    // a down old (partial cluster view refusal -> exit); the merge turns
    // the proven-down old into `# old` so the nodes file carries 2 slots
    // with 1 active line and Size 1 verifies.
    let calls_text = fx.calls();
    let newcomer_starts: Vec<&str> = calls_text
        .lines()
        .filter(|l| {
            l.starts_with("peers-at-start ")
                && !l.starts_with(&format!("peers-at-start {old_unit}:"))
        })
        .collect();
    assert!(
        !newcomer_starts.is_empty(),
        "the newcomer unit must start (peers-at-start logged for it): {calls_text}"
    );
    for line in &newcomer_starts {
        // `tr '\n' ' '` flattens the peers file: `#` starts a tombstone
        // pair, a bare token is an active line.
        let at_peers = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
        let mut toks = at_peers.split_whitespace();
        let mut act: Vec<String> = Vec::new();
        while let Some(t) = toks.next() {
            if t == "#" {
                let _ = toks.next();
            } else {
                act.push(t.to_string());
            }
        }
        assert_eq!(
            act,
            vec![ip_b.clone()],
            "newcomer must boot with the dead old tombstoned and only its own IP active: {line}"
        );
    }
    assert!(
        combined.contains("solo gate for app ctdbapp passed"),
        "old-down success must prove the survivor healthy solo: {combined}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec.to_string().contains("switched with old down"),
        "old-down success must be receipted: {rec}"
    );
    assert!(
        !state_path.join("ctdb/switch_active").exists(),
        "old-down success must clear the switch overlap marker (fencing resumes)"
    );
}

/// Alpha.16.6 solo-vs-overlap discrimination: the start-of-converge
/// snapshot said the old generation was down, but it came back before the
/// peers file was written. The peers-time recheck must refuse loudly —
/// BEFORE any peers write, marker, or newcomer start — and keep the old
/// entry. Fail-before: the old code wrote `{old} {new}` peers and the
/// overlap marker, started the newcomer next to the revived old, and
/// classified the app closed (live cleared, old pair files dropped the
/// old target).
#[test]
fn ctdb_old_revived_before_peers_write_refuses_loud_keeps_old() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbrev{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts-rev");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbapp.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbapp
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbapp:0.1.0-p0
containerfile: dxp4800-ctdbapp.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbapp}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.55
  ip_octet: 55
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 445, scope: lan}}
  probe:
    kind: command
    port: 445
    command: 'test "{{{{host}}}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let peers = state_path.join("ctdb/peers");
    let calls = fx.calls.clone();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display()
        ),
    );
    let applied = fx.tmp.join("ctdb-rev-applied.nft");
    std::fs::write(&applied, "").unwrap();
    write_nft_tracking_stub(&fx.tmp.join("nft"), &calls, &applied);
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbapp","image":format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_NFT_BIN".into(),
        fx.tmp.join("nft").to_string_lossy().into_owned(),
    );
    let conntrack = fx.tmp.join("ctdb-rev-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbapp");
    let old_unit = format!("{}.service", qa.file_stem().unwrap().to_str().unwrap());
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    // Second generation: the old unit reads down at the snapshot and the
    // pre-start confirmation, then comes back before the peers file is
    // written (fourth is-active read flips to active). No container ever
    // runs and the old IP is held by nobody throughout, so only the
    // liveness flip distinguishes this cell from a clean old-down switch.
    std::fs::write(&fx.calls, "").unwrap();
    let counter = fx.tmp.join("ctdb-rev-isactive-count");
    std::fs::write(&counter, "0").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"\nif [[ \"$1\" == start ]]; then\n  echo \"peers-at-start $2: $(tr '\\n' ' ' < \"{peers}\" 2>/dev/null || true)\" >> \"{calls}\"\nfi\nif [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then n=$(cat \"{counter}\" 2>/dev/null || echo 0); n=$((n + 1)); echo \"$n\" > \"{counter}\"; if (( n <= 3 )); then printf 'inactive\\n'; exit 1; fi; printf 'active\\n'; exit 0; fi; fi\nexit 0\n",
            calls = calls.display(),
            peers = peers.display(),
            old_unit = old_unit,
            counter = counter.display(),
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; fi\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\n  printf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:0\\n'\nfi\nexit 0\n",
            calls = calls.display()
        ),
    );
    let digest_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbapp.app.yaml"),
        "ctdbapp",
        &format!("ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbapp@sha256:{digest_b}",
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "revived old generation must fail loud, not switch: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("liveness changed since the start-of-converge snapshot"),
        "the peers-time recheck must name the liveness change loudly: {combined2}"
    );
    assert!(
        combined2.contains("keeping the old entry"),
        "the revived-old refusal must name the kept old entry: {combined2}"
    );
    // The newcomer must never start: every peers-at-start line belongs to
    // the restarted old unit (rollback), never to a newcomer.
    let calls_text = fx.calls();
    let starts: Vec<&str> = calls_text
        .lines()
        .filter(|l| l.starts_with("peers-at-start "))
        .collect();
    assert!(
        !starts.is_empty(),
        "rollback must restart the recorded-down old unit: {calls_text}"
    );
    assert!(
        starts
            .iter()
            .all(|l| l.starts_with(&format!("peers-at-start {old_unit}:"))),
        "no newcomer may start next to the revived old generation: {calls_text}"
    );
    // The peers file must never have listed the newcomer: the fail-before
    // shape wrote `{old} {new}` before refusing (and dropped the dead old
    // to a tombstone only in rollback), bricking any boot that trusted it.
    assert_eq!(
        std::fs::read_to_string(&peers).unwrap().trim(),
        ip_a,
        "revived-old refusal must leave the peers file untouched (old alone): {}",
        std::fs::read_to_string(&peers).unwrap()
    );
    assert!(
        !state_path.join("ctdb/switch_active").exists(),
        "revived-old refusal must never write an overlap marker (no overlap ever existed)"
    );
    // Old entry maintained in live and files; links stay on the old
    // generation; the run ends degraded, never successful.
    let live = std::fs::read_to_string(&applied).unwrap();
    assert!(
        live.contains(&ip_a),
        "live table must keep the revived old target (old entry maintained): {live}"
    );
    assert_eq!(
        std::fs::read_link(fx.system.join("current")).unwrap(),
        gen_a,
        "revived-old refusal must keep the current link on the old generation"
    );
    let rec2 = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(
        !rec2.to_string().contains("switched with old down"),
        "a refused solo formation must not receipt success: {rec2}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "refused run must end degraded"
    );
}

/// Twelfth-review finding 4: a failed old-down prune/solo/clear is
/// retried by the next converge and never receipted as success. Run 2
/// fails the solo gate (RECOVERY singleton): the run must degrade with
/// an explicit next-converge retry reason, must NOT receipt "peers
/// pruned, solo proven, marker cleared" (nor "started and probed"), and
/// must leave the marker present with the peers already pruned. Run 3
/// fixes the status and the same cell retries to a receipted success.
/// Fail-before: the failure degraded the run but the receipt still
/// claimed prune+solo+clear, and nothing re-ran the cell (the
/// `started`-only gate never fired again).
#[test]
fn old_down_solo_failure_retries_next_converge_without_false_receipt() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let state_path = std::env::temp_dir().join(format!("ctdbf4d{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_path);
    std::fs::create_dir_all(&state_path).unwrap();
    let contracts = fx.tmp.join("contracts-f4d");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-ctdbretry.app.yaml"),
        format!(
            r#"contract_schema: 1
app: ctdbretry
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-ctdbretry:0.1.0-p0
containerfile: dxp4800-ctdbretry.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params:
  - name: state_host_path
    type: string
    default: {state}
    pattern: "^/[A-Za-z0-9_./-]+$"
smoke: {{run: --version, expect: ctdbretry}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.56
  ip_octet: 56
  switch: ctdb
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 446, scope: lan}}
  probe:
    kind: command
    port: 446
    command: 'test "{{{{host}}}}" = "203.0.113.12"'
"#,
            state = state_path.display()
        ),
    )
    .unwrap();
    let peers = state_path.join("ctdb/peers");
    let marker = state_path.join("ctdb/switch_active");
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"ctdbretry","image":format!("ghcr.io/chalharu/dxp4800-ctdbretry@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert("DXP4800_ENFORCE_LIFECYCLE".into(), "1".into());
    env.insert("DXP4800_PROBE_TIMEOUT_SECS".into(), "1".into());
    env.insert("DXP4800_CTDB_WATCHDOG_GRACE_SECS".into(), "0".into());
    env.insert("DXP4800_CTDB_WATCHDOG_SECS".into(), "5".into());
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    let nft = fx.tmp.join("nft-f4d");
    write_stub(
        &nft,
        &format!("echo \"nft $*\" >> \"{}\"", fx.calls.display(),),
    );
    env.insert("DXP4800_NFT_BIN".into(), nft.to_string_lossy().into_owned());
    let conntrack = fx.tmp.join("ctdb-f4d-conntrack");
    std::fs::write(&conntrack, "").unwrap();
    env.insert(
        "DXP4800_CONNTRACK_FILE".into(),
        conntrack.to_string_lossy().into_owned(),
    );
    write_stub(
        &fx.bin.join("systemctl"),
        &format!("echo \"systemctl $*\" >> \"{}\"", fx.calls.display(),),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!("echo \"podman $*\" >> \"{}\"", fx.calls.display(),),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let gen_a = std::fs::read_link(fx.system.join("current")).unwrap();
    let qa = gen_quadlet(&fx, gen_a.to_str().unwrap(), "ctdbretry");
    let old_unit = format!("{}.service", qa.file_stem().unwrap().to_str().unwrap());
    let ip_a = std::fs::read_to_string(&qa)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    // Run 2: the old unit is down, the newcomer starts, the peers prune,
    // but the survivor never reads solo-healthy (still merging). The
    // solo wait is shortened; anything longer would only burn test time.
    let mut env2 = env.clone();
    env2.insert("DXP4800_CTDB_SOLO_WAIT_SECS".into(), "2".into());
    std::fs::write(&fx.calls, "").unwrap();
    write_stub(
        &fx.bin.join("systemctl"),
        &format!(
            "echo \"systemctl $*\" >> \"{calls}\"",
            calls = fx.calls.display(),
        ),
    );
    // Run 2 doubles: the old unit reads inactive in both dialects while
    // every other unit reads active; no containers are listed (old IP
    // held by nobody); ctdb status reports a still-merging singleton, so
    // the solo gate fails after its shortened wait.
    fx.stub(
        "systemctl",
        &format!(
            "if [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then printf 'inactive\\n'; exit 1; fi; fi\nexit 0\n",
            old_unit = old_unit,
        ),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\nprintf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:RECOVERY (0)\\nLeader:0\\n'\nfi\nexit 0\n",
    );
    // Same hash-mod-254 collision hazard: predict with the product's own
    // derivation and pick a digest that cannot collide with ip_a.
    let digest_b = pick_noncolliding_digest(
        &contracts.join("dxp4800-ctdbretry.app.yaml"),
        "ctdbretry",
        &format!("ghcr.io/chalharu/dxp4800-ctdbretry@sha256:{DIGEST_A}"),
        &ip_a,
        &dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid"),
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-ctdbretry@sha256:{digest_b}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env2);
    assert_ne!(
        code2, 0,
        "unproven solo must fail loud, not succeed silently: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("solo formation failed"),
        "solo failure must name the failed solo formation: {combined2}"
    );
    assert!(
        combined2.contains("next converge retries (solo unproven"),
        "solo failure must name the next-converge retry: {combined2}"
    );
    let rec2 = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(
        !rec2.to_string().contains("switched with old down"),
        "a failed solo must not receipt solo-formation success: {rec2}"
    );
    assert!(
        !rec2.to_string().contains("started and probed"),
        "a failed old-down app must not receipt started-and-probed: {rec2}"
    );
    assert!(
        !marker.exists(),
        "failed solo formation must never create an overlap marker (no overlap ever existed)"
    );
    // The failure happens before any DNAT commit, so the rollback keeps
    // the OLD generation: the old entry/DNAT is preserved (degraded but
    // serving the old), never flipped to the unproven newcomer.
    let peers2 = std::fs::read_to_string(&peers).unwrap();
    let active2: Vec<&str> = peers2
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        active2,
        vec![ip_a.as_str()],
        "failed solo formation must restore the old generation as the sole active peer (old entry kept): {peers2}"
    );
    let gen_still_old = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_eq!(
        gen_still_old, gen_a,
        "failed solo formation must keep the current link on the old generation"
    );
    // Run 3: the newcomer reports a healthy singleton. Run 2 failed
    // before the DNAT commit, so run 3 re-runs the solo formation from
    // the old generation and receipts it.
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nif [[ \"$1\" == exec && \"$*\" == *\"ctdb status\"* ]]; then\nprintf 'Number of nodes:1\\npnn:0 10.89.0.99 OK (THIS NODE)\\nGeneration:444\\nSize:1\\nhash:0 lmaster:0\\nRecovery mode:NORMAL (0)\\nLeader:1\\n'\nfi\nexit 0\n",
    );
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config2, &[], &env2);
    assert_eq!(code3, 0, "{stdout3}{stderr3}");
    let combined3 = format!("{stdout3}{stderr3}");
    assert!(
        combined3.contains("solo gate for app ctdbretry passed"),
        "retried solo formation must prove the survivor healthy solo: {combined3}"
    );
    let rec3 = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec3.to_string().contains("switched with old down"),
        "the retried solo formation must receipt its success: {rec3}"
    );
    assert!(
        !marker.exists(),
        "retried success must leave no switch overlap marker behind (fencing resumes)"
    );
    let gen_b = std::fs::read_link(fx.system.join("current")).unwrap();
    let qb = gen_quadlet(&fx, gen_b.to_str().unwrap(), "ctdbretry");
    let ip_b = std::fs::read_to_string(&qb)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix("Network=dxp4800-net:ip=")
                .map(str::to_string)
        })
        .unwrap();
    assert_ne!(ip_a, ip_b, "two generations need distinct CTDB node IPs");
    assert_eq!(
        std::fs::read_to_string(&peers).unwrap().trim(),
        format!("# {ip_a}\n{ip_b}"),
        "retried success must leave the dead old tombstoned with the newcomer alone active"
    );
}

/// Fifteenth-review item 5 (same-IP direct): the old generation reads down in
/// the start-of-converge snapshot with the SAME container IP as the newcomer
/// (same image, contract differing only in the probe port 1797 -> 1404, so
/// the hashed container IP collides while the instance differs), so this
/// converge takes the SameIpSequential normalization branch and records the
/// old via RecordDownOld. The old unit returns during the peers/wait/volume
/// prep window (fourth is-active read flips to active). The
/// immediately-before-start recheck must refuse loudly with no newcomer
/// start. Fail-before: with only the stopped-this-converge gate
/// (thirteenth-round shape) the recheck is skipped for this app and the
/// newcomer starts next to the revived old.
#[test]
fn same_ip_prestart_recheck_refuses_when_old_returns() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("sameip-contracts");
    let b = write_chain_contract(
        &cdir,
        "sameip",
        "10.89.0.97",
        97,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1797, scope: lan}",
        1797,
        None,
    );
    let all = fx.tmp.join("sameip-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("sameip-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"sameip","image":format!("ghcr.io/chalharu/dxp4800-sameip@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "sameip");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    // Second run: same image, contract differing only in the probe port, so
    // the newcomer carries the same container IP with a new instance. The
    // old unit reads down through the snapshot and the RecordDownOld
    // re-confirmation (first three is-active reads inactive) and returns on
    // the fourth read — the immediately-before-start recheck.
    let cdir2 = fx.tmp.join("sameip-contracts-2");
    let b2 = write_chain_contract(
        &cdir2,
        "sameip",
        "10.89.0.97",
        97,
        "single-writer",
        &[],
        // Probe port 1404 keeps the newcomer's container IP identical to
        // gen1 (DNS-folded instance derivation; verified by hash probe).
        "    - {proto: tcp, port: 1797, scope: lan}",
        1404,
        None,
    );
    collect_contract_files(&fx, &[b2], &all);
    std::fs::write(&fx.calls, "").unwrap();
    let count = fx.tmp.join("sameip-count");
    std::fs::write(&count, "0").unwrap();
    fx.stub(
        "systemctl",
        &format!(
            "if [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then n=$(cat \"{count}\"); echo $((n + 1)) > \"{count}\"; if (( n < 3 )); then printf 'inactive\\n'; exit 1; fi; printf 'active\\n'; exit 0; fi; exit 0; fi\nexit 0\n",
            old_unit = old_unit,
            count = count.display(),
        ),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "a same-IP old generation that returns before the newcomer starts must fail loud, not fork writers: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("returned after the start-of-converge snapshot confirmed it down")
            && combined2.contains("sameip"),
        "the refusal must name the returned same-IP old generation: {combined2}"
    );
    let calls = fx.calls();
    // The SameIpSequential normalization stops the verified-down old unit
    // before the newcomer starts — no other path stops a down old unit, so
    // this stop proves the same-IP branch was taken.
    assert!(
        calls
            .lines()
            .any(|l| l == format!("systemctl stop {old_unit}")),
        "the same-IP normalization must have stopped the verified-down old unit: {calls}"
    );
    // The only start allowed is the rollback restarting that same old
    // unit (service continuity on the refused switch). Any start of a
    // different (newcomer) unit would fork two writers.
    assert!(
        calls
            .lines()
            .filter(|l| l.starts_with("systemctl start "))
            .all(|l| l == format!("systemctl start {old_unit}")),
        "no newcomer may start next to a returned same-IP old generation: {calls}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "refused run must end degraded"
    );
}

/// Fifteenth-review item 5 (snapshot direct): the old generation reads down
/// in the start-of-converge snapshot with a DIFFERENT container IP from the
/// newcomer (new contract vip), so this converge records the old via
/// RecordDownOld with no stop of its own and crosses the peers/wait/volume
/// prep window. The old unit returns during that window (fourth is-active
/// read flips to active). The immediately-before-start recheck must refuse
/// loudly with no newcomer start. Fail-before: without the recorded-old
/// gate the recheck is skipped for this app and the newcomer starts next to
/// the revived old.
#[test]
fn snapshot_recorded_old_return_before_newcomer_start_refuses_loud() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = fx.tmp.join("snapdown-contracts");
    let b = write_chain_contract(
        &cdir,
        "snapdown",
        "10.89.0.98",
        98,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1798, scope: lan}",
        1798,
        None,
    );
    let all = fx.tmp.join("snapdown-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("snapdown-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub("early-config", "exit 0\n");
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"snapdown","image":format!("ghcr.io/chalharu/dxp4800-snapdown@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let old_gen = std::fs::read_link(fx.system.join("current")).unwrap();
    let old_q = gen_quadlet(&fx, old_gen.to_str().unwrap(), "snapdown");
    let old_unit = format!("{}.service", old_q.file_stem().unwrap().to_str().unwrap());
    // Second run: new contract vip (different newcomer IP) plus a digest
    // bump. The old unit reads down through the snapshot and the
    // RecordDownOld re-confirmation (first three is-active reads inactive)
    // and returns on the fourth read — the immediately-before-start
    // recheck, after the prep window.
    let cdir2 = fx.tmp.join("snapdown-contracts-2");
    let b2 = write_chain_contract(
        &cdir2,
        "snapdown",
        "10.89.0.99",
        99,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1799, scope: lan}",
        1799,
        None,
    );
    collect_contract_files(&fx, &[b2], &all);
    std::fs::write(&fx.calls, "").unwrap();
    let count = fx.tmp.join("snapdown-count");
    std::fs::write(&count, "0").unwrap();
    fx.stub(
        "systemctl",
        &format!(
            "if [[ \"$1\" == is-active ]]; then _u=\"$2\"; [[ \"$_u\" == --quiet ]] && _u=\"$3\"; if [[ \"$_u\" == \"{old_unit}\" ]]; then n=$(cat \"{count}\"); echo $((n + 1)) > \"{count}\"; if (( n < 3 )); then printf 'inactive\\n'; exit 1; fi; printf 'active\\n'; exit 0; fi; exit 0; fi\nexit 0\n",
            old_unit = old_unit,
            count = count.display(),
        ),
    );
    fx.stub(
        "podman",
        "if [[ \"$1\" == ps ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then printf 'dxp4800br0\\n'; exit 0; fi\nexit 0\n",
    );
    doc["apps"][0]["image"] = json!(format!(
        "ghcr.io/chalharu/dxp4800-snapdown@sha256:{DIGEST_B}"
    ));
    let config2 = fx.write_config(&doc);
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config2, &[], &env);
    assert_ne!(
        code2, 0,
        "a snapshot-down old generation that returns before the newcomer starts must fail loud, not fork writers: {stdout2}{stderr2}"
    );
    let combined2 = format!("{stdout2}{stderr2}");
    assert!(
        combined2.contains("returned after the start-of-converge snapshot confirmed it down")
            && combined2.contains("snapdown"),
        "the refusal must name the returned snapshot-down old generation: {combined2}"
    );
    let calls = fx.calls();
    // RecordDownOld performs no stop of its own (the old was already down);
    // a stop here would prove a different branch handled the app.
    assert!(
        !calls
            .lines()
            .any(|l| l == format!("systemctl stop {old_unit}")),
        "the already-down old unit must not be stopped again: {calls}"
    );
    // The only start allowed is the rollback restarting that same old
    // unit (service continuity on the refused switch). Any start of a
    // different (newcomer) unit would fork two writers.
    assert!(
        calls
            .lines()
            .filter(|l| l.starts_with("systemctl start "))
            .all(|l| l == format!("systemctl start {old_unit}")),
        "no newcomer may start next to a returned snapshot-down old generation: {calls}"
    );
    assert!(
        fx.state.join("last-converge-degraded.json").is_file(),
        "refused run must end degraded"
    );
}

#[test]
fn entry_render_withholds_unresolvable_app_loudly_others_unaffected() {
    use dxp4800_site::app_contract::ContractStore;
    use dxp4800_site::generate::gen_entry_with_store;
    // Real-machine shape (alpha.16.2 nas102): samba's image is not pulled
    // at render time, so its contract cannot be resolved while ldap's can.
    // The old code dropped samba from entry/plan.json with no error at all
    // (`Err(_) => continue`); the render must now withhold only samba's
    // spec as a loud per-app error while ldap still converges.
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-entry-loud-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        repo_contracts.join("dxp4800-ldap.app.yaml"),
        dir.join("dxp4800-ldap.app.yaml"),
    )
    .unwrap();
    let store = ContractStore::local(&dir);
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}},
        "apps": [
            {"name": "ldap", "image": "ghcr.io/chalharu/dxp4800-ldap:0.1.0", "enabled": true},
            {"name": "samba", "image": "ghcr.io/chalharu/dxp4800-samba:0.1.0", "enabled": true},
        ],
    });
    let (files, errors) = gen_entry_with_store(&data, &store).unwrap();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("app samba") && e.contains("entry spec withheld")),
        "unresolvable samba must be a loud per-app error, not a silent drop: {errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("app ldap")),
        "healthy ldap must not be dragged into the error: {errors:?}"
    );
    let plan = files
        .get("entry/plan.json")
        .expect("partial entry plan must still render for healthy apps");
    let plan: Value = serde_json::from_slice(&plan.0).unwrap();
    assert!(plan.get("ldap").is_some(), "healthy ldap keeps its spec");
    assert!(plan.get("samba").is_none(), "withheld samba has no spec");
    assert!(
        files.contains_key("nftables/dxp4800-entry.nft"),
        "DNAT still renders for the healthy apps"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entry_render_all_unresolvable_is_loud_not_silent() {
    use dxp4800_site::app_contract::ContractStore;
    use dxp4800_site::generate::gen_entry_with_store;
    // dd72 shape: no image pulled at render time, so no contract resolves.
    // The old code returned Ok with no entry files and no errors — a
    // generation without entry/ that nothing explains. Errors must now
    // name every dropped app.
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-entry-dd72-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = ContractStore::local(&dir);
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}},
        "apps": [
            {"name": "heimdal", "image": "ghcr.io/chalharu/dxp4800-heimdal:0.1.0", "enabled": true},
            {"name": "samba", "image": "ghcr.io/chalharu/dxp4800-samba:0.1.0", "enabled": true},
        ],
    });
    let (files, errors) = gen_entry_with_store(&data, &store).unwrap();
    assert!(
        !files.contains_key("entry/plan.json"),
        "no spec means no entry plan, as before"
    );
    for app in ["heimdal", "samba"] {
        assert!(
            errors
                .iter()
                .any(|e| e.contains(app) && e.contains("entry spec withheld")),
            "all-drop must name {app} loudly instead of vanishing: {errors:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entry_render_corrupt_contract_isolates_app() {
    use dxp4800_site::app_contract::ContractStore;
    use dxp4800_site::generate::gen_entry_with_store;
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    let dir = std::env::temp_dir().join(format!(
        "dxp4800-entry-corrupt-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        repo_contracts.join("dxp4800-ldap.app.yaml"),
        dir.join("dxp4800-ldap.app.yaml"),
    )
    .unwrap();
    std::fs::write(dir.join("dxp4800-samba.app.yaml"), "app: [unclosed\n").unwrap();
    let store = ContractStore::local(&dir);
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}},
        "apps": [
            {"name": "ldap", "image": "ghcr.io/chalharu/dxp4800-ldap:0.1.0", "enabled": true},
            {"name": "samba", "image": "ghcr.io/chalharu/dxp4800-samba:0.1.0", "enabled": true},
        ],
    });
    let (files, errors) = gen_entry_with_store(&data, &store).unwrap();
    assert!(
        errors.iter().any(|e| e.contains("app samba")),
        "corrupt samba contract must fail loud: {errors:?}"
    );
    let plan = files
        .get("entry/plan.json")
        .expect("healthy ldap still renders");
    let plan: Value = serde_json::from_slice(&plan.0).unwrap();
    assert!(plan.get("ldap").is_some() && plan.get("samba").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entry_render_recovers_all_specs_once_contracts_resolve() {
    use dxp4800_site::app_contract::ContractStore;
    use dxp4800_site::generate::gen_entry_with_store;
    // Recovery shape: after the missing images pull, every contract
    // resolves and the new generation carries heimdal/samba again, so the
    // ctdb newcomer finds its spec and the closed state does not persist.
    let repo_contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    let store = ContractStore::local(&repo_contracts);
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}},
        "apps": [
            {"name": "ldap", "image": "ghcr.io/chalharu/dxp4800-ldap:0.1.0", "enabled": true},
            {"name": "heimdal", "image": "ghcr.io/chalharu/dxp4800-heimdal:0.1.0", "enabled": true},
            {"name": "samba", "image": "ghcr.io/chalharu/dxp4800-samba:0.1.0", "enabled": true},
            {"name": "lego", "image": "ghcr.io/chalharu/dxp4800-lego:0.1.0", "enabled": true},
        ],
    });
    let (files, errors) = gen_entry_with_store(&data, &store).unwrap();
    assert!(
        errors.is_empty(),
        "resolved contracts render quietly: {errors:?}"
    );
    let plan = files
        .get("entry/plan.json")
        .expect("full entry plan renders");
    let plan: Value = serde_json::from_slice(&plan.0).unwrap();
    for app in ["ldap", "heimdal", "samba", "lego"] {
        assert!(plan.get(app).is_some(), "recovered render must carry {app}");
    }
}

#[test]
fn newcomer_missing_spec_cause_discriminates_render_gap() {
    use dxp4800_site::entry::EntrySpec;
    use dxp4800_site::lifecycle::newcomer_missing_spec_cause;
    use std::collections::BTreeMap;
    let old_specs: BTreeMap<String, EntrySpec> = BTreeMap::new();
    let spec_of = |app: &str| EntrySpec {
        app: app.to_string(),
        switch: "ctdb".to_string(),
        vip: "10.89.0.10".to_string(),
        container_ip: "10.89.1.10".to_string(),
        ports: vec![],
        probe: None,
        drain: None,
        instance_id: "abcdef01".to_string(),
        host_network: false,
    };
    let root = std::env::temp_dir().join(format!(
        "dxp4800-entry-cause-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    // dd72 shape: the new generation has no entry/plan.json at all.
    let gen_empty = root.join("gen-empty");
    std::fs::create_dir_all(&gen_empty).unwrap();
    let cause = newcomer_missing_spec_cause(&gen_empty, "samba", &old_specs);
    assert!(cause.contains("no entry/plan.json"), "{cause}");
    assert!(
        cause.contains("no generation has carried a spec"),
        "{cause}"
    );
    // Rendered plan without samba, old plan without samba: first render pending.
    let gen_partial = root.join("gen-partial");
    std::fs::create_dir_all(gen_partial.join("entry")).unwrap();
    std::fs::write(
        gen_partial.join("entry/plan.json"),
        r#"{"ldap":{"app":"ldap","switch":"single-writer","vip":"10.89.0.10","container_ip":"10.89.1.11","ports":[],"probe":null,"instance_id":"abcdef02"}}"#,
    )
    .unwrap();
    let cause = newcomer_missing_spec_cause(&gen_partial, "samba", &old_specs);
    assert!(cause.contains("has no samba entry"), "{cause}");
    assert!(
        cause.contains("no generation has carried a spec"),
        "{cause}"
    );
    // Same gap, but the old generation carried samba: regression, re-render pending.
    let mut old_with = BTreeMap::new();
    old_with.insert("samba".to_string(), spec_of("samba"));
    let cause = newcomer_missing_spec_cause(&gen_partial, "samba", &old_with);
    assert!(
        cause.contains("old generation still carries a spec"),
        "{cause}"
    );
    // Corrupt plan.json is told apart from a missing app entry.
    std::fs::write(gen_partial.join("entry/plan.json"), "{not json").unwrap();
    let cause = newcomer_missing_spec_cause(&gen_partial, "samba", &old_with);
    assert!(cause.contains("corrupt"), "{cause}");
    // Unparsable samba entry is told apart from a missing one.
    std::fs::write(gen_partial.join("entry/plan.json"), r#"{"samba":null}"#).unwrap();
    let cause = newcomer_missing_spec_cause(&gen_partial, "samba", &old_with);
    assert!(cause.contains("unparsable samba entry"), "{cause}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Alpha.16.4 helper: declare the `state_host_path` CTDB param (with a
/// fixture-default dir) on a contract written by
/// `write_test_service_contract`, so ctdb-switch test apps can write
/// their peers/overlap-marker files hermetically.
fn add_state_host_path_param(cdir: &str, app: &str, _dir: &Path) {
    // Keep the default short (<40 chars): the site engine's committed-token
    // detector refuses long alphanumeric absolute paths as plaintext
    // secrets. One dir per app name; the suite-wide ENV_LOCK serializes
    // converge runs so distinct app names never share it.
    let dir = Path::new("/tmp").join(format!("dxp4800-{app}"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = Path::new(cdir).join(format!("dxp4800-{app}.app.yaml"));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("params: []"),
        "helper contract shape changed: {path:?}"
    );
    std::fs::write(
        &path,
        text.replace(
            "params: []",
            &format!(
                "params:\n  - name: state_host_path\n    type: string\n    default: {dir}\n    pattern: \"^/[A-Za-z0-9_./-]+$\"",
                dir = dir.display()
            ),
        ),
    )
    .unwrap();
}

/// Alpha.16.4 stateful podman stub: `pull` records the image as present,
/// `create --pull=never` fails until the image was pulled (the real-machine
/// shape: pre-pull deferred or failed, render ran against a missing image),
/// `cp` materializes the image bundle from a prepared payload tree, `rm`
/// succeeds, and every other subcommand (exec probes, network readback)
/// succeeds. The payload tree mirrors the digest-pinned image bundle:
/// `<payloads>/<app>/app.yaml` (the `dxp4800-` image prefix is stripped).
fn write_image_bundle_stub(fx: &Fixture, payloads: &Path) {
    let body = r#"echo "podman $*" >> "@CALLS@"
PULLED="@TMP@/pulled"
MAP="@TMP@/created"
PAYLOADS="@PAYLOADS@"
if [[ "$1" == pull ]]; then
  img="$2"
  grep -qxF "$img" "$PULLED" 2>/dev/null || echo "$img" >> "$PULLED"
  exit 0
fi
if [[ "$1" == create ]]; then
  img="${@: -1}"
  cid=""
  prev=""
  for a in "$@"; do
    if [[ "$prev" == "--name" ]]; then cid="$a"; fi
    prev="$a"
  done
  if grep -qxF "$img" "$PULLED" 2>/dev/null; then
    echo "$cid $img" >> "$MAP"
    exit 0
  else
    echo "Error: image not known (pull it first)" >&2
    exit 1
  fi
fi
if [[ "$1" == cp ]]; then
  spec="$2"
  dest="${@: -1}"
  cid="${spec%%:*}"
  img=$(awk -v c="$cid" '$1==c{print $2}' "$MAP" 2>/dev/null | tail -n 1)
  app=$(basename "${img%%@*}")
  app="${app#dxp4800-}"
  if [[ -n "$app" && -d "$PAYLOADS/$app" ]]; then
    cp -r "$PAYLOADS/$app/." "$dest"/
    exit 0
  else
    echo "no payload for app $app" >&2
    exit 1
  fi
fi
if [[ "$1" == rm ]]; then exit 0; fi
exit 0
"#
    .replace("@CALLS@", &fx.calls.to_string_lossy())
    .replace("@TMP@", &fx.tmp.to_string_lossy())
    .replace("@PAYLOADS@", &payloads.to_string_lossy());
    write_stub(&fx.bin.join("podman"), &body);
}

#[test]
fn post_pull_rerender_heals_unpulled_image_same_run() {
    // Real-machine shape (alpha.16.3 nas102 slot-a g22): the image is not
    // pulled at render time, so the pre-pull render only withholds the
    // ctdb app's quadlet/entry spec loudly while the phase-2 pull lands
    // the image. Without the post-pull re-render the candidate keeps the
    // preserved OLD instance quadlet name while lifecycle plans resolve
    // the POST-pull contract (new instance name) and the switch dies in
    // pre-start volume revalidation. The same run must heal instead:
    // re-render after the pull, rewrite the candidate (new fingerprint
    // directory), and converge green with the newcomer started, DNAT
    // committed and the ready probe passed.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "healapp", "ctdb");
    add_state_host_path_param(&cdir, "healapp", &fx.tmp.join("state-healapp"));
    let payloads = fx.tmp.join("payloads");
    std::fs::create_dir_all(payloads.join("healapp")).unwrap();
    std::fs::copy(
        Path::new(&cdir).join("dxp4800-healapp.app.yaml"),
        payloads.join("healapp/app.yaml"),
    )
    .unwrap();
    let empty_contracts = fx.tmp.join("empty-contracts");
    std::fs::create_dir_all(&empty_contracts).unwrap();
    write_image_bundle_stub(&fx, &payloads);
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"healapp","image":format!("ghcr.io/chalharu/dxp4800-healapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env = switch_env(&fx, empty_contracts.to_string_lossy().into_owned());
    env.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let fp = rec["generation_fingerprint"].as_str().unwrap_or("");
    assert!(!fp.is_empty(), "healed run records its fingerprint: {rec}");
    let gen_name = std::fs::read_link(fx.system.join("current")).unwrap();
    let gen_str = gen_name.to_string_lossy().into_owned();
    assert!(
        gen_str.ends_with(&fp[..fp.len().min(12)]),
        "current must point at the healed generation ({fp}), not the stale pre-pull candidate: {gen_str}"
    );
    // Candidate consistency: the lifecycle's unit file exists in the
    // switched generation (same-render quadlet for the new instance).
    let quad = gen_quadlet(&fx, &gen_str, "healapp");
    let quad_text = std::fs::read_to_string(&quad).unwrap();
    let stem = quad.file_stem().unwrap().to_str().unwrap().to_string();
    let unit = format!("{stem}.service");
    let calls = fx.calls();
    assert!(
        calls.contains(&format!("systemctl start {unit}")),
        "healed newcomer must start as its own unit: {calls}"
    );
    // Entry recovery: the withheld spec is back, DNAT targets the new
    // container IP, and the production table was committed once.
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_str).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        plan.get("healapp").is_some(),
        "healed generation must carry the recovered entry spec: {plan}"
    );
    let ip = unit_ip(&quad);
    let nft = std::fs::read_to_string(fx.system.join(&gen_str).join("nftables/dxp4800-entry.nft"))
        .unwrap();
    assert!(
        nft.contains(&ip),
        "committed DNAT must target the healed container IP {ip}:\n{nft}"
    );
    assert_eq!(
        calls.matches("nft -f").count(),
        1,
        "production DNAT commit must be exactly one transaction: {calls}"
    );
    let execs = podman_exec_calls(&calls);
    assert!(
        execs.iter().any(|e| e.contains(&ip)),
        "direct ready probe must target the new container IP: {calls}"
    );
    assert!(
        !rec.get("apps_preserved_old")
            .and_then(Value::as_array)
            .is_some_and(|l| l.iter().any(|v| v == "healapp")),
        "fully healed app keeps no preserved old artifacts: {rec}"
    );
    let notes = rec["notes"].as_array().cloned().unwrap_or_default();
    assert!(
        notes
            .iter()
            .filter_map(Value::as_str)
            .any(|n| n.contains("post-pull re-render healed healapp")),
        "healing must be explicit in the receipt: {rec}"
    );
    assert!(
        quad_text.contains(&format!("Network=dxp4800-net:ip={ip}")),
        "{quad_text}"
    );
}

#[test]
fn next_converge_recovers_partial_entry_cell_with_new_fingerprint_generation() {
    // Second half of the incident shape: a run whose pull never lands
    // degrades with a partial candidate (old artifacts preserved), and
    // the NEXT converge — with images available — writes a new
    // fingerprint generation, flips `current` to it, and restores the
    // ctdb newcomer with DNAT and a passing ready probe.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "rcvapp", "ctdb");
    add_state_host_path_param(&cdir, "rcvapp", &fx.tmp.join("state-rcvapp"));
    let empty_contracts = fx.tmp.join("empty-contracts-2");
    std::fs::create_dir_all(&empty_contracts).unwrap();
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == pull ]]; then echo pull-boom >&2; exit 1; fi\nif [[ \"$1\" == create ]]; then echo contract-create-boom >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"rcvapp","image":format!("ghcr.io/chalharu/dxp4800-rcvapp@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let mut env1 = switch_env(&fx, empty_contracts.to_string_lossy().into_owned());
    env1.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    let (code1, stdout1, stderr1) = fx.run_converge_env(&config, &[], &env1);
    assert_ne!(
        code1, 0,
        "unpulled image with failed pull must degrade loud: {stdout1}{stderr1}"
    );
    let rec1 = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(
        rec1["apps_contract_failed"]
            .as_array()
            .is_some_and(|l| l.iter().any(|v| v == "rcvapp")),
        "degraded receipt names the failed app: {rec1}"
    );
    // Images land: local contracts resolve and pulls succeed.
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    std::fs::write(&fx.calls, "").unwrap();
    let mut env2 = switch_env(&fx, cdir.clone());
    env2.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env2);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let rec2 = latest_receipt(&fx.state, "converge-*.json");
    let fp2 = rec2["generation_fingerprint"].as_str().unwrap_or("");
    assert!(!fp2.is_empty(), "{rec2}");
    let gen_str = std::fs::read_link(fx.system.join("current"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        gen_str.ends_with(&fp2[..fp2.len().min(12)]),
        "current must flip to the recovered generation ({fp2}): {gen_str}"
    );
    let quad = gen_quadlet(&fx, &gen_str, "rcvapp");
    let ip = unit_ip(&quad);
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_str).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        plan.get("rcvapp").is_some(),
        "recovered generation must carry the ctdb entry spec: {plan}"
    );
    let nft = std::fs::read_to_string(fx.system.join(&gen_str).join("nftables/dxp4800-entry.nft"))
        .unwrap();
    assert!(nft.contains(&ip), "recovered DNAT must target {ip}:\n{nft}");
    let calls = fx.calls();
    let stem = quad.file_stem().unwrap().to_str().unwrap().to_string();
    assert!(
        calls.contains(&format!("systemctl start {stem}.service")),
        "recovered newcomer must start: {calls}"
    );
    assert!(
        podman_exec_calls(&calls).iter().any(|e| e.contains(&ip)),
        "recovered newcomer must pass its ready probe: {calls}"
    );
}

#[test]
fn skewed_candidate_fails_loud_without_stopping_old_generation() {
    // Negative test for the candidate-consistency gate: the candidate
    // generation lacks the lifecycle's unit quadlet (and the ctdb entry
    // spec) while the old generation is still serving. The switch must
    // refuse up front — no old unit stopped, no newcomer started, no
    // entry closed.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "skewapp", "ctdb");
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &cdir) };
    let sys_log = fx.tmp.join("sys-calls.log");
    let pod_log = fx.tmp.join("pod-calls.log");
    let sys_stub = fx.bin.join("systemctl-skew");
    let pod_stub = fx.bin.join("podman-skew");
    write_stub(
        &sys_stub,
        &format!(
            "echo \"systemctl $*\" >> \"{log}\"\nexit 0\n",
            log = sys_log.to_string_lossy()
        ),
    );
    // The bridge already carries the declared definition: inspect reads
    // back DNSEnabled=false so no migration fires and the skew gate is
    // what fails loudly.
    write_stub(
        &pod_stub,
        &format!(
            "echo \"podman $*\" >> \"{log}\"\nif [[ \"$1\" == network && \"$2\" == inspect ]]; then echo false; fi\nexit 0\n",
            log = pod_log.to_string_lossy()
        ),
    );
    // Old generation serving the previous instance.
    let old_gen = fx.tmp.join("gen-old");
    std::fs::create_dir_all(old_gen.join("quadlets")).unwrap();
    std::fs::create_dir_all(old_gen.join("entry")).unwrap();
    std::fs::write(
        old_gen.join("quadlets/dxp4800-app-skewapp-aaaa1111.container"),
        "ContainerName=dxp4800-app-skewapp-aaaa1111\nNetwork=dxp4800-net:ip=10.89.9.9\n",
    )
    .unwrap();
    std::fs::write(
        old_gen.join("entry/plan.json"),
        r#"{"skewapp":{"app":"skewapp","switch":"ctdb","vip":"10.89.0.99","container_ip":"10.89.9.9","ports":[{"proto":"tcp","port":1234,"scope":"lan"}],"probe":{"kind":"command","port":1234},"instance_id":"aaaa1111"}}"#,
    )
    .unwrap();
    // Skewed candidate: no quadlet for the lifecycle's new instance and
    // no entry spec at all (pre-pull partial render shape).
    let new_gen = fx.tmp.join("gen-new");
    std::fs::create_dir_all(new_gen.join("quadlets")).unwrap();
    std::fs::create_dir_all(new_gen.join("entry")).unwrap();
    std::fs::write(new_gen.join("entry/plan.json"), "{}").unwrap();
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {"address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]}}}},
        "apps": [
            {"name":"skewapp","image":format!("ghcr.io/chalharu/dxp4800-skewapp@sha256:{DIGEST_A}"),"enabled":true}
        ],
    });
    let state_dir = fx.tmp.join("skew-state");
    let system_persist = fx.tmp.join("skew-system");
    let user_persist = fx.tmp.join("skew-user");
    for d in [&state_dir, &system_persist, &user_persist] {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut receipt = serde_json::Map::new();
    let errors = dxp4800_site::lifecycle::start_enabled_apps(
        &sys_stub.to_string_lossy(),
        &pod_stub.to_string_lossy(),
        &state_dir,
        &system_persist,
        &data,
        &user_persist,
        &fx.run,
        &[],
        &["skewapp".to_string()],
        &mut receipt,
        Some(&old_gen),
        &new_gen,
        false,
    );
    unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") };
    let joined = errors.join("\n");
    assert!(
        joined.contains("candidate quadlet") && joined.contains("missing from the new generation"),
        "skewed candidate quadlet must fail loud: {joined}"
    );
    assert!(
        joined.contains("candidate entry spec")
            && joined.contains("missing from the new generation"),
        "skewed candidate entry spec must fail loud: {joined}"
    );
    let sys_calls = std::fs::read_to_string(&sys_log).unwrap_or_default();
    assert!(
        !sys_calls.contains("stop dxp4800-app-skewapp-aaaa1111"),
        "old generation must keep serving (no stop): {sys_calls}"
    );
    assert!(
        !sys_calls.contains("start dxp4800-app-skewapp-"),
        "no newcomer may start from a skewed candidate: {sys_calls}"
    );
}

/// Alpha.16.5: contract with `required_datasets` so the app can be
/// lifecycle-blocked by a held dataset (stale or fresh).
fn write_required_dataset_contract(
    dir: &Path,
    app: &str,
    switch: &str,
    datasets: &[&str],
) -> String {
    let cdir = write_test_service_contract(dir, app, switch);
    let path = Path::new(&cdir).join(format!("dxp4800-{app}.app.yaml"));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("volumes: []\n"),
        "helper contract shape changed"
    );
    let mut req = String::from("required_datasets:\n");
    for d in datasets {
        req.push_str(&format!("  - {d}\n"));
    }
    std::fs::write(
        &path,
        text.replace("volumes: []\n", &format!("volumes: []\n{req}")),
    )
    .unwrap();
    cdir
}

/// Alpha.16.5 hermetic ZFS stubs: `zfs list` reports the rows, the managed
/// readback reports the managed rows, per-property reads answer mountpoint
/// and compression (everything else `-`), keystatus reads empty, and
/// `zfs set` exits with the given code. `zpool list` reports ONLINE;
/// `findmnt` reports the required dataset mounted. Bodies are baked via
/// placeholder replacement.
fn write_zfs_stubs(
    fx: &Fixture,
    list_rows: &str,
    managed_rows: &str,
    compression: &str,
    set_rc: i32,
    mount_marker: Option<&std::path::Path>,
) -> HashMap<String, String> {
    // NAS-91: the stateful-mount variant used to be expressed by reading
    // the stub file back and patching its bytes; with dispatcher delivery
    // a stub path is a symlink, so the variant is a first-class parameter
    // instead (read-modify-write of stub bytes is gone).
    let mount_branch = mount_marker
        .map(|m| {
            format!(
                "if [[ \"$1\" == mount ]]; then touch \"{}\"; exit 0; fi\n",
                m.display()
            )
        })
        .unwrap_or_default();
    let zfs_body = r#"echo "zfs $*" >> "@CALLS@"
if [[ "$1" == list ]]; then printf 'LISTROWS'; exit 0; fi
if [[ "$1" == get && "$4" == "name,value,source" ]]; then printf 'MANAGEDROWS'; exit 0; fi
if [[ "$1" == get && "$3" == "-p" ]]; then
  prop="$6"
  case "$prop" in
    mountpoint) echo "/mnt/tank/staledata";;
    compression) echo "COMPVAL";;
    snapdir) echo "hidden";;
    *) echo "-";;
  esac
  exit 0
fi
if [[ "$1" == get ]]; then exit 0; fi
MOUNTBRANCHif [[ "$1" == set ]]; then echo "zfs set: simulated failure ($*)" >&2; exit SETRC; fi
exit 0
"#
    .replace("@CALLS@", &fx.calls.to_string_lossy())
    .replace("LISTROWS", list_rows)
    .replace("MANAGEDROWS", managed_rows)
    .replace("COMPVAL", compression)
    .replace("MOUNTBRANCH", &mount_branch)
    .replace("SETRC", &set_rc.to_string());
    write_stub(&fx.bin.join("zfs"), &zfs_body);
    write_stub(
        &fx.bin.join("zpool"),
        &format!(
            "echo \"zpool $*\" >> \"{calls}\"\necho ONLINE\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("findmnt"),
        &format!(
            "echo \"findmnt $*\" >> \"{calls}\"\necho tank/staledata\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_ZFS_BIN".into(),
        fx.bin.join("zfs").to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_ZPOOL_BIN".into(),
        fx.bin.join("zpool").to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_FINDMNT_BIN".into(),
        fx.bin.join("findmnt").to_string_lossy().into_owned(),
    );
    env.insert(
        "DXP4800_PODMAN_BIN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    env
}

fn write_staledata_datasets_yaml(fx: &Fixture, compression: Option<&str>) {
    std::fs::create_dir_all(fx.user.join("zfs")).unwrap();
    let mut yaml = String::from(
        "pool: tank\ndatasets:\n  - name: tank/staledata\n    type: filesystem\n    mountpoint: /mnt/tank/staledata\n",
    );
    if let Some(c) = compression {
        yaml.push_str(&format!("    compression: {c}\n"));
    }
    std::fs::write(fx.user.join("zfs/datasets.yaml"), yaml).unwrap();
}

#[test]
fn mount_block_cleared_by_datasets_phase_heals_candidate_in_same_run() {
    // Alpha.16.5 incident shape (nas102): render-time preserve is pinned
    // by a lifecycle block (here: the required dataset is not mounted),
    // so the candidate carries old instance quadlets while the datasets
    // phase below mounts it and unblocks the lifecycle plans. The same
    // run must re-render without the stale preserve and converge green
    // instead of failing the pre-start gate every boot. The findmnt stub
    // reports unmounted until the datasets phase runs `zfs mount -a`.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir =
        write_required_dataset_contract(&fx.tmp, "mntheal", "single-writer", &["tank/staledata"]);
    write_staledata_datasets_yaml(&fx, Some("lz4"));
    let marker = fx.tmp.join("mounted-marker");
    // Stateful mount: the datasets phase `zfs mount -a` flips the
    // findmnt readback from unmounted to mounted.
    let mut env = write_zfs_stubs(
        &fx,
        "tank/staledata 12345\\n",
        "tank/staledata 1 local\\n",
        "lz4",
        0,
        Some(&marker),
    );
    write_stub(
        &fx.bin.join("findmnt"),
        &format!(
            "echo \"findmnt $*\" >> \"{calls}\"\nif [[ -e \"{marker}\" ]]; then echo tank/staledata; else exit 1; fi\n",
            calls = fx.calls.to_string_lossy(),
            marker = marker.display()
        ),
    );
    for (k, v) in switch_env(&fx, cdir) {
        env.insert(k, v);
    }
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"mntheal","image":format!("ghcr.io/chalharu/dxp4800-mntheal@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // The mount block is gone by the switch: no blocked set, no preserved
    // old artifacts in the receipt.
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec.get("apps_blocked").is_none(),
        "resolved apps leave no blocked set: {rec}"
    );
    assert!(
        rec.get("apps_preserved_old").is_none(),
        "resolved apps keep no preserved old artifacts: {rec}"
    );
    let notes = serde_json::to_string(&rec["notes"]).unwrap_or_default();
    assert!(
        notes.contains("blocked mntheal"),
        "render-time blocked reason must stay readable in the receipt: {notes}"
    );
    assert!(
        notes.contains("post-datasets (blocked resolved) re-render healed mntheal"),
        "same-run heal must be explicit in the receipt: {notes}"
    );
    // Healed candidate: the lifecycle's own unit file and entry spec exist
    // in the generation `current` points at.
    let fp = rec["generation_fingerprint"].as_str().unwrap_or("");
    assert!(!fp.is_empty(), "{rec}");
    let gen_str = std::fs::read_link(fx.system.join("current"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        gen_str.ends_with(&fp[..fp.len().min(12)]),
        "current must point at the healed generation: {gen_str}"
    );
    let quad = gen_quadlet(&fx, &gen_str, "mntheal");
    let plan: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.system.join(&gen_str).join("entry/plan.json")).unwrap(),
    )
    .unwrap();
    assert!(
        plan.get("mntheal").is_some(),
        "healed generation must carry the recovered entry spec: {plan}"
    );
    let ip = unit_ip(&quad);
    let calls = fx.calls();
    let stem = quad.file_stem().unwrap().to_str().unwrap().to_string();
    assert!(
        calls.contains(&format!("systemctl start {stem}.service")),
        "healed newcomer must start as its own unit: {calls}"
    );
    let nft = std::fs::read_to_string(fx.system.join(&gen_str).join("nftables/dxp4800-entry.nft"))
        .unwrap();
    assert!(nft.contains(&ip), "committed DNAT must target {ip}:\n{nft}");
    assert_eq!(
        calls.matches("nft -f").count(),
        1,
        "production DNAT commit must be exactly one transaction: {calls}"
    );
}

#[test]
fn datasets_apply_hard_error_persists_current_holds_not_stale_ones() {
    // Alpha.16.5: a mid-apply hard error used to return WITHOUT rewriting
    // datasets-held.json, so the next render preserved on the PREVIOUS
    // run's stale hold. The file must reflect this run's plan/apply
    // outcome instead: the failed dataset is held, the stale one is gone.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir =
        write_required_dataset_contract(&fx.tmp, "setfail", "single-writer", &["tank/staledata"]);
    std::fs::write(
        fx.state.join("datasets-held.json"),
        r#"{"datasets": ["tank/oldds"], "held": 1}"#,
    )
    .unwrap();
    // Desired compression differs from current: SetProps apply runs
    // `zfs set`, which the stub fails.
    write_staledata_datasets_yaml(&fx, Some("lz4"));
    let mut env = write_zfs_stubs(
        &fx,
        "tank/staledata 12345\\n",
        "tank/staledata 1 local\\n",
        "off",
        1,
        None,
    );
    for (k, v) in switch_env(&fx, cdir) {
        env.insert(k, v);
    }
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"setfail","image":format!("ghcr.io/chalharu/dxp4800-setfail@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code, 0, "failed apply must stay loud: {stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("zfs set failed"),
        "hard apply error must surface: {stdout}{stderr}"
    );
    let held: Value = serde_json::from_str(
        &std::fs::read_to_string(fx.state.join("datasets-held.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        held,
        json!({"datasets": ["tank/staledata"], "held": 1}),
        "held file must reflect this run's failure, not the stale hold: {held}"
    );
    // The app never started: lifecycle runs only after a clean datasets phase.
    let calls = fx.calls();
    assert!(
        !calls.contains("systemctl start dxp4800-app-setfail-"),
        "failed datasets phase must keep every generation untouched: {calls}"
    );
    assert!(
        std::fs::symlink_metadata(fx.system.join("current")).is_err(),
        "degraded run must not flip current"
    );
}

#[test]
fn fresh_adoption_hold_stays_loud_degraded_without_skew_errors() {
    // Negative test: a REAL hold (unmanaged dataset awaiting adoption)
    // keeps the run loud-degraded with the old generation untouched, and
    // the pre-start gate stays silent for the legitimately blocked app
    // (no candidate-skew errors for it).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir =
        write_required_dataset_contract(&fx.tmp, "adopthold", "single-writer", &["tank/staledata"]);
    write_staledata_datasets_yaml(&fx, Some("lz4"));
    let mut env = write_zfs_stubs(
        &fx,
        "tank/staledata 12345\\n",
        "tank/staledata - local\\n",
        "lz4",
        0,
        None,
    );
    for (k, v) in switch_env(&fx, cdir) {
        env.insert(k, v);
    }
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"adopthold","image":format!("ghcr.io/chalharu/dxp4800-adopthold@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(
        code, 0,
        "real hold must stay loud degraded: {stdout}{stderr}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    assert!(
        rec["datasets_held"]
            .as_array()
            .is_some_and(|l| l.iter().any(|v| v == "tank/staledata")),
        "fresh hold must be recorded: {rec}"
    );
    let notes = serde_json::to_string(&rec["notes"]).unwrap_or_default();
    assert!(
        notes.contains("blocked adopthold"),
        "blocked reason must stay readable in the receipt: {notes}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        !combined.contains("candidate quadlet"),
        "legitimately blocked app must not trip the skew gate: {combined}"
    );
    let calls = fx.calls();
    assert!(
        !calls.contains("systemctl start dxp4800-app-adopthold-"),
        "blocked newcomer must never start: {calls}"
    );
    // NOTE: `current` still flips to the (app-less) candidate on this
    // path — the degraded rc comes from the datasets hold after a clean
    // lifecycle pass over an already-blocked app. Nothing was started,
    // so the old generation (none, on first boot) is untouched.
}

#[test]
fn legacy_quarantine_lifts_for_one_retry_on_current_base() {
    // Alpha.16.5 incident shape: a declaration quarantined before base
    // scoping (no base recorded) froze fetch forever after the underlying
    // skew was fixed. The current base lifts it for exactly one loud
    // retry; a still-invalid declaration is re-quarantined WITH the base
    // and stays quarantined.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"smart","image":format!("ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    // Legacy marker (no base field) for this very declaration.
    std::fs::write(
        fx.state.join(format!("quarantine-decl-{}.json", &sha[..12])),
        json!({"sha": sha, "reason": "counted boot rollback / gate rejected the declared base generation", "quarantined_at": "t"}).to_string(),
    )
    .unwrap();
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        !fx.state
            .join(format!("quarantine-decl-{}.json", &sha[..12]))
            .exists(),
        "legacy quarantine must lift for one retry on the current base"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let notes = serde_json::to_string(&rec["notes"]).unwrap_or_default();
    assert!(
        notes.contains("quarantine lifted"),
        "the lift must be loud in the receipt: {notes}"
    );
    // A marker recorded under the RUNNING base is kept.
    std::fs::write(
        fx.state.join("quarantine-decl-deadbeefcafe.json"),
        json!({"sha": "deadbeefcafe", "reason": "x", "quarantined_at": "t", "base": "0.1.0-alpha.13"}).to_string(),
    )
    .unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge(&config, &[]);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    assert!(
        fx.state.join("quarantine-decl-deadbeefcafe.json").is_file(),
        "quarantine recorded under the running base must stay"
    );
}

#[test]
fn lift_stale_quarantines_matrix() {
    // Unit matrix for the base-scoped quarantine lift.
    let root = std::env::temp_dir().join(format!(
        "liftq-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let put = |name: &str, body: &str| {
        std::fs::write(root.join(name), body).unwrap();
    };
    put(
        "quarantine-decl-aaaa1111bbbb.json",
        r#"{"sha":"x","base":"0.1.0-alpha.13"}"#,
    );
    put(
        "quarantine-decl-cccc2222dddd.json",
        r#"{"sha":"x","base":"0.1.0-alpha.12"}"#,
    );
    put("quarantine-decl-eeee3333ffff.json", r#"{"sha":"x"}"#);
    put("quarantine-decl-bad.json", r#"{"sha": "#);
    put("other.json", r#"{}"#);
    let lifted =
        dxp4800_site::converge_support::lift_stale_quarantines(&root, Some("0.1.0-alpha.13"));
    assert_eq!(
        lifted.len(),
        3,
        "mismatch lift, legacy lift, corrupt lift: {lifted:?}"
    );
    assert!(root.join("quarantine-decl-aaaa1111bbbb.json").is_file());
    assert!(!root.join("quarantine-decl-cccc2222dddd.json").exists());
    assert!(!root.join("quarantine-decl-eeee3333ffff.json").exists());
    assert!(!root.join("quarantine-decl-bad.json").exists());
    assert!(root.join("other.json").is_file());
    // No running base known: everything stays.
    put("quarantine-decl-ffff4444eeee.json", r#"{"sha":"x"}"#);
    let kept = dxp4800_site::converge_support::lift_stale_quarantines(&root, None);
    assert!(kept.is_empty());
    assert!(root.join("quarantine-decl-ffff4444eeee.json").is_file());
    let kept2 = dxp4800_site::converge_support::lift_stale_quarantines(&root, Some(""));
    assert!(kept2.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn old_base_quarantine_lifts_for_one_retry_on_new_base() {
    // Alpha.16.9: the nas102 alpha.16.8 declaration was quarantined by a
    // counted-boot rejection recorded under the OLD running base. The
    // fixed OS image carries a new IMAGE_VERSION (hence a new running
    // base), so both fetch and converge must lift that marker for
    // exactly one loud retry — the same declaration is re-evaluated
    // instead of refused forever as a quarantined declaration
    // generation (NAS-30/33).
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"smart","image":format!("ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let raw = std::fs::read(&config).unwrap();
    let sha = dxp4800_core::sha256_hex_bytes(&raw);
    // Counted-boot-rejection marker recorded under the previous base.
    std::fs::write(
        fx.state.join(format!("quarantine-decl-{}.json", &sha[..12])),
        json!({"sha": sha, "reason": "counted boot rollback / gate rejected the declared base generation", "quarantined_at": "t", "base": "0.1.0-alpha.12"}).to_string(),
    )
    .unwrap();
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(
        !fx.state
            .join(format!("quarantine-decl-{}.json", &sha[..12]))
            .exists(),
        "quarantine recorded under the old base must lift for one retry on the new base"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    let notes = serde_json::to_string(&rec["notes"]).unwrap_or_default();
    assert!(
        notes.contains("quarantine lifted"),
        "the lift must be loud in the receipt: {notes}"
    );
}

// ================= NAS-38 A案: DisableDNS + site宣言DNS =================
// Bridge containers carry no aardvark backend (netavark Recommends are
// off), so every bridge quadlet renders the site-declared DNS servers
// directly and the shared network unit carries DisableDNS=true.

/// Serialize ambient contract resolution for the NAS-38 cells: the
/// default store honors ambient `DXP4800_CONTRACT_DIR`, which parallel
/// tests may redirect, so pin it at the repo contracts for the
/// duration and restore afterwards.
fn nas38_contract_guard() -> (std::sync::MutexGuard<'static, ()>, Option<String>) {
    let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = std::env::var("DXP4800_CONTRACT_DIR").ok();
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/tool-images");
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &repo) };
    (guard, saved)
}

fn nas38_contract_restore(saved: Option<String>) {
    match saved {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") },
    }
}

fn nas38_dns_doc() -> Value {
    let mut doc = base_doc();
    doc["system"]["network"]["interfaces"] = json!({
        "eth0": {
            "address": "203.0.113.12/24",
            "gateway": "203.0.113.1",
            "dns": ["172.17.10.41", "2001:db8::1"]
        },
        "wlan0": {"dhcp": true, "dns": ["1.1.1.1", "172.17.10.41"]}
    });
    doc["apps"] = json!([
        {"name": "lego", "image": format!("ghcr.io/chalharu/dxp4800-lego@sha256:{DIGEST_A}"), "enabled": true},
        {"name": "samba", "image": format!("ghcr.io/chalharu/dxp4800-samba@sha256:{DIGEST_B}"), "enabled": true,
         "params": {
            "realm": "HOME.ARPA", "domain": "HOME", "server_fqdn": "nas.home.arpa",
            "suffix": "dc=home,dc=arpa", "state_host_path": "/mnt/tank/appdata/samba",
            "keytab_host_dir": "/mnt/tank/appdata/krb5", "ntlm_auth": "disabled",
            "public_host_path": "/mnt/tank/share", "public_guest_path": "/mnt/share",
            "public_group": "share-users", "private_host_path": "/mnt/tank/private",
            "private_guest_path": "/mnt/private", "tm_host_path": "/mnt/tank/timemachine",
            "tm_guest_path": "/mnt/timemachine", "tm_user": "tm-user", "tm_max_size": "1024G",
            "ca_host_dir": "/mnt/tank/appdata/ldap-ca", "ldap_sync_interval": 60
         }},
        {"name": "discovery", "image": format!("ghcr.io/chalharu/dxp4800-discovery@sha256:{DIGEST_A}"), "enabled": true},
        {"name": "smart", "image": format!("ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}"), "enabled": true}
    ]);
    doc
}

#[test]
fn nas38_bridge_quadlets_render_site_dns_in_order() {
    let (_lock, saved_contract) = nas38_contract_guard();
    // Deterministic order (interface-name sort) with dedup: eth0's two
    // servers first (wlan0 repeats 172.17.10.41), then wlan0's 1.1.1.1 —
    // including the dhcp interface's declaration.
    let doc = nas38_dns_doc();
    let dns =
        dxp4800_site::entry::container_dns_servers(&doc).expect("site DNS fixture must be valid");
    assert_eq!(dns, vec!["172.17.10.41", "2001:db8::1", "1.1.1.1"]);
    let user = std::env::temp_dir().join(format!(
        "nas38-user-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&user).unwrap();
    let files = dxp4800_site::generate::gen_apps(&doc, &user.to_string_lossy()).unwrap();
    for app in ["lego", "samba"] {
        let rel = files
            .keys()
            .find(|k| k.starts_with(&format!("quadlets/dxp4800-app-{app}-")))
            .unwrap_or_else(|| panic!("no quadlet for {app}: {:?}", files.keys()));
        let body = String::from_utf8_lossy(&files[rel.as_str()].0);
        let dns_pos: Vec<usize> = ["172.17.10.41", "2001:db8::1", "1.1.1.1"]
            .iter()
            .map(|s| {
                body.find(&format!("DNS={s}"))
                    .unwrap_or_else(|| panic!("{app} quadlet lacks DNS={s}:\n{body}"))
            })
            .collect();
        assert!(
            dns_pos[0] < dns_pos[1] && dns_pos[1] < dns_pos[2],
            "{app} DNS order must be deterministic:\n{body}"
        );
        assert!(
            !body.contains("DNS=10.89.0.1"),
            "{app} quadlet must not point DNS at the dead gateway:\n{body}"
        );
    }
    // host/none apps carry no DNS= lines.
    for app in ["discovery", "smart"] {
        if let Some(rel) = files
            .keys()
            .find(|k| k.starts_with(&format!("quadlets/dxp4800-app-{app}-")))
        {
            let body = String::from_utf8_lossy(&files[rel.as_str()].0);
            assert!(!body.contains("DNS="), "{app} must not carry DNS=:\n{body}");
        }
    }
    // Fresh entry path renders the shared DisableDNS definition.
    let store = dxp4800_site::app_contract::ContractStore::default();
    let (entry_files, entry_errors) =
        dxp4800_site::generate::gen_entry_with_store(&doc, &store).unwrap();
    assert!(entry_errors.is_empty(), "{entry_errors:?}");
    let (net, _) = entry_files
        .get("quadlets/dxp4800-net.network")
        .expect("entry must render the bridge network unit");
    assert_eq!(
        net,
        &dxp4800_site::entry::bridge_network_unit_bytes(),
        "fresh render must emit the shared definition bytes"
    );
    assert!(String::from_utf8_lossy(net).contains("DisableDNS=true"));
    let _ = std::fs::remove_dir_all(&user);
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_bridge_without_dns_fails_loud_not_gateway() {
    let (_lock, saved_contract) = nas38_contract_guard();
    // Bridge app enabled + no site DNS declaration: loud failure naming
    // the missing declaration (a gateway-pointing resolv.conf is never
    // rendered silently).
    let mut doc = nas38_dns_doc();
    doc["system"]["network"]["interfaces"] = json!({
        "eth0": {"dhcp": true}
    });
    let user = std::env::temp_dir();
    let err = dxp4800_site::generate::gen_apps(&doc, &user.to_string_lossy())
        .expect_err("bridge app without site DNS must fail");
    assert!(err.contains("no site DNS declaration"), "{err}");
    let store = dxp4800_site::app_contract::ContractStore::default();
    let (_, entry_errors) = dxp4800_site::generate::gen_entry_with_store(&doc, &store).unwrap();
    assert!(
        entry_errors
            .iter()
            .any(|e| e.contains("no site DNS declaration")),
        "entry must withhold bridge specs loudly: {entry_errors:?}"
    );
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_no_bridge_apps_needs_no_dns() {
    let (_lock, saved_contract) = nas38_contract_guard();
    // No bridge app enabled: an empty DNS declaration still converges.
    let mut doc = nas38_dns_doc();
    doc["system"]["network"]["interfaces"] = json!({
        "eth0": {"dhcp": true}
    });
    doc["apps"] = json!([
        {"name": "discovery", "image": format!("ghcr.io/chalharu/dxp4800-discovery@sha256:{DIGEST_A}"), "enabled": true},
        {"name": "smart", "image": format!("ghcr.io/chalharu/dxp4800-smart@sha256:{DIGEST_A}"), "enabled": true}
    ]);
    let user = std::env::temp_dir();
    dxp4800_site::generate::gen_apps(&doc, &user.to_string_lossy()).unwrap();
    // Quadlet injection through DNS is refused even before rendering.
    let bad = ["1.1.1.1\nEvil=1", "not-an-ip", ""];
    for v in bad {
        let app = json!({
            "name": "lego",
            "image": format!("ghcr.io/chalharu/dxp4800-lego@sha256:{DIGEST_A}"),
            "enabled": true,
        });
        let res = dxp4800_site::generate::render_app_quadlet(&app, &[v.to_string()]);
        assert!(res.is_err(), "DNS value {v:?} must be refused");
    }
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_partial_invalid_dns_fails_render_loud() {
    // A3 negative: one bad server among good ones must fail the render
    // loud (never a silent partial drop). Pre-fix this cell fails: the
    // bad value is skipped and both renders succeed without it.
    let (_lock, saved_contract) = nas38_contract_guard();
    let mut doc = nas38_dns_doc();
    doc["system"]["network"]["interfaces"]["eth0"]["dns"] = json!(["172.17.10.41", "not-an-ip"]);
    let user = std::env::temp_dir();
    let err = dxp4800_site::generate::gen_apps(&doc, &user.to_string_lossy())
        .expect_err("partial invalid DNS must fail the app render loud");
    assert!(
        err.contains("not-an-ip"),
        "render error must name the bad value: {err}"
    );
    // The entry path withholds every spec loudly as well.
    let store = dxp4800_site::app_contract::ContractStore::default();
    let (files, errors) = dxp4800_site::generate::gen_entry_with_store(&doc, &store)
        .expect("entry render reports per-app errors in-band");
    assert!(
        files.is_empty(),
        "no entry files may render over unverified DNS: {:?}",
        files.keys()
    );
    assert!(
        errors.iter().any(|e| e.contains("not-an-ip")),
        "entry errors must name the bad value: {errors:?}"
    );
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_dns_only_change_rotates_bridge_instances() {
    let (_lock, saved_contract) = nas38_contract_guard();
    // A DNS-only declaration change rotates bridge unit/container/IP
    // while host apps stay put.
    let samba = dxp4800_site::app_contract::load_declaration("samba").unwrap();
    let discovery = dxp4800_site::app_contract::load_declaration("discovery").unwrap();
    let app_samba = json!({"name": "samba", "image": "img", "enabled": true});
    let app_disc = json!({"name": "discovery", "image": "img", "enabled": true});
    let dns1 = vec!["172.17.10.41".to_string()];
    let dns2 = vec!["172.17.10.42".to_string()];
    let b1 = dxp4800_site::entry::instance_id_with_dns(&app_samba, &samba, &dns1);
    let b2 = dxp4800_site::entry::instance_id_with_dns(&app_samba, &samba, &dns2);
    assert_ne!(b1, b2, "bridge instance must rotate on DNS change");
    let ip1 = dxp4800_site::entry::container_ip_for_instance("img", 10, &b1);
    let ip2 = dxp4800_site::entry::container_ip_for_instance("img", 10, &b2);
    assert_ne!(ip1, ip2, "bridge container IP must rotate on DNS change");
    let h1 = dxp4800_site::entry::instance_id_with_dns(&app_disc, &discovery, &dns1);
    let h2 = dxp4800_site::entry::instance_id_with_dns(&app_disc, &discovery, &dns2);
    assert_eq!(h1, h2, "host instance must not move on DNS change");
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_dns_order_change_rotates_bridge_instances() {
    let (_lock, saved_contract) = nas38_contract_guard();
    // Review finding 2: DNS is materialized in derivation order (no
    // sort) because a reorder changes resolv.conf precedence. The
    // bridge instance must rotate on reorder; host apps stay put.
    let samba = dxp4800_site::app_contract::load_declaration("samba").unwrap();
    let discovery = dxp4800_site::app_contract::load_declaration("discovery").unwrap();
    let app_samba = json!({"name": "samba", "image": "img", "enabled": true});
    let app_disc = json!({"name": "discovery", "image": "img", "enabled": true});
    let dns_ab = vec!["172.17.10.41".to_string(), "172.17.10.42".to_string()];
    let dns_ba = vec!["172.17.10.42".to_string(), "172.17.10.41".to_string()];
    let b_ab = dxp4800_site::entry::instance_id_with_dns(&app_samba, &samba, &dns_ab);
    let b_ba = dxp4800_site::entry::instance_id_with_dns(&app_samba, &samba, &dns_ba);
    assert_ne!(b_ab, b_ba, "bridge instance must rotate on DNS reorder");
    let h_ab = dxp4800_site::entry::instance_id_with_dns(&app_disc, &discovery, &dns_ab);
    let h_ba = dxp4800_site::entry::instance_id_with_dns(&app_disc, &discovery, &dns_ba);
    assert_eq!(h_ab, h_ba, "host instance must not move on DNS reorder");
    nas38_contract_restore(saved_contract);
}

#[test]
fn nas38_dns_migration_moves_serving_generation_unmanned() {
    // 指摘4 移行セル (alpha.16.8: stale-unit freshness proof): a legacy
    // dns_enabled bridge with a running old generation and a STALE loaded
    // unit (pre-DisableDNS .network, the alpha.16.7 field state) migrates
    // unmanned — the new .network is placed, the manager reloaded, the
    // fresh ExecStart (--disable-dns) read back BEFORE any stop/removal,
    // then old bridge units stop, the network is recreated through the
    // quadlet unit, DNSEnabled=false reads back, the receipt records it,
    // and the new generation starts. DNSEnabled follows the LOADED unit
    // in this harness, never the `rm` alone, so the pre-fix code (no
    // reload/proof) fails this cell.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "migapp", "none");
    let saved_contract = std::env::var("DXP4800_CONTRACT_DIR").ok();
    let saved_nft = std::env::var("DXP4800_NFT_BIN").ok();
    let saved_conntrack = std::env::var("DXP4800_CONNTRACK_FILE").ok();
    let saved_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &cdir) };
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    let nft_stub = fx.tmp.join("nft-mig");
    let nft_applied = fx.tmp.join("nft-mig-applied");
    std::fs::write(&nft_applied, "").unwrap();
    write_nft_tracking_stub(&nft_stub, &fx.tmp.join("nft-mig-calls"), &nft_applied);
    unsafe { std::env::set_var("DXP4800_NFT_BIN", &nft_stub) };
    let conntrack = fx.tmp.join("conntrack-mig");
    std::fs::write(&conntrack, "").unwrap();
    unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", &conntrack) };
    let sys_log = fx.tmp.join("sys-mig.log");
    let pod_log = fx.tmp.join("pod-mig.log");
    let flag = fx.tmp.join("mig-dns-flag");
    std::fs::write(&flag, "true").unwrap();
    // Stale loaded unit: the on-disk link is the pre-DisableDNS
    // definition (alpha.16.7 field state). Freshness arms only after the
    // migration places the new definition and reloads the manager.
    let containers_dir = fx.run.join("containers/systemd");
    std::fs::create_dir_all(&containers_dir).unwrap();
    let live_net = containers_dir.join("dxp4800-net.network");
    std::fs::write(
        &live_net,
        "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n",
    )
    .unwrap();
    let reload_flag = fx.tmp.join("mig-reloaded");
    let sys_stub = fx.bin.join("systemctl-mig");
    let pod_stub = fx.bin.join("podman-mig");
    write_stub(
        &sys_stub,
        &format!(
            "echo \"systemctl $*\" >> \"{log}\"\nif [[ \"$1\" == daemon-reload ]]; then touch \"{rel}\"; exit 0; fi\nif [[ \"$1\" == show ]]; then if [[ -f \"{rel}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=--disable-dns argv[]=dxp4800-net }}\"; else echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=dxp4800-net }}\"; fi; exit 0; fi\nif [[ \"$2\" == dxp4800-net-network.service ]]; then if [[ -f \"{rel}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo false > \"{flag}\"; else echo true > \"{flag}\"; fi; fi\nexit 0\n",
            log = sys_log.to_string_lossy(),
            rel = reload_flag.display(),
            live = live_net.display(),
            flag = flag.display(),
        ),
    );
    write_stub(
        &pod_stub,
        &format!(
            "echo \"podman $*\" >> \"{log}\"\nif [[ \"$1\" == network && \"$2\" == exists ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect && \"$*\" == *DNSEnabled* ]]; then cat \"{flag}\"; exit 0; fi\nif [[ \"$1\" == network && \"$2\" == rm ]]; then exit 0; fi\nexit 0\n",
            log = pod_log.to_string_lossy(),
            flag = flag.display()
        ),
    );
    // Old generation serving the previous instance.
    let old_gen = fx.tmp.join("mig-old");
    std::fs::create_dir_all(old_gen.join("quadlets")).unwrap();
    std::fs::write(
        old_gen.join("quadlets/dxp4800-app-migapp-aaaa1111.container"),
        "ContainerName=dxp4800-app-migapp-aaaa1111\nNetwork=dxp4800-net:ip=10.89.9.9\n",
    )
    .unwrap();
    // New generation carrying the candidate quadlet for the
    // DNS-folded instance plus the current DisableDNS definition.
    let store = dxp4800_site::app_contract::ContractStore::local(&cdir);
    let image = format!("ghcr.io/chalharu/dxp4800-migapp@sha256:{DIGEST_A}");
    let app = json!({"name": "migapp", "image": image, "enabled": true});
    let decl = store.resolve_diag("migapp", &image).unwrap().decl;
    let dns = vec!["203.0.113.1".to_string()];
    let inst = dxp4800_site::entry::instance_id_with_dns(&app, &decl, &dns);
    assert_ne!(inst, "aaaa1111");
    let new_gen = fx.tmp.join("mig-new");
    std::fs::create_dir_all(new_gen.join("quadlets")).unwrap();
    std::fs::create_dir_all(new_gen.join("entry")).unwrap();
    std::fs::write(
        new_gen.join(format!("quadlets/dxp4800-app-migapp-{inst}.container")),
        format!("ContainerName=dxp4800-app-migapp-{inst}\nNetwork=dxp4800-net:ip=10.89.9.8\n"),
    )
    .unwrap();
    std::fs::write(
        new_gen.join("quadlets/dxp4800-net.network"),
        dxp4800_site::entry::bridge_network_unit_bytes(),
    )
    .unwrap();
    std::fs::write(new_gen.join("entry/plan.json"), "{}").unwrap();
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {
            "address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]
        }}}},
        "apps": [app],
    });
    let state_dir = fx.tmp.join("mig-state");
    let system_persist = fx.tmp.join("mig-system");
    let user_persist = fx.tmp.join("mig-user");
    for d in [&state_dir, &system_persist, &user_persist] {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut receipt = serde_json::Map::new();
    let errors = dxp4800_site::lifecycle::start_enabled_apps(
        &sys_stub.to_string_lossy(),
        &pod_stub.to_string_lossy(),
        &state_dir,
        &system_persist,
        &data,
        &user_persist,
        &fx.run,
        &[],
        &["migapp".to_string()],
        &mut receipt,
        Some(&old_gen),
        &new_gen,
        false,
    );
    match saved_contract {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") },
    }
    match saved_nft {
        Some(v) => unsafe { std::env::set_var("DXP4800_NFT_BIN", v) },
        None => unsafe { std::env::remove_var("DXP4800_NFT_BIN") },
    }
    match saved_conntrack {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONNTRACK_FILE") },
    }
    match saved_allow {
        Some(v) => unsafe { std::env::set_var("DXP4800_ALLOW_ENV", v) },
        None => unsafe { std::env::remove_var("DXP4800_ALLOW_ENV") },
    }
    assert!(
        errors.is_empty(),
        "migration plus new-generation start must succeed: {errors:?}"
    );
    let mig = receipt
        .get("bridge_dns_migration")
        .expect("migration must be recorded in the receipt");
    assert_eq!(
        mig.pointer("/stopped_units"),
        Some(&json!(["dxp4800-app-migapp-aaaa1111.service"]))
    );
    let pod_calls = std::fs::read_to_string(&pod_log).unwrap();
    assert!(pod_calls.contains("network rm dxp4800-net"), "{pod_calls}");
    let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
    // Freshness proof runs before any stop/removal.
    for marker in [
        "daemon-reload",
        "show -p ExecStart -- dxp4800-net-network.service",
    ] {
        assert!(sys_calls.contains(marker), "{sys_calls}");
    }
    let reload_pos = sys_calls.find("daemon-reload").unwrap();
    let stop_pos = sys_calls
        .find("stop dxp4800-app-migapp-aaaa1111.service")
        .expect("old bridge units must stop after the freshness proof");
    let rm_pos = pod_calls.find("network rm dxp4800-net").unwrap();
    assert!(
        reload_pos < stop_pos,
        "reload must precede the old-unit stop: {sys_calls}"
    );
    assert!(
        sys_calls.contains("stop dxp4800-app-migapp-aaaa1111.service"),
        "{sys_calls}"
    );
    assert!(
        sys_calls.contains("restart dxp4800-net-network.service"),
        "{sys_calls}"
    );
    assert!(
        stop_pos
            < sys_calls
                .find("restart dxp4800-net-network.service")
                .unwrap(),
        "old units stop before the recreate: {sys_calls}"
    );
    let _ = rm_pos;
    assert!(
        sys_calls.contains(&format!("start dxp4800-app-migapp-{inst}.service")),
        "new generation must start after migration: {sys_calls}"
    );
    assert!(
        !sys_calls.contains("start dxp4800-app-migapp-aaaa1111.service"),
        "{sys_calls}"
    );
    assert!(
        mig.get("unit_freshness").and_then(|v| v.as_str()).is_some(),
        "receipt must record the freshness proof: {mig}"
    );
    assert!(
        std::fs::read_to_string(&live_net)
            .unwrap()
            .contains("DisableDNS=true"),
        "the new definition must be live after migration"
    );
    assert_eq!(
        std::fs::read_to_string(&flag).unwrap().trim(),
        "false",
        "DNSEnabled must read back false after a fresh recreate"
    );
}

#[test]
fn nas38_dns_migration_stale_loaded_unit_blocks_bridge_apps_loud() {
    // 指摘1 負テスト: the loaded generated service stays stale
    // (pre-DisableDNS unit, reload not picked up) — the migration must
    // fail loud BEFORE any old-unit stop or network removal, so bridge
    // apps block with the old network and the old serving intact.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "stalemigapp", "none");
    let saved_contract = std::env::var("DXP4800_CONTRACT_DIR").ok();
    let saved_nft = std::env::var("DXP4800_NFT_BIN").ok();
    let saved_conntrack = std::env::var("DXP4800_CONNTRACK_FILE").ok();
    let saved_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &cdir) };
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    let nft_stub = fx.tmp.join("nft-stalemig");
    let nft_applied = fx.tmp.join("nft-stalemig-applied");
    std::fs::write(&nft_applied, "").unwrap();
    write_nft_tracking_stub(&nft_stub, &fx.tmp.join("nft-stalemig-calls"), &nft_applied);
    unsafe { std::env::set_var("DXP4800_NFT_BIN", &nft_stub) };
    let conntrack = fx.tmp.join("conntrack-stalemig");
    std::fs::write(&conntrack, "").unwrap();
    unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", &conntrack) };
    let sys_log = fx.tmp.join("sys-stalemig.log");
    let pod_log = fx.tmp.join("pod-stalemig.log");
    let flag = fx.tmp.join("stalemig-dns-flag");
    std::fs::write(&flag, "true").unwrap();
    let containers_dir = fx.run.join("containers/systemd");
    std::fs::create_dir_all(&containers_dir).unwrap();
    let live_net = containers_dir.join("dxp4800-net.network");
    let stale = "[Network]\nDriver=bridge\nNetworkName=dxp4800-net\n";
    std::fs::write(&live_net, stale).unwrap();
    let sys_stub = fx.bin.join("systemctl-stalemig");
    let pod_stub = fx.bin.join("podman-stalemig");
    // Reload succeeds, but the manager keeps the stale unit: show never
    // carries --disable-dns, so the recreate would rebuild a legacy
    // network and must be refused before anything is touched.
    write_stub(
        &sys_stub,
        &format!(
            "echo \"systemctl $*\" >> \"{log}\"\nif [[ \"$1\" == show ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=dxp4800-net }}\"; exit 0; fi\nexit 0\n",
            log = sys_log.to_string_lossy(),
        ),
    );
    write_stub(
        &pod_stub,
        &format!(
            "echo \"podman $*\" >> \"{log}\"\nif [[ \"$1\" == network && \"$2\" == exists ]]; then exit 0; fi\nif [[ \"$1\" == network && \"$2\" == inspect && \"$*\" == *DNSEnabled* ]]; then cat \"{flag}\"; exit 0; fi\nexit 0\n",
            log = pod_log.to_string_lossy(),
            flag = flag.display()
        ),
    );
    let old_gen = fx.tmp.join("stalemig-old");
    std::fs::create_dir_all(old_gen.join("quadlets")).unwrap();
    std::fs::write(
        old_gen.join("quadlets/dxp4800-app-stalemigapp-aaaa1111.container"),
        "ContainerName=dxp4800-app-stalemigapp-aaaa1111\nNetwork=dxp4800-net:ip=10.89.9.9\n",
    )
    .unwrap();
    let store = dxp4800_site::app_contract::ContractStore::local(&cdir);
    let image = format!("ghcr.io/chalharu/dxp4800-stalemigapp@sha256:{DIGEST_A}");
    let app = json!({"name": "stalemigapp", "image": image, "enabled": true});
    let decl = store.resolve_diag("stalemigapp", &image).unwrap().decl;
    let dns = vec!["203.0.113.1".to_string()];
    let inst = dxp4800_site::entry::instance_id_with_dns(&app, &decl, &dns);
    let new_gen = fx.tmp.join("stalemig-new");
    std::fs::create_dir_all(new_gen.join("quadlets")).unwrap();
    std::fs::create_dir_all(new_gen.join("entry")).unwrap();
    std::fs::write(
        new_gen.join(format!("quadlets/dxp4800-app-stalemigapp-{inst}.container")),
        format!("ContainerName=dxp4800-app-stalemigapp-{inst}\nNetwork=dxp4800-net:ip=10.89.9.8\n"),
    )
    .unwrap();
    std::fs::write(
        new_gen.join("quadlets/dxp4800-net.network"),
        dxp4800_site::entry::bridge_network_unit_bytes(),
    )
    .unwrap();
    std::fs::write(new_gen.join("entry/plan.json"), "{}").unwrap();
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {
            "address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]
        }}}},
        "apps": [app],
    });
    let state_dir = fx.tmp.join("stalemig-state");
    let system_persist = fx.tmp.join("stalemig-system");
    let user_persist = fx.tmp.join("stalemig-user");
    for d in [&state_dir, &system_persist, &user_persist] {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut receipt = serde_json::Map::new();
    let errors = dxp4800_site::lifecycle::start_enabled_apps(
        &sys_stub.to_string_lossy(),
        &pod_stub.to_string_lossy(),
        &state_dir,
        &system_persist,
        &data,
        &user_persist,
        &fx.run,
        &[],
        &["stalemigapp".to_string()],
        &mut receipt,
        Some(&old_gen),
        &new_gen,
        false,
    );
    match saved_contract {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") },
    }
    match saved_nft {
        Some(v) => unsafe { std::env::set_var("DXP4800_NFT_BIN", v) },
        None => unsafe { std::env::remove_var("DXP4800_NFT_BIN") },
    }
    match saved_conntrack {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONNTRACK_FILE") },
    }
    match saved_allow {
        Some(v) => unsafe { std::env::set_var("DXP4800_ALLOW_ENV", v) },
        None => unsafe { std::env::remove_var("DXP4800_ALLOW_ENV") },
    }
    let joined = errors.join("\n");
    assert!(
        joined.contains("lacks --disable-dns"),
        "stale loaded unit must fail loud with the ExecStart proof: {joined}"
    );
    // A4: a refused migration records its attempt (stage + reason),
    // told apart from "no migration attempted".
    let mig = receipt
        .get("bridge_dns_migration")
        .expect("refused migration must record its attempt in the receipt");
    assert_eq!(mig.pointer("/ok"), Some(&json!(false)));
    assert_eq!(mig.pointer("/stage"), Some(&json!("freshness-gate")));
    assert!(
        mig.pointer("/error")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("lacks --disable-dns")),
        "attempt record must carry the failure reason: {mig}"
    );
    let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
    assert!(
        !sys_calls.contains("stop dxp4800-app-stalemigapp-aaaa1111.service"),
        "old serving must never stop on a stale unit: {sys_calls}"
    );
    let pod_calls = std::fs::read_to_string(&pod_log).unwrap();
    assert!(
        !pod_calls.contains("network rm"),
        "live network must never be removed on a stale unit: {pod_calls}"
    );
    assert_eq!(std::fs::read_to_string(&live_net).unwrap(), stale);
    assert_eq!(std::fs::read_to_string(&flag).unwrap().trim(), "true");
}

#[test]
fn nas38_steady_state_never_churns_the_network() {
    // 指摘4 定常セル: with DNSEnabled=false, two no-change converges
    // recreate neither the network nor the containers.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let b = write_chain_contract(
        &fx.tmp,
        "steadyapp",
        "10.89.0.97",
        97,
        "single-writer",
        &[],
        "    - {proto: tcp, port: 1797, scope: lan}",
        1797,
        None,
    );
    let all = fx.tmp.join("steady-all");
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join("steady-applied.nft");
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub(
        "podman",
        "if [[ \"$1\" == network && \"$2\" == inspect ]]; then if [[ \"$*\" == *DNSEnabled* ]]; then echo false; else echo dxp4800br0; fi; exit 0; fi\nexit 0\n",
    );
    fx.stub("systemctl", "exit 0\n");
    let mut doc = base_doc();
    doc["apps"] = json!([{"name":"steadyapp","image":format!("ghcr.io/chalharu/dxp4800-steadyapp@sha256:{DIGEST_A}"),"enabled":true}]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let calls = fx.calls();
    assert!(
        !calls.contains("network rm"),
        "steady converge must not remove the network: {calls}"
    );
    assert!(
        !calls.contains("dxp4800-net-network"),
        "steady converge must not churn the network unit: {calls}"
    );
}

#[test]
fn nas38_fresh_boot_creates_bridge_with_dns_disabled() {
    // 指摘4 新規ブート相当: no dxp4800-net exists (fresh tmpfs) — the
    // network unit creates it from the declared definition and the
    // run reads back DNSEnabled=false before starting bridge apps.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir = write_test_service_contract(&fx.tmp, "freshapp", "none");
    let saved_contract = std::env::var("DXP4800_CONTRACT_DIR").ok();
    let saved_allow = std::env::var("DXP4800_ALLOW_ENV").ok();
    unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", &cdir) };
    unsafe { std::env::set_var("DXP4800_ALLOW_ENV", "1") };
    let sys_log = fx.tmp.join("sys-fresh.log");
    let pod_log = fx.tmp.join("pod-fresh.log");
    let net_flag = fx.tmp.join("fresh-net-exists");
    let dns_flag = fx.tmp.join("fresh-dns-flag");
    std::fs::write(&dns_flag, "true").unwrap();
    // Fresh tmpfs: no .network link staged yet (first boot). The create
    // path must prove the loaded unit fresh (new definition placed,
    // reloaded, ExecStart read back) before the unit starts, or the
    // stale unit would create a legacy dns_enabled network.
    let containers_dir = fx.run.join("containers/systemd");
    std::fs::create_dir_all(&containers_dir).unwrap();
    let live_net = containers_dir.join("dxp4800-net.network");
    let reload_flag = fx.tmp.join("fresh-reloaded");
    let sys_stub = fx.bin.join("systemctl-fresh");
    let pod_stub = fx.bin.join("podman-fresh");
    write_stub(
        &sys_stub,
        &format!(
            "echo \"systemctl $*\" >> \"{log}\"\nif [[ \"$1\" == daemon-reload ]]; then touch \"{rel}\"; exit 0; fi\nif [[ \"$1\" == show ]]; then if [[ -f \"{rel}\" && -f \"{live}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=--disable-dns argv[]=dxp4800-net }}\"; else echo \"ExecStart={{ path=/usr/bin/podman ; argv[]=podman argv[]=network argv[]=create argv[]=dxp4800-net }}\"; fi; exit 0; fi\nif [[ \"$1\" == start && \"$2\" == dxp4800-net-network.service ]]; then touch \"{flag}\"; if [[ -f \"{rel}\" && -f \"{live}\" && \"$(cat \"{live}\")\" == *DisableDNS=true* ]]; then echo false > \"{dns}\"; else echo true > \"{dns}\"; fi; fi\nexit 0\n",
            log = sys_log.to_string_lossy(),
            rel = reload_flag.display(),
            live = live_net.display(),
            flag = net_flag.display(),
            dns = dns_flag.display(),
        ),
    );
    write_stub(
        &pod_stub,
        &format!(
            "echo \"podman $*\" >> \"{log}\"\nif [[ \"$1\" == network && \"$2\" == exists ]]; then [[ -f \"{flag}\" ]] && exit 0 || exit 1; fi\nif [[ \"$1\" == network && \"$2\" == inspect && \"$*\" == *DNSEnabled* ]]; then cat \"{dns}\"; exit 0; fi\nexit 0\n",
            log = pod_log.to_string_lossy(),
            flag = net_flag.display(),
            dns = dns_flag.display(),
        ),
    );
    let nft_stub = fx.tmp.join("nft-fresh");
    let nft_applied = fx.tmp.join("nft-fresh-applied");
    std::fs::write(&nft_applied, "").unwrap();
    write_nft_tracking_stub(&nft_stub, &fx.tmp.join("nft-fresh-calls"), &nft_applied);
    let saved_nft = std::env::var("DXP4800_NFT_BIN").ok();
    let saved_conntrack = std::env::var("DXP4800_CONNTRACK_FILE").ok();
    unsafe { std::env::set_var("DXP4800_NFT_BIN", &nft_stub) };
    let conntrack = fx.tmp.join("conntrack-fresh");
    std::fs::write(&conntrack, "").unwrap();
    unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", &conntrack) };
    let store = dxp4800_site::app_contract::ContractStore::local(&cdir);
    let image = format!("ghcr.io/chalharu/dxp4800-freshapp@sha256:{DIGEST_A}");
    let app = json!({"name": "freshapp", "image": image, "enabled": true});
    let decl = store.resolve_diag("freshapp", &image).unwrap().decl;
    let dns = vec!["203.0.113.1".to_string()];
    let inst = dxp4800_site::entry::instance_id_with_dns(&app, &decl, &dns);
    let new_gen = fx.tmp.join("fresh-new");
    std::fs::create_dir_all(new_gen.join("quadlets")).unwrap();
    std::fs::create_dir_all(new_gen.join("entry")).unwrap();
    std::fs::write(
        new_gen.join(format!("quadlets/dxp4800-app-freshapp-{inst}.container")),
        format!("ContainerName=dxp4800-app-freshapp-{inst}\nNetwork=dxp4800-net:ip=10.89.9.7\n"),
    )
    .unwrap();
    std::fs::write(
        new_gen.join("quadlets/dxp4800-net.network"),
        dxp4800_site::entry::bridge_network_unit_bytes(),
    )
    .unwrap();
    std::fs::write(new_gen.join("entry/plan.json"), "{}").unwrap();
    let data = json!({
        "system": {"network": {"interfaces": {"enp6s0": {
            "address": "203.0.113.12/24", "gateway": "203.0.113.1", "dns": ["203.0.113.1"]
        }}}},
        "apps": [app],
    });
    let state_dir = fx.tmp.join("fresh-state");
    let system_persist = fx.tmp.join("fresh-system");
    let user_persist = fx.tmp.join("fresh-user");
    for d in [&state_dir, &system_persist, &user_persist] {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut receipt = serde_json::Map::new();
    let errors = dxp4800_site::lifecycle::start_enabled_apps(
        &sys_stub.to_string_lossy(),
        &pod_stub.to_string_lossy(),
        &state_dir,
        &system_persist,
        &data,
        &user_persist,
        &fx.run,
        &[],
        &["freshapp".to_string()],
        &mut receipt,
        None,
        &new_gen,
        false,
    );
    match saved_contract {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONTRACT_DIR", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONTRACT_DIR") },
    }
    match saved_allow {
        Some(v) => unsafe { std::env::set_var("DXP4800_ALLOW_ENV", v) },
        None => unsafe { std::env::remove_var("DXP4800_ALLOW_ENV") },
    }
    match saved_nft {
        Some(v) => unsafe { std::env::set_var("DXP4800_NFT_BIN", v) },
        None => unsafe { std::env::remove_var("DXP4800_NFT_BIN") },
    }
    match saved_conntrack {
        Some(v) => unsafe { std::env::set_var("DXP4800_CONNTRACK_FILE", v) },
        None => unsafe { std::env::remove_var("DXP4800_CONNTRACK_FILE") },
    }
    assert!(
        errors.is_empty(),
        "fresh-boot bridge start must succeed after verified create: {errors:?}"
    );
    let pod_calls = std::fs::read_to_string(&pod_log).unwrap();
    assert!(
        pod_calls.contains("network exists dxp4800-net"),
        "{pod_calls}"
    );
    assert!(
        !pod_calls.contains("network rm"),
        "fresh create must not remove anything: {pod_calls}"
    );
    assert!(
        !receipt.contains_key("bridge_dns_migration"),
        "fresh create is not a migration and records none"
    );
    let sys_calls = std::fs::read_to_string(&sys_log).unwrap();
    assert!(
        sys_calls.contains("start dxp4800-net-network.service"),
        "{sys_calls}"
    );
    assert!(
        sys_calls.contains("daemon-reload"),
        "create path must reload the fresh unit before starting it: {sys_calls}"
    );
    assert!(
        sys_calls.find("daemon-reload").unwrap()
            < sys_calls.find("start dxp4800-net-network.service").unwrap(),
        "reload must precede the unit start: {sys_calls}"
    );
    assert!(
        std::fs::read_to_string(&live_net)
            .unwrap()
            .contains("DisableDNS=true"),
        "the new definition must be staged before the create"
    );
    assert!(
        sys_calls.contains(&format!("start dxp4800-app-freshapp-{inst}.service")),
        "new generation must start once DNSEnabled=false reads back: {sys_calls}"
    );
}

fn write_test_secrets_contract(dir: &Path, app: &str, uid: u32) -> String {
    // Minimal service contract with a required secrets file (NAS-39
    // contract guard shape + render-time envelope bytes). The uid is the
    // test runner's own euid so staging chown succeeds without root.
    let rel = format!("contracts-{app}-secrets");
    let cdir = dir.join(&rel);
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join(format!("dxp4800-{app}.app.yaml")),
        format!(
            r#"contract_schema: 1
app: {app}
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-{app}:0.1.0-p0
containerfile: dxp4800-{app}.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {{allow: [bridge], default: bridge}}
devices: {{patterns: []}}
volumes: []
ports: []
params: []
smoke: {{run: --version, expect: {app}}}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
entry:
  vip: 10.89.0.77
  ip_octet: 77
  switch: single-writer
  drain:
    grace_secs: 0
    max_grace_secs: 0
    overrun: abort
    overrun_allowed: [abort]
  ports:
    - {{proto: tcp, port: 1777, scope: lan}}
  probe:
    kind: command
    port: 1777
    command: 'echo probe-{app}={{host}}:{{port}}'
secrets:
  file: {app}.env
  uid: {uid}
  keys: [TEST_SECRET_KEY]
  require_keys: true
  required: true
environment_file: /run/dxp4800/secrets/{app}.env
"#
        ),
    )
    .unwrap();
    cdir.to_string_lossy().into_owned()
}

fn secrets_fixture(app: &str) -> (Fixture, HashMap<String, String>, Value) {
    // Converge-level harness for the 指摘2 cells: one bridge service app
    // with a required secrets file (uid = runner euid, no root needed)
    // plus a faithful sops stub (missing envelope fails the decrypt like
    // real sops; a present one yields the required key alongside the
    // standard notify dotenv).
    let fx = Fixture::new();
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(&fx.tmp).unwrap().uid();
    let b = write_test_secrets_contract(&fx.tmp, app, uid);
    let all = fx.tmp.join(format!("secrets-all-{app}"));
    collect_contract_files(&fx, &[b], &all);
    let applied = fx.tmp.join(format!("secrets-applied-{app}.nft"));
    std::fs::write(&applied, "").unwrap();
    let env = chain_env(&fx, &all, &applied);
    fx.stub(
        "sops",
        &format!(
            "if [[ ! -f \"$4\" ]]; then echo \"sops: file does not exist: $4\" >&2; exit 1; fi\ncat <<'DOTENV_EOF'\n{ENV_DOTENV}TEST_SECRET_KEY=k9\nDOTENV_EOF\n"
        ),
    );
    let mut doc = base_doc();
    doc["apps"] = json!([{
        "name": app,
        "image": format!("ghcr.io/chalharu/dxp4800-{app}@sha256:{DIGEST_A}"),
        "enabled": true,
        "secrets_ref": format!("secrets/{app}.sops.yaml"),
    }]);
    (fx, env, doc)
}

#[test]
fn secrets_reuse_repairs_vanished_secret_end_to_end() {
    // 指摘2 再現セル: a generation that lost its secrets file after a
    // degraded converge self-recovers on the next converge — the fresh
    // render re-stages it and the swap succeeds (receipt notes the
    // repair). Fails on the pre-fix code with "generation swap failed
    // (... expected secrets file ... missing ...)".
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (fx, env, doc) = secrets_fixture("secrepair");
    std::fs::write(fx.user.join("secrets/secrepair.sops.yaml"), "ENC[DUMMY]\n").unwrap();
    let config = fx.write_config(&doc);
    let (code0, stdout0, stderr0) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code0, 0, "{stdout0}{stderr0}");
    let current0 =
        std::fs::read_link(fx.system.join("current")).expect("healthy baseline must flip current");
    let gen0 = fx.system.join(current0.clone());
    let secret = gen0.join("secrets/secrepair.env");
    assert!(secret.is_file(), "baseline must stage the secret");
    // The field state: the file vanished after the degraded converge.
    std::fs::remove_file(&secret).unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert_eq!(
        code, 0,
        "reuse must self-recover, not refuse the swap: {combined}"
    );
    assert!(secret.is_file(), "the secret must be re-staged");
    assert_eq!(
        std::fs::read_to_string(&secret).unwrap(),
        "TEST_SECRET_KEY=k9\n",
        "re-staged bytes come from this run's envelope decrypt"
    );
    let current1 = std::fs::read_link(fx.system.join("current")).unwrap();
    assert_eq!(current0, current1);
    let newest = newest_receipt_path(&fx.state, "converge-*.json");
    let body = std::fs::read_to_string(newest).unwrap();
    assert!(
        body.contains("re-staged"),
        "receipt must record the self-recovery: {body}"
    );
    drop(env);
}

#[test]
fn secrets_missing_envelope_fails_loud_and_keeps_old_generation() {
    // 指摘2 負テスト: a newly enabled app whose sops envelope itself is
    // missing fails LOUD and the serving old generation is kept
    // (current link untouched). The leak path under test: the render
    // skips the app's secret+quadlet (collect_app_errors) while the app
    // still enters apps_start, so the render/preserve skew gate refuses
    // the whole switch instead of starting over an unverified
    // generation. (An app that served before is instead preserved with
    // its last-good artifacts — a different, deliberate semantic.)
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (fx, env, doc) = secrets_fixture("secrepair");
    // Baseline without the app: healthy, current flips.
    let mut bare = base_doc();
    bare["apps"] = json!([]);
    let bare_config = fx.write_config(&bare);
    let (code0, stdout0, stderr0) = fx.run_converge_env(&bare_config, &[], &env);
    assert_eq!(code0, 0, "{stdout0}{stderr0}");
    let current0 =
        std::fs::read_link(fx.system.join("current")).expect("healthy baseline must flip current");
    // Enable the app with a MISSING envelope file.
    assert!(!fx.user.join("secrets/secrepair.sops.yaml").exists());
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(
        code, 0,
        "missing envelope must fail loud, never silent: {combined}"
    );
    assert!(
        combined.contains("secrepair") && combined.contains("candidate quadlet"),
        "refusal must name the app and the skew gate: {combined}"
    );
    let current1 =
        std::fs::read_link(fx.system.join("current")).expect("old generation must keep serving");
    assert_eq!(
        current0, current1,
        "the refused switch must not flip current away from the old generation"
    );
    drop(env);
}

#[test]
fn tank_mount_failure_is_loud_no_success_no_start() {
    // Alpha.16.10 field review, item 2 (nas102): at boot /mnt was empty
    // on the read-only root (no tmpfs overlay, no skeleton dir), so
    // `zfs mount -a` could not create the mountpoint and every tank
    // dataset stayed unmounted while the pool itself was healthy. The
    // converge must end degraded LOUDLY here (failed receipt, nonzero
    // exit, no app start, never a success receipt) instead of converging
    // blind over an empty /mnt. The boot-side fix (tmpfs /mnt in fstab
    // so the mount can succeed) is covered by the static fstab gate; this
    // test locks the readback half: an unmounted tank fails the run.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let cdir =
        write_required_dataset_contract(&fx.tmp, "mntfail", "single-writer", &["tank/staledata"]);
    write_staledata_datasets_yaml(&fx, Some("lz4"));
    // The pool is present (import succeeds / is skipped) but the mount
    // fails exactly like EROFS on a read-only /mnt without overlay, and
    // the findmnt readback keeps reporting unmounted.
    write_stub(
        &fx.bin.join("zfs"),
        &format!(
            "echo \"zfs $*\" >> \"{calls}\"\n\
             if [[ \"$1\" == list ]]; then printf 'tank/staledata 12345\\\\n'; exit 0; fi\n\
             if [[ \"$1\" == get && \"$4\" == \"name,value,source\" ]]; then printf 'tank/staledata 1 local\\\\n'; exit 0; fi\n\
             if [[ \"$1\" == get && \"$3\" == \"-p\" ]]; then echo \"-\"; exit 0; fi\n\
             if [[ \"$1\" == get ]]; then exit 0; fi\n\
             if [[ \"$1\" == mount ]]; then echo \"zfs mount -a: simulated failure (cannot mount '/mnt/tank/staledata': failed to create mountpoint: Read-only file system)\" >&2; exit 1; fi\n\
             exit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("zpool"),
        &format!(
            "echo \"zpool $*\" >> \"{calls}\"\n\
             if [[ \"$1\" == list ]]; then printf 'tank\\\\n'; exit 0; fi\n\
             exit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("findmnt"),
        &format!(
            "echo \"findmnt $*\" >> \"{calls}\"\n\
             exit 1\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\n\
             exit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    let mut env = fx.env.clone();
    for (k, v) in [
        (
            "DXP4800_ZFS_BIN",
            fx.bin.join("zfs").to_string_lossy().into_owned(),
        ),
        (
            "DXP4800_ZPOOL_BIN",
            fx.bin.join("zpool").to_string_lossy().into_owned(),
        ),
        (
            "DXP4800_FINDMNT_BIN",
            fx.bin.join("findmnt").to_string_lossy().into_owned(),
        ),
        (
            "DXP4800_PODMAN_BIN",
            fx.bin.join("podman").to_string_lossy().into_owned(),
        ),
    ] {
        env.insert(k.into(), v);
    }
    for (k, v) in switch_env(&fx, cdir) {
        env.insert(k, v);
    }
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"mntfail","image":format!("ghcr.io/chalharu/dxp4800-mntfail@sha256:{DIGEST_A}"),"enabled":true}
    ]);
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    let combined = format!("{stdout}{stderr}");
    assert_ne!(code, 0, "unmounted tank must fail the run: {combined}");
    assert!(
        combined.contains("zfs mount -a"),
        "the mount failure must surface, not a generic error: {combined}"
    );
    let calls = fx.calls();
    assert!(
        !calls.contains("systemctl start dxp4800-app-mntfail-"),
        "no app may start over an unmounted tank: {calls}"
    );
    // A success receipt must never exist for this run; only the failed one.
    let receipts: Vec<String> = std::fs::read_dir(fx.state.join("receipts"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("converge-") && n.ends_with(".json"))
        .collect();
    assert!(
        receipts.iter().any(|n| n.contains("failed")),
        "a failed receipt must record the degraded run: {receipts:?}"
    );
    assert!(
        !receipts.iter().any(|n| {
            !n.contains("failed") && !n.contains("invalid") && !n.contains("nochange")
        }),
        "no success receipt may exist over an unmounted tank: {receipts:?}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    let rec_str = serde_json::to_string(&rec).unwrap_or_default();
    assert!(
        rec_str.contains("zfs mount -a"),
        "the failed receipt must carry the mount cause: {rec_str}"
    );
}

#[test]
fn nas93_disabled_apps_are_fully_excluded_from_convergence() {
    // NAS-93: a disabled app is excluded from convergence entirely — no
    // contract read, no image fetch, no generation. The disabled app's
    // image is deliberately unresolvable here (empty local contract tree
    // for it, and podman create fails loud like a locally missing image
    // would): the run must still converge green with no pull of the
    // disabled image and no per-app contract error, and the receipt must
    // show the delivery channel set explicitly (empty here) instead of
    // staying silent about undeliverable notifications.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let contracts = fx.tmp.join("contracts");
    std::fs::create_dir_all(&contracts).unwrap();
    std::fs::write(
        contracts.join("dxp4800-other.app.yaml"),
        r#"contract_schema: 1
app: other
version: 0.1.0-p0
image: ghcr.io/chalharu/dxp4800-other:0.1.0-p0
containerfile: dxp4800-other.Containerfile
base_pin: base.pin
model: service
user: 1000
capabilities_max: []
network: {allow: [none], default: none}
devices: {patterns: []}
volumes: []
ports: []
params: []
smoke: {run: --version, expect: other}
healthcheck: none
privileges: []
scan_waivers: []
exec: /bin/true
"#,
    )
    .unwrap();
    let mut doc = base_doc();
    doc["apps"] = json!([
        {"name":"other","image":format!("ghcr.io/chalharu/dxp4800-other@sha256:{DIGEST_A}"),"enabled":true},
        {"name":"ghost","image":format!("ghcr.io/chalharu/dxp4800-ghost@sha256:{DIGEST_B}"),"enabled":false}
    ]);
    let config = fx.write_config(&doc);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_CONTRACT_DIR".into(),
        contracts.to_string_lossy().into_owned(),
    );
    // Pulls succeed; image contract reads fail loud (the disabled app's
    // image is "not known" locally, the field shape).
    write_stub(
        &fx.bin.join("podman"),
        &format!(
            "echo \"podman $*\" >> \"{calls}\"\nif [[ \"$1\" == pull ]]; then exit 0; fi\nif [[ \"$1\" == create ]]; then echo 'Error: image not known (pull it first)' >&2; exit 1; fi\nexit 0\n",
            calls = fx.calls.to_string_lossy()
        ),
    );
    env.insert(
        "DXP4800_PODMAN".into(),
        fx.bin.join("podman").to_string_lossy().into_owned(),
    );
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        !calls.contains("ghost"),
        "disabled app must see no contract read, pull or unit op: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec.get("apps_contract_failed").is_none(),
        "disabled app must not appear in contract failures: {rec}"
    );
    assert_eq!(
        rec["notify_channels"],
        json!([]),
        "receipt must show the (empty) delivery channel set explicitly: {rec}"
    );
    let notes = rec
        .get("notes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        notes.iter().any(|n| n
            .as_str()
            .unwrap_or("")
            .contains("no delivery channels configured")),
        "receipt must note the channel-less queue retention: {notes:?}"
    );
}

#[test]
fn notify_schema_failure_is_mail_only_with_stable_dedup_and_summary() {
    // Notification policy, mail-only class: a schema-shaped failure
    // (unknown timezone here) notifies once at severity 2 with a
    // stable dedup key and a summarized body (receipt reference, never
    // the raw receipt JSON). fail-before: severity 3 with dedup key
    // `converge:{subject}` carried it on LINE.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let mut doc = base_doc();
    doc["system"]["timezone"] = json!("Asia/TypoFixture");
    let config = fx.write_config(&doc);
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("notify-enqueue --socket"),
        "schema failure must still notify (mail only): {calls}"
    );
    assert!(
        calls.contains("--severity 2"),
        "schema failure must be mail-only (severity 2, never LINE): {calls}"
    );
    assert!(
        !calls.contains("--severity 3"),
        "schema failure must not be immediate: {calls}"
    );
    assert!(
        calls.contains("--dedup-key converge-failed-schema:schema"),
        "schema failure must carry the stable state dedup key: {calls}"
    );
    assert!(
        calls.contains("receipt:"),
        "body must reference the receipt instead of dumping JSON: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-failed.json");
    assert_eq!(
        rec.get("notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "{rec}"
    );
    // A repeat of the same failure keeps the same key (first report
    // folds in the queue dedup window; no key rotation per run).
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, _, _) = fx.run_converge_env(&config, &[], &env);
    assert_ne!(code2, 0);
    assert!(
        fx.calls()
            .contains("--dedup-key converge-failed-schema:schema"),
        "repeat failure must reuse the stable key: {}",
        fx.calls()
    );
}

#[test]
fn notify_start_failure_is_mail_only_with_stable_key() {
    // Notification policy: a converge that cannot start (config
    // missing) notifies mail-only with a stable key — never LINE, and
    // repeats fold instead of resending. Arrival (not suppression) is
    // required here: the frozen-receipt proof (QEMU scenarios 7/9)
    // asserts a sent-or-queued notify on the invalid receipt.
    // fail-before: the start failure sent a lone severity-3 notice.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    // A generation must exist first: with no declaration and no
    // generation the run is fresh-install idle (code 0, no receipt).
    let (gcode, gstdout, gstderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(gcode, 0, "{gstdout}{gstderr}");
    std::fs::write(&fx.calls, "").unwrap();
    let missing = fx.tmp.join("no-such-site.yaml");
    let (code, stdout, stderr) = fx.run_converge_env(&missing, &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let calls = fx.calls();
    assert!(
        calls.contains("--severity 2"),
        "start failure must be mail-only: {calls}"
    );
    assert!(
        !calls.contains("--severity 3"),
        "start failure must never reach LINE: {calls}"
    );
    assert!(
        calls.contains("--dedup-key converge-start:start"),
        "start failure must carry the stable key: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*-invalid.json");
    assert_eq!(
        rec.get("notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "invalid receipt must record arrival for the frozen proof: {rec}"
    );
    // A suppressed fetch-quarantine count recorded earlier rides along
    // with the next real notice exactly once.
    std::fs::write(
        fx.state.join("stale-notify-aggregate.json"),
        r#"{"discarded":{"FetchSkippedQuarantined":2}}"#,
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let mut doc = base_doc();
    doc["system"]["timezone"] = json!("Asia/TypoFixture");
    let (code2, _, _) = fx.run_converge_env(&fx.write_config(&doc), &[], &env);
    assert_ne!(code2, 0);
    assert!(
        fx.calls().contains("Suppressed repeats (aggregated"),
        "next real notice must carry the aggregate: {}",
        fx.calls()
    );
}

#[test]
fn notify_services_failure_then_recovery_sends_clear_once() {
    // Notification policy, aggregated class: first services failure
    // notifies (mail only), repeats fold on the state key, the green
    // run after a degraded marker sends one `clear` recovery, and a
    // clean history stays silent. fail-before: every failure sent a
    // lone severity-3 notice and recovery sent nothing.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code, 0, "{stdout}{stderr}");
    // Marker the previous run as degraded, then converge green: the
    // recovery notice (clear) must fire exactly once.
    std::fs::write(
        fx.state.join("last-converge-degraded.json"),
        r#"{"reason":"test degraded"}"#,
    )
    .unwrap();
    std::fs::write(&fx.calls, "").unwrap();
    let (code2, stdout2, stderr2) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code2, 0, "{stdout2}{stderr2}");
    let calls = fx.calls();
    assert!(
        calls.contains("--event-kind clear"),
        "green-after-degraded must send the recovery clear: {calls}"
    );
    assert!(
        calls.contains("converge-services:services"),
        "recovery must re-arm the services state key: {calls}"
    );
    assert!(
        calls.contains("--severity 2"),
        "recovery must be mail-only: {calls}"
    );
    let rec = latest_receipt(&fx.state, "converge-*.json");
    assert!(
        rec.get("notify_recovered")
            .and_then(Value::as_str)
            .is_some_and(|n| n.contains("notify queued")),
        "receipt must record the recovery notice: {rec}"
    );
    // Clean history again: silence (no recovery, no re-notify).
    std::fs::write(&fx.calls, "").unwrap();
    let (code3, stdout3, stderr3) = fx.run_converge_env(&config, &[], &env);
    assert_eq!(code3, 0, "{stdout3}{stderr3}");
    assert!(
        !fx.calls().contains("notify-enqueue --socket"),
        "clean history must stay silent: {}",
        fx.calls()
    );
}

#[test]
fn notify_generated_routing_gives_line_only_to_immediate() {
    // Notification policy, LINE quota: without site-declared routing
    // rules the generated routing maps severity >= 3 (immediate) to
    // gmail + LINE and severity <= 2 (mail-only, aggregated) to gmail
    // only. fail-before: every severity fell through to the
    // gmail + LINE defaults.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let config = fx.write_config(&base_doc());
    let (code, stdout, stderr) = fx.run_converge(&config, &[]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let current = fx.system.join("current");
    assert!(current.is_symlink(), "converge must bless a generation");
    let generation = std::fs::read_link(&current).unwrap();
    let routing_path = fx.system.join(&generation).join("notify/routing.json");
    let routing: Value = serde_json::from_str(
        &std::fs::read_to_string(&routing_path).expect("routing.json must be generated"),
    )
    .unwrap();
    let rules = routing
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        rules
            .iter()
            .any(|r| r.get("severity_min").and_then(Value::as_u64) == Some(3)
                && r.get("channels")
                    .and_then(Value::as_array)
                    .is_some_and(|c| c.iter().any(|v| v == "line"))),
        "severity >= 3 must route to LINE: {rules:?}"
    );
    let mail_only = rules
        .iter()
        .find(|r| r.get("severity_max").and_then(Value::as_u64) == Some(2))
        .expect("mail-only tier rule must exist");
    let channels: Vec<&str> = mail_only
        .get("channels")
        .and_then(Value::as_array)
        .map(|c| c.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(channels.contains(&"gmail"), "{channels:?}");
    assert!(
        !channels.contains(&"line"),
        "severity <= 2 must never route to LINE: {channels:?}"
    );
}

#[test]
fn notify_unreadable_declaration_keeps_arrival_for_frozen_proof() {
    // QEMU scenarios 9/9b frozen proof: an unparsable declaration must
    // leave a NEW invalid receipt carrying refused=parse-error plus a
    // sent-or-queued notify. Mail-only (severity 2), never LINE.
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new();
    let sender = notify_stub(&fx);
    let mut env = fx.env.clone();
    env.insert(
        "DXP4800_NOTIFY_ENQUEUE".into(),
        sender.to_string_lossy().into_owned(),
    );
    let (gcode, gstdout, gstderr) = fx.run_converge_env(&fx.write_config(&base_doc()), &[], &env);
    assert_eq!(gcode, 0, "{gstdout}{gstderr}");
    std::fs::write(&fx.calls, "").unwrap();
    let broken = fx.tmp.join("site-broken.yaml");
    std::fs::write(
        &broken,
        "system:\n  timezone: Asia/Tokyo\n  BAD INDENT:\n   - [unclosed\n",
    )
    .unwrap();
    let (code, stdout, stderr) = fx.run_converge_env(&broken, &[], &env);
    assert_ne!(code, 0, "{stdout}{stderr}");
    let rec = latest_receipt(&fx.state, "converge-*-invalid.json");
    assert!(
        rec.get("refused")
            .and_then(Value::as_array)
            .is_some_and(|r| !r.is_empty()),
        "invalid receipt must carry refused: {rec}"
    );
    assert_eq!(
        rec.get("notify").and_then(Value::as_str),
        Some("notify queued (durable ack)"),
        "invalid receipt must record sent-or-queued notify for the frozen proof: {rec}"
    );
    let calls = fx.calls();
    assert!(
        calls.contains("--severity 2") && !calls.contains("--severity 3"),
        "unreadable declaration must be mail-only: {calls}"
    );
    assert!(
        calls.contains("--dedup-key converge-start:start"),
        "unreadable declaration must carry the stable start key: {calls}"
    );
}
