//! Site converger (Rust port of `updater/site_converge.py`).
//!
//! Usage: dxp4800-site-converge --config <site.yaml> [--dry-run]
//!
//! Only the config location is an argument; every site value comes from
//! the YAML. Environment overrides exist for tests and fixed host paths
//! (gated by DXP4800_ALLOW_ENV=1 exactly like the Python tool).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{Map, Value};

pub const PAUSE_FILE: &str = "dxp4800-converge.pause";
pub const DECLARATION_FILE: &str = "declaration.sha";
pub const APPS_FILE: &str = "apps.json";
pub const PENDING_BASE_FILE: &str = "pending-base.json";
pub const REJECTED_BASE_FILE: &str = "rejected-base.json";
pub const TZ_REZONE_PENDING_FILE: &str = "tz-rezone-pending.json";

pub const TZ_STATIC_WALLCLOCK_TIMERS: &[&str] = &[
    "zfs-snapshot-hourly.timer",
    "zfs-snapshot-daily.timer",
    "zfs-snapshot-weekly.timer",
    "zfs-snapshot-monthly.timer",
    "monthly-report.timer",
    "dxp4800-led.timer",
];

pub const TZ_MONOTONIC_ONLY_TIMERS: &[(&str, &str)] = &[
    (
        "dxp4800-tempmon.timer",
        "OnBootSec/OnUnitActiveSec only, no OnCalendar: monotonic clock, TZ-independent",
    ),
    (
        "systemd-tmpfiles-clean.timer",
        "OnBootSec=15min + OnUnitActiveSec=1d, no OnCalendar: monotonic, TZ-independent (statically enabled via the vendor /usr/lib wants link, needs no re-arm)",
    ),
];

// Distro-bundled (Debian package) wall-clock timers as re-zone TARGETS.
// mkosi runs `systemctl preset-all` at build time, and the build gate
// enforces this list against the real built tree post preset-all.
pub const TZ_DISTRO_WALLCLOCK_TARGETS: &[&str] = &[
    "fstrim.timer",
    "dpkg-db-backup.timer",
    "e2scrub_all.timer",
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    // mdadm (image package): monthly array scrub + daily continuation.
    // Installed WantedBy=mdmonitor.service (NOT timers.target) with
    // Also=mdcheck_continue.timer — the *.wants-wide scan covers the
    // mdmonitor.service.wants path that a timers.target-only scan
    // would miss.
    "mdcheck_start.timer",
    "mdcheck_continue.timer",
    "mdmonitor-oneshot.timer",
    "podman-auto-update.timer",
];

pub const TZ_DISTRO_WALLCLOCK_KNOWN: &[(&str, &str)] = &[
    (
        "zfs-scrub-weekly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime discovery",
    ),
    (
        "zfs-scrub-monthly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime discovery",
    ),
    (
        "zfs-trim-weekly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime discovery",
    ),
    (
        "zfs-trim-monthly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime discovery",
    ),
    (
        "mdadm-last-resort@.timer",
        "mdadm companion template: no instance enabled by default; an enabled instance is nudged via runtime discovery",
    ),
    (
        "logrotate.timer",
        "carrier (logrotate) not in the image package set: absent",
    ),
    (
        "man-db.timer",
        "carrier (man-db) not in the image package set: absent",
    ),
    (
        "btrfs-scrub.timer",
        "carrier (btrfsmaintenance) not in the image package set: absent",
    ),
    (
        "btrfs-balance.timer",
        "carrier (btrfsmaintenance) not in the image package set: absent",
    ),
    (
        "btrfs-defrag.timer",
        "carrier (btrfsmaintenance) not in the image package set: absent",
    ),
    (
        "btrfs-trim.timer",
        "carrier (btrfsmaintenance) not in the image package set: absent",
    ),
];

pub const TZ_TIMER_CARRIERS: &[(&str, &str)] = &[
    ("fstrim.timer", "util-linux"),
    ("dpkg-db-backup.timer", "dpkg"),
    ("e2scrub_all.timer", "e2fsprogs"),
    ("apt-daily.timer", "apt"),
    ("apt-daily-upgrade.timer", "apt"),
    ("mdcheck_start.timer", "mdadm"),
    ("mdcheck_continue.timer", "mdadm"),
    ("mdmonitor-oneshot.timer", "mdadm"),
    ("mdadm-last-resort@.timer", "mdadm"),
    ("podman-auto-update.timer", "podman"),
    ("zfs-scrub-weekly@.timer", "zfsutils-linux"),
    ("zfs-scrub-monthly@.timer", "zfsutils-linux"),
    ("zfs-trim-weekly@.timer", "zfsutils-linux"),
    ("zfs-trim-monthly@.timer", "zfsutils-linux"),
    ("systemd-tmpfiles-clean.timer", "systemd"),
    ("logrotate.timer", "logrotate"),
    ("man-db.timer", "man-db"),
    ("btrfs-scrub.timer", "btrfsmaintenance"),
    ("btrfs-balance.timer", "btrfsmaintenance"),
    ("btrfs-defrag.timer", "btrfsmaintenance"),
    ("btrfs-trim.timer", "btrfsmaintenance"),
];

pub const TZ_SKELETON_FETCH_DEFAULT: &str = "dxp4800-site-fetch.timer";

// System enablement roots: every *.wants/*.requires dir under these is
// scanned. On Debian /lib is a symlink to /usr/lib, so the scan visits
// the same tree twice, which is harmless because names merge into a
// set — no realpath dedupe happens here, the set merge is the dedupe.
// [Unit] Wants=/Requires= directives with no on-disk entity are out of scope by design (there is nothing to scan for them). Our site
// generator links into /run/systemd/system/timers.target.wants, which
// is the /run/systemd/system entry below — not an unlisted path.
pub const WANTS_SYSTEM_ROOTS: &[&str] = &[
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
];
pub const WANTS_SUFFIXES: &[&str] = &[".wants", ".requires"];

pub const TZ_TOPMOUNT_PREFIXES: &[&str] = &["tzswap-", "tzflag-", "update-slot-top-"];

/// Host/tool paths, resolved once (ALLOW_ENV-gated exactly like Python).
#[derive(Debug, Clone)]
pub struct Paths {
    pub user_persist: PathBuf,
    pub system_persist: PathBuf,
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    pub version_file: PathBuf,
    pub update_sh: String,
    pub podman: String,
    pub systemctl: String,
    pub timedatectl: String,
    pub early_config: String,
    pub release_base: String,
    pub running_override: Option<String>,
    pub notify_override: Option<String>,
    pub no_reboot: bool,
    pub notify_send: String,
}

pub fn allow_env() -> bool {
    std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
}

fn env_or(key: &str, fallback: &str) -> String {
    if allow_env() {
        std::env::var(key)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    } else {
        fallback.to_string()
    }
}
fn env_path(key: &str, fallback: &str) -> PathBuf {
    PathBuf::from(env_or(key, fallback))
}

pub fn default_paths() -> Paths {
    let notify_send = match std::env::var("DXP4800_NOTIFY_SEND")
        .ok()
        .filter(|v| !v.is_empty())
    {
        Some(v) if allow_env() => v,
        _ => {
            let p = "/usr/libexec/dxp4800/notify-send";
            if allow_env() {
                if let Ok(v) = std::env::var("DXP4800_NOTIFY_SEND") {
                    if !v.is_empty() {
                        v
                    } else if Path::new(p).is_file() && is_executable(p) {
                        p.to_string()
                    } else {
                        String::new()
                    }
                } else if Path::new(p).is_file() && is_executable(p) {
                    p.to_string()
                } else {
                    String::new()
                }
            } else if Path::new(p).is_file() && is_executable(p) {
                p.to_string()
            } else {
                String::new()
            }
        }
    };
    Paths {
        user_persist: env_path("DXP4800_USER_PERSIST", "/persist/user-persist"),
        system_persist: env_path("DXP4800_SYSTEM_PERSIST", "/persist/system-persist"),
        state_dir: env_path("DXP4800_STATE_DIR", "/persist/dxp4800-converge"),
        run_dir: env_path("DXP4800_RUN_DIR", "/run"),
        version_file: env_path("DXP4800_IMAGE_VERSION_FILE", "/etc/dxp4800-version"),
        update_sh: env_or("DXP4800_UPDATE_SH", "/usr/libexec/dxp4800/site/update-slot"),
        podman: env_or("DXP4800_PODMAN_BIN", "podman"),
        systemctl: env_or("DXP4800_SYSTEMCTL_BIN", "systemctl"),
        timedatectl: env_or("DXP4800_TIMEDATECTL_BIN", "timedatectl"),
        early_config: env_or(
            "DXP4800_EARLY_CONFIG_BIN",
            "/usr/libexec/dxp4800/early-config",
        ),
        release_base: env_or(
            "DXP4800_RELEASE_BASE_URL",
            "https://github.com/chalharu/dxp4800-plus-debian-image/releases/download",
        ),
        running_override: if allow_env() {
            std::env::var("DXP4800_RUNNING_RELEASE").ok()
        } else {
            None
        },
        notify_override: if allow_env() {
            std::env::var("DXP4800_NOTIFY_SEND").ok()
        } else {
            None
        },
        no_reboot: std::env::var("DXP4800_NO_REBOOT").as_deref() == Ok("1"),
        notify_send,
    }
}

#[cfg(unix)]
fn is_executable(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &str) -> bool {
    true
}

pub fn log(msg: &str) {
    println!("site-converge: {msg}");
}

pub fn err(msg: &str) {
    eprintln!("site-converge: error: {msg}");
}

pub fn read_state(paths: &Paths, name: &str) -> Option<Value> {
    let path = paths.state_dir.join(name);
    if !path.is_file() {
        return None;
    }
    serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()
}

pub fn write_state(paths: &Paths, name: &str, obj: &Value) {
    let _ = std::fs::create_dir_all(&paths.state_dir);
    let tmp = paths
        .state_dir
        .join(format!(".{name}.{}", std::process::id()));
    let text = dxp4800_core::json_sorted_string(obj);
    if let Ok(mut fh) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
    {
        use std::io::Write as _;
        if fh.write_all(text.as_bytes()).is_ok() {
            let _ = fh.flush();
            let _ = fh.sync_all();
            let _ = std::fs::rename(&tmp, paths.state_dir.join(name));
        }
    }
    if let Ok(dir) = std::fs::File::open(&paths.state_dir) {
        let _ = dir.sync_all();
    }
}

pub fn current_boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn acquire_lock(paths: &Paths) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let _ = std::fs::create_dir_all(&paths.state_dir);
    let fh = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(paths.state_dir.join("converge.lock"))
        .ok()?;
    let wait_secs: u64 = if allow_env() {
        std::env::var("DXP4800_LOCK_WAIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180)
    } else {
        180
    };
    let deadline = Instant::now() + Duration::from_secs(wait_secs.max(1));
    let mut first = true;
    loop {
        let rc = unsafe { libc::flock(fh.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Some(fh);
        }
        if first {
            log("another converge is running; waiting for the lock");
            first = false;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub fn norm_release(value: Option<&str>) -> Option<String> {
    let v = value?.trim().strip_prefix('v').unwrap_or(value?).trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

pub fn running_release(paths: &Paths) -> Option<String> {
    if let Some(o) = paths.running_override.clone() {
        return norm_release(Some(&o));
    }
    let text = std::fs::read_to_string(&paths.version_file).ok()?;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("IMAGE_VERSION=") {
            return norm_release(Some(rest.trim().trim_matches(|c| c == '\'' || c == '"')));
        }
        if line.starts_with('v') {
            return norm_release(Some(line));
        }
    }
    None
}

pub fn current_generation(paths: &Paths) -> Option<PathBuf> {
    let link = paths.system_persist.join("current");
    let target = std::fs::read_link(&link).ok()?;
    let full = if target.is_absolute() {
        target
    } else {
        paths.system_persist.join(target)
    };
    if full.is_dir() { Some(full) } else { None }
}

pub fn snapshot_generation(gen_dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut snap = BTreeMap::new();
    let mut stack = vec![gen_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let full = entry.path();
                if full.is_dir() {
                    stack.push(full);
                } else if let Ok(rel) = full.strip_prefix(gen_dir) {
                    if rel.to_string_lossy() == "generation.json" {
                        continue;
                    }
                    if let Ok(bytes) = std::fs::read(&full) {
                        snap.insert(rel.to_string_lossy().into_owned(), bytes);
                    }
                }
            }
        }
    }
    snap
}

pub fn write_generation(
    paths: &Paths,
    files: &crate::generate::GenFiles,
    meta: &Map<String, Value>,
) -> Result<PathBuf, String> {
    let fingerprint = meta
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| crate::generate::generation_fingerprint(files));
    let yaml_sha = meta
        .get("yaml_sha")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let gen_name = format!(
        "gen-{}-{}",
        &yaml_sha[..yaml_sha.len().min(12)],
        &fingerprint[..fingerprint.len().min(12)]
    );
    let staging = paths
        .system_persist
        .join(format!(".staging-{}", std::process::id()));
    if staging.exists() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    std::fs::create_dir_all(&staging).map_err(|e| format!("generation staging failed: {e}"))?;
    let result: Result<(), String> = (|| {
        for (rel, (content, mode)) in files {
            let dest = staging.join(rel);
            if let Some(dir) = dest.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("generation staging failed: {e}"))?;
            }
            std::fs::write(&dest, content)
                .map_err(|e| format!("generation staging failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(*mode));
            }
            for (app_name, uid) in crate::generate::APP_SECRET_UID {
                if rel == &format!("secrets/{app_name}.env") {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::chown;
                        let _ = chown(&dest, Some(*uid), Some(*uid));
                    }
                }
            }
            if rel.starts_with("keys/") {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt as _;
                    let path_c = std::ffi::CString::new(dest.as_os_str().as_bytes()).unwrap();
                    let uid = crate::generate::SITE_ADMIN_UID;
                    unsafe { libc::chown(path_c.as_ptr(), uid, uid) };
                }
            }
        }
        let mut meta_obj = Map::new();
        for (k, v) in meta {
            meta_obj.insert(k.clone(), v.clone());
        }
        let meta_blob = dxp4800_core::json_sorted_string(&Value::Object(meta_obj));
        std::fs::write(staging.join("generation.json"), meta_blob.as_bytes())
            .map_err(|e| format!("generation staging failed: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        return result.map(|_| PathBuf::new());
    }

    result.map(|_| {
        let final_dir = paths.system_persist.join(&gen_name);
        if final_dir.is_dir() {
            let same = std::fs::read_to_string(final_dir.join("generation.json"))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|m| {
                    m.get("fingerprint")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                == meta
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            if !same {
                let backup = paths
                    .system_persist
                    .join(format!(".old-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&backup);
                if std::fs::rename(&final_dir, &backup).is_ok() {
                    let _ = std::fs::rename(&staging, &final_dir);
                    let _ = std::fs::remove_dir_all(&backup);
                }
            }
        } else {
            let _ = std::fs::rename(&staging, &final_dir);
        }
        let _ = std::fs::remove_dir_all(&staging);
        // current always flips; last-good follows only when no base reboot is pending.
        let current = paths.system_persist.join("current");
        let tmp_link = paths
            .system_persist
            .join(format!(".current-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp_link);
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&gen_name, &tmp_link);
        #[cfg(not(unix))]
        let _ = std::fs::write(&tmp_link, gen_name.as_bytes());
        let _ = std::fs::rename(&tmp_link, &current);
        let mark_last_good = meta
            .get("mark_last_good")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if mark_last_good {
            let last_good = paths.system_persist.join("last-good");
            let tmp_good = paths
                .system_persist
                .join(format!(".last-good-{}", std::process::id()));
            let _ = std::fs::remove_file(&tmp_good);
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink(&gen_name, &tmp_good);
            #[cfg(not(unix))]
            let _ = std::fs::write(&tmp_good, gen_name.as_bytes());
            let _ = std::fs::rename(&tmp_good, last_good);
        }
        prune_generations(paths, 5);
        final_dir
    })
}

pub fn prune_generations(paths: &Paths, keep: usize) {
    let entries: Vec<String> = std::fs::read_dir(&paths.system_persist)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_string_lossy().starts_with("gen-") && e.path().is_dir()
                })
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    if entries.len() <= keep {
        return;
    }
    let mut pinned = std::collections::HashSet::new();
    for link in ["current", "last-good"] {
        if let Ok(target) = std::fs::read_link(paths.system_persist.join(link))
            && let Some(name) = target.file_name().and_then(|n| n.to_str())
        {
            pinned.insert(name.to_string());
        }
    }
    let mut with_mtime: Vec<(std::time::SystemTime, String)> = entries
        .into_iter()
        .map(|n| {
            let mtime = std::fs::metadata(paths.system_persist.join(&n))
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (mtime, n)
        })
        .collect();
    with_mtime.sort();
    let drop_count = with_mtime.len().saturating_sub(keep);
    for (_, name) in with_mtime.into_iter().take(drop_count) {
        if pinned.contains(&name) {
            continue;
        }
        let _ = std::fs::remove_dir_all(paths.system_persist.join(name));
    }
}

/// Run a command; on failure return the Python `run_cmd` shaped error.
pub fn run_cmd(
    argv: &[&str],
    what: &str,
    env: Option<&BTreeMap<String, String>>,
) -> Result<std::process::Output, String> {
    let (prog, args) = argv.split_first().expect("run_cmd needs argv[0]");
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    if let Some(extra) = env {
        for (k, v) in extra {
            cmd.env(k, v);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("{what} spawn failed: {e}"))?;
    if out.status.success() {
        return Ok(out);
    }
    let rc = out
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".to_string());
    let text = if out.stderr.is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let tail: String = text.trim().chars().take(500).collect();
    Err(format!("{what} failed (exit {rc}): {tail}"))
}

pub fn fetch_url(_paths: &Paths, url: &str, dest: &Path) -> Result<(), String> {
    // urllib (Python) serves file:// natively; the fixture release
    // base is a file:// tree, so mirror that here with a plain copy.
    if let Some(local) = url.strip_prefix("file://") {
        std::fs::copy(local, dest).map_err(|e| format!("fetch failed for {url}: {e}"))?;
        return Ok(());
    }
    let agent: ureq::Agent = ureq::Agent::config_builder().build().into();
    let resp = agent
        .get(url)
        .header("User-Agent", "dxp4800-converge/1.0")
        .call()
        .map_err(|e| format!("fetch failed for {url}: {e:?}"))?;
    let mut fh = std::fs::File::create(dest).map_err(|e| format!("fetch failed for {url}: {e}"))?;
    let mut buf = [0u8; 65536];
    use std::io::Read as _;
    let mut reader = resp.into_body().into_reader();
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("fetch failed for {url}: {e:?}"))?;
        if n == 0 {
            break;
        }
        use std::io::Write as _;
        fh.write_all(&buf[..n])
            .map_err(|e| format!("fetch failed for {url}: {e}"))?;
    }
    Ok(())
}

pub fn fetch_base_release(
    paths: &Paths,
    release: &str,
    workdir: &Path,
    pin_sha256: Option<&str>,
) -> Result<(PathBuf, String), String> {
    if allow_env()
        && let Ok(flog) = std::env::var("DXP4800_FETCH_LOG")
        && !flog.is_empty()
        && let Ok(mut fh) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&flog)
    {
        use std::io::Write as _;
        let _ = writeln!(fh, "fetch {release}");
    }
    let version = release.strip_prefix('v').unwrap_or(release);
    let tarball = format!("dxp4800-host_{version}.tar.gz");
    let tarball_path = workdir.join(&tarball);
    let sums_path = workdir.join("SHA256SUMS");
    let base = &paths.release_base;
    fetch_url(paths, &format!("{base}/{release}/{tarball}"), &tarball_path)?;
    fetch_url(paths, &format!("{base}/{release}/SHA256SUMS"), &sums_path)?;
    let sums =
        std::fs::read_to_string(&sums_path).map_err(|e| format!("SHA256SUMS unreadable: {e}"))?;
    let mut expected: Option<String> = None;
    for line in sums.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[1].trim_start_matches('*') == tarball {
            expected = Some(parts[0].to_string());
            break;
        }
    }
    let Some(expected) = expected else {
        return Err(format!("SHA256SUMS has no entry for {tarball}"));
    };
    let actual = dxp4800_core::sha256_hex_file(&tarball_path).unwrap_or_default();
    if actual.to_lowercase() != expected.to_lowercase() {
        return Err(format!("base tarball checksum mismatch for {tarball}"));
    }
    if let Some(pin) = pin_sha256
        && actual.to_lowercase() != pin.to_lowercase()
    {
        return Err(format!(
            "base tarball does not match base_image.sha256 pin for {tarball}"
        ));
    }
    Ok((tarball_path, actual))
}

pub fn write_back_base_pin(
    config_path: &Path,
    release: &str,
    hexsum: &str,
) -> Result<Option<String>, String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("cannot read declaration for pin write-back: {e}"))?;
    let mut out: Vec<String> = Vec::new();
    let mut in_base = false;
    let mut base_indent: Option<usize> = None;
    let mut release_idx: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            out.push(line.to_string());
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 && line.contains(':') {
            in_base = line.split(':').next().unwrap_or("").trim() == "base_image";
            base_indent = None;
            out.push(line.to_string());
            continue;
        }
        if in_base {
            if base_indent.is_none() {
                base_indent = Some(indent);
            }
            if indent < base_indent.unwrap() {
                in_base = false;
                out.push(line.to_string());
                continue;
            }
            let key = stripped.split(':').next().unwrap_or("").trim();
            if key == "release" {
                let mut val = stripped
                    .split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                val = val.split('#').next().unwrap_or("").trim().to_string();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                if val != release {
                    return Err(format!(
                        "declaration release moved during fetch (want {release}, file says {val}); refusing pin write-back"
                    ));
                }
                release_idx = Some(out.len());
            } else if key == "sha256" {
                let mut val = stripped
                    .split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                val = val.split('#').next().unwrap_or("").trim().to_string();
                val = val.trim_matches(|c| c == '"' || c == '\'').to_string();
                if val.to_lowercase() == hexsum.to_lowercase() {
                    return Ok(None);
                }
                return Err("base_image.sha256 present but differs from the fetched tarball; refusing pin write-back".to_string());
            }
        }
        out.push(line.to_string());
    }
    let Some(ridx) = release_idx else {
        return Err("no base_image.release line for pin write-back".to_string());
    };
    let pad = " ".repeat(base_indent.unwrap_or(2));
    out.insert(ridx + 1, format!("{pad}sha256: {hexsum}\n"));
    std::fs::write(config_path, out.concat())
        .map_err(|e| format!("cannot write declaration for pin write-back: {e}"))?;
    Ok(Some(format!(
        "base_image.sha256 pinned to {hexsum} (verified fetch)"
    )))
}

pub fn restrict_persist_dirs(paths: &Paths) -> Vec<String> {
    let mut failures = Vec::new();
    for dir in [&paths.user_persist, &paths.system_persist] {
        if !dir.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
                failures.push(format!("cannot restrict {} to 0700 ({e})", dir.display()));
            }
        }
    }
    failures
}

pub fn notify_summary(paths: &Paths, subject: &str, body: &str) -> String {
    if paths.notify_send.is_empty() || !Path::new(&paths.notify_send).is_file() {
        return "notify skipped (no sender configured)".to_string();
    }
    let out = std::process::Command::new(&paths.notify_send)
        .args(["send", "--subject", subject])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child.stdin.as_mut().unwrap().write_all(body.as_bytes())?;
            child.wait_with_output()
        });
    match out {
        Err(e) => format!("notify FAILED ({e}; recorded, converge unaffected)"),
        Ok(o) if o.status.code() == Some(0) => "notify sent".to_string(),
        Ok(o) if o.status.code() == Some(1) => "notify queued (outbox owns redelivery)".to_string(),
        Ok(o) => format!(
            "notify FAILED (exit {}; recorded, converge unaffected)",
            o.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ),
    }
}

pub fn write_receipt(paths: &Paths, name: &str, receipt: &Map<String, Value>) -> PathBuf {
    let receipts = paths.state_dir.join("receipts");
    let _ = std::fs::create_dir_all(&receipts);
    let (stem, dot, suffix) = match name.find('.') {
        Some(i) => (&name[..i], ".", &name[i + 1..]),
        None => (name, "", ""),
    };
    let kinds = ["nochange", "paused", "invalid", "failed"];
    let (stem, kind) = kinds
        .iter()
        .find_map(|k| stem.strip_suffix(&format!("-{k}")).map(|s| (s, *k)))
        .unwrap_or((stem, ""));
    let unique = if kind.is_empty() {
        format!(
            "{stem}-{}{}{suffix}",
            std::process::id(),
            if dot.is_empty() { "" } else { dot }
        )
    } else {
        format!(
            "{stem}-{}-{kind}{}{suffix}",
            std::process::id(),
            if dot.is_empty() { "" } else { dot }
        )
    };
    let path = receipts.join(unique);
    let tmp = path.with_extension("tmp");
    // Atomic AND durable: write + fsync the tmp, rename, fsync the dir.
    // Without the data fsync a hard kill can persist the rename while the
    // data blocks are lost, leaving a 0-byte receipt (observed: QEMU 9a
    // frozen-disk check read an empty converge-*-invalid.json). Every
    // JSON consumer (monthly report, gate, QEMU asserts) breaks on that.
    let write_ok = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut fh = std::fs::File::create(&tmp)?;
        fh.write_all(dxp4800_core::json_sorted_string(&Value::Object(receipt.clone())).as_bytes())?;
        fh.sync_all()?;
        Ok(())
    })()
    .is_ok();
    if write_ok {
        let _ = std::fs::rename(&tmp, &path);
        if let Ok(dir) = std::fs::File::open(&receipts) {
            let _ = dir.sync_all();
        }
    }
    path
}

/// Converge entry point (mirrors `main()` + `_converge()`).
/// Full implementation follows; currently fails closed as unimplemented.
fn fail_with(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    stamp: &str,
    note: &str,
    notify_subject: &str,
) -> i32 {
    err(note);
    if let Some(Value::Array(refused)) = receipt.get_mut("refused") {
        refused.push(Value::String(note.to_string()));
    }
    let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
    receipt.insert(
        "notify".to_string(),
        Value::String(notify_summary(paths, notify_subject, &body)),
    );
    write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
    1
}

fn stamp_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // UTC calendar from epoch without extra crates: derive via libc gmtime.
    let t = now as i64;
    let days = t.div_euclid(86400);
    let mut secs = t.rem_euclid(86400);
    let hour = secs / 3600;
    secs %= 3600;
    let minute = secs / 60;
    let sec = secs % 60;
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}T{hour:02}{minute:02}{sec:02}Z")
}

/// Converge entry point (mirrors `main()` + `_converge()`).
pub fn run(config: &Path, dry_run: bool) -> i32 {
    let paths = default_paths();
    let mut receipt = Map::new();
    receipt.insert(
        "config".to_string(),
        Value::String(config.to_string_lossy().into_owned()),
    );
    receipt.insert("dry_run".to_string(), Value::Bool(dry_run));
    receipt.insert("changed".to_string(), Value::Array(vec![]));
    receipt.insert("refused".to_string(), Value::Array(vec![]));
    receipt.insert("notes".to_string(), Value::Array(vec![]));
    let stamp = stamp_now();
    let lockfh = acquire_lock(&paths);
    let Some(lockfh) = lockfh else {
        err("another converge is running and the lock wait timed out (nothing changed)");
        return 1;
    };
    let _hold = lockfh;
    converge(&paths, config, dry_run, &mut receipt, &stamp)
}

fn note(receipt: &mut Map<String, Value>, text: &str) {
    if let Some(Value::Array(notes)) = receipt.get_mut("notes") {
        notes.push(Value::String(text.to_string()));
    }
}

fn refuse(receipt: &mut Map<String, Value>, text: &str) {
    if let Some(Value::Array(v)) = receipt.get_mut("refused") {
        v.push(Value::String(text.to_string()));
    }
}

fn converge(
    paths: &Paths,
    config: &Path,
    dry_run: bool,
    receipt: &mut Map<String, Value>,
    stamp: &str,
) -> i32 {
    if !config.is_file() {
        err(&format!(
            "config not found: {} (nothing changed)",
            config.display()
        ));
        if dry_run {
            return 2;
        }
        if current_generation(paths).is_none() {
            log("no declaration and no generation (fresh-install idle); doing nothing");
            return 0;
        }
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge failed (config missing)",
                &dxp4800_core::json_sorted_compact(&json_obj(&[
                    ("error", "config not found"),
                    ("config", &config.to_string_lossy()),
                ])),
            )),
        );
        write_receipt(
            paths,
            &format!("converge-{stamp}-invalid.json"),
            &merge_receipt(receipt, &[("refused", vec!["config not found"])]),
        );
        return 2;
    }
    let raw = match std::fs::read(config) {
        Ok(b) => b,
        Err(e) => {
            err(&format!("config unreadable: {e} (nothing changed)"));
            if dry_run {
                return 2;
            }
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(
                    paths,
                    "dxp4800 converge failed (unreadable)",
                    &dxp4800_core::json_sorted_compact(&json_obj(&[
                        ("error", &e.to_string()),
                        ("config", &config.to_string_lossy()),
                    ])),
                )),
            );
            let mut r2 = receipt.clone();
            r2.insert(
                "refused".to_string(),
                Value::Array(vec![Value::String(e.to_string())]),
            );
            write_receipt(paths, &format!("converge-{stamp}-invalid.json"), &r2);
            return 2;
        }
    };
    let text = match String::from_utf8(raw.clone()) {
        Ok(t) => t,
        Err(e) => {
            err(&format!("config unreadable: {e} (nothing changed)"));
            if dry_run {
                return 2;
            }
            return 2;
        }
    };
    let data: Value = match crate::yaml::load_yaml_no_dup(&text) {
        Ok(v) => v,
        Err(e) if e.starts_with("duplicate key:") => {
            err(&format!("config duplicate key: {e} (nothing changed)"));
            if dry_run {
                return 2;
            }
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(
                    paths,
                    "dxp4800 converge failed (duplicate key)",
                    &dxp4800_core::json_sorted_compact(&json_obj(&[
                        ("error", &e),
                        ("config", &config.to_string_lossy()),
                    ])),
                )),
            );
            let mut r2 = receipt.clone();
            r2.insert("refused".to_string(), Value::Array(vec![Value::String(e)]));
            write_receipt(paths, &format!("converge-{stamp}-invalid.json"), &r2);
            return 2;
        }
        Err(e) => {
            err(&format!("config unreadable: {e} (nothing changed)"));
            if dry_run {
                return 2;
            }
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(
                    paths,
                    "dxp4800 converge failed (unreadable)",
                    &dxp4800_core::json_sorted_compact(&json_obj(&[
                        ("error", &e),
                        ("config", &config.to_string_lossy()),
                    ])),
                )),
            );
            let mut r2 = receipt.clone();
            r2.insert("refused".to_string(), Value::Array(vec![Value::String(e)]));
            write_receipt(paths, &format!("converge-{stamp}-invalid.json"), &r2);
            return 2;
        }
    };
    let schema_errors = crate::schema::validate(&data);
    if !schema_errors.is_empty() {
        for item in &schema_errors {
            err(&format!("schema: {item}"));
        }
        err("schema validation failed (fail-closed: nothing changed)");
        if dry_run {
            return 2;
        }
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge failed (schema)",
                &dxp4800_core::json_sorted_compact(&json_obj(&[(
                    "config",
                    &config.to_string_lossy(),
                )])),
            )),
        );
        let mut r2 = receipt.clone();
        r2.insert(
            "refused".to_string(),
            Value::Array(schema_errors.into_iter().map(Value::String).collect()),
        );
        write_receipt(paths, &format!("converge-{stamp}-invalid.json"), &r2);
        return 2;
    }
    // Declared zone must exist on this host before the generation swap.
    let tz_declared = data
        .pointer("/system/timezone")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !tz_declared.is_empty()
        && !Path::new(&format!("/usr/share/zoneinfo/{tz_declared}")).is_file()
    {
        // A declared zone with no zoneinfo on this host fails BEFORE the generation swap (a typo never pollutes current/last-good).
        let msg = format!(
            "system.timezone: unknown zone {tz_declared} (/usr/share/zoneinfo/{tz_declared} absent on this host)"
        );
        err(&format!("{msg} (fail-closed: nothing changed)"));
        if dry_run {
            return 2;
        }
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge failed (timezone)",
                "{}",
            )),
        );
        let mut r2 = receipt.clone();
        r2.insert(
            "refused".to_string(),
            Value::Array(vec![Value::String(msg)]),
        );
        write_receipt(paths, &format!("converge-{stamp}-failed.json"), &r2);
        return 2;
    }
    let yaml_sha = dxp4800_core::sha256_hex_bytes(&raw);
    receipt.insert(
        "declaration_sha".to_string(),
        Value::String(yaml_sha.clone()),
    );
    if !dry_run {
        for f in restrict_persist_dirs(paths) {
            log(&f);
            note(receipt, &f);
        }
    }
    if data
        .pointer("/base_image/sha256")
        .and_then(Value::as_str)
        .is_none()
    {
        let n = "base_image.sha256 is not pinned: trusting Release SHA256SUMS only (the verified fetch writes the pin back post-release)";
        log(n);
        note(receipt, n);
    }
    // Pause switch.
    let paused =
        data.get("pause") == Some(&Value::Bool(true)) || paths.run_dir.join(PAUSE_FILE).exists();
    if paused {
        log("paused (config flag or host-local pause file); changing nothing");
        if dry_run {
            return 0;
        }
        let mut r2 = receipt.clone();
        if let Some(Value::Array(notes)) = r2.get_mut("notes") {
            notes.push(Value::String("paused".to_string()));
        }
        write_receipt(paths, &format!("converge-{stamp}-paused.json"), &r2);
        return 0;
    }
    // Reconcile an in-flight base update.
    let pending = read_state(paths, PENDING_BASE_FILE);
    let running = running_release(paths);
    receipt.insert(
        "running_release".to_string(),
        running.clone().map(Value::String).unwrap_or(Value::Null),
    );
    let this_boot = current_boot_id();
    let mut pending_cleared = false;
    let mut pending_action: Option<&str> = None;
    if let Some(Value::Object(pmap)) = pending.as_ref()
        && pmap.get("release").and_then(Value::as_str).is_some()
    {
        let prelease = pmap
            .get("release")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if norm_release(Some(&prelease)) == norm_release(running.as_deref()) {
            pending_action = Some("cleared");
        } else if pmap
            .get("boot_id")
            .and_then(Value::as_str)
            .filter(|b| !b.is_empty())
            .is_some()
            && !this_boot.is_empty()
            && pmap.get("boot_id").and_then(Value::as_str) != Some(this_boot.as_str())
        {
            pending_action = Some("rejected");
        } else {
            if this_boot.is_empty()
                || pmap
                    .get("boot_id")
                    .and_then(Value::as_str)
                    .map(str::is_empty)
                    .unwrap_or(true)
            {
                log("boot_id unavailable; cannot prove a rollback (keeping pending)");
            }
            let n = format!(
                "base {prelease} staged, awaiting reboot (running {}; policy {})",
                running.as_deref().unwrap_or("unknown"),
                data.get("reboot_policy")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
            log(&n);
            note(receipt, &n);
            pending_action = Some("waiting");
        }
    }
    if pending_action == Some("cleared") {
        note(
            receipt,
            &format!(
                "base {} arrived (pending cleared)",
                running.as_deref().unwrap_or("?")
            ),
        );
        if !dry_run {
            let _ = std::fs::remove_file(paths.state_dir.join(PENDING_BASE_FILE));
        }
        pending_cleared = true;
    } else if pending_action == Some("rejected") {
        let prelease = pending
            .as_ref()
            .and_then(|p| p.get("release"))
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_string();
        let n = format!(
            "base {prelease} did not bless (running {}); recorded as rejected, will not retry until the declaration changes",
            running.as_deref().unwrap_or("?")
        );
        log(&n);
        note(receipt, &n);
        refuse(receipt, &format!("base {prelease}: gate fallback"));
        if !dry_run {
            let mut rec = Map::new();
            rec.insert("release".to_string(), Value::String(prelease.clone()));
            rec.insert(
                "declaration_sha".to_string(),
                pending
                    .as_ref()
                    .and_then(|p| p.get("declaration_sha"))
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            rec.insert(
                "observed_running".to_string(),
                running.clone().map(Value::String).unwrap_or(Value::Null),
            );
            rec.insert(
                "rejected_boot_id".to_string(),
                Value::String(this_boot.clone()),
            );
            write_state(paths, REJECTED_BASE_FILE, &Value::Object(rec));
            let _ = std::fs::remove_file(paths.state_dir.join(PENDING_BASE_FILE));
        }
    }
    let _last_decl_sha = read_state(paths, DECLARATION_FILE)
        .and_then(|v| v.get("sha").and_then(Value::as_str).map(str::to_string));
    let rejected = read_state(paths, REJECTED_BASE_FILE);
    let want_release = data
        .pointer("/base_image/release")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let pin_sha256 = data
        .pointer("/base_image/sha256")
        .and_then(Value::as_str)
        .map(str::to_string);
    if pending_action == Some("waiting") {
        let prelease = pending
            .as_ref()
            .and_then(|p| p.get("release"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if norm_release(Some(&want_release)) != norm_release(Some(prelease)) {
            let n = format!(
                "pending base {prelease} superseded (declaration now wants {want_release}); dropping"
            );
            log(&n);
            note(receipt, &n);
            if !dry_run {
                let _ = std::fs::remove_file(paths.state_dir.join(PENDING_BASE_FILE));
            }
            pending_action = None;
        }
    }
    // --- base decision ---
    let mut base_action = "none";
    let _tarball_path: Option<PathBuf> = None;
    let _tarball_hex: Option<String> = None;
    let pending_tz: Option<String> = pending
        .as_ref()
        .and_then(|p| p.get("timezone"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let pending_mp: Vec<String> = pending
        .as_ref()
        .and_then(|p| p.get("mountpoints"))
        .and_then(Value::as_array)
        .map(|l| {
            let mut v: Vec<String> = l
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            v.sort();
            v
        })
        .unwrap_or_default();
    let mut slot_mountpoints: Vec<String> = data
        .pointer("/storage/mountpoints")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    slot_mountpoints.sort();
    let pending_release = pending
        .as_ref()
        .and_then(|p| p.get("release"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if pending_action == Some("waiting")
        && norm_release(Some(&want_release)) == norm_release(Some(&pending_release))
        && pending_tz.as_deref() == data.pointer("/system/timezone").and_then(Value::as_str)
        && pending_mp == slot_mountpoints
        && norm_release(Some(&want_release)) != norm_release(running.as_deref())
    {
        let n = format!(
            "base {want_release} already staged (slot values unchanged; awaiting reboot; not re-fetching)"
        );
        log(&n);
        note(receipt, &n);
    } else if norm_release(Some(&want_release)) != norm_release(running.as_deref()) {
        let mut rejected_same = false;
        if let Some(Value::Object(rmap)) = rejected.as_ref()
            && norm_release(rmap.get("release").and_then(Value::as_str))
                == norm_release(Some(&want_release))
            && rmap.get("declaration_sha").and_then(Value::as_str) == Some(yaml_sha.as_str())
        {
            rejected_same = true;
        }
        if rejected_same {
            let n = format!(
                "base {want_release} was rejected by the gate and the declaration is unchanged; not retrying"
            );
            log(&n);
            refuse(
                receipt,
                &format!("base {want_release}: rejected, unchanged"),
            );
        } else {
            base_action = "deploy";
        }
    }
    receipt.insert(
        "base_action".to_string(),
        Value::String(base_action.to_string()),
    );
    if data.get("reboot_policy").and_then(Value::as_str) == Some("maintenance-window") {
        note(
            receipt,
            "reboot_policy maintenance-window behaves as manual (no window reboot mechanism; pending reboot recorded)",
        );
    }
    // --- apps set ---
    let (mut apps_prev, mut apps_prev_images) =
        (Vec::<String>::new(), BTreeMap::<String, String>::new());
    if let Some(prev) = read_state(paths, APPS_FILE)
        .as_ref()
        .and_then(Value::as_object)
    {
        if let Some(Value::Array(l)) = prev.get("enabled") {
            apps_prev = l
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
        if let Some(Value::Object(m)) = prev.get("images") {
            for (k, v) in m {
                if let Some(s) = v.as_str() {
                    apps_prev_images.insert(k.clone(), s.to_string());
                }
            }
        }
    } else {
        // PM-6: state loss discovers live app units instead of assuming none.
        let probe = std::process::Command::new(&paths.systemctl)
            .args([
                "list-units",
                "dxp4800-app-*.service",
                "--all",
                "--no-legend",
                "--plain",
            ])
            .output();
        if let Ok(out) = probe {
            let mut found = false;
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let unit = line.split_whitespace().next().unwrap_or("");
                if unit.starts_with("dxp4800-app-") && unit.ends_with(".service") {
                    apps_prev.push(
                        unit["dxp4800-app-".len()..unit.len() - ".service".len()].to_string(),
                    );
                    found = true;
                }
            }
            if found {
                apps_prev.sort();
                note(
                    receipt,
                    &format!("state lost: discovered live app units {apps_prev:?}"),
                );
            }
        }
    }
    let want_enabled: Vec<String> = data
        .get("apps")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter_map(|a| a.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let want_images: BTreeMap<String, String> = data
        .get("apps")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter_map(|a| {
                    Some((
                        a.get("name")?.as_str()?.to_string(),
                        a.get("image")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let long_running: std::collections::HashSet<&str> =
        crate::generate::LONG_RUNNING_APPS.iter().cloned().collect();
    let stopped: Vec<String> = apps_prev
        .iter()
        .filter(|n| !want_enabled.contains(n) && long_running.contains(n.as_str()))
        .cloned()
        .collect();
    receipt.insert(
        "apps_stop".to_string(),
        Value::Array(stopped.iter().map(|s| Value::String(s.clone())).collect()),
    );
    // --- generate phase ---
    let files = match crate::generate::render_all(&data, &paths.user_persist.to_string_lossy()) {
        Ok(f) => f,
        Err(e) => {
            err(&format!("generation failed: {e} (old generation kept)"));
            refuse(receipt, &format!("generation: {e}"));
            if dry_run {
                return 1;
            }
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(
                    paths,
                    "dxp4800 converge failed (generation)",
                    &dxp4800_core::json_sorted_compact(&json_obj(&[
                        ("error", &e),
                        ("config", &config.to_string_lossy()),
                    ])),
                )),
            );
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }
    };
    let fingerprint = crate::generate::generation_fingerprint(&files);
    receipt.insert(
        "generation_fingerprint".to_string(),
        Value::String(fingerprint.clone()),
    );
    let cur = current_generation(paths);
    let old_snap: BTreeMap<String, Vec<u8>> = cur
        .as_ref()
        .map(|g| snapshot_generation(g))
        .unwrap_or_default();
    let mut changed: Vec<String> = {
        let mut keys = std::collections::BTreeSet::new();
        for k in old_snap.keys() {
            keys.insert(k.clone());
        }
        for k in files.keys() {
            keys.insert(k.clone());
        }
        keys.into_iter()
            .filter(|p| {
                let old = old_snap.get(p).map(Vec::as_slice);
                let new = files.get(p).map(|(c, _)| c.as_slice());
                old != new
            })
            .collect()
    };
    changed.sort();
    receipt.insert(
        "changed".to_string(),
        Value::Array(changed.iter().map(|s| Value::String(s.clone())).collect()),
    );
    let apps_start_long: Vec<String> = {
        let mut out: BTreeSet<String> = want_enabled
            .iter()
            .filter(|n| !apps_prev.contains(n) && long_running.contains(n.as_str()))
            .cloned()
            .collect();
        for n in &want_enabled {
            if long_running.contains(n.as_str())
                && changed
                    .iter()
                    .any(|p| p.starts_with("quadlets/") && p.contains(n.as_str()))
            {
                out.insert(n.clone());
            }
        }
        out.into_iter().collect()
    };
    receipt.insert(
        "apps_start".to_string(),
        Value::Array(
            apps_start_long
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect(),
        ),
    );
    let pull_set: Vec<String> = want_enabled
        .iter()
        .filter(|n| {
            apps_prev_images.get(*n) != want_images.get(*n)
                || changed
                    .iter()
                    .any(|p| p.starts_with("quadlets/") && p.contains(n.as_str()))
                || !apps_prev.contains(n)
        })
        .cloned()
        .collect();
    receipt.insert(
        "apps_pull_set".to_string(),
        Value::Array(pull_set.iter().map(|s| Value::String(s.clone())).collect()),
    );
    if dry_run {
        log(&format!(
            "dry-run: {} generated file(s) would change",
            changed.len()
        ));
        for path in &changed {
            log(&format!("  change: {path}"));
        }
        if base_action == "deploy" {
            log(&format!(
                "dry-run: would deploy base {want_release} (running {})",
                running.as_deref().unwrap_or("?")
            ));
        }
        for name in &pull_set {
            log(&format!(
                "dry-run: would pull {} {}",
                name,
                want_images.get(name).map(String::as_str).unwrap_or("?")
            ));
        }
        for name in &stopped {
            log(&format!("dry-run: would stop disabled app {name}"));
        }
        for name in &apps_start_long {
            log(&format!("dry-run: would start {name}"));
        }
        return 0;
    }
    // Fast path + normal path + phase 0..3 implemented in part two.
    converge_apply(
        paths,
        config,
        &data,
        receipt,
        stamp,
        &yaml_sha,
        &want_release,
        pin_sha256.as_deref(),
        base_action,
        &stopped,
        &apps_start_long,
        &pull_set,
        &changed,
        &want_enabled,
        &want_images,
        &running,
        pending_cleared,
        this_boot,
        &files,
        &fingerprint,
    )
}

fn merge_receipt(base: &Map<String, Value>, extra: &[(&str, Vec<&str>)]) -> Map<String, Value> {
    let mut out = base.clone();
    for (k, v) in extra {
        out.insert(
            k.to_string(),
            Value::Array(v.iter().map(|s| Value::String(s.to_string())).collect()),
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn converge_apply(
    paths: &Paths,
    config: &Path,
    data: &Value,
    receipt: &mut Map<String, Value>,
    stamp: &str,
    yaml_sha: &str,
    want_release: &str,
    pin_sha256: Option<&str>,
    base_action: &str,
    stopped: &[String],
    apps_start_long: &[String],
    pull_set: &[String],
    changed: &[String],
    want_enabled: &[String],
    want_images: &BTreeMap<String, String>,
    running: &Option<String>,
    pending_cleared: bool,
    this_boot: String,
    files: &crate::generate::GenFiles,
    fingerprint: &str,
) -> i32 {
    let allow_env = allow_env();
    let tz_etc_link: PathBuf = if allow_env {
        std::env::var("DXP4800_ETC_LOCALTIME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/localtime"))
    } else {
        PathBuf::from("/etc/localtime")
    };
    let hook = allow_env && tz_etc_link != Path::new("/etc/localtime");
    let want_tz = data
        .pointer("/system/timezone")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let want_link = format!("/usr/share/zoneinfo/{want_tz}");
    let want_target = want_link.clone();
    let long_running: std::collections::HashSet<&str> =
        crate::generate::LONG_RUNNING_APPS.iter().cloned().collect();

    macro_rules! fail {
        ($note:expr, $subject:expr) => {{
            err($note);
            if let Some(Value::Array(r)) = receipt.get_mut("refused") {
                r.push(Value::String($note.to_string()));
            }
            let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(paths, $subject, &body)),
            );
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }};
    }

    let tz_link_ok = || -> bool {
        let Ok(link) = std::fs::read_link(&tz_etc_link) else {
            return false;
        };
        if link.to_string_lossy() != want_link {
            return false;
        }
        let (Ok(current), Ok(want)) = (std::fs::read(&tz_etc_link), std::fs::read(&want_target))
        else {
            return false;
        };
        current == want
    };

    // Fast path.
    let last_decl_sha = read_state(paths, DECLARATION_FILE)
        .and_then(|v| v.get("sha").and_then(Value::as_str).map(str::to_string));
    if last_decl_sha.as_deref() == Some(yaml_sha)
        && changed.is_empty()
        && base_action == "none"
        && stopped.is_empty()
        && apps_start_long.is_empty()
        && pull_set.is_empty()
    {
        let mut drifted: Vec<String> = Vec::new();
        for name in want_enabled {
            if !long_running.contains(name.as_str()) {
                continue;
            }
            match std::process::Command::new(&paths.systemctl)
                .args(["is-active", &format!("dxp4800-app-{name}.service")])
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(_) => drifted.push(name.clone()),
                Err(e) => {
                    return fail!(
                        &format!("service probe spawn failed ({e}); unit state unknown"),
                        "dxp4800 converge failed (services)"
                    );
                }
            }
        }
        let mut timer_drifted: Vec<String> = Vec::new();
        {
            let mut expected = tz_expected_declaration_timers(want_enabled);
            expected.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
            for unit in expected {
                match std::process::Command::new(&paths.systemctl)
                    .args(["is-active", "--quiet", &unit])
                    .output()
                {
                    Err(e) => {
                        return fail!(
                            &format!("timer probe spawn failed ({e}); timer state unknown"),
                            "dxp4800 converge failed (services)"
                        );
                    }
                    Ok(o) if o.status.success() => {
                        let en = std::process::Command::new(&paths.systemctl)
                            .args(["is-enabled", &unit])
                            .output();
                        match en {
                            Err(e) => {
                                return fail!(
                                    &format!("timer probe spawn failed ({e}); timer state unknown"),
                                    "dxp4800 converge failed (services)"
                                );
                            }
                            Ok(eo) => {
                                let text = format!(
                                    "{}{}",
                                    String::from_utf8_lossy(&eo.stdout),
                                    String::from_utf8_lossy(&eo.stderr)
                                );
                                if eo.status.code() != Some(0) || text.contains("masked") {
                                    timer_drifted.push(unit);
                                }
                            }
                        }
                    }
                    Ok(_) => {
                        timer_drifted.push(unit);
                    }
                }
            }
        }
        if !timer_drifted.is_empty() {
            timer_drifted.sort();
            log(&format!(
                "fast-path skipped: inactive timers need repair: {timer_drifted:?}"
            ));
            note(receipt, &format!("timer drift repair: {timer_drifted:?}"));
            drifted.push(format!("timers:{}", timer_drifted.join(",")));
        }
        if drifted.is_empty() {
            let tz_drifted = !tz_link_ok();
            if tz_drifted {
                if !Path::new(&want_target).is_file() {
                    return fail!(
                        &format!(
                            "system.timezone: unknown zone {want_tz} ({want_target} absent on this host)"
                        ),
                        "dxp4800 converge failed (timezone)"
                    );
                }
                let slot_mount = if hook { None } else { tz_slot_topmount() };
                let root_fs = tz_root_fs();
                if slot_mount.is_none() && !hook && root_fs != "other" {
                    return fail!(
                        &format!(
                            "{} (flag state unknown); refusing a possibly-writable success receipt",
                            if root_fs == "btrfs" {
                                "btrfs root but booted slot not detectable"
                            } else {
                                "root filesystem undetectable (findmnt + /proc/mounts failed)"
                            }
                        ),
                        "dxp4800 converge failed (slot flag)"
                    );
                }
                if !hook {
                    if let Err(e) = tz_rezone_pending_write(paths, &want_tz) {
                        return fail!(
                            &format!(
                                "pending timer re-zone record unwritable before TZ repair on quiet path: {e}"
                            ),
                            "dxp4800 converge failed (services)"
                        );
                    }
                    note(
                        receipt,
                        "pending timer re-zone recorded before TZ repair (quiet path)",
                    );
                }
                let mut rebound = false;
                if slot_mount.is_none() {
                    match tz_direct_rewrite(
                        &tz_etc_link,
                        want_link.as_str(),
                        Path::new(&want_target),
                        &want_tz,
                        hook,
                        "on quiet path",
                    ) {
                        (true, dnote, r) => {
                            note(receipt, &dnote);
                            rebound = r;
                        }
                        (false, dnote, _) if !hook => {
                            // Item-2 loud direct failure (non-fixture).
                            return fail!(
                                &format!(
                                    "effective timezone fix failed on quiet path: {dnote} (want {want_tz})"
                                ),
                                "dxp4800 converge failed (timezone)"
                            );
                        }
                        (false, dnote, _) => {
                            note(
                                receipt,
                                &format!(
                                    "effective timezone fix failed on quiet path: {dnote} (want {want_tz})"
                                ),
                            );
                        }
                    }
                } else if let Some((dev, slot)) = slot_mount {
                    match tz_rewrite_via_topmount(
                        &dev,
                        &slot,
                        &want_link,
                        &PathBuf::from(&want_target),
                        &want_tz,
                        &tz_etc_link,
                        hook,
                    ) {
                        Ok(detail) => {
                            note(
                                receipt,
                                &format!(
                                    "effective timezone fixed on quiet path via topmount (no / remount): {want_tz} ({detail})"
                                ),
                            );
                            rebound = true;
                        }
                        Err(dnote) => {
                            return fail!(
                                &format!(
                                    "effective timezone fix failed on quiet path: {dnote} (want {want_tz})"
                                ),
                                "dxp4800 converge failed (timezone)"
                            );
                        }
                    }
                }
                if rebound
                    && let Err(e) = tz_nudge_consumers(
                        paths,
                        receipt,
                        &want_tz,
                        hook,
                        Some(want_enabled.iter().cloned().collect()),
                    )
                {
                    return fail!(
                        &format!("re-zone after quiet TZ repair failed: {e}"),
                        "dxp4800 converge failed (services)"
                    );
                }
            } else {
                let slot_mount = tz_slot_topmount();
                if let Some((dev, slot)) = slot_mount {
                    match tz_ensure_slot_ro(&dev, &slot) {
                        (true, detail) => {
                            if detail.contains("re-asserted") {
                                note(receipt, &format!("slot ro flag {detail} on quiet path"));
                            }
                        }
                        (false, detail) => {
                            return fail!(
                                &format!("slot ro flag check failed on quiet path: {detail}"),
                                "dxp4800 converge failed (slot flag)"
                            );
                        }
                    }
                } else if !hook && tz_root_fs() != "other" {
                    return fail!(
                        "btrfs root but booted slot not detectable (flag state unknown); refusing a possibly-writable success receipt",
                        "dxp4800 converge failed (slot flag)"
                    );
                }
                if !hook {
                    if let Err(e) = tz_quiet_display_verify(
                        paths,
                        receipt,
                        &want_tz,
                        false,
                        Some(want_enabled.iter().cloned().collect()),
                    ) {
                        return fail!(
                            &format!("stale zone display on quiet path: {e}"),
                            "dxp4800 converge failed (timezone)"
                        );
                    }
                    if tz_rezone_pending(paths) {
                        if let Err(e) = tz_nudge_consumers(
                            paths,
                            receipt,
                            &want_tz,
                            false,
                            Some(want_enabled.iter().cloned().collect()),
                        ) {
                            return fail!(
                                &format!("pending timer re-zone on quiet path: {e}"),
                                "dxp4800 converge failed (services)"
                            );
                        }
                        note(receipt, "pending timer re-zone completed on quiet path");
                    }
                }
            }
            let resid = tz_residual_topmounts(&paths.run_dir, None);
            if !resid.is_empty() {
                return fail!(
                    &format!(
                        "residual private topmount(s) still mounted: {resid:?} (refusing no-change success over a writable view)"
                    ),
                    "dxp4800 converge failed (stale mount)"
                );
            }
            log("no-change converge (declaration already applied)");
            if pending_cleared && let Some(cur_gen) = current_generation(paths) {
                let base = cur_gen
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let last_good = paths.system_persist.join("last-good");
                let tmp_good = paths
                    .system_persist
                    .join(format!(".last-good-{}", std::process::id()));
                let _ = std::fs::remove_file(&tmp_good);
                #[cfg(unix)]
                let link_ok = std::os::unix::fs::symlink(&base, &tmp_good).is_ok();
                #[cfg(not(unix))]
                let link_ok = std::fs::write(&tmp_good, base.as_bytes()).is_ok();
                if link_ok && std::fs::rename(&tmp_good, &last_good).is_ok() {
                    note(
                        receipt,
                        "last-good advanced to the blessed generation (no-change fast path)",
                    );
                } else {
                    note(receipt, "last-good advance skipped: link failed");
                }
            }
            write_receipt(paths, &format!("converge-{stamp}-nochange.json"), receipt);
            return 0;
        }
        log(&format!(
            "fast-path skipped: drifted units need repair: {drifted:?}"
        ));
        note(receipt, &format!("drift repair: {drifted:?}"));
        receipt.insert(
            "apps_start".to_string(),
            Value::Array(
                drifted
                    .into_iter()
                    .filter(|n| !n.starts_with("timers:"))
                    .map(Value::String)
                    .collect(),
            ),
        );
    }

    // --- phase 0: runtime materialization FIRST ---
    if let Err(e) = _resolve_data_refs(paths, data, receipt) {
        return fail_with(
            paths,
            receipt,
            stamp,
            &e,
            "dxp4800 converge failed (storage refs)",
        );
    }
    phase_zero(
        paths,
        config,
        data,
        receipt,
        stamp,
        yaml_sha,
        want_release,
        pin_sha256,
        base_action,
        stopped,
        apps_start_long,
        pull_set,
        changed,
        want_enabled,
        want_images,
        running,
        pending_cleared,
        &this_boot,
        files,
        fingerprint,
    )
}

fn _resolve_data_refs(
    paths: &Paths,
    data: &Value,
    receipt: &mut Map<String, Value>,
) -> Result<(), String> {
    let user_persist = paths.user_persist.clone();
    let resolve = |r: &str| -> Option<String> {
        let mut cands = vec![r.to_string()];
        match r {
            "zfs/datasets.yaml" => cands.push("datasets.yaml".to_string()),
            "datasets.yaml" => cands.push("zfs/datasets.yaml".to_string()),
            "zfs/snapshot-policy.yaml" => cands.push("snapshot-policy.yaml".to_string()),
            "snapshot-policy.yaml" => cands.push("zfs/snapshot-policy.yaml".to_string()),
            _ => {}
        }
        cands.into_iter().find(|c| user_persist.join(c).is_file())
    };
    for key in ["datasets_ref", "snapshot_policy_ref"] {
        if let Some(r) = data
            .pointer(&format!("/storage/{key}"))
            .and_then(Value::as_str)
        {
            match resolve(r) {
                None => {
                    return Err(format!("storage.{key}: referenced file missing: {r}"));
                }
                Some(found) if found != r => {
                    let n = format!(
                        "storage.{key}: {r} not on disk, using {found} (deprecated spelling fallback)"
                    );
                    log(&n);
                    note(receipt, &n);
                }
                _ => {}
            }
        }
    }
    Ok(())
}

// ============================ TZ helpers ============================

pub fn tz_scan_wants_dir(wants: &Path, found: &mut BTreeSet<String>) -> Result<(), String> {
    let entries = match std::fs::read_dir(wants) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "enablement dir {} unreadable: {e}",
                wants.display()
            ));
        }
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(".timer")
        {
            found.insert(name.to_string());
        }
    }
    Ok(())
}

pub fn tz_wants_timer_names(wants_dirs: Option<&[PathBuf]>) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let hook_dirs: Vec<PathBuf> = if let Some(dirs) = wants_dirs {
        dirs.to_vec()
    } else if allow_env() {
        match std::env::var("DXP4800_WANTS_DIRS")
            .ok()
            .filter(|v| !v.is_empty())
        {
            Some(hook) => std::env::split_paths(&hook).collect(),
            None => vec![],
        }
    } else {
        vec![]
    };
    if hook_dirs.is_empty() {
        for root in WANTS_SYSTEM_ROOTS {
            let children = match std::fs::read_dir(root) {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("enablement root {root} unreadable: {e}")),
            };
            let mut names: Vec<String> = Vec::new();
            for child in children.flatten() {
                if let Some(n) = child.file_name().to_str() {
                    names.push(n.to_string());
                }
            }
            names.sort();
            for child in names {
                if WANTS_SUFFIXES.iter().any(|s| child.ends_with(s)) {
                    tz_scan_wants_dir(&Path::new(root).join(&child), &mut found)?;
                }
            }
        }
        return Ok(found);
    }
    for entry in &hook_dirs {
        tz_scan_wants_dir(entry, &mut found)?;
        let children = match std::fs::read_dir(entry) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "enablement root {} unreadable: {e}",
                    entry.display()
                ));
            }
        };
        let mut names: Vec<String> = Vec::new();
        for child in children.flatten() {
            if let Some(n) = child.file_name().to_str() {
                names.push(n.to_string());
            }
        }
        names.sort();
        for child in names {
            if WANTS_SUFFIXES.iter().any(|s| child.ends_with(s)) {
                tz_scan_wants_dir(&entry.join(&child), &mut found)?;
            }
        }
    }
    Ok(found)
}

pub fn tz_dropin_dirs_for(name: &str) -> Vec<String> {
    let mut dirs = vec![format!("{name}.d")];
    let stem = name.strip_suffix(".timer").unwrap_or(name);
    if let Some(at) = name.find('@') {
        let base = &name[..at];
        let tmpl = format!("{base}@.timer");
        if !dirs.contains(&format!("{tmpl}.d")) {
            dirs.push(format!("{tmpl}.d"));
        }
        for i in 1..base.split('-').count() {
            let cand = format!(
                "{}-@.timer.d",
                base.split('-').take(i).collect::<Vec<_>>().join("-")
            );
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
        let parts: Vec<&str> = stem.split('-').collect();
        for i in 1..parts.len() {
            let cand = format!("{}-.timer.d", parts[..i].join("-"));
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
    } else {
        let parts: Vec<&str> = stem.split('-').collect();
        for i in 1..parts.len() {
            let cand = format!("{}-.timer.d", parts[..i].join("-"));
            if !dirs.contains(&cand) {
                dirs.push(cand);
            }
        }
    }
    dirs.push("timer.d".to_string());
    dirs
}

pub fn tz_fold_continuations(text: &str) -> String {
    // Mirrors `re.sub(r"\\\r?\n[ \t]*", "", text)`: drop the backslash,
    // the newline, and the next line's leading whitespace.
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let mut lookahead = chars.clone();
            let folded = match lookahead.next() {
                Some('\r') if lookahead.next() == Some('\n') => true,
                Some('\n') => true,
                _ => false,
            };
            if folded {
                while matches!(lookahead.peek(), Some(' ' | '\t')) {
                    lookahead.next();
                }
                chars = lookahead;
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn oncalendar_re() -> Regex {
    Regex::new(r"(?m)^\s*OnCalendar\s*=").unwrap()
}

pub fn tz_unit_has_oncalendar(name: &str, roots: &[&str]) -> Option<bool> {
    let mut seen_file = false;
    let mut cands = vec![name.to_string()];
    if let Some(at) = name.find('@') {
        cands.push(format!("{}@.timer", &name[..at]));
    }
    for cand in &cands {
        for root in roots {
            let path = Path::new(root).join(cand);
            // Mirrors os.path.isfile (missing/unstatable reads as "not a
            // file" and skips; unreadable CONTENT fails safe below).
            let is_file = std::fs::metadata(&path)
                .map(|m| m.is_file())
                .unwrap_or(false);
            if !is_file {
                continue;
            }
            seen_file = true;
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    if oncalendar_re().is_match(&tz_fold_continuations(&text)) {
                        return Some(true);
                    }
                }
                Err(_) => return Some(true),
            }
        }
    }
    for dname in tz_dropin_dirs_for(name) {
        for root in roots {
            let ddir = Path::new(root).join(&dname);
            let children: Vec<String> = match std::fs::read_dir(&ddir) {
                Ok(entries) => {
                    let mut names: Vec<String> = entries
                        .filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().into_string().ok())
                        .collect();
                    names.sort();
                    names
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::symlink_metadata(&ddir) {
                        Err(en) if en.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return Some(true),
                        Ok(_) => return Some(true),
                    }
                }
                Err(_) => return Some(true),
            };
            for child in children {
                if !child.ends_with(".conf") {
                    continue;
                }
                match std::fs::read_to_string(ddir.join(&child)) {
                    Ok(text) => {
                        if oncalendar_re().is_match(&tz_fold_continuations(&text)) {
                            return Some(true);
                        }
                    }
                    Err(_) => return Some(true),
                }
            }
        }
    }
    if !seen_file {
        return None;
    }
    Some(false)
}

pub fn tz_wallclockified_monotonic(roots: Option<&[&str]>) -> BTreeSet<String> {
    let roots: &[&str] = roots.unwrap_or(WANTS_SYSTEM_ROOTS);
    let mut out = BTreeSet::new();
    for (name, _) in TZ_MONOTONIC_ONLY_TIMERS {
        if let Some(true) = tz_unit_has_oncalendar(name, roots) {
            out.insert(name.to_string());
        }
    }
    out
}

pub fn tz_expected_declaration_timers(want_enabled: &[String]) -> Vec<String> {
    let mut timers = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
        "dxp4800-tempmon.timer".to_string(),
    ];
    if want_enabled.iter().any(|n| n == "smart") {
        timers.push("dxp4800-smart-collect.timer".to_string());
    }
    if want_enabled.iter().any(|n| n == "borg") {
        timers.push("dxp4800-borg-backup.timer".to_string());
    }
    timers
}

pub fn tz_rezone_targets(
    want_enabled: Option<BTreeSet<String>>,
    wants_extra: Option<BTreeSet<String>>,
) -> Vec<String> {
    let enabled: BTreeSet<String> = want_enabled.unwrap_or_else(|| {
        ["smart".to_string(), "borg".to_string()]
            .into_iter()
            .collect()
    });
    let mut targets = vec![
        "dxp4800-site-fetch.timer".to_string(),
        "dxp4800-scrub.timer".to_string(),
    ];
    if enabled.contains("smart") {
        targets.push("dxp4800-smart-collect.timer".to_string());
    }
    if enabled.contains("borg") {
        targets.push("dxp4800-borg-backup.timer".to_string());
    }
    targets.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
    targets.extend(TZ_DISTRO_WALLCLOCK_TARGETS.iter().map(|s| s.to_string()));
    if let Some(extra) = wants_extra {
        let mut v: Vec<String> = extra.into_iter().collect();
        v.sort();
        targets.extend(v);
    }
    let mono: BTreeSet<&str> = TZ_MONOTONIC_ONLY_TIMERS.iter().map(|(n, _)| *n).collect();
    let out: BTreeSet<String> = targets
        .into_iter()
        .filter(|t| !mono.contains(t.as_str()))
        .collect();
    let mut v: Vec<String> = out.into_iter().collect();
    v.sort();
    v
}

pub fn tz_rezone_pending(paths: &Paths) -> bool {
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
        Ok(_) => true,
    }
}

pub fn tz_rezone_pending_write(paths: &Paths, want_tz: &str) -> Result<(), String> {
    use std::io::Write as _;
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    let tmp = paths
        .state_dir
        .join(format!(".{TZ_REZONE_PENDING_FILE}.{}", std::process::id()));
    std::fs::create_dir_all(&paths.state_dir)
        .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
    {
        let mut fh = std::fs::File::create(&tmp)
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        let body = dxp4800_core::json_sorted_string(&serde_json::json!({"want_tz": want_tz}));
        fh.write_all(body.as_bytes())
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        fh.flush()
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
        fh.sync_all()
            .map_err(|e| format!("timer re-zone pending record unwritable: {e}"))?;
    }
    // Evacuate directories at the marker path (never through a mount).
    let mut evacs: Vec<PathBuf> = Vec::new();
    let evacuate = |p: &Path, tmp: &Path| -> Result<Option<PathBuf>, String> {
        let st = match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                let _ = std::fs::remove_file(tmp);
                return Err(format!("timer re-zone pending dir marker unreadable: {e}"));
            }
            Ok(s) => s,
        };
        if !st.file_type().is_dir() {
            return Ok(None);
        }
        if is_mount(p) {
            let _ = std::fs::remove_file(tmp);
            return Err(format!(
                "timer re-zone pending dir marker is a mount ({p} is mounted — refusing to move through it)",
                p = p.display()
            ));
        }
        let evac = PathBuf::from(format!("{}.evac.{}", p.display(), std::process::id()));
        std::fs::rename(p, &evac).map_err(|e| {
            let _ = std::fs::remove_file(tmp);
            format!("timer re-zone pending dir marker unevacuable: {e}")
        })?;
        Ok(Some(evac))
    };
    let restore = |evacs: &[PathBuf], p: &Path| -> Option<String> {
        let mut problems = Vec::new();
        for evac in evacs.iter().rev() {
            if p.exists() {
                problems.push(format!(
                    "{evac}: marker path occupied, cannot restore",
                    evac = evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::rename(evac, p) {
                problems.push(format!("restore failed for {}: {e}", evac.display()));
            }
        }
        if problems.is_empty() {
            None
        } else {
            Some(format!("evac restore failed ({})", problems.join("; ")))
        }
    };
    let drop_evacs = |evacs: &[PathBuf]| {
        // Post-success cleanup only (the marker write landed, so a
        // leftover evac is litter, never a lost retry): rmtree it,
        // never delete through a mount, never fail the converge over
        // cleanup — warn loudly to the log instead.
        for evac in evacs {
            if is_mount(evac) {
                log(&format!(
                    "timer re-zone pending evac is a mount, leaving it in place: {}",
                    evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::read_dir(evac) {
                log(&format!(
                    "timer rezone pending evac cleanup skipped ({}): {e}",
                    evac.display()
                ));
                continue;
            }
            if let Err(e) = std::fs::remove_dir_all(evac) {
                log(&format!(
                    "timer re-zone pending evac removal failed ({}): {e}",
                    evac.display()
                ));
            }
        }
    };
    match evacuate(&path, &tmp) {
        Ok(None) => {}
        Ok(Some(ev)) => evacs.push(ev),
        Err(e) => return Err(e),
    }
    // Fixture injection (same family as the other DXP4800_* hooks):
    // force the post-evac replace to fail so tests can prove the
    // evacuated dir is restored instead of stranded.
    let injected_failure = allow_env()
        && std::env::var("DXP4800_INJECT_PENDING_REPLACE_FAILURE").as_deref() == Ok("1");
    let do_replace = || -> std::io::Result<()> {
        if injected_failure {
            return Err(std::io::Error::other(
                "injected replace failure (DXP4800_INJECT_PENDING_REPLACE_FAILURE)",
            ));
        }
        std::fs::rename(&tmp, &path)
    };
    match do_replace() {
        Ok(()) => {}
        Err(e)
            if !injected_failure
                && (e.kind() == std::io::ErrorKind::IsADirectory
                    || e.raw_os_error() == Some(libc::ENOTDIR)) =>
        {
            match evacuate(&path, &tmp) {
                Ok(Some(ev)) => {
                    evacs.push(ev);
                    if let Err(e2) = std::fs::rename(&tmp, &path) {
                        let rn = restore(&evacs, &path);
                        let _ = std::fs::remove_file(&tmp);
                        let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                        if let Some(r) = rn {
                            msg.push_str(&format!("; {r}"));
                        }
                        return Err(msg);
                    }
                }
                Ok(None) => {
                    if let Err(e2) = std::fs::rename(&tmp, &path) {
                        let rn = restore(&evacs, &path);
                        let _ = std::fs::remove_file(&tmp);
                        let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                        if let Some(r) = rn {
                            msg.push_str(&format!("; {r}"));
                        }
                        return Err(msg);
                    }
                }
                Err(e2) => {
                    let rn = restore(&evacs, &path);
                    let _ = std::fs::remove_file(&tmp);
                    let mut msg = format!("timer re-zone pending record unwritable: {e2}");
                    if let Some(r) = rn {
                        msg.push_str(&format!("; {r}"));
                    }
                    return Err(msg);
                }
            }
        }
        Err(e) => {
            let rn = restore(&evacs, &path);
            let _ = std::fs::remove_file(&tmp);
            let mut msg = format!("timer re-zone pending record unwritable: {e}");
            if let Some(r) = rn {
                msg.push_str(&format!("; {r}"));
            }
            return Err(msg);
        }
    }
    drop_evacs(&evacs);
    if let Ok(dir) = std::fs::File::open(&paths.state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn is_mount(path: &Path) -> bool {
    // Best-effort mount detection: compare st_dev of the path and its parent.
    let here = std::fs::metadata(path).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.dev()
    });
    let parent_dev = path
        .parent()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.dev()
        });
    match (here, parent_dev) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

pub fn tz_rezone_pending_clear(paths: &Paths) -> Result<Option<String>, String> {
    let path = paths.state_dir.join(TZ_REZONE_PENDING_FILE);
    let st = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("timer re-zone pending marker unreadable: {e}")),
        Ok(s) => s,
    };
    if st.file_type().is_dir() {
        if is_mount(&path) {
            return Err(format!(
                "timer re-zone pending dir marker is a mount ({} is mounted — refusing to clear through it)",
                path.display()
            ));
        }
        let kids: Vec<_> = std::fs::read_dir(&path)
            .map_err(|e| format!("timer re-zone pending dir marker unreadable: {e}"))?
            .collect();
        if !kids.is_empty() {
            return Err(format!(
                "timer re-zone pending dir marker is not empty ({} entries — refusing to delete unknown content on the clear path)",
                kids.len()
            ));
        }
        std::fs::remove_dir(&path)
            .map_err(|e| format!("timer re-zone pending marker removal failed: {e}"))?;
        return Ok(Some(
            "pending marker was an empty directory (self-healed)".to_string(),
        ));
    }
    std::fs::remove_file(&path)
        .map_err(|e| format!("timer re-zone pending marker removal failed: {e}"))?;
    Ok(None)
}

pub fn tz_slot_subvol(cmdline_path: &str) -> Option<String> {
    let cmdline = std::fs::read_to_string(cmdline_path).ok()?;
    // `subvol=@slot-(a|b)` not followed by [a-z] (regex crate has no look-around).
    let mut search = cmdline.as_str();
    while let Some(pos) = search.find("subvol=@slot-") {
        let rest = &search[pos + "subvol=@slot-".len()..];
        let mut chars = rest.chars();
        if let Some(c @ ('a' | 'b')) = chars.next() {
            match chars.next() {
                Some(n) if n.is_ascii_lowercase() => {}
                _ => return Some(format!("@slot-{c}")),
            }
        }
        search = &search[pos + 1..];
    }
    None
}

fn run_capture(argv: &[&str]) -> Option<(i32, String, String)> {
    let (prog, args) = argv.split_first()?;
    let out = std::process::Command::new(prog).args(args).output().ok()?;
    Some((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub fn tz_findmnt_field(field: &str) -> String {
    match run_capture(&["findmnt", "-n", "-o", field, "/"]) {
        Some((0, stdout, _)) => stdout.trim().to_string(),
        _ => String::new(),
    }
}

pub fn tz_proc_mounts_field(index: usize, path: Option<&Path>) -> String {
    let owned;
    let path = match path {
        Some(p) => p,
        None => {
            owned = if allow_env() {
                std::env::var("DXP4800_PROC_MOUNTS")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
            } else {
                PathBuf::from("/proc/mounts")
            };
            &owned
        }
    };
    let mut found = String::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() > index && parts[1] == "/" {
                found = parts[index].to_string();
            }
        }
    }
    found
}

pub fn tz_root_fs() -> &'static str {
    let primary = tz_findmnt_field("FSTYPE");
    let fallback = tz_proc_mounts_field(2, None);
    if !primary.is_empty() && !fallback.is_empty() {
        if primary != fallback {
            return "unknown";
        }
        return if primary == "btrfs" { "btrfs" } else { "other" };
    }
    let lone = if !primary.is_empty() {
        primary
    } else {
        fallback
    };
    if lone.is_empty() {
        return "unknown";
    }
    if lone == "btrfs" {
        return "btrfs";
    }
    "unknown"
}

pub fn tz_norm_dev(dev: &str) -> String {
    let parts: Vec<&str> = dev.split_whitespace().collect();
    let first = match parts.first() {
        Some(f) if !f.is_empty() => f,
        _ => return String::new(),
    };
    let node = first.split('[').next().unwrap_or("");
    if node.is_empty() {
        return String::new();
    }
    std::fs::canonicalize(node)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| node.to_string())
}

pub fn tz_slot_topmount() -> Option<(String, String)> {
    let has_btrfs = std::process::Command::new("btrfs")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_btrfs {
        // `which btrfs` equivalent: PATH lookup.
        if std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|d| d.join("btrfs").is_file()))
            .unwrap_or(false)
        {
        } else {
            return None;
        }
    }
    let fstype = tz_findmnt_field("FSTYPE");
    let fallback_fstype = tz_proc_mounts_field(2, None);
    if !fstype.is_empty() && !fallback_fstype.is_empty() && fstype != fallback_fstype {
        return None;
    }
    let fstype = if fstype.is_empty() {
        fallback_fstype
    } else {
        fstype
    };
    if fstype != "btrfs" {
        return None;
    }
    let cmdline_src: PathBuf = if allow_env() {
        std::env::var("DXP4800_CMDLINE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/cmdline"))
    } else {
        PathBuf::from("/proc/cmdline")
    };
    let slot = tz_slot_subvol(&cmdline_src.to_string_lossy())?;
    let dev_find = tz_norm_dev(&tz_findmnt_field("SOURCE"));
    let dev_proc = tz_norm_dev(&tz_proc_mounts_field(0, None));
    if !dev_find.is_empty() && !dev_proc.is_empty() && dev_find != dev_proc {
        return None;
    }
    let dev = if !dev_find.is_empty() {
        dev_find
    } else {
        dev_proc
    };
    if dev.is_empty() {
        return None;
    }
    Some((dev, slot))
}

pub fn tz_btrfs_root() -> bool {
    tz_root_fs() == "btrfs"
}

pub fn tz_root_mount_ro() -> &'static str {
    let opts = tz_findmnt_field("OPTIONS");
    let fallback = tz_proc_mounts_field(3, None);
    let has_ro = |s: &str| format!(",{s},").contains(",ro,");
    if !opts.is_empty() && !fallback.is_empty() {
        if has_ro(&opts) != has_ro(&fallback) {
            return "unknown";
        }
        return if has_ro(&opts) { "ro" } else { "rw" };
    }
    let o = if !opts.is_empty() { opts } else { fallback };
    if o.is_empty() {
        return "unknown";
    }
    if has_ro(&o) { "ro" } else { "rw" }
}

pub fn tz_residual_topmounts(run_dir: &Path, mounts_path: Option<&Path>) -> Vec<String> {
    let mp_owned: PathBuf = match mounts_path {
        Some(p) => p.to_path_buf(),
        None => {
            if allow_env() {
                std::env::var("DXP4800_PROC_MOUNTS")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
            } else {
                PathBuf::from("/proc/mounts")
            }
        }
    };
    let text = match std::fs::read_to_string(&mp_owned) {
        Ok(t) => t,
        Err(e) => {
            return vec![format!(
                "{} unreadable (residue unverifiable: {e})",
                mp_owned.display()
            )];
        }
    };
    let mut found = Vec::new();
    let mut entries = 0usize;
    let mut has_root = false;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        entries += 1;
        if parts[1] == "/" {
            has_root = true;
        }
        let mpnt = parts[1];
        let base = mpnt.rsplit('/').next().unwrap_or("");
        if TZ_TOPMOUNT_PREFIXES.iter().any(|p| base.starts_with(p)) {
            found.push(mpnt.to_string());
        }
        let _ = run_dir;
    }
    if entries == 0 {
        return vec![format!(
            "{} empty (residue unverifiable: no entries parsed)",
            mp_owned.display()
        )];
    }
    if !has_root {
        return vec![format!(
            "{} has no / entry (residue unverifiable: table unparseable)",
            mp_owned.display()
        )];
    }
    found.sort();
    found.dedup();
    found
}

pub fn tz_live_link_ok(etc_link: &Path, want_link: &str, want_target: &Path) -> bool {
    let Ok(actual) = std::fs::read_link(etc_link) else {
        return false;
    };
    if actual.to_string_lossy() != want_link {
        return false;
    }
    let (Ok(current), Ok(want)) = (std::fs::read(etc_link), std::fs::read(want_target)) else {
        return false;
    };
    current == want
}

pub fn tz_ensure_slot_ro(dev: &str, slot: &str) -> (bool, String) {
    // Private top-level mount dir under the run dir (mirrors mkdtemp(prefix, dir=RUN_DIR)).
    let mp = {
        let run = if allow_env() {
            std::env::var("DXP4800_RUN_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/run"))
        } else {
            PathBuf::from("/run")
        };
        match tempfile_in(&run, "tzflag-") {
            Some(d) => d,
            None => {
                return (false, "tzflag mkdtemp failed: cannot create".to_string());
            }
        }
    };
    let mut mounted = false;
    let mut result: Option<(bool, String)> = None;
    let mnt = std::process::Command::new("mount")
        .args(["-o", "subvolid=5", dev])
        .arg(&mp)
        .output();
    match mnt {
        Err(e) => {
            let _ = std::fs::remove_dir_all(&mp);
            return (false, format!("flag check spawn failed: {e}"));
        }
        Ok(o) if !o.status.success() => {
            let _ = std::fs::remove_dir_all(&mp);
            return (
                false,
                format!(
                    "flag check topmount failed rc={} err={}",
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stderr)
                        .trim()
                        .chars()
                        .take(160)
                        .collect::<String>()
                ),
            );
        }
        Ok(_) => mounted = true,
    }
    let get = std::process::Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
        ])
        .output();
    // A spawn failure AFTER the mount succeeded owns the umount note
    // below (mirrors the OSError handler: clean unmount appends the
    // ownership note, residual rides along instead).
    let mut post_mount_spawn_failed = false;
    let outcome: (bool, String) = match get {
        Err(e) => {
            post_mount_spawn_failed = true;
            (false, format!("flag read-back failed: spawn failed: {e}"))
        }
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "ro=true" => {
            if tz_root_mount_ro() != "ro" {
                (
                    false,
                    format!(
                        "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                        tz_root_mount_ro()
                    ),
                )
            } else {
                (true, "flag already ro=true".to_string())
            }
        }
        Ok(o) if o.status.success() => {
            let fix = std::process::Command::new("btrfs")
                .args([
                    "property",
                    "set",
                    "-ts",
                    &format!("{}/{}", mp.display(), slot),
                    "ro",
                    "true",
                ])
                .output();
            match fix {
                Err(e) => {
                    post_mount_spawn_failed = true;
                    (false, format!("flag re-assert failed: spawn failed: {e}"))
                }
                Ok(f) if !f.status.success() => (
                    false,
                    format!(
                        "flag re-assert failed rc={} err={}",
                        f.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&f.stderr)
                            .trim()
                            .chars()
                            .take(160)
                            .collect::<String>()
                    ),
                ),
                Ok(_) => {
                    let get2 = std::process::Command::new("btrfs")
                        .args([
                            "property",
                            "get",
                            "-ts",
                            &format!("{}/{}", mp.display(), slot),
                            "ro",
                        ])
                        .output();
                    match get2 {
                        Ok(g)
                            if g.status.success()
                                && String::from_utf8_lossy(&g.stdout).trim() == "ro=true" =>
                        {
                            if tz_root_mount_ro() != "ro" {
                                (
                                    false,
                                    format!(
                                        "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                                        tz_root_mount_ro()
                                    ),
                                )
                            } else {
                                (true, "flag re-asserted (stale toggle healed)".to_string())
                            }
                        }
                        Ok(g) => (
                            false,
                            format!(
                                "flag still cleared after re-assert ({})",
                                String::from_utf8_lossy(&g.stdout)
                                    .trim()
                                    .chars()
                                    .take(80)
                                    .collect::<String>()
                            ),
                        ),
                        Err(e) => {
                            post_mount_spawn_failed = true;
                            (false, format!("flag read-back failed: spawn failed: {e}"))
                        }
                    }
                }
            }
        }
        Ok(o) => (
            false,
            format!(
                "flag read-back failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            ),
        ),
    };
    result = Some(outcome);
    let (uok, udetail) = tz_umount_tree(&mp, None);
    if !uok {
        let prev = result.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        result = Some((false, format!("{prev}; {udetail}")));
    } else if !udetail.is_empty() {
        if let Some((ok, d)) = result.take() {
            if ok {
                result = Some((true, format!("{d} ({udetail})")));
            } else if !post_mount_spawn_failed {
                result = Some((false, d));
            } else {
                result = Some((false, format!("{d} (unmounted after spawn failure)")));
            }
        }
    } else if mounted
        && post_mount_spawn_failed
        && let Some((ok, d)) = result.take()
    {
        if !ok {
            result = Some((false, format!("{d} (unmounted after spawn failure)")));
        } else {
            result = Some((true, d));
        }
    }
    tz_cleanup_mp(&mp, None);
    result.unwrap_or((false, "flag check: no result".to_string()))
}

fn tempfile_in(dir: &Path, prefix: &str) -> Option<PathBuf> {
    let _ = std::fs::create_dir_all(dir);
    for i in 0..100u32 {
        let cand = dir.join(format!("{prefix}{}-{i}", std::process::id()));
        if std::fs::create_dir(&cand).is_ok() {
            return Some(cand);
        }
    }
    None
}

pub fn tz_cleanup_mp(mp: &Path, mounts_path: Option<&Path>) -> bool {
    let default_mp = PathBuf::from("/proc/mounts");
    let mp_path: &Path = match mounts_path {
        Some(p) => p,
        None => &default_mp,
    };
    let table: PathBuf = if allow_env() && mounts_path.is_none() {
        std::env::var("DXP4800_PROC_MOUNTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
    } else {
        mp_path.to_path_buf()
    };
    if let Ok(text) = std::fs::read_to_string(&table) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && Path::new(parts[1]) == mp {
                return false;
            }
        }
    } else {
        return false;
    }
    let _ = std::fs::remove_dir(mp);
    !mp.exists()
}

pub fn tz_umount_tree(mp: &Path, mounts_path: Option<&Path>) -> (bool, String) {
    let mut last = String::new();
    for _ in 0..2 {
        match std::process::Command::new("umount").arg(mp).output() {
            Err(e) => {
                last = format!("spawn failed: {e}");
                break;
            }
            Ok(o) if o.status.success() => {
                last.clear();
                break;
            }
            Ok(o) => {
                last = String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect();
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    if !last.is_empty() {
        let _ = std::process::Command::new("umount")
            .args(["-l"])
            .arg(mp)
            .output();
    }
    let default_mp = PathBuf::from("/proc/mounts");
    let table: PathBuf = if allow_env() && mounts_path.is_none() {
        std::env::var("DXP4800_PROC_MOUNTS")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/proc/mounts"))
    } else {
        mounts_path.map(Path::to_path_buf).unwrap_or(default_mp)
    };
    let text = match std::fs::read_to_string(&table) {
        Ok(t) => t,
        Err(_) => {
            return (
                false,
                format!(
                    "umount unverifiable ({} unreadable; last: {last})",
                    table.display()
                ),
            );
        }
    };
    let mut entries = 0usize;
    let mut has_root = false;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        entries += 1;
        if parts[1] == "/" {
            has_root = true;
        }
        if parts.len() >= 2 && Path::new(parts[1]) == mp {
            return (
                false,
                format!(
                    "umount FAILED (residual rw topmount at {} — slot writable; last: {last})",
                    mp.display()
                ),
            );
        }
    }
    if entries == 0 {
        return (
            false,
            format!(
                "umount unverifiable ({} empty — no entries parsed; last: {last})",
                table.display()
            ),
        );
    }
    if !has_root {
        return (
            false,
            format!(
                "umount unverifiable ({} has no / entry — table unparseable; last: {last})",
                table.display()
            ),
        );
    }
    if last.is_empty() {
        (true, String::new())
    } else {
        (true, format!("umount needed lazy fallback ({last})"))
    }
}

/// Direct symlink rewrite shared by the quiet/normal paths.
/// Returns (ok, note, rebounded).
pub fn tz_direct_rewrite(
    link: &Path,
    want_link: &str,
    want_target: &Path,
    want_tz: &str,
    hook: bool,
    where_: &str,
) -> (bool, String, bool) {
    let w = if where_.is_empty() {
        String::new()
    } else {
        format!(" {where_}")
    };
    let verify = || -> bool {
        let Ok(actual) = std::fs::read_link(link) else {
            return false;
        };
        if actual.to_string_lossy() != want_link {
            return false;
        }
        let (Ok(current), Ok(want)) = (std::fs::read(link), std::fs::read(want_target)) else {
            return false;
        };
        current == want
    };
    if let Ok(md) = std::fs::symlink_metadata(link)
        && md.file_type().is_dir()
        && !md.file_type().is_symlink()
    {
        let note = "link path is a directory (refusing to create a nested link)".to_string();
        if !hook {
            return (false, note, false);
        }
        return (
            true,
            format!("effective timezone fix failed{w}: {note}"),
            false,
        );
    }
    let remove_ok = if std::fs::symlink_metadata(link).is_ok() {
        std::fs::remove_file(link).is_ok()
    } else {
        true
    };
    if remove_ok {
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(want_link, link).is_ok();
        #[cfg(not(unix))]
        let link_ok = false;
        if link_ok {
            if verify() {
                return (
                    true,
                    format!("effective timezone fixed{w}: {want_tz}"),
                    true,
                );
            }
            if !hook {
                return (
                    false,
                    format!(
                        "direct rewrite read-back mismatch (link is not {want_link} with matching bytes)"
                    ),
                    false,
                );
            }
            return (
                true,
                format!("effective timezone fix failed{w}: read-back mismatch (want {want_tz})"),
                false,
            );
        }
    }
    if hook {
        // Fixture copy fallback (hook only, never the real /etc/localtime).
        match (std::fs::read(want_target), std::fs::File::create(link)) {
            (Ok(bytes), Ok(mut fh)) => {
                use std::io::Write as _;
                if fh.write_all(&bytes).is_ok() && verify() {
                    return (
                        true,
                        format!("effective timezone copied{w} (fixture fallback): {want_tz}"),
                        true,
                    );
                }
                return (
                    true,
                    format!("effective timezone copied{w} but read-back mismatch (want {want_tz})"),
                    false,
                );
            }
            _ => {
                return (
                    true,
                    format!("effective timezone fix failed{w}: copy failed (want {want_tz})"),
                    false,
                );
            }
        }
    }
    (
        false,
        format!(
            "direct rewrite failed: {}",
            if remove_ok { "link" } else { "remove" }
        ),
        false,
    )
}

/// Real-host effective-zone check for the link-already-correct run.
pub fn tz_quiet_display_verify(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
) -> Result<(), String> {
    if hook {
        return Ok(());
    }
    let show = std::process::Command::new(&paths.timedatectl)
        .args(["show", "-p", "Timezone", "--value"])
        .output()
        .map_err(|e| format!("effective zone read-back spawn failed ({e})"))?;
    let effective = String::from_utf8_lossy(&show.stdout).trim().to_string();
    if !show.status.success() || effective != want_tz {
        tz_nudge_consumers(paths, receipt, want_tz, false, want_enabled)?;
    }
    Ok(())
}

/// Restart timedated + re-arm active wall-clock timers after a TZ repair.
///
/// timedated serves a cached zone until restarted, so the restart is
/// load-bearing, not a courtesy — the quiet path needs it exactly like
/// the normal path, or a repaired link keeps displaying the old zone
/// with no signal.
pub fn tz_nudge_consumers(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    want_tz: &str,
    hook: bool,
    want_enabled: Option<BTreeSet<String>>,
) -> Result<(), String> {
    let want: Option<BTreeSet<String>> = want_enabled;
    if hook {
        // The hook branch is decided BEFORE the scan so a scan failure stays
        // best-effort here (suppressed, never loud): hook nudges ride
        // discovery opportunistically, they never gate on it.
        let discovered = tz_wants_timer_names(None).unwrap_or_default();
        let mut targets = tz_rezone_targets(want.clone(), Some(discovered));
        for m in tz_wallclockified_monotonic(None).into_iter() {
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
        let _ = std::process::Command::new(&paths.systemctl)
            .args(["try-restart", "systemd-timedated.service"])
            .output();
        for unit in &targets {
            let probe = std::process::Command::new(&paths.systemctl)
                .args(["is-active", "--quiet", unit])
                .output();
            if let Ok(o) = probe
                && o.status.success()
            {
                let _ = std::process::Command::new(&paths.systemctl)
                    .args(["restart", unit])
                    .output();
            }
        }
        note(receipt, "hook nudge best-effort (host zone not read back)");
        let _ = want_tz;
        return Ok(());
    }
    tz_rezone_pending_write(paths, want_tz)?;
    // Real-host entry owns the pending record from here on: the write
    // lands BEFORE the enablement scan, so a scan failure cannot strand
    // an unwritten pending (the next run retries on the marker).
    let discovered = tz_wants_timer_names(None)?;
    let mut targets = tz_rezone_targets(want, Some(discovered));
    for m in tz_wallclockified_monotonic(None) {
        if !targets.contains(&m) {
            note(
                receipt,
                &format!("monotonic {m} wall-clock-ified by drop-in, re-zoned"),
            );
            targets.push(m);
        }
    }
    let proc = std::process::Command::new(&paths.systemctl)
        .args(["try-restart", "systemd-timedated.service"])
        .output()
        .map_err(|e| format!("timedated restart spawn failed: {e}"))?;
    if !proc.status.success() {
        return Err(format!(
            "timedated restart failed (rc={}): {}",
            proc.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&proc.stderr)
                .trim()
                .chars()
                .take(160)
                .collect::<String>()
        ));
    }
    let show = std::process::Command::new(&paths.timedatectl)
        .args(["show", "-p", "Timezone", "--value"])
        .output()
        .map_err(|e| format!("effective zone read-back spawn failed: {e}"))?;
    let effective = String::from_utf8_lossy(&show.stdout).trim().to_string();
    if !show.status.success() || effective != want_tz {
        return Err(format!(
            "effective zone read-back mismatch: timedated shows {effective:?}, want {want_tz:?}"
        ));
    }
    for unit in &targets {
        let probe = std::process::Command::new(&paths.systemctl)
            .args(["is-active", "--quiet", unit])
            .output();
        let probe = probe.map_err(|e| format!("timer {unit} probe spawn failed: {e}"))?;
        if probe.status.success() {
            let restarted = std::process::Command::new(&paths.systemctl)
                .args(["restart", unit])
                .output()
                .map_err(|e| format!("re-zone {unit} spawn failed: {e}"))?;
            if !restarted.status.success() {
                return Err(format!(
                    "re-zone {unit} failed (rc={}): {}",
                    restarted.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&restarted.stderr)
                        .trim()
                        .chars()
                        .take(160)
                        .collect::<String>()
                ));
            }
            note(receipt, &format!("timer re-zoned: {unit}"));
        } else {
            match probe.status.code() {
                Some(3) | Some(4) => {
                    if TZ_STATIC_WALLCLOCK_TIMERS.contains(&unit.as_str()) {
                        let en = std::process::Command::new(&paths.systemctl)
                            .args(["is-enabled", unit])
                            .output();
                        let mut mask_note = "";
                        if let Ok(eo) = en {
                            let text = format!(
                                "{}{}",
                                String::from_utf8_lossy(&eo.stdout),
                                String::from_utf8_lossy(&eo.stderr)
                            );
                            if text.contains("masked") {
                                mask_note = " (masked)";
                            }
                        }
                        return Err(format!(
                            "static timer {unit} not active{mask_note} (is-active rc={:?}): snapshots/reports would stop with no signal",
                            probe.status.code()
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "timer {unit} probe unexpected rc={:?}: {}",
                        probe.status.code(),
                        String::from_utf8_lossy(&probe.stderr)
                            .trim()
                            .chars()
                            .take(160)
                            .collect::<String>()
                    ));
                }
            }
        }
    }
    if let Some(heal_note) = tz_rezone_pending_clear(paths)? {
        note(receipt, &heal_note);
    }
    Ok(())
}

pub fn store_usage_percent(path: &str) -> Option<u64> {
    // Mirrors shutil.disk_usage(path): 100*used/total, None when unreadable.
    use std::ffi::CString;
    use std::mem::MaybeUninit;
    let c = CString::new(path).ok()?;
    let mut buf = MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(c.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { buf.assume_init() };
    // f_blocks/f_bavail in fragments of f_frsize; guard zero total.
    let total = (st.f_blocks as u128).checked_mul(st.f_frsize as u128)?;
    if total == 0 {
        return None;
    }
    let avail = (st.f_bavail as u128).checked_mul(st.f_frsize as u128)?;
    let used = total.saturating_sub(avail);
    u64::try_from(used * 100 / total).ok()
}

pub fn prune_oldest_first(
    run: &dyn Fn(&[&str], &str) -> Result<String, String>,
    usage_pct: &dyn Fn() -> Option<u64>,
    threshold: u64,
    receipt_notes: &mut Vec<String>,
) -> Option<String> {
    let listed = match run(
        &[
            "images",
            "--filter",
            "dangling=true",
            "--format",
            "{{.ID}} {{.CreatedAt}}",
        ],
        "list dangling",
    ) {
        Ok(s) => s,
        Err(e) => return Some(format!("prune: cannot list dangling images ({e})")),
    };
    let mut rows: Vec<Vec<String>> = listed
        .lines()
        .filter_map(|l| {
            let parts: Vec<String> = l.split_whitespace().map(str::to_string).collect();
            if parts.is_empty() { None } else { Some(parts) }
        })
        .collect();
    rows.sort_by(|a, b| {
        a.get(1)
            .unwrap_or(&String::new())
            .cmp(b.get(1).unwrap_or(&String::new()))
    });
    receipt_notes.push(format!(
        "dangling images (oldest first): {}",
        rows.iter()
            .map(|p| p.join(" "))
            .collect::<Vec<_>>()
            .join("; ")
    ));
    for parts in &rows {
        let image_id = &parts[0];
        if let Err(e) = run(&["rmi", image_id], &format!("prune {image_id}")) {
            return Some(format!("prune: image prune failed ({e})"));
        }
        receipt_notes.push(format!("pruned oldest-unused: {image_id}"));
        match usage_pct() {
            None => {
                receipt_notes.push("store usage unreadable during prune; stopping".to_string());
                break;
            }
            Some(pct) if pct < threshold => {
                receipt_notes.push(format!(
                    "store recovered to {pct}% < {threshold}%; stopping prune"
                ));
                break;
            }
            _ => {}
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn phase_zero(
    paths: &Paths,
    config: &Path,
    data: &Value,
    receipt: &mut Map<String, Value>,
    stamp: &str,
    yaml_sha: &str,
    want_release: &str,
    pin_sha256: Option<&str>,
    base_action: &str,
    stopped: &[String],
    apps_start_long: &[String],
    pull_set: &[String],
    changed: &[String],
    want_enabled: &[String],
    want_images: &BTreeMap<String, String>,
    _running: &Option<String>,
    pending_cleared: bool,
    this_boot: &str,
    files: &crate::generate::GenFiles,
    fingerprint: &str,
) -> i32 {
    macro_rules! fail {
        ($note:expr, $subject:expr) => {{
            err($note);
            if let Some(Value::Array(r)) = receipt.get_mut("refused") {
                r.push(Value::String($note.to_string()));
            }
            let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(paths, $subject, &body)),
            );
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }};
    }
    let want_tz = data
        .pointer("/system/timezone")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let want_link = format!("/usr/share/zoneinfo/{want_tz}");
    let want_target = want_link.clone();
    let tz_etc_link: PathBuf = if allow_env() {
        std::env::var("DXP4800_ETC_LOCALTIME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/localtime"))
    } else {
        PathBuf::from("/etc/localtime")
    };
    let hook = allow_env() && tz_etc_link != Path::new("/etc/localtime");
    let _long_running: std::collections::HashSet<&str> =
        crate::generate::LONG_RUNNING_APPS.iter().cloned().collect();

    // --- phase 0: runtime materialization FIRST ---
    // (files/fingerprint already rendered by the caller; the generation
    // swap below is what materializes them.)
    let mut meta = Map::new();
    meta.insert("yaml_sha".to_string(), Value::String(yaml_sha.to_string()));
    meta.insert(
        "source".to_string(),
        Value::String(config.to_string_lossy().into_owned()),
    );
    let sha_file = paths.user_persist.join(".site-sha");
    let source_sha = std::fs::read_to_string(&sha_file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_lowercase());
    meta.insert(
        "source_sha".to_string(),
        source_sha.map(Value::String).unwrap_or(Value::Null),
    );
    meta.insert(
        "fingerprint".to_string(),
        Value::String(fingerprint.to_string()),
    );
    // Our own pin write-back re-hashes (mirrors Python): the end-of-run
    // re-check must not misread it as an external change.
    let mut effective_sha = yaml_sha.to_string();
    let mark_last_good = base_action == "none" || pending_cleared;
    meta.insert("mark_last_good".to_string(), Value::Bool(mark_last_good));
    let gen_dir = match write_generation(paths, files, &meta) {
        Ok(d) => d,
        Err(e) => {
            fail!(
                &format!("generation swap failed ({e})"),
                "dxp4800 converge failed (generation)"
            );
        }
    };
    let _ = gen_dir;
    // Declared mountpoints exist (best effort on a read-only root).
    if let Some(points) = data
        .pointer("/storage/mountpoints")
        .and_then(Value::as_array)
    {
        for point in points.iter().filter_map(Value::as_str) {
            if Path::new(point).is_dir() {
                continue;
            }
            match std::fs::create_dir_all(point) {
                Ok(()) => note(receipt, &format!("mountpoint created live: {point}")),
                Err(e) => {
                    let n = format!(
                        "mountpoint {point}: not present and root is read-only ({e}); baked at next base deploy (update.sh skeleton)"
                    );
                    log(&n);
                    note(receipt, &n);
                }
            }
        }
    }
    // Boot-completeness replay: early-config into /run (gate recording suppressed).
    if !changed.is_empty() {
        let env_clear = false;
        let _ = &env_clear;
        let out = std::process::Command::new(&paths.early_config)
            .env("DXP4800_GATE_LOG", "/dev/null")
            .output();
        match out {
            Ok(o) => {
                let tail = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .last()
                    .unwrap_or("")
                    .chars()
                    .take(160)
                    .collect::<String>();
                if tail.is_empty() {
                    note(receipt, "early-config replayed into /run");
                } else {
                    note(receipt, &format!("early-config replayed into /run: {tail}"));
                }
            }
            Err(e) => {
                note(receipt, &format!("early-config replay skipped: {e}"));
            }
        }
    }
    // Early network: restart networkd when network files changed, then wait.
    if changed.iter().any(|p| p.starts_with("network/")) {
        if let Err(e) = run_cmd(
            &[&paths.systemctl, "restart", "systemd-networkd.service"],
            "restart networkd",
            None,
        ) {
            fail!(
                &format!("service: {e} (generation swapped; service state needs attention)"),
                "dxp4800 converge failed (services)"
            );
        }
        if let Err(e) = wait_for_network_ready(60) {
            fail!(
                &format!("service: {e} (generation swapped; service state needs attention)"),
                "dxp4800 converge failed (services)"
            );
        }
        note(receipt, "declared network ready (global address assigned)");
    }
    // --- phase 1: base image ---
    let mut reboot_pending = false;
    if base_action == "deploy" {
        let workdir = match tempfile_in(&paths.state_dir, "site-converge-base-") {
            Some(d) => d,
            None => {
                fail!(
                    "base staging dir creation failed",
                    "dxp4800 converge failed (base fetch)"
                );
            }
        };
        let fetched: Result<(PathBuf, String), String> =
            fetch_base_release(paths, want_release, &workdir, pin_sha256);
        let (tarball_path, tarball_hex) = match fetched {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&workdir);
                fail!(
                    &format!("base {want_release}: fetch failed ({e})"),
                    "dxp4800 converge failed (base fetch)"
                );
            }
        };
        if paths.update_sh.is_empty() || !Path::new(&paths.update_sh).is_file() {
            let _ = std::fs::remove_dir_all(&workdir);
            fail!(
                &format!("base: updater missing ({})", paths.update_sh),
                "dxp4800 converge failed (base deploy)"
            );
        }
        let mut deploy_env = BTreeMap::new();
        deploy_env.insert(
            "TIMEZONE".to_string(),
            data.pointer("/system/timezone")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        deploy_env.insert(
            "MOUNTPOINT_DIRS".to_string(),
            data.pointer("/storage/mountpoints")
                .and_then(Value::as_array)
                .map(|l| {
                    l.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default(),
        );
        deploy_env.insert(
            "HOSTNAME".to_string(),
            data.pointer("/system/hostname")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        );
        let deploy_args = [
            paths.update_sh.as_str(),
            "--slot",
            "auto",
            "--image",
            &tarball_path.to_string_lossy(),
            "--sha256",
            &tarball_hex,
            "--yes",
        ];
        let deploy_res = run_cmd(&deploy_args, "slot deploy", Some(&deploy_env));
        if let Err(e) = deploy_res {
            let _ = std::fs::remove_dir_all(&workdir);
            fail!(
                &format!("base {want_release}: slot failed ({e})"),
                "dxp4800 converge failed (base deploy)"
            );
        }
        let mut pending = Map::new();
        pending.insert(
            "release".to_string(),
            Value::String(want_release.to_string()),
        );
        pending.insert(
            "declaration_sha".to_string(),
            Value::String(yaml_sha.to_string()),
        );
        pending.insert("boot_id".to_string(), Value::String(this_boot.to_string()));
        pending.insert(
            "timezone".to_string(),
            Value::String(
                data.pointer("/system/timezone")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
        );
        let mut mps: Vec<Value> = data
            .pointer("/storage/mountpoints")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(|s| Value::String(s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        mps.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        pending.insert("mountpoints".to_string(), Value::Array(mps));
        write_state(paths, PENDING_BASE_FILE, &Value::Object(pending));
        if pin_sha256.is_none() {
            match write_back_base_pin(config, want_release, &tarball_hex) {
                Err(e) => {
                    let n =
                        format!("base_image.sha256 pin write-back failed ({e}); pin stays unset");
                    log(&n);
                    note(receipt, &n);
                }
                Ok(None) => {
                    note(receipt, "base_image.sha256 already pinned (unchanged)");
                }
                Ok(Some(note_text)) => {
                    match std::fs::read(config) {
                        Ok(raw2) => {
                            effective_sha = dxp4800_core::sha256_hex_bytes(&raw2);
                            receipt.insert(
                                "declaration_sha".to_string(),
                                Value::String(effective_sha.clone()),
                            );
                        }
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&workdir);
                            fail!(
                                &format!("declaration re-read failed after pin write-back ({e})"),
                                "dxp4800 converge failed (pin write-back)"
                            );
                        }
                    }
                    log(&note_text);
                    note(receipt, &note_text);
                }
            }
        }
        let policy = data
            .get("reboot_policy")
            .and_then(Value::as_str)
            .unwrap_or("");
        if policy == "immediate" && !paths.no_reboot {
            log(&format!("rebooting into {want_release} (policy immediate)"));
            let _ = std::process::Command::new(&paths.systemctl)
                .arg("reboot")
                .status();
        } else {
            reboot_pending = true;
            let n = format!("base {want_release} staged; reboot pending (policy {policy})");
            log(&n);
            note(receipt, &n);
        }
        let _ = std::fs::remove_dir_all(&workdir);
    }
    receipt.insert("reboot_pending".to_string(), Value::Bool(reboot_pending));
    // --- phase 2: apps pull ---
    let mut pulled: Vec<String> = Vec::new();
    for name in pull_set {
        let image = want_images.get(name).cloned().unwrap_or_default();
        match run_cmd(
            &[&paths.podman, "pull", &image],
            &format!("pull {name}"),
            None,
        ) {
            Ok(_) => pulled.push(name.clone()),
            Err(e) => {
                fail!(
                    &format!("app {name}: pull failed ({e})"),
                    "dxp4800 converge failed (app pull)"
                );
            }
        }
    }
    receipt.insert(
        "apps_pulled".to_string(),
        Value::Array(pulled.into_iter().map(Value::String).collect()),
    );
    // --- phase 3: runtime services ---
    if let Err(e) = phase_three(
        paths,
        receipt,
        data,
        changed,
        want_enabled,
        stopped,
        apps_start_long,
        &want_tz,
        &want_link,
        &want_target,
        &tz_etc_link,
        hook,
    ) {
        fail!(&e, "dxp4800 converge failed (services)");
    }
    // --- prune under disk pressure ---
    {
        let threshold = data
            .pointer("/prune/disk_pressure_threshold_percent")
            .and_then(Value::as_u64)
            .unwrap_or(85);
        let pct = store_usage_percent("/var/lib/containers");
        let mut do_prune = false;
        match pct {
            None => {
                note(receipt, "prune skipped (store unreadable)");
            }
            Some(p) if p >= threshold => {
                let n = format!("container store at {p}% >= {threshold}%; pruning oldest first");
                log(&n);
                note(receipt, &n);
                do_prune = true;
            }
            _ => {}
        }
        if do_prune {
            let run = |argv: &[&str], what: &str| -> Result<String, String> {
                let mut full = vec![paths.podman.as_str()];
                full.extend_from_slice(argv);
                Ok(String::from_utf8_lossy(&run_cmd(&full, what, None)?.stdout).into_owned())
            };
            let mut prune_notes: Vec<String> = Vec::new();
            let problem = prune_oldest_first(
                &run,
                &|| store_usage_percent("/var/lib/containers"),
                threshold,
                &mut prune_notes,
            );
            for n in prune_notes {
                note(receipt, &n);
            }
            if let Some(p) = problem {
                fail!(&p, "dxp4800 converge failed (image prune)");
            }
        }
    }
    // Declaration re-check.
    let live_raw = match std::fs::read(config) {
        Ok(b) => b,
        Err(e) => {
            fail!(
                &format!("declaration re-read failed after converge ({e})"),
                "dxp4800 converge failed (declaration changed)"
            );
        }
    };
    let live_sha = dxp4800_core::sha256_hex_bytes(&live_raw);
    if live_sha != effective_sha {
        let n = "declaration changed during converge; not marking converged (re-run converges the latest)";
        log(n);
        note(receipt, n);
        if let Some(Value::Array(r)) = receipt.get_mut("refused") {
            r.push(Value::String(n.to_string()));
        }
        receipt.insert(
            "notify".to_string(),
            Value::String(notify_summary(
                paths,
                "dxp4800 converge needs re-run (declaration changed)",
                &dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone())),
            )),
        );
        write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
        return 1;
    }
    let resid_final = tz_residual_topmounts(&paths.run_dir, None);
    if !resid_final.is_empty() {
        fail!(
            &format!(
                "residual private topmount(s) still mounted: {resid_final:?} (refusing success over a writable view)"
            ),
            "dxp4800 converge failed (stale mount)"
        );
    }
    write_state(
        paths,
        DECLARATION_FILE,
        &json_obj_owned(&[("sha".to_string(), Value::String(yaml_sha.to_string()))]),
    );
    {
        let mut apps_state = Map::new();
        apps_state.insert(
            "enabled".to_string(),
            Value::Array(
                want_enabled
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
        let mut images = Map::new();
        for (k, v) in want_images {
            images.insert(k.clone(), Value::String(v.clone()));
        }
        apps_state.insert("images".to_string(), Value::Object(images));
        write_state(paths, APPS_FILE, &Value::Object(apps_state));
    }
    receipt.insert(
        "notify".to_string(),
        Value::String(notify_summary(
            paths,
            &format!("dxp4800 converge {stamp}"),
            &dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone())),
        )),
    );
    let path = write_receipt(paths, &format!("converge-{stamp}.json"), receipt);
    log(&format!("converged (receipt {})", path.display()));
    0
}

fn wait_for_network_ready(timeout_secs: u64) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        let probe = std::process::Command::new("ip")
            .args(["-4", "addr", "show", "scope", "global"])
            .output();
        if let Ok(o) = probe
            && String::from_utf8_lossy(&o.stdout).contains("inet ")
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "declared network not ready: no global IPv4 address within {timeout_secs}s after networkd restart"
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn json_obj(pairs: &[(&str, &str)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), Value::String(v.to_string()));
    }
    Value::Object(m)
}

fn json_obj_owned(pairs: &[(String, Value)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.clone(), v.clone());
    }
    Value::Object(m)
}

#[allow(clippy::too_many_arguments)]
fn phase_three(
    paths: &Paths,
    receipt: &mut Map<String, Value>,
    _data: &Value,
    changed: &[String],
    want_enabled: &[String],
    stopped: &[String],
    apps_start_long: &[String],
    want_tz: &str,
    want_link: &str,
    want_target: &str,
    tz_etc_link: &Path,
    hook: bool,
) -> Result<(), String> {
    let gen_script = "/usr/lib/systemd/system-generators/dxp4800-site-generator";
    let gen_changed = changed.iter().any(|p| {
        p.starts_with("quadlets/") || p.starts_with("timers/") || p.starts_with("services/")
    });
    if gen_changed {
        let present = Path::new(gen_script).is_file()
            && std::process::Command::new("test")
                .arg("-x")
                .arg(gen_script)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !present {
            if allow_env() {
                note(
                    receipt,
                    &format!(
                        "runtime unit sync skipped in fixture (no {gen_script}; production fails loud)"
                    ),
                );
            } else {
                return Err(format!(
                    "runtime unit sync unavailable ({gen_script} missing or not executable) while generated units changed"
                ));
            }
        }
    }
    if gen_changed
        && Path::new(gen_script).is_file()
        && std::process::Command::new("test")
            .arg("-x")
            .arg(gen_script)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    {
        run_cmd(
            &[gen_script, "/run/systemd/system"],
            "runtime unit sync",
            None,
        )?;
    }
    // PB-2: generated units are enabled BY the generator (its
    // default.target.wants symlink IS the enablement; `systemctl
    // enable` refuses generated units with "transient or generated").
    // So: stop removed/disabled apps while their units are still
    // loaded, THEN reload, then restart starters. `enable/disable
    // --runtime` must never touch generated units.
    for name in stopped {
        match run_cmd(
            &[
                &paths.systemctl,
                "stop",
                &format!("dxp4800-app-{name}.service"),
            ],
            &format!("stop disabled {name}"),
            None,
        ) {
            Ok(_) => {}
            Err(e) => {
                let probe = std::process::Command::new(&paths.systemctl)
                    .args([
                        "is-active",
                        "--quiet",
                        &format!("dxp4800-app-{name}.service"),
                    ])
                    .output();
                match probe {
                    Ok(o) if o.status.success() => {
                        return Err(format!("stop disabled {name} failed ({e})"));
                    }
                    _ => {
                        note(receipt, &format!("already stopped: {name}"));
                    }
                }
            }
        }
    }
    if changed.iter().any(|p| {
        p.starts_with("quadlets/") || p.starts_with("timers/") || p.starts_with("services/")
    }) {
        run_cmd(&[&paths.systemctl, "daemon-reload"], "daemon-reload", None)?;
    }
    for name in apps_start_long {
        run_cmd(
            &[
                &paths.systemctl,
                "restart",
                &format!("dxp4800-app-{name}.service"),
            ],
            &format!("start {name}"),
            None,
        )?;
    }
    // Timezone canonical is the generation.
    let tz_link_ok = || -> bool {
        let Ok(actual) = std::fs::read_link(tz_etc_link) else {
            return false;
        };
        if actual.to_string_lossy() != want_link {
            return false;
        }
        let (Ok(current), Ok(want)) = (std::fs::read(tz_etc_link), std::fs::read(want_target))
        else {
            return false;
        };
        current == want
    };
    let mut tz_rebound = false;
    if changed.iter().any(|p| p == "timezone") || !tz_link_ok() {
        if !Path::new(&want_target).is_file() {
            return Err(format!(
                "system.timezone: unknown zone {want_tz} ({want_target} absent on this host)"
            ));
        }
        let slot_mount = if hook { None } else { tz_slot_topmount() };
        let root_fs_n = tz_root_fs();
        if slot_mount.is_none() && !hook && root_fs_n != "other" {
            return Err(format!(
                "{} (flag state unknown); refusing a possibly-writable success receipt",
                if root_fs_n == "btrfs" {
                    "btrfs root but booted slot not detectable"
                } else {
                    "root filesystem undetectable (findmnt + /proc/mounts failed)"
                }
            ));
        }
        if !hook {
            tz_rezone_pending_write(paths, want_tz).map_err(|e| {
                format!("pending timer re-zone record unwritable before TZ repair: {e}")
            })?;
            note(receipt, "pending timer re-zone recorded before TZ repair");
        }
        if let Some((dev, slot)) = slot_mount {
            match tz_rewrite_via_topmount(
                &dev,
                &slot,
                want_link,
                &PathBuf::from(&want_target),
                want_tz,
                tz_etc_link,
                hook,
            ) {
                Ok(detail) => {
                    note(
                        receipt,
                        &format!(
                            "effective timezone fixed via topmount (no / remount): {want_tz} ({detail})"
                        ),
                    );
                    tz_rebound = true;
                }
                Err(detail) => {
                    return Err(format!(
                        "effective timezone fix failed: {detail} (want {want_tz})"
                    ));
                }
            }
        } else {
            let (ok, dnote, rbound) = tz_direct_rewrite(
                tz_etc_link,
                want_link,
                Path::new(&want_target),
                want_tz,
                hook,
                "",
            );
            if !ok {
                return Err(format!(
                    "effective timezone fix failed: {dnote} (want {want_tz})"
                ));
            }
            note(receipt, &dnote);
            tz_rebound = rbound;
        }
    } else {
        let hook_n = hook;
        let slot_mount_n = tz_slot_topmount();
        if let Some((dev, slot)) = slot_mount_n {
            match tz_ensure_slot_ro(&dev, &slot) {
                (true, detail) => {
                    if detail.contains("re-asserted") {
                        note(receipt, &format!("slot ro flag {detail}"));
                    }
                }
                (false, detail) => return Err(format!("slot ro flag check failed: {detail}")),
            }
        } else if !hook_n && tz_root_fs() != "other" {
            return Err("btrfs root but booted slot not detectable (flag state unknown); refusing a possibly-writable success receipt".to_string());
        }
        if !hook_n {
            tz_quiet_display_verify(
                paths,
                receipt,
                want_tz,
                false,
                Some(want_enabled.iter().cloned().collect()),
            )
            .map_err(|e| format!("stale zone display on normal path: {e}"))?;
            if tz_rezone_pending(paths) {
                tz_nudge_consumers(
                    paths,
                    receipt,
                    want_tz,
                    false,
                    Some(want_enabled.iter().cloned().collect()),
                )
                .map_err(|e| format!("pending timer re-zone on normal path: {e}"))?;
                note(receipt, "pending timer re-zone completed on normal path");
            }
        }
    }
    if tz_rebound {
        let want_set: BTreeSet<String> = want_enabled.iter().cloned().collect();
        tz_nudge_consumers(paths, receipt, want_tz, hook, Some(want_set))?;
    }
    // Changed timers take effect without a reboot: start the ones not active.
    let mut timer_units: Vec<String> = Vec::new();
    for path in changed {
        if path.starts_with("timers/")
            && path.ends_with(".timer")
            && let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
        {
            timer_units.push(base.to_string());
        }
    }
    if changed.is_empty() {
        timer_units.extend(tz_expected_declaration_timers(want_enabled));
    }
    timer_units.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
    let mut seen = std::collections::HashSet::new();
    timer_units.retain(|u| seen.insert(u.clone()));
    timer_units.sort();
    for unit in &timer_units {
        if unit == "dxp4800-borg-backup.timer" && !want_enabled.iter().any(|n| n == "borg") {
            continue;
        }
        if unit == "dxp4800-smart-collect.timer" && !want_enabled.iter().any(|n| n == "smart") {
            continue;
        }
        let en = std::process::Command::new(&paths.systemctl)
            .args(["is-enabled", "--quiet", unit])
            .output()
            .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
        if en.status.code() == Some(1) {
            let en_txt = std::process::Command::new(&paths.systemctl)
                .args(["is-enabled", unit])
                .output()
                .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&en_txt.stdout),
                String::from_utf8_lossy(&en_txt.stderr)
            );
            if text.contains("masked") {
                return Err(format!("timer {unit} is masked (would never fire)"));
            }
        }
        let probe = std::process::Command::new(&paths.systemctl)
            .args(["is-active", "--quiet", unit])
            .output()
            .map_err(|e| format!("timer probe spawn failed ({e}); timer state unknown"))?;
        if !probe.status.success() {
            run_cmd(
                &[&paths.systemctl, "start", unit],
                &format!("start {unit}"),
                None,
            )?;
            note(receipt, &format!("timer started: {unit}"));
        }
    }
    // Boot-want services start on this boot (no reboot needed).
    for path in changed {
        if path.starts_with("services/")
            && path.ends_with(".boot-want")
            && let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
        {
            let unit = format!("{}.service", base.trim_end_matches(".boot-want"));
            let probe = std::process::Command::new(&paths.systemctl)
                .args(["is-active", "--quiet", &unit])
                .output();
            let inactive = match probe {
                Ok(o) => !o.status.success(),
                Err(_) => true,
            };
            if inactive {
                let _ = run_cmd(
                    &[&paths.systemctl, "start", "--no-block", &unit],
                    &format!("start {unit}"),
                    None,
                );
            }
        }
    }
    Ok(())
}

/// Rewrite /etc/localtime through a private top-level mount.
/// Returns Ok(detail) on verified success; Err(detail) otherwise.
/// ok requires the flag re-asserted AND the bytes to match.
pub fn tz_rewrite_via_topmount(
    dev: &str,
    slot: &str,
    want_link: &str,
    want_target: &Path,
    _want_tz: &str,
    tz_etc_link: &Path,
    hook: bool,
) -> Result<String, String> {
    let mp = tempfile_in(
        &std::env::var("DXP4800_RUN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/run")),
        "tzswap-",
    )
    .ok_or_else(|| "tzswap mkdtemp failed".to_string())?;
    let detail = format!("dev={dev} slot={slot}; ");
    let mnt = std::process::Command::new("mount")
        .args(["-o", "subvolid=5", dev])
        .arg(&mp)
        .output();
    let mnt = match mnt {
        Err(e) => {
            let _ = std::fs::remove_dir(&mp);
            return Err(format!("{detail}spawn failed: {e}"));
        }
        Ok(o) if !o.status.success() => {
            let _ = std::fs::remove_dir(&mp);
            return Err(format!(
                "{detail}topmount failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            ));
        }
        Ok(_) => true,
    };
    let _ = mnt;
    let target = mp.join(slot).join("etc/localtime");
    let clear = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "false",
        ])
        .output();
    let clear = match clear {
        Err(e) => {
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut note = format!("{detail}flag clear failed: spawn failed: {e}");
            if !uok {
                note.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                note.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(note);
        }
        Ok(o) if !o.status.success() => {
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut note = format!(
                "{detail}flag clear failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            );
            if !uok {
                note.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                note.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(note);
        }
        Ok(_) => true,
    };
    let _ = clear;
    // From here the flag is cleared: every failure path re-asserts it.
    let mut note = String::new();
    let ok = false;
    let _finish = |ok: bool, note: String, mp: &Path| -> (bool, String) {
        let (uok, udetail) = tz_umount_tree(mp, None);
        let mut note = note;
        if !uok {
            note.push_str(&format!("; {udetail}"));
            return (false, note);
        } else if !udetail.is_empty() {
            note.push_str(&format!(" ({udetail})"));
        }
        tz_cleanup_mp(mp, None);
        (ok, format!("{detail}{note}"))
    };
    let remove_ok = if target.is_symlink() || target.exists() {
        std::fs::remove_file(&target).is_ok()
    } else {
        true
    };
    if !remove_ok {
        // Re-assert the flag before leaving (finally-equivalent).
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}link rewrite failed: remove failed");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    #[cfg(unix)]
    let link_ok = std::os::unix::fs::symlink(want_link, &target).is_ok();
    #[cfg(not(unix))]
    let link_ok = false;
    if !link_ok {
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}link rewrite failed");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    // NOTE: want_link is threaded through via the caller; re-read from the live chain instead.
    // (The link target is always the declared zoneinfo path.)
    let restore = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "true",
        ])
        .output();
    match restore {
        Err(e) => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag restore failed: spawn failed: {e}");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Ok(o) if !o.status.success() => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "{detail}flag restore failed rc={} err={}",
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stderr)
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Ok(_) => {}
    }
    let get = std::process::Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
        ])
        .output();
    match get {
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "ro=true" => {}
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout)
                .trim()
                .chars()
                .take(80)
                .collect::<String>();
            let disp = if out.is_empty() {
                format!("rc={}", o.status.code().unwrap_or(-1))
            } else {
                out
            };
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag verify failed ({disp})");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        Err(e) => {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!("{detail}flag verify failed: spawn failed: {e}");
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
    }
    // Bytes verify through the topmount view.
    let current =
        std::fs::read(&target).map_err(|e| format!("{detail}bytes verify failed: {e}"))?;
    let want =
        std::fs::read(want_target).map_err(|e| format!("{detail}bytes verify failed: {e}"))?;
    if current != want {
        let _ = heal_slot_flag(&mp, slot);
        let (uok, ud) = tz_umount_tree(&mp, None);
        let mut n = format!("{detail}bytes mismatch after rewrite");
        if !uok {
            n.push_str(&format!("; {ud}"));
        } else if !ud.is_empty() {
            n.push_str(&format!(" ({ud})"));
        }
        tz_cleanup_mp(&mp, None);
        return Err(n);
    }
    // Review 7, item-5: the live host clock must show the same chain.
    if !hook {
        if !tz_live_link_ok(tz_etc_link, want_link, want_target) {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "live symlink read-back mismatch (live {} is not {want_link} with matching bytes)",
                tz_etc_link.display()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
        if tz_root_mount_ro() != "ro" {
            let _ = heal_slot_flag(&mp, slot);
            let (uok, ud) = tz_umount_tree(&mp, None);
            let mut n = format!(
                "root mount / is {} (remount,ro lost — refusing success over a writable root)",
                tz_root_mount_ro()
            );
            if !uok {
                n.push_str(&format!("; {ud}"));
            } else if !ud.is_empty() {
                n.push_str(&format!(" ({ud})"));
            }
            tz_cleanup_mp(&mp, None);
            return Err(n);
        }
    }
    let (uok, udetail) = tz_umount_tree(&mp, None);
    if !uok {
        let _ = heal_slot_flag(&mp, slot);
        tz_cleanup_mp(&mp, None);
        return Err(format!(
            "{detail}link swapped + flag ro + bytes verified; {udetail}"
        ));
    }
    if !udetail.is_empty() {
        note.push_str(&format!(" ({udetail})"));
    }
    tz_cleanup_mp(&mp, None);
    if note.is_empty() {
        note = "link swapped + flag ro + bytes verified".to_string();
    }
    let _ = ok;
    Ok(format!("{detail}{note}"))
}

fn heal_slot_flag(mp: &Path, slot: &str) -> bool {
    let heal = std::process::Command::new("btrfs")
        .args([
            "property",
            "set",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
            "true",
        ])
        .output();
    let Ok(heal) = heal else { return false };
    if !heal.status.success() {
        return false;
    }
    let get = std::process::Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            &format!("{}/{}", mp.display(), slot),
            "ro",
        ])
        .output();
    matches!(get, Ok(g) if g.status.success() && String::from_utf8_lossy(&g.stdout).trim() == "ro=true")
}
