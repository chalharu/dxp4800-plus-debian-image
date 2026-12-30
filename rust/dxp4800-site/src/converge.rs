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

mod base;
mod tz;
use base::*;
pub use base::{prune_oldest_first, store_usage_percent, write_back_base_pin};
pub use tz::*;

pub const PAUSE_FILE: &str = "dxp4800-converge.pause";
pub const DECLARATION_FILE: &str = "declaration.sha";
pub const APPS_FILE: &str = "apps.json";
pub const PENDING_BASE_FILE: &str = "pending-base.json";
pub const REJECTED_BASE_FILE: &str = "rejected-base.json";
pub const MOUNTPOINTS_APPLIED_FILE: &str = "mountpoints-applied.json";
pub const TZ_REZONE_PENDING_FILE: &str = "tz-rezone-pending.json";
pub const NTLM_NOTIFY_FAILED_FILE: &str = "ntlm-notify-failed.json";
pub const DEGRADED_MARKER_FILE: &str = "last-converge-degraded.json";

pub const TZ_STATIC_WALLCLOCK_TIMERS: &[&str] = &[
    "zfs-snapshot-hourly.timer",
    "zfs-snapshot-daily.timer",
    "zfs-snapshot-weekly.timer",
    "zfs-snapshot-monthly.timer",
    "monthly-report.timer",
    "dxp4800-notify-deliver.timer",
    "dxp4800-site-converge-periodic.timer",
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
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime enumeration",
    ),
    (
        "zfs-scrub-monthly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime enumeration",
    ),
    (
        "zfs-trim-weekly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime enumeration",
    ),
    (
        "zfs-trim-monthly@.timer",
        "template (zfsutils-linux): per-pool instances only, none enabled by default; an enabled instance is nudged via runtime enumeration",
    ),
    (
        "mdadm-last-resort@.timer",
        "mdadm companion template: no instance enabled by default; an enabled instance is nudged via runtime enumeration",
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

pub(crate) use crate::converge_support::note;
pub use crate::converge_support::{Paths, err};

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
    let notify_send = String::new();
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
        site_generator: env_or(
            "DXP4800_SITE_GENERATOR_BIN",
            "/usr/lib/systemd/system-generators/dxp4800-site-generator",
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
            std::env::var("DXP4800_NOTIFY_ENQUEUE").ok()
        } else {
            None
        },
        no_reboot: std::env::var("DXP4800_NO_REBOOT").as_deref() == Ok("1"),
        notify_send,
    }
}

#[cfg(not(unix))]
fn is_executable(_path: &str) -> bool {
    true
}

pub fn log(msg: &str) {
    println!("site-converge: {msg}");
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

/// Alpha.16.1 item 3: per-boot fetch-failure signal. The `site-fetch`
/// wrapper touches this file on failure and removes it on success; `/run`
/// is tmpfs so the signal never survives a reboot.
pub fn fetch_failed_marker(run_dir: &Path) -> PathBuf {
    run_dir.join("dxp4800/site-fetch-failed")
}

/// Alpha.16.1 item 3: whether the boot-time fetch failed this boot.
pub fn fetch_failed_this_boot(paths: &Paths) -> bool {
    fetch_failed_marker(&paths.run_dir).is_file()
}

/// Alpha.16.1 item 3: stale-declaration refusal wording. A fetch failure
/// names the transport (fix fetch and reboot) instead of reading as a
/// downgrade attack; the refusal itself stands either way.
pub fn stale_base_error(want_rel: &str, running_rel: &str, fetch_failed: bool) -> String {
    if fetch_failed {
        format!(
            "base_image.release {want_rel} is older than the running release {running_rel} and the boot-time fetch failed (new declaration could not land; fix fetch transport/key and reboot — release downgrade still refused)"
        )
    } else {
        format!(
            "base_image.release {want_rel} is older than the running release {running_rel} (release downgrade rejected)"
        )
    }
}

/// Map a converge notice subject to its delivery class (notification
/// policy). Subjects are the stable contract here: every `fail!` and
/// `fail_with` subject below maps to exactly one class.
pub(crate) fn kind_for_subject(subject: &str, body: &str) -> crate::notify_policy::NotifyKind {
    use crate::notify_policy::NotifyKind as K;
    if subject.contains("deploy staged:") {
        // Latest generation only: the declaration sha in the body scopes
        // the dedup key, so a superseded generation never re-fires.
        let generation = body
            .lines()
            .find_map(|l| l.strip_prefix("declaration_sha:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string();
        return K::DeployStaged { generation };
    }
    if subject.contains("(datasets held)") {
        return K::DatasetsHeld {
            pool: "held".to_string(),
        };
    }
    if subject.contains("(datasets)") {
        return K::ConvergeFailedDatasets {
            key: "datasets".to_string(),
        };
    }
    if subject.contains("(schema)") || subject.contains("(timezone)") {
        return K::ConvergeFailedSchema {
            key: "schema".to_string(),
        };
    }
    if subject.contains("(generation)") {
        return K::ConvergeFailedGeneration {
            key: "generation".to_string(),
        };
    }
    if subject.contains("config missing")
        || subject.contains("(unreadable)")
        || subject.contains("(duplicate key)")
    {
        // Start failure: the converger ran but has no readable
        // declaration. Mail-only with a stable key (first report
        // notifies, repeats fold): the frozen-receipt proof (QEMU
        // scenarios 7/9) requires arrival, so this class is never
        // suppressed. Suppression applies to fetch-quarantine repeats.
        return K::ConvergeStartFailed {
            key: "start".to_string(),
        };
    }
    if subject.contains("base ") && subject.contains("rejected") {
        return K::BaseRejected {
            release: subject.to_string(),
        };
    }
    if subject.contains("(apps)") {
        // Per-app contract failures: loud for the app, aggregated for
        // delivery (first report plus recovery only).
        return K::ConvergeFailedServices {
            state_key: "services".to_string(),
        };
    }
    // Services and everything else failure-shaped: state-key dedup,
    // first report plus recovery only (mail only, never LINE).
    K::ConvergeFailedServices {
        state_key: "services".to_string(),
    }
}

/// Extract short human detail lines from a notice body. Failure bodies
/// are compact receipt JSON (refused/error/config); stage bodies are
/// already short text lines. Either way the raw receipt JSON never
/// ships: the summary carries lines plus a receipt reference.
fn notice_details(body: &str) -> Vec<String> {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body) {
        let mut out = Vec::new();
        for key in ["error", "config"] {
            if let Some(Value::String(s)) = map.get(key) {
                out.push(format!("{key}: {s}"));
            }
        }
        if let Some(Value::Array(refused)) = map.get("refused") {
            for r in refused.iter().filter_map(Value::as_str).take(8) {
                out.push(r.to_string());
            }
        }
        if out.is_empty() {
            out.push(body.chars().take(200).collect());
        }
        return out;
    }
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(12)
        .map(str::to_string)
        .collect()
}

pub fn notify_summary(paths: &Paths, subject: &str, body: &str) -> String {
    // Notification queue via notify-enqueue only (durable ack, dedup).
    // The legacy notify-send sender route is removed. Delivery class,
    // severity, dedup key and summarization follow the notification
    // policy; suppressed classes are counted into the aggregate instead
    // of being enqueued.
    use crate::notify_policy::{Classified, StaleAggregate, classify, summarize};
    let kind = kind_for_subject(subject, body);
    let Classified {
        severity,
        dedup_key,
        event_kind,
        correlation_group,
        suppress,
        attach_only,
    } = classify(&kind);
    let kind_slug = format!("{kind:?}")
        .split_whitespace()
        .next()
        .unwrap_or("unknown")
        .to_string();
    if suppress || attach_only {
        StaleAggregate::record(&paths.state_dir, &kind_slug);
        return format!(
            "notify suppressed (classification {kind_slug}; counted for aggregate, no lone send)"
        );
    }
    let details = notice_details(body);
    let receipt_ref = format!(
        "{}/receipts (latest converge-*.json by mtime)",
        paths.state_dir.display()
    );
    let (mut mail_body, _line_body) = summarize(subject, &details, &receipt_ref);
    if let Some((_, agg)) = StaleAggregate::flush(&paths.state_dir) {
        mail_body.push_str("\nSuppressed repeats (aggregated, no lone sends): ");
        mail_body.push_str(&agg);
    }
    enqueue_notice(
        paths,
        subject,
        &mail_body,
        severity,
        &dedup_key,
        event_kind.as_deref(),
        correlation_group.as_deref(),
    )
}

/// One recovery notice for the services aggregate: sent when a
/// previously degraded converge turns green. `clear` re-arms the
/// state key and carries the folded repeat count; mail only.
pub fn notify_services_recovered(paths: &Paths) -> String {
    enqueue_notice(
        paths,
        "dxp4800 converge recovered (services)",
        "dxp4800 converge recovered (services)\nrecovery: degraded condition cleared; first failure and this recovery are the only sends for the state key\n",
        crate::notify_policy::MAIL_ONLY_SEVERITY,
        "converge-services:services",
        Some("clear"),
        Some("converge-services:services"),
    )
}

fn enqueue_notice(
    paths: &Paths,
    subject: &str,
    body: &str,
    severity: u8,
    dedup_key: &str,
    event_kind: Option<&str>,
    correlation_group: Option<&str>,
) -> String {
    let enqueue = if allow_env() {
        std::env::var("DXP4800_NOTIFY_ENQUEUE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/usr/libexec/dxp4800/notify-enqueue".to_string())
    } else {
        "/usr/libexec/dxp4800/notify-enqueue".to_string()
    };
    if Path::new(&enqueue).is_file() {
        let mut cmd = std::process::Command::new(&enqueue);
        cmd.args([
            "--socket",
            &format!("{}/dxp4800/notify.sock", paths.run_dir.display()),
            "--subject",
            subject,
            "--body",
            body,
            "--severity",
            &severity.to_string(),
            "--dedup-key",
            dedup_key,
        ]);
        if let Some(group) = correlation_group {
            cmd.args(["--correlation-group", group]);
        }
        if let Some(kind) = event_kind {
            cmd.args(["--event-kind", kind]);
        }
        cmd.args(["--ack-timeout", "180"]);
        let out = cmd.output();
        return match out {
            Err(e) => format!("notify FAILED ({e}; recorded, converge unaffected)"),
            Ok(o) if o.status.success() => "notify queued (durable ack)".to_string(),
            Ok(o) => format!(
                "notify FAILED (exit {}; recorded, converge unaffected)",
                o.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ),
        };
    }
    "notify FAILED (notify-enqueue helper missing; no legacy notify-send fallback)".to_string()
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
    // Dry-run is read-only: refuse loudly when a recovery write is pending
    // instead of silently recovering (which would mutate live state).
    // Pending rollback covers both the marker and marker-less orphans: a
    // failed marker write still leaves running units behind, and dry-run
    // must refuse loudly instead of reporting a clean read-only surface.
    let mut pending_rollback = crate::lifecycle::rollback_incomplete_present(&paths.system_persist);
    if !pending_rollback {
        // Ninth-review finding 5: liveness fail-closed. A failed probe is
        // NOT "no pending rollback": unknown liveness (or an unreadable
        // link directory) counts as pending so dry-run refuses loudly
        // instead of reporting a clean read-only surface.
        let cand_prefix = paths.run_dir.join("dxp4800").join("candidate");
        let live = base::candidate_link_liveness(&paths.systemctl, &paths.run_dir, &cand_prefix);
        pending_rollback =
            !live.dir_readable || !live.active.is_empty() || !live.unknown.is_empty();
    }
    let pending_fetch = crate::fetch::transaction_recovery_pending(&paths.user_persist);
    if dry_run {
        if pending_fetch || pending_rollback {
            err(&format!(
                "dry-run is read-only: pending recovery requires a real converge (fetch transaction pending={pending_fetch}, incomplete rollback pending={pending_rollback}); nothing changed"
            ));
            return 1;
        }
    } else {
        // An incomplete rollback must be recovered before any switch/read:
        // stop retained new units first, then restore candidate/production
        // links (never remove links of a still-running unit).
        if let Err(e) = recover_incomplete_rollback(&paths) {
            // Ninth-review finding 5: a failed recovery (including unknown
            // liveness) ends loud + degraded with links retained, never a
            // silent success; the next converge retries the recovery.
            let msg = format!(
                "cannot recover incomplete rollback before converge: {e} (nothing changed)"
            );
            err(&msg);
            write_state(
                &paths,
                DEGRADED_MARKER_FILE,
                &json_obj_owned(&[("reason".to_string(), Value::String(msg))]),
            );
            return 1;
        }
        // A crash-interrupted fetch transaction must be recovered BEFORE any
        // converge read of the live snapshot: never parse a partial old/new
        // mix of site.yaml/.site-files/.site-sha.
        if let Err(e) = crate::fetch::recover_interrupted_transaction(&paths.user_persist) {
            err(&format!(
                "cannot recover interrupted snapshot transaction before read: {e} (nothing changed)"
            ));
            return 1;
        }
        // Third-round item 1: a held list from a PREVIOUS run must never be
        // trusted. The boot gate holds autoreboot while holds are pending,
        // so a stale held>0 (e.g. validation fails before the datasets
        // phase runs) would wrongly suppress fallback. Clear it here —
        // read-only dry-run never touches state. The datasets phase
        // rewrites the file when it runs (including held:0); the
        // no-file path removes it again, so the end state is unchanged.
        let held_path = paths.state_dir.join("datasets-held.json");
        if held_path.exists()
            && let Err(e) = std::fs::remove_file(&held_path)
        {
            err(&format!(
                "cannot clear stale datasets-held state {}: {e}",
                held_path.display()
            ));
            return 1;
        }
    }
    converge(&paths, config, dry_run, &mut receipt, &stamp)
}

fn refuse(receipt: &mut Map<String, Value>, text: &str) {
    if let Some(Value::Array(v)) = receipt.get_mut("refused") {
        v.push(Value::String(text.to_string()));
    }
}

/// Record a rejected declaration generation (both the YAML sha and the
/// fetched git source sha when available) so fetch forward-compat option C
/// quarantines it instead of silently re-staging the same generation.
/// The verdict is scoped to the running base: a newer base lifts it for
/// one retry (see `lift_stale_quarantines`).
fn quarantine_declaration(
    paths: &Paths,
    yaml_sha: &str,
    reason: &str,
    stamp: &str,
    running: Option<&str>,
) {
    let source_sha = std::fs::read_to_string(paths.user_persist.join(".site-sha"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()));
    let mut hashes = vec![yaml_sha.to_string()];
    if let Some(s) = source_sha {
        hashes.push(s);
    }
    for h in hashes {
        if h.len() < 12 {
            continue;
        }
        let mut fields = vec![
            ("sha".to_string(), Value::String(h.clone())),
            ("reason".to_string(), Value::String(reason.to_string())),
            (
                "quarantined_at".to_string(),
                Value::String(stamp.to_string()),
            ),
        ];
        if let Some(base) = running.filter(|b| !b.is_empty()) {
            fields.push(("base".to_string(), Value::String(base.to_string())));
        }
        let q = json_obj_owned(&fields);
        write_state(paths, &format!("quarantine-decl-{}.json", &h[..12]), &q);
    }
}

/// Preserve the old generation's artifacts for enabled apps whose contract
/// resolution failed or whose lifecycle preconditions are blocked on this
/// run. The new generation must not silently drop the old quadlet/entry or
/// advertise a new-generation entry IP for an app that is not going to
/// start. Uses the old `apps-manifest.json` plus a filename fallback, and
/// records the preserved manifest entry in the new generation so repeated
/// degraded converges keep the app intact across generations.
///
/// Returns receipt notes for preserved secrets that end up with no staged
/// bytes in this generation (neither the fresh render — stripped as part
/// of the preserve — nor the old generation provides them). Callers must
/// record these notes loud: the app stays degraded on old serving, and the
/// reason (which secret, blocked vs contract-failed) must never be silent.
/// The matching `secret-owners.json` entries are dropped together with the
/// missing bytes so the baked generation never carries an owner without a
/// secret (that skew wedged the next same-fingerprint converge at the
/// generation-reuse gate, one run after the real cause).
fn preserve_failed_app_artifacts(
    paths: &Paths,
    preserve_apps: &BTreeSet<String>,
    entry_closed_apps: &BTreeSet<String>,
    files: &mut crate::generate::GenFiles,
    data: &Value,
) -> Result<Vec<String>, String> {
    if preserve_apps.is_empty() {
        return Ok(Vec::new());
    }
    let old_gen = current_generation(paths);
    let old_snap = old_gen
        .as_ref()
        .map(|g| snapshot_generation(g))
        .unwrap_or_default();
    let old_manifest: Map<String, Value> = match old_snap.get("apps-manifest.json") {
        Some(bytes) => serde_json::from_slice::<Value>(bytes)
            .map_err(|e| format!("old generation apps-manifest.json is corrupt: {e}"))?
            .as_object()
            .cloned()
            .unwrap_or_default(),
        None => Map::new(),
    };
    // Current (new) manifest: remove files owned by a preserved app before
    // re-inserting its old files, and restore the manifest entry afterwards.
    let mut new_manifest: Map<String, Value> = match files.get("apps-manifest.json") {
        Some((bytes, _)) => serde_json::from_slice::<Value>(bytes)
            .map_err(|e| format!("new generation apps-manifest.json is corrupt: {e}"))?
            .as_object()
            .cloned()
            .unwrap_or_default(),
        None => Map::new(),
    };
    // Fresh-rendered secrets owned by a preserved app: the strip below
    // removes their bytes, so remember them now. Any of these the old
    // generation cannot restore either must lose its secret-owners entry
    // as well (owners-without-bytes skew), with a loud receipt note.
    let mut fresh_owned_secrets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for app in preserve_apps {
        if let Some(Value::Array(list)) = new_manifest.get(app) {
            let owned: Vec<String> = list
                .iter()
                .filter_map(Value::as_str)
                .filter(|rel| rel.starts_with("secrets/"))
                .map(str::to_string)
                .collect();
            if !owned.is_empty() {
                fresh_owned_secrets.insert(app.clone(), owned);
            }
        }
    }
    for app in preserve_apps {
        if let Some(Value::Array(list)) = new_manifest.remove(app) {
            for rel in list.iter().filter_map(Value::as_str) {
                files.remove(rel);
            }
        }
    }
    for app in preserve_apps {
        let mut owned: Vec<String> = old_manifest
            .get(app)
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if owned.is_empty() {
            // Legacy generation fallback: preserve every old artifact whose
            // filename is app-scoped (quadlets/timers/services/advertise and
            // the per-app secrets file), not just quadlets.
            for rel in old_snap.keys() {
                let app_scoped = rel.contains(&format!("dxp4800-app-{app}."))
                    || rel.contains(&format!("dxp4800-app-{app}-"))
                    || rel == &format!("advertise/vip/{app}")
                    || rel == &format!("advertise/avahi/{app}.service")
                    || rel == &format!("advertise/wsdd/{app}.conf")
                    || rel == &format!("secrets/{app}.env");
                if app_scoped
                    && (rel.starts_with("quadlets/")
                        || rel.starts_with("services/")
                        || rel.starts_with("timers/")
                        || rel.starts_with("secrets/")
                        || rel.starts_with("advertise/"))
                {
                    owned.push(rel.clone());
                }
            }
        }
        // Keep app advertisement artifacts attached to the old app when its
        // contract failed (the new advertisement pass could not render them)
        // or it is blocked.
        for rel in [
            format!("advertise/vip/{app}"),
            format!("advertise/avahi/{app}.service"),
            format!("advertise/wsdd/{app}.conf"),
        ] {
            if old_snap.contains_key(&rel) && !owned.iter().any(|x| x == &rel) {
                owned.push(rel);
            }
        }
        for rel in &owned {
            if let Some(bytes) = old_snap.get(rel) {
                let mode = if rel.starts_with("secrets/") {
                    0o600
                } else {
                    0o644
                };
                files.insert(rel.clone(), (bytes.clone(), mode));
            }
        }
        if !owned.is_empty() {
            owned.sort();
            owned.dedup();
            new_manifest.insert(
                app.clone(),
                Value::Array(owned.into_iter().map(Value::String).collect()),
            );
        }
    }
    files.insert(
        "apps-manifest.json".to_string(),
        (
            dxp4800_core::json_sorted_string(&Value::Object(new_manifest)).into_bytes(),
            0o644,
        ),
    );
    // Merge old secret ownership entries for any preserved secret file.
    if let Some(old_owners) = old_snap
        .get("secret-owners.json")
        .and_then(|b| serde_json::from_slice::<Value>(b).ok())
        .and_then(|v| v.as_object().cloned())
    {
        let mut owners = files
            .get("secret-owners.json")
            .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let mut changed = false;
        for rel in files.keys() {
            if rel.starts_with("secrets/")
                && !owners.contains_key(rel)
                && let Some(uid) = old_owners.get(rel)
            {
                owners.insert(rel.clone(), uid.clone());
                changed = true;
            }
        }
        if changed && !owners.is_empty() {
            files.insert(
                "secret-owners.json".to_string(),
                (
                    dxp4800_core::json_sorted_string(&Value::Object(owners)).into_bytes(),
                    0o644,
                ),
            );
        }
    }
    // Owners/render invariant: every secret-owners entry must have staged
    // bytes in this generation. The strip above removed the preserved apps'
    // fresh secret bytes; when the old generation could not restore one
    // either, drop its owners entry too (keeping it would bake an
    // owner-without-secret skew that wedges the next same-fingerprint
    // converge at the reuse gate) and report it loud with the reason.
    let mut preserve_notes: Vec<String> = Vec::new();
    {
        let mut owners = files
            .get("secret-owners.json")
            .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let mut dropped_any = false;
        for (app, rels) in &fresh_owned_secrets {
            let blocked = entry_closed_apps.contains(app);
            for rel in rels {
                if files.contains_key(rel) {
                    continue;
                }
                if owners.remove(rel).is_some() {
                    dropped_any = true;
                }
                preserve_notes.push(format!(
                    "preserved {app} from the old generation: {rel} has no staged bytes in this generation (fresh render stripped, old generation lacks it; app stays {})",
                    if blocked {
                        "blocked on its mount/host-path/hold — see the blocked notes, old serving kept"
                    } else {
                        "contract-failed — see apps_contract_failed, old serving kept"
                    }
                ));
            }
        }
        if dropped_any {
            if owners.is_empty() {
                files.remove("secret-owners.json");
            } else {
                files.insert(
                    "secret-owners.json".to_string(),
                    (
                        dxp4800_core::json_sorted_string(&Value::Object(owners)).into_bytes(),
                        0o644,
                    ),
                );
            }
        }
    }
    // Merge the preserved app's old entry spec back into the new entry plan
    // and re-render nftables so DNAT for the still-running old generation is
    // preserved (and the new-generation IP is never committed for it).
    let old_plan: Option<Map<String, Value>> = match old_snap.get("entry/plan.json") {
        Some(b) => {
            let v: Value = serde_json::from_slice(b)
                .map_err(|e| format!("old generation entry/plan.json is corrupt: {e}"))?;
            Some(
                v.as_object()
                    .cloned()
                    .ok_or_else(|| "old generation entry/plan.json is not an object".to_string())?,
            )
        }
        None => None,
    };
    let new_plan_entry = files.get("entry/plan.json").cloned();
    let new_plan_map: Map<String, Value> = match &new_plan_entry {
        Some((b, _)) => {
            let v: Value = serde_json::from_slice(b)
                .map_err(|e| format!("new generation entry/plan.json is corrupt: {e}"))?;
            v.as_object().cloned().unwrap_or_default()
        }
        None => Map::new(),
    };
    let mut merged = new_plan_map;
    let mut entry_changed = false;
    for app in preserve_apps {
        if entry_closed_apps.contains(app) {
            // Blocked apps had their old unit stopped: never preserve an old
            // DNAT spec pointing at the dead IP; close the entry explicitly.
            if merged.remove(app).is_some() {
                entry_changed = true;
            }
            continue;
        }
        match old_plan.as_ref().and_then(|m| m.get(app)) {
            Some(spec) => {
                merged.insert(app.clone(), spec.clone());
                entry_changed = true;
            }
            None => {
                if merged.remove(app).is_some() {
                    entry_changed = true;
                }
            }
        }
    }
    if entry_changed {
        if merged.is_empty() {
            files.remove("entry/plan.json");
            files.remove("nftables/dxp4800-entry.nft");
        } else {
            let mut specs: Vec<crate::entry::EntrySpec> = Vec::new();
            for (_, spec) in &merged {
                specs.push(
                    serde_json::from_value(spec.clone())
                        .map_err(|e| format!("preserve app entry spec: {e}"))?,
                );
            }
            specs.sort_by(|a, b| a.app.cmp(&b.app));
            // NAS-38 A案: the preserve path never clones the old
            // generation's .network definition — a pre-DisableDNS unit
            // carried forward silently would keep the defect alive. The
            // current shared definition always wins here, exactly as in
            // the fresh render path.
            files.insert(
                "quadlets/dxp4800-net.network".to_string(),
                (crate::entry::bridge_network_unit_bytes(), 0o644),
            );
            files.insert(
                "entry/plan.json".to_string(),
                (crate::entry::plan_json(&specs).into_bytes(), 0o644),
            );
            let lan = crate::entry::lan_ips(data);
            let nft = crate::entry::render_nft_with_ifname(
                &specs,
                &lan,
                crate::entry::BRIDGE_INTERFACE_NAME,
            )?;
            files.insert(
                "nftables/dxp4800-entry.nft".to_string(),
                (nft.into_bytes(), 0o644),
            );
        }
    }
    Ok(preserve_notes)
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
    let raw_sha_for_quarantine = dxp4800_core::sha256_hex_bytes(&raw);
    // Forward-compatible schema evolution (C-case, five requirements):
    // classify BEFORE any pre-pull or live generation swap using a probe
    // resolver that never invokes podman or pulls images. When a newer
    // Base is declared and every local diagnostic is structured forward-
    // compatible (unknown key/param, key-deletion under a future schema,
    // unreached contract expression, future schema_version), this Base
    // stages ONLY the declared Base. Corrupt/unsupported contracts and
    // schema downgrades are Fatal and never swallowed.
    let mut forward_base_only = false;
    let want_rel_schema = data
        .pointer("/base_image/release")
        .and_then(Value::as_str)
        .unwrap_or("");
    let running_rel_schema = running_release(paths);
    let want_rel_norm = norm_release(Some(want_rel_schema));
    let release_cmp = match (&want_rel_norm, running_rel_schema.as_deref()) {
        (Some(w), Some(r)) => crate::schema::compare_releases(w, r),
        _ => None,
    };
    let newer_base_schema = release_cmp == Some(std::cmp::Ordering::Greater);
    // Alpha.16.1 item 3: a stale declaration on a new Base is usually a
    // fetch failure (the boot-time fetch could not land the new
    // declaration), not a downgrade attack. Name the fetch failure loudly
    // so the operator fixes the transport instead of the release — the
    // downgrade refusal itself stands either way.
    let fetch_failed = fetch_failed_this_boot(paths);
    let downgrade_error = if release_cmp == Some(std::cmp::Ordering::Less) {
        Some(stale_base_error(
            want_rel_schema,
            running_rel_schema.as_deref().unwrap_or("?"),
            fetch_failed,
        ))
    } else if want_rel_norm.is_some() && running_rel_schema.is_some() && release_cmp.is_none() {
        // Missing/incomparable comparison can never waive a downgrade.
        Some(format!(
            "base_image.release {want_rel_schema} cannot be compared with running release {} (release comparison unknown; refusing downgrade/incomparable declaration)",
            running_rel_schema.as_deref().unwrap_or("?")
        ))
    } else {
        None
    };
    if fetch_failed {
        let n = "boot-time fetch failed this boot (see dxp4800-site-fetch.service logs); fetch timer retries hourly, next converge re-evaluates";
        log(n);
        note(receipt, n);
    }
    let probe_store = crate::app_contract::ContractStore::forward_probe();
    let (probe_schema, probe_app) = crate::schema::validate_for_converge_diags(&data, &probe_store);
    let probe_diags: Vec<&crate::schema::Diag> =
        probe_schema.iter().chain(probe_app.iter()).collect();
    let probe_all_forward =
        !probe_diags.is_empty() && probe_diags.iter().all(|d| d.is_forward_compatible(&data));
    // Contract-expression-only diagnostics in a production probe are just
    // "image contract not resolved without pull"; they are not by themselves
    // evidence of forward evolution. Any structural forward diagnostic
    // (unknown key/param, missing key, future schema, local contract expr)
    // triggers the forward-only path without pre-pulling.
    let probe_structural_forward = probe_diags.iter().any(|d| {
        d.is_forward_compatible(&data)
            && !matches!(d.kind, crate::schema::DiagKind::ContractExpression)
    });
    if newer_base_schema
        && downgrade_error.is_none()
        && probe_all_forward
        && probe_structural_forward
    {
        forward_base_only = true;
        receipt.insert("forward_base_only".to_string(), Value::Bool(true));
        for d in &probe_diags {
            let n = format!(
                "WARNING: declaration requires a newer Base ({}); preserved verbatim, not applied by this Base; staging declared base {want_rel_schema} for full validation on the new Base",
                d.message
            );
            log(&n);
            note(receipt, &n);
        }
    }
    let mut schema_errors: Vec<String> = Vec::new();
    if let Some(msg) = &downgrade_error {
        schema_errors.push(msg.clone());
    }
    let mut initial_app_errors: Vec<String> = Vec::new();
    let mut prepulled_names: Vec<String> = Vec::new();
    if !forward_base_only && downgrade_error.is_none() {
        // Pull new/changed app images BEFORE the real contract resolution /
        // render. The contract is read from the digest-pinned image with
        // `--pull=never`; resolving first would deadlock every new digest.
        // Network changes defer the pull to phase_zero (after networkd
        // restart) and keep contract resolution loud/degraded until next run.
        if !dry_run
            && data.get("pause") != Some(&Value::Bool(true))
            && !paths.run_dir.join(PAUSE_FILE).exists()
            && let Ok(net_files) = crate::generate::gen_network(&data)
        {
            let cur_snap = current_generation(paths)
                .map(|g| snapshot_generation(&g))
                .unwrap_or_default();
            let network_changed = net_files
                .iter()
                .any(|(k, (v, _))| cur_snap.get(k).map(Vec::as_slice) != Some(v.as_slice()));
            if !network_changed && let Some(list) = data.get("apps").and_then(Value::as_array) {
                let mut prev_images: BTreeMap<String, String> = BTreeMap::new();
                if let Some(m) = read_state(paths, APPS_FILE)
                    .as_ref()
                    .and_then(|v| v.get("images"))
                    .and_then(Value::as_object)
                {
                    for (k, v) in m {
                        if let Some(s) = v.as_str() {
                            prev_images.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let mut prepulled: Vec<Value> = Vec::new();
                let mut prepull_failed: Vec<Value> = Vec::new();
                for app in list {
                    if app.get("enabled") != Some(&Value::Bool(true)) {
                        continue;
                    }
                    let Some(name) = app.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(image) = app.get("image").and_then(Value::as_str) else {
                        continue;
                    };
                    if prev_images.get(name).map(String::as_str) == Some(image) {
                        continue;
                    }
                    match std::process::Command::new(&paths.podman)
                        .args(["pull", image])
                        .output()
                    {
                        Ok(o) if o.status.success() => {
                            prepulled.push(Value::String(name.to_string()));
                            prepulled_names.push(name.to_string());
                        }
                        Ok(o) => {
                            let detail = String::from_utf8_lossy(&o.stderr)
                                .trim()
                                .chars()
                                .take(200)
                                .collect::<String>();
                            let msg = format!("app {name}: pre-pull failed ({detail})");
                            log(&msg);
                            note(receipt, &msg);
                            prepull_failed.push(json_obj_owned(&[
                                ("app".to_string(), Value::String(name.to_string())),
                                ("error".to_string(), Value::String(detail)),
                            ]));
                        }
                        Err(e) => {
                            let msg = format!("app {name}: pre-pull failed ({e})");
                            log(&msg);
                            note(receipt, &msg);
                            prepull_failed.push(json_obj_owned(&[
                                ("app".to_string(), Value::String(name.to_string())),
                                ("error".to_string(), Value::String(e.to_string())),
                            ]));
                        }
                    }
                }
                if !prepulled.is_empty() {
                    receipt.insert("apps_prepulled".to_string(), Value::Array(prepulled));
                }
                if !prepull_failed.is_empty() {
                    receipt.insert(
                        "apps_prepull_failed".to_string(),
                        Value::Array(prepull_failed),
                    );
                }
            }
        }
        let contract_store = crate::app_contract::ContractStore::default();
        let (schema_diags, app_diags) =
            crate::schema::validate_for_converge_diags(&data, &contract_store);
        // Once the probe has decided this is NOT a forward-only stage, all
        // remaining diagnostics (including forward-looking ones) fail closed
        // normally: no swallowing of corrupt contracts or downgrades.
        schema_errors.extend(schema_diags.iter().map(|d| d.message.clone()));
        initial_app_errors = app_diags.iter().map(|d| d.message.clone()).collect();
    }
    if !schema_errors.is_empty() {
        for item in &schema_errors {
            err(&format!("schema: {item}"));
        }
        err("schema validation failed (fail-closed: nothing changed)");
        if dry_run {
            return 2;
        }
        // Boot gate must see this as a degraded generation (never bless a
        // slot whose full validation failed; counted boot rollback).
        write_state(
            paths,
            DEGRADED_MARKER_FILE,
            &json_obj_owned(&[
                (
                    "reason".to_string(),
                    Value::String("full declaration validation failed".to_string()),
                ),
                (
                    "errors".to_string(),
                    Value::Array(
                        schema_errors
                            .iter()
                            .map(|e| Value::String(e.clone()))
                            .collect(),
                    ),
                ),
            ]),
        );
        // Quarantine this declaration generation so fetch never re-stages
        // the same rejected snapshot until the declaration changes.
        // Skipped ONLY when the stale refusal is the whole story after a
        // fetch failure: the declaration is not invalid, the new one
        // simply could not land (quarantining it would punish the victim,
        // not the cause). The scope is structural, not optional: a
        // downgrade short-circuits full validation above, so reaching
        // this branch with a downgrade means schema_errors holds exactly
        // the single stale message — any other invalidity fails through
        // the normal validation path and quarantines as usual, fetch
        // failure or not. The predicate below pins that invariant against
        // future refactors that might append more errors here.
        let stale_only = !schema_errors.is_empty()
            && schema_errors.iter().all(|e| {
                e.starts_with("base_image.release ")
                    && e.contains(" is older than the running release ")
            });
        let stale_fetch_failure = fetch_failed && stale_only;
        if !raw_sha_for_quarantine.is_empty() && !stale_fetch_failure {
            quarantine_declaration(
                paths,
                &raw_sha_for_quarantine,
                &schema_errors.join("; "),
                stamp,
                running_rel_schema.as_deref(),
            );
        } else if stale_fetch_failure {
            let n = "stale declaration kept (not quarantined): boot-time fetch failed, retry after fixing fetch";
            log(n);
            note(receipt, n);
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
    // Alpha.16.5: quarantine verdicts are scoped to the running base that
    // recorded them. A declaration quarantined under an older base (or
    // before base scoping) gets one loud retry instead of freezing fetch
    // forever after the underlying bug was fixed.
    for lifted in
        crate::converge_support::lift_stale_quarantines(&paths.state_dir, running.as_deref())
    {
        log(&lifted);
        note(receipt, &lifted);
    }
    let mut base_rejected = false;
    receipt.insert(
        "running_release".to_string(),
        running.clone().map(Value::String).unwrap_or(Value::Null),
    );
    let this_boot = current_boot_id();
    let mut pending_cleared = false;
    let mut pending_action: Option<&str> = None;
    // Review4 item-1: "staged in THIS boot" is identified by the pending
    // boot_id matching the live boot. A same release staged on an earlier
    // boot that never blessed becomes rejected, never a silent hold.
    let mut cleared_hold = false;
    // Review5 item-1: boot_id gates hold vs loud. A pending record staged
    // in THIS boot (boot_id == live boot) is a hold even when
    // release==running (same-release skeleton redeploy): the running fs
    // cannot have the baked dirs before the reboot. Only a post-reboot
    // pending (boot_id != live boot) with release==running may clear, and
    // a missing bake there is loud, never a masking re-stage.
    let pending_boot_id: Option<String> = pending
        .as_ref()
        .and_then(|p| p.get("boot_id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let pending_boot_matches =
        !this_boot.is_empty() && pending_boot_id.as_deref() == Some(this_boot.as_str());
    if let Some(Value::Object(pmap)) = pending.as_ref()
        && pmap.get("release").and_then(Value::as_str).is_some()
    {
        let prelease = pmap
            .get("release")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if pending_boot_matches {
            let n = format!(
                "base {prelease} staged this boot, awaiting reboot (running {}; policy {})",
                running.as_deref().unwrap_or("unknown"),
                data.get("reboot_policy")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            );
            log(&n);
            note(receipt, &n);
            pending_action = Some("waiting");
        } else if norm_release(Some(&prelease)) == norm_release(running.as_deref()) {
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
        // Review3 item-1: pending is held until the mountpoints-validated
        // bake is effective on the running slot. release==running alone must
        // not delete it: before the reboot the running fs lacks the baked
        // directories, and after the reboot they must be present.
        let verify_cleared =
            !allow_env() || std::env::var("DXP4800_VERIFY_MOUNTPOINTS").as_deref() == Ok("1");
        let want_mps_cleared: Vec<String> = data
            .pointer("/storage/mountpoints")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let effective = !verify_cleared
            || want_mps_cleared.is_empty()
            || want_mps_cleared
                .iter()
                .all(|p| std::path::Path::new(p).is_dir());
        if !effective {
            let n = format!(
                "base {} arrived but mountpoints not yet effective on the running slot (want {want_mps_cleared:?}); holding pending until the bake is effective",
                running.as_deref().unwrap_or("?"),
            );
            log(&n);
            note(receipt, &n);
            // Review4 item-1: post-reboot missing dirs mean the bake did
            // not survive sealing — never mask it with a same-release
            // re-stage here; the running-slot read-back below fails loud.
            pending_action = Some("waiting");
            cleared_hold = true;
        } else {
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
        }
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
            quarantine_declaration(
                paths,
                &yaml_sha,
                "counted boot rollback / gate rejected the declared base generation",
                stamp,
                running.as_deref(),
            );
        }
        base_rejected = true;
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
    // Review-1 item-4: changing only storage.mountpoints must still get the
    // skeleton baked into the slot. A sealed slot cannot grow directories at
    // runtime, so compare the declaration with the last VERIFIED bake and
    // force a same-release redeploy when it differs or a declared directory
    // is absent. (Production is always strict; the explicit hook lets the
    // fixture exercise the same path without root.)
    let verify_mountpoints =
        !allow_env() || std::env::var("DXP4800_VERIFY_MOUNTPOINTS").as_deref() == Ok("1");
    let applied_mountpoints: Vec<String> = read_state(paths, MOUNTPOINTS_APPLIED_FILE)
        .and_then(|v| {
            v.get("mountpoints").and_then(Value::as_array).map(|l| {
                let mut found: Vec<String> = l
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                found.sort();
                found
            })
        })
        .unwrap_or_default();
    let mountpoints_changed = verify_mountpoints
        && !slot_mountpoints.is_empty()
        && !applied_mountpoints.is_empty()
        && applied_mountpoints != slot_mountpoints;
    // Review3 item-1: before the reboot the running fs cannot have the
    // baked directories (they live in the staged slot and become visible
    // only after the reboot). When the same release is already staged with
    // the same mountpoints, the missing-on-running-fs check must not force
    // a re-stage: the pending record itself is the verified bake.
    // Review4 item-1: "already staged" is strictly this-boot: the pending
    // boot_id must equal the live boot. A post-reboot cleared_hold is
    // never an already-staged hold (it fails loud below, never redeploys).
    // Review5 item-1: hold vs loud is boot_id-gated and release-agnostic.
    // The stale `want != running` residue is removed: a same-release
    // skeleton redeploy staged this boot (release==running==want) must
    // hold, not redeploy; only a post-reboot missing bake is loud.
    let pending_boot_matches = !this_boot.is_empty()
        && pending
            .as_ref()
            .and_then(|p| p.get("boot_id"))
            .and_then(Value::as_str)
            == Some(this_boot.as_str());
    let already_staged = pending_action == Some("waiting")
        && !cleared_hold
        && pending_boot_matches
        && norm_release(Some(&want_release)) == norm_release(Some(&pending_release))
        && pending_tz.as_deref() == data.pointer("/system/timezone").and_then(Value::as_str)
        && pending_mp == slot_mountpoints;
    let mountpoints_missing = verify_mountpoints
        && !already_staged
        && !cleared_hold
        && slot_mountpoints
            .iter()
            .any(|p| !std::path::Path::new(p).is_dir());
    if verify_mountpoints && (mountpoints_changed || mountpoints_missing) {
        let n = format!(
            "storage.mountpoints need a slot bake (applied {:?}, want {:?}, missing={mountpoints_missing}); forcing a same-release redeploy of {want_release}",
            applied_mountpoints, slot_mountpoints
        );
        log(&n);
        note(receipt, &n);
    }
    if cleared_hold {
        let n = format!(
            "base {want_release} arrived but the mountpoint bake is absent from the running slot; refusing a masking re-stage (bake failure is loud)"
        );
        log(&n);
        note(receipt, &n);
    }
    if already_staged {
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
        // A trial rejected on THIS boot (pending -> rejected above) must not
        // be re-fetched in the same run: a pin write-back can change the
        // declaration hash after the pending record was written, which made
        // the old hash-only comparison retry a release the gate had just
        // rejected (QEMU 9c: fetch 404 for the consumed trial).
        if !rejected_same
            && pending_action == Some("rejected")
            && norm_release(Some(&want_release)) == norm_release(Some(&pending_release))
        {
            rejected_same = true;
        }
        if rejected_same {
            let n = format!(
                "base {want_release} was rejected by the gate and the declaration is unchanged; not retrying (declaration generation quarantined; converge ends degraded)"
            );
            log(&n);
            note(receipt, &n);
            refuse(
                receipt,
                &format!("base {want_release}: rejected, unchanged"),
            );
            base_rejected = true;
            if !dry_run {
                quarantine_declaration(
                    paths,
                    &yaml_sha,
                    "counted boot rollback / gate rejected the declared base generation",
                    stamp,
                    running.as_deref(),
                );
            }
        } else {
            base_action = "deploy";
        }
    }
    if base_action == "none" && verify_mountpoints && (mountpoints_changed || mountpoints_missing) {
        base_action = "deploy";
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
        // PM-6: state loss discovers live apps instead of assuming none.
        // Instance-suffixed live units are mapped back to their app names
        // from the current generation manifest (the unit stem carries an
        // 8-hex instance suffix that is not an app name). Legacy unsuffixed
        // legacy unsuffixed unit enumeration remains as fallback when no generation exists.
        if let Some(cur) = current_generation(paths)
            && let Ok(Value::Object(m)) = std::fs::read_to_string(cur.join("apps-manifest.json"))
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string()))
        {
            apps_prev = m.keys().cloned().collect();
        }
        if apps_prev.is_empty() {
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
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let unit = line.split_whitespace().next().unwrap_or("");
                    if unit.starts_with("dxp4800-app-") && unit.ends_with(".service") {
                        apps_prev.push(
                            unit["dxp4800-app-".len()..unit.len() - ".service".len()].to_string(),
                        );
                    }
                }
            }
        }
        if !apps_prev.is_empty() {
            apps_prev.sort();
            note(
                receipt,
                &format!("state lost: discovered live app units {apps_prev:?}"),
            );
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
    // NAS-93: model classification reads the image contract, so it
    // runs for enabled apps only. Live units of disabled/removed apps
    // still need stopping: their unit names (apps_prev) join the set
    // directly (a dxp4800-app-*.service unit is stoppable without any
    // contract read).
    let mut long_running: std::collections::HashSet<String> = data
        .get("apps")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter(|a| crate::generate::app_is_service(a))
                .filter_map(|a| a.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    long_running.extend(apps_prev.iter().cloned());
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
    let report = if forward_base_only {
        // No generation files are rendered/applied on the old Base for a
        // forward-only declaration: the declared newer Base owns full
        // validation and all app/dataset work after reboot.
        crate::generate::RenderReport {
            files: BTreeMap::new(),
            app_errors: Vec::new(),
        }
    } else {
        match crate::generate::render_all_with_report(&data, &paths.user_persist.to_string_lossy())
        {
            Ok(r) => r,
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
        }
    };
    let mut files = report.files;
    let mut app_errors = initial_app_errors;
    app_errors.extend(report.app_errors);
    // NAS-93: record the configured delivery channels in every receipt
    // so "no channels" never hides behind a successful convergence. An
    // absent channels.json (no channel plugin enabled) is an explicit
    // empty list plus a note; the deliver pass logs the retained queue
    // depth loud each run and `notify-core metrics` shows the spool.
    if !forward_base_only {
        let mut notify_channels: Vec<String> = files
            .get("notify/channels.json")
            .and_then(|(b, _)| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| v.as_object().map(|m| m.keys().cloned().collect()))
            .unwrap_or_default();
        notify_channels.sort();
        if notify_channels.is_empty() {
            note(
                receipt,
                "notify: no delivery channels configured (queue retained; delivery deferred until a channel plugin app is enabled)",
            );
        }
        receipt.insert(
            "notify_channels".to_string(),
            Value::Array(
                notify_channels
                    .iter()
                    .map(|s| Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    let base_rejected_msg = base_rejected.then(|| {
        format!(
            "base {want_release}: gate fallback / counted rollback — declaration generation quarantined (no silent success)"
        )
    });
    // Per-app contract failures are loud for that app only: keep the app in
    // the enabled/pull/done accounting, never stop the running old
    // generation, and let unrelated apps continue converging. The run ends
    // degraded because app_errors is non-empty.
    let failed_apps: BTreeSet<String> = app_errors
        .iter()
        .filter_map(|e| {
            e.strip_prefix("app ")
                .and_then(|r| r.split(':').next())
                .map(|s| s.trim().to_string())
        })
        .collect();
    if !failed_apps.is_empty() {
        receipt.insert(
            "apps_contract_failed".to_string(),
            Value::Array(
                failed_apps
                    .iter()
                    .map(|n| Value::String(n.clone()))
                    .collect(),
            ),
        );
    }
    // A3: lifecycle planning fails loud on invalid container DNS (never
    // silently planned without it). Schema validation already rejects bad
    // DNS earlier; this is the second defense for direct callers.
    let lifecycle_blocked: BTreeSet<String> = if forward_base_only {
        BTreeSet::new()
    } else {
        let reasons = match crate::lifecycle::blocked_app_reasons(
            &data,
            &paths.user_persist,
            &paths.state_dir,
        ) {
            Ok(r) => r,
            Err(e) => {
                err(&format!(
                    "lifecycle planning failed: {e} (old generation kept)"
                ));
                refuse(receipt, &format!("lifecycle planning: {e}"));
                if dry_run {
                    return 1;
                }
                write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
                return 1;
            }
        };
        // Alpha.16.5: keep mount/host-path/held reasons (and their subject
        // datasets) readable in the receipt. The alpha.16.4 incident
        // receipt named only preserved apps, so the hold that pinned the
        // preserve could not be told apart from a contract failure.
        let mut names: Vec<String> = Vec::new();
        for (app, app_reasons) in &reasons {
            names.push(app.clone());
            for r in app_reasons {
                note(receipt, &format!("blocked {app}: {r}"));
            }
        }
        names.sort();
        if !names.is_empty() {
            receipt.insert(
                "apps_blocked".to_string(),
                Value::Array(names.iter().map(|n| Value::String(n.clone())).collect()),
            );
        }
        names.into_iter().collect()
    };
    let mut preserve_apps = failed_apps.clone();
    preserve_apps.extend(lifecycle_blocked.iter().cloned());
    if !preserve_apps.is_empty() {
        receipt.insert(
            "apps_preserved_old".to_string(),
            Value::Array(
                preserve_apps
                    .iter()
                    .map(|n| Value::String(n.clone()))
                    .collect(),
            ),
        );
        match preserve_failed_app_artifacts(
            paths,
            &preserve_apps,
            &lifecycle_blocked,
            &mut files,
            &data,
        ) {
            Ok(preserve_notes) => {
                // A preserved app whose secret ends up with no staged
                // bytes in this generation must say so with its reason —
                // never a silent per-secret drop (alpha.16.8 field: the
                // missing service secret had no app_errors/notes entry).
                for n in preserve_notes {
                    note(receipt, &n);
                }
            }
            Err(e) => {
                err(&format!(
                    "failed to preserve old app artifacts: {e} (old generation kept)"
                ));
                refuse(receipt, &format!("preserve failed app artifacts: {e}"));
                if dry_run {
                    return 1;
                }
                write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
                return 1;
            }
        }
    }
    let mut fingerprint = crate::generate::generation_fingerprint(&files);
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
        &mut changed,
        &want_enabled,
        &want_images,
        &running,
        pending_cleared,
        already_staged,
        cleared_hold,
        this_boot,
        &mut files,
        &mut fingerprint,
        &app_errors,
        base_rejected_msg.as_deref(),
        &prepulled_names,
        forward_base_only,
        &lifecycle_blocked,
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
    changed: &mut Vec<String>,
    want_enabled: &[String],
    want_images: &BTreeMap<String, String>,
    running: &Option<String>,
    pending_cleared: bool,
    mountpoints_hold: bool,
    cleared_hold: bool,
    this_boot: String,
    files: &mut crate::generate::GenFiles,
    fingerprint: &mut String,
    app_errors: &[String],
    base_rejected_msg: Option<&str>,
    pre_pulled: &[String],
    forward_base_only: bool,
    render_blocked: &BTreeSet<String>,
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
    // NAS-93: model classification reads the image contract, so it
    // runs for enabled apps only (this set is consulted for enabled
    // apps here; stop detection already ran on the fuller set above).
    let long_running: std::collections::HashSet<String> = data
        .get("apps")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter(|a| a.get("enabled") == Some(&Value::Bool(true)))
                .filter(|a| crate::generate::app_is_service(a))
                .filter_map(|a| a.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    macro_rules! fail {
        ($note:expr, $subject:expr) => {{
            err($note);
            if let Some(Value::Array(r)) = receipt.get_mut("refused") {
                r.push(Value::String($note.to_string()));
            }
            write_state(
                paths,
                DEGRADED_MARKER_FILE,
                &json_obj_owned(&[("reason".to_string(), Value::String($note.to_string()))]),
            );
            let body = dxp4800_core::json_sorted_compact(&Value::Object(receipt.clone()));
            receipt.insert(
                "notify".to_string(),
                Value::String(notify_summary(paths, $subject, &body)),
            );
            write_receipt(paths, &format!("converge-{stamp}-failed.json"), receipt);
            return 1;
        }};
    }

    // A3: lifecycle planning fails loud on invalid container DNS (second
    // defense; the schema gate already rejects bad DNS before render).
    let plan_units: BTreeMap<String, String> = match crate::lifecycle::resolve_plans(data) {
        Ok(plans) => plans.into_iter().map(|p| (p.name, p.unit)).collect(),
        Err(e) => {
            fail!(
                &format!("lifecycle planning failed: {e} (old generation kept)"),
                "dxp4800 converge failed (lifecycle planning)"
            );
        }
    };
    let decl_timers = crate::generate::declaration_timer_units(data, want_enabled);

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
    // Review5 item-4: a failed NTLM opt-in notification must be retried
    // even with no changes, so the fast path stays off while the retry
    // marker is armed (disabled posture never arms it).
    // Review7 item-2: the retry is for the enabled opt-in only; a
    // disabled app never resends.
    let ntlm_resend_due = crate::generate::contract_optins(data)
        .iter()
        .any(|o| o.active)
        && paths.state_dir.join(NTLM_NOTIFY_FAILED_FILE).is_file();
    let last_degraded = paths.state_dir.join(DEGRADED_MARKER_FILE).is_file();
    if last_decl_sha.as_deref() == Some(yaml_sha)
        && changed.is_empty()
        && base_action == "none"
        && stopped.is_empty()
        && apps_start_long.is_empty()
        && pull_set.is_empty()
        && !ntlm_resend_due
        && !last_degraded
        && app_errors.is_empty()
        && base_rejected_msg.is_none()
        && !forward_base_only
    {
        // Review6 item-1: a post-reboot missing bake (cleared_hold) must
        // never take the quiet no-change receipt, even when the declaration
        // sha matches and nothing else changed. Hold (already staged this
        // boot) stays silent; cleared_hold is loud (failure receipt +
        // notification, never a masking re-stage).
        if cleared_hold {
            fail!(
                "declared mountpoint(s) absent from the running slot after reboot (post-reboot bake missing; refusing success over an unbaked slot)",
                "dxp4800 converge failed (mountpoint skeleton)"
            );
        }
        // Alpha.16.1 round-3: the quiet path must still own the
        // boot-necessary dataset state. A rebooted machine reaches this
        // branch with an unimported pool and a cleared held file (the
        // wrapper removes stale holds before converge runs): skipping the
        // datasets phase would leave the import to the gate, skip mounts,
        // and bless with a missing held file. Holds recomputed here
        // degrade loud — a no-change success over pending adoption holds
        // would bless a held boot.
        match crate::datasets::converge_datasets(paths, &paths.user_persist, yaml_sha, receipt) {
            Ok(held) => {
                if !held.is_empty() {
                    fail!(
                        &format!(
                            "fast-path datasets held (adoption pending; refusing no-change success over held datasets): {}",
                            held.join("; ")
                        ),
                        "dxp4800 converge degraded (datasets held)"
                    );
                }
            }
            Err(e) => {
                fail!(
                    &format!("fast-path datasets-apply failed: {e}"),
                    "dxp4800 converge failed (datasets)"
                );
            }
        }
        let mut drifted: Vec<String> = Vec::new();
        for name in want_enabled {
            if !long_running.contains(name.as_str()) {
                continue;
            }
            let unit = if let Some(unit) = plan_units.get(name) {
                unit.clone()
            } else {
                fail!(
                    &format!("service probe unit unresolved for enabled app {name}"),
                    "dxp4800 converge failed (services)"
                );
            };
            match std::process::Command::new(&paths.systemctl)
                .args(["is-active", &unit])
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(_) => drifted.push(name.clone()),
                Err(e) => {
                    fail!(
                        &format!("service probe spawn failed ({e}); unit state unknown"),
                        "dxp4800 converge failed (services)"
                    );
                }
            }
        }
        let mut timer_drifted: Vec<String> = Vec::new();
        {
            let mut expected = crate::generate::declaration_timer_units(data, want_enabled);
            expected.extend(TZ_STATIC_WALLCLOCK_TIMERS.iter().map(|s| s.to_string()));
            for unit in expected {
                match std::process::Command::new(&paths.systemctl)
                    .args(["is-active", "--quiet", &unit])
                    .output()
                {
                    Err(e) => {
                        fail!(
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
                                fail!(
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
                    fail!(
                        &format!(
                            "system.timezone: unknown zone {want_tz} ({want_target} absent on this host)"
                        ),
                        "dxp4800 converge failed (timezone)"
                    );
                }
                let slot_mount = if hook { None } else { tz_slot_topmount() };
                let root_fs = tz_root_fs();
                if slot_mount.is_none() && !hook && root_fs != "other" {
                    fail!(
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
                        fail!(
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
                            fail!(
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
                            fail!(
                                &format!(
                                    "effective timezone fix failed on quiet path: {dnote} (want {want_tz})"
                                ),
                                "dxp4800 converge failed (timezone)"
                            );
                        }
                    }
                }
                if rebound
                    && let Err(e) = tz_nudge_consumers_with_timers(
                        paths,
                        receipt,
                        &want_tz,
                        hook,
                        Some(want_enabled.iter().cloned().collect()),
                        Some(&decl_timers),
                    )
                {
                    fail!(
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
                            fail!(
                                &format!("slot ro flag check failed on quiet path: {detail}"),
                                "dxp4800 converge failed (slot flag)"
                            );
                        }
                    }
                } else if !hook && tz_root_fs() != "other" {
                    fail!(
                        "btrfs root but booted slot not detectable (flag state unknown); refusing a possibly-writable success receipt",
                        "dxp4800 converge failed (slot flag)"
                    );
                }
                if !hook {
                    if let Err(e) = tz_quiet_display_verify_with_timers(
                        paths,
                        receipt,
                        &want_tz,
                        false,
                        Some(want_enabled.iter().cloned().collect()),
                        Some(&decl_timers),
                    ) {
                        fail!(
                            &format!("stale zone display on quiet path: {e}"),
                            "dxp4800 converge failed (timezone)"
                        );
                    }
                    if tz_rezone_pending(paths) {
                        if let Err(e) = tz_nudge_consumers_with_timers(
                            paths,
                            receipt,
                            &want_tz,
                            false,
                            Some(want_enabled.iter().cloned().collect()),
                            Some(&decl_timers),
                        ) {
                            fail!(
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
                fail!(
                    &format!(
                        "residual private topmount(s) still mounted: {resid:?} (refusing no-change success over a writable view)"
                    ),
                    "dxp4800 converge failed (stale mount)"
                );
            }
            // Fast path is not "is-active only": re-run mount/ownership/
            // held readback and real ready probes every cycle, plus
            // certificate monitoring, and end degraded if any re-detect.
            let quiescent_errors = crate::lifecycle::verify_quiescent(
                &paths.podman,
                &paths.state_dir,
                data,
                &paths.user_persist,
                want_enabled,
            );
            if !quiescent_errors.is_empty() {
                write_state(
                    paths,
                    DEGRADED_MARKER_FILE,
                    &json_obj_owned(&[
                        (
                            "reason".to_string(),
                            Value::String("fast-path quiescent verification failed".to_string()),
                        ),
                        (
                            "errors".to_string(),
                            Value::Array(
                                quiescent_errors
                                    .iter()
                                    .map(|e| Value::String(e.clone()))
                                    .collect(),
                            ),
                        ),
                    ]),
                );
                fail!(
                    &format!(
                        "fast-path verification degraded: {}",
                        quiescent_errors.join("; ")
                    ),
                    "dxp4800 converge degraded (fast path)"
                );
            }
            let notify_enqueue = if allow_env {
                std::env::var("DXP4800_NOTIFY_ENQUEUE")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/usr/libexec/dxp4800/notify-enqueue".to_string())
            } else {
                "/usr/libexec/dxp4800/notify-enqueue".to_string()
            };
            let openssl = if allow_env {
                std::env::var("DXP4800_OPENSSL")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "openssl".to_string())
            } else {
                "openssl".to_string()
            };
            let store = crate::app_contract::ContractStore::default();
            match crate::certmon::run_monitors(
                data,
                &store,
                &notify_enqueue,
                &openssl,
                &paths.state_dir,
                receipt,
            ) {
                Ok(errs) if !errs.is_empty() => {
                    write_state(
                        paths,
                        DEGRADED_MARKER_FILE,
                        &json_obj_owned(&[(
                            "reason".to_string(),
                            Value::String("fast-path certificate monitor failed".to_string()),
                        )]),
                    );
                    fail!(
                        &format!(
                            "fast-path certificate monitor degraded: {}",
                            errs.join("; ")
                        ),
                        "dxp4800 converge degraded (cert monitor)"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    write_state(
                        paths,
                        DEGRADED_MARKER_FILE,
                        &json_obj_owned(&[(
                            "reason".to_string(),
                            Value::String("fast-path certificate monitor failed".to_string()),
                        )]),
                    );
                    fail!(&e, "dxp4800 converge failed (certificate monitor)");
                }
            }
            // Recovery for the services aggregate: the previous run was
            // degraded and this run verified green, so this `clear`
            // re-arms the state key (first failure plus this recovery
            // are the only sends). Mail only, never LINE.
            if last_degraded {
                let outcome = notify_services_recovered(paths);
                receipt.insert("notify_recovered".to_string(), Value::String(outcome));
            }
            let _ = std::fs::remove_file(paths.state_dir.join(DEGRADED_MARKER_FILE));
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
    if !forward_base_only && let Err(e) = _resolve_data_refs(paths, data, receipt) {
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
        mountpoints_hold,
        &this_boot,
        files,
        fingerprint,
        app_errors,
        base_rejected_msg,
        pre_pulled,
        forward_base_only,
        render_blocked,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_paths(root: &Path) -> crate::converge_support::Paths {
        crate::converge_support::Paths {
            user_persist: root.join("user"),
            system_persist: root.join("system"),
            state_dir: root.join("state"),
            run_dir: root.join("run"),
            version_file: root.join("dxp4800-version"),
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

    /// NAS-38 A案 指摘1: the preserve path must never clone the old
    /// generation's `.network` definition. An old snapshot carrying a
    /// pre-DisableDNS unit plus a preserved app's old entry spec must
    /// still render the current shared definition (identical bytes to
    /// the fresh render path).
    #[test]
    fn preserve_path_renders_current_network_definition() {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-preserve-net-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let old_gen = root.join("gen-old");
        std::fs::create_dir_all(old_gen.join("quadlets")).unwrap();
        std::fs::create_dir_all(old_gen.join("entry")).unwrap();
        // Old generation: pre-DisableDNS unit, preserved app quadlet,
        // and an entry spec for the preserved app.
        std::fs::write(
            old_gen.join("quadlets/dxp4800-net.network"),
            "[Network]\nDriver=bridge\nSubnet=10.89.0.0/16\nGateway=10.89.0.1\nNetworkName=dxp4800-net\nOptions=com.docker.network.bridge.name=dxp4800br0\n",
        )
        .unwrap();
        let old_quad =
            "ContainerName=dxp4800-app-dnsapp-oldinst\nNetwork=dxp4800-net:ip=10.89.9.9\n";
        std::fs::write(
            old_gen.join("quadlets/dxp4800-app-dnsapp-oldinst.container"),
            old_quad,
        )
        .unwrap();
        let old_spec = serde_json::json!({
            "dnsapp": {
                "app": "dnsapp", "switch": "none", "vip": "10.89.0.50",
                "container_ip": "10.89.9.9", "ports": [],
                "probe": Value::Null, "drain": Value::Null,
                "instance_id": "oldinst", "host_network": false,
            }
        });
        std::fs::write(
            old_gen.join("entry/plan.json"),
            dxp4800_core::json_sorted_string(&old_spec),
        )
        .unwrap();
        std::fs::write(
            old_gen.join("apps-manifest.json"),
            dxp4800_core::json_sorted_string(&serde_json::json!({
                "dnsapp": ["quadlets/dxp4800-app-dnsapp-oldinst.container"],
            })),
        )
        .unwrap();
        let system_persist = root.join("system");
        std::fs::create_dir_all(&system_persist).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&old_gen, system_persist.join("current")).unwrap();
        let paths = test_paths(&root);
        // New generation: preserved app keeps its old quadlet, the new
        // entry plan is empty (pre-pull partial shape), and no .network
        // is present yet — exactly the cell that used to clone the old
        // definition verbatim.
        let mut files: crate::generate::GenFiles = BTreeMap::new();
        files.insert(
            "apps-manifest.json".to_string(),
            (
                dxp4800_core::json_sorted_string(&serde_json::json!({
                    "dnsapp": ["quadlets/dxp4800-app-dnsapp-newinst.container"],
                }))
                .into_bytes(),
                0o644,
            ),
        );
        files.insert(
            "quadlets/dxp4800-app-dnsapp-newinst.container".to_string(),
            (
                b"ContainerName=dxp4800-app-dnsapp-newinst\n".to_vec(),
                0o644,
            ),
        );
        files.insert("entry/plan.json".to_string(), (b"{}".to_vec(), 0o644));
        let data = serde_json::json!({
            "system": {"network": {"interfaces": {
                "enp6s0": {"address": "203.0.113.12/24"},
            }}},
        });
        let mut preserve: BTreeSet<String> = BTreeSet::new();
        preserve.insert("dnsapp".to_string());
        let preserve_notes =
            preserve_failed_app_artifacts(&paths, &preserve, &BTreeSet::new(), &mut files, &data)
                .expect("preserve must succeed");
        assert!(
            preserve_notes.is_empty(),
            "no secret lost its bytes here: {preserve_notes:?}"
        );
        let (net, _) = files
            .get("quadlets/dxp4800-net.network")
            .expect("preserve must render the bridge network unit");
        assert_eq!(
            net,
            &crate::entry::bridge_network_unit_bytes(),
            "preserve must emit the current shared definition, never the old snapshot's bytes"
        );
        assert!(
            String::from_utf8_lossy(net).contains("DisableDNS=true"),
            "preserved network must disable DNS: {}",
            String::from_utf8_lossy(net)
        );
        // The preserved app's old entry spec still merges back.
        let plan: Value = serde_json::from_slice(&files["entry/plan.json"].0).unwrap();
        assert!(
            plan.get("dnsapp").is_some(),
            "old entry spec must be preserved"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Alpha.16.9 指摘1: preserving a blocked app must never bake an
    /// owner-without-secret skew. Fresh files carry the app's secret,
    /// quadlet, manifest and owners entries (the healthy render — the
    /// envelope decrypted fine); the old generation has nothing to
    /// restore (the field state: the previous skewed write never
    /// contained it). The preserve must drop the orphan owners entry
    /// and report the loss loud with its reason. Pre-fix this cell
    /// fails: the bytes are stripped while secret-owners.json keeps
    /// the entry, and the next same-fingerprint converge would wedge
    /// at the reuse gate.
    #[test]
    fn preserve_blocked_app_without_secret_syncs_owners_and_reports_loud() {
        let root = std::env::temp_dir().join(format!(
            "dxp4800-preserve-skew-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        // No `current` generation: the old snapshot is empty, so the
        // preserve cannot restore anything (field state).
        let paths = test_paths(&root);
        let mut files: crate::generate::GenFiles = BTreeMap::new();
        files.insert(
            "apps-manifest.json".to_string(),
            (
                dxp4800_core::json_sorted_string(&serde_json::json!({
                    "svc": ["quadlets/dxp4800-app-svc-inst.container", "secrets/svc.env", "contracts/svc.json"],
                }))
                .into_bytes(),
                0o644,
            ),
        );
        files.insert(
            "quadlets/dxp4800-app-svc-inst.container".to_string(),
            (b"ContainerName=dxp4800-app-svc-inst\n".to_vec(), 0o644),
        );
        files.insert(
            "secrets/svc.env".to_string(),
            (b"SVC_KEY=s3cr3t\n".to_vec(), 0o600),
        );
        files.insert("contracts/svc.json".to_string(), (b"{}".to_vec(), 0o600));
        files.insert(
            crate::generate::SECRET_OWNERS_FILE.to_string(),
            (b"{\"secrets/svc.env\": 1732}".to_vec(), 0o644),
        );
        let data = serde_json::json!({
            "system": {"network": {"interfaces": {
                "enp6s0": {"address": "203.0.113.12/24"},
            }}},
        });
        let mut preserve: BTreeSet<String> = BTreeSet::new();
        preserve.insert("svc".to_string());
        // Blocked (mount/host-path/hold), not contract-failed.
        let mut blocked: BTreeSet<String> = BTreeSet::new();
        blocked.insert("svc".to_string());
        let notes = preserve_failed_app_artifacts(&paths, &preserve, &blocked, &mut files, &data)
            .expect("preserve must succeed");
        assert!(
            !files.contains_key("secrets/svc.env"),
            "stripped secret must not come back without an old generation"
        );
        assert!(
            !files.contains_key("quadlets/dxp4800-app-svc-inst.container"),
            "stripped quadlet must not come back without an old generation"
        );
        let owners: Value = files
            .get(crate::generate::SECRET_OWNERS_FILE)
            .map(|(b, _)| serde_json::from_slice(b).unwrap())
            .unwrap_or(Value::Null);
        assert!(
            owners.get("secrets/svc.env").is_none(),
            "orphan owners entry must go with the missing bytes: {owners}"
        );
        assert!(
            notes.iter().any(|n| n.contains("secrets/svc.env")
                && n.contains("svc")
                && n.contains("blocked")),
            "loss must be loud with app, secret and blocked reason: {notes:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
