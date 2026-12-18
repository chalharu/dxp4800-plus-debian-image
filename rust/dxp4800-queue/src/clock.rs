//! Clock boundary for the notification queue.
//!
//! Interval measurements (leases, backoff, dedup windows, spool age) use
//! CLOCK_MONOTONIC only. Wall-clock time is used solely for `expires_at`
//! and human-readable timestamps.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn monotonic_now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 {
        ts.tv_sec as u64
    } else {
        0
    }
}

pub fn wall_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Kernel boot id used to invalidate monotonic intervals across reboots.
pub fn boot_id() -> String {
    if std::env::var("DXP4800_ALLOW_ENV").as_deref() == Ok("1")
        && let Ok(id) = std::env::var("DXP4800_BOOT_ID")
        && !id.trim().is_empty()
    {
        return id.trim().to_string();
    }
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("mono-{}", monotonic_now()))
}
