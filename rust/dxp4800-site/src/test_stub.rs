//! Test-only executable-stub delivery (NAS-49).
//!
//! Never exec a freshly-written file. Exec'ing a script the test just
//! wrote races a kernel-side stale "writer present" state (ETXTBSY, os
//! error 26) that NO userspace discipline drains — not close ordering,
//! fsync, sleeps, unique paths, or even atomic rename (CI disproved the
//! rename attempt on `bridge_dns_migration_failure_restores_old_serving`;
//! see proofs/alpha16/ExecCoherence.lean, which proves only write-free
//! exec traces deterministic, and notes pre-existing binaries such as
//! /bin/true never exhibit the flake in thousands of execs).
//!
//! So the executed file is always the committed dispatcher
//! (tests/fixtures/dxp4800-stub-dispatch.sh — pre-existing at exec
//! time), reached via symlink, and per-test behavior lives in a
//! `<name>.body` DATA file that is written but never executed: reads of
//! a fully written+closed file are coherent by program order (the spawn
//! follows the write on the same thread), and only exec consults the
//! racy kernel state. Positional params ($1, $2, $*) pass through
//! sourcing unchanged, and a body's `exit N` exits the dispatcher.
//!
//! Test-only: gated `#[cfg(test)]` at the `mod` declaration, so no
//! production build carries this.

use std::path::{Path, PathBuf};

/// The committed dispatcher every test stub executes through.
pub(crate) fn dispatcher() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dxp4800-stub-dispatch.sh")
}

/// Write `body` as `<dir>/<name>.body` (data, never executed) and expose
/// `<dir>/<name>` as a symlink to [`dispatcher`]. Returns `<dir>/<name>`.
pub(crate) fn exec_stub(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(
        dir.join(format!("{name}.body")),
        format!("#!/usr/bin/env bash\n{body}\n"),
    )
    .unwrap();
    let _ = std::fs::remove_file(&path);
    std::os::unix::fs::symlink(dispatcher(), &path).unwrap();
    path
}
