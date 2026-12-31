//! Notify FIFO poke: wake the shell reconciler on a live change.
//!
//! Opens read-write (never blocks, even with no reader yet) and writes
//! one byte. The shell pump holds its end open for life and collapses
//! each burst into exactly one reconcile, so one byte per change is the
//! whole contract. A missing FIFO is the caller's loud error (the
//! supervisor creates it before spawning the client).
//!
//! The write BLOCKS when the pipe is full rather than dropping the
//! wake: every reconcile re-reads the full ledger, so a dropped byte
//! could miss a lone change forever, while backpressure only delays.
//! A full pipe needs 64 KiB of unprocessed wakes, which only happens
//! when the pump itself is stuck — and a stuck pump means the
//! directory is down, which the client's own connection reports loud
//! on its own path. The supervisor (which watches this process)
//! restarts a client that never returns from its stream.

use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

/// Write one wake byte to the notify FIFO.
pub fn poke_fifo(path: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    // read(true) makes the open RDWR: it never blocks waiting for a
    // reader, and the write queues in the pipe buffer.
    opts.read(true).write(true);
    let mut f = opts.open(path)?;
    f.write_all(b"\n")?;
    f.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fifo_is_an_error() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "dxp4800-ldap-sync-test-{}-nofifo.fifo",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        assert!(poke_fifo(&p).is_err());
    }
}
