//! RFC 4533 syncrepl subscription client for the samba member.
//!
//! One process watches one directory scope. It holds a persistent
//! refreshAndPersist search, tracks present completion and resume
//! cookies in a [`sync::Subscriber`] state machine, and pokes a notify
//! FIFO on every live change so the shell reconciler re-reads the
//! ledger. Disconnects reconnect with the stored cookie (resume, never
//! a full restart); failures are loud on stderr and the process only
//! exits on configuration errors, never on directory outages.

pub mod cookie;
pub mod notify;
pub mod sync;
