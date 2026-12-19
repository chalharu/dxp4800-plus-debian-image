//! Alpha.16 notification queue core library.
//!
//! The spool is Maildir-shaped (`tmp/new/cur/dead`); only the core reads
//! it. Producers talk to a Unix socket and get an ack only after the
//! record (and dedup state) has been fsynced. Channels are stateless and
//! are invoked by the core; they never touch the spool.

pub mod clock;
pub mod config;
pub mod dedup;
pub mod routing;
pub mod server;
pub mod spool;

pub use clock::{boot_id, monotonic_now, wall_now};
pub use config::{CRITICAL_SEVERITY, QueueConfig, RateLimitConfig};
pub use dedup::{DedupDecision, DedupEngine};
pub use routing::{Routing, route_channels};
pub use spool::{Claimed, Message, Spool, SpoolLimits};
