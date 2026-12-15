//! Single notify sender + Gmail OAuth helper.
//!
//! Rust ports of `site-services/notify/notify-send` (send/queue/flush
//! with the at-least-once outbox) and `site-services/notify/gmail-auth.py`
//! (PKCE consent + code exchange). Behavior, messages and exit codes are
//! preserved; HTTP goes through `ureq` (pure Rust, rustls).

pub mod gmail;
pub mod sender;

pub use sender::{Config, RunConfig, check_config, cmd_flush, cmd_queue, cmd_send, load_config};
