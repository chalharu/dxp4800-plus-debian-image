//! Site updater core (Rust port of `updater/site_*.py` + `app_contract.py`).
//!
//! Schema validation, app-contract checks, generation rendering,
//! snapshot fetching and the converger share these modules; the two
//! binaries (`dxp4800-site-converge`, `dxp4800-site-fetch`) are thin
//! CLI wrappers over them.

pub mod advertisements;
pub mod app_contract;
pub mod backup_time;
pub mod certmon;
pub mod converge;
pub mod converge_support;
pub mod datasets;
pub mod entry;
pub mod fetch;
pub mod generate;
pub mod lifecycle;
pub mod notify_policy;
mod quadlet_util;
pub mod schema;
#[cfg(test)]
pub(crate) mod test_stub;
pub mod yaml;
