//! Site updater core (Rust port of `updater/site_*.py` + `app_contract.py`).
//!
//! Schema validation, app-contract checks, generation rendering,
//! snapshot fetching and the converger share these modules; the two
//! binaries (`dxp4800-site-converge`, `dxp4800-site-fetch`) are thin
//! CLI wrappers over them.

pub mod app_contract;
pub mod converge;
pub mod fetch;
pub mod generate;
pub mod schema;
pub mod yaml;
