//! Host/CI tools: initrd repack (UKI `.initrd` splice), image-prereq
//! checker, SPDX SBOM generator.
//!
//! Rust ports of `builder/repack_initrd.py`,
//! `tools/check-image-prereqs.py` and `tools/sbom-generate.py`.
//! Behavior (messages, exit codes, byte layouts) is preserved.

pub mod repack;

pub use repack::{find_head_end, format_record, list_names, parse_cpio, repack};
