//! Shared library for the `ota_extractor` and `ota_assistant` binaries:
//! payload manifest parsing and partition image extraction helpers.

pub mod bsdiff;
pub mod extent;
pub mod manifest;
pub mod verity;
pub mod xz;
