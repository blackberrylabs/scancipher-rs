//! scancipher-core: the scancipher-rs engine.
//!
//! Phase 1: report data models (specification, section 8.1). The rules
//! engine and file walking arrive in phase 2, the TLS audit in phase 4
//! behind the `network` feature.

pub mod models;

/// Schema version of the report, bumped on every incompatible change.
pub const SCHEMA_VERSION: u32 = 1;
