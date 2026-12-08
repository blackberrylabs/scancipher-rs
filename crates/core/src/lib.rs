//! scancipher-core: the scancipher-rs engine.
//!
//! The engine is a library without a user interface: the CLI, the MCP
//! server and the graphical application only call it and format its
//! results. The TLS audit lives behind the `network` feature (phase 4).

pub mod config;
pub mod deps;
mod excerpt;
pub mod export;
pub mod models;
pub mod quantum;
pub mod rules;
pub mod scan;
#[cfg(test)]
mod scratch;

#[cfg(feature = "network")]
pub mod tls;

// The syntax-tree pass lives behind the `tree` feature: without
// it the engine is the regex-only line engine, byte for byte.
#[cfg(feature = "tree")]
pub mod tree;

// The algorithm-token semantic layer rides the same `tree`
// feature: it reads the tree the tree pass parsed, and without the
// feature neither exists (docs/arbitration-token-semantics.md).
#[cfg(feature = "tree")]
pub mod token;

// The sink-provenance prototype layer rides the same parse and walk
// behind a non-default feature: without it the engine is identical
// to main (docs/arbitration-sink-provenance.md).
#[cfg(feature = "sink")]
pub mod sink;

/// Schema version of the report, bumped on every incompatible change.
pub const SCHEMA_VERSION: u32 = 1;

/// Version of the algorithm reference (`data/algorithms.toml`) this
/// build embeds, read from the table by the build script.
pub const REFERENCE_VERSION: &str = env!("SCANCIPHER_REFERENCE_VERSION");
