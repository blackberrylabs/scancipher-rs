//! scancipher-core: the scancipher-rs engine.
//!
//! The engine is a library without a user interface: the CLI, the MCP
//! server and the graphical application only call it and format its
//! results. The TLS audit lives behind the `network` feature (phase 4).

pub mod config;
pub mod deps;
pub mod export;
pub mod models;
pub mod quantum;
pub mod rules;
pub mod scan;

#[cfg(feature = "network")]
pub mod tls;

// The syntax-tree pass lives behind the `tree` feature: without
// it the engine is the regex-only line engine, byte for byte.
#[cfg(feature = "tree")]
pub mod tree;

// The algorithm-token semantic layer of the token arbitration is a
// prototype behind a non-default feature: it changes no default
// behavior and exists to be measured (docs/arbitration-token-semantics.md).
#[cfg(feature = "token-proto")]
pub mod token_proto;

/// Schema version of the report, bumped on every incompatible change.
pub const SCHEMA_VERSION: u32 = 1;
