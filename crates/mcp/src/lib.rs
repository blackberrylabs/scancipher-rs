//! scancipher-rs MCP server, over stdio.
//!
//! Phase 1: shell. The implementation (`rmcp` crate, two tools
//! `crypto_scan` and `crypto_export_cbom`, path canonicalization)
//! arrives in phase 5. The server is started by the `scancipher-rs
//! mcp` subcommand; the `cli` crate depends on this one.

/// Run the MCP loop over stdio.
///
/// In phase 1, refuses cleanly: the protocol is not wired up yet.
pub fn serve() -> std::io::Result<()> {
    Err(std::io::Error::other(
        "MCP server not implemented (phase 5)",
    ))
}
