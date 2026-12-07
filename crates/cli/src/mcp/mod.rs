//! scancipher-rs MCP server, over stdio (specification 9).
//!
//! Started by the `scancipher-rs mcp` subcommand. A module of the
//! binary since December 2026: the MCP server is the protocol that
//! plugs the scanner into an agent harness, not a library of its own,
//! so it is not published as a separate crate. The protocol layer
//! is the `rmcp` crate, the official Rust SDK - version negotiation,
//! capabilities, `tools/list` pagination and cancellation are its,
//! and nothing here reimplements them.
//!
//! Confinement policy: the working directory at startup is the
//! project root. Every received path is canonicalized (symlinks
//! resolved) before the check, and anything outside the allowed
//! roots is refused; `SCANCIPHER_MCP_ALLOW` (path list) is the
//! documented explicit opt-in. Responses are capped and redacted:
//! no code excerpt travels over MCP, and secret values never leave
//! the machine.

mod policy;
mod response;
mod server;

use std::io::Error as IoError;

use policy::PathPolicy;

/// Run the MCP loop over stdio until the client disconnects.
///
/// Returns an error only when the server cannot start or the
/// transport fails; a client that closes the stream ends the loop
/// normally.
pub fn serve() -> Result<(), IoError> {
    let project_dir = std::env::current_dir()?;
    // An allow list that is set but contains no real root is refused
    // here, before the server says a word: an unresolved variable
    // in an editor config must not silently disable confinement.
    let policy = PathPolicy::from_env(&project_dir).map_err(IoError::other)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        use rmcp::ServiceExt;
        let server = server::ScancipherServer::new(policy);
        let transport = rmcp::transport::stdio();
        let running = server
            .serve(transport)
            .await
            .map_err(|error| IoError::other(error.to_string()))?;
        running
            .waiting()
            .await
            .map_err(|error| IoError::other(error.to_string()))?;
        Ok(())
    })
}
