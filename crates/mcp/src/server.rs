//! The rmcp server: two tools over stdio (specification 9).
//!
//! The protocol itself - version negotiation, capabilities,
//! `tools/list` pagination, cancellation, structured content - is
//! the `rmcp` crate's, the official Rust SDK: strict clients reject
//! an approximate server, and none of it is reimplemented here.
//! What lives here is the two tools, the path policy and the
//! redaction of every response.
//!
//! Tool handlers run the engine through `spawn_blocking`: a scan of
//! a large directory takes seconds, and the async executor must not
//! stall behind it.

use std::path::Path;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, ErrorData as McpError, Implementation, ServerCapabilities,
    ServerConfig,
};
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use scancipher_core::models::ScanReport;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::policy::{PathPolicy, ScanTarget};
use crate::response::{McpCbomExport, McpScanReport, ScanFormat};

/// Name the CBOM export writes under the scanned root.
const CBOM_FILE_NAME: &str = "scancipher-cbom.json";

/// Input of `crypto_scan`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CryptoScanParams {
    /// Target to scan: a file path, a directory path, or a host name
    /// with an optional `:port` for the TLS audit. Absolute paths
    /// are recommended; anything outside the project the server
    /// started in is refused unless its root is listed in the
    /// SCANCIPHER_MCP_ALLOW environment variable.
    pub target: String,
    /// `summary` (default): counters, quantum block and the first
    /// 20 findings. `full`: up to 100 findings with a truncated
    /// flag. Evidence is redacted in both.
    #[serde(default)]
    pub format: ScanFormat,
}

/// Input of `crypto_export_cbom`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CryptoExportCbomParams {
    /// Directory (or single file) whose cryptographic bill of
    /// materials to export. The CBOM is written to
    /// `scancipher-cbom.json` under the scanned root; the file path
    /// is returned, never the CBOM inline.
    pub target: String,
}

/// The scancipher-rs MCP server.
#[derive(Debug, Clone)]
pub struct ScancipherServer {
    policy: PathPolicy,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl ScancipherServer {
    pub fn new(policy: PathPolicy) -> Self {
        Self {
            policy,
            tool_router: Self::tool_router(),
        }
    }

    /// Scan a target and return the capped, redacted report. The
    /// code scan is local and network-free; a host target runs the
    /// TLS audit, which is the tool's only network egress.
    #[tool(
        name = "crypto_scan",
        description = "Scan a file, a directory or a TLS host for weak, deprecated or hardcoded cryptography and for post-quantum exposure. The scan of code is entirely local and network-free: nothing is uploaded, no telemetry. Returns per-severity counters, a quantum exposure block with migration priorities, and findings capped at 20 (format \"summary\", default) or 100 (format \"full\") with an explicit truncated flag. Every classical asymmetric finding carries its NIST replacement target. Evidence is redacted: no code excerpt is returned, and a secret finding carries only its type and length, never its value. Paths outside the project this server started in are refused."
    )]
    pub async fn crypto_scan(
        &self,
        params: Parameters<CryptoScanParams>,
    ) -> Result<CallToolResult, McpError> {
        let params = params.0;
        let target = match self.policy.resolve(&params.target) {
            Ok(target) => target,
            Err(error) => return Ok(tool_error(error.to_string())),
        };
        let report = match run_scan(target).await {
            Ok(report) => report,
            Err(failure) => return Ok(tool_error(failure)),
        };
        let response = McpScanReport::from_report(&report, params.format);
        to_tool_result(&response)
    }

    /// Export the CycloneDX 1.6 CBOM of a target to a file and
    /// return the path with a summary. The CBOM itself never comes
    /// back inline: it saturates the assistant's context.
    #[tool(
        name = "crypto_export_cbom",
        description = "Export the CycloneDX 1.6 cryptographic bill of materials (CBOM) of a directory or a single file, written to scancipher-cbom.json under the scanned root, and return the absolute file path with a summary of its cryptographic assets and findings. The CBOM document itself is never returned inline: it saturates the context, open the returned path instead. The scan is entirely local and network-free. Paths outside the project this server started in are refused."
    )]
    pub async fn crypto_export_cbom(
        &self,
        params: Parameters<CryptoExportCbomParams>,
    ) -> Result<CallToolResult, McpError> {
        let target = match self.policy.resolve(&params.0.target) {
            Ok(target) => target,
            Err(error) => return Ok(tool_error(error.to_string())),
        };
        let (report, cbom_path, cbom) = match run_export(target).await {
            Ok(export) => export,
            Err(failure) => return Ok(tool_error(failure)),
        };
        let response = McpCbomExport::from_report(&report, &cbom_path, &cbom);
        to_tool_result(&response)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ScancipherServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "scancipher-rs",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Cryptographic inventory and post-quantum compliance scanner. \
                 crypto_scan audits code (locally, no network) or a TLS host; \
                 crypto_export_cbom writes a CycloneDX 1.6 CBOM under the \
                 scanned root. Secret values never leave the machine, and \
                 code excerpts are not returned: open the file at the \
                 finding location for context.",
            )
    }
}

/// Run the scan for a resolved target, off the executor thread.
/// The error is the message shown to the assistant: every failure
/// of this server surfaces as an `isError` tool result, the
/// channel assistants display inline.
async fn run_scan(target: ScanTarget) -> Result<ScanReport, String> {
    match target {
        // The matched root governs the file scan: the project's
        // `.scancipher.toml` applies exactly as the CLI's would
        // (review I1).
        ScanTarget::Path {
            canonical,
            is_file,
            root,
        } => tokio::task::spawn_blocking(move || {
            if is_file {
                scancipher_core::scan::scan_single_file_at(&canonical, &root)
            } else {
                scancipher_core::scan::scan_repo(&canonical, &Default::default())
            }
        })
        .await
        .map_err(|error| format!("the scan task failed: {error}"))?
        .map_err(|error| error.to_string()),
        ScanTarget::Host { host, port } => {
            #[cfg(feature = "network")]
            {
                tokio::task::spawn_blocking(move || {
                    scancipher_core::tls::audit::scan_endpoint(&host, port)
                })
                .await
                .map_err(|error| format!("the TLS audit task failed: {error}"))?
                .map_err(|error| error.to_string())
            }
            // Without the network feature there is no TLS audit: a
            // host target is refused with an explicit message, not a
            // silent failure.
            #[cfg(not(feature = "network"))]
            {
                let _ = (host, port);
                Err("host targets require the TLS audit, which this build does not include (built without the network feature)".to_string())
            }
        }
    }
}

/// Scan, export to CBOM, write the file under the scanned root.
/// The CBOM is written under the root of the scan target: a
/// directory gets `<dir>/scancipher-cbom.json`, a single file gets
/// it next to itself. The destination directory passes the same
/// containment check as the target itself: allowing only a file
/// must not allow writing next to it.
async fn run_export(
    target: ScanTarget,
) -> Result<(ScanReport, std::path::PathBuf, serde_json::Value), String> {
    let ScanTarget::Path {
        canonical,
        is_file,
        root,
    } = target
    else {
        return Err("crypto_export_cbom takes a file or directory path, not a host".to_string());
    };
    let (report, cbom_path, cbom) = tokio::task::spawn_blocking(
        move || -> Result<(ScanReport, std::path::PathBuf, serde_json::Value), String> {
            let dir = if is_file {
                canonical
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| canonical.clone())
            } else {
                canonical.clone()
            };
            // The target's own check never covered the directory
            // the CBOM lands in: with SCANCIPHER_MCP_ALLOW naming
            // only `/p/weak.py`, the export of that file must not
            // write `/p/scancipher-cbom.json`.
            if !dir.starts_with(&root) {
                return Err(format!(
                    "the CBOM destination directory {} is outside the allowed roots and was \
                     refused: allowing only the file does not allow writing next to it (list its \
                     directory in SCANCIPHER_MCP_ALLOW)",
                    dir.display()
                ));
            }
            let report = if is_file {
                scancipher_core::scan::scan_single_file_at(&canonical, &root)
            } else {
                scancipher_core::scan::scan_repo(&canonical, &Default::default())
            }
            .map_err(|error| error.to_string())?;
            let cbom = scancipher_core::export::to_cbom(&report);
            let bytes = serde_json::to_vec_pretty(&cbom)
                .map_err(|error| format!("CBOM serialization failed: {error}"))?;
            let cbom_path = write_cbom(&dir, &root, &bytes)?;
            Ok((report, cbom_path, cbom))
        },
    )
    .await
    .map_err(|error| format!("the export task failed: {error}"))??;
    Ok((report, cbom_path, cbom))
}

/// Write the CBOM to `scancipher-cbom.json` under `dir` without
/// following symlinks. `std::fs::write` follows one, and a
/// repository holding `scancipher-cbom.json -> ~/.bashrc` would
/// get the victim overwritten by one tool call, so the
/// destination directory is re-canonicalized right before the
/// write and checked against the matched root (an ancestor
/// swapped for a symlink since the scan started is the same
/// attack one level up), an existing symlink at the destination
/// is refused, and the bytes land through a fresh temporary file
/// renamed over the destination: rename replaces a symlink entry
/// rather than following it.
fn write_cbom(dir: &Path, root: &Path, bytes: &[u8]) -> Result<std::path::PathBuf, String> {
    let dir = std::fs::canonicalize(dir).map_err(|error| {
        format!(
            "the CBOM destination directory {} could not be re-canonicalized: {error}",
            dir.display()
        )
    })?;
    if !dir.starts_with(root) {
        return Err(format!(
            "the CBOM destination directory {} resolved outside the allowed roots and was refused",
            dir.display()
        ));
    }
    let cbom_path = dir.join(CBOM_FILE_NAME);
    if let Ok(meta) = std::fs::symlink_metadata(&cbom_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write {}: the destination is a symlink, and following it could overwrite another file",
            cbom_path.display()
        ));
    }
    // A fresh temporary file in the destination directory: its
    // name is not attacker-controlled, and create_new refuses to
    // clobber anything already sitting at the candidate name.
    let mut temp = None;
    for attempt in 0..8u32 {
        let candidate = dir.join(format!(
            ".{CBOM_FILE_NAME}.{}.{}.tmp",
            std::process::id(),
            attempt
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temp = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "failed to create a temporary CBOM file in {}: {error}",
                    dir.display()
                ));
            }
        }
    }
    let Some((temp_path, mut file)) = temp else {
        return Err(format!(
            "failed to create a temporary CBOM file in {}: every temporary name is taken",
            dir.display()
        ));
    };
    if let Err(error) = std::io::Write::write_all(&mut file, bytes) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!(
            "failed to write the temporary CBOM file {}: {error}",
            temp_path.display()
        ));
    }
    drop(file);
    // Rename replaces the destination entry itself: a regular
    // existing CBOM file is overwritten, and a symlink entry
    // should one appear in the race window - is replaced, never
    // followed.
    if let Err(error) = std::fs::rename(&temp_path, &cbom_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("failed to write {}: {error}", cbom_path.display()));
    }
    Ok(cbom_path)
}

/// Serialize a response as structured content, with the same JSON
/// as text for simple clients.
fn to_tool_result<T: Serialize>(response: &T) -> Result<CallToolResult, McpError> {
    let value = serde_json::to_value(response).map_err(|error| {
        McpError::internal_error(format!("response serialization failed: {error}"), None)
    })?;
    Ok(CallToolResult::structured(value))
}

/// A tool failure as an `isError` result: the channel assistants
/// display inline instead of dropping the turn. Every failure of
/// a named tool uses it - policy refusal, unreachable host, scan
/// error, malformed parameters included (review M1). Only unknown
/// tools stay JSON-RPC errors: that one is protocol-level, and it
/// is rmcp's.
fn tool_error(message: String) -> CallToolResult {
    // CallToolResult is non-exhaustive: built from its default, the
    // fields set by name. Plain text content, not a JSON wrapper, so
    // an assistant shows the message as written.
    let mut result = CallToolResult::default();
    result.content = vec![ContentBlock::text(message)];
    result.is_error = Some(true);
    result
}

#[cfg(all(test, not(feature = "network")))]
mod tests {
    /// Without the network feature there is no TLS audit: a host
    /// target fails with the explicit message. Compiled and run
    /// only in the network-off build, which the CI exercises on
    /// every push (`cargo test -p scancipher-mcp
    /// --no-default-features`, review I2).
    #[test]
    fn host_targets_are_refused_without_the_network_feature() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime builds");
        let failure = runtime
            .block_on(super::run_scan(super::ScanTarget::Host {
                host: "example.com".to_string(),
                port: 443,
            }))
            .expect_err("the host target is refused");
        assert!(
            failure.contains("network feature"),
            "the refusal names the missing feature: {failure}"
        );
    }
}
