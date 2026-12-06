//! Tauri commands of the graphical application. No scan logic
//! lives here, and none in the frontend either: the commands call
//! `core` and serialize its `ScanReport`, through the exact same
//! serialization path as the CLI (`serde_json::to_string_pretty`
//! over the report, `core::export::to_cbom`, `core::export::to_sarif`),
//! so an export produced from the interface is identical to the
//! CLI's on the same target (specification section 10).
//!
//! The `gui` crate never touches rule data: no `core::rules`, no
//! `Engine`. The architecture test in `tests/architecture.rs`
//! freezes that boundary.

use std::path::Path;
use std::sync::Arc;

use scancipher_core::models::ScanReport;
use scancipher_core::tls::audit::scan_endpoint as audit_endpoint;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

/// Export formats offered by the interface, matching the CLI's
/// `--format` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Json,
    Cbom,
    Sarif,
}

/// Progress payload of the `scan-progress` event: the number of
/// files the walk has processed so far.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProgressEvent {
    pub files_done: u32,
}

/// Scan a directory and produce the report, emitting `scan-progress`
/// events as the walk proceeds. The engine reports every file; the
/// event cadence is a presentation concern, coalesced here so a
/// 100,000-file scan does not flood the webview.
#[tauri::command]
pub async fn scan_repo(app: tauri::AppHandle, root: String) -> Result<ScanReport, String> {
    let progress_app = app.clone();
    let last = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let progress_last = Arc::clone(&last);
    let options = scancipher_core::scan::ScanOptions {
        jobs: 0,
        progress: Some(Arc::new(move |done: u32| {
            // Coalesce: at most one event per 32 files. The true
            // total is emitted after the scan returns.
            let previous = progress_last.load(std::sync::atomic::Ordering::Relaxed);
            if done.saturating_sub(previous) >= 32 {
                progress_last.store(done, std::sync::atomic::Ordering::Relaxed);
                let _ = progress_app.emit("scan-progress", ProgressEvent { files_done: done });
            }
        })),
    };
    let root_path = root;
    let report = tauri::async_runtime::spawn_blocking(move || {
        scancipher_core::scan::scan_repo(Path::new(&root_path), &options)
    })
    .await
    .map_err(|e| format!("the scan task failed: {e}"))?
    .map_err(|e| e.to_string())?;
    // The last event carries the exact total, whatever the throttle.
    let _ = app.emit(
        "scan-progress",
        ProgressEvent {
            files_done: report.files_scanned + report.files_skipped,
        },
    );
    Ok(report)
}

/// Audit a TLS endpoint and produce the report. The endpoint audit
/// is bounded by the engine's 20-second budget; no per-file
/// progress exists for it, so the interface shows an indeterminate
/// state between the command call and its return.
#[tauri::command]
pub async fn scan_endpoint(host: String, port: u16) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || audit_endpoint(&host, port))
        .await
        .map_err(|e| format!("the audit task failed: {e}"))?
        .map_err(|e| e.to_string())
}

/// Serialize a report in the requested format, exactly as the CLI
/// renders it. Shared with `export_report` and exercised directly
/// by the tests: the byte-identity criterion hangs on this function
/// using the same path as the CLI's `render`.
pub fn render_export(report: &ScanReport, format: ExportFormat) -> Result<String, String> {
    match format {
        ExportFormat::Json => serde_json::to_string_pretty(report),
        ExportFormat::Cbom => {
            serde_json::to_string_pretty(&scancipher_core::export::to_cbom(report))
        }
        ExportFormat::Sarif => {
            serde_json::to_string_pretty(&scancipher_core::export::to_sarif(report))
        }
    }
    .map_err(|e| format!("the report does not serialize: {e}"))
}

/// Write a report to `path` in the requested format. The path comes
/// from the frontend's save dialog; the report comes from a scan
/// the interface performed. The command serializes a `ScanReport`
/// and writes the bytes, nothing else.
#[tauri::command]
pub fn export_report(
    report: ScanReport,
    format: ExportFormat,
    path: String,
) -> Result<String, String> {
    let text = render_export(&report, format)?;
    std::fs::write(&path, text).map_err(|e| format!("failed to write {}: {e}", path))?;
    Ok(path)
}
