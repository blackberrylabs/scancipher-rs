//! Tauri commands of the graphical application. No scan logic
//! lives here, and none in the frontend either: the commands call
//! `core` and serialize its `ScanReport`, through the exact same
//! serialization path as the CLI (`serde_json::to_string_pretty`
//! over the report, `core::export::to_cbom`, `core::export::to_sarif`),
//! so an export produced from the interface is identical to the
//! CLI's on the same target (specification section 10).
//!
//! The last report is kept in the application state: an export
//! always serializes the report the engine produced, never a
//! payload the webview hands back (a compliance artifact's
//! integrity must not rest on the frontend).
//!
//! The `gui` crate never touches rule data: no `core::rules`, no
//! engine types. The architecture test in `tests/architecture.rs`
//! freezes that boundary.

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use scancipher_core::models::ScanReport;
use scancipher_core::tls::audit::scan_endpoint as audit_endpoint;
use serde::{Deserialize, Serialize};
use tauri::{Emitter, State};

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

/// Application state: the report of the last scan, kept server side.
/// The export commands serialize it; the webview never supplies it.
#[derive(Default)]
pub struct AppState {
    last_report: Mutex<Option<ScanReport>>,
}

impl AppState {
    fn store(&self, report: &ScanReport) {
        *self.last_report.lock().unwrap() = Some(report.clone());
    }

    fn report(&self) -> Result<ScanReport, String> {
        self.last_report
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "no report yet: run a scan first".to_string())
    }
}

/// Scan a directory and produce the report, emitting `scan-progress`
/// events as the walk proceeds. The engine reports every file; the
/// event cadence is a presentation concern, coalesced here so a
/// 100,000-file scan does not flood the webview. The walked total
/// comes from the engine callback, not from the report counters:
/// `files_skipped` also counts dependency files the walk never saw.
#[tauri::command]
pub async fn scan_repo(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    root: String,
) -> Result<ScanReport, String> {
    let progress_app = app.clone();
    let last_emitted = Arc::new(AtomicU32::new(0));
    let walked = Arc::new(AtomicU32::new(0));
    let progress_emitted = Arc::clone(&last_emitted);
    let progress_walked = Arc::clone(&walked);
    let options = scancipher_core::scan::ScanOptions {
        jobs: 0,
        progress: Some(Arc::new(move |done: u32| {
            progress_walked.store(done, Ordering::Relaxed);
            // Coalesce: at most one event per 32 files. The exact
            // total is emitted after the scan returns.
            let previous = progress_emitted.load(Ordering::Relaxed);
            if done.saturating_sub(previous) >= 32 {
                progress_emitted.store(done, Ordering::Relaxed);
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
    // The last event carries the exact walked total, whatever the
    // throttle saw: read from the callback counter, not the report.
    let _ = app.emit(
        "scan-progress",
        ProgressEvent {
            files_done: walked.load(Ordering::Relaxed),
        },
    );
    state.store(&report);
    Ok(report)
}

/// Audit a TLS endpoint and produce the report. The endpoint audit
/// is bounded by the engine's 20-second budget; no per-file
/// progress exists for it, so the interface shows an indeterminate
/// state between the command call and its return.
#[tauri::command]
pub async fn scan_endpoint(
    state: State<'_, AppState>,
    host: String,
    port: u16,
) -> Result<ScanReport, String> {
    let report = tauri::async_runtime::spawn_blocking(move || audit_endpoint(&host, port))
        .await
        .map_err(|e| format!("the audit task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    state.store(&report);
    Ok(report)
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

/// Write a report to `path` in the requested format. Pure core of
/// the `export_report` command, exercised directly by the tests;
/// the command supplies the report from the application state,
/// never from the webview.
pub fn write_export(
    report: &ScanReport,
    format: ExportFormat,
    path: &str,
) -> Result<String, String> {
    let text = render_export(report, format)?;
    std::fs::write(path, text).map_err(|e| format!("failed to write {path}: {e}"))?;
    Ok(path.to_string())
}

/// Write the last scan's report to `path` in the requested format.
/// The report comes from the application state (what the engine
/// produced), never from the webview; the path comes from the
/// frontend's save dialog. The command serializes a `ScanReport`
/// and writes the bytes, nothing else.
#[tauri::command]
pub fn export_report(
    state: State<'_, AppState>,
    format: ExportFormat,
    path: String,
) -> Result<String, String> {
    let report = state.report()?;
    write_export(&report, format, &path)
}
