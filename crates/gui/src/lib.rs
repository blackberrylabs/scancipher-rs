//! scancipher-rs graphical interface (Tauri v2, phase 6).
//!
//! A single window, four views (target, report, actions, export).
//! No scan logic lives in the frontend or in this crate: the
//! commands call `core` and serialize its `ScanReport` (see
//! `commands` and the architecture test).

pub mod commands;

/// Build the application and run the event loop. The frontend is
/// the committed `ui/dist` bundle; the only plugin is the save
/// dialog the export view uses. The application state keeps the
/// last report server side.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(commands::AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::scan_repo,
            commands::scan_endpoint,
            commands::export_report
        ])
        .run(tauri::generate_context!())
        .expect("error while running the scancipher-rs application");
}
