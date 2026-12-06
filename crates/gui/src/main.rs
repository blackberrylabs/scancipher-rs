// scancipher-rs graphical application (Tauri v2, phase 6).
// Thin binary: the commands and the builder live in the lib, which
// the tests exercise without a webview.

// The conventional Tauri attribute: no console window on Windows
// release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    scancipher_gui_lib::run()
}
