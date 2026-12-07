//! Fuzz target: the whole per-file pipeline - the engine, the token
//! layer and the sink-provenance layer (the `sink` feature) -
//! against arbitrary input. The first byte picks a file extension,
//! the rest is the file; the scan writes the bytes to a temporary
//! file and scans it through the public single-file API. The layers
//! must answer, never panic, whatever the file holds.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let extensions = [
        "py", "js", "ts", "java", "kt", "go", "rs", "cs", "c", "cpp", "php", "rb",
    ];
    let extension = extensions[(data[0] as usize) % extensions.len()];
    let path = std::env::temp_dir().join(format!("scancipher-fuzz-sink.{extension}"));
    if std::fs::write(&path, &data[1..]).is_ok() {
        let _ = scancipher_core::scan::scan_single_file(&path);
        let _ = std::fs::remove_file(&path);
    }
});
