//! Fuzz target: the regex rule set against arbitrary lines. The first
//! byte picks a language bucket, the rest is the line. The rules must
//! answer, never panic, whatever the line holds.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let languages = [
        "c", "csharp", "go", "java", "javascript", "kotlin", "php", "python", "ruby", "rust",
        "swift", "typescript",
    ];
    let language = languages[(data[0] as usize) % languages.len()];
    let line = &data[1..];
    if let Ok(text) = std::str::from_utf8(line) {
        if let Ok(set) = scancipher_core::rules::Engine::from_embedded() {
            let _ = set.scan_line(language, text);
        }
    }
});
