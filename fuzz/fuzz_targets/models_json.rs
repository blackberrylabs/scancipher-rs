#![no_main]

//! Fuzzing target: report deserialization must never panic, whatever
//! the input. The real parsers (TOML rules, PEM, DER, TLS handshakes)
//! take over in phases 3 and 4.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<scancipher_core::models::ScanReport>(data);
});
