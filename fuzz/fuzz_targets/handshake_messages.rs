//! Fuzz target: the handshake message splitter of the record layer.
//! Truncated and oversized length fields must split to fewer
//! messages, never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scancipher_core::tls::record::handshake_messages(data);
});
