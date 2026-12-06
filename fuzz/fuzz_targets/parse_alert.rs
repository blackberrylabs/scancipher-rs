//! Fuzz target: the alert parser. A malformed alert must parse to
//! None, never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scancipher_core::tls::parse::parse_alert(data);
});
