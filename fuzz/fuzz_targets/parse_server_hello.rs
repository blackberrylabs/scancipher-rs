//! Fuzz target: the ServerHello parser, the main read surface of the
//! TLS enumeration client. It must answer, not panic, whatever a
//! server sends.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scancipher_core::tls::parse::parse_server_hello(data);
});
