//! Fuzz target: the ClientHello parser, used by the test responder
//! and by the fuzz-driven mock servers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scancipher_core::tls::parse::parse_client_hello(data);
});
