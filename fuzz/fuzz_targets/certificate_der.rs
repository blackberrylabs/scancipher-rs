//! Fuzz target: the certificate analysis. A garbage DER blob must
//! produce an error, never a panic.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let now = time::OffsetDateTime::now_utc();
    let _ = scancipher_core::tls::cert::analyze_one(data, now);
});
