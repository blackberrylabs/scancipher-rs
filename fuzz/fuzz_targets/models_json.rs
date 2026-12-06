#![no_main]

//! Cible de fuzzing : la désérialisation d'un rapport ne panique jamais,
//! quelle que soit l'entrée. Le parseur réel (règles TOML, PEM, DER,
//! poignées de main TLS) prendra le relais aux phases 3 et 4.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|donnees: &[u8]| {
    let _ = serde_json::from_slice::<scan_crypto_core::models::ScanReport>(donnees);
});
