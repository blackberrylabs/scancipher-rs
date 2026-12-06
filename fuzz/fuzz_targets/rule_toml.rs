//! Fuzz target: the rule deserializer. A malformed rule file must
//! produce an error, never a panic and never a half-built rule.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _: Result<scancipher_core::rules::Rule, _> = toml::from_str(text);
    }
});
