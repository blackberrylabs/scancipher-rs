//! Corpus replay (phase 4 criterion): the libFuzzer harnesses in
//! `fuzz/` exercise the parsers under continuous fuzzing on nightly;
//! this test replays the committed seed corpus plus deterministic
//! mutations through the same surfaces on the stable toolchain, so
//! CI proves the no-panic property without nightly. No network, no
//! randomness: the mutations come from a fixed xorshift sequence.

#![cfg(feature = "network")]
//! The TLS audit and its parsers live behind the network
//! feature: this suite is compiled and run only when it is
//! on, so the network-off build of the crate stays testable.

use std::path::Path;

use scancipher_core::models::ScanReport;
use scancipher_core::rules::Rule;
use scancipher_core::tls::parse::{parse_alert, parse_client_hello, parse_server_hello};
use scancipher_core::tls::record::handshake_messages;

/// The fuzz seed corpus, committed with the harnesses.
fn corpus_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus")
}

/// Deterministic xorshift64*: fixed seed, reproducible mutations.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// The corpus files of one seed directory.
fn seeds(name: &str) -> Vec<Vec<u8>> {
    let dir = corpus_dir().join(name);
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("seed directory {} must be committed: {e}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    assert!(
        !files.is_empty(),
        "the {name} seed directory must not be empty"
    );
    files
        .iter()
        .map(|path| std::fs::read(path).expect("seed is readable"))
        .collect()
}

/// Run one closure over every seed and three deterministic
/// mutations of it.
fn replay<F: Fn(&[u8])>(name: &str, f: F) {
    let mut rng = Xorshift(0x5C4E_7A11 ^ name.len() as u64 ^ 0x9E37_79B9_7F4A_7C15);
    for seed in seeds(name) {
        f(&seed);
        for _ in 0..3 {
            let mut mutated = seed.clone();
            if !mutated.is_empty() {
                let position = rng.below(mutated.len());
                mutated[position] ^= (rng.next() & 0xFF) as u8;
                if mutated.len() > 1 {
                    let cut = rng.below(mutated.len());
                    mutated.truncate(mutated.len() - cut / 8);
                }
            }
            f(&mutated);
        }
    }
}

#[test]
fn server_hello_corpus_replays_without_panicking() {
    replay("server_hello", |data| {
        let _ = parse_server_hello(data);
    });
}

#[test]
fn alert_corpus_replays_without_panicking() {
    replay("alert", |data| {
        let _ = parse_alert(data);
    });
}

#[test]
fn client_hello_corpus_replays_without_panicking() {
    replay("client_hello", |data| {
        let _ = parse_client_hello(data);
    });
}

#[test]
fn handshake_corpus_replays_without_panicking() {
    replay("handshake", |data| {
        let _ = handshake_messages(data);
    });
}

#[test]
fn certificate_der_corpus_replays_without_panicking() {
    let now = time::OffsetDateTime::now_utc();
    replay("certificate_der", |data| {
        let _ = scancipher_core::tls::cert::analyze_one(data, now);
    });
}

#[test]
fn rule_toml_corpus_replays_without_panicking() {
    replay("rule_toml", |data| {
        if let Ok(text) = std::str::from_utf8(data) {
            let _: Result<Rule, _> = toml::from_str(text);
        }
    });
}

#[test]
fn scan_line_corpus_replays_without_panicking() {
    let set = scancipher_core::rules::Engine::from_embedded().expect("embedded rules parse");
    let languages = [
        "c",
        "csharp",
        "go",
        "java",
        "javascript",
        "kotlin",
        "php",
        "python",
        "ruby",
        "rust",
        "swift",
        "typescript",
    ];
    replay("scan_line", |data| {
        if data.is_empty() {
            return;
        }
        let language = languages[(data[0] as usize) % languages.len()];
        if let Ok(text) = std::str::from_utf8(&data[1..]) {
            let _ = set.scan_line(language, text);
        }
    });
}

#[test]
fn models_json_corpus_replays_without_panicking() {
    replay("models_json", |data| {
        let _: Result<ScanReport, _> = serde_json::from_slice(data);
    });
}
