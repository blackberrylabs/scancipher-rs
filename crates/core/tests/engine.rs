//! Rule table tests: the embedded rule set loads, is unique, compiles,
//! and each sampled rule matches its positive sample and rejects its
//! counter-example. The labeled corpus freezes the end-to-end behavior
//! (file, rule, line), and the scan is deterministic up to timestamps.

use std::collections::HashSet;

use scancipher_core::models::{Location, ScanReport, Severity};
use scancipher_core::rules::{Engine, Profile, load_rules};
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

fn corpus_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

#[derive(Deserialize)]
struct Labels {
    expect: Vec<Expect>,
    #[serde(default)]
    none: Vec<ExpectNone>,
}

#[derive(Deserialize)]
struct Expect {
    file: String,
    rule: String,
    line: u32,
}

#[derive(Deserialize)]
struct ExpectNone {
    file: String,
}

#[test]
fn rule_set_loads_unique_and_compiles() {
    let rules = load_rules().expect("embedded rules load");
    assert!(
        rules.len() >= 40,
        "v1 targets at least 40 active rules, got {}",
        rules.len()
    );
    let ids: HashSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), rules.len(), "rule ids must be unique");
    let engine = Engine::new(rules, Profile::Default).expect("rules compile");
    assert!(engine.rule_count() >= 40);
}

/// One positive sample per family: the rule must fire on it.
#[test]
fn rules_match_their_samples() {
    let engine = Engine::from_embedded().expect("rules compile");
    let cases: &[(&str, &str, &str)] = &[
        ("MD5-CALL", "py", "return hashlib.md5(data).hexdigest()"),
        ("SHA1-CALL", "go", "sum := sha1.New()"),
        ("RC4-CALL", "py", "cipher = ARC4.new(key)"),
        (
            "3DES-GENERIC",
            "js",
            "createCipheriv('des-ede3-cbc', key, iv)",
        ),
        ("SHORTKEY-ASYM", "py", "key = RSA.generate(1024)"),
        ("ECB-MODE", "js", "createCipheriv('aes-128-ecb', key, iv)"),
        ("RND-PY", "py", "return random.choice(items)"),
        ("RND-JS", "js", "const r = Math.random();"),
        ("RND-JAVA", "java", "int t = new Random().nextInt();"),
        ("RND-GO", "go", "return rand.Intn(1000)"),
        ("RSA-JWT", "py", "algorithm = 'RS256'"),
        ("ECC-GENERIC", "py", "curve = 'prime256v1'"),
        ("PQC-KEM", "py", "from ml_kem import ML_KEM_768"),
        ("PQC-SLH", "py", "alg = 'SLH-DSA'"),
        // API variants flagged by the phase 2 review: the underscore
        // boundary covers OpenSSL, Spring's hex helper, the dash
        // spelling in Node, and hashlib.new.
        ("MD5-CALL", "c", "return EVP_md5();"),
        ("MD5-CALL", "java", "byte[] d = DigestUtils.md5Hex(data);"),
        ("MD5-NEW", "py", "h = hashlib.new(\"md5\", data)"),
        ("SHA1-NEW", "py", "h = hashlib.new(\"sha1\", data)"),
        ("SHA1-NODE", "js", "const h = crypto.createHash(\"sha-1\");"),
        (
            "WEAK-CURVE",
            "py",
            "key = ec.generate_private_key(ec.SECP112R1)",
        ),
        (
            "WEAK-IV-LITERAL",
            "py",
            "nonce = \"00112233445566778899aabbccddeeff\"",
        ),
    ];
    for (rule_id, language, line) in cases {
        let matched = engine
            .scan_line(language, line)
            .iter()
            .any(|m| m.rule.rule.id == *rule_id);
        assert!(matched, "rule {rule_id} must match its sample: {line}");
    }
}

/// Counter-examples: prose and documentation must not fire.
#[test]
fn counter_examples_do_not_fire() {
    let engine = Engine::from_embedded().expect("rules compile");
    let lines = [
        ("py", "def read_md5_checksum_format_documentation():"),
        ("js", "// see https://example.com/sha1 for the spec"),
        ("py", "value = md5_style_prefix"),
    ];
    for (language, line) in lines {
        let matched = engine.scan_line(language, line);
        assert!(matched.is_empty(), "line must not fire any rule: {line}");
    }
}

/// The labeled corpus: every expected (file, rule, line) is found,
/// and files marked [[expect.none]] produce nothing.
#[test]
fn labeled_corpus_expectations_hold() {
    let report = scan_corpus();
    let labels: Labels =
        toml::from_str(&std::fs::read_to_string(corpus_path().join("labels.toml")).unwrap())
            .unwrap();
    let mut missing = Vec::new();
    for expected in &labels.expect {
        let found = report.items.iter().any(|item| {
            matches!(&item.location, Location::Code { file, line, .. } if
                *file == expected.file && item.rule_id == expected.rule && *line == expected.line)
        });
        if !found {
            missing.push(format!(
                "{}/{}:{} rule {}",
                expected.file, expected.line, "", expected.rule
            ));
        }
    }
    assert!(missing.is_empty(), "missing expected findings: {missing:?}");

    for expected in &labels.none {
        let count = report
            .items
            .iter()
            .filter(|item| {
                matches!(&item.location, Location::Code { file, .. } if *file == expected.file)
            })
            .count();
        assert_eq!(count, 0, "file {} must produce no finding", expected.file);
    }
}

/// The quantum block follows the rules of the specification: the small
/// RSA key sets at-risk, classical usages are counted, PQC too.
#[test]
fn corpus_quantum_block_is_derived_correctly() {
    let report = scan_corpus();
    assert!(report.quantum.at_risk, "the 1024-bit RSA key sets at-risk");
    assert_eq!(
        report.quantum.exposure,
        scancipher_core::models::QuantumExposure::AtRisk
    );
    assert!(report.quantum.classical_usages >= 3);
    assert!(report.quantum.pqc_ready_usages >= 1);
    assert!(report.quantum.migration_priorities.medium >= 3);
}

/// Determinism: two scans differ only by the timestamp.
#[test]
fn two_scans_differ_only_by_timestamp() {
    let mut a = scan_corpus();
    let mut b = scan_corpus();
    a.timestamp.clear();
    b.timestamp.clear();
    assert_eq!(a, b);
}

/// The items are sorted in a stable order and ids are stable.
#[test]
fn items_are_sorted_and_have_stable_ids() {
    let report = scan_corpus();
    let keys: Vec<(String, u32, String)> = report
        .items
        .iter()
        .map(|i| match &i.location {
            Location::Code { file, line, .. } => (file.clone(), *line, i.rule_id.clone()),
            Location::Network { host, port } => (host.clone(), *port as u32, i.rule_id.clone()),
        })
        .collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort();
    assert_eq!(
        keys, sorted_keys,
        "items must be sorted by (file, line, rule)"
    );
    for item in &report.items {
        assert!(
            item.id.starts_with(&format!("{}:", item.rule_id)),
            "stable id must start with the rule id: {}",
            item.id
        );
    }
}

/// Severity threshold semantics on the corpus items.
#[test]
fn severity_ordering_matches_the_specification() {
    // Ordering matters for --fail-severity; it must be strict.
    assert!(Severity::Critical > Severity::High);
    assert!(Severity::High > Severity::Medium);
    assert!(Severity::Medium > Severity::Low);
    assert!(Severity::Low > Severity::Info);
}

fn scan_corpus() -> ScanReport {
    scan_repo(&corpus_path(), &ScanOptions::default()).expect("corpus scans")
}
