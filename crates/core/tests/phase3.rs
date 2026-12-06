//! Phase 3 exit criteria: a throwaway private key generated at test
//! time is detected and its bytes never reach any surface; the item
//! id hash excludes the secret; annotated `long` paths yield high
//! priority and long-lived exposure; known dependencies are
//! inventoried with the `dependency` marking; profiles and dated
//! suppressions behave as specified; the golden reports of the
//! labeled corpus validate against the pinned schemas.

use std::path::{Path, PathBuf};
use std::process::Command;

use scancipher_core::export::{to_cbom, to_sarif};
use scancipher_core::models::{
    CryptoItem, DataLifetime, Evidence, Location, MigrationPriority, Origin, PqcState,
    QuantumExposure, ScanReport, Severity,
};
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde_json::Value;

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-p3-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan(dir: &Path) -> ScanReport {
    scan_repo(dir, &ScanOptions::default()).expect("the fixture scans")
}

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

// --- exit criterion: throwaway private key ---

/// Generate a throwaway RSA key with openssl, at test time: never
/// committed, never reused.
fn throwaway_key() -> String {
    let output = Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .expect("openssl is available on the test machine");
    assert!(output.status.success(), "openssl genrsa succeeds");
    String::from_utf8(output.stdout).expect("openssl output is UTF-8")
}

/// The base64 body of a PEM key, without header, footer and newlines.
fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
}

#[test]
fn throwaway_private_key_is_detected_and_never_surfaces() {
    let dir = scratch_dir("secret");
    let key = throwaway_key();
    std::fs::write(dir.join("server.pem"), &key).unwrap();
    let report = scan(&dir);

    let item = report
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("the private key is detected");
    assert_eq!(item.severity, Severity::Critical);
    assert_eq!(item.category, "hardcoded-secret");
    match &item.evidence {
        Some(Evidence::Secret { kind, .. }) => assert_eq!(kind, "pem-private-key"),
        other => panic!("evidence must be redacted, got {other:?}"),
    }

    // Every produced surface: the report, its CBOM, its SARIF, the
    // item ids and the debug dump. No window of 6 characters of the
    // key body may appear in any of them.
    let surfaces = [
        serde_json::to_string(&report).unwrap(),
        serde_json::to_string(&to_cbom(&report)).unwrap(),
        serde_json::to_string(&to_sarif(&report)).unwrap(),
        report.items.iter().map(|i| i.id.clone()).collect(),
        format!("{:?}", report.items),
    ];
    let body = pem_body(&key);
    assert!(body.len() > 100, "the generated key has a real body");
    for window in body.as_bytes().windows(6) {
        let window = String::from_utf8_lossy(window);
        for surface in &surfaces {
            assert!(
                !surface.contains(window.as_ref()),
                "secret bytes surfaced: {window}"
            );
        }
    }
}

#[test]
fn secret_item_ids_exclude_the_secret_bytes() {
    // Two different throwaway keys, same path, same length of body:
    // identical item ids. The hash never sees the bytes.
    let dir = scratch_dir("ids");
    std::fs::write(dir.join("server.pem"), throwaway_key()).unwrap();
    let first = scan(&dir)
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("detected")
        .id
        .clone();
    std::fs::write(dir.join("server.pem"), throwaway_key()).unwrap();
    let second = scan(&dir)
        .items
        .iter()
        .find(|i| i.rule_id == "SECRET-PEM-PRIVATE")
        .expect("detected")
        .id
        .clone();
    assert_eq!(first, second, "the id hash excludes the secret bytes");
}

// --- exit criterion: `long` annotation ---

#[test]
fn long_annotated_path_yields_high_priority_and_long_lived_exposure() {
    let dir = scratch_dir("lifetime");
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[lifetime]\n\"keys/\" = \"long\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::write(
        dir.join("keys/rsa_util.py"),
        "from Crypto.PublicKey import RSA\nkey = RSA.generate(3072)\n",
    )
    .unwrap();
    let report = scan(&dir);
    let item = report
        .items
        .iter()
        .find(|i| i.rule_id == "RSA-GEN")
        .expect("the RSA usage is detected");
    assert_eq!(item.data_lifetime, Some(DataLifetime::Long));
    assert_eq!(item.migration_priority, Some(MigrationPriority::High));
    assert_eq!(report.quantum.exposure, QuantumExposure::LongLived);
    // Both the import and the generation sit on the annotated path.
    assert_eq!(report.quantum.migration_priorities.high, 2);
}

// --- exit criterion: dependency inventory ---

#[test]
fn known_cryptographic_dependencies_are_inventoried() {
    let dir = scratch_dir("deps");
    std::fs::write(
        dir.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\nversion = 4\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.22\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("package-lock.json"),
        "{\n  \"packages\": {\n    \"node_modules/crypto-js\": {\"version\": \"4.2.0\"}\n  }\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("go.sum"),
        "golang.org/x/crypto v0.31.0 h1:uh8y5+hN4Nv0U\n",
    )
    .unwrap();
    std::fs::write(dir.join("requirements.txt"), "cryptography==42.0.8\n").unwrap();
    std::fs::write(
        dir.join("pom.xml"),
        "<project><dependencies><dependency>\n<groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78</version>\n</dependency></dependencies></project>\n",
    )
    .unwrap();

    let report = scan(&dir);
    let dependencies: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.origin == Origin::Dependency)
        .collect();
    assert_eq!(dependencies.len(), 5, "one known library per manager");
    let rustls = dependencies
        .iter()
        .find(|i| i.rule_id == "DEP-CARGO")
        .expect("the Cargo.lock dependency is inventoried");
    assert_eq!(rustls.algorithm, "rustls");
    assert!(matches!(rustls.evidence, Some(Evidence::Pattern { .. })));
    for item in &dependencies {
        assert_eq!(item.severity, Severity::Info);
        assert_eq!(item.category, "dependency");
    }
}

// --- profiles and dated suppressions ---

#[test]
fn quantum_profile_raises_classical_asymmetric_to_medium() {
    let dir = scratch_dir("profile");
    std::fs::create_dir_all(dir.join("sign")).unwrap();
    std::fs::write(dir.join("sign/ed25519.py"), "sig = ed25519.sign(message)\n").unwrap();
    let default = scan(&dir);
    let item = default
        .items
        .iter()
        .find(|i| i.rule_id == "EDDSA-GENERIC")
        .expect("detected under the default profile");
    assert_eq!(item.severity, Severity::Info);

    std::fs::write(dir.join(".scancipher.toml"), "profile = \"quantum\"\n").unwrap();
    let raised = scan(&dir);
    let item = raised
        .items
        .iter()
        .find(|i| i.rule_id == "EDDSA-GENERIC")
        .expect("detected under the quantum profile");
    assert_eq!(item.severity, Severity::Medium);
}

#[test]
fn rgs_profile_flags_2048_bit_keys() {
    let dir = scratch_dir("rgs");
    std::fs::write(dir.join("keys.py"), "key = RSA.generate(2048)\n").unwrap();
    let default = scan(&dir);
    assert!(
        default.items.iter().all(|i| i.rule_id != "SHORTKEY-RGS"),
        "the RGS rule is inactive under the default profile"
    );
    std::fs::write(dir.join(".scancipher.toml"), "profile = \"rgs\"\n").unwrap();
    let rgs = scan(&dir);
    let item = rgs
        .items
        .iter()
        .find(|i| i.rule_id == "SHORTKEY-RGS")
        .expect("the RGS rule fires under the rgs profile");
    assert_eq!(item.referential.as_deref(), Some("RGS"));
    assert!(!item.breakable_today, "2048-bit RSA is not breakable today");
}

#[test]
fn dated_suppressions_count_and_expire() {
    let dir = scratch_dir("suppress");
    std::fs::write(
        dir.join("legacy.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();

    // Active suppression: the finding disappears, counted without
    // detail.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2099-12-31\"\nreason = \"legacy checksum\"\n",
    )
    .unwrap();
    let suppressed = scan(&dir);
    assert!(
        !suppressed.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "the active suppression removes the finding"
    );
    assert_eq!(suppressed.summary.suppressed, 1);
    assert_eq!(
        suppressed.summary.high, 0,
        "the summary counts it nowhere else"
    );

    // Expired suppression: the finding reappears.
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2020-01-01\"\n",
    )
    .unwrap();
    let expired = scan(&dir);
    assert!(
        expired.items.iter().any(|i| i.rule_id == "MD5-CALL"),
        "the expired suppression lets the finding reappear"
    );
    assert_eq!(expired.summary.suppressed, 0);
}

#[test]
fn excluded_paths_are_not_walked() {
    let dir = scratch_dir("exclude");
    std::fs::create_dir_all(dir.join("vendor")).unwrap();
    std::fs::write(
        dir.join("vendor/weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(dir.join("main.py"), "print(\"clean\")\n").unwrap();
    let before = scan(&dir);
    assert_eq!(before.summary.high, 1);

    std::fs::write(
        dir.join(".scancipher.toml"),
        "[exclude]\npaths = [\"vendor/\"]\n",
    )
    .unwrap();
    let after = scan(&dir);
    assert_eq!(after.summary.high, 0, "the excluded path is not walked");
}

// --- exit criterion: golden reports validate against pinned schemas ---

/// Serves the pinned schemas for the schema's external references:
/// validation never touches the network (local-first principle).
struct PinnedRetriever;

impl jsonschema::Retrieve for PinnedRetriever {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let name = uri.path().as_str().rsplit('/').next().unwrap_or_default();
        match name {
            "spdx.schema.json" => Ok(serde_json::from_str(include_str!(
                "../data/cyclonedx/spdx.schema.json"
            ))?),
            "jsf-0.82.schema.json" => Ok(serde_json::from_str(include_str!(
                "../data/cyclonedx/jsf-0.82.schema.json"
            ))?),
            other => Err(format!("unpinned external schema: {other}").into()),
        }
    }
}

fn validator_for(schema: &Value) -> jsonschema::Validator {
    jsonschema::options()
        .with_retriever(PinnedRetriever)
        .build(schema)
        .expect("the pinned schema compiles")
}

fn strip_volatile(mut value: Value) -> Value {
    fn strip(obj: &mut Value, keys: &[&str]) {
        if let Value::Object(map) = obj {
            for key in keys {
                map.remove(*key);
            }
        }
    }
    strip(&mut value, &["timestamp", "id", "serialNumber"]);
    if let Some(metadata) = value.get_mut("metadata") {
        strip(metadata, &["timestamp"]);
    }
    if let Some(target) = value.get_mut("target") {
        strip(target, &["root"]);
    }
    value
}

#[test]
fn golden_reports_validate_and_stay_frozen() {
    let report = scan(&corpus_path());
    let cbom = to_cbom(&report);
    let sarif = to_sarif(&report);
    let json = serde_json::to_value(&report).unwrap();

    // Schema validation against the pinned schemas.
    let cbom_schema: Value =
        serde_json::from_str(include_str!("../data/cyclonedx/bom-1.6.schema.json")).unwrap();
    validator_for(&cbom_schema)
        .validate(&cbom)
        .expect("the CBOM validates against CycloneDX 1.6");
    let sarif_schema: Value =
        serde_json::from_str(include_str!("../data/sarif/sarif-2.1.0.json")).unwrap();
    validator_for(&sarif_schema)
        .validate(&sarif)
        .expect("the SARIF log validates against SARIF 2.1.0");

    // Golden comparison, volatile fields aside.
    let expected = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/expected");
    for (name, actual) in [
        ("labeled.report.json", json),
        ("labeled.cbom.json", cbom),
        ("labeled.sarif.json", sarif),
    ] {
        let golden = std::fs::read_to_string(expected.join(name))
            .unwrap_or_else(|e| panic!("golden report {name} exists: {e}"));
        let golden: Value = serde_json::from_str(&golden).unwrap();
        assert_eq!(
            strip_volatile(actual.clone()),
            strip_volatile(golden),
            "golden report {name} changed"
        );
    }
}

// --- the labeled corpus keeps its quantum block consistent ---

#[test]
fn labeled_corpus_quantum_block_is_consistent_with_items() {
    let report = scan(&corpus_path());
    let vulnerable: Vec<&CryptoItem> = report
        .items
        .iter()
        .filter(|i| i.pqc == PqcState::Vulnerable)
        .collect();
    assert!(!vulnerable.is_empty());
    for item in &vulnerable {
        assert!(
            item.data_lifetime.is_some(),
            "every vulnerable item carries a lifetime"
        );
        assert!(
            item.migration_priority.is_some(),
            "every vulnerable item carries a migration priority"
        );
    }
    assert_eq!(
        report.quantum.classical_usages,
        vulnerable.len() as u32,
        "the quantum block counts the vulnerable items"
    );
    // The corpus carries a hardcoded secret and a certificate: both
    // are located in the corpus.
    assert!(
        report
            .items
            .iter()
            .any(|i| matches!(&i.location, Location::Code { file, .. } if file.ends_with(".pem")))
    );
}
