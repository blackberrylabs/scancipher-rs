//! Regression tests of the CBOM export: the metadata component name
//! (a whole Windows path once leaked into it, and a bare root
//! yielded an empty name) and, further down, the origin evidence
//! the specification promises (occurrences for first-party
//! algorithms, an origin property for dependencies).

use scancipher_core::export::to_cbom;
use scancipher_core::models::{
    CryptoItem, Evidence, Location, MigrationPriorities, Origin, PqcState, Quantum,
    QuantumExposure, ScanReport, Scanner, Severity, Summary, Target,
};
use serde_json::Value;

/// A minimal empty report scanning the given root.
fn report_with_root(root: &str) -> ScanReport {
    ScanReport {
        schema_version: 1,
        id: "urn:uuid:00000000-0000-5000-8000-000000000000".to_string(),
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        target: Target::Code {
            root: root.to_string(),
        },
        scanner: Scanner {
            version: "0.1.0".to_string(),
            rules_version: "2026-12.1".to_string(),
            reference_version: "2026-12.1".to_string(),
        },
        files_scanned: 0,
        files_skipped: 0,
        items: Vec::new(),
        summary: Summary {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            suppressed: 0,
        },
        quantum: Quantum {
            exposure: QuantumExposure::None,
            at_risk: false,
            classical_usages: 0,
            long_lived_usages: 0,
            pqc_ready_usages: 0,
            migration_priorities: MigrationPriorities {
                high: 0,
                medium: 0,
                low: 0,
            },
        },
    }
}

/// The name of the metadata component of a CBOM.
fn metadata_name(report: &ScanReport) -> String {
    to_cbom(report)["metadata"]["component"]["name"]
        .as_str()
        .expect("the metadata component carries a name")
        .to_string()
}

/// A Windows absolute root must not leak whole into the metadata:
/// the name is the last component, whichever platform wrote the
/// path.
#[test]
fn windows_absolute_root_leaks_no_path_into_the_cbom_metadata() {
    let name = metadata_name(&report_with_root("C:\\Users\\me\\proj"));
    assert_eq!(name, "proj", "the name is the last component only");
}

/// A bare root has no last component: the metadata falls back to
/// "target" instead of an empty name.
#[test]
fn bare_root_falls_back_to_target_in_the_cbom_metadata() {
    assert_eq!(metadata_name(&report_with_root("/")), "target");
}

/// The ordinary POSIX case keeps its behavior: last component.
#[test]
fn posix_root_keeps_its_last_component_in_the_cbom_metadata() {
    assert_eq!(
        metadata_name(&report_with_root("/home/me/proj")),
        "proj",
        "the name is the last component only"
    );
}

/// A first-party algorithm finding at a file and line.
fn algorithm_item(id: &str, algorithm: &str, file: &str, line: u32) -> CryptoItem {
    CryptoItem {
        id: id.to_string(),
        rule_id: "ALGO".to_string(),
        title: algorithm.to_string(),
        severity: Severity::High,
        category: "weak-algorithm".to_string(),
        algorithm: algorithm.to_string(),
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Code {
            file: file.to_string(),
            line,
            column: 1,
        },
        recommendation: format!("Replace {algorithm}."),
        cwe: None,
        referential: None,
        evidence: Some(Evidence::Pattern {
            excerpt: format!("{algorithm} usage"),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

/// A dependency finding read from a lockfile line.
fn dependency_item(id: &str, algorithm: &str, version: &str) -> CryptoItem {
    CryptoItem {
        id: id.to_string(),
        rule_id: "DEP-CARGO".to_string(),
        title: format!("Cryptographic dependency: {algorithm}"),
        severity: Severity::Info,
        category: "dependency".to_string(),
        algorithm: algorithm.to_string(),
        pqc: PqcState::Na,
        origin: Origin::Dependency,
        location: Location::Code {
            file: "Cargo.lock".to_string(),
            line: 3,
            column: 1,
        },
        recommendation: format!("{algorithm} provides cryptography. Pin the version."),
        cwe: None,
        referential: None,
        evidence: Some(Evidence::Pattern {
            excerpt: format!("{algorithm} {version}"),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

/// A hardcoded-secret finding: material, never a value.
fn secret_item(id: &str, file: &str) -> CryptoItem {
    CryptoItem {
        id: id.to_string(),
        rule_id: "SECRET-KEY-LITERAL".to_string(),
        title: "Symmetric key".to_string(),
        severity: Severity::Critical,
        category: "hardcoded-secret".to_string(),
        algorithm: "Symmetric key".to_string(),
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Code {
            file: file.to_string(),
            line: 1,
            column: 12,
        },
        recommendation: "Move it to a secret manager.".to_string(),
        cwe: None,
        referential: None,
        evidence: Some(Evidence::Secret {
            kind: "key-literal".to_string(),
            length: 32,
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

/// A report with the given items, scanning an ordinary root.
fn report_with_items(items: Vec<CryptoItem>) -> ScanReport {
    let mut report = report_with_root("/home/me/proj");
    report.items = items;
    report
}

/// The component of the CBOM with the given bom-ref.
fn component_of<'a>(cbom: &'a Value, bom_ref: &str) -> &'a Value {
    cbom["components"]
        .as_array()
        .expect("components is an array")
        .iter()
        .find(|c| c["bom-ref"] == bom_ref)
        .unwrap_or_else(|| panic!("component {bom_ref} is in the CBOM"))
}

/// First-party algorithm components carry `evidence.occurrences`: one
/// reference per finding, deduplicated and sorted, so the component
/// stays deduplicated by name while the CBOM still says where the
/// algorithm lives. Specification 8.2.
#[test]
fn first_party_algorithm_components_carry_sorted_occurrences() {
    let report = report_with_items(vec![
        algorithm_item("MD5:1", "MD5", "b.py", 9),
        algorithm_item("MD5:2", "MD5", "a.py", 4),
        algorithm_item("MD5:3", "MD5", "a.py", 4), // same finding twice
        algorithm_item("MD5:4", "MD5", "a.py", 2),
        algorithm_item("SHA1:1", "SHA-1", "c.py", 7),
    ]);
    let cbom = to_cbom(&report);

    let md5 = component_of(&cbom, "MD5:1");
    assert_eq!(
        md5["evidence"]["occurrences"],
        serde_json::json!([
            { "location": "a.py", "line": 2 },
            { "location": "a.py", "line": 4 },
            { "location": "b.py", "line": 9 },
        ]),
        "occurrences are deduplicated and sorted by location then line"
    );
    // One component per algorithm, not one per finding.
    let md5_count = cbom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "MD5")
        .count();
    assert_eq!(md5_count, 1, "the algorithm component stays deduplicated");
    let sha1 = component_of(&cbom, "SHA1:1");
    assert_eq!(
        sha1["evidence"]["occurrences"],
        serde_json::json!([{ "location": "c.py", "line": 7 }]),
        "each algorithm carries its own occurrences"
    );
}

/// Dependency components record their origin as a component property
/// (specification 8.2), on every deduplicated library component.
#[test]
fn dependency_components_record_their_origin_as_a_property() {
    let report = report_with_items(vec![
        dependency_item("DEP-CARGO:rustls:0.23.22", "rustls", "0.23.22"),
        dependency_item("DEP-CARGO:rustls:0.21.0", "rustls", "0.21.0"),
    ]);
    let cbom = to_cbom(&report);

    for expected in ["DEP-CARGO:rustls:0.23.22", "DEP-CARGO:rustls:0.21.0"] {
        let component = component_of(&cbom, expected);
        assert_eq!(
            component["properties"],
            serde_json::json!([{ "name": "scancipher:origin", "value": "dependency" }]),
            "{expected} carries its origin"
        );
    }
}

/// Secret findings contribute no occurrence and no value: material
/// components stay as they were, with a type and a state only.
#[test]
fn secret_findings_contribute_no_occurrence_and_no_value() {
    let report = report_with_items(vec![
        secret_item("SECRET-KEY-LITERAL:app/.env:abc", "app/.env"),
        algorithm_item("MD5:1", "MD5", "a.py", 4),
    ]);
    let cbom = to_cbom(&report);

    let secret = component_of(&cbom, "SECRET-KEY-LITERAL:app/.env:abc");
    assert!(
        secret.get("evidence").is_none(),
        "material components carry no evidence block"
    );
    let md5 = component_of(&cbom, "MD5:1");
    assert_eq!(
        md5["evidence"]["occurrences"],
        serde_json::json!([{ "location": "a.py", "line": 4 }]),
        "only algorithm findings contribute occurrences"
    );
}

/// The emitted shapes - algorithm components with `evidence`,
/// library components with `properties` - validate against the
/// pinned CycloneDX 1.6 schema.
#[test]
fn cbom_origin_evidence_validates_against_the_pinned_schema() {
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

    let report = report_with_items(vec![
        algorithm_item("MD5:1", "MD5", "a.py", 4),
        dependency_item("DEP-CARGO:rustls:0.23.22", "rustls", "0.23.22"),
        secret_item("SECRET-KEY-LITERAL:app/.env:abc", "app/.env"),
    ]);
    let cbom = to_cbom(&report);

    let schema: Value =
        serde_json::from_str(include_str!("../data/cyclonedx/bom-1.6.schema.json")).unwrap();
    let validator = jsonschema::options()
        .with_retriever(PinnedRetriever)
        .build(&schema)
        .expect("the pinned schema compiles");
    validator
        .validate(&cbom)
        .expect("the CBOM with occurrences and origin validates against CycloneDX 1.6");
}
