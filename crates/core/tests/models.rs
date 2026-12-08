//! The report serializes and round-trips, and the writing conventions
//! of the specification (kebab-case enums, lowercase severities) hold.

use scancipher_core::models::{
    CryptoItem, Evidence, Location, Origin, PqcState, Quantum, QuantumExposure, ScanReport,
    Scanner, Severity, Summary, Target,
};

fn minimal_report() -> ScanReport {
    ScanReport {
        schema_version: 1,
        id: "urn:uuid:00000000-0000-5000-8000-000000000000".to_string(),
        timestamp: "2026-12-06T09:00:00Z".to_string(),
        target: Target::Code {
            root: "/project".to_string(),
        },
        scanner: Scanner {
            version: "0.1.0".to_string(),
            rules_version: "2026-12".to_string(),
            reference_version: "2026-12".to_string(),
        },
        files_scanned: 1,
        files_skipped: 0,
        items: vec![CryptoItem {
            id: "demo-0001".to_string(),
            rule_id: "PY-HASH-001".to_string(),
            title: "Use of MD5".to_string(),
            severity: Severity::High,
            category: "broken-algorithm".to_string(),
            algorithm: "MD5".to_string(),
            pqc: PqcState::Na,
            origin: Origin::FirstParty,
            location: Location::Code {
                file: "app/legacy.py".to_string(),
                line: 3,
                column: 12,
            },
            recommendation: "Replace MD5 with SHA-256 at minimum".to_string(),
            cwe: Some("CWE-327".to_string()),
            referential: None,
            evidence: Some(Evidence::Pattern {
                excerpt: "hashlib.md5(...)".to_string(),
            }),
            migration: None,
            data_lifetime: None,
            migration_priority: None,
            breakable_today: false,
            alternatives: Vec::new(),
            reference: None,
        }],
        summary: Summary {
            critical: 0,
            high: 1,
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
            migration_priorities: Default::default(),
        },
    }
}

#[test]
fn full_report_round_trips() {
    let report = minimal_report();
    let json = serde_json::to_string(&report).unwrap();
    let read_back: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(read_back, report);
}

/// A report written before `reference_version` existed still reads:
/// `--baseline` accepts an older report.
#[test]
fn report_without_reference_version_still_reads() {
    let mut json = serde_json::to_value(minimal_report()).unwrap();
    json["scanner"]
        .as_object_mut()
        .unwrap()
        .remove("reference_version");
    let read_back: ScanReport = serde_json::from_value(json).unwrap();
    assert_eq!(read_back.scanner.reference_version, "");
}

#[test]
fn quantum_exposure_uses_kebab_case() {
    let cases = [
        (QuantumExposure::None, "\"none\""),
        (QuantumExposure::LegacyOnly, "\"legacy-only\""),
        (QuantumExposure::LongLived, "\"long-lived\""),
        (QuantumExposure::AtRisk, "\"at-risk\""),
    ];
    for (value, expected) in cases {
        assert_eq!(serde_json::to_string(&value).unwrap(), expected);
    }
}

#[test]
fn pqc_states_separate_the_three_cases() {
    assert_eq!(
        serde_json::to_string(&PqcState::PqcReady).unwrap(),
        "\"pqc-ready\""
    );
    assert_eq!(
        serde_json::to_string(&PqcState::PqcHybrid).unwrap(),
        "\"pqc-hybrid\""
    );
    assert_eq!(
        serde_json::to_string(&PqcState::PqcLegacyName).unwrap(),
        "\"pqc-legacy-name\""
    );
}

#[test]
fn secret_evidence_carries_no_value() {
    let json = serde_json::to_string(&Evidence::Secret {
        kind: "rsa-private-key".to_string(),
        length: 1704,
    })
    .unwrap();
    assert!(json.contains("\"type\":\"rsa-private-key\""));
    assert!(json.contains("\"length\":1704"));
    assert!(!json.contains("value"));
}

#[test]
fn severity_keeps_its_names_to_the_classical_scale() {
    // Quantum levels do not share severity names: a consumer will not
    // confuse summary.critical with exposure.
    let severity = serde_json::to_string(&Severity::Critical).unwrap();
    assert_eq!(severity, "\"critical\"");
    assert_ne!(
        serde_json::to_string(&QuantumExposure::AtRisk).unwrap(),
        severity
    );
}
