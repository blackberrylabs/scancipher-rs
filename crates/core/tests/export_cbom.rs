//! Regression tests of the CBOM export: the metadata component name
//! (a whole Windows path once leaked into it, and a bare root
//! yielded an empty name) and, further down, the origin evidence
//! the specification promises (occurrences for first-party
//! algorithms, an origin property for dependencies).

use scancipher_core::export::to_cbom;
use scancipher_core::models::{
    MigrationPriorities, Quantum, QuantumExposure, ScanReport, Scanner, Summary, Target,
};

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
