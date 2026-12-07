//! Healthy corpus guard: the vendored real-world corpus (django,
//! kubernetes, rust) must keep producing a bounded number of findings.
//! The false-positive measurement lives in corpus/healthy/ORIGINS.md;
//! this test is a drift guard, not the measurement itself.

use scancipher_core::models::ScanReport;
use scancipher_core::scan::{ScanOptions, scan_repo};

/// Ceiling for the healthy corpus. The phase 3 measurement is 53
/// findings over 2,906 files (see corpus/healthy/ORIGINS.md); the
/// library-family widening of the rules (2026-12.3 and 2026-12.4,
/// merged before the syntax-tree track) grew the measured count to
/// 84 at rules 2026-12.9. The guard trips well above that so rule
/// additions that explode the noise are caught in review.
#[test]
fn healthy_corpus_findings_stay_bounded() {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/healthy");
    let report: ScanReport = scan_repo(&corpus, &ScanOptions::default()).expect("corpus scans");
    assert!(
        report.items.len() <= 100,
        "healthy corpus produced {} findings, above the drift guard of 100",
        report.items.len()
    );
    assert!(report.files_scanned > 2_000, "the corpus must be present");
}
