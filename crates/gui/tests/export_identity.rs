//! Export identity criterion of phase 6: an export produced from
//! the interface is identical to the CLI's on the same target, up
//! to the timestamp and the serial number.
//!
//! The identity is pinned transitively, crate by crate, so the
//! headless CI pipeline never needs the gui crate's system
//! dependencies: this test asserts that `render_export` follows
//! the exact serialization path the CLI's `render` uses
//! (`serde_json::to_string_pretty` over the report,
//! `core::export::to_cbom`, `core::export::to_sarif`), and the CLI
//! crate's own test asserts that its binary output equals that same
//! path. Two equalities, one identity.

use std::path::Path;

use scancipher_core::models::ScanReport;
use scancipher_core::scan::{ScanOptions, scan_repo};
use scancipher_gui_lib::commands::{ExportFormat, render_export, write_export};

fn corpus_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

fn scan() -> ScanReport {
    scan_repo(&corpus_path(), &ScanOptions::default()).expect("the corpus scans")
}

#[test]
fn gui_exports_follow_the_cli_serialization_path() {
    let report = scan();
    let json = render_export(&report, ExportFormat::Json).expect("json renders");
    let cbom = render_export(&report, ExportFormat::Cbom).expect("cbom renders");
    let sarif = render_export(&report, ExportFormat::Sarif).expect("sarif renders");

    assert_eq!(
        json,
        serde_json::to_string_pretty(&report).expect("report serializes")
    );
    assert_eq!(
        cbom,
        serde_json::to_string_pretty(&scancipher_core::export::to_cbom(&report))
            .expect("cbom serializes")
    );
    assert_eq!(
        sarif,
        serde_json::to_string_pretty(&scancipher_core::export::to_sarif(&report))
            .expect("sarif serializes")
    );
}

#[test]
fn export_report_writes_the_same_bytes() {
    let report = scan();
    for (format, name) in [
        (ExportFormat::Json, "report.json"),
        (ExportFormat::Cbom, "cbom.json"),
        (ExportFormat::Sarif, "sarif.json"),
    ] {
        let dir = tempfile::Builder::new()
            .prefix("scancipher-gui-")
            .tempdir()
            .expect("the scratch directory creates");
        let path = dir.path().join(name);
        let written = write_export(&report, format, &path.display().to_string())
            .expect("the export command writes");
        assert_eq!(written, path.display().to_string());
        let on_disk = std::fs::read_to_string(&path).expect("the file was written");
        assert_eq!(on_disk, render_export(&report, format).expect("renders"));
    }
}

/// The full GUI export chain, end to end on the committed golden
/// corpus: the reports the interface would export are the golden
/// reports, volatile fields aside (the same `strip_volatile`
/// convention as the engine's own golden test: timestamp, id,
/// serial number and the machine-local scan root). The goldens are
/// the reference the CLI is held to, holding the interface to them
/// holds it to the CLI.
#[test]
fn gui_exports_match_the_golden_reports() {
    let report = scan();
    let goldens = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/expected");
    for (format, golden) in [
        (ExportFormat::Json, "labeled.report.json"),
        (ExportFormat::Cbom, "labeled.cbom.json"),
        (ExportFormat::Sarif, "labeled.sarif.json"),
    ] {
        let golden: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(goldens.join(golden)).expect("the golden is committed"),
        )
        .expect("the golden parses");
        let produced: serde_json::Value =
            serde_json::from_str(&render_export(&report, format).expect("renders"))
                .expect("the export parses");
        let normalize = |mut v: serde_json::Value| {
            v["timestamp"] = serde_json::json!("normalized");
            v["id"] = serde_json::json!("normalized");
            v["serialNumber"] = serde_json::json!("normalized");
            if let Some(metadata) = v.get_mut("metadata") {
                metadata["timestamp"] = serde_json::json!("normalized");
            }
            if let Some(target) = v.get_mut("target") {
                target["root"] = serde_json::json!("normalized");
            }
            v
        };
        assert_eq!(
            normalize(golden.clone()),
            normalize(produced),
            "the GUI {format:?} export diverges from {golden}"
        );
    }
}
