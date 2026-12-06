//! The CLI half of the phase 6 export identity criterion: the
//! binary's `--format json|cbom|sarif` output equals the engine's
//! serialization of the same scan, up to the timestamp. Together
//! with the gui crate's own test (its `render_export` follows the
//! same path), the interface's exports and the CLI's are the same
//! bytes on the same target. Kept crate by crate so the headless CI
//! pipeline never needs the gui crate's system dependencies.

use std::path::Path;
use std::process::Command;

use scancipher_core::scan::{ScanOptions, scan_repo};

fn corpus_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_scancipher-rs")
}

/// Run the binary over the corpus in one format and return the
/// parsed JSON. Exit code 1 is legitimate: the corpus findings
/// reach the default fail threshold.
fn binary_export(format: &str) -> serde_json::Value {
    let out = std::env::temp_dir().join(format!("scancipher-cli-parity-{format}.json"));
    let status = Command::new(binary())
        .args([
            "--format",
            format,
            "--output",
            out.display().to_string().as_str(),
            "scan-repo",
            corpus_path().display().to_string().as_str(),
        ])
        .status()
        .expect("the binary starts");
    assert!(
        status.code() == Some(0) || status.code() == Some(1),
        "unexpected exit code {:?}",
        status.code()
    );
    let raw = std::fs::read_to_string(&out).expect("the output file was written");
    std::fs::remove_file(&out).ok();
    serde_json::from_str(&raw).expect("the output parses")
}

/// Timestamp (and CBOM serial) out, everything else compared.
fn normalize(mut value: serde_json::Value) -> serde_json::Value {
    value["timestamp"] = serde_json::json!("normalized");
    if value.get("bomFormat").is_some() {
        value["serialNumber"] = serde_json::json!("normalized");
        value["metadata"]["timestamp"] = serde_json::json!("normalized");
    }
    value
}

#[test]
fn cli_exports_equal_the_engine_serialization() {
    let report = scan_repo(&corpus_path(), &ScanOptions::default()).expect("the corpus scans");
    for (format, expected) in [
        ("json", serde_json::to_value(&report).expect("serializes")),
        (
            "cbom",
            serde_json::to_value(scancipher_core::export::to_cbom(&report)).expect("serializes"),
        ),
        (
            "sarif",
            serde_json::to_value(scancipher_core::export::to_sarif(&report)).expect("serializes"),
        ),
    ] {
        let produced = binary_export(format);
        assert_eq!(
            normalize(expected.clone()),
            normalize(produced),
            "the CLI {format} output diverges from the engine serialization"
        );
    }
}
