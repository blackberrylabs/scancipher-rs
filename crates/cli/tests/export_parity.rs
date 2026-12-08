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
    let dir = tempfile::Builder::new()
        .prefix("scancipher-cli-parity-")
        .tempdir()
        .expect("the scratch directory creates");
    let out = dir.path().join(format!("{format}.json"));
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

/// Mask the volatile values of a rendered report (the timestamp, the
/// report id, the CBOM serial number) line by line, keeping every
/// other byte - the indentation, the key order, the trailing
/// commas - intact, so the comparison below asserts the rendered
/// shape, not just the parsed content.
fn mask_volatile(text: &str) -> String {
    text.lines()
        .map(|line| {
            let trimmed = line.trim_start();
            let indent = &line[..line.len() - trimmed.len()];
            for key in ["timestamp", "id", "serialNumber"] {
                let prefix = format!("\"{key}\": \"");
                if trimmed.starts_with(&prefix) {
                    let comma = if trimmed.ends_with(',') { "," } else { "" };
                    return format!("{indent}\"{key}\": \"<volatile>\"{comma}");
                }
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The committed golden reports are byte-for-byte what the CLI
/// produces from the repository root, volatile values aside: the
/// regeneration hook of `crates/core/tests/phase3.rs` scans
/// `corpus/labeled` through the repository root and serializes the
/// report the way the CLI renders it, and this test pins that
/// contract from the CLI side - the relative `corpus/labeled`
/// target root, the struct field order, the whole rendered shape.
/// A golden regenerated any other way (an absolute root, a
/// re-serialized JSON value) fails here.
#[test]
fn committed_goldens_equal_the_cli_output_from_the_repository_root() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (format, name) in [
        ("json", "labeled.report.json"),
        ("cbom", "labeled.cbom.json"),
        ("sarif", "labeled.sarif.json"),
    ] {
        let dir = tempfile::Builder::new()
            .prefix("scancipher-golden-parity-")
            .tempdir()
            .expect("the scratch directory creates");
        let out = dir.path().join(format!("{format}.json"));
        let status = Command::new(binary())
            .current_dir(&repo)
            .args([
                "--format",
                format,
                "--output",
                out.display().to_string().as_str(),
                "corpus/labeled",
            ])
            .status()
            .expect("the binary starts");
        assert!(
            status.code() == Some(0) || status.code() == Some(1),
            "unexpected exit code {:?}",
            status.code()
        );
        let produced = std::fs::read_to_string(&out).expect("the output file was written");
        let golden = std::fs::read_to_string(repo.join("corpus/expected").join(name))
            .unwrap_or_else(|e| panic!("the golden {name} reads from the repository: {e}"));
        assert_eq!(
            mask_volatile(&produced),
            mask_volatile(&golden),
            "the committed golden {name} is not what the CLI produces from the repository root"
        );
    }
}
