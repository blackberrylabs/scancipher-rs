//! CLI integration tests: the exit-code contract (0/1/2/3), target
//! auto-detection, --quiet, --explain, --baseline and the --help
//! snapshot from corpus/expected/help.txt.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_scancipher-rs");
fn corpus() -> String {
    format!("{}/../../corpus/labeled", env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> (u32, String, String) {
    let output = Command::new(BIN).args(args).output().expect("binary runs");
    (
        output.status.code().unwrap_or(99) as u32,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The --help output is frozen: any change to the interface is a
/// deliberate commit away.
#[test]
fn help_output_matches_the_snapshot() {
    let (_, stdout, _) = run(&["--help"]);
    let expected =
        std::fs::read_to_string(corpus_file("expected/help.txt")).expect("snapshot exists");
    assert_eq!(stdout, expected, "--help output must match the snapshot");
}

/// High findings fail the run with exit code 1 (threshold reached).
#[test]
fn high_findings_fail_with_exit_code_1() {
    let (code, _, _) = run(&["scan-repo", corpus().as_str()]);
    assert_eq!(code, 1, "the corpus contains High findings");
}

/// A clean directory exits 0.
#[test]
fn clean_directory_exits_0() {
    let dir = scratch_dir("clean");
    std::fs::write(dir.join("innocent.py"), "print(\"hello\")\n").unwrap();
    let (code, stdout, stderr) = run(&["scan-repo", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "no finding may fail the run: {stderr}");
    assert!(stdout.contains("0 findings"), "the report is still printed");
}

/// Auto-detection: a path argument scans without a subcommand.
#[test]
fn target_autodetection_scans_paths() {
    let (code, stdout, _) = run(&[corpus().as_str()]);
    assert_eq!(code, 1, "same threshold as the explicit subcommand");
    assert!(stdout.contains("scancipher-rs report for"));
}

/// A host-like target is routed to the TLS audit, which is phase 4:
/// refused with exit code 3.
#[test]
fn host_target_refuses_until_phase_4() {
    let (code, _, stderr) = run(&["example.com"]);
    assert_eq!(code, 3);
    assert!(stderr.contains("phase 4"), "message names the phase");
}

/// A missing path is a runtime error, not a usage error.
#[test]
fn nonexistent_path_exits_3() {
    let (code, _, stderr) = run(&["scan-repo", "/definitely/not/a/path"]);
    assert_eq!(code, 3);
    assert!(stderr.contains("does not exist"));
}

/// --quiet prints exactly one line.
#[test]
fn quiet_prints_one_line() {
    let (_, stdout, _) = run(&["--quiet", "scan-repo", corpus().as_str()]);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "quiet output is one line: {stdout}");
    assert!(lines[0].contains("quantum exposure"));
}

/// --explain prints the rule card and exits 0; an unknown rule exits 3.
#[test]
fn explain_prints_the_rule_card() {
    let (code, stdout, _) = run(&["--explain", "MD5-CALL"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("MD5-CALL"));
    assert!(stdout.contains("SHA-256"));

    let (code, _, stderr) = run(&["--explain", "NOPE-001"]);
    assert_eq!(code, 3);
    assert!(stderr.contains("unknown rule"));
}

/// --baseline: a report against itself fails nothing; a new finding
/// fails the run even with the baseline in place.
#[test]
fn baseline_only_fails_on_new_findings() {
    let work = scratch_dir("baseline");
    let baseline = work.join("baseline.json");

    // First scan establishes the reference. It exits 1 (the corpus has
    // High findings), and the report lands in the file.
    let (code, _, _) = run(&[
        "--format",
        "json",
        "--output",
        baseline.to_str().unwrap(),
        "scan-repo",
        corpus().as_str(),
    ]);
    assert_eq!(code, 1);
    assert!(baseline.exists(), "the report was written");

    // Same target with the baseline: no new finding, exit 0.
    let (code, _, _) = run(&[
        "--baseline",
        baseline.to_str().unwrap(),
        "scan-repo",
        corpus().as_str(),
    ]);
    assert_eq!(code, 0, "the baseline covers every current finding");

    // A new offending file in a copied corpus: exit 1 again.
    let copy = work.join("copy");
    copy_corpus(Path::new(&corpus()), &copy);
    std::fs::write(
        copy.join("fresh.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    let (code, _, _) = run(&[
        "--baseline",
        baseline.to_str().unwrap(),
        "scan-repo",
        copy.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "the fresh MD5 is new relative to the baseline");
}

/// JSON output parses back into a report with the quantum block.
#[test]
fn json_output_parses() {
    let (_, stdout, _) = run(&["--format", "json", "scan-repo", corpus().as_str()]);
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(report["schema_version"], 1);
    assert!(report["quantum"]["exposure"].is_string());
    assert!(report["scanner"]["rules_version"].is_string());
}

fn corpus_file(relative: &str) -> String {
    format!("{}/../../corpus/{}", env!("CARGO_MANIFEST_DIR"), relative)
}

fn copy_corpus(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_dir() {
            let name = entry.file_name();
            let dest = to.join(&name);
            std::fs::create_dir_all(&dest).unwrap();
            copy_corpus(&entry.path(), &dest);
        } else {
            let dest = to.join(entry.file_name());
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}
