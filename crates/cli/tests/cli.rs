//! CLI integration tests: the exit-code contract (0/1/2/3), target
//! auto-detection, --quiet, --explain, --baseline and the --help
//! snapshot from corpus/expected/help.txt.

#[path = "../src/scratch.rs"]
mod scratch_guard;

use scratch_guard::Scratch;

use std::path::Path;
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

fn scratch_dir(name: &str) -> Scratch {
    Scratch::new(&format!("scancipher-test-{name}"))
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

/// A host target now triggers the endpoint audit. An unreachable
/// one is a runtime error (3); the loopback interface keeps the
/// test offline.
#[test]
fn unreachable_host_target_exits_3() {
    let (code, _, stderr) = run(&["scan-endpoint", "127.0.0.1", "--port", "9"]);
    assert_eq!(code, 3);
    assert!(
        stderr.contains("refused") || stderr.contains("unreachable"),
        "message names the failure: {stderr}"
    );
}

/// A positional target that exists on disk is a code base, whatever
/// it looks like: an existing file with an extension must not be
/// hijacked into the TLS audit.
#[test]
fn existing_file_is_a_code_base_even_with_an_extension() {
    // A scratch file in the test working directory, passed without
    // a path separator so the auto-detection sees a bare name. The
    // guard removes it on drop.
    let file = tempfile::Builder::new()
        .prefix("scratch-")
        .suffix(".md")
        .tempfile_in(".")
        .expect("scratch file is created");
    std::fs::write(file.path(), "# nothing cryptographic here\n").expect("scratch file is written");
    let name = file
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the scratch file has a utf-8 name");
    let (code, _, stderr) = run(&[name]);
    // The failure, if any, comes from the code scanner refusing a
    // file root - never from the TLS audit trying to resolve the
    // name as a host.
    assert!(
        code == 0 || stderr.contains("not a directory"),
        "an existing file is routed to the code scan: {stderr}"
    );
}

/// A positional target that does not exist and carries no path
/// separator is a host, even a single-label one: an unresolvable
/// single-label name must reach the endpoint audit (and fail on
/// resolution), not fail as a missing path.
#[test]
fn single_label_host_reaches_the_endpoint_audit() {
    let (code, _, stderr) = run(&["scancipher-no-such-host"]);
    assert_eq!(
        code, 3,
        "the host form is audited, not rejected as a path: {stderr}"
    );
    assert!(
        !stderr.contains("path does not exist"),
        "a bare name must be audited as a host, not rejected as a path: {stderr}"
    );
    assert!(
        stderr.contains("resolve") || stderr.contains("unreachable") || stderr.contains("if"),
        "message names both readings: {stderr}"
    );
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

/// --explain prints the rule card and exits 0; an unknown rule is a
/// usage error (exit 2).
#[test]
fn explain_prints_the_rule_card() {
    let (code, stdout, _) = run(&["--explain", "MD5-CALL"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("MD5-CALL"));
    assert!(stdout.contains("SHA-256"));
    // Values print in the JSON form: lowercase severity, kebab-case
    // pqc, no invented reference.
    assert!(
        stdout.contains("severity: high"),
        "lowercase severity: {stdout}"
    );
    assert!(stdout.contains("pqc: n/a"), "kebab-case pqc: {stdout}");

    let (code, _, stderr) = run(&["--explain", "NOPE-001"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("unknown rule"));
}

/// A missing target is a usage error (exit 2), not a runtime error.
#[test]
fn missing_target_is_a_usage_error() {
    let (code, _, stderr) = run(&[]);
    assert_eq!(code, 2, "no target is a usage error: {stderr}");
    assert!(stderr.contains("no target"));
}

/// --fail-severity info fails on any finding, however small.
#[test]
fn fail_severity_info_fails_on_any_finding() {
    let dir = scratch_dir("info-threshold");
    std::fs::write(dir.join("ed25519.py"), "sig = ed25519.sign(message)\n").unwrap();
    let (code, _, _) = run(&[
        "--fail-severity",
        "info",
        "scan-repo",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "an info-level finding must fail the run");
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
    assert_eq!(
        report["scanner"]["reference_version"],
        scancipher_core::REFERENCE_VERSION
    );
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

/// No secret bytes on any human or machine surface, end to end: the
/// corpus carries a fake private key; none of its body may appear,
/// through any window of 6 characters, in text, quiet, JSON, CBOM,
/// SARIF, the --output file, the --baseline file or --explain.
#[test]
fn fake_key_body_never_reaches_any_cli_surface() {
    let corpus = corpus().to_string();
    let key_path = format!("{corpus}/app/fake_key.pem");
    let pem = std::fs::read_to_string(&key_path).expect("the fake key fixture exists");
    let body: Vec<String> = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(|l| l.trim().to_string())
        .collect();
    assert!(body.iter().all(|l| l.len() >= 16));

    let work = scratch_dir("leak");
    let output = work.join("report.json");
    let baseline = work.join("baseline.json");
    let surfaces: Vec<String> = vec![
        run(&["scan-repo", corpus.as_str()]).1,
        run(&["--quiet", "scan-repo", corpus.as_str()]).1,
        run(&["--format", "json", "scan-repo", corpus.as_str()]).1,
        run(&["--format", "cbom", "scan-repo", corpus.as_str()]).1,
        run(&["--format", "sarif", "scan-repo", corpus.as_str()]).1,
        run(&["--explain", "SECRET-PEM-PRIVATE"]).1,
        {
            let _ = run(&[
                "--format",
                "json",
                "--output",
                output.to_str().unwrap(),
                "scan-repo",
                corpus.as_str(),
            ]);
            std::fs::read_to_string(&output).unwrap_or_default()
        },
        {
            let _ = run(&[
                "--format",
                "json",
                "--output",
                baseline.to_str().unwrap(),
                "scan-repo",
                corpus.as_str(),
            ]);
            let _ = run(&[
                "--baseline",
                baseline.to_str().unwrap(),
                "scan-repo",
                corpus.as_str(),
            ]);
            std::fs::read_to_string(&baseline).unwrap_or_default()
        },
    ];

    for line in &body {
        for window in line.as_bytes().windows(6) {
            let window = String::from_utf8_lossy(window);
            for (index, surface) in surfaces.iter().enumerate() {
                assert!(
                    !surface.contains(window.as_ref()),
                    "secret bytes surfaced on surface {index}: {window}"
                );
            }
        }
    }
}

/// A hardcoded key passed straight to a crypto call reaches no CLI
/// surface, text included, whichever layers are built in.
#[test]
fn inline_call_secret_never_reaches_any_cli_surface() {
    const SECRET: &str = "Zq9!vT2#pL8@mN4$";
    let dir = scratch_dir("inline-secret");
    std::fs::write(
        dir.join("app.js"),
        format!("crypto.createHmac(\"sha256\", \"{SECRET}\");\n"),
    )
    .expect("the sample writes");
    let target = dir.to_str().expect("utf-8 path");
    for format in ["text", "json", "cbom", "sarif"] {
        let (_, stdout, stderr) = run(&["--format", format, "scan-repo", target]);
        assert!(!stdout.contains("Zq9!"), "{format}: {stdout}");
        assert!(!stderr.contains("Zq9!"), "{format}: {stderr}");
    }
}

/// No output format quotes a key literal that sits in the same call
/// as a finding: the text report prints no evidence, the others
/// scrub their excerpts.
#[test]
fn no_output_format_quotes_a_key_literal() {
    let dir = scratch_dir("excerpt-redaction");
    std::fs::write(
        dir.join("app.js"),
        "const c = crypto.createCipheriv(\"aes-128-cbc\", \"Zq9!vT2#pL8@mN4$\", Buffer.alloc(16));\n",
    )
    .unwrap();
    for format in ["text", "json", "sarif", "cbom"] {
        let (_, stdout, stderr) = run(&["--format", format, dir.to_str().unwrap()]);
        assert!(!stdout.is_empty(), "{format}: {stderr}");
        assert!(!stdout.contains("Zq9"), "{format}: {stdout}");
    }
}
