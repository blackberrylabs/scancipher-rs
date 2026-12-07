//! Phase 1 plumbing and phase 2 discrimination of the syntax-tree
//! pass (docs/arbitration-syntax-tree.md, section 6): the
//! candidates-only gate, the internal parsed-file count, the
//! fallbacks, and the suppression decisions of the discrimination
//! analysis on real scans. The recall corpora pin the aggregate
//! numbers; these tests pin the decisions themselves.
//!
//! One test function per scenario: the parsed-file count is a
//! process-wide counter, and scenarios must read it without another
//! scenario's scan landing in between.

#![cfg(feature = "tree")]

use std::path::{Path, PathBuf};

use scancipher_core::models::{Location, ScanReport};
use scancipher_core::scan::{ScanOptions, scan_repo};
use scancipher_core::tree;

/// A unique scratch directory per test run.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-tree-test-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A repository scan of a scratch directory.
fn scan(dir: &Path) -> ScanReport {
    scan_repo(dir, &ScanOptions::default()).expect("the scratch repository scans")
}

/// The scenarios serialize: the parsed-file count is a process-wide
/// counter, and a scenario must read it without another scenario's
/// scan landing in between. A poisoned lock means a scenario
/// panicked mid-scan; the counter is only an assertion input, so
/// the lock is taken anyway.
static SCENARIOS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn scenario_lock() -> std::sync::MutexGuard<'static, ()> {
    SCENARIOS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The tree pass parses only prefiltered candidate files: a file
/// the prefilter kept reaches the parser, a file no rule can match
/// never does, a bucket without a grammar keeps its regex findings,
/// and an unparsable file falls back to "no opinion" - the regex
/// result stands untouched in every case.
#[test]
fn the_tree_pass_is_gated_and_falls_back() {
    let _scenarios = scenario_lock();
    // Scenario 1: one candidate file and one clean file - only the
    // candidate reaches the parser.
    let dir = scratch("gate");
    std::fs::write(
        dir.join("weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(dir.join("clean.py"), "def add(a, b):\n    return a + b\n").unwrap();
    let before = tree::parsed_files();
    let report = scan(&dir);
    assert_eq!(report.files_scanned, 2, "both files are scanned");
    assert_eq!(
        tree::parsed_files() - before,
        1,
        "only the file with a prefilter candidate reaches the parser"
    );
    assert_eq!(report.items.len(), 1, "the md5 call stays a finding");

    // Scenario 2: no candidate at all - the parser is never touched.
    // The tree confirms what the regex found, it never goes looking
    // on its own (arbitration section 5).
    let dir = scratch("nocandidate");
    std::fs::write(dir.join("a.py"), "def add(a, b):\n    return a + b\n").unwrap();
    std::fs::write(
        dir.join("b.go"),
        "package main\n\nfunc add(a, b int) int {\n\treturn a + b\n}\n",
    )
    .unwrap();
    let before = tree::parsed_files();
    let report = scan(&dir);
    assert_eq!(report.files_scanned, 2);
    assert_eq!(tree::parsed_files(), before, "no candidate means no parse");
    assert!(report.items.is_empty());

    // Scenario 3: a file whose bucket carries no grammar (the
    // config bucket of `.env` files) - no opinion, the regex
    // finding stands.
    let dir = scratch("nogrammar");
    std::fs::write(dir.join(".env"), "GITHUB_TOKEN=ghp_Ab12Cd34Ef56Gh78Ij90\n").unwrap();
    let before = tree::parsed_files();
    let report = scan(&dir);
    assert_eq!(
        tree::parsed_files(),
        before,
        "the config bucket has no grammar"
    );
    assert!(
        report
            .items
            .iter()
            .any(|item| item.rule_id == "SECRET-PROVIDER-PREFIX"),
        "the provider token stays a finding without a tree opinion"
    );
    assert!(matches!(
        report.items[0].location,
        Location::Code { ref file, .. } if file == ".env"
    ));

    // Scenario 4: an unparsable file that passes the prefilter -
    // the parse attempt is counted, the regex finding stands,
    // nothing is suppressed.
    let dir = scratch("unparsable");
    std::fs::write(
        dir.join("broken.py"),
        "hashlib.md5(b\"x\")\n@@@ ]]] ))) ~~~\n",
    )
    .unwrap();
    let before = tree::parsed_files();
    let report = scan(&dir);
    assert_eq!(
        tree::parsed_files() - before,
        1,
        "the prefilter kept the file, so the parser is handed it"
    );
    assert_eq!(
        report.items.len(),
        1,
        "the finding stands: the tree pass changed nothing"
    );
    assert!(matches!(
        &report.items[0].location,
        Location::Code { line: 1, .. }
    ));
}

/// The lines of a report item, by rule id.
fn lines_of(report: &ScanReport, rule_id: &str) -> Vec<u32> {
    report
        .items
        .iter()
        .filter(|item| item.rule_id == rule_id)
        .filter_map(|item| match &item.location {
            Location::Code { line, .. } => Some(*line),
            _ => None,
        })
        .collect()
}

/// The discrimination analysis (a) end to end: a finding of an
/// opted-in rule whose match sits inside a prose string - an
/// argument of a logging call the query's allowlist names - is
/// suppressed; the same rule's crypto-API argument and its plain
/// code findings stand; a rule that did not opt in keeps its
/// finding in the very same prose string.
#[test]
fn discrimination_suppresses_prose_and_keeps_code() {
    let _scenarios = scenario_lock();
    let dir = scratch("discrimination");
    std::fs::write(
        dir.join("a.py"),
        concat!(
            "import hashlib\n",
            "log.info(\"mlkem handshake pending\")\n",
            "kem = oqs.KeyEncapsulation(\"ML-KEM-768\")\n",
            "h = hashlib.md5(b\"x\")\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    // The prose mention of mlkem is suppressed (PQC-KEM opts in).
    assert!(
        lines_of(&report, "PQC-KEM").iter().all(|line| *line != 2),
        "the log line's mlkem mention is prose, not a finding: {:?}",
        lines_of(&report, "PQC-KEM")
    );
    // The crypto-API argument of the very same rule stands.
    assert_eq!(
        lines_of(&report, "PQC-KEM"),
        vec![3],
        "the encapsulation call's ML-KEM-768 argument is a finding"
    );
    // A rule that did not opt in is untouched: the md5 call is a
    // finding whatever the tree says about its context.
    assert_eq!(lines_of(&report, "MD5-CALL"), vec![4]);
}

/// A finding inside a comment is suppressed when its rule opted
/// in: the block-comment continuation lines the line engine scans
/// (` * ...`) are prose to the tree.
#[test]
fn discrimination_suppresses_comment_mentions() {
    let _scenarios = scenario_lock();
    let dir = scratch("comment");
    std::fs::write(
        dir.join("a.java"),
        concat!(
            "class A {\n",
            "    /*\n",
            "     * kyber handshake until the pilot\n",
            "     */\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert!(
        !report.items.iter().any(|item| item.rule_id == "PQC-KYBER"),
        "a comment mention of kyber is not a finding"
    );
}

/// The receiver collapse end to end, the blind2 shape: the
/// algorithm is detected at the receiver's declaration, and the
/// receiver's own use - whose match is the variable name in code -
/// collapses onto it instead of flagging the use line twice.
#[test]
fn a_receiver_use_collapses_onto_the_declaration() {
    let _scenarios = scenario_lock();
    let dir = scratch("receiver");
    std::fs::write(
        dir.join("a.java"),
        concat!(
            "class A {\n",
            "    byte[] f() {\n",
            "        KeyPairGenerator mlDsa = KeyPairGenerator.getInstance(\"ML-DSA-65\");\n",
            "        mlDsa.initialize(new SecureRandom());\n",
            "        return mlDsa.generateKeyPair().getPublic().getEncoded();\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    // The declaration's detection stands, alone: the receiver uses
    // on lines 4 and 5 are duplicates of it.
    assert_eq!(
        lines_of(&report, "PQC-DSA"),
        vec![3],
        "only the declaration line carries the ML-DSA detection"
    );
}

/// The fallback end to end: a file that fails to parse keeps its
/// regex findings untouched, even the prose ones an opted-in rule
/// would otherwise suppress - the tree has no opinion, and the
/// engine is never worse than the line engine on any file.
#[test]
fn an_unparsable_file_keeps_its_prose_finding() {
    let _scenarios = scenario_lock();
    let dir = scratch("fallback");
    std::fs::write(
        dir.join("broken.py"),
        concat!(
            "log.info(\"mlkem handshake pending\")\n",
            "@@@ ]]] ))) ~~~ $$$ %%%\n",
            "((( !!! ^^^ *** ###\n",
        ),
    )
    .unwrap();
    let report = scan(&dir);
    assert_eq!(
        lines_of(&report, "PQC-KEM"),
        vec![1],
        "no parse, no opinion: the regex finding stands"
    );
}
