//! Phase 1 plumbing of the syntax-tree pass
//! (docs/arbitration-syntax-tree.md, section 6): the candidates-only
//! gate, the internal parsed-file count, and the fallbacks. The
//! golden reports and the recall corpora pin that no finding
//! changes in this phase; these tests pin the plumbing itself.
//!
//! One test function: the parsed-file count is a process-wide
//! counter, and scenarios must read it without another scenario's
//! scan landing in between.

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

/// The tree pass parses only prefiltered candidate files: a file
/// the prefilter kept reaches the parser, a file no rule can match
/// never does, a bucket without a grammar keeps its regex findings,
/// and an unparsable file falls back to "no opinion" - the regex
/// result stands untouched in every case.
#[test]
fn the_tree_pass_is_gated_and_falls_back() {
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
