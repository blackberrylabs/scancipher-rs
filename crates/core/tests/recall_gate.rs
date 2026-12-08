//! The CI gate of the recall measurements: the `recall_*` runs only
//! print and are ignored, so this one holds the default engine to the
//! numbers it reaches today on three development corpora. A change
//! that loses an expected line or flags another clean line fails
//! here; raise a bound when a change improves it.

#![cfg(feature = "tree")]

use std::collections::BTreeSet;
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

#[derive(Deserialize)]
struct Labels {
    expect: Vec<Expect>,
    #[serde(default)]
    clean: Vec<Clean>,
}

/// The labels name a category, or a rule.
#[derive(Deserialize)]
struct Expect {
    file: String,
    line: u32,
    category: Option<String>,
    rule: Option<String>,
}

#[derive(Deserialize)]
struct Clean {
    file: String,
    line: u32,
}

/// (expected lines found, clean lines flagged).
fn measure(corpus: &str) -> (usize, usize) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus")
        .join(corpus);
    let report = scan_repo(&root, &ScanOptions::default()).expect("the corpus scans");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");
    let mut found: BTreeSet<(&str, u32, &str)> = BTreeSet::new();
    let mut lines: BTreeSet<(&str, u32)> = BTreeSet::new();
    for item in &report.items {
        if let Location::Code { file, line, .. } = &item.location {
            found.insert((file, *line, &item.category));
            found.insert((file, *line, &item.rule_id));
            lines.insert((file, *line));
        }
    }
    let matched = labels
        .expect
        .iter()
        .filter(|expect| {
            let wanted = expect.category.as_ref().or(expect.rule.as_ref());
            wanted.is_some_and(|wanted| found.contains(&(&expect.file, expect.line, wanted)))
        })
        .count();
    let flagged = labels
        .clean
        .iter()
        .filter(|clean| lines.contains(&(clean.file.as_str(), clean.line)))
        .count();
    (matched, flagged)
}

#[test]
fn recall_and_clean_lines_do_not_regress() {
    // (corpus, expected lines found, clean lines flagged).
    for (corpus, found, flagged) in [("labeled", 32, 0), ("holdout", 129, 0), ("blind4", 301, 4)] {
        let (matched, noisy) = measure(corpus);
        assert!(
            matched >= found,
            "{corpus}: {matched} expected lines found, {found} before"
        );
        assert!(
            noisy <= flagged,
            "{corpus}: {noisy} clean lines flagged, {flagged} before"
        );
    }
}
