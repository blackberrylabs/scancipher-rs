//! The CI gate of the recall measurements: the `recall_*` runs only
//! print and are ignored, so this one holds the engine to the numbers
//! it reaches today on three development corpora, in the default build
//! and with the `sink` layer. A change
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

/// A label names a category, whatever rule reports it; the `labeled`
/// corpus names a rule instead.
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
    let mut categories: BTreeSet<(&str, u32, &str)> = BTreeSet::new();
    let mut rules: BTreeSet<(&str, u32, &str)> = BTreeSet::new();
    let mut lines: BTreeSet<(&str, u32)> = BTreeSet::new();
    for item in &report.items {
        if let Location::Code { file, line, .. } = &item.location {
            categories.insert((file, *line, &item.category));
            rules.insert((file, *line, &item.rule_id));
            lines.insert((file, *line));
        }
    }
    let matched = labels
        .expect
        .iter()
        .filter(|expect| {
            let (found, wanted) = match &expect.category {
                Some(category) => (&categories, Some(category)),
                None => (&rules, expect.rule.as_ref()),
            };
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

/// (corpus, expected lines found, clean lines flagged).
fn hold(bounds: &[(&str, usize, usize)]) {
    for &(corpus, found, flagged) in bounds {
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

// The bounds follow the labels relabeled on 2026-12-08 to the line
// that introduces a weakness (docs/arbitration-anchoring.md). Without
// `sink`, blind4 went from 301 to 302: the token layer now reads the
// named seed of `py/etl_signer.py` on its constant. With it, the four
// relabeled blind4 seeds are found on their new lines, so 340 stays.
#[cfg(not(feature = "sink"))]
#[test]
fn recall_and_clean_lines_do_not_regress() {
    hold(&[("labeled", 32, 0), ("holdout", 129, 0), ("blind4", 302, 4)]);
}

#[cfg(feature = "sink")]
#[test]
fn recall_and_clean_lines_do_not_regress_with_the_sink_layer() {
    hold(&[("labeled", 32, 0), ("holdout", 130, 0), ("blind4", 340, 4)]);
}
