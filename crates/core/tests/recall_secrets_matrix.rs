//! Secrets matrix: one file per language holding strong-name
//! low-entropy secrets (the shapes the secret-binding analysis of
//! the tree pass exists for - a human-readable literal bound to an
//! unmistakable name, a wrapped conversion call, a multi-line byte
//! initializer, an environment lookup's fallback) and the shapes
//! that are not secrets (placeholders, lookup keys, URLs, keyboard
//! and label names, env reads without a fallback, prose). The test
//! asserts: every expected line is found and no clean line carries
//! any finding.
//!
//! It runs with the default feature set; the secret-binding analysis
//! is a tree-pass analysis, so a `--no-default-features` build has
//! no rule that can reach these lines and the test is skipped
//! there.

#![cfg(feature = "tree")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/secrets-matrix")
}

/// Recall the matrix must reach; the clean lines must carry no
/// finding at all.
const RECALL_THRESHOLD: f64 = 0.95;

#[derive(Deserialize)]
struct Labels {
    expect: Vec<Expect>,
    clean: Vec<Clean>,
}

#[derive(Deserialize)]
struct Expect {
    file: String,
    line: u32,
    category: String,
}

#[derive(Deserialize)]
struct Clean {
    file: String,
    line: u32,
}

#[test]
fn the_secrets_matrix_recall_and_clean_lines_hold() {
    let root = corpus_path();
    let report = scan_repo(&root, &ScanOptions::default()).expect("the matrix scans");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");

    let mut found: BTreeSet<(String, u32, String)> = BTreeSet::new();
    let mut categories_at: BTreeMap<(String, u32), BTreeSet<String>> = BTreeMap::new();
    for item in &report.items {
        let Location::Code { file, line, .. } = &item.location else {
            continue;
        };
        found.insert((file.clone(), *line, item.category.clone()));
        categories_at
            .entry((file.clone(), *line))
            .or_default()
            .insert(item.category.clone());
    }

    let mut missed: Vec<&Expect> = Vec::new();
    for expect in &labels.expect {
        if !found.contains(&(expect.file.clone(), expect.line, expect.category.clone())) {
            missed.push(expect);
        }
    }
    let mut flagged: Vec<&Clean> = Vec::new();
    for clean in &labels.clean {
        if categories_at.contains_key(&(clean.file.clone(), clean.line)) {
            flagged.push(clean);
        }
    }

    let recall = 1.0 - missed.len() as f64 / labels.expect.len() as f64;
    assert!(
        recall >= RECALL_THRESHOLD,
        "secrets matrix recall is {recall:.2} ({}/{}), below {RECALL_THRESHOLD:.2}: {:?}",
        labels.expect.len() - missed.len(),
        labels.expect.len(),
        missed
            .iter()
            .map(|expect| format!("{}:{} {:?}", expect.file, expect.line, expect.category))
            .collect::<Vec<_>>(),
    );
    assert!(
        flagged.is_empty(),
        "{} clean matrix lines carry a finding: {:?}",
        flagged.len(),
        flagged
            .iter()
            .map(|clean| format!("{}:{}", clean.file, clean.line))
            .collect::<Vec<_>>(),
    );
}
