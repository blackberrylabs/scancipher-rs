//! Catalog corpus: the systematic API matrix of the ten language
//! buckets, written from knowledge of each ecosystem's standard
//! library and main crypto libraries - the spellings, factory
//! strings, provider classes and seeding calls the rules must
//! cover, with the safe neighbors (SHA-256, HMAC-SHA256, AES-GCM
//! with a random nonce, CSPRNGs, log and comment mentions) as clean
//! lines. Unlike the blind and hold-out corpora this one is a
//! development gate: it runs with the suite and asserts.
//!
//! A finding matches an expect when file, line and category agree;
//! every category must reach the recall floor and no clean line may
//! carry any finding. The corpus deliberately includes the shapes
//! only the syntax-tree pass can see (a multi-line call argument,
//! a key reused as an IV, a next-line initializer, a wrapper's
//! generator call), so the gate runs with the `tree` feature on -
//! the default - and stays out of the regex-only build, like the
//! other tree-corpus tests.

#![cfg(feature = "tree")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

/// Recall floor every category must reach.
const RECALL_THRESHOLD: f64 = 0.98;
/// Clean lines that may carry a finding: none.
const CLEAN_FLAGGED_MAX: usize = 0;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/catalog")
}

const LANGUAGES: [&str; 10] = ["py", "js", "java", "kt", "go", "rs", "cs", "c", "php", "rb"];

/// The language directory of a corpus file, or None for files that
/// are not part of a language bucket (labels.toml itself).
fn language_of(file: &str) -> Option<&'static str> {
    let first = file.split('/').next()?;
    LANGUAGES
        .iter()
        .find(|language| **language == first)
        .copied()
}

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
    algorithm: String,
}

#[derive(Deserialize)]
struct Clean {
    file: String,
    line: u32,
}

#[test]
fn catalog_recall_and_clean_lines() {
    let root = corpus_path();
    let report = scan_repo(&root, &ScanOptions::default()).expect("the corpus scans");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");

    // Findings as (file, line, category), plus the categories seen
    // at each (file, line) for the false-positive diagnostics.
    let mut found: BTreeSet<(String, u32, String)> = BTreeSet::new();
    let mut categories_at: BTreeMap<(String, u32), BTreeSet<String>> = BTreeMap::new();
    for item in &report.items {
        let Location::Code { file, line, .. } = &item.location else {
            continue;
        };
        if language_of(file).is_none() {
            continue;
        }
        found.insert((file.clone(), *line, item.category.clone()));
        categories_at
            .entry((file.clone(), *line))
            .or_default()
            .insert(item.category.clone());
    }

    let mut matched_by_category: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut matched_by_language: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut missed: Vec<&Expect> = Vec::new();
    let mut matched_total = 0usize;
    for expect in &labels.expect {
        let language =
            language_of(&expect.file).expect("expect files live in a language directory");
        let matched = found.contains(&(expect.file.clone(), expect.line, expect.category.clone()));
        let category = matched_by_category
            .entry(expect.category.as_str())
            .or_insert((0, 0));
        category.1 += 1;
        let language = matched_by_language.entry(language).or_insert((0, 0));
        language.1 += 1;
        if matched {
            category.0 += 1;
            language.0 += 1;
            matched_total += 1;
        } else {
            missed.push(expect);
        }
    }
    missed.sort_by_key(|expect| (&expect.file, expect.line, &expect.category));

    // Clean lines that carry any finding are false positives.
    let mut flagged: Vec<(&Clean, &BTreeSet<String>)> = Vec::new();
    for clean in &labels.clean {
        if let Some(categories) = categories_at.get(&(clean.file.clone(), clean.line)) {
            flagged.push((clean, categories));
        }
    }
    flagged.sort_by_key(|(clean, _)| (&clean.file, clean.line));

    let percent = |matched: usize, total: usize| -> f64 {
        if total == 0 {
            0.0
        } else {
            (matched as f64) / (total as f64) * 100.0
        }
    };

    println!(
        "=== catalog corpus: {} expect, {} clean ===",
        labels.expect.len(),
        labels.clean.len()
    );
    println!(
        "overall recall: {}/{} ({:.1}%)",
        matched_total,
        labels.expect.len(),
        percent(matched_total, labels.expect.len())
    );
    println!(
        "clean lines flagged: {}/{}",
        flagged.len(),
        labels.clean.len()
    );

    println!();
    println!("recall per category:");
    let mut categories: Vec<&str> = matched_by_category.keys().copied().collect();
    categories.sort();
    for category in &categories {
        let (matched, total) = matched_by_category[category];
        println!(
            "  {:<22} {:>3}/{} ({:.1}%)",
            category,
            matched,
            total,
            percent(matched, total)
        );
    }

    println!();
    println!("recall per language:");
    let mut languages: Vec<&str> = matched_by_language.keys().copied().collect();
    languages.sort();
    for language in &languages {
        let (matched, total) = matched_by_language[language];
        println!(
            "  {:<6} {:>3}/{} ({:.1}%)",
            language,
            matched,
            total,
            percent(matched, total)
        );
    }

    if !missed.is_empty() {
        println!();
        println!("missed expects ({}):", missed.len());
        for expect in &missed {
            println!(
                "  {}:{} [{}] {}",
                expect.file, expect.line, expect.category, expect.algorithm
            );
        }
    }
    if !flagged.is_empty() {
        println!();
        println!("flagged clean lines ({}):", flagged.len());
        for (clean, categories) in &flagged {
            let joined: Vec<&str> = categories.iter().map(String::as_str).collect();
            println!(
                "  {}:{} flagged as {}",
                clean.file,
                clean.line,
                joined.join(", ")
            );
        }
    }

    // The gates: overall recall, per-category recall, clean lines.
    assert!(
        matched_total as f64 / labels.expect.len() as f64 >= RECALL_THRESHOLD,
        "overall recall is {:.1}%, below the {:.0}% floor",
        percent(matched_total, labels.expect.len()),
        RECALL_THRESHOLD * 100.0
    );
    for category in &categories {
        let (matched, total) = matched_by_category[category];
        let recall = matched as f64 / total as f64;
        assert!(
            recall >= RECALL_THRESHOLD,
            "recall of category {category} is {recall:.2}, below {RECALL_THRESHOLD:.2}"
        );
    }
    assert!(
        flagged.is_empty(),
        "{} clean lines flagged, above the maximum of {CLEAN_FLAGGED_MAX}",
        flagged.len()
    );
}
