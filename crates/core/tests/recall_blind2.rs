//! Second blind evaluation corpus: an independently written set, run
//! once the rules are frozen. The corpus and its labels were produced
//! without consulting the rules or any earlier corpus; this test is
//! the only place the numbers are computed. It prints only:
//!
//! cargo test -p scancipher-core --test recall_blind2 -- --ignored --nocapture
//!
//! A finding matches an expect when file, line and category agree.
//! Clean entries name lines that must not carry any finding at all;
//! a finding on one is a false positive and lowers the printed
//! precision. Findings outside the language directories (the labels
//! file itself) are not part of the measurement.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/blind2")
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
#[ignore = "the blind2 corpus is a final published recall number; run manually after the rules freeze, prints only"]
fn recall_on_the_blind2_corpus() {
    let root = corpus_path();
    let report = scan_repo(&root, &ScanOptions::default()).expect("the corpus scans");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");

    // Findings as (file, line, category), plus the categories seen at
    // each (file, line) for the false-positive diagnostics.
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
    let mut flagged_by_language: BTreeMap<&str, usize> = BTreeMap::new();
    let mut clean_by_language: BTreeMap<&str, usize> = BTreeMap::new();
    for clean in &labels.clean {
        let language = language_of(&clean.file).expect("clean files live in a language directory");
        *clean_by_language.entry(language).or_default() += 1;
        if let Some(categories) = categories_at.get(&(clean.file.clone(), clean.line)) {
            *flagged_by_language.entry(language).or_default() += 1;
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
        "=== blind2 corpus: {} expect, {} clean ===",
        labels.expect.len(),
        labels.clean.len()
    );
    println!(
        "files scanned: {}, findings in language dirs: {}",
        report.files_scanned,
        found.len()
    );
    println!(
        "overall recall: {}/{} ({:.1}%)",
        matched_total,
        labels.expect.len(),
        percent(matched_total, labels.expect.len())
    );
    let precision = if labels.clean.is_empty() {
        0.0
    } else {
        100.0 - percent(flagged.len(), labels.clean.len())
    };
    println!(
        "precision on clean lines: {}/{} untouched ({:.1}%)",
        labels.clean.len() - flagged.len(),
        labels.clean.len(),
        precision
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
        let flagged = flagged_by_language.get(language).copied().unwrap_or(0);
        let clean = clean_by_language.get(language).copied().unwrap_or(0);
        println!(
            "  {:<6} expect {:>3}/{} ({:.1}%)   clean flagged {}/{}",
            language,
            matched,
            total,
            percent(matched, total),
            flagged,
            clean
        );
    }

    println!();
    println!("missed expects ({}):", missed.len());
    for expect in &missed {
        println!(
            "  {}:{} [{}] {}",
            expect.file, expect.line, expect.category, expect.algorithm
        );
    }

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
