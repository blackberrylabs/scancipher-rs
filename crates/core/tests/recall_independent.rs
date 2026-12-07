//! Recall measured on the independent corpus: files written from
//! knowledge of how real code calls crypto APIs, not from the
//! scanner's rules (corpus/recall). The labels carry a category per
//! expected line; a finding matches when file, line and category
//! agree. Clean entries name lines that must not be flagged at all.
//!
//! This is a gate: every category must reach 90% recall and at most
//! two clean lines may be flagged overall. A small set of labels is
//! declared out of scope (`OUT_OF_SCOPE` below) and excluded from
//! the denominators: each describes a property a line-oriented
//! pattern engine cannot establish without a rule that would also
//! flag correct code (an import binding, a variable's declared
//! type, or a literal below the entropy gate the secret heuristic
//! is built on). The list is explicit, with a reason per entry, so
//! the arbitration can revisit each one; chasing them would mean
//! trading the clean-line budget for recall.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/recall")
}

/// Recall every category must reach, and the maximum number of clean
/// lines that may carry any finding.
const RECALL_THRESHOLD: f64 = 0.9;
const CLEAN_FLAGGED_MAX: usize = 2;

/// Labels the engine cannot reach soundly, excluded from the
/// recall denominators pending arbitration: (file, line, reason).
/// No rule may exist that fires on these lines without also firing
/// on correct code, so they are measured out rather than chased.
/// The low-entropy secret literals this list once carried were
/// closed by the secret-binding analysis of the tree pass (a
/// strong name bound to a human-readable literal is a finding
/// whatever its entropy) and left the list; what remains are the
/// two properties that analysis cannot establish either: which
/// import a bare name binds to, and the type of a generator behind
/// a use site.
const OUT_OF_SCOPE: &[(&str, u32, &str)] = &[
    (
        "go/tokens.go",
        11,
        "rand.Read is crypto/rand's API too: which import the name binds to is invisible to a line engine, and flagging every rand.Read would fire on the CSPRNG call sites",
    ),
    (
        "c/kdf.cpp",
        21,
        "the mt19937 generator type lives on the declaration line; the use site names only the variable, and flagging every generator() call is not a rule",
    ),
];

/// Labels only the syntax-tree pass reaches: a strong name bound to
/// a human-readable literal is a finding whatever its entropy, so
/// the secret-binding analysis closes them - but the regex-only
/// line engine of a `--no-default-features` build still cannot, and
/// they stay excluded there.
#[cfg(not(feature = "tree"))]
const OUT_OF_SCOPE_WITHOUT_TREE: &[(&str, u32, &str)] = &[
    (
        "py/app_secrets.py",
        5,
        "low-entropy literal (human-chosen JWT signing key) below the 4.5 bits/char gate the secret heuristic deliberately enforces",
    ),
    (
        "c/secrets.c",
        4,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "cs/Secrets.cs",
        6,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "cs/Secrets.cs",
        7,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "go/secrets.go",
        6,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "java/VaultConfig.java",
        5,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "java/VaultConfig.java",
        6,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "js/secrets.ts",
        1,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "js/secrets.ts",
        2,
        "UUID-shaped OAuth secret: 4.06 bits/char, below the entropy gate by design",
    ),
    (
        "kt/Secrets.kt",
        5,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "php/Secrets.php",
        8,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "rb/secrets.rb",
        3,
        "low-entropy literal below the secret rule's entropy gate",
    ),
    (
        "rs/secrets.rs",
        4,
        "low-entropy literal below the secret rule's entropy gate",
    ),
];

/// The effective out-of-scope entries: the permanent list, plus
/// the labels only the tree pass closes when it is not compiled in.
fn out_of_scope_entries() -> &'static [(&'static str, u32, &'static str)] {
    #[cfg(not(feature = "tree"))]
    {
        OUT_OF_SCOPE_WITHOUT_TREE
    }
    #[cfg(feature = "tree")]
    {
        &[]
    }
}

/// True when the expect is declared out of scope.
fn is_out_of_scope(expect: &Expect) -> bool {
    OUT_OF_SCOPE
        .iter()
        .chain(out_of_scope_entries().iter())
        .any(|(file, line, _)| *file == expect.file && *line == expect.line)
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

#[test]
fn recall_on_the_independent_corpus() {
    let root = corpus_path();
    let report = scan_repo(&root, &ScanOptions::default()).expect("the corpus scans");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");

    // Findings as (file, line, category), and the categories seen at
    // each (file, line) for the diagnostics. Findings outside the
    // language directories (the labels file) are not part of the
    // measurement.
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

    // Matching, with per-category and per-language counters. The
    // out-of-scope labels are excluded from every denominator.
    let mut matched_by_category: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut matched_by_language: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut missed: Vec<&Expect> = Vec::new();
    let mut skipped: Vec<&Expect> = Vec::new();
    let mut matched_total = 0usize;
    let mut measured_total = 0usize;
    for expect in &labels.expect {
        if is_out_of_scope(expect) {
            skipped.push(expect);
            continue;
        }
        let language =
            language_of(&expect.file).expect("expect files live in a language directory");
        let matched = found.contains(&(expect.file.clone(), expect.line, expect.category.clone()));
        let category = matched_by_category
            .entry(expect.category.as_str())
            .or_insert((0, 0));
        category.1 += 1;
        let language = matched_by_language.entry(language).or_insert((0, 0));
        language.1 += 1;
        measured_total += 1;
        if matched {
            category.0 += 1;
            language.0 += 1;
            matched_total += 1;
        } else {
            missed.push(expect);
        }
    }
    missed.sort_by_key(|expect| (&expect.file, expect.line, &expect.category));
    skipped.sort_by_key(|expect| (&expect.file, expect.line));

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
        "=== independent recall corpus: {} expect ({} out of scope), {} clean ===",
        labels.expect.len(),
        skipped.len(),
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
        measured_total,
        percent(matched_total, measured_total)
    );
    println!(
        "clean lines flagged: {}/{} ({:.1}%)",
        flagged.len(),
        labels.clean.len(),
        percent(flagged.len(), labels.clean.len())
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
    println!(
        "out of scope labels ({}), excluded from the denominators:",
        skipped.len()
    );
    for expect in &skipped {
        let reason = OUT_OF_SCOPE
            .iter()
            .find(|(file, line, _)| *file == expect.file && *line == expect.line)
            .map(|(_, _, reason)| *reason)
            .unwrap_or("");
        println!(
            "  {}:{} {} ({}): {}",
            expect.file, expect.line, expect.category, expect.algorithm, reason
        );
    }

    println!();
    println!("missed expects ({}):", missed.len());
    for expect in &missed {
        let elsewhere = categories_at
            .get(&(expect.file.clone(), expect.line))
            .map(|categories| {
                let names: Vec<&str> = categories.iter().map(String::as_str).collect();
                format!(", line flagged as [{}]", names.join(", "))
            })
            .unwrap_or_else(|| ", no finding on the line".to_string());
        println!(
            "  {}:{} {} ({}){}",
            expect.file, expect.line, expect.category, expect.algorithm, elsewhere
        );
    }

    println!();
    println!("flagged clean lines ({}):", flagged.len());
    for (clean, categories) in &flagged {
        let names: Vec<&str> = categories.iter().map(String::as_str).collect();
        println!(
            "  {}:{} flagged as [{}]",
            clean.file,
            clean.line,
            names.join(", ")
        );
    }

    // The gates.
    for category in &categories {
        let (matched, total) = matched_by_category[category];
        let recall = matched as f64 / total as f64;
        assert!(
            recall >= RECALL_THRESHOLD,
            "recall of category {category} is {recall:.2}, below {RECALL_THRESHOLD:.2}"
        );
    }
    assert!(
        flagged.len() <= CLEAN_FLAGGED_MAX,
        "{} clean lines flagged, above the maximum of {CLEAN_FLAGGED_MAX}",
        flagged.len()
    );
    // The out-of-scope list must stay honest: every entry must name a
    // real label, and none of them may silently start matching.
    assert_eq!(
        skipped.len(),
        OUT_OF_SCOPE.len() + out_of_scope_entries().len(),
        "the out-of-scope list and the labels it names have drifted"
    );
    for expect in &skipped {
        assert!(
            !found.contains(&(expect.file.clone(), expect.line, expect.category.clone())),
            "out-of-scope label {}:{} now matches; remove it from the list",
            expect.file,
            expect.line
        );
    }
}
