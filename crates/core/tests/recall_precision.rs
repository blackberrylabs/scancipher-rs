//! Recall and precision, measured per category on the labeled corpus:
//! the phase 2 exit criteria (recall >= 90%, precision >= 85%). The
//! to-confirm hint (CBC-NO-MAC) is excluded from both sides; every
//! other finding on the corpus must be labeled, so any noise fails
//! precision, not just recall.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::rules::load_rules;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

/// Rules that only produce cross-file hints, never counted as
/// findings for the thresholds.
const TO_CONFIRM_RULES: &[&str] = &["CBC-NO-MAC"];

const RECALL_THRESHOLD: f64 = 0.9;
const PRECISION_THRESHOLD: f64 = 0.85;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/labeled")
}

#[derive(Deserialize)]
struct Labels {
    expect: Vec<Expect>,
}

#[derive(Deserialize)]
struct Expect {
    file: String,
    rule: String,
    line: u32,
}

#[test]
fn recall_and_precision_by_category_meet_the_phase_2_thresholds() {
    let report = scan_repo(&corpus_path(), &ScanOptions::default()).expect("corpus scans");
    let labels: Labels =
        toml::from_str(&std::fs::read_to_string(corpus_path().join("labels.toml")).unwrap())
            .unwrap();
    let category_of: HashMap<String, String> = load_rules()
        .expect("rules load")
        .into_iter()
        .map(|r| (r.id.clone(), r.category.clone()))
        .collect();

    type Key = (String, String, u32);
    let key_of =
        |file: &str, rule: &str, line: u32| -> Key { (file.to_string(), rule.to_string(), line) };
    let finding_key = |item: &scancipher_core::models::CryptoItem| -> Option<Key> {
        match &item.location {
            Location::Code { file, line, .. } => Some(key_of(file, &item.rule_id, *line)),
            Location::Network { .. } => None,
        }
    };

    // Expected findings, to-confirm rules excluded.
    let expected: HashSet<Key> = labels
        .expect
        .iter()
        .filter(|e| !TO_CONFIRM_RULES.contains(&e.rule.as_str()))
        .map(|e| key_of(&e.file, &e.rule, e.line))
        .collect();
    assert!(
        !expected.is_empty(),
        "the labeled corpus must carry expectations"
    );

    // Findings, to-confirm rules excluded.
    let findings: Vec<Key> = report
        .items
        .iter()
        .filter(|i| !TO_CONFIRM_RULES.contains(&i.rule_id.as_str()))
        .filter_map(finding_key)
        .collect();
    let findings_set: HashSet<Key> = findings.iter().cloned().collect();

    // Recall per category: every family represented in the labels
    // must be found in at least 90% of its expected occurrences.
    let mut by_category_total: HashMap<String, u32> = HashMap::new();
    let mut by_category_found: HashMap<String, u32> = HashMap::new();
    for key in &expected {
        let (_, rule, _) = key;
        let category = category_of
            .get(rule)
            .unwrap_or_else(|| panic!("rule {rule} of the labels is not in the rule set"));
        *by_category_total.entry(category.clone()).or_default() += 1;
        if findings_set.contains(key) {
            *by_category_found.entry(category.clone()).or_default() += 1;
        }
    }
    let mut measured: Vec<(String, f64)> = Vec::new();
    for (category, total) in &by_category_total {
        let found = by_category_found.get(category).copied().unwrap_or(0);
        let recall = found as f64 / *total as f64;
        measured.push((category.clone(), recall));
    }
    measured.sort_by(|a, b| a.0.cmp(&b.0));
    for (category, recall) in &measured {
        assert!(
            *recall >= RECALL_THRESHOLD,
            "recall of category {category} is {:.2}, below {RECALL_THRESHOLD:.2}",
            recall
        );
    }

    // Precision: every finding on the labeled corpus must be labeled.
    // An unlabeled finding is noise and fails the threshold outright.
    let unexpected: Vec<&Key> = findings_set
        .iter()
        .filter(|k| !expected.contains(*k))
        .collect();
    assert!(
        unexpected.is_empty(),
        "unlabeled findings on the labeled corpus (noise, precision below {:.2}): {unexpected:?}",
        PRECISION_THRESHOLD
    );
}
