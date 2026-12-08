//! Coverage gate of the algorithm reference
//! (`crates/core/data/algorithms.toml`, docs/algorithm-reference.md):
//! the reference is the single source of truth, so every spelling it
//! lists is either reported by the scanner or recorded, with its
//! reason, in `reference_coverage_allow.toml`. The gate scans
//! `corpus/reference-aliases`, the corpus generated from the table by
//! `scripts/make_reference_alias_corpus.py`, and it is a ratchet:
//!
//! - an alias outside the allow list that is not reported fails (a
//!   regression, or a new alias nothing detects);
//! - an allow-listed alias that is reported fails (the list shrinks);
//! - a row with expect lines and no reported alias at all fails,
//!   unless the allow list names the row;
//! - a row or alias of the table that the corpus does not carry fails
//!   (the corpus was not regenerated).
//!
//! An alias counts as reported when its line carries a finding of the
//! labeled category whose `algorithm` names the row: equal to the
//! row's canonical name or to one of its aliases, in any ecosystem,
//! after [`normalized`]. A finding that only names the mode, a family,
//! a component or another algorithm does not count. The contract is
//! "detected by something that names this algorithm", not "by this
//! rule": the gate stays green when one rule disappears and another
//! still reports the line under a name of the row. The aliases the corpus labels clean are sound
//! algorithms that must stay silent (precision, pinned by
//! `reference_aliases.rs`); only an `ok` row may consist of those
//! alone. The token layer is part of the expected coverage, so the
//! gate is compiled with the `tree` feature only.

#![cfg(feature = "tree")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use scancipher_core::models::Location;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

const TABLE: &str = include_str!("../data/algorithms.toml");
const ALLOW: &str = include_str!("reference_coverage_allow.toml");

#[derive(Deserialize)]
struct Table {
    algorithm: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    canonical: String,
    category: String,
    #[serde(default)]
    aliases: BTreeMap<String, Vec<String>>,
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
    ecosystem: String,
    alias: String,
}

#[derive(Deserialize)]
struct Clean {
    ecosystem: String,
    alias: String,
}

#[derive(Deserialize)]
struct Allow {
    unreached_rows: BTreeMap<String, String>,
    group: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    reason: String,
    aliases: Vec<String>,
}

/// The comparison form of an algorithm name: ASCII letters and digits
/// in lower case, plus the `+` that distinguishes `SPHINCS+`. Case,
/// spaces and separators (`-`, `_`, `.`, `/`, `:`) carry no meaning
/// here (`SHA-1`, `sha1`). Whole names are compared, never substrings:
/// `ECC` does not name `secp256r1`, nor `ML-KEM` `ML-KEM-512`.
fn normalized(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The `ecosystem:alias` key of the allow list and of the messages.
fn key(ecosystem: &str, alias: &str) -> String {
    format!("{ecosystem}:{alias}")
}

#[test]
fn every_reference_alias_is_reported_or_allow_listed() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/reference-aliases");
    let table: Table = toml::from_str(TABLE).expect("algorithms.toml parses");
    let allow: Allow = toml::from_str(ALLOW).expect("reference_coverage_allow.toml parses");
    let labels: Labels = toml::from_str(
        &std::fs::read_to_string(root.join("labels.toml")).expect("labels.toml reads"),
    )
    .expect("labels.toml parses");

    let mut problems: Vec<String> = Vec::new();

    for (row, reason) in &allow.unreached_rows {
        assert!(
            !reason.trim().is_empty() && !reason.contains('\n'),
            "unreached_rows.{row} carries a one-line reason"
        );
    }

    let mut allowed: BTreeSet<&str> = BTreeSet::new();
    for group in &allow.group {
        assert!(
            !group.reason.trim().is_empty() && !group.reason.contains('\n'),
            "every allow-list group carries a one-line reason"
        );
        for alias in &group.aliases {
            if !allowed.insert(alias) {
                problems.push(format!("allow-listed twice: {alias}"));
            }
        }
    }

    let report = scan_repo(&root, &ScanOptions::default()).expect("the corpus scans");
    // The algorithm names reported per (file, line, category).
    let mut found: BTreeMap<(&str, u32, &str), BTreeSet<String>> = BTreeMap::new();
    for item in &report.items {
        if let Location::Code { file, line, .. } = &item.location {
            found
                .entry((file.as_str(), *line, item.category.as_str()))
                .or_default()
                .insert(normalized(&item.algorithm));
        }
    }
    // The names of each row: its canonical and all its aliases.
    let names: BTreeMap<&str, BTreeSet<String>> = table
        .algorithm
        .iter()
        .map(|row| {
            let names = std::iter::once(&row.canonical)
                .chain(row.aliases.values().flatten())
                .map(|name| normalized(name))
                .collect();
            (row.canonical.as_str(), names)
        })
        .collect();

    // One verdict per alias: reported when all its expect lines are.
    let mut reported: BTreeMap<String, bool> = BTreeMap::new();
    let mut rows: BTreeMap<&str, bool> = BTreeMap::new();
    for expect in &labels.expect {
        let row_names = names.get(expect.algorithm.as_str());
        let hit = found
            .get(&(expect.file.as_str(), expect.line, expect.category.as_str()))
            .zip(row_names)
            .is_some_and(|(reported, row)| !reported.is_disjoint(row));
        *reported
            .entry(key(&expect.ecosystem, &expect.alias))
            .or_insert(true) &= hit;
        *rows.entry(expect.algorithm.as_str()).or_insert(false) |= hit;
    }

    for (alias, hit) in &reported {
        match (*hit, allowed.contains(alias.as_str())) {
            (false, false) => problems.push(format!("not reported: {alias}")),
            (true, true) => problems.push(format!(
                "now reported, delete it from the allow list: {alias}"
            )),
            _ => {}
        }
    }
    for alias in &allowed {
        if !reported.contains_key(*alias) {
            problems.push(format!(
                "allow-listed but not an expect line of the corpus: {alias}"
            ));
        }
    }
    for (row, hit) in &rows {
        match (*hit, allow.unreached_rows.contains_key(*row)) {
            (false, false) => problems.push(format!("row with no reported alias: {row}")),
            (true, true) => problems.push(format!(
                "row now reached, delete it from unreached_rows: {row}"
            )),
            _ => {}
        }
    }
    for row in allow.unreached_rows.keys() {
        if !rows.contains_key(row.as_str()) {
            problems.push(format!("unreached_rows names no row of the corpus: {row}"));
        }
    }

    // The corpus carries the whole table: a row or alias added to the
    // reference cannot slip past the gate unmeasured.
    let carried: BTreeSet<String> = labels
        .expect
        .iter()
        .map(|e| key(&e.ecosystem, &e.alias))
        .chain(labels.clean.iter().map(|c| key(&c.ecosystem, &c.alias)))
        .collect();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    for row in &table.algorithm {
        let aliases: Vec<String> = row
            .aliases
            .iter()
            .flat_map(|(ecosystem, aliases)| aliases.iter().map(|a| key(ecosystem, a)))
            .collect();
        if aliases.is_empty() {
            problems.push(format!("row with no alias at all: {}", row.canonical));
        }
        if row.category != "ok" && !rows.contains_key(row.canonical.as_str()) {
            problems.push(format!("row absent from the corpus: {}", row.canonical));
        }
        for alias in aliases {
            if !carried.contains(&alias) {
                problems.push(format!("alias absent from the corpus: {alias}"));
            } else if row.category != "ok" && !reported.contains_key(&alias) {
                problems.push(format!("alias without an expect line: {alias}"));
            }
            listed.insert(alias);
        }
    }
    for alias in reported.keys() {
        if !listed.contains(alias) {
            problems.push(format!("corpus alias no longer in the reference: {alias}"));
        }
    }

    assert!(
        problems.is_empty(),
        "reference coverage gate (docs/algorithm-reference.md; after a reference change, \
         run scripts/make_reference_alias_corpus.py):\n  {}",
        problems.join("\n  ")
    );
}
