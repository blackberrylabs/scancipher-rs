//! Sink-provenance union measurement harness
//! (docs/arbitration-sink-provenance.md). Ignored: it runs on demand
//! over a corpus root, taking its configuration from the
//! environment, and prints the arbitration's tables:
//!
//! ```text
//! SINK_MEASURE_CORPUS=<dir>  measure CUR, P and CUR+P on the corpus
//! SINK_MEASURE_LIST=1        list every item CUR+P adds over CUR, with excerpt
//! SINK_MEASURE_PERF=<dir>    perf mode: best-of-3 wall time, SINK_MEASURE_JOBS=n
//! ```
//!
//! CUR+P is the default engine plus the feature (`scan_repo` built
//! with `sink-proto`): the regex rules, the tree pass and the token
//! layer union the sink layer. CUR is the same report restricted to
//! its non-`SINK-` items - the engine exactly, because the sink
//! layer never removes or moves an engine item: a sink finding that
//! lands on a line an engine item of the same category already
//! reports collapses onto it, the engine item standing. P is the
//! `SINK-` items alone, over the same gated file set. Recall matches
//! an expect when file, line and category agree; a finding on a
//! clean line is a false positive.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use scancipher_core::models::Location;
use scancipher_core::rules::load_rules;
use scancipher_core::scan::{ScanOptions, scan_repo};
use serde::Deserialize;

#[derive(Deserialize)]
struct Labels {
    expect: Vec<Expect>,
    #[serde(default)]
    clean: Vec<Clean>,
}

#[derive(Deserialize)]
struct Expect {
    file: String,
    line: u32,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
}

#[derive(Deserialize)]
struct Clean {
    file: String,
    line: u32,
}

/// One finding reduced to its measurement slot plus display fields.
#[derive(Clone)]
struct Item {
    file: String,
    line: u32,
    category: String,
    algorithm: String,
    rule_id: String,
    excerpt: String,
}

impl Item {
    fn slot(&self) -> (String, u32, String) {
        (self.file.clone(), self.line, self.category.clone())
    }
}

/// The report items of one scan, split into CUR (the engine: regex,
/// tree and token items) and P (the sink layer's items).
fn items(root: &Path, jobs: usize) -> (Vec<Item>, Vec<Item>) {
    let options = ScanOptions {
        jobs,
        progress: None,
    };
    let report = scan_repo(root, &options).expect("the corpus scans");
    let mut cur = Vec::new();
    let mut p = Vec::new();
    for item in &report.items {
        let Location::Code { file, line, .. } = &item.location else {
            continue;
        };
        let entry = Item {
            file: file.clone(),
            line: *line,
            category: item.category.clone(),
            algorithm: item.algorithm.clone(),
            rule_id: item.rule_id.clone(),
            excerpt: item
                .evidence
                .as_ref()
                .map(|e| match e {
                    scancipher_core::models::Evidence::Pattern { excerpt } => excerpt.clone(),
                    scancipher_core::models::Evidence::Secret { kind, .. } => kind.clone(),
                })
                .unwrap_or_default(),
        };
        if item.rule_id.starts_with("SINK-") {
            p.push(entry);
        } else {
            cur.push(entry);
        }
    }
    (cur, p)
}

/// The category of a labeled-corpus expect: the labels file names
/// rules, not categories, for some corpora; map through the rules.
fn category_of_rule(rules: &BTreeMap<String, String>, rule: &str) -> String {
    rules.get(rule).cloned().unwrap_or_default()
}

fn measure_corpus(root: &Path, list: bool) {
    let (cur, p) = items(root, 0);
    let mut union = cur.clone();
    union.extend(p.iter().cloned());
    let cur_slots: BTreeSet<_> = cur.iter().map(Item::slot).collect();
    let added: Vec<&Item> = union
        .iter()
        .filter(|item| !cur_slots.contains(&item.slot()))
        .collect();

    println!("=== corpus {} ===", root.display());
    println!(
        "total items: CUR {}  P {}  CUR+P {}",
        cur.len(),
        p.len(),
        union.len()
    );

    // Labels, when the corpus has them.
    let labels_path = root.join("labels.toml");
    if labels_path.exists() {
        let raw = std::fs::read_to_string(&labels_path).expect("labels.toml reads");
        let labels: Labels = toml::from_str(&raw).expect("labels.toml parses");
        let rule_categories: BTreeMap<String, String> = load_rules()
            .expect("rules load")
            .into_iter()
            .map(|rule| (rule.id, rule.category))
            .collect();
        let expects: Vec<(String, u32, String, String)> = labels
            .expect
            .iter()
            .map(|expect| {
                let category = expect
                    .category
                    .clone()
                    .or_else(|| {
                        expect
                            .rule
                            .as_ref()
                            .map(|r| category_of_rule(&rule_categories, r))
                    })
                    .unwrap_or_default();
                (
                    expect.file.clone(),
                    expect.line,
                    category,
                    expect.algorithm.clone().unwrap_or_default(),
                )
            })
            .collect();
        for (name, measured) in [("CUR", &cur), ("P", &p), ("CUR+P", &union)] {
            let slots: BTreeSet<_> = measured.iter().map(Item::slot).collect();
            let mut by_category: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            let mut matched = 0usize;
            let mut missed: Vec<&(String, u32, String, String)> = Vec::new();
            for expect in &expects {
                let hit = slots.contains(&(expect.0.clone(), expect.1, expect.2.clone()));
                matched += hit as usize;
                by_category
                    .entry(expect.2.clone())
                    .or_insert((0, 0))
                    .1 += 1;
                if hit {
                    by_category.get_mut(&expect.2).unwrap().0 += 1;
                } else {
                    missed.push(expect);
                }
            }
            let clean_flagged: Vec<&Clean> = labels
                .clean
                .iter()
                .filter(|clean| {
                    measured
                        .iter()
                        .any(|item| item.file == clean.file && item.line == clean.line)
                })
                .collect();
            println!(
                "\n[{name}] recall {}/{} ({:.1}%), clean lines flagged {}/{}",
                matched,
                expects.len(),
                matched as f64 / expects.len().max(1) as f64 * 100.0,
                clean_flagged.len(),
                labels.clean.len(),
            );
            println!("[{name}] recall per category:");
            for (category, (hit, total)) in &by_category {
                if *total > 0 {
                    println!(
                        "    {:<24} {:>3}/{} ({:.1}%)",
                        category,
                        hit,
                        total,
                        *hit as f64 / *total as f64 * 100.0
                    );
                }
            }
            println!("[{name}] missed expects ({}):", missed.len());
            for expect in &missed {
                println!("    {}:{} [{}] {}", expect.0, expect.1, expect.2, expect.3);
            }
            println!("[{name}] flagged clean lines ({}):", clean_flagged.len());
            for clean in &clean_flagged {
                let categories: Vec<&str> = measured
                    .iter()
                    .filter(|item| item.file == clean.file && item.line == clean.line)
                    .map(|item| item.category.as_str())
                    .collect();
                println!(
                    "    {}:{} flagged as {}",
                    clean.file,
                    clean.line,
                    categories.join(", ")
                );
            }
        }
    }

    if list {
        println!("\nitems CUR+P adds over CUR ({}):", added.len());
        for item in &added {
            println!(
                "    {}:{} [{}] {} ({}) -- {}",
                item.file, item.line, item.category, item.algorithm, item.rule_id, item.excerpt
            );
        }
    }
}

fn best_of_three(mut run: impl FnMut() -> usize) -> std::time::Duration {
    let mut best = std::time::Duration::MAX;
    for _ in 0..3 {
        let start = Instant::now();
        let count = run();
        let elapsed = start.elapsed();
        println!("    run: {:.3} s ({} items)", elapsed.as_secs_f64(), count);
        if elapsed < best {
            best = elapsed;
        }
    }
    best
}

fn perf_mode(root: &Path, jobs: usize) {
    let jobs_label = if jobs == 0 {
        "default".to_string()
    } else {
        jobs.to_string()
    };
    println!(
        "=== perf corpus {} (jobs {}) ===",
        root.display(),
        jobs_label
    );
    let union = best_of_three(|| {
        let (cur, p) = items(root, jobs);
        cur.len() + p.len()
    });
    println!("CUR+P (union scan_repo): {:.3} s best of 3", union.as_secs_f64());
}

#[test]
#[ignore = "the CUR/P/CUR+P measurement of the sink union, run on demand"]
fn measure() {
    if let Ok(root) = std::env::var("SINK_MEASURE_PERF") {
        let jobs = std::env::var("SINK_MEASURE_JOBS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        perf_mode(Path::new(&root), jobs);
        return;
    }
    let Ok(root) = std::env::var("SINK_MEASURE_CORPUS") else {
        println!("set SINK_MEASURE_CORPUS or SINK_MEASURE_PERF");
        return;
    };
    let list = std::env::var("SINK_MEASURE_LIST").is_ok_and(|value| value != "0");
    measure_corpus(Path::new(&root), list);
    let _ = PathBuf::new();
}
