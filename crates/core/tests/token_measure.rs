//! A/B/C measurement harness of the token-semantic arbitration
//! (docs/arbitration-token-semantics.md). Ignored: it runs on demand
//! over a corpus root, taking its configuration from the
//! environment, and prints the arbitration's tables:
//!
//! ```text
//! TOKEN_MEASURE_CORPUS=<dir>  measure A, B and C on the corpus
//! TOKEN_MEASURE_LIST=1        list every item B or C adds, with excerpt
//! TOKEN_MEASURE_PERF=<dir>    perf mode: best-of-3 wall time of A, B
//!                             and the token pass of C, TOKEN_MEASURE_JOBS=n
//! ```
//!
//! A is the default engine (`scan_repo`), B is the token layer plus
//! the secret regex rules (`token_proto::scan_root_b`), C is the
//! union with A's findings standing on their (file, line, category)
//! slots. Recall matches an expect when file, line and category
//! agree; a finding on a clean line is a false positive.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use scancipher_core::models::Location;
use scancipher_core::rules::load_rules;
use scancipher_core::scan::{ScanOptions, scan_repo};
use scancipher_core::token_proto::{self, TokenFinding};
use serde::Deserialize;

const LANGUAGES: [&str; 10] = ["py", "js", "java", "kt", "go", "rs", "cs", "c", "php", "rb"];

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

fn items_a(root: &Path) -> Vec<Item> {
    let report = scan_repo(root, &ScanOptions::default()).expect("the corpus scans");
    report
        .items
        .iter()
        .filter_map(|item| match &item.location {
            Location::Code { file, line, .. } => Some(Item {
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
            }),
            _ => None,
        })
        .collect()
}

fn items_b(root: &Path, jobs: usize) -> Vec<Item> {
    token_proto::scan_root_b(root, jobs)
        .into_iter()
        .map(|finding: TokenFinding| Item {
            file: finding.file,
            line: finding.line,
            category: finding.category,
            algorithm: finding.algorithm,
            rule_id: finding.rule_id,
            excerpt: finding.excerpt,
        })
        .collect()
}

/// The category of a labeled-corpus expect: the labels file names
/// rule ids there, so the rule table maps them.
fn category_of_rule(rules: &BTreeMap<String, String>, rule: &str) -> String {
    rules.get(rule).cloned().unwrap_or_else(|| rule.to_string())
}

fn measure_corpus(root: &Path, list: bool) {
    let a = items_a(root);
    let b = items_b(root, 0);
    // C: the union, A's findings standing on their slots.
    let a_slots: BTreeSet<_> = a.iter().map(Item::slot).collect();
    let c_added: Vec<&Item> = b
        .iter()
        .filter(|item| !a_slots.contains(&item.slot()))
        .collect();
    let mut c: Vec<Item> = a.clone();
    c.extend(c_added.iter().map(|item| (*item).clone()));
    c.sort_by(|x, y| {
        (&x.file, x.line, x.rule_id.as_str()).cmp(&(&y.file, y.line, y.rule_id.as_str()))
    });

    println!("=== corpus {} ===", root.display());
    println!("total items: A {}  B {}  C {}", a.len(), b.len(), c.len());

    // Labels, when the corpus has them.
    let labels_path = root.join("labels.toml");
    if labels_path.exists() {
        let raw = std::fs::read_to_string(&labels_path).expect("labels.toml reads");
        let labels: Labels = toml::from_str(&raw).expect("labels.toml parses");
        // The labeled corpus names rules, not categories: map them.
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
        for (name, items) in [("A", &a), ("B", &b), ("C", &c)] {
            let slots: BTreeSet<_> = items.iter().map(Item::slot).collect();
            let mut by_category: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            let mut by_language: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            let mut matched = 0usize;
            let mut missed: Vec<&(String, u32, String, String)> = Vec::new();
            for expect in &expects {
                let hit = slots.contains(&(expect.0.clone(), expect.1, expect.2.clone()));
                matched += hit as usize;
                let language = language_of(&expect.0).unwrap_or("app").to_string();
                by_category.entry(expect.2.clone()).or_insert((0, 0)).1 += 1;
                by_language.entry(language.clone()).or_insert((0, 0)).1 += 1;
                if hit {
                    by_language.get_mut(&language).unwrap().0 += 1;
                    by_category.get_mut(&expect.2).unwrap().0 += 1;
                } else {
                    missed.push(expect);
                }
            }
            let clean_flagged: Vec<&Clean> = labels
                .clean
                .iter()
                .filter(|clean| {
                    items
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
            println!("[{name}] recall per language:");
            for (language, (hit, total)) in &by_language {
                println!("    {:<6} {:>3}/{}", language, hit, total);
            }
            println!("[{name}] missed expects ({}):", missed.len());
            for expect in &missed {
                println!("    {}:{} [{}] {}", expect.0, expect.1, expect.2, expect.3);
            }
            println!("[{name}] flagged clean lines ({}):", clean_flagged.len());
            for clean in &clean_flagged {
                let categories: Vec<&str> = items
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
        println!("\nitems B adds over A ({}):", c_added.len());
        for item in &c_added {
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
    // A: the default engine, under the same job count.
    let a = best_of_three(|| {
        let options = ScanOptions {
            jobs,
            progress: None,
        };
        scan_repo(root, &options)
            .expect("the corpus scans")
            .items
            .len()
    });
    println!("A (scan_repo): {:.3} s best of 3", a.as_secs_f64());
    // B: the token layer plus the secret rules.
    let b = best_of_three(|| items_b(root, jobs).len());
    println!(
        "B (token layer + secrets): {:.3} s best of 3",
        b.as_secs_f64()
    );
    // C's marginal cost: the token pass alone over the files the
    // union prefilter keeps (the A prefilter OR the token prefilter),
    // inside one parallel walk - the shape C would run.
    let table = token_proto::TokenTable::shared();
    let engine = scancipher_core::rules::Engine::from_embedded().expect("engine builds");
    let union_pass = best_of_three(|| {
        let parsed = std::sync::atomic::AtomicUsize::new(0);
        let mut walker = ignore::WalkBuilder::new(root);
        if jobs > 0 {
            walker.threads(jobs);
        }
        walker.hidden(false);
        walker.build_parallel().run(|| {
            let engine = &engine;
            let parsed = &parsed;
            Box::new(move |entry: Result<ignore::DirEntry, ignore::Error>| {
                let Ok(entry) = entry else {
                    return ignore::WalkState::Continue;
                };
                if !entry.file_type().is_some_and(|t| t.is_file()) {
                    return ignore::WalkState::Continue;
                }
                let Ok(text) = std::fs::read_to_string(entry.path()) else {
                    return ignore::WalkState::Continue;
                };
                let bucket = entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|ext| match ext {
                        "py" => "py",
                        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => "js",
                        "java" => "java",
                        "go" => "go",
                        "rs" => "rs",
                        "cs" => "cs",
                        "c" | "h" | "cpp" | "hpp" | "cc" => "c",
                        "php" => "php",
                        "rb" => "rb",
                        "kt" => "kt",
                        _ => "",
                    })
                    .unwrap_or("");
                let a_gate = !bucket.is_empty() && engine.may_match(bucket, &text);
                let b_gate = table.may_match(&text);
                if a_gate || b_gate {
                    parsed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                ignore::WalkState::Continue
            })
        });
        parsed.load(std::sync::atomic::Ordering::Relaxed)
    });
    println!(
        "C's token-pass gate: union-gated files {}, gate walk {:.3} s best of 3",
        union_pass_count(root, jobs, &engine, table),
        union_pass.as_secs_f64()
    );
}

/// The count of union-gated files (printed separately from the timing
/// because the timed closure only returns a proxy count).
fn union_pass_count(
    root: &Path,
    jobs: usize,
    engine: &scancipher_core::rules::Engine,
    table: &token_proto::TokenTable,
) -> usize {
    let mut walker = ignore::WalkBuilder::new(root);
    if jobs > 0 {
        walker.threads(jobs);
    }
    walker.hidden(false);
    let mut count = 0usize;
    for entry in walker.build() {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let bucket = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .map(|ext| match ext {
                "py" => "py",
                "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => "js",
                "java" => "java",
                "go" => "go",
                "rs" => "rs",
                "cs" => "cs",
                "c" | "h" | "cpp" | "hpp" | "cc" => "c",
                "php" => "php",
                "rb" => "rb",
                "kt" => "kt",
                _ => "",
            })
            .unwrap_or("");
        let a_gate = !bucket.is_empty() && engine.may_match(bucket, &text);
        let b_gate = table.may_match(&text);
        if a_gate || b_gate {
            count += 1;
        }
    }
    count
}

/// Per-rule coverage of B over A's catches: for every rule id A
/// fires, how many of its findings B also produces on the same
/// (file, line, category) slot. Ignored, env-driven like `measure`.
#[test]
#[ignore = "per-rule coverage of the token layer over the regex rules"]
fn rule_coverage() {
    let Ok(root) = std::env::var("TOKEN_MEASURE_CORPUS") else {
        println!("set TOKEN_MEASURE_CORPUS");
        return;
    };
    let root = PathBuf::from(&root)
        .canonicalize()
        .expect("the corpus exists");
    let a = items_a(&root);
    let b: BTreeSet<_> = items_b(&root, 0).iter().map(Item::slot).collect();
    let mut by_rule: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for item in &a {
        let entry = by_rule.entry(item.rule_id.clone()).or_insert((0, 0));
        entry.0 += 1;
        if b.contains(&item.slot()) {
            entry.1 += 1;
        }
    }
    println!("rule coverage on {}:", root.display());
    for (rule, (total, covered)) in &by_rule {
        println!("    {rule}: {covered}/{total}");
    }
}

#[test]
#[ignore = "the A/B/C measurement of the token arbitration, run on demand"]
fn measure() {
    if let Ok(root) = std::env::var("TOKEN_MEASURE_PERF") {
        let jobs = std::env::var("TOKEN_MEASURE_JOBS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        perf_mode(
            PathBuf::from(&root)
                .canonicalize()
                .expect("the perf root exists")
                .as_path(),
            jobs,
        );
        return;
    }
    let Ok(root) = std::env::var("TOKEN_MEASURE_CORPUS") else {
        println!("set TOKEN_MEASURE_CORPUS or TOKEN_MEASURE_PERF");
        return;
    };
    let list = std::env::var("TOKEN_MEASURE_LIST").is_ok_and(|value| value != "0");
    let root = PathBuf::from(&root)
        .canonicalize()
        .expect("the corpus exists");
    measure_corpus(&root, list);
}
