//! Phase 4 of the syntax-tree track
//! (docs/arbitration-syntax-tree.md, section 6): the performance
//! freeze and the duplicate collapse.
//!
//! The freeze: on a generated mixed tree of files across the ten
//! language buckets, the parser sees exactly the files the
//! prefilter kept - the count the engine's own `may_match`
//! computes - and strictly fewer files than the walk scanned, so
//! a regression that parses everything (a gate removed, a bucket
//! widened) fails here, not in the field.
//!
//! The collapse: a finding the tree produced that lands on a line
//! a plain regex item of the same category already reports is one
//! fact found twice; the regex item stands and the tree-produced
//! one drops - the deterministic choice of the arbitration's
//! invariant that the regex result is never the side that
//! disappears.
//!
//! One test function per scenario: the parsed-file count is a
//! process-wide counter, and scenarios must read it without
//! another scenario's scan landing in between.

#![cfg(feature = "tree")]

use std::path::{Path, PathBuf};

use scancipher_core::models::{Location, ScanReport};
use scancipher_core::rules::{Engine, Profile, load_rules};
use scancipher_core::scan::{ScanOptions, scan_repo};
use scancipher_core::tree;

/// A unique scratch directory per test run.
fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("scancipher-tree-p4-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A repository scan of a scratch directory.
fn scan(dir: &Path) -> ScanReport {
    scan_repo(dir, &ScanOptions::default()).expect("the scratch repository scans")
}

/// The scenarios serialize: the parsed-file count is a process-wide
/// counter, and a scenario must read it without another scenario's
/// scan landing in between. A poisoned lock means a scenario
/// panicked mid-scan; the counter is only an assertion input, so
/// the lock is taken anyway.
static SCENARIOS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn scenario_lock() -> std::sync::MutexGuard<'static, ()> {
    SCENARIOS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The extension and language bucket of every generated family of
/// files: the ten code buckets, js/ts and c/cpp resolved by
/// extension. Every bucket carries a grammar, so a prefiltered
/// candidate of any of them reaches the parser.
const BUCKETS: &[(&str, &str)] = &[
    ("py", "py"),
    ("js", "js"),
    ("ts", "js"),
    ("java", "java"),
    ("kt", "kt"),
    ("go", "go"),
    ("rs", "rs"),
    ("cs", "cs"),
    ("c", "c"),
    ("cpp", "c"),
    ("php", "php"),
    ("rb", "rb"),
];

/// Ordinary filler: repeated code lines, no rule literal. The
/// prefilter must dismiss a file of nothing else.
const FILLER: &str = "items = [i * 2 for i in range(20)]\ntotal = sum(items)\n";

/// A candidate line: `md5(` is a mandatory literal of MD5-CALL,
/// a language-agnostic rule, so the file passes the prefilter in
/// every bucket.
const TRIGGER: &str = "h = hashlib.md5(b\"x\")\n";

/// The candidates-only gate on a mixed tree: the tree pass parses
/// exactly the files the prefilter kept - the count the engine's
/// own whole-file prefilter computes, file by file, with the same
/// rule set and profile the scan uses - and strictly fewer files
/// than the walk scanned. Most of the tree is clean filler, so a
/// pass that went looking on its own (an unguarded parse call, a
/// bucket the prefilter does not govern) would parse hundreds of
/// files instead of the planted candidates and fail here.
#[test]
fn the_tree_pass_parses_only_files_the_prefilter_kept() {
    let _scenarios = scenario_lock();
    let dir = scratch("gate");
    let engine = Engine::new(load_rules().expect("embedded rules load"), Profile::Default)
        .expect("the engine builds");
    let mut files = 0;
    let mut prefiltered = 0;
    for (extension, bucket) in BUCKETS {
        for index in 0..40 {
            // One candidate in ten files, the shape of the
            // performance corpus at a small scale.
            let content = if index % 10 == 0 { TRIGGER } else { FILLER };
            std::fs::write(
                dir.join(format!("f-{extension}-{index}.{extension}")),
                content,
            )
            .unwrap();
            files += 1;
            if engine.may_match(bucket, content) {
                prefiltered += 1;
            }
        }
    }
    assert!(
        prefiltered > 0,
        "the planted candidates must pass the prefilter"
    );
    assert!(
        prefiltered < files,
        "the filler must stay outside the prefilter"
    );
    let before = tree::parsed_files();
    let report = scan(&dir);
    assert_eq!(report.files_scanned, files as u32, "every file is scanned");
    let parsed = tree::parsed_files() - before;
    assert_eq!(
        parsed, prefiltered as u64,
        "the parser sees exactly the prefiltered candidates"
    );
    assert!(
        parsed < files as u64,
        "the tree pass never goes looking on its own"
    );
    assert!(!report.items.is_empty(), "the candidates are findings");
}

/// The same-line, same-category duplicate collapse, the reported
/// shape: `rsaGenerator.initialize(2048, ...)` fires RSA-SIZE
/// through the regex and QUANTUM-JCA-KEYSIZE through the receiver
/// binding, `rsaGenerator.initialize(1024, ...)` fires
/// SHORTKEY-ASYM and SHORTKEY-JCA-RECEIVER the same way. One fact
/// per line: the regex item stands, the tree-produced item drops.
/// A receiver the legacy patterns do not name keeps its
/// tree-produced finding alone - the collapse never removes the
/// only item a line carries.
#[test]
fn a_tree_duplicate_collapses_onto_the_regex_item() {
    let _scenarios = scenario_lock();
    let dir = scratch("collapse");
    std::fs::write(
        dir.join("Rotation.java"),
        concat!(
            "import java.security.KeyPairGenerator;\n", // 1
            "import java.security.SecureRandom;\n",     // 2
            "\n",                                       // 3
            "public final class Rotation {\n",          // 4
            "    public byte[] legacy() {\n",           // 5
            "        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance(\"RSA\");\n", // 6
            "        rsaGenerator.initialize(1024);\n", // 7: short key, twice
            "        return rsaGenerator.generateKeyPair().getPublic().getEncoded();\n", // 8
            "    }\n",                                  // 9
            "\n",                                       // 10
            "    public byte[] modern() {\n",           // 11
            "        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance(\"RSA\");\n", // 12
            "        rsaGenerator.initialize(2048, new SecureRandom());\n", // 13: quantum size, twice
            "        return rsaGenerator.generateKeyPair().getPublic().getEncoded();\n", // 14
            "    }\n",                                                      // 15
            "\n",                                                           // 16
            "    public byte[] unnamed() {\n",                              // 17
            "        KeyPairGenerator gen = KeyPairGenerator.getInstance(\"RSA\");\n", // 18
            "        gen.initialize(3072);\n", // 19: only the tree finds it
            "        return gen.generateKeyPair().getPublic().getEncoded();\n", // 20
            "    }\n",                         // 21
            "}\n",                             // 22
        ),
    )
    .unwrap();
    let report = scan(&dir);
    // Line 7: SHORTKEY-ASYM (the regex item) stands alone; the
    // SHORTKEY-JCA-RECEIVER duplicate of the same category drops.
    let at_short = items_at(&report, 7, "short-key");
    assert_eq!(
        at_short,
        vec!["SHORTKEY-ASYM"],
        "the short-key line keeps the regex item alone"
    );
    // Line 13: RSA-SIZE stands, QUANTUM-JCA-KEYSIZE drops.
    let at_quantum = items_at(&report, 13, "quantum-risk");
    assert_eq!(
        at_quantum,
        vec!["RSA-SIZE"],
        "the quantum-size line keeps the regex item alone"
    );
    // Line 19: no regex item shares the slot, so the tree-produced
    // finding survives the collapse - the line still reports.
    let at_tree_only = items_at(&report, 19, "quantum-risk");
    assert_eq!(
        at_tree_only,
        vec!["QUANTUM-JCA-KEYSIZE"],
        "a tree-only finding keeps its line"
    );
}

/// The rule ids of the report items at one line of one category,
/// in report order.
fn items_at<'a>(report: &'a ScanReport, line: u32, category: &str) -> Vec<&'a str> {
    report
        .items
        .iter()
        .filter(|item| {
            item.category == category
                && matches!(&item.location, Location::Code { line: at, .. } if *at == line)
        })
        .map(|item| item.rule_id.as_str())
        .collect()
}
