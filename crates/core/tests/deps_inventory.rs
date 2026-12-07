//! Regression tests of the dependency inventory. The line numbers
//! were first computed by rescanning the whole lockfile once per
//! package, which made the inventory quadratic: a hostile 20,000
//! package lockfile stalled a scan for over a minute, and the size
//! cap admits worse. The tests below generate 50,000-package
//! lockfiles and hold the inventory to a generous, release-mode
//! independent budget while checking the reported lines stay exact.

use std::path::PathBuf;
use std::time::Instant;

use scancipher_core::config::ScanConfig;
use scancipher_core::deps::scan_dependencies;
use scancipher_core::models::{CryptoItem, Location};

/// A fresh scratch directory per test.
fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-deps-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The line a dependency item was read from.
fn line_of(item: &CryptoItem) -> u32 {
    match &item.location {
        Location::Code { line, .. } => *line,
        _ => 0,
    }
}

/// The 1-based line of the first line containing `needle`.
fn first_line_containing(raw: &str, needle: &str) -> u32 {
    raw.lines()
        .position(|l| l.contains(needle))
        .map(|i| i as u32 + 1)
        .expect("the needle is in the generated file")
}

/// Generous budget: the point is to fail the quadratic rescan
/// (minutes at this size), not to flake on a loaded debug CI runner.
const BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// Packages in the generated lockfiles: enough that the previous
/// per-package rescan needed minutes.
const PACKAGES: usize = 50_000;

#[test]
fn large_cargo_lock_inventories_within_the_budget() {
    let dir = scratch_dir("large-cargo");
    let mut lock = String::from("version = 4\n");
    for i in 0..PACKAGES {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"pkg-{i:05}\"\nversion = \"0.1.{i}\"\n"
        ));
    }
    // Known libraries in the middle and at the end: their reported
    // lines pin the line numbers to the real declarations.
    lock.push_str("\n[[package]]\nname = \"openssl\"\nversion = \"3.5.0\"\n");
    lock.push_str("\n[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n");
    std::fs::write(dir.join("Cargo.lock"), &lock).unwrap();

    let start = Instant::now();
    let (items, skipped) = scan_dependencies(&dir, &ScanConfig::default());
    let elapsed = start.elapsed();

    assert_eq!(skipped, 0, "the lockfile is read, not skipped");
    let openssl = items
        .iter()
        .find(|i| i.algorithm == "openssl")
        .expect("openssl is inventoried");
    assert_eq!(
        line_of(openssl),
        first_line_containing(&lock, "name = \"openssl\""),
        "the line is the real declaration line"
    );
    let ring = items
        .iter()
        .find(|i| i.algorithm == "ring")
        .expect("ring is inventoried");
    assert_eq!(
        line_of(ring),
        first_line_containing(&lock, "name = \"ring\""),
        "the line is the real declaration line"
    );
    assert!(
        elapsed < BUDGET,
        "a 50,000-package Cargo.lock inventories in well under {BUDGET:?}, took {elapsed:?}"
    );
}

#[test]
fn large_package_lock_inventories_within_the_budget() {
    let dir = scratch_dir("large-npm");
    let mut lock =
        String::from("{\n  \"name\": \"root\", \"lockfileVersion\": 3,\n  \"packages\": {\n");
    for i in 0..PACKAGES {
        lock.push_str(&format!(
            "    \"node_modules/pkg-{i:05}\": {{\"version\": \"0.1.{i}\"}},\n"
        ));
    }
    lock.push_str("    \"node_modules/tweetnacl\": {\"version\": \"1.0.3\"}\n  }\n}\n");
    std::fs::write(dir.join("package-lock.json"), &lock).unwrap();

    let start = Instant::now();
    let (items, skipped) = scan_dependencies(&dir, &ScanConfig::default());
    let elapsed = start.elapsed();

    assert_eq!(skipped, 0, "the lockfile is read, not skipped");
    let tweetnacl = items
        .iter()
        .find(|i| i.algorithm == "tweetnacl")
        .expect("tweetnacl is inventoried");
    assert_eq!(
        line_of(tweetnacl),
        first_line_containing(&lock, "\"node_modules/tweetnacl\""),
        "the line is the real key line"
    );
    assert!(
        elapsed < BUDGET,
        "a 50,000-package package-lock.json inventories in well under {BUDGET:?}, took {elapsed:?}"
    );
}
