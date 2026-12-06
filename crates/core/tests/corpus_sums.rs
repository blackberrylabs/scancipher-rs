//! The corpus checksums are frozen: every SHA256SUMS file under
//! corpus/ must verify, and must not contain its own hash (a sums
//! file can never verify itself after generation).

use std::path::{Path, PathBuf};
use std::str::FromStr;

use sha2::{Digest, Sha256};

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus")
}

#[test]
fn corpus_checksums_verify() {
    let mut checked = 0;
    visit(&corpus_root(), &mut checked);
    assert!(checked >= 2, "expected at least two SHA256SUMS files");
}

/// Walk the corpus tree and verify every SHA256SUMS file found.
fn visit(dir: &Path, checked: &mut u32) {
    let entries = std::fs::read_dir(dir).expect("corpus directory is readable");
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        } else if path.file_name().is_some_and(|n| n == "SHA256SUMS") {
            verify_sums(&path);
            *checked += 1;
        }
    }
    for dir in dirs {
        visit(&dir, checked);
    }
}

fn verify_sums(sums_path: &Path) {
    let parent = sums_path.parent().expect("sums file has a parent");
    let raw = std::fs::read_to_string(sums_path).expect("sums file is readable");
    let mut lines_checked = 0;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let (digest, name) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("malformed line in {}: {line}", sums_path.display()));
        let name = name.trim_start_matches("./");
        assert_ne!(
            name,
            "SHA256SUMS",
            "{} must not contain its own hash",
            sums_path.display()
        );
        let file = parent.join(name);
        let bytes = std::fs::read(&file)
            .unwrap_or_else(|e| panic!("missing file {name} in {}: {e}", sums_path.display()));
        let actual = Sha256::digest(&bytes);
        assert_eq!(
            digest.to_lowercase(),
            format!("{actual:x}"),
            "checksum mismatch for {name} in {}",
            sums_path.display()
        );
        assert!(PathBuf::from_str(name).is_ok());
        lines_checked += 1;
    }
    assert!(lines_checked > 0, "{} is empty", sums_path.display());
}
