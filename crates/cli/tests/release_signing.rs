//! The phase 7 release-signing criterion, pinned in CI at two
//! levels against a committed miniature release directory (an
//! archive, its signature, the signed checksums manifest):
//!
//! 1. the cryptographic path: the committed public key
//!    (`keys/scancipher.pub`) verifies the archive signature and
//!    the manifest signature, the checksum line matches the
//!    archive's real SHA-256, and tampering fails;
//! 2. the completeness rule of `scripts/verify-release.sh`: a
//!    release directory holds the manifest, its signature, and
//!    nothing that is not a covered, signed archive. The review
//!    that introduced this test measured that a bare "verify the
//!    .minisig files present" accepted a directory with the
//!    manifest signature deleted and a stray unsigned file added:
//!    the rule is asserted here against fabricated mutations so
//!    the gap cannot come back.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signing")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn public_key() -> minisign_verify::PublicKey {
    minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses")
}

fn sha256(path: &Path) -> String {
    let bytes = fs::read(path).expect("file readable");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The checksums manifest as (sum, file) pairs.
fn manifest(dir: &Path) -> Vec<(String, String)> {
    fs::read_to_string(dir.join("SHA256SUMS"))
        .expect("manifest readable")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut parts = line.split_whitespace();
            let sum = parts.next().expect("checksum").to_string();
            let file = parts.next().expect("file name").to_string();
            (sum, file)
        })
        .collect()
}

/// The completeness rule of scripts/verify-release.sh, as an
/// assertion over a release directory: the manifest is signed,
/// every archive on disk is listed, every listed file is present,
/// every archive is signed, no signature is orphaned, and the
/// directory holds nothing else. Returns the first violation.
fn coverage_violation(dir: &Path) -> Option<String> {
    if !dir.join("SHA256SUMS").is_file() {
        return Some("SHA256SUMS is missing".into());
    }
    if !dir.join("SHA256SUMS.minisig").is_file() {
        return Some("SHA256SUMS.minisig is missing".into());
    }
    let entries: Vec<String> = fs::read_dir(dir)
        .expect("directory readable")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let listed: HashSet<String> = manifest(dir).into_iter().map(|(_, file)| file).collect();
    let present: HashSet<&String> = entries.iter().collect();
    for (sum, file) in manifest(dir) {
        if !present.contains(&file) {
            return Some(format!(
                "SHA256SUMS lists {file}, which is not in the directory"
            ));
        }
        if sha256(&dir.join(&file)) != sum {
            return Some(format!("checksum mismatch for {file}"));
        }
        if !dir.join(format!("{file}.minisig")).is_file() {
            return Some(format!("{file} has no signature"));
        }
    }
    for name in &entries {
        if name.ends_with(".tar.gz") && !listed.contains(name) {
            return Some(format!("{name} is not covered by SHA256SUMS"));
        }
    }
    for name in &entries {
        let allowed = name == "SHA256SUMS"
            || name == "SHA256SUMS.minisig"
            || listed.contains(name)
            || (name.ends_with(".minisig") && listed.contains(name.trim_end_matches(".minisig")));
        if !allowed {
            return Some(format!("unexpected file in the release directory: {name}"));
        }
    }
    None
}

#[test]
fn committed_release_directory_verifies_end_to_end() {
    let dir = fixture_dir();
    let key = public_key();
    let archive = dir.join("scancipher-rs-fixture.tar.gz");
    let manifest_bytes = fs::read(dir.join("SHA256SUMS")).expect("manifest readable");
    let manifest_signature = minisign_verify::Signature::from_file(dir.join("SHA256SUMS.minisig"))
        .expect("manifest signature parses");
    key.verify(&manifest_bytes, &manifest_signature, false)
        .expect("the committed manifest signature verifies");
    let archive_bytes = fs::read(&archive).expect("archive readable");
    let archive_signature =
        minisign_verify::Signature::from_file(dir.join("scancipher-rs-fixture.tar.gz.minisig"))
            .expect("archive signature parses");
    key.verify(&archive_bytes, &archive_signature, false)
        .expect("the committed archive signature verifies");
    assert_eq!(
        manifest(&dir),
        vec![(sha256(&archive), "scancipher-rs-fixture.tar.gz".to_string())],
        "the manifest matches the archive's real checksum"
    );
    assert!(
        coverage_violation(&dir).is_none(),
        "the committed release directory is complete"
    );
}

#[test]
fn tampered_archive_fails_verification() {
    let dir = fixture_dir();
    let key = public_key();
    let mut bytes = fs::read(dir.join("scancipher-rs-fixture.tar.gz")).expect("archive readable");
    let signature =
        minisign_verify::Signature::from_file(dir.join("scancipher-rs-fixture.tar.gz.minisig"))
            .expect("archive signature parses");
    let mid = bytes.len() / 2;
    bytes[mid] = bytes[mid].wrapping_add(1);
    assert!(
        key.verify(&bytes, &signature, false).is_err(),
        "tampered content must fail signature verification"
    );
}

/// Copy the committed fixture into a scratch directory, apply a
/// mutation, and return the path.
fn mutated(dir_name: &str, mutate: impl FnOnce(&Path)) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scancipher-release-signing-{dir_name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch directory");
    for entry in fs::read_dir(fixture_dir()).expect("fixture readable") {
        let entry = entry.expect("entry");
        fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
    }
    mutate(&dir);
    dir
}

#[test]
fn a_release_directory_with_a_hole_fails_the_coverage_rule() {
    // The manifest signature deleted: the review measured this
    // passed a bare "verify what is present" check.
    let dir = mutated("no-manifest-sig", |d| {
        fs::remove_file(d.join("SHA256SUMS.minisig")).expect("removed");
    });
    assert_eq!(
        coverage_violation(&dir),
        Some("SHA256SUMS.minisig is missing".to_string())
    );

    // A stray unsigned archive added next to the signed ones.
    let dir = mutated("stray-archive", |d| {
        fs::copy(
            d.join("scancipher-rs-fixture.tar.gz"),
            d.join("scancipher-rs-0.1.0-stray.tar.gz"),
        )
        .expect("copied");
    });
    let violation = coverage_violation(&dir).expect("the stray archive must be refused");
    assert!(violation.contains("not covered"), "{violation}");

    // A stray file that is neither archive nor manifest.
    let dir = mutated("stray-file", |d| {
        fs::write(d.join("rogue.txt"), "unsigned").expect("written");
    });
    let violation = coverage_violation(&dir).expect("the stray file must be refused");
    assert!(violation.contains("unexpected file"), "{violation}");

    // An archive dropped with its manifest line doctored out: the
    // coverage rule keys on the directory, so the removal is
    // visible through the orphaned signature.
    let dir = mutated("dropped-archive", |d| {
        fs::remove_file(d.join("scancipher-rs-fixture.tar.gz")).expect("removed");
        fs::write(
            d.join("SHA256SUMS"),
            fs::read_to_string(d.join("SHA256SUMS"))
                .expect("manifest")
                .lines()
                .filter(|l| !l.contains("fixture"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("rewritten");
    });
    let violation = coverage_violation(&dir).expect("the dropped archive must be refused");
    assert!(
        violation.contains("orphaned") || violation.contains("unexpected"),
        "{violation}"
    );

    // A checksum line that no longer matches the archive bytes.
    let dir = mutated("bad-checksum", |d| {
        let sums = fs::read_to_string(d.join("SHA256SUMS")).expect("manifest");
        fs::write(d.join("SHA256SUMS"), sums.replace('6', "0")).expect("rewritten");
    });
    let violation = coverage_violation(&dir).expect("the mismatched checksum must be refused");
    assert!(violation.contains("checksum mismatch"), "{violation}");
}
