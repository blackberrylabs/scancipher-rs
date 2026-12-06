//! The phase 7 release-signing criterion, pinned in CI at two
//! levels against a committed miniature release directory (an
//! archive, its signature, the signed checksums manifest):
//!
//! 1. the cryptographic path: the committed public key
//!    (`keys/scancipher.pub`) verifies the archive signature and
//!    the manifest signature, and the checksum line matches the
//!    archive's real SHA-256;
//! 2. the shipped verifier itself: `scripts/verify-release.sh`
//!    runs against the committed fixture (it must pass) and against
//!    fabricated holes (each must fail it). The re-review of the
//!    phase measured that a Rust model of the rule drifts from the
//!    script in both directions - so the script is what the test
//!    drives, not a model. The script-invoking tests run on unix
//!    (bash); the cryptographic tests run everywhere.
//!
//! The holes are the ones the reviews measured, including the
//! second-round one: an archive with a foreign name and a forged
//! signature, smuggled next to the covered ones, must be refused -
//! the verifier checks the whole directory or fails.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signing")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sha256(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("file readable");
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The checksums manifest as (sum, file) pairs.
fn manifest(dir: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string(dir.join("SHA256SUMS"))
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

#[test]
fn committed_release_directory_verifies_end_to_end() {
    let dir = fixture_dir();
    let key = minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses");
    let archive = dir.join("scancipher-rs-fixture.tar.gz");
    let manifest_bytes = std::fs::read(dir.join("SHA256SUMS")).expect("manifest readable");
    let manifest_signature = minisign_verify::Signature::from_file(dir.join("SHA256SUMS.minisig"))
        .expect("manifest signature parses");
    key.verify(&manifest_bytes, &manifest_signature, false)
        .expect("the committed manifest signature verifies");
    let archive_bytes = std::fs::read(&archive).expect("archive readable");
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
}

#[test]
fn tampered_archive_fails_verification() {
    let dir = fixture_dir();
    let key = minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses");
    let mut bytes =
        std::fs::read(dir.join("scancipher-rs-fixture.tar.gz")).expect("archive readable");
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
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch directory");
    for entry in std::fs::read_dir(fixture_dir()).expect("fixture readable") {
        let entry = entry.expect("entry");
        std::fs::copy(entry.path(), dir.join(entry.file_name())).expect("copy");
    }
    mutate(&dir);
    dir
}

#[cfg(unix)]
fn run_verifier(dir: &Path) -> std::process::Output {
    Command::new("bash")
        .arg(repo_root().join("scripts/verify-release.sh"))
        .arg(dir)
        .output()
        .expect("bash runs the shipped verifier")
}

#[cfg(unix)]
fn assert_refused(dir: &Path, hole: &str) {
    let output = run_verifier(dir);
    assert!(
        !output.status.success(),
        "the shipped verifier must refuse {hole}, it printed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The shipped verifier accepts the committed miniature release
/// as is: a complete directory verifies green.
#[cfg(unix)]
#[test]
fn the_shipped_verifier_accepts_the_committed_release() {
    let output = run_verifier(&fixture_dir());
    assert!(
        output.status.success(),
        "the committed release directory must verify: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Every fabricated hole fails the shipped verifier - the script,
/// not a model of it. The holes are the mutations the two review
/// rounds measured, including the foreign-named archive with a
/// forged signature that the second round smuggled past a
/// glob-pinned coverage check.
#[cfg(unix)]
#[test]
fn the_shipped_verifier_refuses_every_hole() {
    // The manifest signature deleted: nothing else may verify.
    assert_refused(
        &mutated("no-manifest-sig", |d| {
            std::fs::remove_file(d.join("SHA256SUMS.minisig")).expect("removed");
        }),
        "a directory with the manifest signature deleted",
    );

    // A foreign-named archive with a forged signature next to the
    // covered one (the second-round finding).
    assert_refused(
        &mutated("foreign-archive", |d| {
            std::fs::write(d.join("scancipher-1.0.0-linux-x86_64.tar.gz"), "forged")
                .expect("written");
            std::fs::write(
                d.join("scancipher-1.0.0-linux-x86_64.tar.gz.minisig"),
                "untrusted comment: forged\nRUTAAAAA\n",
            )
            .expect("written");
        }),
        "a foreign-named archive with a forged signature",
    );

    // A stray file that is neither archive nor manifest.
    assert_refused(
        &mutated("stray-file", |d| {
            std::fs::write(d.join("rogue.txt"), "unsigned").expect("written");
        }),
        "a stray unsigned file",
    );

    // An archive dropped while its manifest line remains.
    assert_refused(
        &mutated("dropped-archive", |d| {
            std::fs::remove_file(d.join("scancipher-rs-fixture.tar.gz")).expect("removed");
        }),
        "a directory missing a listed archive",
    );

    // A checksum that no longer matches the archive bytes.
    assert_refused(
        &mutated("bad-checksum", |d| {
            let sums = std::fs::read_to_string(d.join("SHA256SUMS")).expect("manifest");
            std::fs::write(d.join("SHA256SUMS"), sums.replace('6', "0")).expect("rewritten");
        }),
        "a mismatched checksum",
    );

    // A junk signature replacing the archive's real one.
    assert_refused(
        &mutated("forged-signature", |d| {
            std::fs::write(
                d.join("scancipher-rs-fixture.tar.gz.minisig"),
                "untrusted comment: forged\nRUTBBBBB\n",
            )
            .expect("written");
        }),
        "a forged archive signature",
    );

    // An orphaned signature with its archive removed.
    assert_refused(
        &mutated("orphaned-signature", |d| {
            std::fs::remove_file(d.join("scancipher-rs-fixture.tar.gz")).expect("removed");
            std::fs::remove_file(d.join("SHA256SUMS.minisig")).expect("removed");
            std::fs::write(
                d.join("SHA256SUMS"),
                std::fs::read_to_string(d.join("SHA256SUMS"))
                    .expect("manifest")
                    .lines()
                    .filter(|l| !l.contains("fixture"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .expect("rewritten");
        }),
        "an orphaned signature",
    );
}
