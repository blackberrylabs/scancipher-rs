//! The phase 7 release-signing criterion, pinned in CI at two
//! levels against a committed miniature release directory (two
//! archives with distinct bytes, their signatures, the signed
//! checksums manifest - the shape of a real multi-platform
//! release):
//!
//! 1. the cryptographic path: the committed public key
//!    (`keys/scancipher.pub`) verifies every archive signature and
//!    the manifest signature, and each checksum line matches the
//!    archive's real SHA-256;
//! 2. the shipped verifier itself: `scripts/verify-release.sh`
//!    runs against the committed fixture (it must pass) and against
//!    fabricated holes, one per arm of the script. The three review
//!    rounds of the phase each measured a verifier that checked
//!    only what it chose to look at - a Rust model of the rule, a
//!    glob pinned to scancipher-rs-*, a grep whose interpolated
//!    pattern let a dot match a dash - so the test drives the
//!    script, and every arm it has must fire for some hole: a
//!    review mutated the script arm by arm and the suite stayed
//!    green; that must not happen again. The script-invoking tests
//!    run on unix (bash); the cryptographic tests run everywhere.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signing")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

const ARCHIVES: [&str; 2] = [
    "scancipher-rs-fixture-linux.tar.gz",
    "scancipher-rs-fixture-windows.tar.gz",
];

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
    let manifest_bytes = std::fs::read(dir.join("SHA256SUMS")).expect("manifest readable");
    let manifest_signature = minisign_verify::Signature::from_file(dir.join("SHA256SUMS.minisig"))
        .expect("manifest signature parses");
    key.verify(&manifest_bytes, &manifest_signature, false)
        .expect("the committed manifest signature verifies");
    for name in ARCHIVES {
        let archive_bytes = std::fs::read(dir.join(name)).expect("archive readable");
        let signature = minisign_verify::Signature::from_file(dir.join(format!("{name}.minisig")))
            .expect("archive signature parses");
        key.verify(&archive_bytes, &signature, false)
            .expect("the committed archive signature verifies");
    }
    let expected: Vec<(String, String)> = ARCHIVES
        .iter()
        .map(|name| (sha256(&dir.join(name)), name.to_string()))
        .collect();
    assert_eq!(
        manifest(&dir),
        expected,
        "the manifest matches the archives' real checksums"
    );
}

#[test]
fn tampered_archive_fails_verification() {
    let dir = fixture_dir();
    let key = minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses");
    let mut bytes = std::fs::read(dir.join(ARCHIVES[0])).expect("archive readable");
    let signature =
        minisign_verify::Signature::from_file(dir.join(format!("{}.minisig", ARCHIVES[0])))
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
fn verifier_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[cfg(unix)]
fn assert_refused(dir: &Path, hole: &str) {
    let output = run_verifier(dir);
    assert!(
        !output.status.success(),
        "the shipped verifier must refuse {hole}, it printed: {}",
        verifier_output(&output)
    );
}

/// Refusal whose message names the arm that fired: several arms
/// refuse with the same exit code, and a review's mutation table
/// showed that an exit-code-only assertion lets a deleted arm hide
/// behind another one. The needle is the script's own message,
/// never a localized tool's.
#[cfg(unix)]
fn assert_refused_by(dir: &Path, hole: &str, needle: &str) {
    let output = run_verifier(dir);
    let text = verifier_output(&output);
    assert!(
        !output.status.success(),
        "the shipped verifier must refuse {hole}, it printed: {text}"
    );
    assert!(
        text.contains(needle),
        "the refusal of {hole} must come from the arm that says {needle:?}, it printed: {text}"
    );
}

#[cfg(unix)]
fn assert_refused_by_checksum_arm(dir: &Path, hole: &str) {
    // The checksum arm (sha256sum -c) runs before the per-archive
    // signatures, and minisign's failure message is not localized:
    // if the refusal came from a signature instead, the checksum
    // arm did not fire.
    let output = run_verifier(dir);
    let text = verifier_output(&output);
    assert!(
        !output.status.success(),
        "the shipped verifier must refuse {hole}, it printed: {text}"
    );
    assert!(
        !text.contains("Signature verification failed"),
        "the refusal of {hole} must come from the checksum arm, not from a signature check: {text}"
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
        "the committed release directory must verify: {}",
        verifier_output(&output)
    );
}

/// Every arm of the shipped verifier fires for some hole. The
/// holes are the mutations the three review rounds measured; the
/// labels say which arm each one must reach.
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

    // A foreign-named archive with a forged signature (round 2).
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

    // A lookalike name whose regex metacharacter used to match the
    // listed line (round 3): byte-identical copy, signature grafted.
    // The membership test is now literal, so the coverage arm
    // refuses it.
    assert_refused(
        &mutated("lookalike-name", |d| {
            std::fs::copy(
                d.join(ARCHIVES[0]),
                d.join("scancipher.rs-fixture-linux.tar.gz"),
            )
            .expect("copied");
            std::fs::copy(
                d.join(format!("{}.minisig", ARCHIVES[0])),
                d.join("scancipher.rs-fixture-linux.tar.gz.minisig"),
            )
            .expect("copied");
        }),
        "a lookalike-named archive grafted next to the listed one",
    );

    // A name carrying a backslash escape (round 4): awk -v turned
    // \170 into x, so this name became the listed name inside the
    // comparison and a previously signed archive smuggled under it
    // verified green. The membership test now reads the manifest
    // in the shell and compares whole names, so the raw name is
    // refused.
    assert_refused(
        &mutated("escape-name", |d| {
            std::fs::copy(
                d.join(ARCHIVES[0]),
                d.join("scancipher-rs-fixture-linu\\170.tar.gz"),
            )
            .expect("copied");
            std::fs::copy(
                d.join(format!("{}.minisig", ARCHIVES[0])),
                d.join("scancipher-rs-fixture-linu\\170.tar.gz.minisig"),
            )
            .expect("copied");
        }),
        "a backslash-escape-named archive that reads as a listed one",
    );

    // A dotted name (round 5): without dotglob, neither the archive
    // enumeration nor the whitelist saw dot files, and an unsigned
    // archive hidden as .scancipher-rs-1.0.0.tar.gz verified green.
    assert_refused_by(
        &mutated("hidden-archive", |d| {
            std::fs::copy(d.join(ARCHIVES[0]), d.join(".scancipher-rs-hidden.tar.gz"))
                .expect("copied");
            std::fs::copy(
                d.join(format!("{}.minisig", ARCHIVES[0])),
                d.join(".scancipher-rs-hidden.tar.gz.minisig"),
            )
            .expect("copied");
        }),
        "a dotted-name archive hidden next to the listed ones",
        "is not covered by SHA256SUMS",
    );

    // A stray file that is neither archive nor manifest: the
    // whitelist arm. A dotted stray file pins the whitelist's own
    // dotglob (round 6: scoping dotglob to the archive glob only
    // left the whitelist walk blind and the suite green).
    assert_refused_by(
        &mutated("stray-file", |d| {
            std::fs::write(d.join("rogue.txt"), "unsigned").expect("written");
        }),
        "a stray unsigned file",
        "unexpected file in the release directory: rogue.txt",
    );
    assert_refused_by(
        &mutated("dotted-stray-file", |d| {
            std::fs::write(d.join(".DS_Store"), "unsigned").expect("written");
        }),
        "a dotted stray file",
        "unexpected file in the release directory: .DS_Store",
    );

    // A hidden directory: not an archive, not the manifest - the
    // whitelist arm again, the case a review used to hide a payload.
    assert_refused_by(
        &mutated("hidden-directory", |d| {
            std::fs::create_dir_all(d.join(".payload")).expect("created");
            std::fs::write(d.join(".payload/payload.so"), "unsigned").expect("written");
        }),
        "a hidden directory beside the release",
        "unexpected file in the release directory: .payload",
    );

    // One of the two archives dropped, manifest intact: the
    // listed-file-present arm (a two-archive fixture is what makes
    // it reachable - with a single archive, the empty check fires
    // first). The message pins the arm: with the arm deleted, the
    // orphan loop refuses instead with the same exit code.
    assert_refused_by(
        &mutated("dropped-archive", |d| {
            std::fs::remove_file(d.join(ARCHIVES[1])).expect("removed");
        }),
        "a directory missing a listed archive",
        "which is not in the directory",
    );

    // A forged manifest signature (round 4): an archive and its
    // signature removed, the manifest rewritten to describe what
    // remains, its signature replaced with junk - the existence
    // guards pass and the directory looks complete, so the refusal
    // can only come from the manifest signature verification itself.
    // With that arm deleted from the script, this exact directory
    // verifies green (the round-4 reviewer demonstrated it).
    assert_refused(
        &mutated("forged-manifest-sig", |d| {
            std::fs::remove_file(d.join(ARCHIVES[1])).expect("removed");
            std::fs::remove_file(d.join(format!("{}.minisig", ARCHIVES[1]))).expect("removed");
            let sums = std::fs::read_to_string(d.join("SHA256SUMS")).expect("manifest");
            let doctored: String = sums
                .lines()
                .filter(|l| !l.contains(ARCHIVES[1]))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            std::fs::write(d.join("SHA256SUMS"), doctored).expect("rewritten");
            std::fs::write(
                d.join("SHA256SUMS.minisig"),
                "untrusted comment: forged\nRUTDDDDD\n",
            )
            .expect("written");
        }),
        "a directory with a doctored manifest and a forged manifest signature",
    );

    // A corrupted download: the archive's bytes flipped, manifest
    // and signatures intact - the checksum arm, which is how a
    // user catches a corrupted transfer.
    assert_refused_by_checksum_arm(
        &mutated("corrupted-download", |d| {
            let path = d.join(ARCHIVES[0]);
            let mut bytes = std::fs::read(&path).expect("archive readable");
            let mid = bytes.len() / 2;
            bytes[mid] = bytes[mid].wrapping_add(1);
            std::fs::write(path, bytes).expect("rewritten");
        }),
        "a corrupted archive",
    );

    // A listed archive with its signature deleted: the
    // per-archive signature-existence arm.
    assert_refused(
        &mutated("no-signature", |d| {
            std::fs::remove_file(d.join(format!("{}.minisig", ARCHIVES[1]))).expect("removed");
        }),
        "a listed archive without its signature",
    );

    // A junk signature replacing the archive's real one: the
    // per-archive signature-verification arm.
    assert_refused(
        &mutated("forged-signature", |d| {
            std::fs::write(
                d.join(format!("{}.minisig", ARCHIVES[0])),
                "untrusted comment: forged\nRUTBBBBB\n",
            )
            .expect("written");
        }),
        "a forged archive signature",
    );

    // A ghost signature with no archive beside the intact fixture:
    // the orphan arm (with both archives present, nothing else
    // fires on it).
    assert_refused(
        &mutated("orphaned-signature", |d| {
            std::fs::write(
                d.join("ghost.tar.gz.minisig"),
                "untrusted comment: ghost\nRUTCCCCC\n",
            )
            .expect("written");
        }),
        "an orphaned signature",
    );
}
