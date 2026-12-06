//! The phase 7 release-signing criterion, pinned in CI: the committed
//! public key (`keys/scancipher.pub`) verifies the committed fixture
//! signature, and tampered content fails. A user verifies a released
//! archive exactly the same way (`scripts/verify-release.sh`,
//! minisign under the hood), so the fixture exercises the real
//! verification path, not an approximation of it.

use std::fs;
use std::path::Path;

fn fixture_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/signing")
}

fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn committed_public_key_verifies_the_committed_signature() {
    let data = fs::read(fixture_dir().join("notice.txt")).expect("fixture readable");
    let public_key = minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses");
    let signature = minisign_verify::Signature::from_file(fixture_dir().join("notice.txt.minisig"))
        .expect("committed signature parses");
    public_key
        .verify(&data, &signature, false)
        .expect("the committed signature verifies against the committed public key");
}

#[test]
fn tampered_content_fails_verification() {
    let mut data = fs::read(fixture_dir().join("notice.txt")).expect("fixture readable");
    let public_key = minisign_verify::PublicKey::from_file(repo_root().join("keys/scancipher.pub"))
        .expect("committed public key parses");
    let signature = minisign_verify::Signature::from_file(fixture_dir().join("notice.txt.minisig"))
        .expect("committed signature parses");
    // Flip one byte in the middle of the content: the signature was
    // made for the original bytes and must reject the tampered file.
    let mid = data.len() / 2;
    data[mid] = data[mid].wrapping_add(1);
    assert!(
        public_key.verify(&data, &signature, false).is_err(),
        "tampered content must fail signature verification"
    );
}
