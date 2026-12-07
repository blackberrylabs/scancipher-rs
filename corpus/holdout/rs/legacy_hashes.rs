//! Digest helpers kept for the 2016 wire format.
use des::cipher::{BlockDecryptMut, KeyInit as _};
use des::Des;
use md5::Md5;
use rc4::{consts::*, Rc4};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

// SHA-256 of the empty payload: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

/// Old request integrity hash.
pub fn old_checksum(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    hex(&digest)
}

/// Pre-2017 signature digest.
pub fn old_signature_digest(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    hex(&digest)
}

/// Current artifact digest.
pub fn artifact_digest(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex(&digest)
}

/// Legacy stream obfuscation from the audit log importer.
pub fn scramble(buf: &mut [u8], key: &[u8; 16]) {
    let mut cipher = Rc4::<U16>::new(key.into());
    cipher.apply_keystream(buf);
}

/// Single-block DES decrypt for the 2013 ledger blobs.
pub fn ledger_decrypt(block: &mut [u8; 8], key: &[u8; 8]) {
    let mut cipher = Des::new_from_slice(key).expect("des key");
    cipher.decrypt_block_mut(block.into());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
