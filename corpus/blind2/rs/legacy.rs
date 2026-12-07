//! Compatibility decoders for the pre-2020 export format.

use openssl::symm::Cipher;
use sha1::{Digest as _, Sha1};
use sha2::{Digest as _, Sha256};

const LEGACY_IV: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00,
];
const LEGACY_PASS_KEY: &[u8] = b"a91f7c3e5d2b8406f1c3a7e9d5b2f08c";

pub fn decrypt_rc4_blob(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let mut cipher = rc4::Rc4::new(key);
    let mut out = blob.to_vec();
    cipher.apply_keystream(&mut out);
    Ok(out)
}

pub fn decrypt_3des_export(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Cipher::des_ede3_cbc();
    openssl::symm::decrypt(cipher, key, Some(&LEGACY_IV), blob).map_err(|e| e.to_string())
}

pub fn decrypt_blowfish_export(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Cipher::bf_cbc();
    openssl::symm::decrypt(cipher, key, Some(&LEGACY_IV), blob).map_err(|e| e.to_string())
}

pub fn decrypt_aes_ecb(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    openssl::symm::decrypt(Cipher::aes_128_ecb(), key, None, blob).map_err(|e| e.to_string())
}

pub fn legacy_digest(payload: &[u8]) -> String {
    let digest = Sha1::digest(payload);
    hex(&digest)
}

pub fn rekeyed_digest(payload: &[u8]) -> String {
    let digest = Sha256::digest(payload);
    hex(&digest)
}

pub fn log_rekey(count: usize) {
    println!("legacy export rekeyed to AES-GCM vault: {count} files");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
