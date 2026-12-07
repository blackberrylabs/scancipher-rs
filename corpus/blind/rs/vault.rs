//! Local secret vault for the desktop client. Imports the legacy
//! backup format (Blowfish, then 3DES, then AES-ECB across the
//! years) and stores everything back as AES-GCM.

use aes::cipher::{block_padding::Pkcs7, BlockDecrypt, BlockDecryptMut, KeyInit};
use blowfish::Blowfish;
use des::Des;
use ecb::Decryptor as EcbDecryptor;

const LEGACY_IV: [u8; 16] = *b"0123456789abcdef";
const MASTER_KEY: &str = "e9c2f8a4b6d1f0a3c5e7b9d1f3a5c7e9";
const LEGACY_BLOWFISH_KEY: &[u8] = b"Wq3zX7vK9pR5mN2jL8tE6bY1";

/// Block-at-a-time decrypt, the shape of the 2016 backups.
pub fn decrypt_blowfish_backup(blob: &[u8]) -> Vec<u8> {
    let cipher = Blowfish::new_from_slice(LEGACY_BLOWFISH_KEY).expect("key is 24 bytes");
    let mut plain = Vec::with_capacity(blob.len());
    for chunk in blob.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        plain.extend_from_slice(&block);
    }
    plain
}

/// The 2014 backups were single DES; still importable.
pub fn decrypt_des_backup(blob: &[u8]) -> Vec<u8> {
    let cipher = Des::new_from_slice(&MASTER_KEY.as_bytes()[..8]).expect("key is 8 bytes");
    let mut plain = Vec::with_capacity(blob.len());
    for chunk in blob.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        plain.extend_from_slice(&block);
    }
    plain
}

/// The 2018 refresh switched the container to AES-128 in ECB.
pub fn decrypt_ecb_backup(blob: &[u8]) -> Result<Vec<u8>, &'static str> {
    let decryptor =
        EcbDecryptor::<aes::Aes128>::new_from_slice(&MASTER_KEY.as_bytes()[..16]).map_err(|_| "bad key")?;
    let plain = decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(blob.to_vec())
        .map_err(|_| "bad padding")?;
    Ok(plain)
}

pub fn master_key_bytes() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, b) in MASTER_KEY.bytes().enumerate() {
        key[i] = b;
    }
    key
}

pub fn legacy_iv_bytes() -> [u8; 16] {
    LEGACY_IV
}
