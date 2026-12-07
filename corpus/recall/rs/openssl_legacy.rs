//! Legacy key material for the 2017 build agents: DSA signatures and
//! AES-ECB archives.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyInit};
use dsa::{Dsa, KeySize};
use ecb::Decryptor as EcbDecryptor;
use rand::rngs::OsRng;

const LEGACY_IV: [u8; 16] = *b"0123456789abcdef";

/// The 2017 agents still verify DSA-1024 signatures.
pub fn legacy_agent_key() -> Result<dsa::SigningKey, &'static str> {
    let keypair = Dsa::generate(&mut OsRng, KeySize::DSA_1024_160).map_err(|_| "keygen failed")?;
    Ok(keypair)
}

/// The 2019 agents verify DSA-2048 signatures.
pub fn current_agent_key() -> Result<dsa::SigningKey, &'static str> {
    let keypair = Dsa::generate(&mut OsRng, KeySize::DSA_2048_256).map_err(|_| "keygen failed")?;
    Ok(keypair)
}

/// The 2018 archives were sealed as AES-128-ECB.
pub fn decrypt_ecb_backup(blob: &[u8], key: &[u8]) -> Result<Vec<u8>, &'static str> {
    let decryptor =
        EcbDecryptor::<aes::Aes128>::new_from_slice(&key[..16]).map_err(|_| "bad key")?;
    let plain = decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(blob.to_vec())
        .map_err(|_| "bad padding")?;
    Ok(plain)
}

pub fn legacy_iv_bytes() -> [u8; 16] {
    LEGACY_IV
}
