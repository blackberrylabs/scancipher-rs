//! Legacy block ciphers retained for pre-2020 sessions and archives.
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit, KeyInit};
use aes::Aes128;
use des::{Des, TdesEde3};
use ecb::Encryptor;

/// Keys the 2020 incident response runbook pinned in code; new keys
/// live in the vault, these only decrypt old records.
const LEGACY_SESSION_KEY: &[u8; 16] = b"session-key-2017";
static SESSION_IV: [u8; 16] = [0x33; 16];

type Aes128EcbEnc = Encryptor<Aes128>;

pub fn legacy_stream_decrypt(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let mut cipher = Des::new_from_slice(key).expect("8 byte key");
    cipher.decrypt_padded_vec_mut::<Pkcs7>(blob).expect("legacy blob")
}

pub fn archive_decrypt(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let mut cipher = TdesEde3::new_from_slice(key).expect("24 byte key");
    cipher.decrypt_padded_vec_mut::<Pkcs7>(blob).expect("archive blob")
}

pub fn config_seal(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let enc = Aes128EcbEnc::new_from_slice(key).expect("16 byte key");
    enc.encrypt_padded_vec_mut::<Pkcs7>(blob)
}

pub fn session_cbc_decrypt(blob: &[u8]) -> Vec<u8> {
    let dec = cbc::Decryptor::<Aes128>::new_from_slices(LEGACY_SESSION_KEY, &SESSION_IV).unwrap();
    dec.decrypt_padded_vec_mut::<Pkcs7>(blob).expect("session blob")
}
