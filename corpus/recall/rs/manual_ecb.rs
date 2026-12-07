use aes::cipher::{BlockDecrypt, BlockEncrypt, BlockEncryptMut, KeyInit};
use aes::Aes128;

pub fn legacy_ecb_encrypt(data: &mut [u8], key: &[u8]) {
    let cipher = Aes128::new_from_slice(key).expect("key size");
    for chunk in data.chunks_mut(16) {
        cipher.encrypt_block(chunk.into());
    }
}

pub fn legacy_ecb_decrypt(data: &mut [u8], key: &[u8]) {
    let cipher = Aes128::new_from_slice(key).expect("key size");
    for chunk in data.chunks_mut(16) {
        cipher.decrypt_block(chunk.into());
    }
}

pub fn legacy_ecb_encrypt_parallel(data: &mut [u8], key: &[u8]) {
    let cipher = Aes128::new_from_slice(key).expect("key size");
    for chunk in data.chunks_mut(64) {
        cipher.encrypt_par_blocks(chunk.into());
    }
}
