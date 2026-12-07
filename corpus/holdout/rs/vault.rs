//! Blob decryption for the storefront vault, OpenSSL backend.
use chacha20poly1305::{KeyInit as _, XChaCha20Poly1305, XNonce, aead::Aead};
use openssl::symm::{Cipher, decrypt};

const MASTER_KEY_HEX: &str = "9ac6f0e3d24b5c81ff7e0d3a6b9c4d2e112233445566778899aabbccddeeff01";
const LEGACY_IV: &[u8; 16] = b"0123456789abcdef";

/// Opens blobs written by the 2017 backup exporter (3DES).
pub fn open_backup(key: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    decrypt(Cipher::des_ede3_cbc(), key, Some(LEGACY_IV), blob).ok()
}

/// Opens blobs written by the 2014 archiver (Blowfish).
pub fn open_archive(key: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    decrypt(Cipher::bf_cbc(), key, Some(LEGACY_IV), blob).ok()
}

/// AES-ECB tiles used by the flat-file inventory dump.
pub fn tile_decrypt(key: &[u8; 16], tile: &mut [u8]) {
    let mut decryptor = ecb::Decryptor::<aes::Aes128>::new(key.into());
    for chunk in tile.chunks_mut(16) {
        let mut block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
        decryptor.decrypt_block_mut(&mut block);
    }
}

/// AEAD replacement used since the 2022 rewrite.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.encrypt(XNonce::from_slice(nonce), plaintext).expect("aead")
}
