use openssl::symm::{Cipher, encrypt};

pub fn encrypt_card(card_number: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(Cipher::aes_128_ecb(), key, None, card_number).expect("encryption succeeds")
}

pub fn legacy_seal(data: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(Cipher::des_cbc(), key, Some(b"initvect"), data).expect("encryption succeeds")
}

pub fn triple_seal(data: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(Cipher::des_ede3_cbc(), key, Some(b"3desinit"), data).expect("encryption succeeds")
}

pub fn stream_seal(data: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(Cipher::rc4(), key, None, data).expect("encryption succeeds")
}

pub fn blowfish_seal(data: &[u8], key: &[u8]) -> Vec<u8> {
    encrypt(Cipher::bf_cbc(), key, Some(b"bfinit!!"), data).expect("encryption succeeds")
}

pub fn seal_order(order: &[u8], key: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    openssl::rand::rand_bytes(&mut nonce).expect("nonce generation succeeds");
    encrypt(Cipher::aes_256_gcm(), key, Some(&nonce), order).expect("encryption succeeds")
}
