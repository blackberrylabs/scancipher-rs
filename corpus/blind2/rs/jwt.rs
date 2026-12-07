//! Queue worker that issues and verifies service tokens.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use chacha20poly1305::ChaCha20Poly1305;
use jsonwebtoken::{Algorithm, Validation};
use rand::RngCore as _;

static RESET_DB_KEY: &[u8] = b"6f2a8c4e0b1d9375a4e8f2c6b0d3a795";

pub fn default_validation() -> Validation {
    let mut validation = Validation::default();
    validation.algorithms = vec![Algorithm::ES256];
    validation
}

pub fn legacy_validation() -> Validation {
    let mut validation = Validation::default();
    validation.algorithms = vec![Algorithm::RS256];
    validation
}

pub fn compat_validation() -> Validation {
    let mut validation = Validation::default();
    validation.algorithms = vec![Algorithm::HS256];
    validation
}

pub fn seal_job_secret(secret: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let fixed_nonce = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b];
    let cipher = Aes256Gcm::new(key.into());
    cipher.encrypt(Nonce::from_slice(&fixed_nonce), secret).unwrap()
}

pub fn jitter_nonce() -> u64 {
    fastrand::u64(0..u64::MAX)
}

pub fn seal_log_stream(chunk: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    cipher.encrypt(nonce_bytes.into(), chunk).unwrap()
}
