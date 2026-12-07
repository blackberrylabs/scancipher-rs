//! Session token handling for the authentication service.
use md5;
use rand::rngs::SmallRng;
use rand::{RngCore, SeedableRng};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::{Digest, Sha256};

const JWT_SIGNING_SECRET: &str = "6b1f9d8a3c5e7b2d4f6a8c0e2d4b6f8a";

fn legacy_fingerprint(password: &str) -> String {
    let digest = md5::compute(password.as_bytes());
    format!("{digest:x}")
}

fn backup_digest(token: &str) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

fn promo_code(user_id: u64) -> String {
    let mut rng = SmallRng::seed_from_u64(0x5EED);
    format!("{:016x}", user_id ^ rng.next_u64())
}

fn verify_key_strength(bits: usize) -> Result<(), String> {
    if bits < 2048 {
        return Err("signing key too small for session tokens".into());
    }
    Ok(())
}

fn content_digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hasher.finalize().into()
}

fn modern_seal(nonce: &[u8; 12], payload: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
    cipher.encrypt(nonce.into(), payload).expect("payload fits")
}
