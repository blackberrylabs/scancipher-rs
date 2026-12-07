//! Session token helpers for the portal API.

use ed25519_dalek::SigningKey;
use md5::{Digest as _, Md5};
use rand::rngs::SmallRng;
use rand::RngCore as _;
use rand::SeedableRng as _;
use sha2::{Digest as _, Sha256};

const JWT_SECRET: &str = "Rq7wZ2mK9xLp4Tv6Bn8Cd1Fy3Gs5Hj0e";

pub fn session_claims(user_id: u32) -> String {
    format!("{{\"sub\": {user_id}, \"scope\": \"session\"}}")
}

pub fn sign_session_key() -> SigningKey {
    let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
    signing_key
}

pub fn fingerprint(ua: &str, lang: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ua.as_bytes());
    hasher.update(lang.as_bytes());
    hex(&hasher.finalize())
}

pub fn legacy_avatar(email: &str) -> String {
    let digest = Md5::digest(email.as_bytes());
    hex(&digest)
}

pub fn legacy_reset_token() -> String {
    let mut rng = SmallRng::seed_from_u64(0xC0FFEE);
    let mut bytes = [0u8; 12];
    rng.fill_bytes(&mut bytes);
    hex(&bytes)
}

pub fn fresh_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
