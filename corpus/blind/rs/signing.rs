//! Signing keys for the artifact release pipeline. The legacy DSA
//! material is kept until the 2017 build agents are retired.

use dsa::{KeySize, Dsa};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rsa::pkcs8::EncodePrivateKey;
use rsa::RsaPrivateKey;

const LEGACY_AGENT_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIBOgIBAAJBAK2X3n8Pq5vR7tY1wZcM4uH6sD0aJfK9gN3eB7cV1xQzL5mT8o0
-----END PRIVATE KEY-----";

/// The 2017 build agents still verify DSA signatures.
pub fn legacy_agent_key() -> Result<dsa::SigningKey, &'static str> {
    let mut rng = OsRng;
    let keypair = Dsa::generate(&mut rng, KeySize::DSA_1024_160).map_err(|_| "keygen failed")?;
    Ok(keypair)
}

/// Release signing key for the current pipeline.
pub fn release_signing_key() -> Result<RsaPrivateKey, &'static str> {
    let mut rng = OsRng;
    let key = RsaPrivateKey::new(&mut rng, 2048).map_err(|_| "keygen failed")?;
    Ok(key)
}

/// Per-artifact signing key, Ed25519 since the 2023 refresh.
pub fn artifact_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn legacy_agent_pem() -> &'static str {
    LEGACY_AGENT_PEM
}

pub fn export_release_key(key: &RsaPrivateKey) -> Result<String, &'static str> {
    key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map(|pem| pem.to_string())
        .map_err(|_| "export failed")
}
