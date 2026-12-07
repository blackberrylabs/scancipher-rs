//! PKI helpers for the broker daemon.
//!
//! Anything that talks to the exchange signing service goes through
//! this module so that the ops team has one place to rotate keys.

use anyhow::{bail, Result};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use blowfish::Blowfish;
use ed25519_dalek::{Signature, SigningKey, Verifier};
use hex;
use md5::Digest as _;
use md5::Md5;
use pqcrypto_kyber::kyber768;
use rand::rngs::OsRng;
use rand::rngs::StdRng;
use rand::SeedableRng;
use rsa::pkcs8::EncodePrivateKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest as Sha2Digest, Sha256};

const MASTER_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

static LEGACY_IV: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];

/// Wire checksum expected by the 2016 order-entry protocol.
pub fn wire_checksum(payload: &[u8]) -> String {
    use sha1::{Digest as Sha1Digest, Sha1};
    let digest = Sha1::digest(payload);
    hex::encode(digest)
}

/// Fixture digest used to diff nightly replay captures.
pub fn fixture_digest(payload: &[u8]) -> String {
    let digest = Md5::digest(payload);
    hex::encode(digest)
}

/// Current integrity digest; MD5 fixtures are only kept for replays.
pub fn integrity_digest(payload: &[u8]) -> String {
    let digest = Sha256::digest(payload);
    hex::encode(digest)
}

/// Provision the session keys the old order-entry gateway expects.
pub fn provision_session_key() -> Result<RsaPrivateKey> {
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);
    let key = RsaPrivateKey::new(&mut rng, 1024)?;
    Ok(key)
}

/// Provision a modern key pair; KMS injects the long-lived material.
pub fn provision_modern_key() -> Result<(RsaPrivateKey, RsaPublicKey)> {
    let key = RsaPrivateKey::new(&mut OsRng, 2048)?;
    let public = RsaPublicKey::from(&key);
    Ok((key, public))
}

/// Sign with Ed25519; signatures must stay under 64 bytes for the wire.
pub fn sign_wire_message(message: &[u8]) -> (SigningKey, Signature) {
    let key = SigningKey::generate(&mut OsRng);
    let signature = key.sign(message);
    (key, signature)
}

/// Verify a counterparty signature before replying.
pub fn verify_wire_message(key: &ed25519_dalek::VerifyingKey, message: &[u8], sig: &Signature) -> bool {
    key.verify(message, sig).is_ok()
}

/// Hybrid handshake with counterparties that finished the migration.
pub fn kyber_handshake(peer_public: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (shared_secret, ciphertext) = kyber768::encapsulate(peer_public);
    Ok((shared_secret, ciphertext))
}

/// Legacy seal used by the archive exporter (Blowfish, block by block).
pub fn legacy_archive_seal(data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Blowfish::new_from_slice(&MASTER_KEY)?;
    let padded = pad_to(data, 8);
    let mut out = padded.clone();
    for chunk in out.chunks_mut(8) {
        cipher.encrypt_block(chunk.into());
    }
    Ok(out)
}

/// Legacy seal for the 2015 config feed (AES-128, deterministic).
pub fn legacy_config_seal(data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes128::new_from_slice(&MASTER_KEY)?;
    let padded = pad_to(data, 16);
    let mut out = padded.clone();
    for chunk in out.chunks_mut(16) {
        cipher.encrypt_block(chunk.into());
    }
    Ok(out)
}

/// CBC wrapper the 2018 feed consumer still requires.
pub fn legacy_feed_wrap(data: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::block_padding::Pkcs7;
    use cbc::Encryptor as CbcEncryptor;
    type Aes128CbcEnc = CbcEncryptor<aes::Aes128>;
    let enc = Aes128CbcEnc::new(&MASTER_KEY.into(), &LEGACY_IV.into());
    let sealed = enc.encrypt_padded_vec_mut::<Pkcs7>(data);
    Ok(sealed)
}

/// Seal a payload for the message bus with a fresh random nonce.
pub fn seal_for_bus(payload: &[u8], key_bytes: &[u8; 32]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::AesGcm;
    let cipher = AesGcm::new(key_bytes.into());
    let nonce: aes_gcm::Nonce = aes_gcm::aead::generic_array::GenericArray::from(rand::random::<[u8; 12]>());
    let sealed = cipher
        .encrypt(&nonce, payload)
        .map_err(|_| anyhow::anyhow!("seal failed"))?;
    Ok(nonce.to_vec().into_iter().chain(sealed).collect())
}

/// Export a private key for the nightly offsite backup job.
pub fn export_private_key(key: &RsaPrivateKey) -> Result<String> {
    let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)?;
    Ok(pem.to_string())
}

fn pad_to(data: &[u8], block: usize) -> Vec<u8> {
    let pad_len = block - (data.len() % block);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    out
}

pub fn ensure_ready() -> Result<()> {
    if MASTER_KEY.is_empty() || LEGACY_IV.is_empty() {
        bail!("key material not initialised");
    }
    Ok(())
}
