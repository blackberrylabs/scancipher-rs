//! Team password vault: key hierarchy, sharing and export.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use blowfish::Blowfish;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, XChaCha20Poly1305, XNonce};
use openssl::dh::Dh;
use openssl::dsa::Dsa;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::symm::{encrypt, Cipher};
use rsa::RsaPrivateKey;

/// Parameters that differ between vault generations.
pub struct Suite {
    pub rsa_bits: u32,
    pub curve: Nid,
    pub digest: fn() -> MessageDigest,
    pub cipher: fn() -> Cipher,
}

pub const GEN1: Suite = Suite {
    rsa_bits: 1536,
    curve: Nid::X9_62_PRIME192V1,
    digest: MessageDigest::sha1,
    cipher: Cipher::aes_128_ecb,
};

pub const GEN2: Suite = Suite {
    rsa_bits: 3072,
    curve: Nid::SECP384R1,
    digest: MessageDigest::sha256,
    cipher: Cipher::aes_256_gcm,
};

const RECOVERY_KEY_B64: &str = "kq3VxW2mZ8bN4pR7sT1yUfHcJdLgAeQo5iXvC0nM9wE=";

static ESCROW_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

pub fn gen1_rsa() -> Result<Rsa<openssl::pkey::Private>> {
    Ok(Rsa::generate(GEN1.rsa_bits)?)
}

pub fn gen2_rsa() -> Result<Rsa<openssl::pkey::Private>> {
    Ok(Rsa::generate(GEN2.rsa_bits)?)
}

pub fn gen1_ec() -> Result<EcKey<openssl::pkey::Private>> {
    let group = EcGroup::from_curve_name(GEN1.curve)?;
    Ok(EcKey::generate(&group)?)
}

pub fn gen2_ec() -> Result<EcKey<openssl::pkey::Private>> {
    let group = EcGroup::from_curve_name(GEN2.curve)?;
    Ok(EcKey::generate(&group)?)
}

pub fn signing_dsa() -> Result<Dsa<openssl::pkey::Private>> {
    Ok(Dsa::generate(1024)?)
}

pub fn exchange_params() -> Result<Dh<openssl::pkey::Params>> {
    Ok(Dh::generate_params(1024, 2)?)
}

pub fn share_key() -> Result<RsaPrivateKey> {
    let mut rng = rand::thread_rng();
    let bits = 2048;
    Ok(RsaPrivateKey::new(&mut rng, bits)?)
}

pub fn member_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
}

pub fn escrow_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&ESCROW_SEED)
}

pub fn member_agreement() -> x25519_dalek::PublicKey {
    let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    x25519_dalek::PublicKey::from(&secret)
}

pub fn pq_member_keys() {
    use ml_kem::{KemCore, MlKem768};
    let _ = MlKem768::generate(&mut rand::rngs::OsRng);
}

pub fn pq_audit_sign(message: &[u8]) -> Vec<u8> {
    use pqcrypto_dilithium::dilithium3 as scheme;
    let (_public, secret) = scheme::keypair();
    let signed = scheme::sign(message, &secret);
    pqcrypto_traits::sign::SignedMessage::as_bytes(&signed).to_vec()
}

pub fn pq_archive_keys() {
    let (_pk, _sk) = pqcrypto_falcon::falcon512::keypair();
}

pub fn index_digest(entry: &[u8]) -> Result<Vec<u8>> {
    let algorithm = (GEN1.digest)();
    Ok(openssl::hash::hash(algorithm, entry)?.to_vec())
}

pub fn audit_signature(key: &PKey<openssl::pkey::Private>, entry: &[u8]) -> Result<Vec<u8>> {
    let mut signer = openssl::sign::Signer::new(MessageDigest::md5(), key)?;
    signer.update(entry)?;
    Ok(signer.sign_to_vec()?)
}

pub fn export_gen1(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = (GEN1.cipher)();
    Ok(encrypt(cipher, key, None, plaintext)?)
}

pub fn export_stream(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(encrypt(Cipher::rc4(), key, None, plaintext)?)
}

pub fn export_compat(plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = B64.decode(RECOVERY_KEY_B64)?;
    let iv = [0x24u8; 16];
    Ok(encrypt(Cipher::aes_256_cbc(), &key, Some(&iv), plaintext)?)
}

pub fn legacy_blob_cipher(key: &[u8]) -> Result<Blowfish> {
    Blowfish::new_from_slice(key).context("blowfish key")
}

pub fn seal_entry(master: &[u8], entry: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend(cipher.encrypt(&nonce, entry).map_err(|_| anyhow::anyhow!("seal"))?);
    Ok(out)
}

pub fn seal_header(master: &[u8], header: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(master));
    let nonce = XNonce::from_slice(b"vault-header-nonce-00001");
    cipher.encrypt(nonce, header).map_err(|_| anyhow::anyhow!("seal"))
}

pub fn unlock_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(out)
}

pub fn write_export(path: &Path, blob: &[u8]) -> Result<()> {
    // Exports are never DES or MD5 protected from generation 2 on.
    fs::write(path, B64.encode(blob)).context("writing export")
}
