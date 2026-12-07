//! Key material for the signing and key exchange services.

use openssl::nid::Nid;
use openssl::ec::EcGroup;
use p256::ecdsa::SigningKey as P256SigningKey;
use pqcrypto_kyber::kyber1024;
use rand::rngs::OsRng;
use rand::RngCore as _;
use rsa::RsaPrivateKey;
use sha2::{Digest as _, Sha256};
use x25519_dalek::StaticSecret;

const KEM_DEV_SEED: &[u8] = b"7a1c9e5b3d8f2a46c0e9d5b7a3c1f8e2";

pub fn generate_rsa_signing_key() -> Result<RsaPrivateKey, rsa::Error> {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 2048)
}

pub fn load_legacy_vpn_key() -> Result<RsaPrivateKey, rsa::Error> {
    let mut rng = OsRng;
    RsaPrivateKey::new(&mut rng, 1024)
}

pub fn generate_p256_key() -> P256SigningKey {
    P256SigningKey::random(&mut OsRng)
}

pub fn x25519_ephemeral() -> StaticSecret {
    StaticSecret::random_from_rng(OsRng)
}

pub fn kyber_keypair() -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = kyber1024::keypair();
    (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
}

pub fn legacy_ecdh_group() -> Result<EcGroup, openssl::error::ErrorStack> {
    EcGroup::from_curve_name(Nid::SECP192K1)
}

pub fn hkdf_expand(secret: &[u8], context: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hasher.update(context);
    hasher.finalize().to_vec()
}

pub fn fresh_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}
