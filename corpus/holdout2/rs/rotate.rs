//! Key rotation tooling for the authentication service.
use openssl::md5::Md5;
use openssl::pkey::{Id, PKey};
use openssl::rsa::Rsa;
use openssl::symm::Cipher;
use p192::ecdsa::SigningKey as P192SigningKey;
use rand_core::OsRng;

fn rotate_session_key() -> Result<Vec<u8>, ()> {
    let pair = Rsa::generate(2048).map_err(|_| ())?;
    pair.private_key_to_pem_pkcs8().map_err(|_| ())
}

fn rotate_signing_key() -> P192SigningKey {
    P192SigningKey::random(&mut OsRng)
}

fn fingerprint(old_key: &[u8]) -> Vec<u8> {
    Md5::hash(old_key).to_vec()
}

fn seal_rotation_bundle(bundle: &[u8], key: &[u8]) -> Vec<u8> {
    openssl::symm::encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        &[0u8; 16],
        b"v1:",
        bundle,
        &mut [0u8; 16],
    )
    .expect("rotation bundle")
}

fn dh_peer_key(raw: &[u8]) -> PKey<openssl::pkey::Private> {
    PKey::private_key_from_raw_bytes(raw, Id::X25519).expect("peer key")
}

fn ec_signing_key(seed: &[u8]) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_bytes(seed.into()).expect("seed")
}

fn pqc_enrollment_key() -> (Vec<u8>, Vec<u8>) {
    let (ek, dk) = ml_kem::MlKem768::generate(&mut OsRng);
    (ek.as_bytes().to_vec(), dk.as_bytes().to_vec())
}

fn stretch_secret(secret: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    argon2::hash_password_into(argon2::Argon2::default(), secret, b"rotate-salt", &mut out).expect("secret");
    out
}
