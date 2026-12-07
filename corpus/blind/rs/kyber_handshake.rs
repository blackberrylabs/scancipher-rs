//! Post-quantum handshake evaluation for the mesh transport.
//! Kyber and Dilithium via the pqcrypto bindings, X25519 as the
//! production baseline, ChaCha20-Poly1305 for the record layer.

use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit};
use pqcrypto_dilithium::dilithium2;
use pqcrypto_kyber::kyber1024;
use pqcrypto_mlkem::mlkem768;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub fn mlkem_handshake() -> (Vec<u8>, Vec<u8>) {
    let (public_key, secret_key) = mlkem768::keypair();
    let (shared_secret, ciphertext) = mlkem768::encapsulate(public_key.as_bytes());
    let _ = secret_key;
    (ciphertext.as_bytes().to_vec(), shared_secret.as_bytes().to_vec())
}

pub fn kyber_handshake() -> (Vec<u8>, Vec<u8>) {
    let (public_key, secret_key) = kyber1024::keypair();
    let (shared_secret, ciphertext) = kyber1024::encapsulate(public_key.as_bytes());
    let _ = secret_key;
    (ciphertext.as_bytes().to_vec(), shared_secret.as_bytes().to_vec())
}

pub fn dilithium_identity() -> (Vec<u8>, Vec<u8>) {
    let (public_key, secret_key) = dilithium2::keypair();
    (public_key.as_bytes().to_vec(), secret_key.as_bytes().to_vec())
}

pub fn current_handshake(peer_public: [u8; 32]) -> ([u8; 32], PublicKey) {
    let secret = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);
    let shared = secret.diffie_hellman(&PublicKey::from(peer_public));
    (shared.to_bytes(), public)
}

pub fn seal_record(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    cipher.encrypt(nonce.into(), plaintext)
}
