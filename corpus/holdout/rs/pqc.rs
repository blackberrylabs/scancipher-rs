//! Relay handshake built on the PQClean Kyber bindings.
use pqcrypto_kyber::kyber768;
use pqcrypto_traits::kem::{PublicKey as _, SharedSecret as _};

/// Client-side encapsulation against the relay public key.
pub fn encapsulate(peer: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let pk = pqcrypto_traits::kem::PublicKey::from_bytes(peer).expect("public key");
    let (shared_secret, ciphertext) = kyber768::encapsulate(&pk);
    (ciphertext.as_slice().to_vec(), shared_secret.as_slice().to_vec())
}
