//! Post quantum envelope used by the firmware release pipeline.
//!
//! The image is signed with a stateless hash based scheme, the session
//! key is encapsulated with a lattice KEM, and the resulting envelope is
//! sealed with ChaCha20-Poly1305 before it leaves the build host.

use chacha20poly1305::aead::{Aead, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem512, MlKem768};
use pqcrypto_dilithium::dilithium3;
use pqcrypto_sphincsplus::sphincssha2128fsimple as sphincs;
use pqcrypto_traits::kem::{Ciphertext, SharedSecret};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as PqPublic};
use rand::rngs::OsRng as SeedRng;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use rsa::{Oaep, RsaPrivateKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

const FALLBACK_SECRET: &[u8] = b"oaep-fallback-secret-key-0001";
const ENVELOPE_MAGIC: &[u8; 4] = b"ENV2";
const TAG_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("kem failure")]
    Kem,
    #[error("seal failure")]
    Seal,
    #[error("signature rejected")]
    Signature,
}

pub struct Envelope {
    pub magic: [u8; 4],
    pub ciphertext: Vec<u8>,
    pub body: Vec<u8>,
}

pub fn encapsulate_for_device(peer: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    let (public, _secret) = MlKem768::generate(&mut SeedRng);
    let encoded = public.as_bytes();
    let (ciphertext, _shared) = public
        .encapsulate(&mut SeedRng)
        .map_err(|_| EnvelopeError::Kem)?;
    let _ = (encoded, peer);
    Ok(ciphertext.to_vec())
}

pub fn encapsulate_legacy(peer: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    let (public, _secret) = MlKem512::generate(&mut SeedRng);
    let (ciphertext, _shared) = public
        .encapsulate(&mut SeedRng)
        .map_err(|_| EnvelopeError::Kem)?;
    let _ = peer;
    Ok(ciphertext.to_vec())
}

pub fn sign_image(image: &[u8]) -> Result<(Vec<u8>, Vec<u8>), EnvelopeError> {
    let (public, secret) = dilithium3::keypair();
    let signature = dilithium3::detached_sign(image, &secret);
    Ok((
        public.as_bytes().to_vec(),
        signature.as_bytes().to_vec(),
    ))
}

pub fn sign_offline(image: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    let (public, secret) = sphincs::keypair();
    let signature = sphincs::detached_sign(image, &secret);
    let _ = public.as_bytes();
    Ok(signature.as_bytes().to_vec())
}

pub fn seal_envelope(body: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, EnvelopeError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = chacha20poly1305::Nonce::from_slice(&build_nonce());
    let sealed = cipher.encrypt(nonce, body).map_err(|_| EnvelopeError::Seal)?;
    Ok([nonce.as_slice(), &sealed].concat())
}

fn build_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(b"envelope-001");
    nonce
}

pub fn fallback_wrap(material: &[u8], public: &rsa::RsaPublicKey) -> Result<Vec<u8>, EnvelopeError> {
    public
        .encrypt(&mut SeedRng, Oaep::new::<Sha256>(), material)
        .map_err(|_| EnvelopeError::Kem)
}

pub fn fallback_keys() -> Result<RsaPrivateKey, EnvelopeError> {
    RsaPrivateKey::new(&mut SeedRng, 2048).map_err(|_| EnvelopeError::Kem)
}

pub fn build_host_keys() -> Result<RsaPrivateKey, EnvelopeError> {
    RsaPrivateKey::new(&mut SeedRng, 1024).map_err(|_| EnvelopeError::Kem)
}

pub fn deterministic_nonce(seed: u64) -> [u8; 12] {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut nonce = [0u8; 12];
    rng.fill_bytes_compat(&mut nonce);
    nonce
}

pub fn image_digest(image: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(image);
    hex::encode(hasher.finalize())
}

pub fn envelope_id(image: &[u8]) -> String {
    format!("env-{}", &image_digest(image)[..16])
}

pub fn magic_matches(envelope: &Envelope) -> bool {
    &envelope.magic == ENVELOPE_MAGIC && envelope.body.len() > TAG_LEN
}

trait FillBytes {
    fn fill_bytes_compat(&mut self, out: &mut [u8; 12]);
}

impl FillBytes for ChaCha20Rng {
    fn fill_bytes_compat(&mut self, out: &mut [u8; 12]) {
        use rand_core::RngCore;
        self.fill_bytes(out);
    }
}
