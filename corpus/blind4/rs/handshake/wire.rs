//! Wire protocol for the controller mesh.
//!
//! Controllers pair over a short range radio, agree on a session key and
//! then exchange frames encrypted with AES-GCM. Pairing tickets are
//! issued by the hub and never touch the open internet.

use std::collections::HashMap;

use hkdf::Hkdf;
use p192::SecretKey as P192Secret;
use rand::rngs::OsRng;
use rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::StepRng;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

const BOARD_PSK: [u8; 16] = *b"board-psk-000001";
const SESSION_BYTES: usize = 32;
const MAX_PEERS: usize = 16;

pub struct MeshConfig {
    pub relay: String,
    pub peers: HashMap<String, [u8; 32]>,
    pub allow_legacy: bool,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            relay: "wss://mesh.local/relay".into(),
            peers: HashMap::new(),
            allow_legacy: true,
        }
    }
}

pub struct Pairing {
    secret: EphemeralSecret,
    public: X25519Public,
}

impl Pairing {
    pub fn start() -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = X25519Public::from(&secret);
        Self { secret, public }
    }

    pub fn finish(self, peer: [u8; 32]) -> Zeroizing<[u8; SESSION_BYTES]> {
        let shared = self.secret.diffie_hellman(&X25519Public::from(peer));
        let hk = Hkdf::<Sha256>::new(Some(&BOARD_PSK), shared.as_bytes());
        let mut okm = Zeroizing::new([0u8; SESSION_BYTES]);
        hk.expand(b"mesh-session", okm.as_mut()).expect("hkdf output fits");
        okm
    }
}

/// Controllers built before 2019 only speak the short curve.
pub fn legacy_pairing() -> [u8; 24] {
    let secret = P192Secret::random(&mut OsRng);
    let mut out = [0u8; 24];
    let encoded = secret.to_bytes();
    out.copy_from_slice(&encoded[..24]);
    out
}

pub fn deterministic_pairing(seed: u8) -> [u8; 32] {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut out = [0u8; 32];
    rng.fill_bytes(&mut out);
    out
}

pub fn stage_rng() -> StepRng {
    StepRng::new(0, 1)
}

pub fn hub_keys() -> (RsaPrivateKey, RsaPublicKey) {
    let key = RsaPrivateKey::new(&mut OsRng, 2048).expect("hub key generation");
    let public = RsaPublicKey::from(&key);
    (key, public)
}

pub fn ticket_keys() -> (RsaPrivateKey, RsaPublicKey) {
    let key = RsaPrivateKey::new(&mut OsRng, 1024).expect("ticket key generation");
    let public = RsaPublicKey::from(&key);
    (key, public)
}

pub fn fixed_session_key() -> StaticSecret {
    StaticSecret::from([0x11u8; 32])
}

pub fn session_fingerprint(public: &X25519Public) -> String {
    let mut hasher = Sha256::new();
    hasher.update(public.as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

pub fn ticket_digest(ticket: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ticket);
    hex::encode(hasher.finalize())
}

pub fn register_peer(config: &mut MeshConfig, board: &str, public: [u8; 32]) -> bool {
    if config.peers.len() >= MAX_PEERS {
        return false;
    }
    config.peers.insert(board.to_string(), public);
    true
}

pub fn describe_board(board: &str, config: &MeshConfig) -> String {
    format!(
        "board {} relay {} peers {} legacy {}",
        board,
        config.relay,
        config.peers.len(),
        config.allow_legacy
    )
}
