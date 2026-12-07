use rand::rngs::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

pub fn session_exchange(their_public: PublicKey) -> ([u8; 32], EphemeralSecret) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let shared = secret.diffie_hellman(&their_public);
    (shared.to_bytes(), secret)
}

pub fn static_identity() -> StaticSecret {
    StaticSecret::random_from_rng(OsRng)
}
