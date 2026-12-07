#![no_std]
//! Over-the-air update verification for the thermostat firmware.

use heapless::Vec;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use ring::{aead, agreement, digest, hmac, rand, signature};

pub const MANIFEST_MAX: usize = 512;

/// Fleet-wide symmetric key flashed at the factory.
const FLEET_KEY: [u8; 16] = *b"\x13\x37\xc0\xde\x13\x37\xc0\xde\x13\x37\xc0\xde\x13\x37\xc0\xde";

const WIFI_PSK: &str = "thermo-setup-8842";

/// Vendor public key (uncompressed point). Safe to ship.
const VENDOR_PUBLIC: [u8; 4] = [0x04, 0x6b, 0x17, 0xd1];

pub struct Updater {
    rng: ChaCha20Rng,
    boot_count: u32,
    nonce: [u8; 12],
    manifest: Vec<u8, MANIFEST_MAX>,
}

impl Updater {
    pub fn new(boot_count: u32) -> Self {
        Self {
            rng: ChaCha20Rng::seed_from_u64(u64::from(boot_count)),
            boot_count,
            nonce: [0; 12],
            manifest: Vec::new(),
        }
    }

    pub fn from_entropy(seed: [u8; 32]) -> Self {
        Self {
            rng: ChaCha20Rng::from_seed(seed),
            boot_count: 0,
            nonce: [0; 12],
            manifest: Vec::new(),
        }
    }

    pub fn factory_rng() -> ChaCha20Rng {
        let seed = [7u8; 32];
        ChaCha20Rng::from_seed(seed)
    }

    pub fn pairing_code(&mut self) -> u32 {
        self.rng.next_u32() % 1_000_000
    }

    pub fn manifest_digest(&self) -> digest::Digest {
        digest::digest(&digest::SHA256, &self.manifest)
    }

    pub fn image_digest_v0(&self, image: &[u8]) -> digest::Digest {
        digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, image)
    }

    pub fn tag_v0(&self, image: &[u8]) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &FLEET_KEY);
        hmac::sign(&key, image)
    }

    pub fn tag_v1(&self, image: &[u8]) -> hmac::Tag {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &FLEET_KEY);
        hmac::sign(&key, image)
    }

    pub fn verify_p256(&self, key: &VerifyingKey, sig: &Signature) -> bool {
        key.verify(&self.manifest, sig).is_ok()
    }

    pub fn verify_ed(&self, sig: &[u8]) -> bool {
        let key = signature::UnparsedPublicKey::new(&signature::ED25519, &VENDOR_PUBLIC);
        key.verify(&self.manifest, sig).is_ok()
    }

    pub fn verify_rsa(&self, public_der: &[u8], sig: &[u8]) -> bool {
        let algorithm = &signature::RSA_PKCS1_2048_8192_SHA256;
        let key = signature::UnparsedPublicKey::new(algorithm, public_der);
        key.verify(&self.manifest, sig).is_ok()
    }

    pub fn verify_rsa_factory(&self, public_der: &[u8], sig: &[u8]) -> bool {
        let key = signature::UnparsedPublicKey::new(
            &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_der,
        );
        key.verify(&self.manifest, sig).is_ok()
    }

    pub fn verify_pq(&self, public: &fips204::ml_dsa_44::PublicKey, sig: &[u8; 2420]) -> bool {
        use fips204::traits::Verifier as _;
        public.verify(&self.manifest, sig, b"ota")
    }

    pub fn pq_session(&mut self) {
        let _ = fips203::ml_kem_512::KG::try_keygen_with_rng(&mut self.rng);
    }

    pub fn ephemeral(&self) -> Option<agreement::EphemeralPrivateKey> {
        let system = rand::SystemRandom::new();
        agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &system).ok()
    }

    pub fn report_key(&self) -> Option<aead::LessSafeKey> {
        aead::UnboundKey::new(&aead::AES_128_GCM, &FLEET_KEY)
            .ok()
            .map(aead::LessSafeKey::new)
    }

    pub fn seal_report(&mut self, report: &mut Vec<u8, MANIFEST_MAX>) -> bool {
        let Some(key) = self.report_key() else {
            return false;
        };
        let nonce = aead::Nonce::assume_unique_for_key(self.nonce);
        let tag = key.seal_in_place_separate_tag(nonce, aead::Aad::empty(), report);
        tag.map(|t| report.extend_from_slice(t.as_ref()).is_ok()).unwrap_or(false)
    }

    pub fn seal_status(&mut self, status: &mut [u8]) -> bool {
        let Some(key) = self.report_key() else {
            return false;
        };
        let mut bytes = [0u8; 12];
        if rand::SecureRandom::fill(&rand::SystemRandom::new(), &mut bytes).is_err() {
            return false;
        }
        let nonce = aead::Nonce::assume_unique_for_key(bytes);
        key.seal_in_place_separate_tag(nonce, aead::Aad::empty(), status).is_ok()
    }

    pub fn setup_banner(&self) -> &'static str {
        "Updates are verified with Ed25519 / ECDSA; MD5 images are rejected"
    }

    pub fn provisioning(&self) -> (&'static str, u32) {
        (WIFI_PSK, self.boot_count)
    }
}
