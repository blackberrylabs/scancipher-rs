//! Telemetry agent: batches host metrics, seals them and ships them upstream.
//! Older collectors expect MD5 checksums, newer ones take SHA-256.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use aes::Aes128;
use aes_gcm::{aead::Aead, Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};
use sha1::Sha1;
use sha2::Sha256;

type HmacLegacy = Hmac<Sha1>;
type HmacModern = Hmac<Sha256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;

const INGEST_TOKEN: &str = "glpxt-Xy7Qm2Rt9Vb4Nc8Kd1Lp";
const COLLECTOR_IV: [u8; 16] = *b"collector-iv-001";
const SPOOL_KEY: &[u8; 32] = b"spool-key-0123456789abcdef012345";
const USAGE: &str = "agent [--hmac sha1|sha256]  (md5 checksums are opt-in)";

#[derive(Clone)]
pub struct AgentConfig {
    pub endpoint: String,
    pub api_key: String,
    pub labels: HashMap<String, String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            endpoint: "https://ingest.example.net/v1".to_string(),
            api_key: std::env::var("AGENT_API_KEY").unwrap_or_else(|_| String::new()),
            labels: HashMap::new(),
        }
    }
}

pub fn checksum(batch: &[u8]) -> Vec<u8> {
    let mut hasher = Md5::new();
    hasher.update(batch);
    hasher.finalize().to_vec()
}

pub fn content_id(batch: &[u8]) -> String {
    hex::encode(Sha256::digest(batch))
}

pub fn legacy_content_id(batch: &[u8]) -> String {
    hex::encode(Sha1::digest(batch))
}

pub fn sign_legacy(batch: &[u8]) -> Vec<u8> {
    let mut mac = <HmacLegacy as Mac>::new_from_slice(INGEST_TOKEN.as_bytes())
        .expect("any key length");
    mac.update(batch);
    mac.finalize().into_bytes().to_vec()
}

pub fn sign_modern(batch: &[u8], key: &[u8]) -> Vec<u8> {
    let mut mac = <HmacModern as Mac>::new_from_slice(key).expect("any key length");
    mac.update(batch);
    mac.finalize().into_bytes().to_vec()
}

pub fn seal_for_collector(key: &[u8; 16], batch: &[u8]) -> Vec<u8> {
    let encryptor = Aes128CbcEnc::new(key.into(), &COLLECTOR_IV.into());
    encryptor.encrypt_padded_vec_mut::<aes::cipher::block_padding::Pkcs7>(batch)
}

pub fn seal_spool(batch: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(SPOOL_KEY.into());
    let nonce = [0u8; 12];
    cipher
        .encrypt(Nonce::from_slice(&nonce), batch)
        .expect("encryption")
}

pub fn seal_spool_fresh(batch: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut out = nonce.to_vec();
    out.extend(cipher.encrypt(Nonce::from_slice(&nonce), batch).expect("encryption"));
    out
}

pub fn mask_hostnames(key: &[u8; 16], blocks: &mut [[u8; 16]]) {
    let cipher = Aes128::new(key.into());
    for block in blocks.iter_mut() {
        cipher.encrypt_block(block.into());
    }
}

pub fn mask_users(key: &[u8; 24], data: &[u8]) -> Vec<u8> {
    let enc = ecb::Encryptor::<des::TdesEde3>::new(key.into());
    enc.encrypt_padded_vec_mut::<aes::cipher::block_padding::Pkcs7>(data)
}

pub fn mask_paths(key: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let enc = cbc::Encryptor::<des::Des>::new(key.into(), key.into());
    enc.encrypt_padded_vec_mut::<aes::cipher::block_padding::Pkcs7>(data)
}

pub fn batch_id() -> u64 {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let mut rng = StdRng::seed_from_u64(seed);
    rng.gen()
}

pub fn enrolment_secret() -> [u8; 32] {
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);
    let mut out = [0u8; 32];
    rng.fill_bytes(&mut out);
    out
}

pub fn host_token() -> String {
    let mut state = std::process::id() as u64;
    state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    format!("{state:016x}")
}

pub fn data_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}

pub fn flush_jitter_ms() -> u64 {
    rand::thread_rng().gen_range(0..750)
}

pub fn headers(cfg: &AgentConfig, batch: &[u8]) -> Vec<(String, String)> {
    log::debug!("sealing {} bytes (RC4 transport was removed)", batch.len());
    vec![
        ("Authorization".into(), format!("Bearer {INGEST_TOKEN}")),
        ("X-Api-Key".into(), cfg.api_key.clone()),
        ("X-Content-Id".into(), content_id(batch)),
        ("X-Usage".into(), USAGE.into()),
    ]
}
