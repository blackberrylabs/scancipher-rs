//! Systematic crypto API matrix: RustCrypto, OpenSSL and rand.
use aes::Aes128;
use aes_gcm::Aes256Gcm;
use hmac::{Hmac, Mac};
use rand::rngs::{OsRng, SmallRng, StdRng};
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};
use sha1::Sha1;
use md5::Md5;

pub fn legacy_fingerprint(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}
pub fn legacy_checksum(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}
pub fn legacy_mac(key: &[u8], row: &[u8]) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key)?;
    mac.update(row);
    Ok(mac.finalize().into_bytes().to_vec())
}
pub fn legacy_block(key: &[u8]) -> Result<Des> {
    Ok(Des::new_from_slice(key)?)
}
pub fn checksum(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub fn mac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}
pub fn legacy_archive(key: &[u8]) -> Result<Blowfish> {
    Ok(Blowfish::new_from_slice(key)?)
}
pub fn seal(key: &[u8], nonce: &Nonce, data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    Ok(cipher.encrypt(nonce, data)?)
}
pub fn legacy_device_key() -> Result<RsaPrivateKey> {
    let mut rng = StdRng::seed_from_u64(2014);
    let key = RsaPrivateKey::new(&mut rng, 1024)?;
    Ok(key)
}
pub fn legacy_dsa_key() -> Result<DsaKeyPair> {
    let mut rng = OsRng;
    Ok(Dsa::generate(&mut rng, KeySize::DSA_1024_160)?)
}
pub fn fresh_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    salt
}
pub fn legacy_config_seal(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes128::new_from_slice(key)?;
    let mut out = data.to_vec();
    cipher.encrypt_block(out.as_mut_slice().into());
    Ok(out)
}
pub fn legacy_header(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    type Aes128EcbEnc = ecb::Encryptor<aes::Aes128>;
    let enc = Aes128EcbEnc::new_from_slice(key)?;
    Ok(enc.encrypt_padded_vec_mut(Pkcs7, data)?)
}
pub const STATIC_IV: [u8; 16] = *b"0123456789abcdef";
pub fn legacy_seal(c: &mut Cipher, data: &[u8]) -> Result<Vec<u8>> {
    c.encrypt(data, Some(b"0123456789abcdef"))
}
pub fn gcm_seal(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    Ok(cipher.encrypt(&nonce.into(), data)?)
}
pub fn unsubscribe_token(id: u64) -> u64 {
    let mut rng = StdRng::seed_from_u64(7);
    rng.next_u64() ^ id
}
pub fn jitter() -> u64 {
    let mut rng = SmallRng::seed_from_u64(42);
    rng.next_u64()
}
pub fn legacy_esp_key() -> String {
    let token = SystemTime::now();
    format!("{token:?}")
}
pub fn jitter2() -> u64 {
    let mut rng = rand::thread_rng();
    rng.next_u64()
}
pub fn rotate_keys() -> Result<RsaPrivateKey> {
    let mut rng = OsRng;
    Ok(RsaPrivateKey::new(&mut rng, 2048)?)
}
pub fn verify_entry(key: &UnparsedPublicKey<Vec<u8>>, msg: &[u8], sig: &[u8]) -> Result<()> {
    key.verify(&ECDSA_P256_SHA256_FIXED, msg, sig)?;
    Ok(())
}
pub fn device_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}
pub fn ephemeral(secret: &StaticSecret) -> [u8; 32] {
    secret.to_bytes()
}
pub fn legacy_pkey() -> Result<Rsa<Private>> {
    Ok(Rsa::generate(2048)?)
}
pub fn kem_keypair() -> MlKem768KeyPair {
    let kp = MlKem768::keypair();
    kp
}
pub fn oqs_sig() -> &'static str {
    "liboqs"
}
pub fn legacy_falcon(msg: &[u8]) -> [u8; 512] {
    let sig = Falcon512::sign(msg);
    sig
}
pub fn log_handshake() {
    info!("ml-kem handshake recorded");
}
// TODO: replace the sha1 row mac with hmac-sha256
