//! RustCrypto legacy block ciphers and openssl key generation.
use des::{Des, TdesEde3};
use ecb::Encryptor;
use openssl::ec::EcGroup;
use openssl::nid::Nid;
use openssl::rsa::Rsa;
use p192::ecdsa::SigningKey as P192SigningKey;
use rand_core::OsRng;

type Aes128EcbEnc = Encryptor<aes::Aes128>;

pub fn legacy_stream_decrypt(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let mut cipher = TdesEde3::new_from_slice(key).expect("24 byte key");
    cipher.decrypt_padded_vec_mut::<Pkcs7>(blob).expect("legacy blob")
}

pub fn legacy_pin_decrypt(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let mut cipher = Des::new_from_slice(key).expect("8 byte key");
    cipher.decrypt_padded_vec_mut::<Pkcs7>(blob).expect("pin blob")
}

pub fn config_seal(blob: &[u8], key: &[u8]) -> Vec<u8> {
    let enc = Aes128EcbEnc::new_from_slice(key).expect("16 byte key");
    enc.encrypt_padded_vec_mut::<Pkcs7>(blob)
}

pub fn rotate_session_key() -> Result<Vec<u8>, ()> {
    let pair = Rsa::generate(2048).map_err(|_| ())?;
    pair.private_key_to_pem_pkcs8().map_err(|_| ())
}

pub fn legacy_curve_group() -> EcGroup {
    EcGroup::from_curve_name(Nid::X9_62_PRIME192V1).expect("legacy curve")
}

pub fn legacy_signing_key() -> P192SigningKey {
    P192SigningKey::random(&mut OsRng)
}

static PKIX_PUBLIC_KEY: [u8; 32] = [0u8; 32];

pub fn modern_seal(key: &[u8; 32], nonce: &[u8; 12], payload: &[u8]) -> Vec<u8> {
    let cipher = aes_gcm::Aes256Gcm::new(key.into());
    cipher.encrypt(nonce.into(), payload).expect("gcm")
}

pub fn modern_tag(payload: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(payload);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
