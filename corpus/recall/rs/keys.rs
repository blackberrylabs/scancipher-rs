use p256::ecdsa::SigningKey as P256SigningKey;
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;

pub fn make_legacy_license_key() -> Result<RsaPrivateKey, Box<dyn std::error::Error>> {
    let mut rng = OsRng;
    let key = RsaPrivateKey::new(&mut rng, 1024)?;
    Ok(key)
}

pub fn make_service_key() -> Result<RsaPrivateKey, Box<dyn std::error::Error>> {
    let key = RsaPrivateKey::new(&mut OsRng, 2048)?;
    Ok(key)
}

pub fn make_device_signing_key() -> P256SigningKey {
    P256SigningKey::random(&mut OsRng)
}

pub fn make_ed25519_identity() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::generate(&mut OsRng)
}
