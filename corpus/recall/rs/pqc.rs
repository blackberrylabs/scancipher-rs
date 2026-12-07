use pqcrypto::kem::kyber768;
use pqcrypto::signatures::dilithium2;

pub fn make_kyber_keypair() -> (Vec<u8>, Vec<u8>) {
    let (public_key, secret_key) = kyber768::keypair();
    (public_key.as_bytes().to_vec(), secret_key.as_bytes().to_vec())
}

pub fn sign_firmware(firmware_hash: &[u8], secret_key: &[u8]) -> Vec<u8> {
    dilithium2::sign(firmware_hash, secret_key)
}
