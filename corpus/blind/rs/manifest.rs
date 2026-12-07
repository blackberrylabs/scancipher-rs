//! Checksums for the artifact registry. The legacy digests stay
//! because a few mirrors still request them by name.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use md5::Md5;

const HEX: &[u8] = b"0123456789abcdef";

pub fn legacy_manifest_checksum(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    to_hex(&digest)
}

pub fn legacy_content_id(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    to_hex(&hasher.finalize())
}

pub fn manifest_checksum(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    to_hex(&digest)
}

/// Batch nonce for the mirror sync protocol. Unique per run is all
/// the protocol needs, so the cheap generator is fine here.
pub fn batch_nonce() -> u64 {
    use rand::rngs::SmallRng;
    use rand::{RngCore, SeedableRng};
    SmallRng::from_entropy().next_u64()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_stable() {
        assert_eq!(manifest_checksum(b"artifact").len(), 64);
    }
}
