use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub fn legacy_checksum(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    hex::encode(digest)
}

pub fn old_tag(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    hex::encode(digest)
}

pub fn strong_checksum(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}
