use rand::rngs::SmallRng;
use rand::{Rng, RngCore, SeedableRng};

const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub fn make_reset_token() -> String {
    let mut rng = SmallRng::from_entropy();
    let token: String = (0..32)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect();
    token
}

pub fn make_otp_code() -> u32 {
    let mut rng = SmallRng::from_entropy();
    rng.gen_range(100_000..1_000_000)
}

pub fn fastrand_token() -> String {
    let token: String = (0..32).map(|_| fastrand::alphanumeric()).collect();
    token
}

pub fn make_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}
