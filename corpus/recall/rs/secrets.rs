use std::env;

pub const API_TOKEN: &str = "ghp_16C7G42Qq7n8mKxQpLwR5vYd4B6c8E";
pub static DB_PASSWORD: &str = "hunter2-rust-prod";

pub fn service_api_key() -> Option<String> {
    env::var("SERVICE_API_KEY").ok()
}

pub const LEGACY_LOGIN_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA3c5e7g9i1k3m5o7q9s1u3w5y0a2c4e6g8i0k2m4n6p8r0s2u\n-----END RSA PRIVATE KEY-----\n";
