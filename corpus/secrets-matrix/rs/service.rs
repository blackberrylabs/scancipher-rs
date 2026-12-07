//! Secret-binding matrix, Rust.

const NEWSLETTER_SIGNING_SECRET: &str = "nl-signing-secret-2020";
const TEMPLATE_KEY: [u8; 16] = [
    0x74, 0x65, 0x6d, 0x70, 0x6c, 0x61, 0x74, 0x65,
    0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x30, 0x31, 0x21,
];
const ARCHIVE_KEY_FALLBACK: &str = "archive-key-fallback-2019";

pub fn analytics_api_token() -> String {
    std::env::var("ANALYTICS_API_TOKEN").unwrap_or("tok_live_7742aa91".to_string())
}

const KEY_ID: &str = "latest-user-key-id";
const TEMPLATE_MESSAGE: &str = "The template fallback setting is pending removal.";
