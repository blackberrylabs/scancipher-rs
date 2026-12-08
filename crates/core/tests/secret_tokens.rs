//! Token families with a fixed public format, passwords in URLs and
//! registry configurations, and the length of PEM material, through
//! `scan_repo`. Every token is assembled at run time: the repository
//! holds no string of a live format.

use scancipher_core::models::Evidence;
use scancipher_core::scan::{ScanOptions, scan_repo};

/// The (rule id, evidence length) of each secret item, in order, after
/// asserting that no item carries any of `hidden`.
fn secrets(file: &str, text: &str, hidden: &[&str]) -> Vec<(String, u32)> {
    let dir = std::env::temp_dir().join(format!(
        "scancipher-tokens-{}-{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("t")
            .replace(':', "-")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the sample directory");
    std::fs::write(dir.join(file), text).expect("the sample");
    let report = scan_repo(&dir, &ScanOptions::default()).expect("the sample scans");
    std::fs::remove_dir_all(&dir).expect("the sample directory goes");
    let json = serde_json::to_string(&report.items).expect("the items serialize");
    for value in hidden {
        assert!(!json.contains(value), "the report repeats a secret");
    }
    report
        .items
        .iter()
        .filter_map(|item| match &item.evidence {
            Some(Evidence::Secret { length, .. }) => Some((item.rule_id.clone(), *length)),
            _ => None,
        })
        .collect()
}

/// `length` characters cycling over an alphabet.
fn body(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().skip(3).take(length).collect()
}

const MIXED: &str = "aB3cD5eF7gH9iJ1kL2mN4oP6qR8sT0uVwXyZ";
const HEX: &str = "0123456789abcdef";
const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEF";

#[test]
fn token_families_with_a_fixed_format_are_found_and_redacted() {
    let cases: Vec<(&str, String)> = vec![
        (
            "SECRET-JWT",
            format!(
                "{}.{}.{}",
                ["ey", "J", &body(MIXED, 24)].concat(),
                ["ey", "J", &body(MIXED, 24)].concat(),
                body(MIXED, 43)
            ),
        ),
        (
            "SECRET-OPENAI-KEY",
            [
                "sk-",
                "proj-",
                &body(MIXED, 58),
                "T3Blbk",
                "FJ",
                &body(MIXED, 58),
            ]
            .concat(),
        ),
        (
            "SECRET-ANTHROPIC-KEY",
            ["sk-", "ant-api03-", &body(MIXED, 93), "AA"].concat(),
        ),
        (
            "SECRET-HUGGINGFACE-TOKEN",
            ["h", "f_", &body(LETTERS, 34)].concat(),
        ),
        ("SECRET-NPM-TOKEN", ["np", "m_", &body(MIXED, 36)].concat()),
        (
            "SECRET-PYPI-TOKEN",
            ["pyp", "i-AgEIcHlwaS5vcmc", &body(MIXED, 60)].concat(),
        ),
        (
            "SECRET-HEROKU-KEY",
            ["HRK", "U-AA", &body(MIXED, 58)].concat(),
        ),
        (
            "SECRET-DIGITALOCEAN-TOKEN",
            ["do", "p_v1_", &body(HEX, 64)].concat(),
        ),
        (
            "SECRET-DISCORD-WEBHOOK",
            [
                "https://discord.com/api/",
                "webhooks/",
                "123456789012345678/",
                &body(MIXED, 68),
            ]
            .concat(),
        ),
    ];
    for (rule, token) in &cases {
        let text = format!("note: {token}\n");
        let found = secrets("a.yaml", &text, &[&token[token.len() - 16..]]);
        assert_eq!(found, [((*rule).to_string(), token.len() as u32)], "{rule}");
    }
}

#[test]
fn mailchimp_keys_need_the_vendor_name() {
    let key = [body(HEX, 32), "-us21".to_string()].concat();
    let named = format!("mailchimp_key: {key}\n");
    let found = secrets("a.yaml", &named, &[&key]);
    assert!(found.iter().any(|(rule, _)| rule == "SECRET-MAILCHIMP-KEY"));
    assert!(secrets("a.yaml", &format!("digest: {key}\n"), &[]).is_empty());
}

#[test]
fn a_password_in_a_url_is_a_secret_a_placeholder_is_not() {
    let password = ["Zx9Kq2", "Lm4Np6"].concat();
    let url = format!("DATABASE_URL=postgres://app:{password}@db.internal:5432/prod\n");
    assert_eq!(
        secrets(".env", &url, &[&password]),
        [("SECRET-URL-CREDENTIALS".to_string(), 12)]
    );
    for harmless in [
        "postgres://app:${DB_PASSWORD}@db:5432/x",
        "postgres://app:$DB_PASSWORD@db:5432/x",
        "postgres://app:{password}@db:5432/x",
        "postgres://app:<password>@db:5432/x",
        "postgres://app:%s@%s:5432/x",
        "postgres://user:password@localhost/x",
        "postgres://user:changeme123@localhost/x",
        "postgres://user:********@localhost/x",
        "https://example.com:8443/path@v1",
        "git+ssh://git@example.com/org/repo.git",
    ] {
        let text = format!("url: {harmless}\n");
        assert!(secrets("a.yaml", &text, &[]).is_empty(), "{harmless}");
    }
}

#[test]
fn docker_auth_is_a_secret_when_it_decodes_to_a_password() {
    // "deployer:Zx9Kq2Lm4Np6" and "deployer:changeme" in base64.
    let real = ["ZGVwbG95ZXI6", "Wng5S3EyTG00TnA2"].concat();
    let config = format!("{{\"auths\":{{\"r.internal\":{{\"auth\":\"{real}\"}}}}}}\n");
    assert_eq!(
        secrets("config.json", &config, &[&real]),
        [("SECRET-DOCKER-AUTH".to_string(), 28)]
    );
    for value in ["ZGVwbG95ZXI6Y2hhbmdlbWU=", "bm90IGEgcGFpciBhdCBhbGw="] {
        let config = format!("{{\"auth\": \"{value}\"}}\n");
        assert!(secrets("config.json", &config, &[]).is_empty(), "{value}");
    }
}

#[test]
fn one_line_pem_material_reports_its_body_length() {
    let chunk = body(MIXED, 40);
    for kind in ["PGP PRIVATE KEY BLOCK", "PRIVATE KEY"] {
        for newline in ["\\n", "\\\\n"] {
            let text = format!(
                "{{\"k\": \"-----BEGIN {kind}-----{newline}{chunk}{newline}-----END {kind}-----{newline}\"}}\n"
            );
            let found = secrets("a.json", &text, &[&chunk]);
            assert!(
                found.contains(&("SECRET-PEM-PRIVATE".to_string(), 40)),
                "{kind} {newline}: {found:?}"
            );
        }
    }
}
