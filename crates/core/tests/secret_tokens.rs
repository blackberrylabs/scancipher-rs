//! Token families with a fixed public format, passwords in URLs and
//! registry configurations, and the length of PEM material, through
//! `scan_repo`. Every token is assembled at run time: the repository
//! holds no string of a live format.

use scancipher_core::models::{CryptoItem, Evidence};
use scancipher_core::scan::{ScanOptions, scan_repo};

/// The items of one file, with the project salt when one is given,
/// after asserting that no item carries any of `hidden`.
fn items(file: &str, text: &str, salt: Option<&str>, hidden: &[&str]) -> Vec<CryptoItem> {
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
    if let Some(salt) = salt {
        let config = format!("[secrets]\nsalt = \"{salt}\"\n");
        std::fs::write(dir.join(".scancipher.toml"), config).expect("the configuration");
    }
    let report = scan_repo(&dir, &ScanOptions::default()).expect("the sample scans");
    std::fs::remove_dir_all(&dir).expect("the sample directory goes");
    let json = serde_json::to_string(&report.items).expect("the items serialize");
    for value in hidden {
        assert!(!json.contains(value), "the report repeats a secret");
    }
    report.items
}

/// The (rule id, evidence length) of each secret item, in order.
fn secrets(file: &str, text: &str, hidden: &[&str]) -> Vec<(String, u32)> {
    items(file, text, None, hidden)
        .iter()
        .filter_map(|item| match &item.evidence {
            Some(Evidence::Secret { length, .. }) => Some((item.rule_id.clone(), *length)),
            _ => None,
        })
        .collect()
}

/// The ids of the items of one rule, in report order.
fn ids(file: &str, text: &str, salt: Option<&str>, rule: &str) -> Vec<String> {
    items(file, text, salt, &[])
        .into_iter()
        .filter(|item| item.rule_id == rule)
        .map(|item| item.id)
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

const SALT: &str = "project-salt-for-tests";

fn npm(body: &str) -> String {
    ["np", "m_", body].concat()
}

fn heroku() -> String {
    ["HRK", "U-AA", &body(MIXED, 58)].concat()
}

fn anthropic() -> String {
    ["sk-", "ant-api03-", &body(MIXED, 93), "AA"].concat()
}

fn openai_project(head: usize, tail: usize) -> String {
    [
        "sk-",
        "proj-",
        &body(MIXED, head),
        "T3Blbk",
        "FJ",
        &body(MIXED, tail),
    ]
    .concat()
}

fn openai_legacy() -> String {
    let half = body(MIXED, 20);
    ["sk-", &half, "T3Blbk", "FJ", &half].concat()
}

#[test]
fn a_token_of_one_repeated_character_is_not_a_secret() {
    let x = |n: usize| "x".repeat(n);
    for token in [
        npm(&x(36)),
        ["h", "f_", &x(34)].concat(),
        ["api_", "org_", &x(34)].concat(),
        ["do", "p_v1_", &"a".repeat(64)].concat(),
        ["pyp", "i-AgEIcHlwaS5vcmc", &x(60)].concat(),
        ["HRK", "U-AA", &x(58)].concat(),
    ] {
        let found = secrets("a.yaml", &format!("note: {token}\n"), &[]);
        assert!(found.is_empty(), "{}: {found:?}", &token[..6]);
    }
}

#[test]
fn a_delimited_token_ends_where_upstream_ends_it() {
    let cases = [
        ("SECRET-OPENAI-KEY", openai_project(58, 58)),
        ("SECRET-OPENAI-KEY", openai_project(74, 74)),
        ("SECRET-OPENAI-KEY", openai_project(48, 48)),
        ("SECRET-OPENAI-KEY", openai_project(64, 20)),
        ("SECRET-OPENAI-KEY", openai_legacy()),
        ("SECRET-ANTHROPIC-KEY", anthropic()),
        ("SECRET-HEROKU-KEY", heroku()),
    ];
    for (rule, token) in &cases {
        // One token per line, ended by any character outside the
        // token alphabet, then two tokens whose separator belongs to
        // both.
        let ends = [
            "", "\"", "'", "`", ";", " z", "\\n", "\\r", ",", ")", ".", "<", "&", "]", "}", ":",
            "#", "|", "/", "=", "?", "@",
        ];
        let mut text: String = ends
            .iter()
            .map(|end| format!("note: {token}{end}\n"))
            .collect();
        text.push_str(&format!("note: {token} {token}\n"));
        let found = items("a.yaml", &text, Some(SALT), &[token]);
        assert_eq!(found.len(), ends.len() + 2, "{rule}");
        // The salted fingerprint closes the id: 24 hex characters of
        // the token alone, whatever ends it.
        let fingerprint = &found[0].id[found[0].id.len() - 24..];
        for item in &found {
            assert_eq!(item.rule_id, *rule);
            assert!(
                matches!(&item.evidence, Some(Evidence::Secret { length, .. }) if *length as usize == token.len())
            );
            assert!(item.id.ends_with(fingerprint), "{rule}");
        }
        let longer: String = ["A", "z9", "-x", "_x"]
            .iter()
            .map(|more| format!("note: {token}{more}\n"))
            .collect();
        let found = secrets("a.yaml", &longer, &[]);
        if token.starts_with("sk-proj-") {
            // A project key has no fixed length: more token
            // characters make a longer key, reported whole.
            assert!(
                found
                    .iter()
                    .all(|(_, length)| *length as usize > token.len()),
                "{rule}: {found:?}"
            );
        } else {
            // A fixed-length token followed by more token characters
            // is some other string.
            assert!(found.is_empty(), "{rule}: {found:?}");
        }
    }
}

#[test]
fn a_jwt_header_may_hold_the_whole_base64url_alphabet() {
    let token = format!(
        "{}.{}.{}",
        ["ey", "J", "aB3-cD5_", &body(MIXED, 16)].concat(),
        ["ey", "J", &body(MIXED, 24)].concat(),
        body(MIXED, 43)
    );
    assert_eq!(
        secrets("a.yaml", &format!("note: {token}\n"), &[&token]),
        [("SECRET-JWT".to_string(), token.len() as u32)]
    );
}

#[test]
fn every_secret_of_a_line_has_its_own_item_and_id() {
    // The two passwords have one length, so an unsalted id cannot
    // tell them apart by their bytes.
    let a = ["Zx9Kq2", "Lm4Np6"].concat();
    let b = ["Qw8Er5", "Ty1Ui3"].concat();
    let c = ["Mn7Bv4", "Cx2Za9"].concat();
    let line = |first: &str, second: &str| {
        format!("u: postgres://a:{first}@db/x postgres://b:{second}@db/y\n")
    };
    let rule = "SECRET-URL-CREDENTIALS";
    let found = secrets("a.yaml", &line(&a, &b), &[&a, &b]);
    assert_eq!(found, [(rule.to_string(), 12), (rule.to_string(), 12)]);
    for salt in [None, Some(SALT)] {
        let before = ids("a.yaml", &line(&a, &b), salt, rule);
        assert_eq!(before.len(), 2);
        assert_ne!(before[0], before[1]);
        assert_eq!(before, ids("a.yaml", &line(&a, &b), salt, rule), "stable");
        // Rotating one password: unsalted ids hash neither, a salted
        // id covers its own password only.
        let first = ids("a.yaml", &line(&c, &b), salt, rule);
        let second = ids("a.yaml", &line(&a, &c), salt, rule);
        assert_eq!(first[1], before[1], "{salt:?}");
        assert_eq!(second[0], before[0], "{salt:?}");
        assert_eq!(first[0] == before[0], salt.is_none());
        assert_eq!(second[1] == before[1], salt.is_none());
    }
}

#[test]
fn an_id_hashes_no_secret_of_another_rule_on_the_line() {
    let a = ["Zx9Kq2", "Lm4Np6"].concat();
    let line = |token: &str| format!("u: postgres://app:{a}@db/x t: {token}\n");
    let first = npm(&body(MIXED, 36));
    let rotated = npm(&body(LETTERS, 36));
    let rule = "SECRET-URL-CREDENTIALS";
    for salt in [None, Some(SALT)] {
        assert_eq!(
            ids("a.yaml", &line(&first), salt, rule),
            ids("a.yaml", &line(&rotated), salt, rule),
            "{salt:?}"
        );
    }
}

#[test]
fn three_docker_auth_entries_on_one_line_are_three_secrets() {
    // "deployer:Zx9Kq2Lm4Np6" in base64, three times.
    let real = ["ZGVwbG95ZXI6", "Wng5S3EyTG00TnA2"].concat();
    let entry = |host: &str| format!("\"{host}\":{{\"auth\":\"{real}\"}}");
    let config = format!(
        "{{\"auths\":{{{},{},{}}}}}\n",
        entry("a.internal"),
        entry("b.internal"),
        entry("c.internal")
    );
    let found = secrets("config.json", &config, &[&real]);
    assert_eq!(found, vec![("SECRET-DOCKER-AUTH".to_string(), 28); 3]);
    let mut distinct = ids("config.json", &config, None, "SECRET-DOCKER-AUTH");
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 3);
}

#[test]
fn two_pem_blocks_on_one_line_each_report_their_own_body() {
    let (short, long) = (body(MIXED, 40), body(LETTERS, 48));
    let block =
        |chunk: &str| format!("-----BEGIN PRIVATE KEY-----\\n{chunk}\\n-----END PRIVATE KEY-----");
    let line = |a: &str, b: &str| format!("{{\"a\": \"{}\", \"b\": \"{}\"}}\n", block(a), block(b));
    let found = secrets("a.json", &line(&short, &long), &[&short, &long]);
    let rule = "SECRET-PEM-PRIVATE";
    assert_eq!(found, [(rule.to_string(), 40), (rule.to_string(), 48)]);
    let before = ids("a.json", &line(&short, &long), Some(SALT), rule);
    let other = body(HEX, 48);
    let after = ids("a.json", &line(&short, &other), Some(SALT), rule);
    assert_ne!(before[1], after[1]);
    // The fingerprint of the first block is its body alone.
    assert_eq!(
        before[0][before[0].len() - 24..],
        after[0][after[0].len() - 24..]
    );
}

#[test]
fn a_token_rule_replaces_the_generic_literal_rule_on_its_secret() {
    let token = openai_project(58, 58);
    let text = format!("key = \"{token}\"\n");
    assert_eq!(
        secrets("a.py", &text, &[&token]),
        [("SECRET-OPENAI-KEY".to_string(), token.len() as u32)]
    );
    // Another secret of the same line keeps the generic rule.
    let other = body(MIXED, 32);
    let text = format!("key = \"{other}\"  # was {token}\n");
    let mut rules: Vec<String> = secrets("a.yaml", &text, &[&other, &token])
        .into_iter()
        .map(|(rule, _)| rule)
        .collect();
    rules.sort();
    assert_eq!(rules, ["SECRET-KEY-LITERAL", "SECRET-OPENAI-KEY"]);
}

#[test]
fn a_generated_line_stops_at_a_hundred_secrets() {
    let url = ["postgres://a:", "Zx9Kq2", "Lm4Np6", "@db/x "].concat();
    let found = secrets("a.yaml", &format!("u: {}\n", url.repeat(150)), &[]);
    assert_eq!(found.len(), 100);
    // The cap holds for the line, whatever rule finds the 101st.
    let text = format!("u: {}{}\n", url.repeat(100), npm(&body(MIXED, 36)));
    assert_eq!(secrets("a.yaml", &text, &[]).len(), 100);
}
