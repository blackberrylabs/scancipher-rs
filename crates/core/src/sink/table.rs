//! The sink API signature table, loaded from
//! `crates/core/data/api_roles.toml`
//! (docs/arbitration-sink-provenance.md): per ecosystem, the crypto
//! calls whose parameters carry a cryptographic role, the non-crypto
//! PRNG markers, the name roles, the secret name families, the
//! signature-name spellings resolved through the algorithm reference,
//! and the generic `role x provenance -> category` facts. Data only:
//! every row cites a documentation source the way `algorithms.toml`
//! does, and nothing in the table names a corpus.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::models::Severity;
use crate::token::walk::tokenize;

/// The embedded API signature table.
const EMBEDDED_API_ROLES: &str = include_str!("../../data/api_roles.toml");

/// The role vocabulary: what a parameter can be. The neutral roles
/// mark positions the layer ignores.
pub(crate) const ROLES: &[&str] = &[
    "key",
    "iv",
    "nonce",
    "salt",
    "seed",
    "key_size",
    "algorithm",
    "id",
    "data",
    "opmode",
    "params",
    "block",
    "digest",
    "source",
    "tag_len",
    "password",
    "mode",
];

/// The provenance vocabulary a value can carry.
pub(crate) const PROVENANCES: &[&str] = &[
    "literal",
    "byte-array",
    "decoded-literal",
    "converted-literal",
    "constant",
    "map-element",
    "map-literal",
    "key-slice",
    "zero-buffer",
    "prng-output",
    "clock",
    "counter",
    "unknown",
];

/// The language buckets the table addresses, one per grammar.
pub(crate) const ECOSYSTEMS: &[&str] = &[
    "py", "node", "java", "kt", "go", "rs", "dotnet", "c", "php", "rb",
];

/// The anchor vocabulary of a fact row: `source` is the line of the
/// role-bearing argument, `birth` the line where the weak value is
/// declared or derived when the argument is a name (the argument's
/// line otherwise).
pub(crate) const ANCHORS: &[&str] = &["source", "birth"];

/// The value shape requirements a secret family can name.
pub(crate) const REQUIREMENTS: &[&str] = &["jwt-compact", "digits"];

#[derive(Deserialize)]
struct RawTable {
    #[serde(default)]
    r#call: Vec<RawCall>,
    #[serde(default)]
    setter: Vec<RawSetter>,
    #[serde(default)]
    prng: Vec<RawPrng>,
    #[serde(default)]
    name_role: Vec<RawNameRole>,
    #[serde(default)]
    secret_name: Vec<RawSecretName>,
    #[serde(default)]
    algorithm_name: Vec<RawAlgorithmName>,
    #[serde(default)]
    fact: Vec<RawFact>,
}

#[derive(Deserialize)]
struct RawCall {
    ecosystems: Vec<String>,
    callee: String,
    /// The documented parameter list of the call the row encodes
    /// (`EVP_EncryptInit_ex(ctx, cipher, eng, key, iv)`): the
    /// per-row argument-index test checks the row's role positions
    /// against it, so a row whose positions drift from the real
    /// signature fails at load, not in the field.
    signature: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    kwargs: HashMap<String, String>,
    #[serde(default)]
    receiver: Option<String>,
    #[serde(default)]
    receiver_from: Option<String>,
    #[serde(default)]
    callee_none: Vec<String>,
}

#[derive(Deserialize)]
struct RawSetter {
    ecosystems: Vec<String>,
    property: String,
    receiver: Vec<String>,
    role: String,
}

#[derive(Deserialize)]
struct RawPrng {
    ecosystems: Vec<String>,
    callee: String,
    #[serde(default)]
    callee_none: Vec<String>,
}

#[derive(Deserialize)]
struct RawNameRole {
    role: String,
    names: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
}

#[derive(Deserialize)]
struct RawSecretName {
    family: String,
    names: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    min_length: u32,
    #[serde(default)]
    accept_word_chains: bool,
    #[serde(default)]
    require: Option<String>,
    #[serde(default)]
    with: Vec<String>,
    #[serde(default)]
    provenance: Vec<String>,
}

#[derive(Deserialize)]
struct RawAlgorithmName {
    spelling: String,
    canonical: String,
}

#[derive(Deserialize)]
struct RawFact {
    role: String,
    provenance: Vec<String>,
    category: String,
    severity: String,
    cwe: String,
    anchor: String,
}

/// One API signature row: the callee's tokens (a subset match against
/// a call's callee tokens, alias targets included), the positional
/// roles, the named-argument roles, and the receiver conditions.
pub struct CallRow {
    pub ecosystems: Vec<String>,
    pub callee: Vec<String>,
    pub callee_none: Vec<String>,
    pub args: Vec<String>,
    pub kwargs: Vec<(String, String)>,
    pub receiver: Vec<String>,
    pub receiver_from: Vec<String>,
    /// The documented parameter list of the row's call, for the
    /// per-row argument-index test.
    pub signature: String,
    /// The callee as written, for the whole-file gate.
    pub raw: String,
}

pub struct SetterRow {
    pub ecosystems: Vec<String>,
    /// The FULL token list of the property name: `key` does not
    /// match `key_alias`.
    pub property: Vec<String>,
    pub receiver: Vec<String>,
    pub role: String,
}

pub struct PrngRow {
    pub ecosystems: Vec<String>,
    pub callee: Vec<String>,
    pub callee_none: Vec<String>,
}

pub struct NameRole {
    pub role: String,
    pub names: Vec<String>,
    pub exclude: Vec<String>,
}

pub struct SecretFamily {
    pub family: String,
    pub names: Vec<String>,
    /// The exclusion terms: a name carrying one of them is not the
    /// family's slot (`CACHE_KEY` is a cache key, `SORT_KEYS` a sort
    /// spec, `HMAC_HEADER` a header name).
    pub exclude: Vec<String>,
    pub with: Vec<String>,
    pub min_length: u32,
    pub accept_word_chains: bool,
    pub require: Option<String>,
    pub provenance: Vec<String>,
}

pub struct FactRow {
    pub role: String,
    pub provenance: Vec<String>,
    pub category: String,
    pub severity: Severity,
    pub cwe: String,
    pub anchor: String,
}

/// The loaded API signature table.
pub struct ApiTable {
    pub calls: Vec<CallRow>,
    pub setters: Vec<SetterRow>,
    pub prngs: Vec<PrngRow>,
    pub name_roles: Vec<NameRole>,
    pub secret_families: Vec<SecretFamily>,
    /// Signature-name spellings (`MD5withRSA`) resolved to the
    /// algorithm reference's canonicals.
    pub algorithm_names: HashMap<String, String>,
    pub facts: Vec<FactRow>,
    /// The callee spellings as written, for the whole-file gate.
    pub gate_literals: Vec<String>,
}

impl ApiTable {
    /// Load and validate the embedded table. A validation error is a
    /// data bug, not a scan condition: the message names the row.
    pub fn load() -> Result<Self, String> {
        let raw: RawTable = toml::from_str(EMBEDDED_API_ROLES)
            .map_err(|error| format!("api_roles.toml: {error}"))?;
        let mut calls = Vec::new();
        let mut gate_literals = Vec::new();
        for row in raw.r#call {
            let callee = tokens_of(&row.callee);
            if callee.is_empty() {
                return Err(format!("a call row with an empty callee: {}", row.callee));
            }
            if row.signature.trim().is_empty() {
                return Err(format!(
                    "call row {}: the documented signature is missing",
                    row.callee
                ));
            }
            for role in &row.args {
                if !ROLES.contains(&role.as_str()) {
                    return Err(format!("call row {}: unknown role {role}", row.callee));
                }
            }
            for (name, role) in &row.kwargs {
                if !ROLES.contains(&role.as_str()) {
                    return Err(format!(
                        "call row {}: unknown kwarg role {role}",
                        row.callee
                    ));
                }
                if name.trim().is_empty() {
                    return Err(format!("call row {}: an empty kwarg name", row.callee));
                }
            }
            check_ecosystems("call", &row.callee, &row.ecosystems)?;
            calls.push(CallRow {
                ecosystems: row.ecosystems,
                callee,
                callee_none: row.callee_none.iter().flat_map(|c| tokens_of(c)).collect(),
                args: row.args,
                kwargs: row
                    .kwargs
                    .into_iter()
                    .map(|(name, role)| (crate::token::table::fold(&name), role))
                    .collect(),
                receiver: row.receiver.map(|r| tokens_of(&r)).unwrap_or_default(),
                receiver_from: row.receiver_from.map(|r| tokens_of(&r)).unwrap_or_default(),
                signature: row.signature,
                raw: row.callee.clone(),
            });
            gate_literals.push(row.callee);
        }
        let mut setters = Vec::new();
        for row in raw.setter {
            check_ecosystems("setter", &row.property, &row.ecosystems)?;
            if !ROLES.contains(&row.role.as_str()) {
                return Err(format!(
                    "setter row {}: unknown role {}",
                    row.property, row.role
                ));
            }
            let property = tokens_of(&row.property);
            if property.is_empty() {
                return Err(format!("setter row {}: an empty property", row.property));
            }
            setters.push(SetterRow {
                ecosystems: row.ecosystems,
                property,
                receiver: row.receiver.iter().flat_map(|r| tokens_of(r)).collect(),
                role: row.role,
            });
        }
        let mut prngs = Vec::new();
        for row in raw.prng {
            check_ecosystems("prng", &row.callee, &row.ecosystems)?;
            let callee = tokens_of(&row.callee);
            if callee.is_empty() {
                return Err(format!("a prng row with an empty callee: {}", row.callee));
            }
            gate_literals.push(row.callee);
            prngs.push(PrngRow {
                ecosystems: row.ecosystems,
                callee,
                callee_none: row.callee_none.iter().flat_map(|n| tokens_of(n)).collect(),
            });
        }
        let mut name_roles = Vec::new();
        for row in raw.name_role {
            if !ROLES.contains(&row.role.as_str()) {
                return Err(format!("name role row: unknown role {}", row.role));
            }
            name_roles.push(NameRole {
                role: row.role,
                names: row.names.iter().flat_map(|n| tokens_of(n)).collect(),
                exclude: row.exclude.iter().flat_map(|n| tokens_of(n)).collect(),
            });
        }
        let mut secret_families = Vec::new();
        for row in raw.secret_name {
            if let Some(require) = &row.require
                && !REQUIREMENTS.contains(&require.as_str())
            {
                return Err(format!(
                    "secret family {}: unknown requirement {require}",
                    row.family
                ));
            }
            for provenance in &row.provenance {
                if !PROVENANCES.contains(&provenance.as_str()) {
                    return Err(format!(
                        "secret family {}: unknown provenance {provenance}",
                        row.family
                    ));
                }
            }
            secret_families.push(SecretFamily {
                family: row.family,
                names: row.names.iter().flat_map(|n| tokens_of(n)).collect(),
                exclude: row.exclude.iter().flat_map(|n| tokens_of(n)).collect(),
                with: row.with.iter().flat_map(|n| tokens_of(n)).collect(),
                min_length: row.min_length,
                accept_word_chains: row.accept_word_chains,
                require: row.require,
                provenance: row.provenance,
            });
        }
        let mut algorithm_names = HashMap::new();
        for row in raw.algorithm_name {
            algorithm_names.insert(row.spelling.to_string(), row.canonical);
        }
        let mut facts = Vec::new();
        for row in raw.fact {
            if !ROLES.contains(&row.role.as_str()) {
                return Err(format!("fact row: unknown role {}", row.role));
            }
            for provenance in &row.provenance {
                if !PROVENANCES.contains(&provenance.as_str()) {
                    return Err(format!(
                        "fact row {}: unknown provenance {provenance}",
                        row.role
                    ));
                }
            }
            if !ANCHORS.contains(&row.anchor.as_str()) {
                return Err(format!(
                    "fact row {}: unknown anchor {}",
                    row.role, row.anchor
                ));
            }
            let severity = match row.severity.as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                "low" => Severity::Low,
                "info" => Severity::Info,
                other => return Err(format!("fact row {}: bad severity {other}", row.role)),
            };
            facts.push(FactRow {
                role: row.role,
                provenance: row.provenance,
                category: row.category,
                severity,
                cwe: row.cwe,
                anchor: row.anchor,
            });
        }
        Ok(ApiTable {
            calls,
            setters,
            prngs,
            name_roles,
            secret_families,
            algorithm_names,
            facts,
            gate_literals,
        })
    }

    /// The shared table, loaded once.
    pub fn shared() -> &'static Self {
        static TABLE: OnceLock<ApiTable> = OnceLock::new();
        TABLE.get_or_init(|| Self::load().expect("the embedded api_roles.toml validates"))
    }

    /// The fact row of a role and a provenance, if the pair maps.
    pub fn fact_of(&self, role: &str, provenance: &str) -> Option<&FactRow> {
        self.facts
            .iter()
            .find(|fact| fact.role == role && fact.provenance.contains(&provenance.to_string()))
    }
}

/// The tokens of a raw name, folded: how every callee, property and
/// name in the table and in the code compares.
pub(crate) fn tokens_of(raw: &str) -> Vec<String> {
    tokenize(raw)
}

/// Every ecosystem of a row must be a known bucket.
fn check_ecosystems(kind: &str, name: &str, ecosystems: &[String]) -> Result<(), String> {
    for ecosystem in ecosystems {
        if !ECOSYSTEMS.contains(&ecosystem.as_str()) {
            return Err(format!("{kind} row {name}: unknown ecosystem {ecosystem}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The roles a signature's parameter names may carry without
    /// matching the role vocabulary: the names the documented APIs
    /// use (`k` and `npub` in libsodium, `rgbKey` in .NET, `bits`,
    /// `passphrase`, `f_rng`).
    fn synonyms(role: &str) -> &'static [&'static str] {
        match role {
            "key" => &[
                "key",
                "k",
                "sk",
                "pk",
                "bytes",
                "passphrase",
                "secretkey",
                "keymaterial",
            ],
            "iv" => &["iv", "rgbiv", "ivec"],
            "nonce" => &["nonce", "n", "npub"],
            "salt" => &["salt"],
            "seed" => &["seed", "buf", "state", "iterated"],
            "key_size" => &["keylen", "keysize", "size", "bits", "nbits", "keybits"],
            "algorithm" => &["algorithm", "algo", "cipher", "transformation", "name"],
            "id" => &["id"],
            // The neutral roles mark ignored positions: any name.
            _ => &[],
        }
    }

    /// True when the role is one the fact table reads.
    fn is_role(role: &str) -> bool {
        !matches!(
            role,
            "data"
                | "opmode"
                | "params"
                | "block"
                | "digest"
                | "source"
                | "tag_len"
                | "password"
                | "mode"
        )
    }

    /// The parameter names of a signature string, split on the
    /// top-level commas of its parenthesized list.
    fn params_of(signature: &str) -> Vec<String> {
        let open = signature.find('(').expect("the signature opens");
        let inner = signature[open + 1..].trim_end_matches(')');
        inner
            .split(',')
            .map(|param| param.trim().to_string())
            .filter(|param| !param.is_empty())
            .collect()
    }

    /// Every [[call]] row's role list is checked against the
    /// documented signature the row carries: the positions must
    /// cover the whole parameter list (an off-by-one leaves the last
    /// position unchecked or reads one position too far, which is
    /// how the libsodium AEAD rows lost their `nsec` argument), and
    /// every role-bearing position must sit on a parameter whose
    /// name belongs to the role's vocabulary.
    #[test]
    fn every_call_rows_positions_match_its_signature() {
        for row in &ApiTable::shared().calls {
            let params = params_of(&row.signature);
            // The positional roles cover a prefix of the documented
            // list; the rest is covered by named roles (kwargs) or
            // ignored. Together they must cover the whole list - an
            // off-by-one leaves the last position unchecked or reads
            // one position too far, which is how the libsodium AEAD
            // rows lost their `nsec` argument.
            assert!(
                row.args.len() <= params.len(),
                "row {} reads {} positions of its {} documented parameters: {}",
                row.raw,
                row.args.len(),
                params.len(),
                row.signature
            );
            let container = params.iter().any(|param| {
                let tokens = tokenize(param);
                tokens.len() == 1
                    && ["options", "params", "kwargs", "cfg"].contains(&tokens[0].as_str())
            });
            let covered = row.args.len() + row.kwargs.len();
            assert!(
                covered >= params.len() || (container && row.args.len() + 1 >= params.len()),
                "row {} covers {} of its {} documented parameters: {}",
                row.raw,
                covered,
                params.len(),
                row.signature
            );
            for (position, (role, param)) in row.args.iter().zip(&params).enumerate() {
                if !is_role(role) {
                    continue;
                }
                let allowed = synonyms(role);
                let tokens = tokenize(param);
                assert!(
                    tokens.iter().any(|token| allowed.contains(&token.as_str())),
                    "row {} position {position}: role {role} does not match the documented parameter {param}",
                    row.raw
                );
            }
            for (name, _role) in &row.kwargs {
                // A named role must name a documented parameter of
                // the call (`new(key, mode, iv)`) or an entry of a
                // container parameter the call takes
                // (`openssl_pkey_new(options)` carries
                // `private_key_bits` inside its options array).
                const CONTAINERS: &[&str] = &["options", "params", "kwargs", "cfg"];
                let direct = params
                    .iter()
                    .any(|param| crate::token::table::fold(param) == *name);
                let container = params.iter().any(|param| {
                    let tokens = tokenize(param);
                    tokens.len() == 1 && CONTAINERS.contains(&tokens[0].as_str())
                });
                assert!(
                    direct || container,
                    "row {}: the named role {name} is neither a documented parameter nor an entry of a container parameter of {}",
                    row.raw,
                    row.signature
                );
            }
        }
    }

    /// The libsodium rows carry the AEAD signature's nine arguments,
    /// with the nonce at `npub` and the key at `k`.
    #[test]
    fn libsodium_aead_rows_carry_nine_arguments() {
        let table = ApiTable::shared();
        for callee in [
            "crypto_aead_xchacha20poly1305_ietf_encrypt",
            "crypto_aead_chacha20poly1305_ietf_encrypt",
        ] {
            let row = table
                .calls
                .iter()
                .find(|row| row.raw == callee)
                .unwrap_or_else(|| panic!("the {callee} row exists"));
            assert_eq!(row.args.len(), 9, "{callee} has 9 documented arguments");
            assert_eq!(row.args[7], "nonce", "{callee} nonce sits at npub");
            assert_eq!(row.args[8], "key", "{callee} key sits at k");
        }
    }

    /// Every libsodium row, checked against the prototypes of
    /// https://doc.libsodium.org.
    #[test]
    fn libsodium_rows_match_the_documented_prototypes() {
        let documented: &[(&str, &[&str])] = &[
            (
                "crypto_secretbox_easy",
                &["data", "data", "data", "nonce", "key"],
            ),
            (
                "crypto_box_easy",
                &["data", "data", "data", "nonce", "data", "key"],
            ),
            ("randombytes_buf_deterministic", &["data", "data", "seed"]),
            ("crypto_sign_seed_keypair", &["data", "data", "seed"]),
        ];
        for (callee, roles) in documented {
            let row = ApiTable::shared()
                .calls
                .iter()
                .find(|row| row.raw == *callee)
                .unwrap_or_else(|| panic!("the {callee} row exists"));
            assert_eq!(row.args, *roles, "{callee}");
        }
    }

    /// Go's `ecdsa.GenerateKey(c elliptic.Curve, r io.Reader)`.
    #[test]
    fn go_ecdsa_row_follows_the_source_signature() {
        let row = ApiTable::shared()
            .calls
            .iter()
            .find(|row| row.raw == "ecdsa.GenerateKey")
            .expect("the row exists");
        assert_eq!(row.signature, "GenerateKey(c, r)");
        assert_eq!(row.args, ["params", "source"]);
    }

    /// Every cited source is one well-formed https URL, and the file
    /// claims no retrieval date after the day of the review.
    #[test]
    fn sources_are_well_formed_and_not_dated_in_the_future() {
        for line in EMBEDDED_API_ROLES.lines() {
            if let Some((_, rest)) = line.split_once("url = \"") {
                let url = rest.split('"').next().unwrap_or("");
                let host = url.strip_prefix("https://").unwrap_or("");
                assert!(
                    host.split('/').next().is_some_and(|h| h.contains('.'))
                        && !host.contains("//")
                        && !url.contains(char::is_whitespace),
                    "malformed source URL: {url}"
                );
            }
        }
        for word in EMBEDDED_API_ROLES.split(|c: char| !c.is_ascii_digit() && c != '-') {
            let date = word.trim_matches('-');
            if date.len() == 10 && date.starts_with("20") && date.matches('-').count() == 2 {
                assert!(date <= "2026-12-07", "retrieval date in the future: {date}");
            }
        }
    }
}
