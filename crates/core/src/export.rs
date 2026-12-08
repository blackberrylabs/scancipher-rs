//! Standardized exports: CBOM (CycloneDX 1.6 with `cryptoProperties`)
//! and SARIF 2.1.0. The schemas are pinned under `crates/core/data/`
//! and validated in CI against the golden reports. Secret values
//! never enter any export: related-crypto-material components carry
//! a type and a state, never a value.

use serde_json::{Value, json};
use std::path::Path;

use crate::models::{CryptoItem, Evidence, Location, Origin, ScanReport, Severity};

/// Build a CycloneDX 1.6 CBOM from a report. Algorithms, certificates
/// and cryptographic material become `cryptographic-asset` components
/// with `cryptoProperties`; known cryptographic dependencies become
/// `library` components. Protocols arrive with the TLS audit (phase
/// 4) through the same exporter.
pub fn to_cbom(report: &ScanReport) -> Value {
    let mut components: Vec<Value> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Occurrences of each first-party algorithm, for the components
    // deduplicated by name: one reference per finding, sorted and
    // deduplicated, so the CBOM says where the algorithm lives
    // without one component per occurrence (specification 8.2).
    let mut first_party_occurrences: std::collections::BTreeMap<
        &str,
        std::collections::BTreeSet<(&str, u32)>,
    > = std::collections::BTreeMap::new();
    for item in &report.items {
        if item.origin != Origin::FirstParty || asset_type(item) != Some("algorithm") {
            continue;
        }
        if let Location::Code { file, line, .. } = &item.location {
            first_party_occurrences
                .entry(item.algorithm.as_str())
                .or_default()
                .insert((file.as_str(), *line));
        }
    }

    for item in &report.items {
        match item.origin {
            Origin::Dependency => {
                // Deduplicated by name AND version: two versions of
                // the same library are two components with two
                // bom-refs, which downstream CVE correlation needs.
                let version = match &item.evidence {
                    Some(Evidence::Pattern { excerpt }) => excerpt
                        .rsplit(' ')
                        .next()
                        .filter(|v| !v.is_empty())
                        .map(str::to_string),
                    _ => None,
                };
                let key = format!("dep:{}:{}", item.algorithm, version.unwrap_or_default());
                if !seen.insert(key) {
                    continue;
                }
                let version = match &item.evidence {
                    Some(Evidence::Pattern { excerpt }) => excerpt
                        .rsplit(' ')
                        .next()
                        .filter(|v| !v.is_empty())
                        .map(str::to_string),
                    _ => None,
                };
                // The version key is omitted when unknown: the schema
                // requires a string, `null` would invalidate the
                // document for every downstream consumer.
                let mut component = json!({
                    "bom-ref": item.id,
                    "type": "library",
                    "name": item.algorithm,
                    "description": item.recommendation,
                });
                if let Some(version) = version {
                    component["version"] = json!(version);
                }
                // The origin is part of the inventory (specification
                // 8.2): a component property, the schema-validated
                // shape for a fact an occurrence list cannot carry.
                component["properties"] =
                    json!([{ "name": "scancipher:origin", "value": "dependency" }]);
                components.push(component);
            }
            Origin::FirstParty => match cbom_asset(item) {
                Some(mut component) => {
                    // Algorithms are deduplicated by name: one
                    // component per distinct algorithm. Material is
                    // never deduplicated: two private keys are two
                    // assets, wherever they live.
                    let is_material = component["cryptoProperties"]["assetType"]
                        .as_str()
                        .is_some_and(|t| t != "algorithm");
                    let key = if is_material {
                        component["bom-ref"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string()
                    } else {
                        format!("algo:{}", component["name"].as_str().unwrap_or_default())
                    };
                    if seen.insert(key) {
                        if !is_material
                            && let Some(occurrences) =
                                first_party_occurrences.get(item.algorithm.as_str())
                        {
                            component["evidence"] = json!({
                                "occurrences": occurrences
                                    .iter()
                                    .map(|(file, line)| json!({
                                        "location": file,
                                        "line": line,
                                    }))
                                    .collect::<Vec<_>>()
                            });
                        }
                        components.push(component);
                    }
                }
                None => continue,
            },
        }
    }

    let serial = report
        .id
        .strip_prefix("urn:uuid:")
        .map(|uuid| format!("urn:uuid:{uuid}"))
        .unwrap_or_else(|| report.id.clone());
    // The scanned target becomes the root component: the graph says
    // "this code base depends on these cryptographic assets". The
    // name is the last path component (or the host), never an
    // absolute path: exports stay machine-independent.
    let (target_name, target_kind) = match &report.target {
        crate::models::Target::Code { root } => (target_name_of(root), "application"),
        crate::models::Target::Network { host, .. } => (host.clone(), "device"),
    };
    let depends_on: Vec<&str> = components
        .iter()
        .filter_map(|c| c["bom-ref"].as_str())
        .collect();
    json!({
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": report.timestamp,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "scancipher-rs",
                    "version": report.scanner.version,
                    "properties": [{
                        "name": "scancipher:reference-version",
                        "value": report.scanner.reference_version
                    }]
                }]
            },
            "component": {
                "bom-ref": "scancipher-target",
                "type": target_kind,
                "name": target_name
            }
        },
        "components": components,
        "dependencies": [{
            "ref": "scancipher-target",
            "dependsOn": depends_on
        }]
    })
}

/// Name of the scanned target for the CBOM metadata: the last path
/// component, falling back to "target". `Path::file_name`
/// understands the host platform's separators; the other platform's
/// separator is split explicitly afterwards, so a Windows root
/// never leaks a whole absolute path (`C:\Users\me\proj`) into the
/// metadata on a POSIX host, and a bare root (`/`) yields the
/// fallback instead of an empty name.
fn target_name_of(root: &str) -> String {
    let base = root.trim_end_matches(['/', '\\']);
    let name = Path::new(base).file_name().and_then(|n| n.to_str());
    let last = name
        .unwrap_or(base)
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("target");
    last.to_string()
}

/// The CycloneDX asset type of a first-party item, None for items
/// that describe usage or behavior rather than a cryptographic
/// asset.
fn asset_type(item: &CryptoItem) -> Option<&'static str> {
    match item.category.as_str() {
        "hardcoded-secret" => Some("related-crypto-material"),
        "versioned-material" => Some(if item.algorithm == "Certificate" {
            "certificate"
        } else {
            "related-crypto-material"
        }),
        "dependency" => None,
        "tls-protocol" => Some("protocol"),
        "tls-certificate" => Some("certificate"),
        // Probe findings (heartbleed, compression) describe server
        // behavior, not a cryptographic asset: they live in the
        // report and the SARIF, not in the CBOM inventory.
        "tls-probe" => None,
        _ => Some("algorithm"),
    }
}

/// One `cryptographic-asset` component from a first-party item, or
/// None for items that describe usage rather than material.
fn cbom_asset(item: &CryptoItem) -> Option<Value> {
    let asset_type = asset_type(item)?;
    let mut crypto_properties = json!({ "assetType": asset_type });
    match asset_type {
        "algorithm" => {
            crypto_properties["algorithmProperties"] = json!({
                "parameterSetIdentifier": item.algorithm,
                "primitive": primitive_of(item),
            });
        }
        "protocol" => {
            crypto_properties["protocolProperties"] = json!({
                "type": "tls",
                "version": item.algorithm,
            });
        }
        "certificate" => {
            // v0.1 fills the format only: subject, issuer and
            // validity dates remain a known, documented limitation.
            // A chain over the wire is DER; a chain found in a
            // repository is usually PEM.
            let format = if item.category == "tls-certificate" {
                "X.509 (DER)"
            } else {
                "X.509 (PEM)"
            };
            crypto_properties["certificateProperties"] = json!({
                "certificateFormat": format,
            });
        }
        _ => {
            // Related cryptographic material: type only, never a
            // value for secret material. Material versioned in a
            // repository is considered compromised (NIST SP 800-57
            // key state). Public material (certificates, public
            // keys) carries its marker as plain evidence, not a
            // secret: a public key is public by definition.
            let material_type = match &item.evidence {
                Some(Evidence::Secret { kind, .. }) => match kind.as_str() {
                    "pem-private-key" => "private-key",
                    "public-key" => "public-key",
                    "certificate" => "other",
                    _ => "secret-key",
                },
                _ if item.algorithm == "Public key" => "public-key",
                _ => "other",
            };
            let state = if item.category == "hardcoded-secret" {
                "compromised"
            } else {
                "active"
            };
            crypto_properties["relatedCryptoMaterialProperties"] = json!({
                "type": material_type,
                "state": state,
            });
        }
    }
    let mut component = json!({
        "bom-ref": item.id,
        "type": "cryptographic-asset",
        "name": item.algorithm,
        "description": item.recommendation,
        "cryptoProperties": crypto_properties,
    });
    // A detection that names a reference row carries the row's
    // lifecycle state, quantum assessment and end-of-life notes as
    // component properties: the CBOM cryptoProperties have no
    // field for them, and the property list is the schema's shape
    // for a sourced fact.
    if let Some(reference) = &item.reference {
        let mut properties = vec![
            json!({ "name": "scancipher:reference-state", "value": reference.state }),
            json!({ "name": "scancipher:reference-quantum", "value": reference.quantum }),
        ];
        if let Some(end_of_life) = &reference.end_of_life {
            let value = end_of_life
                .iter()
                .map(|(source, note)| format!("{source}: {note}"))
                .collect::<Vec<_>>()
                .join("; ");
            properties.push(json!({
                "name": "scancipher:reference-end-of-life",
                "value": value
            }));
        }
        component["properties"] = json!(properties);
    }
    Some(component)
}

/// CycloneDX 1.6 primitive of a detection. The mapping follows the
/// algorithm's role, not a bare string match: signatures (EdDSA,
/// ML-DSA, SLH-DSA, Falcon, round-3 names), key agreement (ECDH, DH,
/// X25519), encapsulation (ML-KEM, Kyber, hybrids).
fn primitive_of(item: &CryptoItem) -> &'static str {
    let algorithm = item.algorithm.to_lowercase();
    let contains_any = |needles: &[&str]| needles.iter().any(|n| algorithm.contains(n));
    match algorithm.as_str() {
        "md5" | "sha-1" | "sha-3" => "hash",
        "des" | "3des" | "blowfish" | "aes-ecb" | "ecb" | "cbc" => "block-cipher",
        "rc4" => "stream-cipher",
        "chacha20-poly1305" | "aes-gcm" => "ae",
        "iv" => "other",
        "rsa" => "pke",
        "eddsa" | "ecdsa" | "dsa" => "signature",
        "ecc" | "ecdh" | "dh" | "x25519" | "x448" | "p-256" => "key-agree",
        "private key" | "symmetric key" | "certificate" | "public key" => "other",
        _ => {
            if contains_any(&["ml-kem", "mlkem", "kyber", "kem"]) {
                "kem"
            } else if contains_any(&[
                "ml-dsa",
                "mldsa",
                "dilithium",
                "slh-dsa",
                "sphincs",
                "falcon",
            ]) {
                "signature"
            } else {
                "other"
            }
        }
    }
}

/// Build a SARIF 2.1.0 log from a report: one rule entry per distinct
/// rule id, one result per finding, severity mapped to SARIF levels.
pub fn to_sarif(report: &ScanReport) -> Value {
    let mut rule_ids: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    rule_ids.sort();
    rule_ids.dedup();
    let rules: Vec<Value> = rule_ids
        .iter()
        .map(|id| {
            let item = report
                .items
                .iter()
                .find(|i| i.rule_id == *id)
                .expect("the rule id comes from the items");
            json!({
                "id": id,
                "name": id.replace('-', "_"),
                "shortDescription": { "text": item.title },
                "fullDescription": { "text": item.recommendation },
                "defaultConfiguration": { "level": sarif_level(item.severity) },
                "properties": {
                    "tags": [item.category, item.algorithm],
                    "security-severity": security_severity(item.severity),
                },
            })
        })
        .collect();
    let results: Vec<Value> = report
        .items
        .iter()
        .map(|item| {
            // A detection that names a reference row carries the
            // row's lifecycle state, quantum assessment and
            // end-of-life notes in the result's property bag; a
            // result without one carries no bag at all.
            let mut properties = json!({});
            if let Some(reference) = &item.reference {
                properties["scancipher:reference-state"] = json!(reference.state);
                properties["scancipher:reference-quantum"] = json!(reference.quantum);
                if let Some(end_of_life) = &reference.end_of_life {
                    properties["scancipher:reference-end-of-life"] = json!(
                        end_of_life
                            .iter()
                            .map(|(source, note)| format!("{source}: {note}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                }
            }
            let mut result = match &item.location {
                Location::Code { file, line, column } => json!({
                    "ruleId": item.rule_id,
                    "level": sarif_level(item.severity),
                    "message": { "text": item.recommendation },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": encode_uri(file) },
                            "region": { "startLine": line, "startColumn": column }
                        }
                    }]
                }),
                Location::Network { host, port } => json!({
                    "ruleId": item.rule_id,
                    "level": sarif_level(item.severity),
                    "message": { "text": item.recommendation },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": encode_uri(&format!("{host}:{port}")) },
                            "region": { "startLine": 1, "startColumn": 1 }
                        }
                    }]
                }),
            };
            if !properties.as_object().is_some_and(|bag| bag.is_empty()) {
                result["properties"] = properties;
            }
            result
        })
        .collect();
    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "scancipher-rs",
                    "version": report.scanner.version,
                    "informationUri": "https://github.com/blackberrylabs/scancipher-rs",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Severity to SARIF level.
fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info => "note",
    }
}

/// Severity to the SARIF security-severity score, a CVSS-like number
/// consumers sort on.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.0",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.5",
        Severity::Info => "0.0",
    }
}

/// Percent-encode a relative path for a SARIF artifact URI: spaces
/// and the characters a URI reference forbids.
fn encode_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}
