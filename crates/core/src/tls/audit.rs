//! TLS endpoint audit (specification 7.1): orchestration of the
//! probes in a fixed order, deterministic output, and the network
//! quantum block of section 6.4 - at-risk when the certificate key
//! is undersized, long-lived otherwise, a certificate being by
//! nature a long-lived secret.

use std::net::ToSocketAddrs;
use std::time::Instant;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::{
    CryptoItem, Evidence, Location, Origin, PqcState, Quantum, QuantumExposure, ScanReport,
    Scanner, Severity, Summary, Target,
};
use crate::tls::cert::{self, CertFacts};
use crate::tls::enumerate::{EnumerateError, Enumerator};
use crate::tls::hello::handshake_message;
use crate::tls::parse::parse_server_hello;
use crate::tls::record::{
    CT_ALERT, CT_HANDSHAKE, CT_HEARTBEAT, handshake_messages, read_record, write_record,
};
use crate::tls::suites::{self, SuiteClass, V_SSLV3, V_TLS10, V_TLS11, V_TLS12, V_TLS13};

/// Same frozen namespace as the code report ids.
const REPORT_NAMESPACE: Uuid = Uuid::from_bytes([
    0x5c, 0x61, 0x2e, 0x41, 0x9b, 0x6d, 0x5f, 0x8e, 0xa3, 0xc2, 0x1d, 0x4b, 0x7e, 0x9f, 0x0a, 0x2c,
]);

/// Error of an endpoint audit. A reachable endpoint never produces
/// an error: every probe failure degrades to an empty answer, and
/// the report carries what was learned.
#[derive(Debug, thiserror::Error)]
pub enum EndpointError {
    #[error("host does not resolve or is unreachable: {0}")]
    Unreachable(String),
}

/// Audit one endpoint. The probe order is fixed (specification 7.3);
/// two audits of an unchanged server produce the same report up to
/// the timestamp.
pub fn scan_endpoint(host: &str, port: u16) -> Result<ScanReport, EndpointError> {
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|e| EndpointError::Unreachable(e.to_string()))?
        .find(|a| a.is_ipv4())
        .or_else(|| {
            (host, port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut a| a.next())
        })
        .ok_or_else(|| EndpointError::Unreachable(host.to_string()))?;
    let enumerator = Enumerator::new(address, Some(host.to_string()));

    let mut items = Vec::new();

    // --- protocols and suites, weakest to strongest ---
    for version in [V_SSLV3, V_TLS10, V_TLS11, V_TLS12, V_TLS13] {
        // The budget is a truncation, not a failure: the report
        // keeps what was learned before the deadline. A mid-probe
        // I/O failure reads as "no answer". A connection failure on
        // the very first probe means the endpoint is unreachable -
        // that alone is a runtime error, not an empty report.
        let accepted = match enumerator.protocol_accepted(version) {
            Ok(accepted) => accepted,
            Err(EnumerateError::DeadlineExceeded) => break,
            Err(EnumerateError::Connect(e)) if version == V_SSLV3 => {
                return Err(EndpointError::Unreachable(e.to_string()));
            }
            Err(EnumerateError::Connect(_)) | Err(EnumerateError::Io(_)) => false,
        };
        if !accepted {
            continue;
        }
        let suites_accepted = match enumerator.enumerate_suites(version) {
            Ok(suites) => suites,
            Err(EnumerateError::DeadlineExceeded) => break,
            Err(EnumerateError::Connect(_)) | Err(EnumerateError::Io(_)) => Vec::new(),
        };
        if version == V_SSLV3 || version == V_TLS10 || version == V_TLS11 {
            items.push(protocol_item(
                host,
                port,
                version,
                Severity::High,
                "obsolete protocol accepted",
            ));
        } else {
            items.push(protocol_item(
                host,
                port,
                version,
                Severity::Info,
                "accepted",
            ));
        }
        // Suite findings, aggregated per class: weak, no forward
        // secrecy, forward secret. Deterministic order.
        let mut weak = Vec::new();
        let mut no_fs = Vec::new();
        let mut fs = Vec::new();
        for code in &suites_accepted {
            match suites::lookup(*code).map(|s| s.class) {
                Some(SuiteClass::Weak) => weak.push(*code),
                Some(SuiteClass::NoForwardSecrecy) => no_fs.push(*code),
                Some(SuiteClass::ForwardSecret) => fs.push(*code),
                None => {}
            }
        }
        if !weak.is_empty() {
            items.push(suite_item(
                host,
                port,
                version,
                "SUITE-WEAK",
                Severity::High,
                &weak,
                "broken cipher suites accepted",
            ));
        }
        if !no_fs.is_empty() {
            items.push(suite_item(
                host,
                port,
                version,
                "SUITE-NO-FS",
                Severity::Medium,
                &no_fs,
                "suites without forward secrecy accepted",
            ));
        }
        if !fs.is_empty() {
            items.push(suite_item(
                host,
                port,
                version,
                "SUITE-FS",
                Severity::Info,
                &fs,
                "forward-secret suites accepted",
            ));
        }
    }

    // --- compression probe: a dedicated offer, since the suite
    // loops do not expose the ServerHello bytes. The endpoint budget
    // caps this probe like every other step ---
    if Instant::now() < enumerator.deadline {
        let compression_probe = probe_compression(&enumerator);
        if compression_probe == Some(true) {
            items.push(probe_item(
                host,
                port,
                "TLS-COMPRESSION",
                "TLS compression active",
                Severity::High,
                "TLS compression",
                "TLS compression is active (CRIME, RFC 6896).",
            ));
        }
    }

    // --- Heartbleed probe, against the best version the server
    // speaks at or below TLS 1.2, within the remaining budget ---
    if Instant::now() < enumerator.deadline
        && let Some(true) = heartbleed_probe(&enumerator)
    {
        items.push(probe_item(
            host,
            port,
            "HEARTBLEED",
            "Heartbleed",
            Severity::Critical,
            "OpenSSL heartbeat",
            "the server echoes memory it was not sent (CVE-2014-0160).",
        ));
    }

    // --- reference negotiation, certificate chain and facts. A
    // server that cannot complete a modern handshake (only obsolete
    // protocols, no shared suite) still gets its protocol and suite
    // findings; the certificate analysis is absent and the report
    // says so, it never fails the audit ---
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| EndpointError::Unreachable(e.to_string()))?;
    let now = OffsetDateTime::now_utc();
    let negotiation = if Instant::now() < enumerator.deadline {
        cert::negotiate(address, server_name, enumerator.deadline)
            .ok()
            .and_then(|n| {
                cert::analyze_chain(&n.chain, now)
                    .ok()
                    .map(|facts| (n, facts))
            })
    } else {
        None
    };
    match negotiation.as_ref() {
        Some((negotiation, facts)) => {
            if let Some(leaf) = facts.first() {
                certificate_items(host, port, leaf, facts, negotiation)
                    .into_iter()
                    .for_each(|item| items.push(item));
            }
        }
        None => items.push(probe_item(
            host,
            port,
            "CERT-ANALYSIS-SKIPPED",
            "Certificate analysis skipped",
            Severity::Info,
            "Certificate",
            "The reference negotiation did not complete: the certificate chain could not be collected, so the certificate checks (expiry, signatures, key sizes, trust, hostname) were skipped. The protocol and suite findings stand on their own.",
        )),
    }

    // --- PQC negotiation ---
    let hybrid = negotiation
        .as_ref()
        .is_some_and(|(n, _)| n.group.as_deref() == Some("X25519MLKEM768"));
    if hybrid {
        items.push(CryptoItem {
            id: format!("PQC-HYBRID-ACCEPTED:{host}:{port}"),
            rule_id: "PQC-HYBRID-ACCEPTED".to_string(),
            title: "Post-quantum hybrid key exchange accepted".to_string(),
            severity: Severity::Info,
            category: "pqc-detected".to_string(),
            algorithm: "X25519MLKEM768".to_string(),
            pqc: PqcState::PqcHybrid,
            origin: Origin::FirstParty,
            location: Location::Network {
                host: host.to_string(),
                port,
            },
            recommendation: "The server negotiates the X25519MLKEM768 hybrid key exchange: the channel is protected against a quantum adversary.".to_string(),
            cwe: None,
            referential: Some("NIST".to_string()),
            evidence: Some(Evidence::Pattern {
                excerpt: "X25519MLKEM768".to_string(),
            }),
            migration: None,
            data_lifetime: None,
            migration_priority: None,
            breakable_today: false,
            alternatives: Vec::new(),
            reference: None,
        });
    }

    // --- the quantum block, per section 6.4 for a network target ---
    let facts = negotiation
        .as_ref()
        .map(|(_, facts)| facts.as_slice())
        .unwrap_or(&[]);
    let leaf = facts.first();
    let cert_is_asymmetric = leaf.is_some_and(|f| f.key_algorithm != "unknown");
    // The 2048-bit floor is an RSA rule and applies across the
    // chain, not just the leaf: a P-256 certificate is not
    // undersized, its strength is not measured in key bits.
    let cert_undersized = facts
        .iter()
        .any(|f| f.key_algorithm == "RSA" && f.key_bits.is_some_and(|b| b < 2048));
    let at_risk = cert_undersized;
    let exposure = if at_risk {
        QuantumExposure::AtRisk
    } else if cert_is_asymmetric {
        QuantumExposure::LongLived
    } else {
        QuantumExposure::None
    };
    let quantum = Quantum {
        exposure,
        at_risk,
        classical_usages: u32::from(cert_is_asymmetric),
        long_lived_usages: u32::from(cert_is_asymmetric),
        pqc_ready_usages: u32::from(hybrid),
        migration_priorities: crate::models::MigrationPriorities {
            high: u32::from(cert_undersized),
            medium: u32::from(cert_is_asymmetric && !cert_undersized),
            low: 0,
        },
    };

    // Deterministic order: rule, then algorithm.
    items.sort_by(|a, b| {
        (&a.location, a.rule_id.as_str(), a.algorithm.as_str()).cmp(&(
            &b.location,
            b.rule_id.as_str(),
            b.algorithm.as_str(),
        ))
    });
    let summary = summarize(&items);
    let timestamp = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("RFC 3339 formatting of a UTC timestamp cannot fail");
    Ok(ScanReport {
        schema_version: crate::SCHEMA_VERSION,
        id: report_id(host, port, &items),
        timestamp,
        target: Target::Network {
            host: host.to_string(),
            port,
        },
        scanner: Scanner {
            version: env!("CARGO_PKG_VERSION").to_string(),
            rules_version: crate::rules::RULES_VERSION.to_string(),
            reference_version: crate::REFERENCE_VERSION.to_string(),
        },
        files_scanned: 0,
        files_skipped: 0,
        items,
        summary,
        quantum,
    })
}

/// Probe one ClientHello and capture the ServerHello: the
/// compression method of the answer says whether the server ever
/// picks TLS compression. The offer is the chunked full suite list
/// with the server name, like every other probe: on a vhosted
/// endpoint the answer must describe the audited host, and a
/// single-suite offer loses the negotiation on servers that only
/// accept ECDHE. A server that answers no chunk does not compress.
fn probe_compression(enumerator: &Enumerator) -> Option<bool> {
    for (spec, record_version) in enumerator.offers(V_TLS12) {
        if Instant::now() >= enumerator.deadline {
            return None;
        }
        let mut stream = std::net::TcpStream::connect_timeout(
            &enumerator.address,
            crate::tls::enumerate::ATTEMPT_TIMEOUT,
        )
        .ok()?;
        stream
            .set_write_timeout(Some(crate::tls::enumerate::ATTEMPT_TIMEOUT))
            .ok()?;
        write_record(
            &mut stream,
            CT_HANDSHAKE,
            record_version,
            &handshake_message(&spec.build()),
        )
        .ok()?;
        let read_deadline =
            (Instant::now() + crate::tls::enumerate::ATTEMPT_TIMEOUT).min(enumerator.deadline);
        while let Some(record) = read_record(&mut stream, read_deadline).ok()? {
            if record.content_type == CT_HANDSHAKE {
                for (message_type, body) in handshake_messages(&record.payload) {
                    if message_type == 2 {
                        if let Some(hello) = parse_server_hello(body) {
                            return Some(hello.compression != 0);
                        }
                        return None;
                    }
                }
            }
            if record.content_type == CT_ALERT {
                // No shared suite in this chunk: the next one may
                // carry the one the server accepts.
                break;
            }
        }
    }
    None
}

/// Heartbleed probe: after a TLS 1.2 ServerHelloDone, send a
/// heartbeat request whose declared length (0x4000) exceeds its
/// one-byte payload. The answer is a leak only when it echoes more
/// payload than the request carried: RFC 6520 requires at least
/// sixteen bytes of padding in an honest echo, so the echoed
/// payload_length field, not the record size, tells a
/// vulnerability from a conformant server (CVE-2014-0160). The
/// handshake offer is the chunked full suite list: the chunk that
/// completes a handshake is the one the heartbeat rides on.
fn heartbleed_probe(enumerator: &Enumerator) -> Option<bool> {
    'chunks: for (spec, record_version) in enumerator.offers(V_TLS12) {
        if Instant::now() >= enumerator.deadline {
            return Some(false);
        }
        let mut stream = std::net::TcpStream::connect_timeout(
            &enumerator.address,
            crate::tls::enumerate::ATTEMPT_TIMEOUT,
        )
        .ok()?;
        stream
            .set_write_timeout(Some(crate::tls::enumerate::ATTEMPT_TIMEOUT))
            .ok()?;
        write_record(
            &mut stream,
            CT_HANDSHAKE,
            record_version,
            &handshake_message(&spec.build()),
        )
        .ok()?;
        // Read until ServerHelloDone (type 14) or a close.
        let read_deadline =
            (Instant::now() + crate::tls::enumerate::ATTEMPT_TIMEOUT).min(enumerator.deadline);
        let mut done = false;
        while let Some(record) = read_record(&mut stream, read_deadline).ok()? {
            match record.content_type {
                CT_HANDSHAKE => {
                    for (message_type, _) in handshake_messages(&record.payload) {
                        if message_type == 14 {
                            done = true;
                        }
                    }
                }
                CT_ALERT => continue 'chunks,
                _ => {}
            }
            if done {
                break;
            }
        }
        if !done {
            continue 'chunks;
        }
        // Heartbeat request: type 1, declared payload length 0x4000,
        // actual payload a single byte.
        let mut request = vec![1u8];
        request.extend_from_slice(&0x4000u16.to_be_bytes());
        request.push(0x42);
        write_record(&mut stream, CT_HEARTBEAT, V_TLS12, &request).ok()?;
        // The answer phase carries its own deadline, like the handshake
        // phase: a slow-to-ServerHelloDone server must not eat the
        // heartbeat answer's budget.
        let answer_deadline =
            (Instant::now() + crate::tls::enumerate::ATTEMPT_TIMEOUT).min(enumerator.deadline);
        while let Some(record) = read_record(&mut stream, answer_deadline).ok()? {
            match record.content_type {
                CT_HEARTBEAT => {
                    // Heartbeat message: type byte, u16 payload length.
                    // The request carried one byte of payload; an echo
                    // of more than that is memory the server was never
                    // sent.
                    if record.payload.len() < 3 {
                        return Some(false);
                    }
                    let echoed = u16::from_be_bytes([record.payload[1], record.payload[2]]);
                    return Some(echoed > 1);
                }
                CT_ALERT => return Some(false),
                _ => continue,
            }
        }
    }
    Some(false)
}

/// Certificate findings from the chain facts (section 7.1).
fn certificate_items(
    host: &str,
    port: u16,
    leaf: &CertFacts,
    chain: &[CertFacts],
    negotiation: &cert::Negotiation,
) -> Vec<CryptoItem> {
    let mut items = Vec::new();
    let item = |rule: &str,
                title: &str,
                severity: Severity,
                recommendation: &str,
                algorithm: &str,
                cwe: Option<&str>| CryptoItem {
        id: format!("{rule}:{host}:{port}"),
        rule_id: rule.to_string(),
        title: title.to_string(),
        severity,
        category: "tls-certificate".to_string(),
        algorithm: algorithm.to_string(),
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Network {
            host: host.to_string(),
            port,
        },
        recommendation: recommendation.to_string(),
        cwe: cwe.map(str::to_string),
        referential: None,
        evidence: Some(Evidence::Pattern {
            excerpt: algorithm.to_string(),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    };
    if leaf.days_until_valid > 0 {
        items.push(item("CERT-NOT-YET-VALID", "Certificate is not valid yet", Severity::High,
            "The certificate's validity begins in the future: a client that checks dates must refuse the connection. Check the clock, then the issuing process.",
            "Certificate", Some("CWE-324")));
    }
    if leaf.days_to_expiry < 0 {
        items.push(item("CERT-EXPIRED", "Expired certificate", Severity::Critical,
            "The certificate is expired: every client that validates it must refuse the connection.",
            "Certificate", Some("CWE-324")));
    } else if leaf.days_to_expiry < 30 {
        items.push(item(
            "CERT-EXPIRING",
            "Certificate expiring in under 30 days",
            Severity::Medium,
            "Renew the certificate: an expired certificate becomes a Critical outage.",
            "Certificate",
            Some("CWE-324"),
        ));
    }
    if chain.iter().any(|f| f.sha1_signed) {
        items.push(item("CERT-SHA1", "SHA-1 certificate signature", Severity::High,
            "A certificate of the chain is signed with SHA-1, which no longer resists collisions. Reissue with SHA-256 or beyond.",
            "SHA-1", Some("CWE-327")));
    }
    // Key sizes across the chain, not just the leaf (section 7.1):
    // an undersized intermediate weakens the chain even under a
    // healthy leaf.
    if chain
        .iter()
        .any(|f| f.key_algorithm == "RSA" && f.key_bits.is_some_and(|bits| bits < 2048))
    {
        let mut small = item(
            "CERT-SMALLKEY",
            "Undersized certificate key",
            Severity::High,
            "A certificate of the chain holds an RSA key under 2048 bits, breakable today. Reissue with RSA 3072, EC P-256, or move directly to the post-quantum targets.",
            "RSA",
            Some("CWE-326"),
        );
        small.breakable_today = true;
        items.push(small);
    }
    if leaf.self_signed {
        items.push(item("CERT-SELF-SIGNED", "Self-signed certificate", Severity::High,
            "A self-signed certificate carries no third-party identity: a client cannot know whom it talks to.",
            "Certificate", Some("CWE-295")));
    } else if !negotiation.strictly_trusted {
        if negotiation.chain.len() == 1 {
            items.push(item("CERT-INCOMPLETE-CHAIN", "Incomplete certificate chain", Severity::Medium,
                "The server presents a leaf without the intermediate that completes its chain: many clients cannot build it.",
                "Certificate", Some("CWE-295")));
        } else {
            items.push(item("CERT-UNKNOWN-CA", "Unknown issuing authority", Severity::High,
                "The chain does not reach a publicly trusted root. An internal CA is fine, a rogue one is not: confirm out of band.",
                "Certificate", Some("CWE-295")));
        }
    }
    // An intermediate that is not a CA violates the chain
    // (section 7.1): the certificates after the leaf exist only to
    // sign the one before them.
    if chain.iter().skip(1).any(|facts| !facts.is_ca) {
        items.push(item("CERT-BADCONSTRAINTS", "Intermediate is not a certificate authority", Severity::Medium,
            "An intermediate of the chain is not marked CA in its basic constraints: the chain cannot validate as presented.",
            "Certificate", Some("CWE-295")));
    }
    if !leaf.sans.is_empty() && !cert::hostname_matches(&leaf.sans, host) {
        items.push(item("CERT-HOSTNAME-MISMATCH", "Hostname does not match the certificate", Severity::High,
            "The requested host is not in the certificate's names: a client that validates it must refuse the connection.",
            "Certificate", Some("CWE-297")));
    }
    items
}

fn protocol_item(
    host: &str,
    port: u16,
    version: u16,
    severity: Severity,
    note: &str,
) -> CryptoItem {
    let name = suites::version_name(version);
    CryptoItem {
        id: format!("PROTO:{name}:{host}:{port}"),
        rule_id: if severity == Severity::High {
            "PROTO-WEAK"
        } else {
            "PROTO-MODERN"
        }
        .to_string(),
        // The title carries the classification, like every finding:
        // the report reads "TLS 1.0 accepted (obsolete protocol)",
        // not a bare acceptance the note then has to correct.
        title: if severity == Severity::High {
            format!("{name} accepted (obsolete protocol)")
        } else {
            format!("{name} accepted (modern protocol)")
        },
        severity,
        category: "tls-protocol".to_string(),
        algorithm: name.to_string(),
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Network {
            host: host.to_string(),
            port,
        },
        recommendation: if severity == Severity::High {
            format!(
                "{name} is accepted: obsolete protocols carry no modern security guarantee. Disable {name} at the server."
            )
        } else {
            format!("{name} is accepted: a modern protocol, positive mention ({note}).")
        },
        cwe: if severity == Severity::High {
            Some("CWE-327".to_string())
        } else {
            None
        },
        referential: Some("NIST".to_string()),
        evidence: Some(Evidence::Pattern {
            excerpt: name.to_string(),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

fn suite_item(
    host: &str,
    port: u16,
    version: u16,
    rule: &str,
    severity: Severity,
    codes: &[u16],
    note: &str,
) -> CryptoItem {
    let names: Vec<&str> = codes
        .iter()
        .filter_map(|code| suites::lookup(*code).map(|s| s.name))
        .collect();
    // The algorithm field names the suites: it feeds the CBOM
    // inventory, where "TLS 1.0" would not be an algorithm.
    let algorithm = names.join("/");
    let recommendation = match rule {
        "SUITE-WEAK" => "Broken cipher suites are accepted (RC4, 3DES, NULL or EXPORT): disable them; they carry no security at all.".to_string(),
        "SUITE-NO-FS" => "Suites without ephemeral key exchange are accepted: no forward secrecy, a captured session stays decryptable after a key compromise. Prefer ECDHE.".to_string(),
        _ => format!("Forward-secret suites are accepted: positive mention ({note})."),
    };
    CryptoItem {
        id: format!("{rule}:{}:{host}:{port}", suites::version_name(version)),
        rule_id: rule.to_string(),
        title: format!("{} - {note}", suites::version_name(version)),
        severity,
        category: "cipher-suite".to_string(),
        algorithm,
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Network {
            host: host.to_string(),
            port,
        },
        recommendation,
        cwe: if rule == "SUITE-WEAK" {
            Some("CWE-327".to_string())
        } else {
            None
        },
        referential: Some("NIST".to_string()),
        evidence: Some(Evidence::Pattern {
            excerpt: names.join(", "),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn probe_item(
    host: &str,
    port: u16,
    rule: &str,
    title: &str,
    severity: Severity,
    algorithm: &str,
    note: &str,
) -> CryptoItem {
    CryptoItem {
        id: format!("{rule}:{host}:{port}"),
        rule_id: rule.to_string(),
        title: title.to_string(),
        severity,
        category: "tls-probe".to_string(),
        algorithm: algorithm.to_string(),
        pqc: PqcState::Na,
        origin: Origin::FirstParty,
        location: Location::Network {
            host: host.to_string(),
            port,
        },
        recommendation: note.to_string(),
        cwe: None,
        referential: None,
        evidence: Some(Evidence::Pattern {
            excerpt: algorithm.to_string(),
        }),
        migration: None,
        data_lifetime: None,
        migration_priority: None,
        breakable_today: false,
        alternatives: Vec::new(),
        reference: None,
    }
}

fn summarize(items: &[CryptoItem]) -> Summary {
    let mut summary = Summary::default();
    for item in items {
        match item.severity {
            Severity::Critical => summary.critical += 1,
            Severity::High => summary.high += 1,
            Severity::Medium => summary.medium += 1,
            Severity::Low => summary.low += 1,
            Severity::Info => summary.info += 1,
        }
    }
    summary
}

/// Report id: UUID version 5 over the target and the item ids,
/// excluding the timestamp.
fn report_id(host: &str, port: u16, items: &[CryptoItem]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.as_bytes());
    hasher.update(b"|");
    hasher.update(port.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(crate::rules::RULES_VERSION.as_bytes());
    for item in items {
        hasher.update(item.id.as_bytes());
        hasher.update(b"|");
    }
    let digest = hasher.finalize();
    let uuid = Uuid::new_v5(&REPORT_NAMESPACE, &digest);
    format!("urn:uuid:{uuid}")
}
