//! Offline TLS audit tests (specification 7.3): a scripted weak
//! responder speaking raw TLS bytes, and a real rustls server as the
//! modern pole. No test touches the Internet; both servers listen on
//! the loopback interface on an ephemeral port.

#![cfg(feature = "network")]
//! The TLS audit and its parsers live behind the network
//! feature: this suite is compiled and run only when it is
//! on, so the network-off build of the crate stays testable.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use scancipher_core::tls::audit::scan_endpoint;
use scancipher_core::tls::parse::parse_client_hello;
use scancipher_core::tls::record::{
    CT_ALERT, CT_HANDSHAKE, CT_HEARTBEAT, handshake_messages, read_record, write_record,
};
use scancipher_core::tls::suites::{V_TLS10, V_TLS11, V_TLS12};

// ---------------------------------------------------------------------------
// The scripted responder.
// ---------------------------------------------------------------------------

/// How the responder answers a heartbeat request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeartbleedMode {
    /// No heartbeat support: close.
    None,
    /// Echo more than the request sent: the vulnerability.
    Vulnerable,
    /// Echo exactly the request payload: an honest RFC 6520 server.
    Honest,
}

/// What one scripted responder answers. The default weak pole: TLS
/// 1.0 to 1.2, RC4-SHA, DES-CBC3-SHA and static RSA AES128-SHA, TLS
/// compression active, heartbleed-vulnerable.
struct MockConfig {
    versions: Vec<u16>,
    /// Preference order: the responder picks the first of its
    /// suites that the client offered.
    suites: Vec<u16>,
    /// The compression method the ServerHello picks.
    compression: u8,
    heartbleed: HeartbleedMode,
    /// Answer TLS 1.2 whatever version was offered: a
    /// version-intolerant stack.
    answer_tls12_always: bool,
    /// Answer the first configured suite even when it was removed
    /// from the offer: a non-conforming sticky preference.
    sticky_suite: bool,
    /// Stream change cipher spec records forever instead of
    /// answering: the hostile case the read deadlines must bound.
    ccs_spam: bool,
    /// Send a record header, then one payload byte every two
    /// seconds: the hostile case the per-syscall read bound must
    /// catch, which streaming complete records never exercises.
    dribble: bool,
}

impl MockConfig {
    fn weak() -> Self {
        Self {
            versions: vec![V_TLS10, V_TLS11, V_TLS12],
            suites: vec![0x0005, 0x000A, 0x002F],
            compression: 1,
            heartbleed: HeartbleedMode::Vulnerable,
            answer_tls12_always: false,
            sticky_suite: false,
            ccs_spam: false,
            dribble: false,
        }
    }
}

struct MockServer {
    port: u16,
}

impl MockServer {
    fn start(config: MockConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let port = listener.local_addr().expect("local address").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                serve_mock(&mut stream, &config);
            }
        });
        Self { port }
    }
}

/// Frame one handshake message: type byte, three-byte length, body.
fn handshake_frame(message_type: u8, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(body.len() + 4);
    message.push(message_type);
    message.push((body.len() >> 16) as u8);
    message.push((body.len() >> 8) as u8);
    message.push(body.len() as u8);
    message.extend_from_slice(body);
    message
}

/// Answer one connection the scripted way.
fn serve_mock(stream: &mut TcpStream, config: &MockConfig) {
    // The mock reads with a generous deadline of its own: it serves
    // one request per connection, not a bounded audit.
    let mock_deadline = Instant::now() + Duration::from_secs(30);
    let Some(record) = read_record(stream, mock_deadline).ok().flatten() else {
        return;
    };
    if config.dribble {
        // Hostile: a record header that promises a payload, then
        // bytes one at a time. Each individual read stays satisfied,
        // so only the per-syscall deadline can end the wait.
        let header = [22u8, 3, 3, 0x48, 0x00];
        if std::io::Write::write_all(stream, &header).is_err() {
            return;
        }
        loop {
            if std::io::Write::write_all(stream, &[0x41]).is_err() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
    if config.ccs_spam {
        // Hostile: keep the client's reads satisfied forever. The
        // audit's read deadlines and endpoint budget must bound
        // this; the test only needs the write to keep succeeding.
        let spam = [20u8, 3, 3, 0, 1, 1];
        loop {
            if std::io::Write::write_all(stream, &spam).is_err() {
                return;
            }
        }
    }
    if record.content_type != CT_HANDSHAKE {
        return;
    }
    let mut offered = None;
    for (message_type, body) in handshake_messages(&record.payload) {
        if message_type == 1 {
            offered = parse_client_hello(body);
            break;
        }
    }
    let Some(offered) = offered else {
        return;
    };
    let version = if config.answer_tls12_always {
        V_TLS12
    } else {
        offered
            .supported_versions
            .first()
            .copied()
            .unwrap_or(offered.legacy_version)
    };
    let alert = |stream: &mut TcpStream| {
        let _ = write_record(stream, CT_ALERT, V_TLS12, &[2, 40]);
    };
    if !config.answer_tls12_always && !config.versions.contains(&version) {
        alert(stream);
        return;
    }
    let suite = if config.sticky_suite {
        config.suites.first().copied()
    } else {
        config
            .suites
            .iter()
            .copied()
            .find(|s| offered.suites.contains(s))
    };
    let Some(suite) = suite else {
        alert(stream);
        return;
    };
    // ServerHello.
    let mut hello = Vec::new();
    hello.extend_from_slice(&version.to_be_bytes());
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0);
    hello.extend_from_slice(&suite.to_be_bytes());
    hello.push(config.compression);
    let _ = write_record(stream, CT_HANDSHAKE, V_TLS12, &handshake_frame(2, &hello));
    // Certificate: an empty list. The audit never completes a real
    // handshake against this responder, so the chain bytes are never
    // parsed; sending a plausible frame keeps the transcript honest.
    let _ = write_record(
        stream,
        CT_HANDSHAKE,
        V_TLS12,
        &handshake_frame(11, &[0, 0, 0]),
    );
    let _ = write_record(stream, CT_HANDSHAKE, V_TLS12, &handshake_frame(14, &[]));
    if let Some(record) = read_record(stream, mock_deadline).ok().flatten()
        && record.content_type == CT_HEARTBEAT
    {
        match config.heartbleed {
            HeartbleedMode::Vulnerable => {
                // Echo a heartbeat response with a payload larger
                // than anything the client sent.
                let mut response = vec![2u8, 0x40, 0x00];
                response.extend_from_slice(&[0x41u8; 64]);
                let _ = write_record(stream, CT_HEARTBEAT, V_TLS12, &response);
            }
            HeartbleedMode::Honest => {
                // An RFC 6520 conformant echo: response type, the
                // one-byte payload actually sent, then the sixteen
                // bytes of mandatory padding. The echoed
                // payload_length says "one byte": no leak.
                let mut response = vec![2u8, 0x00, 0x01, 0x42];
                response.extend_from_slice(&[0u8; 16]);
                let _ = write_record(stream, CT_HEARTBEAT, V_TLS12, &response);
            }
            HeartbleedMode::None => {}
        }
    }
}

// ---------------------------------------------------------------------------
// The modern poles: a real rustls server over a chosen version set.
// ---------------------------------------------------------------------------

struct RustlsServer {
    port: u16,
}

impl RustlsServer {
    /// An ECDSA P-256 certificate for localhost, self-signed, and a
    /// rustls server speaking exactly the given versions.
    fn start(versions: &[&'static rustls::SupportedProtocolVersion]) -> Self {
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("certificate");
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
            .expect("private key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .expect("server configuration");
        let config = Arc::new(config);

        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let port = listener.local_addr().expect("local address").port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let Ok(mut conn) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                    continue;
                };
                // One handshake, then the connection is dropped.
                while conn.is_handshaking() {
                    if conn.complete_io(&mut stream).is_err() {
                        break;
                    }
                }
            }
        });
        Self { port }
    }
}

// ---------------------------------------------------------------------------
// Golden report comparison.
// ---------------------------------------------------------------------------

/// Remove the volatile fields (timestamp, ids) and replace the
/// ephemeral port with a marker, so the golden is portable.
fn normalize(mut value: Value, port: u16) -> Value {
    fn walk(value: &mut Value, port: u16) {
        match value {
            Value::Object(map) => {
                map.remove("timestamp");
                map.remove("id");
                if let Some(port_value) = map.get_mut("port")
                    && port_value == &Value::from(port)
                {
                    *port_value = Value::from("<port>");
                }
                for (_, child) in map.iter_mut() {
                    walk(child, port);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, port);
                }
            }
            _ => {}
        }
    }
    walk(&mut value, port);
    value
}

fn golden(report: &scancipher_core::models::ScanReport, port: u16, name: &str) {
    let normalized = normalize(serde_json::to_value(report).expect("serializes"), port);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../corpus/expected")
        .join(name);
    if std::env::var_os("SCANCIPHER_REGENERATE").is_some() {
        let pretty = serde_json::to_string_pretty(&normalized).expect("serializes");
        std::fs::write(&path, pretty + "\n").expect("golden is written");
        return;
    }
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("golden is committed"))
            .expect("golden parses");
    assert_eq!(
        normalized, expected,
        "the {name} report drifted from the golden: regenerate with \
             SCANCIPHER_REGENERATE=1 cargo test -p scancipher-core --test tls"
    );
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

/// The weak responder is classified exactly, field by field:
/// obsolete protocols, broken suites, no-forward-secrecy suites,
/// compression, heartbleed, and the certificate analysis reported
/// as skipped (the scripted responder never completes a modern
/// handshake).
#[test]
fn weak_server_matches_its_golden() {
    let weak = MockServer::start(MockConfig::weak());
    let report = scan_endpoint("localhost", weak.port).expect("the weak audit completes");
    assert_eq!(
        report.target,
        scancipher_core::models::Target::Network {
            host: "localhost".to_string(),
            port: weak.port
        }
    );
    assert_eq!(report.files_scanned, 0);
    let rules: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    for expected in [
        "PROTO-WEAK",
        "SUITE-WEAK",
        "SUITE-NO-FS",
        "HEARTBLEED",
        "TLS-COMPRESSION",
        "CERT-ANALYSIS-SKIPPED",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }
    assert!(
        !rules.contains(&"CERT-SELF-SIGNED"),
        "the scripted responder has no certificate facts"
    );
    golden(&report, weak.port, "tls-weak.report.json");
}

/// The modern rustls server is classified exactly: TLS 1.3 only,
/// forward-secret suites, a self-signed certificate, and the
/// X25519MLKEM768 hybrid key exchange.
#[test]
fn modern_server_matches_its_golden() {
    let modern = RustlsServer::start(&[&rustls::version::TLS13]);
    let report = scan_endpoint("localhost", modern.port).expect("the modern audit completes");
    let rules: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    for expected in [
        "PROTO-MODERN",
        "SUITE-FS",
        "CERT-SELF-SIGNED",
        "PQC-HYBRID-ACCEPTED",
    ] {
        assert!(rules.contains(&expected), "missing {expected} in {rules:?}");
    }
    for forbidden in [
        "PROTO-WEAK",
        "SUITE-WEAK",
        "SUITE-NO-FS",
        "HEARTBLEED",
        "TLS-COMPRESSION",
        "CERT-HOSTNAME-MISMATCH",
        "CERT-SMALLKEY",
        "CERT-SHA1",
        "CERT-EXPIRING",
        "CERT-ANALYSIS-SKIPPED",
    ] {
        assert!(
            !rules.contains(&forbidden),
            "unexpected {forbidden} in {rules:?}"
        );
    }
    // The quantum block: an EC certificate is a long-lived classical
    // usage, and the hybrid exchange counts as ready.
    assert_eq!(
        report.quantum.exposure,
        scancipher_core::models::QuantumExposure::LongLived
    );
    assert!(!report.quantum.at_risk);
    assert_eq!(report.quantum.classical_usages, 1);
    assert_eq!(report.quantum.long_lived_usages, 1);
    assert_eq!(report.quantum.pqc_ready_usages, 1);
    golden(&report, modern.port, "tls-modern.report.json");
}

/// The intermediate pole: a real rustls server speaking TLS 1.2 and
/// 1.3, classified against its own golden. A healthy 1.2 answer is a
/// positive mention, and the certificate facts come from the
/// reference negotiation.
#[test]
fn mixed_server_matches_its_golden() {
    let mixed = RustlsServer::start(&[&rustls::version::TLS12, &rustls::version::TLS13]);
    let report = scan_endpoint("localhost", mixed.port).expect("the mixed audit completes");
    let rules: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"PROTO-MODERN"),
        "missing PROTO-MODERN in {rules:?}"
    );
    // Both modern protocols, not the obsolete ones.
    let modern_protocols: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "PROTO-MODERN")
        .map(|i| i.algorithm.as_str())
        .collect();
    assert!(
        modern_protocols.contains(&"TLS 1.2") && modern_protocols.contains(&"TLS 1.3"),
        "expected TLS 1.2 and TLS 1.3 as modern, got {modern_protocols:?}"
    );
    for forbidden in [
        "PROTO-WEAK",
        "SUITE-WEAK",
        "SUITE-NO-FS",
        "HEARTBLEED",
        "TLS-COMPRESSION",
    ] {
        assert!(
            !rules.contains(&forbidden),
            "unexpected {forbidden} in {rules:?}"
        );
    }
    golden(&report, mixed.port, "tls-mixed.report.json");
}

/// Five audits of the same certificate-bearing server produce the
/// same report, down to the item ids and the report id
/// (specification 7.3: the only accepted drift is the timestamp).
#[test]
fn five_scans_of_the_same_server_agree() {
    let modern = RustlsServer::start(&[&rustls::version::TLS13]);
    let mut reference: Option<String> = None;
    for _ in 0..5 {
        let report = scan_endpoint("localhost", modern.port).expect("audit completes");
        let mut serialized = serde_json::to_value(&report).expect("serializes");
        if let Value::Object(map) = &mut serialized {
            map.remove("timestamp");
        }
        let serialized = serde_json::to_string(&serialized).expect("serializes");
        match &reference {
            None => reference = Some(serialized),
            Some(expected) => assert_eq!(
                &serialized, expected,
                "two audits of the same server disagree beyond the timestamp"
            ),
        }
    }
}

/// A server that accepts and closes every connection produces a
/// report that says so rather than an error: no protocol answer,
/// and the certificate analysis skipped.
#[test]
fn accept_and_close_server_reports_skipped_analysis() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
    let port = listener.local_addr().expect("local address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    let report = scan_endpoint("localhost", port).expect("the audit completes");
    let rules: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    assert_eq!(
        rules,
        vec!["CERT-ANALYSIS-SKIPPED"],
        "silent server: {rules:?}"
    );
    assert_eq!(
        report.quantum.exposure,
        scancipher_core::models::QuantumExposure::None
    );
}

// ---------------------------------------------------------------------------
// Probe-behavior pins: the hostile and non-conforming cases the
// review found.
// ---------------------------------------------------------------------------

/// A version-intolerant stack that answers TLS 1.2 to every hello
/// must be counted as accepting TLS 1.2 only, not as accepting
/// SSLv3, TLS 1.0 and TLS 1.1.
#[test]
fn version_intolerant_server_is_counted_once() {
    let intolerant = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0x002F],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: true,
        sticky_suite: false,
        ccs_spam: false,
        dribble: false,
    });
    let report = scan_endpoint("localhost", intolerant.port).expect("the audit completes");
    let protocols: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id.starts_with("PROTO-"))
        .map(|i| i.algorithm.as_str())
        .collect();
    assert_eq!(protocols, vec!["TLS 1.2"], "intolerant: {protocols:?}");
    assert!(
        !report.items.iter().any(|i| i.rule_id == "PROTO-WEAK"),
        "an intolerant stack must not be flagged as accepting obsolete protocols"
    );
}

/// A server that keeps answering a suite already removed from the
/// offer must not spin the enumeration until the budget expires.
#[test]
fn sticky_suite_ends_the_enumeration() {
    let sticky = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0x002F],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: true,
        ccs_spam: false,
        dribble: false,
    });
    let start = std::time::Instant::now();
    let report = scan_endpoint("localhost", sticky.port).expect("the audit completes");
    assert!(
        start.elapsed().as_secs() < 10,
        "the duplicate guard must end the removal loop, not the budget"
    );
    let no_fs: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "SUITE-NO-FS")
        .map(|i| i.algorithm.as_str())
        .collect();
    assert_eq!(no_fs, vec!["AES128-SHA"], "sticky: {no_fs:?}");
}

/// A server that streams records forever must not hold the audit
/// past its bounds: the read deadlines and the endpoint budget
/// truncate the report instead of hanging.
#[test]
fn record_spam_is_bounded_by_the_budget() {
    let spam = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0x002F],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: true,
        dribble: false,
    });
    let start = std::time::Instant::now();
    let report = scan_endpoint("localhost", spam.port).expect("the audit completes");
    let elapsed = start.elapsed().as_secs();
    assert!(
        elapsed < 40,
        "a spamming server must not hold the audit: {elapsed}s"
    );
    // Nothing was answered within the budget: the report says the
    // certificate analysis was skipped, and nothing else.
    let rules: Vec<&str> = report.items.iter().map(|i| i.rule_id.as_str()).collect();
    assert_eq!(rules, vec!["CERT-ANALYSIS-SKIPPED"], "spam: {rules:?}");
}

/// A peer that dribbles one byte at a time keeps every individual
/// socket read satisfied: only the per-syscall deadline can end the
/// wait, and streaming complete records never exercises it. The
/// probe must come back in about one attempt timeout per offered
/// chunk, not hang: the offer is chunked now, and every chunk that
/// times out costs one attempt timeout.
#[test]
fn dribbling_peer_is_bounded_per_read() {
    let dribbler = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0x002F],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: false,
        dribble: true,
    });
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], dribbler.port));
    let enumerator = scancipher_core::tls::enumerate::Enumerator::new(address, None);
    let chunks = u32::try_from(enumerator.offers(V_TLS12).len()).expect("a small chunk count");
    let start = Instant::now();
    let accepted = enumerator
        .protocol_accepted(V_TLS12)
        .expect("the probe returns instead of hanging");
    let elapsed = start.elapsed();
    assert!(!accepted, "a dribbling peer answers nothing");
    assert!(
        elapsed < (chunks + 1) * scancipher_core::tls::enumerate::ATTEMPT_TIMEOUT,
        "the per-syscall bound must end each dribbled read, took {elapsed:?}"
    );
}

/// An honest RFC 6520 heartbeat echo leaks nothing and must not be
/// reported as Heartbleed.
#[test]
fn honest_heartbeat_is_not_a_leak() {
    let honest = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0x002F],
        compression: 0,
        heartbleed: HeartbleedMode::Honest,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: false,
        dribble: false,
    });
    let report = scan_endpoint("localhost", honest.port).expect("the audit completes");
    assert!(
        !report.items.iter().any(|i| i.rule_id == "HEARTBLEED"),
        "an honest echo must not be flagged"
    );
}

/// The compression probe offers the full suite list: a server that
/// only accepts ECDHE suites and picks compression must still be
/// reported as compressed.
#[test]
fn compression_is_found_on_an_ecdhe_only_server() {
    let ecdhe = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0xC02F],
        compression: 1,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: false,
        dribble: false,
    });
    let report = scan_endpoint("localhost", ecdhe.port).expect("the audit completes");
    assert!(
        report.items.iter().any(|i| i.rule_id == "TLS-COMPRESSION"),
        "the ECDHE-only compressed server must be flagged"
    );
}

/// A server that accepts an obsolete protocol only with a suite the
/// old thirty-four-code offer never carried (DHE-RSA-AES128-SHA)
/// must still be reported as accepting it: the pre-1.3 offer now
/// covers every IANA-assigned suite code, where the old list read
/// as "protocol not accepted" - a false negative.
#[test]
fn unlisted_suite_still_detects_the_protocol() {
    let exotic = MockServer::start(MockConfig {
        versions: vec![V_TLS10],
        suites: vec![0x0033],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: false,
        dribble: false,
    });
    let report = scan_endpoint("localhost", exotic.port).expect("the audit completes");
    let obsolete: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "PROTO-WEAK")
        .map(|i| i.algorithm.as_str())
        .collect();
    assert_eq!(obsolete, vec!["TLS 1.0"], "unlisted suite: {obsolete:?}");
    let forward_secret = report
        .items
        .iter()
        .find(|i| i.rule_id == "SUITE-FS")
        .expect("the accepted suite is classified");
    assert_eq!(forward_secret.algorithm, "DHE-RSA-AES128-SHA");
}

/// The full pre-1.3 offer does not fit in one hello: 0xC012
/// (ECDHE-RSA-3DES) rides in a chunk after the first, and a server
/// that accepts nothing else proves the chunked offer end to end -
/// detection, enumeration and classification - through it.
#[test]
fn protocol_is_found_through_the_chunked_offer() {
    let chunked = MockServer::start(MockConfig {
        versions: vec![V_TLS12],
        suites: vec![0xC012],
        compression: 0,
        heartbleed: HeartbleedMode::None,
        answer_tls12_always: false,
        sticky_suite: false,
        ccs_spam: false,
        dribble: false,
    });
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], chunked.port));
    let enumerator = scancipher_core::tls::enumerate::Enumerator::new(address, None);
    let offers = enumerator.offers(V_TLS12);
    assert!(
        offers.len() > 1,
        "the full pre-1.3 offer must be chunked, got one hello"
    );
    assert!(
        !offers[0].0.suites.contains(&0xC012),
        "the first chunk should not carry 0xC012"
    );
    assert!(
        offers.iter().any(|(spec, _)| spec.suites.contains(&0xC012)),
        "some chunk must carry 0xC012"
    );
    let report = scan_endpoint("localhost", chunked.port).expect("the audit completes");
    let modern: Vec<&str> = report
        .items
        .iter()
        .filter(|i| i.rule_id == "PROTO-MODERN")
        .map(|i| i.algorithm.as_str())
        .collect();
    assert_eq!(modern, vec!["TLS 1.2"], "chunked offer: {modern:?}");
    let weak = report
        .items
        .iter()
        .find(|i| i.rule_id == "SUITE-WEAK")
        .expect("the accepted suite is classified");
    assert_eq!(weak.algorithm, "ECDHE-RSA-DES-CBC3-SHA");
}
