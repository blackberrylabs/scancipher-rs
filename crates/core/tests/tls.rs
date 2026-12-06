//! Offline TLS audit tests (specification 7.3): a scripted weak
//! responder speaking raw TLS bytes, and a real rustls server as the
//! modern pole. No test touches the Internet; both servers listen on
//! the loopback interface on an ephemeral port.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use serde_json::Value;

use scancipher_core::tls::audit::scan_endpoint;
use scancipher_core::tls::parse::parse_client_hello;
use scancipher_core::tls::record::{
    CT_ALERT, CT_HANDSHAKE, CT_HEARTBEAT, handshake_messages, read_record, write_record,
};
use scancipher_core::tls::suites::{V_TLS10, V_TLS11, V_TLS12};

// ---------------------------------------------------------------------------
// The scripted weak responder.
// ---------------------------------------------------------------------------

/// The weak pole: TLS 1.0 to 1.2, RC4-SHA, DES-CBC3-SHA and static
/// RSA AES128-SHA, TLS compression active, heartbleed-vulnerable.
struct WeakResponder {
    port: u16,
}

impl WeakResponder {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
        let port = listener.local_addr().expect("local address").port();
        std::thread::spawn(move || {
            // Preference order: the server picks the first of its
            // suites that the client offered.
            let versions = [V_TLS10, V_TLS11, V_TLS12];
            let suites: [u16; 3] = [0x0005, 0x000A, 0x002F];
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                serve_weak(&mut stream, &versions, &suites);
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
fn serve_weak(stream: &mut TcpStream, versions: &[u16], suites: &[u16]) {
    let Some(record) = read_record(stream).ok().flatten() else {
        return;
    };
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
    let version = offered
        .supported_versions
        .first()
        .copied()
        .unwrap_or(offered.legacy_version);
    let alert = |stream: &mut TcpStream| {
        let _ = write_record(stream, CT_ALERT, V_TLS12, &[2, 40]);
    };
    if !versions.contains(&version) {
        alert(stream);
        return;
    }
    let Some(suite) = suites.iter().copied().find(|s| offered.suites.contains(s)) else {
        alert(stream);
        return;
    };
    // ServerHello: compression method 1 (zlib) is picked.
    let mut hello = Vec::new();
    hello.extend_from_slice(&version.to_be_bytes());
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0);
    hello.extend_from_slice(&suite.to_be_bytes());
    hello.push(1);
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
    if let Some(record) = read_record(stream).ok().flatten()
        && record.content_type == CT_HEARTBEAT
    {
        // Heartbleed: echo a heartbeat response with a payload
        // larger than anything the client sent.
        let mut response = vec![2u8, 0x40, 0x00];
        response.extend_from_slice(&[0x41u8; 64]);
        let _ = write_record(stream, CT_HEARTBEAT, V_TLS12, &response);
    }
}

// ---------------------------------------------------------------------------
// The modern pole: a real rustls server, TLS 1.3 only.
// ---------------------------------------------------------------------------

struct ModernServer {
    port: u16,
}

impl ModernServer {
    fn start() -> Self {
        // An ECDSA P-256 certificate for localhost, self-signed.
        let params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("certificate");
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
            .expect("private key");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 versions")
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
/// compression, heartbleed, and no certificate analysis (the
/// scripted responder never completes a modern handshake).
#[test]
fn weak_server_matches_its_golden() {
    let weak = WeakResponder::start();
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
    let modern = ModernServer::start();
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

/// Five audits of the same server produce the same report, down to
/// the item ids and the report id (specification 7.3: the only
/// accepted drift is the timestamp).
#[test]
fn five_scans_of_the_same_server_agree() {
    let weak = WeakResponder::start();
    let mut reference: Option<String> = None;
    for _ in 0..5 {
        let report = scan_endpoint("localhost", weak.port).expect("audit completes");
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

/// A server that refuses everything (the listener accepts and closes)
/// produces an empty report rather than an error.
#[test]
fn silent_server_produces_an_empty_report() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener binds");
    let port = listener.local_addr().expect("local address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    let report = scan_endpoint("localhost", port).expect("the audit completes");
    assert!(report.items.is_empty());
    assert_eq!(
        report.quantum.exposure,
        scancipher_core::models::QuantumExposure::None
    );
}
