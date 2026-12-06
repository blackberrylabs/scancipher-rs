//! Reference negotiation and certificate analysis (specification 7.1,
//! 7.2): `rustls` negotiates with a permissive custom verifier that
//! accepts any chain and collects it, so the engine - not the TLS
//! stack - classifies. A second, strict negotiation against the
//! webpki root store tells a publicly trusted chain from an unknown
//! issuer.
//!
//! The negotiation uses the aws-lc-rs provider, whose default group
//! order puts the X25519MLKEM768 hybrid first: a server that offers
//! it negotiates it, which is what the post-quantum finding keys on.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::tls::enumerate::ATTEMPT_TIMEOUT;

/// A stream wrapper that bounds every read syscall to a deadline.
/// `rustls` drives its own reads inside `complete_io`, so a peer
/// that dribbles one byte at a time could otherwise stretch a
/// single handshake message past any outer check: the wrapper sets
/// the socket timeout to the remaining budget before each read and
/// fails once the deadline is reached.
struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "audit deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A verifier that accepts everything: the scanner must report
/// invalid certificates, not stop at them.
#[derive(Debug)]
pub struct PermissiveVerifier;

impl ServerCertVerifier for PermissiveVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

/// What one reference negotiation learned.
#[derive(Debug, Clone)]
pub struct Negotiation {
    /// The chain, leaf first, DER bytes.
    pub chain: Vec<Vec<u8>>,
    /// Negotiated protocol version, as a wire constant (0x0303, 0x0304).
    pub version: Option<u16>,
    /// Negotiated cipher suite code.
    pub suite: Option<u16>,
    /// Negotiated key exchange group name, when the stack reports it.
    pub group: Option<String>,
    /// The strict (webpki roots) negotiation outcome.
    pub strictly_trusted: bool,
}

/// Negotiate once with the given configuration. Sync, bounded by
/// the deadline at every read syscall; the caller drops the
/// connection right after.
fn negotiate_with(
    address: SocketAddr,
    server_name: &ServerName<'static>,
    config: Arc<ClientConfig>,
    budget: Instant,
) -> Result<ClientConnection, std::io::Error> {
    let mut conn = ClientConnection::new(config, server_name.clone())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut stream = TcpStream::connect_timeout(&address, ATTEMPT_TIMEOUT)?;
    stream.set_write_timeout(Some(ATTEMPT_TIMEOUT))?;
    // A single negotiation gets at most one attempt timeout of its
    // own, never more than the remaining endpoint budget.
    let deadline = (Instant::now() + ATTEMPT_TIMEOUT).min(budget);
    let mut io = DeadlineStream {
        stream: &mut stream,
        deadline,
    };
    while conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "audit deadline exceeded",
            ));
        }
        conn.complete_io(&mut io)
            .map_err(|e| std::io::Error::new(e.kind(), e.to_string()))?;
    }
    Ok(conn)
}

/// The permissive reference negotiation: collects the chain and the
/// negotiated parameters without judging the certificate. The
/// budget caps the whole exchange.
pub fn negotiate(
    address: SocketAddr,
    server_name: ServerName<'static>,
    budget: Instant,
) -> Result<Negotiation, std::io::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PermissiveVerifier))
        .with_no_client_auth();
    let conn = negotiate_with(address, &server_name, Arc::new(config), budget)?;

    // Strict negotiation against the public roots: a chain the
    // browser would trust, or not.
    let strictly_trusted = strict_negotiation(address, &server_name, budget);

    Ok(Negotiation {
        chain: conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default(),
        version: conn.protocol_version().map(u16::from),
        suite: conn.negotiated_cipher_suite().map(|s| u16::from(s.suite())),
        group: conn
            .negotiated_key_exchange_group()
            .and_then(|g| g.name().as_str())
            .map(str::to_string),
        strictly_trusted,
    })
}

/// Negotiate with the real verifier against the webpki root store.
/// True when the chain validates publicly.
fn strict_negotiation(
    address: SocketAddr,
    server_name: &ServerName<'static>,
    budget: Instant,
) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let Ok(builder) = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions() else {
        return false;
    };
    let config = builder.with_root_certificates(roots).with_no_client_auth();
    negotiate_with(address, server_name, Arc::new(config), budget).is_ok()
}

/// One analyzed certificate of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    pub self_signed: bool,
    /// Days until expiry; negative when expired.
    pub days_to_expiry: i64,
    /// Days until the certificate becomes valid; positive when the
    /// certificate is not valid yet.
    pub days_until_valid: i64,
    /// True when the signature algorithm is SHA-1.
    pub sha1_signed: bool,
    /// Public key size in bits, when the algorithm reports one.
    pub key_bits: Option<u32>,
    /// "RSA", "EC" or "Ed25519".
    pub key_algorithm: &'static str,
    /// True when basicConstraints marks the certificate a CA.
    pub is_ca: bool,
    /// DNS and IP subject alternative names, as strings.
    pub sans: Vec<String>,
}

/// Analyze a certificate chain: leaf facts plus the checks that look
/// at intermediates (SHA-1 signatures anywhere in the chain count).
pub fn analyze_chain(
    chain: &[Vec<u8>],
    now: time::OffsetDateTime,
) -> Result<Vec<CertFacts>, String> {
    chain
        .iter()
        .map(|der| analyze_one(der, now))
        .collect::<Result<Vec<_>, _>>()
}

/// Analyze one DER certificate.
pub fn analyze_one(der: &[u8], now: time::OffsetDateTime) -> Result<CertFacts, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("certificate fails to parse: {e}"))?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let not_after = cert.tbs_certificate.validity.not_after.to_datetime();
    let not_before = cert.tbs_certificate.validity.not_before.to_datetime();
    let now_epoch = now.unix_timestamp();
    let days_to_expiry = (not_after.unix_timestamp() - now_epoch).div_euclid(86_400);
    // Any future validity date counts, however close: a certificate
    // that becomes valid in an hour must be reported today, so the
    // day count rounds up on the positive side.
    let valid_in = not_before.unix_timestamp() - now_epoch;
    let days_until_valid = if valid_in > 0 {
        (valid_in + 86_399) / 86_400
    } else {
        valid_in.div_euclid(86_400)
    };

    let signature_oid = cert.signature_algorithm.algorithm.to_string();
    let sha1_signed = matches!(
        signature_oid.as_str(),
        "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1"
    );

    let key_algorithm_oid = cert.public_key().algorithm.algorithm.to_string();
    let parsed_bits = cert.public_key().parsed().ok().map(|k| k.key_size());
    let (key_algorithm, key_bits) = match key_algorithm_oid.as_str() {
        // RSA.
        "1.2.840.113549.1.1.1" => ("RSA", parsed_bits),
        // EC.
        "1.2.840.10045.2.1" => ("EC", parsed_bits),
        // Ed25519: the point size is fixed at 32 bytes.
        "1.3.101.112" => ("Ed25519", Some(256)),
        _ => ("unknown", None),
    };

    // Basic constraints: an intermediate that is not a CA violates
    // the chain the server presents (section 7.1).
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraints| constraints.value.ca);

    let mut sans = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(dns) => sans.push(dns.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => sans.push(
                        std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
                    ),
                    16 => {
                        let mut segments = [0u16; 8];
                        for (i, seg) in segments.iter_mut().enumerate() {
                            *seg = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
                        }
                        sans.push(std::net::Ipv6Addr::from(segments).to_string());
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    Ok(CertFacts {
        // DN equality is a heuristic, not a signature check: a
        // cross-signed certificate that repeats its issuer DN would
        // pass. Known limitation of v0.1; a self-signature
        // verification would need the leaf public key, which the
        // analysis already holds, and is arbitrated with the
        // broader RFC 5280 linting after phase 4.
        self_signed: subject == issuer,
        days_to_expiry,
        days_until_valid,
        sha1_signed,
        key_bits: key_bits.map(|b| b as u32),
        key_algorithm,
        is_ca,
        sans,
    })
}

/// True when a host matches the certificate's names: exact DNS SANs,
/// a leftmost-label wildcard (RFC 6125), or an IP SAN.
pub fn hostname_matches(sans: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for name in sans {
        let name = name.to_ascii_lowercase();
        if name == host {
            return true;
        }
        // A wildcard covers exactly one label: `*.example.com`
        // matches `www.example.com`, never the bare `example.com`
        // and never `a.b.example.com`.
        if let Some(base) = name.strip_prefix("*.")
            && let Some(prefixed) = host.strip_suffix(base)
            && let Some(label) = prefixed.strip_suffix('.')
            && !label.is_empty()
            && !label.contains('.')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One self-signed certificate with the given SAN and validity.
    fn certificate(
        san: &str,
        not_before: time::OffsetDateTime,
        not_after: time::OffsetDateTime,
    ) -> Vec<u8> {
        let mut params =
            rcgen::CertificateParams::new(vec![san.to_string()]).expect("certificate parameters");
        params.not_before = not_before;
        params.not_after = not_after;
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("certificate");
        cert.der().as_ref().to_vec()
    }

    #[test]
    fn hostname_matching_follows_rfc_6125() {
        let sans = vec![
            "example.com".to_string(),
            "*.wildcard.example".to_string(),
            "192.168.7.1".to_string(),
        ];
        // Exact names match, with or without the trailing dot.
        assert!(hostname_matches(&sans, "example.com"));
        assert!(hostname_matches(&sans, "example.com."));
        // A wildcard covers exactly one leftmost label.
        assert!(hostname_matches(&sans, "www.wildcard.example"));
        assert!(!hostname_matches(&sans, "wildcard.example"));
        assert!(!hostname_matches(&sans, "a.b.wildcard.example"));
        // Case and padding do not matter.
        assert!(hostname_matches(&sans, "WWW.WILDCARD.EXAMPLE"));
        // Unrelated names and IP forms do not match.
        assert!(!hostname_matches(&sans, "other.example"));
        assert!(!hostname_matches(&sans, "192.168.7.2"));
        // An IP SAN matches the IP, not a name.
        assert!(hostname_matches(&sans, "192.168.7.1"));
        // An empty SAN list matches nothing.
        assert!(!hostname_matches(&[], "example.com"));
    }

    #[test]
    fn expired_certificate_reports_negative_days() {
        let now = time::OffsetDateTime::now_utc();
        let der = certificate(
            "expired.example",
            now - time::Duration::days(400),
            now - time::Duration::days(10),
        );
        let facts = analyze_one(&der, now).expect("parses");
        // Exactly ten days minus the microseconds the test took:
        // the count sits at -10 or -11.
        assert!(facts.days_to_expiry <= -10 && facts.days_to_expiry >= -11);
        assert!(facts.days_until_valid < 0);
        assert!(facts.self_signed);
        assert_eq!(facts.key_algorithm, "EC");
        assert_eq!(facts.key_bits, Some(256));
    }

    #[test]
    fn not_yet_valid_certificate_reports_positive_days() {
        let now = time::OffsetDateTime::now_utc();
        let der = certificate(
            "future.example",
            now + time::Duration::days(10),
            now + time::Duration::days(400),
        );
        let facts = analyze_one(&der, now).expect("parses");
        // Ten days minus the microseconds the test took.
        assert!(facts.days_until_valid >= 9 && facts.days_until_valid <= 10);
        assert!(facts.days_to_expiry > 0);
    }

    #[test]
    fn not_yet_valid_within_a_day_is_counted() {
        // A certificate that becomes valid in one hour must be
        // reported today: the day count rounds up on the future
        // side, never to zero.
        let now = time::OffsetDateTime::now_utc();
        let der = certificate(
            "soon.example",
            now + time::Duration::hours(1),
            now + time::Duration::days(400),
        );
        let facts = analyze_one(&der, now).expect("parses");
        assert_eq!(facts.days_until_valid, 1);
    }

    #[test]
    fn wildcard_san_is_collected() {
        let now = time::OffsetDateTime::now_utc();
        let der = certificate("*.wildcard.example", now, now + time::Duration::days(400));
        let facts = analyze_one(&der, now).expect("parses");
        assert_eq!(facts.sans, vec!["*.wildcard.example".to_string()]);
    }
}
