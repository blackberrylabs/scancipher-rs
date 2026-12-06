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

use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::tls::enumerate::ATTEMPT_TIMEOUT;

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

/// Negotiate once with the given configuration. Sync, bounded by the
/// socket timeout; the caller drops the connection right after.
fn negotiate_with(
    address: SocketAddr,
    server_name: &ServerName<'static>,
    config: Arc<ClientConfig>,
) -> Result<ClientConnection, std::io::Error> {
    let mut conn = ClientConnection::new(config, server_name.clone())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut stream = TcpStream::connect_timeout(&address, ATTEMPT_TIMEOUT)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)
            .map_err(|e| std::io::Error::new(e.kind(), e.to_string()))?;
    }
    Ok(conn)
}

/// The permissive reference negotiation: collects the chain and the
/// negotiated parameters without judging the certificate.
pub fn negotiate(
    address: SocketAddr,
    server_name: ServerName<'static>,
) -> Result<Negotiation, std::io::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PermissiveVerifier))
        .with_no_client_auth();
    let conn = negotiate_with(address, &server_name, Arc::new(config))?;

    // Strict negotiation against the public roots: a chain the
    // browser would trust, or not.
    let strictly_trusted = strict_negotiation(address, &server_name);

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
fn strict_negotiation(address: SocketAddr, server_name: &ServerName<'static>) -> bool {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let Ok(builder) = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions() else {
        return false;
    };
    let config = builder.with_root_certificates(roots).with_no_client_auth();
    negotiate_with(address, server_name, Arc::new(config)).is_ok()
}

/// One analyzed certificate of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFacts {
    pub self_signed: bool,
    /// Days until expiry; negative when expired.
    pub days_to_expiry: i64,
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
    let days_to_expiry = (not_after.unix_timestamp() - now.unix_timestamp()).div_euclid(86_400);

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
        self_signed: subject == issuer,
        days_to_expiry,
        sha1_signed,
        key_bits: key_bits.map(|b| b as u32),
        key_algorithm,
        is_ca,
        sans,
    })
}

/// True when a host matches the certificate's names: exact DNS SANs,
/// a leftmost-label wildcard, or an IP SAN.
pub fn hostname_matches(sans: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for name in sans {
        let name = name.to_ascii_lowercase();
        if name == host {
            return true;
        }
        if let Some(rest) = name
            .strip_prefix("*.")
            .and_then(|prefix| host.strip_prefix(prefix))
            && !rest.starts_with('.')
            && !rest.starts_with('-')
        {
            return true;
        }
    }
    false
}
