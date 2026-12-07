//! Protocol and suite enumeration, the testssl.sh method
//! (specification 7.2): one ClientHello offers every suite of a
//! version, the server's chosen suite is read, removed from the offer,
//! and the loop repeats. The cost is proportional to the number of
//! accepted suites, not to the number of existing suites. Every
//! attempt is bounded at five seconds; the endpoint as a whole carries
//! a deadline.

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::tls::hello::{ClientHelloSpec, handshake_message};
use crate::tls::parse::{parse_alert, parse_server_hello};
use crate::tls::record::{CT_ALERT, CT_HANDSHAKE, handshake_messages, read_record, write_record};
use crate::tls::suites::{self, V_TLS13};

/// Timeout per attempt (specification 7.3).
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// Whole-endpoint budget (the 20-second target of section 7.2).
pub const ENDPOINT_BUDGET: Duration = Duration::from_secs(20);

/// Maximum number of cipher suites in one ClientHello: 128 suites
/// mean 256 bytes of suite data and a hello of roughly 380 bytes
/// with an ordinary server name, below the classic intolerance
/// limits of old stacks - the 255-suite hello and the 512-byte
/// hello. The full pre-1.3 offer carries 351 codes, so it goes out
/// in chunks of this size, the way testssl.sh splits its wide
/// offers, and a version counts as accepted when any chunk is
/// accepted.
pub const HELLO_CHUNK: usize = 128;

/// What one probe learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The server answered a ServerHello.
    Hello(crate::tls::parse::ServerHello),
    /// The server answered an alert.
    Alert(crate::tls::parse::Alert),
    /// The connection closed, or the answer was not a usable hello.
    Closed,
    /// The server stayed silent until the attempt deadline. A silent
    /// peer will not answer the next chunk either, so the chunked
    /// loops stop there instead of paying one timeout per chunk.
    Silent,
}

/// The enumeration state: an address, an SNI name and a deadline.
pub struct Enumerator {
    pub address: SocketAddr,
    pub server_name: Option<String>,
    pub deadline: Instant,
}

/// Error of an enumeration. A connection failure is distinct from a
/// mid-probe I/O failure: the caller reads a refused first
/// connection as an unreachable endpoint, and everything after as
/// "no answer".
#[derive(Debug, thiserror::Error)]
pub enum EnumerateError {
    #[error("deadline exceeded")]
    DeadlineExceeded,
    #[error("connection failed: {0}")]
    Connect(#[source] std::io::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl Enumerator {
    pub fn new(address: SocketAddr, server_name: Option<String>) -> Self {
        Self {
            address,
            server_name,
            deadline: Instant::now() + ENDPOINT_BUDGET,
        }
    }

    fn check_deadline(&self) -> Result<(), EnumerateError> {
        if Instant::now() >= self.deadline {
            return Err(EnumerateError::DeadlineExceeded);
        }
        Ok(())
    }

    fn connect(&self) -> Result<TcpStream, EnumerateError> {
        self.check_deadline()?;
        let stream = TcpStream::connect_timeout(&self.address, ATTEMPT_TIMEOUT)
            .map_err(EnumerateError::Connect)?;
        stream.set_read_timeout(Some(ATTEMPT_TIMEOUT))?;
        stream.set_write_timeout(Some(ATTEMPT_TIMEOUT))?;
        Ok(stream)
    }

    /// Send one ClientHello and read the first meaningful answer: a
    /// handshake message or an alert. The connection is dropped after
    /// reading: the enumeration never completes a handshake.
    ///
    /// Every read syscall is bounded by the per-attempt deadline,
    /// itself capped at the endpoint budget: a server that streams
    /// records or dribbles one byte at a time must not hold the
    /// probe past its bounds.
    fn probe(
        &self,
        spec: &ClientHelloSpec,
        record_version: u16,
    ) -> Result<ProbeOutcome, EnumerateError> {
        let mut stream = self.connect()?;
        let hello = spec.build();
        write_record(
            &mut stream,
            CT_HANDSHAKE,
            record_version,
            &handshake_message(&hello),
        )?;
        // The attempt deadline, capped at the endpoint budget.
        let read_deadline = (Instant::now() + ATTEMPT_TIMEOUT).min(self.deadline);
        loop {
            // A clean close, an error, an expired deadline or an
            // oversized record: the probe is over, the audit is not.
            let record = match read_record(&mut stream, read_deadline) {
                Ok(Some(record)) => record,
                Ok(None) | Err(_) if Instant::now() >= read_deadline => {
                    return Ok(ProbeOutcome::Silent);
                }
                Ok(None) | Err(_) => return Ok(ProbeOutcome::Closed),
            };
            match record.content_type {
                CT_ALERT => {
                    let alert = parse_alert(&record.payload);
                    return Ok(match alert {
                        Some(alert) => ProbeOutcome::Alert(alert),
                        None => ProbeOutcome::Closed,
                    });
                }
                CT_HANDSHAKE => {
                    for (message_type, body) in handshake_messages(&record.payload) {
                        // ServerHello is message type 2.
                        if message_type == 2 {
                            if let Some(hello) = parse_server_hello(body) {
                                return Ok(ProbeOutcome::Hello(hello));
                            }
                            return Ok(ProbeOutcome::Closed);
                        }
                        // Anything else before a ServerHello (rare,
                        // some stacks interleave) keeps us reading.
                    }
                }
                // Change cipher spec or opaque application data:
                // keep reading within the bounds of the timeout.
                _ => continue,
            }
        }
    }

    /// True when the server accepts the protocol version. For TLS
    /// 1.3 the offer rides in supported_versions. The answer must
    /// carry the version offered: a stack that answers any hello
    /// with its own version must not be counted as accepting all of
    /// them.
    ///
    /// The offer is chunked (HELLO_CHUNK): every chunk is a full
    /// hello for the version, and the first hello the server
    /// answers settles the question - with the offered version or
    /// without it. A server that accepts the protocol only with a
    /// suite of a later chunk is still detected.
    pub fn protocol_accepted(&self, version: u16) -> Result<bool, EnumerateError> {
        for (spec, record_version) in self.offers(version) {
            match self.probe(&spec, record_version)? {
                ProbeOutcome::Hello(hello) => {
                    let answered = hello.negotiated_version.unwrap_or(hello.legacy_version);
                    return Ok(answered == version);
                }
                ProbeOutcome::Silent => return Ok(false),
                ProbeOutcome::Alert(_) | ProbeOutcome::Closed => {}
            }
            // An alert or a close says nothing about this chunk:
            // the next one may carry the one suite the server
            // accepts.
            self.check_deadline()?;
        }
        Ok(false)
    }

    /// Enumerate the suites the server accepts at this version, the
    /// testssl removal loop over the chunked offer. Returns the
    /// accepted suites in the order the server chose them.
    pub fn enumerate_suites(&self, version: u16) -> Result<Vec<u16>, EnumerateError> {
        let all: Vec<u16> = suites::suites_for(version).iter().map(|s| s.code).collect();
        let mut accepted: Vec<u16> = Vec::new();
        loop {
            self.check_deadline()?;
            let remaining: Vec<u16> = all
                .iter()
                .copied()
                .filter(|code| !accepted.contains(code))
                .collect();
            if remaining.is_empty() {
                return Ok(accepted);
            }
            // One round of the chunked offer, minus the suites
            // already found: the first chunk the server answers
            // names the next accepted suite.
            let mut found = None;
            for (spec, record_version) in self.offer_chunks(version, &remaining) {
                let outcome = self.probe(&spec, record_version)?;
                if matches!(outcome, ProbeOutcome::Silent) {
                    break;
                }
                if let ProbeOutcome::Hello(hello) = outcome {
                    let negotiated = hello.negotiated_version.unwrap_or(hello.legacy_version);
                    // A TLS 1.3 answer to a legacy offer (no
                    // supported_versions in it) cannot happen; the
                    // negotiated version check keeps us honest when
                    // enumerating 1.3 explicitly.
                    if version == V_TLS13 && negotiated != V_TLS13 {
                        return Ok(accepted);
                    }
                    // A server that answers with a suite already
                    // removed from the offer would spin the loop
                    // until the budget expires: the enumeration of
                    // this version ends here, with what was learned.
                    if accepted.contains(&hello.cipher_suite) {
                        return Ok(accepted);
                    }
                    found = Some(hello.cipher_suite);
                    break;
                }
                // No shared suite in this chunk: the next one may
                // carry the one the server accepts.
                self.check_deadline()?;
            }
            match found {
                Some(suite) => accepted.push(suite),
                // No chunk was answered: the enumeration of this
                // version is complete.
                None => return Ok(accepted),
            }
        }
    }

    /// The offer for one version, split into chunked hellos: the
    /// full suite list of the version (351 codes before TLS 1.3),
    /// cut into slices that stay below the classic hello-size
    /// limits. TLS 1.3 rides in supported_versions with a 0x0303
    /// legacy_version, the older versions set client_version
    /// directly.
    pub fn offers(&self, version: u16) -> Vec<(ClientHelloSpec, u16)> {
        let suites: Vec<u16> = suites::suites_for(version).iter().map(|s| s.code).collect();
        self.offer_chunks(version, &suites)
    }

    /// The same chunked offer for a caller-chosen suite list: the
    /// removal loop offers everything but the suites already found.
    fn offer_chunks(&self, version: u16, suites: &[u16]) -> Vec<(ClientHelloSpec, u16)> {
        suites
            .chunks(HELLO_CHUNK)
            .map(|chunk| {
                let mut spec =
                    ClientHelloSpec::new(version, chunk.to_vec(), self.server_name.clone());
                let record_version = if version == V_TLS13 {
                    spec.legacy_version = crate::tls::suites::V_TLS12;
                    spec.offered_versions = Some(vec![V_TLS13]);
                    crate::tls::suites::V_TLS12
                } else {
                    version
                };
                (spec, record_version)
            })
            .collect()
    }
}
