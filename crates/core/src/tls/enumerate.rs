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

/// What one probe learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The server answered a ServerHello.
    Hello(crate::tls::parse::ServerHello),
    /// The server answered an alert.
    Alert(crate::tls::parse::Alert),
    /// The connection closed or the server stayed silent.
    Closed,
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
    pub fn protocol_accepted(&self, version: u16) -> Result<bool, EnumerateError> {
        let (spec, record_version) = self.offer(version);
        match self.probe(&spec, record_version)? {
            ProbeOutcome::Hello(hello) => {
                let answered = hello.negotiated_version.unwrap_or(hello.legacy_version);
                Ok(answered == version)
            }
            _ => Ok(false),
        }
    }

    /// Enumerate the suites the server accepts at this version, the
    /// testssl removal loop. Returns the accepted suites in the order
    /// the server chose them.
    pub fn enumerate_suites(&self, version: u16) -> Result<Vec<u16>, EnumerateError> {
        let mut accepted = Vec::new();
        loop {
            self.check_deadline()?;
            let mut spec = {
                let (spec, _) = self.offer(version);
                spec
            };
            for suite in &accepted {
                spec = spec.without_suite(*suite);
            }
            if spec.suites.is_empty() {
                return Ok(accepted);
            }
            let (_, record_version) = self.offer(version);
            match self.probe(&spec, record_version)? {
                ProbeOutcome::Hello(hello) => {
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
                    accepted.push(hello.cipher_suite);
                }
                // No shared suite: the enumeration of this version
                // is complete.
                _ => return Ok(accepted),
            }
        }
    }

    /// The offer for one version: TLS 1.3 rides in supported_versions
    /// with a 0x0303 legacy_version, the older versions set
    /// client_version directly.
    fn offer(&self, version: u16) -> (ClientHelloSpec, u16) {
        let suites: Vec<u16> = suites::suites_for(version).iter().map(|s| s.code).collect();
        let mut spec = ClientHelloSpec::new(version, suites, self.server_name.clone());
        let record_version = if version == V_TLS13 {
            spec.legacy_version = crate::tls::suites::V_TLS12;
            spec.offered_versions = Some(vec![V_TLS13]);
            crate::tls::suites::V_TLS12
        } else {
            version
        };
        (spec, record_version)
    }
}
