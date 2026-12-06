//! ClientHello construction for the enumeration client: every probe is
//! a forged hello, tuned per protocol version and suite list
//! (specification 7.2, the testssl.sh method).

/// Offered key exchange groups: X25519, P-256, FFDHE-2048.
pub const GROUPS: &[u16] = &[0x001d, 0x0017, 0x0100];

/// Offered signature algorithms: modern ECDSA and RSA, plus SHA-1 for
/// legacy servers.
pub const SIG_ALGS: &[u16] = &[
    0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501, 0x0805, 0x0201, 0x0203, 0x0601, 0x0603,
];

/// Extension types used by the probes.
const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIG_ALGS: u16 = 13;
const EXT_HEARTBEAT: u16 = 15;
const EXT_ENCRYPT_THEN_MAC: u16 = 22;
const EXT_SESSION_TICKET: u16 = 35;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// What a probe offers.
#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    /// The client_version field: 0x0300 (SSLv3) to 0x0303 (TLS 1.2).
    pub legacy_version: u16,
    /// Versions listed in supported_versions: None keeps the
    /// extension out (SSLv3 to TLS 1.2 offers).
    pub offered_versions: Option<Vec<u16>>,
    pub suites: Vec<u16>,
    pub server_name: Option<String>,
    /// Offer TLS compression (zlib): the server that picks it
    /// enables CRIME.
    pub offer_compression: bool,
    /// Advertise the heartbeat extension (RFC 6520).
    pub heartbeat: bool,
}

impl ClientHelloSpec {
    /// A probe for one protocol version and a suite list.
    pub fn new(legacy_version: u16, suites: Vec<u16>, server_name: Option<String>) -> Self {
        Self {
            legacy_version,
            offered_versions: None,
            suites,
            server_name,
            offer_compression: true,
            heartbeat: true,
        }
    }

    /// The same offer, minus one suite: the testssl.sh removal loop.
    pub fn without_suite(&self, suite: u16) -> Self {
        let mut clone = self.clone();
        clone.suites.retain(|s| *s != suite);
        clone
    }

    /// Build the ClientHello handshake body.
    pub fn build(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(256);
        // A TLS 1.3 offer carries stricter rules (RFC 8446):
        // exactly one compression method (null), and modern stacks
        // require a key_share extension to even answer.
        let tls13_offer = self
            .offered_versions
            .as_ref()
            .is_some_and(|versions| versions.contains(&0x0304));
        // client_version
        body.extend_from_slice(&self.legacy_version.to_be_bytes());
        // random: 32 zero bytes. The scan is deterministic and the
        // random plays no role in what a server accepts.
        body.extend_from_slice(&[0u8; 32]);
        // session_id: empty.
        body.push(0);
        // cipher_suites
        push_u16_length_prefixed(&mut body, &self.suites);
        // compression methods: zlib offered first when probing for
        // CRIME (a TLS 1.2 technique), null always offered; a TLS
        // 1.3 offer carries null only, as RFC 8446 demands.
        if self.offer_compression && !tls13_offer {
            body.push(2);
            body.push(1);
            body.push(0);
        } else {
            body.push(1);
            body.push(0);
        }
        // extensions
        let mut extensions = Vec::new();
        if let Some(name) = &self.server_name {
            // RFC 6066: a u16-prefixed list of entries, each a type
            // byte, a u16 length and the name.
            let mut entry = Vec::new();
            entry.push(0u8); // host_name
            push_bytes_length_prefixed(&mut entry, name.as_bytes());
            let mut server_name = Vec::new();
            push_bytes_length_prefixed(&mut server_name, &entry);
            push_extension(&mut extensions, EXT_SERVER_NAME, &server_name);
        }
        if let Some(versions) = &self.offered_versions {
            let mut list = Vec::new();
            // RFC 8446: the one-byte list length counts bytes, two
            // per version.
            list.push((versions.len() * 2) as u8);
            for version in versions {
                list.extend_from_slice(&version.to_be_bytes());
            }
            push_extension(&mut extensions, EXT_SUPPORTED_VERSIONS, &list);
        }
        push_extension(&mut extensions, EXT_SUPPORTED_GROUPS, &u16_list(GROUPS));
        // A key share for X25519: the base point (u = 9), a valid
        // public value. The public value plays no role in what a
        // server accepts, and the probe never completes the
        // exchange; all-zero shares are low-order points that
        // modern stacks reject outright.
        if tls13_offer {
            let mut shares = Vec::new();
            shares.extend_from_slice(&0x001du16.to_be_bytes());
            shares.extend_from_slice(&32u16.to_be_bytes());
            shares.push(9);
            shares.extend_from_slice(&[0u8; 31]);
            let mut key_share = Vec::new();
            push_bytes_length_prefixed(&mut key_share, &shares);
            push_extension(&mut extensions, EXT_KEY_SHARE, &key_share);
        }
        let point_formats = vec![1u8, 0u8]; // length 1, uncompressed
        push_extension(&mut extensions, EXT_EC_POINT_FORMATS, &point_formats);
        push_extension(&mut extensions, EXT_SIG_ALGS, &u16_list(SIG_ALGS));
        if self.heartbeat {
            push_extension(&mut extensions, EXT_HEARTBEAT, &[1]); // peer allowed to send
        }
        push_extension(&mut extensions, EXT_ENCRYPT_THEN_MAC, &[]);
        push_extension(&mut extensions, EXT_SESSION_TICKET, &[]);
        // RFC 5746: the renegotiation_info body is a one-byte empty
        // vector even on a first connection; an empty extension body
        // is a decode error for strict stacks.
        push_extension(&mut extensions, EXT_RENEGOTIATION_INFO, &[0]);
        push_bytes_length_prefixed(&mut body, &extensions);
        body
    }
}

/// Wrap the ClientHello body into a handshake message: type 1,
/// three-byte length, body.
pub fn handshake_message(body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let mut message = Vec::with_capacity(length + 4);
    message.push(1); // client_hello
    message.push((length >> 16) as u8);
    message.push((length >> 8) as u8);
    message.push(length as u8);
    message.extend_from_slice(body);
    message
}

fn u16_list(values: &[u16]) -> Vec<u8> {
    let mut list = Vec::new();
    push_u16_length_prefixed(&mut list, values);
    list
}

fn push_u16_length_prefixed(out: &mut Vec<u8>, values: &[u16]) {
    let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&bytes);
}

fn push_bytes_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_extension(out: &mut Vec<u8>, extension_type: u16, data: &[u8]) {
    out.extend_from_slice(&extension_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}
