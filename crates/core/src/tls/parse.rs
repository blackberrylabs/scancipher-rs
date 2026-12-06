//! ServerHello, Alert and ClientHello parsing. This module is the
//! continuous fuzzing surface: every read is bounds-checked and every
//! length field is validated before use; no input can panic the
//! parser (specification 7.2).

/// The extension carrying the actually negotiated version in TLS 1.3.
const EXT_SUPPORTED_VERSIONS: u16 = 43;

/// What a ServerHello told us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// The legacy_version field.
    pub legacy_version: u16,
    /// The negotiated version from supported_versions, when present
    /// (TLS 1.3).
    pub negotiated_version: Option<u16>,
    pub cipher_suite: u16,
    pub compression: u8,
}

/// One TLS alert: level and description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    pub level: u8,
    pub description: u8,
}

/// Bounded cursor over a slice: every read returns Option, no panic.
struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.position..end];
        self.position = end;
        Some(slice)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let slice = self.take(2)?;
        Some(u16::from_be_bytes([slice[0], slice[1]]))
    }
    fn u8_length_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()? as usize;
        self.take(len)
    }
    fn u16_length_prefixed(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }
}

/// Parse a ServerHello handshake body. None on any structural
/// violation: the scanner reads what a server chose to send, and an
/// unparseable hello is a closed probe, never a crash.
pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut cursor = Cursor::new(body);
    let legacy_version = cursor.u16()?;
    let _random = cursor.take(32)?;
    let _session_id = cursor.u8_length_prefixed()?;
    let cipher_suite = cursor.u16()?;
    let compression = cursor.u8()?;
    let mut negotiated_version = None;
    if let Some(extensions) = cursor.u16_length_prefixed() {
        let mut extension_cursor = Cursor::new(extensions);
        while let Some(extension_type) = extension_cursor.u16() {
            let Some(data) = extension_cursor.u16_length_prefixed() else {
                break;
            };
            if extension_type == EXT_SUPPORTED_VERSIONS && data.len() >= 2 {
                negotiated_version = Some(u16::from_be_bytes([data[0], data[1]]));
            }
        }
    }
    Some(ServerHello {
        legacy_version,
        negotiated_version,
        cipher_suite,
        compression,
    })
}

/// Parse an alert payload.
pub fn parse_alert(payload: &[u8]) -> Option<Alert> {
    if payload.len() < 2 {
        return None;
    }
    Some(Alert {
        level: payload[0],
        description: payload[1],
    })
}

/// What a ClientHello offered, as the test responder reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedHello {
    pub legacy_version: u16,
    pub supported_versions: Vec<u16>,
    pub suites: Vec<u16>,
}

/// Parse a ClientHello body (used by the test responder; the engine
/// itself never parses client hellos). Returns None on malformed
/// input.
pub fn parse_client_hello(body: &[u8]) -> Option<OfferedHello> {
    let mut cursor = Cursor::new(body);
    let legacy_version = cursor.u16()?;
    let _random = cursor.take(32)?;
    let _session_id = cursor.u8_length_prefixed()?;
    let suites_bytes = cursor.u16_length_prefixed()?;
    let suites = suites_bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    let _compression = cursor.u8_length_prefixed()?;
    let mut supported_versions = Vec::new();
    if let Some(extensions) = cursor.u16_length_prefixed() {
        let mut extension_cursor = Cursor::new(extensions);
        while let Some(extension_type) = extension_cursor.u16() {
            let Some(data) = extension_cursor.u16_length_prefixed() else {
                break;
            };
            if extension_type == EXT_SUPPORTED_VERSIONS {
                let mut list = Cursor::new(data);
                if let Some(byte_len) = list.u8() {
                    // RFC 8446: the list length counts bytes, two per
                    // version, not versions.
                    for _ in 0..byte_len / 2 {
                        if let Some(version) = list.u16() {
                            supported_versions.push(version);
                        }
                    }
                }
            }
        }
    }
    Some(OfferedHello {
        legacy_version,
        supported_versions,
        suites,
    })
}
