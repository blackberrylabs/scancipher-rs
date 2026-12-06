//! TLS record layer: framing shared by the hand-rolled enumeration
//! client and the test responder. Reads are strictly bounded: a
//! length field over 18 432 bytes or a truncated body aborts the
//! record, never the process (specification 7.2, 7.3).

use std::io::{Read, Write};
use std::net::TcpStream;

/// Handshake content type.
pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
/// Alert content type.
pub const CT_ALERT: u8 = 21;
/// Handshake content type.
pub const CT_HANDSHAKE: u8 = 22;
/// Application data content type (opaque after TLS 1.3 key exchange).
pub const CT_APPLICATION_DATA: u8 = 23;
/// Heartbeat content type (RFC 6520).
pub const CT_HEARTBEAT: u8 = 24;

/// Maximum TLS record size, as the protocol defines it.
pub const MAX_RECORD: usize = 18_432;

/// One TLS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub content_type: u8,
    pub version: u16,
    pub payload: Vec<u8>,
}

/// Write one record to a stream. A payload over the protocol
/// maximum is an error, never a silent truncation.
pub fn write_record(
    stream: &mut TcpStream,
    content_type: u8,
    version: u16,
    payload: &[u8],
) -> std::io::Result<()> {
    if payload.len() > MAX_RECORD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "record payload over the protocol maximum",
        ));
    }
    let mut frame = Vec::with_capacity(payload.len() + 5);
    frame.push(content_type);
    frame.extend_from_slice(&version.to_be_bytes());
    let length = u16::try_from(payload.len())
        .expect("payload length is bounded by MAX_RECORD, which fits a u16");
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame)?;
    stream.flush()
}

/// Read exactly `len` bytes; None on a closed connection. Every
/// read syscall is bounded by the deadline: a peer that dribbles
/// one byte at a time keeps each individual read satisfied, so the
/// clock, not the socket timeout, must end the wait.
fn read_exact(
    stream: &mut TcpStream,
    len: usize,
    deadline: std::time::Instant,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buffer = vec![0u8; len];
    let mut read = 0;
    while read < len {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "audit deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut buffer[read..]) {
            Ok(0) => return Ok(None),
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Some(buffer))
}

/// Read one record from a stream. None on a clean close; an error
/// carries the underlying IO failure or an expired deadline; a
/// record with an oversized or absurd length field is a protocol
/// violation, reported as an error rather than a buffer allocation.
pub fn read_record(
    stream: &mut TcpStream,
    deadline: std::time::Instant,
) -> std::io::Result<Option<Record>> {
    let Some(header) = read_exact(stream, 5, deadline)? else {
        return Ok(None);
    };
    let content_type = header[0];
    let version = u16::from_be_bytes([header[1], header[2]]);
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if length > MAX_RECORD {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "record length over the protocol maximum",
        ));
    }
    let Some(payload) = read_exact(stream, length, deadline)? else {
        return Ok(None);
    };
    Ok(Some(Record {
        content_type,
        version,
        payload,
    }))
}

/// Split a handshake record payload into messages: type byte plus
/// three length bytes plus body. Returns every complete message; a
/// truncated tail is dropped, never an error: a scanner reads what
/// the server chose to send.
pub fn handshake_messages(payload: &[u8]) -> Vec<(u8, &[u8])> {
    let mut messages = Vec::new();
    let mut cursor = 0;
    while cursor + 4 <= payload.len() {
        let message_type = payload[cursor];
        let length = (payload[cursor + 1] as usize) << 16
            | (payload[cursor + 2] as usize) << 8
            | payload[cursor + 3] as usize;
        let start = cursor + 4;
        let end = start.checked_add(length);
        let Some(end) = end.filter(|end| *end <= payload.len()) else {
            break;
        };
        messages.push((message_type, &payload[start..end]));
        cursor = end;
    }
    messages
}
