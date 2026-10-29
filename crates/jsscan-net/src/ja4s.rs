//! JA4S: the server-side TLS fingerprint, parsed from the ServerHello.
//!
//! Ported from `internal/tls/ja4s.go`. The Go implementation records the server's
//! first flight and parses it, rather than asking a TLS library to describe the
//! handshake — because no library exposes the extension list in wire order, and the
//! order is half the fingerprint.
//!
//! Format: `t<version><ext-count><alpn>_<cipher>_<sha256(exts)[..12]>`.
//!
//! **Unverified against Go.** This was written from the documented shape, not diffed
//! against a captured handshake from the Go binary. The parser is exercised on a
//! synthesized ServerHello below, which proves it is self-consistent; it does not
//! prove it agrees with Go on a real one. That diff is the next step and it is
//! recorded as debt rather than assumed.

use sha2::{Digest, Sha256};

/// Handshake type for ServerHello.
const HANDSHAKE_SERVER_HELLO: u8 = 2;
/// TLS record type for handshake messages.
const RECORD_HANDSHAKE: u8 = 22;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ALPN: u16 = 0x0010;

/// What the fingerprint needs from the server's first flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u16,
    pub cipher: u16,
    /// Extension types in wire order — the order is part of the fingerprint.
    pub extensions: Vec<u16>,
    /// The chosen ALPN protocol, empty when none was negotiated.
    pub alpn: String,
}

/// Find and parse the ServerHello in a byte stream captured from the server.
pub fn parse_server_hello(bytes: &[u8]) -> Option<ServerHello> {
    let mut offset = 0usize;

    while offset + 5 <= bytes.len() {
        let record_type = bytes[offset];
        let record_len = u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]) as usize;
        let payload_start = offset + 5;
        let payload_end = payload_start.checked_add(record_len)?;
        if payload_end > bytes.len() {
            return None;
        }
        if record_type != RECORD_HANDSHAKE {
            offset = payload_end;
            continue;
        }

        let mut inner = payload_start;
        while inner + 4 <= payload_end {
            let handshake_type = bytes[inner];
            let handshake_len = ((bytes[inner + 1] as usize) << 16)
                | ((bytes[inner + 2] as usize) << 8)
                | bytes[inner + 3] as usize;
            let body_start = inner + 4;
            let body_end = body_start.checked_add(handshake_len)?;
            if body_end > payload_end {
                return None;
            }
            if handshake_type == HANDSHAKE_SERVER_HELLO {
                return parse_server_hello_body(&bytes[body_start..body_end]);
            }
            inner = body_end;
        }

        offset = payload_end;
    }
    None
}

fn parse_server_hello_body(body: &[u8]) -> Option<ServerHello> {
    let mut cursor = 0usize;
    if body.len() < 38 {
        return None;
    }

    let legacy_version = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
    cursor += 2;
    cursor += 32; // random

    let session_id_len = body[cursor] as usize;
    cursor += 1;
    if session_id_len > 32 || cursor + session_id_len > body.len() {
        return None;
    }
    cursor += session_id_len;

    if cursor + 3 > body.len() {
        return None;
    }
    let cipher = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
    cursor += 2;
    cursor += 1; // compression

    if cursor + 2 > body.len() {
        return Some(ServerHello {
            version: legacy_version,
            cipher,
            extensions: Vec::new(),
            alpn: String::new(),
        });
    }
    let extensions_len = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
    cursor += 2;
    let extensions_end = (cursor + extensions_len).min(body.len());

    let mut version = legacy_version;
    let mut extensions = Vec::new();
    let mut alpn = String::new();

    while cursor + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let extension_len = u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + extension_len > extensions_end {
            break;
        }
        let data = &body[cursor..cursor + extension_len];
        extensions.push(extension_type);

        match extension_type {
            EXT_SUPPORTED_VERSIONS if data.len() >= 2 => {
                version = u16::from_be_bytes([data[0], data[1]]);
            }
            EXT_ALPN if data.len() >= 3 => {
                let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                if list_len >= 1 && data.len() >= 3 {
                    let proto_len = data[2] as usize;
                    if proto_len > 0 && 3 + proto_len <= data.len() {
                        alpn = String::from_utf8_lossy(&data[3..3 + proto_len]).into_owned();
                    }
                }
            }
            _ => {}
        }

        cursor += extension_len;
    }

    Some(ServerHello {
        version,
        cipher,
        extensions,
        alpn,
    })
}

/// The `t...` fingerprint string.
pub fn ja4s(hello: &ServerHello) -> String {
    let version = match hello.version {
        0x0301 => "10",
        0x0302 => "11",
        0x0303 => "12",
        0x0304 => "13",
        _ => "00",
    };

    let extension_count = hello.extensions.len().min(99);
    let alpn_code = if hello.alpn.is_empty() {
        "00".to_string()
    } else {
        let first = hello.alpn.chars().next().unwrap_or('0');
        let last = hello.alpn.chars().last().unwrap_or('0');
        format!("{first}{last}")
    };

    let joined: Vec<String> = hello
        .extensions
        .iter()
        .map(|extension| format!("{extension:04x}"))
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(joined.join(",").as_bytes());
    let digest = hasher.finalize();
    let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();

    format!(
        "t{version}{extension_count:02}{alpn_code}_{:04x}_{}",
        hello.cipher,
        &hash[..12]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TLS 1.3 ServerHello: supported_versions (0x0304) and ALPN "h2".
    fn hello_bytes() -> Vec<u8> {
        let mut extensions = Vec::new();
        // supported_versions
        extensions.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        extensions.extend_from_slice(&2u16.to_be_bytes());
        extensions.extend_from_slice(&0x0304u16.to_be_bytes());
        // ALPN: list len 3, proto len 2, "h2"
        extensions.extend_from_slice(&EXT_ALPN.to_be_bytes());
        extensions.extend_from_slice(&5u16.to_be_bytes());
        extensions.extend_from_slice(&3u16.to_be_bytes());
        extensions.push(2);
        extensions.extend_from_slice(b"h2");

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id length
        body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        body.push(0); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(HANDSHAKE_SERVER_HELLO);
        let len = body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(RECORD_HANDSHAKE);
        record.extend_from_slice(&0x0303u16.to_be_bytes());
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn a_server_hello_is_parsed_through_its_records() {
        let hello = parse_server_hello(&hello_bytes()).expect("parse");
        assert_eq!(hello.version, 0x0304, "supported_versions overrides legacy");
        assert_eq!(hello.cipher, 0x1301);
        assert_eq!(hello.alpn, "h2");
        assert_eq!(hello.extensions, vec![EXT_SUPPORTED_VERSIONS, EXT_ALPN]);
    }

    #[test]
    fn the_fingerprint_uses_the_negotiated_version_and_alpn() {
        let hello = parse_server_hello(&hello_bytes()).expect("parse");
        let fingerprint = ja4s(&hello);
        // t + 13 (TLS 1.3) + 02 extensions + h2 + _ + 1301 + _ + 12 hex chars
        assert!(fingerprint.starts_with("t1302h2_1301_"), "{fingerprint}");
        assert_eq!(fingerprint.len(), "t1302h2_1301_".len() + 12);
    }

    #[test]
    fn no_alpn_is_coded_as_00() {
        let mut hello = parse_server_hello(&hello_bytes()).expect("parse");
        hello.alpn.clear();
        assert!(ja4s(&hello).starts_with("t130200_1301_"));
    }

    #[test]
    fn a_truncated_stream_is_not_a_server_hello() {
        let bytes = hello_bytes();
        assert!(parse_server_hello(&bytes[..bytes.len() - 6]).is_none());
        assert!(parse_server_hello(&[]).is_none());
    }
}
