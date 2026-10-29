//! The HTTP/1.1 wire bytes: what a request looks like on the socket, and how a
//! response head is read back.
//!
//! This is the smallest honest step toward the client. It has no async runtime and no
//! TLS, so it can be tested exactly: the request bytes are deterministic, and the head
//! parser is a function over a byte slice.
//!
//! The properties worth pinning on the wire:
//!
//! - **`Host` is the target's host, not the URL's authority with a port default.** A
//!   request that says `Host: a.test:443` is not the request a browser sends.
//! - **Headers are in the order the profile built them**, so a capture is stable.
//! - **No `Accept-Encoding`**, because compression is disabled and a compressed body
//!   would change the bytes the body hash covers.

use std::io::{self, Read};

/// Serialise a request head.
pub fn request_bytes(method: &str, url: &str, headers: &[(&str, String)]) -> Vec<u8> {
    request_bytes_with_body(method, url, headers, &[])
}

/// Serialise a request head and body.
///
/// A body adds `content-length`; an empty body adds nothing, so the existing capture
/// bytes for every GET stay exactly what they were.
pub fn request_bytes_with_body(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Vec<u8> {
    let parsed = url::Url::parse(url).ok();
    let path = parsed
        .as_ref()
        .map(|url| {
            let mut path = url.path().to_string();
            if path.is_empty() {
                path.push('/');
            }
            if let Some(query) = url.query() {
                path.push('?');
                path.push_str(query);
            }
            path
        })
        .unwrap_or_else(|| "/".to_string());
    let host = parsed
        .as_ref()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_default();

    let mut out = String::with_capacity(256);
    out.push_str(method);
    out.push(' ');
    out.push_str(&path);
    out.push_str(" HTTP/1.1\r\n");
    out.push_str(&format!("host: {host}\r\n"));
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    if !body.is_empty() {
        out.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// A parsed response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    /// Lowercased header names, in wire order.
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_lowercase();
        self.headers
            .iter()
            .find(|(header, _)| *header == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Read a response head from a stream, stopping at the blank line.
///
/// Bounded: a peer that never sends the terminator must not be able to make the scanner
/// buffer forever.
pub fn read_head(stream: &mut impl Read) -> io::Result<Head> {
    const MAX_HEAD: usize = 64 * 1024;

    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed inside the response head",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response head too large",
            ));
        }
    }
    parse_head(&buffer)
}

/// Parse a head that already ended at the blank line.
pub fn parse_head(bytes: &[u8]) -> io::Result<Head> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");

    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty response"))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no status code"))?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    Ok(Head { status, headers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn the_request_line_carries_the_path_and_query() {
        let bytes = request_bytes("GET", "https://a.test/api/x?y=1", &[]);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("GET /api/x?y=1 HTTP/1.1\r\n"), "{text}");
    }

    #[test]
    fn the_host_header_has_no_default_port() {
        let bytes = request_bytes("GET", "https://a.test/x", &[]);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("host: a.test\r\n"), "{text}");
    }

    #[test]
    fn the_head_ends_at_a_blank_line_and_headers_keep_their_order() {
        let headers = vec![
            ("user-agent", "ua/1".to_string()),
            ("accept", "*/*".to_string()),
        ];
        let bytes = request_bytes("GET", "https://a.test/x", &headers);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        let agent = text.find("user-agent").expect("agent");
        let accept = text.find("accept").expect("accept");
        assert!(agent < accept, "order must be preserved: {text}");
        assert!(!text.contains("accept-encoding"), "{text}");
    }

    #[test]
    fn a_response_head_parses_with_case_insensitive_lookup() {
        let head =
            parse_head(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
                .expect("parsed");
        assert_eq!(head.status, 302);
        assert_eq!(head.header("location"), Some("/next"));
        assert_eq!(head.header("LOCATION"), Some("/next"));
        assert_eq!(head.header("missing"), None);
    }

    #[test]
    fn reading_stops_at_the_terminator_even_with_a_body_behind_it() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
        let mut cursor = Cursor::new(response.to_vec());
        let head = read_head(&mut cursor).expect("head");
        assert_eq!(head.status, 200);
        assert_eq!(head.header("content-type"), Some("text/plain"));
    }

    #[test]
    fn a_truncated_head_is_an_error_not_a_partial_answer() {
        let mut cursor = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Type: text".to_vec());
        assert!(read_head(&mut cursor).is_err());
    }
}
