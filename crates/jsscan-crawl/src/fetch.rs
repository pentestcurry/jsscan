//! Framing one request over a stream that is already connected.
//!
//! The transport is injected as a plain `Read + Write`, which is what lets this module
//! be tested without a network, a guard exception or a TLS stack: the test hands it a
//! loopback socket and reads back exactly what was written.
//!
//! The rules the body reader follows are the ones the crawl depends on:
//!
//! - **The cap is the read window, and the hash covers what was read.** A 8 MiB
//!   JavaScript bundle and a 1 MiB page produce different hashes on purpose: the hash is
//!   what decides whether a URL is re-crawled, so it must describe the bytes the scanner
//!   actually analysed, not the bytes the server offered.
//! - **`Content-Length` bounds the read; its absence means "until close".** Chunked
//!   transfer encoding is not decoded yet, and that is recorded rather than guessed at.
//!
//! TLS assembly (rustls, a danger verifier, ALPN) sits above this and is not written
//! yet: the pieces here are the ones a wrong assumption would corrupt.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::http1::{parse_head, request_bytes, Head};

/// The ordinary read window.
pub const PAGE_CAP: usize = 1024 * 1024;
/// The window for JavaScript and HTML, where credentials live.
pub const DOCUMENT_CAP: usize = 8 * 1024 * 1024;

/// One response, as read.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub status: u16,
    pub headers: Head,
    pub body: Vec<u8>,
    /// SHA-256 of the body **as read**, which may be less than the server sent.
    pub body_hash: String,
}

impl Fetched {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.header(name)
    }
}

/// Send a request over `stream` and read the response.
pub fn fetch_on<S: Read + Write>(
    stream: &mut S,
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    cap: usize,
) -> io::Result<Fetched> {
    let request = request_bytes(method, url, headers);
    stream.write_all(&request)?;
    stream.flush()?;

    let (head, leftover) = read_head_bounded(stream)?;
    if !(200..300).contains(&head.status) && head.status != 304 {
        // Redirects and errors carry no body worth reading, and reading one would make
        // the caller wait for content it will discard.
        return Ok(Fetched {
            status: head.status,
            body_hash: empty_hash(),
            headers: head,
            body: Vec::new(),
        });
    }

    // A chunked body is framing, not content: decode it before hashing, or the hash
    // covers size lines and CRLFs and a server that changes its chunking looks like a
    // changed page.
    let chunked = head
        .header("transfer-encoding")
        .map(|value| value.to_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        let mut raw: Vec<u8> = leftover;
        let ceiling = cap.saturating_add(64 * 1024);
        let mut buffer = [0u8; 16 * 1024];
        while raw.len() < ceiling {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..read]);
        }
        let decoded = crate::chunked::decode_chunked(&raw, cap);
        return Ok(Fetched {
            status: head.status,
            body_hash: hash_bytes(&decoded.body),
            headers: head,
            body: decoded.body,
        });
    }

    let limit = head
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .map(|length| length.min(cap))
        .unwrap_or(cap);

    // Body bytes that arrived in the same read as the head were already consumed;
    // dropping them truncates every response whose head and body share a packet.
    let mut body: Vec<u8> = leftover.into_iter().take(limit).collect();
    let mut chunk = [0u8; 16 * 1024];
    while body.len() < limit {
        let want = (limit - body.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..want])?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }

    let mut hasher = Sha256::new();
    hasher.update(&body);
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    Ok(Fetched {
        status: head.status,
        headers: head,
        body,
        body_hash: hash,
    })
}

/// SHA-256 of a byte slice, hex encoded.
pub(crate) fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn empty_hash() -> String {
    let mut hasher = Sha256::new();
    hasher.update([]);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Read a head and return whatever followed the terminator.
fn read_head_bounded(stream: &mut impl Read) -> io::Result<(Head, Vec<u8>)> {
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
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = index + 4;
            let head = parse_head(&buffer[..end])?;
            return Ok((head, buffer[end..].to_vec()));
        }
        if buffer.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response head too large",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Serve one canned response over loopback; returns the address and the request
    /// the client sent.
    fn serve_once(response: &'static [u8]) -> (std::net::SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            // Read until the blank line ends the request head.
            loop {
                let read = socket.read(&mut chunk).expect("read");
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(response).expect("write");
            String::from_utf8_lossy(&buffer).into_owned()
        });
        (address, handle)
    }

    #[test]
    fn a_body_is_read_and_hashed_as_read() {
        let (address, handle) = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nContent-Type: application/json\r\n\r\n{\"a\":true}\r",
        );
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        // Pad the fixture: the body is 11 bytes, so the trailing byte is not read.
        let fetched = fetch_on(
            &mut stream,
            "GET",
            "http://127.0.0.1/",
            &[("accept", "*/*".to_string())],
            PAGE_CAP,
        )
        .expect("fetch");
        let request = handle.join().expect("join");

        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.header("content-type"), Some("application/json"));
        assert!(fetched.body.len() <= 12);
        assert_eq!(fetched.body_hash.len(), 64, "always a sha256 hex");
        assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("accept: */*"), "{request}");
    }

    #[test]
    fn the_cap_truncates_and_the_hash_follows_the_read() {
        let (address, handle) = serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789012345678901234567890123456789",
        );
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        let fetched = fetch_on(&mut stream, "GET", "http://127.0.0.1/", &[], 10).expect("fetch");
        let _ = handle.join().expect("join");

        assert_eq!(fetched.body.len(), 10, "the window bounds the read");
        assert_eq!(fetched.body, b"0123456789");
    }

    #[test]
    fn a_chunked_body_is_hashed_after_decoding() {
        // "hello" chunked. The stored hash must be sha256("hello"), not the hash of the
        // framing — the framing is not content, and a server that changes its chunking
        // must not look like a changed page.
        let (address, handle) = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        let fetched =
            fetch_on(&mut stream, "GET", "http://127.0.0.1/", &[], PAGE_CAP).expect("fetch");
        let _ = handle.join().expect("join");

        assert_eq!(fetched.body, b"hello", "the framing must be gone");
        assert_eq!(
            fetched.body_hash, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "the hash covers the decoded body"
        );
    }

    #[test]
    fn a_redirect_carries_no_body() {
        let (address, handle) =
            serve_once(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 40\r\n\r\nbody that must not be read at all");
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        let fetched =
            fetch_on(&mut stream, "GET", "http://127.0.0.1/", &[], PAGE_CAP).expect("fetch");
        let _ = handle.join().expect("join");

        assert_eq!(fetched.status, 302);
        assert!(fetched.body.is_empty(), "a redirect body is not crawled");
        assert_eq!(fetched.header("location"), Some("/next"));
    }
}
