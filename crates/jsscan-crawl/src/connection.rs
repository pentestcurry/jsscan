//! A connection that owns its buffer.
//!
//! The framing code in `fetch` reads from a stream and hands back whatever followed a
//! response as `leftover` — which is fine when the socket closes afterwards and wrong
//! the moment two responses share one. HTTP is a stream: a response can end halfway
//! through a read, and the bytes after it belong to the *next* response.
//!
//! So this type owns both the socket and the unread bytes. `fetch` consumes exactly one
//! response from the front of the buffer and leaves the rest alone. That is what makes
//! reuse safe rather than merely fast.
//!
//! Bodies are read to `Content-Length`; a redirect's body is consumed and discarded
//! rather than left in the buffer, because an unread body desynchronises every response
//! after it on the same connection.

use std::io::{self, Read, Write};

use sha2::{Digest, Sha256};

use crate::chunked::decode_chunked;
use crate::fetch::Fetched;
use crate::http1::{parse_head, request_bytes_with_body};

/// Largest head accepted.
const MAX_HEAD: usize = 64 * 1024;

/// A socket plus the bytes already read from it.
pub struct Connection<S: Read + Write> {
    stream: S,
    buffer: Vec<u8>,
}

impl<S: Read + Write> Connection<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    /// Bytes held but not yet consumed. Tests use it; the pool uses it to decide
    /// whether a connection is still aligned.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// The socket this connection owns. The live stage reads the TLS peer
    /// certificates off it after a probe; the framing layer never touches it.
    pub fn stream(&self) -> &S {
        &self.stream
    }

    /// Send one request and read exactly one response.
    pub fn fetch(
        &mut self,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        cap: usize,
    ) -> io::Result<Fetched> {
        self.send(method, url, headers, &[], cap, false)
    }

    /// Send one request and read exactly one response, with a body and a choice about
    /// error bodies.
    ///
    /// The crawl discards a non-2xx body because it is not page content. The verifier is
    /// the opposite: its decisive failure body *is* the 401/403 body, so throwing it away
    /// would turn every rejection into "inconclusive". Hence the flag rather than a
    /// second reader.
    pub fn send(
        &mut self,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        body: &[u8],
        cap: usize,
        keep_error_body: bool,
    ) -> io::Result<Fetched> {
        let request = request_bytes_with_body(method, url, headers, body);
        self.stream.write_all(&request)?;
        self.stream.flush()?;

        let end = self.head_end()?;
        let head = parse_head(&self.buffer[..end])?;
        self.buffer.drain(..end);

        let chunked = head
            .header("transfer-encoding")
            .map(|value| value.to_lowercase().contains("chunked"))
            .unwrap_or(false);

        let length = head
            .header("content-length")
            .and_then(|value| value.parse::<usize>().ok());

        let body = if chunked {
            self.read_chunked(cap)?
        } else {
            let want = length.unwrap_or(0).min(cap);
            let mut body = self.take(want)?;
            // A body longer than the cap is consumed to its stated length but only the
            // first `cap` bytes are kept: the stream must stay aligned for the next
            // response even when we choose not to read all of this one.
            if let Some(declared) = length {
                let extra = declared.saturating_sub(want);
                let _ = self.take(extra)?;
            }
            body.truncate(want);
            body
        };

        let reusable = (200..300).contains(&head.status) || head.status == 304;
        let body = if reusable || keep_error_body {
            body
        } else {
            Vec::new()
        };

        Ok(Fetched {
            status: head.status,
            body_hash: hash(&body),
            headers: head,
            body,
        })
    }

    /// The offset just past the blank line that ends the head.
    fn head_end(&mut self) -> io::Result<usize> {
        loop {
            if let Some(index) = self
                .buffer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                return Ok(index + 4);
            }
            if self.buffer.len() > MAX_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response head too large",
                ));
            }
            if self.fill()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside the response head",
                ));
            }
        }
    }

    /// Read a chunked body, letting the decoder say where the framing ends.
    fn read_chunked(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        let ceiling = cap.saturating_add(64 * 1024);
        loop {
            let decoded = decode_chunked(&self.buffer, cap);
            if decoded.complete {
                // The decoder walked the framing; asking it where it stopped is the
                // only way to leave the next response intact.
                self.buffer.drain(..decoded.consumed.min(self.buffer.len()));
                return Ok(decoded.body);
            }
            if self.buffer.len() > ceiling || self.fill()? == 0 {
                let decoded = decode_chunked(&self.buffer, cap);
                self.buffer.drain(..decoded.consumed.min(self.buffer.len()));
                return Ok(decoded.body);
            }
        }
    }

    /// Take `n` bytes from the buffer, reading as needed.
    fn take(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buffer.len() < n {
            if self.fill()? == 0 {
                break;
            }
        }
        let take = n.min(self.buffer.len());
        Ok(self.buffer.drain(..take).collect())
    }

    /// Read more from the socket. Returns 0 at EOF.
    fn fill(&mut self) -> io::Result<usize> {
        let mut chunk = [0u8; 4096];
        let read = self.stream.read(&mut chunk)?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }
}

fn hash(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::DOCUMENT_CAP;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    /// Serve two responses in a single write, then one more on the same socket.
    fn serve_two(responses: &'static [u8]) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            socket.write_all(responses).expect("write");
            // Drain requests until the client goes quiet, so a second request is not
            // written into a socket the fixture has already dropped (RST).
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .expect("timeout");
            let mut sink = [0u8; 1024];
            while let Ok(read) = socket.read(&mut sink) {
                if read == 0 {
                    break;
                }
            }
        });
        (address, handle)
    }

    #[test]
    fn an_error_body_is_kept_only_for_a_probe() {
        let (address, handle) = serve_two(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\ndenied\
              HTTP/1.1 401 Unauthorized\r\nContent-Length: 6\r\n\r\ndenied",
        );
        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);
        let headers: [(&str, String); 0] = [];

        let crawl = connection
            .fetch("GET", "http://127.0.0.1/a", &headers, DOCUMENT_CAP)
            .expect("crawl");
        assert!(crawl.body.is_empty(), "the crawl drops a non-2xx body");

        let probe = connection
            .send(
                "GET",
                "http://127.0.0.1/a",
                &headers,
                &[],
                DOCUMENT_CAP,
                true,
            )
            .expect("probe");
        let _ = handle.join();

        assert_eq!(probe.body, b"denied", "the verdict is in this body");
        assert_eq!(probe.status, 401);
    }

    #[test]
    fn a_request_body_reaches_the_wire_with_its_length() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let handle = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            socket
                .set_read_timeout(Some(std::time::Duration::from_millis(500)))
                .expect("timeout");
            let mut captured = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = socket.read(&mut chunk).expect("read");
                if read == 0 {
                    break;
                }
                captured.extend_from_slice(&chunk[..read]);
                let head_done = captured.windows(4).any(|window| window == b"\r\n\r\n");
                if head_done && captured.ends_with(b"hello-body") {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write");
            captured
        });

        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);
        let headers: [(&str, String); 0] = [];
        let response = connection
            .send(
                "POST",
                "http://127.0.0.1/p",
                &headers,
                b"hello-body",
                DOCUMENT_CAP,
                true,
            )
            .expect("response");
        let captured = handle.join().expect("thread");

        assert_eq!(response.body, b"ok");
        let text = String::from_utf8_lossy(&captured);
        assert!(text.contains("POST /p HTTP/1.1"), "{text}");
        assert!(text.contains("content-length: 10"), "{text}");
        assert!(text.ends_with("hello-body"), "{text}");
    }

    #[test]
    fn two_responses_in_one_packet_are_read_separately() {
        let (address, handle) = serve_two(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst\
              HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond",
        );
        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);

        let headers: [(&str, String); 0] = [];
        let first = connection
            .fetch("GET", "http://127.0.0.1/one", &headers, DOCUMENT_CAP)
            .expect("first");
        let second = connection
            .fetch("GET", "http://127.0.0.1/two", &headers, DOCUMENT_CAP)
            .expect("second");
        let _ = handle.join();

        assert_eq!(first.body, b"first", "the first response is intact");
        assert_eq!(
            second.body, b"second",
            "the second must not be the first's tail"
        );
        assert_ne!(first.body_hash, second.body_hash);
    }

    #[test]
    fn a_redirect_body_is_consumed_not_left_behind() {
        let (address, handle) = serve_two(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 3\r\n\r\nabc\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);

        let headers: [(&str, String); 0] = [];
        let redirect = connection
            .fetch("GET", "http://127.0.0.1/old", &headers, DOCUMENT_CAP)
            .expect("redirect");
        let next = connection
            .fetch("GET", "http://127.0.0.1/next", &headers, DOCUMENT_CAP)
            .expect("next");
        let _ = handle.join();

        assert_eq!(redirect.status, 302);
        assert!(redirect.body.is_empty(), "a redirect carries no body");
        assert_eq!(
            next.body, b"ok",
            "the redirect's body was skipped, not left in the way"
        );
    }

    #[test]
    fn a_capped_chunked_body_leaves_the_next_response_intact() {
        let (address, handle) = serve_two(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        );
        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);
        let headers: [(&str, String); 0] = [];

        let capped = connection
            .send("GET", "http://127.0.0.1/c", &headers, &[], 3, true)
            .expect("capped");
        let next = connection
            .fetch("GET", "http://127.0.0.1/n", &headers, DOCUMENT_CAP)
            .expect("next");
        let _ = handle.join();

        assert_eq!(capped.body, b"hel", "the cap bounds what is kept");
        assert_eq!(
            next.body, b"hi",
            "the next response starts where the framing ended, not inside its CRLF"
        );
    }

    #[test]
    fn a_chunked_body_decodes_and_leaves_the_next_response_alone() {
        let (address, handle) = serve_two(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        );
        let socket = TcpStream::connect(address).expect("connect");
        let mut connection = Connection::new(socket);

        let headers: [(&str, String); 0] = [];
        let chunked = connection
            .fetch("GET", "http://127.0.0.1/c", &headers, DOCUMENT_CAP)
            .expect("chunked");
        let next = connection
            .fetch("GET", "http://127.0.0.1/n", &headers, DOCUMENT_CAP)
            .expect("next");
        let _ = handle.join();

        assert_eq!(chunked.body, b"hello");
        assert_eq!(
            next.body, b"hi",
            "chunked framing ends exactly where it says"
        );
    }
}
