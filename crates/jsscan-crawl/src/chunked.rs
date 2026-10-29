//! Decoding `Transfer-Encoding: chunked`.
//!
//! A response without `Content-Length` frames its body as hex-sized chunks. Reading it
//! raw means the body hash covers the framing — the size lines and the CRLFs — so a
//! chunked response and the same bytes sent with a length hash differently, and the
//! re-crawl decision made from that hash is wrong.
//!
//! Written as a function over bytes rather than over a stream: the framing is what can
//! be wrong, and a byte slice is what a test can pin. The caller reads a bounded amount
//! and decodes it.
//!
//! Go's client errors on a truncated chunk. This returns what it could decode plus a
//! `complete` flag, so the caller can decide: a partial body is still worth scanning
//! for secrets, but it must not be mistaken for the whole page.

/// The decoded body, whether the terminating chunk was seen, and how many raw bytes
/// the framing occupied.
///
/// `consumed` exists because the caller has to know exactly where this body ends: on a
/// reused connection the next response starts immediately after it, and a caller that
/// re-derives the boundary can swallow the next response. The decoder already walks the
/// framing, so it reports where it stopped rather than leaving anyone to guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunked {
    pub body: Vec<u8>,
    pub complete: bool,
    pub consumed: usize,
}

/// Decode a chunked body, stopping at `cap` bytes of output.
///
/// Reaching the cap stops *collecting*, not *parsing*: the framing is still walked to the
/// terminating chunk and the trailer section. That distinction is the whole point of
/// `consumed` — a caller that stops at the cap without consuming the rest of the framing
/// leaves the stream misaligned, and the next response on the connection starts in the
/// middle of a CRLF.
pub fn decode_chunked(raw: &[u8], cap: usize) -> Chunked {
    let mut body: Vec<u8> = Vec::new();
    let mut cursor = 0usize;
    // Once the cap is reached the chunks are still parsed and discarded, so `consumed`
    // remains the true end of the framing.
    let mut draining = false;

    loop {
        let Some((size_line, next)) = read_line(raw, cursor) else {
            return Chunked {
                body,
                complete: false,
                consumed: cursor,
            };
        };
        cursor = next;

        // The size line may carry chunk extensions after a semicolon.
        let size_text = size_line
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or(&[])
            .trim_ascii();
        let size = match std::str::from_utf8(size_text)
            .ok()
            .and_then(|text| usize::from_str_radix(text.trim(), 16).ok())
        {
            Some(size) => size,
            None => {
                return Chunked {
                    body,
                    complete: false,
                    consumed: cursor,
                }
            }
        };

        if size == 0 {
            // Trailers, if any, end at a blank line. Consuming them here is what keeps
            // the next response intact.
            return match trailer_end(raw, cursor) {
                Some(consumed) => Chunked {
                    body,
                    complete: true,
                    consumed,
                },
                // A zero chunk whose trailers have not arrived yet: the body is done,
                // but the framing is not, so the caller must read more before reusing
                // the connection.
                None => Chunked {
                    body,
                    complete: false,
                    consumed: cursor,
                },
            };
        }
        if cursor + size > raw.len() {
            return Chunked {
                body,
                complete: false,
                consumed: cursor,
            };
        }

        if !draining {
            let take = size.min(cap.saturating_sub(body.len()));
            body.extend_from_slice(&raw[cursor..cursor + take]);
            if take < size {
                draining = true;
            }
        }
        cursor += size;

        // Each chunk's data is followed by CRLF.
        if raw.get(cursor..cursor + 2) != Some(b"\r\n") {
            return Chunked {
                body,
                complete: false,
                consumed: cursor,
            };
        }
        cursor += 2;
    }
}

/// Where the trailer section ends, if it has arrived.
fn trailer_end(raw: &[u8], from: usize) -> Option<usize> {
    let rest = raw.get(from..)?;
    if rest.starts_with(b"\r\n") {
        return Some(from + 2);
    }
    rest.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| from + index + 4)
}

/// Read one CRLF-terminated line, returning it and the offset after the CRLF.
fn read_line(raw: &[u8], from: usize) -> Option<(&[u8], usize)> {
    let rest = raw.get(from..)?;
    let end = rest.windows(2).position(|window| window == b"\r\n")?;
    Some((&rest[..end], from + end + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_chunk_decodes_to_its_data() {
        let decoded = decode_chunked(b"5\r\nhello\r\n0\r\n\r\n", 1024);
        assert_eq!(decoded.body, b"hello");
        assert!(decoded.complete);
    }

    #[test]
    fn several_chunks_concatenate() {
        let decoded = decode_chunked(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 1024);
        assert_eq!(decoded.body, b"abcde");
        assert!(decoded.complete);
    }

    #[test]
    fn chunk_extensions_and_trailers_are_ignored() {
        let raw = b"5;name=value\r\nhello\r\n0\r\nX-Trailer: v\r\n\r\n";
        let decoded = decode_chunked(raw, 1024);
        assert_eq!(decoded.body, b"hello");
        assert!(decoded.complete);
    }

    #[test]
    fn a_truncated_chunk_returns_what_it_has_and_says_so() {
        // The size says ten bytes, six arrived.
        let decoded = decode_chunked(b"a\r\nabcdef", 1024);
        assert_eq!(decoded.body, b"");
        assert!(
            !decoded.complete,
            "a short chunk body is not a complete body"
        );
    }

    #[test]
    fn the_cap_bounds_the_output() {
        let raw: &[u8] = b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";
        let decoded = decode_chunked(raw, 7);
        assert_eq!(decoded.body, b"hellowo");
        assert!(decoded.complete, "the cap was reached as asked");
        assert_eq!(
            decoded.consumed,
            raw.len(),
            "the framing was still consumed after the cap"
        );
    }

    #[test]
    fn a_capped_body_still_consumes_its_framing() {
        let raw: &[u8] = b"5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        let decoded = decode_chunked(raw, 2);

        assert_eq!(decoded.body, b"he");
        assert!(decoded.complete);
        assert_eq!(
            &raw[decoded.consumed..],
            b"HTTP/1.1 200 OK\r\n\r\n",
            "the next response starts exactly where the framing ended"
        );
    }

    #[test]
    fn a_body_without_a_terminating_chunk_is_incomplete() {
        let decoded = decode_chunked(b"5\r\nhello\r\n", 1024);
        assert_eq!(decoded.body, b"hello");
        assert!(!decoded.complete);
    }

    #[test]
    fn garbage_is_not_decoded_into_a_body() {
        let decoded = decode_chunked(b"zz\r\nhello\r\n", 1024);
        assert!(decoded.body.is_empty());
        assert!(!decoded.complete);
    }
}
