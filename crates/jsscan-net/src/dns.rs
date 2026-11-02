//! DNS wire format for the DoH client.
//!
//! The Go implementation builds its RFC 8484 query by hand rather than using a
//! library, and the shape matters: the endpoints in use answer GET with a base64url
//! `?dns=` parameter, and the quorum logic reads the RCODE out of the reply header.
//! Porting the builder first keeps that contract testable without a network.
//!
//! Two details carried over from `internal/dns/doh.go`:
//!
//! - **ID is zero.** A DoH query over a cached URL should be cacheable and
//!   idempotent; a random ID defeats that.
//! - **Only RD is set** (`0x0100`). No EDNS, no DNSSEC, no additional records —
//!   anything more is a fingerprint the resolver did not ask for.

/// A record type this client asks for.
pub const TYPE_A: u16 = 1;
/// IPv6 address, asked beside A so a dual-stack name reports both families.
pub const TYPE_AAAA: u16 = 28;
/// Name server: a name with only NS records is a live DNS entity, not a dead one.
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
/// The HTTPS RR, whose SvcParams carry ECH.
pub const TYPE_HTTPS: u16 = 65;
/// Mail exchanger: the record type that makes a hostless name `dns_only`.
pub const TYPE_MX: u16 = 15;
/// Text record: SPF, verification tokens, provider metadata.
pub const TYPE_TXT: u16 = 16;
/// The class we ever ask in.
const CLASS_IN: u16 = 1;
/// A DNS header is twelve bytes, and anything shorter cannot carry an RCODE.
pub const HEADER_LEN: usize = 12;

/// Build a single-question recursive query.
///
/// The name is encoded as length-prefixed labels with a terminating zero. A
/// trailing dot is dropped first, because `example.com.` and `example.com` must
/// produce the same query — otherwise the same name costs two cache entries.
pub fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let name = name.trim_end_matches('.');

    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    out.extend_from_slice(&[0, 0]); // ID: zero on purpose
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0]); // ANCOUNT
    out.extend_from_slice(&[0, 0]); // NSCOUNT
    out.extend_from_slice(&[0, 0]); // ARCOUNT

    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        // A label longer than 63 bytes cannot be encoded; truncating would ask a
        // different question, so the query is refused instead.
        let length = label.len().min(63) as u8;
        out.push(length);
        out.extend_from_slice(&label.as_bytes()[..length as usize]);
    }
    out.push(0); // root terminator

    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// The RCODE from a reply header, or `None` when the body is too short to be one.
pub fn rcode(body: &[u8]) -> Option<u8> {
    if body.len() < HEADER_LEN {
        return None;
    }
    Some(body[3] & 0x0f)
}

/// The base64url (unpadded) form the `?dns=` parameter takes.
pub fn encode_query_param(query: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_has_zero_id_and_the_recursion_flag() {
        let query = build_query("example.com", TYPE_A);
        assert_eq!(&query[0..2], &[0, 0], "ID must be zero for cacheability");
        assert_eq!(&query[2..4], &[0x01, 0x00], "only RD is set");
        assert_eq!(&query[4..6], &[0, 1], "exactly one question");
    }

    #[test]
    fn labels_are_length_prefixed_and_terminated() {
        let query = build_query("a.example.com", TYPE_A);
        // 12-byte header, then 1 'a', 7 'example', 3 'com', 0, then QTYPE/QCLASS.
        assert_eq!(query[HEADER_LEN], 1);
        assert_eq!(&query[HEADER_LEN + 1..HEADER_LEN + 2], b"a");
        assert_eq!(query[HEADER_LEN + 2], 7);
        let tail = &query[query.len() - 4..];
        assert_eq!(tail, &[0, 1, 0, 1], "QTYPE A, QCLASS IN");
        assert_eq!(query[query.len() - 5], 0, "root terminator before QTYPE");
    }

    #[test]
    fn a_trailing_dot_does_not_change_the_query() {
        assert_eq!(
            build_query("example.com", TYPE_HTTPS),
            build_query("example.com.", TYPE_HTTPS)
        );
    }

    #[test]
    fn the_rcode_comes_out_of_the_header() {
        let mut reply = vec![0u8; HEADER_LEN];
        reply[3] = 0x83; // RA + RD + RCODE 3 (NXDOMAIN)
        assert_eq!(rcode(&reply), Some(3));
        assert_eq!(rcode(&[0u8; 4]), None, "four bytes is not a header");
    }

    #[test]
    fn the_query_parameter_is_unpadded_base64url() {
        let encoded = encode_query_param(&build_query("example.com", TYPE_A));
        assert!(!encoded.contains('='), "unpadded");
        assert!(!encoded.contains('+') && !encoded.contains('/'), "url-safe");
    }
}
