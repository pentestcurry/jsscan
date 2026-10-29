//! DNS message parsing: answers, compressed names, and the HTTPS RR's ECH flag.
//!
//! Ported from `internal/dns/ech.go`. Pure functions over a byte slice, so the
//! parser can be exercised without a resolver — which matters, because name
//! compression is where a DNS parser either follows a pointer correctly or loops
//! forever.
//!
//! The 32-jump budget is not defensive padding: a malicious or corrupt message can
//! point a name at itself, and without a bound the parse never returns. The Go code
//! has the same limit and the same error.

use std::sync::OnceLock;

/// One record from the answer section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub typ: u16,
    pub rdata: Vec<u8>,
}

/// The maximum number of compression pointers a single name may follow.
const MAX_JUMPS: usize = 32;
/// The SvcParamKey that carries an ECH config.
const SVC_ECH: u16 = 5;

/// Read the header, skip the question section, and return the answers with the RCODE.
pub fn parse_answers(msg: &[u8]) -> Result<(Vec<DnsAnswer>, u8), String> {
    if msg.len() < 12 {
        return Err("short DNS message".to_string());
    }
    let rcode = msg[3] & 0x0f;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qd {
        let (_, next) = parse_name(msg, offset)?;
        offset = next + 4; // QTYPE + QCLASS
        if offset > msg.len() {
            return Err("truncated question".to_string());
        }
    }

    let mut answers = Vec::with_capacity(an);
    for _ in 0..an {
        let (_, next) = parse_name(msg, offset)?;
        offset = next;
        if offset + 10 > msg.len() {
            return Err("truncated RR header".to_string());
        }
        let typ = u16::from_be_bytes([msg[offset], msg[offset + 1]]);
        offset += 8; // type(2) + class(2) + ttl(4)
        let rdlength = u16::from_be_bytes([msg[offset], msg[offset + 1]]) as usize;
        offset += 2;
        if offset + rdlength > msg.len() {
            return Err("truncated RR data".to_string());
        }
        answers.push(DnsAnswer {
            typ,
            rdata: msg[offset..offset + rdlength].to_vec(),
        });
        offset += rdlength;
    }

    Ok((answers, rcode))
}

/// Read a possibly compressed name, returning it and the offset **after the name in
/// its original position** (not after the pointer target).
pub fn parse_name(msg: &[u8], mut offset: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;

    for _ in 0..MAX_JUMPS {
        if offset >= msg.len() {
            return Err("name out of range".to_string());
        }
        let length = msg[offset];
        if length == 0 {
            offset += 1;
            if next.is_none() {
                next = Some(offset);
            }
            return Ok((labels.join("."), next.unwrap_or(offset)));
        }
        if length & 0xc0 == 0xc0 {
            if offset + 1 >= msg.len() {
                return Err("truncated name pointer".to_string());
            }
            let pointer = (((msg[offset] & 0x3f) as usize) << 8) | msg[offset + 1] as usize;
            if next.is_none() {
                next = Some(offset + 2);
            }
            offset = pointer;
            continue;
        }
        let length = length as usize;
        if length > 63 || offset + 1 + length > msg.len() {
            return Err("invalid label".to_string());
        }
        labels.push(String::from_utf8_lossy(&msg[offset + 1..offset + 1 + length]).into_owned());
        offset += 1 + length;
    }

    Err("name compression loop".to_string())
}

/// Does an HTTPS RR's RDATA carry an `ech` SvcParam (key 5)?
///
/// Layout: priority (2 bytes), target name (labels then a zero), then SvcParams as
/// `key, length, value`.
pub fn https_has_ech(rdata: &[u8]) -> bool {
    if rdata.len() < 3 {
        return false;
    }
    let mut offset = 2; // priority
    loop {
        if offset >= rdata.len() {
            break;
        }
        let length = rdata[offset] as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 || offset + length > rdata.len() {
            return false;
        }
        offset += length;
    }
    while offset + 4 <= rdata.len() {
        let key = u16::from_be_bytes([rdata[offset], rdata[offset + 1]]);
        let value_length = u16::from_be_bytes([rdata[offset + 2], rdata[offset + 3]]) as usize;
        offset += 4;
        if offset + value_length > rdata.len() {
            return false;
        }
        if key == SVC_ECH {
            return true;
        }
        offset += value_length;
    }
    false
}

/// A DNS over HTTPS endpoint this client will ask.
pub fn default_doh_endpoints() -> &'static [&'static str] {
    static ENDPOINTS: OnceLock<Vec<&'static str>> = OnceLock::new();
    ENDPOINTS.get_or_init(|| {
        vec![
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header with the given RCODE and counts.
    fn header(rcode: u8, qd: u16, an: u16) -> Vec<u8> {
        let mut out = vec![0u8; 12];
        out[2] = 0x81;
        out[3] = 0x80 | (rcode & 0x0f);
        out[4..6].copy_from_slice(&qd.to_be_bytes());
        out[6..8].copy_from_slice(&an.to_be_bytes());
        out
    }

    #[test]
    fn an_empty_answer_section_still_reports_the_rcode() {
        let msg = header(3, 0, 0);
        let (answers, rcode) = parse_answers(&msg).expect("parse");
        assert!(answers.is_empty());
        assert_eq!(rcode, 3, "NXDOMAIN comes from the header");
    }

    #[test]
    fn a_compressed_name_follows_the_pointer() {
        // Question name at 12: 7example3com0, then the answer name is a pointer to 12.
        let mut msg = header(0, 1, 0);
        msg.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        let (name, next) = parse_name(&msg, 12).expect("name");
        assert_eq!(name, "example.com");
        assert_eq!(
            next,
            12 + 13,
            "offset lands after the name, not after a pointer"
        );
    }

    #[test]
    fn a_self_referencing_pointer_is_refused() {
        // A pointer at offset 12 that points back at 12 — the loop the budget exists for.
        let mut msg = vec![0u8; 14];
        msg[12] = 0xc0;
        msg[13] = 12;
        assert_eq!(
            parse_name(&msg, 12),
            Err("name compression loop".to_string())
        );
    }

    #[test]
    fn an_https_rr_with_the_ech_param_is_detected() {
        // priority 0, target = root, then SvcParam key 5, length 2, two bytes.
        let rdata = [0, 0, 0, 0, 5, 0, 2, 0xaa, 0xbb];
        assert!(https_has_ech(&rdata));
    }

    #[test]
    fn an_https_rr_without_the_ech_param_is_not() {
        // priority 0, target root, then SvcParam key 1 (alpn), length 0.
        let rdata = [0, 0, 0, 0, 1, 0, 0];
        assert!(!https_has_ech(&rdata));
        assert!(
            !https_has_ech(&[0, 0]),
            "shorter than priority + terminator"
        );
    }
}
