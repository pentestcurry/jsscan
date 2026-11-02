//! NetBIOS Name Service node-status (NBSTAT, UDP 137).
//!
//! A Windows or Samba host answers a node-status query with every name it has
//! registered, which is the cheapest way to learn a machine name on a segment
//! where mDNS is quiet. Only responses are read: the name in a query belongs to
//! the host being asked about, not the sender.

/// How many names one host may contribute.
const MAX_NAMES: usize = 8;

/// The encoded wildcard name at the head of a node-status query:
/// `*` followed by fifteen NUL bytes, split into nibbles and offset by `'A'`.
const WILDCARD: &[u8; 32] = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// One NBSTAT query payload. The caller wraps it in UDP/IPv4.
pub fn query(transaction_id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(50);
    out.extend_from_slice(&transaction_id.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // flags: query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.push(32); // length of the second-level encoding
    out.extend_from_slice(WILDCARD);
    out.push(0); // root terminator
    out.extend_from_slice(&0x0021u16.to_be_bytes()); // NBSTAT
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // IN
    out
}

/// The machine names in a node-status response. Workstation (`0x00`) and file
/// server (`0x20`) names only: those are the host, not its workgroup or the
/// browser master.
pub fn names(response: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if response.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 {
        return out; // a query, not a response
    }
    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut offset = 12;
    for _ in 0..questions {
        let Some(next) = skip_name(response, offset) else {
            return out;
        };
        offset = next + 4;
        if offset > response.len() {
            return out;
        }
    }

    for _ in 0..answers {
        let Some(next) = skip_name(response, offset) else {
            return out;
        };
        offset = next;
        let Some(rtype) = read_u16(response, offset) else {
            return out;
        };
        let Some(rdlen) = read_u16(response, offset + 8).map(|n| n as usize) else {
            return out;
        };
        let Some(rdata) = offset.checked_add(10) else {
            return out;
        };
        let Some(end) = rdata.checked_add(rdlen) else {
            return out;
        };
        if end > response.len() {
            return out;
        }
        if rtype == 0x0021 && rdlen > 1 {
            let count = response[rdata] as usize;
            for index in 0..count {
                let start = rdata + 1 + index * 18;
                let stop = start + 18;
                if stop > end {
                    break;
                }
                let suffix = response[start + 15];
                if suffix != 0x00 && suffix != 0x20 {
                    continue;
                }
                // The high bit of the entry flags marks a group name: a
                // workgroup or domain, not this machine.
                let flags = u16::from_be_bytes([response[start + 16], response[start + 17]]);
                if flags & 0x8000 != 0 {
                    continue;
                }
                let label = String::from_utf8_lossy(&response[start..start + 15]);
                let name = label.trim_end_matches([' ', '\0']).trim();
                if acceptable(name) && !out.iter().any(|known| known == name) {
                    out.push(name.to_string());
                    if out.len() >= MAX_NAMES {
                        return out;
                    }
                }
            }
        }
        offset = end;
    }
    out
}

/// Skip a (possibly compressed) NetBIOS name and return the offset after it.
fn skip_name(msg: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *msg.get(offset)?;
        if length & 0xC0 == 0xC0 {
            return Some(offset + 2);
        }
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xC0 != 0 {
            return None;
        }
        offset += 1 + length as usize;
        if offset > msg.len() {
            return None;
        }
    }
}

fn read_u16(msg: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *msg.get(offset)?,
        *msg.get(offset + 1)?,
    ]))
}

/// A name worth showing: printable, not the browser master or a wildcard.
fn acceptable(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if name == "*" || name.eq_ignore_ascii_case("__MSBROWSE__") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("__msbrowse__") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'$')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_asks_for_the_wildcard_node_status() {
        let q = query(0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34], "transaction id is carried");
        assert_eq!(&q[2..4], &[0, 0], "flags must be a query");
        assert_eq!(&q[4..6], &[0, 1], "exactly one question");
        assert_eq!(q[12], 32, "one second-level encoded name");
        assert_eq!(&q[13..15], b"CK", "`*` + NULs encodes as CK...");
        assert_eq!(
            &q[q.len() - 4..],
            &[0, 0x21, 0, 1],
            "QTYPE NBSTAT, QCLASS IN"
        );
    }

    fn response(entries: &[(&[u8; 15], u8, u16)]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0x12, 0x34, 0x84, 0x00]); // response
        m.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]); // QD=0, AN=1
        m.push(32);
        m.extend_from_slice(WILDCARD);
        m.push(0);
        m.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]); // type, class, ttl
        let rdlen = 1 + entries.len() * 18;
        m.extend_from_slice(&(rdlen as u16).to_be_bytes());
        m.push(entries.len() as u8);
        for (name, suffix, flags) in entries {
            m.extend_from_slice(*name);
            m.push(*suffix);
            m.extend_from_slice(&flags.to_be_bytes());
        }
        m
    }

    fn padded(text: &str) -> [u8; 15] {
        let mut out = [b' '; 15];
        out[..text.len()].copy_from_slice(text.as_bytes());
        out
    }

    #[test]
    fn a_node_status_response_yields_the_machine_name() {
        let pairs = [padded("WORKSTATION-1"), padded("FS-01")];
        let msg = response(&[(&pairs[0], 0x00, 0x4400), (&pairs[1], 0x20, 0x4400)]);
        assert_eq!(names(msg.as_slice()), vec!["WORKSTATION-1", "FS-01"]);
    }

    #[test]
    fn a_query_is_not_a_name_source() {
        let q = query(1);
        assert!(names(&q).is_empty());
    }

    #[test]
    fn workgroup_and_browser_master_names_are_ignored() {
        let group = padded("WORKGROUP");
        let browser = padded("__MSBROWSE__");
        let msg = response(&[(&group, 0x1e, 0x8400), (&browser, 0x01, 0x8400)]);
        assert!(names(&msg).is_empty());
    }

    #[test]
    fn a_group_name_is_ignored_even_with_a_machine_suffix() {
        let group = padded("WORKGROUP");
        let host = padded("WINDOWS-HOST");
        let msg = response(&[(&group, 0x00, 0x8400), (&host, 0x00, 0x4400)]);
        assert_eq!(names(msg.as_slice()), vec!["WINDOWS-HOST"]);
    }

    #[test]
    fn a_truncated_response_yields_nothing_rather_than_garbage() {
        let one = [padded("HOST")];
        let mut msg = response(&[(&one[0], 0x00, 0x4400)]);
        msg.truncate(msg.len() - 6);
        assert!(names(&msg).is_empty());
    }
}
