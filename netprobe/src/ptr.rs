//! Reverse DNS: the PTR name a host publishes for its address.
//!
//! Last-resort naming. A device that runs neither mDNS nor NetBIOS often still
//! has a DHCP name in the local resolver, which is where this asks. Queries go
//! to the resolver from `/etc/resolv.conf` over an ordinary UDP socket.

/// One PTR query payload for `qname` (already the `in-addr.arpa` form).
pub fn query(qname: &str, transaction_id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + qname.len() + 6);
    out.extend_from_slice(&transaction_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR
    for label in qname.split('.').filter(|label| !label.is_empty()) {
        let length = label.len().min(63) as u8;
        out.push(length);
        out.extend_from_slice(&label.as_bytes()[..length as usize]);
    }
    out.push(0);
    out.extend_from_slice(&12u16.to_be_bytes()); // PTR
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

/// The PTR (or CNAME) targets in a response. Only responses are read.
pub fn names(response: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if response.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 {
        return out;
    }
    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut offset = 12;
    for _ in 0..questions {
        let Some((_, next)) = crate::passive::read_name(response, offset) else {
            return out;
        };
        offset = next + 4; // QTYPE + QCLASS
        if offset > response.len() {
            return out;
        }
    }
    for _ in 0..answers {
        let Some((_, next)) = crate::passive::read_name(response, offset) else {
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
        if rtype == 12 || rtype == 5 {
            if let Some((name, _)) = crate::passive::read_name(response, rdata) {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                if acceptable(&name) && !out.contains(&name) {
                    out.push(name);
                    if out.len() >= 4 {
                        break;
                    }
                }
            }
        }
        offset = end;
    }
    out
}

fn read_u16(msg: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *msg.get(offset)?,
        *msg.get(offset + 1)?,
    ]))
}

fn acceptable(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.ends_with(".arpa") {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels
        .iter()
        .any(|label| label.is_empty() || label.len() > 63 || label.starts_with('_'))
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ptr_query_asks_for_the_reverse_name() {
        let q = query("12.1.168.192.in-addr.arpa", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00], "RD set");
        assert_eq!(&q[4..6], &[0, 1], "one question");
        assert_eq!(&q[q.len() - 4..], &[0, 12, 0, 1], "QTYPE PTR, QCLASS IN");
    }

    fn response(target: &str) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
        // answer owner name: reuse the question owner (12.1.168.192.in-addr.arpa)
        for label in "12.1.168.192.in-addr.arpa".split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 60]); // PTR, IN, ttl
        let mut rdata = Vec::new();
        for label in target.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(&rdata);
        m
    }

    #[test]
    fn a_response_yields_the_ptr_name() {
        let msg = response("linuxdevice02.local");
        assert_eq!(names(&msg), vec!["linuxdevice02.local"]);
    }

    #[test]
    fn service_and_reverse_names_are_not_host_names() {
        assert!(names(&response("_ipp._tcp.local")).is_empty());
        assert!(names(&response("1.168.192.in-addr.arpa")).is_empty());
    }

    #[test]
    fn a_query_is_not_a_name_source() {
        assert!(names(&query("12.1.168.192.in-addr.arpa", 1)).is_empty());
    }
}
