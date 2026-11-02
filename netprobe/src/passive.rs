//! Passive frame interpretation. Nothing here sends a packet: given a frame
//! captured from the interface, it says which device on the segment it reveals
//! and through which protocol, so the UI can show the evidence trail.

use pnet::packet::arp::{ArpOperations, ArpPacket};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use pnet::packet::udp::UdpPacket;
use pnet::packet::Packet;
use pnet::util::MacAddr;
use std::net::Ipv4Addr;

#[derive(Debug, PartialEq)]
pub struct Observation {
    pub ip: Ipv4Addr,
    pub mac: Option<MacAddr>,
    pub source: &'static str,
    pub ttl: u8,
    pub hostnames: Vec<String>,
    /// Facts the device published: `mdns:model=...`, `dhcp:vendor_class=...`.
    pub identity: Vec<String>,
}

/// How many names one device may report. A chatty mDNS responder can list every
/// service it offers; the UI needs the host, not the catalogue.
const MAX_NAMES: usize = 8;

#[derive(Debug, PartialEq)]
pub struct TcpReply {
    pub from: Ipv4Addr,
    pub port: u16,
    pub ttl: u8,
    pub state: &'static str,
}

/// parse_frame returns the device evidence carried by one captured frame, or
/// None when the frame says nothing about a host (other ethertypes, or a source
/// outside the requested prefix).
pub fn parse_frame(frame: &[u8], in_scope: impl Fn(Ipv4Addr) -> bool) -> Option<Observation> {
    let eth = EthernetPacket::new(frame)?;
    match eth.get_ethertype() {
        EtherTypes::Arp => {
            let arp = ArpPacket::new(eth.payload())?;
            let op = arp.get_operation();
            if op != ArpOperations::Request && op != ArpOperations::Reply {
                return None;
            }
            let ip = arp.get_sender_proto_addr();
            if !in_scope(ip) {
                return None;
            }
            Some(Observation {
                ip,
                mac: Some(arp.get_sender_hw_addr()),
                source: "passive-arp",
                ttl: 0,
                hostnames: Vec::new(),
                identity: Vec::new(),
            })
        }
        EtherTypes::Ipv4 => {
            let ip = Ipv4Packet::new(eth.payload())?;
            let src = ip.get_source();
            if !in_scope(src) {
                return None;
            }
            let ttl = ip.get_ttl();
            let mut hostnames = Vec::new();
            let mut identity = Vec::new();
            let source = match ip.get_next_level_protocol() {
                IpNextHeaderProtocols::Udp => {
                    let udp = UdpPacket::new(ip.payload())?;
                    let (sp, dp) = (udp.get_source(), udp.get_destination());
                    // mDNS and LLMNR carry the responder's own names in a DNS
                    // response. Only responses are read: the name in a query is
                    // the host being asked about, not the sender.
                    if matches!(sp, 5353 | 5355) || matches!(dp, 5353 | 5355) {
                        hostnames = dns_response_names(udp.payload());
                        identity = dns_txt_records(udp.payload())
                            .into_iter()
                            .map(|fact| format!("mdns:{fact}"))
                            .collect();
                    } else if sp == 137 || dp == 137 {
                        hostnames = crate::nbns::names(udp.payload());
                    } else if matches!(sp, 67 | 68) || matches!(dp, 67 | 68) {
                        let (hostname, facts) = dhcp_options(udp.payload());
                        hostnames = hostname.into_iter().collect();
                        identity = facts
                            .into_iter()
                            .map(|fact| format!("dhcp:{fact}"))
                            .collect();
                    }
                    match (sp, dp) {
                        (5353, _) | (_, 5353) => "mdns",
                        (1900, _) | (_, 1900) => "ssdp",
                        (137, _) | (_, 137) | (138, _) | (_, 138) => "nbns",
                        (5355, _) | (_, 5355) => "llmnr",
                        (67, _) | (_, 67) | (68, _) | (_, 68) => "dhcp",
                        _ => "udp",
                    }
                }
                IpNextHeaderProtocols::Tcp => "tcp",
                IpNextHeaderProtocols::Icmp => "icmp",
                _ => "ip",
            };
            Some(Observation {
                ip: src,
                mac: None,
                source,
                ttl,
                hostnames,
                identity,
            })
        }
        _ => None,
    }
}

/// The names a DNS response advertises for its sender. Compression pointers are
/// followed; a malformed message yields no names rather than a partial guess.
fn dns_response_names(msg: &[u8]) -> Vec<String> {
    let Some(raw) = dns_response_names_raw(msg) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for name in raw {
        let name = name.trim_matches('.').to_ascii_lowercase();
        if acceptable_hostname(&name) && !out.contains(&name) {
            out.push(name);
            if out.len() >= MAX_NAMES {
                break;
            }
        }
    }
    out
}

fn dns_response_names_raw(msg: &[u8]) -> Option<Vec<String>> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Some(Vec::new()); // a query, not a response
    }
    let questions = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let answers = u16::from_be_bytes([msg[6], msg[7]]) as usize;

    let mut names = Vec::new();
    let mut offset = 12;
    for _ in 0..questions {
        let (_, next) = read_name(msg, offset)?;
        offset = next.checked_add(4)?; // QTYPE + QCLASS
        if offset > msg.len() {
            return None;
        }
    }
    for _ in 0..answers {
        let (owner, next) = read_name(msg, offset)?;
        offset = next;
        let rtype = u16::from_be_bytes([*msg.get(offset)?, *msg.get(offset + 1)?]);
        let rdlen = u16::from_be_bytes([*msg.get(offset + 8)?, *msg.get(offset + 9)?]) as usize;
        let rdata = offset.checked_add(10)?;
        let end = rdata.checked_add(rdlen)?;
        if end > msg.len() {
            return None;
        }
        match rtype {
            1 | 28 => names.push(owner), // A / AAAA: the owner is the host
            5 | 12 => {
                if let Some((target, _)) = read_name(msg, rdata) {
                    names.push(target); // CNAME / PTR target
                }
            }
            33 if rdlen >= 6 => {
                if let Some((target, _)) = read_name(msg, rdata + 6) {
                    names.push(target); // SRV target
                }
            }
            _ => {}
        }
        offset = end;
    }
    Some(names)
}

/// The hostname a DHCP client asks the server to register (option 12) and the
/// fingerprint options a client publishes before it has an address: the
/// parameter request list (55), vendor class (60) and client identifier (61).
/// Only BOOTREQUEST is read: in a reply the values belong to the client being
/// answered, not to the sender.
fn dhcp_options(payload: &[u8]) -> (Option<String>, Vec<String>) {
    const BOOTP_FIXED: usize = 236;
    const DHCP_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
    if payload.len() < BOOTP_FIXED + 4 || payload[BOOTP_FIXED..BOOTP_FIXED + 4] != DHCP_COOKIE {
        return (None, Vec::new());
    }
    if payload[0] != 1 {
        return (None, Vec::new()); // BOOTREQUEST only
    }
    let mut hostname = None;
    let mut facts = Vec::new();
    let mut offset = BOOTP_FIXED + 4;
    while offset < payload.len() {
        let code = payload[offset];
        offset += 1;
        match code {
            0 => continue, // pad
            255 => break,  // end
            _ => {}
        }
        let Some(length) = payload.get(offset).map(|value| *value as usize) else {
            break;
        };
        offset += 1;
        let Some(value) = payload.get(offset..offset + length) else {
            break;
        };
        offset += length;
        match code {
            12 => {
                let name = fact_text(value).to_ascii_lowercase();
                if acceptable_hostname(&name) {
                    hostname = Some(name);
                }
            }
            55 => {
                if !value.is_empty() {
                    let list: Vec<String> = value.iter().map(|byte| byte.to_string()).collect();
                    facts.push(format!("prl={}", list.join(",")));
                }
            }
            60 => {
                let vendor = fact_text(value);
                if !vendor.is_empty() {
                    facts.push(format!("vendor_class={vendor}"));
                }
            }
            61 => {
                if !value.is_empty() {
                    facts.push(format!("client_id={}", fact_hex(value)));
                }
            }
            _ => {}
        }
    }
    (hostname, facts)
}

/// A DHCP string fact: control characters and commas are replaced because the
/// store joins facts with commas.
fn fact_text(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .trim_matches('\0')
        .chars()
        .map(|ch| {
            if ch.is_control() || ch == ',' {
                ' '
            } else {
                ch
            }
        })
        .take(120)
        .collect::<String>()
        .trim()
        .to_string()
}

fn fact_hex(value: &[u8]) -> String {
    value
        .iter()
        .take(32)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// TXT records an mDNS/LLMNR responder advertises. The useful ones are
/// `key=value` facts (`model=`, `vendor=`, `fw=`); service descriptions and
/// free text are ignored.
fn dns_txt_records(msg: &[u8]) -> Vec<String> {
    let Some(raw) = dns_txt_raw(msg) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for text in raw {
        let text = text.trim();
        if text.is_empty() || !text.contains('=') || text.len() > 120 {
            continue;
        }
        let text = text.replace(',', ";");
        if !out.contains(&text) {
            out.push(text);
            if out.len() >= 8 {
                break;
            }
        }
    }
    out
}

fn dns_txt_raw(msg: &[u8]) -> Option<Vec<String>> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Some(Vec::new()); // a query, not a response
    }
    let questions = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let answers = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        let (_, next) = read_name(msg, offset)?;
        offset = next.checked_add(4)?;
        if offset > msg.len() {
            return None;
        }
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        let (_, next) = read_name(msg, offset)?;
        offset = next;
        let rtype = u16::from_be_bytes([*msg.get(offset)?, *msg.get(offset + 1)?]);
        let rdlen = u16::from_be_bytes([*msg.get(offset + 8)?, *msg.get(offset + 9)?]) as usize;
        let rdata = offset.checked_add(10)?;
        let end = rdata.checked_add(rdlen)?;
        if end > msg.len() {
            return None;
        }
        if rtype == 16 {
            // mDNS defines TXT as a list of character-strings, each a separate
            // key=value fact; do not concatenate them the way unicast TXT does.
            let mut cursor = rdata;
            while cursor < end {
                let length = *msg.get(cursor)? as usize;
                cursor += 1;
                if length == 0 || cursor + length > end {
                    break;
                }
                let text = String::from_utf8_lossy(&msg[cursor..cursor + length]).to_string();
                if !text.is_empty() {
                    out.push(text);
                }
                cursor += length;
            }
        }
        offset = end;
    }
    Some(out)
}

/// Read a (possibly compressed) DNS name. Returns the name and the offset just
/// past it in the original position, so callers can keep walking the message.
pub(crate) fn read_name(msg: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut after: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let length = *msg.get(offset)?;
        if length & 0xC0 == 0xC0 {
            let low = *msg.get(offset + 1)?;
            let target = (((length & 0x3F) as usize) << 8) | low as usize;
            if after.is_none() {
                after = Some(offset + 2);
            }
            offset = target;
            jumps += 1;
            if jumps > 16 || target >= msg.len() {
                return None;
            }
            continue;
        }
        if length & 0xC0 != 0 {
            return None; // reserved label form
        }
        if length == 0 {
            offset += 1;
            break;
        }
        let start = offset + 1;
        let end = start + length as usize;
        labels.push(String::from_utf8_lossy(msg.get(start..end)?).to_string());
        offset = end;
        if labels.len() > 32 {
            return None;
        }
    }
    Some((labels.join("."), after.unwrap_or(offset)))
}

/// A name worth showing: a host label, not a DNS-SD service type or a reverse
/// pointer. Underscores are allowed inside a label (NetBIOS/Windows names).
fn acceptable_hostname(name: &str) -> bool {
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

/// parse_arp_reply returns the MAC that answered an ARP request for want.
/// Routed mode needs this for one address only: the gateway.
pub fn parse_arp_reply(frame: &[u8], want: Ipv4Addr) -> Option<MacAddr> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    if arp.get_operation() != ArpOperations::Reply {
        return None;
    }
    if arp.get_sender_proto_addr() != want {
        return None;
    }
    Some(arp.get_sender_hw_addr())
}

/// parse_tcp_reply reports a TCP answer to one of our SYNs. A SYN-ACK means the
/// port is open; an RST means the host is alive and refused. Both are evidence.
pub fn parse_tcp_reply(frame: &[u8]) -> Option<TcpReply> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new(eth.payload())?;
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return None;
    }
    let tcp = TcpPacket::new(ip.payload())?;
    let flags = tcp.get_flags();
    let state = if flags & TcpFlags::RST != 0 {
        "closed"
    } else if flags & (TcpFlags::SYN | TcpFlags::ACK) == (TcpFlags::SYN | TcpFlags::ACK) {
        "open"
    } else {
        return None;
    };
    Some(TcpReply {
        from: ip.get_source(),
        port: tcp.get_source(),
        ttl: ip.get_ttl(),
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnet::packet::arp::MutableArpPacket;
    use pnet::packet::ethernet::{EtherType, MutableEthernetPacket};
    use pnet::packet::ipv4::MutableIpv4Packet;
    use pnet::packet::tcp::MutableTcpPacket;
    use pnet::packet::udp::MutableUdpPacket;

    const ETH: usize = 14;

    fn frame_with(ethertype: EtherType, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; ETH + payload.len()];
        {
            let mut eth = MutableEthernetPacket::new(&mut frame).unwrap();
            eth.set_destination(MacAddr::broadcast());
            eth.set_source(MacAddr::new(0x02, 0, 0, 0, 0, 1));
            eth.set_ethertype(ethertype);
        }
        frame[ETH..].copy_from_slice(payload);
        frame
    }

    #[test]
    fn arp_sender_is_a_device() {
        let mut buf = [0u8; 28];
        let mut arp = MutableArpPacket::new(&mut buf).unwrap();
        arp.set_operation(ArpOperations::Reply);
        arp.set_sender_hw_addr(MacAddr::new(0x02, 0, 0, 0, 0, 9));
        arp.set_sender_proto_addr(Ipv4Addr::new(192, 168, 1, 9));
        let frame = frame_with(EtherTypes::Arp, &buf);

        let obs = parse_frame(&frame, |ip| ip.octets()[0] == 192).expect("observation");
        assert_eq!(obs.ip, Ipv4Addr::new(192, 168, 1, 9));
        assert_eq!(obs.mac, Some(MacAddr::new(0x02, 0, 0, 0, 0, 9)));
        assert_eq!(obs.source, "passive-arp");
    }

    #[test]
    fn out_of_scope_sources_are_ignored() {
        let mut buf = [0u8; 28];
        let mut arp = MutableArpPacket::new(&mut buf).unwrap();
        arp.set_operation(ArpOperations::Request);
        arp.set_sender_proto_addr(Ipv4Addr::new(10, 9, 9, 9));
        let frame = frame_with(EtherTypes::Arp, &buf);
        assert!(parse_frame(&frame, |ip| ip.octets()[0] == 192).is_none());
    }

    #[test]
    fn mdns_is_named_from_its_port() {
        let mut udp_buf = [0u8; 8];
        {
            let mut udp = MutableUdpPacket::new(&mut udp_buf).unwrap();
            udp.set_source(5353);
            udp.set_destination(5353);
        }
        let mut ip_buf = [0u8; 20 + 8];
        {
            let mut ip = MutableIpv4Packet::new(&mut ip_buf).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length(28);
            ip.set_ttl(64);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
            ip.set_source(Ipv4Addr::new(192, 168, 1, 20));
            ip.set_payload(&udp_buf);
        }
        let frame = frame_with(EtherTypes::Ipv4, &ip_buf);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.source, "mdns");
        assert_eq!(obs.ttl, 64);
        assert_eq!(obs.mac, None);
    }

    #[test]
    fn syn_ack_means_open_and_rst_means_closed() {
        for (flags, want) in [
            (TcpFlags::SYN | TcpFlags::ACK, "open"),
            (TcpFlags::RST, "closed"),
        ] {
            let mut tcp_buf = [0u8; 20];
            {
                let mut tcp = MutableTcpPacket::new(&mut tcp_buf).unwrap();
                tcp.set_source(443);
                tcp.set_data_offset(5);
                tcp.set_flags(flags);
            }
            let mut ip_buf = [0u8; 40];
            {
                let mut ip = MutableIpv4Packet::new(&mut ip_buf).unwrap();
                ip.set_version(4);
                ip.set_header_length(5);
                ip.set_total_length(40);
                ip.set_ttl(64);
                ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
                ip.set_source(Ipv4Addr::new(192, 168, 1, 20));
                ip.set_payload(&tcp_buf);
            }
            let frame = frame_with(EtherTypes::Ipv4, &ip_buf);
            let reply = parse_tcp_reply(&frame).expect("reply");
            assert_eq!(reply.port, 443);
            assert_eq!(reply.state, want);
        }
    }

    #[test]
    fn a_plain_syn_is_not_a_reply() {
        let mut tcp_buf = [0u8; 20];
        {
            let mut tcp = MutableTcpPacket::new(&mut tcp_buf).unwrap();
            tcp.set_source(443);
            tcp.set_data_offset(5);
            tcp.set_flags(TcpFlags::SYN);
        }
        let mut ip_buf = [0u8; 40];
        {
            let mut ip = MutableIpv4Packet::new(&mut ip_buf).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length(40);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
            ip.set_payload(&tcp_buf);
        }
        let frame = frame_with(EtherTypes::Ipv4, &ip_buf);
        assert!(parse_tcp_reply(&frame).is_none());
    }

    fn dns_response(question: &str, answer_name: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0, 0, 0x84, 0x00]); // ID 0, QR + AA
        m.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        m.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        m.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        for label in question.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        m.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        for label in answer_name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&120u32.to_be_bytes());
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(rdata);
        m
    }

    fn udp_frame(src: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp_buf = vec![0u8; 8 + payload.len()];
        {
            let mut udp = MutableUdpPacket::new(&mut udp_buf).unwrap();
            udp.set_source(sport);
            udp.set_destination(dport);
            udp.set_length((8 + payload.len()) as u16);
            udp.set_payload(payload);
        }
        let mut ip_buf = vec![0u8; 20 + udp_buf.len()];
        {
            let mut ip = MutableIpv4Packet::new(&mut ip_buf).unwrap();
            ip.set_version(4);
            ip.set_header_length(5);
            ip.set_total_length((20 + udp_buf.len()) as u16);
            ip.set_ttl(64);
            ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
            ip.set_source(src);
            ip.set_payload(&udp_buf);
        }
        frame_with(EtherTypes::Ipv4, &ip_buf)
    }

    #[test]
    fn mdns_response_names_the_responder() {
        let payload = dns_response("printer.local", "printer.local", 1, &[192, 168, 1, 20]);
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 20), 5353, 5353, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.hostnames, vec!["printer.local".to_string()]);
    }

    #[test]
    fn llmnr_response_gives_the_short_name() {
        let payload = dns_response("desktop", "desktop", 1, &[192, 168, 1, 30]);
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 30), 5355, 5355, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.hostnames, vec!["desktop".to_string()]);
    }

    #[test]
    fn a_query_never_names_the_sender() {
        let mut payload = dns_response("router.local", "router.local", 1, &[192, 168, 1, 1]);
        payload[2] &= 0x7f; // clear QR: this is a query
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 40), 5353, 5353, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert!(obs.hostnames.is_empty());
    }

    fn nbstat_response(name: &str) -> Vec<u8> {
        let mut m = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        m.push(32);
        m.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        m.push(0);
        m.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&19u16.to_be_bytes());
        m.push(1);
        let mut padded = [b' '; 15];
        padded[..name.len()].copy_from_slice(name.as_bytes());
        m.extend_from_slice(&padded);
        m.push(0x00);
        m.extend_from_slice(&[0x44, 0]);
        m
    }

    #[test]
    fn nbns_response_names_the_host() {
        let payload = nbstat_response("WORKSTATION-1");
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 50), 137, 137, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.source, "nbns");
        assert_eq!(obs.hostnames, vec!["WORKSTATION-1".to_string()]);
    }

    fn dhcp_request(hostname: &str) -> Vec<u8> {
        let mut m = vec![0u8; 236];
        m[0] = 1; // BOOTREQUEST
        m.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        m.push(0); // pad
        m.push(12); // hostname
        m.push(hostname.len() as u8);
        m.extend_from_slice(hostname.as_bytes());
        m.push(255); // end
        m
    }

    #[test]
    fn dhcp_option_12_names_the_client() {
        let frame = udp_frame(
            Ipv4Addr::new(192, 168, 1, 60),
            68,
            67,
            &dhcp_request("living-room-tv"),
        );
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.source, "dhcp");
        assert_eq!(obs.hostnames, vec!["living-room-tv".to_string()]);
    }

    fn dhcp_fingerprint() -> Vec<u8> {
        let mut m = vec![0u8; 236];
        m[0] = 1; // BOOTREQUEST
        m.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        m.push(12);
        m.push(4);
        m.extend_from_slice(b"host");
        m.push(55);
        m.push(4);
        m.extend_from_slice(&[1, 3, 6, 15]);
        let vendor = b"MSFT 5.0";
        m.push(60);
        m.push(vendor.len() as u8);
        m.extend_from_slice(vendor);
        m.push(61);
        m.push(3);
        m.extend_from_slice(&[0x01, 0xaa, 0xbb]);
        m.push(255);
        m
    }

    #[test]
    fn dhcp_fingerprint_options_are_kept_as_identity() {
        let frame = udp_frame(
            Ipv4Addr::new(192, 168, 1, 61),
            68,
            67,
            &dhcp_fingerprint(),
        );
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert_eq!(obs.hostnames, vec!["host".to_string()]);
        assert!(
            obs.identity
                .iter()
                .any(|fact| fact == "dhcp:vendor_class=MSFT 5.0"),
            "{:?}",
            obs.identity
        );
        assert!(
            obs.identity.iter().any(|fact| fact == "dhcp:client_id=01aabb"),
            "{:?}",
            obs.identity
        );
        assert!(
            obs.identity.iter().any(|fact| fact == "dhcp:prl=1,3,6,15"),
            "{:?}",
            obs.identity
        );
    }

    #[test]
    fn mdns_txt_records_become_identity_facts() {
        let mut txt = Vec::new();
        for part in ["model=Printer 9000", "vendor=Acme"] {
            txt.push(part.len() as u8);
            txt.extend_from_slice(part.as_bytes());
        }
        let payload = dns_response("printer.local", "printer.local", 16, &txt);
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 20), 5353, 5353, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert!(
            obs.identity
                .iter()
                .any(|fact| fact == "mdns:model=Printer 9000"),
            "{:?}",
            obs.identity
        );
        assert!(
            obs.identity.iter().any(|fact| fact == "mdns:vendor=Acme"),
            "{:?}",
            obs.identity
        );
    }

    #[test]
    fn a_dhcp_reply_names_the_client_it_answers_not_the_relay() {
        let mut payload = dhcp_request("server-side-name");
        payload[0] = 2; // BOOTREPLY
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 1), 67, 68, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert!(obs.hostnames.is_empty());
    }

    #[test]
    fn service_types_are_not_hostnames() {
        let mut rdata = Vec::new();
        for label in "_services._dns-sd._udp.local".split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        let payload = dns_response("_services._dns-sd._udp.local", "printer.local", 12, &rdata);
        let frame = udp_frame(Ipv4Addr::new(192, 168, 1, 20), 5353, 5353, &payload);
        let obs = parse_frame(&frame, |_| true).expect("observation");
        assert!(obs.hostnames.is_empty(), "got {:?}", obs.hostnames);
    }
}
