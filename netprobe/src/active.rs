//! Packet crafting and pacing. Every frame is built by hand so the tool sends
//! exactly one packet per question: one ARP request per address, one SYN per
//! (host, port). Nothing is retried, and the pacer bounds the whole run.

use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, MutableEthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::MutableIpv4Packet;
use pnet::packet::tcp::{ipv4_checksum, MutableTcpPacket, TcpFlags};
use pnet::packet::udp::{ipv4_checksum as udp_checksum, MutableUdpPacket};
use pnet::util::MacAddr;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

const ETH_HDR: usize = 14;
const ARP_LEN: usize = 28;
const IPV4_HDR: usize = 20;
const TCP_HDR: usize = 20;
const UDP_HDR: usize = 8;

/// Pacer enforces a global packets-per-second rate with bounded jitter. Jitter
/// is deliberately not cryptographic: it exists to avoid a perfectly regular
/// cadence, not to hide the traffic.
pub struct Pacer {
    interval: Duration,
    jitter: Duration,
    next: Instant,
    state: u64,
}

impl Pacer {
    pub fn new(pps: f64, jitter_ms: u64, seed: u64) -> Pacer {
        let pps = if pps <= 0.0 { 1.0 } else { pps };
        Pacer {
            interval: Duration::from_secs_f64(1.0 / pps),
            jitter: Duration::from_millis(jitter_ms),
            next: Instant::now(),
            state: seed | 1,
        }
    }

    fn rand(&mut self) -> u64 {
        // xorshift64
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    pub fn wait(&mut self) {
        let now = Instant::now();
        if self.next > now {
            thread::sleep(self.next - now);
        }
        let bound = self.jitter.as_millis() as u64;
        let extra = if bound == 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(self.rand() % (bound + 1))
        };
        self.next = Instant::now() + self.interval + extra;
    }
}

/// arp_request builds "who has target? tell sender" as one Ethernet frame.
pub fn arp_request(mac: MacAddr, sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut arp_buf = [0u8; ARP_LEN];
    {
        let mut arp = MutableArpPacket::new(&mut arp_buf).expect("arp buffer sized");
        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
        arp.set_protocol_type(EtherTypes::Ipv4);
        arp.set_hw_addr_len(6);
        arp.set_proto_addr_len(4);
        arp.set_operation(ArpOperations::Request);
        arp.set_sender_hw_addr(mac);
        arp.set_sender_proto_addr(sender);
        arp.set_target_hw_addr(MacAddr::zero());
        arp.set_target_proto_addr(target);
    }
    let mut frame = vec![0u8; ETH_HDR + ARP_LEN];
    {
        let mut eth = MutableEthernetPacket::new(&mut frame).expect("eth buffer sized");
        eth.set_destination(MacAddr::broadcast());
        eth.set_source(mac);
        eth.set_ethertype(EtherTypes::Arp);
    }
    frame[ETH_HDR..].copy_from_slice(&arp_buf);
    frame
}

/// syn builds one Ethernet/IPv4/TCP SYN to dst_mac. The peer's MAC must come
/// from an ARP reply: sending to the broadcast address would probe every port
/// on every device at once.
pub fn syn(
    mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    let mut tcp_buf = [0u8; TCP_HDR];
    {
        let mut tcp = MutableTcpPacket::new(&mut tcp_buf).expect("tcp buffer sized");
        tcp.set_source(src_port);
        tcp.set_destination(dst_port);
        tcp.set_sequence(seq);
        tcp.set_data_offset(5);
        tcp.set_flags(TcpFlags::SYN);
        tcp.set_window(64240);
        let checksum = ipv4_checksum(&tcp.to_immutable(), &src_ip, &dst_ip);
        tcp.set_checksum(checksum);
    }

    let mut ip_buf = [0u8; IPV4_HDR + TCP_HDR];
    {
        let mut ip = MutableIpv4Packet::new(&mut ip_buf).expect("ipv4 buffer sized");
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length((IPV4_HDR + TCP_HDR) as u16);
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(src_ip);
        ip.set_destination(dst_ip);
        ip.set_payload(&tcp_buf);
        let checksum = pnet::packet::ipv4::checksum(&ip.to_immutable());
        ip.set_checksum(checksum);
    }

    let mut frame = vec![0u8; ETH_HDR + IPV4_HDR + TCP_HDR];
    {
        let mut eth = MutableEthernetPacket::new(&mut frame).expect("eth buffer sized");
        eth.set_destination(dst_mac);
        eth.set_source(mac);
        eth.set_ethertype(EtherTypes::Ipv4);
    }
    frame[ETH_HDR..].copy_from_slice(&ip_buf);
    frame
}

/// nbstat builds one Ethernet/IPv4/UDP node-status query to a host whose MAC is
/// already known. Link-local only: a node-status reply cannot cross a router.
pub fn nbstat(
    mac: MacAddr,
    dst_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    transaction_id: u16,
) -> Vec<u8> {
    let payload = crate::nbns::query(transaction_id);
    let udp_len = UDP_HDR + payload.len();
    let mut udp_buf = vec![0u8; udp_len];
    {
        let mut udp = MutableUdpPacket::new(&mut udp_buf).expect("udp buffer sized");
        udp.set_source(137);
        udp.set_destination(137);
        udp.set_length(udp_len as u16);
        udp.set_payload(&payload);
        let mut checksum = udp_checksum(&udp.to_immutable(), &src_ip, &dst_ip);
        if checksum == 0 {
            checksum = 0xffff;
        }
        udp.set_checksum(checksum);
    }

    let total = IPV4_HDR + udp_len;
    let mut ip_buf = vec![0u8; total];
    {
        let mut ip = MutableIpv4Packet::new(&mut ip_buf).expect("ipv4 buffer sized");
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(total as u16);
        ip.set_ttl(64);
        ip.set_next_level_protocol(IpNextHeaderProtocols::Udp);
        ip.set_source(src_ip);
        ip.set_destination(dst_ip);
        ip.set_payload(&udp_buf);
        let checksum = pnet::packet::ipv4::checksum(&ip.to_immutable());
        ip.set_checksum(checksum);
    }

    let mut frame = vec![0u8; ETH_HDR + total];
    {
        let mut eth = MutableEthernetPacket::new(&mut frame).expect("eth buffer sized");
        eth.set_destination(dst_mac);
        eth.set_source(mac);
        eth.set_ethertype(EtherTypes::Ipv4);
    }
    frame[ETH_HDR..].copy_from_slice(&ip_buf);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_request_is_one_correctly_sized_broadcast() {
        let mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let frame = arp_request(
            mac,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
        );
        assert_eq!(frame.len(), ETH_HDR + ARP_LEN);
        assert_eq!(&frame[0..6], &[0xff; 6], "ARP request must be broadcast");
        assert_eq!(&frame[12..14], &[0x08, 0x06], "ethertype must be ARP");
        // Operation field sits at ARP offset 6..8, i.e. frame offset 20..22.
        assert_eq!(&frame[20..22], &[0x00, 0x01], "operation must be request");
        // Target protocol address is the last four bytes.
        assert_eq!(&frame[frame.len() - 4..], &[192, 168, 1, 20]);
    }

    #[test]
    fn syn_sets_syn_only_and_sizes_headers() {
        let mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let dst = MacAddr::new(0x02, 0, 0, 0, 0, 2);
        let frame = syn(
            mac,
            dst,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
            40000,
            443,
            1,
        );
        assert_eq!(frame.len(), ETH_HDR + IPV4_HDR + TCP_HDR);
        assert_eq!(&frame[12..14], &[0x08, 0x00], "ethertype must be IPv4");
        assert_eq!(frame[23], 6, "IPv4 protocol must be TCP");
        // TCP flags are at TCP offset 13, i.e. frame offset 14+20+13.
        assert_eq!(frame[14 + 20 + 13], TcpFlags::SYN);
    }

    #[test]
    fn nbstat_is_a_unicast_udp_query_to_137() {
        let mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let dst = MacAddr::new(0x02, 0, 0, 0, 0, 2);
        let frame = nbstat(
            mac,
            dst,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
            0x1234,
        );
        assert_eq!(&frame[0..6], &[0x02, 0, 0, 0, 0, 2], "unicast to the host");
        assert_eq!(&frame[12..14], &[0x08, 0x00], "ethertype must be IPv4");
        assert_eq!(frame[23], 17, "IPv4 protocol must be UDP");
        let udp = ETH_HDR + IPV4_HDR;
        assert_eq!(&frame[udp..udp + 2], &[0, 137], "source port 137");
        assert_eq!(&frame[udp + 2..udp + 4], &[0, 137], "destination port 137");
        assert_eq!(
            &frame[frame.len() - 4..],
            &[0, 0x21, 0, 1],
            "NBSTAT question"
        );
    }

    #[test]
    fn pacer_keeps_a_floor_rate() {
        let mut pacer = Pacer::new(0.0, 0, 1);
        let start = Instant::now();
        pacer.wait();
        pacer.wait();
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "pps=0 must clamp to 1 pps"
        );
    }
}
