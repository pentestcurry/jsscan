//! The outbound guard: connect to public addresses only.
//!
//! Ported from `internal/netguard`. This is the SSRF control, so the rules are
//! reproduced as a list rather than approximated: a host is refused when **any** of
//! its answers is non-public, and the connection is then made to an address this
//! module resolved, never to a name — a second lookup cannot rebind the socket.
//!
//! Two behaviours are deliberate and easy to "simplify" wrongly:
//!
//! - **All-or-nothing resolution.** A host that answers one public and one private
//!   address is refused entirely; filtering out the bad answer and dialling the good
//!   one would let a rebinding attack succeed by timing.
//! - **Sequential dialling, first success wins.** No happy-eyeballs, no dual-stack
//!   racing: the address that answers is the one the policy approved, in order.
//!
//! Not ported: the `Resolve` entry point for the out-of-process renderer (it is the
//! same policy, and it lands with the render module).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Prefixes that are not global unicast even though `Ipv4Addr::is_private` says
/// otherwise: this-network (0.0.0.0/8 — Linux treats any 0.0.0.x destination as
/// local, so an `A 0.0.0.1` answer would reach the operator's own loopback
/// services), CGNAT, the documentation ranges, benchmarking, 192.88.99.0/24 and
/// the reserved block.
const BLOCKED_V4: [([u8; 4], u8); 9] = [
    ([0, 0, 0, 0], 8),       // 0.0.0.0/8 this-network
    ([100, 64, 0, 0], 10),   // 100.64.0.0/10 CGNAT
    ([192, 0, 0, 0], 24),    // 192.0.0.0/24
    ([192, 0, 2, 0], 24),    // 192.0.2.0/24 TEST-NET-1
    ([198, 18, 0, 0], 15),   // 198.18.0.0/15 benchmarking
    ([198, 51, 100, 0], 24), // 198.51.100.0/24 TEST-NET-2
    ([192, 88, 99, 0], 24),  // 192.88.99.0/24 6to4 relay anycast (deprecated)
    ([203, 0, 113, 0], 24),  // 203.0.113.0/24 TEST-NET-3
    ([240, 0, 0, 0], 4),     // 240.0.0.0/4 reserved
];

/// Is this address one we may connect to?
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let segments = v6.segments();
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            // fe80::/10 link-local
            if segments[0] & 0xffc0 == 0xfe80 {
                return false;
            }
            // fc00::/7 unique-local
            if segments[0] & 0xfe00 == 0xfc00 {
                return false;
            }
            // 2001:db8::/32 documentation
            if segments[0] == 0x2001 && segments[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
        return false;
    }
    if ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    for (network, bits) in BLOCKED_V4 {
        if in_prefix(ip.octets(), network, bits) {
            return false;
        }
    }
    true
}

fn in_prefix(address: [u8; 4], network: [u8; 4], bits: u8) -> bool {
    let mask = if bits == 0 {
        0u32
    } else {
        u32::MAX << (32 - bits as u32)
    };
    let address = u32::from_be_bytes(address) & mask;
    let network = u32::from_be_bytes(network) & mask;
    address == network
}

/// Resolve a host and refuse it unless **every** answer is public.
pub fn resolve_public(host: &str) -> io::Result<Vec<IpAddr>> {
    let host = host.trim_end_matches('.');

    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked non-public address for {host}"),
            ));
        }
        return Ok(vec![ip]);
    }

    let mut addresses = Vec::new();
    for socket in (host, 0u16).to_socket_addrs()? {
        addresses.push(socket.ip());
    }
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no IP addresses for {host}"),
        ));
    }
    for address in &addresses {
        if !is_public(*address) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("blocked non-public address for {host}"),
            ));
        }
    }
    Ok(addresses)
}

/// Connect to `host:port`, dialling only addresses this module resolved.
///
/// Sequential, first success wins, 3-second timeout — the Go dialler's shape. No
/// second lookup happens here, which is the point: a name that resolved public at
/// check time cannot resolve private at connect time.
pub fn dial(host: &str, port: u16) -> io::Result<TcpStream> {
    let addresses = resolve_public(host)?;
    let timeout = Duration::from_secs(3);

    let mut last_error = None;
    for ip in addresses {
        let socket = SocketAddr::new(ip, port);
        match TcpStream::connect_timeout(&socket, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("no address to dial")))
}
