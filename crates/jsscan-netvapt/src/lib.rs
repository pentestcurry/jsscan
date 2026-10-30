//! LAN discovery: what may be probed, and how the helper's stream becomes devices.
//!
//! Ported from `internal/netvapt`, first layer. Scope is deliberately narrower than
//! netguard's and in the opposite direction: netguard refuses every non-public address
//! because the scanner must not wander into private space, and this refuses every address
//! that is not the operator's own RFC1918 network, because a LAN tool must not wander out.
//! Together, neither can be pointed at the other's territory by accident.
//!
//! **Port scope.** This is the decoding and scope half: the event stream, the merged
//! result, the CIDR bounds, the host count and the interface's scannable prefixes. Running
//! the helper (`Probe`), enumerating interfaces and reverse DNS need OS access and a
//! process group; they land with the netvapt routes, which is the only caller.

use std::fmt;
use std::io::BufRead;

use serde::Deserialize;

/// The smallest network a run may target: /22 is 1,024 addresses, large enough for a real
/// segment and small enough that the worst-case packet count is reviewable.
pub const MIN_PREFIX_BITS: u8 = 22;
/// A single device is a legitimate question; refusing /32 would only push the operator to a
/// /30 they did not mean.
pub const MAX_PREFIX_BITS: u8 = 32;

pub const ERR_HELPER_MISSING: &str = "netvapt: netprobe helper not found — build it with scripts/build-netprobe.sh or set JSSCAN_NETPROBE";
pub const ERR_PERMISSION: &str =
    "netvapt: the probe helper needs raw-socket permission — see scripts/build-netprobe.sh";
pub const ERR_NOT_PRIVATE: &str = "netvapt: target must be a private RFC1918 IPv4 network";

/// One discovered device, merged from every event that mentioned it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Host {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostnames: Vec<String>,
    pub os_hint: String,
    pub ttl: i32,
    pub sources: Vec<String>,
    pub ports: Vec<Port>,
}

/// One TCP answer to a SYN probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Port {
    pub port: i32,
    pub state: String,
}

/// One run, already validated by the caller.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub iface: String,
    pub cidr: String,
    pub passive_ms: i32,
    pub rate_pps: f64,
    pub ports: Vec<i32>,
    /// Fill hostnames from reverse DNS when the probe finishes. Off by default so a test
    /// or a caller that does not want resolver traffic stays quiet.
    pub reverse_dns: bool,
    /// The targets sit behind the gateway rather than on the local segment: ARP is skipped
    /// and every SYN goes to the gateway's MAC.
    pub routed: bool,
}

/// What the run found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub hosts: Vec<Host>,
    pub ports: i32,
    pub packets_sent: i64,
    pub duration_ms: i64,
}

/// Why decoding stopped. A truncated tail is not in here: it is the end of a cancelled
/// run, not a protocol violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    ProtocolVersion(i64),
    Permission(String),
    Helper(String),
    BadLine(String),
    Io(String),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtocolVersion(version) => {
                write!(f, "netvapt: unsupported protocol version {version}")
            }
            Self::Permission(message) => write!(f, "{ERR_PERMISSION}: {message}"),
            Self::Helper(message) => write!(f, "netvapt: probe helper: {message}"),
            Self::BadLine(message) => write!(f, "netvapt: bad event line: {message}"),
            Self::Io(message) => write!(f, "netvapt: reading the helper: {message}"),
        }
    }
}

impl std::error::Error for DecodeError {}

impl DecodeError {
    pub fn is_permission(&self) -> bool {
        matches!(self, Self::Permission(_))
    }
}

/// Protocol v1, as the helper writes it. Unknown fields are ignored and unknown event types
/// are skipped, so adding an event upstream does not break this decoder.
#[derive(Debug, Default, Deserialize)]
struct Event {
    #[serde(default)]
    v: i64,
    #[serde(default)]
    event: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    ttl: i32,
    #[serde(default)]
    port: i32,
    #[serde(default)]
    state: String,
    #[serde(default)]
    packets_sent: i64,
    #[serde(default)]
    duration_ms: i64,
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

/// Fold the helper's JSONL stream into one record per device.
pub fn decode_events(reader: impl BufRead) -> Result<ScanResult, DecodeError> {
    let mut result = ScanResult::default();
    let mut by_ip: Vec<Host> = Vec::new();

    for line in reader.lines() {
        let line = line.map_err(|error| DecodeError::Io(error.to_string()))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let event: Event = match serde_json::from_str(line) {
            Ok(event) => event,
            Err(error) => {
                // A killed helper can leave one truncated line. That is the tail of a
                // cancelled run, so skip it when the line is visibly incomplete.
                if !line.ends_with('}') {
                    continue;
                }
                return Err(DecodeError::BadLine(error.to_string()));
            }
        };
        if event.v != 1 {
            return Err(DecodeError::ProtocolVersion(event.v));
        }

        match event.event.as_str() {
            "hello" | "progress" => {
                // Nothing to merge; progress is polled from the run row instead.
            }
            "host" => {
                if event.ip.is_empty() {
                    continue;
                }
                let host = host_mut(&mut by_ip, &event.ip);
                if host.mac.is_empty() {
                    host.mac = event.mac;
                }
                if host.vendor.is_empty() {
                    host.vendor = event.vendor;
                }
                if event.ttl > 0 {
                    host.ttl = event.ttl;
                }
                for source in event.sources {
                    if !host.sources.contains(&source) {
                        host.sources.push(source);
                    }
                }
            }
            "port" => {
                if event.ip.is_empty() || event.port == 0 {
                    continue;
                }
                let host = host_mut(&mut by_ip, &event.ip);
                host.ports.push(Port {
                    port: event.port,
                    state: event.state,
                });
                result.ports += 1;
            }
            "done" => {
                result.packets_sent = event.packets_sent;
                result.duration_ms = event.duration_ms;
            }
            "error" => {
                if event.code == "perm" {
                    return Err(DecodeError::Permission(event.message));
                }
                return Err(DecodeError::Helper(event.message));
            }
            _ => {}
        }
    }

    for host in &mut by_ip {
        host.ports.sort_by_key(|port| port.port);
    }
    by_ip.sort_by(|left, right| {
        if less_ip_string(&left.ip, &right.ip) {
            std::cmp::Ordering::Less
        } else if less_ip_string(&right.ip, &left.ip) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });
    result.hosts = by_ip;
    Ok(result)
}

fn host_mut<'a>(hosts: &'a mut Vec<Host>, ip: &str) -> &'a mut Host {
    if let Some(index) = hosts.iter().position(|host| host.ip == ip) {
        return &mut hosts[index];
    }
    hosts.push(Host {
        ip: ip.to_string(),
        ..Host::default()
    });
    hosts.last_mut().expect("just pushed")
}

/// The helper's TTL classification.
///
/// Duplicated from the helper on purpose: the stored inventory outlives the probe's
/// stdout, and the UI must be able to explain a device without re-running anything.
pub fn os_hint(ttl: i32) -> &'static str {
    match ttl {
        ttl if ttl <= 0 => "",
        ttl if ttl <= 32 => "embedded/network device",
        ttl if ttl <= 64 => "Linux/Unix",
        ttl if ttl <= 128 => "Windows",
        _ => "network device",
    }
}

/// Resolve the helper: an explicit override wins, then the repo build output, then PATH.
pub fn binary_path() -> Result<String, String> {
    if let Ok(overridden) = std::env::var("JSSCAN_NETPROBE") {
        if !overridden.is_empty() {
            return Ok(overridden);
        }
    }
    for candidate in ["./bin/netprobe", "netprobe"] {
        if let Some(found) = lookup(candidate) {
            return Ok(found);
        }
    }
    Err(ERR_HELPER_MISSING.to_string())
}

fn lookup(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

pub mod interfaces;
pub mod probe;

pub use interfaces::{from_helper as interfaces_from_helper, interfaces, InterfaceInfo};
pub use probe::{budget as probe_budget, probe, ProbeFailure, ProbeOutcome};

/// An IPv4 network, always masked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: [u8; 4],
    bits: u8,
}

impl Cidr {
    pub fn addr(&self) -> [u8; 4] {
        self.addr
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn contains(&self, address: [u8; 4]) -> bool {
        let mask = self.mask();
        (0..4).all(|index| address[index] & mask[index] == self.addr[index] & mask[index])
    }

    fn mask(&self) -> [u8; 4] {
        let value = if self.bits == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.bits))
        };
        value.to_be_bytes()
    }

    fn masked(mut self) -> Self {
        let mask = self.mask();
        for (index, byte) in self.addr.iter_mut().enumerate() {
            *byte &= mask[index];
        }
        self
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}/{}",
            self.addr[0], self.addr[1], self.addr[2], self.addr[3], self.bits
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidrError {
    NotCidr(String),
    NotPrivate(String),
    PrefixSize(String),
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotCidr(raw) => write!(f, "netvapt: {raw:?} is not a CIDR"),
            Self::NotPrivate(raw) => write!(f, "{ERR_NOT_PRIVATE}: {raw}"),
            Self::PrefixSize(raw) => write!(
                f,
                "netvapt: prefix must be /{MIN_PREFIX_BITS}../{MAX_PREFIX_BITS}: {raw:?}"
            ),
        }
    }
}

impl std::error::Error for CidrError {}

pub fn validate_cidr(raw: &str) -> Result<Cidr, CidrError> {
    let (address, bits) = raw
        .split_once('/')
        .ok_or_else(|| CidrError::NotCidr(raw.to_string()))?;
    let address: [u8; 4] = address
        .parse::<std::net::Ipv4Addr>()
        .map(|address| address.octets())
        .map_err(|_| CidrError::NotCidr(raw.to_string()))?;
    let bits: u8 = bits
        .parse()
        .map_err(|_| CidrError::NotCidr(raw.to_string()))?;
    if bits > 32 {
        return Err(CidrError::NotCidr(raw.to_string()));
    }
    if !(MIN_PREFIX_BITS..=MAX_PREFIX_BITS).contains(&bits) {
        return Err(CidrError::PrefixSize(raw.to_string()));
    }
    let cidr = Cidr {
        addr: address,
        bits,
    }
    .masked();
    if !is_private(cidr.addr) {
        return Err(CidrError::NotPrivate(cidr.to_string()));
    }
    Ok(cidr)
}

/// RFC1918 only. Link-local, loopback and multicast are refused with it: this tool probes
/// the operator's own LAN and nothing else.
fn is_private(address: [u8; 4]) -> bool {
    matches!(address, [10, ..] | [172, 16..=31, ..] | [192, 168, ..])
}

/// The number of addresses a probe visits: everything but network and broadcast, with /31
/// and /32 counted truthfully.
pub fn host_count(raw: &str) -> i64 {
    let (_, bits) = match raw.split_once('/') {
        Some(parts) => parts,
        None => return 0,
    };
    let Ok(bits) = bits.parse::<u8>() else {
        return 0;
    };
    if bits > 32
        || raw
            .split('/')
            .next()
            .and_then(|addr| addr.parse::<std::net::Ipv4Addr>().ok())
            .is_none()
    {
        return 0;
    }
    match 32 - bits {
        0 => 1,
        1 => 2,
        host_bits => (1i64 << host_bits) - 2,
    }
}

/// The networks worth offering for one interface address.
///
/// A run must target /22../32, but an interface is usually coarser — a /16 or /20 is normal
/// for a container network. Refusing those made the picklist empty on a perfectly usable
/// interface, so a coarse prefix yields the /24 that contains the address and the operator
/// can type a different one. Loopback and public addresses yield nothing.
pub fn scannable_prefixes(address: [u8; 4], ones: u8) -> Vec<Cidr> {
    if !is_private(address) || address[0] == 127 {
        return Vec::new();
    }
    if (MIN_PREFIX_BITS..=MAX_PREFIX_BITS).contains(&ones) {
        return vec![Cidr {
            addr: address,
            bits: ones,
        }
        .masked()];
    }
    if ones < MIN_PREFIX_BITS {
        return vec![Cidr {
            addr: address,
            bits: 24,
        }
        .masked()];
    }
    Vec::new()
}

/// Dotted quads order numerically, so 10.0.0.9 sorts before 10.0.0.10; a string sort would
/// not.
pub fn less_ip_string(left: &str, right: &str) -> bool {
    match (parse_quad(left), parse_quad(right)) {
        (Ok(left), Ok(right)) => left < right,
        _ => left < right,
    }
}

fn parse_quad(text: &str) -> Result<[u8; 4], ()> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return Err(());
    }
    let mut out = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        let value: u8 = part.parse().map_err(|_| ())?;
        out[index] = value;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{"v":1,"event":"hello","iface":"eth0","cidr":"192.168.1.0/24","capable":true}
{"v":1,"event":"host","ip":"192.168.1.10","mac":"02:00:00:00:00:0a","sources":["passive-arp"]}
{"v":1,"event":"host","ip":"192.168.1.9","sources":["mdns"]}
{"v":1,"event":"host","ip":"192.168.1.10","sources":["mdns"],"ttl":64}
{"v":1,"event":"port","ip":"192.168.1.10","port":443,"state":"open","ttl":64}
{"v":1,"event":"port","ip":"192.168.1.10","port":22,"state":"closed","ttl":64}
{"v":1,"event":"progress","phase":"syn","done":0,"total":12,"hosts":2}
{"v":1,"event":"future-event","unknown":"field"}
{"v":1,"event":"done","hosts":2,"packets_sent":42,"duration_ms":61000}
"#;

    fn decode(input: &str) -> Result<ScanResult, DecodeError> {
        decode_events(std::io::Cursor::new(input))
    }

    #[test]
    fn events_merge_by_ip_in_numeric_order() {
        let result = decode(FIXTURE).expect("decode");
        assert_eq!(result.hosts.len(), 2);
        assert_eq!(result.hosts[0].ip, "192.168.1.9");
        assert_eq!(result.hosts[1].ip, "192.168.1.10");

        let tenth = &result.hosts[1];
        assert_eq!(tenth.mac, "02:00:00:00:00:0a");
        assert_eq!(tenth.ttl, 64);
        assert_eq!(tenth.sources, vec!["passive-arp", "mdns"]);
        assert_eq!(
            tenth.ports.iter().map(|port| port.port).collect::<Vec<_>>(),
            vec![22, 443]
        );
        assert_eq!(tenth.ports[0].state, "closed");
        assert_eq!(tenth.ports[1].state, "open");
        assert_eq!(result.ports, 2);
        assert_eq!((result.packets_sent, result.duration_ms), (42, 61000));
    }

    #[test]
    fn a_truncated_tail_does_not_fail_the_decode() {
        let input = format!("{FIXTURE}{{\"v\":1,\"event\":\"host\",\"ip\":\"192.168.1");
        let result = decode(&input).expect("a killed helper leaves half a line");
        assert_eq!(result.hosts.len(), 2);
    }

    #[test]
    fn a_wrong_protocol_version_is_refused() {
        let error = decode(r#"{"v":2,"event":"hello"}"#).expect_err("version");
        assert!(error.to_string().contains("protocol version"), "{error}");
    }

    #[test]
    fn a_permission_error_is_recognisable() {
        let error = decode(
            r#"{"v":1,"event":"error","code":"perm","message":"raw socket: operation not permitted"}"#,
        )
        .expect_err("perm");
        assert!(error.is_permission());
        assert!(error.to_string().contains("raw-socket permission"));
    }

    #[test]
    fn the_helper_override_wins() {
        std::env::set_var("JSSCAN_NETPROBE", "/tmp/definitely-not-netprobe");
        let path = binary_path();
        std::env::remove_var("JSSCAN_NETPROBE");
        assert_eq!(path.expect("override"), "/tmp/definitely-not-netprobe");
    }

    #[test]
    fn cidr_validation_masks_and_bounds() {
        let cases = [
            ("192.168.1.0/24", Ok("192.168.1.0/24")),
            ("192.168.1.77/24", Ok("192.168.1.0/24")),
            ("192.168.1.0/31", Ok("192.168.1.0/31")),
            ("192.168.1.50/32", Ok("192.168.1.50/32")),
            ("10.0.0.0/8", Err("prefix")),
            ("192.168.0.0/21", Err("prefix")),
            ("8.8.8.0/24", Err("private")),
            ("127.0.0.0/24", Err("private")),
            ("169.254.0.0/24", Err("private")),
            ("not-a-cidr", Err("CIDR")),
        ];
        for (raw, expected) in cases {
            match expected {
                Ok(want) => {
                    let cidr = validate_cidr(raw).unwrap_or_else(|error| panic!("{raw}: {error}"));
                    assert_eq!(cidr.to_string(), want);
                }
                Err(fragment) => {
                    let error = validate_cidr(raw).expect_err(raw);
                    assert!(error.to_string().contains(fragment), "{raw}: {error}");
                }
            }
        }
    }

    #[test]
    fn host_counts_are_truthful_at_the_edges() {
        assert_eq!(host_count("192.168.1.0/24"), 254);
        assert_eq!(host_count("10.0.0.0/22"), 1022);
        assert_eq!(host_count("192.168.1.4/31"), 2);
        assert_eq!(host_count("192.168.1.50/32"), 1);
        assert_eq!(host_count("not-a-cidr"), 0);
    }

    #[test]
    fn a_coarse_interface_prefix_narrows_to_its_slash_24() {
        let cases = [
            ("192.168.1.23", 24, vec!["192.168.1.0/24"]),
            ("172.25.219.16", 20, vec!["172.25.219.0/24"]),
            ("172.17.0.1", 16, vec!["172.17.0.0/24"]),
            ("10.1.2.3", 8, vec!["10.1.2.0/24"]),
            ("192.168.1.5", 30, vec!["192.168.1.4/30"]),
            ("192.168.1.4", 31, vec!["192.168.1.4/31"]),
            ("192.168.1.50", 32, vec!["192.168.1.50/32"]),
            ("8.8.8.8", 24, vec![]),
            ("127.0.0.1", 8, vec![]),
        ];
        for (address, ones, want) in cases {
            let address = address
                .parse::<std::net::Ipv4Addr>()
                .expect("addr")
                .octets();
            let got: Vec<String> = scannable_prefixes(address, ones)
                .into_iter()
                .map(|cidr| cidr.to_string())
                .collect();
            assert_eq!(got, want, "{address:?}/{ones}");
        }
    }

    #[test]
    fn ttl_hints_match_the_helper() {
        assert_eq!(os_hint(0), "");
        assert_eq!(os_hint(32), "embedded/network device");
        assert_eq!(os_hint(64), "Linux/Unix");
        assert_eq!(os_hint(128), "Windows");
        assert_eq!(os_hint(255), "network device");
    }
}
