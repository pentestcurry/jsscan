//! netprobe — passive-first LAN device discovery for the Attack Surface Platform.
//!
//! Phase 1 listens without sending anything. Phase 2 sends one ARP request per
//! address that has not spoken yet. Phase 3 sends one SYN per (host, port) to
//! hosts that answered ARP, so nothing is probed on the strength of a guess.
//!
//! The wire format is protocol v1 (see proto.rs). Cancellation is the parent's
//! process-group kill: a killed probe writes no `done` event, and the Go side
//! records the run as cancelled.

mod active;
mod fingerprint;
mod passive;
mod proto;
mod route;

use pnet::datalink::{self, Channel, Config, DataLinkReceiver, DataLinkSender, NetworkInterface};
use pnet::ipnetwork::IpNetwork;
use pnet::util::MacAddr;
use std::collections::BTreeMap;
use std::env;
use std::io::{self, BufWriter, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_PORTS: &[u16] = &[22, 53, 80, 139, 443, 445, 631, 3389, 8080, 8443, 9100];
const DEFAULT_PASSIVE_MS: u64 = 30_000;
const MAX_PASSIVE_MS: u64 = 120_000;
const DEFAULT_PPS: f64 = 50.0;
const DEFAULT_JITTER_MS: u64 = 20;
const MIN_PREFIX_BITS: u8 = 22;
// /31 and /32 are accepted: "check this one device" is a real request, and a
// /32 iterates its single address rather than an empty host range.
const MAX_PREFIX_BITS: u8 = 32;
const MAX_PORTS: usize = 64;

struct Fail {
    code: u8,
    message: String,
}

impl Fail {
    fn usage(message: impl Into<String>) -> Fail {
        Fail { code: 2, message: message.into() }
    }
    fn perm(message: impl Into<String>) -> Fail {
        Fail { code: 3, message: message.into() }
    }
    fn internal(message: impl Into<String>) -> Fail {
        Fail { code: 4, message: message.into() }
    }
}

struct Args {
    iface: String,
    cidr: String,
    // mode is "arp" (targets share the segment) or "routed" (they are behind the
    // gateway). The Go side decides; the helper never guesses.
    mode: String,
    passive_ms: u64,
    rate_pps: f64,
    jitter_ms: u64,
    ports: Vec<u16>,
    oui: Option<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum Mode {
    Arp,
    Routed,
}

#[derive(Default)]
struct HostRec {
    mac: Option<MacAddr>,
    sources: Vec<String>,
    ttl: u8,
}

pub struct Cidr {
    base: Ipv4Addr,
    mask: u32,
    bits: u8,
}

impl Cidr {
    pub fn parse(raw: &str) -> Result<Cidr, String> {
        let (addr, bits) = raw
            .split_once('/')
            .ok_or_else(|| format!("{raw}: expected a CIDR such as 192.168.1.0/24"))?;
        let ip: Ipv4Addr = addr.parse().map_err(|_| format!("{raw}: not an IPv4 address"))?;
        let bits: u8 = bits.parse().map_err(|_| format!("{raw}: bad prefix length"))?;
        if !(MIN_PREFIX_BITS..=MAX_PREFIX_BITS).contains(&bits) {
            return Err(format!(
                "{raw}: prefix must be /{MIN_PREFIX_BITS}../{MAX_PREFIX_BITS} (bounded scan size)"
            ));
        }
        let mask = u32::MAX << (32 - bits);
        let base = Ipv4Addr::from(u32::from(ip) & mask);
        if !is_private(base) {
            return Err(format!("{raw}: {base} is not a private (RFC1918) network"));
        }
        Ok(Cidr { base, mask, bits })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == u32::from(self.base)
    }

    pub fn total_hosts(&self) -> u32 {
        match 32 - self.bits as u32 {
            0 => 1, // /32: the address itself
            1 => 2, // /31: both addresses are hosts
            n => (1u32 << n).saturating_sub(2),
        }
    }

    pub fn iter_hosts(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let base = u32::from(self.base);
        let (start, end) = match 32 - self.bits as u32 {
            0 => (base, base),
            1 => (base, base | 1),
            _ => (base + 1, (base | !self.mask).saturating_sub(1)),
        };
        (start..=end).map(Ipv4Addr::from)
    }
}

fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn parse_args() -> Result<Args, Fail> {
    let mut args = Args {
        iface: String::new(),
        cidr: String::new(),
        mode: "arp".to_string(),
        passive_ms: DEFAULT_PASSIVE_MS,
        rate_pps: DEFAULT_PPS,
        jitter_ms: DEFAULT_JITTER_MS,
        ports: DEFAULT_PORTS.to_vec(),
        oui: None,
    };
    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| Fail::usage(format!("{flag}: missing value")));
        match flag.as_str() {
            "--iface" => args.iface = value()?,
            "--cidr" => args.cidr = value()?,
            "--mode" => args.mode = value()?,
            "--passive-ms" => {
                args.passive_ms = value()?.parse().map_err(|_| Fail::usage("--passive-ms: not a number"))?;
                if args.passive_ms > MAX_PASSIVE_MS {
                    return Err(Fail::usage(format!("--passive-ms: at most {MAX_PASSIVE_MS}")));
                }
            }
            "--rate-pps" => {
                args.rate_pps = value()?.parse().map_err(|_| Fail::usage("--rate-pps: not a number"))?;
            }
            "--jitter-ms" => {
                args.jitter_ms = value()?.parse().map_err(|_| Fail::usage("--jitter-ms: not a number"))?;
            }
            "--ports" => {
                let raw = value()?;
                args.ports = raw
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().parse::<u16>().map_err(|_| Fail::usage(format!("--ports: bad port {s}"))))
                    .collect::<Result<Vec<_>, _>>()?;
                if args.ports.is_empty() || args.ports.len() > MAX_PORTS {
                    return Err(Fail::usage(format!("--ports: 1..{MAX_PORTS} entries")));
                }
            }
            "--oui-file" => args.oui = Some(value()?),
            other => return Err(Fail::usage(format!("unknown flag {other}"))),
        }
    }
    if args.iface.is_empty() || args.cidr.is_empty() {
        return Err(Fail::usage("--iface and --cidr are required"));
    }
    Ok(args)
}

fn sender_in(iface: &NetworkInterface, net: &Cidr) -> Option<Ipv4Addr> {
    iface.ips.iter().find_map(|ipn| match ipn {
        IpNetwork::V4(v4) if net.contains(v4.ip()) => Some(v4.ip()),
        _ => None,
    })
}

fn sweep_window(hosts: usize) -> Duration {
    Duration::from_millis((3000 + (hosts as u64) * 25).min(20_000))
}

fn io_fail(e: io::Error) -> Fail {
    Fail::internal(format!("write: {e}"))
}

fn record_host(
    out: &mut impl Write,
    hosts: &mut BTreeMap<Ipv4Addr, HostRec>,
    oui: &fingerprint::Oui,
    ip: Ipv4Addr,
    mac: Option<MacAddr>,
    source: &'static str,
    ttl: u8,
) -> io::Result<()> {
    let (changed, mac_str, vendor, sources) = {
        let rec = hosts.entry(ip).or_default();
        let mut changed = false;
        if rec.mac.is_none() {
            if let Some(m) = mac {
                rec.mac = Some(m);
                changed = true;
            }
        }
        if !rec.sources.iter().any(|s| s == source) {
            rec.sources.push(source.to_string());
            changed = true;
        }
        if ttl > 0 {
            rec.ttl = ttl;
        }
        let mac_str = rec.mac.map(|m| m.to_string());
        let vendor = mac_str.as_deref().and_then(|m| oui.lookup(m));
        (changed, mac_str, vendor, rec.sources.clone())
    };
    if changed {
        proto::emit(
            out,
            &proto::Event::host(&ip.to_string(), mac_str.as_deref(), vendor.as_deref(), sources),
        )?;
    }
    Ok(())
}

fn pump(
    rx: &mut Box<dyn DataLinkReceiver>,
    out: &mut impl Write,
    hosts: &mut BTreeMap<Ipv4Addr, HostRec>,
    oui: &fingerprint::Oui,
    net: &Cidr,
    ports: &[u16],
    until: Instant,
) -> io::Result<()> {
    while Instant::now() < until {
        match rx.next() {
            Ok(frame) => {
                if !ports.is_empty() {
                    if let Some(reply) = passive::parse_tcp_reply(frame) {
                        if net.contains(reply.from) && ports.contains(&reply.port) {
                            proto::emit(
                                out,
                                &proto::Event::port(
                                    &reply.from.to_string(),
                                    reply.port,
                                    reply.state,
                                    Some(reply.ttl),
                                ),
                            )?;
                        }
                    }
                }
                if let Some(obs) = passive::parse_frame(frame, |ip| net.contains(ip)) {
                    record_host(out, hosts, oui, obs.ip, obs.mac, obs.source, obs.ttl)?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                continue
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// resolve_mac asks the local segment who owns target and waits for the ARP
/// reply. Only the gateway is resolved this way, and only in routed mode: that
/// request is link-local, which is exactly why the target behind it cannot be.
fn resolve_mac(
    tx: &mut Box<dyn DataLinkSender>,
    rx: &mut Box<dyn DataLinkReceiver>,
    mac: MacAddr,
    sender: Ipv4Addr,
    target: Ipv4Addr,
    timeout: Duration,
) -> Option<MacAddr> {
    let frame = active::arp_request(mac, sender, target);
    let _ = tx.send_to(&frame, None);
    let until = Instant::now() + timeout;
    while Instant::now() < until {
        match rx.next() {
            Ok(frame) => {
                if let Some(found) = passive::parse_arp_reply(frame, target) {
                    return Some(found);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                continue
            }
            Err(_) => return None,
        }
    }
    None
}

fn run() -> Result<(), Fail> {
    let args = parse_args()?;
    let net = Cidr::parse(&args.cidr).map_err(Fail::usage)?;
    let mode = match args.mode.as_str() {
        "arp" => Mode::Arp,
        "routed" => Mode::Routed,
        other => return Err(Fail::usage(format!("--mode: unknown {other} (want arp or routed)"))),
    };

    let iface = datalink::interfaces()
        .into_iter()
        .find(|i| i.name == args.iface)
        .ok_or_else(|| Fail::usage(format!("no interface named {}", args.iface)))?;
    if !iface.is_up() {
        return Err(Fail::usage(format!("interface {} is down", iface.name)));
    }
    let mac = iface
        .mac
        .ok_or_else(|| Fail::usage(format!("interface {} has no MAC address", iface.name)))?;
    // Routed targets are not on this segment, so there is no interface address
    // inside the CIDR to send from: any IPv4 address on the interface will do,
    // because the packet is routed. On-link targets keep the stricter check.
    let sender = if mode == Mode::Routed {
        iface
            .ips
            .iter()
            .find_map(|ipn| match ipn {
                IpNetwork::V4(v4) => Some(v4.ip()),
                _ => None,
            })
            .ok_or_else(|| Fail::usage(format!("{} has no IPv4 address", iface.name)))?
    } else {
        sender_in(&iface, &net).ok_or_else(|| {
            Fail::usage(format!("{} is not configured on {}", args.cidr, iface.name))
        })?
    };

    let mut config = Config::default();
    config.channel_type = datalink::ChannelType::Layer2;
    config.read_timeout = Some(Duration::from_millis(200));
    config.write_timeout = Some(Duration::from_millis(200));
    // A routed /24 sends ~2.8k SYNs before the reply window opens; the default
    // buffer would drop answers that arrive while we are still sending.
    config.read_buffer_size = 1 << 20;
    let (mut tx, mut rx) = match datalink::channel(&iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => return Err(Fail::internal("unsupported channel type")),
        Err(e) => {
            return Err(Fail::perm(format!(
                "open {}: {e} (needs CAP_NET_RAW; try: sudo setcap cap_net_raw,cap_net_admin=eip netprobe)",
                iface.name
            )))
        }
    };

    // Routed mode sends every SYN to the gateway's MAC: the target's own MAC is
    // on the far side of the router, and an ARP request for it goes unanswered.
    let gateway: Option<(Ipv4Addr, MacAddr)> = if mode == Mode::Routed {
        let gw = route::default_gateway_for(&args.iface).ok_or_else(|| {
            Fail::usage(format!("routed mode: {} has no default gateway", args.iface))
        })?;
        let gw_mac = resolve_mac(&mut tx, &mut rx, mac, sender, gw, Duration::from_secs(2))
            .ok_or_else(|| Fail::perm(format!("routed mode: the gateway {gw} did not answer ARP")))?;
        Some((gw, gw_mac))
    } else {
        None
    };

    let oui = match &args.oui {
        Some(path) => fingerprint::Oui::load(path).map_err(Fail::usage)?,
        None => fingerprint::Oui::empty(),
    };

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    proto::emit(&mut out, &proto::Event::hello(&args.iface, &args.cidr)).map_err(io_fail)?;

    let started = Instant::now();
    let mut hosts: BTreeMap<Ipv4Addr, HostRec> = BTreeMap::new();
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mut pacer = active::Pacer::new(args.rate_pps, args.jitter_ms, seed);
    let mut packets_sent: u64 = 0;

    // Phase 1 — listen only.
    let passive_until = Instant::now() + Duration::from_millis(args.passive_ms);
    pump(&mut rx, &mut out, &mut hosts, &oui, &net, &[], passive_until).map_err(io_fail)?;

    // Phase 2 — one ARP request per address that has not spoken yet. Routed
    // targets are behind the gateway, so this phase is skipped for them: the
    // sweep below finds them instead.
    if gateway.is_none() {
        proto::emit(
            &mut out,
            &proto::Event::progress("arp-sweep", 0, net.total_hosts(), hosts.len() as u32),
        )
        .map_err(io_fail)?;
        for ip in net.iter_hosts() {
            if hosts.contains_key(&ip) {
                continue;
            }
            let frame = active::arp_request(mac, sender, ip);
            if tx.send_to(&frame, None).is_some() {
                packets_sent += 1;
            }
            pacer.wait();
        }
        let arp_until = Instant::now() + sweep_window(hosts.len());
        pump(&mut rx, &mut out, &mut hosts, &oui, &net, &[], arp_until).map_err(io_fail)?;
    }

    // Phase 3 — one SYN per (host, port). On-link that means the ARP-confirmed
    // hosts, each addressed by its own MAC. Routed, it means every address in the
    // CIDR, addressed to the gateway: a SYN-ACK or RST is what proves the host.
    let targets: Vec<(Ipv4Addr, MacAddr)> = match gateway {
        Some((_, gw_mac)) => net.iter_hosts().map(|ip| (ip, gw_mac)).collect(),
        None => hosts
            .iter()
            .filter_map(|(ip, rec)| rec.mac.map(|m| (*ip, m)))
            .collect(),
    };
    proto::emit(
        &mut out,
        &proto::Event::progress(
            "syn",
            0,
            (targets.len() * args.ports.len()) as u32,
            hosts.len() as u32,
        ),
    )
    .map_err(io_fail)?;
    let mut src_port: u16 = 40000;
    for (ip, dst_mac) in &targets {
        for port in &args.ports {
            let frame = active::syn(mac, *dst_mac, sender, *ip, src_port, *port, packets_sent as u32);
            if tx.send_to(&frame, None).is_some() {
                packets_sent += 1;
            }
            src_port = if src_port >= 60000 { 40000 } else { src_port + 1 };
            pacer.wait();
        }
    }
    let syn_until = Instant::now() + sweep_window(targets.len());
    pump(&mut rx, &mut out, &mut hosts, &oui, &net, &args.ports, syn_until).map_err(io_fail)?;

    proto::emit(
        &mut out,
        &proto::Event::done(
            hosts.len() as u32,
            packets_sent,
            started.elapsed().as_millis() as u64,
        ),
    )
    .map_err(io_fail)?;
    Ok(())
}

fn main() -> ExitCode {
    if env::args().any(|a| a == "--version") {
        println!("netprobe {}", proto::VERSION);
        return ExitCode::SUCCESS;
    }
    // The server cannot enumerate this host's own interfaces without libc, so the helper
    // answers it: one `name<TAB>ip<TAB>prefixlen` line per IPv4 address of an up,
    // non-loopback interface. Filtering to private ranges stays in the caller, which owns
    // the scoping rules.
    if env::args().any(|a| a == "--interfaces") {
        for iface in datalink::interfaces() {
            if !iface.is_up() || iface.is_loopback() {
                continue;
            }
            for network in &iface.ips {
                if let pnet::ipnetwork::IpNetwork::V4(v4) = network {
                    println!(
                        "{}\t{}\t{}",
                        iface.name,
                        v4.ip(),
                        v4.prefix()
                    );
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(fail) => {
            let mut out = BufWriter::new(io::stdout());
            let code = match fail.code {
                2 => "usage",
                3 => "perm",
                _ => "internal",
            };
            let _ = proto::emit(&mut out, &proto::Event::error(code, &fail.message));
            eprintln!("netprobe: {}", fail.message);
            ExitCode::from(fail.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_rejects_public_and_oversized_networks() {
        assert!(Cidr::parse("8.8.8.0/24").is_err(), "public must be refused");
        assert!(Cidr::parse("192.168.1.0/21").is_err(), "/21 exceeds the cap");
        assert!(Cidr::parse("127.0.0.0/24").is_err(), "loopback must be refused");
        assert!(Cidr::parse("192.168.1.0").is_err(), "missing prefix must be refused");
        assert!(Cidr::parse("10.0.0.0/30").is_ok());
        assert!(Cidr::parse("172.16.5.0/24").is_ok());
        assert!(Cidr::parse("192.168.1.0/24").is_ok());
        assert!(Cidr::parse("192.168.1.4/31").is_ok(), "a /31 pair is scannable");
        assert!(Cidr::parse("192.168.1.50/32").is_ok(), "one device is scannable");
    }

    #[test]
    fn cidr_masks_to_the_network_address() {
        let net = Cidr::parse("192.168.1.77/24").expect("valid");
        assert_eq!(net.base, Ipv4Addr::new(192, 168, 1, 0));
        assert!(net.contains(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!net.contains(Ipv4Addr::new(192, 168, 2, 1)));
    }

    #[test]
    fn host_iteration_excludes_network_and_broadcast() {
        let net = Cidr::parse("192.168.1.0/30").expect("valid");
        let hosts: Vec<Ipv4Addr> = net.iter_hosts().collect();
        assert_eq!(hosts, vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]);
    }

    #[test]
    fn host_count_accounts_for_network_and_broadcast() {
        assert_eq!(Cidr::parse("192.168.1.0/24").unwrap().total_hosts(), 254);
        assert_eq!(Cidr::parse("10.0.0.0/22").unwrap().total_hosts(), 1022);
        assert_eq!(Cidr::parse("192.168.1.4/31").unwrap().total_hosts(), 2);
        assert_eq!(Cidr::parse("192.168.1.50/32").unwrap().total_hosts(), 1);
    }

    #[test]
    fn a_single_host_cidr_iterates_its_address() {
        let net = Cidr::parse("192.168.1.50/32").expect("valid");
        let hosts: Vec<Ipv4Addr> = net.iter_hosts().collect();
        assert_eq!(hosts, vec![Ipv4Addr::new(192, 168, 1, 50)]);

        let pair = Cidr::parse("192.168.1.4/31").expect("valid");
        let hosts: Vec<Ipv4Addr> = pair.iter_hosts().collect();
        assert_eq!(hosts, vec![Ipv4Addr::new(192, 168, 1, 4), Ipv4Addr::new(192, 168, 1, 5)]);
    }
}
