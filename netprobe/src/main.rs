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
mod appprobe;
mod fingerprint;
mod nbns;
mod passive;
mod proto;
mod ptr;
mod route;
mod ssdp;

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
/// Application probes are one connection per open port; cap them so a device
/// with a hundred listeners cannot turn one discovery run into a crawl.
const MAX_APP_PROBES: usize = 64;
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
        Fail {
            code: 2,
            message: message.into(),
        }
    }
    fn perm(message: impl Into<String>) -> Fail {
        Fail {
            code: 3,
            message: message.into(),
        }
    }
    fn internal(message: impl Into<String>) -> Fail {
        Fail {
            code: 4,
            message: message.into(),
        }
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
    hostnames: Vec<String>,
    sources: Vec<String>,
    ttl: u8,
    /// Ports that answered SYN with SYN-ACK. Kept so the app-probe phase knows
    /// which listeners are worth one connection.
    open_ports: Vec<u16>,
    /// `source:key=value` facts the device published about itself.
    identity: Vec<String>,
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
        let ip: Ipv4Addr = addr
            .parse()
            .map_err(|_| format!("{raw}: not an IPv4 address"))?;
        let bits: u8 = bits
            .parse()
            .map_err(|_| format!("{raw}: bad prefix length"))?;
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

    /// The first host in the range — usually the router, and often the DNS
    /// server that knows the DHCP names. A /31 or /32 has no such host.
    pub fn gateway_hint(&self) -> Option<Ipv4Addr> {
        if self.bits >= 31 {
            return None;
        }
        Some(Ipv4Addr::from(u32::from(self.base) + 1))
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
        let mut value = || {
            it.next()
                .ok_or_else(|| Fail::usage(format!("{flag}: missing value")))
        };
        match flag.as_str() {
            "--iface" => args.iface = value()?,
            "--cidr" => args.cidr = value()?,
            "--mode" => args.mode = value()?,
            "--passive-ms" => {
                args.passive_ms = value()?
                    .parse()
                    .map_err(|_| Fail::usage("--passive-ms: not a number"))?;
                if args.passive_ms > MAX_PASSIVE_MS {
                    return Err(Fail::usage(format!(
                        "--passive-ms: at most {MAX_PASSIVE_MS}"
                    )));
                }
            }
            "--rate-pps" => {
                args.rate_pps = value()?
                    .parse()
                    .map_err(|_| Fail::usage("--rate-pps: not a number"))?;
            }
            "--jitter-ms" => {
                args.jitter_ms = value()?
                    .parse()
                    .map_err(|_| Fail::usage("--jitter-ms: not a number"))?;
            }
            "--ports" => {
                let raw = value()?;
                args.ports = raw
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| {
                        s.trim()
                            .parse::<u16>()
                            .map_err(|_| Fail::usage(format!("--ports: bad port {s}")))
                    })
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

/// Hosts the local ARP cache already knows. One lost SYN should not hide a
/// device the kernel can still reach; the cache is that evidence. The Windows
/// cache is read through interop on WSL, `/proc/net/arp` on native Linux.
fn seeds(net: &Cidr) -> Vec<(Ipv4Addr, MacAddr)> {
    let mut out: Vec<(Ipv4Addr, MacAddr)> = Vec::new();
    let mut add = |text: &str| {
        for (ip, mac) in parse_arp(text) {
            if net.contains(ip) && !out.iter().any(|(known, _)| *known == ip) {
                out.push((ip, mac));
            }
        }
    };
    if let Ok(output) = std::process::Command::new("/mnt/c/Windows/System32/arp.exe")
        .arg("-a")
        .output()
    {
        add(&String::from_utf8_lossy(&output.stdout));
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        add(&text);
    }
    out
}

/// Parse either the Windows `arp -a` table or Linux `/proc/net/arp`.
fn parse_arp(text: &str) -> Vec<(Ipv4Addr, MacAddr)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(ip) = tokens
            .iter()
            .find_map(|token| token.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let Some(mac) = tokens.iter().find_map(|token| parse_mac(token)) else {
            continue;
        };
        out.push((ip, mac));
    }
    out
}

fn parse_mac(token: &str) -> Option<MacAddr> {
    let parts: Vec<&str> = token.split(['-', ':']).collect();
    if parts.len() != 6 || parts.iter().any(|part| part.len() != 2) {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        bytes[index] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(MacAddr::new(
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
    ))
}

/// The resolvers `/etc/resolv.conf` names, in order, up to two.
fn resolvers() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("nameserver") {
                continue;
            }
            let Some(ip) = parts.next().and_then(|raw| raw.parse::<Ipv4Addr>().ok()) else {
                continue;
            };
            if !out.contains(&ip) {
                out.push(ip);
            }
            if out.len() >= 2 {
                break;
            }
        }
    }
    out
}

/// Ask the local resolvers for one host's PTR name. A timeout is a miss, not an
/// error: most LAN devices simply have no reverse record.
fn lookup_ptr(ip: Ipv4Addr, resolvers: &[Ipv4Addr]) -> Vec<String> {
    let octets = ip.octets();
    let qname = format!(
        "{}.{}.{}.{}.in-addr.arpa",
        octets[3], octets[2], octets[1], octets[0]
    );
    let id = (std::process::id() as u16) ^ u16::from_be_bytes([octets[2], octets[3]]);
    let query = ptr::query(&qname, id);
    let mut candidates: Vec<Ipv4Addr> = resolvers.to_vec();
    // A /24's first host is the router on the segments this tool targets. A
    // /31 or /32 scan has no router inside its own range, so derive it from the
    // host being asked about.
    let subnet_gateway = Ipv4Addr::from((u32::from(ip) & 0xFFFF_FF00) | 1);
    if subnet_gateway != ip && !candidates.contains(&subnet_gateway) {
        candidates.push(subnet_gateway);
    }
    for resolver in &candidates {
        let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
        if sock.send_to(&query, (*resolver, 53)).is_err() {
            continue;
        }
        let mut buf = [0u8; 1024];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            let names = ptr::names(&buf[..n]);
            if !names.is_empty() {
                return names;
            }
        }
    }
    Vec::new()
}

fn io_fail(e: io::Error) -> Fail {
    Fail::internal(format!("write: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn record_host(
    out: &mut impl Write,
    hosts: &mut BTreeMap<Ipv4Addr, HostRec>,
    oui: &fingerprint::Oui,
    ip: Ipv4Addr,
    mac: Option<MacAddr>,
    source: &'static str,
    ttl: u8,
    names: &[String],
    facts: &[String],
) -> io::Result<()> {
    let (changed, mac_str, vendor, hostnames, sources, identity) = {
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
        for name in names {
            if !rec.hostnames.iter().any(|known| known == name) {
                rec.hostnames.push(name.clone());
                changed = true;
            }
        }
        for fact in facts {
            if !rec.identity.iter().any(|known| known == fact) {
                rec.identity.push(fact.clone());
                changed = true;
            }
        }
        if ttl > 0 {
            rec.ttl = ttl;
        }
        let mac_str = rec.mac.map(|m| m.to_string());
        let vendor = mac_str.as_deref().and_then(|m| oui.lookup(m));
        (
            changed,
            mac_str,
            vendor,
            rec.hostnames.clone(),
            rec.sources.clone(),
            rec.identity.clone(),
        )
    };
    if changed {
        let mut event = proto::Event::host(
            &ip.to_string(),
            mac_str.as_deref(),
            vendor.as_deref(),
            hostnames,
            sources,
        );
        if !identity.is_empty() {
            event.identity = Some(identity);
        }
        proto::emit(out, &event)?;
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
                            if reply.state == "open" {
                                let rec = hosts.entry(reply.from).or_default();
                                if !rec.open_ports.contains(&reply.port) {
                                    rec.open_ports.push(reply.port);
                                    rec.open_ports.sort_unstable();
                                }
                            }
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
                    record_host(
                        out,
                        hosts,
                        oui,
                        obs.ip,
                        obs.mac,
                        obs.source,
                        obs.ttl,
                        &obs.hostnames,
                        &obs.identity,
                    )?;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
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
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                continue
            }
            Err(_) => return None,
        }
    }
    None
}

fn app_probe_test(target: &str) -> Result<(), Fail> {
    let (address, port) = target
        .rsplit_once(':')
        .ok_or_else(|| Fail::usage("--app-probe-test: expected IP:PORT"))?;
    let ip: Ipv4Addr = address.parse().map_err(|_| {
        Fail::usage(format!(
            "--app-probe-test: {address} is not an IPv4 address"
        ))
    })?;
    let port: u16 = port
        .parse()
        .map_err(|_| Fail::usage("--app-probe-test: bad port"))?;
    match appprobe::probe(ip, port) {
        Some(found) => {
            println!(
                "service={} product={} version={} detail={}",
                found.service, found.product, found.version, found.detail
            );
        }
        None => println!("unidentified"),
    }
    Ok(())
}

fn run() -> Result<(), Fail> {
    let args = parse_args()?;
    let net = Cidr::parse(&args.cidr).map_err(Fail::usage)?;
    let mode = match args.mode.as_str() {
        "arp" => Mode::Arp,
        "routed" => Mode::Routed,
        other => {
            return Err(Fail::usage(format!(
                "--mode: unknown {other} (want arp or routed)"
            )))
        }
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

    let config = Config {
        channel_type: datalink::ChannelType::Layer2,
        read_timeout: Some(Duration::from_millis(200)),
        write_timeout: Some(Duration::from_millis(200)),
        // A routed /24 sends ~2.8k SYNs before the reply window opens; the
        // default buffer would drop answers that arrive while we are still
        // sending.
        read_buffer_size: 1 << 20,
        ..Config::default()
    };
    let (mut tx, mut rx) = match datalink::channel(&iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => return Err(Fail::internal("unsupported channel type")),
        Err(e) => {
            // Name the binary that actually ran: the server resolves several
            // candidate paths (bin/netprobe, the repo build output), and a setcap
            // on the wrong one is a silent no-op for the next run.
            let me = std::env::args()
                .next()
                .unwrap_or_else(|| "netprobe".to_string());
            return Err(Fail::perm(format!(
                "open {}: {e} (needs CAP_NET_RAW; try: sudo setcap cap_net_raw,cap_net_admin=eip {me})",
                iface.name
            )));
        }
    };

    // Routed mode sends every SYN to the gateway's MAC: the target's own MAC is
    // on the far side of the router, and an ARP request for it goes unanswered.
    let gateway: Option<(Ipv4Addr, MacAddr)> = if mode == Mode::Routed {
        let gw = route::default_gateway_for(&args.iface).ok_or_else(|| {
            Fail::usage(format!(
                "routed mode: {} has no default gateway",
                args.iface
            ))
        })?;
        let gw_mac = resolve_mac(&mut tx, &mut rx, mac, sender, gw, Duration::from_secs(2))
            .ok_or_else(|| {
                Fail::perm(format!("routed mode: the gateway {gw} did not answer ARP"))
            })?;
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
    pump(
        &mut rx,
        &mut out,
        &mut hosts,
        &oui,
        &net,
        &[],
        passive_until,
    )
    .map_err(io_fail)?;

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

        // Phase 2.5 — one node-status query per host that answered ARP, to learn
        // the name a Windows/Samba host registered. Link-local only: an NBNS
        // reply cannot cross the router, so routed mode skips this.
        if !hosts.is_empty() {
            proto::emit(
                &mut out,
                &proto::Event::progress("nbstat", 0, hosts.len() as u32, hosts.len() as u32),
            )
            .map_err(io_fail)?;
            let mut transaction: u16 = 0x4a00;
            for (ip, rec) in &hosts {
                let Some(dst_mac) = rec.mac else { continue };
                transaction = transaction.wrapping_add(1);
                let frame = active::nbstat(mac, dst_mac, sender, *ip, transaction);
                if tx.send_to(&frame, None).is_some() {
                    packets_sent += 1;
                }
                pacer.wait();
            }
            let nbstat_until = Instant::now() + sweep_window(hosts.len());
            pump(&mut rx, &mut out, &mut hosts, &oui, &net, &[], nbstat_until).map_err(io_fail)?;
        }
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
            let frame = active::syn(
                mac,
                *dst_mac,
                sender,
                *ip,
                src_port,
                *port,
                packets_sent as u32,
            );
            if tx.send_to(&frame, None).is_some() {
                packets_sent += 1;
            }
            src_port = if src_port >= 60000 {
                40000
            } else {
                src_port + 1
            };
            pacer.wait();
        }
    }
    let syn_until = Instant::now() + sweep_window(targets.len());
    pump(
        &mut rx,
        &mut out,
        &mut hosts,
        &oui,
        &net,
        &args.ports,
        syn_until,
    )
    .map_err(io_fail)?;

    // Phase 3.25 — retry the ARP cache's live hosts that the single-shot sweep
    // did not hear from. One lost SYN should not remove a device from the run.
    let retry: Vec<(Ipv4Addr, MacAddr)> = seeds(&net)
        .into_iter()
        .filter(|(ip, _)| !hosts.contains_key(ip))
        .map(|(ip, mac)| (ip, gateway.map(|(_, gw)| gw).unwrap_or(mac)))
        .collect();
    if !retry.is_empty() {
        proto::emit(
            &mut out,
            &proto::Event::progress(
                "retry",
                0,
                (retry.len() * args.ports.len()) as u32,
                hosts.len() as u32,
            ),
        )
        .map_err(io_fail)?;
        let mut src_port: u16 = 40000;
        for (ip, dst_mac) in &retry {
            for port in &args.ports {
                // Two attempts per port: this pass exists precisely because the
                // first sweep lost a packet, so one more single shot is not enough.
                for _attempt in 0..2 {
                    let frame = active::syn(
                        mac,
                        *dst_mac,
                        sender,
                        *ip,
                        src_port,
                        *port,
                        packets_sent as u32,
                    );
                    if tx.send_to(&frame, None).is_some() {
                        packets_sent += 1;
                    }
                    src_port = if src_port >= 60000 {
                        40000
                    } else {
                        src_port + 1
                    };
                    pacer.wait();
                }
            }
        }
        let retry_until = Instant::now() + sweep_window(retry.len());
        pump(
            &mut rx,
            &mut out,
            &mut hosts,
            &oui,
            &net,
            &args.ports,
            retry_until,
        )
        .map_err(io_fail)?;
    }

    // Phase 3.3 — a second look at every host we know is up. A lost SYN must not
    // turn an open port into a blank; duplicate replies collapse in the decoder.
    let live: Vec<(Ipv4Addr, MacAddr)> = hosts
        .iter()
        .filter_map(|(ip, rec)| {
            let dst_mac = gateway.map(|(_, gw)| gw).or(rec.mac)?;
            Some((*ip, dst_mac))
        })
        .collect();
    if !live.is_empty() {
        proto::emit(
            &mut out,
            &proto::Event::progress(
                "recheck",
                0,
                (live.len() * args.ports.len()) as u32,
                hosts.len() as u32,
            ),
        )
        .map_err(io_fail)?;
        let mut src_port: u16 = 45000;
        for (ip, dst_mac) in &live {
            for port in &args.ports {
                let frame = active::syn(
                    mac,
                    *dst_mac,
                    sender,
                    *ip,
                    src_port,
                    *port,
                    packets_sent as u32,
                );
                if tx.send_to(&frame, None).is_some() {
                    packets_sent += 1;
                }
                src_port = if src_port >= 60000 {
                    45000
                } else {
                    src_port + 1
                };
                pacer.wait();
            }
        }
        let recheck_until = Instant::now() + sweep_window(live.len());
        pump(
            &mut rx,
            &mut out,
            &mut hosts,
            &oui,
            &net,
            &args.ports,
            recheck_until,
        )
        .map_err(io_fail)?;
    }

    // Phase 3.5 — routed hosts are still reachable by unicast. A node-status
    // query is an ordinary UDP datagram, so ask each host the SYN sweep found,
    // through the same gateway path. NBNS *broadcasts* never cross a router, but
    // a unicast query can.
    if let Some((_, gw_mac)) = gateway {
        if !hosts.is_empty() {
            proto::emit(
                &mut out,
                &proto::Event::progress("nbstat", 0, hosts.len() as u32, hosts.len() as u32),
            )
            .map_err(io_fail)?;
            let mut transaction: u16 = 0x5a00;
            for ip in hosts.keys() {
                transaction = transaction.wrapping_add(1);
                let frame = active::nbstat(mac, gw_mac, sender, *ip, transaction);
                if tx.send_to(&frame, None).is_some() {
                    packets_sent += 1;
                }
                pacer.wait();
            }
            let nbstat_until = Instant::now() + sweep_window(hosts.len());
            pump(&mut rx, &mut out, &mut hosts, &oui, &net, &[], nbstat_until).map_err(io_fail)?;
        }
    }

    // Phase 3.6 — application-layer identification. Only ports that answered
    // SYN are touched, one connection each, capped. The response shape names the
    // protocol; the port number is only a tiebreaker for ambiguous greetings.
    let mut app_targets: Vec<(Ipv4Addr, u16)> = Vec::new();
    for (ip, rec) in &hosts {
        for port in &rec.open_ports {
            if app_targets.len() >= MAX_APP_PROBES {
                break;
            }
            app_targets.push((*ip, *port));
        }
    }
    if !app_targets.is_empty() {
        proto::emit(
            &mut out,
            &proto::Event::progress("app-probe", 0, app_targets.len() as u32, hosts.len() as u32),
        )
        .map_err(io_fail)?;
        // A silent listener costs one timeout per protocol attempt. Bound the
        // whole phase so a host with many unidentified ports cannot turn the
        // run into a timeout.
        let app_deadline = Instant::now() + Duration::from_secs(45);
        for (ip, port) in app_targets {
            if Instant::now() >= app_deadline {
                break;
            }
            if let Some(found) = appprobe::probe(ip, port) {
                proto::emit(
                    &mut out,
                    &proto::Event::service(
                        &ip.to_string(),
                        port,
                        found.service,
                        &found.product,
                        &found.version,
                        &found.detail,
                        proto::TlsIdentity {
                            subject: &found.tls_subject,
                            issuer: &found.tls_issuer,
                            not_after: &found.tls_not_after,
                        },
                    ),
                )
                .map_err(io_fail)?;
            }
            pacer.wait();
        }
    }

    // Phase 3.7 — SSDP/UPnP self-description. A device that publishes a name,
    // manufacturer, model or device type is telling us what it is. The fetch is
    // limited to the responder's own address inside the scanned CIDR.
    let responders = ssdp::probe(&net, sender);
    if !responders.is_empty() {
        proto::emit(
            &mut out,
            &proto::Event::progress("ssdp", 0, responders.len() as u32, hosts.len() as u32),
        )
        .map_err(io_fail)?;
        for responder in responders {
            let facts = ssdp::facts(&responder);
            record_host(
                &mut out,
                &mut hosts,
                &oui,
                responder.ip,
                None,
                "ssdp",
                0,
                &[],
                &facts,
            )
            .map_err(io_fail)?;
        }
    }

    // Phase 4 — reverse DNS for devices that answered neither mDNS nor NBNS.
    // A DHCP name in the local resolver is the last honest source.
    let mut resolvers = resolvers();
    // The scan's own first host is the router on most segments, and the router
    // is usually the DNS server holding the DHCP names the system resolver
    // (a WSL stub, on this machine) does not know.
    if let Some(hint) = net.gateway_hint() {
        if !resolvers.contains(&hint) {
            resolvers.push(hint);
        }
    }
    if !resolvers.is_empty() {
        let missing: Vec<Ipv4Addr> = hosts
            .iter()
            .filter(|(_, rec)| rec.hostnames.is_empty())
            .map(|(ip, _)| *ip)
            .collect();
        if !missing.is_empty() {
            proto::emit(
                &mut out,
                &proto::Event::progress("ptr", 0, missing.len() as u32, hosts.len() as u32),
            )
            .map_err(io_fail)?;
            for ip in missing {
                let names = lookup_ptr(ip, &resolvers);
                if names.is_empty() {
                    continue;
                }
                record_host(&mut out, &mut hosts, &oui, ip, None, "ptr", 0, &names, &[])
                    .map_err(io_fail)?;
            }
        }
    }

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
    // A no-capability hook for verifying the application classifier against a
    // known listener (an operator's test service, a lab HTTP server, a TLS
    // endpoint). It never scans; it connects to the one address named.
    if let Some(target) =
        env::args().find_map(|arg| arg.strip_prefix("--app-probe-test=").map(str::to_string))
    {
        return match app_probe_test(&target) {
            Ok(()) => ExitCode::SUCCESS,
            Err(fail) => {
                eprintln!("netprobe: {}", fail.message);
                ExitCode::from(fail.code)
            }
        };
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
                    println!("{}\t{}\t{}", iface.name, v4.ip(), v4.prefix());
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
        assert!(
            Cidr::parse("192.168.1.0/21").is_err(),
            "/21 exceeds the cap"
        );
        assert!(
            Cidr::parse("127.0.0.0/24").is_err(),
            "loopback must be refused"
        );
        assert!(
            Cidr::parse("192.168.1.0").is_err(),
            "missing prefix must be refused"
        );
        assert!(Cidr::parse("10.0.0.0/30").is_ok());
        assert!(Cidr::parse("172.16.5.0/24").is_ok());
        assert!(Cidr::parse("192.168.1.0/24").is_ok());
        assert!(
            Cidr::parse("192.168.1.4/31").is_ok(),
            "a /31 pair is scannable"
        );
        assert!(
            Cidr::parse("192.168.1.50/32").is_ok(),
            "one device is scannable"
        );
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
        assert_eq!(
            hosts,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]
        );
    }

    #[test]
    fn arp_tables_from_windows_and_linux_parse_into_seeds() {
        let net = Cidr::parse("192.168.1.0/24").expect("valid");
        let windows = [
            "Interface: 192.168.1.3 --- 0x2",
            "  192.168.1.1          94-ff-3c-a6-8f-d5     dynamic",
            "  224.0.0.22           01-00-5e-00-00-16     static",
        ]
        .join("\n");
        let seeds = parse_arp(&windows);
        assert_eq!(seeds.len(), 2);
        assert_eq!(seeds[0].0, Ipv4Addr::new(192, 168, 1, 1));
        assert!(net.contains(seeds[0].0));

        let proc_row = "192.168.1.41 0x1 0x2 e4:b3:18:55:8a:98 eth0";
        let seeds = parse_arp(proc_row);
        assert_eq!(seeds[0].0, Ipv4Addr::new(192, 168, 1, 41));
        assert_eq!(seeds[0].1, MacAddr::new(0xe4, 0xb3, 0x18, 0x55, 0x8a, 0x98));
    }

    #[test]
    fn the_gateway_hint_is_the_first_host() {
        let net = Cidr::parse("192.168.1.0/24").expect("valid");
        assert_eq!(net.gateway_hint(), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(
            Cidr::parse("192.168.1.50/32").unwrap().gateway_hint(),
            None,
            "a single host has no router inside its range"
        );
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
        assert_eq!(
            hosts,
            vec![Ipv4Addr::new(192, 168, 1, 4), Ipv4Addr::new(192, 168, 1, 5)]
        );
    }
}
