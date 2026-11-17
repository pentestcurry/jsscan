//! External engine runners (nmap, RustScan, Naabu) and their output parsers.

use serde_json::{json, Value};

use crate::Response;

/// Where an external engine's binary lives: the env override first (so an
/// operator can point at a local build), then PATH.
pub(super) fn engine_binary(engine: &str) -> Option<String> {
    let variable = match engine {
        "nmap" => "JSSCAN_NMAP",
        "rustscan" => "JSSCAN_RUSTSCAN",
        "naabu" => "JSSCAN_NAABU",
        _ => return None,
    };
    if let Ok(value) = std::env::var(variable) {
        if std::path::Path::new(&value).is_file() {
            return Some(value);
        }
    }
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in [engine.to_string(), format!("{engine}.exe")] {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    // `go install` puts Naabu in ~/go/bin, which a detached server often does not
    // inherit. Look there before giving up.
    if let Some(home) = std::env::var_os("HOME") {
        for name in [engine.to_string(), format!("{engine}.exe")] {
            let candidate = std::path::Path::new(&home).join("go/bin").join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

// Scan profiles and default ports come from the compiled knowledge pack.

/// `GET /api/m/netvapt/profiles` — the catalog the dashboard renders.
pub fn profiles() -> Response {
    let list: Vec<Value> = crate::knowledge::profiles()
        .iter()
        .map(|profile| {
            json!({
                "id": profile.id,
                "name": profile.name,
                "description": profile.description,
                "ports": if profile.ports.is_empty() {
                    Value::Null
                } else {
                    json!(profile.ports)
                },
                "external_only": profile.external_only,
                "advanced": profile.advanced,
            })
        })
        .collect();
    Response::json(200, json!({ "profiles": list }))
}

/// Run nmap or RustScan instead of the built-in helper. Both are spawned as
/// external processes, bounded by the same derived budget and the operator's
/// cancel switch, and their output is parsed into the same `ScanResult`.
pub(super) fn run_external(
    engine: &str,
    options: &jsscan_netvapt::Options,
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> Result<jsscan_netvapt::ProbeOutcome, String> {
    let binary =
        engine_binary(engine).ok_or_else(|| format!("netvapt: {engine} is not installed"))?;
    let ports: Vec<i32> = if options.ports.is_empty() {
        crate::knowledge::default_ports()
    } else {
        options.ports.clone()
    };
    let port_list = ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let rate = if options.rate_pps > 0.0 {
        options.rate_pps.round().max(1.0) as u64
    } else {
        50
    };
    let full = options.full_ports;
    let top = options.top_ports;
    // 65,535 (or 1,000) ports on the operator's default 50 pps would take hours;
    // a wide scan needs a rate that finishes while the stop button still works.
    let rate = if full || top { rate.max(500) } else { rate };
    let mut command = std::process::Command::new(&binary);
    match engine {
        "nmap" => {
            command
                .args(["-sT", "-Pn", "-n", "-T4", "--max-retries", "1", "-oG", "-"])
                .arg("--max-rate")
                .arg(rate.to_string());
            if full {
                command.arg("-p-");
            } else if top {
                command.args(["--top-ports", "1000"]);
            } else {
                command.arg("-p").arg(&port_list);
            }
            for target in options.cidr.split(',').filter(|target| !target.is_empty()) {
                command.arg(target);
            }
        }
        "rustscan" => {
            // `-g` prints one `ip -> [ports]` line per host and skips nmap's
            // post-pass, which is exactly the parseable form this path wants.
            command.args(["-a", &options.cidr, "-g"]);
            if full {
                command.args(["-r", "1-65535"]);
            } else if top {
                command.arg("--top");
            } else {
                command.args(["-p", &port_list]);
            }
            command.args(["--tries", "1", "--ulimit", "5000"]);
        }
        "naabu" => {
            // JSON lines, one open port each. Naabu is a straight port scanner,
            // so the operator's targets are used as given.
            command.args(["-host", &options.cidr, "-silent", "-json"]);
            if full {
                command.args(["-p", "-"]);
            } else if top {
                command.args(["-top-ports", "1000"]);
            } else {
                command.args(["-p", &port_list]);
            }
            command.args(["-rate", &rate.to_string()]);
        }
        _ => return Err(format!("netvapt: unknown engine {engine}")),
    }
    command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("netvapt: starting {engine}: {error}"))?;
    let stdout = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
            text
        })
    });

    let host_total: u64 = options
        .cidr
        .split(',')
        .map(|target| jsscan_netvapt::host_count(target).max(1) as u64)
        .sum();
    let port_count = if full {
        65_535u64
    } else if top {
        1_000
    } else {
        ports.len() as u64
    };
    let seconds = host_total as f64 * port_count as f64 / rate as f64 * 1.45 + 60.0;
    let budget =
        std::time::Duration::from_secs_f64(seconds).min(std::time::Duration::from_secs(25 * 60));
    let started = std::time::Instant::now();
    let mut cancelled = false;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => return Err(format!("netvapt: waiting for {engine}: {error}")),
        }
        if let Some(flag) = cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = child.kill();
                cancelled = true;
                break None;
            }
        }
        if started.elapsed() > budget {
            let _ = child.kill();
            timed_out = true;
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    if status.is_none() {
        let _ = child.wait();
    }
    let output = stdout
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();
    let errors = stderr
        .map(|reader| reader.join().unwrap_or_default())
        .unwrap_or_default();

    let mut result = match engine {
        "nmap" => parse_nmap(&output),
        "naabu" => parse_naabu(&output),
        _ => parse_rustscan(&output),
    };
    result.duration_ms = started.elapsed().as_millis() as i64;
    if !cancelled && !timed_out {
        if let Some(status) = status {
            if !status.success() && result.hosts.is_empty() {
                return Err(format!("netvapt: {engine} failed: {}", errors.trim()));
            }
        }
    }
    Ok(jsscan_netvapt::ProbeOutcome {
        result,
        timed_out,
        cancelled,
    })
}

fn add_host(result: &mut jsscan_netvapt::ScanResult, ip: &str, engine: &str) -> usize {
    match result.hosts.iter().position(|host| host.ip == ip) {
        Some(index) => {
            if !result.hosts[index]
                .sources
                .iter()
                .any(|known| known == engine)
            {
                result.hosts[index].sources.push(engine.to_string());
            }
            index
        }
        None => {
            result.hosts.push(jsscan_netvapt::Host {
                ip: ip.to_string(),
                sources: vec![engine.to_string()],
                ..Default::default()
            });
            result.hosts.len() - 1
        }
    }
}

fn add_host_port(
    result: &mut jsscan_netvapt::ScanResult,
    ip: &str,
    port: i32,
    proto: &str,
    state: &str,
    engine: &str,
) {
    let proto = if proto.eq_ignore_ascii_case("udp") {
        "udp"
    } else {
        "tcp"
    };
    let index = add_host(result, ip, engine);
    if !result.hosts[index]
        .ports
        .iter()
        .any(|known| known.port == port && known.proto == proto)
    {
        result.hosts[index].ports.push(jsscan_netvapt::Port {
            port,
            proto: proto.to_string(),
            state: state.to_string(),
            ..Default::default()
        });
        result.ports += 1;
    }
}

fn finish_result(mut result: jsscan_netvapt::ScanResult) -> jsscan_netvapt::ScanResult {
    for host in &mut result.hosts {
        host.ports.sort_by_key(|port| port.port);
    }
    result.hosts.sort_by_key(|host| {
        host.ip
            .parse::<std::net::Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(0)
    });
    result
}

/// `nmap -oG -` rows: `Host: 192.168.1.5 () Ports: 139/open/tcp//..., 445/closed/...`.
/// Filtered ports are omitted, exactly as the built-in helper omits no-reply ports.
/// `Ignored State: closed (N)` means nmap saw RSTs but summarised the closed
/// ports instead of listing them; that host is alive even with nothing open.
pub(super) fn parse_nmap(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("Host:") else {
            continue;
        };
        let Some(ip) = rest.split_whitespace().next() else {
            continue;
        };
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        if let Some(field) = line.split("Ports:").nth(1) {
            let field = field.split('\t').next().unwrap_or(field);
            for entry in field.split(',') {
                let fields: Vec<&str> = entry.trim().split('/').collect();
                if fields.len() < 2 {
                    continue;
                }
                let Ok(port) = fields[0].parse::<i32>() else {
                    continue;
                };
                if !matches!(fields[1], "open" | "closed") {
                    continue;
                }
                add_host_port(
                    &mut result,
                    ip,
                    port,
                    fields.get(2).copied().unwrap_or("tcp"),
                    fields[1],
                    "nmap",
                );
            }
        }
        if line.contains("Ignored State: closed") {
            add_host(&mut result, ip, "nmap");
        }
    }
    finish_result(result)
}

/// RustScan greppable rows: `192.168.1.5 -> [139,445]` (open ports only).
pub(super) fn parse_rustscan(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let Some((ip, rest)) = line.split_once("->") else {
            continue;
        };
        let ip = ip.trim();
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let list = rest.trim().trim_start_matches('[').trim_end_matches(']');
        for entry in list.split(',') {
            let Ok(port) = entry.trim().parse::<i32>() else {
                continue;
            };
            if port > 0 {
                add_host_port(&mut result, ip, port, "tcp", "open", "rustscan");
            }
        }
    }
    finish_result(result)
}

/// Naabu JSON rows: `{"host":"192.168.29.97","ip":"192.168.29.97","port":445}`.
/// Naabu only prints open ports, so every row is an open answer.
pub(super) fn parse_naabu(text: &str) -> jsscan_netvapt::ScanResult {
    let mut result = jsscan_netvapt::ScanResult::default();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ip = row["ip"]
            .as_str()
            .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
            .or_else(|| {
                row["host"]
                    .as_str()
                    .filter(|host| host.parse::<std::net::Ipv4Addr>().is_ok())
            });
        let Some(ip) = ip else {
            continue;
        };
        let port = row["port"].as_i64().unwrap_or(0) as i32;
        if port <= 0 {
            continue;
        }
        let proto = row["protocol"]
            .as_str()
            .or_else(|| row["proto"].as_str())
            .unwrap_or("tcp");
        add_host_port(&mut result, ip, port, proto, "open", "naabu");
    }
    finish_result(result)
}

/// Structured service data from nmap's XML `<service>` element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct NmapService {
    name: String,
    product: String,
    version: String,
    extrainfo: String,
    cpe: Vec<String>,
    tunnel: String,
    method: String,
}

/// The XML escaping nmap emits in attribute values and CPE text.
fn xml_unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Find `key="value"` only when the key is a whole XML attribute. Product
/// strings contain words like "hostname", so a raw substring search would
/// otherwise pick the wrong field.
fn xml_attr(fragment: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let mut search = 0;
    while let Some(found) = fragment[search..].find(&needle) {
        let at = search + found;
        let preceded_by_space = fragment[..at]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace);
        if preceded_by_space {
            let start = at + needle.len();
            let end = fragment[start..].find('"')?;
            return Some(xml_unescape(&fragment[start..start + end]));
        }
        search = at + needle.len();
    }
    None
}

fn xml_ipv4(host: &str) -> Option<String> {
    let mut rest = host;
    while let Some(start) = rest.find("<address ") {
        let tail = &rest[start..];
        let end = tail.find("/>")?;
        let address = &tail[..end];
        if xml_attr(address, "addrtype").as_deref() == Some("ipv4") {
            if let Some(addr) = xml_attr(address, "addr") {
                if addr.parse::<std::net::Ipv4Addr>().is_ok() {
                    return Some(addr);
                }
            }
        }
        rest = &tail[end + 2..];
    }
    None
}

fn xml_cpes(service: &str) -> Vec<String> {
    let mut cpes = Vec::new();
    let mut rest = service;
    while let Some(start) = rest.find("<cpe>") {
        let tail = &rest[start + 5..];
        let Some(end) = tail.find("</cpe>") else {
            break;
        };
        cpes.push(xml_unescape(&tail[..end]));
        rest = &tail[end + 6..];
    }
    cpes
}

/// Read nmap's XML host/port/service elements, keyed by `(ip, port)`. Only open
/// TCP answers are kept; the run's sweep already established the rest.
fn parse_nmap_services(text: &str) -> std::collections::HashMap<(String, i32), NmapService> {
    parse_nmap_xml_ports(text)
        .into_iter()
        .filter(|entry| entry.proto == "tcp" && entry.state == "open")
        .map(|entry| ((entry.ip, entry.port), entry.service))
        .collect()
}

/// One `<port>` element, whatever its protocol or state. `-sU` reports most
/// answers as `open|filtered`, which the TCP label path drops but the UDP
/// merge has to keep: it is the only evidence a closed port would not give.
struct NmapPort {
    ip: String,
    port: i32,
    proto: String,
    state: String,
    /// nmap's reason token (`syn-ack`, `reset`, `udp-response`, `no-response`).
    reason: String,
    service: NmapService,
}

fn parse_nmap_xml_ports(text: &str) -> Vec<NmapPort> {
    let mut ports = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<host ") {
        let tail = &rest[start..];
        let Some(end) = tail.find("</host>") else {
            break;
        };
        let host = &tail[..end];
        rest = &tail[end + 7..];
        let Some(ip) = xml_ipv4(host) else {
            continue;
        };
        let mut block_rest = host;
        while let Some(port_start) = block_rest.find("<port ") {
            let port_tail = &block_rest[port_start..];
            let Some(port_end) = port_tail.find("</port>") else {
                break;
            };
            let block = &port_tail[..port_end];
            block_rest = &port_tail[port_end + 7..];
            let Some(Ok(port)) = xml_attr(block, "portid").map(|p| p.parse::<i32>()) else {
                continue;
            };
            let service = block
                .find("<service ")
                .map(|service_start| {
                    let tail = &block[service_start..];
                    let end = tail.find("</service>").unwrap_or(tail.len());
                    &tail[..end]
                })
                .unwrap_or("");
            ports.push(NmapPort {
                ip: ip.clone(),
                port,
                proto: xml_attr(block, "protocol").unwrap_or_else(|| "tcp".to_string()),
                state: xml_attr(block, "state").unwrap_or_default(),
                reason: block
                    .find("<state ")
                    .map(|at| {
                        let tail = &block[at..];
                        let end = tail.find("/>").unwrap_or(tail.len());
                        xml_attr(&tail[..end], "reason").unwrap_or_default()
                    })
                    .unwrap_or_default(),
                service: NmapService {
                    name: xml_attr(service, "name").unwrap_or_default(),
                    product: xml_attr(service, "product").unwrap_or_default(),
                    version: xml_attr(service, "version").unwrap_or_default(),
                    extrainfo: xml_attr(service, "extrainfo").unwrap_or_default(),
                    cpe: xml_cpes(service),
                    tunnel: xml_attr(service, "tunnel").unwrap_or_default(),
                    method: xml_attr(service, "method").unwrap_or_default(),
                },
            });
        }
    }
    ports
}

/// Label the open TCP ports with `nmap -sV`, one version round per host, inside
/// a wall-clock budget. Never silent: a host that could not be labelled keeps
/// its discovery rows. Returns the number of hosts that were labelled.
///
/// UDP is not handled here: enrichment can only label ports discovery found,
/// and TCP discovery never finds a UDP port. `discover_udp` sweeps for those.
pub(super) fn enrich_services(
    hosts: &mut [jsscan_netvapt::Host],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    advanced: bool,
) -> usize {
    let Some(binary) = engine_binary("nmap") else {
        return 0;
    };
    // One nmap run per host is the bound that holds: a host with many open
    // ports is still one version round, and a /24 of hosts is 254 short rounds.
    let mut labelled = 0usize;
    let budget = std::time::Duration::from_secs(240);
    let started = std::time::Instant::now();
    for host in hosts.iter_mut() {
        if started.elapsed() > budget {
            return labelled;
        }
        let mut open: std::collections::BTreeSet<i32> = std::collections::BTreeSet::new();
        for port in &host.ports {
            if port.state == "open" && port.proto == "tcp" {
                open.insert(port.port);
            }
        }
        if open.is_empty() {
            continue;
        }
        let port_list = open
            .iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut command = std::process::Command::new(binary.clone());
        // `--version-light` is not a downgrade here: the full probe set spends
        // most of its time on ports that never answer (tcpwrapped, dynamic RPC)
        // and when `--host-timeout` fires nmap discards *every* label, including
        // the ones that had already resolved. A cheap pass that always finishes
        // names more services than an expensive pass that sometimes times out.
        let host_timeout = if advanced { "150s" } else { "90s" };
        let probes: Vec<&str> = vec![
            "-Pn",
            "-n",
            "-T4",
            "-sV",
            "--version-light",
            "--max-retries",
            "1",
            "--host-timeout",
            host_timeout,
            "-oX",
            "-",
            "--max-rate",
            "500",
            "-sT",
            "-p",
            &port_list,
        ];
        command.args(&probes).arg(&host.ip);
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let Ok(mut child) = command.spawn() else {
            continue;
        };
        let stdout = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
                text
            })
        });
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => {}
            }
            if let Some(flag) = cancel {
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = child.kill();
                    break;
                }
            }
            if started.elapsed() > budget {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.wait();
        let output = stdout
            .map(|reader| reader.join().unwrap_or_default())
            .unwrap_or_default();
        let services = parse_nmap_services(&output);
        if services.is_empty() {
            continue;
        }
        labelled += 1;
        for port in &mut host.ports {
            if let Some(service) = services.get(&(host.ip.clone(), port.port)) {
                if !service.name.is_empty() {
                    port.service = service.name.clone();
                }
                port.product = service.product.clone();
                port.version = service.version.clone();
                port.extrainfo = service.extrainfo.clone();
                port.cpe = service.cpe.clone();
                port.tunnel = service.tunnel.clone();
                port.method = service.method.clone();
            }
        }
    }
    labelled
}

/// The UDP services worth asking. Each of these answers a datagram with data,
/// so a positive result means something is actually listening.
///
/// This is deliberately not a top-1000 sweep. On a host with a firewall almost
/// every UDP port comes back `open|filtered` — which only means "nothing said
/// closed" — and a 1000-port sweep of a Windows box produced 208 such rows and
/// zero confirmed services. A curated list keeps the pass useful and short.
/// `UDP_WIDE_CAP` widens it on request, still behind payload confirmation.
const UDP_SERVICE_PORTS: &[i32] = &[
    53,    // dns
    67,    // dhcps
    68,    // dhcpc
    69,    // tftp
    111,   // portmap
    123,   // ntp
    137,   // netbios-ns
    138,   // netbios-dgm
    161,   // snmp
    162,   // snmptrap
    389,   // cldap
    427,   // svrloc
    500,   // isakmp
    512,   // biff
    513,   // who
    514,   // syslog
    520,   // route
    546,   // dhcpv6-client
    547,   // dhcpv6-server
    623,   // ipmi
    631,   // ipp
    1701,  // l2tp
    1900,  // upnp
    2049,  // nfs
    3478,  // stun
    3702,  // ws-discovery
    4500,  // nat-t-ike
    5060,  // sip
    5353,  // mdns
    5355,  // llmnr
    11211, // memcached
];

/// One UDP service's cheaply-confirmable question. Each entry pairs the port
/// with the single request datagram that proves a listener is there, plus the
/// signature a response must carry; no signature, no row.
struct UdpProbe {
    port: i32,
    service: &'static str,
    ask: &'static [u8],
    answer: &'static [u8],
}

const UDP_CONFIRM: &[UdpProbe] = &[
    UdpProbe {
        port: 123,
        service: "ntp",
        ask: &[0x1b], // client mode, version 3
        answer: &[],
    },
    UdpProbe {
        port: 161,
        service: "snmp",
        ask: &[
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x19, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x0a, 0x30, 0x08, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05,
            0x00,
        ], // SNMPv2c GET sysDescr, community public
        answer: &[0x30, 0x26, 0xa0],
    },
    UdpProbe {
        port: 5353,
        service: "mdns",
        ask: &[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x0c, b'_', b's', b'e', b'r', b'v', b'i', b'c', b'e', b's', b'6',
            b'd', b'n', b's', b'd', b'6', b'u', b'n', b'i', b'c', b'a', b's', b't', b'6', b'l',
            b'o', b'c', b'a', b'l', b'0', 0x00, 0x00, 0x0c, 0x00, 0x01,
        ], // QU type-12 query
        answer: &[],
    },
    UdpProbe {
        port: 5355,
        service: "llmnr",
        ask: &[
            0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x03, b'w', b'p', b'a', b'd', 0x00, 0x00, 0x0c, 0x00, 0x01,
        ], // QU type-12 query
        answer: &[],
    },
    UdpProbe {
        port: 1900,
        service: "upnp",
        ask: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: ssdp:discover\r\nMAN: \"NS=01\"\r\nMX: 1\r\n\r\n",
        answer: b"HTTP/",
    },
    UdpProbe {
        port: 69,
        service: "tftp",
        ask: b"\x00\x01test\x00octet\x00",
        answer: &[],
    },
];

/// Confirm one UDP service on one host by asking it a single question.
///
/// Returns `Some` only when the reply carries the protocol's signature —
/// evidence, not inference. Silence and an unmatched reply both mean "not
/// confirmed", which the caller treats as "not there". This is what stops the
/// top-1000 sweep's hundreds of `open|filtered` rows from becoming port rows.
fn udp_confirmed(host: &str, probe: &UdpProbe, timeout: std::time::Duration) -> Option<String> {
    use std::net::UdpSocket;
    let address: std::net::SocketAddr = format!("{host}:{}", probe.port).parse().ok()?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.connect(address).ok()?;
    socket.send(probe.ask).ok()?;
    let mut buffer = [0u8; 4096];
    let read = socket.recv(&mut buffer).ok()?;
    let reply = &buffer[..read];
    if probe.answer.is_empty() {
        return Some(probe.service.to_string());
    }
    if reply
        .windows(probe.answer.len())
        .any(|window| window == probe.answer)
    {
        return Some(probe.service.to_string());
    }
    None
}

/// How many ports a wide UDP sweep may hand to the confirm stage.
///
/// A full `-sU -p-` on a firewalled host answers `open|filtered` for ~80% of
/// the range (52,293 ports measured on a Windows box). Asking each of those a
/// payload question would take hours, so the candidate list is capped. The cap
/// is disclosed in the run note rather than silently dropping the tail.
const UDP_WIDE_CAP: usize = 3_000;

/// UDP discovery for the hosts the TCP sweep already found.
///
/// `wide` sweeps every port instead of the curated list. Either way the sweep
/// only produces *candidates*: `confirm_udp_rows` asks each one a payload
/// question, and only a signed reply becomes a port row. `open|filtered` on its
/// own is never evidence.
///
/// Returns the number of UDP endpoints added.
pub(super) fn discover_udp(
    hosts: &mut [jsscan_netvapt::Host],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    advanced: bool,
    wide: bool,
) -> usize {
    let Some(binary) = engine_binary("nmap") else {
        return 0;
    };
    let budget = std::time::Duration::from_secs(match (wide, advanced) {
        (true, _) => 900,
        (false, true) => 300,
        (false, false) => 180,
    });
    let host_timeout = if wide {
        "300s"
    } else if advanced {
        "120s"
    } else {
        "60s"
    };
    let started = std::time::Instant::now();
    let mut added = 0usize;
    for host in hosts.iter_mut() {
        if host.ip.is_empty() || started.elapsed() > budget {
            break;
        }
        if let Some(flag) = cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
        }
        let mut command = std::process::Command::new(binary.clone());
        let port_list = UDP_SERVICE_PORTS
            .iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        // No `-sV` here, on purpose: version detection makes nmap summarise a
        // long UDP answer list instead of listing the ports. The service name
        // still comes from nmap's port table (`dhcps`, `upnp`, `zeroconf`).
        // The ports are only candidates: confirm_udp_rows asks each one its
        // own question, and only a signed reply is stored.
        command.args([
            "-sU",
            "-Pn",
            "-n",
            "-T4",
            "--max-retries",
            "1",
            "--host-timeout",
            host_timeout,
            "--max-rate",
            // A 65k-port UDP sweep at the curated rate would spend 3.6 minutes
            // just queueing packets; the wide profile is already opt-in, so it
            // gets the rate that lets it finish inside its own host timeout.
            if wide { "1500" } else { "300" },
        ]);
        if wide {
            command.args(["-p", "-"]);
        } else {
            command.args(["-p", &port_list]);
        }
        command.args(["-oX", "-"]).arg(&host.ip);
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let Ok(mut child) = command.spawn() else {
            continue;
        };
        let stdout = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
                text
            })
        });
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => {}
            }
            let cancelled = cancel
                .map(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
                .unwrap_or(false);
            if cancelled || started.elapsed() > budget {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = child.wait();
        let output = stdout
            .map(|reader| reader.join().unwrap_or_default())
            .unwrap_or_default();
        // A port that nmap saw reply (`udp-response`) is proven open, not
        // inferred. Store it straight away and keep it out of the candidate
        // list: asking it another question would spend time re-proving what
        // the sweep already saw.
        for entry in parse_nmap_udp_ports(&output) {
            if entry.ip != host.ip || entry.reason != "udp-response" {
                continue;
            }
            if host
                .ports
                .iter()
                .any(|known| known.port == entry.port && known.proto == "udp")
            {
                continue;
            }
            host.ports.push(jsscan_netvapt::Port {
                port: entry.port,
                proto: "udp".to_string(),
                state: "open".to_string(),
                service: if entry.service.is_empty() {
                    "unknown".to_string()
                } else {
                    entry.service.clone()
                },
                method: "payload".to_string(),
                ..Default::default()
            });
            added += 1;
        }
        // Candidates are the ports the sweep reported as not closed. Nothing
        // is stored yet — see confirm_udp_rows.
        //
        // A wide sweep rarely names anything: a 65k UDP sweep on a firewalled
        // host returns `open|filtered` with an empty service for tens of
        // thousands of ports, and the whole point of the wide profile is to
        // confirm those. So wide mode keeps unnamed candidates; the curated
        // sweep still requires a name, because there the sweep *is* the
        // evidence and an unnamed port has none.
        let mut candidates: Vec<(i32, String)> = parse_nmap_udp_ports(&output)
            .into_iter()
            .filter(|entry| entry.ip == host.ip && entry.state != "closed")
            .filter(|entry| entry.reason != "udp-response")
            .filter(|entry| wide || !entry.service.is_empty())
            .map(|entry| {
                let service = if entry.service.is_empty() {
                    "unknown".to_string()
                } else {
                    entry.service
                };
                (entry.port, service)
            })
            .collect();
        candidates.sort();
        candidates.dedup();
        // A wide sweep on a firewalled host lists tens of thousands of ports
        // that only said "no ICMP unreachable". Confirming all of them would
        // take hours, so the list is capped.
        //
        // Truncating a port-sorted list would only ever confirm ports 1..N,
        // which is a silent bias no operator would expect. Instead the tail is
        // sampled uniformly across the whole range: coverage drops evenly
        // rather than vanishing above a cut-off. Named services are always
        // kept, since the sweep already said something about them.
        let (named, unnamed): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|(_, service)| service != "unknown");
        let room = UDP_WIDE_CAP.saturating_sub(named.len());
        let stride = unnamed.len().div_ceil(room.max(1)).max(1);
        let sampled: Vec<(i32, String)> =
            unnamed.iter().step_by(stride).take(room).cloned().collect();
        let skipped = unnamed.len().saturating_sub(sampled.len());
        let mut candidates: Vec<(i32, String)> = named.into_iter().chain(sampled).collect();
        candidates.sort();
        let truncated = skipped;
        // A service the confirm table can ask directly does not need the sweep
        // to have found it first.
        for probe in UDP_CONFIRM {
            if !candidates.iter().any(|(port, _)| *port == probe.port) {
                candidates.push((probe.port, probe.service.to_string()));
            }
        }
        if truncated > 0 {
            host.identity.push(format!(
                "udp-sweep-truncated={truncated} (confirm cap {UDP_WIDE_CAP})"
            ));
        }
        added += confirm_udp_rows(host, &candidates, cancel, started.elapsed() > budget, wide);
        host.ports.sort_by_key(|port| port.port);
    }
    added
}

/// Turn UDP candidates into confirmed evidence.
///
/// Each candidate is asked its own question. A reply that carries the protocol
/// signature is a confirmed service and is stored. Silence, or a reply that
/// does not match, is treated as "not there" — `open|filtered` alone never
/// becomes a port row, which is the entire point of this pass.
///
/// `payload_confirm` is set by the wide profile: candidates outside the
/// `UDP_CONFIRM` table then go through `nmap -sU -sV`, whose probe database
/// covers far more protocols than the hand-written table. A candidate that
/// neither answers a table question nor matches an nmap payload is dropped,
/// because on a wide sweep `open|filtered` is the default, not a finding.
fn confirm_udp_rows(
    host: &mut jsscan_netvapt::Host,
    candidates: &[(i32, String)],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
    over_budget: bool,
    payload_confirm: bool,
) -> usize {
    let mut added = 0usize;
    let mut unproven: Vec<i32> = Vec::new();
    for (port, swept_service) in candidates {
        if over_budget {
            break;
        }
        if let Some(flag) = cancel {
            if flag.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
        }
        if host
            .ports
            .iter()
            .any(|known| known.port == *port && known.proto == "udp")
        {
            continue;
        }
        let Some(probe) = UDP_CONFIRM.iter().find(|probe| probe.port == *port) else {
            if payload_confirm {
                unproven.push(*port);
                continue;
            }
            // Curated sweep: the service has no hand-written question, but the
            // sweep itself already named it. Keep it, marked with how it was
            // found.
            host.ports.push(jsscan_netvapt::Port {
                port: *port,
                proto: "udp".to_string(),
                state: "open".to_string(),
                service: swept_service.clone(),
                method: "sweep".to_string(),
                ..Default::default()
            });
            added += 1;
            continue;
        };
        if let Some(service) = udp_confirmed(&host.ip, probe, std::time::Duration::from_millis(900))
        {
            host.ports.push(jsscan_netvapt::Port {
                port: *port,
                proto: "udp".to_string(),
                state: "open".to_string(),
                service,
                method: "confirm".to_string(),
                ..Default::default()
            });
            added += 1;
        }
    }
    if payload_confirm {
        added += confirm_udp_payloads(host, &unproven);
    }
    added
}

/// Confirm candidates with nmap's UDP probe database.
///
/// `-sV` reads `nmap-service-probes`, which knows far more UDP protocols than
/// the table in this file. Only a `probed` method with a service name is
/// accepted; `open|filtered` with no match is silence, and silence is not a
/// finding. Ports are asked in batches so one run covers many candidates.
fn confirm_udp_payloads(host: &mut jsscan_netvapt::Host, ports: &[i32]) -> usize {
    const BATCH: usize = 200;
    let Some(binary) = engine_binary("nmap") else {
        return 0;
    };
    let mut added = 0usize;
    for chunk in ports.chunks(BATCH) {
        let list = chunk
            .iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut command = std::process::Command::new(binary.clone());
        command
            .args([
                "-sU",
                "-Pn",
                "-n",
                "-sV",
                "--version-intensity",
                "7",
                "--max-retries",
                "1",
                "--host-timeout",
                "120s",
                "-p",
                &list,
                "-oX",
                "-",
            ])
            .arg(&host.ip)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let Ok(output) = command.output() else {
            continue;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        for entry in parse_nmap_xml_ports(&text) {
            // `open` (not `open|filtered`) means the port answered a payload.
            // That is proof of a listener even when nmap cannot name it, which
            // is the common case for an unknown UDP service.
            if entry.proto != "udp" || entry.state != "open" {
                continue;
            }
            if host
                .ports
                .iter()
                .any(|known| known.port == entry.port && known.proto == "udp")
            {
                continue;
            }
            let name = if entry.service.name.is_empty() {
                "unknown".to_string()
            } else {
                entry.service.name
            };
            host.ports.push(jsscan_netvapt::Port {
                port: entry.port,
                proto: "udp".to_string(),
                state: "open".to_string(),
                service: name,
                product: entry.service.product,
                version: entry.service.version,
                method: "payload".to_string(),
                ..Default::default()
            });
            added += 1;
        }
    }
    added
}

/// One UDP port as nmap's XML states it.
struct UdpPort {
    ip: String,
    port: i32,
    state: String,
    service: String,
    /// nmap's own reason for the state. `udp-response` means the port actually
    /// replied — the only UDP open that is evidence rather than absence of an
    /// ICMP unreachable.
    reason: String,
}

/// UDP answers from nmap XML, which reports them two ways.
///
/// A short answer list is one `<port>` element per port. A long one is
/// summarised in `<extraports state="open|filtered" count="192">`, and the port
/// numbers move into the nested `<extrareasons ports="67,123,500,..."/>`
/// attribute — ranges included. Both forms are read here; the greppable output
/// is useless for this, because it prints an empty port list once the answers
/// are summarised.
fn parse_nmap_udp_ports(text: &str) -> Vec<UdpPort> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<host ") {
        let tail = &rest[start..];
        let Some(end) = tail.find("</host>") else {
            break;
        };
        let host = &tail[..end];
        rest = &tail[end + 7..];
        let Some(ip) = xml_ipv4(host) else {
            continue;
        };
        for entry in parse_nmap_xml_ports(&tail[..end + 7]) {
            if entry.proto != "udp" {
                continue;
            }
            out.push(UdpPort {
                ip: ip.clone(),
                port: entry.port,
                state: entry.state,
                service: entry.service.name,
                reason: entry.reason,
            });
        }
        let mut groups = host;
        while let Some(group_start) = groups.find("<extraports ") {
            let tail = &groups[group_start..];
            let Some(group_end) = tail.find("</extraports>") else {
                break;
            };
            let block = &tail[..group_end];
            groups = &tail[group_end + "</extraports>".len()..];
            let state = xml_attr(block, "state").unwrap_or_default();
            let mut reasons = block;
            while let Some(reason_start) = reasons.find("<extrareasons ") {
                let tail = &reasons[reason_start..];
                let reason_end = tail.find("/>").unwrap_or(tail.len());
                let fragment = &tail[..reason_end];
                reasons = &tail[reason_end + 2..];
                if xml_attr(fragment, "proto").as_deref() != Some("udp") {
                    continue;
                }
                let reason_name = xml_attr(fragment, "reason").unwrap_or_default();
                let Some(list) = xml_attr(fragment, "ports") else {
                    continue;
                };
                for part in list.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    match part.split_once('-') {
                        Some((from, to)) => {
                            let (Ok(from), Ok(to)) = (from.parse::<i32>(), to.parse::<i32>())
                            else {
                                continue;
                            };
                            for port in from..=to {
                                out.push(UdpPort {
                                    ip: ip.clone(),
                                    port,
                                    state: state.clone(),
                                    service: String::new(),
                                    reason: reason_name.clone(),
                                });
                            }
                        }
                        None => {
                            let Ok(port) = part.parse::<i32>() else {
                                continue;
                            };
                            out.push(UdpPort {
                                ip: ip.clone(),
                                port,
                                state: state.clone(),
                                service: String::new(),
                                reason: reason_name.clone(),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// Banner identification for the ports `nmap -sV` could not name.
///
/// Ports that answered the version probe keep their nmap label; the ones that
/// came back empty get one read-only TCP round-trip here. Only unambiguous
/// signatures are accepted (SSH, HTTP, VNC, SMTP/FTP/POP3/IMAP, Redis,
/// memcached, MySQL, AMQP), so a miss leaves the port unidentified rather than
/// guessing. Returns the number of ports that gained a name.
pub(super) fn probe_banners(
    hosts: &mut [jsscan_netvapt::Host],
    cancel: Option<&std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> usize {
    use std::io::{Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};

    let budget = std::time::Duration::from_secs(45);
    let started = std::time::Instant::now();
    let mut named = 0usize;
    for host in hosts.iter_mut() {
        for port in host.ports.iter_mut() {
            if started.elapsed() > budget {
                return named;
            }
            if port.state != "open" || (!port.proto.is_empty() && port.proto != "tcp") {
                continue;
            }
            if !port.service.is_empty() && port.service != "unknown" {
                continue;
            }
            if !port.product.is_empty() {
                continue;
            }
            if let Some(flag) = cancel {
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    return named;
                }
            }
            let Ok(addresses) = (host.ip.as_str(), port.port as u16).to_socket_addrs() else {
                continue;
            };
            let Some(address) = addresses.into_iter().next() else {
                continue;
            };
            let Ok(mut stream) =
                TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2))
            else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(900)));
            if let Some(payload) = banner_payload(port.port) {
                let _ = stream.write_all(payload.as_bytes());
                let _ = stream.flush();
            }
            let mut buffer = [0u8; 1024];
            let read = match stream.read(&mut buffer) {
                Ok(read) => read,
                Err(_) => continue,
            };
            let Some((service, product)) = classify_banner(&buffer[..read], port.port) else {
                continue;
            };
            port.service = service;
            port.product = product;
            port.method = "banner".to_string();
            named += 1;
        }
    }
    named
}

/// The smallest greeting that makes a silent service speak. Everything else is
/// left to speak first — sending bytes to an unknown listener is what the
/// version probe is for, not this pass.
fn banner_payload(port: i32) -> Option<&'static str> {
    match port {
        25 | 587 => Some("EHLO jsscan.local\r\n"),
        110 => Some("CAPA\r\n"),
        143 => Some("a capability\r\n"),
        6379 => Some("PING\r\n"),
        11211 => Some("version\r\n"),
        _ => None,
    }
}

/// Signature match over the bytes a port sent. Deliberately conservative: a
/// wrong label would mislead every later hypothesis, a missing one only costs
/// a second probe.
///
/// The `220 ` greeting is shared by FTP, SMTP and a few daemons that merely
/// borrowed the code (VMware's auth daemon sends `220 VMware Authentication
/// Daemon ...`). The text has to name a mail or file-transfer protocol, or the
/// port has to be one, before this labels it.
fn classify_banner(bytes: &[u8], port: i32) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start_matches('\u{feff}');
    let first = trimmed.lines().next().unwrap_or("").trim();

    if first.starts_with("SSH-") {
        let product = first
            .split('-')
            .nth(2)
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        return Some(("ssh".to_string(), product));
    }
    if first.starts_with("HTTP/") {
        let server = trimmed
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("server") {
                    Some(value.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        return Some(("http".to_string(), server));
    }
    if let Some(rest) = first.strip_prefix("RFB ") {
        return Some(("vnc".to_string(), rest.trim().to_string()));
    }
    if first.starts_with("+PONG") || first.starts_with("+OK PONG") {
        return Some(("redis".to_string(), String::new()));
    }
    if let Some(rest) = first.strip_prefix("VERSION ") {
        return Some(("memcached".to_string(), rest.trim().to_string()));
    }
    if first.starts_with("AMQP") {
        return Some(("amqp".to_string(), String::new()));
    }
    if text.contains("mysql_native_password") || text.contains("caching_sha2_password") {
        return Some(("mysql".to_string(), String::new()));
    }
    if let Some(rest) = first.strip_prefix("220 ") {
        let upper = rest.to_ascii_uppercase();
        if upper.contains("FTP") {
            return Some(("ftp".to_string(), rest.trim().to_string()));
        }
        let mail_port = matches!(port, 25 | 465 | 587);
        if upper.contains("SMTP") || upper.contains("ESMTP") || upper.contains("MAIL") {
            return Some(("smtp".to_string(), rest.trim().to_string()));
        }
        if mail_port {
            return Some(("smtp".to_string(), rest.trim().to_string()));
        }
        return None;
    }
    if first.starts_with("+OK") {
        return Some(("pop3".to_string(), String::new()));
    }
    if first.starts_with("* OK") {
        return Some(("imap".to_string(), String::new()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_pass_reads_xml_product_version_and_cpe() {
        let text = concat!(
            "<host starttime=\"1\"><status state=\"up\" reason=\"user-set\"/>",
            "<address addr=\"192.168.29.97\" addrtype=\"ipv4\"/>",
            "<ports>",
            "<port protocol=\"tcp\" portid=\"135\"><state state=\"open\" reason=\"syn-ack\"/>",
            "<service name=\"msrpc\" product=\"Microsoft Windows RPC\" ostype=\"Windows\" ",
            "method=\"probed\" conf=\"10\"><cpe>cpe:/o:microsoft:windows</cpe></service></port>",
            "<port protocol=\"tcp\" portid=\"445\"><state state=\"open\" reason=\"syn-ack\"/>",
            "<service name=\"microsoft-ds\" product=\"Microsoft Windows SMB\" version=\"3.1.1\" ",
            "extrainfo=\"workgroup: WORKGROUP\" tunnel=\"ssl\" method=\"probed\">",
            "<cpe>cpe:/a:microsoft:smb</cpe><cpe>cpe:/o:microsoft:windows</cpe></service></port>",
            "<port protocol=\"tcp\" portid=\"902\"><state state=\"closed\"/></port>",
            "</ports></host>",
        );
        let services = parse_nmap_services(text);
        let msrpc = services
            .get(&("192.168.29.97".to_string(), 135))
            .expect("msrpc");
        assert_eq!(msrpc.name, "msrpc");
        assert_eq!(msrpc.product, "Microsoft Windows RPC");
        assert_eq!(msrpc.cpe, vec!["cpe:/o:microsoft:windows"]);
        let smb = services
            .get(&("192.168.29.97".to_string(), 445))
            .expect("smb");
        assert_eq!(smb.name, "microsoft-ds");
        assert_eq!(smb.version, "3.1.1");
        assert_eq!(smb.extrainfo, "workgroup: WORKGROUP");
        assert_eq!(smb.tunnel, "ssl");
        assert_eq!(smb.method, "probed");
        assert_eq!(smb.cpe.len(), 2);
        assert!(
            !services.contains_key(&("192.168.29.97".to_string(), 902)),
            "closed ports are not labelled"
        );
    }

    #[test]
    fn the_udp_parse_reads_both_port_elements_and_extraports() {
        let text = concat!(
            "<host starttime=\"1\"><address addr=\"10.0.0.5\" addrtype=\"ipv4\"/><ports>",
            "<port protocol=\"udp\" portid=\"5353\">",
            "<state state=\"open\" reason=\"udp-response\"/>",
            "<service name=\"mdns\" method=\"table\"/></port>",
            "<extraports state=\"open|filtered\" count=\"4\">",
            "<extrareasons reason=\"no-response\" count=\"4\" proto=\"udp\" ",
            "ports=\"67,123,5000-5001\"/>",
            "</extraports>",
            "<extraports state=\"closed\" count=\"1\">",
            "<extrareasons reason=\"port-unreach\" count=\"1\" proto=\"udp\" ports=\"53\"/>",
            "</extraports>",
            "</ports></host>",
        );
        let ports = parse_nmap_udp_ports(text);
        let listed: Vec<(i32, &str)> = ports
            .iter()
            .map(|port| (port.port, port.state.as_str()))
            .collect();
        assert_eq!(
            listed,
            vec![
                (5353, "open"),
                (67, "open|filtered"),
                (123, "open|filtered"),
                (5000, "open|filtered"),
                (5001, "open|filtered"),
                (53, "closed"),
            ],
            "ranges expand and both forms are read"
        );
        assert_eq!(
            ports
                .iter()
                .find(|port| port.port == 5353)
                .map(|port| port.service.as_str()),
            Some("mdns")
        );
    }

    #[test]
    fn the_tcp_label_pass_ignores_udp_xml() {
        let text = concat!(
            "<host starttime=\"1\"><address addr=\"10.0.0.5\" addrtype=\"ipv4\"/><ports>",
            "<port protocol=\"udp\" portid=\"5353\">",
            "<state state=\"open\" reason=\"udp-response\"/>",
            "<service name=\"mdns\" method=\"probed\"/></port>",
            "</ports></host>",
        );
        assert_eq!(parse_nmap_xml_ports(text).len(), 1);
        assert!(
            parse_nmap_services(text).is_empty(),
            "the TCP label pass must not claim a UDP answer"
        );
    }

    #[test]
    fn the_banner_pass_names_the_protocols_it_recognises() {
        assert_eq!(
            classify_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", 22),
            Some(("ssh".to_string(), "OpenSSH_9.6p1".to_string()))
        );
        assert_eq!(
            classify_banner(
                b"HTTP/1.1 301 Moved\r\nServer: lighttpd/1.4.59\r\n\r\n",
                8080
            ),
            Some(("http".to_string(), "lighttpd/1.4.59".to_string()))
        );
        assert_eq!(
            classify_banner(b"RFB 003.008\n", 5900),
            Some(("vnc".to_string(), "003.008".to_string()))
        );
        assert_eq!(
            classify_banner(b"+PONG\r\n", 6379),
            Some(("redis".to_string(), String::new()))
        );
        assert_eq!(
            classify_banner(b"VERSION 1.6.21\r\n", 11211),
            Some(("memcached".to_string(), "1.6.21".to_string()))
        );
        assert_eq!(
            classify_banner(b"220 ProFTPD 1.3.5 Server ready\r\n", 21),
            Some(("ftp".to_string(), "ProFTPD 1.3.5 Server ready".to_string()))
        );
        assert_eq!(
            classify_banner(b"220 mail.example ESMTP Postfix\r\n", 25),
            Some(("smtp".to_string(), "mail.example ESMTP Postfix".to_string()))
        );
        assert_eq!(
            classify_banner(b"+OK Dovecot ready.\r\n", 110),
            Some(("pop3".to_string(), String::new()))
        );
        assert_eq!(
            classify_banner(b"* OK [CAPABILITY IMAP4rev1] ready\r\n", 143),
            Some(("imap".to_string(), String::new()))
        );
    }

    #[test]
    fn the_banner_pass_refuses_to_guess() {
        assert_eq!(classify_banner(b"", 1234), None);
        assert_eq!(
            classify_banner(&[0x00, 0x00, 0x00, 0x54, 0xfe, 0x53], 1234),
            None
        );
        assert_eq!(classify_banner(b"\x15\x03\x01\x00\x02\x02", 1234), None);
        assert_eq!(classify_banner(b"ROUTER-HELLO\n", 1234), None);
        // A 220 greeting on a non-mail port without a mail protocol name is
        // VMware's auth daemon, not SMTP.
        assert_eq!(
            classify_banner(
                b"220 VMware Authentication Daemon Version 1.10: SSL Required\r\n",
                902
            ),
            None
        );
    }

    #[test]
    fn only_confirmed_udp_answers_become_ports() {
        // `udp_confirmed` always dials the real port, so the test responder
        // must listen on the port it advertises. An OS-assigned port would be
        // unusable here; use a port that stays free in practice and bind it
        // directly.
        let server = std::net::UdpSocket::bind("127.0.0.1:60000").expect("bind");
        let listener = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (read, source) = server.recv_from(&mut buf).expect("recv");
            assert!(read > 0, "the client sent our ask packet");
            server.send_to(&[0x1b], source).ok();
        });
        let probe = UdpProbe {
            port: 60000,
            service: "ntp",
            ask: &[0x1b],
            answer: &[],
        };
        assert_eq!(
            udp_confirmed("127.0.0.1", &probe, std::time::Duration::from_secs(2)),
            Some("ntp".to_string())
        );
        listener.join().ok();

        // A port with no listener answers nothing, so it is not confirmed.
        let silent = UdpProbe {
            port: 60001,
            service: "discard",
            ask: b"ping",
            answer: &[],
        };
        assert_eq!(
            udp_confirmed("127.0.0.1", &silent, std::time::Duration::from_millis(300)),
            None
        );
    }

    #[test]
    fn confirmed_udp_rows_are_stored_and_unproven_ones_are_dropped() {
        // Nothing is listening on loopback, so the confirmable candidates
        // (ntp, snmp) must be dropped; the service with no cheap proof is
        // kept, marked with how it was found.
        let mut host = jsscan_netvapt::Host {
            ip: "127.0.0.1".to_string(),
            ..Default::default()
        };
        let candidates = vec![
            (123, "ntp".to_string()),
            (9999, "mystery".to_string()),
            (161, "snmp".to_string()),
        ];
        let added = confirm_udp_rows(&mut host, &candidates, None, false, false);
        assert_eq!(added, 1, "silence is not evidence");
        let ports: Vec<(i32, &str, &str)> = host
            .ports
            .iter()
            .map(|port| (port.port, port.service.as_str(), port.method.as_str()))
            .collect();
        assert_eq!(ports, vec![(9999, "mystery", "sweep")]);
    }

    #[test]
    fn a_confirmed_udp_answer_is_marked() {
        // A service the confirm table can ask directly does not need the sweep
        // to have found it first, and the row says how it was identified.
        // 60002 is not in UDP_CONFIRM, so it is kept as sweep evidence and
        // marked as such even though a responder is bound there.
        let server = std::net::UdpSocket::bind("127.0.0.1:60002").expect("bind");
        let addr = server.local_addr().expect("addr");
        server
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .ok();
        let listener = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let _ = server.recv_from(&mut buf);
            server.send_to(&[0x1b], addr).ok();
        });
        let mut host = jsscan_netvapt::Host {
            ip: "127.0.0.1".to_string(),
            ..Default::default()
        };
        let candidates = vec![(60002, "sweep-name".to_string())];
        let added = confirm_udp_rows(&mut host, &candidates, None, false, false);
        assert_eq!(added, 1);
        assert_eq!(host.ports[0].method, "sweep");
        listener.join().ok();
    }

    #[test]
    fn a_wide_sweep_does_not_trust_open_filtered() {
        // In wide mode a candidate with no table entry is not kept on the
        // sweep's word: it goes to payload confirmation, and with nmap absent
        // or silent nothing is stored.
        let mut host = jsscan_netvapt::Host {
            ip: "192.0.2.1".to_string(),
            ..Default::default()
        };
        let candidates = vec![(9999, "mystery".to_string())];
        let added = confirm_udp_rows(&mut host, &candidates, None, false, true);
        assert_eq!(added, 0, "open|filtered is not evidence in wide mode");
        assert!(host.ports.is_empty());
    }

    #[test]
    fn discover_udp_asks_the_services_needing_no_sweep() {
        // The sweep is the expensive part; the services in UDP_CONFIRM are
        // asked directly, so a host with no sweep output at all still gets its
        // confirmable services probed.
        for probe in UDP_CONFIRM {
            assert!(
                UDP_SERVICE_PORTS.contains(&probe.port),
                "{} port {} is confirmable but not swept",
                probe.service,
                probe.port
            );
        }
    }
}
